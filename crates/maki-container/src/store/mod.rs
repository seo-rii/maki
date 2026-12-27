//! Physical layouts: where the logical pages of a container are on disk,
//! and how a set of new pages replaces the old ones at once.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use maki_backing::{is_unreadable, BackingFile, PageCipher};

use crate::pace::Beat;
use crate::page::{self, Data, Label, DATA, PAGE};
use crate::plan::BATCH_PAGES;

pub(crate) mod fixed;
mod group;
pub(crate) mod oblivious;
pub(crate) mod rolling;

/// Called whenever an attach has completed another bounded piece of work.
pub type AttachProgress<'a> = dyn Fn() + Send + Sync + 'a;

/// New content by logical page.
pub(crate) type Pages = BTreeMap<u64, Arc<Data>>;

/// Takes the content of a page that was read, with its index among those
/// that were wanted.
pub(crate) type Sink<'a> = dyn FnMut(usize, &[u8; DATA]) + 'a;

/// A concurrent write can make a page obsolete. It cannot undo a
/// failed step that a caller was waiting for.
#[derive(Debug)]
pub(crate) enum ReadFailure {
    Page(io::Error),
    Step(io::Error),
}

pub(crate) trait Store: Send + Sync {
    /// The committed content of `wanted` logical pages. `None` stands for a
    /// page whose content the caller has: a layout that hides reads uses the
    /// disk as for any other. A page that a commit replaces meanwhile may
    /// fail; the caller holds the content of such a page.
    fn read(&self, wanted: &[Option<u64>], sink: &mut Sink<'_>) -> io::Result<()>;

    /// Keep the cause of a failure when a file read may be retried.
    fn read_for_file(
        &self,
        wanted: &[Option<u64>],
        sink: &mut Sink<'_>,
    ) -> Result<(), ReadFailure> {
        self.read(wanted, sink).map_err(ReadFailure::Page)
    }

    /// Replace `pages` atomically and durably. After an error the container
    /// holds either its old state or the new one, and the caller must
    /// include the pages, or newer ones, in its next commit. Callers do not
    /// commit concurrently.
    fn commit(&self, pages: &Arc<Pages>, steps: &Steps<'_>) -> Result<(), Failed>;

    /// Read what the next `batches` batches need from the disk, whatever the
    /// commit is that they will belong to.
    fn read_ahead(&self, _batches: u32) -> io::Result<()> {
        Ok(())
    }

    /// Whether a read waits for the thread that commits, which must not have
    /// to wait for the caller.
    fn reads_in_turn(&self) -> bool {
        false
    }

    /// Observe completed work while a read waits for the pacer.
    fn report_paced_reads(&self, _progress: &Arc<AttachProgress<'static>>) {}

    /// From now on, all commits are [`Steps::Paced`], from one thread.
    fn begin_pace(&self) {}

    /// There will be none any more.
    fn end_pace(&self) {}

    /// The container is used no more, for now. Once this succeeds, reads and
    /// commits may fail. Before, it may need tables as a commit does.
    fn settle(&self) -> Result<(), Failed> {
        Ok(())
    }
}

/// Have `read` read each run of consecutive pages in `wanted` at once, from
/// its first page on.
fn by_runs(
    wanted: &[Option<u64>],
    sink: &mut Sink<'_>,
    read: impl Fn(u64, usize, &mut Sink<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut at = 0;
    let follows =
        |one: &Option<u64>, next: &Option<u64>| one.is_some_and(|id| *next == Some(id + 1));
    for run in wanted.chunk_by(follows) {
        if let Some(first) = run[0] {
            read(first, run.len(), &mut |nth, data| sink(at + nth, data))?;
        }
        at += run.len();
    }
    Ok(())
}

/// When a commit writes, and how much at a time.
pub(crate) enum Steps<'a> {
    /// All of it, now.
    One,
    /// This many batches, with a sync and a root of their own, at every
    /// beat. The commit stops when there is none any more. The caller has
    /// called [`Store::read_ahead`] and [`Beat::prepare`] for the first.
    Paced { batches: u32, beat: &'a dyn Beat },
}

/// Why a commit was not made.
#[derive(Debug)]
pub(crate) enum Failed {
    Io(io::Error),
    /// The disk lost the content of these tables of the container, which it
    /// needs to go on. The caller has them, and commits again with them.
    Needs(Vec<u64>),
    /// It was told to stop before its last step.
    Stopped,
}

impl From<io::Error> for Failed {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// `Err` of damage as `None`; a failed read stays an error.
fn undamaged<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(None),
        Err(error) => Err(error),
    }
}

/// Read the physical pages from `first` on, for a caller that has another
/// copy or can do without: one that the disk cannot read is damaged like any
/// other. It comes out as zeros, which do not authenticate.
pub(crate) fn read_spare(file: &dyn BackingFile, first: u64, frames: &mut [u8]) -> io::Result<()> {
    match file.read_at(first * PAGE as u64, frames) {
        Err(error) if is_unreadable(&error) => {}
        result => return result,
    }
    // One bad sector fails the whole read.
    for (position, frame) in (first..).zip(frames.as_chunks_mut::<PAGE>().0) {
        match file.read_at(position * PAGE as u64, frame) {
            Err(error) if is_unreadable(&error) => {
                tracing::error!(position, "the disk cannot read a container page: {error}");
                frame.fill(0);
            }
            result => result?,
        }
    }
    Ok(())
}

/// Writes sealed pages at rising positions, adjacent ones in one call.
struct Writer<'a> {
    file: &'a dyn BackingFile,
    cipher: &'a dyn PageCipher,
    start: u64,
    buffer: Vec<u8>,
}

impl<'a> Writer<'a> {
    fn new(file: &'a dyn BackingFile, cipher: &'a dyn PageCipher) -> Self {
        Self {
            file,
            cipher,
            start: 0,
            buffer: Vec::with_capacity(BATCH_PAGES * PAGE),
        }
    }

    /// Seal `data` for `position` and queue it. Returns the page's tag.
    fn put(
        &mut self,
        position: u64,
        label: Label,
        data: &[u8; DATA],
    ) -> io::Result<[u8; page::TAG]> {
        let held = self.buffer.len();
        if held == BATCH_PAGES * PAGE || position != self.start + (held / PAGE) as u64 {
            self.flush()?;
            self.start = position;
        }
        let at = self.buffer.len();
        self.buffer.resize(at + PAGE, 0);
        page::seal(self.cipher, position, label, data, &mut self.buffer[at..])?;
        Ok(page::tag(&self.buffer[at..]))
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buffer.is_empty() {
            self.file.write_at(self.start * PAGE as u64, &self.buffer)?;
            self.buffer.clear();
        }
        Ok(())
    }
}

/// Write the `count` physical pages from `first` again, unchanged.
fn rewrite(file: &dyn BackingFile, first: u64, count: u64) -> io::Result<()> {
    let mut buffer = vec![0; (BATCH_PAGES as u64).min(count) as usize * PAGE];
    let mut at = 0;
    while at < count {
        let pages = (count - at).min(BATCH_PAGES as u64);
        let buffer = &mut buffer[..pages as usize * PAGE];
        let offset = (first + at) * PAGE as u64;
        file.read_at(offset, buffer)?;
        file.write_at(offset, buffer)?;
        at += pages;
    }
    Ok(())
}
