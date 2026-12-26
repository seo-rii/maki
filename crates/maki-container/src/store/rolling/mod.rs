//! The write-oblivious layout: a commit is a run of batches, each at the
//! place that follows the one before, and each moving pages that nobody
//! wrote beside the ones with new content.
//!
//! ```text
//! root 0, root 1 | extent 0 | extent 1 | ... | root 0, root 1
//! extent: descriptor | new pages | moved pages
//! ```
//!
//! Where batches go, how large they are and which pages they move follows
//! from their number alone ([`Cycle`]), and all their pages are sealed, so
//! an observer of the writes learns how many batches there were and when,
//! and nothing about what was written: not whether two commits wrote the
//! same page, nor how many of the new pages are dummies. This is a
//! write-only ORAM of the deterministic kind (HIVE's and DetWoORAM's idea).
//! Reads are not hidden: they go where the page is.
//!
//! No page has a place of its own. A map in memory, four bytes for each
//! logical page, says where each one is. Its durable form is spread over
//! the descriptors: each repeats a slice of the map as it was before the
//! batch, and names the batch's new pages, so the descriptors of the last
//! `slices` batches restore the map.
//!
//! A commit writes and syncs its batches, then both copies of the root that
//! names the last of them, and syncs again. Until then the map refers to
//! the older places, none of which these batches overwrite.
//!
//! A paced commit does the same in steps of equal size. Every step syncs
//! its batches and publishes a root, and until the last one that is the
//! root of the commit before with a new number: nothing but the numbers in
//! the descriptors, which name the commit's last step, says that there are
//! more steps to come. What a step needs from the disk is read right after
//! the step before it, so that the first step of a commit has as long for it
//! as any other, and a commit that is only dummies takes as long as a full
//! one.

mod batch;
pub(crate) mod cycle;
#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;

use maki_backing::{BackingFile, PageCipher};
use parking_lot::{Mutex, RwLock};
use rand::rngs::OsRng;
use rand::TryRngCore;

use crate::page::{self, corrupt, Data, Kind, Label, DATA, PAGE};
use crate::plan::{Layout, BATCH_PAGES};
use crate::root::{self, Root};

use self::batch::{Descriptor, Origin};
pub(crate) use self::cycle::Cycle;
use self::cycle::NOWHERE;
use super::{by_runs, read_spare, undamaged, AttachProgress, Failed, Pages, Sink, Steps, Store};

static NOTHING: Data = Data::zeroed();

/// An attach reads one descriptor for every 900 logical pages, each at a
/// place of its own: this many at once, so that a disk that takes a while
/// for each answers in time.
const READERS: usize = 16;
/// Descriptors held in memory at once.
const DESCRIPTORS: usize = 64 * READERS;
/// How often a commit writes its batches when what it could not read of the
/// pages it moves reads again afterwards.
const ATTEMPTS: usize = 3;

pub(crate) struct Rolling {
    file: Arc<dyn BackingFile>,
    root_cipher: Arc<dyn PageCipher>,
    cipher: Arc<dyn PageCipher>,
    cycle: Cycle,
    progress: Mutex<Progress>,
    view: RwLock<View>,
}

/// Where everything is, as of the last commit.
struct View {
    /// The slot of each logical page.
    map: Vec<u32>,
    written: u64,
    /// The sealed bytes of each logical page, for a container that is read
    /// only once. What they are is the disk's business as well as memory's:
    /// they are opened, and authenticated, each time.
    held: Option<Vec<Option<Frame>>>,
}

type Frame = Box<[u8; PAGE]>;

struct Progress {
    /// The durable root.
    root: Root,
    /// A root whose publication failed, and the commit that it completes, if
    /// it does: durable or not, nobody knows. It must be published before
    /// any batch is written over.
    publishing: Option<(Root, Option<Commit>)>,
    /// What [`Store::read_ahead`] read, for the batches from this one on.
    ahead: Option<(u64, Vec<Moved>)>,
}

/// The pages that a batch moves, as of the last commit.
struct Moved {
    /// Each with its place in the batch and its slot.
    pages: Vec<(u64, (u64, u32))>,
    /// Their sealed bytes; nothing if the container is held in memory.
    frames: Vec<u8>,
}

/// Batches on disk that `root` makes the current state.
struct Commit {
    root: Root,
    first: u64,
    /// The new pages and their slots, in rising order.
    new: Vec<(u64, u32)>,
    /// The pages, and their slots before it, that it moves as lost.
    given_up: Vec<(u64, u32)>,
    /// The place of the descriptor of the first batch with such a page, and
    /// its bytes. The one that is there says that the commit has another
    /// step to come, so that no attach takes it for a whole one before the
    /// loss is certain.
    withheld: Option<(u64, Vec<u8>)>,
    /// The sealed bytes of its pages, moved and new, in the order of its
    /// batches; only for a container that is held in memory.
    moved_frames: Vec<(u64, Frame)>,
    new_frames: Vec<(u64, Frame)>,
}

/// What follows the last commit on disk.
enum Next {
    /// No commit, or one of several steps that had more to go: the root of
    /// its last step was never written.
    Nothing,
    /// A whole commit, whose root the crash, or later damage, took away.
    Complete(Box<Commit>),
    /// An interrupted or damaged one.
    Partial,
}

impl Rolling {
    /// A new container without a commit. `file` has its full size.
    pub(crate) fn create(
        file: Arc<dyn BackingFile>,
        root_cipher: Arc<dyn PageCipher>,
        cipher: Arc<dyn PageCipher>,
        root: Root,
    ) -> io::Result<Self> {
        let store = Self::new(file, root_cipher, cipher, root);
        store.view.write().map = vec![NOWHERE; store.cycle.logical as usize];
        store.publish(&root)?;
        Ok(store)
    }

    fn new(
        file: Arc<dyn BackingFile>,
        root_cipher: Arc<dyn PageCipher>,
        cipher: Arc<dyn PageCipher>,
        root: Root,
    ) -> Self {
        let Layout::WriteOblivious { batch_pages } = root.shape.layout else {
            unreachable!("a container of another layout")
        };
        Self {
            file,
            root_cipher,
            cipher,
            cycle: Cycle::new(&root.shape, u64::from(batch_pages)),
            view: RwLock::new(View {
                map: Vec::new(),
                written: root.written,
                held: None,
            }),
            progress: Mutex::new(Progress {
                root,
                publishing: None,
                ahead: None,
            }),
        }
    }

    /// Open a container at its newest complete commit. A writable one is
    /// left with everything that commit consists of durable: after a
    /// restart, what is read here may exist in the page cache only. A
    /// `resident` one is read as a whole, to be held in memory.
    pub(crate) fn open(
        file: Arc<dyn BackingFile>,
        root_cipher: Arc<dyn PageCipher>,
        cipher: Arc<dyn PageCipher>,
        roots: root::Roots,
        writable: bool,
        resident: bool,
        progress: &AttachProgress<'_>,
    ) -> io::Result<Self> {
        let root = roots.current;
        let store = Self::new(file, root_cipher, cipher, root);
        if root.written != 0 {
            let last = store.descriptor(root.written)?.origin;
            if last.stamp != root.group[..8]
                || (last.batches, last.index + 1) != (root.group_size, root.group_size)
            {
                return Err(corrupt(format!(
                    "the container's last commit {} is damaged",
                    root.commit
                )));
            }
        }
        store.view.write().map = store.restore(root.written, progress)?;
        let next = store.find_next(&root)?;
        if matches!(next, Next::Partial) && roots.before.is_none() {
            return Err(corrupt(format!(
                "a commit after {} was made and is damaged",
                root.commit
            )));
        }
        if writable {
            root::repeat(&*store.file, &*store.root_cipher, &roots)?;
            if matches!(next, Next::Nothing) && roots.before.is_none() {
                // The root of a step that had more to come was interrupted.
                // Publish it now: as long as there is only one generation, a
                // torn batch passes for a lost commit.
                let root = Root {
                    commit: root.commit + 1,
                    ..root
                };
                store.publish(&root)?;
                store.progress.lock().root = root;
            }
        }
        if let Next::Complete(commit) = next {
            if writable {
                let pages = Cycle::extent_pages(store.cycle.batch);
                for batch in commit.first..=commit.root.written {
                    super::rewrite(&*store.file, store.cycle.position(batch), pages)?;
                }
                store.file.sync_data()?;
                store.publish(&commit.root)?;
            }
            store.progress.lock().root = commit.root;
            store.install(*commit);
        }
        if resident {
            let mut view = store.view.write();
            view.held = Some(store.read_all(&view.map, progress)?);
        }
        Ok(store)
    }

    /// Read the whole container, in the order of its places, and keep the
    /// pages that `map` names.
    fn read_all(
        &self,
        map: &[u32],
        progress: &AttachProgress<'_>,
    ) -> io::Result<Vec<Option<Frame>>> {
        let slots = map.iter().enumerate();
        let slots = slots.filter(|(_, slot)| **slot != NOWHERE);
        let mut current: Vec<(u32, usize)> = slots.map(|(id, slot)| (*slot, id)).collect();
        current.sort_unstable();
        let mut current = current.into_iter().peekable();
        let mut held = vec![None; map.len()];
        let extent = Cycle::extent_pages(self.cycle.batch);
        let together = (BATCH_PAGES as u64 / extent).max(1);
        let mut frames = vec![0; (together * extent) as usize * PAGE];
        let mut first = self.cycle.page(0) - 1;
        let end = first + self.cycle.extents * extent;
        while first < end {
            let pages = (together * extent).min(end - first);
            let frames = &mut frames[..pages as usize * PAGE];
            read_spare(&*self.file, first, frames)?;
            let here = |slot: u32| self.cycle.page(slot) < first + pages;
            while let Some((slot, id)) = current.next_if(|(slot, _)| here(*slot)) {
                let at = (self.cycle.page(slot) - first) as usize;
                held[id] = Some(Box::new(frames.as_chunks::<PAGE>().0[at]));
            }
            first += pages;
            progress();
        }
        Ok(held)
    }

    /// Make `root` the current one, durably.
    fn publish(&self, root: &Root) -> io::Result<()> {
        root::publish(&*self.file, &*self.root_cipher, root)
    }

    /// Let the map follow a commit that is durable.
    fn install(&self, commit: Commit) {
        let mut view = self.view.write();
        for batch in commit.first..=commit.root.written {
            self.move_pages(&mut view.map, batch);
        }
        for (id, slot) in commit.new {
            view.map[id as usize] = slot;
        }
        view.written = commit.root.written;
        if let Some(held) = &mut view.held {
            for (id, frame) in commit.moved_frames.into_iter().chain(commit.new_frames) {
                held[id as usize] = Some(frame);
            }
        }
    }

    /// Make `root` the current one, and its commit the present state, if it
    /// completes one.
    fn advance(
        &self,
        progress: &mut Progress,
        root: Root,
        commit: Option<Commit>,
    ) -> io::Result<()> {
        if let Err(error) = self.publish(&root) {
            progress.publishing = Some((root, commit));
            return Err(error);
        }
        progress.root = root;
        if let Some(commit) = commit {
            self.install(commit);
        }
        Ok(())
    }

    /// Let `map` follow the moves of `batch`.
    fn move_pages(&self, map: &mut [u32], batch: u64) {
        for (at, id) in self.cycle.moved(batch).enumerate() {
            if let Some(slot) = map.get_mut(id as usize).filter(|slot| **slot != NOWHERE) {
                *slot = self.cycle.slot(batch, self.cycle.batch + at as u64);
            }
        }
    }

    /// Write and sync the batches that replace `pages`.
    ///
    /// A moved page that is damaged or that the disk cannot read is given up
    /// for good only once the disk has taken the batches, reads them back
    /// and still not the page: the page's old place, which nothing has
    /// touched yet, is written over a turn later. Until then the trouble may
    /// be the disk's, or on the way from it, and not the page's.
    fn write(
        &self,
        progress: &mut Progress,
        pages: &Pages,
        steps: &Steps<'_>,
    ) -> Result<Commit, Failed> {
        for _ in 0..ATTEMPTS {
            let commit = self.write_batches(progress, pages, steps)?;
            self.file.sync_data()?;
            let Some((position, descriptor)) = &commit.withheld else {
                return Ok(commit);
            };
            if self.are_lost(&commit)? {
                for (id, _) in &commit.given_up {
                    tracing::error!(page = id, "a damaged container page is given up");
                }
                self.file.write_at(position * PAGE as u64, descriptor)?;
                self.file.sync_data()?;
                return Ok(commit);
            }
        }
        let message = "the disk reads some container pages only now and then";
        Err(io::Error::other(message).into())
    }

    /// Whether none of the pages that `commit`, whose batches are on disk,
    /// gives up can be read by now.
    fn are_lost(&self, commit: &Commit) -> io::Result<bool> {
        let position = self.cycle.position(commit.first);
        self.file.drop_cached(position * PAGE as u64, PAGE as u64);
        let mut frame = vec![0; PAGE];
        self.file.read_at(position * PAGE as u64, &mut frame)?;
        page::open(&*self.cipher, position, &mut frame)?;
        let written = self.view.read().written;
        let mut lost = true;
        for page in &commit.given_up {
            let place = self.cycle.page(page.1) * PAGE as u64;
            self.file.drop_cached(place, PAGE as u64);
            self.fetch(written, &[*page], read_spare, &mut |_, content| {
                lost &= undamaged(content)?.is_none();
                Ok(())
            })?;
        }
        Ok(lost)
    }

    /// Write the batches that replace `pages`, and sync all but those of the
    /// last step.
    fn write_batches(
        &self,
        progress: &mut Progress,
        pages: &Pages,
        steps: &Steps<'_>,
    ) -> Result<Commit, Failed> {
        let root = progress.root;
        let filled = pages.len().div_ceil(self.cycle.batch as usize).max(1) as u32;
        // Batches that are in memory at once.
        let together = match steps {
            Steps::One => 1,
            Steps::Paced { batches, .. } => *batches,
        };
        let batches = filled.next_multiple_of(together);
        let numbers = match steps {
            Steps::One => 1,
            Steps::Paced { .. } => batches / together,
        };
        if u64::from(batches) > self.cycle.commit {
            return Err(io::Error::other("a container commit exceeds its bound").into());
        }
        let mut stamp = [0; 8];
        OsRng
            .try_fill_bytes(&mut stamp)
            .map_err(|error| io::Error::other(format!("no random numbers: {error}")))?;
        let mut group = [0; 16];
        group[..8].copy_from_slice(&stamp);
        let mut commit = Commit {
            root: Root {
                commit: root.commit + u64::from(numbers),
                group,
                group_size: batches,
                written: root.written + u64::from(batches),
                ..root
            },
            first: root.written + 1,
            new: Vec::with_capacity(pages.len()),
            given_up: Vec::new(),
            withheld: None,
            moved_frames: Vec::new(),
            new_frames: Vec::new(),
        };
        let mut rest = pages.iter();
        let extent = Cycle::extent_pages(self.cycle.batch) as usize * PAGE;
        let mut frames = vec![0; together as usize * extent];
        for step in (0..batches).step_by(together as usize) {
            let first = commit.first + u64::from(step);
            let moved = match progress.ahead.take() {
                Some((batch, moved)) if (batch, moved.len()) == (first, together as usize) => moved,
                _ => {
                    let moved = self.gather(first, together)?;
                    if matches!(steps, Steps::Paced { beat, .. } if !beat.prepare()) {
                        return Err(Failed::Stopped);
                    }
                    moved
                }
            };
            for ((index, moved), frames) in (step..).zip(moved).zip(frames.chunks_mut(extent)) {
                let origin = Origin {
                    stamp,
                    index,
                    batches,
                };
                self.seal_batch(origin, pages, &mut rest, moved, &mut commit, frames)?;
            }
            let lost = commit.given_up.iter().map(|(id, _)| *id);
            let tables = lost.filter(|id| *id < root.shape.metadata_pages());
            let tables: Vec<u64> = tables.collect();
            if !tables.is_empty() {
                return Err(Failed::Needs(tables));
            }
            if matches!(steps, Steps::Paced { beat, .. } if !beat.due()) {
                return Err(Failed::Stopped);
            }
            for (batch, frames) in (first..).zip(frames.chunks(extent)) {
                let position = self.cycle.position(batch);
                self.file.write_at(position * PAGE as u64, frames)?;
            }
            if matches!(steps, Steps::Paced { .. }) && step + together < batches {
                self.file.sync_data()?;
                let root = Root {
                    commit: progress.root.commit + 1,
                    ..root
                };
                self.advance(progress, root, None)?;
            }
        }
        Ok(commit)
    }

    /// Read the pages that the `count` batches from `first` on move. Until
    /// they are written, it does not matter what else they will hold.
    fn gather(&self, first: u64, count: u32) -> io::Result<Vec<Moved>> {
        let view = self.view.read();
        let batches = first..first + u64::from(count);
        let gather = |batch: u64| {
            let moved = (1 + self.cycle.batch..).zip(self.cycle.moved(batch));
            let slot = |id: u64| view.map.get(id as usize).copied();
            let pages: Vec<_> = moved
                .filter_map(|(at, id)| Some((at, (id, slot(id).filter(|slot| *slot != NOWHERE)?))))
                .collect();
            let frames = match &view.held {
                Some(_) => Vec::new(),
                None => {
                    let wanted: Vec<(u64, u32)> = pages.iter().map(|(_, page)| *page).collect();
                    self.load(&wanted, read_spare)?
                }
            };
            Ok(Moved { pages, frames })
        };
        batches.map(gather).collect()
    }

    /// Seal the pages of one batch of `commit` into `frames`.
    fn seal_batch<'a>(
        &self,
        origin: Origin,
        pages: &Pages,
        rest: &mut impl Iterator<Item = (&'a u64, &'a Arc<Data>)>,
        mut moved: Moved,
        commit: &mut Commit,
        frames: &mut [u8],
    ) -> io::Result<()> {
        let cycle = &self.cycle;
        let batch = commit.first + u64::from(origin.index);
        let position = cycle.position(batch);
        let mut seal = |at: u64, kind: Kind, id: u64, data: &[u8; DATA]| {
            let label = Label {
                kind,
                id,
                sequence: batch,
                origin: origin.encode(),
            };
            let frame = &mut frames[at as usize * PAGE..][..PAGE];
            page::seal(&*self.cipher, position + at, label, data, frame)
        };
        let view = self.view.read();
        let mut descriptor = Descriptor {
            origin,
            commit: commit.root.commit,
            new: vec![NOWHERE; cycle.batch as usize],
            slice: None,
        };
        for at in 0..cycle.batch {
            match rest.next() {
                Some((id, data)) => {
                    seal(1 + at, Kind::Data, *id, &data.0)?;
                    descriptor.new[at as usize] = *id as u32;
                    commit.new.push((*id, cycle.slot(batch, at)));
                }
                None => seal(1 + at, Kind::Dummy, u64::MAX, &NOTHING.0)?,
            }
        }
        // The moved pages keep the content of the last commit: this one may
        // yet fail.
        let before = commit.given_up.len();
        let mut present = moved.pages.iter().map(|(at, _)| *at).peekable();
        for at in 1 + cycle.batch..=2 * cycle.batch {
            if present.next_if_eq(&at).is_none() {
                seal(at, Kind::Dummy, u64::MAX, &NOTHING.0)?;
            }
        }
        let mut put = |which: usize, content: io::Result<Content<'_>>| {
            let (at, page) = moved.pages[which];
            match undamaged(content)? {
                Some(Content::Data(data)) => seal(at, Kind::Data, page.0, data),
                Some(Content::Lost) => seal(at, Kind::Lost, page.0, &NOTHING.0),
                None => {
                    // One that this commit replaces is not needed any more.
                    if !pages.contains_key(&page.0) {
                        commit.given_up.push(page);
                    }
                    seal(at, Kind::Lost, page.0, &NOTHING.0)
                }
            }
        };
        if view.held.is_some() {
            let wanted: Vec<(u64, u32)> = moved.pages.iter().map(|(_, page)| *page).collect();
            self.recall(&view, &wanted, read_spare, &mut put)?;
        } else {
            let frames = moved.frames.as_chunks_mut::<PAGE>().0.iter_mut();
            for (which, frame) in frames.enumerate() {
                let page = moved.pages[which].1;
                put(which, self.open_page(page, view.written, frame))?;
            }
        }
        let place = |id: u64| match view.map[id as usize] {
            NOWHERE => NOWHERE,
            slot => cycle.last_move(id, commit.first..batch).unwrap_or(slot),
        };
        descriptor.slice = Some(cycle.slice(batch).map(place).collect());
        seal(0, Kind::Descriptor, batch, &descriptor.encode().0)?;
        if commit.given_up.len() > before && commit.withheld.is_none() {
            let sealed = frames[..PAGE].to_vec();
            descriptor.commit += 1;
            let label = Label {
                kind: Kind::Descriptor,
                id: batch,
                sequence: batch,
                origin: origin.encode(),
            };
            let page = &mut frames[..PAGE];
            page::seal(&*self.cipher, position, label, &descriptor.encode().0, page)?;
            commit.withheld = Some((position, sealed));
        }
        if view.held.is_some() {
            let frames = frames.as_chunks::<PAGE>().0;
            let new = descriptor.new.iter().filter(|id| **id != NOWHERE);
            for (id, frame) in new.zip(&frames[1..]) {
                commit.new_frames.push((u64::from(*id), Box::new(*frame)));
            }
            for (at, (id, _)) in moved.pages {
                let frame = Box::new(frames[at as usize]);
                commit.moved_frames.push((id, frame));
            }
        }
        Ok(())
    }

    /// Give the content of the pages `wanted` of `view` to `sink`: from
    /// memory in a container that is held there, and from the disk in any
    /// other one, or if what memory holds is damaged. For the rest see
    /// [`Self::fetch`].
    fn recall(
        &self,
        view: &View,
        wanted: &[(u64, u32)],
        read: impl Fn(&dyn BackingFile, u64, &mut [u8]) -> io::Result<()>,
        sink: &mut dyn FnMut(usize, io::Result<Content<'_>>) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some(held) = &view.held else {
            return self.fetch(view.written, wanted, read, sink);
        };
        for (at, page) in wanted.iter().enumerate() {
            if let Some(mut frame) = held[page.0 as usize].clone() {
                let content = self.open_page(*page, view.written, &mut frame);
                if content.is_ok() {
                    sink(at, content)?;
                    continue;
                }
            }
            self.fetch(view.written, &[*page], &read, &mut |_, content| {
                sink(at, content)
            })?;
        }
        Ok(())
    }

    /// The content of a page of batch `written`'s map, from its sealed
    /// bytes.
    fn open_page<'a>(
        &self,
        (id, slot): (u64, u32),
        written: u64,
        frame: &'a mut [u8; PAGE],
    ) -> io::Result<Content<'a>> {
        let batch = self.cycle.batch_of(slot, written);
        let (label, data) = page::open(&*self.cipher, self.cycle.page(slot), frame)?;
        if (label.id, label.sequence) != (id, batch) {
            return Err(corrupt("another page in a container page's place"));
        }
        match label.kind {
            Kind::Data => Ok(Content::Data(data)),
            Kind::Lost => Ok(Content::Lost),
            _ => Err(corrupt("a container page of another kind")),
        }
    }

    /// Read the pages `wanted`, as identifiers and slots of the map as of
    /// batch `written`, and give the content of each to `sink`. `read` is
    /// [`read_spare`] or [`read_strict`].
    fn fetch(
        &self,
        written: u64,
        wanted: &[(u64, u32)],
        read: impl Fn(&dyn BackingFile, u64, &mut [u8]) -> io::Result<()>,
        sink: &mut dyn FnMut(usize, io::Result<Content<'_>>) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut frames = self.load(wanted, read)?;
        let frames = frames.as_chunks_mut::<PAGE>().0;
        for (at, (page, frame)) in wanted.iter().zip(frames).enumerate() {
            sink(at, self.open_page(*page, written, frame))?;
        }
        Ok(())
    }

    /// The sealed bytes of the pages `wanted`.
    fn load(
        &self,
        wanted: &[(u64, u32)],
        read: impl Fn(&dyn BackingFile, u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        let page = |slot: u32| self.cycle.page(slot);
        let mut frames = vec![0; wanted.len() * PAGE];
        let mut rest = &mut frames[..];
        for run in wanted.chunk_by(|a, b| page(a.1) + 1 == page(b.1)) {
            let (bytes, after) = rest.split_at_mut(run.len() * PAGE);
            read(&*self.file, page(run[0].1), bytes)?;
            rest = after;
        }
        Ok(frames)
    }

    /// The map as of batch `written`, which ends a commit.
    fn restore(&self, written: u64, progress: &AttachProgress<'_>) -> io::Result<Vec<u32>> {
        let oldest = self.cycle.oldest(written);
        let mut span = 0;
        loop {
            span += self.cycle.slices;
            let from = (written + 1).saturating_sub(span).max(oldest);
            if let Some(map) = self.replay(from, written, progress)? {
                return Ok(map);
            }
            // A descriptor was damaged; its slice is repeated a turn
            // earlier.
            if from == oldest {
                return Err(corrupt("too many damaged container descriptors"));
            }
        }
    }

    /// The map as the batches from `from` to `written` tell it; `None` if
    /// they do not repeat all of it.
    fn replay(
        &self,
        from: u64,
        written: u64,
        progress: &AttachProgress<'_>,
    ) -> io::Result<Option<Vec<u32>>> {
        let cycle = &self.cycle;
        let mut map = vec![NOWHERE; cycle.logical as usize];
        if written == 0 {
            return Ok(Some(map));
        }
        // The new pages of a commit count from its end on, so begin at the
        // start of one. How far before `from` that is says how large the
        // commit was, so all that can be before it is read.
        let earliest = (from + 1).saturating_sub(cycle.commit);
        let earliest = earliest.max(cycle.oldest(written));
        let mut known = vec![earliest == 1; cycle.slices as usize];
        let mut new: Vec<(u32, u32)> = Vec::new();
        let mut left = 0;
        let mut begun = false;
        let batches: Vec<u64> = (earliest..=written).collect();
        let descriptors = batches.chunks(DESCRIPTORS).flat_map(|batches| {
            let descriptors = self.descriptors(batches);
            progress();
            descriptors
        });
        for (batch, descriptor) in batches.iter().copied().zip(descriptors) {
            let descriptor = match descriptor {
                // Nothing before `from` is needed, and most of it is not
                // even used.
                Err(error) if batch < from && error.kind() == io::ErrorKind::InvalidData => {
                    begun = false;
                    known.fill(false);
                    continue;
                }
                descriptor => descriptor?,
            };
            let Origin { index, batches, .. } = descriptor.origin;
            begun |= index == 0;
            if !begun {
                continue;
            }
            if index == 0 {
                new.clear();
                left = batches;
            }
            if index + left != batches || left == 0 {
                return Err(corrupt("a container commit has a batch of another one"));
            }
            if let Some(slice) = descriptor.slice {
                let range = cycle.slice(batch);
                map[range.start as usize..range.end as usize].copy_from_slice(&slice);
                known[(batch % cycle.slices) as usize] = true;
            }
            self.move_pages(&mut map, batch);
            let pages = descriptor.new.into_iter().enumerate();
            let pages = pages.filter(|(_, id)| *id != NOWHERE);
            new.extend(pages.map(|(at, id)| (id, cycle.slot(batch, at as u64))));
            left -= 1;
            if left == 0 {
                for (id, slot) in new.drain(..) {
                    map[id as usize] = slot;
                }
            }
        }
        if left != 0 {
            return Err(corrupt("the container's last commit is incomplete"));
        }
        Ok(known.iter().all(|known| *known).then_some(map))
    }

    /// The descriptors of batches of the durable state.
    fn descriptors(&self, batches: &[u64]) -> Vec<io::Result<Descriptor>> {
        let read = |batches: &[u64]| -> Vec<io::Result<Descriptor>> {
            batches
                .iter()
                .map(|batch| self.descriptor(*batch))
                .collect()
        };
        if batches.len() <= READERS {
            return read(batches);
        }
        std::thread::scope(|scope| {
            let parts = batches.chunks(batches.len().div_ceil(READERS));
            let threads: Vec<_> = parts
                .map(|part| {
                    let builder = std::thread::Builder::new().name("container-attach".into());
                    (part, builder.spawn_scoped(scope, move || read(part)))
                })
                .collect();
            threads
                .into_iter()
                .flat_map(|(part, thread)| match thread {
                    Ok(thread) => thread
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
                    Err(_) => read(part),
                })
                .collect()
        })
    }

    /// The descriptor of a batch of the durable state.
    fn descriptor(&self, batch: u64) -> io::Result<Descriptor> {
        let position = self.cycle.position(batch);
        let mut frame = vec![0; PAGE];
        read_spare(&*self.file, position, &mut frame)?;
        let opened = undamaged(page::open(&*self.cipher, position, &mut frame))?;
        let Some((label, data)) = opened else {
            return self.rebuild_descriptor(batch);
        };
        if (label.kind, label.id, label.sequence) != (Kind::Descriptor, batch, batch) {
            return Err(corrupt(format!(
                "container batch {batch} is missing; its place holds batch {}",
                label.sequence
            )));
        }
        let origin = Origin::decode(&label.origin)?;
        Descriptor::decode(&self.cycle, batch, origin, data)
    }

    /// What the new pages of a batch say about it when its descriptor is
    /// damaged. If one of them is, too, nobody knows which page it was, and
    /// an older content of that page would pass for the current one.
    fn rebuild_descriptor(&self, batch: u64) -> io::Result<Descriptor> {
        let first = self.cycle.position(batch) + 1;
        let mut frames = vec![0; self.cycle.batch as usize * PAGE];
        read_spare(&*self.file, first, &mut frames)?;
        let mut origin = None;
        let mut new = Vec::new();
        for (position, frame) in (first..).zip(frames.as_chunks_mut::<PAGE>().0) {
            let label = undamaged(page::open(&*self.cipher, position, frame))?
                .map(|(label, _)| label)
                .filter(|label| label.sequence == batch)
                .filter(|label| *origin.get_or_insert(label.origin) == label.origin);
            new.push(match label {
                Some(label) if label.kind == Kind::Data => label.id as u32,
                Some(label) if label.kind == Kind::Dummy => NOWHERE,
                _ => {
                    return Err(corrupt(format!(
                        "the descriptor of container batch {batch} and one of its pages are \
                         damaged"
                    )))
                }
            });
        }
        tracing::error!(batch, "a damaged container descriptor was made up for");
        let descriptor = Descriptor {
            origin: Origin::decode(&origin.expect("a batch has pages"))?,
            commit: 1,
            new,
            slice: None,
        };
        descriptor.check(&self.cycle)?;
        Ok(descriptor)
    }

    /// Look for a commit after `root`.
    fn find_next(&self, root: &Root) -> io::Result<Next> {
        let first = root.written + 1;
        // Every attempt starts here, so this is the last one's.
        let (begin, whole) = match self.whole_batch(first)? {
            Batch::Nothing => return Ok(Next::Nothing),
            Batch::Whole(descriptor) => (descriptor, true),
            Batch::Partial(Some(descriptor)) => (descriptor, false),
            Batch::Partial(None) => return Ok(Next::Partial),
        };
        if begin.commit > root.commit + 1 {
            // Its last step was not the next one.
            return Ok(Next::Nothing);
        }
        let Origin { stamp, batches, .. } = begin.origin;
        if !whole || begin.origin.index != 0 || begin.commit <= root.commit {
            return Ok(Next::Partial);
        }
        let mut new = Vec::new();
        for (index, batch) in (0..batches).zip(first..) {
            let Batch::Whole(descriptor) = self.whole_batch(batch)? else {
                return Ok(Next::Partial);
            };
            let expected = Origin {
                stamp,
                index,
                batches,
            };
            if descriptor.origin != expected || descriptor.commit != begin.commit {
                return Ok(Next::Partial);
            }
            let pages = descriptor.new.iter().enumerate();
            let pages = pages.filter(|(_, id)| **id != NOWHERE);
            new.extend(pages.map(|(at, id)| (u64::from(*id), self.cycle.slot(batch, at as u64))));
        }
        let mut group = [0; 16];
        group[..8].copy_from_slice(&stamp);
        Ok(Next::Complete(Box::new(Commit {
            root: Root {
                commit: begin.commit,
                group,
                group_size: batches,
                written: root.written + u64::from(batches),
                ..*root
            },
            first,
            new,
            given_up: Vec::new(),
            withheld: None,
            moved_frames: Vec::new(),
            new_frames: Vec::new(),
        })))
    }

    /// Whether the place of `batch` holds all of it.
    fn whole_batch(&self, batch: u64) -> io::Result<Batch> {
        let position = self.cycle.position(batch);
        let mut frames = vec![0; Cycle::extent_pages(self.cycle.batch) as usize * PAGE];
        read_spare(&*self.file, position, &mut frames)?;
        let mut descriptor: Option<Descriptor> = None;
        let (mut pages, mut older) = (0, 0);
        let mut whole = true;
        let moved = self.cycle.moved(batch).map(|id| id as u32);
        for (at, frame) in (0..).zip(frames.as_chunks_mut::<PAGE>().0) {
            let opened = undamaged(page::open(&*self.cipher, position + at as u64, frame))?;
            older += u32::from(matches!(&opened, Some((label, _)) if label.sequence < batch));
            let Some((label, data)) = opened.filter(|(label, _)| label.sequence == batch) else {
                whole = false;
                continue;
            };
            pages += 1;
            let origin = Origin::decode(&label.origin)?;
            if at == 0 {
                if (label.kind, label.id) != (Kind::Descriptor, batch) {
                    return Err(corrupt("a container batch starts with another page"));
                }
                descriptor = Some(Descriptor::decode(&self.cycle, batch, origin, data)?);
                continue;
            }
            let Some(descriptor) = &descriptor else {
                continue;
            };
            let id = descriptor
                .new
                .iter()
                .copied()
                .chain(moved.clone())
                .nth(at - 1);
            whole &= descriptor.origin == origin
                && match label.kind {
                    Kind::Data | Kind::Lost => id.map(u64::from) == Some(label.id),
                    Kind::Dummy => at > descriptor.new.len() || id == Some(NOWHERE),
                    Kind::Descriptor => false,
                };
        }
        Ok(match descriptor {
            Some(descriptor) if whole => Batch::Whole(descriptor),
            _ if pages == 0 && older != 0 => Batch::Nothing,
            descriptor => Batch::Partial(descriptor),
        })
    }
}

enum Batch {
    Whole(Descriptor),
    /// Some of it, or nothing that authenticates: random bytes before the
    /// first turn, and otherwise a batch, this or the last one, that is
    /// damaged from end to end. With its descriptor, if that is there.
    Partial(Option<Descriptor>),
    /// The batch of a turn ago: this one was not written.
    Nothing,
}

/// [`read_spare`] for a caller without another copy: what the disk cannot
/// read stays an error of the disk.
fn read_strict(file: &dyn BackingFile, first: u64, frames: &mut [u8]) -> io::Result<()> {
    file.read_at(first * PAGE as u64, frames)
}

/// What an undamaged place holds.
enum Content<'a> {
    Data(&'a [u8; DATA]),
    /// The page was damaged before it was moved here.
    Lost,
}

impl Rolling {
    fn read_run(&self, first: u64, count: usize, sink: &mut Sink<'_>) -> io::Result<()> {
        let ids = first..first + count as u64;
        let locate = |view: &View| -> io::Result<Vec<(u64, u32)>> {
            let wanted = ids.clone().map(|id| (id, view.map[id as usize]));
            wanted
                .map(|(id, slot)| match slot {
                    NOWHERE => Err(corrupt("a container page was never written")),
                    slot => Ok((id, slot)),
                })
                .collect()
        };
        let mut give = |at: usize, content: io::Result<Content<'_>>| match content? {
            Content::Data(data) => {
                sink(at, data);
                Ok(())
            }
            Content::Lost => Err(corrupt("a container page was damaged and given up")),
        };
        let view = self.view.read();
        let (wanted, written) = (locate(&view)?, view.written);
        if view.held.is_some() {
            return self.recall(&view, &wanted, read_strict, &mut give);
        }
        drop(view);
        match self.fetch(written, &wanted, read_strict, &mut give) {
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
            result => return result,
        }
        // Commits may have used the places again meanwhile. While the map
        // cannot change, none can: at most one commit is under way, and it
        // leaves the places of the map as it was.
        let view = self.view.read();
        self.fetch(view.written, &locate(&view)?, read_strict, &mut give)
    }
}

impl Store for Rolling {
    fn read(&self, wanted: &[Option<u64>], sink: &mut Sink<'_>) -> io::Result<()> {
        by_runs(wanted, sink, |first, count, sink| {
            self.read_run(first, count, sink)
        })
    }

    fn commit(&self, pages: &Arc<Pages>, steps: &Steps<'_>) -> Result<(), Failed> {
        let mut progress = self.progress.lock();
        if progress.publishing.is_some()
            && matches!(steps, Steps::Paced { beat, .. } if !beat.due())
        {
            return Err(Failed::Stopped);
        }
        if let Some((root, commit)) = progress.publishing.take() {
            // The commit's pages are in `pages` again, or nothing refers to
            // them any more.
            self.advance(&mut progress, root, commit)?;
        }
        let commit = self.write(&mut progress, pages, steps)?;
        self.advance(&mut progress, commit.root, Some(commit))?;
        Ok(())
    }

    fn read_ahead(&self, batches: u32) -> io::Result<()> {
        let mut progress = self.progress.lock();
        progress.ahead = None;
        let first = progress.root.written + 1;
        progress.ahead = Some((first, self.gather(first, batches)?));
        Ok(())
    }
}
