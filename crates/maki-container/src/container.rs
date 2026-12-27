//! The container as a [`Backing`]: creation, attach, and file I/O over the
//! namespace of [`Fs`] and the pages of a [`Store`].

use std::io;
use std::ops::{Deref, Range};
use std::sync::{Arc, OnceLock};
use std::thread::{self, ThreadId};

use maki_backing::{
    lock_held, try_lock_volume, Backing, BackingFile, Barrier, ContainerKeys, PageCipher,
    VolumeLock, WitnessAnswer,
};
use parking_lot::{Condvar, Mutex, MutexGuard};
use rand::rngs::{OsRng, StdRng};
use rand::{RngCore, SeedableRng};

use crate::fs::{last_chunk, page_of, Fs, Place};
use crate::pace::{Cover, Pace, Pacer, MOST_BATCHES};
use crate::page::{Data, DATA, PAGE};
use crate::plan::{Layout, Shape, BATCH_PAGES};
use crate::root::{self, Root};
use crate::store::fixed::Fixed;
use crate::store::oblivious::Oblivious;
use crate::store::rolling::Rolling;
use crate::store::{AttachProgress, Failed, Pages, ReadFailure, Steps, Store};

pub use maki_backing::container::{CONTAINER, LOCK, STAGED};

/// How often a read that meets concurrent writes starts over before it
/// keeps writers out.
const READ_ATTEMPTS: usize = 3;
/// Leave room for the extra page of an unaligned read.
const READ_BATCH_BYTES: usize = (BATCH_PAGES - 1) * DATA;

/// Why a container was not created.
#[derive(Debug)]
pub enum CreateError<E> {
    /// The container itself could not be created.
    Container(io::Error),
    /// What the caller puts into the new container failed.
    Content(E),
}

impl<E> From<io::Error> for CreateError<E> {
    fn from(error: io::Error) -> Self {
        Self::Container(error)
    }
}

/// Whether `disk` holds a container, finished or not. Works without a key.
pub fn is_container(disk: &dyn Backing) -> io::Result<bool> {
    Ok(disk.exists(CONTAINER)? || disk.exists(STAGED)?)
}

fn require_container(disk: &dyn Backing) -> io::Result<()> {
    if disk.exists(CONTAINER)? {
        return Ok(());
    }
    let message = if disk.exists(STAGED)? {
        "the container's creation did not finish; create the volume again"
    } else {
        "the backing directory holds no container"
    };
    Err(io::Error::new(io::ErrorKind::NotFound, message))
}

fn shared_lock(disk: &dyn Backing, path: &str) -> io::Result<Box<dyn VolumeLock>> {
    disk.try_lock_shared_existing(path).map_err(|error| {
        maki_backing::reword_held_lock(error, || maki_backing::VOLUME_ALREADY_ATTACHED.to_string())
    })
}

/// A restored copy may have only the container file. A creator or writer
/// can also have acquired LOCK since the reader first missed it.
fn read_after_lock_miss(disk: &dyn Backing) -> io::Result<Box<dyn VolumeLock>> {
    let file_lock = require_container(disk).and_then(|()| shared_lock(disk, CONTAINER));
    // Recheck LOCK after both a successful file probe and a missing file.
    // Only the latter can mean that a new creator is still staging it.
    if file_lock
        .as_ref()
        .is_err_and(|e| e.kind() != io::ErrorKind::NotFound)
        || !disk.exists(LOCK)?
    {
        return file_lock;
    }
    let lock = shared_lock(disk, LOCK)?;
    require_container(disk)?;
    Ok(lock)
}

/// A volume namespace inside one container file.
pub struct ContainerBacking {
    shared: Arc<Attached>,
}

/// What the backing, its files and its locks hold. The thread of a paced
/// container holds [`Shared`] alone, and has ended before that, and with it
/// the lock on the container, is let go here.
struct Attached {
    pacer: Option<Pacer>,
    shared: Arc<Shared>,
}

impl Drop for Attached {
    fn drop(&mut self) {
        // Nobody else commits any more.
        drop(self.pacer.take());
        if !self.shared.read_only {
            if let Err(error) = self.shared.settle() {
                tracing::warn!(%error, "the container's last reads show in the next attach");
            }
        }
    }
}

impl Deref for Attached {
    type Target = Shared;

    fn deref(&self) -> &Shared {
        &self.shared
    }
}

struct Shared {
    disk: Arc<dyn Backing>,
    store: Box<dyn Store>,
    root: Root,
    read_only: bool,
    /// The one commit under way holds it; taken before `state`.
    turn: Mutex<()>,
    state: Mutex<State>,
    /// Only the pacer's thread commits.
    paced: bool,
    /// Notified after each attempt of that thread, and when it ends.
    attempted: Condvar,
    /// The threads that have begun a barrier, once for each.
    in_barrier: Mutex<Vec<ThreadId>>,
    /// Released last, once no handle can use the container any more.
    _lock: Arc<dyn VolumeLock>,
}

struct State {
    fs: Fs,
    /// Written pages that no commit has taken yet.
    dirty: Pages,
    /// The pages of the commit under way.
    committing: Arc<Pages>,
    /// How many of `committing` count against the write buffer.
    committing_data: usize,
    /// The last filesystem revision committed successfully.
    durable: u64,
    /// Callers waiting for the first commit to include their changes.
    attempts: Vec<Arc<Attempt>>,
    /// A paced container commits nothing any more.
    ended: bool,
    /// The writer has drained and is releasing the session.
    released: bool,
}

/// Waiters for the same changes share one result. Success is recorded in
/// `durable`; an error must survive even a successful retry before wakeup.
struct Attempt {
    changes: u64,
    failure: OnceLock<io::Error>,
}

impl State {
    fn new(fs: Fs) -> Self {
        Self {
            fs,
            dirty: Pages::new(),
            committing: Arc::default(),
            committing_data: 0,
            durable: 0,
            attempts: Vec::new(),
            ended: false,
            released: false,
        }
    }

    fn watch(&mut self) -> Arc<Attempt> {
        let changes = self.fs.revision();
        if let Some(last) = self.attempts.last().filter(|last| last.changes == changes) {
            return last.clone();
        }
        let attempt = Arc::new(Attempt {
            changes,
            failure: OnceLock::new(),
        });
        self.attempts.push(attempt.clone());
        attempt
    }

    /// Use the snapshot the store actually received. Changes made while
    /// it was writing belong to a later attempt.
    fn finish_attempt(&mut self, changes: u64, failure: Option<&io::Error>) {
        if failure.is_none() {
            self.durable = changes;
        }
        self.attempts.retain(|attempt| {
            if attempt.changes > changes {
                return true;
            }
            if let Some(error) = failure {
                attempt
                    .failure
                    .set(copy_of(error))
                    .expect("one outcome per attempt");
            }
            false
        });
    }

    /// The content of a present page that is not on disk yet.
    fn waiting(&self, page: u64) -> Option<&Arc<Data>> {
        self.dirty.get(&page).or_else(|| self.committing.get(&page))
    }

    fn read_parts(&self, id: u32, offset: u64, buf: &mut [u8]) -> Vec<Part> {
        // Everything that is not on disk is copied under the lock.
        let mut parts: Vec<Part> = Vec::new();
        for (page, range, start) in pieces(offset, buf.len()) {
            let part = &mut buf[start..start + range.len()];
            let place = self.fs.place(id, page).filter(|place| place.present);
            let mut is_stored = false;
            match place.map(|place| self.waiting(place.page)) {
                Some(Some(data)) => part.copy_from_slice(&data.0[range.clone()]),
                Some(None) => is_stored = true,
                None => part.fill(0),
            }
            parts.push(Part {
                page,
                range,
                start,
                place,
                is_stored,
            });
        }
        parts
    }

    /// Change the namespace, dropping the waiting content of every page the
    /// change discards.
    fn change<T>(&mut self, change: impl FnOnce(&mut Fs, &mut dyn FnMut(u64, u64)) -> T) -> T {
        let Self { fs, dirty, .. } = self;
        change(fs, &mut |base, mask| {
            let gone: Vec<u64> = dirty
                .range(base..base + u64::from(u64::BITS))
                .map(|(page, _)| *page)
                .filter(|page| mask & (1 << (page - base)) != 0)
                .collect();
            for page in gone {
                dirty.remove(&page);
            }
        })
    }
}

fn read_only() -> io::Error {
    io::Error::new(
        io::ErrorKind::ReadOnlyFilesystem,
        "the container is open read-only",
    )
}

fn too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "file offset too large")
}

/// What the rest of a damaged page holds once a part of it was written
/// again: bytes that no checksum of the volume format accepts. They are not
/// zeros, which would read as never written. Bytes past the old end of
/// the file must stay zero in case it grows.
fn damaged(in_file: usize) -> Data {
    let mut data = Data::zeroed();
    for (byte, filler) in data.0[..in_file]
        .iter_mut()
        .zip(b"damaged container page ".iter().cycle())
    {
        *byte = *filler;
    }
    data
}

/// Damage as a file read reports it. The volume format has redundant copies
/// and repairs for content that is missing or torn, and content that does
/// not authenticate is worth no more; a failed read of the disk stays what
/// it is.
fn content_error(name: &str, error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::InvalidData {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("damaged content of {name} in the container: {error}"),
        )
    } else {
        error
    }
}

/// The pages that `len` bytes at `offset` touch, each with the range inside
/// it and where that range starts in the caller's bytes.
fn pieces(offset: u64, len: usize) -> impl Iterator<Item = (u64, Range<usize>, usize)> {
    let mut done = 0;
    std::iter::from_fn(move || {
        if done == len {
            return None;
        }
        let (page, from) = page_of(offset + done as u64);
        let to = DATA.min(from + (len - done));
        let start = done;
        done += to - from;
        Some((page, from..to, start))
    })
}

/// A part of a read, in one page of the file.
struct Part {
    page: u64,
    /// Inside the page.
    range: Range<usize>,
    /// Where it starts in the caller's bytes.
    start: usize,
    /// Where the page is, if it exists.
    place: Option<Place>,
    /// Whether it must be read from the disk.
    is_stored: bool,
}

/// The same error for one more caller.
pub(crate) fn copy_of(error: &io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::new(error.kind(), error.to_string()),
    }
}

/// Lets nobody wait for commits that will not come, however their thread
/// ends.
struct End<'a>(&'a Shared);

impl Drop for End<'_> {
    fn drop(&mut self) {
        self.0.store.end_pace();
        self.0.state.lock().ended = true;
        self.0.attempted.notify_all();
    }
}

impl Shared {
    /// Check the writer under the same lock that protects the change.
    /// A partial write must check again after reading the previous page.
    fn for_update(&self) -> io::Result<MutexGuard<'_, State>> {
        if self.read_only {
            return Err(read_only());
        }
        let state = self.state.lock();
        if state.released {
            Err(io::Error::other("the container was released"))
        } else if state.ended {
            Err(io::Error::other("the container is written no more"))
        } else {
            Ok(state)
        }
    }

    fn writable(&self) -> io::Result<()> {
        self.for_update().map(drop)
    }

    /// Commit at every beat until there is none.
    fn keep_pace(&self, pace: &Pace) {
        let _end = End(self);
        let (batches, beat) = (pace.batches, &*pace.beat);
        let mut failed = false;
        loop {
            // The disk takes as long as it takes, whether or not there will
            // be something to write. If this fails, the commit reads again.
            if let Err(error) = self.store.read_ahead(batches) {
                tracing::debug!(%error, "the container's next batches were not read");
            }
            if !beat.prepare() {
                break;
            }
            let durable = self.state.lock().durable;
            match self.commit(&Steps::Paced { batches, beat }) {
                Err(error) if !failed => {
                    failed = true;
                    tracing::error!(%error, "a paced container commit failed");
                }
                Ok(true) if failed => {
                    failed = false;
                    tracing::info!("the container is written again");
                }
                _ => {}
            }
            let wrote_something = self.state.lock().durable != durable;
            self.attempted.notify_all();
            if wrote_something {
                (pace.wrote)();
            }
        }
    }

    /// Wait for the commits of [`Self::keep_pace`] until `done`, or until
    /// one fails that had every change made before the call.
    fn wait(&self, done: impl Fn(&State, u64) -> bool) -> io::Result<()> {
        let mut state = self.for_update()?;
        let changes = state.fs.revision();
        let mut pending = None;
        loop {
            if done(&state, changes) {
                return Ok(());
            }
            if state.ended {
                return Err(io::Error::other("the container is written no more"));
            }
            let attempt = pending.get_or_insert_with(|| state.watch());
            self.attempted.wait(&mut state);
            if let Some(error) = attempt.failure.get() {
                return Err(copy_of(error));
            }
            // A writer waiting for room may find the buffer full again.
            // In that case it waits for the next commit.
            if state.durable >= attempt.changes {
                pending = None;
            }
        }
    }

    /// What a file or directory sync does. Every commit holds all changes
    /// made before it, so the order that the steps of a barrier need is
    /// there without one.
    fn sync(&self) -> io::Result<()> {
        if self.in_barrier.lock().contains(&thread::current().id()) {
            return self.writable();
        }
        self.make_durable()
    }

    /// Commit every change made before the call, if any is not durable.
    fn make_durable(&self) -> io::Result<()> {
        if self.paced {
            return self.wait(|state, changes| state.durable >= changes);
        }
        let wanted = self.for_update()?.fs.revision();
        let _turn = self.turn.lock();
        // Another caller's commit may have carried them while this one
        // waited for its turn.
        if self.state.lock().durable >= wanted {
            return Ok(());
        }
        self.commit(&Steps::One).map(|_| ())
    }

    /// Wait until another page fits into the write buffer.
    fn make_room(&self) -> io::Result<()> {
        if self.paced {
            return self.wait(|state, _| self.has_room(state));
        }
        let _turn = self.turn.lock();
        if self.has_room(&self.state.lock()) {
            return Ok(());
        }
        self.commit(&Steps::One).map(|_| ())
    }

    fn has_room(&self, state: &State) -> bool {
        state.dirty.len() + state.committing_data < self.root.shape.write_buffer_pages as usize
    }

    /// Commit everything written so far. The caller holds `turn`, or is the
    /// one thread that commits. `false`: told to stop, it did not.
    fn commit(&self, steps: &Steps<'_>) -> io::Result<bool> {
        loop {
            match self.try_commit(steps) {
                Ok(()) => return Ok(true),
                Err(Failed::Stopped) => return Ok(false),
                Err(Failed::Io(error)) => return Err(error),
                Err(Failed::Needs(tables)) => self.write_again(tables),
            }
        }
    }

    /// The last use of the disk. The caller holds `turn`, and no other thread
    /// commits.
    fn settle(&self) -> io::Result<()> {
        loop {
            match self.store.settle() {
                Ok(()) => return Ok(()),
                Err(Failed::Io(error)) => return Err(error),
                Err(Failed::Stopped) => unreachable!("nothing stops it"),
                // Without them, no attach would find the files.
                Err(Failed::Needs(tables)) => {
                    self.write_again(tables);
                    self.commit(&Steps::One)?;
                }
            }
        }
    }

    /// The disk lost these tables: now they count as changed, so the next
    /// attempt at a commit has them.
    fn write_again(&self, tables: Vec<u64>) {
        tracing::warn!(?tables, "damaged container tables are written again");
        self.state.lock().fs.still_changed(tables);
    }

    fn try_commit(&self, steps: &Steps<'_>) -> Result<(), Failed> {
        let (pages, tables, changes) = {
            let mut state = self.state.lock();
            let tables = state.fs.take_changed();
            let mut pages = std::mem::take(&mut state.dirty);
            state.committing_data = pages.len();
            for table in &tables {
                pages.insert(*table, Arc::new(state.fs.encode(*table)));
            }
            state.committing = Arc::new(pages);
            (state.committing.clone(), tables, state.fs.revision())
        };
        let result = if pages.is_empty() && matches!(steps, Steps::One) {
            Ok(())
        } else {
            self.store.commit(&pages, steps)
        };
        let mut state = self.state.lock();
        state.committing = Arc::default();
        state.committing_data = 0;
        match &result {
            Ok(()) => state.finish_attempt(changes, None),
            Err(error) => {
                if let Failed::Io(error) = error {
                    state.finish_attempt(changes, Some(error));
                }
                // Whether or not the commit will be found after a crash, the
                // next one carries its pages again, unless they were
                // replaced meanwhile. One that was discarded is written
                // for nothing.
                for (page, data) in pages.iter().filter(|(page, _)| !tables.contains(page)) {
                    state.dirty.entry(*page).or_insert_with(|| data.clone());
                }
                state.fs.still_changed(tables);
            }
        }
        result
    }

    /// Lock the state with the present content of page `page` of file `id`:
    /// `None` when it reads as zeros, [`damaged`] when it does not
    /// authenticate, so that writing a slot again repairs it as it would in
    /// a plain file. The content is current for as long as the guard is
    /// held, and the write buffer has room for the page.
    ///
    /// A page that is changed for the first time since the last commit counts
    /// as one that is read, whether any of its content is needed and wherever
    /// that is: where reads are hidden, this must not show.
    fn page_for_update(
        &self,
        id: u32,
        page: u64,
        whole: bool,
    ) -> io::Result<(MutexGuard<'_, State>, Option<Data>)> {
        let mut read: Option<(Place, io::Result<Data>)> = None;
        let mut counted = false;
        loop {
            let mut state = self.for_update()?;
            let place = state.fs.place(id, page).filter(|place| place.present);
            let joined = place.is_some_and(|place| state.dirty.contains_key(&place.page));
            if !joined && !self.has_room(&state) {
                drop(state);
                self.make_room()?;
                continue;
            }
            let needed = place.filter(|_| !whole);
            let waiting = needed.and_then(|place| state.waiting(place.page));
            let waiting = waiting.map(|data| Data::clone(data));
            let stored = needed.filter(|_| waiting.is_none());
            match (stored, read.take()) {
                (None, _) if joined || counted || state.fs.is_counted(id, page) => {
                    if place.is_none() {
                        state.fs.count(id, page);
                    }
                    return Ok((state, waiting));
                }
                (Some(place), Some((seen, result))) if seen == place => {
                    return Ok((state, Some(result?)));
                }
                _ => {}
            }
            let len = state.fs.len(id);
            drop(state);
            counted = true;
            let Some(place) = stored else {
                // Its commit may be over then, with nothing else to read.
                read = needed.zip(waiting.map(Ok));
                self.cover(1);
                continue;
            };
            let mut data = Data::zeroed();
            let take = &mut |_, bytes: &[u8; DATA]| data.0.copy_from_slice(bytes);
            let content = match self.store.read_for_file(&[Some(place.page)], take) {
                Err(ReadFailure::Step(error)) => return Err(error),
                Err(ReadFailure::Page(error)) if error.kind() == io::ErrorKind::InvalidData => {
                    tracing::error!(%error, "a part of a damaged container page is replaced");
                    let in_file = (len - page * DATA as u64).min(DATA as u64);
                    Ok(damaged(in_file as usize))
                }
                Err(ReadFailure::Page(error)) => Err(error),
                Ok(()) => Ok(data),
            };
            read = Some((place, content));
        }
    }

    /// Use the disk as for a read of `pages` pages, for content that is in
    /// memory or does not exist.
    fn cover(&self, pages: usize) {
        if let Err(error) = self.store.read(&vec![None; pages], &mut |_, _| {}) {
            tracing::debug!(%error, "a read from memory is not covered");
        }
    }

    fn write(&self, id: u32, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.writable()?;
        if bytes.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(too_large)?;
        // Reject a range beyond the chunk map before changing its first page.
        last_chunk(end)?;
        for (page, range, start) in pieces(offset, bytes.len()) {
            let piece = &bytes[start..start + range.len()];
            let whole = range.len() == DATA;
            let (mut state, content) = self.page_for_update(id, page, whole)?;
            state.fs.reserve(id, page)?;
            let place = state.fs.place(id, page).expect("a reserved page");
            let mut data = content.unwrap_or(Data::zeroed());
            data.0[range.clone()].copy_from_slice(piece);
            state.dirty.insert(place.page, Arc::new(data));
            let end = page * DATA as u64 + range.end as u64;
            state.fs.written(id, page, end);
        }
        Ok(())
    }

    /// Make the bytes of `[from, to)` zeros and forget every whole page in
    /// it. With `truncate` the file ends at `from` afterwards.
    fn clear(&self, id: u32, from: u64, to: u64, truncate: bool) -> io::Result<()> {
        // The last page first: whatever becomes of the call, a page is
        // cleared from its end or as a whole.
        let (last, tail) = page_of(to);
        let (first, head) = page_of(from);
        if tail != 0 && !truncate {
            let start = if first == last { head } else { 0 };
            self.clear_in_page(id, last, start..tail, |_| {})?;
            if first == last {
                return Ok(());
            }
        }
        let whole = if head == 0 { first } else { first + 1 };
        let end = if truncate { u64::MAX } else { last };
        let finish = |state: &mut State| {
            state.change(|fs, freed| {
                fs.discard(id, whole, end, freed);
                if truncate {
                    fs.set_len(id, from);
                }
            });
        };
        if head == 0 {
            let mut state = self.for_update()?;
            finish(&mut state);
            return Ok(());
        }
        self.clear_in_page(id, first, head..DATA, finish)
    }

    /// Zero `range` of one page if it holds data, and `finish` under the
    /// same lock.
    fn clear_in_page(
        &self,
        id: u32,
        page: u64,
        range: Range<usize>,
        finish: impl FnOnce(&mut State),
    ) -> io::Result<()> {
        let (mut state, content) = self.page_for_update(id, page, false)?;
        if let Some(mut data) = content {
            data.0[range].fill(0);
            let place = state.fs.place(id, page).expect("a present page");
            state.dirty.insert(place.page, Arc::new(data));
            state.fs.written(id, page, 0);
        }
        finish(&mut state);
        Ok(())
    }

    fn set_len(&self, id: u32, len: u64) -> io::Result<()> {
        let mut state = self.for_update()?;
        let held = state.fs.len(id);
        if len < held {
            drop(state);
            return self.clear(id, len, held, true);
        }
        if len > held {
            state.fs.set_len(id, len);
        }
        Ok(())
    }

    fn punch(&self, id: u32, offset: u64, len: u64) -> io::Result<()> {
        self.writable()?;
        let end = offset.checked_add(len).ok_or_else(too_large)?;
        let held = self.state.lock().fs.len(id);
        if len == 0 || offset >= held {
            return Ok(());
        }
        // Keep every whole page in the punch, so a short final chunk
        // can be freed. Skip a trailing partial page past the file.
        let end = if end > held {
            held.max(end - end % DATA as u64)
        } else {
            end
        };
        self.clear(id, offset, end, false)
    }

    fn allocate(&self, id: u32, offset: u64, len: u64) -> io::Result<()> {
        let mut state = self.for_update()?;
        let end = offset.checked_add(len).ok_or_else(too_large)?;
        if len == 0 {
            return Ok(());
        }
        state.fs.reserve_range(id, offset, end)
    }

    fn read(&self, id: u32, mut offset: u64, buf: &mut [u8]) -> io::Result<()> {
        offset.checked_add(buf.len() as u64).ok_or_else(too_large)?;
        if buf.is_empty() {
            return Ok(());
        }
        let in_turn = self.store.reads_in_turn();
        // Only unpaced reads retry the entire request. A paced read can
        // wait many beats for later batches, and cannot hold off writers
        // that keep changing a batch it has already received.
        let limit = if in_turn { READ_BATCH_BYTES } else { buf.len() };
        for range in buf.chunks_mut(limit) {
            self.read_range(id, offset, range, in_turn)?;
            offset += range.len() as u64;
        }
        Ok(())
    }

    fn read_range(&self, id: u32, offset: u64, buf: &mut [u8], in_turn: bool) -> io::Result<()> {
        let end = offset + buf.len() as u64;
        let mut state = self.state.lock();
        let mut attempt = 0;
        loop {
            if end > state.fs.len(id) {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "read past the end of a container file",
                ));
            }
            // After repeated changes, keep writers out for one whole read.
            // A reader waiting on the pacer must always release the lock.
            let locked = attempt >= READ_ATTEMPTS && !in_turn;
            attempt += 1;
            let watch = (!locked && buf.len() > READ_BATCH_BYTES).then(|| {
                state
                    .fs
                    .begin_read(id, page_of(offset).0..page_of(end - 1).0 + 1)
            });
            let mut unchanged = true;
            let mut at = offset;
            let result = buf.chunks_mut(READ_BATCH_BYTES).try_for_each(|batch| {
                let parts = state.read_parts(id, at, batch);
                at += batch.len() as u64;
                let mut read = || self.read_stored(&parts, batch);
                if locked {
                    return read();
                }
                let result = MutexGuard::unlocked(&mut state, read);
                if watch.is_none() {
                    // A single batch still has every place, including those
                    // of pages read from memory and those that were holes.
                    unchanged = parts.iter().all(|part| {
                        let place = state.fs.place(id, part.page);
                        place.filter(|place| place.present) == part.place
                    });
                }
                result
            });
            if let Some(ticket) = watch {
                unchanged = state.fs.finish_read(ticket);
            }
            match result {
                Err(ReadFailure::Step(error)) => return Err(error),
                _ if !unchanged => continue,
                Err(ReadFailure::Page(error)) => {
                    return Err(content_error(state.fs.name(id), error))
                }
                Ok(()) => return Ok(()),
            }
        }
    }

    /// Fill in what `parts` have stored. All of them at once, those from
    /// memory included: how they are divided among calls would show.
    fn read_stored(&self, parts: &[Part], buf: &mut [u8]) -> Result<(), ReadFailure> {
        if !parts.iter().any(|part| part.is_stored) {
            self.cover(parts.len());
            return Ok(());
        }
        let page = |part: &Part| Some(part.place.filter(|_| part.is_stored)?.page);
        let wanted: Vec<Option<u64>> = parts.iter().map(page).collect();
        self.store.read_for_file(&wanted, &mut |at, bytes| {
            let Part { range, start, .. } = &parts[at];
            buf[*start..*start + range.len()].copy_from_slice(&bytes[range.clone()]);
        })
    }
}

/// The division the container on `disk` was created with. Reads its root and
/// takes no lock: the division never changes.
pub fn stored_shape(disk: &dyn Backing, keys: &dyn ContainerKeys) -> io::Result<Shape> {
    Ok(OpenRoot::read(disk, keys)?.roots.current.shape)
}

/// Keep the file and its roots together across configuration checks and
/// recovery. Opening the path a second time could select a different file.
struct OpenRoot {
    file: Arc<dyn BackingFile>,
    root_cipher: Arc<dyn PageCipher>,
    roots: root::Roots,
}

impl OpenRoot {
    fn read(disk: &dyn Backing, keys: &dyn ContainerKeys) -> io::Result<Self> {
        let file = disk.open(CONTAINER, false)?;
        let root_cipher = keys.root()?;
        let roots = root::load(&*file, &*root_cipher)?;
        Ok(Self {
            file,
            root_cipher,
            roots,
        })
    }
}

fn attach(
    disk: &Arc<dyn Backing>,
    keys: &dyn ContainerKeys,
    opened: OpenRoot,
    writable: bool,
    lock: Arc<dyn VolumeLock>,
    cover: &Cover,
    progress: &AttachProgress<'_>,
) -> io::Result<ContainerBacking> {
    let OpenRoot {
        file,
        root_cipher,
        roots,
    } = opened;
    let root = roots.current;
    let asks = cover.resident || cover.pace.is_some();
    if asks && root.shape.layout == Layout::Fixed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the fixed layout shows what is written whatever the pace",
        ));
    }
    if cover.resident && matches!(root.shape.layout, Layout::Oblivious { .. }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the oblivious layout hides reads without holding all in memory",
        ));
    }
    let pace = cover.pace.clone().filter(|_| writable);
    if let Some(Pace { batches, .. }) = &pace {
        assert!((1..=MOST_BATCHES).contains(batches), "{batches} batches");
    }
    let cipher = keys.pages(&root.id)?;
    if writable {
        // Only a copy of the file can have holes; every later write must
        // find its space.
        file.allocate_range(0, root.shape.total_bytes())?;
    }
    let store: Box<dyn Store> = match root.shape.layout {
        Layout::Fixed => Box::new(Fixed::open(file, root_cipher, cipher, roots, writable)?),
        Layout::Oblivious { .. } => Box::new(Oblivious::open(
            file,
            root_cipher,
            cipher,
            roots,
            writable,
            progress,
        )?),
        Layout::WriteOblivious { .. } => {
            let resident = cover.resident;
            Box::new(Rolling::open(
                file,
                root_cipher,
                cipher,
                roots,
                writable,
                resident,
                progress,
            )?)
        }
    };
    let fs = Fs::decode(root.shape, |page| {
        let mut data = Data::zeroed();
        store.read(&[Some(page)], &mut |_, bytes| data.0.copy_from_slice(bytes))?;
        progress();
        Ok(data)
    })?;
    ContainerBacking::new(
        disk.clone(),
        store,
        root,
        !writable,
        State::new(fs),
        lock,
        pace,
    )
}

/// Fill the new file with random bytes, which no observer tells from
/// sealed pages.
fn fill(file: &dyn BackingFile, bytes: u64) -> io::Result<()> {
    file.allocate_range(0, bytes)?;
    let mut random = StdRng::try_from_rng(&mut OsRng)
        .map_err(|error| io::Error::other(format!("no random numbers: {error}")))?;
    let mut buffer = vec![0; BATCH_PAGES * PAGE];
    let mut at = 0;
    while at < bytes {
        let len = (bytes - at).min(buffer.len() as u64) as usize;
        random.fill_bytes(&mut buffer[..len]);
        file.write_at(at, &buffer[..len])?;
        at += len as u64;
    }
    file.sync_all()
}

impl ContainerBacking {
    fn new(
        disk: Arc<dyn Backing>,
        store: Box<dyn Store>,
        root: Root,
        read_only: bool,
        state: State,
        lock: Arc<dyn VolumeLock>,
        pace: Option<Pace>,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            disk,
            store,
            root,
            read_only,
            turn: Mutex::new(()),
            state: Mutex::new(state),
            paced: pace.is_some(),
            attempted: Condvar::new(),
            in_barrier: Mutex::default(),
            _lock: lock,
        });
        let pacer = pace.map(|pace| {
            shared.store.begin_pace();
            let (shared, beat) = (shared.clone(), pace.beat.clone());
            Pacer::start(beat, move || shared.keep_pace(&pace))
        });
        Ok(Self {
            shared: Arc::new(Attached {
                pacer: pacer.transpose()?,
                shared,
            }),
        })
    }

    /// Create a container of `shape` in the empty directory `disk` and put
    /// `content` into it. Its identity must be nonzero.
    /// The container appears under its name only once it
    /// is complete, content included; until then every attempt starts over.
    ///
    /// Every byte of the container is written, so this takes as long as
    /// writing [`Shape::total_bytes`].
    pub fn create<T, E>(
        disk: &Arc<dyn Backing>,
        keys: &dyn ContainerKeys,
        shape: Shape,
        id: [u8; 16],
        content: impl FnOnce(Arc<dyn Backing>) -> Result<T, E>,
    ) -> Result<T, CreateError<E>> {
        shape.check_for_creation()?;
        if id == [0; 16] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a container identity must be nonzero",
            )
            .into());
        }
        let refuse_others = || {
            for name in disk.list("")? {
                if ![LOCK, STAGED, "lost+found"].contains(&name.as_str()) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("a new container needs an empty directory; it holds {name}"),
                    ));
                }
            }
            Ok(())
        };
        // Look first, so that a refused directory is left as it was.
        refuse_others()?;
        let root_cipher = keys.root()?;
        let cipher = keys.pages(&id)?;
        // Held until this call is over: whoever holds it owns the staged
        // file, the one that a failed attempt removes below included.
        let lock: Arc<dyn VolumeLock> = Arc::from(try_lock_volume(&**disk, LOCK)?);
        refuse_others()?;
        if disk.exists(STAGED)? {
            disk.remove(STAGED)?;
        }
        let result = Self::stage(disk, root_cipher, cipher, shape, id, &lock, content);
        if result.is_err() {
            // It may be large, and the next attempt starts over anyway.
            if let Err(error) = disk.remove(STAGED) {
                if error.kind() != io::ErrorKind::NotFound {
                    tracing::warn!(%error, "an unfinished container was left behind");
                }
            }
        }
        result
    }

    fn stage<T, E>(
        disk: &Arc<dyn Backing>,
        root_cipher: Arc<dyn maki_backing::PageCipher>,
        cipher: Arc<dyn maki_backing::PageCipher>,
        shape: Shape,
        id: [u8; 16],
        lock: &Arc<dyn VolumeLock>,
        content: impl FnOnce(Arc<dyn Backing>) -> Result<T, E>,
    ) -> Result<T, CreateError<E>> {
        let file = disk.open(STAGED, true)?;
        fill(&*file, shape.total_bytes())?;
        let root = Root {
            id,
            shape,
            commit: 0,
            group: [0; 16],
            group_size: 0,
            written: 0,
        };
        let store: Box<dyn Store> = match shape.layout {
            Layout::Fixed => Box::new(Fixed::create(file, root_cipher, cipher, root)?),
            Layout::WriteOblivious { .. } => {
                Box::new(Rolling::create(file, root_cipher, cipher, root)?)
            }
            Layout::Oblivious { .. } => {
                Box::new(Oblivious::create(file, root_cipher, cipher, root)?)
            }
        };
        let container = Arc::new(Self::new(
            disk.clone(),
            store,
            root,
            false,
            State::new(Fs::new(shape)),
            lock.clone(),
            None,
        )?);
        container.shared.sync()?;
        let value = content(container.clone()).map_err(CreateError::Content)?;
        container.shared.sync()?;
        disk.rename(STAGED, CONTAINER)?;
        disk.sync_dir("")?;
        Ok(value)
    }

    /// Attach the container in `disk`.
    pub fn open(disk: &Arc<dyn Backing>, keys: &dyn ContainerKeys) -> io::Result<Self> {
        Self::open_with(disk, keys, &Cover::default(), &|| {})
    }

    /// [`Self::open`] with `cover`. It reads tables that grow with the
    /// capacity, or all of a resident container, calling `progress` as it
    /// gets on.
    ///
    /// # Panics
    ///
    /// If the pace is not one to [`MOST_BATCHES`] batches.
    pub fn open_with(
        disk: &Arc<dyn Backing>,
        keys: &dyn ContainerKeys,
        cover: &Cover,
        progress: &AttachProgress<'_>,
    ) -> io::Result<Self> {
        Self::open_checked(disk, keys, cover, progress, |_| Ok(()))
    }

    /// Like [`Self::open_with`], checking the stored shape while holding the
    /// writer lock, before reserving space, recovering pages or starting a pace.
    ///
    /// # Panics
    ///
    /// If the pace is not one to [`MOST_BATCHES`] batches.
    pub fn open_checked<E: From<io::Error>>(
        disk: &Arc<dyn Backing>,
        keys: &dyn ContainerKeys,
        cover: &Cover,
        progress: &AttachProgress<'_>,
        check: impl FnOnce(&Shape) -> Result<(), E>,
    ) -> Result<Self, E> {
        Self::open_checked_or_read_only(disk, keys, cover, progress, |shape| {
            check(shape).map(|()| true)
        })
    }

    /// Like [`Self::open_checked`]. If `writable` returns `Ok(false)`,
    /// inspect the same file under the same lock without allocating space,
    /// writing recovery data or starting the pace. An error refuses the open
    /// before reading any tables.
    ///
    /// # Panics
    ///
    /// If the pace is not one to [`MOST_BATCHES`] batches on a writable open.
    pub fn open_checked_or_read_only<E: From<io::Error>>(
        disk: &Arc<dyn Backing>,
        keys: &dyn ContainerKeys,
        cover: &Cover,
        progress: &AttachProgress<'_>,
        writable: impl FnOnce(&Shape) -> Result<bool, E>,
    ) -> Result<Self, E> {
        require_container(&**disk)?;
        let lock = try_lock_volume(&**disk, LOCK)?;
        // A restore may initially have only the container file. Exclude
        // readers that locked it before LOCK existed. Once LOCK is held,
        // no new reader can pass its recheck below, so release this probe
        // before opening the file for I/O (locks are mandatory on Windows).
        drop(try_lock_volume(&**disk, CONTAINER)?);
        let opened = OpenRoot::read(&**disk, keys)?;
        let lock = Arc::from(lock);
        if !writable(&opened.roots.current.shape)? {
            return attach(disk, keys, opened, false, lock, &Cover::default(), progress)
                .map_err(E::from);
        }
        // Its name may have reached the page cache only.
        disk.sync_dir("")?;
        attach(disk, keys, opened, true, lock, cover, progress).map_err(E::from)
    }

    /// Open the container for reading only: nothing on disk changes, and
    /// what a crash left to finish is finished in memory. An attached
    /// container is refused.
    pub fn open_read_only(disk: &Arc<dyn Backing>, keys: &dyn ContainerKeys) -> io::Result<Self> {
        let lock = match shared_lock(&**disk, LOCK) {
            Ok(lock) => {
                require_container(&**disk)?;
                lock
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => read_after_lock_miss(&**disk)?,
            Err(error) => return Err(error),
        };
        let (lock, cover) = (Arc::from(lock), Cover::default());
        let opened = OpenRoot::read(&**disk, keys)?;
        attach(disk, keys, opened, false, lock, &cover, &|| {})
    }

    /// Report each batch of requested pages read at a steady pace during
    /// recovery. Only the oblivious layout paces reads. The caller holds
    /// `progress` for the duration of recovery and drops it to stop reporting.
    pub fn report_paced_reads(&self, progress: &Arc<AttachProgress<'static>>) {
        self.shared.store.report_paced_reads(progress);
    }

    /// The sizes this container was created with.
    pub fn shape(&self) -> &Shape {
        &self.shared.root.shape
    }

    /// The identity given at creation.
    pub fn id(&self) -> [u8; 16] {
        self.shared.root.id
    }
}

struct ContainerFile {
    shared: Arc<Attached>,
    id: u32,
}

impl Drop for ContainerFile {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        state.change(|fs, freed| fs.let_go(self.id, freed));
    }
}

struct ContainerLock(ContainerFile);

impl VolumeLock for ContainerLock {}

impl Drop for ContainerLock {
    fn drop(&mut self) {
        self.0.shared.state.lock().fs.unlock(self.0.id);
    }
}

impl BackingFile for ContainerFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.shared.read(self.id, offset, buf)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.shared.write(self.id, offset, data)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.shared.set_len(self.id, len)
    }

    fn allocate_range(&self, offset: u64, len: u64) -> io::Result<()> {
        self.shared.allocate(self.id, offset, len)
    }

    /// The range reads as zeros. Nothing on disk is released: the space
    /// stays the container's, and an observer learns nothing of the call.
    fn punch_hole(&self, offset: u64, len: u64) -> io::Result<()> {
        self.shared.punch(self.id, offset, len)
    }

    fn len(&self) -> io::Result<u64> {
        Ok(self.shared.state.lock().fs.len(self.id))
    }

    fn sync_data(&self) -> io::Result<()> {
        self.shared.sync()
    }
}

/// A barrier that one thread has begun, and that commits at its end.
struct OneCommit<'a> {
    shared: &'a Shared,
    thread: ThreadId,
}

impl Barrier for OneCommit<'_> {
    fn finish(self: Box<Self>) -> io::Result<()> {
        self.shared.make_durable()
    }
}

impl Drop for OneCommit<'_> {
    fn drop(&mut self) {
        let mut threads = self.shared.in_barrier.lock();
        let ours = threads.iter().position(|thread| *thread == self.thread);
        threads.swap_remove(ours.expect("the barrier was begun"));
    }
}

impl ContainerBacking {
    fn hold(&self, state: &mut State, id: u32) -> ContainerFile {
        state.fs.hold(id);
        ContainerFile {
            shared: self.shared.clone(),
            id,
        }
    }

    fn open_file(&self, path: &str, create: bool) -> io::Result<ContainerFile> {
        let mut state = if create {
            self.shared.for_update()?
        } else {
            self.shared.state.lock()
        };
        let id = state.fs.open(path, create)?;
        Ok(self.hold(&mut state, id))
    }

    fn lock_file(&self, path: &str, create: bool, shared: bool) -> io::Result<Box<dyn VolumeLock>> {
        let file = self.open_file(path, create)?;
        if !self.shared.state.lock().fs.lock(file.id, shared) {
            return Err(lock_held(path));
        }
        Ok(Box::new(ContainerLock(file)))
    }
}

impl Backing for ContainerBacking {
    fn begin_barrier(&self) -> Box<dyn Barrier + '_> {
        let thread = thread::current().id();
        self.shared.in_barrier.lock().push(thread);
        Box::new(OneCommit {
            shared: &self.shared,
            thread,
        })
    }

    fn check_freshness(&self) -> io::Result<()> {
        self.shared.disk.check_freshness()
    }

    fn has_freshness_authority(&self) -> bool {
        self.shared.disk.has_freshness_authority()
    }

    /// Drain and close the writer before settling the store. Even without a
    /// pacer, an oblivious store can no longer commit once settled.
    fn release_writer(&self) -> io::Result<()> {
        if !self.shared.read_only {
            loop {
                let mut state = self.shared.state.lock();
                if state.released {
                    break;
                }
                // An already drained writer can be released even if its
                // beat ended first. Check again after each commit in case
                // the last handle of an unlinked file was dropped meanwhile.
                if state.durable == state.fs.revision() {
                    state.released = true;
                    break;
                }
                drop(state);
                self.shared.make_durable()?;
            }
            if let Some(pacer) = &self.shared.pacer {
                pacer.stop();
            }
            let _turn = self.shared.turn.lock();
            self.shared.settle()?;
        }
        self.shared.disk.release_writer()
    }

    fn session_stopped(&self) -> Option<String> {
        self.shared.disk.session_stopped()
    }

    fn ask_witness_again(&self) -> WitnessAnswer {
        self.shared.disk.ask_witness_again()
    }

    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        Ok(Arc::new(self.open_file(path, create)?))
    }

    fn exists(&self, path: &str) -> io::Result<bool> {
        self.shared.state.lock().fs.exists(path)
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        self.shared
            .for_update()?
            .change(|fs, freed| fs.remove(path, freed))
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.shared
            .for_update()?
            .change(|fs, freed| fs.rename(from, to, freed))
    }

    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.shared.for_update()?.fs.create_dir_all(path)
    }

    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.shared.state.lock().fs.list(dir)
    }

    fn sync_dir(&self, dir: &str) -> io::Result<()> {
        maki_backing::path::validate(dir, true)?;
        self.shared.state.lock().fs.require_dir(dir)?;
        self.shared.sync()
    }

    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.lock_file(path, true, false)
    }

    fn is_read_only(&self) -> bool {
        self.shared.read_only
    }

    fn try_lock_shared_existing(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.lock_file(path, false, true)
    }

    /// Space in free chunks. The disk's own free space does not matter: a
    /// container never grows.
    fn free_bytes(&self) -> io::Result<Option<u64>> {
        Ok(Some(self.shared.state.lock().fs.free_bytes()))
    }
}

#[cfg(test)]
mod tests;
