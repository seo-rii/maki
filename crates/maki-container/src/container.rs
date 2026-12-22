//! The container as a [`Backing`]: creation, attach, and file I/O over the
//! namespace of [`Fs`] and the pages of a [`Store`].

use std::io;
use std::ops::Range;
use std::sync::Arc;

use maki_backing::{
    lock_held, try_lock_volume, Backing, BackingFile, ContainerKeys, VolumeLock, WitnessAnswer,
};
use parking_lot::{Mutex, MutexGuard};
use rand::rngs::{OsRng, StdRng};
use rand::{RngCore, SeedableRng};

use crate::fs::{page_of, Fs, Place};
use crate::page::{Data, DATA, PAGE};
use crate::plan::{Layout, Shape, BATCH_PAGES};
use crate::root::{self, Root};
use crate::store::fixed::Fixed;
use crate::store::rolling::Rolling;
use crate::store::{AttachProgress, Failed, Pages, Store};

/// The container file.
pub const CONTAINER: &str = "container";
/// A container whose creation has not finished. Never read.
pub const STAGED: &str = "container.next";
/// Held exclusively while a container is attached.
pub const LOCK: &str = "container.lock";

/// How often a read that meets concurrent writes starts over before it
/// keeps writers out.
const READ_ATTEMPTS: usize = 3;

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

/// A volume namespace inside one container file.
pub struct ContainerBacking {
    shared: Arc<Shared>,
}

struct Shared {
    disk: Arc<dyn Backing>,
    store: Box<dyn Store>,
    root: Root,
    read_only: bool,
    /// Held by the one commit under way; taken before `state`.
    turn: Mutex<()>,
    state: Mutex<State>,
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
    /// Changes made, and how many of them are durable.
    changes: u64,
    durable: u64,
}

impl State {
    fn new(fs: Fs) -> Self {
        Self {
            fs,
            dirty: Pages::new(),
            committing: Arc::default(),
            committing_data: 0,
            changes: 0,
            durable: 0,
        }
    }

    /// The content of a present page that is not on disk yet.
    fn waiting(&self, page: u64) -> Option<&Arc<Data>> {
        self.dirty.get(&page).or_else(|| self.committing.get(&page))
    }

    /// Change the namespace, dropping the waiting content of every page the
    /// change discards.
    fn change<T>(&mut self, change: impl FnOnce(&mut Fs, &mut dyn FnMut(u64, u64)) -> T) -> T {
        let Self { fs, dirty, .. } = self;
        self.changes += 1;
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
/// zeros, which would read as never written.
fn damaged() -> Data {
    let mut data = Data::zeroed();
    for (byte, filler) in data
        .0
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

impl Shared {
    fn writable(&self) -> io::Result<()> {
        if self.read_only {
            Err(read_only())
        } else {
            Ok(())
        }
    }

    /// Commit every change made before the call, if any is not durable.
    fn sync(&self) -> io::Result<()> {
        self.writable()?;
        let wanted = self.state.lock().changes;
        let _turn = self.turn.lock();
        // Another caller's commit may have carried them while this one
        // waited for its turn.
        if self.state.lock().durable >= wanted {
            return Ok(());
        }
        self.commit()
    }

    /// Wait until another page fits into the write buffer.
    fn make_room(&self) -> io::Result<()> {
        let _turn = self.turn.lock();
        if self.has_room(&self.state.lock()) {
            return Ok(());
        }
        self.commit()
    }

    fn has_room(&self, state: &State) -> bool {
        state.dirty.len() + state.committing_data < self.root.shape.write_buffer_pages as usize
    }

    /// Commit everything written so far. The caller holds `turn`.
    fn commit(&self) -> io::Result<()> {
        loop {
            match self.try_commit() {
                Ok(()) => return Ok(()),
                Err(Failed::Io(error)) => return Err(error),
                // Now they count as changed, so the next attempt has them.
                Err(Failed::Needs(tables)) => {
                    tracing::warn!(?tables, "damaged container tables are written again");
                    self.state.lock().fs.still_changed(tables);
                }
            }
        }
    }

    fn try_commit(&self) -> Result<(), Failed> {
        let (pages, tables, changes) = {
            let mut state = self.state.lock();
            let tables = state.fs.take_changed();
            let mut pages = std::mem::take(&mut state.dirty);
            state.committing_data = pages.len();
            for table in &tables {
                pages.insert(*table, Arc::new(state.fs.encode(*table)));
            }
            state.committing = Arc::new(pages);
            (state.committing.clone(), tables, state.changes)
        };
        let result = if pages.is_empty() {
            Ok(())
        } else {
            self.store.commit(&pages)
        };
        let mut state = self.state.lock();
        state.committing = Arc::default();
        state.committing_data = 0;
        match result {
            Ok(()) => state.durable = changes,
            Err(_) => {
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
    fn page_for_update(
        &self,
        id: u32,
        page: u64,
        whole: bool,
    ) -> io::Result<(MutexGuard<'_, State>, Option<Data>)> {
        let mut read: Option<(Place, io::Result<Data>)> = None;
        loop {
            let state = self.state.lock();
            let place = state.fs.place(id, page).filter(|place| place.present);
            let waits = place.is_some_and(|place| state.dirty.contains_key(&place.page));
            if !waits && !self.has_room(&state) {
                drop(state);
                self.make_room()?;
                continue;
            }
            let Some(place) = place.filter(|_| !whole) else {
                return Ok((state, None));
            };
            if let Some(data) = state.waiting(place.page) {
                let data = Data::clone(data);
                return Ok((state, Some(data)));
            }
            match read.take() {
                Some((seen, result)) if seen == place => return Ok((state, Some(result?))),
                _ => {}
            }
            drop(state);
            let mut data = Data::zeroed();
            let result = self
                .store
                .read(place.page, 1, &mut |_, bytes| data.0.copy_from_slice(bytes));
            let content = match result {
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    tracing::error!(%error, "a part of a damaged container page is replaced");
                    Ok(damaged())
                }
                result => result.map(|()| data),
            };
            read = Some((place, content));
        }
    }

    fn write(&self, id: u32, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.writable()?;
        offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(too_large)?;
        for (page, range, start) in pieces(offset, bytes.len()) {
            let piece = &bytes[start..start + range.len()];
            let whole = range.len() == DATA;
            let (mut state, content) = self.page_for_update(id, page, whole)?;
            state.change(|fs, _| fs.reserve(id, page))?;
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
            finish(&mut self.state.lock());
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
            state.change(|fs, _| fs.written(id, page, 0));
        }
        finish(&mut state);
        Ok(())
    }

    fn set_len(&self, id: u32, len: u64) -> io::Result<()> {
        self.writable()?;
        let mut state = self.state.lock();
        let held = state.fs.len(id);
        if len < held {
            drop(state);
            return self.clear(id, len, held, true);
        }
        if len > held {
            state.change(|fs, _| fs.set_len(id, len));
        }
        Ok(())
    }

    fn punch(&self, id: u32, offset: u64, len: u64) -> io::Result<()> {
        self.writable()?;
        let end = offset.checked_add(len).ok_or_else(too_large)?;
        let end = end.min(self.state.lock().fs.len(id));
        if offset >= end {
            return Ok(());
        }
        self.clear(id, offset, end, false)
    }

    fn allocate(&self, id: u32, offset: u64, len: u64) -> io::Result<()> {
        self.writable()?;
        let end = offset.checked_add(len).ok_or_else(too_large)?;
        if len == 0 {
            return Ok(());
        }
        let chunk = crate::plan::CHUNK_PAGES;
        let mut state = self.state.lock();
        state.change(|fs, _| {
            let last = page_of(end - 1).0;
            let mut page = page_of(offset).0 / chunk * chunk;
            while page <= last {
                fs.reserve(id, page)?;
                page += chunk;
            }
            if fs.len(id) < end {
                fs.set_len(id, end);
            }
            Ok(())
        })
    }

    fn read(&self, id: u32, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        offset.checked_add(buf.len() as u64).ok_or_else(too_large)?;
        let mut offset = offset;
        // A batch bounds the memory of one read.
        for part in buf.chunks_mut((BATCH_PAGES - 1) * DATA) {
            self.read_part(id, offset, part)?;
            offset += part.len() as u64;
        }
        Ok(())
    }

    fn read_part(&self, id: u32, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let state = self.state.lock();
            if offset + buf.len() as u64 > state.fs.len(id) {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "read past the end of a container file",
                ));
            }
            // Everything that is not on disk is copied under the lock.
            let mut stored: Vec<(u64, Range<usize>, usize, Place)> = Vec::new();
            for (page, range, start) in pieces(offset, buf.len()) {
                let part = &mut buf[start..start + range.len()];
                match state.fs.place(id, page) {
                    Some(place) if place.present => match state.waiting(place.page) {
                        Some(data) => part.copy_from_slice(&data.0[range]),
                        None => stored.push((page, range, start, place)),
                    },
                    _ => part.fill(0),
                }
            }
            if stored.is_empty() {
                return Ok(());
            }
            if attempt > READ_ATTEMPTS {
                // Writers that keep changing these chunks wait for this one.
                return self
                    .read_stored(&stored, buf)
                    .map_err(|error| content_error(state.fs.name(id), error));
            }
            drop(state);
            let result = self.read_stored(&stored, buf);
            let state = self.state.lock();
            if stored
                .iter()
                .all(|(page, _, _, place)| state.fs.place(id, *page) == Some(*place))
            {
                return result.map_err(|error| content_error(state.fs.name(id), error));
            }
        }
    }

    fn read_stored(
        &self,
        stored: &[(u64, Range<usize>, usize, Place)],
        buf: &mut [u8],
    ) -> io::Result<()> {
        for run in stored.chunk_by(|a, b| a.3.page + 1 == b.3.page) {
            self.store
                .read(run[0].3.page, run.len(), &mut |at, bytes| {
                    let (_, range, start, _) = &run[at];
                    buf[*start..*start + range.len()].copy_from_slice(&bytes[range.clone()]);
                })?;
        }
        Ok(())
    }
}

/// The division the container on `disk` was created with. Reads its root and
/// takes no lock: the division never changes.
pub fn stored_shape(disk: &dyn Backing, keys: &dyn ContainerKeys) -> io::Result<Shape> {
    let file = disk.open(CONTAINER, false)?;
    Ok(root::load(&*file, &*keys.root()?)?.current.shape)
}

fn attach(
    disk: &Arc<dyn Backing>,
    keys: &dyn ContainerKeys,
    name: &str,
    writable: bool,
    lock: Arc<dyn VolumeLock>,
    progress: &AttachProgress<'_>,
) -> io::Result<ContainerBacking> {
    let file = disk.open(name, false)?;
    let root_cipher = keys.root()?;
    let roots = root::load(&*file, &*root_cipher)?;
    let root = roots.current;
    let cipher = keys.pages(&root.id)?;
    if writable {
        // Only a copy of the file can have holes; every later write must
        // find its space.
        file.allocate_range(0, root.shape.total_bytes())?;
    }
    let store: Box<dyn Store> = match root.shape.layout {
        Layout::Fixed => Box::new(Fixed::open(file, root_cipher, cipher, roots, writable)?),
        Layout::WriteOblivious { .. } => {
            let store = Rolling::open(file, root_cipher, cipher, roots, writable, progress)?;
            Box::new(store)
        }
    };
    let fs = Fs::decode(root.shape, |page| {
        let mut data = Data::zeroed();
        store.read(page, 1, &mut |_, bytes| data.0.copy_from_slice(bytes))?;
        progress();
        Ok(data)
    })?;
    Ok(ContainerBacking::new(
        disk.clone(),
        store,
        root,
        !writable,
        State::new(fs),
        lock,
    ))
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
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                disk,
                store,
                root,
                read_only,
                turn: Mutex::new(()),
                state: Mutex::new(state),
                _lock: lock,
            }),
        }
    }

    /// Create a container of `shape` in the empty directory `disk` and put
    /// `content` into it. The container appears under its name only once it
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
        };
        // The first commit writes every table.
        let mut state = State::new(Fs::new(shape));
        state.changes = 1;
        let container = Arc::new(Self::new(
            disk.clone(),
            store,
            root,
            false,
            state,
            lock.clone(),
        ));
        container.shared.sync()?;
        let value = content(container.clone()).map_err(CreateError::Content)?;
        container.shared.sync()?;
        disk.rename(STAGED, CONTAINER)?;
        disk.sync_dir("")?;
        Ok(value)
    }

    /// Attach the container in `disk`.
    pub fn open(disk: &Arc<dyn Backing>, keys: &dyn ContainerKeys) -> io::Result<Self> {
        Self::open_with_progress(disk, keys, &|| {})
    }

    /// [`Self::open`], which reads tables that grow with the capacity,
    /// calling `progress` as it gets on.
    pub fn open_with_progress(
        disk: &Arc<dyn Backing>,
        keys: &dyn ContainerKeys,
        progress: &AttachProgress<'_>,
    ) -> io::Result<Self> {
        if !disk.exists(CONTAINER)? {
            let message = if disk.exists(STAGED)? {
                "the container's creation did not finish; create the volume again"
            } else {
                "the backing directory holds no container"
            };
            return Err(io::Error::new(io::ErrorKind::NotFound, message));
        }
        let lock = try_lock_volume(&**disk, LOCK)?;
        // Its name may have reached the page cache only.
        disk.sync_dir("")?;
        attach(disk, keys, CONTAINER, true, Arc::from(lock), progress)
    }

    /// Open the container for reading only: nothing on disk changes, and
    /// what a crash left to finish is finished in memory. An attached
    /// container is refused.
    pub fn open_read_only(disk: &Arc<dyn Backing>, keys: &dyn ContainerKeys) -> io::Result<Self> {
        let lock = disk.try_lock_shared_existing(LOCK).map_err(|error| {
            maki_backing::reword_held_lock(error, || {
                maki_backing::VOLUME_ALREADY_ATTACHED.to_string()
            })
        })?;
        attach(disk, keys, CONTAINER, false, Arc::from(lock), &|| {})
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
    shared: Arc<Shared>,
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

impl ContainerBacking {
    fn hold(&self, state: &mut State, id: u32) -> ContainerFile {
        state.fs.hold(id);
        ContainerFile {
            shared: self.shared.clone(),
            id,
        }
    }

    fn open_file(&self, path: &str, create: bool) -> io::Result<ContainerFile> {
        if create {
            self.shared.writable()?;
        }
        let mut state = self.shared.state.lock();
        let (id, created) = state.fs.open(path, create)?;
        if created {
            state.changes += 1;
        }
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
    fn check_freshness(&self) -> io::Result<()> {
        self.shared.disk.check_freshness()
    }

    fn has_freshness_authority(&self) -> bool {
        self.shared.disk.has_freshness_authority()
    }

    fn release_writer(&self) -> io::Result<()> {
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
        self.shared.writable()?;
        self.shared
            .state
            .lock()
            .change(|fs, freed| fs.remove(path, freed))
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.shared.writable()?;
        self.shared
            .state
            .lock()
            .change(|fs, freed| fs.rename(from, to, freed))
    }

    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.shared.writable()?;
        let mut state = self.shared.state.lock();
        if state.fs.create_dir_all(path)? {
            state.changes += 1;
        }
        Ok(())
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
        self.shared.writable()?;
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
