//! The oblivious layout: where the disk is read and written says nothing
//! about what is read and written. This is Path ORAM (Stefanov et al.,
//! 2013) with the eviction schedule of Ring ORAM (Ren et al., 2015), over
//! many small trees at once, and committed in steps that are atomic.
//!
//! ```text
//! root 0, root 1 | descriptors | stash 0, stash 1 | depth 0 | depth 1 | ... |
//! descriptors again | root 0, root 1
//! ```
//!
//! Every logical page belongs to a random leaf, and its present copy is in a
//! bucket on the path of that leaf or in the *stash*, a few pages that are in
//! memory and written with every step. To read a page is to read the whole
//! path of its leaf. The page then stays in memory, and the next step gives
//! it a new random leaf, so no leaf is used for the same page twice, and
//! each path that is read is as random as any other, whichever page it was
//! read for.
//!
//! A *step* takes up the pages that were read since the last one and, in a
//! commit, a batch of pages with new content. It replaces one path in every
//! tree, each time the same number of pages at places that follow from its
//! number alone ([`Forest`]), and puts every page of the old buckets, of the
//! stash and those it takes up as deep as the new buckets allow. What does
//! not fit is the new stash. All pages are sealed anew.
//!
//! The *map* in memory has the leaf of every page and the version of its
//! present copy, eight bytes in all; copies of other versions are ignored
//! and disappear with the bucket that they are in. Its durable form is
//! spread over the descriptors: each repeats a slice of the map and names
//! the pages that its step took up, so the last ones restore the map.
//!
//! A step is written and synced, then both copies of the root that names it,
//! and synced again. Nothing that the state before it needs is written over
//! before the next step, so each step is atomic. A commit can take several:
//! its new content stays beside the present one until the step that
//! completes the commit makes all of it present. If that step never comes,
//! the new content is nobody's.

mod forest;
mod step;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io;
use std::ops::{Bound, Range};
use std::sync::{Arc, Weak};

use maki_backing::{is_unreadable, BackingFile, PageCipher};
use parking_lot::{Condvar, Mutex, MutexGuard};
use rand::rngs::{OsRng, StdRng};
use rand::{Rng, RngCore, SeedableRng};

use crate::container::copy_of;
use crate::pace::Beat;
use crate::page::{self, corrupt, Data, Kind, Label, DATA, PAGE};
use crate::plan::{Layout, BATCH_PAGES};
use crate::root::{self, Root};

pub(crate) use self::forest::Forest;
use self::step::{version, Descriptor, Entry, Origin, Taken};
use super::{
    read_spare, undamaged, AttachProgress, Failed, Pages, ReadFailure, Sink, Steps, Store,
};

static NOTHING: Data = Data::zeroed();

/// How often damaged pages are read again before they are given up.
const ATTEMPTS: usize = 3;

pub(crate) struct Oblivious {
    file: Arc<dyn BackingFile>,
    root_cipher: Arc<dyn PageCipher>,
    cipher: Arc<dyn PageCipher>,
    forest: Forest,
    /// Pages with new content in each step of a commit.
    batch: usize,
    /// Logical pages that hold the container's own tables.
    tables: u64,
    writable: bool,
    state: Mutex<State>,
    desk: Desk,
}

/// Everything as of the last step on disk, and what the next one takes up.
struct State {
    map: Vec<Entry>,
    /// The new content of the commit under way that is on disk.
    pending: HashMap<u64, Entry>,
    stash: Vec<Held>,
    /// The pages that were read since the last step.
    read: BTreeMap<u64, Arc<Data>>,
    /// The paths that were read since the last step: as many, or more.
    paths: usize,
    root: Root,
    /// Publishing `root` failed: durable or not, nobody knows. It must be
    /// published before the places of the state before it are written over.
    unpublished: bool,
    commit: Option<Commit>,
    /// The bytes of as many buckets as a step replaces, and of its stash.
    /// They are allocated once: the system's allocator would keep as much
    /// for every thread that has made a step.
    buckets: Vec<u8>,
    stash_pages: Vec<u8>,
    /// Whether `buckets` has those that the next step replaces.
    ahead: bool,
    /// The paths of a beat after its last step are still to be read.
    owes: bool,
    /// Tables whose present copy may have been lost to damage.
    lost: BTreeSet<u64>,
    /// There was a last step, after which nothing may be read or written.
    settled: bool,
    random: StdRng,
}

/// A copy of a logical page in memory.
#[derive(Clone)]
struct Held {
    id: u64,
    entry: Entry,
    data: Arc<Data>,
}

/// The commit under way. Whoever makes a step takes it a batch further.
struct Commit {
    pages: Arc<Pages>,
    /// The last of its pages on disk.
    last: Option<u64>,
    begun: bool,
    done: bool,
    /// The tables that were lost before it and that it has.
    heals: BTreeSet<u64>,
}

/// The next step, whose buckets and stash are sealed in their buffers.
struct Sealed {
    root: Root,
    descriptors: [Vec<u8>; 2],
    // The state after it.
    present: Vec<(u64, Entry)>,
    pending: HashMap<u64, Entry>,
    stash: Vec<Held>,
    lost: BTreeSet<u64>,
    /// How far it takes the commit under way, if it does.
    commit: Option<(Option<u64>, bool)>,
}

/// Where reads wait for the one thread that uses the disk of a paced
/// container.
#[derive(Default)]
struct Desk {
    queue: Mutex<Queue>,
    answered: Condvar,
}

#[derive(Default)]
struct Queue {
    /// Whether there is, or was, such a thread.
    paced: bool,
    ended: bool,
    tickets: u64,
    /// Pages to be read, each with its ticket.
    wanted: VecDeque<(u64, u64)>,
    answers: HashMap<u64, Result<Arc<Data>, ReadFailure>>,
    /// The recovery worker owns this callback until the volume is ready.
    progress: Option<Weak<AttachProgress<'static>>>,
}

impl State {
    fn new(forest: &Forest, map: Vec<Entry>, root: Root) -> io::Result<Self> {
        Ok(Self {
            map,
            pending: HashMap::new(),
            stash: Vec::new(),
            read: BTreeMap::new(),
            paths: 0,
            root,
            unpublished: false,
            commit: None,
            buckets: vec![0; (forest.trees * forest.path()) as usize * PAGE],
            stash_pages: vec![0; forest.stash as usize * PAGE],
            ahead: false,
            owes: false,
            lost: BTreeSet::new(),
            settled: false,
            random: StdRng::try_from_rng(&mut OsRng)
                .map_err(|error| io::Error::other(format!("no random numbers: {error}")))?,
        })
    }

    /// The present content of a page, if it is in memory.
    fn in_memory(&self, id: u64) -> Option<&Arc<Data>> {
        let present = |held: &&Held| held.id == id && held.entry == self.map[id as usize];
        let stash = || self.stash.iter().find(present).map(|held| &held.data);
        self.read.get(&id).or_else(stash)
    }

    fn usable(&self) -> io::Result<()> {
        if self.settled {
            return Err(io::Error::other("the container was released"));
        }
        Ok(())
    }

    /// Whether no step has lost a table that no commit has written since.
    fn has_all_tables(&self) -> Result<(), Failed> {
        match self.lost.is_empty() {
            true => Ok(()),
            false => Err(Failed::Needs(self.lost.iter().copied().collect())),
        }
    }

    /// Whether a commit has more steps to go.
    fn commits(&self) -> bool {
        self.commit.as_ref().is_some_and(|commit| !commit.done)
    }
}

impl Oblivious {
    /// A new container without a commit. `file` has its full size.
    pub(crate) fn create(
        file: Arc<dyn BackingFile>,
        root_cipher: Arc<dyn PageCipher>,
        cipher: Arc<dyn PageCipher>,
        root: Root,
    ) -> io::Result<Self> {
        let store = Self::new(file, root_cipher, cipher, root, true)?;
        store.publish(&root)?;
        Ok(store)
    }

    fn new(
        file: Arc<dyn BackingFile>,
        root_cipher: Arc<dyn PageCipher>,
        cipher: Arc<dyn PageCipher>,
        root: Root,
        writable: bool,
    ) -> io::Result<Self> {
        let Layout::Oblivious { batch_pages } = root.shape.layout else {
            unreachable!("a container of another layout")
        };
        let forest = Forest::new(&root.shape, u64::from(batch_pages));
        let map = vec![Entry::NEVER; forest.logical as usize];
        Ok(Self {
            file,
            root_cipher,
            cipher,
            forest,
            batch: batch_pages as usize,
            tables: root.shape.metadata_pages(),
            writable,
            state: Mutex::new(State::new(&forest, map, root)?),
            desk: Desk::default(),
        })
    }

    /// Open a container at its newest step. A writable one is left with
    /// everything that the step consists of durable: after a restart, what
    /// is read here may exist in the page cache only.
    pub(crate) fn open(
        file: Arc<dyn BackingFile>,
        root_cipher: Arc<dyn PageCipher>,
        cipher: Arc<dyn PageCipher>,
        roots: root::Roots,
        writable: bool,
        progress: &AttachProgress<'_>,
    ) -> io::Result<Self> {
        let mut store = Self::new(file, root_cipher, cipher, roots.current, writable)?;
        let mut root = roots.current;
        let mut adopted = None;
        if roots.before.is_none() {
            // Its generation is written over only after the step that the
            // new root names is on disk.
            adopted = store.next_step(&root)?;
        }
        if writable {
            root::repeat(&*store.file, &*store.root_cipher, &roots)?;
        }
        if let Some(stamp) = adopted {
            let first = root;
            root = after(&first, stamp);
            if writable {
                for run in store.places(root.written) {
                    super::rewrite(&*store.file, run.start, run.end - run.start)?;
                }
                store.file.sync_data()?;
                store.publish(&root)?;
            }
        } else if writable && roots.before.is_none() {
            // The state before the last step is as whole as it was. With its
            // root there are two generations again: as long as there is one,
            // a torn step passes for a lost one.
            store.publish(&store.before(&root)?)?;
        }
        store.state.get_mut().root = root;
        let mut state = store.state.lock();
        store.restore(&mut state, progress)?;
        store.load_stash(&mut state)?;
        drop(state);
        Ok(store)
    }

    /// Make `root` the current one, durably.
    fn publish(&self, root: &Root) -> io::Result<()> {
        root::publish(&*self.file, &*self.root_cipher, root)
    }

    /// All runs of places that `step` writes.
    fn places(&self, step: u64) -> Vec<Range<u64>> {
        let forest = &self.forest;
        let depths = (0..forest.levels).map(|depth| forest.run(depth, step as i64));
        let descriptors = forest.descriptors(step).map(|place| place..place + 1);
        let stash = std::iter::once(forest.stash_place(step));
        depths.chain(stash).chain(descriptors).collect()
    }

    /// What the page at `position` says about itself, and its data. `None`
    /// if it is damaged or not one of `step`.
    fn open_page<'a>(
        &self,
        position: u64,
        step: u64,
        frame: &'a mut [u8],
    ) -> io::Result<Option<(Label, Origin, &'a [u8; DATA])>> {
        let opened = undamaged(page::open(&*self.cipher, position, frame))?;
        let Some((label, data)) = opened.filter(|(label, _)| label.sequence == step) else {
            return Ok(None);
        };
        Ok(Some((label, Origin::decode(&label.origin)?, data)))
    }

    /// The copy of a logical page at `position`, as `step` left it, if
    /// `live` has an entry for its page and version.
    fn open_copy(
        &self,
        position: u64,
        step: u64,
        frame: &mut [u8],
        live: Live<'_>,
    ) -> io::Result<Found> {
        let Some((label, origin, data)) = self.open_page(position, step, frame)? else {
            return Ok(Found::Damaged);
        };
        let entry = match label.kind {
            Kind::Dummy => None,
            Kind::Data if label.id < self.forest.logical => live(label.id, origin.version),
            _ => return Err(corrupt("a container page of another kind")),
        };
        Ok(entry.map_or(Found::Nothing, |entry| {
            Found::Copy(Held {
                id: label.id,
                entry,
                data: Arc::new(Data(*data)),
            })
        }))
    }

    /// [`Self::open_copy`] for a page that was damaged when it was read: it
    /// is read again, past every cache. It counts as damaged only once the
    /// disk is seen to read what must be there.
    fn open_again(
        &self,
        position: u64,
        step: u64,
        root: &Root,
        live: Live<'_>,
    ) -> io::Result<Found> {
        let mut frame = vec![0; PAGE];
        for _ in 0..ATTEMPTS {
            self.file.drop_cached(position * PAGE as u64, PAGE as u64);
            read_spare(&*self.file, position, &mut frame)?;
            match self.open_copy(position, step, &mut frame, live)? {
                Found::Damaged => {}
                found => return Ok(found),
            }
        }
        for place in self.forest.descriptors(root.written) {
            self.file.drop_cached(place * PAGE as u64, PAGE as u64);
            read_spare(&*self.file, place, &mut frame)?;
            if self.open_page(place, root.written, &mut frame)?.is_some() {
                return Ok(Found::Damaged);
            }
        }
        Err(io::Error::other(
            "the disk reads container pages only now and then",
        ))
    }

    /// Read one path for each of `wanted`, a random one where nothing is or
    /// memory has the page, and give the content of each page to `sink`. The
    /// pages are in memory until the next step.
    fn read_paths(
        &self,
        state: &mut State,
        wanted: &[Option<u64>],
        sink: &mut dyn FnMut(usize, io::Result<Arc<Data>>),
    ) -> io::Result<()> {
        let mut coming = HashSet::new();
        let mut leaves = Vec::with_capacity(wanted.len());
        for id in wanted {
            let stored = id.filter(|id| state.in_memory(*id).is_none() && coming.insert(*id));
            let entry = stored.map(|id| state.map[id as usize]);
            leaves.push(match entry.filter(|entry| entry.exists()) {
                Some(entry) => entry.leaf,
                None => state.random.random_range(0..self.forest.leaves()),
            });
        }
        let step = state.root.written;
        let path = |leaf: u32| {
            (0..self.forest.levels).map(move |depth| self.forest.on_path(leaf, depth, step))
        };
        // All of them at once, so that a disk that takes a while for each
        // place reads them side by side.
        for (_, run) in leaves.iter().flat_map(|leaf| path(*leaf)) {
            self.will_read(&run);
        }
        state.paths += wanted.len();
        let mut frames = vec![0; self.forest.path() as usize * PAGE];
        for ((at, id), leaf) in wanted.iter().enumerate().zip(leaves) {
            let held = id.and_then(|id| state.in_memory(id).cloned());
            let entry = match id.filter(|_| held.is_none()) {
                Some(id) => state.map[id as usize],
                None => Entry::NEVER,
            };
            let found = self.find_on_path(state, *id, entry, path(leaf), &mut frames)?;
            let Some(id) = *id else { continue };
            let content = match held {
                Some(data) => Ok(data),
                None => found.inspect(|data| {
                    state.read.insert(id, data.clone());
                }),
            };
            sink(at, content);
        }
        Ok(())
    }

    /// Read the places of `path` and open every page there, whatever is
    /// wanted, to find the copy of page `id` that `entry` calls the present
    /// one.
    fn find_on_path(
        &self,
        state: &State,
        id: Option<u64>,
        entry: Entry,
        path: impl Iterator<Item = (i64, Range<u64>)>,
        frames: &mut [u8],
    ) -> io::Result<io::Result<Arc<Data>>> {
        let runs: Vec<(i64, Range<u64>)> = path.collect();
        let mut rest = &mut frames[..];
        let mut unreadable = None;
        let mut parts = Vec::with_capacity(runs.len());
        for (step, run) in runs {
            let (part, after) = rest.split_at_mut((run.end - run.start) as usize * PAGE);
            match self.file.read_at(run.start * PAGE as u64, part) {
                Err(error) if is_unreadable(&error) => {
                    read_spare(&*self.file, run.start, part)?;
                    unreadable = Some(error);
                }
                result => result?,
            }
            parts.push((step, run, part));
            rest = after;
        }
        let mut found = None;
        let mut damaged = Vec::new();
        let live = |copy: u64, version: u32| {
            let same = (Some(copy), version) == (id, entry.version);
            (same && entry.exists()).then_some(entry)
        };
        for (step, run, part) in parts {
            if step < 1 {
                continue; // Nothing was ever written there.
            }
            for (position, frame) in run.zip(part.as_chunks_mut::<PAGE>().0) {
                match self.open_copy(position, step as u64, frame, &live)? {
                    Found::Copy(copy) => found = Some(copy.data),
                    Found::Nothing => {}
                    Found::Damaged => damaged.push((position, step as u64)),
                }
            }
        }
        if let Some(data) = found {
            return Ok(Ok(data));
        }
        let Some(id) = id.filter(|_| entry.exists()) else {
            return Ok(Err(corrupt("a container page was never written")));
        };
        for (position, step) in damaged {
            if let Found::Copy(copy) = self.open_again(position, step, &state.root, &live)? {
                return Ok(Ok(copy.data));
            }
        }
        tracing::error!(page = id, "a container page is lost to damage");
        Ok(Err(unreadable.unwrap_or_else(|| {
            corrupt("a container page is lost to damage")
        })))
    }

    fn will_read(&self, run: &Range<u64>) {
        let len = (run.end - run.start) * PAGE as u64;
        self.file.will_read(run.start * PAGE as u64, len);
    }

    /// How many paths may still be read before the next step. If none, make
    /// one.
    fn room(&self, state: &mut State) -> io::Result<usize> {
        let most = |state: &State| match state.commits() {
            // The rest is for the commit's pages.
            true => self.batch,
            false => self.forest.accesses as usize,
        };
        state.usable()?;
        // More than one, if more than a few pages wait for the next step.
        while state.paths >= most(state) {
            self.make_step(state, || true).map_err(only_io)?;
        }
        Ok(most(state) - state.paths)
    }

    /// Have the buckets that the next step replaces in memory.
    fn look_ahead(&self, state: &mut State) -> io::Result<()> {
        if state.ahead {
            return Ok(());
        }
        let forest = &self.forest;
        let step = state.root.written + 1;
        let runs = (0..forest.levels).map(|depth| forest.run(depth, Forest::replaced(depth, step)));
        let runs: Vec<Range<u64>> = runs.collect();
        for run in &runs {
            self.will_read(run);
        }
        let mut rest = &mut state.buckets[..];
        for run in runs {
            let (part, after) = rest.split_at_mut((run.end - run.start) as usize * PAGE);
            read_spare(&*self.file, run.start, part)?;
            rest = after;
        }
        state.ahead = true;
        Ok(())
    }

    /// Make the next step once `due` says so, and take the commit under way
    /// further with it.
    fn make_step(&self, state: &mut State, due: impl FnOnce() -> bool) -> Result<(), Failed> {
        state.usable()?;
        self.publish_again(state)?;
        self.look_ahead(state)?;
        let step = state.root.written + 1;
        let sealed = self.seal(state)?;
        if !due() {
            return Err(Failed::Stopped);
        }
        let mut rest = &state.buckets[..];
        for depth in 0..self.forest.levels {
            let run = self.forest.run(depth, step as i64);
            let (part, after) = rest.split_at((run.end - run.start) as usize * PAGE);
            self.file.write_at(run.start * PAGE as u64, part)?;
            rest = after;
        }
        let stash = self.forest.stash_place(step).start;
        self.file
            .write_at(stash * PAGE as u64, &state.stash_pages)?;
        for (place, bytes) in self
            .forest
            .descriptors(step)
            .into_iter()
            .zip(&sealed.descriptors)
        {
            self.file.write_at(place * PAGE as u64, bytes)?;
        }
        self.file.sync_data()?;
        state.install(sealed);
        self.publish_again(state)?;
        Ok(())
    }

    /// Publish the root of the last step if that is not known to be durable.
    fn publish_again(&self, state: &mut State) -> io::Result<()> {
        if state.unpublished {
            self.publish(&state.root)?;
            state.unpublished = false;
        }
        Ok(())
    }

    /// The step after the last one: what it writes, and the state it leaves.
    /// What it replaces is in the buffer of its buckets.
    fn seal(&self, state: &mut State) -> io::Result<Sealed> {
        // A step that fails from here on needs them once more.
        state.ahead = false;
        let mut buckets = std::mem::take(&mut state.buckets);
        let mut stash_pages = std::mem::take(&mut state.stash_pages);
        let sealed = self.seal_into(state, &mut buckets, &mut stash_pages);
        (state.buckets, state.stash_pages) = (buckets, stash_pages);
        sealed
    }

    fn seal_into(
        &self,
        state: &mut State,
        buckets: &mut [u8],
        stash_pages: &mut [u8],
    ) -> io::Result<Sealed> {
        let forest = &self.forest;
        let step = state.root.written + 1;
        let mut stamp = [0; 8];
        state.random.fill_bytes(&mut stamp);
        let mut descriptor = Descriptor {
            begins: false,
            completes: false,
            taken: Vec::with_capacity(forest.accesses as usize),
            slice: Vec::new(),
        };
        // Every attempt draws new leaves: one that failed may be on disk.
        let random = &mut state.random;
        let mut take = |id: u64, written: bool| {
            let entry = Entry {
                leaf: random.random_range(0..forest.leaves()),
                version: version(step, written),
            };
            descriptor.taken.push(Taken {
                id: id as u32,
                leaf: entry.leaf,
                written,
            });
            entry
        };
        // The numbers of versions start over at some time. A page that has had
        // its version since they were last where they are now waits for the
        // next step: this one would give a new copy the version of the old.
        let again = |id: u64, written: bool| {
            let entry = state.map[id as usize];
            entry.exists() && entry.version == version(step, written)
        };
        let mut present: HashMap<u64, Entry> = HashMap::new();
        let mut pending = state.pending.clone();
        let mut held: Vec<Held> = state.stash.clone();
        for (id, data) in state.read.iter().filter(|(id, _)| !again(**id, false)) {
            let (id, entry, data) = (*id, take(*id, false), data.clone());
            present.insert(id, entry);
            held.push(Held { id, entry, data });
        }
        let mut commit = None;
        // By the paths, which everybody saw, and not by the pages, which may
        // be fewer: how many steps a commit takes would tell.
        let room = (forest.accesses as usize).saturating_sub(state.paths);
        let under_way = state.commit.as_ref().filter(|commit| !commit.done);
        if let Some(under_way) = under_way.filter(|_| room >= self.batch) {
            if !under_way.begun {
                pending.clear();
            }
            let mut last = under_way.last;
            let mut rest = under_way.rest().peekable();
            let next = || rest.next_if(|(id, _)| !again(**id, true));
            for (id, data) in std::iter::from_fn(next).take(self.batch) {
                let (id, entry, data) = (*id, take(*id, true), data.clone());
                pending.insert(id, entry);
                held.push(Held { id, entry, data });
                last = Some(id);
            }
            let done = rest.next().is_none();
            if done {
                present.extend(pending.iter().map(|(id, entry)| (*id, *entry)));
            }
            descriptor.begins = !under_way.begun;
            descriptor.completes = done;
            commit = Some((last, done));
        }
        let now = |id: u64| match present.get(&id) {
            Some(entry) => *entry,
            None => state.map[id as usize],
        };
        // The entry of a copy that is present, or will be.
        let live = |id: u64, version: u32| {
            [Some(now(id)), pending.get(&id).copied()]
                .into_iter()
                .flatten()
                .find(|entry| entry.exists() && entry.version == version)
        };
        held.retain(|held| live(held.id, held.entry.version).is_some());

        let mut damaged: Vec<(u32, u32)> = Vec::new();
        let mut frames = buckets.as_chunks_mut::<PAGE>().0.iter_mut();
        for depth in 0..forest.levels {
            let before = Forest::replaced(depth, step);
            let run = forest.run(depth, before);
            for (at, (position, frame)) in run.zip(frames.by_ref()).enumerate() {
                if before < 1 {
                    continue;
                }
                let before = before as u64;
                let copy = match self.open_copy(position, before, frame, &live)? {
                    Found::Damaged => self.open_again(position, before, &state.root, &live)?,
                    copy => copy,
                };
                match copy {
                    Found::Copy(copy) => held.push(copy),
                    Found::Nothing => {}
                    Found::Damaged => {
                        tracing::error!(position, "a damaged container page is given up");
                        damaged.push(((at as u64 / forest.bucket(depth)) as u32, depth));
                    }
                }
            }
        }
        let mut lost = BTreeSet::new();
        if !damaged.is_empty() {
            let found: HashSet<(u64, u32)> = held
                .iter()
                .map(|held| (held.id, held.entry.version))
                .collect();
            let gone = |id: u64, entry: &Entry| {
                if !entry.exists() || found.contains(&(id, entry.version)) {
                    return false;
                }
                let (tree, deepest) = forest.reach(entry.leaf, step);
                let was_there =
                    |(in_tree, depth): &(u32, u32)| *in_tree == tree && *depth <= deepest;
                damaged.iter().any(was_there)
            };
            // The commit under way has its pages in memory until its end.
            for (id, entry) in pending.iter().filter(|(id, entry)| gone(**id, entry)) {
                let commit = state.commit.as_ref().expect("a commit has pending pages");
                let (id, entry, data) = (*id, *entry, commit.pages[id].clone());
                held.push(Held { id, entry, data });
            }
            let new = |id: &u64| pending.get(id) == Some(&now(*id));
            let tables = (0..self.tables).filter(|id| !new(id));
            lost.extend(tables.filter(|id| gone(*id, &now(*id))));
        }

        // Every page goes as deep as the path of its leaf is replaced and
        // there is room.
        let levels = forest.levels as usize;
        let mut by_depth: Vec<Vec<Held>> = vec![Vec::new(); forest.trees as usize * levels];
        for held in held {
            let (tree, depth) = forest.reach(held.entry.leaf, step);
            by_depth[tree as usize * levels + depth as usize].push(held);
        }
        let mut stash = Vec::new();
        let mut placed: Vec<Option<Held>> = vec![None; (forest.trees * forest.path()) as usize];
        let starts: Vec<usize> = (0..forest.levels)
            .scan(0, |next, depth| {
                let start = *next;
                *next += (forest.trees * forest.bucket(depth)) as usize;
                Some(start)
            })
            .collect();
        for (tree, by_depth) in by_depth.chunks_mut(levels).enumerate() {
            let mut waiting = Vec::new();
            for depth in (0..levels).rev() {
                waiting.append(&mut by_depth[depth]);
                let pages = forest.bucket(depth as u32) as usize;
                let first = starts[depth] + tree * pages;
                for place in &mut placed[first..first + pages] {
                    *place = waiting.pop();
                }
            }
            stash.append(&mut waiting);
        }
        if stash.len() as u64 > forest.stash {
            // Less likely than a guessed key; the next attempt draws other
            // leaves.
            return Err(io::Error::other("the container's stash is full"));
        }

        let seal = |position: u64, held: Option<&Held>, frame: &mut [u8]| {
            let origin = |version| Origin { stamp, version }.encode();
            let (kind, id, origin, data) = match held {
                Some(held) => (
                    Kind::Data,
                    held.id,
                    origin(held.entry.version),
                    &held.data.0,
                ),
                None => (Kind::Dummy, u64::MAX, origin(0), &NOTHING.0),
            };
            let label = Label {
                kind,
                id,
                sequence: step,
                origin,
            };
            page::seal(&*self.cipher, position, label, data, frame)
        };
        let runs = (0..forest.levels).flat_map(|depth| forest.run(depth, step as i64));
        let frames = buckets.as_chunks_mut::<PAGE>().0;
        for ((position, held), frame) in runs.zip(&placed).zip(frames) {
            seal(position, held.as_ref(), frame)?;
        }
        let frames = stash_pages.as_chunks_mut::<PAGE>().0.iter_mut();
        for ((at, position), frame) in forest.stash_place(step).enumerate().zip(frames) {
            seal(position, stash.get(at), frame)?;
        }
        descriptor.slice = forest.slice(step).map(now).collect();
        let data = descriptor.encode();
        let label = Label {
            kind: Kind::Descriptor,
            id: step,
            sequence: step,
            origin: Origin { stamp, version: 0 }.encode(),
        };
        let mut descriptors = [vec![0; PAGE], vec![0; PAGE]];
        for (place, frame) in forest.descriptors(step).into_iter().zip(&mut descriptors) {
            page::seal(&*self.cipher, place, label, &data.0, frame)?;
        }
        if commit.is_some_and(|(_, done)| done) {
            pending.clear();
        }
        Ok(Sealed {
            root: after(&state.root, stamp),
            descriptors,
            present: present.into_iter().collect(),
            pending,
            stash,
            lost,
            commit,
        })
    }

    /// The descriptor of `step`, with its stamp, from the first of its two
    /// copies that is one.
    fn descriptor(&self, step: u64) -> io::Result<Option<([u8; 8], Descriptor)>> {
        let mut frame = vec![0; PAGE];
        for place in self.forest.descriptors(step) {
            read_spare(&*self.file, place, &mut frame)?;
            if let Some(found) = self.open_descriptor(place, step, &mut frame)? {
                return Ok(Some(found));
            }
            tracing::warn!(step, place, "a copy of a container descriptor is damaged");
        }
        Ok(None)
    }

    fn open_descriptor(
        &self,
        place: u64,
        step: u64,
        frame: &mut [u8],
    ) -> io::Result<Option<([u8; 8], Descriptor)>> {
        let Some((label, origin, data)) = self.open_page(place, step, frame)? else {
            return Ok(None);
        };
        if (label.kind, label.id, origin.version) != (Kind::Descriptor, step, 0) {
            return Err(corrupt("a container step has another page's descriptor"));
        }
        let descriptor = Descriptor::decode(&self.forest, step, data)?;
        Ok(Some((origin.stamp, descriptor)))
    }

    /// The root of the step before the one of `root`.
    fn before(&self, root: &Root) -> io::Result<Root> {
        let first = Root {
            commit: root.commit.saturating_sub(2),
            written: root.written.saturating_sub(2),
            ..*root
        };
        match root.written {
            0 => Ok(*root),
            1 => Ok(Root {
                commit: 0,
                group: [0; 16],
                group_size: 0,
                written: 0,
                ..*root
            }),
            step => match self.descriptor(step - 1)? {
                Some((stamp, _)) => Ok(after(&first, stamp)),
                None => Err(descriptors_damaged(step - 1)),
            },
        }
    }

    /// Read the map as of the last step. It is most of what an open
    /// container holds, so it is not there twice.
    fn restore(&self, state: &mut State, progress: &AttachProgress<'_>) -> io::Result<()> {
        let forest = &self.forest;
        let State { map, root, .. } = state;
        let last = root.written;
        // Slices repeat all of the map. The new content of a commit may be
        // named before them.
        let first = (last + 1).saturating_sub(forest.ring() - 1).max(1);
        let mut pending: HashMap<u64, Entry> = HashMap::new();
        let mut frames = vec![0; BATCH_PAGES * PAGE];
        let mut step = first;
        while step <= last {
            // They are in one run, but for where the ring starts over.
            let place = forest.descriptors(step)[0];
            let wraps = forest.descriptors(0)[0] + forest.ring();
            let count = (last + 1 - step).min(wraps - place).min(BATCH_PAGES as u64);
            let frames = &mut frames[..count as usize * PAGE];
            read_spare(&*self.file, place, frames)?;
            for (at, frame) in (0..).zip(frames.as_chunks_mut::<PAGE>().0) {
                let step = step + at;
                let found = match self.open_descriptor(place + at, step, frame)? {
                    Some(found) => Some(found),
                    None => self.descriptor(step)?,
                };
                let Some((stamp, descriptor)) = found else {
                    return Err(descriptors_damaged(step));
                };
                if step == last && stamp != root.group[..8] {
                    return Err(corrupt("the container's last step is another one"));
                }
                if descriptor.begins {
                    pending.clear();
                }
                for page in &descriptor.taken {
                    let entry = Entry {
                        leaf: page.leaf,
                        version: version(step, page.written),
                    };
                    match page.written {
                        true => drop(pending.insert(u64::from(page.id), entry)),
                        false => map[page.id as usize] = entry,
                    }
                }
                if descriptor.completes {
                    for (id, entry) in pending.drain() {
                        map[id as usize] = entry;
                    }
                }
                for (id, entry) in forest.slice(step).zip(&descriptor.slice) {
                    map[id as usize] = *entry;
                }
            }
            progress();
            step += count;
        }
        Ok(())
    }

    /// Have the pages in the stash that the last step wrote in memory.
    fn load_stash(&self, state: &mut State) -> io::Result<()> {
        let step = state.root.written;
        if step == 0 {
            return Ok(());
        }
        let place = self.forest.stash_place(step);
        let frames = &mut state.stash_pages;
        read_spare(&*self.file, place.start, frames)?;
        let live = |id: u64, version: u32| {
            let entry = state.map[id as usize];
            (entry.exists() && entry.version == version).then_some(entry)
        };
        for (position, frame) in place.zip(frames.as_chunks_mut::<PAGE>().0) {
            let copy = match self.open_copy(position, step, frame, &live)? {
                Found::Damaged => self.open_again(position, step, &state.root, &live)?,
                copy => copy,
            };
            match copy {
                Found::Copy(copy) => state.stash.push(copy),
                Found::Nothing => {}
                Found::Damaged => {
                    tracing::error!(position, "a damaged container page is given up");
                }
            }
        }
        Ok(())
    }

    /// The stamp of the step after `root`, if all of it is on disk. If not,
    /// a page of an earlier step in one of its places proves that no root
    /// can have named it; without one, it was a whole step.
    fn next_step(&self, root: &Root) -> io::Result<Option<[u8; 8]>> {
        let step = root.written + 1;
        let mut stamp = None;
        let (mut whole, mut earlier) = (true, false);
        let mut frame = vec![0; PAGE];
        for position in self.places(step).into_iter().flatten() {
            read_spare(&*self.file, position, &mut frame)?;
            match undamaged(page::open(&*self.cipher, position, &mut frame))? {
                Some((label, _)) if label.sequence == step => {
                    let this = Origin::decode(&label.origin)?.stamp;
                    whole &= *stamp.get_or_insert(this) == this;
                }
                other => {
                    whole = false;
                    earlier |= other.is_some_and(|(label, _)| label.sequence < step);
                }
            }
        }
        if whole {
            return Ok(stamp);
        }
        if earlier {
            return Ok(None);
        }
        Err(corrupt(format!(
            "a commit after {} was made and is damaged",
            root.commit
        )))
    }

    /// Give the pages of `wanted` to `sink` without moving any, for a container
    /// that is not written: the same page is read from the same path again.
    fn look(&self, wanted: &[Option<u64>], sink: &mut Sink<'_>) -> io::Result<()> {
        let mut state = self.state.lock();
        for (at, id) in named(wanted) {
            let data = match state.in_memory(id) {
                Some(data) => data.clone(),
                None => {
                    let mut content = None;
                    self.read_paths(&mut state, &[Some(id)], &mut |_, data| content = Some(data))?;
                    state.read.clear();
                    content.expect("one page was wanted")?
                }
            };
            sink(at, &data.0);
        }
        Ok(())
    }

    /// Have the pages of `wanted` read by the thread that keeps the pace.
    fn ask(
        &self,
        mut queue: MutexGuard<'_, Queue>,
        wanted: &[Option<u64>],
        sink: &mut Sink<'_>,
    ) -> Result<(), ReadFailure> {
        let ended = || ReadFailure::Step(io::Error::other("the container is read no more"));
        if queue.ended && wanted.iter().any(Option::is_some) {
            return Err(ended());
        }
        let first = queue.tickets;
        for ((_, id), ticket) in named(wanted).zip(first..) {
            queue.wanted.push_back((ticket, id));
            queue.tickets += 1;
        }
        let end = queue.tickets;
        let mut result = Ok(());
        for ((at, _), ticket) in named(wanted).zip(first..end) {
            let answer = loop {
                if let Some(answer) = queue.answers.remove(&ticket) {
                    break answer;
                }
                if queue.ended {
                    break Err(ended());
                }
                self.desk.answered.wait(&mut queue);
            };
            match answer {
                Ok(data) if result.is_ok() => sink(at, &data.0),
                Ok(_) => {}
                // Drain every ticket. Even if an earlier page failed,
                // a missed step must reach the caller on its own terms.
                Err(error @ ReadFailure::Step(_)) => result = Err(error),
                Err(error) => result = result.and(Err(error)),
            }
            // Even a single read can outlast the startup timeout. Report
            // each batch and the last part of one from the reader's thread,
            // leaving the pacer free to keep serving reads at its own pace.
            let batch = (ticket + 1 - first).is_multiple_of(self.batch as u64);
            if result.is_ok() && (batch || ticket + 1 == end) {
                if let Some(progress) = queue.progress.as_ref().and_then(Weak::upgrade) {
                    MutexGuard::unlocked(&mut queue, || progress());
                }
            }
        }
        result
    }

    /// Read as many paths as at any other time, for reads that wait and for
    /// none. One after the other, so that somebody who needs one page to ask
    /// for the next need not wait for the next beat; that nobody waits is
    /// known to nobody, since the next path begins all the same.
    fn serve(&self, state: &mut State) {
        for _ in 0..self.batch {
            let next = self.desk.queue.lock().wanted.pop_front();
            let (ticket, id) = next.unzip();
            let mut answer = None;
            let result = self.read_paths(state, &[id], &mut |_, data| answer = Some(data));
            let Some(ticket) = ticket else { continue };
            let answer = match result {
                Ok(()) => answer.expect("one page was wanted"),
                Err(error) => Err(error),
            };
            self.desk
                .queue
                .lock()
                .answers
                .insert(ticket, answer.map_err(ReadFailure::Page));
            self.desk.answered.notify_all();
        }
    }

    /// A beat failed. Reads that wait for it fail with it: a disk that takes
    /// no more steps would have them wait forever.
    fn refuse(&self, error: &io::Error) {
        let mut queue = self.desk.queue.lock();
        while let Some((ticket, _)) = queue.wanted.pop_front() {
            queue
                .answers
                .insert(ticket, Err(ReadFailure::Step(copy_of(error))));
        }
        drop(queue);
        self.desk.answered.notify_all();
    }

    /// `pages` is the commit under way, if it has all that was lost.
    fn begin(&self, state: &mut State, pages: &Arc<Pages>) -> Result<(), Failed> {
        self.publish_again(state)?;
        if pages.len() as u64 > (self.forest.commit * self.batch as u64) {
            return Err(io::Error::other("a container commit exceeds its bound").into());
        }
        let has = |id: &u64| pages.contains_key(id);
        if !state.lost.iter().all(has) {
            return Err(Failed::Needs(state.lost.iter().copied().collect()));
        }
        state.commit = Some(Commit {
            pages: pages.clone(),
            last: None,
            begun: false,
            done: false,
            heals: std::mem::take(&mut state.lost),
        });
        Ok(())
    }

    /// The commit under way is over, with `result`.
    fn end(&self, state: &mut State, result: Result<(), Failed>) -> Result<(), Failed> {
        let commit = state.commit.take().expect("a commit is under way");
        if !commit.done {
            // What it has on disk is nobody's.
            state.pending.clear();
            state.lost.extend(commit.heals);
        }
        result?;
        state.has_all_tables()
    }

    fn commit_now(&self, pages: &Arc<Pages>) -> Result<(), Failed> {
        self.begin(&mut self.state.lock(), pages)?;
        loop {
            let mut state = self.state.lock();
            // A read may have made the last step, and failed to publish it.
            let result = match state.commits() {
                true => self.make_step(&mut state, || true),
                false => self.publish_again(&mut state).map_err(Failed::from),
            };
            if result.is_err() || !state.commits() {
                return self.end(&mut state, result);
            }
            // Reads that wait have their turn.
            MutexGuard::unlock_fair(state);
        }
    }

    fn commit_paced(&self, pages: &Arc<Pages>, steps: u32, beat: &dyn Beat) -> Result<(), Failed> {
        let result = self.commit_at_beats(pages, steps, beat);
        if let Err(Failed::Io(error)) = &result {
            self.refuse(error);
        }
        result
    }

    fn commit_at_beats(
        &self,
        pages: &Arc<Pages>,
        steps: u32,
        beat: &dyn Beat,
    ) -> Result<(), Failed> {
        let mut state = self.state.lock();
        let state = &mut *state;
        if state.unpublished && !beat.due() {
            return Err(Failed::Stopped);
        }
        self.begin(state, pages)?;
        let mut first = true;
        while state.commits() {
            let result = self.make_beat(state, steps, beat, first);
            if result.is_err() {
                return self.end(state, result);
            }
            first = false;
        }
        self.end(state, Ok(()))
    }

    /// The steps of one beat, each followed by the same reads. Those after
    /// the last one are left to [`Self::catch_up`], which comes next in any
    /// case: whoever waits for the commit goes on before them, and what they
    /// need next is read in this beat.
    fn make_beat(
        &self,
        state: &mut State,
        steps: u32,
        beat: &dyn Beat,
        prepared: bool,
    ) -> Result<(), Failed> {
        if !state.ahead || !prepared {
            self.catch_up(state)?;
            if !beat.prepare() {
                return Err(Failed::Stopped);
            }
        }
        for nth in 0..steps {
            self.catch_up(state)?;
            self.make_step(state, || nth != 0 || beat.due())?;
            state.owes = true;
        }
        Ok(())
    }

    /// What is read between a step and the next one.
    fn catch_up(&self, state: &mut State) -> io::Result<()> {
        if std::mem::take(&mut state.owes) {
            self.serve(state);
        }
        self.look_ahead(state)
    }
}

/// Why a step was not made that nobody could stop.
fn only_io(failed: Failed) -> io::Error {
    match failed {
        Failed::Io(error) => error,
        Failed::Needs(_) | Failed::Stopped => unreachable!("only a commit says so"),
    }
}

fn descriptors_damaged(step: u64) -> io::Error {
    corrupt(format!(
        "both descriptors of container step {step} are damaged"
    ))
}

/// The pages of `wanted` that the caller does not have, with their indexes.
fn named(wanted: &[Option<u64>]) -> impl Iterator<Item = (usize, u64)> + '_ {
    let named = wanted.iter().enumerate();
    named.filter_map(|(at, id)| Some((at, (*id)?)))
}

/// The root of the step after the one of `root`.
fn after(root: &Root, stamp: [u8; 8]) -> Root {
    let mut group = [0; 16];
    group[..8].copy_from_slice(&stamp);
    Root {
        commit: root.commit + 1,
        group,
        group_size: 1,
        written: root.written + 1,
        ..*root
    }
}

impl State {
    /// A step is on disk.
    fn install(&mut self, sealed: Sealed) {
        for (id, entry) in sealed.present {
            self.map[id as usize] = entry;
            self.read.remove(&id);
        }
        self.pending = sealed.pending;
        self.stash = sealed.stash;
        // Nothing, but for a page that waits for the next step.
        self.paths = self.read.len();
        self.root = sealed.root;
        self.unpublished = true;
        if let Some((last, done)) = sealed.commit {
            let commit = self.commit.as_mut().expect("the step took it further");
            (commit.last, commit.begun, commit.done) = (last, true, done);
            if done {
                self.lost.retain(|id| !commit.pages.contains_key(id));
            }
        }
        self.lost.extend(sealed.lost);
    }
}

impl Commit {
    /// Its pages that are not on disk.
    fn rest(&self) -> impl Iterator<Item = (&u64, &Arc<Data>)> {
        let first = self.last.map_or(Bound::Unbounded, Bound::Excluded);
        self.pages.range((first, Bound::Unbounded))
    }
}

/// The entry of a page if this version of it is one to keep.
type Live<'a> = &'a dyn Fn(u64, u32) -> Option<Entry>;

/// What a place in the trees or the stash holds.
enum Found {
    Copy(Held),
    /// A dummy, or a copy that nothing refers to.
    Nothing,
    Damaged,
}

impl Store for Oblivious {
    fn read(&self, wanted: &[Option<u64>], sink: &mut Sink<'_>) -> io::Result<()> {
        self.read_for_file(wanted, sink)
            .map_err(|failure| match failure {
                ReadFailure::Page(error) | ReadFailure::Step(error) => error,
            })
    }

    fn read_for_file(
        &self,
        wanted: &[Option<u64>],
        sink: &mut Sink<'_>,
    ) -> Result<(), ReadFailure> {
        if !self.writable {
            return self.look(wanted, sink).map_err(ReadFailure::Page);
        }
        let queue = self.desk.queue.lock();
        if queue.paced {
            return self.ask(queue, wanted, sink);
        }
        drop(queue);
        let mut state = self.state.lock();
        let mut done = 0;
        while done < wanted.len() {
            let some = self
                .room(&mut state)
                .map_err(ReadFailure::Page)?
                .min(wanted.len() - done);
            let mut result = Ok(());
            self.read_paths(
                &mut state,
                &wanted[done..done + some],
                &mut |at, data| match data {
                    Ok(data) if result.is_ok() => sink(done + at, &data.0),
                    Ok(_) => {}
                    Err(error) => {
                        let first = std::mem::replace(&mut result, Ok(()));
                        result = first.and(Err(error));
                    }
                },
            )
            .map_err(ReadFailure::Page)?;
            result.map_err(ReadFailure::Page)?;
            done += some;
        }
        Ok(())
    }

    fn commit(&self, pages: &Arc<Pages>, steps: &Steps<'_>) -> Result<(), Failed> {
        match steps {
            Steps::One => self.commit_now(pages),
            Steps::Paced { batches, beat } => self.commit_paced(pages, *batches, *beat),
        }
    }

    fn read_ahead(&self, _batches: u32) -> io::Result<()> {
        self.catch_up(&mut self.state.lock())
    }

    fn reads_in_turn(&self) -> bool {
        self.desk.queue.lock().paced
    }

    fn report_paced_reads(&self, progress: &Arc<AttachProgress<'static>>) {
        self.desk.queue.lock().progress = Some(Arc::downgrade(progress));
    }

    fn begin_pace(&self) {
        self.desk.queue.lock().paced = true;
    }

    fn end_pace(&self) {
        let mut queue = self.desk.queue.lock();
        queue.ended = true;
        // Keep answers already prepared. Nobody will serve the rest.
        queue.wanted.clear();
        drop(queue);
        self.desk.answered.notify_all();
    }

    /// Without it, the next attach would read the pages that were read last
    /// from the same paths again.
    fn settle(&self) -> Result<(), Failed> {
        let mut state = self.state.lock();
        if state.settled {
            return Ok(());
        }
        self.publish_again(&mut state)?;
        while state.paths != 0 {
            self.make_step(&mut state, || true)?;
        }
        state.has_all_tables()?;
        state.settled = true;
        Ok(())
    }
}
