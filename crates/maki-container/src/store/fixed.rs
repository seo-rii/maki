//! The fixed layout: every logical page has one place, and a redo log makes
//! a commit atomic.
//!
//! ```text
//! root 0, root 1 | log half 0 | log half 1 | places | root 0, root 1
//! ```
//!
//! Commit `n + 1` writes its pages to the log and syncs, writes the root of
//! `n + 1` and syncs, and only then writes the pages to their places. Those
//! last writes become durable with the next commit's first sync, before
//! the log half that repeats them is used again two commits later.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use maki_backing::{BackingFile, PageCipher};
use parking_lot::{Mutex, RwLock};

use crate::page::{self, corrupt, Kind, Label, DATA, PAGE};
use crate::plan::Shape;
use crate::root::{self, Root};

use super::group::{self, Found, Group};
use super::{Pages, Store, Writer};

pub(crate) struct Fixed {
    file: Arc<dyn BackingFile>,
    root_cipher: Arc<dyn PageCipher>,
    cipher: Arc<dyn PageCipher>,
    shape: Shape,
    progress: Mutex<Progress>,
    /// The number of the last commit whose pages may be in their places.
    commit: AtomicU64,
    /// Pages whose places are not known to be durable. After a failed sync
    /// a place can go back to its older content, which authenticates, so
    /// these are read from memory.
    unsettled: RwLock<Arc<Pages>>,
}

struct Progress {
    /// The durable root.
    root: Root,
    /// A root whose publication failed: durable or not, nobody knows. It
    /// must be published before the log half of its predecessor is used.
    publishing: Option<Root>,
    /// `unsettled` must be written to its places again before the next
    /// sync may count for it.
    rewrite: bool,
}

impl Fixed {
    /// A new container without a commit. `file` has its full size.
    pub(crate) fn create(
        file: Arc<dyn BackingFile>,
        root_cipher: Arc<dyn PageCipher>,
        cipher: Arc<dyn PageCipher>,
        root: Root,
    ) -> io::Result<Self> {
        let store = Self::new(file, root_cipher, cipher, root);
        store.publish(&root)?;
        Ok(store)
    }

    fn new(
        file: Arc<dyn BackingFile>,
        root_cipher: Arc<dyn PageCipher>,
        cipher: Arc<dyn PageCipher>,
        root: Root,
    ) -> Self {
        Self {
            file,
            root_cipher,
            cipher,
            shape: root.shape,
            commit: AtomicU64::new(root.commit),
            progress: Mutex::new(Progress {
                root,
                publishing: None,
                rewrite: false,
            }),
            unsettled: RwLock::default(),
        }
    }

    /// Open a container at its newest complete commit. A writable one is
    /// left with everything that commit consists of durable: after a
    /// restart, what is read here may exist in the page cache only.
    pub(crate) fn open(
        file: Arc<dyn BackingFile>,
        root_cipher: Arc<dyn PageCipher>,
        cipher: Arc<dyn PageCipher>,
        roots: root::Roots,
        writable: bool,
    ) -> io::Result<Self> {
        let root = roots.current;
        let shape = root.shape;
        let find = |commit| group::find(&*file, &*cipher, &shape, commit);
        let expected = Group {
            id: root.group,
            pages: root.group_pages,
        };
        let last = match find(root.commit)? {
            Found::Complete(group, pages) if group == expected => pages,
            _ => {
                return Err(corrupt(format!(
                    "the container's last commit {} is damaged",
                    root.commit
                )))
            }
        };
        // A complete newer group is a commit whose root the crash, or later
        // damage, took away.
        let next = match find(root.commit + 1)? {
            Found::Complete(group, pages) => Some((group, pages)),
            Found::Partial if roots.other_missing => {
                return Err(corrupt(format!(
                    "a commit after {} was made and is damaged",
                    root.commit
                )))
            }
            Found::Earlier | Found::Partial => None,
        };
        let store = Self::new(file, root_cipher, cipher, root);
        if writable {
            store.repeat_root(&root)?;
            store.place(&last)?;
        }
        *store.unsettled.write() = Arc::new(last);
        if let Some((group, pages)) = next {
            let root = Root {
                commit: root.commit + 1,
                group: group.id,
                group_pages: group.pages,
                ..root
            };
            if writable {
                group::rewrite(&*store.file, &shape, root.commit, group)?;
                store.file.sync_data()?;
                store.publish(&root)?;
                store.commit.store(root.commit, Ordering::Release);
                store.place(&pages)?;
            } else {
                store.commit.store(root.commit, Ordering::Release);
                Arc::make_mut(&mut store.unsettled.write()).extend(pages);
            }
            store.progress.lock().root = root;
        }
        if writable {
            store.file.sync_data()?;
            *store.unsettled.write() = Arc::default();
        }
        Ok(store)
    }

    /// Write both copies of `root`, unchanged where they are valid.
    fn repeat_root(&self, root: &Root) -> io::Result<()> {
        let sealed = root.seal(&*self.root_cipher)?;
        for (place, sealed) in root::places(root.commit, self.shape.total_pages)
            .into_iter()
            .zip(sealed)
        {
            let valid = root::read(&*self.file, &*self.root_cipher, place)?;
            let bytes = match valid {
                Some((bytes, found)) if found == *root => bytes,
                _ => sealed,
            };
            self.file.write_at(place * PAGE as u64, &bytes)?;
        }
        self.file.sync_data()
    }

    /// Make `root` the current one, durably.
    fn publish(&self, root: &Root) -> io::Result<()> {
        let sealed = root.seal(&*self.root_cipher)?;
        for (place, bytes) in root::places(root.commit, self.shape.total_pages)
            .into_iter()
            .zip(sealed)
        {
            self.file.write_at(place * PAGE as u64, &bytes)?;
        }
        self.file.sync_data()
    }

    /// Write `pages` to their places, without a sync.
    fn place(&self, pages: &Pages) -> io::Result<()> {
        let mut writer = Writer::new(&*self.file, &*self.cipher);
        let sequence = self.commit.load(Ordering::Acquire);
        for (id, data) in pages {
            let label = Label {
                kind: Kind::Data,
                id: *id,
                sequence,
            };
            writer.put(self.shape.homes() + id, label, &data.0)?;
        }
        writer.flush()
    }
}

impl Store for Fixed {
    fn read(
        &self,
        first: u64,
        count: usize,
        sink: &mut dyn FnMut(usize, &[u8; DATA]),
    ) -> io::Result<()> {
        let unsettled = self.unsettled.read().clone();
        let wanted = first..first + count as u64;
        if unsettled.range(wanted.clone()).count() == count {
            for (at, id) in wanted.enumerate() {
                sink(at, &unsettled[&id].0);
            }
            return Ok(());
        }
        let mut buffer = vec![0; count * PAGE];
        let home = self.shape.homes() + first;
        self.file.read_at(home * PAGE as u64, &mut buffer)?;
        for ((at, id), frame) in wanted.enumerate().zip(buffer.as_chunks_mut::<PAGE>().0) {
            if let Some(data) = unsettled.get(&id) {
                sink(at, &data.0);
                continue;
            }
            let (label, data) = page::open(&*self.cipher, home + at as u64, frame)?;
            if (label.kind, label.id) != (Kind::Data, id) {
                return Err(corrupt("another page in a container page's place"));
            }
            if label.sequence > self.commit.load(Ordering::Acquire) {
                return Err(corrupt("a container page is newer than its last commit"));
            }
            sink(at, data);
        }
        Ok(())
    }

    fn commit(&self, pages: &Arc<Pages>) -> io::Result<()> {
        let mut progress = self.progress.lock();
        if let Some(root) = progress.publishing {
            self.publish(&root)?;
            // Its pages were never written to their places. They are in
            // `pages` again, or nothing refers to them any more.
            progress.root = root;
            progress.publishing = None;
            self.commit.store(root.commit, Ordering::Release);
        }
        if progress.rewrite {
            let unsettled = self.unsettled.read().clone();
            self.place(&unsettled)?;
        }
        // Until a sync succeeds, the unsettled places may be lost with it.
        progress.rewrite = true;
        let commit = progress.root.commit + 1;
        let group = group::write(&*self.file, &*self.cipher, &self.shape, commit, pages)?;
        self.file.sync_data()?;
        progress.rewrite = false;
        *self.unsettled.write() = Arc::default();
        let root = Root {
            commit,
            group: group.id,
            group_pages: group.pages,
            ..progress.root
        };
        progress.publishing = Some(root);
        self.publish(&root)?;
        progress.publishing = None;
        progress.root = root;
        self.commit.store(commit, Ordering::Release);
        *self.unsettled.write() = pages.clone();
        if let Err(error) = self.place(pages) {
            // The commit is durable in the log; its pages are read from
            // memory until they are in their places.
            progress.rewrite = true;
            tracing::warn!(%error, "container pages could not be written to their places");
        }
        Ok(())
    }
}
