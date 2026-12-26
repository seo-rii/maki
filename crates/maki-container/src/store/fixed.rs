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
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use maki_backing::{BackingFile, PageCipher};
use parking_lot::{Mutex, RwLock};

use crate::page::{self, corrupt, Kind, Label, PAGE};
use crate::plan::Shape;
use crate::root::{self, Root};

use super::group::{self, Found, Group};
use super::{by_runs, Failed, Pages, Sink, Steps, Store, Writer};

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
            pages: root.group_size,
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
        let mut next = find(root.commit + 1)?;
        if matches!(next, Found::Partial) && roots.before.is_none() {
            return Err(corrupt(format!(
                "a commit after {} was made and is damaged",
                root.commit
            )));
        }
        let store = Self::new(file, root_cipher, cipher, root);
        if writable {
            root::repeat(&*store.file, &*store.root_cipher, &roots)?;
            store.place(&last)?;
            match next {
                Found::Complete(group, _) => {
                    group::rewrite(&*store.file, &shape, root.commit + 1, group)?;
                }
                Found::Earlier(earlier) if roots.before.is_none() => {
                    // repeat overwrites any copy two commits old in the
                    // current root's slots. Restore the preceding root from
                    // its descriptor before replacing it, or a tear would
                    // look like the loss of an acknowledged commit.
                    store.publish(&Root {
                        commit: root.commit - 1,
                        group: earlier.id,
                        group_size: earlier.pages,
                        ..root
                    })?;
                    // Publish the present state under the next number. Only
                    // the current group's pages are used.
                    let group =
                        group::write(&*store.file, &*store.cipher, &shape, root.commit + 1, &last)?;
                    next = Found::Complete(group, last);
                }
                _ => {}
            }
        } else {
            *store.unsettled.write() = Arc::new(last);
        }
        if let Found::Complete(group, pages) = next {
            let root = Root {
                commit: root.commit + 1,
                group: group.id,
                group_size: group.pages,
                ..root
            };
            if writable {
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
        }
        Ok(store)
    }

    /// Make `root` the current one, durably.
    fn publish(&self, root: &Root) -> io::Result<()> {
        root::publish(&*self.file, &*self.root_cipher, root)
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
                origin: [0; 16],
            };
            writer.put(self.shape.homes() + id, label, &data.0)?;
        }
        writer.flush()
    }
}

impl Fixed {
    fn read_homes(&self, first: u64, range: Range<usize>, sink: &mut Sink<'_>) -> io::Result<()> {
        if range.is_empty() {
            return Ok(());
        }
        let home = self.shape.homes() + first;
        let mut buffer = vec![0; range.len() * PAGE];
        self.file
            .read_at((home + range.start as u64) * PAGE as u64, &mut buffer)?;
        for (at, frame) in range.zip(buffer.as_chunks_mut::<PAGE>().0) {
            let id = first + at as u64;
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
}

impl Store for Fixed {
    fn read(&self, wanted: &[Option<u64>], sink: &mut Sink<'_>) -> io::Result<()> {
        let unsettled = self.unsettled.read().clone();
        by_runs(wanted, sink, |first, count, sink| {
            // The home of an unsettled page may be unreadable. Read only
            // the stretches between those pages from disk.
            let mut start = 0;
            for (&id, data) in unsettled.range(first..first + count as u64) {
                let at = (id - first) as usize;
                self.read_homes(first, start..at, sink)?;
                sink(at, &data.0);
                start = at + 1;
            }
            self.read_homes(first, start..count, sink)
        })
    }

    fn commit(&self, pages: &Arc<Pages>, _: &Steps<'_>) -> Result<(), Failed> {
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
            group_size: group.pages,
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
