//! [`InterceptBacking`]: a backing that forwards every [`Backing`] and
//! [`BackingFile`] method to the backing it wraps and runs a test's hook
//! before each file operation.
//!
//! The crash model's fault hook can only fail an operation, and it runs
//! under the model's lock, so a test that must hold an operation back (a
//! gate, a delay) or fail a read wraps the backing. Hand-written wrappers
//! forwarded only the methods their test called, so every trait method
//! with a default (hole punching, `sync_all`, free space, the writer
//! release) silently took the default behind them, and the code under test
//! ran with a different backing contract than the wrapped one. This
//! wrapper forwards every method, so only the hook differs; its unit test
//! calls each method through it.

use std::io;
use std::sync::Arc;

use maki_backing::{Backing, BackingFile, Barrier, FileOwner, VolumeLock, WitnessAnswer};
use parking_lot::RwLock;

/// One file operation, as the hook sees it before it is forwarded.
#[derive(Debug)]
pub enum FileOp<'a> {
    ReadAt {
        path: &'a str,
        offset: u64,
        len: usize,
    },
    WriteAt {
        path: &'a str,
        offset: u64,
        data: &'a [u8],
    },
    SetLen {
        path: &'a str,
        len: u64,
    },
    AllocateRange {
        path: &'a str,
        offset: u64,
        len: u64,
    },
    PunchHole {
        path: &'a str,
        offset: u64,
        len: u64,
    },
    /// A hint, dropped if the hook fails it.
    DropCached {
        path: &'a str,
        offset: u64,
        len: u64,
    },
    /// A hint, dropped if the hook fails it.
    WillRead {
        path: &'a str,
        offset: u64,
        len: u64,
    },
    /// `len` and `is_empty`.
    Len {
        path: &'a str,
    },
    SyncData {
        path: &'a str,
    },
    SyncAll {
        path: &'a str,
    },
    Owner {
        path: &'a str,
    },
    SetOwner {
        path: &'a str,
        owner: FileOwner,
    },
}

/// Runs before a file operation, outside every lock of the wrapper: it may
/// block (a gate, a delay) or fail the operation, which is then not
/// forwarded.
pub type FileHook = Arc<dyn Fn(&FileOp<'_>) -> io::Result<()> + Send + Sync>;

type HookSlot = Arc<RwLock<Option<FileHook>>>;

fn run(hook: &HookSlot, op: &FileOp<'_>) -> io::Result<()> {
    // Cloned out so the hook runs without the slot's lock held.
    let hook = hook.read().clone();
    hook.map_or(Ok(()), |hook| hook(op))
}

/// Forwards every method to `inner`, running the file hook first.
pub struct InterceptBacking<B> {
    inner: B,
    hook: HookSlot,
}

impl<B: Backing> InterceptBacking<B> {
    pub fn new(inner: B) -> Self {
        Self {
            inner,
            hook: HookSlot::default(),
        }
    }

    /// The wrapped backing (to crash it or set its own fault hook).
    pub fn inner(&self) -> &B {
        &self.inner
    }

    /// Install or remove the hook; files opened earlier use it too.
    pub fn set_file_hook(&self, hook: Option<FileHook>) {
        *self.hook.write() = hook;
    }
}

impl<B: Backing + Default> Default for InterceptBacking<B> {
    fn default() -> Self {
        Self::new(B::default())
    }
}

struct InterceptFile {
    inner: Arc<dyn BackingFile>,
    path: String,
    hook: HookSlot,
}

impl BackingFile for InterceptFile {
    fn slot_cipher(&self) -> Option<(&dyn maki_backing::MetadataCipher, &str)> {
        self.inner.slot_cipher()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let path = &self.path;
        let len = buf.len();
        run(&self.hook, &FileOp::ReadAt { path, offset, len })?;
        self.inner.read_at(offset, buf)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let path = &self.path;
        run(&self.hook, &FileOp::WriteAt { path, offset, data })?;
        self.inner.write_at(offset, data)
    }

    fn replace_contents(&self, data: &[u8]) -> io::Result<()> {
        // Keep both existing fault hooks, but let the wrapped file perform
        // the replacement. A framed file may refuse a separate resize.
        let path = &self.path;
        let len = data.len() as u64;
        run(&self.hook, &FileOp::SetLen { path, len })?;
        run(
            &self.hook,
            &FileOp::WriteAt {
                path,
                offset: 0,
                data,
            },
        )?;
        self.inner.replace_contents(data)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        run(
            &self.hook,
            &FileOp::SetLen {
                path: &self.path,
                len,
            },
        )?;
        self.inner.set_len(len)
    }

    fn allocate_range(&self, offset: u64, len: u64) -> io::Result<()> {
        let path = &self.path;
        run(&self.hook, &FileOp::AllocateRange { path, offset, len })?;
        self.inner.allocate_range(offset, len)
    }

    fn punch_hole(&self, offset: u64, len: u64) -> io::Result<()> {
        let path = &self.path;
        run(&self.hook, &FileOp::PunchHole { path, offset, len })?;
        self.inner.punch_hole(offset, len)
    }

    fn drop_cached(&self, offset: u64, len: u64) {
        let path = &self.path;
        if run(&self.hook, &FileOp::DropCached { path, offset, len }).is_ok() {
            self.inner.drop_cached(offset, len);
        }
    }

    fn will_read(&self, offset: u64, len: u64) {
        let path = &self.path;
        if run(&self.hook, &FileOp::WillRead { path, offset, len }).is_ok() {
            self.inner.will_read(offset, len);
        }
    }

    fn len(&self) -> io::Result<u64> {
        run(&self.hook, &FileOp::Len { path: &self.path })?;
        self.inner.len()
    }

    fn is_empty(&self) -> io::Result<bool> {
        run(&self.hook, &FileOp::Len { path: &self.path })?;
        self.inner.is_empty()
    }

    fn sync_data(&self) -> io::Result<()> {
        run(&self.hook, &FileOp::SyncData { path: &self.path })?;
        self.inner.sync_data()
    }

    fn sync_all(&self) -> io::Result<()> {
        run(&self.hook, &FileOp::SyncAll { path: &self.path })?;
        self.inner.sync_all()
    }

    fn owner(&self) -> io::Result<Option<FileOwner>> {
        run(&self.hook, &FileOp::Owner { path: &self.path })?;
        self.inner.owner()
    }

    fn set_owner(&self, owner: FileOwner) -> io::Result<()> {
        let path = &self.path;
        run(&self.hook, &FileOp::SetOwner { path, owner })?;
        self.inner.set_owner(owner)
    }
}

impl<B: Backing> Backing for InterceptBacking<B> {
    fn metadata_cipher(&self) -> Option<&dyn maki_backing::MetadataCipher> {
        self.inner.metadata_cipher()
    }

    fn has_independent_file_syncs(&self) -> bool {
        self.inner.has_independent_file_syncs()
    }

    fn begin_barrier(&self) -> Box<dyn Barrier + '_> {
        self.inner.begin_barrier()
    }

    fn check_freshness(&self) -> io::Result<()> {
        self.inner.check_freshness()
    }

    fn has_freshness_authority(&self) -> bool {
        self.inner.has_freshness_authority()
    }

    fn release_writer(&self) -> io::Result<()> {
        self.inner.release_writer()
    }

    fn session_stopped(&self) -> Option<String> {
        self.inner.session_stopped()
    }

    fn ask_witness_again(&self) -> WitnessAnswer {
        self.inner.ask_witness_again()
    }

    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        Ok(Arc::new(InterceptFile {
            inner: self.inner.open(path, create)?,
            path: path.to_string(),
            hook: self.hook.clone(),
        }))
    }

    fn exists(&self, path: &str) -> io::Result<bool> {
        self.inner.exists(path)
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        self.inner.remove(path)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }

    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.inner.list(dir)
    }

    fn list_skipping_non_utf8(&self, dir: &str) -> io::Result<Vec<String>> {
        self.inner.list_skipping_non_utf8(dir)
    }

    fn sync_dir(&self, dir: &str) -> io::Result<()> {
        self.inner.sync_dir(dir)
    }

    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock(path)
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn try_lock_shared_existing(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock_shared_existing(path)
    }

    fn free_bytes(&self) -> io::Result<Option<u64>> {
        self.inner.free_bytes()
    }

    fn directory_owner(&self, dir: &str) -> io::Result<Option<FileOwner>> {
        self.inner.directory_owner(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    type Calls = Arc<Mutex<Vec<&'static str>>>;

    /// Overrides every method of both traits with one that records its
    /// name and answers something no default does.
    #[derive(Default)]
    struct Recording(Calls);

    struct RecordingFile(Calls);

    struct Lock;
    impl VolumeLock for Lock {}
    impl Barrier for Lock {
        fn finish(self: Box<Self>) -> io::Result<()> {
            Err(odd())
        }
    }

    fn odd() -> io::Error {
        io::Error::other("recorded")
    }

    impl BackingFile for RecordingFile {
        fn read_at(&self, _: u64, _: &mut [u8]) -> io::Result<()> {
            self.0.lock().push("read_at");
            Ok(())
        }
        fn write_at(&self, _: u64, _: &[u8]) -> io::Result<()> {
            self.0.lock().push("write_at");
            Ok(())
        }
        fn set_len(&self, _: u64) -> io::Result<()> {
            self.0.lock().push("set_len");
            Ok(())
        }
        fn replace_contents(&self, _: &[u8]) -> io::Result<()> {
            self.0.lock().push("replace_contents");
            Ok(())
        }
        fn allocate_range(&self, _: u64, _: u64) -> io::Result<()> {
            self.0.lock().push("allocate_range");
            Err(odd())
        }
        fn punch_hole(&self, _: u64, _: u64) -> io::Result<()> {
            self.0.lock().push("punch_hole");
            Ok(())
        }
        fn drop_cached(&self, _: u64, _: u64) {
            self.0.lock().push("drop_cached");
        }
        fn will_read(&self, _: u64, _: u64) {
            self.0.lock().push("will_read");
        }
        fn len(&self) -> io::Result<u64> {
            self.0.lock().push("len");
            Ok(7)
        }
        fn is_empty(&self) -> io::Result<bool> {
            self.0.lock().push("is_empty");
            Ok(true)
        }
        fn sync_data(&self) -> io::Result<()> {
            self.0.lock().push("sync_data");
            Ok(())
        }
        fn sync_all(&self) -> io::Result<()> {
            self.0.lock().push("sync_all");
            Err(odd())
        }
        fn owner(&self) -> io::Result<Option<FileOwner>> {
            self.0.lock().push("owner");
            Ok(Some(FileOwner { uid: 1, gid: 2 }))
        }
        fn set_owner(&self, _: FileOwner) -> io::Result<()> {
            self.0.lock().push("set_owner");
            Ok(())
        }
    }

    impl Backing for Recording {
        fn has_independent_file_syncs(&self) -> bool {
            self.0.lock().push("has_independent_file_syncs");
            true
        }

        fn begin_barrier(&self) -> Box<dyn Barrier + '_> {
            self.0.lock().push("begin_barrier");
            Box::new(Lock)
        }

        fn check_freshness(&self) -> io::Result<()> {
            self.0.lock().push("check_freshness");
            Err(odd())
        }
        fn has_freshness_authority(&self) -> bool {
            self.0.lock().push("has_freshness_authority");
            false
        }
        fn release_writer(&self) -> io::Result<()> {
            self.0.lock().push("release_writer");
            Err(odd())
        }
        fn session_stopped(&self) -> Option<String> {
            self.0.lock().push("session_stopped");
            Some("stopped".into())
        }
        fn ask_witness_again(&self) -> WitnessAnswer {
            self.0.lock().push("ask_witness_again");
            WitnessAnswer::Selects
        }
        fn open(&self, _: &str, _: bool) -> io::Result<Arc<dyn BackingFile>> {
            self.0.lock().push("open");
            Ok(Arc::new(RecordingFile(self.0.clone())))
        }
        fn exists(&self, _: &str) -> io::Result<bool> {
            self.0.lock().push("exists");
            Ok(true)
        }
        fn remove(&self, _: &str) -> io::Result<()> {
            self.0.lock().push("remove");
            Ok(())
        }
        fn rename(&self, _: &str, _: &str) -> io::Result<()> {
            self.0.lock().push("rename");
            Ok(())
        }
        fn create_dir_all(&self, _: &str) -> io::Result<()> {
            self.0.lock().push("create_dir_all");
            Ok(())
        }
        fn list(&self, _: &str) -> io::Result<Vec<String>> {
            self.0.lock().push("list");
            Ok(Vec::new())
        }
        fn list_skipping_non_utf8(&self, _: &str) -> io::Result<Vec<String>> {
            self.0.lock().push("list_skipping_non_utf8");
            Ok(vec!["kept".into()])
        }
        fn sync_dir(&self, _: &str) -> io::Result<()> {
            self.0.lock().push("sync_dir");
            Ok(())
        }
        fn try_lock(&self, _: &str) -> io::Result<Box<dyn VolumeLock>> {
            self.0.lock().push("try_lock");
            Ok(Box::new(Lock))
        }
        fn is_read_only(&self) -> bool {
            self.0.lock().push("is_read_only");
            true
        }
        fn try_lock_shared_existing(&self, _: &str) -> io::Result<Box<dyn VolumeLock>> {
            self.0.lock().push("try_lock_shared_existing");
            Ok(Box::new(Lock))
        }
        fn free_bytes(&self) -> io::Result<Option<u64>> {
            self.0.lock().push("free_bytes");
            Ok(Some(9))
        }
        fn directory_owner(&self, _: &str) -> io::Result<Option<FileOwner>> {
            self.0.lock().push("directory_owner");
            Ok(Some(FileOwner { uid: 3, gid: 4 }))
        }
    }

    /// Every method of both traits reaches the wrapped backing, with its
    /// answer: a method left to its default would answer the default and
    /// never be recorded. A method added to either trait must be added to
    /// the wrapper, `Recording` and this list.
    #[test]
    fn every_method_is_forwarded() {
        let recording = Recording::default();
        let calls = recording.0.clone();
        let backing = InterceptBacking::new(recording);
        let owner = FileOwner { uid: 1, gid: 2 };

        assert!(backing.check_freshness().is_err());
        assert!(!backing.has_freshness_authority());
        assert!(backing.has_independent_file_syncs());
        assert!(backing.begin_barrier().finish().is_err());
        assert!(backing.release_writer().is_err());
        assert_eq!(backing.session_stopped().as_deref(), Some("stopped"));
        assert!(matches!(
            backing.ask_witness_again(),
            WitnessAnswer::Selects
        ));
        let file = backing.open("f", true).unwrap();
        assert!(backing.exists("f").unwrap());
        backing.remove("f").unwrap();
        backing.rename("f", "g").unwrap();
        backing.create_dir_all("d").unwrap();
        assert!(backing.list("").unwrap().is_empty());
        assert_eq!(backing.list_skipping_non_utf8("").unwrap(), ["kept"]);
        backing.sync_dir("").unwrap();
        backing.try_lock("l").unwrap();
        assert!(backing.is_read_only());
        backing.try_lock_shared_existing("l").unwrap();
        assert_eq!(backing.free_bytes().unwrap(), Some(9));
        assert_eq!(
            backing.directory_owner("").unwrap(),
            Some(FileOwner { uid: 3, gid: 4 })
        );

        file.read_at(0, &mut [0; 2]).unwrap();
        file.write_at(0, &[1; 2]).unwrap();
        file.set_len(2).unwrap();
        file.replace_contents(&[2, 4]).unwrap();
        assert!(file.allocate_range(0, 2).is_err());
        file.punch_hole(0, 2).unwrap();
        file.drop_cached(0, 1);
        file.will_read(0, 1);
        assert_eq!(file.len().unwrap(), 7);
        assert!(file.is_empty().unwrap());
        file.sync_data().unwrap();
        assert!(file.sync_all().is_err());
        assert_eq!(file.owner().unwrap(), Some(owner));
        file.set_owner(owner).unwrap();

        assert_eq!(
            *calls.lock(),
            [
                "check_freshness",
                "has_freshness_authority",
                "has_independent_file_syncs",
                "begin_barrier",
                "release_writer",
                "session_stopped",
                "ask_witness_again",
                "open",
                "exists",
                "remove",
                "rename",
                "create_dir_all",
                "list",
                "list_skipping_non_utf8",
                "sync_dir",
                "try_lock",
                "is_read_only",
                "try_lock_shared_existing",
                "free_bytes",
                "directory_owner",
                "read_at",
                "write_at",
                "set_len",
                "replace_contents",
                "allocate_range",
                "punch_hole",
                "drop_cached",
                "will_read",
                "len",
                "is_empty",
                "sync_data",
                "sync_all",
                "owner",
                "set_owner",
            ]
        );
    }

    /// The hook sees each file operation, also on a file opened before it
    /// was installed, and an error from it fails the operation without
    /// forwarding it.
    #[test]
    fn the_hook_runs_before_each_file_operation_and_can_fail_it() {
        let recording = Recording::default();
        let calls = recording.0.clone();
        let backing = InterceptBacking::new(recording);
        let file = backing.open("f", true).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        backing.set_file_hook(Some(Arc::new(move |op| {
            log.lock().push(format!("{op:?}"));
            match op {
                FileOp::SyncData { .. } => Err(io::Error::other("hooked")),
                _ => Ok(()),
            }
        })));
        file.write_at(4, &[1, 2]).unwrap();
        file.replace_contents(&[3]).unwrap();
        assert_eq!(file.sync_data().unwrap_err().to_string(), "hooked");
        backing.set_file_hook(None);
        file.sync_data().unwrap();
        assert_eq!(
            *seen.lock(),
            [
                r#"WriteAt { path: "f", offset: 4, data: [1, 2] }"#,
                r#"SetLen { path: "f", len: 1 }"#,
                r#"WriteAt { path: "f", offset: 0, data: [3] }"#,
                r#"SyncData { path: "f" }"#,
            ]
        );
        assert_eq!(
            *calls.lock(),
            ["open", "write_at", "replace_contents", "sync_data"]
        );
    }
}
