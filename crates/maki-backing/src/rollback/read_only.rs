//! A read-only view of a rollback-protected backing, for the commands that
//! only read a volume (`maki check`, `maki check --deep`, `maki volume
//! inspect`, and `maki volume snapshot`, which copies a remote volume's
//! current generation through it: [`ReadOnlyRollbackBacking::snapshot_remote`]).
//!
//! Opening a protected backing to write makes what it authenticated durable
//! before a writer resumes: [`RollbackBacking::open`] re-dirties and syncs
//! every committed page, rewrites the selected manifest and the format
//! marker, reserves storage and publishes the witness anchor again, and
//! [`RollbackBacking::open_remote`] claims a writer at the authority and
//! copies the current generation into a namespace of its own. Each holds
//! its locks exclusively. A command that only reads needs none of that.
//!
//! [`ReadOnlyRollbackBacking`] performs the same authentication: the format
//! marker; the manifest the witness selects, exact and canonical, of the
//! witness's identity and generation, in a slot of its capacity's size; the
//! arena's size; and every committed page against its digest. It creates,
//! writes, syncs and removes nothing, below the backing root and in the
//! witness directory. It takes the locks that keep a writer out shared, never
//! creating them, before it reads anything but a remote root's format marker:
//! no writer runs while it is open, other readers are admitted, and a lock
//! file that is missing refuses the open. It asks a remote authority only to
//! inspect, and writes no operation guard. What it reads after opening is
//! authenticated again on every read against the manifest it read. A local
//! witness is read again before every operation, as a writer's view reads
//! it. A remote authority is asked again whenever the view's user asks
//! ([`Backing::check_freshness`]), which a command does once, before it
//! reports what it read: one inspection, however much it read, where a
//! writer's view sends one before every operation (see
//! [`ReadOnlyRollbackBacking::open_remote`] for why that keeps the rule). A
//! change stops the view for good. What it reads may exist only in the page
//! cache, which a check through it says ([`Backing::is_read_only`]).

use std::fmt;

use super::*;
use crate::remote_witness::{Descriptor, Phase, Record, Rpc};
use crate::WitnessAnswer;

use super::gc::OPERATION_LOCK;

/// A rollback-protected backing opened only to read (see the module
/// documentation). Every change is refused with `ReadOnlyFilesystem`.
pub struct ReadOnlyRollbackBacking {
    view: Arc<View>,
}

struct View {
    manifest: Manifest,
    arena: Arc<dyn BackingFile>,
    witness: Mutex<Freshness>,
    /// Why the view stopped, recorded once.
    stopped: OnceLock<String>,
    /// The witness's answer that stopped the view, or that it gave when it
    /// was asked again after a stop of another kind; reported in preference
    /// to [`Self::stopped`].
    answered: OnceLock<String>,
    /// The shared locks that keep a writer out while the view is open.
    _locks: Vec<Box<dyn VolumeLock>>,
    /// Whether a stop is logged as a read-only session's: not for the view a
    /// writable open reads before its claim ([`Freshness::BeforeClaim`]).
    logs_stop: bool,
}

/// What tells the view whether the witness still selects what it read.
enum Freshness {
    /// A local witness opened read-only ([`FileWitness::open_read_only`]),
    /// read again before every operation.
    Local(FileWitness),
    /// The remote authority, and its record when the view was opened, asked
    /// again only when the view's user asks ([`Backing::check_freshness`]).
    Remote {
        rpc: Arc<dyn Rpc>,
        record: Record,
        root: Arc<FileBacking>,
    },
    /// Nothing to ask: the view reads the authority's current generation for
    /// a writable open that has not claimed a writer yet
    /// ([`RollbackBacking::open_remote_checked`]). That open holds the root's
    /// operation lock exclusively, which keeps every other operation that
    /// changes the root out, and found the authority released, so no session
    /// writes the namespace that holds the generation; the claim it sends
    /// next carries the record it inspected, so a change in between refuses
    /// the claim.
    BeforeClaim,
}

impl Freshness {
    /// Whether every operation asks the witness first. Only a local witness
    /// is: reading it costs a file read, asking a remote authority a
    /// connection.
    fn before_every_operation(&self) -> bool {
        matches!(self, Self::Local(_))
    }

    fn verify_current(&self) -> io::Result<()> {
        match self {
            Self::Local(witness) => witness.verify_current(),
            Self::Remote { rpc, record, .. } => {
                if remote::inspect(rpc.as_ref())? != *record {
                    return Err(invalid(
                        "the remote authority changed after the backing was opened read-only",
                    ));
                }
                Ok(())
            }
            Self::BeforeClaim => Ok(()),
        }
    }

    /// As [`Witness::stops_session`] decides for a writer's session.
    fn stops_view(&self, error: &io::Error) -> bool {
        match self {
            Self::Local(witness) => witness.is_poisoned(),
            Self::Remote { .. } => crate::remote_witness::stops_remote_session(error),
            Self::BeforeClaim => false,
        }
    }
}

fn read_only() -> io::Error {
    io::Error::new(
        io::ErrorKind::ReadOnlyFilesystem,
        "read-only rollback-protected backing view",
    )
}

/// What a lock file that a read-only open does not find means.
#[derive(Clone, Copy)]
enum Missing {
    /// An open where the backing can be written creates it: a local root's
    /// `rollback.lock` and a witness directory's `witness.lock`.
    Recreated,
    /// A remote root's operation lock. A writable open creates it too, but
    /// so does every operation that changes a remote root, its creation
    /// included ([`OperationGuard`](super::gc::OperationGuard)): a root
    /// without it is either a live root whose file was removed or a copy
    /// made by a tool that left lock files out, and nothing in the root tells
    /// the two apart (a copy of the files holds the root's
    /// `remote.enrollment`, if it has one, too). A writable open of a copy that holds the
    /// authority's current generation moves the volume onto it.
    LiveRootOrCopy,
    /// No open creates it: the `rollback.lock` of a remote root's current
    /// namespace. The writer that forks a namespace creates its lock before
    /// the authority names it, and a writable open forks a new namespace
    /// rather than open the current one ([`RollbackBacking::open_remote`]).
    /// A root whose current namespace lacks it is a copy of that namespace,
    /// such as a snapshot destination ([`RollbackBacking::snapshot_remote`]),
    /// and a writable open of the copy claims a writer and forks the current
    /// generation there, which moves the volume onto it.
    NotTheLiveRoot,
}

/// `error`, met taking the lock file `name` shared, in words that say what
/// it means for a read-only open. `holder` says who holds the lock when it
/// is held, `missing` what it means when it is missing.
fn shared_lock_refusal(error: io::Error, name: &str, holder: &str, missing: Missing) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock => io::Error::new(
            error.kind(),
            format!(
                "{name} is held by another process ({holder}), and a read-only open does not \
                 run beside it: detach the volume or let that command finish, then run this one \
                 again"
            ),
        ),
        io::ErrorKind::NotFound => io::Error::new(
            error.kind(),
            format!(
                "{name} is missing, and a read-only open cannot create it: without it a writer \
                 could start while the backing is read, so the backing is refused before its \
                 manifest or any of its pages is read{}",
                match missing {
                    Missing::Recreated => {
                        " (opening the backing where it can be written recreates the file)"
                    }
                    Missing::LiveRootOrCopy => {
                        ". Every operation that changes a remote root, its creation included, \
                         creates this file, so this root is either the volume's live root with \
                         the file removed or a copy made by a tool that left lock files out: if \
                         it is the volume's live root, opening it where it can be written \
                         recreates the file; do not attach a copy or open it to write, which \
                         would claim a writer at the authority and move the volume onto the copy"
                    }
                    Missing::NotTheLiveRoot => {
                        ". A writer creates its namespace's lock before the authority names the \
                         namespace, so this root is probably not the volume's live root but a \
                         copy of its current namespace, such as a `maki volume snapshot` \
                         destination: do not attach it or open it to write, which would claim a \
                         writer at the authority and move the volume onto this copy (its own \
                         root would then no longer hold the authority's current generation)"
                    }
                }
            ),
        ),
        _ => error,
    }
}

/// What a remote open reports when the authority's record changed while it
/// opened.
fn changed_while_opening() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "the remote authority changed while the backing was opened read-only: run the command \
         again",
    )
}

/// `error`, which a remote open met after it read the authority's `record`
/// and before it could be opened, as the open reports it. The authority is
/// asked once more first, as a command asks it before it reports what it
/// read: if its record changed meanwhile, that is reported instead, since
/// what the open found may no longer be the volume's state. If it cannot be
/// asked, `error` is reported, saying so.
fn asked_again(rpc: &dyn Rpc, record: &Record, error: io::Error) -> io::Error {
    match remote::inspect(rpc) {
        Ok(current) if current == *record => error,
        Ok(_) => changed_while_opening(),
        Err(asked) => io::Error::new(
            error.kind(),
            format!(
                "{error}; the remote authority could not be asked again whether it still selects \
                 what was read: {asked}"
            ),
        ),
    }
}

/// Who holds a local backing's or witness's lock exclusively.
const LOCAL_WRITER: &str = "an attached volume, or a command that opened the backing to write";

impl ReadOnlyRollbackBacking {
    /// Open the local rollback-protected backing at `root`, with its witness
    /// directory `witness`, only to read it. Neither directory is created:
    /// one that is missing, is not a directory or cannot be opened is
    /// refused with its setting, as [`RollbackBacking::open`] refuses it.
    pub fn open(root: &Path, witness: &Path) -> io::Result<Self> {
        if cfg!(target_os = "linux") {
            configured::BACKING_ROOT.reachable(root)?;
            configured::WITNESS_ROOT.reachable(witness)?;
        }
        independent_paths(root, witness)?;
        Self::open_on(
            Arc::new(FileBacking::read_only(root)?),
            Arc::new(FileBacking::read_only(witness)?),
        )
    }

    /// [`Self::open`] over read-only views of a backing and of its witness
    /// directory that the caller hosts. The caller answers for what the
    /// path form checks: that the witness is independent of the backing.
    #[doc(hidden)]
    pub fn open_on(disk: Arc<dyn Backing>, witness: Arc<dyn Backing>) -> io::Result<Self> {
        // Both locks are held before anything in either directory is read.
        // A writer takes them in this order too, and holds both for its
        // whole session.
        let disk_lock = disk
            .try_lock_shared_existing(LOCK)
            .map_err(|error| shared_lock_refusal(error, LOCK, LOCAL_WRITER, Missing::Recreated))?;
        let witness_lock = FileWitness::lock_read_only(witness.as_ref(), |error| {
            shared_lock_refusal(
                error,
                "the witness directory's witness.lock",
                LOCAL_WRITER,
                Missing::Recreated,
            )
        })?;
        let listed = witness.clone();
        open_marker(disk.as_ref(), move || listed.list(""))?;
        let witness = FileWitness::open_read_only(witness, witness_lock)?;
        let (_, manifest) = select_manifest(disk.as_ref(), witness.anchor())?;
        let arena = open_arena(disk.as_ref(), &manifest)?;
        authenticate_pages(arena.as_ref(), &manifest)?;
        Ok(Self::assemble(
            manifest,
            arena,
            Freshness::Local(witness),
            vec![disk_lock],
        ))
    }

    /// Open the remote rollback-protected backing at `root`, whose
    /// authority `rpc` reaches, only to read the authority's current
    /// generation where it is: in the namespace the authority names. The
    /// authority is sent only inspections.
    ///
    /// Only the root's format marker, which says whether it is a remote
    /// root, is read before the root's operation lock is taken shared,
    /// which keeps out every operation that changes the root (an attach
    /// while it opens, a takeover, a restore, a snapshot, GC, an
    /// enrollment). The first inspection names the current namespace, whose
    /// lock, which its writer holds while the volume is attached, is taken
    /// shared next. The authority's record is read again once both are
    /// held, and must not have changed; only then is the namespace read.
    ///
    /// After that the authority is asked again only by
    /// [`Backing::check_freshness`], not before every operation as a
    /// writer's view asks it, and a record that differs from the one read
    /// here stops the view. A command that reports what it read calls it
    /// once it has read everything. That proves what asking before every
    /// operation proves: the two locks keep every operation that changes the
    /// root out for as long as the view is open, every read is authenticated
    /// against the manifest read here, and the authority's record never takes
    /// an earlier value again (every claim raises the fence, an activation
    /// or a release moves the phase on within it, an advance raises the
    /// generation), so a record that is the same at the end was the same at
    /// every read in between. A failure the open meets once it has read the
    /// record twice (the current generation not found or not authenticated)
    /// is reported only after the authority has been asked once more, and a
    /// record that changed meanwhile is reported instead.
    pub fn open_remote(root: &Path, rpc: Arc<dyn Rpc>) -> io::Result<Self> {
        Self::open_remote_with_page_check(root, rpc, true)
    }

    fn open_remote_with_page_check(
        root: &Path,
        rpc: Arc<dyn Rpc>,
        check_pages: bool,
    ) -> io::Result<Self> {
        let disk = remote::backup_root(root, remote::RootDirectory::Backing)?;
        let operation = disk
            .try_lock_shared_existing(OPERATION_LOCK)
            .map_err(|error| {
                shared_lock_refusal(
                    error,
                    OPERATION_LOCK,
                    "an operation that changes the root: an attach while it opens, a takeover, \
                     a restore, a snapshot, GC or an enrollment",
                    Missing::LiveRootOrCopy,
                )
            })?;
        let record = remote::inspect(rpc.as_ref())?;
        let current = record
            .current
            .as_ref()
            .ok_or_else(|| invalid("uninitialized remote backing"))?;
        let namespace = remote::scope(disk.clone(), &current.namespace).map_err(|_| {
            invalid("remote authority's current namespace is not valid in this root")
        })?;
        let lock = format!("{}/{LOCK}", current.namespace);
        let writer = match namespace.try_lock_shared_existing(LOCK) {
            Ok(writer) => writer,
            // A root without the current namespace holds no candidate for
            // it: refuse it in attach's words, not as a missing lock.
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && !disk.exists(&current.namespace)? =>
            {
                return Err(remote::not_current(remote::no_witnessed_manifest()))
            }
            Err(error) => {
                return Err(shared_lock_refusal(
                    error,
                    &lock,
                    "the writer session of this namespace: an attached volume, or a command \
                     that opened the volume to write",
                    Missing::NotTheLiveRoot,
                ))
            }
        };
        if remote::inspect(rpc.as_ref())? != record {
            return Err(changed_while_opening());
        }
        let opened = (|| {
            let manifest = remote::holds_current(&disk, &record)?;
            let arena = open_arena(namespace.as_ref(), &manifest)?;
            if check_pages {
                authenticate_pages(arena.as_ref(), &manifest)?;
            }
            Ok((manifest, arena))
        })();
        let (manifest, arena) =
            opened.map_err(|error| asked_again(rpc.as_ref(), &record, error))?;
        Ok(Self::assemble(
            manifest,
            arena,
            Freshness::Remote {
                rpc,
                record,
                root: disk,
            },
            vec![operation, writer],
        ))
    }

    /// A view of `manifest`, the authority's current generation, in its
    /// `namespace`, for a writable open that holds the root's operation lock
    /// exclusively, found the authority released and has not claimed a
    /// writer yet ([`RollbackBacking::open_remote_checked`]). Like every
    /// view it reads only what it is asked for, each page authenticated
    /// against `manifest`; it holds no lock and asks the authority nothing
    /// ([`Freshness::BeforeClaim`]).
    ///
    /// No read-only command runs through it: a page that does not
    /// authenticate stops it, as it stops every view, and the open that
    /// asked refuses with that error, but nothing is logged here.
    pub(super) fn before_claim(namespace: &dyn Backing, manifest: Manifest) -> io::Result<Self> {
        let arena = open_arena(namespace, &manifest)?;
        Ok(Self::assemble(
            manifest,
            arena,
            Freshness::BeforeClaim,
            Vec::new(),
        ))
    }

    fn assemble(
        manifest: Manifest,
        arena: Arc<dyn BackingFile>,
        witness: Freshness,
        locks: Vec<Box<dyn VolumeLock>>,
    ) -> Self {
        Self {
            view: Arc::new(View {
                manifest,
                arena,
                logs_stop: !matches!(witness, Freshness::BeforeClaim),
                witness: Mutex::new(witness),
                stopped: OnceLock::new(),
                answered: OnceLock::new(),
                _locks: locks,
            }),
        }
    }

    /// The logical-page capacity of the authenticated manifest, as
    /// [`RollbackBacking::capacity`] reports it.
    pub fn capacity(&self) -> io::Result<u64> {
        self.view.check()?;
        Ok(self.view.manifest.capacity)
    }

    /// Copy the remote authority's current generation, which this view
    /// read, into the snapshot root `target` (created if it is missing,
    /// otherwise refused unless empty), and return the generation's
    /// descriptor, which the caller keeps apart from the copy. It changes
    /// nothing at the authority or in the volume's root: no claim, no new
    /// namespace, no fence. The view's shared locks keep every operation
    /// that changes the root, and the writer of the namespace, out while it
    /// copies, and every page is authenticated against the manifest. The
    /// authority is asked before the destination is touched, and refused
    /// unless it is released, as the claim a snapshot used to send was; and
    /// once the copy is durable, so a record that changed meanwhile is
    /// never reported as the copy's source.
    pub fn snapshot_remote(&self, target: &Path) -> io::Result<Descriptor> {
        self.copy_remote_snapshot(target, false)
    }

    /// Publish a complete offline snapshot, including its canonical descriptor.
    /// Opening and copying share the source locks; payload pages are checked
    /// in the copy pass and the descriptor is published only after the
    /// complete copy and a final matching answer from the authority.
    pub fn publish_remote_snapshot(
        root: &Path,
        rpc: Arc<dyn Rpc>,
        target: &Path,
    ) -> io::Result<Descriptor> {
        RollbackBacking::check_snapshot_destination(target)?;
        let backing = Self::open_remote_with_page_check(root, rpc, false)?;
        backing.copy_remote_snapshot(target, true)
    }

    fn copy_remote_snapshot(&self, target: &Path, publish: bool) -> io::Result<Descriptor> {
        let (record, root, rpc) = match &*self.view.witness.lock() {
            Freshness::Remote { record, root, rpc } => (record.clone(), root.clone(), rpc.clone()),
            _ => return Err(input("snapshot requires remote witness backing")),
        };
        self.view.ask(true)?;
        if record.phase != Phase::Released {
            return Err(input(format!(
                "the remote authority is not released ({:?}): a writer holds the volume, or \
                 stopped without releasing it; stop the writer, or take the volume over, before \
                 a snapshot",
                record.phase
            )));
        }
        let descriptor = record
            .current
            .as_ref()
            .ok_or_else(|| invalid("uninitialized remote backing"))?;
        remote::with_snapshot_destination(&root, target, |disk| {
            remote::write_snapshot(
                disk,
                descriptor,
                &self.view.manifest,
                self.view.arena.as_ref(),
            )
            .map_err(|error| asked_again(rpc.as_ref(), &record, error))?;
            self.view.ask(true)?;
            if publish {
                crate::remote_witness::write_snapshot_descriptor_to(disk, descriptor)?;
            }
            Ok(())
        })?;
        Ok(descriptor.clone())
    }
}

impl View {
    /// What every operation checks first: refuse it once the view has
    /// stopped, and, with a local witness, stop the view when the witness no
    /// longer selects what it read.
    fn check(&self) -> io::Result<()> {
        self.ask(false)
    }

    /// [`Self::check`], asking a remote authority too when `always`.
    fn ask(&self, always: bool) -> io::Result<()> {
        if self.stopped.get().is_some() {
            return Err(invalid(
                "rollback session stopped; reopen against the independent witness",
            ));
        }
        let witness = self.witness.lock();
        if !always && !witness.before_every_operation() {
            return Ok(());
        }
        if let Err(error) = witness.verify_current() {
            if witness.stops_view(&error) {
                self.answer(&error);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Ask the witness again for a caller that is about to report a failure
    /// ([`Backing::ask_witness_again`]). A view that stopped on what it read
    /// (a page that is missing, short or does not authenticate) asks too: its
    /// stop says nothing about whether the witness still selects what was
    /// read, and a witness that no longer does, or that answers so that a
    /// session stops, becomes the view's stop reason. A view that its
    /// witness stopped asks nothing: that answer is given already. Asking
    /// changes nothing, and the view still holds its locks.
    fn ask_again(&self) -> WitnessAnswer {
        if let Some(answer) = self.answered.get() {
            return WitnessAnswer::Stopped(answer.clone());
        }
        let witness = self.witness.lock();
        match witness.verify_current() {
            Ok(()) => WitnessAnswer::Selects,
            Err(error) if witness.stops_view(&error) => {
                self.answer(&error);
                WitnessAnswer::Stopped(self.reason().unwrap_or_default())
            }
            Err(error) => WitnessAnswer::Unanswered(error),
        }
    }

    /// Why the view stopped: the witness's answer if it gave one, otherwise
    /// what stopped it.
    fn reason(&self) -> Option<String> {
        self.answered.get().or(self.stopped.get()).cloned()
    }

    /// Stop the view on what it read.
    fn stop(&self, cause: &dyn fmt::Display) {
        if self
            .stopped
            .set(format!("rollback session stopped: {cause}"))
            .is_ok()
        {
            self.log(cause);
        }
    }

    /// Stop the view on its witness's answer, `cause`, which from then on is
    /// its stop reason, also when it had stopped on what it read before.
    fn answer(&self, cause: &dyn fmt::Display) {
        let reason = format!("rollback session stopped: {cause}");
        if self.answered.set(reason.clone()).is_ok() {
            let _ = self.stopped.set(reason);
            self.log(cause);
        }
    }

    fn log(&self, cause: &dyn fmt::Display) {
        if self.logs_stop {
            tracing::warn!(
                "read-only rollback session stopped: {cause}; every operation fails until the \
                 volume is opened again against the witness"
            );
        }
    }

    fn node(&self, id: u64) -> io::Result<&Node> {
        self.manifest.files.get(&id).ok_or_else(missing)
    }

    /// The identity of the file `name`.
    fn file(&self, name: &str) -> io::Result<u64> {
        lookup_directory(&self.manifest.entries, path::parent(name))?;
        match self.manifest.entries.get(name) {
            Some(Entry::File(id)) => Ok(*id),
            Some(Entry::Directory) => Err(io::Error::new(io::ErrorKind::IsADirectory, name)),
            None => Err(missing()),
        }
    }

    /// Read and authenticate one committed page, as a writer's view does
    /// ([`read_committed_page`]).
    fn read_page(&self, page: &PageRef, bytes: &mut [u8]) -> io::Result<()> {
        read_committed_page(
            self.arena.as_ref(),
            &self.manifest.identity,
            page,
            bytes,
            |cause| self.stop(cause),
        )
    }
}

/// A file of the view: reads are authenticated, changes refused.
struct ViewFile {
    view: Arc<View>,
    id: u64,
}

impl BackingFile for ViewFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let view = &self.view;
        view.check()?;
        if buf.is_empty() {
            return Ok(());
        }
        let node = view.node(self.id)?;
        read_file(
            &mut (),
            node.len,
            offset,
            buf,
            |_, pages| {
                let (&index, page) = node.pages.range(pages).next()?;
                Some((index, page.clone()))
            },
            |_, page, bytes| view.read_page(page, bytes),
        )
    }
    fn write_at(&self, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Err(read_only())
    }
    fn set_len(&self, _len: u64) -> io::Result<()> {
        Err(read_only())
    }
    fn allocate_range(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Err(read_only())
    }
    fn punch_hole(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Err(read_only())
    }
    fn len(&self) -> io::Result<u64> {
        self.view.check()?;
        Ok(self.view.node(self.id)?.len)
    }
    fn sync_data(&self) -> io::Result<()> {
        Err(read_only())
    }
    fn sync_all(&self) -> io::Result<()> {
        Err(read_only())
    }
}

/// What [`Backing::try_lock_shared_existing`] hands out for a file of the
/// view. The view itself holds the shared locks that keep every writer out
/// for as long as it is open, so a lock within it has nothing to add: any
/// number of readers may hold it at once.
struct SharedLock;
impl VolumeLock for SharedLock {}

impl Backing for ReadOnlyRollbackBacking {
    /// Ask the witness, a remote authority too, whether it still selects
    /// what the view read; a change stops the view for good. A command that
    /// reports what it read through a remote view calls this once it has
    /// read everything, before it reports.
    fn check_freshness(&self) -> io::Result<()> {
        self.view.ask(true)
    }
    /// The witness's answer if it stopped the view or answered so when it
    /// was asked again ([`Backing::ask_witness_again`]), otherwise what the
    /// view stopped on.
    fn session_stopped(&self) -> Option<String> {
        self.view.reason()
    }
    fn ask_witness_again(&self) -> WitnessAnswer {
        self.view.ask_again()
    }
    fn open(&self, name: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        validate_name(name, false)?;
        if create {
            return Err(read_only());
        }
        self.view.check()?;
        let id = self.view.file(name)?;
        Ok(Arc::new(ViewFile {
            view: self.view.clone(),
            id,
        }))
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        validate_name(name, false)?;
        self.view.check()?;
        let entries = &self.view.manifest.entries;
        match lookup_directory(entries, path::parent(name)) {
            Ok(()) => Ok(entries.contains_key(name)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn remove(&self, _name: &str) -> io::Result<()> {
        Err(read_only())
    }
    fn rename(&self, _from: &str, _to: &str) -> io::Result<()> {
        Err(read_only())
    }
    fn create_dir_all(&self, _name: &str) -> io::Result<()> {
        Err(read_only())
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        validate_name(dir, true)?;
        self.view.check()?;
        let entries = &self.view.manifest.entries;
        lookup_directory(entries, dir)?;
        Ok(directory_entries(entries, dir)
            .map(|(child, _)| child.to_owned())
            .collect())
    }
    fn sync_dir(&self, _dir: &str) -> io::Result<()> {
        Err(read_only())
    }
    fn try_lock(&self, _name: &str) -> io::Result<Box<dyn VolumeLock>> {
        Err(read_only())
    }
    fn is_read_only(&self) -> bool {
        true
    }
    fn try_lock_shared_existing(&self, name: &str) -> io::Result<Box<dyn VolumeLock>> {
        validate_name(name, false)?;
        self.view.check()?;
        self.view.file(name)?;
        Ok(Box::new(SharedLock))
    }
    /// The capacity the committed manifest has not reserved. A writer's view
    /// first reclaims the pages of files that were closed after their last
    /// name went, which this view cannot, so it may report less.
    fn free_bytes(&self) -> io::Result<Option<u64>> {
        self.view.check()?;
        let manifest = &self.view.manifest;
        Ok(Some(manifest.capacity - manifest.reserved_pages() * PAGE))
    }
}
