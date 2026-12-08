//! Durable, single-volume remote freshness authority and its exact-CAS protocol.
//!
//! The independent authority must never be restored with a backing snapshot.
//! A fresh physical namespace for each session fences old storage writers.

use std::io;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::witness::Anchor;
use sha2::{Digest, Sha256};

use crate::{Backing, FileBacking, VolumeLock};

const STATE_FILE: &str = "remote.state";
const TEMP_FILE: &str = "remote.next";
const LOCK_FILE: &str = "remote.lock";
const MAGIC: &[u8; 8] = b"MAKIRW02";
const MAX_BYTES: usize = 64 * 1024;
const MAX_GENERATION: u64 = i64::MAX as u64;
const STATE_DOMAIN: &[u8] = b"maki-remote-witness-state-v2\0";
const REQUEST_DOMAIN: &[u8] = b"maki-remote-witness-request-v2\0";
const AUTHORIZATION_DOMAIN: &[u8] = b"maki-remote-witness-session-authorization-v2\0";

/// An empty `remote.state` has two possible causes that cannot be told
/// apart, and only the operator knows which holds. Neither `init` nor
/// `serve` replaces the file.
const EMPTY_STATE: &str = "remote witness state file remote.state is empty: an earlier \
    initialization did not complete, or this authority lost its state. It is never replaced \
    automatically. If this authority has never been served and no volume was enrolled with it, \
    remove remote.state and remote.next from the state directory and initialize it again; an \
    authority that a volume was enrolled with must not be initialized again";

/// Take the state directory's exclusive lock, saying what holds it when it
/// is held: another witness process that serves or initializes the same
/// directory.
fn lock(backing: &dyn Backing) -> io::Result<Box<dyn VolumeLock>> {
    backing.try_lock(LOCK_FILE).map_err(|error| {
        crate::reword_held_lock(error, || {
            format!(
                "the remote witness state directory's {LOCK_FILE} is held by another process: \
                 another witness server, or an `init`, uses this state directory"
            )
        })
    })
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "administrator authority required",
    )
}
fn conflict() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "remote witness comparison failed",
    )
}
fn digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    hash.finalize().into()
}
fn increment(value: u64, maximum: u64) -> io::Result<u64> {
    value
        .checked_add(1)
        .filter(|v| *v <= maximum)
        .ok_or_else(|| invalid_input("remote witness counter exhausted"))
}
/// The fence of a remote namespace's name: `remote-`, the nonzero fence
/// and the nonzero session in lower-case hex. Records and GC read a name
/// with this one rule.
pub(crate) fn namespace_fence(value: &str) -> io::Result<u64> {
    if value.len() != 56 || !value.starts_with("remote-") || value.as_bytes()[23] != b'-' {
        return Err(invalid_data("invalid remote namespace"));
    }
    let bytes = value.as_bytes();
    if !bytes[7..23]
        .iter()
        .chain(&bytes[24..])
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(invalid_data("invalid remote namespace encoding"));
    }
    let fence = u64::from_str_radix(&value[7..23], 16)
        .map_err(|_| invalid_data("invalid remote namespace fence"))?;
    if fence == 0 || bytes[24..].iter().all(|b| *b == b'0') {
        return Err(invalid_data("nil remote namespace session or fence"));
    }
    Ok(fence)
}

impl Descriptor {
    pub fn validate(&self) -> io::Result<()> {
        if self.anchor.identity == [0; 16]
            || self.anchor.generation > MAX_GENERATION
            || self.epoch > self.anchor.generation
        {
            return Err(invalid_data(
                "invalid remote descriptor identity or counters",
            ));
        }
        namespace_fence(&self.namespace)?;
        Ok(())
    }
}

/// The descriptor file a `maki volume snapshot` backup keeps beside the
/// copied generation: the bare canonical JSON of its [`Descriptor`]
/// (`serde_json::to_vec`), which `maki volume restore` reads back. Restore
/// trusts nothing in it: the root it names must equal the one the
/// administrator approved on the command line.
pub const SNAPSHOT_DESCRIPTOR: &str = "snapshot.json";
/// The descriptor file's size bound.
pub const SNAPSHOT_DESCRIPTOR_LIMIT: u64 = 64 * 1024;
/// The lock [`write_snapshot_descriptor`] holds while it writes, an empty
/// file left in the backup directory.
const SNAPSHOT_LOCK: &str = "snapshot.lock";

/// Write `descriptor` as the [`SNAPSHOT_DESCRIPTOR`] of the backup in
/// `directory`, which the snapshot copy has just filled, and make it
/// durable (file and directory). An existing descriptor is never replaced.
/// A torn or empty file left by an interrupted write is refused by
/// [`read_snapshot_descriptor`], as a missing one is, and the occupied
/// directory refuses another snapshot: the snapshot is taken again into an
/// empty directory either way.
pub fn write_snapshot_descriptor(directory: &Path, descriptor: &Descriptor) -> io::Result<()> {
    write_snapshot_descriptor_to(&FileBacking::new(directory)?, descriptor)
}

pub(crate) fn write_snapshot_descriptor_to(
    disk: &FileBacking,
    descriptor: &Descriptor,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(descriptor).map_err(io::Error::other)?;
    if bytes.len() as u64 > SNAPSHOT_DESCRIPTOR_LIMIT {
        return Err(invalid_data("snapshot descriptor exceeds bound"));
    }
    let _lock = disk.try_lock(SNAPSHOT_LOCK)?;
    if disk.exists(SNAPSHOT_DESCRIPTOR)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "snapshot descriptor already exists",
        ));
    }
    let file = disk.open(SNAPSHOT_DESCRIPTOR, true)?;
    file.write_at(0, &bytes)?;
    file.set_len(bytes.len() as u64)?;
    file.sync_data()?;
    disk.sync_dir("")
}

/// Read and validate the [`SNAPSHOT_DESCRIPTOR`] of the backup in
/// `directory`. Only canonical bytes within the bound are accepted: the
/// file must equal the encoding [`write_snapshot_descriptor`] writes. The
/// backup is only read, so it may be kept on read-only media.
pub fn read_snapshot_descriptor(directory: &Path) -> io::Result<Descriptor> {
    if !directory.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "snapshot directory does not exist",
        ));
    }
    let disk = FileBacking::read_only(directory)?;
    let file = disk.open(SNAPSHOT_DESCRIPTOR, false)?;
    let length = file.len()?;
    if length == 0 || length > SNAPSHOT_DESCRIPTOR_LIMIT {
        return Err(invalid_data("invalid snapshot descriptor size"));
    }
    let mut bytes = vec![0; length as usize];
    file.read_at(0, &mut bytes)?;
    let descriptor: Descriptor =
        serde_json::from_slice(&bytes).map_err(|_| invalid_data("invalid snapshot descriptor"))?;
    descriptor.validate()?;
    if serde_json::to_vec(&descriptor).map_err(io::Error::other)? != bytes || file.len()? != length
    {
        return Err(invalid_data(
            "snapshot descriptor is not canonical or changed while being read",
        ));
    }
    Ok(descriptor)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub anchor: Anchor,
    pub epoch: u64,
    pub namespace: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Released,
    Claimed,
    RestoreClaimed,
    Active,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub identity: [u8; 16],
    pub current: Option<Descriptor>,
    pub fence: u64,
    pub session: [u8; 16],
    pub phase: Phase,
    pub restore_source: Option<Descriptor>,
    pub last_operation: [u8; 16],
}

impl Record {
    pub fn validate(&self) -> io::Result<()> {
        if self.identity == [0; 16] {
            return Err(invalid_data("nil remote witness identity"));
        }
        if self.fence == 0 {
            if self.current.is_some()
                || self.session != [0; 16]
                || self.phase != Phase::Released
                || self.restore_source.is_some()
                || self.last_operation != [0; 16]
            {
                return Err(invalid_data("invalid initial remote witness record"));
            }
            return Ok(());
        }
        if self.session == [0; 16] || self.last_operation == [0; 16] {
            return Err(invalid_data("nil remote witness operation or session"));
        }
        if let Some(current) = &self.current {
            current.validate()?;
            if current.anchor.identity != self.identity
                || namespace_fence(&current.namespace)? > self.fence
            {
                return Err(invalid_data(
                    "remote witness descriptor is outside its identity or fence",
                ));
            }
            if self.phase == Phase::Active
                && current.namespace != namespace(self.fence, self.session)
            {
                return Err(invalid_data(
                    "active remote namespace differs from its session",
                ));
            }
        } else if matches!(self.phase, Phase::Active | Phase::RestoreClaimed) {
            return Err(invalid_data(
                "remote witness phase requires a current descriptor",
            ));
        }
        match (&self.restore_source, self.phase) {
            (Some(source), Phase::RestoreClaimed) => {
                source.validate()?;
                let current = self
                    .current
                    .as_ref()
                    .ok_or_else(|| invalid_data("restore has no current descriptor"))?;
                if source.anchor.identity != self.identity
                    || source.anchor.generation > current.anchor.generation
                    || source.epoch > current.epoch
                    || namespace_fence(&source.namespace)? > self.fence
                {
                    return Err(invalid_data("invalid remote restore source"));
                }
            }
            (None, Phase::RestoreClaimed) | (Some(_), _) => {
                return Err(invalid_data("remote restore source does not match phase"))
            }
            (None, _) => {}
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Inspect,
    Claim,
    Takeover,
    RecoverEnrollment,
    ClaimRestore { source: Descriptor },
    Activate { descriptor: Descriptor },
    Advance { anchor: Anchor },
    Release,
}

/// A bearer capability for one session, independent of its public record.
/// Never persist or log it; the authority retains only a domain-separated hash.
#[derive(Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct SessionAuthorization([u8; 32]);

impl SessionAuthorization {
    pub fn generate() -> io::Result<Self> {
        let mut authorization = Self([0; 32]);
        getrandom::fill(&mut authorization.0)
            .map_err(|_| io::Error::other("session authorization randomness unavailable"))?;
        Ok(authorization)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn hash(&self) -> io::Result<[u8; 32]> {
        if self.0 == [0; 32] {
            return Err(invalid_input("nil session authorization"));
        }
        Ok(digest(AUTHORIZATION_DOMAIN, &self.0))
    }
}

impl std::fmt::Debug for SessionAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionAuthorization(<redacted>)")
    }
}

impl Serialize for SessionAuthorization {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionAuthorization {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = SessionAuthorization;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("32 authorization bytes")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                // Own the wipe obligation before even a partial key is decoded.
                let mut value = SessionAuthorization([0; 32]);
                for byte in &mut value.0 {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::custom("truncated authorization"))?;
                }
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom("oversized authorization"));
                }
                Ok(value)
            }
        }
        deserializer.deserialize_tuple(32, Visitor)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operation_id: [u8; 16],
    pub expected: Option<Record>,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<SessionAuthorization>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Writer,
    Admin,
}

pub trait Rpc: Send + Sync {
    fn call(&self, request: &Request) -> io::Result<Record>;
}

/// Whether `error` is the authority's final answer to a request: a conflict
/// (`WouldBlock`), a denial (`PermissionDenied`) or a rejection
/// (`InvalidInput`, `InvalidData`). These are the refusals the witness
/// server answers (it answers every other failure as unavailable), and its
/// client reports a socket-layer error of these kinds as a transport
/// failure, so over the wire only the server's answers and TLS failures
/// carry them. Every caller takes them as final: the failover client asks
/// no other frontend, a writer does not send a possibly committed
/// transaction again, and a remote session stops.
pub fn is_final_answer(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidData
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::WouldBlock
    )
}

/// Whether a failed request stops a remote rollback session for good: a
/// final answer ([`is_final_answer`]), or `NotFound`, a missing authority.
/// Only an in-process [`Rpc`] answers `NotFound`: a [`StateStore`] whose
/// `remote.state` vanished, or a store over an etcd key that is missing.
/// The witness server answers that as unavailable, which refuses only the
/// operation; an Inspect that could not be asked changes nothing, and the
/// next check either matches again or observes the change (BUG-103).
pub(crate) fn stops_remote_session(error: &io::Error) -> bool {
    is_final_answer(error) || error.kind() == io::ErrorKind::NotFound
}

pub fn namespace(fence: u64, session: [u8; 16]) -> String {
    let suffix: String = session.iter().map(|b| format!("{b:02x}")).collect();
    format!("remote-{fence:016x}-{suffix}")
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    format: u32,
    record: Record,
    last_request_hash: Option<[u8; 32]>,
    session_authorization_hash: Option<[u8; 32]>,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stored")
            .field("format", &self.format)
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

impl Stored {
    fn validate(&self) -> io::Result<()> {
        if self.format != 2
            || self.last_request_hash.is_some() != (self.record.fence != 0)
            || self.session_authorization_hash.is_some() != (self.record.fence != 0)
        {
            return Err(invalid_data(
                "unsupported or inconsistent remote witness format",
            ));
        }
        self.record.validate()
    }
}

/// Canonical deterministic authority state shared by durable storage adapters.
///
/// The bytes use the authorization-bound file-authority v2 envelope. Adapters must
/// compare the entire accepted state and durably commit the returned candidate
/// before returning its record. A rejected operation leaves this value intact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalState {
    stored: Stored,
}

impl CanonicalState {
    pub fn initial(identity: [u8; 16]) -> io::Result<Self> {
        if identity == [0; 16] {
            return Err(invalid_input("nil remote witness identity"));
        }
        Ok(Self {
            stored: Stored {
                format: 2,
                record: Record {
                    identity,
                    current: None,
                    fence: 0,
                    session: [0; 16],
                    phase: Phase::Released,
                    restore_source: None,
                    last_operation: [0; 16],
                },
                last_request_hash: None,
                session_authorization_hash: None,
            },
        })
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        Ok(Self {
            stored: decode(bytes)?,
        })
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        encode(&self.stored)
    }

    pub fn record(&self) -> &Record {
        &self.stored.record
    }

    /// Return the inspected record after checking the inspection's preconditions.
    pub fn inspect(&self, request: &Request) -> io::Result<&Record> {
        if request.action != Action::Inspect {
            return Err(invalid_input("expected an inspection request"));
        }
        if request.authorization.is_some() {
            return Err(invalid_input(
                "inspection must not carry session authorization",
            ));
        }
        if request
            .expected
            .as_ref()
            .is_some_and(|record| record != self.record())
        {
            return Err(conflict());
        }
        Ok(self.record())
    }

    /// Apply an exact full-record CAS, including authenticated-role-bound replay.
    pub fn apply(&self, role: Role, request: &Request) -> io::Result<Self> {
        if request.action == Action::Inspect {
            self.inspect(request)?;
            return Ok(self.clone());
        }
        if request.operation_id == [0; 16] {
            return Err(invalid_input("nil remote witness operation id"));
        }
        // Hash directly: an ordinary serialization Vec would retain the secret.
        struct RequestHash {
            hash: Sha256,
            len: usize,
        }
        impl io::Write for RequestHash {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if bytes.len() > MAX_BYTES - self.len {
                    return Err(invalid_input("remote witness request too large"));
                }
                self.hash.update(bytes);
                self.len += bytes.len();
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut encoded = RequestHash {
            hash: Sha256::new(),
            len: 0,
        };
        encoded.hash.update(REQUEST_DOMAIN);
        serde_json::to_writer(&mut encoded, &(role, request))
            .map_err(|_| invalid_input("invalid or oversized remote witness request"))?;
        let request_hash: [u8; 32] = encoded.hash.finalize().into();
        if request.operation_id == self.record().last_operation {
            return if self.stored.last_request_hash == Some(request_hash) {
                Ok(self.clone())
            } else {
                Err(invalid_input(
                    "remote witness operation id reused with different request or role",
                ))
            };
        }
        if request.expected.as_ref() != Some(self.record()) {
            return Err(conflict());
        }
        let authorization = request
            .authorization
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "session authorization required",
                )
            })?
            .hash()?;
        let installs_session = matches!(
            request.action,
            Action::Claim
                | Action::Takeover
                | Action::RecoverEnrollment
                | Action::ClaimRestore { .. }
        );
        if !installs_session {
            let expected = self
                .stored
                .session_authorization_hash
                .ok_or_else(|| invalid_data("session authorization absent"))?;
            let mismatch = authorization
                .iter()
                .zip(expected.iter())
                .fold(0u8, |difference, (a, b)| difference | (a ^ b));
            if mismatch != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "session authorization differs",
                ));
            }
        }
        let mut next = self.record().clone();
        transition(&mut next, role, request)?;
        next.last_operation = request.operation_id;
        next.validate()?;
        Ok(Self {
            stored: Stored {
                format: 2,
                record: next,
                last_request_hash: Some(request_hash),
                session_authorization_hash: Some(if installs_session {
                    authorization
                } else {
                    self.stored
                        .session_authorization_hash
                        .expect("validated session authorization")
                }),
            },
        })
    }
}

/// A separately persisted freshness authority for exactly one volume.
///
/// Its stable lock covers every request and must outlive the server. A
/// persistence error once the rename over `remote.state` has been attempted
/// poisons the handle: reopen and resolve the exact request before
/// proceeding. An error before it leaves the published state unchanged and
/// fails only its request. A storage failure that proves nothing about the
/// record never fails a request with a kind that stops a remote session.
/// The authority directory must never follow data restores.
pub struct StateStore {
    backing: Arc<dyn Backing>,
    state: CanonicalState,
    /// The exact bytes of `state` as published: its canonical encoding.
    published: Vec<u8>,
    poisoned: bool,
    _lock: Box<dyn VolumeLock>,
}

impl StateStore {
    /// Explicitly enroll an authority; existing state, even corrupt or
    /// empty, refuses. An enrollment that failed or was cut before its
    /// first record was published left no state and can be run again.
    /// The directory must be private to this process's user (see `open`).
    pub fn create(path: &Path, identity: [u8; 16]) -> io::Result<Self> {
        if identity == [0; 16] {
            return Err(invalid_input("nil remote witness identity"));
        }
        Self::create_backing(Arc::new(private_state(FileBacking::new(path)?)?), identity)
    }

    /// Open an enrolled authority. Serving never implicitly initializes it.
    ///
    /// On Unix the directory and its `remote.*` files must be owned by root
    /// or by this process's effective user and must not be writable by
    /// group or others: whoever can write them can put an older record back.
    pub fn open(path: &Path) -> io::Result<Self> {
        if !std::fs::metadata(path)?.is_dir() {
            return Err(invalid_input("remote witness path is not a directory"));
        }
        Self::open_backing(Arc::new(private_state(FileBacking::new(path)?)?))
    }

    /// The backing must uphold `Backing`'s persistence and exclusive-lock contract.
    pub fn create_backing(backing: Arc<dyn Backing>, identity: [u8; 16]) -> io::Result<Self> {
        if identity == [0; 16] {
            return Err(invalid_input("nil remote witness identity"));
        }
        let lock = lock(backing.as_ref())?;
        if backing.exists(STATE_FILE)? {
            // Whatever it holds, it is never replaced: an empty file may be
            // all that is left of an enrolled authority's state.
            let empty = backing
                .open(STATE_FILE, false)
                .and_then(|state| state.len())
                .is_ok_and(|len| len == 0);
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                if empty {
                    EMPTY_STATE
                } else {
                    "remote witness already enrolled"
                },
            ));
        }
        let state = CanonicalState::initial(identity)?;
        // The first record is published like every later one: staged as
        // `remote.next`, synced, renamed to `remote.state`, and the
        // directory synced. `remote.state` therefore exists only once it
        // holds a complete record, and an enrollment that fails or is cut
        // before the rename leaves the directory as one this function
        // accepts again. Nothing reads `remote.next` as state. No
        // placeholder is created under the state's name first: an empty
        // `remote.state` could not be told from an enrolled authority's
        // truncated state, so nothing could ever complete it.
        let published = publish(backing.as_ref(), &state.stored)?;
        Ok(Self {
            backing,
            state,
            published,
            poisoned: false,
            _lock: lock,
        })
    }

    /// Re-publish selected page-cache bytes before acknowledging any request.
    pub fn open_backing(backing: Arc<dyn Backing>) -> io::Result<Self> {
        let lock = lock(backing.as_ref())?;
        let stored = read(backing.as_ref()).map_err(|error| {
            if error.kind() != io::ErrorKind::NotFound {
                return error;
            }
            io::Error::new(
                io::ErrorKind::NotFound,
                "remote witness is not initialized: its state directory holds no remote.state \
                 (it was never initialized, or an initialization did not complete); initialize \
                 it first",
            )
        })?;
        let published = publish(backing.as_ref(), &stored)?;
        Ok(Self {
            backing,
            state: CanonicalState { stored },
            published,
            poisoned: false,
            _lock: lock,
        })
    }

    /// Whether the published state is no longer known: every request is
    /// then refused until the authority is opened again.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Apply a full-record CAS, or replay only the most recent exact request.
    ///
    /// The role comes from authenticated transport credentials, never the body.
    /// No retry can bypass its original authorization: the role is included in
    /// the durable operation digest. A failed comparison never mutates state.
    pub fn handle(&mut self, role: Role, request: &Request) -> io::Result<Record> {
        if self.poisoned {
            return Err(io::Error::other(
                "remote witness state uncertain; reopen required",
            ));
        }
        // The published bytes are the canonical encoding of `state`, and
        // `decode` accepts only canonical bytes, so the file decodes to
        // `state` exactly when it holds these bytes: comparing them spares
        // every request a JSON parse, a re-encode and a checksum. Bytes that
        // differ are decoded only to tell damage from another record.
        let current = read_bytes(self.backing.as_ref());
        match current {
            Ok(current) if current == self.published => {}
            Ok(current) => {
                self.poisoned = true;
                return Err(match decode(&current) {
                    Ok(_) => invalid_data("remote witness changed while locked"),
                    Err(error) => error,
                });
            }
            // Missing bytes, or a length no state has, prove an external change.
            // Any other read failure (EMFILE, a transient EIO, EACCES from
            // a re-owned file or an SELinux denial, the refusal of a second
            // hard link a backup added) proves nothing: nothing was written,
            // `state` is still the published state and the next request
            // reads and compares again, so only this request fails, as an
            // outage.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::NotFound
                ) =>
            {
                self.poisoned = true;
                return Err(error);
            }
            Err(error) => return Err(outage(error)),
        }
        if request.action == Action::Inspect {
            return Ok(self.state.inspect(request)?.clone());
        }
        let candidate = self.state.apply(role, request)?;
        if candidate == self.state {
            return Ok(candidate.stored.record);
        }
        // A failure before the rename (EMFILE, a transient ENOSPC or EIO)
        // leaves `remote.state` exactly as published and `state` still
        // describes it, so only this request fails. Once the rename has
        // been attempted either state may be the published one.
        let bytes = candidate.encode()?;
        stage(self.backing.as_ref(), &bytes).map_err(outage)?;
        if let Err(error) = commit(self.backing.as_ref()) {
            self.poisoned = true;
            return Err(outage(error));
        }
        self.state = candidate;
        self.published = bytes;
        Ok(self.state.record().clone())
    }
}

/// A failure of the state directory's own I/O that proves nothing about the
/// record, as the answer to the request that met it. Its kind is no verdict
/// even where the backing's is one: EACCES and EPERM are `PermissionDenied`,
/// EINVAL and `FileBacking`'s refusal of a second hard link or of an entry
/// that is not a regular file are `InvalidInput`. Answered with those
/// kinds, they stopped sessions the authority had never refused. The kinds
/// rewritten are the ones a remote session stops on
/// ([`stops_remote_session`]).
fn outage(error: io::Error) -> io::Error {
    if stops_remote_session(&error) {
        io::Error::other(error)
    } else {
        error
    }
}

fn transition(next: &mut Record, role: Role, request: &Request) -> io::Result<()> {
    match &request.action {
        Action::Inspect => unreachable!("inspect handled before transition"),
        Action::Claim
        | Action::Takeover
        | Action::RecoverEnrollment
        | Action::ClaimRestore { .. } => {
            match &request.action {
                Action::Claim if next.phase != Phase::Released => return Err(conflict()),
                Action::Takeover | Action::RecoverEnrollment | Action::ClaimRestore { .. }
                    if role != Role::Admin =>
                {
                    return Err(denied())
                }
                _ => {}
            }
            if request.action == Action::Takeover && next.current.is_none() {
                return Err(invalid_input(
                    "uninitialized backing requires explicit enrollment recovery",
                ));
            }
            if request.action == Action::RecoverEnrollment
                && (next.current.is_some()
                    || !matches!(next.phase, Phase::Released | Phase::Claimed))
            {
                return Err(invalid_input(
                    "cannot recover enrollment after its first activation",
                ));
            }
            if let Action::ClaimRestore { source } = &request.action {
                source.validate()?;
                let current = next
                    .current
                    .as_ref()
                    .ok_or_else(|| invalid_input("cannot restore an unenrolled backing"))?;
                if source.anchor.identity != next.identity
                    || source.anchor.generation > current.anchor.generation
                    || source.epoch > current.epoch
                    || namespace_fence(&source.namespace)? > next.fence
                {
                    return Err(invalid_input(
                        "restore source is not an earlier descriptor of this volume",
                    ));
                }
                increment(current.epoch, MAX_GENERATION)?;
                increment(current.anchor.generation, MAX_GENERATION)?;
                next.restore_source = Some(source.clone());
                next.phase = Phase::RestoreClaimed;
            } else {
                next.restore_source = None;
                next.phase = Phase::Claimed;
            }
            next.fence = increment(next.fence, u64::MAX)?;
            next.session = request.operation_id;
        }
        Action::Activate { descriptor } => {
            descriptor.validate()?;
            if descriptor.anchor.identity != next.identity
                || descriptor.namespace != namespace(next.fence, next.session)
            {
                return Err(invalid_input(
                    "activation must use the claimed volume and fresh namespace",
                ));
            }
            match next.phase {
                Phase::Claimed => {
                    if let Some(current) = &next.current {
                        if descriptor.anchor != current.anchor || descriptor.epoch != current.epoch
                        {
                            return Err(invalid_input(
                                "ordinary activation cannot change anchor or epoch",
                            ));
                        }
                    } else if descriptor.anchor.generation != 0 || descriptor.epoch != 0 {
                        return Err(invalid_input(
                            "initial activation requires generation and epoch zero",
                        ));
                    }
                }
                Phase::RestoreClaimed => {
                    if role != Role::Admin {
                        return Err(denied());
                    }
                    let current = next
                        .current
                        .as_ref()
                        .ok_or_else(|| invalid_data("restore has no current descriptor"))?;
                    if descriptor.anchor.generation
                        != increment(current.anchor.generation, MAX_GENERATION)?
                        || descriptor.epoch != increment(current.epoch, MAX_GENERATION)?
                    {
                        return Err(invalid_input(
                            "restore must advance current generation and epoch exactly once",
                        ));
                    }
                    // The administrator authenticates the recorded source and
                    // re-encodes its manifest with the new generation. Its hash
                    // therefore changes; it cannot equal the source's root.
                }
                _ => return Err(invalid_input("activation requires an outstanding claim")),
            }
            next.current = Some(descriptor.clone());
            next.restore_source = None;
            next.phase = Phase::Active;
        }
        Action::Advance { anchor } => {
            if next.phase != Phase::Active {
                return Err(invalid_input("advance requires active writer"));
            }
            let current = next
                .current
                .as_mut()
                .ok_or_else(|| invalid_data("active writer has no descriptor"))?;
            if anchor.identity != next.identity
                || anchor.generation != increment(current.anchor.generation, MAX_GENERATION)?
            {
                return Err(invalid_input(
                    "advance must increment current volume generation exactly once",
                ));
            }
            current.anchor = anchor.clone();
        }
        Action::Release => {
            if next.phase == Phase::Released {
                return Err(invalid_input("remote writer is already released"));
            }
            if next.phase == Phase::RestoreClaimed && role != Role::Admin {
                return Err(denied());
            }
            next.phase = Phase::Released;
            next.restore_source = None;
        }
    }
    Ok(())
}

fn encode(stored: &Stored) -> io::Result<Vec<u8>> {
    stored.validate()?;
    let body = serde_json::to_vec(stored).map_err(io::Error::other)?;
    if body.len() + 44 > MAX_BYTES {
        return Err(invalid_input("remote witness state too large"));
    }
    let mut bytes = Vec::with_capacity(body.len() + 44);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&body);
    let checksum = digest(STATE_DOMAIN, &bytes);
    bytes.extend_from_slice(&checksum);
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> io::Result<Stored> {
    if bytes.len() < 44 || bytes.len() > MAX_BYTES || &bytes[..8] != MAGIC {
        return Err(invalid_data("invalid remote witness envelope"));
    }
    let len = u32::from_le_bytes(bytes[8..12].try_into().expect("checked fixed length")) as usize;
    if len != bytes.len() - 44
        || digest(STATE_DOMAIN, &bytes[..bytes.len() - 32]) != bytes[bytes.len() - 32..]
    {
        return Err(invalid_data("remote witness length or checksum mismatch"));
    }
    let body = &bytes[12..12 + len];
    let stored: Stored =
        serde_json::from_slice(body).map_err(|_| invalid_data("invalid remote witness record"))?;
    stored.validate()?;
    if serde_json::to_vec(&stored).map_err(io::Error::other)? != body {
        return Err(invalid_data("noncanonical remote witness record"));
    }
    Ok(stored)
}

/// Refuse a state directory, or a `remote.*` file in it, that anyone but
/// root or this process's user can write. Its owner can rewrite it whatever
/// its mode, and so can group or others with a write bit (a sticky bit does
/// not stop them creating the next `remote.next`): either could put an
/// older record back and roll the authority back across a restart. The
/// directory is described through the pinned descriptor every later
/// operation resolves through; once it is trusted, nobody else can swap its
/// entries, so they are described by name without following a symlink.
/// Read access stays allowed: the files hold the public record that any
/// authenticated client may inspect and domain-separated SHA-256 digests of
/// the last request and of a random 256-bit session capability, neither of
/// which reveals the capability. `FileBacking` has no such rule because
/// volume roots have their own.
fn private_state(backing: FileBacking) -> io::Result<FileBacking> {
    #[cfg(unix)]
    {
        trusted_state("state directory", &backing.root_metadata()?)?;
        for name in [STATE_FILE, TEMP_FILE, LOCK_FILE] {
            let Some(metadata) = backing.entry_metadata(name)? else {
                continue;
            };
            if !metadata.is_file() {
                return Err(invalid_input(
                    "remote witness state entry is not a regular file",
                ));
            }
            trusted_state(&format!("state file {name}"), &metadata)?;
        }
    }
    Ok(backing)
}

#[cfg(unix)]
fn trusted_state(what: &str, metadata: &std::fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let owner = metadata.uid();
    if owner != 0 && owner != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "remote witness {what} is owned by uid {owner}, not by root or this process's \
                 user (uid {euid}): its owner can roll the authority back whatever its mode"
            ),
        ));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("remote witness {what} must not be writable by group or others"),
        ));
    }
    Ok(())
}

fn read(backing: &dyn Backing) -> io::Result<Stored> {
    decode(&read_bytes(backing)?)
}

/// The published state's bytes, refused when their length cannot be a state.
fn read_bytes(backing: &dyn Backing) -> io::Result<Vec<u8>> {
    let file = backing.open(STATE_FILE, false)?;
    let len = file.len()?;
    if len == 0 {
        return Err(invalid_data(EMPTY_STATE));
    }
    if !(44..=MAX_BYTES as u64).contains(&len) {
        return Err(invalid_data("invalid remote witness length"));
    }
    let mut bytes = vec![0; len as usize];
    file.read_at(0, &mut bytes)?;
    Ok(bytes)
}

/// Publish `stored` and return the bytes now published.
fn publish(backing: &dyn Backing, stored: &Stored) -> io::Result<Vec<u8>> {
    let bytes = encode(stored)?;
    stage(backing, &bytes)?;
    commit(backing)?;
    Ok(bytes)
}

/// Write and sync the next state as `remote.next`, touching nothing else.
/// Nothing reads `remote.next` as state, and every stage truncates it and
/// rewrites all of it through a new descriptor, so what a failed stage left
/// behind (a prefix, bytes whose sync failed) is never synced as is.
fn stage(backing: &dyn Backing, bytes: &[u8]) -> io::Result<()> {
    let file = backing.open(TEMP_FILE, true)?;
    file.set_len(0)?;
    file.write_at(0, bytes)?;
    file.set_len(bytes.len() as u64)?;
    file.sync_data()
}

/// Replace `remote.state` with the staged state and make that durable. A
/// failed rename may still have happened, and after a failed directory sync
/// the new state is visible but may not survive a power loss: after any
/// error here only a reopen, which re-publishes what it reads, settles it.
fn commit(backing: &dyn Backing) -> io::Result<()> {
    backing.rename(TEMP_FILE, STATE_FILE)?;
    backing.sync_dir("")
}

/// The state's envelope and the namespace reader, for the fuzz harness
/// ([`crate::fuzzing`]).
#[cfg(feature = "fuzzing")]
pub(crate) mod fuzzing {
    use super::*;

    /// Give `bytes`, the envelope of a state, the length and the checksum
    /// of the body it holds.
    pub(crate) fn seal(bytes: &mut [u8]) {
        if bytes.len() < 44 {
            return;
        }
        let body = u32::try_from(bytes.len() - 44).unwrap_or(u32::MAX);
        bytes[8..12].copy_from_slice(&body.to_le_bytes());
        let end = bytes.len() - 32;
        let checksum = digest(STATE_DOMAIN, &bytes[..end]);
        bytes[end..].copy_from_slice(&checksum);
    }

    /// States an authority stores: released before its first claim,
    /// claimed, active, and claimed for a restore.
    pub(crate) fn samples() -> Vec<(&'static str, Vec<u8>)> {
        let identity = [1; 16];
        let descriptor = |generation, epoch, fence, session| Descriptor {
            anchor: Anchor {
                identity,
                generation,
                root: [4; 32],
            },
            epoch,
            namespace: namespace(fence, session),
        };
        let initial = Stored {
            format: 2,
            record: Record {
                identity,
                current: None,
                fence: 0,
                session: [0; 16],
                phase: Phase::Released,
                restore_source: None,
                last_operation: [0; 16],
            },
            last_request_hash: None,
            session_authorization_hash: None,
        };
        let claimed = Stored {
            record: Record {
                fence: 1,
                session: [2; 16],
                phase: Phase::Claimed,
                last_operation: [3; 16],
                ..initial.record.clone()
            },
            last_request_hash: Some([5; 32]),
            session_authorization_hash: Some([6; 32]),
            ..initial.clone()
        };
        let active = Stored {
            record: Record {
                current: Some(descriptor(4, 0, 1, [2; 16])),
                phase: Phase::Active,
                ..claimed.record.clone()
            },
            ..claimed.clone()
        };
        let restoring = Stored {
            record: Record {
                current: Some(descriptor(4, 0, 1, [2; 16])),
                fence: 2,
                session: [7; 16],
                phase: Phase::RestoreClaimed,
                restore_source: Some(descriptor(2, 0, 1, [2; 16])),
                last_operation: [8; 16],
                ..initial.record.clone()
            },
            ..claimed.clone()
        };
        [
            ("released", initial),
            ("claimed", claimed),
            ("active", active),
            ("restore-claimed", restoring),
        ]
        .into_iter()
        .map(|(name, stored)| (name, encode(&stored).expect("a sample state")))
        .collect()
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "remote_witness_init_tests.rs"]
mod init_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn initial() -> Stored {
        Stored {
            format: 2,
            record: Record {
                identity: [1; 16],
                current: None,
                fence: 0,
                session: [0; 16],
                phase: Phase::Released,
                restore_source: None,
                last_operation: [0; 16],
            },
            last_request_hash: None,
            session_authorization_hash: None,
        }
    }

    fn active() -> Stored {
        let mut s = initial();
        s.record.fence = 1;
        s.record.session = [2; 16];
        s.record.last_operation = [3; 16];
        s.record.phase = Phase::Active;
        s.record.current = Some(Descriptor {
            anchor: Anchor {
                identity: [1; 16],
                generation: 4,
                root: [4; 32],
            },
            epoch: 0,
            namespace: namespace(1, [2; 16]),
        });
        s.last_request_hash = Some([5; 32]);
        s.session_authorization_hash = Some([6; 32]);
        s
    }

    fn wrap(body: &[u8]) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend_from_slice(&(body.len() as u32).to_le_bytes());
        b.extend_from_slice(body);
        let sum = digest(STATE_DOMAIN, &b);
        b.extend_from_slice(&sum);
        b
    }

    #[test]
    fn initial_state_has_a_fixed_domain_separated_golden_vector() {
        let bytes = encode(&initial()).unwrap();
        let hash: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hash,
            "d6caaa2b7087b8690a0dab71ae105e49a26da4dc9479cd865a1078942eff0738"
        );
        assert_eq!(decode(&bytes).unwrap(), initial());
    }

    /// A state with a current descriptor and both hashes. The initial state
    /// above holds neither, and a state re-encoded differently from its
    /// stored bytes is refused.
    #[test]
    fn active_state_has_a_fixed_golden_vector() {
        let body = concat!(
            r#"{"format":2,"record":{"identity":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"#,
            r#""current":{"anchor":{"identity":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"#,
            r#""generation":4,"#,
            r#""root":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4]},"#,
            r#""epoch":0,"#,
            r#""namespace":"remote-0000000000000001-02020202020202020202020202020202"},"#,
            r#""fence":1,"session":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"#,
            r#""phase":"active","restore_source":null,"#,
            r#""last_operation":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3]},"#,
            r#""last_request_hash":"#,
            r#"[5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5],"#,
            r#""session_authorization_hash":"#,
            r#"[6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6]}"#,
        );
        let bytes = encode(&active()).unwrap();
        assert_eq!(&bytes[..8], b"MAKIRW02");
        // The body's length, 630, as a little-endian u32.
        assert_eq!(bytes[8..12], [0x76, 0x02, 0x00, 0x00]);
        assert_eq!(
            std::str::from_utf8(&bytes[12..bytes.len() - 32]).unwrap(),
            body
        );
        let hash: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hash,
            "79deeb629281f9aaecaa6e7308a2284b15a37ae21e7b97bab8deb2d134a04873"
        );
        assert_eq!(decode(&wrap(body.as_bytes())).unwrap(), active());
        for (phase, name) in [
            (Phase::Released, r#""released""#),
            (Phase::Claimed, r#""claimed""#),
            (Phase::RestoreClaimed, r#""restore_claimed""#),
            (Phase::Active, r#""active""#),
        ] {
            assert_eq!(serde_json::to_string(&phase).unwrap(), name);
        }
    }

    #[test]
    fn checksum_valid_but_noncanonical_unknown_or_inconsistent_records_fail() {
        let initial = initial();
        let canonical = serde_json::to_vec(&initial).unwrap();
        let mut space = canonical.clone();
        space.push(b' ');
        assert!(decode(&wrap(&space)).is_err());
        let mut value = serde_json::to_value(&initial).unwrap();
        value["unknown"] = true.into();
        assert!(decode(&wrap(&serde_json::to_vec(&value).unwrap())).is_err());
        for field in 0..10 {
            let mut s = active();
            match field {
                0 => s.format = 1,
                1 => s.record.identity = [0; 16],
                2 => s.record.current.as_mut().unwrap().anchor.identity = [9; 16],
                3 => s.record.current.as_mut().unwrap().anchor.generation = u64::MAX,
                4 => s.record.current.as_mut().unwrap().epoch = 5,
                5 => s.record.current.as_mut().unwrap().namespace = namespace(2, [2; 16]),
                6 => s.record.session = [0; 16],
                7 => s.record.last_operation = [0; 16],
                8 => s.last_request_hash = None,
                _ => s.record.restore_source = s.record.current.clone(),
            }
            assert!(
                decode(&wrap(&serde_json::to_vec(&s).unwrap())).is_err(),
                "field {field}"
            );
        }
    }

    #[test]
    fn full_counter_space_cannot_wrap_to_a_reusable_session_or_generation() {
        let mut s = active();
        s.record.fence = u64::MAX;
        s.record.current.as_mut().unwrap().namespace = namespace(u64::MAX, s.record.session);
        let req = Request {
            authorization: None,
            operation_id: [7; 16],
            expected: Some(s.record.clone()),
            action: Action::Takeover,
        };
        assert!(transition(&mut s.record, Role::Admin, &req).is_err());
        let mut s = active();
        s.record.current.as_mut().unwrap().anchor.generation = MAX_GENERATION;
        let source = s.record.current.clone().unwrap();
        for action in [
            Action::Advance {
                anchor: Anchor {
                    identity: [1; 16],
                    generation: MAX_GENERATION + 1,
                    root: [6; 32],
                },
            },
            Action::ClaimRestore { source },
        ] {
            let req = Request {
                authorization: None,
                operation_id: [7; 16],
                expected: Some(s.record.clone()),
                action,
            };
            assert!(transition(&mut s.record.clone(), Role::Admin, &req).is_err());
        }
    }

    #[test]
    fn namespace_is_one_canonical_nonzero_component_without_escape_paths() {
        for value in [
            "../remote",
            "/remote",
            "",
            "remote-0000000000000000-11111111111111111111111111111111",
            "remote-0000000000000001-00000000000000000000000000000000",
            "remote-0000000000000001-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "remote-0000000000000001-1111111111111111111111111111111é",
        ] {
            assert!(namespace_fence(value).is_err(), "{value}");
        }
        assert_eq!(
            namespace_fence(&namespace(u64::MAX, [255; 16])).unwrap(),
            u64::MAX
        );
    }
}
