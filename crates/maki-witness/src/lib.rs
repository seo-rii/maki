//! Authenticated, bounded remote freshness authority transport.
//!
//! Each TLS 1.3 connection carries one versioned, request-id-bound RPC. A
//! single client call never retries. Identity-pinned endpoint sets retry the
//! same operation after transport failures, resolving possible durable commits.

// Diagnostics go through `tracing` (`maki-witness serve` sends them to
// stderr): the `print!` family panics when the write fails (a closed pipe,
// a full disk). No request payload, credential or peer-provided text is
// logged. Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

pub mod failover;

pub mod etcd;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

pub use maki_backing::remote_witness::Role;
use maki_backing::remote_witness::{Action, Record, Request, Rpc, StateStore};
use std::time::{Duration, Instant};

use base64::Engine as _;
use maki_crypto::SecretBuffer;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_TLS_FILE_BYTES: usize = 1024 * 1024;
const WIRE_VERSION: u32 = 2;

#[derive(Clone, Deserialize, Serialize, Eq, Hash, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

impl std::fmt::Debug for TlsFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TlsFiles { <credential paths redacted> }")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientOptions {
    /// A resolved address avoids an unbounded synchronous DNS lookup.
    pub address: SocketAddr,
    /// Required certificate identity, independent of the socket address.
    pub server_name: String,
    pub timeout_ms: u64,
    pub tls: TlsFiles,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    /// Lower-case hex SHA-256 of the authenticated leaf certificate DER.
    pub certificate_sha256: String,
    pub role: Role,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerOptions {
    pub tls: TlsFiles,
    pub principals: Vec<Principal>,
    pub timeout_ms: u64,
    pub max_connections: usize,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireRequest<Q> {
    version: u32,
    id: Uuid,
    request: Q,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncomingRequest<'a> {
    version: u32,
    id: Uuid,
    #[serde(borrow)]
    request: &'a serde_json::value::RawValue,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireResponse<R> {
    version: u32,
    id: Uuid,
    response: Option<R>,
    error: Option<WireError>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum WireError {
    Conflict,
    PermissionDenied,
    InvalidRequest,
    Unavailable,
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone, Copy)]
enum CertificateRefusal {
    Unlisted,
    InvalidResumption,
}

impl CertificateRefusal {
    fn error(self) -> io::Error {
        let message = match self {
            Self::Unlisted => {
                "the CA trusts the client certificate, but the allow-list does not name it"
            }
            Self::InvalidResumption => {
                "the resumed client certificate chain no longer verifies at the current time"
            }
        };
        io::Error::new(io::ErrorKind::PermissionDenied, message)
    }
}

type ClientRole = Result<Role, CertificateRefusal>;

fn tls_error(_: impl std::fmt::Display) -> io::Error {
    // TLS errors must never format key material or a peer's application data.
    invalid_data("witness TLS configuration or authentication failed")
}

fn timeout(ms: u64) -> io::Result<Duration> {
    if !(1..=60_000).contains(&ms) {
        return Err(invalid_input("witness timeout_ms must be in 1..=60000"));
    }
    Ok(Duration::from_millis(ms))
}

/// Name the file an error is about: a configuration names up to six paths,
/// and a bare "No such file or directory" does not say which one is wrong.
/// The kind is kept. Paths are the operator's own input, not secrets.
fn about_file<'a>(what: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> io::Error + 'a {
    move |error| io::Error::new(error.kind(), format!("{what} {path:?}: {error}"))
}

fn read_pem(path: &Path, private: bool) -> io::Result<SecretBuffer> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | if private { libc::O_NOFOLLOW } else { 0 });
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        // O_NOFOLLOW answers a final symlink with ELOOP, whose text
        // ("Too many levels of symbolic links") reads as a loop. A real loop
        // in a directory above it answers ELOOP too, and keeps that text.
        #[cfg(unix)]
        Err(error)
            if private
                && error.raw_os_error() == Some(libc::ELOOP)
                && std::fs::symlink_metadata(path)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink()) =>
        {
            return Err(io::Error::new(
                error.kind(),
                "is a symbolic link, which is not followed for a private key: name the file itself",
            ));
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_TLS_FILE_BYTES as u64 {
        return Err(invalid_input(
            "TLS credentials must be regular files at most 1 MiB",
        ));
    }
    // A private key is a secret file. Its owner can read and rewrite it
    // whatever its mode, so it must belong to root or to the user this
    // process runs as. Both checks describe the opened descriptor.
    // Certificates and CA bundles are public and may have any owner, but a
    // CA bundle decides which peer is trusted and a certificate which
    // identity is presented: one that others may write is refused, one its
    // group may write is read with a warning (the volume configuration's
    // rule for the same reason).
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let owner = metadata.uid();
        if owner != 0 && owner != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "TLS key is owned by uid {owner}, not by root or this process's user \
                     (uid {euid}): its owner can read or replace it whatever its mode"
                ),
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TLS key must not be accessible to group or others",
            ));
        }
    }
    #[cfg(unix)]
    if !private {
        use std::os::unix::fs::PermissionsExt;
        // A POSIX ACL that grants write access shows in the group bits,
        // which then hold the ACL mask.
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o002 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "TLS certificate file has mode {mode:04o}: it is writable by others, who \
                     could replace the trusted CA or the presented certificate; make it 0644"
                ),
            ));
        }
        if mode & 0o020 != 0 {
            tracing::warn!(
                "TLS certificate file {} has mode {mode:04o}: it is writable by its group, whose \
                 members could replace the trusted CA or the presented certificate; make it 0644",
                path.display()
            );
        }
    }
    // The buffer owns its wipe duty before the first file byte is copied.
    let mut bytes = SecretBuffer::zeroed(MAX_TLS_FILE_BYTES + 1);
    let mut len = 0;
    while len < bytes.len() {
        match file.read(&mut bytes.expose_mut()[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if len > MAX_TLS_FILE_BYTES {
        return Err(invalid_input("TLS credential grew beyond 1 MiB"));
    }
    bytes.truncate(len);
    if !private && bytes.expose().windows(11).any(|w| w == b"PRIVATE KEY") {
        return Err(invalid_input(
            "certificate files must not contain private keys",
        ));
    }
    Ok(bytes)
}

fn certificates(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let bytes = read_pem(path, false)?;
    let certs = CertificateDer::pem_slice_iter(bytes.expose())
        .collect::<Result<Vec<_>, _>>()
        .map_err(tls_error)?;
    if certs.is_empty() {
        return Err(invalid_input("empty TLS certificate chain"));
    }
    Ok(certs)
}

fn roots(path: &Path) -> io::Result<rustls::RootCertStore> {
    let mut store = rustls::RootCertStore::empty();
    for cert in certificates(path).map_err(about_file("TLS CA bundle", path))? {
        store
            .add(cert)
            .map_err(tls_error)
            .map_err(about_file("TLS CA bundle", path))?;
    }
    Ok(store)
}

// Decode only one key block, keeping both base64 and DER scratch guarded.
// The upstream PEM iterator owns an ordinary base64 Vec; avoid it for keys.
fn signing_key(path: &Path) -> io::Result<Arc<dyn rustls::sign::SigningKey>> {
    let pem = read_pem(path, true)?;
    let mut encoded = SecretBuffer::zeroed(pem.len());
    let mut length = 0;
    let mut kind = None;
    let mut finished = false;
    for line in pem.expose().split(|byte| *byte == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if finished {
            return Err(invalid_input(
                "private key file must contain exactly one PEM block",
            ));
        }
        if kind.is_none() {
            kind = Some(match line {
                b"-----BEGIN PRIVATE KEY-----" => 0,
                b"-----BEGIN RSA PRIVATE KEY-----" => 1,
                b"-----BEGIN EC PRIVATE KEY-----" => 2,
                _ => return Err(invalid_input("unsupported private key PEM block")),
            });
        } else if line.starts_with(b"-----END ") {
            let end: &[u8] = match kind {
                Some(0) => b"-----END PRIVATE KEY-----",
                Some(1) => b"-----END RSA PRIVATE KEY-----",
                _ => b"-----END EC PRIVATE KEY-----",
            };
            if line != end {
                return Err(invalid_input("private key PEM labels do not match"));
            }
            finished = true;
        } else {
            encoded.expose_mut()[length..length + line.len()].copy_from_slice(line);
            length += line.len();
        }
    }
    if !finished || length == 0 {
        return Err(invalid_input("incomplete private key PEM block"));
    }
    let mut der = SecretBuffer::zeroed(length);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode_slice(&encoded.expose()[..length], der.expose_mut())
        .map_err(tls_error)?;
    let key = match kind {
        Some(0) => PrivateKeyDer::Pkcs8(der.expose()[..decoded].into()),
        Some(1) => PrivateKeyDer::Pkcs1(der.expose()[..decoded].into()),
        _ => PrivateKeyDer::Sec1(der.expose()[..decoded].into()),
    };
    rustls::crypto::ring::sign::any_supported_type(&key).map_err(tls_error)
}

fn identity(files: &TlsFiles) -> io::Result<Arc<rustls::sign::SingleCertAndKey>> {
    let certified = rustls::sign::CertifiedKey::new(
        certificates(&files.cert_file).map_err(about_file("TLS certificate", &files.cert_file))?,
        signing_key(&files.key_file).map_err(about_file("TLS private key", &files.key_file))?,
    );
    certified.keys_match().map_err(tls_error)?;
    Ok(Arc::new(rustls::sign::SingleCertAndKey::from(certified)))
}

pub fn certificate_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compute the allow-list identity from the first certificate in a PEM file.
pub fn certificate_file_fingerprint(path: &Path) -> io::Result<String> {
    Ok(certificate_fingerprint(
        &certificates(path).map_err(about_file("certificate", path))?[0],
    ))
}

/// A client's TLS configuration and the verifier it was built with.
#[derive(Clone)]
struct ClientTls {
    config: Arc<rustls::ClientConfig>,
    verifier: Arc<rustls::client::WebPkiServerVerifier>,
}

#[derive(Clone)]
pub struct Client {
    address: SocketAddr,
    server_name: ServerName<'static>,
    timeout: Duration,
    tls: ClientTls,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WitnessClient")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Client {
    pub fn new(options: ClientOptions) -> io::Result<Self> {
        Self::with_tls(options, Self::tls_config)
    }

    fn tls_config(files: &TlsFiles) -> io::Result<ClientTls> {
        Self::tls_config_at(files, Arc::new(rustls::time_provider::DefaultTimeProvider))
    }

    /// The configuration with the clock its certificate checks read.
    fn tls_config_at(
        files: &TlsFiles,
        time: Arc<dyn rustls::time_provider::TimeProvider>,
    ) -> io::Result<ClientTls> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots(&files.ca_file)?),
            provider.clone(),
        )
        .build()
        .map_err(tls_error)?;
        let config = rustls::ClientConfig::builder_with_details(provider, time)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_error)?
            .with_webpki_verifier(verifier.clone())
            .with_client_cert_resolver(identity(files)?);
        Ok(ClientTls {
            config: Arc::new(config),
            verifier,
        })
    }

    fn with_tls(
        options: ClientOptions,
        load: impl FnOnce(&TlsFiles) -> io::Result<ClientTls>,
    ) -> io::Result<Self> {
        let timeout = timeout(options.timeout_ms)?;
        let server_name = ServerName::try_from(options.server_name).map_err(tls_error)?;
        let tls = load(&options.tls)?;
        Ok(Self {
            address: options.address,
            server_name,
            timeout,
            tls,
        })
    }

    pub fn call<Q: Serialize, R: DeserializeOwned>(&self, request: &Q) -> io::Result<R> {
        self.call_until(request, Instant::now() + self.timeout)
    }

    pub(crate) fn call_until<Q: Serialize, R: DeserializeOwned>(
        &self,
        request: &Q,
        deadline: Instant,
    ) -> io::Result<R> {
        let id = Uuid::new_v4();
        let bytes = serialize_frame(&WireRequest {
            version: WIRE_VERSION,
            id,
            request,
        })
        .map_err(|_| invalid_input("request serialization failed"))?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(invalid_input("witness request exceeds frame limit"));
        }
        let socket = TcpStream::connect_timeout(&self.address, remaining(deadline)?)
            .map_err(socket_error)?;
        socket.set_nodelay(true).map_err(socket_error)?;
        let io = DeadlineIo { socket, deadline };
        let connection =
            rustls::ClientConnection::new(self.tls.config.clone(), self.server_name.clone())
                .map_err(tls_error)?;
        let mut tls = rustls::StreamOwned::new(connection, io);
        let frame = handshake(&mut tls)
            .and_then(|()| self.verify_resumed(&tls.conn))
            .and_then(|()| write_frame(&mut tls, bytes.expose()))
            .and_then(|()| read_frame(&mut tls))
            .map_err(|error| refusal(&mut tls, error))?;
        let response: WireResponse<R> = parse_response(frame.expose())?;
        remaining(deadline)?;
        answer(response, id)
    }

    /// A resumed handshake restores the server chain that the session's full
    /// handshake verified, without verifying it again: verify it at the
    /// current time before the request is sent, so a frontend certificate
    /// past its notAfter (or no longer valid for the configured name) stops
    /// authenticating when it expires, not when this process restarts. The
    /// error is the one a full handshake reports for the same chain.
    fn verify_resumed(&self, connection: &rustls::ClientConnection) -> io::Result<()> {
        use rustls::client::danger::ServerCertVerifier as _;
        if connection.handshake_kind() != Some(rustls::HandshakeKind::Resumed) {
            return Ok(());
        }
        let (end_entity, intermediates) = connection
            .peer_certificates()
            .and_then(|chain| chain.split_first())
            .ok_or_else(|| invalid_data("resumed witness session has no server certificate"))?;
        let now = self
            .tls
            .config
            .time_provider
            .current_time()
            .ok_or_else(|| {
                invalid_data("current time unavailable for witness certificate check")
            })?;
        self.tls
            .verifier
            .verify_server_cert(end_entity, intermediates, &self.server_name, &[], now)
            .map(|_| ())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

/// Complete the client's side of the handshake before anything is sent.
fn handshake(tls: &mut ClientStream) -> io::Result<()> {
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    Ok(())
}

/// The client's reading of the server's answer frame.
fn parse_response<R: DeserializeOwned>(frame: &[u8]) -> io::Result<WireResponse<R>> {
    serde_json::from_slice(frame).map_err(|_| invalid_data("invalid witness response"))
}

/// What an answer to the request `id` says: its result, or the server's
/// refusal as the kind the caller acts on.
fn answer<R>(response: WireResponse<R>, id: Uuid) -> io::Result<R> {
    if response.version != WIRE_VERSION || response.id != id {
        return Err(invalid_data(
            "witness response version or request id mismatch",
        ));
    }
    match (response.response, response.error) {
        (Some(value), None) => Ok(value),
        (None, Some(error)) => Err(match error {
            WireError::Conflict => {
                io::Error::new(io::ErrorKind::WouldBlock, "witness predecessor conflict")
            }
            WireError::PermissionDenied => {
                io::Error::new(io::ErrorKind::PermissionDenied, "witness operation denied")
            }
            WireError::InvalidRequest => invalid_input("witness request rejected"),
            WireError::Unavailable => {
                io::Error::other("witness request failed; durable outcome may be unknown")
            }
        }),
        _ => Err(invalid_data("ambiguous witness response")),
    }
}

impl Rpc for Client {
    fn call(&self, request: &Request) -> io::Result<Record> {
        let record: Record = Client::call(self, request)?;
        record.validate()?;
        Ok(record)
    }
}

/// A store a witness server serves: the shared state machine
/// (`maki_backing::remote_witness`) applied to one durable copy of the
/// authority's state. A frontend serves any of them through the same
/// handler ([`record_handler`], [`state_handler`]).
pub trait Authority: Send + Sync + 'static {
    /// Apply one operation for the role the client's certificate maps to.
    ///
    /// `deadline` is the connection's: an answer produced after it is never
    /// sent, so an implementation stops its work by it and never applies an
    /// operation once it has passed.
    fn handle_by(&self, role: Role, request: &Request, deadline: Instant) -> io::Result<Record>;
}

/// A local state directory ([`StateStore`]) served by this process.
///
/// Operations are serialized under one lock, held while the store's
/// exclusive process lease covers its directory. Poison makes all
/// subsequent calls fail closed, and it is logged once.
pub struct LocalAuthority {
    store: Mutex<StateStore>,
    reported: AtomicBool,
}

impl From<StateStore> for LocalAuthority {
    fn from(store: StateStore) -> Self {
        Self {
            store: Mutex::new(store),
            reported: AtomicBool::new(false),
        }
    }
}

impl Authority for LocalAuthority {
    /// The wait for the store's lock has no deadline (a blocked filesystem
    /// operation cannot be cancelled), but an operation whose connection
    /// deadline passed meanwhile is not applied: its answer would never be
    /// sent.
    fn handle_by(&self, role: Role, request: &Request, deadline: Instant) -> io::Result<Record> {
        let mut store = self.store.lock().map_err(|_| {
            let error = io::Error::other("witness store poisoned");
            report_poisoned(&self.reported, &error);
            error
        })?;
        remaining(deadline)?;
        let result = store.handle(role, request);
        if let Err(error) = &result {
            if store.is_poisoned() {
                report_poisoned(&self.reported, error);
            }
        }
        result
    }
}

/// [`record_handler`] with the record converted to a JSON value.
pub fn state_handler(authority: impl Authority) -> Arc<Handler> {
    let handler = record_handler(authority);
    Arc::new(move |role, bytes, deadline| {
        serde_json::to_value(handler(role, bytes, deadline)?)
            .map_err(|_| invalid_data("invalid witness state"))
    })
}

/// Return native records for direct serialization by the server. Parsing
/// the operation precedes the authority's work.
pub fn record_handler(authority: impl Authority) -> Arc<Handler<Record>> {
    Arc::new(move |role, request, deadline| {
        let request = operation(request)?;
        authority.handle_by(role, &request, deadline)
    })
}

/// Say once, with its cause, that the authority now answers every request
/// as unavailable: each request's own line does not tell that it will last.
fn report_poisoned(reported: &AtomicBool, cause: &io::Error) {
    if !reported.swap(true, Ordering::AcqRel) {
        tracing::error!(
            error = %cause,
            "the witness state is no longer known; every request is answered as unavailable \
             until maki-witness serve is restarted"
        );
    }
}

/// The name of the action a request asks for, for the log: read as the
/// handler reads it, so it is one of the known names, never peer text.
fn action_name(request: &[u8]) -> &'static str {
    match operation(request).map(|request| request.action) {
        Ok(Action::Inspect) => "inspect",
        Ok(Action::Claim) => "claim",
        Ok(Action::Takeover) => "takeover",
        Ok(Action::RecoverEnrollment) => "recover_enrollment",
        Ok(Action::ClaimRestore { .. }) => "claim_restore",
        Ok(Action::Activate { .. }) => "activate",
        Ok(Action::Advance { .. }) => "advance",
        Ok(Action::Release) => "release",
        Err(_) => "unreadable",
    }
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Writer => "writer",
        Role::Admin => "admin",
    }
}

/// A state handler's reading of the operation a request carries.
fn operation(request: &[u8]) -> io::Result<Request> {
    serde_json::from_slice(request).map_err(|_| invalid_input("invalid witness operation"))
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "witness RPC deadline expired"))
}

struct DeadlineIo {
    socket: TcpStream,
    deadline: Instant,
}

type ClientStream = rustls::StreamOwned<rustls::ClientConnection, DeadlineIo>;
type ServerStream = rustls::StreamOwned<rustls::ServerConnection, DeadlineIo>;
impl Read for DeadlineIo {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(remaining(self.deadline)?))
            .map_err(socket_error)?;
        self.socket.read(bytes).map_err(socket_error)
    }
}
impl Write for DeadlineIo {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(remaining(self.deadline)?))
            .map_err(socket_error)?;
        self.socket.write(bytes).map_err(socket_error)
    }
    fn flush(&mut self) -> io::Result<()> {
        remaining(self.deadline).map(|_| ())
    }
}

/// A socket-layer error means the witness could not be asked, never that it
/// answered. Callers treat these kinds as the authority's final answer
/// (failover stops, a remote rollback session ends), yet the socket layer
/// produces them for local conditions: Linux returns EPERM or EACCES from
/// connect() and send() when netfilter drops a locally generated packet
/// (a full conntrack table, a firewall reload), and std reports both as
/// `PermissionDenied`. Report them as a transport failure with the OS error
/// text instead, so an outage refuses only the operation (BUG-103). Only the
/// server's own answers and TLS failures, which rustls reports as
/// `InvalidData` above this layer (a refused client certificate as
/// `PermissionDenied`, see [`refusal`]), keep a final kind.
fn socket_error(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock => {
            io::Error::new(io::ErrorKind::TimedOut, "witness RPC deadline expired")
        }
        io::ErrorKind::PermissionDenied
        | io::ErrorKind::InvalidInput
        | io::ErrorKind::InvalidData
        | io::ErrorKind::NotFound => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("witness unreachable: local socket error: {error}"),
        ),
        _ => error,
    }
}

/// Bounds the reads after a closed connection: rustls reads at most 4 KiB at
/// a time, and a server sends far less before an alert.
const MAX_ALERT_READS: usize = 32;

/// Report the server's fatal TLS alert instead of the error it caused.
///
/// In TLS 1.3 the client finishes its side of the handshake and writes its
/// request before the server has checked the client certificate. A server
/// that refuses the certificate sends an alert and closes the connection, so
/// the client's next write or read often fails with a broken pipe, a reset
/// or an EOF while the alert sits unread in the socket. Those kinds mean the
/// witness could not be asked: failover would try the next frontend,
/// `transact` would retry and a remote session would keep running. After one
/// of them, read what the server has already sent, without waiting for more
/// (Linux keeps bytes that arrived before a reset readable), and report its
/// alert. A connection that closed without one keeps its transport error.
fn refusal(tls: &mut ClientStream, error: io::Error) -> io::Error {
    let closed = matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    );
    let drain = closed && tls.sock.socket.set_nonblocking(true).is_ok();
    let mut reads = 0;
    loop {
        // A connection that already failed returns its stored error,
        // including an alert received on the normal path.
        match tls.conn.process_new_packets() {
            Err(rustls::Error::AlertReceived(alert)) => {
                // rustls clears `is_handshaking` after queuing the client's
                // final flight. Some of it may still be queued when a write
                // fails, so `wants_write` cannot rule out a refusal.
                let finished_full_handshake = !tls.conn.is_handshaking()
                    && matches!(
                        tls.conn.handshake_kind(),
                        Some(
                            rustls::HandshakeKind::Full
                                | rustls::HandshakeKind::FullWithHelloRetryRequest
                        )
                    );
                return alert_error(alert, finished_full_handshake);
            }
            Err(_) => return error,
            Ok(_) if !drain || reads == MAX_ALERT_READS => return error,
            Ok(_) => reads += 1,
        }
        if !matches!(tls.conn.read_tls(&mut &tls.sock.socket), Ok(1..)) {
            return error;
        }
    }
}

/// Classify certificate-related alerts as denials only after the client
/// reaches its final flight in a full handshake. Earlier alerts can be
/// negotiation failures, and resumed handshakes send no client certificate.
/// `DecryptError` here includes a certificate signed by another key of a CA
/// with the same name. The generic `HandshakeFailure` always stays a TLS error.
fn alert_error(alert: rustls::AlertDescription, finished_full_handshake: bool) -> io::Error {
    use rustls::AlertDescription as Alert;
    match alert {
        Alert::BadCertificate
        | Alert::UnsupportedCertificate
        | Alert::CertificateRevoked
        | Alert::CertificateExpired
        | Alert::CertificateUnknown
        | Alert::UnknownCA
        | Alert::AccessDenied
        | Alert::CertificateRequired
        | Alert::DecryptError
            if finished_full_handshake =>
        {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("witness TLS client authentication failed: received fatal alert {alert:?}"),
            )
        }
        _ => io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(alert),
        ),
    }
}

/// Request bytes borrow guarded frame storage; parse capabilities directly into
/// their zeroizing type, never through an ordinary `serde_json::Value` tree.
///
/// The [`Instant`] is the connection's deadline, which started when the
/// connection was accepted. An answer produced after it is never sent (the
/// server drops the connection instead), so a handler stops its work by it.
pub type Handler<R = serde_json::Value> =
    dyn Fn(Role, &[u8], Instant) -> io::Result<R> + Send + Sync;

pub struct Server {
    config: Arc<rustls::ServerConfig>,
    verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    principals: BTreeMap<String, Role>,
    timeout: Duration,
    workers: Arc<Workers>,
    connection_failures: Throttle,
}

/// The shortest time between two log lines of one throttled kind.
const DIAGNOSTIC_INTERVAL: Duration = Duration::from_secs(60);

/// Lets one log line of a kind through per [`DIAGNOSTIC_INTERVAL`] and
/// counts those it holds back. Whoever can reach the port can fail a
/// connection (a port scan, a TCP health check), and a persistent accept
/// failure repeats every [`ACCEPT_BACKOFF`].
#[derive(Default)]
struct Throttle(Mutex<ThrottleState>);

#[derive(Default)]
struct ThrottleState {
    next: Option<Instant>,
    omitted: u64,
}

impl Throttle {
    /// `Some(lines held back since the last one)` when a line may be
    /// logged at `now`.
    fn admit(&self, now: Instant) -> Option<u64> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.next.is_some_and(|next| now < next) {
            state.omitted += 1;
            return None;
        }
        state.next = Some(now + DIAGNOSTIC_INTERVAL);
        Some(std::mem::take(&mut state.omitted))
    }
}

/// Connections that have not yet been given a worker slot, oldest first.
/// Each entry holds a duplicate of the socket so it can be cut off.
struct Handshakes {
    capacity: usize,
    task_capacity: usize,
    state: Mutex<HandshakeState>,
    released: Condvar,
    /// Woken when an authenticated waiter among the pending is evicted.
    workers: Arc<Workers>,
}

struct HandshakeState {
    next_id: u64,
    live: usize,
    pending: VecDeque<PendingHandshake>,
}

struct PendingHandshake {
    id: u64,
    socket: TcpStream,
    cancelled: Arc<AtomicBool>,
}

/// Charges a connection task until its TLS state and request processing end,
/// including after its pending handshake is evicted.
struct HandshakeTicket {
    table: Arc<Handshakes>,
    id: u64,
    cancelled: Arc<AtomicBool>,
}

impl Handshakes {
    fn new(workers: Arc<Workers>) -> Self {
        Self {
            capacity: workers.limit * 4,
            task_capacity: workers.limit * 5,
            state: Mutex::new(HandshakeState {
                next_id: 0,
                live: 0,
                pending: VecDeque::new(),
            }),
            released: Condvar::new(),
            workers,
        }
    }

    fn admit(
        self: &Arc<Self>,
        socket: &TcpStream,
        deadline: Instant,
    ) -> io::Result<HandshakeTicket> {
        let duplicate = socket.try_clone()?;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while state.pending.len() >= self.capacity {
            if let Some(oldest) = state.pending.pop_front() {
                // A TLS read observes shutdown; an authenticated permit
                // waiter observes cancellation. Neither releases task
                // capacity until its connection task actually exits.
                oldest.cancelled.store(true, Ordering::Release);
                let _ = oldest.socket.shutdown(Shutdown::Both);
                self.workers.wake();
            }
        }
        while state.live >= self.task_capacity {
            state = self
                .released
                .wait_timeout(state, remaining(deadline)?)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        remaining(deadline)?;
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        state.pending.push_back(PendingHandshake {
            id,
            socket: duplicate,
            cancelled: cancelled.clone(),
        });
        state.live += 1;
        Ok(HandshakeTicket {
            table: self.clone(),
            id,
            cancelled,
        })
    }
}

impl HandshakeTicket {
    fn check_cancelled(&self) -> io::Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "witness pending connection evicted",
            ));
        }
        Ok(())
    }

    fn worker_acquired(&self) -> io::Result<()> {
        let mut state = self
            .table
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.check_cancelled()?;
        state.pending.retain(|pending| pending.id != self.id);
        Ok(())
    }
}

impl Drop for HandshakeTicket {
    fn drop(&mut self) {
        let mut state = self
            .table
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.pending.retain(|pending| pending.id != self.id);
        state.live -= 1;
        self.table.released.notify_one();
    }
}

/// Pause after a failed `accept` before trying again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Its drop releases capacity on success, authentication failure, and unwind.
pub struct ConnectionPermit(Arc<Workers>);
impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.active -= 1;
        // Only the oldest waiter may take the slot, and a condition
        // variable wakes an arbitrary one: wake them all.
        self.0.changed.notify_all();
    }
}

/// A server's worker slots. At most `limit` authenticated connections are
/// served at once; those waiting for a slot take one in the order they
/// began waiting, woken when a slot is released or a waiter is evicted,
/// never by polling.
struct Workers {
    limit: usize,
    state: Mutex<WorkerState>,
    changed: Condvar,
}

struct WorkerState {
    active: usize,
    next_id: u64,
    /// The waiting connections, oldest first.
    waiting: VecDeque<u64>,
}

impl Workers {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            state: Mutex::new(WorkerState {
                active: 0,
                next_id: 0,
                waiting: VecDeque::new(),
            }),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WorkerState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn try_reserve(self: &Arc<Self>) -> io::Result<ConnectionPermit> {
        let mut state = self.lock();
        if state.active >= self.limit || !state.waiting.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "witness connection limit reached",
            ));
        }
        state.active += 1;
        Ok(ConnectionPermit(self.clone()))
    }

    /// Wait in line for a slot until `deadline` or until `cancelled` is set
    /// (and [`Workers::wake`] called).
    fn reserve_until(
        self: &Arc<Self>,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<ConnectionPermit> {
        let mut state = self.lock();
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        state.waiting.push_back(id);
        let refused = loop {
            if cancelled.load(Ordering::Acquire) {
                break io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "witness pending connection evicted",
                );
            }
            let left = match remaining(deadline) {
                Ok(left) => left,
                Err(error) => break error,
            };
            if state.active < self.limit && state.waiting.front() == Some(&id) {
                state.waiting.pop_front();
                state.active += 1;
                if state.active < self.limit && !state.waiting.is_empty() {
                    // More than one slot was freed: the next waiter may
                    // have looked before this one took its slot.
                    self.changed.notify_all();
                }
                return Ok(ConnectionPermit(self.clone()));
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        };
        let first = state.waiting.front() == Some(&id);
        state.waiting.retain(|waiting| *waiting != id);
        if first && state.active < self.limit && !state.waiting.is_empty() {
            self.changed.notify_all();
        }
        Err(refused)
    }

    /// Wake every waiter to look at its cancellation flag again.
    fn wake(&self) {
        let _state = self.lock();
        self.changed.notify_all();
    }
}

impl Server {
    pub fn new(options: ServerOptions) -> io::Result<Self> {
        Self::with_time(
            options,
            Arc::new(rustls::time_provider::DefaultTimeProvider),
        )
    }

    /// The server with the clock its certificate checks read.
    fn with_time(
        options: ServerOptions,
        time: Arc<dyn rustls::time_provider::TimeProvider>,
    ) -> io::Result<Self> {
        let timeout = timeout(options.timeout_ms)?;
        if !(1..=256).contains(&options.max_connections) {
            return Err(invalid_input("max_connections must be in 1..=256"));
        }
        if options.principals.is_empty() || options.principals.len() > 256 {
            return Err(invalid_input(
                "between 1 and 256 certificate principals are required",
            ));
        }
        let mut principals = BTreeMap::new();
        for principal in options.principals {
            if principal.certificate_sha256.len() != 64
                || !principal
                    .certificate_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(invalid_input(
                    "principal fingerprint must be 64 lower-case hex characters",
                ));
            }
            if principals
                .insert(principal.certificate_sha256, principal.role)
                .is_some()
            {
                return Err(invalid_input("duplicate certificate principal"));
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots(&options.tls.ca_file)?),
            provider.clone(),
        )
        .build()
        .map_err(tls_error)?;
        let config = rustls::ServerConfig::builder_with_details(provider, time)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_error)?
            .with_client_cert_verifier(verifier.clone())
            .with_cert_resolver(identity(&options.tls)?);
        Ok(Self {
            config: Arc::new(config),
            verifier,
            principals,
            timeout,
            workers: Arc::new(Workers::new(options.max_connections)),
            connection_failures: Throttle::default(),
        })
    }

    /// A worker slot if one is free and no authenticated connection is
    /// waiting for one.
    pub fn try_reserve_connection(&self) -> io::Result<ConnectionPermit> {
        self.workers.try_reserve()
    }

    /// Handle exactly one connection, sharing one absolute network deadline.
    /// The production accept loop bounds pending handshakes and takes a
    /// worker permit only after authentication (see [`Server::serve`]).
    pub fn handle_connection(&self, socket: TcpStream, handler: &Handler) -> io::Result<()> {
        self.handle_until(socket, Instant::now() + self.timeout, handler)
    }

    fn handle_until(
        &self,
        socket: TcpStream,
        deadline: Instant,
        handler: &Handler,
    ) -> io::Result<()> {
        let (tls, role) = self.authenticate(socket, deadline)?;
        self.respond(tls, role, deadline, handler)
    }

    /// TLS 1.3 with a trusted client certificate, mapped to its listed role.
    /// A trusted certificate the allow-list does not name, or a resumed
    /// session's certificate that no longer verifies, has no role; its
    /// request is answered with a denial (see [`Server::respond`]).
    fn authenticate(
        &self,
        socket: TcpStream,
        deadline: Instant,
    ) -> io::Result<(ServerStream, ClientRole)> {
        socket.set_nodelay(true)?;
        let mut io = DeadlineIo { socket, deadline };
        let mut connection =
            rustls::ServerConnection::new(self.config.clone()).map_err(tls_error)?;
        while connection.is_handshaking() {
            connection.complete_io(&mut io)?;
        }
        let certificate = connection
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "client certificate required",
                )
            })?;
        let role = if self.still_valid(&connection) {
            self.principals
                .get(&certificate_fingerprint(certificate))
                .copied()
                .ok_or(CertificateRefusal::Unlisted)
        } else {
            Err(CertificateRefusal::InvalidResumption)
        };
        Ok((rustls::StreamOwned::new(connection, io), role))
    }

    /// A resumed handshake restores the client chain that the session's full
    /// handshake verified, without calling the verifier: verify it again at
    /// the current time, so a certificate past its notAfter stops
    /// authenticating when it expires, not when the frontend restarts and
    /// forgets its sessions. A chain that no longer verifies has no role and
    /// its request is denied like an unlisted certificate's. (A full
    /// handshake refuses it with an alert, which rustls cannot send once the
    /// handshake is complete.)
    fn still_valid(&self, connection: &rustls::ServerConnection) -> bool {
        if connection.handshake_kind() != Some(rustls::HandshakeKind::Resumed) {
            return true;
        }
        let Some((end_entity, intermediates)) = connection
            .peer_certificates()
            .and_then(|chain| chain.split_first())
        else {
            return false;
        };
        self.config.time_provider.current_time().is_some_and(|now| {
            self.verifier
                .verify_client_cert(end_entity, intermediates, now)
                .is_ok()
        })
    }

    /// Answer the connection's one request. Without a role (a trusted but
    /// unlisted certificate) the handler is never called and the answer is
    /// a denial bound to the request id, which the client reports as
    /// `PermissionDenied`, a final answer. Closing the connection instead
    /// looks to the client like an outage: failover would try the next
    /// frontend and a remote session would keep running.
    ///
    /// For the same reason an envelope this server refuses (another wire
    /// version, an unknown field) is answered as invalid, or denied without a
    /// role, when it still names its request id (see [`refused_envelope_id`]):
    /// a client of this version reports `InvalidInput` or `PermissionDenied`,
    /// both final, and one of another version receives an answer in a
    /// version it does not read. A frame that names no id cannot be answered
    /// and closes the connection.
    ///
    /// The answer is [`answer_request`]'s, which the fuzz harness calls too.
    fn respond<R: Serialize>(
        &self,
        mut tls: ServerStream,
        role: ClientRole,
        deadline: Instant,
        handler: &Handler<R>,
    ) -> io::Result<()> {
        let peer = tls.sock.socket.peer_addr().ok();
        let failed = |error: io::Error| {
            self.connection_failed(peer, &error);
            error
        };
        let frame = read_frame(&mut tls).map_err(failed)?;
        let answered = answer_request(&frame, role, deadline, handler, |operation, error| {
            log_refusal(&tls, role.ok(), operation, error)
        })
        .map_err(failed)?;
        write_frame(&mut tls, answered.frame.expose()).map_err(failed)?;
        answered.result()
    }

    /// Log a connection that ended without its answer, at most once per
    /// [`DIAGNOSTIC_INTERVAL`] (see [`Throttle`]).
    fn connection_failed(&self, peer: Option<SocketAddr>, error: &io::Error) {
        let Some(omitted) = self.connection_failures.admit(Instant::now()) else {
            return;
        };
        match peer {
            Some(peer) => tracing::warn!(
                %error,
                omitted,
                "witness connection from {peer} failed before it was answered"
            ),
            None => tracing::warn!(
                %error,
                omitted,
                "a witness connection failed before it was answered"
            ),
        }
    }

    /// Serve connections, retrying accept and thread-creation failures.
    ///
    /// A worker slot (`max_connections`) is taken only after TLS has
    /// authenticated a listed certificate, and an authenticated connection
    /// waits for one, in line behind those that began waiting before it,
    /// until its deadline or eviction. Before
    /// that, a connection only holds a handshake slot: those are bounded at
    /// four per worker, and when they are all taken the oldest pending
    /// handshake is cancelled and cut off. A separate lifetime charge bounds
    /// all connection tasks (including evicted tasks and their TLS objects)
    /// to five per worker. Admission waits for reclamation before spawning
    /// another task. Idle unauthenticated sockets therefore cannot starve a
    /// client that completes TLS promptly (BUG-104). A trusted certificate
    /// the allow-list does not name never takes a worker: its one request is
    /// read and denied while it holds only its handshake slot.
    pub fn serve(self: Arc<Self>, listener: TcpListener, handler: Arc<Handler>) -> io::Result<()> {
        self.serve_with(listener, handler)
    }

    /// Serialize typed handler responses directly into the wire envelope.
    pub fn serve_with<R: Serialize + 'static>(
        self: Arc<Self>,
        listener: TcpListener,
        handler: Arc<Handler<R>>,
    ) -> io::Result<()> {
        let handshakes = self.handshakes();
        self.serve_incoming(listener.incoming(), handler, handshakes, |task| {
            std::thread::Builder::new()
                .name("maki-witness-rpc".into())
                .spawn(task)
                .map(|_| ())
        })
    }

    fn serve_incoming<R: Serialize + 'static>(
        self: Arc<Self>,
        incoming: impl IntoIterator<Item = io::Result<TcpStream>>,
        handler: Arc<Handler<R>>,
        handshakes: Arc<Handshakes>,
        mut spawn: impl FnMut(Box<dyn FnOnce() + Send>) -> io::Result<()>,
    ) -> io::Result<()> {
        let accept_failures = Throttle::default();
        let spawn_failures = Throttle::default();
        for accepted in incoming {
            let socket = match accepted {
                Ok(socket) => socket,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // BUG-111: running out of descriptors or buffers (EMFILE,
                // ENFILE, ENOBUFS), or a connection aborted before accept,
                // is transient. Returning ended the service and with it the
                // freshness authority of every volume using it. Pause so a
                // persistent failure does not spin, and keep accepting, as
                // the control socket does (O-04).
                Err(error) => {
                    if let Some(omitted) = accept_failures.admit(Instant::now()) {
                        tracing::warn!(
                            %error,
                            omitted,
                            "accepting a witness connection failed; retrying"
                        );
                    }
                    std::thread::sleep(ACCEPT_BACKOFF);
                    continue;
                }
            };
            let peer = socket.peer_addr().ok();
            let deadline = Instant::now() + self.timeout;
            let ticket = match handshakes.admit(&socket, deadline) {
                Ok(ticket) => ticket,
                Err(error) => {
                    self.connection_failed(peer, &error);
                    continue;
                }
            };
            let server = self.clone();
            let handler = handler.clone();
            let spawned = spawn(Box::new(move || {
                // Keep this outside the inner closure so TLS state is
                // destroyed before the task's lifetime charge releases.
                let ticket = ticket;
                // No application payloads or remote error text are logged;
                // `respond` logs what happens to the request.
                let accepted = (|| -> io::Result<_> {
                    let (tls, role) = server.authenticate(socket, deadline)?;
                    let permit = match role {
                        Ok(_) => {
                            let permit = server.reserve_until(deadline, &ticket)?;
                            ticket.worker_acquired()?;
                            Some(permit)
                        }
                        Err(_) => None,
                    };
                    Ok((tls, role, permit))
                })();
                match accepted {
                    Ok((tls, role, _permit)) => {
                        let _ = server.respond(tls, role, deadline, handler.as_ref());
                    }
                    Err(error) => server.connection_failed(peer, &error),
                }
            }));
            if let Err(error) = spawned {
                // Thread creation can hit the same transient resource
                // pressure as accept. Dropping the failed task closes its
                // socket and releases its ticket; keep the listener alive.
                if let Some(omitted) = spawn_failures.admit(Instant::now()) {
                    tracing::warn!(
                        %error,
                        omitted,
                        "starting a witness connection thread failed; the connection was dropped"
                    );
                }
                std::thread::sleep(ACCEPT_BACKOFF);
            }
        }
        Ok(())
    }

    /// The pending-connection table of one `serve` loop over these workers.
    fn handshakes(&self) -> Arc<Handshakes> {
        Arc::new(Handshakes::new(self.workers.clone()))
    }

    /// Wait for a worker slot until `deadline`, observing handshake eviction.
    fn reserve_until(
        &self,
        deadline: Instant,
        ticket: &HandshakeTicket,
    ) -> io::Result<ConnectionPermit> {
        self.workers.reserve_until(deadline, &ticket.cancelled)
    }
}

/// A server's answer to one request frame (see [`answer_request`]).
struct Answered<R> {
    /// The answer as it is written to the connection.
    frame: SecretBuffer,
    /// What the handler returned, or the refusal answered in its place.
    outcome: io::Result<R>,
    /// Whether the handler was called: the request was read and the
    /// certificate has a role.
    handled: bool,
}

impl<R> Answered<R> {
    /// What [`Server::respond`] returns: success once the handler was
    /// called, whatever it answered, and otherwise the refusal.
    fn result(self) -> io::Result<()> {
        match self.outcome {
            Ok(_) => Ok(()),
            Err(_) if self.handled => Ok(()),
            Err(refused) => Err(refused),
        }
    }
}

/// Answer the request `frame` holds, as [`Server::respond`] does, apart
/// from the connection that carries it: `role` is what the client's
/// certificate maps to, `refused` logs a refusal (the request's operation
/// and the error). An error means the frame is not answered: it names no
/// request id, or `deadline` passed before the handler was called or before
/// its answer was serialized.
fn answer_request<R: Serialize>(
    frame: &SecretBuffer,
    role: ClientRole,
    deadline: Instant,
    handler: &Handler<R>,
    refused: impl FnOnce(&[u8], &io::Error),
) -> io::Result<Answered<R>> {
    let (id, outcome, handled) = match parse_request(frame) {
        Ok(request) => {
            remaining(deadline)?;
            let operation = request.request.get().as_bytes();
            let outcome = match role {
                Ok(role) => handler(role, operation, deadline),
                Err(reason) => Err(reason.error()),
            };
            if let Err(error) = &outcome {
                refused(operation, error);
            }
            (request.id, outcome, role.is_ok())
        }
        Err(error) => {
            let Some(id) = refused_envelope_id(frame) else {
                return Err(error);
            };
            let error = match role {
                Ok(_) => error,
                Err(reason) => reason.error(),
            };
            refused(b"", &error);
            (id, Err(error), false)
        }
    };
    remaining(deadline)?;
    let frame = serialize_frame(&WireResponse {
        version: WIRE_VERSION,
        id,
        response: outcome.as_ref().ok(),
        error: outcome.as_ref().err().map(wire_error),
    })
    .map_err(|_| invalid_data("witness response serialization failed"))?;
    Ok(Answered {
        frame,
        outcome,
        handled,
    })
}

/// The server's reading of a request frame: the envelope, which must be of
/// this wire version, around the operation the handler reads.
fn parse_request(frame: &SecretBuffer) -> io::Result<IncomingRequest<'_>> {
    let request: IncomingRequest<'_> = serde_json::from_slice(frame.expose())
        .map_err(|_| invalid_data("invalid witness request"))?;
    if request.version != WIRE_VERSION {
        return Err(invalid_data("unsupported witness wire version"));
    }
    Ok(request)
}

/// The request id of a frame whose envelope [`parse_request`] refused, read
/// leniently (any version, unknown fields ignored), so that the refusal can
/// be answered bound to it. Only the id is kept; nothing else of the frame
/// is copied out of it.
fn refused_envelope_id(frame: &SecretBuffer) -> Option<Uuid> {
    #[derive(Deserialize)]
    struct Envelope {
        id: Uuid,
    }
    serde_json::from_slice::<Envelope>(frame.expose())
        .ok()
        .map(|envelope| envelope.id)
}

/// Log why a request was refused, before the answer is sent. The error is
/// the handler's own (or the allow-list's), never text from the peer.
fn log_refusal(tls: &ServerStream, role: Option<Role>, operation: &[u8], error: &io::Error) {
    let certificate = tls
        .conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|certificate| certificate_fingerprint(certificate))
        .unwrap_or_default();
    let Some(role) = role else {
        tracing::warn!(
            certificate_sha256 = %certificate,
            "denied a witness request: {error}"
        );
        return;
    };
    let role = role_name(role);
    let action = action_name(operation);
    match wire_error(error) {
        WireError::PermissionDenied => tracing::warn!(
            certificate_sha256 = %certificate,
            role,
            action,
            %error,
            "denied a witness request"
        ),
        WireError::Unavailable => tracing::warn!(
            certificate_sha256 = %certificate,
            role,
            action,
            %error,
            "answered a witness request as unavailable"
        ),
        WireError::InvalidRequest => tracing::warn!(
            certificate_sha256 = %certificate,
            role,
            action,
            %error,
            "rejected a witness request as invalid"
        ),
        WireError::Conflict => tracing::info!(
            certificate_sha256 = %certificate,
            role,
            action,
            %error,
            "refused a witness request that does not match the current record"
        ),
    }
}

/// The refusal a handler's error is answered with.
fn wire_error(error: &io::Error) -> WireError {
    match error.kind() {
        io::ErrorKind::WouldBlock => WireError::Conflict,
        io::ErrorKind::PermissionDenied => WireError::PermissionDenied,
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => WireError::InvalidRequest,
        _ => WireError::Unavailable,
    }
}

// The limit applies while serializing, before any allocation can grow to the
// size of a caller's unbounded request or response.
fn serialize_frame(value: &impl Serialize) -> io::Result<SecretBuffer> {
    struct Bounded(SecretBuffer);
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > MAX_FRAME_BYTES - self.0.len() {
                return Err(invalid_input("witness serialization exceeds frame limit"));
            }
            let required = self.0.len() + bytes.len();
            if required > self.0.capacity() {
                // Keep both allocations guarded while copying. Capacity doubles for
                // fragmented JSON, or jumps directly to fit a large serializer write.
                let capacity = required
                    .max(self.0.capacity().saturating_mul(2))
                    .min(MAX_FRAME_BYTES);
                let mut grown = allocate(capacity)?;
                grown
                    .try_extend_from_slice(self.0.expose())
                    .map_err(|_| invalid_input("witness frame exceeds reserved capacity"))?;
                self.0 = grown;
            }
            self.0
                .try_extend_from_slice(bytes)
                .map_err(|_| invalid_input("witness serialization exceeds frame limit"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn allocate(capacity: usize) -> io::Result<SecretBuffer> {
        SecretBuffer::with_capacity(capacity)
            .map_err(|_| io::Error::other("witness frame allocation failed"))
    }
    let mut output = Bounded(allocate(128)?);
    serde_json::to_writer(&mut output, value)
        .map_err(|_| invalid_input("witness serialization failed or exceeded frame limit"))?;
    Ok(output.0)
}

fn read_frame(input: &mut impl Read) -> io::Result<SecretBuffer> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(invalid_data("invalid witness frame size"));
    }
    let mut bytes = SecretBuffer::zeroed(len);
    input.read_exact(bytes.expose_mut())?;
    Ok(bytes)
}

fn write_frame(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err(invalid_input("invalid witness frame size"));
    }
    output.write_all(&(bytes.len() as u32).to_be_bytes())?;
    output.write_all(bytes)?;
    output.flush()
}

// The unit tests share the integration tests' credential fixture, which
// names the crate as `maki_witness`.
#[cfg(test)]
extern crate self as maki_witness;

#[cfg(test)]
#[path = "../tests/support/witness_tls.rs"]
mod witness_tls;

#[cfg(test)]
mod server_tests;

#[cfg(test)]
mod resumption_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// The server answers exactly the kinds its clients take as final with
    /// a refusal, and every other failure as unavailable.
    #[test]
    fn handler_errors_are_refused_exactly_when_they_are_final_answers() {
        for kind in [
            io::ErrorKind::InvalidData,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::NotFound,
            io::ErrorKind::TimedOut,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::Other,
        ] {
            let error = io::Error::from(kind);
            let refused = !matches!(wire_error(&error), WireError::Unavailable);
            assert_eq!(
                refused,
                maki_backing::remote_witness::is_final_answer(&error),
                "{kind:?}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn local_socket_errors_are_transport_failures_not_final_answers() {
        for errno in [libc::EPERM, libc::EACCES, libc::EINVAL, libc::ENOENT] {
            let error = socket_error(io::Error::from_raw_os_error(errno));
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{errno}");
            assert!(error.to_string().starts_with("witness unreachable"));
        }
        assert_eq!(
            socket_error(io::Error::from(io::ErrorKind::WouldBlock)).kind(),
            io::ErrorKind::TimedOut
        );
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::TimedOut,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert_eq!(socket_error(io::Error::from(kind)).kind(), kind);
        }
    }

    #[test]
    fn witness_frame_allocation_tracks_the_encoded_size() {
        let request = WireRequest {
            version: WIRE_VERSION,
            id: Uuid::nil(),
            request: "inspect",
        };
        let encoded = serialize_frame(&request).unwrap();
        assert_eq!(encoded.expose(), serde_json::to_vec(&request).unwrap());
        assert!(
            encoded.capacity() <= 256,
            "reserved {} bytes for {} JSON bytes",
            encoded.capacity(),
            encoded.len()
        );
        let at_limit = serialize_frame(&"x".repeat(MAX_FRAME_BYTES - 2)).unwrap();
        assert_eq!(at_limit.len(), MAX_FRAME_BYTES);
        assert_eq!(at_limit.expose()[0], b'"');
        assert_eq!(at_limit.expose()[MAX_FRAME_BYTES - 1], b'"');
        assert!(serialize_frame(&"x".repeat(MAX_FRAME_BYTES - 1)).is_err());
    }

    #[test]
    fn frame_roundtrip() {
        let mut bytes = Vec::new();
        write_frame(&mut bytes, b"metadata").unwrap();
        assert_eq!(
            read_frame(&mut bytes.as_slice()).unwrap().expose(),
            b"metadata"
        );
    }

    #[test]
    fn oversized_frame_is_rejected_before_reading_body() {
        let header = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes();
        assert_eq!(
            read_frame(&mut header.as_slice()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn zero_length_and_truncated_frames_are_rejected() {
        assert_eq!(
            read_frame(&mut [0, 0, 0, 0].as_slice()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_frame(&mut [0, 0, 0].as_slice()).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            read_frame(&mut [0, 0, 0, 2, b'a'].as_slice())
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn outbound_oversize_never_writes_a_prefix() {
        let mut output = Vec::new();
        assert_eq!(
            write_frame(&mut output, &vec![0; MAX_FRAME_BYTES + 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(output.is_empty());
    }
}
