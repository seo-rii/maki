//! Quorum-backed authority using the etcd v3 linearizable KV API.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use maki_backing::remote_witness::{
    is_final_answer, Action, CanonicalState, Record, Request, Role,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{Authority, TlsFiles};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EtcdEndpoint {
    pub address: SocketAddr,
    pub server_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EtcdOptions {
    pub endpoints: Vec<EtcdEndpoint>,
    /// Decimal string in configuration: TOML cannot represent every uint64 ID.
    #[serde(with = "cluster_id")]
    pub cluster_id: u64,
    pub storage_identity: Uuid,
    pub key: String,
    pub timeout_ms: u64,
    pub tls: TlsFiles,
}

mod cluster_id {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&id.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty()
            || (text.len() > 1 && text.starts_with('0'))
            || !text.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(serde::de::Error::custom(
                "cluster_id must be a canonical decimal string",
            ));
        }
        text.parse()
            .map_err(|_| serde::de::Error::custom("cluster_id is outside uint64 range"))
    }
}

const MAX_STATE_BYTES: usize = 64 * 1024;
const MAX_JSON_BYTES: usize = 256 * 1024;
const MAX_ENDPOINTS: usize = 8;

struct Endpoint {
    client: reqwest::blocking::Client,
    base: reqwest::Url,
}

/// Stateless frontends share exactly this key on the pinned etcd quorum.
///
/// No witness state is cached, leased, or recovered from a local replica. An
/// operator restoring etcd itself must create a new cluster identity and must
/// never silently replace this pin with a rolled-back authority snapshot.
pub struct EtcdStore {
    endpoints: Vec<Endpoint>,
    cluster_id: u64,
    identity: [u8; 16],
    key: String,
    // Only the linearizable Range request is constant. Every reply is fresh.
    range_body: Bytes,
    timeout: Duration,
    cursor: AtomicUsize,
}

struct Snapshot {
    state: CanonicalState,
    bytes: Vec<u8>,
    revision: i64,
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone, Copy)]
enum KvRequest {
    Range,
    Transaction,
}

impl KvRequest {
    fn path(self) -> &'static str {
        match self {
            Self::Range => "/v3/kv/range",
            Self::Transaction => "/v3/kv/txn",
        }
    }

    fn network_error(self, error: &(dyn std::error::Error + 'static)) -> io::Error {
        // Inspect typed causes, including reqwest inside Read's io::Error.
        // Keep URLs, response bytes and upstream diagnostics out of the answer.
        let mut kind = io::ErrorKind::Other;
        for cause in maki_crypto::error::causes(error).take(32) {
            if cause.is::<rustls::Error>() {
                return invalid_data("etcd TLS authentication or protocol failed");
            }
            if let Some(request) = cause.downcast_ref::<reqwest::Error>() {
                if request.is_timeout() {
                    kind = io::ErrorKind::TimedOut;
                } else if request.is_connect() && kind == io::ErrorKind::Other {
                    kind = io::ErrorKind::ConnectionAborted;
                }
            }
            if cause
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
            {
                kind = io::ErrorKind::TimedOut;
            }
        }
        let message = match (self, kind) {
            (Self::Range, io::ErrorKind::TimedOut) => "etcd range read deadline expired",
            (Self::Transaction, io::ErrorKind::TimedOut) => {
                "etcd transaction deadline expired; durable outcome may be unknown"
            }
            (_, io::ErrorKind::ConnectionAborted) => "etcd quorum connection failed",
            (Self::Range, _) => "etcd range read failed",
            (Self::Transaction, _) => "etcd transaction failed; durable outcome may be unknown",
        };
        io::Error::new(kind, message)
    }
}

fn remaining(deadline: Instant, now: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "etcd operation deadline expired"))
}

/// Reserve a share of the operation's remaining time, including preparing
/// the request. Only convert back to a relative timeout just before send.
fn attempt_deadline(start: Instant, deadline: Instant, shares: usize) -> io::Result<Instant> {
    let budget = remaining(deadline, start)? / shares as u32;
    if budget.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "etcd RPC budget exhausted",
        ));
    }
    Ok(start + budget)
}

/// How many shares to divide the remaining time into before a compare-and-put.
///
/// The range just read answered on the same endpoint, so the transaction is
/// given half of what is left and the other half is kept for resolving an
/// unanswered one through a fresh range elsewhere. An equal share of every
/// attempt that could follow (1/(2n+2) of the timeout at first) abandoned a
/// commit that was merely slow, such as one behind a WAL fsync stall, and
/// proposed it again on another endpoint up to 2n+2 times. The last attempt
/// has nothing left to keep time for and waits for all of it.
fn transaction_shares(attempts_left: usize) -> usize {
    attempts_left.clamp(1, 2)
}

/// Whether a request that failed on one endpoint is asked of the next: every
/// failure but a final answer ([`is_final_answer`], which a refused TLS
/// handshake is too, see [`KvRequest::network_error`]).
fn retryable(error: &io::Error) -> bool {
    !is_final_answer(error)
}

fn decimal(value: &Value) -> io::Result<u64> {
    let text = value
        .as_str()
        .ok_or_else(|| invalid_data("invalid etcd integer encoding"))?;
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid_data("invalid etcd integer encoding"));
    }
    text.parse()
        .map_err(|_| invalid_data("etcd integer outside range"))
}

fn encoded(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

impl EtcdStore {
    fn configured(options: EtcdOptions) -> io::Result<Self> {
        let timeout = crate::timeout(options.timeout_ms)?;
        if options.cluster_id == 0 || options.storage_identity.is_nil() {
            return Err(invalid_input(
                "etcd cluster and storage identity pins are required",
            ));
        }
        if !(1..=MAX_ENDPOINTS).contains(&options.endpoints.len()) {
            return Err(invalid_input("etcd needs one to eight distinct endpoints"));
        }
        if options.key.len() > 1024
            || !options.key.starts_with("/maki/witness/")
            || options.key.len() == "/maki/witness/".len()
            || options.key.contains("//")
            || !options
                .key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_".contains(&b))
        {
            return Err(invalid_input(
                "etcd witness key must be a bounded /maki/witness/ path",
            ));
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(crate::tls_error)?
        .with_root_certificates(crate::roots(&options.tls.ca_file)?)
        .with_client_cert_resolver(crate::identity(&options.tls)?);
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        // A resumed handshake restores the gateway's certificate chain
        // without verifying it again, so an expired or no longer trusted
        // gateway certificate would keep authenticating while a ticket
        // lasted. Connections are pooled, so a full handshake per new
        // connection costs little; reqwest gives no way to check the
        // restored chain as the witness client does.
        tls.resumption = rustls::client::Resumption::disabled();
        let mut addresses = BTreeSet::new();
        let mut endpoints = Vec::with_capacity(options.endpoints.len());
        for endpoint in options.endpoints {
            if endpoint.address.port() == 0 || !addresses.insert(endpoint.address) {
                return Err(invalid_input(
                    "etcd endpoints must have distinct nonzero socket addresses",
                ));
            }
            let name = rustls::pki_types::ServerName::try_from(endpoint.server_name.clone())
                .map_err(|_| invalid_input("invalid etcd certificate server name"))?;
            if let rustls::pki_types::ServerName::IpAddress(ip) = name {
                if std::net::IpAddr::from(ip) != endpoint.address.ip() {
                    return Err(invalid_input(
                        "etcd IP certificate identity must match its pinned socket IP",
                    ));
                }
            }
            let host = if endpoint.server_name.contains(':') {
                format!("[{}]", endpoint.server_name)
            } else {
                endpoint.server_name.clone()
            };
            let base = reqwest::Url::parse(&format!("https://{host}:{}/", endpoint.address.port()))
                .map_err(|_| invalid_input("invalid etcd endpoint URL"))?;
            let client = reqwest::blocking::Client::builder()
                .use_preconfigured_tls(tls.clone())
                .http1_only()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .pool_max_idle_per_host(1)
                .resolve(
                    base.host_str().expect("validated endpoint host"),
                    endpoint.address,
                )
                .connect_timeout(timeout)
                .timeout(timeout)
                .build()
                .map_err(|_| invalid_input("invalid etcd TLS client configuration"))?;
            endpoints.push(Endpoint { client, base });
        }
        let key = encoded(options.key.as_bytes());
        let range_body = request_bytes(&json!({"key":key,"serializable":false,"limit":"1"}))?;
        Ok(Self {
            endpoints,
            cluster_id: options.cluster_id,
            identity: *options.storage_identity.as_bytes(),
            key,
            range_body,
            timeout,
            cursor: AtomicUsize::new(0),
        })
    }

    /// Initialize only an absent key. Ambiguous enrollment errors require open
    /// and inspection; initialization never overwrites an existing value.
    pub fn create(options: EtcdOptions, identity: [u8; 16]) -> io::Result<Self> {
        Self::create_with_record(options, identity).map(|(store, _)| store)
    }

    /// Return the exact initial record committed by the successful transaction.
    pub fn create_with_record(
        options: EtcdOptions,
        identity: [u8; 16],
    ) -> io::Result<(Self, Record)> {
        if identity != *options.storage_identity.as_bytes() {
            return Err(invalid_input(
                "initialization identity differs from configured pin",
            ));
        }
        let state = CanonicalState::initial(identity)?;
        let store = Self::configured(options)?;
        let deadline = Instant::now() + store.timeout;
        let (current, endpoint) = store.load(deadline, None)?;
        if current.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "etcd witness key already enrolled",
            ));
        }
        let body = json!({
            "compare":[{"key":store.key,"target":"VERSION","result":"EQUAL","version":"0"}],
            "success":[{"request_put":{"key":store.key,"value":encoded(&state.encode()?)}}],
            "failure":[{"request_range":{"key":store.key,"serializable":false}}]
        });
        // The preceding Range authenticated the cluster on this exact endpoint.
        let response = store
            .prepare_post(
                endpoint,
                KvRequest::Transaction,
                request_bytes(&body)?,
                deadline,
            )?
            .send()?;
        created(&response, &store.key, &store.identity)?;
        Ok((store, state.record().clone()))
    }

    /// Serving performs a quorum read and refuses missing or mismatched state.
    pub fn open(options: EtcdOptions) -> io::Result<Self> {
        let store = Self::configured(options)?;
        store
            .load(Instant::now() + store.timeout, None)?
            .0
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "etcd witness key is not enrolled")
            })?;
        Ok(store)
    }

    /// Execute the shared state machine against one linearizable quorum key.
    /// A retry uses the identical role and operation body, never a new claim.
    ///
    /// The deadline bounds every request to etcd (each one's timeout is taken
    /// from what is left of it); an answer read within that timeout is
    /// returned, never discarded for the microseconds spent decoding it. A
    /// committed transaction refused that way would be replayed by the
    /// client for nothing, and the frontend checks its connection's own
    /// deadline before it answers.
    pub fn handle(&self, role: Role, request: &Request) -> io::Result<Record> {
        self.handle_by(role, request, Instant::now() + self.timeout)
    }

    /// [`EtcdStore::handle`], ending by `deadline` if that comes before the
    /// store's own `timeout_ms`: a frontend passes the connection's deadline,
    /// after which its answer would never be sent.
    pub fn handle_by(
        &self,
        role: Role,
        request: &Request,
        deadline: Instant,
    ) -> io::Result<Record> {
        let deadline = deadline.min(Instant::now() + self.timeout);
        let attempts = self.endpoints.len() * 2 + 2;
        let mut uncertain = None;
        let mut retry_start = None;
        for attempt in 0..attempts {
            let (current, endpoint) = self.load(deadline, retry_start).map_err(|error| {
                if uncertain.is_some() {
                    io::Error::new(
                        error.kind(),
                        format!("{error}. The preceding transaction may have committed"),
                    )
                } else {
                    error
                }
            })?;
            let current = current.ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "etcd witness key disappeared")
            })?;
            if request.action == Action::Inspect {
                return Ok(current.state.inspect(request)?.clone());
            }
            let candidate = current.state.apply(role, request)?;
            let bytes = candidate.encode()?;
            if bytes == current.bytes {
                return Ok(candidate.record().clone());
            }
            let body = json!({
                "compare":[
                    {"key":self.key,"target":"MOD","result":"EQUAL","mod_revision":current.revision.to_string()},
                    {"key":self.key,"target":"VALUE","result":"EQUAL","value":encoded(&current.bytes)}
                ],
                "success":[{"request_put":{"key":self.key,"value":encoded(&bytes)}}],
                "failure":[{"request_range":{"key":self.key,"serializable":false}}]
            });
            let until = attempt_deadline(
                Instant::now(),
                deadline,
                transaction_shares(attempts - attempt),
            )?;
            // Only the send can leave a commit in doubt. In particular,
            // expiry while preparing the request is an unsent timeout.
            let prepared = self.prepare_post(
                endpoint,
                KvRequest::Transaction,
                request_bytes(&body)?,
                until,
            )?;
            match prepared.send() {
                Ok(response) => {
                    return transacted(
                        &response,
                        &self.key,
                        &self.identity,
                        &candidate,
                        role,
                        request,
                    );
                }
                Err(error) if retryable(&error) => {
                    // Commit may have occurred. The next fresh Range resolves the
                    // persisted operation digest before any mutation is retried.
                    uncertain = Some(error);
                    let next = (endpoint + 1) % self.endpoints.len();
                    retry_start = Some(next);
                    self.cursor.store(next, Ordering::Relaxed);
                }
                Err(error) => return Err(error),
            }
        }
        Err(uncertain
            .unwrap_or_else(|| io::Error::other("etcd witness operation remains uncertain")))
    }

    fn prepare_post(
        &self,
        endpoint: usize,
        operation: KvRequest,
        bytes: Bytes,
        deadline: Instant,
    ) -> io::Result<PreparedPost> {
        let endpoint = &self.endpoints[endpoint];
        let url = endpoint
            .base
            .join(operation.path())
            .map_err(|_| invalid_input("invalid etcd request path"))?;
        let request = endpoint
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes)
            .timeout(remaining(deadline, Instant::now())?);
        Ok(PreparedPost {
            request,
            operation,
            cluster_id: self.cluster_id,
        })
    }

    fn load(
        &self,
        deadline: Instant,
        retry_start: Option<usize>,
    ) -> io::Result<(Option<Snapshot>, usize)> {
        // Concurrent reads may change the shared preference. An unresolved
        // transaction must still start at its own next endpoint.
        let start = retry_start.unwrap_or_else(|| self.cursor.load(Ordering::Relaxed));
        let mut last = None;
        for offset in 0..self.endpoints.len() {
            let endpoint = (start + offset) % self.endpoints.len();
            let until = attempt_deadline(Instant::now(), deadline, self.endpoints.len() - offset)?;
            match self
                .prepare_post(endpoint, KvRequest::Range, self.range_body.clone(), until)
                .and_then(PreparedPost::send)
            {
                Ok(response) => {
                    let state = self.snapshot(&response)?;
                    self.cursor.store(endpoint, Ordering::Relaxed);
                    return Ok((state, endpoint));
                }
                Err(error) if retryable(&error) => last = Some(error),
                Err(error) => return Err(error),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("etcd quorum is unavailable")))
    }

    fn snapshot(&self, response: &Value) -> io::Result<Option<Snapshot>> {
        snapshot(response, &self.key, &self.identity)
    }
}

struct PreparedPost {
    request: reqwest::blocking::RequestBuilder,
    operation: KvRequest,
    cluster_id: u64,
}

impl PreparedPost {
    fn send(self) -> io::Result<Value> {
        let response = self
            .request
            .send()
            .map_err(|error| self.operation.network_error(&error))?;
        if !response.status().is_success() {
            return Err(match response.status().as_u16() {
                401 | 403 => io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "etcd backend authentication denied",
                ),
                400 => invalid_input("etcd backend rejected request"),
                300..=399 => invalid_data("etcd redirects are forbidden"),
                _ => io::Error::other("etcd backend unavailable"),
            });
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_JSON_BYTES as u64)
        {
            return Err(invalid_data("etcd response exceeds size limit"));
        }
        let mut bytes = Vec::new();
        response
            .take((MAX_JSON_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| self.operation.network_error(&error))?;
        answer(&bytes, self.cluster_id)
    }
}

fn request_bytes(body: &Value) -> io::Result<Bytes> {
    let bytes = serde_json::to_vec(body).map_err(|_| invalid_input("invalid etcd request"))?;
    if bytes.len() > MAX_JSON_BYTES {
        return Err(invalid_input("etcd request exceeds size limit"));
    }
    Ok(bytes.into())
}

/// The body of etcd's answer to a request: JSON, within the size limit,
/// from the pinned cluster.
fn answer(bytes: &[u8], cluster_id: u64) -> io::Result<Value> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(invalid_data("etcd response exceeds size limit"));
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| invalid_data("invalid etcd response JSON"))?;
    if decimal(&value["header"]["cluster_id"])? != cluster_id {
        return Err(invalid_data(
            "etcd response differs from pinned cluster identity",
        ));
    }
    Ok(value)
}

/// What etcd's answer to a compare-and-put transaction says.
enum Transaction<'a> {
    /// The comparison held and the state was put.
    Committed,
    /// The comparison failed: the range answer that shows the key's value.
    Compared(&'a Value),
}

fn transaction(response: &Value) -> io::Result<Transaction<'_>> {
    // protobuf JSON omits fields holding their default false.
    match response
        .get("succeeded")
        .map(Value::as_bool)
        .unwrap_or(Some(false))
    {
        Some(true) => Ok(Transaction::Committed),
        Some(false) => response
            .get("responses")
            .and_then(Value::as_array)
            .filter(|responses| responses.len() == 1)
            .and_then(|responses| responses[0].get("response_range"))
            .map(Transaction::Compared)
            .ok_or_else(|| invalid_data("etcd comparison returned no exact predecessor")),
        None => Err(invalid_data("invalid etcd transaction response")),
    }
}

/// What the answer to the creating transaction says: the initial state was
/// put, or the key already holds a state, which the comparison's range
/// answer must show (`AlreadyExists`).
fn created(response: &Value, key: &str, identity: &[u8; 16]) -> io::Result<()> {
    if let Transaction::Compared(range) = transaction(response)? {
        snapshot(range, key, identity)?
            .ok_or_else(|| invalid_data("etcd enrollment comparison returned no existing state"))?;
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "etcd witness initialization comparison failed",
        ));
    }
    Ok(())
}

/// The record that the answer to the compare-and-put transaction of
/// `request`, which was to put `candidate`, leaves the authority with: the
/// candidate's when it was committed, and otherwise what [`compared`] reads
/// from the state the comparison's range answer shows.
fn transacted(
    response: &Value,
    key: &str,
    identity: &[u8; 16],
    candidate: &CanonicalState,
    role: Role,
    request: &Request,
) -> io::Result<Record> {
    match transaction(response)? {
        Transaction::Committed => Ok(candidate.record().clone()),
        Transaction::Compared(range) => compared(snapshot(range, key, identity)?, role, request),
    }
}

/// After a failed comparison: the record of `request` if the state the key
/// holds is the one this exact request already produced (a retry of a
/// commit whose answer was lost), and a conflict otherwise.
fn compared(observed: Option<Snapshot>, role: Role, request: &Request) -> io::Result<Record> {
    let observed =
        observed.ok_or_else(|| invalid_data("etcd witness key vanished during comparison"))?;
    let replay = observed.state.apply(role, request)?;
    if replay.encode()? == observed.bytes {
        return Ok(replay.record().clone());
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "etcd witness predecessor comparison failed",
    ))
}

/// The witness state a range answer for the exact key `key` (its base64
/// encoding) holds, if any, pinned to the storage identity `identity`.
fn snapshot(response: &Value, key: &str, identity: &[u8; 16]) -> io::Result<Option<Snapshot>> {
    if response
        .get("more")
        .is_some_and(|more| more.as_bool() != Some(false))
    {
        return Err(invalid_data("etcd exact key read was truncated"));
    }
    let count = response.get("count").map(decimal).transpose()?.unwrap_or(0);
    let entries = response
        .get("kvs")
        .map(|kvs| {
            kvs.as_array()
                .ok_or_else(|| invalid_data("invalid etcd range entries"))
        })
        .transpose()?;
    if count == 0 && entries.is_none_or(Vec::is_empty) {
        return Ok(None);
    }
    let entry = entries
        .filter(|entries| count == 1 && entries.len() == 1)
        .map(|entries| &entries[0])
        .ok_or_else(|| invalid_data("invalid etcd exact key response"))?;
    if entry.get("key").and_then(Value::as_str) != Some(key) {
        return Err(invalid_data(
            "etcd response key differs from configured authority",
        ));
    }
    if entry.get("lease").map(decimal).transpose()?.unwrap_or(0) != 0 {
        return Err(invalid_data(
            "etcd witness authority must never have an expiring lease",
        ));
    }
    let value = entry
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_data("etcd witness value is absent"))?;
    if value.len() > MAX_STATE_BYTES.div_ceil(3) * 4 {
        return Err(invalid_data("etcd witness value exceeds size limit"));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| invalid_data("invalid etcd witness base64"))?;
    // STANDARD rejects noncanonical padding and nonzero trailing bits.
    if bytes.len() > MAX_STATE_BYTES {
        return Err(invalid_data("invalid or oversized etcd witness encoding"));
    }
    let revision = decimal(&entry["mod_revision"])?;
    let revision = i64::try_from(revision)
        .ok()
        .filter(|revision| *revision > 0)
        .ok_or_else(|| invalid_data("invalid etcd authority modification revision"))?;
    let state = CanonicalState::decode(&bytes)?;
    if state.record().identity != *identity {
        return Err(invalid_data(
            "etcd value differs from pinned storage identity",
        ));
    }
    Ok(Some(Snapshot {
        state,
        bytes,
        revision,
    }))
}

/// Each operation ends by the connection's deadline or the store's
/// `timeout_ms`, whichever comes first.
impl Authority for EtcdStore {
    fn handle_by(&self, role: Role, request: &Request, deadline: Instant) -> io::Result<Record> {
        EtcdStore::handle_by(self, role, request, deadline)
    }
}

/// The quorum store's reading of etcd's answers, for the fuzz harness
/// ([`crate::fuzzing`]).
///
/// An input is the body of one answer: its first byte selects the request
/// it answers (modulo 3: the range read of the witness key, the
/// compare-and-put transaction of an operation, the creating transaction),
/// and the rest is the body as etcd's JSON gateway sends it. The body goes
/// through [`answer`], then to the function the store reads that request's
/// answer with ([`snapshot`], [`transacted`], [`created`]), never to a copy
/// of it.
#[cfg(feature = "fuzzing")]
pub(crate) mod fuzzing {
    use super::*;

    /// The pinned cluster.
    pub(crate) const CLUSTER: u64 = 14_841_639_068_965_178_418;
    /// The witness key.
    pub(crate) const KEY: &str = "/maki/witness/volume-a";

    pub const RANGE: u8 = 0;
    pub const TRANSACTION: u8 = 1;
    pub const CREATE: u8 = 2;

    /// The operation the transaction answers: the writer's claim of the
    /// released authority.
    fn claim() -> (Request, CanonicalState) {
        let initial = CanonicalState::initial(crate::fuzzing::IDENTITY).expect("an initial state");
        let mut request = crate::fuzzing::claim();
        request.expected = Some(initial.record().clone());
        let claimed = initial
            .apply(Role::Writer, &request)
            .expect("the claim of a released authority");
        (request, claimed)
    }

    /// Feed the answer in `data` to the reader of the request it answers,
    /// and return whether the store accepted it: a range answer it reads, a
    /// committed transaction, a failed comparison this exact operation had
    /// already won, a creation. Panics where an accepted state is not what
    /// the store would write.
    pub fn etcd(data: &[u8]) -> bool {
        let Some((&selector, body)) = data.split_first() else {
            return false;
        };
        let Ok(response) = answer(body, CLUSTER) else {
            return false;
        };
        let key = encoded(KEY.as_bytes());
        match selector % 3 {
            RANGE => match snapshot(&response, &key, &crate::fuzzing::IDENTITY) {
                Ok(Some(snapshot)) => {
                    checked(&snapshot);
                    true
                }
                Ok(None) => true,
                Err(_) => false,
            },
            TRANSACTION => {
                // A state the comparison shows meets what a range read's
                // must.
                if let Ok(Transaction::Compared(range)) = transaction(&response) {
                    if let Ok(Some(observed)) = snapshot(range, &key, &crate::fuzzing::IDENTITY) {
                        checked(&observed);
                    }
                }
                let (request, claimed) = claim();
                let Ok(record) = transacted(
                    &response,
                    &key,
                    &crate::fuzzing::IDENTITY,
                    &claimed,
                    Role::Writer,
                    &request,
                ) else {
                    return false;
                };
                assert_eq!(&record, claimed.record(), "a replay of another operation");
                true
            }
            _ => match created(&response, &key, &crate::fuzzing::IDENTITY) {
                Ok(()) => true,
                Err(error) => {
                    // A key that holds a state is the one refusal that is
                    // not about the answer itself.
                    if error.kind() == io::ErrorKind::AlreadyExists {
                        let Ok(Transaction::Compared(range)) = transaction(&response) else {
                            panic!("a creation refused without a failed comparison");
                        };
                        let observed = snapshot(range, &key, &crate::fuzzing::IDENTITY)
                            .expect("a refused creation read the state the key holds")
                            .expect("a refused creation saw a state");
                        checked(&observed);
                    }
                    false
                }
            },
        }
    }

    /// A state read from etcd is what the store writes: its canonical
    /// encoding, of the pinned identity, at a positive revision.
    fn checked(snapshot: &Snapshot) {
        assert_eq!(
            snapshot.state.encode().expect("an accepted state encodes"),
            snapshot.bytes,
            "an accepted state is not its own encoding"
        );
        assert_eq!(snapshot.state.record().identity, crate::fuzzing::IDENTITY);
        assert!(snapshot.revision > 0, "revision {}", snapshot.revision);
    }

    fn header(cluster: &str) -> Value {
        json!({
            "cluster_id": cluster,
            "member_id": "10276657743932975437",
            "revision": "7",
            "raft_term": "2"
        })
    }

    fn entry(key: &str, state: &[u8]) -> Value {
        json!({
            "key": encoded(key.as_bytes()),
            "create_revision": "2",
            "mod_revision": "7",
            "version": "3",
            "value": encoded(state)
        })
    }

    fn range(entries: Vec<Value>) -> Value {
        let count = entries.len();
        let mut range = json!({ "header": header(&CLUSTER.to_string()) });
        if count > 0 {
            range["kvs"] = Value::Array(entries);
            range["count"] = Value::String(count.to_string());
        }
        range
    }

    fn compared_with(range: Value) -> Value {
        json!({
            "header": header(&CLUSTER.to_string()),
            "responses": [{ "response_range": range }]
        })
    }

    /// `selector` followed by the JSON `body`.
    fn input(selector: u8, body: &Value) -> Vec<u8> {
        input_bytes(selector, &serde_json::to_vec(body).expect("JSON"))
    }

    fn input_bytes(selector: u8, body: &[u8]) -> Vec<u8> {
        [&[selector][..], body].concat()
    }

    /// The committed seeds of `witness_etcd`: etcd's answers as its JSON
    /// gateway sends them, and copies changed where the store must refuse
    /// them. A seed's name says what [`etcd`] returns for it (`valid-` true,
    /// `refused-` false, `noise-` either).
    pub fn seeds() -> Vec<(String, Vec<u8>)> {
        let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
        let mut add = |name: &str, bytes: Vec<u8>| seeds.push((name.to_string(), bytes));

        let initial = CanonicalState::initial(crate::fuzzing::IDENTITY)
            .and_then(|state| state.encode())
            .expect("an initial state");
        let (_, claimed) = claim();
        let claimed = claimed.encode().expect("a claimed state");
        let one = |state: &[u8]| range(vec![entry(KEY, state)]);
        let valid = one(&claimed);
        add("valid-range-claimed", input(RANGE, &valid));
        add("valid-range-released", input(RANGE, &one(&initial)));
        add("valid-range-absent", input(RANGE, &range(Vec::new())));
        let mut changed = valid.clone();
        changed["header"]["cluster_id"] = Value::String((CLUSTER - 1).to_string());
        add("refused-range-other-cluster", input(RANGE, &changed));
        let mut changed = valid.clone();
        changed["header"]["cluster_id"] = Value::String(format!("0{CLUSTER}"));
        add(
            "refused-range-cluster-not-canonical",
            input(RANGE, &changed),
        );
        let mut changed = valid.clone();
        changed["header"]["cluster_id"] = json!(1u64);
        add("refused-range-cluster-a-number", input(RANGE, &changed));
        let mut changed = valid.clone();
        changed["more"] = Value::Bool(true);
        add("refused-range-truncated", input(RANGE, &changed));
        add(
            "refused-range-two-keys",
            input(
                RANGE,
                &range(vec![entry(KEY, &claimed), entry(KEY, &initial)]),
            ),
        );
        let mut changed = valid.clone();
        changed["count"] = Value::String("2".into());
        add("refused-range-count-differs", input(RANGE, &changed));
        add(
            "refused-range-other-key",
            input(
                RANGE,
                &range(vec![entry("/maki/witness/volume-b", &claimed)]),
            ),
        );
        let mut changed = valid.clone();
        changed["kvs"][0]["lease"] = Value::String("7587862072426521636".into());
        add("refused-range-lease", input(RANGE, &changed));
        let mut changed = valid.clone();
        changed["kvs"][0]["value"] = Value::String(format!(
            " {}",
            changed["kvs"][0]["value"].as_str().expect("a value")
        ));
        add("refused-range-value-not-base64", input(RANGE, &changed));
        let mut changed = valid.clone();
        changed["kvs"][0]
            .as_object_mut()
            .expect("an entry")
            .remove("value");
        add("refused-range-value-absent", input(RANGE, &changed));
        let mut changed = valid.clone();
        changed["kvs"][0]["mod_revision"] = Value::String("0".into());
        add("refused-range-revision-zero", input(RANGE, &changed));
        let mut changed = valid.clone();
        changed["kvs"][0]["mod_revision"] = Value::String(u64::MAX.to_string());
        add("refused-range-revision-beyond-i64", input(RANGE, &changed));
        let other = CanonicalState::initial([0x6b; 16])
            .and_then(|state| state.encode())
            .expect("a state of another identity");
        add("refused-range-other-identity", input(RANGE, &one(&other)));
        let mut damaged = claimed.clone();
        damaged[20] ^= 0x01;
        add("refused-range-damaged-state", input(RANGE, &one(&damaged)));
        let body = serde_json::to_vec(&valid).expect("JSON");
        add(
            "refused-range-not-json",
            input_bytes(RANGE, &body[..body.len() - 1]),
        );
        // The size limits. An answer as long as the store reads (white
        // space after the document, which JSON allows) and one byte longer.
        let padded = |length: usize| {
            let mut padded = body.clone();
            padded.resize(length, b' ');
            input_bytes(RANGE, &padded)
        };
        add("valid-range-answer-at-the-limit", padded(MAX_JSON_BYTES));
        add(
            "refused-range-answer-beyond-the-limit",
            padded(MAX_JSON_BYTES + 1),
        );
        // A value of as many bytes as a state may have (refused only as no
        // canonical state), of one byte more (refused once decoded), and
        // one whose base64 is longer than such a state's (refused before).
        let long = |length: usize| {
            let mut state = claimed.clone();
            state.resize(length, 0);
            input(RANGE, &one(&state))
        };
        add("refused-range-state-at-the-limit", long(MAX_STATE_BYTES));
        add(
            "refused-range-state-beyond-the-limit",
            long(MAX_STATE_BYTES + 1),
        );
        add(
            "refused-range-value-beyond-the-limit",
            long(MAX_STATE_BYTES + 3),
        );
        let mut noise = body.clone();
        noise[body.len() / 2] ^= 0x04;
        add("noise-range-claimed", input_bytes(RANGE, &noise));

        let committed = json!({
            "header": header(&CLUSTER.to_string()),
            "succeeded": true,
            "responses": [{ "response_put": { "header": header(&CLUSTER.to_string()) } }]
        });
        add(
            "valid-transaction-committed",
            input(TRANSACTION, &committed),
        );
        add(
            "valid-transaction-already-applied",
            input(TRANSACTION, &compared_with(one(&claimed))),
        );
        add(
            "refused-transaction-other-predecessor",
            input(TRANSACTION, &compared_with(one(&initial))),
        );
        add(
            "refused-transaction-key-vanished",
            input(TRANSACTION, &compared_with(range(Vec::new()))),
        );
        add(
            "refused-transaction-without-range",
            input(
                TRANSACTION,
                &json!({ "header": header(&CLUSTER.to_string()), "succeeded": false }),
            ),
        );
        let mut changed = committed.clone();
        changed["succeeded"] = Value::String("true".into());
        add(
            "refused-transaction-verdict-not-bool",
            input(TRANSACTION, &changed),
        );
        let mut two = compared_with(one(&claimed));
        let first = two["responses"][0].clone();
        two["responses"]
            .as_array_mut()
            .expect("responses")
            .push(first);
        add("refused-transaction-two-ranges", input(TRANSACTION, &two));

        add("valid-create", input(CREATE, &committed));
        add(
            "refused-create-key-exists",
            input(CREATE, &compared_with(one(&initial))),
        );
        add(
            "refused-create-comparison-without-state",
            input(CREATE, &compared_with(range(Vec::new()))),
        );
        add(
            "refused-create-comparison-other-identity",
            input(CREATE, &compared_with(one(&other))),
        );
        seeds
    }
}

#[cfg(test)]
mod transaction_budget_tests {
    use super::*;

    #[test]
    fn an_expired_transaction_cannot_reach_the_send_step() {
        let store = EtcdStore {
            endpoints: vec![Endpoint {
                client: reqwest::blocking::Client::builder()
                    .no_proxy()
                    .build()
                    .unwrap(),
                base: reqwest::Url::parse("https://localhost/").unwrap(),
            }],
            cluster_id: 1,
            identity: [1; 16],
            key: String::new(),
            range_body: Bytes::new(),
            timeout: Duration::from_secs(1),
            cursor: AtomicUsize::new(0),
        };
        let error = store
            .prepare_post(0, KvRequest::Transaction, Bytes::new(), Instant::now())
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!error.to_string().contains("committed"));
    }

    #[test]
    fn preparing_a_request_consumes_its_share_of_the_operation_deadline() {
        let start = Instant::now();
        let end = start + Duration::from_secs(6);
        let range = attempt_deadline(start, end, 3).unwrap();
        let txn = attempt_deadline(start, end, 2).unwrap();
        let ready = start + Duration::from_secs(1);
        assert_eq!(remaining(range, ready).unwrap(), Duration::from_secs(1));
        assert_eq!(remaining(txn, ready).unwrap(), Duration::from_secs(2));
        for expired in [range, txn, end] {
            assert_eq!(
                remaining(expired, end).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }
        // There is no positive slice to give this endpoint.
        assert!(attempt_deadline(start, start + Duration::from_nanos(1), 2).is_err());
    }

    /// A transaction on the endpoint whose range just answered waits for
    /// half of what is left, not for an equal share of every attempt that
    /// could still follow: with three endpoints and 3000 ms (eight
    /// attempts), an equal share abandoned a commit slower than 375 ms and
    /// proposed it again elsewhere. The last attempt waits for all of it.
    #[test]
    fn a_transaction_waits_for_half_of_the_time_left() {
        let start = Instant::now();
        let end = start + Duration::from_millis(3000);
        for attempts in [8, 3, 2] {
            assert_eq!(
                attempt_deadline(start, end, transaction_shares(attempts)).unwrap(),
                start + Duration::from_millis(1500)
            );
        }
        assert_eq!(
            attempt_deadline(start, end, transaction_shares(1)).unwrap(),
            end
        );
    }
}

#[cfg(test)]
mod range_shape_tests {
    use super::*;

    #[test]
    fn absent_keys_require_a_well_formed_range() {
        for answer in [json!({}), json!({"more": false, "count": "0", "kvs": []})] {
            assert!(snapshot(&answer, "key", &[0; 16]).unwrap().is_none());
        }
        for answer in [
            json!({"kvs": "bad"}),
            json!({"count": "0", "kvs": {}}),
            json!({"kvs": null}),
            json!({"more": "true"}),
            json!({"more": null}),
        ] {
            assert!(matches!(snapshot(&answer, "key", &[0; 16]),
                Err(error) if error.kind() == io::ErrorKind::InvalidData));
        }
    }
}

#[cfg(test)]
mod creation_answer_tests {
    use super::*;

    const IDENTITY: [u8; 16] = [0x5a; 16];

    fn key() -> String {
        encoded(b"/maki/witness/volume-a")
    }

    fn holding(state: &[u8]) -> Value {
        json!({
            "succeeded": false,
            "responses": [{ "response_range": {
                "count": "1",
                "kvs": [{
                    "key": key(),
                    "create_revision": "2",
                    "mod_revision": "7",
                    "version": "1",
                    "value": encoded(state)
                }]
            }}]
        })
    }

    fn refused(answer: &Value) -> io::ErrorKind {
        created(answer, &key(), &IDENTITY).unwrap_err().kind()
    }

    /// A creation refused because the key holds a state is `AlreadyExists`;
    /// only a comparison whose range shows a state of this authority says
    /// so, and any other answer to a failed comparison is `InvalidData`.
    #[test]
    fn a_failed_creation_is_read_from_the_state_its_comparison_shows() {
        assert!(created(&json!({ "succeeded": true }), &key(), &IDENTITY).is_ok());
        let initial = CanonicalState::initial(IDENTITY)
            .and_then(|state| state.encode())
            .unwrap();
        assert_eq!(refused(&holding(&initial)), io::ErrorKind::AlreadyExists);

        let other = CanonicalState::initial([0x6b; 16])
            .and_then(|state| state.encode())
            .unwrap();
        assert_eq!(refused(&holding(&other)), io::ErrorKind::InvalidData);
        let mut damaged = initial.clone();
        damaged[20] ^= 1;
        assert_eq!(refused(&holding(&damaged)), io::ErrorKind::InvalidData);
        let empty = json!({ "succeeded": false, "responses": [{ "response_range": {} }] });
        assert_eq!(refused(&empty), io::ErrorKind::InvalidData);
        assert_eq!(
            refused(&json!({ "succeeded": false })),
            io::ErrorKind::InvalidData
        );
    }
}
