//! `maki-crypto-http` — the HTTP/HTTPS remote crypto provider (SPEC §18–§19,
//! §50).
//!
//! Maki does not understand the vendor's cryptography; it drives a
//! *configured transport contract*: request field mappings (JSON pointer →
//! source), payload encodings, batch layout, response mappings, credentialed
//! headers, TLS settings, timeouts, and a response-size cap. Payloads are
//! never logged. Provider failure never falls back to another algorithm
//! (SPEC §12) — errors are classified (SPEC §31) and handled by the
//! dispatcher.
//!
//! A response is classified by its status (`classify_status`). An integrity
//! failure or a context refusal additionally needs exactly one
//! `maki-crypto-error` header on status 422: `auth-tag-mismatch` or
//! `context-mismatch`, or `unsupported-format-version` or
//! `unsupported-compatibility-id`. No other status reports either, and the
//! body of an error response is not read.

// Diagnostics go through `tracing`: the `print!` family panics when the
// write fails (a closed pipe, a full disk). Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use maki_crypto::{
    Capability, CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider,
    PlaintextUnit, SecretBuffer,
};
// Validation and the provider share one mapping parser and one RFC 6901
// token decoder, so a validated mapping is exactly the one sent.
use maki_format::config::{decode_pointer_token, HttpFieldSource, HttpPayloadEncoding};

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod request;
mod response;

// A loopback address that never answers needs Linux: a listener whose
// accept queue is full drops the SYNs sent to it.
#[cfg(all(test, target_os = "linux"))]
mod connect_tests;

#[cfg(test)]
mod request_tests;

#[cfg(test)]
mod sensitive_tests;

#[cfg(test)]
mod trust_tests;

/// Bytes wiped when dropped: every copy of plaintext this crate makes on
/// the way to and from the wire (third review, F09) — payload copies, the
/// serialized request body, the response body, and decoded payloads.
/// The pinned rustls/serde_json patches separately erase their owned
/// application-data heap buffers. Other framing and kernel copies have
/// independent lifetimes; no-swap and no-core-dump settings reduce disk
/// exposure. See docs/transport-memory.md for the ownership boundaries.
pub type Sensitive = Zeroizing<Vec<u8>>;

/// A request body kept page-lock-capable until reqwest releases its last
/// clone. `Bytes::from_owner` avoids a provider-side body copy.
struct LockedBody(SecretBuffer);

impl AsRef<[u8]> for LockedBody {
    fn as_ref(&self) -> &[u8] {
        self.0.expose()
    }
}

fn body_from(bytes: SecretBuffer) -> reqwest::Body {
    reqwest::Body::from(bytes::Bytes::from_owner(LockedBody(bytes)))
}

fn append_response_chunk(
    out: &mut SecretBuffer,
    chunk: &[u8],
    limit: usize,
) -> Result<(), CryptoError> {
    let length = checked_response_length(out.len(), chunk.len(), limit)?;
    if length <= out.capacity() {
        out.try_extend_from_slice(chunk)
            .expect("capacity was checked");
        return Ok(());
    }

    // Vec growth copies before releasing its previous allocation, without
    // giving its owner a chance to wipe that allocation. Move through a new
    // fixed-capacity guard and erase the replaced owner explicitly instead.
    let capacity = out.capacity().saturating_mul(2).max(length).min(limit);
    let mut grown = SecretBuffer::with_capacity(capacity).map_err(|_| {
        CryptoError::NonRetryableRequest(format!(
            "response of {length} bytes cannot be held within limit {limit}"
        ))
    })?;
    grown
        .try_extend_from_slice(out.expose())
        .and_then(|()| grown.try_extend_from_slice(chunk))
        .expect("new response capacity was checked");
    *out = grown;
    Ok(())
}

/// Response sizes describe the peer's contract, including arithmetic
/// overflow. Local request/allocation failures keep their own error class.
fn checked_response_length(
    current: usize,
    incoming: usize,
    limit: usize,
) -> Result<usize, CryptoError> {
    let length = current
        .checked_add(incoming)
        .ok_or_else(|| CryptoError::Contract("response size overflow".into()))?;
    if length > limit {
        return Err(CryptoError::Contract(format!(
            "response exceeds limit {limit}"
        )));
    }
    Ok(length)
}

fn append_owned_response_chunk(
    out: &mut SecretBuffer,
    chunk: bytes::Bytes,
    limit: usize,
) -> Result<(), CryptoError> {
    match chunk.try_into_mut() {
        Ok(unique) => {
            // Adopt the full backing allocation before copying or rejecting
            // its contents. Bytes normalizes a sliced view and wipes hidden
            // ranges as it transfers the allocation into a Vec.
            let chunk = SecretBuffer::from_vec(unique.into());
            if out.is_empty() && chunk.capacity() <= limit {
                *out = chunk;
                Ok(())
            } else {
                append_response_chunk(out, chunk.expose(), limit)
            }
        }
        Err(shared) => append_response_chunk(out, &shared, limit),
    }
}

/// Wipe every string in a JSON document in place. Payload encodings are
/// reversible, so an encoded payload is plaintext; the document is wiped
/// as soon as it has been serialized (request) or read (response).
pub fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        Value::Object(map) => {
            // `serde_json::Map` exposes mutable values but not mutable keys.
            // Drain the object so each owned key can be wiped before its
            // allocation is released, while recursively wiping every value.
            for (mut key, mut child) in std::mem::take(map) {
                key.zeroize();
                zeroize_json(&mut child);
            }
        }
        _ => {}
    }
}

/// Own a JSON tree while it can still contain reversible plaintext. Any
/// early return or unwind wipes the complete tree before releasing it.
#[cfg(test)]
struct WipedJson(Value);

#[cfg(test)]
impl WipedJson {
    fn new(value: Value) -> Self {
        Self(value)
    }

    fn take(&mut self) -> Value {
        std::mem::take(&mut self.0)
    }
}

#[cfg(test)]
impl Drop for WipedJson {
    fn drop(&mut self) {
        zeroize_json(&mut self.0);
    }
}

// ---------------------------------------------------------------- spec types

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadEncoding {
    Base64,
    Base64Url,
    HexLower,
    HexUpper,
}

impl From<HttpPayloadEncoding> for PayloadEncoding {
    fn from(encoding: HttpPayloadEncoding) -> Self {
        match encoding {
            HttpPayloadEncoding::Base64 => Self::Base64,
            HttpPayloadEncoding::Base64Url => Self::Base64Url,
            HttpPayloadEncoding::HexLower => Self::HexLower,
            HttpPayloadEncoding::HexUpper => Self::HexUpper,
        }
    }
}

impl PayloadEncoding {
    /// The configuration spelling, as validation parses it.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        HttpPayloadEncoding::parse(s)
            .map(Self::from)
            .ok_or_else(|| CryptoError::ProviderFatal(format!("unknown payload encoding {s:?}")))
    }

    pub fn encode(&self, data: &[u8]) -> String {
        match self {
            Self::Base64 => base64::engine::general_purpose::STANDARD.encode(data),
            Self::Base64Url => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data),
            Self::HexLower | Self::HexUpper => {
                let digits = if matches!(self, Self::HexUpper) {
                    b"0123456789ABCDEF"
                } else {
                    b"0123456789abcdef"
                };
                let length = data
                    .len()
                    .checked_mul(2)
                    .expect("hex payload size overflow");
                // The caller owns the final string. Preallocate its whole
                // length so neither temporary strings nor growth can
                // release an intermediate reversible plaintext allocation.
                let mut encoded = String::with_capacity(length);
                for &byte in data {
                    encoded.push(digits[usize::from(byte >> 4)] as char);
                    encoded.push(digits[usize::from(byte & 0x0f)] as char);
                }
                encoded
            }
        }
    }

    pub fn decode(&self, s: &str) -> Result<Sensitive, CryptoError> {
        Ok(Zeroizing::new(self.decode_secret(s)?.into_vec()))
    }

    fn decode_secret(&self, s: &str) -> Result<SecretBuffer, CryptoError> {
        let bad = |e: String| CryptoError::Contract(format!("payload decode failed: {e}"));
        let bytes = s.as_bytes();
        let decoded_len = match self {
            Self::Base64 => {
                if !bytes.len().is_multiple_of(4) {
                    return Err(bad("invalid base64 length".to_string()));
                }
                let padding =
                    usize::from(bytes.ends_with(b"=")) + usize::from(bytes.ends_with(b"=="));
                (bytes.len() / 4)
                    .checked_mul(3)
                    .and_then(|length| length.checked_sub(padding))
                    .ok_or_else(|| bad("invalid base64 padding".to_string()))?
            }
            Self::Base64Url => {
                let remainder = bytes.len() % 4;
                if remainder == 1 {
                    return Err(bad("invalid base64url length".to_string()));
                }
                (bytes.len() / 4)
                    .checked_mul(3)
                    .and_then(|length| {
                        length.checked_add(match remainder {
                            2 => 1,
                            3 => 2,
                            _ => 0,
                        })
                    })
                    .ok_or_else(|| bad("decoded payload length overflow".to_string()))?
            }
            Self::HexLower | Self::HexUpper => {
                if !bytes.len().is_multiple_of(2) {
                    return Err(bad("odd hex length".to_string()));
                }
                bytes.len() / 2
            }
        };
        // Own the zeroization guard before writing the first decoded byte.
        // A malformed symbol near the end must wipe the partial plaintext,
        // and a fixed-size allocation cannot abandon plaintext while growing.
        let mut decoded = SecretBuffer::zeroed(decoded_len);
        match self {
            Self::Base64 => {
                let written = base64::engine::general_purpose::STANDARD
                    .decode_slice(s, decoded.expose_mut())
                    .map_err(|e| bad(base64_refusal(&e).to_string()))?;
                if written != decoded_len {
                    return Err(bad("decoded payload length mismatch".to_string()));
                }
            }
            Self::Base64Url => {
                let written = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode_slice(s, decoded.expose_mut())
                    .map_err(|e| bad(base64_refusal(&e).to_string()))?;
                if written != decoded_len {
                    return Err(bad("decoded payload length mismatch".to_string()));
                }
            }
            Self::HexLower | Self::HexUpper => {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => Some(byte - b'0'),
                    b'a'..=b'f' => Some(byte - b'a' + 10),
                    b'A'..=b'F' => Some(byte - b'A' + 10),
                    _ => None,
                };
                for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
                    let high = digit(pair[0]).ok_or_else(|| bad("invalid hex digit".into()))?;
                    let low = digit(pair[1]).ok_or_else(|| bad("invalid hex digit".into()))?;
                    decoded.expose_mut()[index] = high << 4 | low;
                }
            }
        }
        Ok(decoded)
    }
}

/// What a base64 decode failure is, without the base64 crate's detail: its
/// text names the offending byte and its offset, and the payload of a
/// decrypt response is the unit's plaintext (a response in the other
/// alphabet would report a plaintext sextet's value and position).
fn base64_refusal(error: &base64::DecodeSliceError) -> &'static str {
    use base64::{DecodeError, DecodeSliceError};
    match error {
        DecodeSliceError::DecodeError(DecodeError::InvalidByte(..)) => {
            "a symbol outside the base64 alphabet, or misplaced padding"
        }
        DecodeSliceError::DecodeError(DecodeError::InvalidLastSymbol(..)) => {
            "non-zero trailing bits in the last base64 symbol"
        }
        DecodeSliceError::DecodeError(DecodeError::InvalidLength(_)) => "invalid base64 length",
        DecodeSliceError::DecodeError(DecodeError::InvalidPadding) => "invalid base64 padding",
        DecodeSliceError::OutputSliceTooSmall => "decoded payload length mismatch",
    }
}

#[derive(Debug, Clone)]
pub enum FieldSource {
    Payload(PayloadEncoding),
    UnitIndex,
    VolumeId,
    CompatibilityId,
    /// The volume's on-disk format version (part of the crypto context).
    FormatVersion,
    BatchIndex,
}

impl From<HttpFieldSource> for FieldSource {
    fn from(source: HttpFieldSource) -> Self {
        match source {
            HttpFieldSource::Payload(encoding) => Self::Payload(encoding.into()),
            HttpFieldSource::UnitIndex => Self::UnitIndex,
            HttpFieldSource::VolumeId => Self::VolumeId,
            HttpFieldSource::CompatibilityId => Self::CompatibilityId,
            HttpFieldSource::FormatVersion => Self::FormatVersion,
            HttpFieldSource::BatchIndex => Self::BatchIndex,
        }
    }
}

impl FieldSource {
    /// A field mapping's `source` and `encoding`, as validation parses
    /// them: only the payload takes an encoding.
    pub fn parse(source: &str, encoding: Option<&str>) -> Result<Self, CryptoError> {
        HttpFieldSource::parse(source, encoding)
            .map(Self::from)
            .map_err(CryptoError::ProviderFatal)
    }
}

#[derive(Debug, Clone)]
pub enum BodySpec {
    /// Body bytes are the payload itself (one request per item).
    Raw,
    Json {
        fields: Vec<(String, FieldSource)>,
        /// Batch: pointer to the array of per-item objects. Absent = one
        /// request per item.
        items_path: Option<String>,
        item_fields: Vec<(String, FieldSource)>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespKind {
    Raw,
    Json,
}

#[derive(Debug, Clone)]
pub struct RespSpec {
    pub kind: RespKind,
    /// Payload pointer (whole document, or within each batch element).
    pub data_path: Option<String>,
    pub encoding: PayloadEncoding,
    pub items_path: Option<String>,
    /// Optional unit-index echo, required and validated in JSON responses when
    /// configured. Relative to the whole document or each batch element.
    pub item_index_path: Option<String>,
}

impl RespSpec {
    /// What a single-item response is read for: its payload and echo.
    fn single_selection(&self) -> response::Selection {
        let mut selection = response::Selection::default();
        if let Some(path) = &self.data_path {
            selection.string(path);
        }
        if let Some(path) = &self.item_index_path {
            selection.number(path);
        }
        selection
    }

    /// What a batch response is read for: up to `count` elements at
    /// `items_path`, each with its payload (the element itself without a
    /// `data_path`) and echo. Further elements are only counted.
    fn batch_selection(&self, count: usize) -> response::Selection {
        let mut element = response::Selection::default();
        element.string(self.data_path.as_deref().unwrap_or(""));
        if let Some(path) = &self.item_index_path {
            element.number(path);
        }
        let mut selection = response::Selection::default();
        if let Some(path) = &self.items_path {
            selection.elements(path, count, element);
        }
        selection
    }
}

#[derive(Clone)]
pub struct OpSpec {
    pub method: String,
    pub path: String,
    /// Fully resolved header values (credentials already loaded).
    pub headers: Vec<(String, String)>,
    pub query: Vec<(String, String)>,
    pub body: BodySpec,
    pub response: RespSpec,
}

fn zeroize_pair_values(pairs: &mut [(String, String)]) {
    for (_, value) in pairs {
        value.zeroize();
    }
}

impl Drop for OpSpec {
    fn drop(&mut self) {
        zeroize_pair_values(&mut self.headers);
        zeroize_pair_values(&mut self.query);
    }
}

/// Paths and resolved header/query values can contain credentials: never
/// printed (C-11, BUG-174). Header and query names stay visible.
impl std::fmt::Debug for OpSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |pairs: &[(String, String)]| -> Vec<String> {
            pairs
                .iter()
                .map(|(k, _)| format!("{k}: <redacted>"))
                .collect()
        };
        f.debug_struct("OpSpec")
            .field("method", &self.method)
            .field("path", &"<redacted>")
            .field("headers", &redact(&self.headers))
            .field("query", &redact(&self.query))
            .field("body", &self.body)
            .field("response", &self.response)
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct TlsSpec {
    /// PEM CA bundle (`ca_file`), added to the host's trust store and the
    /// compiled-in public roots; it replaces neither.
    pub ca_pem: Option<Vec<u8>>,
    /// PEM client certificate + key for mTLS.
    pub identity_pem: Option<Vec<u8>>,
}

impl Drop for TlsSpec {
    fn drop(&mut self) {
        if let Some(identity) = &mut self.identity_pem {
            identity.zeroize();
        }
    }
}

/// The identity PEM carries the client's private key: never printed.
impl std::fmt::Debug for TlsSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsSpec")
            .field(
                "ca_pem",
                &self.ca_pem.as_ref().map(|c| format!("{} bytes", c.len())),
            )
            .field(
                "identity_pem",
                &self.identity_pem.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// How long a retry-safe provider keeps a connection idle for reuse; one
/// that is not retry-safe never reuses one. A server closes an idle
/// connection when its keep-alive timeout runs out, and a request written
/// into that close fails after it may have been sent. reqwest's own 90 s
/// outlast most servers' timeouts (Node.js and uvicorn 5 s, gunicorn 2 s);
/// this one stays below them by more than a round trip.
pub const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct HttpProviderSpec {
    pub base_url: String,
    pub encrypt: OpSpec,
    pub decrypt: OpSpec,
    pub capabilities: CryptoCapabilities,
    pub timeout: Duration,
    pub max_response_bytes: usize,
    pub tls: Option<TlsSpec>,
}

/// Mask the complete URL, including malformed values awaiting validation.
impl std::fmt::Debug for HttpProviderSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpProviderSpec")
            .field("base_url", &"<redacted>")
            .field("encrypt", &self.encrypt)
            .field("decrypt", &self.decrypt)
            .field("capabilities", &self.capabilities)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("tls", &self.tls)
            .finish()
    }
}

// ---------------------------------------------------------------- provider

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Encrypt,
    Decrypt,
}

pub struct HttpCryptoProvider {
    client: reqwest::Client,
    spec: HttpProviderSpec,
}

impl std::fmt::Debug for HttpCryptoProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpCryptoProvider")
            .field("base_url", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Read a configured TLS file: a CA bundle, a client certificate, or (HTTP
/// only, `client_cert_file` without `client_key`) a combined
/// certificate/private-key PEM.
///
/// Every TLS file must be a regular file of at most 1 MiB, opened without
/// blocking, so a FIFO cannot hang attach. A file that `may_hold_private_key`
/// is a secret file like a `file` credential: it is opened once without
/// following a symlink, and if it does hold a `PRIVATE KEY` block it must
/// be owned by root or the process's user and not be readable by group or
/// others. Certificates and CA bundles may be symlinks (`/etc/ssl/certs`,
/// certbot's `live/`).
pub fn read_tls_file(
    section: &str,
    what: &str,
    path: &str,
    may_hold_private_key: bool,
) -> Result<Vec<u8>, CryptoError> {
    use std::io::Read;
    const MAX_TLS_FILE_BYTES: u64 = 1 << 20;
    let fail =
        |message: String| fatal(format!("[crypto.{section}.tls] {what} {path:?}: {message}"));
    let opened = if may_hold_private_key {
        maki_crypto_local::keysource::open_credential(std::path::Path::new(path))
    } else {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        options
            .open(path)
            .and_then(|file| file.metadata().map(|meta| (file, meta)))
    };
    let (file, meta) = opened.map_err(|e| fail(e.to_string()))?;
    if !meta.is_file() {
        return Err(fail("is not a regular file".into()));
    }
    if meta.len() > MAX_TLS_FILE_BYTES {
        return Err(fail("exceeds 1 MiB".into()));
    }
    // Own erasure before the first read: a later I/O error can leave a
    // private-key prefix in the buffer before PendingIdentityPem exists.
    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(MAX_TLS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| fail(e.to_string()))?;
    if bytes.len() as u64 > MAX_TLS_FILE_BYTES {
        return Err(fail("exceeds 1 MiB".into()));
    }
    let holds_key = bytes.windows(11).any(|w| w == b"PRIVATE KEY");
    // A certificate or CA bundle is read without the credential checks and
    // never wiped: a private key there would be both unchecked and left in
    // ordinary memory. It belongs in its credential (R5-028).
    if !may_hold_private_key && holds_key {
        return Err(fail(
            "holds a private key; supply only certificates here and the key through its \
             credential (client_key)"
                .into(),
        ));
    }
    #[cfg(unix)]
    if may_hold_private_key && holds_key {
        use std::os::unix::fs::PermissionsExt;
        if let Some(owner) = maki_crypto_local::keysource::untrusted_secret_owner(&meta) {
            return Err(fail(format!(
                "holds a private key and {owner}: its owner can read or replace it; give it \
                 to root or the service user, or move the key to client_key (SPEC 9)"
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(fail(format!(
                "holds a private key and has mode {mode:04o}: it is readable by the group or \
                 by others; make it 0600 or 0400, or move the key to client_key (SPEC 9)"
            )));
        }
    }
    Ok(std::mem::take(&mut *bytes))
}

fn fatal(msg: impl Into<String>) -> CryptoError {
    CryptoError::ProviderFatal(msg.into())
}

/// The roots this transport trusts: the host's trust store, the compiled-in
/// public roots and the configured `ca_file`, the same for every remote
/// transport (`maki_crypto::tls_trust`). Read once, when the provider is
/// built.
fn trusted_roots(tls: Option<&TlsSpec>) -> Result<rustls::RootCertStore, CryptoError> {
    maki_crypto::tls_trust::trusted_roots(tls.and_then(|tls| tls.ca_pem.as_deref()))
        .map_err(|error| fatal(error.to_string()))
}

/// The client's rustls configuration, as reqwest would build it apart from
/// the roots: [`trusted_roots`]; the crypto provider an embedder installed
/// for the process, else ring (never left for rustls to infer from crate
/// features, which panics when both backends are linked); TLS 1.2 and 1.3;
/// the client identity of `identity_pem`, if any; and ALPN `http/1.1`, the
/// only protocol this reqwest build offers. Certificate and host-name
/// verification are rustls's own; nothing here relaxes them.
fn client_tls_config(tls: Option<&TlsSpec>) -> Result<rustls::ClientConfig, CryptoError> {
    let roots = trusted_roots(tls)?;
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::ring::default_provider()));
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| fatal(format!("bad TLS protocol configuration: {e}")))?
        .with_root_certificates(roots);
    let mut config = match tls.and_then(|tls| tls.identity_pem.as_deref()) {
        Some(pem) => {
            let (certificates, key) = client_identity(pem)?;
            builder
                .with_client_auth_cert(certificates, key)
                .map_err(|e| fatal(format!("bad client identity: {e}")))?
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Split a combined client certificate/private-key PEM as reqwest's
/// `Identity::from_pem` does: every certificate in order and the last
/// PKCS #8, PKCS #1 or SEC1 private key; any other recognised PEM section is
/// refused. A decoded key that rustls does not take is erased.
fn client_identity(
    pem: &[u8],
) -> Result<
    (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    CryptoError,
> {
    use rustls::pki_types::pem::{PemObject as _, SectionKind};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    struct Key(Option<PrivateKeyDer<'static>>);
    impl Drop for Key {
        fn drop(&mut self) {
            if let Some(key) = &mut self.0 {
                key.zeroize();
            }
        }
    }

    let mut certificates = Vec::new();
    let mut key = Key(None);
    for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem) {
        let (kind, mut der) =
            section.map_err(|_| fatal("bad client identity: invalid identity PEM"))?;
        let next = match kind {
            SectionKind::Certificate => {
                certificates.push(CertificateDer::from(der));
                continue;
            }
            SectionKind::PrivateKey => PrivateKeyDer::Pkcs8(der.into()),
            SectionKind::RsaPrivateKey => PrivateKeyDer::Pkcs1(der.into()),
            SectionKind::EcPrivateKey => PrivateKeyDer::Sec1(der.into()),
            _ => {
                der.zeroize();
                return Err(fatal(
                    "bad client identity: a PEM section is neither a certificate nor a private key",
                ));
            }
        };
        if let Some(mut previous) = key.0.replace(next) {
            previous.zeroize();
        }
    }
    match (certificates.is_empty(), key.0.take()) {
        (false, Some(private_key)) => Ok((certificates, private_key)),
        (_, mut unused) => {
            if let Some(unused) = &mut unused {
                unused.zeroize();
            }
            Err(fatal(
                "bad client identity: private key or certificate not found",
            ))
        }
    }
}

/// Own header values while an operation specification is being assembled.
/// Parsing a later field can fail before `OpSpec` takes over the wipe duty.
#[derive(Default)]
struct PendingHeaders(Vec<(String, String)>);

impl PendingHeaders {
    fn take(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for PendingHeaders {
    fn drop(&mut self) {
        zeroize_pair_values(&mut self.0);
    }
}

/// Own a combined client certificate/private-key PEM before `TlsSpec` is
/// complete. Once private-key bytes are appended, every early return must
/// erase them.
struct PendingIdentityPem(Vec<u8>);

impl PendingIdentityPem {
    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for PendingIdentityPem {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Insert `value` at a JSON pointer, creating intermediate objects.
#[cfg(test)]
fn pointer_set(root: &mut Value, pointer: &str, value: Value) -> Result<(), CryptoError> {
    // Keep ownership under a wipe guard until insertion succeeds. This also
    // covers malformed pointers rejected before the tree is traversed.
    let mut value = WipedJson::new(value);
    let mut current = root;
    let tokens: Vec<&str> = pointer
        .strip_prefix('/')
        .ok_or_else(|| fatal(format!("JSON pointer {pointer:?} must start with '/'")))?
        .split('/')
        .collect();
    for (i, token) in tokens.iter().enumerate() {
        if !current.is_object() {
            zeroize_json(current);
            *current = Value::Object(serde_json::Map::new());
        }
        let map = current.as_object_mut().unwrap();
        let key = decode_pointer_token(token);
        if i + 1 == tokens.len() {
            if let Some(mut replaced) = map.insert(key, value.take()) {
                zeroize_json(&mut replaced);
            }
            return Ok(());
        }
        current = map
            .entry(key)
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
    }
    Err(fatal(format!("empty JSON pointer {pointer:?}")))
}

/// Classify a transport error (SPEC §31), marking one raised before any
/// byte of the request was written as not sent.
fn classify_transport(e: reqwest::Error) -> CryptoError {
    // `is_connect` holds only for a failure to establish a connection (TCP
    // connect or TLS handshake in reqwest's connector, or a pool checkout).
    // hyper-util hands a request to a connection only after that succeeded,
    // and resends only a request a connection returned unwritten; this
    // client never resends one itself (see `retry::never` in `new`). So no
    // byte of the request was written. That includes a connect timeout: an
    // address's share of the connect timeout, or reqwest's bound over the
    // whole connect, running out is `is_connect` and is marked. Everything
    // else, the request's own `timeout` included, may follow a written
    // request and stays unmarked.
    let not_sent = e.is_connect();
    let error = classify_transport_error(e);
    if not_sent {
        error.not_sent()
    } else {
        error
    }
}

fn classify_transport_error(e: reqwest::Error) -> CryptoError {
    // Transport errors include the request URL in Display and Debug. Drop
    // it before either classification or logging can expose query secrets.
    let e = e.without_url();
    // reqwest's Display is only the kind of failure ("error sending
    // request"); what failed is further down the source chain. Walk it once
    // for what classification and the message need.
    //
    // The pinned hyper parser preserves typed provenance for definite HTTP
    // head and chunk-framing violations. A decode/body error by itself is not
    // proof: truncated bodies and arbitrary socket I/O remain retryable.
    let mut cause: &(dyn std::error::Error + 'static) = &e;
    let mut framing = false;
    let mut tls: Option<&rustls::Error> = None;
    // The deepest I/O or hyper error: the operating system's text (a
    // refused connection, a name that does not resolve) or the HTTP
    // library's own (a connection closed before the response). Neither
    // carries the URL, and no other link is shown: an unknown type may.
    let mut detail: Option<&(dyn std::error::Error + 'static)> = None;
    loop {
        if let Some(hyper) = cause.downcast_ref::<hyper::Error>() {
            framing |= hyper.is_parse();
            detail = Some(cause);
        }
        if cause.is::<std::io::Error>() {
            detail = Some(cause);
        }
        // EOF/reset during a handshake is still a transport failure. Only
        // rustls's typed authentication/protocol errors prove the endpoint
        // unusable; the connector's generic "handshake" text does not.
        if tls.is_none() {
            tls = cause
                .downcast_ref::<rustls::Error>()
                .filter(|error| maki_crypto::tls_trust::is_endpoint_tls_failure(error));
        }
        // io::Error::source() forwards to its custom owner's source, skipping
        // the owner itself. Inspect that owner too so the body parser's typed
        // error or a rustls error is not lost inside an io::Error.
        match cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .map(|inner| inner as &(dyn std::error::Error + 'static))
            .or_else(|| cause.source())
        {
            Some(source) => cause = source,
            None => break,
        }
    }
    // An I/O error that holds a rustls error displays rustls's text, which
    // can carry the names a peer's certificate presents: with a TLS error
    // anywhere in the chain no detail is shown, a timeout's included.
    let detail = detail.filter(|_| tls.is_none());
    let with_detail = |what: &str| match detail {
        Some(detail) => format!("{what}: {e}: {detail}"),
        None => format!("{what}: {e}"),
    };
    if e.is_timeout() {
        // A connect that ran out its time (an address's share) failed
        // before any byte of the request was written, and can end well
        // before the request's `timeout`: say which timeout it was.
        let what = if e.is_connect() {
            "connect timeout"
        } else {
            "request timeout"
        };
        return CryptoError::Retryable(with_detail(what));
    }
    if framing {
        return CryptoError::Contract("HTTP peer sent invalid response framing".into());
    }
    if let Some(tls) = tls {
        return CryptoError::EndpointFatal(format!(
            "TLS authentication or protocol failure: {}",
            tls_failure(tls)
        ));
    }
    CryptoError::Retryable(with_detail("transport error"))
}

/// What a TLS failure was, from rustls's typed error alone. Its Display is
/// not used: for a certificate issued for other names it lists the names
/// the peer's certificate presents, peer-chosen text that must not reach
/// an error message or a log.
fn tls_failure(error: &rustls::Error) -> String {
    use rustls::{CertificateError as Certificate, Error};
    match error {
        Error::InvalidCertificate(why) => {
            let why = match why {
                Certificate::BadEncoding => "bad encoding",
                Certificate::Expired | Certificate::ExpiredContext { .. } => "expired",
                Certificate::NotValidYet | Certificate::NotValidYetContext { .. } => {
                    "not valid yet"
                }
                Certificate::Revoked => "revoked",
                Certificate::UnhandledCriticalExtension => "unhandled critical extension",
                Certificate::UnknownIssuer => "unknown issuer",
                Certificate::UnknownRevocationStatus => "unknown revocation status",
                Certificate::ExpiredRevocationList
                | Certificate::ExpiredRevocationListContext { .. } => "expired revocation list",
                Certificate::BadSignature => "bad signature",
                Certificate::UnsupportedSignatureAlgorithmContext { .. }
                | Certificate::UnsupportedSignatureAlgorithmForPublicKeyContext { .. } => {
                    "unsupported signature algorithm"
                }
                Certificate::NotValidForName | Certificate::NotValidForNameContext { .. } => {
                    "not valid for the endpoint's name"
                }
                Certificate::InvalidPurpose | Certificate::InvalidPurposeContext { .. } => {
                    "not valid for this purpose"
                }
                Certificate::InvalidOcspResponse => "invalid OCSP response",
                Certificate::ApplicationVerificationFailure => "application verification failure",
                _ => "other certificate error",
            };
            format!("invalid peer certificate: {why}")
        }
        // An alert is one byte on the wire; its name comes from rustls's
        // table (or "Unknown(n)").
        Error::AlertReceived(alert) => format!("received fatal alert: {alert:?}"),
        Error::NoCertificatesPresented => "the peer presented no certificate".into(),
        Error::DecryptError => "cannot decrypt the peer's message".into(),
        Error::EncryptError => "cannot encrypt a message".into(),
        // Both are rustls's own names; only the ECH refusal carries data
        // (the server's configurations), which is not shown.
        Error::PeerIncompatible(rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(
            _,
        )) => "peer incompatible: ServerRejectedEncryptedClientHello".into(),
        Error::PeerIncompatible(why) => format!("peer incompatible: {why:?}"),
        Error::PeerMisbehaved(why) => format!("peer misbehaved: {why:?}"),
        Error::InappropriateMessage { .. } | Error::InappropriateHandshakeMessage { .. } => {
            "unexpected message".into()
        }
        Error::InvalidMessage(_) => "invalid message".into(),
        Error::PeerSentOversizedRecord => "the peer sent an oversized record".into(),
        Error::HandshakeNotComplete => "handshake not complete".into(),
        Error::NoApplicationProtocol => "no application protocol in common".into(),
        Error::InvalidCertRevocationList(_) => "invalid certificate revocation list".into(),
        _ => "other TLS error".into(),
    }
}

/// Whether an HTTP/1.x response body ends only when the connection closes
/// (RFC 9112 §6.3). hyper reports an exact size for a Content-Length body and
/// for a status or method without a body. Otherwise it decodes chunks when
/// `chunked` is the final transfer coding (taking precedence over any
/// Content-Length) and reads to EOF in every other case. Later protocol
/// versions end each stream explicitly.
fn close_delimited(response: &reqwest::Response) -> bool {
    use reqwest::Version;
    if !matches!(
        response.version(),
        Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11
    ) || response.content_length().is_some()
    {
        return false;
    }
    let chunked = response
        .headers()
        .get_all(reqwest::header::TRANSFER_ENCODING)
        .iter()
        .next_back()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .is_some_and(|coding| coding.trim().eq_ignore_ascii_case("chunked"));
    !chunked
}

fn classify_status(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Option<CryptoError> {
    if status.is_success() {
        return None;
    }
    // Only the explicit wire contract proves cryptographic rejection. Do
    // not infer integrity from a generic 4xx or reflect a remote body/header.
    if status == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
        let mut reasons = headers.get_all("maki-crypto-error").iter();
        if let (Some(reason), None) = (reasons.next(), reasons.next()) {
            let error = match reason.as_bytes() {
                b"auth-tag-mismatch" => Some(CryptoError::Integrity(
                    "remote crypto provider rejected the authentication tag".into(),
                )),
                b"context-mismatch" => Some(CryptoError::Integrity(
                    "remote crypto provider rejected the crypto context".into(),
                )),
                b"unsupported-format-version" => Some(CryptoError::UnsupportedContext(
                    maki_crypto::ContextField::FormatVersion,
                )),
                b"unsupported-compatibility-id" => Some(CryptoError::UnsupportedContext(
                    maki_crypto::ContextField::CompatibilityId,
                )),
                _ => None,
            };
            if let Some(error) = error {
                return Some(error);
            }
        }
    }
    let code = status.as_u16();
    Some(match code {
        // A redirect is never followed (see `new`): the endpoint is
        // misconfigured or hijacked, and a request must not be re-sent to
        // a server-chosen URL. Fail over to another endpoint instead.
        300..=399 => CryptoError::EndpointFatal(format!(
            "HTTP {code}: redirects are refused (the request is never re-sent elsewhere)"
        )),
        429 => CryptoError::Throttled(format!("HTTP {code}")),
        401 | 403 | 407 => CryptoError::EndpointFatal(format!("HTTP {code}")),
        // The endpoint does not serve the configured operation (a misrouted
        // reverse proxy, a wrong path): its fault, not the request's, so
        // the dispatcher fails over and charges its breaker (R5-005).
        404 | 405 | 410 => CryptoError::EndpointFatal(format!(
            "HTTP {code}: the endpoint does not serve this operation"
        )),
        408 => CryptoError::Retryable(format!("HTTP {code}")),
        400..=499 => CryptoError::NonRetryableRequest(format!("HTTP {code}")),
        _ => CryptoError::Retryable(format!("HTTP {code}")),
    })
}

/// The method and URL of an operation's requests: the endpoint URL with the
/// operation's path appended to its path and its query, before the
/// operation's own query pairs, which each request adds.
fn request_target(
    base_url: &str,
    op: &OpSpec,
) -> Result<(reqwest::Method, reqwest::Url), CryptoError> {
    let method = reqwest::Method::from_bytes(op.method.as_bytes())
        .map_err(|_| fatal(format!("bad method {:?}", op.method)))?;
    let mut url = reqwest::Url::parse(base_url).map_err(|_| fatal("invalid HTTP endpoint URL"))?;
    // Parse operation components separately, retaining the base path prefix.
    // Joining an absolute path directly would discard that prefix.
    let operation = reqwest::Url::parse(&format!("http://maki-operation.invalid{}", op.path))
        .map_err(|_| fatal("invalid HTTP operation path"))?;
    let combined_path = format!("{}{}", url.path().trim_end_matches('/'), operation.path());
    url.set_path(&combined_path);
    let combined_query = match (
        url.query().filter(|query| !query.is_empty()),
        operation.query().filter(|query| !query.is_empty()),
    ) {
        (Some(base), Some(operation)) => Some(format!("{base}&{operation}")),
        (Some(base), None) => Some(base.to_string()),
        (None, Some(operation)) => Some(operation.to_string()),
        (None, None) => None,
    };
    url.set_query(combined_query.as_deref());
    url.set_fragment(None);
    Ok((method, url))
}

/// The HeaderValue rule (visible ASCII, obs-text, SP, HTAB), checked in
/// place: `HeaderValue::from_str` would copy a credential into an
/// allocation that is never wiped.
fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

impl HttpCryptoProvider {
    pub fn new(spec: HttpProviderSpec) -> Result<Self, CryptoError> {
        Self::with_client(spec, std::convert::identity)
    }

    /// `new`, with the client's builder passed through `adjust` last, so a
    /// test can resolve the endpoint's host to addresses of its own
    /// (`connect_tests.rs`).
    fn with_client(
        mut spec: HttpProviderSpec,
        adjust: impl FnOnce(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Result<Self, CryptoError> {
        // Public callers can bypass config validation or override its URL.
        // Refuse what no request could be sent with, or no response read
        // for, before constructing a usable provider, rather than failing
        // the first request: a value reqwest refuses would fail every
        // request as a retryable transport error, and a response mapping
        // that cannot be read fails only after the plaintext was sent
        // (BUG-165).
        for op in [&spec.encrypt, &spec.decrypt] {
            let batch = matches!(
                &op.body,
                BodySpec::Json {
                    items_path: Some(_),
                    ..
                }
            );
            if batch {
                if op.response.kind != RespKind::Json || op.response.items_path.is_none() {
                    return Err(fatal(
                        "batched HTTP response requires a JSON response with items_path",
                    ));
                }
                if op.response.item_index_path.is_none() {
                    return Err(fatal("batched HTTP response requires item_index_path"));
                }
            } else if op.response.kind == RespKind::Json && op.response.data_path.is_none() {
                return Err(fatal("single-item HTTP JSON response requires data_path"));
            }
            maki_format::config::check_http_header_names(
                op.headers.iter().map(|(k, _)| k.as_str()),
            )
            .map_err(|e| fatal(e.to_string()))?;
            // Never echo a value that may be a credential.
            if let Some((name, _)) = op
                .headers
                .iter()
                .find(|(_, value)| !valid_header_value(value))
            {
                return Err(fatal(format!(
                    "header {name:?} has an invalid HTTP header value (control character?)"
                )));
            }
            let (_, url) = request_target(&spec.base_url, op)?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(fatal("HTTP endpoint URL scheme must be http or https"));
            }
        }
        // Never follow redirects: reqwest would replay the body (plaintext
        // on encrypt) to whatever `Location` the server names — possibly a
        // different host, possibly over plaintext HTTP — and turn a POST
        // into a GET on 301/302/303 (C-01, SPEC §18 no transport resend).
        // Never use an environment proxy either: `HTTP_PROXY`/`ALL_PROXY`
        // inherited by the daemon would receive every plaintext request and
        // answer it with "ciphertext" of its own (R5-003).
        // Never let reqwest resend a request on its own either: its default
        // policy retries some HTTP/2 refusals (compiled out without the
        // `http2` feature). A request that is not retry-safe is sent at most
        // once, and a connect failure proves the request unsent only while
        // no earlier copy of it can have gone out (SPEC §18).
        // The TLS configuration is the provider's, not reqwest's: reqwest's
        // own trusts only its compiled-in roots, never the host's store
        // (`client_tls_config`).
        // The connect timeout gives each resolved address a share: hyper-
        // util divides it equally among the addresses of each family and
        // tries them one at a time, so one that never answers leaves the
        // next one time (without it, the first held the request to its
        // end). reqwest also bounds the whole connect, resolution and TLS
        // included, by it. Equal to `timeout`, whose timer starts first, it
        // never lets a connect outlast its request; a connect that hyper-
        // util finishes in the background for its pool ends at this bound
        // as well. The other family still starts after hyper-util's fixed
        // 300 ms, which reqwest (0.12.28, and 0.13.5 too) does not expose
        // and neither a resolver nor a connector layer can shorten; a
        // shorter connect timeout would, but would also cut a host's only
        // address and the TLS handshake (docs/architecture.md, provider
        // boundary).
        // A connection is reused only while it is unlikely that the server
        // has closed it meanwhile (`IDLE_CONNECTION_TIMEOUT`). hyper-util
        // resends a request only when a reused connection handed it back
        // unwritten; one written while the server's close is on its way
        // fails as possibly sent. A provider that is not retry-safe would
        // return that as an error although the endpoint is healthy, so it
        // keeps no idle connection at all: each request opens its own, and
        // a failure on it is the endpoint's.
        let tls = client_tls_config(spec.tls.as_ref())?;
        // The TLS material is read only here. Release it now, which wipes
        // the identity PEM (`TlsSpec::drop`), rather than keep a copy of the
        // private key for the life of the provider.
        drop(spec.tls.take());
        let client = reqwest::Client::builder()
            .timeout(spec.timeout)
            .connect_timeout(spec.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .pool_idle_timeout(IDLE_CONNECTION_TIMEOUT)
            .use_preconfigured_tls(tls);
        let client = if spec.capabilities.retry_safe {
            client
        } else {
            client.pool_max_idle_per_host(0)
        };
        let client = adjust(client)
            .build()
            .map_err(|e| fatal(format!("http client build failed: {e}")))?;
        Ok(Self { client, spec })
    }

    #[cfg(test)]
    fn scalar(
        source: &FieldSource,
        context: &CryptoContext,
        unit_index: u64,
        batch_index: usize,
        payload: &[u8],
    ) -> Value {
        match source {
            FieldSource::Payload(encoding) => Value::String(encoding.encode(payload)),
            FieldSource::UnitIndex => Value::from(unit_index),
            FieldSource::VolumeId => Value::String(context.volume_uuid.to_string()),
            FieldSource::CompatibilityId => Value::String(context.crypto_compatibility_id.clone()),
            FieldSource::FormatVersion => Value::from(u64::from(context.format_version)),
            FieldSource::BatchIndex => Value::from(batch_index as u64),
        }
    }

    async fn send(
        &self,
        op: &OpSpec,
        body: reqwest::Body,
        json: bool,
    ) -> Result<SecretBuffer, CryptoError> {
        let (method, url) = request_target(&self.spec.base_url, op)?;
        let mut request = self.client.request(method, url).query(&op.query);
        for (name, value) in &op.headers {
            request = request.header(name, value);
        }
        // An explicit media type also applies to JSON, including vendor
        // types. Appending the default would send two Content-Type fields.
        if json
            && !op
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        {
            request = request.header("content-type", "application/json");
        }
        let response = request
            .body(body)
            .send()
            .await
            .map_err(classify_transport)?;

        if let Some(err) = classify_status(response.status(), response.headers()) {
            return Err(err);
        }
        // A body that only the connection close ends cannot prove that it is
        // complete: an endpoint dying mid-body sends the same FIN. Accepting
        // it would turn a truncated ciphertext into an acknowledged write.
        if close_delimited(&response) {
            return Err(CryptoError::Contract(
                "HTTP response has neither Content-Length nor chunked framing; \
                 a connection close cannot prove its body complete"
                    .into(),
            ));
        }
        if let Some(len) = response.content_length() {
            let len = usize::try_from(len)
                .map_err(|_| CryptoError::Contract("response size overflow".into()))?;
            checked_response_length(0, len, self.spec.max_response_bytes)?;
        }
        // Stream with a hard cap regardless of the declared length.
        let mut out = SecretBuffer::zeroed(0);
        let mut response = response;
        while let Some(chunk) = response.chunk().await.map_err(classify_transport)? {
            append_owned_response_chunk(&mut out, chunk, self.spec.max_response_bytes)?;
        }
        Ok(out)
    }

    /// One unit's ciphertext or plaintext from the response to its own
    /// request.
    fn parse_item(
        op: &OpSpec,
        direction: Direction,
        response: SecretBuffer,
        unit_index: u64,
        payload_len: usize,
    ) -> Result<SecretBuffer, CryptoError> {
        // The whole raw body becomes the unit's ciphertext, and nothing
        // else in it distinguishes ciphertext from, say, a proxy's error
        // page, so it must be at least as long as its plaintext. This
        // belongs to the raw mapping, not to CheckedProvider: compact
        // provider encodings are valid in general (BUG-049, BUG-053).
        if direction == Direction::Encrypt
            && op.response.kind == RespKind::Raw
            && response.len() < payload_len
        {
            return Err(CryptoError::Contract(format!(
                "raw encrypt response for unit {unit_index} is {} bytes, shorter than its \
                 {payload_len}-byte plaintext",
                response.len(),
            )));
        }
        Self::parse_single(op, response, unit_index)
    }

    fn parse_single(
        op: &OpSpec,
        body: SecretBuffer,
        unit_index: u64,
    ) -> Result<SecretBuffer, CryptoError> {
        match op.response.kind {
            RespKind::Raw => Ok(body),
            RespKind::Json => {
                let value = response::parse(body.expose(), &op.response.single_selection())
                    .map_err(|e| CryptoError::Contract(format!("invalid JSON response: {e}")))?;
                // The tree owns the strings it kept; release the duplicate
                // wire body before allocating the decoded payload.
                drop(body);
                if let Some(index_path) = &op.response.item_index_path {
                    let echoed = value.pointer(index_path).and_then(|v| v.as_u64());
                    if echoed != Some(unit_index) {
                        return Err(CryptoError::Contract(format!(
                            "response echoes unit {echoed:?}, expected {unit_index}"
                        )));
                    }
                }
                let path = op
                    .response
                    .data_path
                    .as_deref()
                    .ok_or_else(|| fatal("response data_path missing"))?;
                let data = value
                    .pointer(path)
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        CryptoError::Contract(format!("response missing string at {path:?}"))
                    })?;
                op.response.encoding.decode_secret(data)
            }
        }
    }

    /// Serialize a request document and wipe it.
    #[cfg(test)]
    fn encode_and_wipe(root: &mut Value) -> Result<SecretBuffer, CryptoError> {
        struct Count(usize);
        impl std::io::Write for Count {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0 = self
                    .0
                    .checked_add(bytes.len())
                    .ok_or_else(|| std::io::Error::other("serialized request size overflow"))?;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct GuardedWriter<'a>(&'a mut SecretBuffer);
        impl std::io::Write for GuardedWriter<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0
                    .try_extend_from_slice(bytes)
                    .map_err(|_| std::io::Error::other("serialized request size changed"))?;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut count = Count(0);
        serde_json::to_writer(&mut count, &*root)
            .map_err(|e| CryptoError::NonRetryableRequest(format!("request encode failed: {e}")))?;
        let mut encoded = SecretBuffer::with_capacity(count.0).map_err(|_| {
            CryptoError::NonRetryableRequest(format!(
                "serialized request of {} bytes cannot be allocated",
                count.0
            ))
        })?;
        serde_json::to_writer(GuardedWriter(&mut encoded), &*root)
            .map_err(|e| CryptoError::NonRetryableRequest(format!("request encode failed: {e}")))?;
        zeroize_json(root);
        Ok(encoded)
    }

    /// One request per item.
    async fn run_per_item(
        &self,
        op: &OpSpec,
        direction: Direction,
        context: &CryptoContext,
        items: &[(u64, &[u8])],
    ) -> Result<Vec<SecretBuffer>, CryptoError> {
        let mut out = Vec::with_capacity(items.len());
        for (batch_index, &(unit_index, payload)) in items.iter().enumerate() {
            let payload_len = payload.len();
            let (body, json): (reqwest::Body, bool) = match &op.body {
                BodySpec::Raw => (body_from(SecretBuffer::from_slice(payload)), false),
                BodySpec::Json { fields, .. } => {
                    let encoded =
                        request::encode_single(fields, context, unit_index, batch_index, payload)?;
                    (body_from(encoded), true)
                }
            };
            let response = self.send(op, body, json).await.map_err(|error| {
                // Earlier units of this call were sent: a later unit's
                // unsent request does not make the call unsent.
                if batch_index > 0 {
                    error.maybe_sent()
                } else {
                    error
                }
            })?;
            out.push(Self::parse_item(
                op,
                direction,
                response,
                unit_index,
                payload_len,
            )?);
        }
        Ok(out)
    }

    /// Single request carrying the whole batch.
    async fn run_batched(
        &self,
        op: &OpSpec,
        context: &CryptoContext,
        items: &[(u64, &[u8])],
        items_path: &str,
        fields: &[(String, FieldSource)],
        item_fields: &[(String, FieldSource)],
    ) -> Result<Vec<SecretBuffer>, CryptoError> {
        let encoded = request::encode_batch(fields, items_path, item_fields, context, items)?;
        let response = self.send(op, body_from(encoded), true).await?;
        Self::parse_batch(op, response, items)
    }

    /// Every unit's result from the response to a batch request.
    fn parse_batch(
        op: &OpSpec,
        response: SecretBuffer,
        items: &[(u64, &[u8])],
    ) -> Result<Vec<SecretBuffer>, CryptoError> {
        let selection = op.response.batch_selection(items.len());
        let value = response::parse(response.expose(), &selection)
            .map_err(|e| CryptoError::Contract(format!("invalid JSON response: {e}")))?;
        drop(response);
        Self::extract_batch(op, &value, items)
    }

    /// Pull the per-item payloads out of a parsed batch response.
    fn extract_batch(
        op: &OpSpec,
        value: &response::Value,
        items: &[(u64, &[u8])],
    ) -> Result<Vec<SecretBuffer>, CryptoError> {
        let resp_items_path = op
            .response
            .items_path
            .as_deref()
            .ok_or_else(|| fatal("response items_path missing for batch layout"))?;
        let (length, elements) = value
            .pointer(resp_items_path)
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                CryptoError::Contract(format!("response missing array at {resp_items_path:?}"))
            })?;
        // The batch selection keeps each element up to the requested count,
        // so an array of exactly that length was kept whole, in order.
        if length != items.len() || elements.len() != length {
            return Err(CryptoError::Contract(format!(
                "batch response has {length} element(s) for {} item(s)",
                items.len()
            )));
        }
        let mut out = Vec::with_capacity(items.len());
        for (i, (_, element)) in elements.iter().enumerate() {
            if let Some(index_path) = &op.response.item_index_path {
                let echoed = element.pointer(index_path).and_then(|v| v.as_u64());
                if echoed != Some(items[i].0) {
                    return Err(CryptoError::Contract(format!(
                        "batch element {i} echoes unit {echoed:?}, expected {}",
                        items[i].0
                    )));
                }
            }
            let data = match &op.response.data_path {
                Some(path) => element.pointer(path).and_then(|v| v.as_str()),
                None => element.as_str(),
            }
            .ok_or_else(|| {
                CryptoError::Contract(format!("batch element {i} missing payload string"))
            })?;
            out.push(op.response.encoding.decode_secret(data)?);
        }
        Ok(out)
    }

    async fn run_op(
        &self,
        direction: Direction,
        context: &CryptoContext,
        items: &[(u64, &[u8])],
    ) -> Result<Vec<SecretBuffer>, CryptoError> {
        let op = match direction {
            Direction::Encrypt => &self.spec.encrypt,
            Direction::Decrypt => &self.spec.decrypt,
        };
        match &op.body {
            BodySpec::Json {
                fields,
                items_path: Some(items_path),
                item_fields,
            } => {
                self.run_batched(op, context, items, items_path, fields, item_fields)
                    .await
            }
            _ => self.run_per_item(op, direction, context, items).await,
        }
    }

    /// Build from validated configuration (SPEC §19), resolving credentialed
    /// headers via `keys`.
    pub fn from_config(
        config: &maki_format::config::VolumeConfig,
        endpoint_url: &str,
        keys: &dyn maki_crypto_local::keysource::KeySource,
    ) -> Result<Self, CryptoError> {
        use maki_format::config::HeaderValue;

        let http = config
            .crypto
            .http
            .as_ref()
            .ok_or_else(|| fatal("missing [crypto.http] section"))?;
        let encrypt_cfg = http
            .encrypt
            .as_ref()
            .ok_or_else(|| fatal("missing [crypto.http.encrypt]"))?;
        let decrypt_cfg = http
            .decrypt
            .as_ref()
            .ok_or_else(|| fatal("missing [crypto.http.decrypt]"))?;
        for op in [encrypt_cfg, decrypt_cfg] {
            maki_format::config::check_http_header_names(op.headers.keys().map(String::as_str))
                .map_err(|e| fatal(e.to_string()))?;
        }

        let build_op = |operation: &str,
                        op_cfg: &maki_format::config::HttpOpConfig|
         -> Result<OpSpec, CryptoError> {
            let mut headers = PendingHeaders::default();
            for (name, value) in &op_cfg.headers {
                let mut resolved = match value {
                    HeaderValue::Literal(v) => Zeroizing::new(v.clone()),
                    HeaderValue::Credential(cred) => {
                        let secret = keys.load_text(&cred.name)?;
                        let text = std::str::from_utf8(secret.expose())
                            .map_err(|_| fatal("credential is not valid UTF-8"))?
                            .trim();
                        let length = match &cred.format {
                            Some(template) => {
                                let replacements = template.matches("{}").count();
                                replacements
                                    .checked_mul(text.len())
                                    .and_then(|bytes| {
                                        bytes.checked_add(template.len() - replacements * 2)
                                    })
                                    .ok_or_else(|| fatal("formatted credential is too large"))?
                            }
                            None => text.len(),
                        };
                        // Own erasure before copying any credential bytes. Reserve
                        // the final size so appending a suffix or another placeholder
                        // cannot release an earlier allocation containing the secret.
                        let mut resolved = Zeroizing::new(String::new());
                        resolved
                            .try_reserve_exact(length)
                            .map_err(|_| fatal("formatted credential is too large"))?;
                        match &cred.format {
                            Some(template) => {
                                for (index, part) in template.split("{}").enumerate() {
                                    if index != 0 {
                                        resolved.push_str(text);
                                    }
                                    resolved.push_str(part);
                                }
                            }
                            None => resolved.push_str(text),
                        }
                        resolved
                    }
                };
                // Likewise an invalid value; never echo a value that may be
                // a credential.
                if !valid_header_value(&resolved) {
                    return Err(fatal(format!(
                        "header {name:?} resolves to an invalid HTTP header value \
                         (control character?)"
                    )));
                }
                headers
                    .0
                    .push((name.clone(), std::mem::take(&mut *resolved)));
            }
            let body = match &op_cfg.body {
                None => BodySpec::Raw,
                Some(body_cfg) if body_cfg.body_type == "raw" => BodySpec::Raw,
                Some(body_cfg) => {
                    // The parser validation uses: sources, encodings and
                    // pointers are refused here exactly as there.
                    let mapping = body_cfg
                        .request_mapping(operation)
                        .map_err(|e| fatal(e.to_string()))?;
                    let convert = |fields: Vec<(String, HttpFieldSource)>| {
                        fields
                            .into_iter()
                            .map(|(pointer, source)| (pointer, FieldSource::from(source)))
                            .collect()
                    };
                    BodySpec::Json {
                        fields: convert(mapping.fields),
                        items_path: mapping.items_path,
                        item_fields: convert(mapping.item_fields),
                    }
                }
            };
            let response = match op_cfg
                .response
                .as_ref()
                .filter(|r| r.response_type != "raw")
            {
                None => RespSpec {
                    kind: RespKind::Raw,
                    data_path: None,
                    encoding: PayloadEncoding::Base64,
                    items_path: None,
                    item_index_path: None,
                },
                Some(r) => RespSpec {
                    kind: RespKind::Json,
                    data_path: r.data_path.clone(),
                    encoding: PayloadEncoding::parse(r.encoding.as_deref().unwrap_or("base64"))?,
                    items_path: r.items_path.clone(),
                    item_index_path: r.item_index_path.clone(),
                },
            };
            Ok(OpSpec {
                method: op_cfg.method.to_ascii_uppercase(),
                path: op_cfg.path.clone(),
                headers: headers.take(),
                query: op_cfg
                    .query
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                body,
                response,
            })
        };

        let encrypt = build_op("encrypt", encrypt_cfg)?;
        let decrypt = build_op("decrypt", decrypt_cfg)?;

        let caps_cfg = &config.crypto.capabilities;
        let capability = |s: &str| match s {
            "verified" => Capability::Contractual,
            "contractual" => Capability::Contractual,
            _ => Capability::Absent,
        };
        let capabilities = CryptoCapabilities {
            provider_id: "remote-http".to_string(),
            crypto_compatibility_id: config.crypto.crypto_compatibility_id.clone(),
            supported_plaintext_sizes: caps_cfg.supported_plaintext_sizes.clone(),
            max_ciphertext_size: caps_cfg.max_ciphertext_size,
            stateless: caps_cfg.stateless,
            retry_safe: caps_cfg.retry_safe,
            batch: maki_crypto::BatchCapability {
                supported: true,
                max_items: config.effective_batch_max_items(),
                max_bytes: config.crypto.batch.max_bytes.0,
            },
            integrity: capability(&caps_cfg.integrity),
            context_binding: capability(&caps_cfg.context_binding),
            replay_protection: capability(&caps_cfg.replay_protection),
        };

        // TLS material is fail-closed (review M-015): an unreadable CA or
        // client certificate refuses attach instead of silently falling
        // back to default trust or no client identity.
        let tls = match http.tls.as_ref() {
            None => None,
            Some(t) => {
                if let Some(name) = &t.server_name {
                    return Err(fatal(format!(
                        "[crypto.http.tls] server_name {name:?} is not supported; \
                         put the certificate's name in the endpoint url"
                    )));
                }
                let ca_pem = match &t.ca_file {
                    Some(path) => Some(read_tls_file("http", "ca_file", path, false)?),
                    None => None,
                };
                let identity_pem = match &t.client_cert_file {
                    Some(path) => {
                        // Without client_key the file is a combined identity
                        // PEM and holds the private key itself.
                        let combined = t.client_key.is_none();
                        let mut pem = PendingIdentityPem(read_tls_file(
                            "http",
                            "client_cert_file",
                            path,
                            combined,
                        )?);
                        if let Some(key) = &t.client_key {
                            // Private key from its credential source, appended
                            // to the certificate PEM for the client identity.
                            let secret = keys.load_text(&key.name)?;
                            if !pem.0.ends_with(b"\n") {
                                pem.0.push(b'\n');
                            }
                            pem.0.extend_from_slice(secret.expose());
                        }
                        Some(pem.take())
                    }
                    None => {
                        if t.client_key.is_some() {
                            return Err(fatal(
                                "[crypto.http.tls] client_key requires client_cert_file",
                            ));
                        }
                        None
                    }
                };
                Some(TlsSpec {
                    ca_pem,
                    identity_pem,
                })
            }
        };

        Self::new(HttpProviderSpec {
            base_url: endpoint_url.to_string(),
            encrypt,
            decrypt,
            capabilities,
            timeout: http.timeout.map(|d| d.0).unwrap_or(Duration::from_secs(10)),
            max_response_bytes: http
                .response_byte_limit()
                .map_err(|e| fatal(e.to_string()))?,
            tls,
        })
    }
}

#[async_trait]
impl CryptoProvider for HttpCryptoProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        Ok(self.spec.capabilities.clone())
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        let payloads: Vec<_> = items
            .iter()
            .map(|i| (i.unit_index, i.data.expose()))
            .collect();
        let results = self.run_op(Direction::Encrypt, context, &payloads).await?;
        Ok(results
            .into_iter()
            .zip(items.iter())
            .map(|(data, item)| CiphertextUnit {
                unit_index: item.unit_index,
                data: data.into_vec(),
            })
            .collect())
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let payloads: Vec<_> = items
            .iter()
            .map(|i| (i.unit_index, i.data.as_slice()))
            .collect();
        let results = self.run_op(Direction::Decrypt, context, &payloads).await?;
        Ok(results
            .into_iter()
            .zip(items.iter())
            .map(|(data, item)| PlaintextUnit {
                unit_index: item.unit_index,
                data,
            })
            .collect())
    }
}

#[cfg(test)]
mod pointer_tests {
    use super::{decode_pointer_token, pointer_set};
    use serde_json::{json, Value};

    /// BUG-024: request pointers must decode RFC 6901 escapes (`~1` → `/`,
    /// `~0` → `~`) the same way `Value::pointer` does on the response side.
    /// A vendor field literally named `key/slot` is addressed as `/key~1slot`
    /// and must land in the field `key/slot`, not `key~1slot`.
    #[test]
    fn pointer_set_decodes_rfc6901_escapes() {
        let mut root = Value::Object(Default::default());
        pointer_set(&mut root, "/key~1slot", json!(1)).unwrap();
        pointer_set(&mut root, "/tilde~0field", json!(2)).unwrap();
        pointer_set(&mut root, "/nested/~01combo", json!(3)).unwrap();
        pointer_set(&mut root, "/a/b", json!(4)).unwrap();

        // The written field names are the decoded ones.
        assert_eq!(root["key/slot"], json!(1));
        assert_eq!(root["tilde~field"], json!(2));
        assert_eq!(root["nested"]["~1combo"], json!(3));
        assert_eq!(root["a"]["b"], json!(4));
        assert!(root.get("key~1slot").is_none(), "escape was not decoded");

        // Request and response rules agree: what pointer_set wrote is exactly
        // what Value::pointer reads back for the same pointer string.
        for (p, v) in [
            ("/key~1slot", json!(1)),
            ("/tilde~0field", json!(2)),
            ("/nested/~01combo", json!(3)),
            ("/a/b", json!(4)),
        ] {
            assert_eq!(root.pointer(p), Some(&v), "round-trip mismatch for {p}");
        }
    }

    #[test]
    fn decode_pointer_token_matches_rfc6901_order() {
        assert_eq!(decode_pointer_token("~01"), "~1");
        assert_eq!(decode_pointer_token("~1~0"), "/~");
        assert_eq!(decode_pointer_token("plain"), "plain");
        for first in ["", "~0", "~1", "~01", "~2", "~~", "/", "한글"] {
            for second in ["", "~0", "~1", "~01", "~2", "~~", "/", "한글"] {
                let token = format!("{first}{second}");
                assert_eq!(
                    decode_pointer_token(&token),
                    token.replace("~1", "/").replace("~0", "~"),
                    "{token:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod response_size_tests {
    use super::*;
    #[test]
    fn response_size_boundary_and_overflow_are_peer_contract_errors() {
        assert_eq!(checked_response_length(256, 768, 1024).unwrap(), 1024);
        for (current, incoming, limit) in [
            (0, 1025, 1024),
            (256, 769, 1024),
            (usize::MAX, 1, usize::MAX),
        ] {
            assert!(matches!(
                checked_response_length(current, incoming, limit),
                Err(CryptoError::Contract(_))
            ));
        }
    }
}
