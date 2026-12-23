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
use base64::engine::general_purpose::{
    GeneralPurpose, STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
};
use base64::Engine as _;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use maki_crypto::{
    Capability, CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider,
    PlaintextUnit, SecretBuffer,
};
// Validation and the provider share one mapping parser and one RFC 6901
// token decoder, so a validated mapping is exactly the one sent.
use maki_format::config::{
    decode_pointer_token, is_valid_http_header_value, ConstantValue, HttpFieldSource,
    HttpPayloadEncoding,
};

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

/// Bytes wiped when dropped: what [`PayloadEncoding::decode`] returns.
/// The provider itself does not use it: every copy of plaintext it makes on
/// the way to and from the wire (third review, F09) — payload copies, the
/// serialized request body, the response body, and decoded payloads — is a
/// [`SecretBuffer`], page-lock-capable and wiped when dropped. The pinned
/// rustls/serde_json patches separately erase their owned application-data
/// heap buffers. Other framing and kernel copies have independent
/// lifetimes; no-swap and no-core-dump settings reduce disk exposure. See
/// docs/transport-memory.md for the ownership boundaries.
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

/// Append `chunk` to the response body held in `out`, within `limit`.
/// `declared` is the body's Content-Length, already checked against
/// `limit`; storage that must grow is then allocated once at that length,
/// rather than doubled from the first chunk's size, which copied, erased and
/// page-locked a large body again at every step. Without one (a chunked
/// body) the capacity doubles.
fn append_response_chunk(
    out: &mut SecretBuffer,
    chunk: &[u8],
    declared: Option<usize>,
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
    let capacity = out
        .capacity()
        .saturating_mul(2)
        .max(length)
        .max(declared.unwrap_or(0))
        .min(limit);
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
    declared: Option<usize>,
    limit: usize,
) -> Result<(), CryptoError> {
    match chunk.try_into_mut() {
        Ok(unique) => {
            // Adopt the full backing allocation before copying or rejecting
            // its contents. Bytes normalizes a sliced view and wipes hidden
            // ranges as it transfers the allocation into a Vec. A first
            // chunk too small for the declared body is copied into storage
            // of that length instead, so later chunks never reallocate.
            let chunk = SecretBuffer::from_vec(unique.into());
            if out.is_empty()
                && chunk.capacity() <= limit
                && chunk.capacity() >= declared.unwrap_or(0)
            {
                *out = chunk;
                Ok(())
            } else {
                append_response_chunk(out, chunk.expose(), declared, limit)
            }
        }
        Err(shared) => append_response_chunk(out, &shared, declared, limit),
    }
}

/// Wipe every string in a JSON document in place, including object keys.
/// Encoded payloads can be reversible, so treat them as plaintext.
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

// ---------------------------------------------------------------- spec types

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadEncoding {
    Base64,
    Base64Unpadded,
    Base64Url,
    Base64UrlPadded,
    HexLower,
    HexUpper,
}

impl From<HttpPayloadEncoding> for PayloadEncoding {
    fn from(encoding: HttpPayloadEncoding) -> Self {
        match encoding {
            HttpPayloadEncoding::Base64 => Self::Base64,
            HttpPayloadEncoding::Base64Unpadded => Self::Base64Unpadded,
            HttpPayloadEncoding::Base64Url => Self::Base64Url,
            HttpPayloadEncoding::Base64UrlPadded => Self::Base64UrlPadded,
            HttpPayloadEncoding::HexLower => Self::HexLower,
            HttpPayloadEncoding::HexUpper => Self::HexUpper,
        }
    }
}

/// One of the four base64 encodings. The engine decodes strictly: its own
/// alphabet, canonical padding or none, and zero trailing bits.
struct Base64Form {
    engine: &'static GeneralPurpose,
    padded: bool,
    /// The alphabet's name in errors.
    name: &'static str,
}

impl PayloadEncoding {
    /// How a base64 encoding is written; `None` for hexadecimal.
    fn base64(self) -> Option<Base64Form> {
        let (engine, padded, name) = match self {
            Self::Base64 => (&STANDARD, true, "base64"),
            Self::Base64Unpadded => (&STANDARD_NO_PAD, false, "base64"),
            Self::Base64Url => (&URL_SAFE_NO_PAD, false, "base64url"),
            Self::Base64UrlPadded => (&URL_SAFE, true, "base64url"),
            Self::HexLower | Self::HexUpper => return None,
        };
        Some(Base64Form {
            engine,
            padded,
            name,
        })
    }

    /// The length of `bytes` payload bytes encoded; `None` on overflow.
    fn encoded_len(self, bytes: usize) -> Option<usize> {
        match self.base64() {
            Some(form) => base64::encoded_len(bytes, form.padded),
            None => bytes.checked_mul(2),
        }
    }

    /// The configuration spelling, as validation parses it.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        HttpPayloadEncoding::parse(s)
            .map(Self::from)
            .ok_or_else(|| CryptoError::ProviderFatal(format!("unknown payload encoding {s:?}")))
    }

    pub fn encode(&self, data: &[u8]) -> String {
        match self.base64() {
            Some(form) => form.engine.encode(data),
            None => {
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
        let form = self.base64();
        let decoded_len = match &form {
            Some(form) if form.padded => {
                if !bytes.len().is_multiple_of(4) {
                    return Err(bad(format!("invalid {} length", form.name)));
                }
                let padding =
                    usize::from(bytes.ends_with(b"=")) + usize::from(bytes.ends_with(b"=="));
                (bytes.len() / 4)
                    .checked_mul(3)
                    .and_then(|length| length.checked_sub(padding))
                    .ok_or_else(|| bad("invalid base64 padding".to_string()))?
            }
            Some(form) => {
                let remainder = bytes.len() % 4;
                if remainder == 1 {
                    return Err(bad(format!("invalid {} length", form.name)));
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
            None => {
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
        match form {
            Some(form) => {
                let written = form
                    .engine
                    .decode_slice(s, decoded.expose_mut())
                    .map_err(|e| bad(base64_refusal(&e).to_string()))?;
                if written != decoded_len {
                    return Err(bad("decoded payload length mismatch".to_string()));
                }
            }
            None => {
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
    /// A configured value, the same in every request.
    Constant(ConstantValue),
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
            HttpFieldSource::Constant(value) => Self::Constant(value),
        }
    }
}

impl FieldSource {
    /// A field mapping, as validation parses it: only the payload takes an
    /// encoding, and only a constant a value.
    pub fn parse(mapping: &maki_format::config::FieldMapping) -> Result<Self, CryptoError> {
        HttpFieldSource::parse(mapping)
            .map(Self::from)
            .map_err(CryptoError::ProviderFatal)
    }
}

#[derive(Debug, Clone)]
pub enum BodySpec {
    /// Body bytes are the payload itself (one request per item).
    Raw,
    /// The body is the encoded payload and nothing else (one request per
    /// item).
    Text(PayloadEncoding),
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
    /// The body is the payload itself.
    Raw,
    /// The body is the payload in the response's `encoding`, to its last
    /// byte.
    Text,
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
    encrypt_target: RequestTarget,
    decrypt_target: RequestTarget,
}

struct RequestTarget {
    method: reqwest::Method,
    url: reqwest::Url,
    default_content_type: Option<&'static str>,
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
/// certbot's `live/`) and have any owner, but a CA bundle decides which
/// endpoints receive plaintext, as the volume configuration naming it does:
/// no TLS file may be writable by others, and one its group may write is
/// read with a warning. The checks describe the descriptor that is read.
pub fn read_tls_file(
    section: &str,
    what: &str,
    path: &str,
    may_hold_private_key: bool,
) -> Result<Vec<u8>, CryptoError> {
    use maki_format::config::MAX_TLS_FILE_BYTES;
    use std::io::Read;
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // A POSIX ACL that grants write access shows in the group bits,
        // which then hold the ACL mask.
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o002 != 0 {
            return Err(fail(format!(
                "has mode {mode:04o}: it is writable by others, who could replace what this \
                 transport trusts or presents; make it 0644"
            )));
        }
        if mode & 0o020 != 0 {
            tracing::warn!(
                "[crypto.{section}.tls] {what} {path:?} has mode {mode:04o}: it is writable by \
                 its group, whose members could replace what this transport trusts or \
                 presents; make it 0644"
            );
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
    let identity = tls
        .and_then(|tls| tls.identity_pem.as_deref())
        .map(client_identity)
        .transpose()?;
    let mut config = maki_crypto::tls_trust::client_config(roots, identity)
        .map_err(|error| fatal(error.to_string()))?;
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

// ------------------------------------------- specification from configuration

/// One operation's specification from its validated `[crypto.http.<op>]`
/// section: resolved headers (credentials loaded through `keys`), request
/// body and response mappings, method, path and query.
fn op_spec(
    operation: &str,
    op_cfg: &maki_format::config::HttpOpConfig,
    keys: &dyn maki_crypto_local::keysource::KeySource,
) -> Result<OpSpec, CryptoError> {
    // Resolved first and owned by `PendingHeaders`, so a later mapping
    // error erases them.
    let mut headers = resolve_headers(op_cfg, keys)?;
    let body = body_spec(operation, op_cfg)?;
    let response = response_spec(operation, op_cfg)?;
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
}

/// Every configured header of an operation with its value resolved. A
/// value that is not a valid HTTP header value is refused by name only:
/// never echo a value that may be a credential.
fn resolve_headers(
    op_cfg: &maki_format::config::HttpOpConfig,
    keys: &dyn maki_crypto_local::keysource::KeySource,
) -> Result<PendingHeaders, CryptoError> {
    let mut headers = PendingHeaders::default();
    for (name, value) in &op_cfg.headers {
        let mut resolved = resolve_header_value(value, keys)?;
        if !is_valid_http_header_value(&resolved) {
            return Err(fatal(format!(
                "header {name:?} resolves to an invalid HTTP header value \
                 (control character?)"
            )));
        }
        headers
            .0
            .push((name.clone(), std::mem::take(&mut *resolved)));
    }
    Ok(headers)
}

/// A header value: a literal as written, or a credential loaded through
/// `keys`, trimmed and substituted for each `{}` of its `format` template.
fn resolve_header_value(
    value: &maki_format::config::HeaderValue,
    keys: &dyn maki_crypto_local::keysource::KeySource,
) -> Result<Zeroizing<String>, CryptoError> {
    use maki_format::config::HeaderValue;
    let cred = match value {
        HeaderValue::Literal(v) => return Ok(Zeroizing::new(v.clone())),
        HeaderValue::Credential(cred) => cred,
    };
    let secret = keys.load_text(&cred.name)?;
    let text = std::str::from_utf8(secret.expose())
        .map_err(|_| fatal("credential is not valid UTF-8"))?
        .trim();
    let length = match &cred.format {
        Some(template) => {
            let replacements = template.matches("{}").count();
            replacements
                .checked_mul(text.len())
                .and_then(|bytes| bytes.checked_add(template.len() - replacements * 2))
                .ok_or_else(|| fatal("formatted credential is too large"))?
        }
        None => text.len(),
    };
    // Own erasure before copying any credential bytes. Reserve the final
    // size so appending a suffix or another placeholder cannot release an
    // earlier allocation containing the secret.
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
    Ok(resolved)
}

/// The request body of an operation: raw, encoded text, or the JSON
/// mapping, the latter two parsed by the parser validation uses, so
/// sources, encodings and pointers are refused here exactly as there.
fn body_spec(
    operation: &str,
    op_cfg: &maki_format::config::HttpOpConfig,
) -> Result<BodySpec, CryptoError> {
    let body_cfg = match &op_cfg.body {
        Some(body_cfg) if body_cfg.body_type == "text" => {
            let encoding = body_cfg
                .text_encoding(operation)
                .map_err(|e| fatal(e.to_string()))?;
            return Ok(BodySpec::Text(encoding.into()));
        }
        Some(body_cfg) if body_cfg.body_type != "raw" => body_cfg,
        _ => return Ok(BodySpec::Raw),
    };
    let mapping = body_cfg
        .request_mapping(operation)
        .map_err(|e| fatal(e.to_string()))?;
    let convert = |fields: Vec<(String, HttpFieldSource)>| {
        fields
            .into_iter()
            .map(|(pointer, source)| (pointer, FieldSource::from(source)))
            .collect()
    };
    Ok(BodySpec::Json {
        fields: convert(mapping.fields),
        items_path: mapping.items_path,
        item_fields: convert(mapping.item_fields),
    })
}

/// The response mapping of an operation: a raw body, encoded text, or JSON
/// with the configured paths; the payload encoding is base64 by default.
fn response_spec(
    operation: &str,
    op_cfg: &maki_format::config::HttpOpConfig,
) -> Result<RespSpec, CryptoError> {
    Ok(
        match op_cfg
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
            Some(r) if r.response_type == "text" => RespSpec {
                kind: RespKind::Text,
                data_path: None,
                encoding: r
                    .text_encoding(operation)
                    .map_err(|e| fatal(e.to_string()))?
                    .into(),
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
        },
    )
}

/// The TLS material of `[crypto.http.tls]`: every file that cannot be read
/// and every unsupported setting refuses the provider (see `from_config`).
fn tls_spec(
    tls: &maki_format::config::TlsConfig,
    keys: &dyn maki_crypto_local::keysource::KeySource,
) -> Result<TlsSpec, CryptoError> {
    if let Some(name) = &tls.server_name {
        return Err(fatal(format!(
            "[crypto.http.tls] server_name {name:?} is not supported; \
             put the certificate's name in the endpoint url"
        )));
    }
    let ca_pem = match &tls.ca_file {
        Some(path) => Some(read_tls_file("http", "ca_file", path, false)?),
        None => None,
    };
    let identity_pem = match &tls.client_cert_file {
        Some(path) => {
            // Without client_key the file is a combined identity PEM and
            // holds the private key itself.
            let combined = tls.client_key.is_none();
            let mut pem =
                PendingIdentityPem(read_tls_file("http", "client_cert_file", path, combined)?);
            if let Some(key) = &tls.client_key {
                // Private key from its credential source, appended to the
                // certificate PEM for the client identity.
                let secret = keys.load_text(&key.name)?;
                if !pem.0.ends_with(b"\n") {
                    pem.0.push(b'\n');
                }
                pem.0.extend_from_slice(secret.expose());
            }
            Some(pem.take())
        }
        None => {
            if tls.client_key.is_some() {
                return Err(fatal(
                    "[crypto.http.tls] client_key requires client_cert_file",
                ));
            }
            None
        }
    };
    Ok(TlsSpec {
        ca_pem,
        identity_pem,
    })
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
    // request"); what failed is further down the source chain. Walk it for
    // what classification and the message need.
    //
    // The pinned hyper parser preserves typed provenance for definite HTTP
    // head and chunk-framing violations. A decode/body error by itself is not
    // proof: truncated bodies and arbitrary socket I/O remain retryable.
    let mut framing = false;
    // The deepest I/O or hyper error: the operating system's text (a
    // refused connection, a name that does not resolve) or the HTTP
    // library's own (a connection closed before the response). Neither
    // carries the URL, and no other link is shown: an unknown type may.
    let mut detail: Option<&(dyn std::error::Error + 'static)> = None;
    // `causes` looks inside each io::Error, whose source() forwards to its
    // custom owner's source and skips the owner itself, so the body
    // parser's typed error or a rustls error is not lost inside one.
    for cause in maki_crypto::error::causes(&e) {
        if let Some(hyper) = cause.downcast_ref::<hyper::Error>() {
            framing |= hyper.is_parse();
            detail = Some(cause);
        }
        if cause.is::<std::io::Error>() {
            detail = Some(cause);
        }
    }
    // EOF/reset during a handshake is still a transport failure. Only
    // rustls's typed authentication/protocol errors prove the endpoint
    // unusable; the connector's generic "handshake" text does not.
    let tls = maki_crypto::tls_trust::endpoint_tls_error(&e);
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
            if let Some(error) = maki_crypto::remote::refusal_reason(reason.as_bytes()) {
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
            "HTTP {code}: redirect refused (the Location target was not followed)"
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

#[cfg(test)]
thread_local! {
    static TARGET_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The method and URL of an operation's requests: the endpoint URL with the
/// operation's path appended to its path and its query, before the
/// operation's own query pairs, which each request adds.
fn request_target(base_url: &str, op: &OpSpec) -> Result<RequestTarget, CryptoError> {
    #[cfg(test)]
    TARGET_BUILDS.set(TARGET_BUILDS.get() + 1);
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
    // An explicit media type also applies to JSON and text, including
    // vendor types. Appending the default would send two Content-Type
    // fields.
    let default_content_type = match &op.body {
        BodySpec::Raw => None,
        BodySpec::Text(_) => Some("text/plain"),
        BodySpec::Json { .. } => Some("application/json"),
    }
    .filter(|_| {
        !op.headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
    });
    Ok(RequestTarget {
        method,
        url,
        default_content_type,
    })
}

/// A cleartext HTTP endpoint must be loopback.
fn is_loopback_host(host: &str) -> bool {
    maki_format::config::is_loopback_host(maki_crypto::remote::unbracketed_host(host))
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
        let prepare = |op: &OpSpec| {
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
                .find(|(_, value)| !is_valid_http_header_value(value))
            {
                return Err(fatal(format!(
                    "header {name:?} has an invalid HTTP header value (control character?)"
                )));
            }
            // The rule of configuration validation: a path the URL parser
            // would change (a dot segment, a space, a backslash) is refused
            // rather than sent elsewhere. Never quote it.
            maki_format::config::check_http_operation_path(&op.path)
                .map_err(|reason| fatal(format!("HTTP operation path {reason}")))?;
            let target = request_target(&spec.base_url, op)?;
            let url = &target.url;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(fatal("HTTP endpoint URL scheme must be http or https"));
            }
            // Block plaintext never crosses the network in clear, whoever
            // built this provider: configuration validation refuses such an
            // endpoint too, as the gRPC provider does itself.
            let loopback = url.host_str().is_some_and(is_loopback_host);
            if url.scheme() == "http" && !loopback {
                return Err(fatal(
                    "plaintext http:// endpoints are permitted only on loopback",
                ));
            }
            Ok(target)
        };
        let encrypt_target = prepare(&spec.encrypt)?;
        let decrypt_target = prepare(&spec.decrypt)?;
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
        Ok(Self {
            client,
            spec,
            encrypt_target,
            decrypt_target,
        })
    }

    async fn send(
        &self,
        op: &OpSpec,
        target: &RequestTarget,
        body: reqwest::Body,
    ) -> Result<SecretBuffer, CryptoError> {
        let mut request = self
            .client
            .request(target.method.clone(), target.url.clone())
            .query(&op.query);
        for (name, value) in &op.headers {
            request = request.header(name, value);
        }
        if let Some(media_type) = target.default_content_type {
            request = request.header("content-type", media_type);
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
        let declared = match response.content_length() {
            Some(len) => {
                let len = usize::try_from(len)
                    .map_err(|_| CryptoError::Contract("response size overflow".into()))?;
                checked_response_length(0, len, self.spec.max_response_bytes)?;
                Some(len)
            }
            None => None,
        };
        // Stream with a hard cap regardless of the declared length. A
        // declared length sizes the body's storage once: hyper ends a
        // Content-Length body at that length and fails a shorter one, and
        // the length was checked against the limit above, so reserving it
        // before the bytes arrive stays within `max_response_bytes`.
        let mut out = SecretBuffer::zeroed(0);
        let mut response = response;
        while let Some(chunk) = response.chunk().await.map_err(classify_transport)? {
            append_owned_response_chunk(&mut out, chunk, declared, self.spec.max_response_bytes)?;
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
        let result = Self::parse_single(op, response, unit_index)?;
        // The whole raw body becomes the unit's ciphertext, and nothing
        // else in it distinguishes ciphertext from, say, a proxy's error
        // page, so it must be at least as long as its plaintext. A text
        // body has only its alphabet: `busy` is well-formed base64. This
        // belongs to these mappings, not to CheckedProvider: compact
        // provider encodings are valid in general (BUG-049, BUG-053).
        let what = match op.response.kind {
            RespKind::Raw => "raw encrypt response",
            RespKind::Text => "payload of the text encrypt response",
            RespKind::Json => return Ok(result),
        };
        if direction == Direction::Encrypt && result.len() < payload_len {
            return Err(CryptoError::Contract(format!(
                "{what} for unit {unit_index} is {} bytes, shorter than its \
                 {payload_len}-byte plaintext",
                result.len(),
            )));
        }
        Ok(result)
    }

    fn parse_single(
        op: &OpSpec,
        body: SecretBuffer,
        unit_index: u64,
    ) -> Result<SecretBuffer, CryptoError> {
        match op.response.kind {
            RespKind::Raw => Ok(body),
            RespKind::Text => {
                // Say nothing of where the bytes stop being text: a
                // decrypt response is plaintext.
                let text = std::str::from_utf8(body.expose())
                    .map_err(|_| CryptoError::Contract("text response is not UTF-8".into()))?;
                op.response.encoding.decode_secret(text)
            }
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

    /// One request per item.
    async fn run_per_item(
        &self,
        op: &OpSpec,
        target: &RequestTarget,
        direction: Direction,
        context: &CryptoContext,
        items: &[(u64, &[u8])],
    ) -> Result<Vec<SecretBuffer>, CryptoError> {
        let mut out = Vec::with_capacity(items.len());
        for (position, &(unit_index, payload)) in items.iter().enumerate() {
            let payload_len = payload.len();
            let body = match &op.body {
                BodySpec::Raw => body_from(SecretBuffer::from_slice(payload)),
                BodySpec::Text(encoding) => body_from(request::encode_text(*encoding, payload)?),
                BodySpec::Json { fields, .. } => {
                    // `batch_index` is the item's position in its request,
                    // and this request carries this item alone: 0, however
                    // the caller grouped the units of this call.
                    let encoded = request::encode_single(fields, context, unit_index, 0, payload)?;
                    body_from(encoded)
                }
            };
            let response = self.send(op, target, body).await.map_err(|error| {
                // Earlier units of this call were sent: a later unit's
                // unsent request does not make the call unsent.
                if position > 0 {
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
        let (op, target) = match direction {
            Direction::Encrypt => (&self.spec.encrypt, &self.encrypt_target),
            Direction::Decrypt => (&self.spec.decrypt, &self.decrypt_target),
        };
        match &op.body {
            BodySpec::Json {
                fields,
                items_path: Some(items_path),
                item_fields,
            } => {
                let encoded =
                    request::encode_batch(fields, items_path, item_fields, context, items)?;
                let response = self.send(op, target, body_from(encoded)).await?;
                Self::parse_batch(op, response, items)
            }
            _ => {
                self.run_per_item(op, target, direction, context, items)
                    .await
            }
        }
    }

    /// Build from validated configuration (SPEC §19), resolving credentialed
    /// headers via `keys`.
    pub fn from_config(
        config: &maki_format::config::VolumeConfig,
        endpoint_url: &str,
        keys: &dyn maki_crypto_local::keysource::KeySource,
    ) -> Result<Self, CryptoError> {
        config
            .crypto
            .check_provider_policy("remote-http")
            .map_err(|error| fatal(error.to_string()))?;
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

        let encrypt = op_spec("encrypt", encrypt_cfg, keys)?;
        let decrypt = op_spec("decrypt", decrypt_cfg, keys)?;

        let capabilities = capabilities_from_config(config, "remote-http");

        // TLS material is fail-closed (review M-015): an unreadable CA or
        // client certificate refuses attach instead of silently falling
        // back to default trust or no client identity.
        let tls = http
            .tls
            .as_ref()
            .map(|tls| tls_spec(tls, keys))
            .transpose()?;

        Self::new(HttpProviderSpec {
            base_url: endpoint_url.to_string(),
            encrypt,
            decrypt,
            capabilities,
            timeout: http
                .timeout
                .map(|d| d.0)
                .unwrap_or(maki_format::config::DEFAULT_REMOTE_TIMEOUT),
            max_response_bytes: http
                .response_byte_limit()
                .map_err(|e| fatal(e.to_string()))?,
            tls,
        })
    }
}

/// Declared `[crypto.capabilities]` of a remote provider as
/// `CryptoCapabilities`, for every remote transport (HTTP here, WebSocket
/// and gRPC in the daemon). A declaration is a contract, not verification
/// evidence, so `verified` is taken as `Contractual`, never `Verified`
/// (R3-010).
pub fn capabilities_from_config(
    config: &maki_format::config::VolumeConfig,
    provider_id: &str,
) -> CryptoCapabilities {
    let caps_cfg = &config.crypto.capabilities;
    let capability = |s: &str| match s {
        "verified" => Capability::Contractual,
        "contractual" => Capability::Contractual,
        _ => Capability::Absent,
    };
    CryptoCapabilities {
        provider_id: provider_id.to_string(),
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
