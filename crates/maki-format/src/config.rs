//! Volume configuration schema (SPEC §57), TOML-backed, and its validation.
//!
//! - [`parse_config`] reads the typed schema. Unknown fields are rejected
//!   everywhere (typo safety, and the reason an inline `token = "…"` cannot
//!   even parse); sizes ("128MiB"), durations ("150us") and rates ("1/s")
//!   are human-friendly; parse errors never echo the document.
//! - [`VolumeConfig::validate`] checks what the schema cannot: the volume
//!   name and geometry, the backing root and rollback witness, literal
//!   secrets in sensitive headers and metadata (they must be credential
//!   references, SPEC §9), every runtime setting, each provider's required
//!   and forbidden sections with their endpoints, TLS material and wire-size
//!   bounds (`transport_size`), and conflicts between the socket, key,
//!   backing and witness paths. It reads the host (TLS files, symlinks in
//!   path ancestors); [`VolumeConfig::validate_document`] applies the same
//!   rules to the document alone.
//! - [`VolumeConfig::warnings`] reports accepted settings that are likely
//!   mistakes.
//! - The HTTP request mappings (`http_mapping`) and gRPC method paths
//!   (`grpc_method_path`) have modules of their own.

mod grpc_method_path;
mod http_mapping;
mod transport_size;

pub use grpc_method_path::{
    check_grpc_method_path, check_http_operation_path, grpc_request_path,
    MAX_GRPC_METHOD_PATH_BYTES,
};
pub use http_mapping::{
    decode_pointer_token, HttpFieldSource, HttpPayloadEncoding, HttpRequestMapping,
};

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::FormatError;
use crate::geometry::Geometry;

/// Operational volume identifiers fit the default Unix socket paths and
/// leave room for the rest of a bounded control-protocol status response.
pub const MAX_VOLUME_NAME_BYTES: usize = 64;

/// The largest preferred block size nbdkit's `.block_size` callback may
/// report (nbdkit-plugin(3)); nbdkit fails the handshake otherwise.
const NBDKIT_MAX_PREFERRED_IO: u32 = 32 << 20;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Where and what, never the document: see [`parse_config`].
    #[error("config parse error: {0}")]
    Parse(String),
    #[error("config invalid: {0}")]
    Invalid(String),
}

/// The top-level items of [`VolumeConfig`] without a default, and how a
/// parse error names a missing one.
const REQUIRED_TOP_LEVEL: [(&str, &str); 4] = [
    ("config_schema_version", "key config_schema_version"),
    ("volume", "section [volume]"),
    ("crypto", "section [crypto]"),
    ("backing", "section [backing]"),
];

/// The only `config_schema_version` this release reads.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// The largest byte limit `[limits]` accepts: the per-acquisition ceiling
/// of maki-crypto's admission (`maki_crypto::flow::MAX_ADMISSION_BYTES`),
/// repeated here because the crates do not depend on each other;
/// maki-nbdkit's `review_admission_ceiling.rs` checks that the two agree.
pub const MAX_ADMISSION_BYTES: u64 = (u32::MAX >> 1) as u64;

/// Parse a volume configuration.
///
/// An integer `config_schema_version` other than [`CONFIG_SCHEMA_VERSION`]
/// is refused before the typed parse: every section refuses unknown keys, so
/// a configuration written for another schema would otherwise fail at its
/// first new key as a schema error and never name its version.
///
/// TOML and schema failures expose only a fixed classification and location,
/// or the schema name of a missing required top-level section or key.
/// Both values and unknown field names are untrusted input. Neither Display
/// nor Debug retains the TOML error, its free-form message, or source text.
pub fn parse_config(input: &str) -> Result<VolumeConfig, ConfigError> {
    if let Ok(document) = input.parse::<toml::Table>() {
        if let Some(toml::Value::Integer(version)) = document.get("config_schema_version") {
            if *version != i64::from(CONFIG_SCHEMA_VERSION) {
                return Err(unsupported_schema_version(*version));
            }
        }
    }
    toml::from_str(input).map_err(|error| {
        // serde reports a missing field without a location, and the TOML
        // layer then gives the span of the table being read: for the
        // document root that is line 1, column 1, whatever is written there.
        // An error located there names a missing top-level item instead; the
        // names come from the schema, never from the input. An error located
        // elsewhere keeps its location, also when an item is missing too.
        if error.span().is_some_and(|span| span.start == 0) {
            if let Ok(document) = input.parse::<toml::Table>() {
                if let Some(missing) = REQUIRED_TOP_LEVEL
                    .iter()
                    .find(|(name, _)| !document.contains_key(*name))
                {
                    return ConfigError::Parse(format!("missing required {}", missing.1));
                }
            }
        }
        let location = error
            .span()
            .and_then(|span| input.get(..span.start))
            .map(|before| {
                let line = before.matches('\n').count() + 1;
                let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
                format!(" at line {line}, column {column}")
            })
            .unwrap_or_default();
        ConfigError::Parse(format!("invalid TOML or configuration schema{location}"))
    })
}

fn unsupported_schema_version(version: i64) -> ConfigError {
    ConfigError::Invalid(format!("unsupported config_schema_version {version}"))
}

/// `scheme://host[:port]` of an endpoint URL, for messages: userinfo, path
/// and query may carry credentials (BUG-113).
fn redacted_url(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host);
            let scheme: String = scheme
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '+')
                .collect();
            format!("{scheme}://{host}")
        }
        None => "(no scheme)".to_string(),
    }
}

// ---------------------------------------------------------------- ByteSize

/// A byte count, parsed from `"128MiB"`-style strings or plain integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ByteSize(pub u64);

impl FromStr for ByteSize {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (num, suffix) = s.split_at(split);
        if num.is_empty() {
            return Err(format!("byte size {s:?}: missing number"));
        }
        let value: u64 = num.parse().map_err(|e| format!("byte size {s:?}: {e}"))?;
        let mult: u64 = match suffix.trim() {
            "" | "B" => 1,
            "KiB" => 1 << 10,
            "MiB" => 1 << 20,
            "GiB" => 1 << 30,
            "TiB" => 1 << 40,
            other => return Err(format!("byte size {s:?}: unknown unit {other:?}")),
        };
        value
            .checked_mul(mult)
            .map(ByteSize)
            .ok_or_else(|| format!("byte size {s:?}: overflow"))
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = ByteSize;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "a byte size string like \"128MiB\" or an integer")
            }
            fn visit_u64<E: DeError>(self, v: u64) -> Result<ByteSize, E> {
                Ok(ByteSize(v))
            }
            fn visit_i64<E: DeError>(self, v: i64) -> Result<ByteSize, E> {
                u64::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom("negative byte size"))
            }
            fn visit_str<E: DeError>(self, v: &str) -> Result<ByteSize, E> {
                v.parse().map_err(E::custom)
            }
        }
        d.deserialize_any(V)
    }
}

// ---------------------------------------------------------------- Duration

/// A duration parsed from `"150us"`, `"50ms"`, `"5s"`, `"2m"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MakiDuration(pub Duration);

impl FromStr for MakiDuration {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let split = s
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| format!("duration {s:?}: missing unit"))?;
        let (num, suffix) = s.split_at(split);
        if num.is_empty() {
            return Err(format!("duration {s:?}: missing number"));
        }
        let value: u64 = num.parse().map_err(|e| format!("duration {s:?}: {e}"))?;
        let dur = match suffix.trim() {
            "us" => Duration::from_micros(value),
            "ms" => Duration::from_millis(value),
            "s" => Duration::from_secs(value),
            "m" => Duration::from_secs(
                value
                    .checked_mul(60)
                    .ok_or_else(|| format!("duration {s:?}: overflow"))?,
            ),
            other => return Err(format!("duration {s:?}: unknown unit {other:?}")),
        };
        Ok(MakiDuration(dur))
    }
}

impl<'de> Deserialize<'de> for MakiDuration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(D::Error::custom)
    }
}

// ---------------------------------------------------------------- Rate

/// Events per second, parsed from `"1/s"` or a number.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rate(pub f64);

impl<'de> Deserialize<'de> for Rate {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = Rate;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "a rate like \"1/s\" or a number")
            }
            fn visit_f64<E: DeError>(self, v: f64) -> Result<Rate, E> {
                Ok(Rate(v))
            }
            fn visit_i64<E: DeError>(self, v: i64) -> Result<Rate, E> {
                Ok(Rate(v as f64))
            }
            fn visit_str<E: DeError>(self, v: &str) -> Result<Rate, E> {
                let body = v
                    .strip_suffix("/s")
                    .ok_or_else(|| E::custom(format!("rate {v:?}: expected \"N/s\"")))?;
                body.trim()
                    .parse::<f64>()
                    .map(Rate)
                    .map_err(|e| E::custom(format!("rate {v:?}: {e}")))
            }
        }
        d.deserialize_any(V)
    }
}

// ---------------------------------------------------------------- sections

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeConfig {
    pub config_schema_version: u32,
    pub volume: VolumeSection,
    pub crypto: CryptoSection,
    #[serde(default)]
    pub limits: LimitsSection,
    pub backing: BackingSection,
    #[serde(default)]
    pub cache: CacheSection,
    #[serde(default)]
    pub nbd: NbdSection,
    #[serde(default)]
    pub control: ControlSection,
    #[serde(default)]
    pub security: SecuritySection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeSection {
    pub name: String,
    pub max_virtual_size: ByteSize,
    #[serde(default = "d_4096")]
    pub device_block_size: u32,
    #[serde(default = "d_4096")]
    pub crypto_unit_size: u32,
    #[serde(default = "d_shard_logical")]
    pub shard_logical_size: ByteSize,
}

fn d_4096() -> u32 {
    4096
}
fn d_shard_logical() -> ByteSize {
    ByteSize(64 << 30)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AvailabilityPolicy {
    #[default]
    Stall,
    BoundedError,
}

impl AvailabilityPolicy {
    /// The policy as `availability_policy` spells it in the configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            AvailabilityPolicy::Stall => "stall",
            AvailabilityPolicy::BoundedError => "bounded-error",
        }
    }
}

/// Provider trust boundary selected by the volume's trusted configuration.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderPolicy {
    #[default]
    Unrestricted,
    LocalAead,
    LocalAeadOrRemoteContract,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoSection {
    pub provider: String,
    #[serde(default)]
    pub provider_policy: ProviderPolicy,
    pub crypto_compatibility_id: String,
    /// Random bytes prepended to each logical crypto unit before encryption.
    /// Zero preserves the original provider contract and compatibility id.
    #[serde(default)]
    pub random_prefix_bytes: u32,
    #[serde(default)]
    pub availability_policy: AvailabilityPolicy,
    /// Maximum operation time for `bounded-error` (SPEC §35).
    #[serde(default)]
    pub max_operation_time: Option<MakiDuration>,
    pub capabilities: CapabilitiesSection,
    #[serde(default)]
    pub http: Option<HttpSection>,
    #[serde(default)]
    pub websocket: Option<TransportSection>,
    #[serde(default)]
    pub grpc: Option<GrpcSection>,
    #[serde(default)]
    pub batch: BatchSection,
    #[serde(default)]
    pub retry: RetrySection,
    #[serde(default)]
    pub retry_budget: RetryBudgetSection,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerSection,
    /// Local-provider key source (e.g. `{ source = "credential", name = "vol-key" }`).
    #[serde(default)]
    pub key: Option<CredentialRef>,
}

impl CryptoSection {
    /// Enforce admission against the provider being constructed. Local
    /// guarantees come from the algorithm. Remote declarations are contracts,
    /// including their legacy `verified` spelling, and require endpoint probes.
    pub fn check_provider_policy(&self, provider: &str) -> Result<(), ConfigError> {
        match self.provider_policy {
            ProviderPolicy::Unrestricted => Ok(()),
            _ if provider == "local-aes-gcm-siv" => Ok(()),
            ProviderPolicy::LocalAead => Err(invalid(
                "crypto.provider_policy = \"local-aead\" requires local-aes-gcm-siv",
            )),
            ProviderPolicy::LocalAeadOrRemoteContract => {
                let declared = |level: &str| matches!(level, "contractual" | "verified");
                if matches!(provider, "remote-http" | "remote-websocket" | "remote-grpc")
                    && declared(&self.capabilities.integrity)
                    && declared(&self.capabilities.context_binding)
                {
                    Ok(())
                } else {
                    Err(invalid(
                        "crypto.provider_policy = \"local-aead-or-remote-contract\" requires \
                         local-aes-gcm-siv or a remote provider declaring both integrity and context_binding",
                    ))
                }
            }
        }
    }

    /// The deadline a provider call is given: none under `stall`,
    /// `max_operation_time` under `bounded-error`, which requires it. A
    /// configuration that was never validated is refused here as validation
    /// refuses it, never given a deadline nobody configured.
    pub fn effective_max_operation_time(&self) -> Result<Option<Duration>, ConfigError> {
        match self.availability_policy {
            AvailabilityPolicy::Stall => Ok(None),
            AvailabilityPolicy::BoundedError => match self.max_operation_time {
                Some(time) => Ok(Some(time.0)),
                None => Err(invalid(
                    "availability_policy = \"bounded-error\" requires max_operation_time",
                )),
            },
        }
    }

    pub fn effective_compatibility_id(&self) -> String {
        if self.random_prefix_bytes == 0 {
            self.crypto_compatibility_id.clone()
        } else {
            format!(
                "maki-random-prefix-v1:{}:{}",
                self.random_prefix_bytes, self.crypto_compatibility_id
            )
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesSection {
    /// Only "declared" is implemented; mandatory conformance probes still run.
    #[serde(default = "d_mode")]
    pub mode: String,
    pub supported_plaintext_sizes: Vec<u32>,
    pub max_ciphertext_size: u32,
    #[serde(default = "d_true")]
    pub stateless: bool,
    /// Undeclared means not retry-safe: each request is sent at most once
    /// (SPEC §18), like the security capabilities, which default to `none`.
    #[serde(default)]
    pub retry_safe: bool,
    #[serde(default = "d_none")]
    pub integrity: String,
    #[serde(default = "d_none")]
    pub context_binding: String,
    #[serde(default = "d_none")]
    pub replay_protection: String,
}

fn d_mode() -> String {
    "declared".to_string()
}
fn d_true() -> bool {
    true
}
fn d_none() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSection {
    #[serde(default)]
    pub endpoint: Vec<EndpointConfig>,
    #[serde(default)]
    pub encrypt: Option<HttpOpConfig>,
    #[serde(default)]
    pub decrypt: Option<HttpOpConfig>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub timeout: Option<MakiDuration>,
    /// Response size cap.
    #[serde(default)]
    pub max_response_bytes: Option<ByteSize>,
}

/// Default HTTP response-body cap when `[crypto.http].max_response_bytes`
/// is unset. Validation and the HTTP provider use the same value.
pub const DEFAULT_HTTP_MAX_RESPONSE_BYTES: u64 = 8 << 20;

/// Default WebSocket frame-size cap when `[crypto.websocket].max_frame_bytes`
/// is unset. Must match the daemon's transport wiring; validation and the
/// runtime use the same value so a config that validates also runs.
pub const DEFAULT_WS_MAX_FRAME_BYTES: u64 = 8 << 20;

/// Default gRPC message-size cap when `[crypto.grpc].max_message_bytes` is
/// unset. Must match the daemon's transport wiring.
pub const DEFAULT_GRPC_MAX_MESSAGE_BYTES: u64 = 4 << 20;

/// WebSocket transport (SPEC §18).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportSection {
    #[serde(default)]
    pub endpoint: Vec<EndpointConfig>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub timeout: Option<MakiDuration>,
    #[serde(default)]
    pub max_frame_bytes: Option<ByteSize>,
}

/// gRPC transport (SPEC §18). Method paths default to the reference contract
/// (`packaging/examples/maki-crypto.proto`) and are checked with
/// [`check_grpc_method_path`]; metadata values follow the same SPEC §9 rules
/// as HTTP headers (sensitive keys must be credential refs).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcSection {
    #[serde(default)]
    pub endpoint: Vec<EndpointConfig>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub timeout: Option<MakiDuration>,
    #[serde(default)]
    pub max_message_bytes: Option<ByteSize>,
    /// e.g. `/maki.CryptoService/EncryptBatch`.
    #[serde(default)]
    pub encrypt_path: Option<String>,
    #[serde(default)]
    pub decrypt_path: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, HeaderValue>,
}

fn checked_wire_limit(
    value: Option<ByteSize>,
    default: u64,
    field: &str,
) -> Result<usize, ConfigError> {
    let bytes = value.map_or(default, |size| size.0);
    if bytes == 0 {
        return Err(invalid(format!("{field} must be positive")));
    }
    usize::try_from(bytes).map_err(|_| invalid(format!("{field} exceeds the platform byte limit")))
}

impl HttpSection {
    pub fn response_byte_limit(&self) -> Result<usize, ConfigError> {
        checked_wire_limit(
            self.max_response_bytes,
            DEFAULT_HTTP_MAX_RESPONSE_BYTES,
            "[crypto.http] max_response_bytes",
        )
    }
}

impl TransportSection {
    pub fn frame_byte_limit(&self) -> Result<usize, ConfigError> {
        checked_wire_limit(
            self.max_frame_bytes,
            DEFAULT_WS_MAX_FRAME_BYTES,
            "[crypto.websocket] max_frame_bytes",
        )
    }
}

impl GrpcSection {
    pub fn message_byte_limit(&self) -> Result<usize, ConfigError> {
        checked_wire_limit(
            self.max_message_bytes,
            DEFAULT_GRPC_MAX_MESSAGE_BYTES,
            "[crypto.grpc] max_message_bytes",
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointConfig {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default)]
    pub client_cert_file: Option<String>,
    #[serde(default)]
    pub client_key: Option<CredentialRef>,
    /// Always refused by validation, which names the endpoint url as the
    /// place for the certificate's name: the key stays in the schema so that
    /// a configuration setting it gets that message instead of an unknown-key
    /// parse error (review M-015).
    #[serde(default)]
    pub server_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpOpConfig {
    #[serde(default = "d_post")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, HeaderValue>,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<BodyConfig>,
    #[serde(default)]
    pub response: Option<ResponseConfig>,
}

fn d_post() -> String {
    "POST".to_string()
}

/// A header value: literal string or credential reference.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum HeaderValue {
    Credential(CredentialRef),
    Literal(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRef {
    /// "credential" (systemd), "file", "keyring", "env" (dev only).
    pub source: String,
    pub name: String,
    /// Optional template for header and metadata values, e.g.
    /// `"Bearer {}"`: exactly one `{}`, replaced by the credential, and
    /// otherwise a valid header value.
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyConfig {
    /// "json", "raw" (the payload's own bytes) or "text" (the payload in
    /// `encoding` and nothing else).
    #[serde(rename = "type", default = "d_json")]
    pub body_type: String,
    /// Payload encoding of a text body (see [`HttpPayloadEncoding`]); a
    /// JSON body sets it in its payload field.
    #[serde(default)]
    pub encoding: Option<String>,
    /// Top-level fields (JSON pointers → sources).
    #[serde(default)]
    pub fields: BTreeMap<String, FieldMapping>,
    /// Batch layout: pointer to a JSON array receiving one object per item.
    /// Absent = one HTTP request per item.
    #[serde(default)]
    pub items_path: Option<String>,
    /// Per-item fields within `items_path` elements.
    #[serde(default)]
    pub item_fields: BTreeMap<String, FieldMapping>,
}

impl BodyConfig {
    /// One request carries several items: a JSON body with `items_path`.
    /// A raw or text body, or a JSON body without `items_path`, sends one
    /// request per item (and never sends `item_fields`).
    pub fn is_batch(&self) -> bool {
        self.body_type == "json" && self.items_path.is_some()
    }
}

fn d_json() -> String {
    "json".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldMapping {
    /// "payload", "unit_index", "volume_id", "compatibility_id",
    /// "format_version", "batch_index", "constant" (see
    /// [`HttpFieldSource`]).
    pub source: String,
    /// Payload encoding (see [`HttpPayloadEncoding`]); only
    /// `source = "payload"` takes one.
    #[serde(default)]
    pub encoding: Option<String>,
    /// What `source = "constant"` sends, and no other source takes.
    #[serde(default)]
    pub value: Option<ConstantValue>,
}

/// A JSON scalar written in the configuration. A TOML float or date has no
/// single JSON spelling and is refused.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum ConstantValue {
    Boolean(bool),
    Integer(i64),
    Text(String),
}

/// Names the type alone: the value may be a secret that belongs elsewhere.
impl std::fmt::Debug for ConstantValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Boolean(_) => "Boolean(<redacted>)",
            Self::Integer(_) => "Integer(<redacted>)",
            Self::Text(_) => "Text(<redacted>)",
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseConfig {
    /// "json", "raw" or "text", as for [`BodyConfig`].
    #[serde(rename = "type", default = "d_json")]
    pub response_type: String,
    /// Pointer to the payload (single-item), or within each batch element.
    #[serde(default)]
    pub data_path: Option<String>,
    #[serde(default)]
    pub encoding: Option<String>,
    /// Batch: pointer to the response array.
    #[serde(default)]
    pub items_path: Option<String>,
    /// JSON pointer to the unit-index echo in the whole response or each batch
    /// element. When configured, the echo is required and must match the request.
    #[serde(default)]
    pub item_index_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsSection {
    pub max_active_callbacks: u32,
    pub max_plaintext_bytes: ByteSize,
    pub max_ciphertext_bytes: ByteSize,
    pub max_pending_crypto_items: u32,
    pub max_pending_crypto_bytes: ByteSize,
    pub max_crypto_inflight_batches: u32,
    pub max_crypto_inflight_bytes: ByteSize,
    pub max_inflight_per_endpoint: u32,
    pub max_inflight_bytes_per_endpoint: ByteSize,
    pub max_journal_pending_bytes: ByteSize,
    /// Ciphertext bytes the in-memory overlay (journaled, not yet
    /// checkpointed records) may hold, counting a unit's latest and durable
    /// copies. A write that would exceed it checkpoints inline first and
    /// fails with ENOSPC if that cannot make room; the worker checkpoints at
    /// half of it. `0` disables the bound (R4-005).
    pub max_overlay_bytes: ByteSize,
    /// Units the overlay may hold at once, independent of payload size
    /// (v3 discard tombstones carry no payload but still cost an entry).
    /// `0` disables the bound.
    pub max_overlay_entries: u64,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            max_active_callbacks: 64,
            max_plaintext_bytes: ByteSize(128 << 20),
            max_ciphertext_bytes: ByteSize(160 << 20),
            max_pending_crypto_items: 4096,
            max_pending_crypto_bytes: ByteSize(128 << 20),
            max_crypto_inflight_batches: 32,
            max_crypto_inflight_bytes: ByteSize(32 << 20),
            max_inflight_per_endpoint: 8,
            max_inflight_bytes_per_endpoint: ByteSize(8 << 20),
            max_journal_pending_bytes: ByteSize(64 << 20),
            max_overlay_bytes: ByteSize(256 << 20),
            max_overlay_entries: 262_144,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BatchSection {
    pub target_items: u32,
    pub target_bytes: ByteSize,
    pub max_items: u32,
    pub max_bytes: ByteSize,
    pub max_wait: MakiDuration,
}

impl Default for BatchSection {
    fn default() -> Self {
        Self {
            target_items: 64,
            target_bytes: ByteSize(256 << 10),
            max_items: 128,
            max_bytes: ByteSize(1 << 20),
            max_wait: MakiDuration(Duration::from_micros(150)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RetrySection {
    pub strategy: String,
    pub initial_delay: MakiDuration,
    pub max_delay: MakiDuration,
}

impl Default for RetrySection {
    fn default() -> Self {
        Self {
            strategy: "exponential-full-jitter".to_string(),
            initial_delay: MakiDuration(Duration::from_millis(50)),
            max_delay: MakiDuration(Duration::from_secs(5)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RetryBudgetSection {
    pub retry_ratio: f64,
    pub burst: u32,
    pub minimum_probe_rate: Rate,
}

impl Default for RetryBudgetSection {
    fn default() -> Self {
        Self {
            retry_ratio: 0.20,
            burst: 16,
            minimum_probe_rate: Rate(1.0),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CircuitBreakerSection {
    pub failure_threshold: u32,
    pub open_initial: MakiDuration,
    pub open_max: MakiDuration,
    pub half_open_max_requests: u32,
    pub success_threshold: u32,
}

impl Default for CircuitBreakerSection {
    fn default() -> Self {
        Self {
            failure_threshold: 8,
            open_initial: MakiDuration(Duration::from_secs(1)),
            open_max: MakiDuration(Duration::from_secs(30)),
            half_open_max_requests: 2,
            success_threshold: 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackingSection {
    pub root: String,
    /// Supplying this reference selects the sealed outer metadata format,
    /// or with `container` protects the container.
    #[serde(default)]
    pub metadata_key: Option<CredentialRef>,
    /// Explicit source of the same secret for offline creation and checks,
    /// where the service's systemd credential is unavailable.
    #[serde(default)]
    pub offline_metadata_key: Option<CredentialRef>,
    /// Optional independent witness store used to detect rollback of the
    /// primary backing tree. Existing plain volumes are never enrolled by
    /// opening them with this section present.
    #[serde(default)]
    pub rollback_protection: Option<RollbackProtectionSection>,
    /// Keep the whole volume in one fixed-size encrypted file. Chosen at
    /// creation; an existing volume is never converted.
    #[serde(default)]
    pub container: Option<ContainerSection>,
    #[serde(default = "d_512")]
    pub slot_alignment: u32,
    #[serde(default = "d_seg")]
    pub journal_segment_size: ByteSize,
    #[serde(default = "d_jmax")]
    pub journal_max_bytes: ByteSize,
    #[serde(default = "d_ckres")]
    pub checkpoint_reserve_bytes: ByteSize,
    #[serde(default = "d_jres")]
    pub journal_emergency_reserve_bytes: ByteSize,
}

impl BackingSection {
    /// Whether the volume's files hold sealed metadata frames. In a
    /// container the same key seals the container's pages instead.
    pub fn sealed_metadata(&self) -> bool {
        self.metadata_key.is_some() && self.container.is_none()
    }
}

/// The physical layout of a container: what an observer of the disk learns
/// from it, and what it costs (`docs/access-pattern-protection.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerLayout {
    Fixed,
    WriteOblivious,
    Oblivious,
}

impl ContainerLayout {
    pub const ALL: [Self; 3] = [Self::Fixed, Self::WriteOblivious, Self::Oblivious];

    /// The layout as `layout` spells it in the configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixed",
            Self::WriteOblivious => "write-oblivious",
            Self::Oblivious => "oblivious",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerSection {
    pub layout: ContainerLayout,
    /// Size of the container file, a size class. Unset = the smallest class
    /// that holds the volume and its journal at their largest.
    #[serde(default)]
    pub size: Option<ByteSize>,
    /// Memory for written data that no commit has taken yet; part of the
    /// container's layout and fixed at creation.
    #[serde(default = "d_container_buffer")]
    pub write_buffer_bytes: ByteSize,
    /// Pages with new content in each batch of the write-oblivious layout, or
    /// in each step of the oblivious one: one of [`CONTAINER_BATCH_PAGES`];
    /// fixed at creation.
    #[serde(default)]
    pub batch_pages: Option<u32>,
    /// Write as much every so many milliseconds, used or not, and nothing
    /// in between ([`CONTAINER_WRITE_INTERVAL_MS`]). Unset = write when there
    /// is something to write. May change between attaches.
    #[serde(default)]
    pub write_interval_ms: Option<u64>,
    /// How many batches or steps that is, one of
    /// [`CONTAINER_INTERVAL_BATCHES`].
    #[serde(default)]
    pub batches_per_interval: Option<u32>,
    #[serde(default)]
    pub reads: ContainerReads,
}

/// Where the reads of an attached container go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerReads {
    /// To the disk: at the places of what is read, or, in the oblivious
    /// layout, at places that say nothing about it.
    #[default]
    Direct,
    /// To memory, which holds all of the container from the attach on.
    Resident,
}

impl ContainerSection {
    /// `batch_pages` or its default.
    pub fn batch_pages(&self) -> u32 {
        self.batch_pages.unwrap_or(16)
    }

    /// `batches_per_interval` or its default.
    pub fn batches_per_interval(&self) -> u32 {
        self.batches_per_interval.unwrap_or(1)
    }
}

fn d_container_buffer() -> ByteSize {
    ByteSize(8 << 20)
}

/// Bounds of `backing.container.write_buffer_bytes`.
pub const CONTAINER_BUFFER_BYTES: std::ops::RangeInclusive<u64> = 1 << 20..=1 << 30;
/// Values of `backing.container.batch_pages`.
pub const CONTAINER_BATCH_PAGES: [u32; 4] = [8, 16, 32, 64];
/// Bounds of `backing.container.write_interval_ms`. A FLUSH waits for a few
/// intervals.
pub const CONTAINER_WRITE_INTERVAL_MS: std::ops::RangeInclusive<u64> = 10..=1000;
/// Bounds of `backing.container.batches_per_interval`.
pub const CONTAINER_INTERVAL_BATCHES: std::ops::RangeInclusive<u32> = 1..=8;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackProtectionSection {
    #[serde(default)]
    pub witness_root: String,
    #[serde(default)]
    pub remote: Option<RemoteWitnessSection>,
    /// Space reserved for the protected outer backing format at creation.
    pub capacity: ByteSize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteWitnessSection {
    /// Numeric socket address; TLS authenticates server_name independently.
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Mandatory for endpoint failover; every response must match this identity.
    #[serde(default)]
    pub storage_identity: Option<uuid::Uuid>,
    pub server_name: String,
    pub timeout_ms: u64,
    pub ca_file: String,
    pub client_cert_file: String,
    pub client_key_file: String,
}

fn d_512() -> u32 {
    512
}
fn d_seg() -> ByteSize {
    ByteSize(256 << 20)
}
fn d_jmax() -> ByteSize {
    ByteSize(4 << 30)
}
fn d_ckres() -> ByteSize {
    ByteSize(4 << 30)
}
fn d_jres() -> ByteSize {
    ByteSize(1 << 30)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CacheMode {
    Off,
    Read,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CacheSection {
    pub mode: CacheMode,
    pub max_bytes: ByteSize,
    pub ttl: MakiDuration,
    pub lock_memory: bool,
    pub zeroize_on_evict: bool,
    /// Re-read and CRC-check the ciphertext payload on every cache hit
    /// (skipping only the provider call), so payload damage is EIO even for
    /// a cached unit. Off by default: a hit reads only the slot header.
    pub verify_on_hit: bool,
}

impl Default for CacheSection {
    fn default() -> Self {
        Self {
            mode: CacheMode::Off,
            max_bytes: ByteSize(256 << 20),
            ttl: MakiDuration(Duration::from_secs(30)),
            lock_memory: true,
            zeroize_on_evict: true,
            verify_on_hit: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NbdSection {
    pub socket: Option<String>,
    /// Block size the NBD export advertises. Unset = the volume's
    /// `device_block_size`; when set it must equal it.
    pub device_block_size: Option<u32>,
    pub minimum_io: u32,
    /// Preferred I/O size advertised to NBD. Unset = the crypto unit size
    /// (SPEC §13), raised to `minimum_io` when the unit is smaller; see
    /// [`VolumeConfig::nbd_preferred_io`].
    pub preferred_io: Option<u32>,
    pub maximum_io: ByteSize,
    /// Tokio runtime worker threads (1..=256), separate from nbdkit's
    /// native callback threads and the engine's request admission limit.
    pub threads: u32,
    pub connections: u32,
}

impl Default for NbdSection {
    fn default() -> Self {
        Self {
            socket: None,
            device_block_size: None,
            minimum_io: 4096,
            preferred_io: None,
            maximum_io: ByteSize(1 << 20),
            threads: 64,
            connections: 1,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ControlSection {
    pub socket: Option<String>,
    pub group: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SecuritySection {
    pub memory_lock_mode: String,
    pub disable_core_dump: bool,
    pub madv_dontdump: bool,
    pub require_secure_swap_policy: bool,
    pub memory_budget: Option<MemoryBudgetSection>,
}

/// `security.memory_lock_mode` as the closed set the daemon acts on (SPEC 36).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryLockMode {
    /// Every `SecretBuffer` is `mlock`ed for its lifetime.
    SecureBuffers,
    /// The whole process is locked (`mlockall`).
    All,
    /// Nothing is locked.
    Off,
}

impl MemoryLockMode {
    /// The configuration spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            MemoryLockMode::SecureBuffers => "secure-buffers",
            MemoryLockMode::All => "all",
            MemoryLockMode::Off => "off",
        }
    }
}

impl SecuritySection {
    /// The memory lock mode, or the validation error for a value outside
    /// the closed set. Every reader goes through this, so a caller that
    /// skipped [`VolumeConfig::validate`] is refused here instead of
    /// falling through to "no page locking".
    pub fn lock_mode(&self) -> Result<MemoryLockMode, ConfigError> {
        match self.memory_lock_mode.as_str() {
            "secure-buffers" => Ok(MemoryLockMode::SecureBuffers),
            "all" => Ok(MemoryLockMode::All),
            "off" => Ok(MemoryLockMode::Off),
            lock => Err(invalid(format!(
                "security.memory_lock_mode {lock:?} must be secure-buffers|all|off (SPEC 36)"
            ))),
        }
    }
}

/// Explicit measured deployment limits; omitted by default, with no guessed ceiling.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryBudgetSection {
    pub max_bytes: ByteSize,
    pub startup_headroom_bytes: ByteSize,
    pub required_memlock_bytes: ByteSize,
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            memory_lock_mode: "secure-buffers".to_string(),
            disable_core_dump: true,
            madv_dontdump: true,
            require_secure_swap_policy: false,
            memory_budget: None,
        }
    }
}

// ---------------------------------------------------------------- validation

const KNOWN_PROVIDERS: &[&str] = &[
    "local-aes-gcm-siv",
    "local-aes-xts",
    "remote-http",
    "remote-websocket",
    "remote-grpc",
    "fake",
];

/// Header names whose value must never be a literal.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "token",
    "cookie",
    "x-secret",
    "secret",
    "key",
];

/// Name fragments that mark a vendor credential header (`X-Vault-Token`,
/// `X-Goog-Api-Key`, `Ocp-Apim-Subscription-Key`, `X-Amz-Security-Token`,
/// ...), with [`KEY_FRAGMENTS`]. An exact list missed most of them (R5-007);
/// a false positive only asks for a credential reference, which always works.
const SENSITIVE_HEADER_FRAGMENTS: &[&str] = &[
    "auth",
    "token",
    "secret",
    "passw",
    "cookie",
    "session",
    "signature",
    "credential",
    "jwt",
    "bearer",
    "passcode",
];

/// The fragments that name a key.
const KEY_FRAGMENTS: &[&str] = &["apikey", "api_key", "-key", "_key"];

/// Words that mark a credential header only as a whole `-` or `_`
/// separated part of its name: `X-Otp`, not `X-Footprint`.
const SENSITIVE_HEADER_WORDS: &[&str] = &["otp"];

/// Whether a header or gRPC metadata value must come from a credential
/// reference rather than a literal (SPEC §9). A name ending in `key`
/// counts too (`X-AccessKey`, `X-SubscriptionKey`).
pub fn is_sensitive_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&name.as_str())
        || name.ends_with("key")
        || KEY_FRAGMENTS.iter().any(|fragment| name.contains(fragment))
        || names_non_key_credential(&name)
}

/// Whether a lowercase name marks a credential other than a key.
fn names_non_key_credential(name: &str) -> bool {
    SENSITIVE_HEADER_FRAGMENTS
        .iter()
        .any(|fragment| name.contains(fragment))
        || name
            .split(['-', '_'])
            .any(|word| SENSITIVE_HEADER_WORDS.contains(&word))
}

/// Endings of a field name whose value describes a credential and is none:
/// `auth_tag_length`, `key_algorithm`.
const DESCRIPTIVE_ENDINGS: &[&str] = &[
    "algorithm",
    "alg",
    "bits",
    "encoding",
    "format",
    "length",
    "len",
    "mode",
    "size",
    "spec",
    "type",
    "usage",
    "version",
];

/// Endings of a field name whose value tells one key from another:
/// `kms_key_id`. Only of a key: a `secret_id` or a `session_id` may be all
/// it takes to be let in.
const KEY_IDENTIFIER_ENDINGS: &[&str] = &["id", "name", "alias"];

/// Whether a JSON request field at the object members `keys` is named like
/// a credential, so that a constant in it would be a literal secret (SPEC
/// §9). The rule is a header's for every member, but a field has no
/// credential reference to fall back on, so a name that only describes a
/// credential or identifies a key is let through.
fn is_sensitive_field(keys: &[String]) -> bool {
    let keys: Vec<String> = keys.iter().map(|key| key.to_ascii_lowercase()).collect();
    let ends = |endings: &[&str]| {
        keys.last()
            .is_some_and(|key| endings.iter().any(|ending| key.ends_with(ending)))
    };
    if !keys.iter().any(|key| is_sensitive_header(key)) || ends(DESCRIPTIVE_ENDINGS) {
        return false;
    }
    let only_of_a_key = !keys.iter().any(|key| names_non_key_credential(key));
    !(only_of_a_key && ends(KEY_IDENTIFIER_ENDINGS))
}

/// HTTP authorization schemes whose literal value is a credential whatever
/// header carries it (`X-Upstream = "Bearer eyJ..."`).
const CREDENTIAL_VALUE_SCHEMES: &[&str] = &["bearer", "basic", "token"];

/// Whether a literal header or metadata value starts with an authorization
/// scheme followed by whitespace, and so carries a credential.
fn is_credential_value(value: &str) -> bool {
    let value = value.trim_start();
    CREDENTIAL_VALUE_SCHEMES.iter().any(|scheme| {
        value
            .get(..scheme.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
            && value[scheme.len()..].starts_with(|c: char| c.is_ascii_whitespace())
    })
}

/// A remote transport's `timeout` when its section does not set one (HTTP,
/// WebSocket and gRPC alike).
pub const DEFAULT_REMOTE_TIMEOUT: Duration = Duration::from_secs(10);

/// An HTTP provider `timeout` under this is accepted with a warning
/// ([`VolumeConfig::warnings`]).
pub const HTTP_SHORT_TIMEOUT: Duration = Duration::from_millis(600);

/// The kernel page size of most Linux hosts (x86-64 always), which bounds
/// the block size maki-attach gives the kernel NBD device: a
/// `volume.device_block_size` above it is accepted with a warning
/// ([`VolumeConfig::warnings`]).
const COMMON_PAGE_SIZE: u32 = 4096;

/// A remote transport `timeout` above this is accepted with a warning
/// ([`VolumeConfig::warnings`]); the remote witness's `timeout_ms` is
/// refused above the same bound.
pub const LONG_TRANSPORT_TIMEOUT: Duration = Duration::from_secs(60);

/// A `crypto.batch.max_wait` above this is accepted with a warning
/// ([`VolumeConfig::warnings`]).
pub const LONG_BATCH_WAIT: Duration = Duration::from_secs(1);

impl VolumeConfig {
    /// Settings that are valid but serve badly or do nothing, one sentence
    /// each, which `maki volume create`, `maki check` and attach report as
    /// warnings. None of them refuses the configuration: each attached
    /// before its warning existed.
    ///
    /// `crypto.max_operation_time` under `availability_policy = "stall"`:
    /// only `bounded-error` applies it.
    ///
    /// A `bounded-error` `max_operation_time` not longer than the active
    /// transport's `timeout` (twice it for a retry-safe WebSocket provider)
    /// with two or more endpoints: a call to an endpoint that never answers
    /// may still be in flight at the deadline. That call records no failure
    /// and has no time left for failover.
    ///
    /// A remote transport `timeout` above [`LONG_TRANSPORT_TIMEOUT`], or a
    /// remote provider's `crypto.batch.max_wait` above [`LONG_BATCH_WAIT`]:
    /// durations are not bounded above, and such a value is more likely a
    /// slipped unit (`m` for `ms`) than a choice. An unanswered call holds
    /// its in-flight slot for the whole `timeout`, and every batch that
    /// reaches neither target waits out `max_wait`.
    ///
    /// An HTTP `timeout` under [`HTTP_SHORT_TIMEOUT`]: the HTTP transport
    /// starts the other address family of an endpoint's host 300 ms after the
    /// first, or at once when the first family has failed (hyper-util's
    /// delay, which reqwest does not let the provider change). So while the
    /// first family does not answer, the other gets less than half of the
    /// `timeout`, and none of one of 300 ms or less. The WebSocket and gRPC
    /// transports start it halfway through a short timeout instead.
    ///
    /// `crypto.capabilities.stateless = false`: nothing reads the
    /// declaration, so a provider declared stateful is retried, failed over
    /// and decrypted after a restart like a stateless one.
    ///
    /// A `volume.device_block_size` above 4096 bytes: maki-attach refuses a
    /// kernel device block size above the host's page size, so such a volume
    /// can be served through the kernel device only on a host with larger
    /// pages.
    ///
    /// Two endpoints of the active transport whose URLs name the same server
    /// (scheme, host, effective port, path and query): they are one server
    /// listed twice, not a failover set. A URL listed twice on purpose (a
    /// load balancer's) stays valid, and aliases are not seen.
    ///
    /// HTTP mapping keys that an operation's body or response `type`, or its
    /// per-item layout, never reads: they validated before these warnings
    /// existed and are reported rather than refused.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.crypto.availability_policy == AvailabilityPolicy::Stall
            && self.crypto.max_operation_time.is_some()
        {
            warnings.push(
                "[crypto] max_operation_time has no effect under availability_policy = \"stall\", \
                 the default: provider calls are retried without a deadline; set \
                 availability_policy = \"bounded-error\" to apply it"
                    .to_string(),
            );
        }
        if let Some(warning) = self.unfailed_deadline_warning() {
            warnings.push(warning);
        }
        let (section, timeout) = match &self.crypto.provider[..] {
            "remote-http" => ("http", self.crypto.http.as_ref().and_then(|t| t.timeout)),
            "remote-websocket" => (
                "websocket",
                self.crypto.websocket.as_ref().and_then(|t| t.timeout),
            ),
            "remote-grpc" => ("grpc", self.crypto.grpc.as_ref().and_then(|t| t.timeout)),
            _ => ("", None),
        };
        if let Some(MakiDuration(timeout)) = timeout {
            if timeout > LONG_TRANSPORT_TIMEOUT {
                warnings.push(format!(
                    "[crypto.{section}] timeout is {timeout:?}: above 60 s, a provider call that \
                     is never answered holds its in-flight slot that long before it fails or \
                     fails over"
                ));
            }
        }
        let max_wait = self.crypto.batch.max_wait.0;
        if self.crypto.provider.starts_with("remote-") && max_wait > LONG_BATCH_WAIT {
            warnings.push(format!(
                "[crypto.batch] max_wait is {max_wait:?}: above 1 s, every batch that reaches \
                 neither target_items nor target_bytes waits that long before it is sent"
            ));
        }
        let http_timeout = match (&self.crypto.provider[..], &self.crypto.http) {
            ("remote-http", Some(http)) => http.timeout,
            _ => None,
        };
        if !self.crypto.capabilities.stateless {
            warnings.push(
                "[crypto.capabilities] stateless = false has no effect: every endpoint is still \
                 treated as able to decrypt what any endpoint encrypted, across retries, \
                 failovers and restarts"
                    .to_string(),
            );
        }
        if let Some(MakiDuration(timeout)) = http_timeout {
            if timeout < HTTP_SHORT_TIMEOUT {
                warnings.push(format!(
                    "[crypto.http] timeout is {timeout:?}: while the first address family of an \
                     endpoint's host does not answer, the other family gets less than half of a \
                     timeout under 600 ms and is never tried at 300 ms or less, so such a host \
                     can fail every connect"
                ));
            }
        }
        // maki-attach bounds the kernel device's block size by the host's
        // page size, and the export refuses requests not aligned to
        // `nbd.minimum_io`, at least this size. Fixed at creation, so a
        // volume above the page size cannot be served on that host.
        let block = self.volume.device_block_size;
        if block > COMMON_PAGE_SIZE {
            warnings.push(format!(
                "[volume] device_block_size is {block}: maki-attach connects the kernel NBD \
                 device with a block size of at most the host's page size ({COMMON_PAGE_SIZE} \
                 bytes on most Linux hosts) and the export refuses requests not aligned to \
                 {block} bytes, so the kernel device can serve this volume only on a host whose \
                 page size is at least {block} bytes; the setting is fixed at creation"
            ));
        }
        let crypto = &self.crypto;
        let endpoints = match &crypto.provider[..] {
            "remote-http" => crypto.http.as_ref().map(|s| ("http", &s.endpoint)),
            "remote-websocket" => crypto
                .websocket
                .as_ref()
                .map(|s| ("websocket", &s.endpoint)),
            "remote-grpc" => crypto.grpc.as_ref().map(|s| ("grpc", &s.endpoint)),
            _ => None,
        };
        if let Some((transport, endpoints)) = endpoints {
            warnings.extend(duplicate_endpoint_warnings(transport, endpoints));
        }
        if let ("remote-http", Some(http)) = (&self.crypto.provider[..], &self.crypto.http) {
            for (name, op) in [("encrypt", &http.encrypt), ("decrypt", &http.decrypt)] {
                if let Some(op) = op {
                    warnings.extend(unused_http_mapping_keys(name, op));
                }
            }
        }
        warnings
    }

    /// The warning for a `bounded-error` `max_operation_time` that is not
    /// longer than the time the active transport takes to fail a call that
    /// is never answered, when the transport lists two or more endpoints.
    /// The dispatcher abandons a call in flight at the deadline without a
    /// verdict, so only the transport's own timeout charges a silent
    /// endpoint a failure and fails the operation over to a peer.
    fn unfailed_deadline_warning(&self) -> Option<String> {
        let crypto = &self.crypto;
        if crypto.availability_policy != AvailabilityPolicy::BoundedError {
            return None;
        }
        let max = crypto.max_operation_time?.0;
        let (section, endpoints, timeout) = match &crypto.provider[..] {
            "remote-http" => crypto
                .http
                .as_ref()
                .map(|s| ("http", s.endpoint.len(), s.timeout))?,
            "remote-websocket" => crypto
                .websocket
                .as_ref()
                .map(|s| ("websocket", s.endpoint.len(), s.timeout))?,
            "remote-grpc" => crypto
                .grpc
                .as_ref()
                .map(|s| ("grpc", s.endpoint.len(), s.timeout))?,
            _ => return None,
        };
        if endpoints < 2 {
            return None;
        }
        let timeout = timeout.map_or(DEFAULT_REMOTE_TIMEOUT, |t| t.0);
        // A retry-safe WebSocket call whose reused connection is lost is
        // sent once more on a new connection, with a timeout of its own.
        let (named, bound) = if section == "websocket" && crypto.capabilities.retry_safe {
            (
                "twice [crypto.websocket] timeout".to_string(),
                timeout.saturating_mul(2),
            )
        } else {
            (format!("[crypto.{section}] timeout"), timeout)
        };
        (max <= bound).then(|| {
            format!(
                "[crypto] max_operation_time is {max:?}, not longer than {named} ({bound:?}): \
                 under availability_policy = \"bounded-error\" a call to an endpoint that never \
                 answers may still be in flight at the deadline. An abandoned call records no \
                 circuit-breaker failure and leaves no time to try another endpoint. Set \
                 max_operation_time above {bound:?}"
            )
        })
    }

    /// The batch size the provider can actually take. A `remote-http`
    /// operation without `items_path` sends one request per unit, so
    /// grouping units for it only serializes them: such a mapping counts as
    /// one item per batch, and the engine runs a request's batches
    /// concurrently under the callback and in-flight limits (R5-039).
    /// Otherwise `[crypto.batch] max_items`.
    pub fn effective_batch_max_items(&self) -> u32 {
        let per_item = |op: &Option<HttpOpConfig>| {
            !op.as_ref()
                .and_then(|op| op.body.as_ref())
                .is_some_and(BodyConfig::is_batch)
        };
        match &self.crypto.http {
            Some(http)
                if self.crypto.provider == "remote-http"
                    && (per_item(&http.encrypt) || per_item(&http.decrypt)) =>
            {
                1
            }
            _ => self.crypto.batch.max_items,
        }
    }

    /// Every credential reference the configuration declares, with the
    /// source each one must be loaded from (the daemon's credential router
    /// dispatches on it, O-06).
    pub fn credential_refs(&self) -> Vec<&CredentialRef> {
        self.local_credential_refs()
            .chain(self.remote_credential_refs())
            .map(|(_, credential)| credential)
            .collect()
    }

    fn metadata_key_refs(&self) -> impl Iterator<Item = (&'static str, &CredentialRef)> + Clone {
        [
            ("backing.metadata_key", self.backing.metadata_key.as_ref()),
            (
                "backing.offline_metadata_key",
                self.backing.offline_metadata_key.as_ref(),
            ),
        ]
        .into_iter()
        .filter_map(|(field, key)| key.map(|key| (field, key)))
    }

    fn local_credential_refs(
        &self,
    ) -> impl Iterator<Item = (&'static str, &CredentialRef)> + Clone {
        self.metadata_key_refs()
            .chain(self.crypto.key.as_ref().map(|key| ("crypto.key", key)))
    }

    /// Keep transport credentials separate from local keys. Locations
    /// contain only schema text, never a user-supplied header name.
    fn remote_credential_refs(&self) -> Vec<(&'static str, &CredentialRef)> {
        let mut refs = Vec::new();
        if let Some(http) = &self.crypto.http {
            for (location, op) in [
                ("[crypto.http.encrypt.headers]", &http.encrypt),
                ("[crypto.http.decrypt.headers]", &http.decrypt),
            ] {
                for value in op.iter().flat_map(|op| op.headers.values()) {
                    if let HeaderValue::Credential(c) = value {
                        refs.push((location, c));
                    }
                }
            }
            if let Some(key) = http.tls.as_ref().and_then(|t| t.client_key.as_ref()) {
                refs.push(("[crypto.http.tls] client_key", key));
            }
        }
        if let Some(grpc) = &self.crypto.grpc {
            for value in grpc.metadata.values() {
                if let HeaderValue::Credential(c) = value {
                    refs.push(("[crypto.grpc.metadata]", c));
                }
            }
            if let Some(key) = grpc.tls.as_ref().and_then(|t| t.client_key.as_ref()) {
                refs.push(("[crypto.grpc.tls] client_key", key));
            }
        }
        if let Some(key) = self
            .crypto
            .websocket
            .as_ref()
            .and_then(|ws| ws.tls.as_ref())
            .and_then(|tls| tls.client_key.as_ref())
        {
            refs.push(("[crypto.websocket.tls] client_key", key));
        }
        refs
    }

    /// Credential consumers resolve by name. Repeated references may share
    /// that name only when they also declare the same source (BUG-007).
    /// Validate each reference here too: public provider construction uses
    /// this preflight without validating unrelated volume settings.
    pub fn validate_credential_sources(&self) -> Result<(), ConfigError> {
        self.validate_credential_sources_on(HostView::Live)
    }

    fn validate_credential_sources_on(&self, host: HostView) -> Result<(), ConfigError> {
        if let Some(offline) = &self.backing.offline_metadata_key {
            if offline.source != "file" || self.backing.metadata_key.is_none() {
                return Err(invalid(
                    "backing.offline_metadata_key requires backing.metadata_key and a file credential",
                ));
            }
        }
        if self.backing.metadata_key.is_some() && self.backing.rollback_protection.is_some() {
            return Err(invalid(
                "backing.metadata_key and backing.rollback_protection select incompatible outer formats",
            ));
        }
        if self.backing.container.is_some() && self.backing.metadata_key.is_none() {
            return Err(invalid(
                "backing.container requires backing.metadata_key, which protects the container",
            ));
        }
        let mut sources = BTreeMap::new();
        let remote = self.remote_credential_refs();
        let credentials = self.local_credential_refs().chain(remote.iter().copied());
        for (_, credential) in credentials.clone() {
            if let Some(previous) = sources.insert(&credential.name, &credential.source) {
                if previous != &credential.source {
                    return Err(invalid(
                        "credential references with the same name have conflicting sources; use distinct names",
                    ));
                }
            }
        }
        for (location, credential) in credentials {
            validate_credential(credential).map_err(located(location))?;
        }
        for (field, key) in self.metadata_key_refs() {
            for (location, credential) in &remote {
                if key.same_source_as(credential, host) {
                    return Err(invalid(format!(
                        "{field} and {location} must use separate credentials"
                    )));
                }
            }
        }
        // Keys and TLS private keys are loaded as they are stored; only
        // header and metadata values are formatted. A template there would
        // be ignored without a word.
        fn client_key(tls: Option<&TlsConfig>) -> Option<&CredentialRef> {
            tls.and_then(|tls| tls.client_key.as_ref())
        }
        let crypto = &self.crypto;
        for (field, credential) in [
            ("crypto.key", crypto.key.as_ref()),
            ("backing.metadata_key", self.backing.metadata_key.as_ref()),
            (
                "backing.offline_metadata_key",
                self.backing.offline_metadata_key.as_ref(),
            ),
            (
                "crypto.http.tls.client_key",
                client_key(crypto.http.as_ref().and_then(|s| s.tls.as_ref())),
            ),
            (
                "crypto.websocket.tls.client_key",
                client_key(crypto.websocket.as_ref().and_then(|s| s.tls.as_ref())),
            ),
            (
                "crypto.grpc.tls.client_key",
                client_key(crypto.grpc.as_ref().and_then(|s| s.tls.as_ref())),
            ),
        ] {
            if credential.is_some_and(|c| c.format.is_some()) {
                return Err(invalid(format!(
                    "{field}: `format` applies only to HTTP header and gRPC metadata \
                     credentials; remove it"
                )));
            }
        }
        Ok(())
    }

    /// The per-volume control socket path (SPEC §7): `control.socket`, or
    /// `/run/maki-control/<volume>/control.sock`. The daemon binds this path
    /// and validation compares it with [`Self::nbd_socket_path`].
    pub fn control_socket_path(&self) -> String {
        self.control
            .socket
            .clone()
            .unwrap_or_else(|| format!("/run/maki-control/{}/control.sock", self.volume.name))
    }

    /// The NBD export socket path: `nbd.socket`, or
    /// `/run/maki/<volume>/nbd.sock`, where the packaged unit has nbdkit
    /// listen.
    pub fn nbd_socket_path(&self) -> String {
        self.nbd
            .socket
            .clone()
            .unwrap_or_else(|| format!("/run/maki/{}/nbd.sock", self.volume.name))
    }

    /// The block size the NBD export advertises: `nbd.device_block_size`
    /// when set (validation requires it to equal the volume's), otherwise
    /// the volume's `device_block_size`.
    pub fn nbd_device_block_size(&self) -> u32 {
        self.nbd
            .device_block_size
            .unwrap_or(self.volume.device_block_size)
    }

    pub fn geometry(&self) -> Result<Geometry, FormatError> {
        Geometry::compute(
            self.volume.device_block_size,
            self.volume.crypto_unit_size,
            self.backing.slot_alignment,
            self.crypto.capabilities.max_ciphertext_size,
            self.volume.max_virtual_size.0,
            self.volume.shard_logical_size.0,
        )
    }

    /// Plaintext bytes passed to the crypto provider for one logical unit.
    pub fn provider_plaintext_size(&self) -> Result<u32, ConfigError> {
        self.volume
            .crypto_unit_size
            .checked_add(self.crypto.random_prefix_bytes)
            .ok_or_else(|| {
                invalid(format!(
                    "crypto_unit_size {} plus random_prefix_bytes {} overflows u32",
                    self.volume.crypto_unit_size, self.crypto.random_prefix_bytes
                ))
            })
    }

    /// Check everything the schema cannot express, on this host: TLS files
    /// must be readable regular files, and the socket, key, backing and
    /// witness paths are compared with symlinks in their existing ancestors
    /// resolved. The daemon and every `maki` command that reads a
    /// configuration run this, so a file only another user can read, or a
    /// path that resolves differently later, can give them different
    /// verdicts.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_on(HostView::Live)
    }

    /// [`Self::validate`] without consulting the host: the same rules, with
    /// the paths compared as written and the TLS files checked only for
    /// absolute paths. Its verdict depends on the document alone (the fuzz
    /// target and schema tests use it). It can differ from
    /// [`Self::validate`] wherever the host decides: a TLS file that is not
    /// readable, or a symlink or `..` that makes two written paths meet or
    /// part. Anything that is about to use the configuration calls
    /// [`Self::validate`].
    pub fn validate_document(&self) -> Result<(), ConfigError> {
        self.validate_on(HostView::Lexical)
    }

    fn validate_on(&self, host: HostView) -> Result<(), ConfigError> {
        if self.config_schema_version != CONFIG_SCHEMA_VERSION {
            return Err(unsupported_schema_version(
                self.config_schema_version.into(),
            ));
        }
        self.validate_volume_name()?;
        if !KNOWN_PROVIDERS.contains(&self.crypto.provider.as_str()) {
            return Err(invalid(format!(
                "unknown crypto provider {:?}",
                self.crypto.provider
            )));
        }
        self.crypto.check_provider_policy(&self.crypto.provider)?;
        self.validate_backing(host)?;
        if self.crypto.random_prefix_bytes != 0
            && (!(16..=256).contains(&self.crypto.random_prefix_bytes)
                || !self.crypto.random_prefix_bytes.is_multiple_of(16))
        {
            return Err(invalid(format!(
                "crypto.random_prefix_bytes {} must be 0 or a multiple of 16 in 16..=256",
                self.crypto.random_prefix_bytes
            )));
        }
        if self
            .crypto
            .crypto_compatibility_id
            .starts_with("maki-random-prefix-v1:")
        {
            return Err(invalid(
                "crypto_compatibility_id uses the reserved maki-random-prefix-v1: namespace",
            ));
        }
        let provider_plaintext_size = self.provider_plaintext_size()?;

        // These strings are stored in fixed superblock fields.
        let max = crate::superblock::MAX_STR;
        let effective_compatibility_id = self.crypto.effective_compatibility_id();
        if effective_compatibility_id.len() > max {
            return Err(invalid(format!(
                "effective crypto_compatibility_id exceeds {max} bytes"
            )));
        }
        if let Some(key) = &self.crypto.key {
            if key.name.len() > max {
                return Err(invalid(format!("crypto key name exceeds {max} bytes")));
            }
        }
        self.geometry().map_err(|e| invalid(e.to_string()))?;
        // Validate credential names before using file references in layout checks.
        self.validate_credential_sources_on(host)?;
        self.validate_settings(host)?;
        self.validate_provider_sections(host)?;
        if !self
            .crypto
            .capabilities
            .supported_plaintext_sizes
            .contains(&provider_plaintext_size)
        {
            return Err(invalid(format!(
                "provider plaintext size {provider_plaintext_size} not in supported_plaintext_sizes"
            )));
        }
        if self.crypto.capabilities.max_ciphertext_size < provider_plaintext_size {
            return Err(invalid(format!(
                "max_ciphertext_size {} must be at least provider plaintext size {provider_plaintext_size}",
                self.crypto.capabilities.max_ciphertext_size
            )));
        }
        let local_min_ciphertext = match self.crypto.provider.as_str() {
            "local-aes-gcm-siv" => provider_plaintext_size.checked_add(28).ok_or_else(|| {
                invalid("provider plaintext size plus local AES-GCM-SIV overhead overflows u32")
            })?,
            "local-aes-xts" => provider_plaintext_size,
            _ => 0,
        };
        if self.crypto.capabilities.max_ciphertext_size < local_min_ciphertext {
            return Err(invalid(format!(
                "max_ciphertext_size {} must be at least {local_min_ciphertext} for provider {:?}",
                self.crypto.capabilities.max_ciphertext_size, self.crypto.provider
            )));
        }
        for s in [
            &self.crypto.capabilities.integrity,
            &self.crypto.capabilities.context_binding,
            &self.crypto.capabilities.replay_protection,
        ] {
            if !["none", "contractual", "verified"].contains(&s.as_str()) {
                return Err(invalid(format!(
                    "capability level {s:?} must be none|contractual|verified"
                )));
            }
        }
        self.crypto.effective_max_operation_time()?;
        if self.nbd.connections != 1 {
            return Err(invalid(
                "nbd.connections must be 1 (multi-connection is disabled)",
            ));
        }
        self.validate_literal_secrets()?;
        Ok(())
    }

    /// The volume name, which names the runtime directories and sockets.
    fn validate_volume_name(&self) -> Result<(), ConfigError> {
        if self.volume.name.len() > MAX_VOLUME_NAME_BYTES {
            return Err(invalid(format!(
                "volume name must be at most {MAX_VOLUME_NAME_BYTES} ASCII bytes (got {})",
                self.volume.name.len()
            )));
        }
        if self.volume.name.is_empty()
            || self.volume.name.starts_with('-')
            || !self
                .volume
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(invalid(format!(
                "volume name {:?} must be non-empty [A-Za-z0-9_-] and must not start with '-'",
                self.volume.name
            )));
        }
        Ok(())
    }

    /// The backing root and the rollback protection's witness.
    fn validate_backing(&self, host: HostView) -> Result<(), ConfigError> {
        // The backing root is resolved by whoever starts the daemon: a
        // relative path would land wherever nbdkit's working directory is
        // (SPEC §8 places volumes under /var/lib/maki/<volume>).
        let root = self.backing.root.as_str();
        if !is_absolute_path(root) || root.contains('\0') {
            return Err(invalid(format!(
                "backing.root {root:?} must be an absolute path without NUL"
            )));
        }
        if let Some(container) = &self.backing.container {
            if self.backing.rollback_protection.is_some() {
                return Err(invalid(
                    "backing.container and backing.rollback_protection select incompatible outer \
                     formats",
                ));
            }
            let buffer = container.write_buffer_bytes.0;
            if !CONTAINER_BUFFER_BYTES.contains(&buffer) {
                return Err(invalid(format!(
                    "backing.container.write_buffer_bytes {buffer} must be between {} and {}",
                    CONTAINER_BUFFER_BYTES.start(),
                    CONTAINER_BUFFER_BYTES.end()
                )));
            }
            if container.layout == ContainerLayout::Fixed {
                let others = [
                    ("batch_pages", container.batch_pages.is_some()),
                    ("write_interval_ms", container.write_interval_ms.is_some()),
                    (
                        "batches_per_interval",
                        container.batches_per_interval.is_some(),
                    ),
                ];
                if let Some((key, _)) = others.iter().find(|(_, set)| *set) {
                    return Err(invalid(format!(
                        "backing.container.{key} belongs to layouts \"write-oblivious\" and \
                         \"oblivious\""
                    )));
                }
            }
            if container.reads == ContainerReads::Resident
                && container.layout != ContainerLayout::WriteOblivious
            {
                return Err(invalid(
                    "backing.container.reads = \"resident\" belongs to layout \
                     \"write-oblivious\"; layout \"oblivious\" hides reads without it",
                ));
            }
            if let Some(interval) = container.write_interval_ms {
                if !CONTAINER_WRITE_INTERVAL_MS.contains(&interval) {
                    return Err(invalid(format!(
                        "backing.container.write_interval_ms {interval} must be between {} and {}",
                        CONTAINER_WRITE_INTERVAL_MS.start(),
                        CONTAINER_WRITE_INTERVAL_MS.end()
                    )));
                }
            } else if container.batches_per_interval.is_some() {
                return Err(invalid(
                    "backing.container.batches_per_interval needs write_interval_ms",
                ));
            }
            let batches = container.batches_per_interval();
            if !CONTAINER_INTERVAL_BATCHES.contains(&batches) {
                return Err(invalid(format!(
                    "backing.container.batches_per_interval {batches} must be between {} and {}",
                    CONTAINER_INTERVAL_BATCHES.start(),
                    CONTAINER_INTERVAL_BATCHES.end()
                )));
            }
            if !CONTAINER_BATCH_PAGES.contains(&container.batch_pages()) {
                return Err(invalid(format!(
                    "backing.container.batch_pages {} must be one of {CONTAINER_BATCH_PAGES:?}",
                    container.batch_pages()
                )));
            }
        }
        if let Some(rollback) = &self.backing.rollback_protection {
            if let Some(remote) = &rollback.remote {
                if !rollback.witness_root.is_empty() {
                    return Err(invalid(
                        "rollback protection selects exactly one local or remote witness",
                    ));
                }
                // One message per rule, naming the key and never a value
                // (an address or name is not a credential, but the messages
                // stay value-free like the TLS path one below).
                let witness =
                    |rule: &str| invalid(format!("[backing.rollback_protection.remote] {rule}"));
                if !remote.addresses.is_empty() && !remote.address.is_empty() {
                    return Err(witness(
                        "sets both address and addresses: select exactly one",
                    ));
                }
                if remote.addresses.is_empty() && remote.address.is_empty() {
                    return Err(witness("requires address or addresses"));
                }
                if remote.addresses.len() > 8 {
                    return Err(witness("addresses lists more than 8 addresses"));
                }
                if !remote.addresses.is_empty() && remote.storage_identity.is_none() {
                    return Err(witness("addresses requires storage_identity"));
                }
                if remote
                    .storage_identity
                    .is_some_and(|identity| identity.is_nil())
                {
                    return Err(witness("storage_identity must not be nil"));
                }
                let socket_address = |address: &str| {
                    address
                        .parse::<std::net::SocketAddr>()
                        .ok()
                        .filter(|a| a.port() != 0)
                };
                if remote.addresses.is_empty() {
                    if socket_address(&remote.address).is_none() {
                        return Err(witness(
                            "address must be a numeric socket address with a nonzero port",
                        ));
                    }
                } else {
                    let mut unique = std::collections::HashSet::new();
                    for (index, address) in remote.addresses.iter().enumerate() {
                        let entry = index + 1;
                        let Some(address) = socket_address(address) else {
                            return Err(witness(&format!(
                                "addresses entry {entry} must be a numeric socket address with \
                                 a nonzero port"
                            )));
                        };
                        if !unique.insert(address) {
                            return Err(witness(&format!(
                                "addresses entry {entry} repeats an earlier address"
                            )));
                        }
                    }
                }
                if remote.server_name.contains('_')
                    || remote.server_name.len() > 253
                    || rustls_pki_types::ServerName::try_from(remote.server_name.as_str()).is_err()
                {
                    return Err(witness(
                        "server_name must be a DNS name of at most 253 bytes without '_', or an \
                         IP address",
                    ));
                }
                if !(1..=60_000).contains(&remote.timeout_ms) {
                    return Err(witness("timeout_ms must be in 1..=60000"));
                }
                for path in [
                    &remote.ca_file,
                    &remote.client_cert_file,
                    &remote.client_key_file,
                ] {
                    if !is_absolute_path(path) || path.contains('\0') {
                        return Err(invalid(
                            "remote witness TLS credentials require absolute file paths",
                        ));
                    }
                }
            } else {
                let witness = rollback.witness_root.as_str();
                if !is_absolute_path(witness) || witness.contains('\0') {
                    return Err(invalid(format!(
                        "backing.rollback_protection.witness_root {witness:?} must be an absolute path without NUL"
                    )));
                }
                let root_path = host.resolve(std::path::Path::new(root));
                let witness_path = host.resolve(std::path::Path::new(witness));
                if root_path == witness_path {
                    return Err(invalid(
                        "rollback witness and backing root must be distinct",
                    ));
                }
                if root_path.starts_with(&witness_path) || witness_path.starts_with(&root_path) {
                    return Err(invalid(
                        "rollback witness and backing root must not be nested",
                    ));
                }
            }
            let capacity = rollback.capacity.0;
            if capacity == 0 || capacity % 4096 != 0 {
                return Err(invalid(format!(
                    "backing.rollback_protection.capacity {capacity} must be a positive multiple of 4096"
                )));
            }
            if capacity > 1 << 30 {
                return Err(invalid(format!(
                    "backing.rollback_protection.capacity {capacity} must be at most 1GiB"
                )));
            }
            let progress_reserve = self
                .backing
                .checkpoint_reserve_bytes
                .0
                .checked_add(self.backing.journal_emergency_reserve_bytes.0)
                .ok_or_else(|| {
                    invalid("backing checkpoint and journal emergency reserves overflow")
                })?;
            if capacity <= progress_reserve {
                return Err(invalid(format!(
                    "backing.rollback_protection.capacity {capacity} must exceed the combined \
                     checkpoint and journal emergency reserves ({progress_reserve})"
                )));
            }
        }
        Ok(())
    }

    /// Header and metadata values, which must never hold a literal secret
    /// (SPEC §9), and the credential references in their place.
    fn validate_literal_secrets(&self) -> Result<(), ConfigError> {
        if self.crypto.provider == "remote-http" {
            if let Some(http) = &self.crypto.http {
                for (location, op) in [
                    ("[crypto.http.encrypt.headers]", &http.encrypt),
                    ("[crypto.http.decrypt.headers]", &http.decrypt),
                ] {
                    for (name, value) in op.iter().flat_map(|op| &op.headers) {
                        match value {
                            HeaderValue::Literal(_) if is_sensitive_header(name) => {
                                return Err(invalid(format!(
                                    "header {name:?} must use a credential reference, \
                                     not a literal secret (SPEC §9)"
                                )));
                            }
                            HeaderValue::Literal(value) => {
                                validate_header_value(value).map_err(located(location))?
                            }
                            HeaderValue::Credential(c) => {
                                validate_credential(c).map_err(located(location))?
                            }
                        }
                    }
                }
            }
        }
        if let Some(grpc) = &self.crypto.grpc {
            for (name, value) in &grpc.metadata {
                match value {
                    HeaderValue::Literal(_) if is_sensitive_header(name) => {
                        return Err(invalid(format!(
                            "gRPC metadata {name:?} must use a credential reference, \
                             not a literal secret (SPEC §9)"
                        )));
                    }
                    HeaderValue::Literal(value) => {
                        validate_header_value(value).map_err(located("[crypto.grpc.metadata]"))?
                    }
                    HeaderValue::Credential(c) => {
                        validate_credential(c).map_err(located("[crypto.grpc.metadata]"))?
                    }
                }
            }
        }
        if let Some(key) = &self.crypto.key {
            validate_credential(key).map_err(located("crypto.key"))?;
        }
        Ok(())
    }
}

fn validate_header_value(value: &str) -> Result<(), ConfigError> {
    // Never quote the value: it may be the secret this check refuses.
    if is_credential_value(value) {
        return Err(invalid(
            "a literal HTTP header or gRPC metadata value starting with an authorization \
             scheme (Bearer, Basic, Token) is a credential; use a credential reference with \
             `format` (SPEC §9)",
        ));
    }
    http::HeaderValue::from_str(value)
        .map(|_| ())
        .map_err(|_| invalid("invalid HTTP header or gRPC metadata value"))
}

impl CredentialRef {
    /// Compare the sources the loaders resolve, independent of any
    /// template applied after a secret is read.
    fn same_source_as(&self, other: &Self, host: HostView) -> bool {
        if self.source != other.source {
            return false;
        }
        if self.name == other.name {
            return true;
        }
        match self.source.as_str() {
            "file" => {
                #[cfg(unix)]
                if matches!(host, HostView::Live) {
                    use std::os::unix::fs::MetadataExt;
                    if let (Ok(a), Ok(b)) = (
                        std::fs::metadata(&self.name),
                        std::fs::metadata(&other.name),
                    ) {
                        return a.dev() == b.dev() && a.ino() == b.ino();
                    }
                }
                host.resolve(self.name.as_ref()) == host.resolve(other.name.as_ref())
            }
            "env" => {
                // Match maki_crypto_local::keysource::env_var_name.
                let name = |s: &str| s.to_uppercase().replace(['-', '.'], "_");
                name(&self.name) == name(&other.name)
            }
            _ => false,
        }
    }
}

fn validate_credential(c: &CredentialRef) -> Result<(), ConfigError> {
    // A malformed reference may contain a pasted secret in either field.
    // Keep semantic errors value-free, just like TOML/schema errors.
    if c.source == "keyring" {
        return Err(invalid(
            "credential source \"keyring\" is not implemented by this build; \
             use credential (systemd), file, or env",
        ));
    }
    if !["credential", "file", "env"].contains(&c.source.as_str()) {
        return Err(invalid("credential source must be credential|file|env"));
    }
    if c.name.is_empty() {
        return Err(invalid("credential name is empty"));
    }
    // A `file` credential names a path. A relative one resolves against the
    // working directory of whichever process reads it, which is not the one
    // that validated it (BUG-122).
    if c.source == "file" && (!is_absolute_path(&c.name) || c.name.contains('\0')) {
        return Err(invalid(
            "file credential name must be an absolute path without NUL",
        ));
    }
    // The loaders look up a `credential` name, and the file name of a
    // `file` path, in a directory and refuse any other name. `volume create`
    // never loads the key but stores its name as the volume's immutable key
    // identity, so a name they refuse would leave a volume no attach can
    // open. The daemon splits a `file` path with `Path::file_name` too.
    match c.source.as_str() {
        "credential" if !is_loadable_credential_name(&c.name) => {
            return Err(invalid(
                "credential name must consist of ASCII letters, digits, '.', '_' and '-' \
                 and must not start with '.'",
            ));
        }
        "file"
            if !std::path::Path::new(&c.name)
                .file_name()
                .and_then(|name| name.to_str())
                // Path::file_name strips trailing separators and `/.`. The
                // original spelling must actually end with this file name.
                .is_some_and(|name| {
                    is_loadable_credential_name(name) && c.name.ends_with(name)
                }) =>
        {
            return Err(invalid(
                "file credential name must end in a file name of ASCII letters, digits, \
                 '.', '_' and '-' that does not start with '.'",
            ));
        }
        // The development source reads `MAKI_CREDENTIAL_<NAME>`. No
        // environment variable name holds '=' (it ends the name of every
        // `NAME=value` entry) or NUL (it ends the entry), so such a name can
        // never be set, and looking it up reads part of another variable:
        // getenv("A=B") returns the rest of `A` after a leading "B=".
        // Anything else an environment can hold stays valid.
        "env" if c.name.contains(['=', '\0']) => {
            return Err(invalid(
                "env credential name must not contain '=' or NUL: no environment variable \
                 name can hold them",
            ));
        }
        _ => {}
    }
    // Consumers split the template on `{}` and insert the credential at
    // each placeholder. Without one the value sent is the template alone: a
    // literal secret written there would pass the SPEC §9 rule, and a typo
    // ("Bearer {token}") would drop the credential. Two would send it twice.
    if c.format
        .as_ref()
        .is_some_and(|template| template.matches("{}").count() != 1)
    {
        return Err(invalid(
            "credential format must contain exactly one {} placeholder, which is \
             replaced by the credential",
        ));
    }
    // The rest of the template is sent as written. The provider applies the
    // header value rule to the value it builds; a template that breaks it
    // (a pasted line end) would otherwise be refused only at attach.
    if c.format
        .as_ref()
        .is_some_and(|template| !is_valid_http_header_value(template))
    {
        return Err(invalid(
            "credential format is not a valid header value: it must not contain control \
             characters other than tab",
        ));
    }
    Ok(())
}

/// The HTTP field value rule (visible ASCII, obs-text, SP and HTAB) that the
/// HTTP provider applies to every header value it sends, credentials
/// included, and that validation applies to a credential `format`
/// template. It is also `http::HeaderValue::from_str`'s rule, which the gRPC
/// provider's metadata values go through. It reads the value in place: `http::HeaderValue::from_str`
/// would copy a credential into an allocation that is never wiped.
pub fn is_valid_http_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// The name rule of the credential loaders (`valid_credential_name` in
/// maki-crypto-local `keysource.rs`, which does not depend on this crate).
/// Keep the two identical; maki-nbdkit `review_credential_name_rule.rs`
/// compares them.
fn is_loadable_credential_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !name.starts_with('.')
}

/// Absolute on this platform, or rooted at `/` (the form the shipped
/// configurations use, also accepted on Windows test hosts).
fn is_absolute_path(path: &str) -> bool {
    path.starts_with('/') || std::path::Path::new(path).is_absolute()
}

impl VolumeConfig {
    /// The preferred I/O size advertised to NBD: `nbd.preferred_io` when
    /// set, otherwise the crypto unit (SPEC §13), never below
    /// `nbd.minimum_io`.
    pub fn nbd_preferred_io(&self) -> u32 {
        self.nbd
            .preferred_io
            .unwrap_or_else(|| self.volume.crypto_unit_size.max(self.nbd.minimum_io))
    }

    /// Check the largest request cost for a fixed-size workload whose offsets
    /// are multiples of the request size, including direct engine workloads
    /// with finer alignment than the exported NBD device.
    pub fn validate_fixed_io_working_set(
        &self,
        io_size: u64,
        working_set: u64,
    ) -> Result<(), ConfigError> {
        let block = u64::from(self.volume.device_block_size);
        if block == 0
            || self.volume.crypto_unit_size == 0
            || io_size == 0
            || io_size > self.nbd.maximum_io.0.min(u64::from(u32::MAX))
            || io_size > self.volume.max_virtual_size.0
            || !io_size.is_multiple_of(block)
        {
            return Err(invalid(format!("io-size {io_size} must be a positive multiple of {block} no larger than the configured device and maximum request size")));
        }
        if working_set == 0
            || working_set > self.volume.max_virtual_size.0
            || !working_set.is_multiple_of(io_size)
        {
            return Err(invalid(
                "working-set must be a positive multiple of io-size no larger than the volume",
            ));
        }
        self.validate_request_bounds(io_size, io_size, working_set)
    }

    fn validate_request_bounds(
        &self,
        request_len: u64,
        minimum: u64,
        span: u64,
    ) -> Result<(), ConfigError> {
        // The engine charges every touched crypto unit in full (F07). Adding
        // one unit to the byte length undercounts a sub-unit request that
        // crosses a unit boundary (BUG-084). Consider only permitted offsets
        // and requests that fit the working range. Shorter requests cannot
        // cost more: each can be extended to this length within the export.
        let unit = u64::from(self.volume.crypto_unit_size);
        // Units need not be powers of two. Offset phases repeat after
        // unit/gcd(unit, minimum) steps; validated geometry bounds this to
        // 32768 (16 MiB / 512), without allocating or scanning the export.
        let (mut gcd, mut remainder) = (unit, minimum);
        while remainder != 0 {
            (gcd, remainder) = (remainder, gcd % remainder);
        }
        let offset_count = (unit / gcd).min((span - request_len) / minimum + 1);
        let maximal_units = (0..offset_count)
            .map(|step| {
                let offset = step * minimum;
                (offset + request_len - 1) / unit - offset / unit + 1
            })
            .max()
            .unwrap(); // A validated nonempty export always permits offset 0.
                       // The offsets above span at most one phase cycle and maximum_io
                       // fits u32; their sum and full-unit charge are representable in u64.
        let maximal_request = maximal_units * unit;
        if self.limits.max_plaintext_bytes.0 < maximal_request {
            return Err(invalid(format!(
                "limits.max_plaintext_bytes {} must be at least {maximal_request}: one maximal \
                 request can touch {maximal_units} crypto units of {unit} bytes each \
                 (offset alignment {minimum}, I/O size {request_len}, span {span})",
                self.limits.max_plaintext_bytes.0
            )));
        }
        // After an inline checkpoint the overlay must fit both the latest and
        // the durable copy of each unit in the largest request.
        let l = &self.limits;
        let overlay_needed = maximal_units
            .saturating_mul(self.crypto.capabilities.max_ciphertext_size as u64)
            .saturating_mul(2);
        if l.max_overlay_bytes.0 != 0 && l.max_overlay_bytes.0 < overlay_needed {
            return Err(invalid(format!(
                "limits.max_overlay_bytes {} must be at least {overlay_needed}: twice the \
                 largest request ({maximal_units} units of {} ciphertext bytes) so it can \
                 always be admitted after an inline checkpoint, or 0 to disable the bound",
                l.max_overlay_bytes.0, self.crypto.capabilities.max_ciphertext_size
            )));
        }
        if l.max_overlay_entries != 0 && l.max_overlay_entries < maximal_units {
            return Err(invalid(format!(
                "limits.max_overlay_entries {} must be at least {maximal_units} (the largest \
                 request in crypto units) or 0 to disable the bound",
                l.max_overlay_entries
            )));
        }
        self.validate_journal_bounds(maximal_units)
    }

    /// Cross-field checks for the journal bound settings the engine enforces
    /// (review M-004/M-013): every bound must be positive, and the hard
    /// journal limit must leave room for at least one sealed segment plus
    /// the active one, or the limit could never be honoured. Under rollback
    /// protection the bound must also fit the capacity left after the
    /// reserves.
    fn validate_journal_bounds(&self, units_per_request: u64) -> Result<(), ConfigError> {
        let seg = self.backing.journal_segment_size.0;
        let max = self.backing.journal_max_bytes.0;
        if seg < 4096 {
            return Err(invalid(format!(
                "backing.journal_segment_size {seg} must be at least 4096 bytes"
            )));
        }
        if seg > crate::journal::MAX_JOURNAL_SEGMENT_SIZE {
            return Err(invalid(format!(
                "backing.journal_segment_size {seg} must be at most {} bytes (1 GiB)",
                crate::journal::MAX_JOURNAL_SEGMENT_SIZE
            )));
        }
        if max < seg.saturating_mul(2) {
            return Err(invalid(format!(
                "backing.journal_max_bytes {max} must be at least twice journal_segment_size {seg}"
            )));
        }
        // Progress guarantee: after an inline reclaim only the active segment
        // remains, and the largest single request must still fit under the
        // hard limit, or the journal could refuse writes forever.
        let record = crate::journal::record_header_size(self.backing.sealed_metadata()) as u64
            + u64::from(self.crypto.capabilities.max_ciphertext_size);
        let progress_overflow =
            || invalid("journal progress bound exceeds u64 byte accounting range");
        let needed = crate::journal::minimum_journal_limit(seg, record, units_per_request)
            .ok_or_else(progress_overflow)?;
        if max < needed {
            return Err(invalid(format!(
                "backing.journal_max_bytes {max} must be at least {needed}: the largest \
                 request ({units_per_request} records of {record} bytes), all segment headers \
                 and a retained active segment must fit after reclaim"
            )));
        }
        // A protected volume's journal shares the capacity with its slots and
        // metadata, and only a full active segment rolls: a bound the journal
        // cannot reach inside the capacity left after the two reserves lets
        // the active segment grow until writes fail with ENOSPC, with nothing
        // a checkpoint may delete until a restart seals it. The defaults
        // (256 MiB segments, 4 GiB) are such a bound in any capacity.
        if let Some(rollback) = &self.backing.rollback_protection {
            let capacity = rollback.capacity.0;
            let reserves = self
                .backing
                .checkpoint_reserve_bytes
                .0
                .saturating_add(self.backing.journal_emergency_reserve_bytes.0);
            let usable = capacity.saturating_sub(reserves);
            if max > usable {
                return Err(invalid(format!(
                    "backing.journal_max_bytes {max} must be at most {usable} under rollback \
                     protection: backing.rollback_protection.capacity {capacity} less the \
                     checkpoint and journal emergency reserves ({reserves}) holds the journal, \
                     whose segments are reclaimed only once one fills to \
                     journal_segment_size {seg}"
                )));
            }
        }
        if self.limits.max_journal_pending_bytes.0 < record {
            return Err(invalid(format!(
                "limits.max_journal_pending_bytes must hold one maximum journal record ({record} bytes)"
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- validation helpers
// Paths, endpoint URLs, gRPC metadata keys, TLS material and HTTP operations.

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

/// Prefix a semantic error with the section, key or reference it is about,
/// for `map_err`. The location is schema text (`[crypto.http.encrypt.headers]`,
/// `crypto.key`), never a value, header name or credential name from the
/// document.
fn located(location: &str) -> impl FnOnce(ConfigError) -> ConfigError + '_ {
    move |error| match error {
        ConfigError::Invalid(message) => ConfigError::Invalid(format!("{location}: {message}")),
        parse => parse,
    }
}

/// Whether validation consults the host it runs on.
#[derive(Debug, Clone, Copy)]
enum HostView {
    /// Resolve symlinks in the paths' existing ancestors and check that the
    /// TLS files are readable ([`VolumeConfig::validate`]).
    Live,
    /// Compare paths as written and read no file
    /// ([`VolumeConfig::validate_document`]).
    Lexical,
}

impl HostView {
    /// A path in the form the conflict checks compare.
    fn resolve(self, path: &std::path::Path) -> std::path::PathBuf {
        match self {
            HostView::Live => resolved_config_path(path),
            HostView::Lexical => path.to_owned(),
        }
    }
}

/// Resolve existing aliases before comparing paths whose runtime directories
/// may still need to be created. Preserve the lexical path on lookup failure.
fn resolved_config_path(path: &std::path::Path) -> std::path::PathBuf {
    for ancestor in path.ancestors() {
        match std::fs::canonicalize(ancestor) {
            Ok(mut resolved) => {
                for component in path.strip_prefix(ancestor).unwrap().components() {
                    if component == std::path::Component::ParentDir {
                        resolved.pop();
                    } else {
                        resolved.push(component);
                    }
                }
                return resolved;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => break,
        }
    }
    path.to_owned()
}

fn file_conflicts_with_backing(
    file: &std::path::Path,
    root: &std::path::Path,
    backing: &BackingSection,
) -> bool {
    if root.starts_with(file) {
        return true; // The backing needs this pathname to be a directory.
    }
    let Ok(relative) = file.strip_prefix(root) else {
        return false;
    };
    let Some(entry) = relative.iter().next().and_then(|s| s.to_str()) else {
        return false;
    };
    if backing.container.is_some() {
        return true; // Its directory holds nothing else.
    }
    if let Some(rollback) = &backing.rollback_protection {
        return maki_backing::RollbackBacking::owns_host_entry(entry, rollback.remote.is_some());
    }
    crate::layout::reserves_plain_path(relative)
}

/// Scheme and host of an endpoint URL. Rejects userinfo (credentials in a
/// URL) and anything that does not look like `scheme://host[:port][/...]`.
/// An explicit nonempty port must be a decimal number that fits in `u16`.
pub fn parse_endpoint_url(url: &str) -> Result<(String, String), ConfigError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| invalid("endpoint url has no scheme; expected scheme://host[:port]"))?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+')
    {
        return Err(invalid(format!(
            "endpoint url {} has an invalid scheme",
            redacted_url(url)
        )));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(invalid(format!(
            "endpoint url {} carries userinfo; credentials belong in credential references",
            redacted_url(url)
        )));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, suffix) = stripped
            .split_once(']')
            .ok_or_else(|| invalid("endpoint url has an unclosed IPv6 host"))?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(
                suffix
                    .strip_prefix(':')
                    .ok_or_else(|| invalid("endpoint url has an invalid port suffix"))?,
            )
        };
        (host, port)
    } else {
        authority
            .split_once(':')
            .map(|(host, port)| (host, Some(port)))
            .unwrap_or((authority, None))
    };
    if host.is_empty() {
        return Err(invalid(format!(
            "endpoint url {} has no host",
            redacted_url(url)
        )));
    }
    // The transport URL grammar requires brackets to contain an IPv6
    // address and applies the URL host parser to DNS names and IPv4.
    let valid_host = if authority.starts_with('[') {
        host.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        url::Host::parse(host).is_ok()
    };
    if !valid_host {
        return Err(invalid("endpoint url has an invalid host"));
    }
    // An empty port means the scheme's default, as in the transport URL
    // parsers. Do not silently accept a nonnumeric or out-of-range port
    // and defer a permanent configuration error until the first request.
    if let Some(port) = port {
        if !port.is_empty()
            && (!port.bytes().all(|byte| byte.is_ascii_digit()) || port.parse::<u16>().is_err())
        {
            return Err(invalid(
                "endpoint url has an invalid port; expected a decimal number from 0 to 65535",
            ));
        }
    }
    Ok((scheme.to_ascii_lowercase(), host.to_string()))
}

/// Hosts a plaintext transport may talk to without crossing the network.
pub fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Validate the ASCII metadata keys sent through tonic's unary client.
pub fn check_grpc_metadata_keys<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<(), ConfigError> {
    let mut seen = std::collections::HashSet::new();
    for name in names {
        let key = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| invalid("bad metadata key: invalid HTTP field name"))?;
        if key.as_str().ends_with("-bin") {
            return Err(invalid(
                "bad metadata key: binary metadata requires a binary encoding",
            ));
        }
        if matches!(
            key.as_str(),
            "te" | "user-agent"
                | "content-type"
                | "grpc-message"
                | "grpc-message-type"
                | "grpc-status"
        ) {
            return Err(invalid("bad metadata key: reserved by the gRPC transport"));
        }
        if !seen.insert(key) {
            return Err(invalid(
                "duplicate gRPC metadata key after case normalization",
            ));
        }
    }
    Ok(())
}

pub const DEFAULT_GRPC_ENCRYPT_PATH: &str = "/maki.CryptoService/EncryptBatch";
pub const DEFAULT_GRPC_DECRYPT_PATH: &str = "/maki.CryptoService/DecryptBatch";

/// One warning for each endpoint whose URL names the same server as an
/// earlier endpoint's. Never quotes the URL: it can carry tokens.
fn duplicate_endpoint_warnings(transport: &str, endpoints: &[EndpointConfig]) -> Vec<String> {
    // The transports drop the fragment and a trailing slash of the path.
    let server = |endpoint: &EndpointConfig| {
        url::Url::parse(&endpoint.url).ok().map(|url| {
            (
                url.scheme().to_string(),
                url.host_str().map(str::to_string),
                url.port_or_known_default(),
                url.path().trim_end_matches('/').to_string(),
                url.query()
                    .filter(|query| !query.is_empty())
                    .map(str::to_string),
            )
        })
    };
    let servers: Vec<_> = endpoints.iter().map(server).collect();
    let mut warnings = Vec::new();
    for (index, endpoint) in endpoints.iter().enumerate() {
        let Some(this) = &servers[index] else {
            continue;
        };
        if let Some(earlier) = servers[..index]
            .iter()
            .position(|other| other.as_ref() == Some(this))
        {
            warnings.push(format!(
                "[crypto.{transport}] endpoints {:?} and {:?} have the same URL: they are one \
                 server, not a failover set, and the cross-endpoint check compares it with \
                 itself",
                endpoints[earlier].name, endpoint.name
            ));
        }
    }
    warnings
}

fn validate_endpoints(
    transport: &str,
    endpoints: &[EndpointConfig],
    plaintext_scheme: &str,
    tls_scheme: &str,
    has_tls_options: bool,
) -> Result<(), ConfigError> {
    if endpoints.is_empty() {
        return Err(invalid(format!(
            "[crypto.{transport}] needs at least one [[crypto.{transport}.endpoint]]"
        )));
    }
    if !crate::endpoint_limits::fits_control_response(
        endpoints.iter().map(|endpoint| endpoint.name.as_str()),
    ) {
        return Err(invalid(format!(
            "[crypto.{transport}] endpoint names/count exceed the control response budget"
        )));
    }
    let mut names = std::collections::BTreeSet::new();
    for endpoint in endpoints {
        if endpoint.name.is_empty() {
            return Err(invalid(format!(
                "[crypto.{transport}] endpoint with empty name"
            )));
        }
        if !names.insert(endpoint.name.as_str()) {
            return Err(invalid(format!(
                "[crypto.{transport}] endpoint name {:?} is duplicated",
                endpoint.name
            )));
        }
        let (scheme, host) = parse_endpoint_url(&endpoint.url).map_err(|error| match error {
            ConfigError::Invalid(message) => invalid(format!(
                "[crypto.{transport}] endpoint {:?}: {message}",
                endpoint.name
            )),
            other => other,
        })?;
        // The WebSocket handshake parses the original spelling as an HTTP URI.
        if transport == "websocket" && endpoint.url.parse::<http::Uri>().is_err() {
            return Err(invalid(format!(
                "[crypto.websocket] invalid handshake URI for endpoint {:?}",
                endpoint.name
            )));
        }
        if scheme == plaintext_scheme {
            if has_tls_options {
                return Err(invalid(format!(
                    "[crypto.{transport}.tls] requires an encrypted endpoint ({tls_scheme}://)"
                )));
            }
            if !is_loopback_host(&host) {
                return Err(invalid(format!(
                    "endpoint {:?} ({}): plaintext {plaintext_scheme}:// is only allowed to \
                     loopback hosts; block data would cross the network unencrypted (use \
                     {tls_scheme}:// or a local tunnel)",
                    endpoint.name,
                    redacted_url(&endpoint.url)
                )));
            }
        } else if scheme != tls_scheme {
            return Err(invalid(format!(
                "endpoint {:?} ({}): scheme must be {plaintext_scheme} or {tls_scheme}",
                endpoint.name,
                redacted_url(&endpoint.url)
            )));
        }
    }
    Ok(())
}

/// The largest TLS file (a CA bundle, a certificate or HTTP's combined
/// identity PEM) the transports read (`maki_crypto_http::read_tls_file`),
/// and validation admits.
pub const MAX_TLS_FILE_BYTES: u64 = 1 << 20;

fn validate_tls(section: &str, tls: &TlsConfig, host: HostView) -> Result<(), ConfigError> {
    if tls.server_name.is_some() {
        return Err(invalid(format!(
            "[crypto.{section}.tls] server_name is not supported; put the certificate's name \
             in the endpoint url instead"
        )));
    }
    for (field, path) in [
        ("ca_file", &tls.ca_file),
        ("client_cert_file", &tls.client_cert_file),
    ] {
        if let Some(path) = path {
            // Relative paths resolve against the reading process's working
            // directory, not the validating one (BUG-122).
            if !is_absolute_path(path) {
                return Err(invalid(format!(
                    "[crypto.{section}.tls] {field} {path:?} must be an absolute path"
                )));
            }
            if matches!(host, HostView::Lexical) {
                continue;
            }
            // Check the type before opening: opening a FIFO would block.
            let Some(meta) = std::fs::metadata(path).ok().filter(|meta| meta.is_file()) else {
                return Err(invalid(format!(
                    "[crypto.{section}.tls] {field} {path:?} is not readable (missing, or not a regular file)"
                )));
            };
            // The transports refuse a larger file at every attach. Advisory:
            // the file can still change before then.
            if meta.len() > MAX_TLS_FILE_BYTES {
                return Err(invalid(format!(
                    "[crypto.{section}.tls] {field} {path:?} exceeds 1 MiB"
                )));
            }
            std::fs::File::open(path).map_err(|e| {
                invalid(format!(
                    "[crypto.{section}.tls] {field} {path:?} is not readable: {e}"
                ))
            })?;
        }
    }
    if let Some(key) = &tls.client_key {
        validate_credential(key).map_err(located(&format!("[crypto.{section}.tls] client_key")))?;
        if tls.client_cert_file.is_none() {
            return Err(invalid(format!(
                "[crypto.{section}.tls] client_key requires client_cert_file"
            )));
        }
    }
    // HTTP also accepts a combined identity PEM. The newer transports take
    // the certificate and credential-resolved private key as separate inputs.
    if section != "http" && tls.client_cert_file.is_some() && tls.client_key.is_none() {
        return Err(invalid(format!(
            "[crypto.{section}.tls] client_cert_file requires client_key"
        )));
    }
    Ok(())
}

/// Fields the HTTP transport sets itself: the body's framing and the
/// connection's management. hyper respects a `Content-Length` the caller
/// set and cuts the body to it, and `Transfer-Encoding` switches it to
/// chunked framing, so a header table copied from a captured request would
/// break every request. `Host` stays configurable, for virtual hosts.
const HTTP_TRANSPORT_HEADERS: [&str; 7] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "expect",
    "trailer",
];

/// Check field names before resolving credentials or constructing the request.
pub fn check_http_header_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<(), ConfigError> {
    let mut seen = std::collections::HashSet::new();
    for name in names {
        let field = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| invalid("invalid HTTP header name"))?;
        // `HeaderName` is lowercase.
        if HTTP_TRANSPORT_HEADERS.contains(&field.as_str()) {
            return Err(invalid(format!(
                "HTTP header {name:?} is set by the HTTP transport and cannot be configured"
            )));
        }
        if !seen.insert(field) {
            return Err(invalid("duplicate HTTP header name"));
        }
    }
    Ok(())
}

/// Warnings for mapping keys the operation's `type` or layout never reads.
/// They validated before these warnings existed, so they are not refused.
/// Each names its section and keys, never a pointer or encoding value.
fn unused_http_mapping_keys(name: &str, op: &HttpOpConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(body) = op.body.as_ref().filter(|body| body.body_type == "raw") {
        let keys: Vec<&str> = [
            ("fields", !body.fields.is_empty()),
            ("items_path", body.items_path.is_some()),
            ("item_fields", !body.item_fields.is_empty()),
        ]
        .into_iter()
        .filter_map(|(key, set)| set.then_some(key))
        .collect();
        if !keys.is_empty() {
            warnings.push(format!(
                "[crypto.http.{name}.body] type = \"raw\" sends the payload alone, one unit per \
                 request, and ignores {}; remove them or use type = \"json\"",
                keys.join(", ")
            ));
        }
    }
    let batch = op.body.as_ref().is_some_and(BodyConfig::is_batch);
    match &op.response {
        Some(response) if response.response_type == "raw" => {
            let keys: Vec<&str> = [
                ("data_path", response.data_path.is_some()),
                ("encoding", response.encoding.is_some()),
                ("items_path", response.items_path.is_some()),
                ("item_index_path", response.item_index_path.is_some()),
            ]
            .into_iter()
            .filter_map(|(key, set)| set.then_some(key))
            .collect();
            if !keys.is_empty() {
                let echo = if response.item_index_path.is_some() {
                    ", so no unit echo is checked"
                } else {
                    ""
                };
                warnings.push(format!(
                    "[crypto.http.{name}.response] type = \"raw\" reads the whole response as \
                     the payload and ignores {}{echo}; remove them or use type = \"json\"",
                    keys.join(", ")
                ));
            }
        }
        Some(response) if !batch && response.items_path.is_some() => {
            warnings.push(format!(
                "[crypto.http.{name}.response] items_path is ignored: without a \
                 [crypto.http.{name}.body] items_path each request carries one unit and its \
                 response is read as that unit's result; remove it"
            ));
        }
        _ => {}
    }
    warnings
}

fn validate_http_op(name: &str, op: &HttpOpConfig) -> Result<(), ConfigError> {
    if !["POST", "PUT"].contains(&op.method.to_ascii_uppercase().as_str()) {
        return Err(invalid(format!(
            "[crypto.http.{name}] method {:?} must be POST or PUT",
            op.method
        )));
    }
    // Never quote the path: like an endpoint URL it can carry path or
    // query tokens, and validation errors reach stderr and the journal.
    check_http_operation_path(&op.path)
        .map_err(|reason| invalid(format!("[crypto.http.{name}] path {reason}")))?;
    let headers = format!("[crypto.http.{name}.headers]");
    check_http_header_names(op.headers.keys().map(String::as_str)).map_err(located(&headers))?;
    for value in op.headers.values() {
        if let HeaderValue::Credential(c) = value {
            validate_credential(c).map_err(located(&headers))?;
        }
    }
    let body_is_batch = op.body.as_ref().is_some_and(BodyConfig::is_batch);
    let mut mapping = None;
    if let Some(body) = &op.body {
        match body.body_type.as_str() {
            "json" => mapping = Some(body.request_mapping(name)?),
            "text" => {
                body.text_encoding(name)?;
            }
            "raw" if body.encoding.is_some() => {
                return Err(invalid(format!(
                    "[crypto.http.{name}.body] type = \"raw\" sends the payload's own bytes and \
                     takes no encoding; use type = \"text\" to send it encoded"
                )));
            }
            "raw" => {}
            other => {
                return Err(invalid(format!(
                    "[crypto.http.{name}.body] type {other:?} must be json, raw or text"
                )));
            }
        }
    }
    if let Some(response) = &op.response {
        match response.response_type.as_str() {
            "json" | "raw" => {}
            "text" if body_is_batch => {
                return Err(invalid(format!(
                    "[crypto.http.{name}.response] a batch requires type = \"json\": a text \
                     response carries one unit"
                )));
            }
            "text" => {
                response.text_encoding(name)?;
            }
            other => {
                return Err(invalid(format!(
                    "[crypto.http.{name}.response] type {other:?} must be json, raw or text"
                )));
            }
        }
        if !body_is_batch
            && response.response_type == "json"
            && response.item_index_path.is_some()
            && !mapping.as_ref().is_some_and(|mapping| {
                mapping
                    .per_item_fields()
                    .iter()
                    .any(|(_, source)| *source == HttpFieldSource::UnitIndex)
            })
        {
            return Err(invalid(format!("[crypto.http.{name}] item_index_path requires a request field with source = unit_index")));
        }
        if body_is_batch {
            if response.items_path.is_none() {
                return Err(invalid(format!(
                    "[crypto.http.{name}.response] batch layout requires items_path"
                )));
            }
            if response.item_index_path.is_none() {
                return Err(invalid(format!(
                    "[crypto.http.{name}.response] batch layout requires item_index_path: \
                     every batch element must echo its unit index so reordered, duplicated \
                     or dropped items are detected"
                )));
            }
        }
    } else if body_is_batch {
        return Err(invalid(format!(
            "[crypto.http.{name}] batch layout requires a [crypto.http.{name}.response] mapping"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------- settings and provider sections
// Every runtime setting (review M-013) and each provider's sections (review
// M-013/M-014/M-015).

impl VolumeConfig {
    /// Cross-field checks for every numeric, duration, and enumerated
    /// setting the runtime consumes (review M-013): a zero count would park
    /// a semaphore forever, a NaN rate would panic in `Duration::from_secs_f64`,
    /// and an inverted range would silently disable a bound.
    fn validate_settings(&self, host: HostView) -> Result<(), ConfigError> {
        self.validate_admission_limits()?;
        self.validate_retry_settings()?;
        self.validate_batch()?;
        let mode = self.crypto.capabilities.mode.as_str();
        if mode != "declared" {
            return Err(invalid(format!(
                "crypto.capabilities.mode {mode:?} is unsupported; use declared (capability discovery is not implemented)"
            )));
        }
        if let Some(t) = &self.crypto.max_operation_time {
            if t.0.is_zero() {
                return Err(invalid("crypto.max_operation_time must be positive"));
            }
        }

        self.validate_cache()?;
        self.validate_nbd_io()?;
        self.validate_runtime_paths(host)?;
        self.validate_security()?;
        Ok(())
    }

    /// The admission limits: positive, and representable by the semaphores
    /// that enforce them.
    fn validate_admission_limits(&self) -> Result<(), ConfigError> {
        let l = &self.limits;
        // Keep both budgets representable by Tokio on this target. Byte
        // budgets also retain DualSemaphore's per-acquire ceiling.
        let max_permits = tokio::sync::Semaphore::MAX_PERMITS as u64;
        let count_capacity = max_permits;
        let byte_capacity = max_permits.min(MAX_ADMISSION_BYTES);
        for (name, value, capacity) in [
            (
                "limits.max_active_callbacks",
                l.max_active_callbacks as u64,
                count_capacity,
            ),
            (
                "limits.max_pending_crypto_items",
                l.max_pending_crypto_items as u64,
                count_capacity,
            ),
            (
                "limits.max_crypto_inflight_batches",
                l.max_crypto_inflight_batches as u64,
                count_capacity,
            ),
            (
                "limits.max_inflight_per_endpoint",
                l.max_inflight_per_endpoint as u64,
                count_capacity,
            ),
            (
                "limits.max_plaintext_bytes",
                l.max_plaintext_bytes.0,
                byte_capacity,
            ),
            (
                "limits.max_ciphertext_bytes",
                l.max_ciphertext_bytes.0,
                byte_capacity,
            ),
            (
                "limits.max_pending_crypto_bytes",
                l.max_pending_crypto_bytes.0,
                byte_capacity,
            ),
            (
                "limits.max_crypto_inflight_bytes",
                l.max_crypto_inflight_bytes.0,
                byte_capacity,
            ),
            (
                "limits.max_inflight_bytes_per_endpoint",
                l.max_inflight_bytes_per_endpoint.0,
                byte_capacity,
            ),
        ] {
            if value == 0 {
                return Err(invalid(format!("{name} must be positive")));
            }
            if value > capacity {
                return Err(invalid(format!(
                    "{name} ({value}) exceeds the admission capacity of {capacity}"
                )));
            }
        }
        if l.max_ciphertext_bytes.0 < l.max_plaintext_bytes.0 {
            return Err(invalid(
                "limits.max_ciphertext_bytes must be at least limits.max_plaintext_bytes",
            ));
        }
        Ok(())
    }

    /// Retry delays, the retry budget and the circuit breaker.
    fn validate_retry_settings(&self) -> Result<(), ConfigError> {
        let r = &self.crypto.retry;
        if r.strategy != "exponential-full-jitter" {
            return Err(invalid(format!(
                "crypto.retry.strategy {:?} is not supported (exponential-full-jitter)",
                r.strategy
            )));
        }
        if r.initial_delay.0.is_zero() {
            return Err(invalid("crypto.retry.initial_delay must be positive"));
        }
        if r.max_delay.0 < r.initial_delay.0 {
            return Err(invalid(
                "crypto.retry.max_delay must be at least initial_delay",
            ));
        }

        let b = &self.crypto.retry_budget;
        if !b.retry_ratio.is_finite() || b.retry_ratio < 0.0 {
            return Err(invalid(
                "crypto.retry_budget.retry_ratio must be a finite, non-negative number",
            ));
        }
        if b.burst == 0 {
            return Err(invalid("crypto.retry_budget.burst must be positive"));
        }
        let probe = b.minimum_probe_rate.0;
        if !probe.is_finite()
            || probe <= 0.0
            || probe > 1000.0
            || std::time::Duration::try_from_secs_f64(1.0 / probe).is_err()
        {
            return Err(invalid(
                "crypto.retry_budget.minimum_probe_rate must be within (0, 1000]/s with a finite, representable probe interval",
            ));
        }

        let c = &self.crypto.circuit_breaker;
        if c.failure_threshold == 0 || c.half_open_max_requests == 0 || c.success_threshold == 0 {
            return Err(invalid(
                "crypto.circuit_breaker thresholds and half_open_max_requests must be positive",
            ));
        }
        if c.open_initial.0.is_zero() {
            return Err(invalid(
                "crypto.circuit_breaker.open_initial must be positive",
            ));
        }
        if c.open_max.0 < c.open_initial.0 {
            return Err(invalid(
                "crypto.circuit_breaker.open_max must be at least open_initial",
            ));
        }

        Ok(())
    }

    /// `[crypto.batch]`, and for a remote provider the budgets that must hold
    /// a full batch.
    fn validate_batch(&self) -> Result<(), ConfigError> {
        let bt = &self.crypto.batch;
        let unit = u64::from(self.provider_plaintext_size()?);
        if bt.max_items == 0 {
            return Err(invalid("crypto.batch.max_items must be positive"));
        }
        if bt.target_items == 0 || bt.target_items > bt.max_items {
            return Err(invalid(
                "crypto.batch.target_items must be within 1..=max_items",
            ));
        }
        if bt.target_bytes.0 == 0 || bt.target_bytes.0 > bt.max_bytes.0 {
            return Err(invalid(
                "crypto.batch.target_bytes must be within 1..=max_bytes",
            ));
        }
        // `[crypto.batch]`, the pending bounds and the in-flight byte budgets
        // size what the batch scheduler and the endpoint dispatcher send to
        // a remote provider. A local (or the fake) provider is called
        // directly and the engine splits its requests by the provider's own
        // batch capability, so a local volume whose unit exceeds these
        // remote defaults must not be refused for them.
        if self.crypto.provider.starts_with("remote-") {
            self.validate_remote_batch_budgets(unit)?;
        }

        Ok(())
    }

    /// The plaintext cache's budget and lifetime.
    fn validate_cache(&self) -> Result<(), ConfigError> {
        if self.cache.mode == CacheMode::Read {
            if self.cache.max_bytes.0 == 0 {
                return Err(invalid(
                    "cache.max_bytes must be positive when cache.mode = read",
                ));
            }
            // The cache drops an entry larger than its budget, so a budget
            // below one unit holds nothing and every read misses. One unit
            // is a floor, not a promise: an entry is charged by its
            // allocation, which can exceed the unit.
            let unit = self.volume.crypto_unit_size;
            if self.cache.max_bytes.0 < u64::from(unit) {
                return Err(invalid(format!(
                    "cache.max_bytes ({}) must be at least volume.crypto_unit_size ({unit}) \
                     when cache.mode = read: the cache drops every unit larger than its budget",
                    self.cache.max_bytes.0
                )));
            }
            if self.cache.ttl.0.is_zero() {
                return Err(invalid("cache.ttl must be positive when cache.mode = read"));
            }
        }

        Ok(())
    }

    /// The NBD export's thread count and I/O sizes.
    fn validate_nbd_io(&self) -> Result<(), ConfigError> {
        let n = &self.nbd;
        if !(1..=256).contains(&n.threads) {
            return Err(invalid("nbd.threads must be in 1..=256"));
        }
        if let Some(advertised) = n.device_block_size {
            if advertised != self.volume.device_block_size {
                return Err(invalid(format!(
                    "nbd.device_block_size {advertised} must equal volume.device_block_size {} \
                     (the export cannot advertise a block size the volume does not serve)",
                    self.volume.device_block_size
                )));
            }
        }
        let preferred = self.nbd_preferred_io();
        for (name, v) in [
            ("nbd.minimum_io", n.minimum_io as u64),
            ("nbd.preferred_io", preferred as u64),
            ("nbd.maximum_io", n.maximum_io.0),
        ] {
            if v == 0 || !v.is_power_of_two() {
                // The unset default is the crypto unit, which need not be a
                // power of two: name it rather than a key the file lacks.
                if name == "nbd.preferred_io" && n.preferred_io.is_none() {
                    return Err(invalid(format!(
                        "nbd.preferred_io is unset and defaults to volume.crypto_unit_size \
                         {v}, which is not a power of two; set nbd.preferred_io to a power \
                         of two from nbd.minimum_io ({}) to nbd.maximum_io ({})",
                        n.minimum_io, n.maximum_io.0
                    )));
                }
                return Err(invalid(format!(
                    "{name} {v} must be a positive power of two"
                )));
            }
        }
        if n.minimum_io > 65536 {
            return Err(invalid("nbd.minimum_io must not exceed 65536 bytes"));
        }
        // nbdkit's `.block_size` contract: a larger preferred size fails the
        // callback and every NBD handshake. Its 512-byte lower bound follows
        // from device_block_size (at least 512) <= minimum_io <= preferred_io.
        if preferred > NBDKIT_MAX_PREFERRED_IO {
            return Err(invalid(format!(
                "nbd.preferred_io {preferred} must not exceed {NBDKIT_MAX_PREFERRED_IO} bytes \
                 (32 MiB, the largest preferred block size nbdkit accepts)"
            )));
        }
        if n.maximum_io.0 > u32::MAX as u64 {
            return Err(invalid("nbd.maximum_io must fit in the NBD u32 wire field"));
        }
        if (n.minimum_io as u64) < self.volume.device_block_size as u64
            || preferred < n.minimum_io
            || n.maximum_io.0 < preferred as u64
        {
            return Err(invalid(
                "nbd I/O sizes must satisfy device_block_size <= minimum_io <= preferred_io <= maximum_io",
            ));
        }
        if !self
            .volume
            .max_virtual_size
            .0
            .is_multiple_of(u64::from(n.minimum_io))
        {
            return Err(invalid(format!(
                "volume.max_virtual_size {} must be a multiple of nbd.minimum_io {} \
                 so every exported byte is accessible",
                self.volume.max_virtual_size.0, n.minimum_io
            )));
        }
        self.validate_request_bounds(
            n.maximum_io.0.min(self.volume.max_virtual_size.0),
            u64::from(n.minimum_io),
            self.volume.max_virtual_size.0,
        )?;

        Ok(())
    }

    /// The control and NBD socket paths and the local key file, each of
    /// which must name a place of its own, apart from the backing root's and
    /// the local witness's layout; and the control socket's group.
    fn validate_runtime_paths(&self, host: HostView) -> Result<(), ConfigError> {
        // Socket paths are resolved by nbdkit and the helper against *their*
        // working directories: only an absolute path names one place.
        for (name, socket) in [
            ("control.socket", &self.control.socket),
            ("nbd.socket", &self.nbd.socket),
        ] {
            if let Some(socket) = socket {
                if socket.trim().is_empty() || !is_absolute_path(socket) {
                    return Err(invalid(format!(
                        "{name} {socket:?} must be an absolute path"
                    )));
                }
                // Path::file_name normalizes trailing slashes and "/.", but a
                // socket cannot bind to a path that requires a directory.
                if matches!(
                    socket.rsplit(std::path::is_separator).next(),
                    Some("" | "." | "..")
                ) {
                    return Err(invalid(format!("{name} must end with a socket filename")));
                }
                #[cfg(unix)]
                if socket.contains('\0')
                    || std::os::unix::net::SocketAddr::from_pathname(socket).is_err()
                {
                    return Err(invalid(format!(
                        "{name} is not a usable Unix socket pathname"
                    )));
                }
            }
        }
        // Binding the control socket reclaims a dead socket at its path, so
        // it must never share one with the NBD export socket. Compare the
        // effective paths (defaults included) component-wise, so `a//b` and
        // `a/./b` name the same file.
        let control_socket = self.control_socket_path();
        let nbd_socket = self.nbd_socket_path();
        let control = host.resolve(control_socket.as_ref());
        let nbd = host.resolve(nbd_socket.as_ref());
        if control.starts_with(&nbd) || nbd.starts_with(&control) {
            return Err(invalid(format!(
                "control.socket {control_socket:?} and nbd.socket {nbd_socket:?} require separate socket filenames"
            )));
        }
        if matches!(host, HostView::Live) {
            for (field, path) in [("control.socket", &control), ("nbd.socket", &nbd)] {
                if path.is_dir() {
                    return Err(invalid(format!("{field} names a directory")));
                }
            }
        }
        let root = host.resolve(self.backing.root.as_ref());
        for (field, key) in self.metadata_key_refs() {
            if key.source == "file" {
                let file = host.resolve(key.name.as_ref());
                if file.starts_with(&root) || root.starts_with(&file) {
                    return Err(invalid(format!("{field} must be outside backing.root")));
                }
                if [&control, &nbd]
                    .iter()
                    .any(|socket| file.starts_with(socket) || socket.starts_with(&file))
                {
                    return Err(invalid(format!(
                        "{field} conflicts with a configured socket path"
                    )));
                }
            }
        }
        let witness = self
            .backing
            .rollback_protection
            .as_ref()
            .filter(|rollback| rollback.remote.is_none())
            .map(|rollback| host.resolve(rollback.witness_root.as_ref()));
        // Creation records the local AES key identity before the daemon reads
        // the file. Its path must remain available after backing initialization.
        let key = self
            .crypto
            .key
            .as_ref()
            .filter(|key| {
                key.source == "file"
                    && matches!(
                        self.crypto.provider.as_str(),
                        "local-aes-gcm-siv" | "local-aes-xts"
                    )
            })
            .map(|key| host.resolve(key.name.as_ref()));
        if key.as_ref().is_some_and(|key| {
            [&control, &nbd]
                .iter()
                .any(|socket| key.starts_with(socket) || socket.starts_with(key))
        }) {
            return Err(invalid(
                "crypto.key conflicts with a configured socket path",
            ));
        }
        for (name, file) in [("control.socket", control), ("nbd.socket", nbd)]
            .into_iter()
            .chain(key.map(|file| ("crypto.key", file)))
        {
            if file_conflicts_with_backing(&file, &root, &self.backing) {
                return Err(invalid(format!(
                    "{name} conflicts with the backing.root layout"
                )));
            }
            if witness.as_ref().is_some_and(|dir| {
                dir.starts_with(&file)
                    || file
                        .strip_prefix(dir)
                        .is_ok_and(maki_backing::witness::FileWitness::reserves_path)
            }) {
                return Err(invalid(format!(
                    "{name} conflicts with the local witness layout"
                )));
            }
        }
        if let Some(group) = &self.control.group {
            if group.trim().is_empty() || group.contains('\0') {
                return Err(invalid("control.group must not be empty or contain NUL"));
            }
        }
        Ok(())
    }

    /// `[security]`, and the cache's memory locking that depends on it.
    fn validate_security(&self) -> Result<(), ConfigError> {
        let lock = self.security.lock_mode()?;
        if self.security.madv_dontdump && !self.security.disable_core_dump {
            return Err(invalid(
                "security.madv_dontdump is honoured through disable_core_dump (a non-dumpable \
                 process writes no core); enable disable_core_dump or set madv_dontdump = false",
            ));
        }
        if self.cache.lock_memory && lock == MemoryLockMode::Off {
            return Err(invalid(
                "cache.lock_memory requires security.memory_lock_mode = secure-buffers or all \
                 (cache plaintext lives in secret buffers)",
            ));
        }
        if let Some(budget) = &self.security.memory_budget {
            if budget.max_bytes.0 == 0
                || budget.startup_headroom_bytes.0 == 0
                || budget.startup_headroom_bytes.0 >= budget.max_bytes.0
            {
                return Err(invalid(
                    "security.memory_budget requires 0 < startup_headroom_bytes < max_bytes",
                ));
            }
            if (lock == MemoryLockMode::Off && budget.required_memlock_bytes.0 != 0)
                || (lock != MemoryLockMode::Off && budget.required_memlock_bytes.0 == 0)
                || (lock == MemoryLockMode::All && budget.required_memlock_bytes < budget.max_bytes)
            {
                return Err(invalid("security.memory_budget.required_memlock_bytes must be zero for off, positive for secure-buffers, and at least max_bytes for all"));
            }
        }
        Ok(())
    }

    /// The remote provider's batch against the scheduler's pending bounds
    /// and the dispatcher's in-flight byte budgets.
    fn validate_remote_batch_budgets(&self, unit: u64) -> Result<(), ConfigError> {
        let l = &self.limits;
        let bt = &self.crypto.batch;
        if bt.max_bytes.0 < unit {
            return Err(invalid(format!(
                "crypto.batch.max_bytes must hold at least one provider plaintext unit ({unit} bytes)"
            )));
        }
        // The batch scheduler admits a request as one whole group (it never
        // splits): a lane's pending capacity must cover the largest batch, or
        // a full batch could never be admitted and the scheduler would reject
        // otherwise-valid requests at runtime (review R04). Both lanes share
        // `max_pending_crypto_items`; the encrypt lane's pending bytes are
        // `max_pending_crypto_bytes` and the decrypt lane's are
        // `max_ciphertext_bytes` (see `daemon::scheduler_config`).
        if (l.max_pending_crypto_items as u64) < bt.max_items as u64 {
            return Err(invalid(format!(
                "limits.max_pending_crypto_items ({}) must be at least crypto.batch.max_items ({}) \
                 so a full batch can be admitted",
                l.max_pending_crypto_items, bt.max_items
            )));
        }
        if l.max_pending_crypto_bytes.0 < bt.max_bytes.0 {
            return Err(invalid(format!(
                "limits.max_pending_crypto_bytes ({}) must be at least crypto.batch.max_bytes ({}) \
                 so the encrypt lane can admit a full batch",
                l.max_pending_crypto_bytes.0, bt.max_bytes.0
            )));
        }
        // Batch bytes are provider plaintext bytes. The ciphertext queue and
        // RPC admission hold ciphertext, including the provider's declared
        // maximum overhead. Both item and byte limits bound a full batch,
        // and a per-item HTTP mapping sends one unit per request: the
        // provider reports `effective_batch_max_items`, which also bounds
        // each request the engine hands the scheduler.
        let batch_units = u64::from(self.effective_batch_max_items()).min(bt.max_bytes.0 / unit);
        let ciphertext_batch = batch_units
            .checked_mul(u64::from(self.crypto.capabilities.max_ciphertext_size))
            .ok_or_else(|| invalid("maximum ciphertext batch size overflows u64"))?;
        for (name, budget) in [
            ("limits.max_ciphertext_bytes", l.max_ciphertext_bytes.0),
            (
                "limits.max_crypto_inflight_bytes",
                l.max_crypto_inflight_bytes.0,
            ),
            (
                "limits.max_inflight_bytes_per_endpoint",
                l.max_inflight_bytes_per_endpoint.0,
            ),
        ] {
            if budget < ciphertext_batch {
                return Err(invalid(format!(
                    "{name} ({budget}) must hold the maximum ciphertext batch \
                     ({ciphertext_batch} bytes for {batch_units} units)"
                )));
            }
        }
        Ok(())
    }

    /// Provider-specific requirements (review M-013/M-014/M-015): every
    /// section the selected provider needs must be present and complete,
    /// sections it cannot use must be absent, endpoints must parse, and a
    /// plaintext transport may only talk to loopback.
    fn validate_provider_sections(&self, host: HostView) -> Result<(), ConfigError> {
        let provider = self.crypto.provider.as_str();
        let crypto = &self.crypto;
        let unused = |section: &str, present: bool| -> Result<(), ConfigError> {
            if present {
                Err(invalid(format!(
                    "[crypto.{section}] is not used by provider {provider:?}; remove it"
                )))
            } else {
                Ok(())
            }
        };
        match provider {
            "local-aes-gcm-siv" | "local-aes-xts" => {
                if crypto.key.is_none() {
                    return Err(invalid(format!(
                        "provider {provider:?} requires [crypto].key = {{ source, name }}"
                    )));
                }
                unused("http", crypto.http.is_some())?;
                unused("websocket", crypto.websocket.is_some())?;
                unused("grpc", crypto.grpc.is_some())?;
            }
            "fake" => {
                unused("http", crypto.http.is_some())?;
                unused("websocket", crypto.websocket.is_some())?;
                unused("grpc", crypto.grpc.is_some())?;
            }
            "remote-http" => {
                if crypto.key.is_some() {
                    return Err(invalid("[crypto].key is only used by local providers"));
                }
                unused("websocket", crypto.websocket.is_some())?;
                unused("grpc", crypto.grpc.is_some())?;
                self.validate_http_provider(host)?;
            }
            "remote-websocket" => {
                if crypto.key.is_some() {
                    return Err(invalid("[crypto].key is only used by local providers"));
                }
                unused("http", crypto.http.is_some())?;
                unused("grpc", crypto.grpc.is_some())?;
                self.validate_websocket_provider(host)?;
            }
            "remote-grpc" => {
                if crypto.key.is_some() {
                    return Err(invalid("[crypto].key is only used by local providers"));
                }
                unused("http", crypto.http.is_some())?;
                unused("websocket", crypto.websocket.is_some())?;
                self.validate_grpc_provider(host)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// `[crypto.http]` for the `remote-http` provider.
    fn validate_http_provider(&self, host: HostView) -> Result<(), ConfigError> {
        let crypto = &self.crypto;
        let http = crypto
            .http
            .as_ref()
            .ok_or_else(|| invalid("provider \"remote-http\" requires [crypto.http]"))?;
        validate_endpoints("http", &http.endpoint, "http", "https", http.tls.is_some())?;
        let encrypt = http
            .encrypt
            .as_ref()
            .ok_or_else(|| invalid("provider \"remote-http\" requires [crypto.http.encrypt]"))?;
        let decrypt = http
            .decrypt
            .as_ref()
            .ok_or_else(|| invalid("provider \"remote-http\" requires [crypto.http.decrypt]"))?;
        validate_http_op("encrypt", encrypt)?;
        validate_http_op("decrypt", decrypt)?;
        // A provider can only bind ciphertext to a context it
        // receives: a declared context binding needs every context
        // field on the wire, or the attach self-test's probes fail
        // late with a confusing "decrypts to the original plaintext"
        // (R3-006). WebSocket and gRPC always send all three, and
        // the unit index of every item.
        if crypto.capabilities.context_binding != "none" {
            for (name, op) in [("encrypt", encrypt), ("decrypt", decrypt)] {
                // Only mappings that reach the wire count: a raw or text
                // body sends the payload alone, item_fields are sent only
                // inside a batch (BUG-093), and pointers that would
                // replace a counted field were refused above.
                let mapping = match op.body.as_ref().filter(|b| b.body_type == "json") {
                    Some(body) => Some(body.request_mapping(name)?),
                    None => None,
                };
                let sent: Vec<&HttpFieldSource> = mapping
                    .iter()
                    .flat_map(HttpRequestMapping::sent_fields)
                    .map(|(_, source)| source)
                    .collect();
                for (required, label) in [
                    (HttpFieldSource::VolumeId, "volume_id"),
                    (HttpFieldSource::CompatibilityId, "compatibility_id"),
                    (HttpFieldSource::FormatVersion, "format_version"),
                ] {
                    if !sent.contains(&&required) {
                        return Err(invalid(format!(
                            "[crypto.http.{name}.body]: capabilities.context_binding = \
                             {:?} but no field has source = {label:?}; a provider \
                             cannot bind ciphertext to a context it never receives",
                            crypto.capabilities.context_binding
                        )));
                    }
                }
                // The attach self-test also moves a ciphertext to
                // another unit index. Only per-item fields carry it:
                // top-level fields of a batch belong to no item.
                let unit_per_item = mapping.as_ref().is_some_and(|m| {
                    m.per_item_fields()
                        .iter()
                        .any(|(_, source)| *source == HttpFieldSource::UnitIndex)
                });
                if !unit_per_item {
                    return Err(invalid(format!(
                        "[crypto.http.{name}.body]: capabilities.context_binding = {:?} \
                         but no per-item field has source = \"unit_index\" (in fields \
                         of a per-item body, in item_fields of a batch); the attach \
                         self-test refuses a binding that ignores the unit index",
                        crypto.capabilities.context_binding
                    )));
                }
            }
        }
        if let Some(tls) = &http.tls {
            validate_tls("http", tls, host)?;
        }
        if let Some(t) = &http.timeout {
            if t.0.is_zero() {
                return Err(invalid("[crypto.http] timeout must be positive"));
            }
        }
        let limit = http.response_byte_limit()? as u64;
        for (name, op, is_encrypt) in [("encrypt", encrypt, true), ("decrypt", decrypt, false)] {
            let encoded = self
                .http_response_bound(op, is_encrypt)
                .map_err(located(&format!("[crypto.http.{name}.response]")))?;
            if encoded > limit {
                return Err(invalid(format!(
                    "[crypto.http] max_response_bytes {limit} cannot carry a full {name} \
                     response ({encoded} serialized bytes); lower crypto.batch.max_items \
                     or crypto.batch.max_bytes, or raise max_response_bytes"
                )));
            }
        }
        Ok(())
    }

    /// `[crypto.websocket]` for the `remote-websocket` provider.
    fn validate_websocket_provider(&self, host: HostView) -> Result<(), ConfigError> {
        let crypto = &self.crypto;
        let ws = crypto
            .websocket
            .as_ref()
            .ok_or_else(|| invalid("provider \"remote-websocket\" requires [crypto.websocket]"))?;
        if let Some(tls) = &ws.tls {
            validate_tls("websocket", tls, host)?;
        }
        validate_endpoints("websocket", &ws.endpoint, "ws", "wss", ws.tls.is_some())?;
        if ws.timeout.is_some_and(|t| t.0.is_zero()) {
            return Err(invalid("[crypto.websocket] timeout must be positive"));
        }
        let frame = ws.frame_byte_limit()? as u64;
        let encoded = self.websocket_frame_bound()?;
        if encoded > frame {
            return Err(invalid(format!(
                "[crypto.websocket] max_frame_bytes {frame} cannot carry a full \
                 crypto batch ({encoded} serialized bytes); lower \
                 crypto.batch.max_items or crypto.batch.max_bytes, or raise \
                 max_frame_bytes"
            )));
        }
        Ok(())
    }

    /// `[crypto.grpc]` for the `remote-grpc` provider.
    fn validate_grpc_provider(&self, host: HostView) -> Result<(), ConfigError> {
        let crypto = &self.crypto;
        let grpc = crypto
            .grpc
            .as_ref()
            .ok_or_else(|| invalid("provider \"remote-grpc\" requires [crypto.grpc]"))?;
        if let Some(tls) = &grpc.tls {
            validate_tls("grpc", tls, host)?;
        }
        validate_endpoints("grpc", &grpc.endpoint, "http", "https", grpc.tls.is_some())?;
        for (field, path) in [
            (
                "encrypt_path",
                grpc.encrypt_path
                    .as_deref()
                    .unwrap_or(DEFAULT_GRPC_ENCRYPT_PATH),
            ),
            (
                "decrypt_path",
                grpc.decrypt_path
                    .as_deref()
                    .unwrap_or(DEFAULT_GRPC_DECRYPT_PATH),
            ),
        ] {
            for endpoint in &grpc.endpoint {
                grpc_request_path(&endpoint.url, path)
                    .map_err(|reason| invalid(format!("[crypto.grpc] {field} {reason}")))?;
            }
        }
        if grpc.timeout.is_some_and(|t| t.0.is_zero()) {
            return Err(invalid("[crypto.grpc] timeout must be positive"));
        }
        check_grpc_metadata_keys(grpc.metadata.keys().map(String::as_str))
            .map_err(located("[crypto.grpc.metadata]"))?;
        for value in grpc.metadata.values() {
            if let HeaderValue::Credential(c) = value {
                validate_credential(c).map_err(located("[crypto.grpc.metadata]"))?;
            }
        }
        let message = grpc.message_byte_limit()? as u64;
        let wire = self.grpc_message_bound()?;
        if wire > message {
            return Err(invalid(format!(
                "[crypto.grpc] max_message_bytes {message} cannot carry a full \
                 crypto batch ({wire} serialized bytes); lower crypto.batch.max_items or \
                 crypto.batch.max_bytes, or raise max_message_bytes"
            )));
        }
        Ok(())
    }
}
