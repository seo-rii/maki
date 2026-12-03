//! Rules every remote crypto transport (HTTP, WebSocket, gRPC) shares
//! beyond its wire format. Each transport keeps only its own wrapping: the
//! status, header or JSON member that carries a token, and how it dials.

use std::time::Duration;

use crate::{ContextField, CryptoError};

/// The error a provider's refusal reason token names (SPEC §18): the gRPC
/// `maki-crypto-error` metadata value, the HTTP `maki-crypto-error` header
/// on status 422 or the WebSocket error's `reason`. Only these four exact
/// tokens are evidence; any other value names nothing, and the remote
/// message is never shown.
pub fn refusal_reason(token: &[u8]) -> Option<CryptoError> {
    match token {
        b"auth-tag-mismatch" => Some(CryptoError::Integrity(
            "remote crypto provider rejected the authentication tag".into(),
        )),
        b"context-mismatch" => Some(CryptoError::Integrity(
            "remote crypto provider rejected the crypto context".into(),
        )),
        b"unsupported-format-version" => {
            Some(CryptoError::UnsupportedContext(ContextField::FormatVersion))
        }
        b"unsupported-compatibility-id" => Some(CryptoError::UnsupportedContext(
            ContextField::CompatibilityId,
        )),
        _ => None,
    }
}

/// How long the family of the first resolved address has before the other
/// family is dialed: hyper-util's delay, which the HTTP and gRPC
/// connectors keep and the WebSocket dialer follows. Each transport may
/// start the other family sooner when its deadline is near.
pub const OTHER_FAMILY_DELAY: Duration = Duration::from_millis(300);

/// A URI host without the brackets that enclose an IPv6 literal, as a
/// resolver and a TLS server name take it.
pub fn unbracketed_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}
