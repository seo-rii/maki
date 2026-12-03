//! The rules every remote transport (HTTP, WebSocket, gRPC) shares, kept in
//! one place so that the copies cannot drift apart again: the walk down an
//! error chain that looks inside each `io::Error` (AUD-215 was a transport
//! whose walk was shallower), the refusal reason tokens and the delay before
//! the other address family is dialed.

use std::time::Duration;

use maki_crypto::error::causes;
use maki_crypto::remote::{refusal_reason, unbracketed_host, OTHER_FAMILY_DELAY};
use maki_crypto::{ContextField, CryptoError};

#[derive(Debug)]
struct Marker;

impl std::fmt::Display for Marker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("marker")
    }
}

impl std::error::Error for Marker {}

/// An error whose `source()` is the boxed one.
#[derive(Debug)]
struct Wrapper(Box<dyn std::error::Error + Send + Sync + 'static>);

impl std::fmt::Display for Wrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("wrapper")
    }
}

impl std::error::Error for Wrapper {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.0)
    }
}

fn holds_marker(error: &(dyn std::error::Error + 'static)) -> bool {
    causes(error).any(|cause| cause.is::<Marker>())
}

#[test]
fn the_walk_starts_with_the_error_itself() {
    assert!(holds_marker(&Marker));
    assert_eq!(causes(&Marker).count(), 1);
}

#[test]
fn the_walk_follows_sources() {
    let error = Wrapper(Box::new(Wrapper(Box::new(Marker))));
    assert!(holds_marker(&error));
    assert_eq!(causes(&error).count(), 3);
}

#[test]
fn the_walk_looks_inside_an_io_error_whose_source_skips_its_inner_error() {
    // `io::Error::source()` forwards to the inner error's own source, so an
    // inner error that is the one sought is skipped by `source()` alone.
    let io = std::io::Error::other(Marker);
    assert!(std::error::Error::source(&io).is_none());
    assert!(holds_marker(&io));
    let nested = Wrapper(Box::new(std::io::Error::other(Wrapper(Box::new(
        std::io::Error::other(Marker),
    )))));
    assert!(holds_marker(&nested));
}

#[test]
fn the_walk_finds_nothing_that_is_not_there() {
    let error = Wrapper(Box::new(std::io::Error::other("plain text")));
    assert!(!holds_marker(&error));
}

#[test]
fn the_four_reason_tokens_name_their_errors() {
    assert!(matches!(
        refusal_reason(b"auth-tag-mismatch"),
        Some(CryptoError::Integrity(message))
            if message == "remote crypto provider rejected the authentication tag"
    ));
    assert!(matches!(
        refusal_reason(b"context-mismatch"),
        Some(CryptoError::Integrity(message))
            if message == "remote crypto provider rejected the crypto context"
    ));
    assert!(matches!(
        refusal_reason(b"unsupported-format-version"),
        Some(CryptoError::UnsupportedContext(ContextField::FormatVersion))
    ));
    assert!(matches!(
        refusal_reason(b"unsupported-compatibility-id"),
        Some(CryptoError::UnsupportedContext(
            ContextField::CompatibilityId
        ))
    ));
}

#[test]
fn any_other_token_names_nothing() {
    for token in [
        &b""[..],
        b"AUTH-TAG-MISMATCH",
        b"auth-tag-mismatch ",
        b" context-mismatch",
        b"unsupported-context",
        b"integrity",
        b"auth-tag-mismatch\0",
    ] {
        assert!(refusal_reason(token).is_none(), "{token:?}");
    }
}

#[test]
fn an_ipv6_literal_loses_its_brackets_and_nothing_else_does() {
    assert_eq!(unbracketed_host("[::1]"), "::1");
    assert_eq!(unbracketed_host("::1"), "::1");
    assert_eq!(unbracketed_host("127.0.0.1"), "127.0.0.1");
    assert_eq!(unbracketed_host("localhost"), "localhost");
    assert_eq!(unbracketed_host("[::1"), "[::1");
    assert_eq!(unbracketed_host("::1]"), "::1]");
}

#[test]
fn the_other_family_starts_after_hyper_utils_delay() {
    assert_eq!(OTHER_FAMILY_DELAY, Duration::from_millis(300));
}
