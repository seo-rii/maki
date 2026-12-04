//! BUG-046: endpoint queries must not swallow the operation's path.

#[path = "common/request_capture.rs"]
mod request_capture;
use request_capture::{exchange, Case};

fn check(base_suffix: &str, operation_path: &str, configured_query: bool, expected_target: &str) {
    let observed = exchange(Case {
        base_suffix,
        operation_path,
        method: "POST",
        canonical_method: "POST",
        expected_target,
        configured_query,
        decrypt: false,
    });
    assert!(
        observed.result.is_ok(),
        "wire={} result={:?}",
        observed.request_line,
        observed.result
    );
    assert_eq!(
        observed.request_line,
        format!("POST {expected_target} HTTP/1.1")
    );
}

#[test]
fn operation_path_precedes_base_query_and_keeps_the_path_prefix() {
    check(
        "/gateway?tenant=demo",
        "/encrypt",
        false,
        "/gateway/encrypt?tenant=demo",
    );
}

#[test]
fn base_operation_and_configured_queries_are_appended_in_order() {
    check(
        "/gateway?tenant=demo",
        "/encrypt?mode=x%2Fy",
        true,
        "/gateway/encrypt?tenant=demo&mode=x%2Fy&trace=requested+value",
    );
    check(
        "/gateway?mode=base",
        "/encrypt?mode=operation",
        true,
        "/gateway/encrypt?mode=base&mode=operation&trace=requested+value",
    );
}

#[test]
fn trailing_slash_normalization_affects_only_the_base_path() {
    check("/gateway/", "/encrypt", false, "/gateway/encrypt");
    check(
        "/gateway/?tenant=demo/",
        "/encrypt",
        false,
        "/gateway/encrypt?tenant=demo/",
    );
    check("/", "/encrypt", false, "/encrypt");
}

#[test]
fn escaped_path_and_query_components_preserve_their_encoding() {
    check(
        "/gate%2Fway/?tenant=a%2Fb",
        "/en%2Fcrypt?opt=c%2Fd",
        true,
        "/gate%2Fway/en%2Fcrypt?tenant=a%2Fb&opt=c%2Fd&trace=requested+value",
    );
    check(
        "/gate%3Fway?tenant=a%23b",
        "/en%25crypt",
        false,
        "/gate%3Fway/en%25crypt?tenant=a%23b",
    );
}

#[test]
fn empty_query_and_fragment_components_do_not_change_the_operation_path() {
    check(
        "/gateway?empty=",
        "/encrypt?flag",
        false,
        "/gateway/encrypt?empty=&flag",
    );
    check(
        "/gateway?",
        "/encrypt?mode=demo",
        false,
        "/gateway/encrypt?mode=demo",
    );
    check(
        "/gateway?tenant=demo",
        "/encrypt?",
        true,
        "/gateway/encrypt?tenant=demo&trace=requested+value",
    );
    check(
        "/gateway?tenant=demo#base",
        "/encrypt?mode=run#operation",
        false,
        "/gateway/encrypt?tenant=demo&mode=run",
    );
}

/// The provider applies configuration validation's path rule itself
/// (`maki_format::config::check_http_operation_path`): a caller that skips
/// validation cannot have `/v1/../admin` sent as `/admin`, a space escaped
/// or a backslash read as `/`.
#[test]
fn the_provider_refuses_an_operation_path_the_url_parser_would_change() {
    for path in [
        "/v1/../admin/encrypt",
        "/v1/./encrypt",
        "/v1/%2e%2e/encrypt",
        "/v1/en crypt",
        "/v1\\\\encrypt",
        "/v1/encrypt?name='a'",
    ] {
        let text = format!(
            r#"
config_schema_version = 1
[volume]
name = "audit-http-path"
max_virtual_size = "1MiB"
device_block_size = 512
crypto_unit_size = 512
shard_logical_size = "64KiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "audit-http-path-v1"
[crypto.capabilities]
supported_plaintext_sizes = [512]
max_ciphertext_size = 512
[[crypto.http.endpoint]]
name = "a"
url = "http://127.0.0.1:9/gateway"
[crypto.http.encrypt]
path = "{path}"
[crypto.http.decrypt]
path = "/decrypt"
[backing]
root = "/tmp/unused"
"#
        );
        let config = maki_format::config::parse_config(&text).unwrap();
        assert!(config.validate().is_err(), "{path:?}");
        let error = maki_crypto_http::HttpCryptoProvider::from_config(
            &config,
            "http://127.0.0.1:9/gateway",
            &maki_crypto_local::keysource::MapKeySource::new(),
        )
        .err()
        .unwrap_or_else(|| panic!("{path:?} was accepted"));
        let message = error.to_string();
        assert!(message.contains("operation path"), "{path:?}: {message}");
        assert!(!message.contains("v1"), "never quoted: {message}");
    }
    // The same composition with a path the parser keeps is accepted.
    check(
        "/gateway",
        "/v1/en.crypt/..x",
        false,
        "/gateway/v1/en.crypt/..x",
    );
}
