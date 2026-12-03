//! An HTTP operation path (`[crypto.http.*] path`) is sent as written or
//! refused. The provider joins it to the endpoint URL with the WHATWG URL
//! parser, which percent-encodes spaces and quotes, drops tabs and line
//! ends, reads `\` as `/` and removes `.` and `..` segments: before this
//! check `/v1/../admin/encrypt` validated and was sent as `/admin/encrypt`.
//! The gRPC method paths follow the same character rule
//! (`review_grpc_method_paths.rs`); an HTTP fragment stays accepted and is
//! not sent, as documented.

use maki_format::config::{check_http_operation_path, parse_config};

fn config(path: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1GiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[[crypto.http.endpoint]]
name = "a"
url = "https://crypto.internal/gateway"
[crypto.http.encrypt]
path = "/encrypt"
[crypto.http.encrypt.response]
data_path = "/ct"
[crypto.http.decrypt]
path = {path:?}
[crypto.http.decrypt.response]
data_path = "/pt"
[backing]
root = "/x"
"#
    )
}

#[test]
fn paths_the_parser_keeps_validate() {
    for path in [
        "/decrypt",
        "/v1/keys/volume-a:decrypt",
        "/v1/de%2Fcrypt",
        "/v1/de%25crypt",
        "/v1/decrypt?mode=x%2Fy&flag",
        "/v1/decrypt?",
        "/v1/decrypt?next=/a/../b",
        "/v1/decrypt#fragment",
        "/v1/de.crypt/..x/x../...",
        "/v1/decrypt/",
        "//v1/decrypt",
        "/~user/$-_.!*'(),;=:@",
    ] {
        check_http_operation_path(path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        parse_config(&config(path))
            .unwrap()
            .validate()
            .unwrap_or_else(|e| panic!("{path:?}: {e}"));
    }
}

#[test]
fn paths_the_parser_would_change_are_refused_without_quoting_them() {
    for (path, reason) in [
        ("decrypt", "start with a slash"),
        ("/v1/de crypt", "RFC 3986"),
        ("/v1/de\tcrypt", "RFC 3986"),
        ("/v1/de\ncrypt", "RFC 3986"),
        ("/v1\\decrypt", "RFC 3986"),
        ("/v1/\"decrypt\"", "RFC 3986"),
        ("/v1/<decrypt>", "RFC 3986"),
        ("/v1/{decrypt}", "RFC 3986"),
        ("/v1/de|crypt", "RFC 3986"),
        ("/v1/décrypt", "RFC 3986"),
        ("/v1/de%zzcrypt", "%XX"),
        ("/v1/decrypt%", "%XX"),
        ("/v1/../admin/decrypt", "segment"),
        ("/v1/./decrypt", "segment"),
        ("/v1/decrypt/..", "segment"),
        ("/v1/decrypt/.", "segment"),
        ("/v1/%2e%2E/decrypt", "segment"),
        ("/v1/.%2e/decrypt", "segment"),
        ("/v1/%2E./decrypt", "segment"),
        ("/v1/%2e/decrypt", "segment"),
        ("/v1/decrypt?name='a'", "query"),
        ("/v1/decrypt?a b", "RFC 3986"),
    ] {
        let error = check_http_operation_path(path).expect_err(path);
        assert!(error.contains(reason), "{path:?}: {error}");
        let message = parse_config(&config(path))
            .unwrap()
            .validate()
            .expect_err(path)
            .to_string();
        assert!(
            message.contains("[crypto.http.decrypt] path") && message.contains(reason),
            "{path:?}: {message}"
        );
        assert!(
            !message.contains("v1"),
            "the path is never quoted: {message}"
        );
    }
}
