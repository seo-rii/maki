//! R5-007: SPEC §9 forbids secrets in ordinary TOML, but the literal check
//! matched only nine exact header names, so vendor credential headers such
//! as `X-Vault-Token`, `X-Goog-Api-Key` or `Ocp-Apim-Subscription-Key`
//! validated as literals. A header or gRPC metadata name that looks like a
//! credential must now use a credential reference, and every credential
//! reference is validated whatever header carries it.

use maki_format::config::parse_config;

fn http_config(name: &str, value: &str) -> String {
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
url = "https://crypto.internal"
[crypto.http.encrypt]
path = "/encrypt"
[crypto.http.encrypt.headers]
"{name}" = {value}
[crypto.http.encrypt.response]
data_path = "/ct"
encoding = "base64"
[crypto.http.decrypt]
path = "/decrypt"
[crypto.http.decrypt.response]
data_path = "/pt"
encoding = "base64"
[backing]
root = "/x"
"#
    )
}

fn grpc_config(name: &str, value: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1GiB"
[crypto]
provider = "remote-grpc"
crypto_compatibility_id = "v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[[crypto.grpc.endpoint]]
name = "primary"
url = "http://127.0.0.1:7000"
[crypto.grpc.metadata]
"{name}" = {value}
[backing]
root = "/x"
"#
    )
}

fn valid(text: &str) -> bool {
    parse_config(text).is_ok_and(|config| config.validate().is_ok())
}

const CREDENTIAL_HEADERS: &[&str] = &[
    "X-Vault-Token",
    "X-Goog-Api-Key",
    "Ocp-Apim-Subscription-Key",
    "X-Amz-Security-Token",
    "X-Access-Token",
    "apikey",
    "X-Auth-Key",
    "X-Session-Id",
    "X-Signature",
    "X-Client-Password",
    "Authorization",
    // A `key` not set apart by `-` or `_`, and names of bearer tokens,
    // JWTs, one-time passwords and passcodes.
    "X-AccessKey",
    "AccessKey",
    "X-AppKey",
    "X-SubscriptionKey",
    "X-LicenseKey",
    "X-MasterKey",
    "X-JWT-Assertion",
    "X-Bearer",
    "X-Otp",
    "Otp",
    "X-Passcode",
];

#[test]
fn credential_like_headers_refuse_literal_values() {
    for name in CREDENTIAL_HEADERS {
        assert!(
            !valid(&http_config(name, "\"s3cr3t\"")),
            "HTTP header {name} accepted a literal secret"
        );
        assert!(
            !valid(&grpc_config(&name.to_lowercase(), "\"s3cr3t\"")),
            "gRPC metadata {name} accepted a literal secret"
        );
        let reference = r#"{ source = "credential", name = "crypto-token" }"#;
        assert!(valid(&http_config(name, reference)), "{name}");
        assert!(
            valid(&grpc_config(&name.to_lowercase(), reference)),
            "{name}"
        );
    }
}

#[test]
fn ordinary_headers_keep_literal_values() {
    for name in [
        "Content-Type",
        "Accept",
        "User-Agent",
        "X-Request-Id",
        "X-Tenant",
        "X-Footprint",
    ] {
        assert!(valid(&http_config(name, "\"plain\"")), "{name}");
    }
    for name in ["accept", "x-request-id", "x-tenant"] {
        assert!(valid(&grpc_config(name, "\"plain\"")), "{name}");
    }
    // Tonic sets these fields itself on unary requests.
    for name in ["content-type", "user-agent"] {
        assert!(!valid(&grpc_config(name, "\"plain\"")), "{name}");
    }
}

#[test]
fn every_credential_reference_is_validated() {
    let bad = r#"{ source = "keyring", name = "crypto-token" }"#;
    assert!(!valid(&http_config("X-Tenant", bad)));
    assert!(!valid(&grpc_config("x-tenant", bad)));
}

#[test]
fn literal_header_values_must_be_sendable() {
    for config in [http_config, grpc_config] {
        for value in [r#""region\nwest""#, r#""region\u0000west""#] {
            let result = parse_config(&config("x-region", value)).unwrap().validate();
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("value") && !error.contains("west"),
                "{error}"
            );
        }
        assert!(valid(&config("x-region", r#""region west""#)));
    }
}

/// A literal that carries an HTTP authorization scheme is a credential
/// whatever header carries it; the refusal never quotes the value.
#[test]
fn literal_values_with_an_authorization_scheme_are_refused() {
    for config in [http_config, grpc_config] {
        for value in [
            r#""Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2ln""#,
            r#""bearer abc""#,
            r#""Basic dXNlcjpwYXNz""#,
            r#""Token abc""#,
            r#""  Bearer abc""#,
            r#""Bearer\tabc""#,
        ] {
            let result = parse_config(&config("x-upstream", value))
                .unwrap()
                .validate();
            let error = result
                .expect_err("a literal credential validated")
                .to_string();
            assert!(error.contains("credential reference"), "{error}");
            assert!(
                !error.contains("abc") && !error.contains("eyJ") && !error.contains("dXNl"),
                "{error}"
            );
        }
        for value in [
            r#""Bearers""#,
            r#""Basically""#,
            r#""Tokens 3""#,
            r#""basic""#,
        ] {
            assert!(valid(&config("x-upstream", value)), "{value}");
        }
    }
}
