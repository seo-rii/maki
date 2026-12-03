//! `cache.mode = "read"` with `cache.max_bytes` below one crypto unit
//! validated, yet the cache drops every entry larger than its budget, so
//! such a cache held nothing and every read missed. Validation refuses it,
//! naming both values; one unit is accepted (a floor, not a promise that
//! an entry's allocation fits).

use maki_format::config::parse_config;

fn config(unit: u32, cache: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1GiB"
crypto_unit_size = {unit}
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "v1"
key = {{ source = "env", name = "k" }}
[crypto.capabilities]
supported_plaintext_sizes = [{unit}]
max_ciphertext_size = {ciphertext}
[backing]
root = "/x"
[cache]
{cache}
"#,
        ciphertext = unit + 288
    )
}

fn validate(raw: &str) -> Result<(), String> {
    parse_config(raw)
        .map_err(|error| error.to_string())?
        .validate()
        .map_err(|error| error.to_string())
}

#[test]
fn a_read_cache_smaller_than_one_crypto_unit_is_refused() {
    for (unit, max_bytes) in [(4096, 1024), (4096, 4095), (8192, 4096)] {
        let raw = config(unit, &format!("mode = \"read\"\nmax_bytes = {max_bytes}"));
        let error = validate(&raw).expect_err("a cache below one unit validated");
        assert_eq!(
            error,
            format!(
                "config invalid: cache.max_bytes ({max_bytes}) must be at least \
                 volume.crypto_unit_size ({unit}) when cache.mode = read: the cache \
                 drops every unit larger than its budget"
            )
        );
    }
}

#[test]
fn one_crypto_unit_or_a_disabled_cache_validates() {
    validate(&config(4096, "mode = \"read\"\nmax_bytes = 4096")).unwrap();
    validate(&config(8192, "mode = \"read\"\nmax_bytes = 8192")).unwrap();
    // The budget of a disabled cache is never used.
    validate(&config(4096, "mode = \"off\"\nmax_bytes = 1024")).unwrap();
}
