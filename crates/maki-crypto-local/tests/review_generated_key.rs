//! `maki key generate` writes the key of a new local-provider volume. The
//! key must be what the providers accept as stored: 32 raw bytes for
//! AES-256-GCM-SIV, 64 for AES-256-XTS, from the operating system's random
//! source and never the all-zero placeholder the providers refuse.
use maki_crypto_local::keysource::{generate_key, MapKeySource};
use maki_crypto_local::{AesGcmSivProvider, AesXtsProvider};

#[test]
fn a_generated_key_is_accepted_by_the_provider_of_its_length() {
    let mut keys = MapKeySource::new();
    keys.insert("gcm", generate_key(32).unwrap().expose().to_vec());
    keys.insert("xts", generate_key(64).unwrap().expose().to_vec());
    AesGcmSivProvider::new(&keys, "gcm", 4096, "local-aes-gcm-siv-v1")
        .expect("a 32-byte generated key is a GCM-SIV key");
    AesXtsProvider::new(&keys, "xts", 4096, "local-aes-xts-v1")
        .expect("a 64-byte generated key is an XTS key");
}

#[test]
fn generated_keys_have_the_requested_length_and_differ() {
    let first = generate_key(32).unwrap();
    let second = generate_key(32).unwrap();
    assert_eq!(first.len(), 32);
    assert_eq!(second.len(), 32);
    assert_ne!(
        first.expose(),
        second.expose(),
        "two keys from the random source were equal"
    );
    assert!(first.expose().iter().any(|byte| *byte != 0));
}
