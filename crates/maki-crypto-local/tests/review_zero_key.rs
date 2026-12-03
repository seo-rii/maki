//! A key file of the right length that holds only zero bytes is a placeholder
//! nobody wrote a key into: `truncate -s 32`, `fallocate`, or a template's
//! 64 `0` characters, which hex-decode to the same 32 zero bytes. Zero bytes
//! are not whitespace, so the blank-credential rule lets them through, and
//! the AES-256-GCM-SIV provider accepted them as a key: a volume created with
//! such a file was encrypted under a key anyone can guess, with every
//! self-test passing. The AES-256-XTS provider refused a 64-byte zero key only
//! because its halves are identical. Both refuse all-zero key material where
//! the key is interpreted, XTS per half, with a message of their own.

use maki_crypto::CryptoError;
use maki_crypto_local::keysource::{FileKeySource, KeySource, MapKeySource};
use maki_crypto_local::{AesGcmSivProvider, AesXtsProvider};

const UNIT: u32 = 4096;

fn assert_zero_key_refused(what: &str, name: &str, result: Result<impl Sized, CryptoError>) {
    let Err(error) = result else {
        panic!("{what}: an all-zero key {name:?} was accepted");
    };
    let CryptoError::ProviderFatal(message) = &error else {
        panic!("{what}: {error:?}");
    };
    assert!(message.contains(name), "{what}: {message}");
    assert!(message.contains("all zero"), "{what}: {message}");
}

fn gcm(keys: &dyn KeySource, name: &str) -> Result<AesGcmSivProvider, CryptoError> {
    AesGcmSivProvider::new(keys, name, UNIT, "profile")
}

fn xts(keys: &dyn KeySource, name: &str) -> Result<AesXtsProvider, CryptoError> {
    AesXtsProvider::new(keys, name, UNIT, "profile")
}

#[test]
fn an_all_zero_gcm_siv_key_is_refused() {
    let mut keys = MapKeySource::new();
    keys.insert("zero", vec![0; 32]);
    assert_zero_key_refused("gcm-siv", "zero", gcm(&keys, "zero"));
    // Control: one non-zero byte anywhere makes it key material.
    for position in [0, 31] {
        let mut key = vec![0; 32];
        key[position] = 1;
        keys.insert("almost", key);
        gcm(&keys, "almost").unwrap();
    }
}

#[test]
fn an_xts_key_with_an_all_zero_half_is_refused() {
    let mut keys = MapKeySource::new();
    let half: Vec<u8> = (1..=32u8).collect();
    for (name, key) in [
        ("zero", vec![0; 64]),
        ("zero-data", [vec![0; 32], half.clone()].concat()),
        ("zero-tweak", [half.clone(), vec![0; 32]].concat()),
    ] {
        keys.insert(name, key);
        assert_zero_key_refused("xts", name, xts(&keys, name));
    }
    // Control: a non-zero byte in each half makes them key material.
    let mut key = vec![0; 64];
    key[0] = 1;
    key[63] = 2;
    keys.insert("sparse", key);
    xts(&keys, "sparse").unwrap();
}

fn write_key(dir: &std::path::Path, name: &str, content: &[u8]) {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn a_zero_filled_or_all_zero_hex_key_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for (name, gcm_content, xts_content) in [
        ("raw", vec![0u8; 32], vec![0u8; 64]),
        ("hex", b"0".repeat(64), b"0".repeat(128)),
        ("hex-line", [b"0".repeat(64), b"\n".to_vec()].concat(), {
            [b"0".repeat(128), b"\n".to_vec()].concat()
        }),
    ] {
        let gcm_name = format!("gcm-{name}");
        let xts_name = format!("xts-{name}");
        write_key(dir.path(), &gcm_name, &gcm_content);
        write_key(dir.path(), &xts_name, &xts_content);
        let keys = FileKeySource::new(dir.path());
        assert_eq!(keys.load(&gcm_name).unwrap().expose(), &[0u8; 32][..]);
        assert_zero_key_refused("gcm-siv file", &gcm_name, gcm(&keys, &gcm_name));
        assert_zero_key_refused("xts file", &xts_name, xts(&keys, &xts_name));
    }
}
