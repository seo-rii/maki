//! The v1 envelope and its key separation are part of the storage format.

use std::io::ErrorKind;

use maki_backing::{MetadataCipher, METADATA_OVERHEAD};
use maki_crypto::SecretBuffer;
use maki_crypto_local::metadata::MetadataKey;
use uuid::Uuid;

fn key(len: u8, volume: Option<Uuid>) -> MetadataKey {
    let mut root = SecretBuffer::zeroed(len.into());
    for (byte, i) in root.expose_mut().iter_mut().zip(0..len) {
        *byte = i;
    }
    MetadataKey::new(&root, volume).unwrap()
}

/// Independent vectors from Python cryptography's HKDF(SHA256) and AESGCMSIV,
/// with root bytes 0..32 or 0..64, UUID bytes 0..16 and nonce bytes 0..12.
#[test]
fn metadata_v1_golden_frames() {
    let uuid = Uuid::from_bytes(std::array::from_fn(|i| i as u8));
    for (key, path, offset, hex) in [
        (
            key(32, None),
            "superblock.a",
            0,
            "000102030405060708090a0ba32a16a82da57f65dd16173590483147afbcee9b40e63d9b",
        ),
        (
            key(64, Some(uuid)),
            "data/shard-00000001.dat",
            0x0102_0304_0506_0708,
            "000102030405060708090a0b8535b96032a1711b3c4ec8aeef63bdebfe0baea33f054ded",
        ),
    ] {
        let frame: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(key.unseal(path, offset, &frame).unwrap(), b"metadata");
    }
}

#[test]
fn every_write_draws_a_nonce_and_authenticates_the_entire_frame_and_location() {
    let volume = Some(Uuid::nil());
    let cipher = key(32, volume);
    let path = "checkpoint/state.a";
    let body = b"checkpoint state";
    let frame = cipher.seal(path, 0, body).unwrap();
    assert_eq!(frame.len(), body.len() + METADATA_OVERHEAD);
    let another = cipher.seal(path, 0, body).unwrap();
    assert_ne!(frame[..12], another[..12]);
    assert_eq!(cipher.unseal(path, 0, &frame).unwrap(), body);

    let refused = |result: std::io::Result<Vec<u8>>| {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
    };
    for i in 0..frame.len() {
        let mut changed = frame.clone();
        changed[i] ^= 1;
        refused(cipher.unseal(path, 0, &changed));
        refused(cipher.unseal(path, 0, &frame[..i]));
    }
    refused(cipher.unseal("checkpoint/state.b", 0, &frame));
    refused(cipher.unseal(path, 1, &frame));
    refused(key(32, None).unseal(path, 0, &frame));
    refused(key(32, Some(Uuid::from_u128(1))).unseal(path, 0, &frame));
    refused(key(64, volume).unseal(path, 0, &frame));
}

#[test]
fn bootstrap_and_large_maps_round_trip() {
    for (len, volume) in [(4096, None), (65536, Some(Uuid::nil()))] {
        let cipher = key(32, volume);
        let body = vec![0x35; len];
        let frame = cipher.seal("record", 0, &body).unwrap();
        assert_eq!(cipher.unseal("record", 0, &frame).unwrap(), body);
    }
}

#[test]
fn metadata_keys_refuse_placeholder_and_wrong_length_secrets() {
    for len in [32, 64] {
        assert!(MetadataKey::new(&SecretBuffer::zeroed(len), None).is_err());
    }
    for len in [0, 16, 31, 33, 63, 65] {
        assert!(MetadataKey::new(&SecretBuffer::from_slice(&[1; 65][..len]), None).is_err());
    }
}
