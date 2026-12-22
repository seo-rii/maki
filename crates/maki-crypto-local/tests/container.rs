//! The container page frame and its key separation are part of the storage
//! format (container format v1).

use std::io::ErrorKind;
use std::sync::Arc;

use maki_backing::{ContainerKeys, PageCipher};
use maki_crypto::SecretBuffer;
use maki_crypto_local::container::LocalContainerKeys;

fn keys(len: u8) -> LocalContainerKeys {
    let bytes: Vec<u8> = (0..len).collect();
    LocalContainerKeys::new(&SecretBuffer::from_slice(&bytes)).unwrap()
}

fn identity() -> [u8; 16] {
    std::array::from_fn(|i| i as u8)
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Independent vectors from Python cryptography's HKDF(SHA256) and
/// AESGCMSIV: secret bytes 0..32 or 0..64, identity bytes 0..16, nonce
/// bytes 0..12.
#[test]
fn container_v1_golden_pages() {
    let cases: [(Arc<dyn PageCipher>, u64, &str); 2] = [
        (
            keys(32).root().unwrap(),
            1,
            "000102030405060708090a0b3cdd04c8ddbe0b8b18ad38478fa302c73d7a1e49681ca9f914",
        ),
        (
            keys(64).pages(&identity()).unwrap(),
            0x0102_0304_0506_0708,
            "000102030405060708090a0b29e0344131f4743840aca6ac7cdb853fbe51e9d7ec36483865",
        ),
    ];
    for (cipher, position, hex) in cases {
        let mut page = unhex(hex);
        cipher.open(position, &mut page).unwrap();
        assert_eq!(&page[12..page.len() - 16], b"container");
    }
}

#[test]
fn a_page_opens_only_whole_in_its_place_and_under_its_own_key() {
    let cipher = keys(32).pages(&identity()).unwrap();
    let mut clear = vec![0x5a; 4096];
    let mut sealed = clear.clone();
    cipher.seal(7, &mut sealed).unwrap();
    let mut again = clear.clone();
    cipher.seal(7, &mut again).unwrap();
    assert_ne!(sealed[..12], again[..12], "every page draws a nonce");
    assert_ne!(sealed[12..4080], again[12..4080]);

    let mut opened = sealed.clone();
    cipher.open(7, &mut opened).unwrap();
    clear[..12].copy_from_slice(&sealed[..12]);
    assert_eq!(opened[12..4080], clear[12..4080]);

    let refused = |cipher: &dyn PageCipher, position: u64, page: &[u8]| {
        let mut page = page.to_vec();
        let error = cipher.open(position, &mut page).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    };
    for byte in [0, 11, 12, 2000, 4079, 4080, 4095] {
        let mut changed = sealed.clone();
        changed[byte] ^= 1;
        refused(cipher.as_ref(), 7, &changed);
    }
    refused(cipher.as_ref(), 8, &sealed);
    refused(cipher.as_ref(), 7, &sealed[..4095]);
    refused(cipher.as_ref(), 7, &sealed[..27]);
    refused(keys(32).root().unwrap().as_ref(), 7, &sealed);
    refused(keys(32).pages(&[0; 16]).unwrap().as_ref(), 7, &sealed);
    refused(keys(64).pages(&identity()).unwrap().as_ref(), 7, &sealed);
}

#[test]
fn placeholder_and_wrong_length_secrets_are_refused() {
    for len in [32, 64] {
        assert!(LocalContainerKeys::new(&SecretBuffer::zeroed(len)).is_err());
    }
    for len in [0, 16, 31, 33, 63, 65] {
        assert!(LocalContainerKeys::new(&SecretBuffer::from_slice(&[1; 65][..len])).is_err());
    }
}
