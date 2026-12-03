//! The roots the HTTP client is built with hold the compiled-in public roots
//! and the configured CA. The host's trust store is covered by
//! `tests/review_default_trust.rs`, which needs a process of its own.

use rustls::pki_types::{pem::PemObject as _, CertificateDer, TrustAnchor};

use super::{trusted_roots, TlsSpec};
use maki_crypto::tls_trust::COMPILED_IN_ROOTS;

fn anchor(pem: &[u8]) -> TrustAnchor<'static> {
    let mut store = rustls::RootCertStore::empty();
    store
        .add(CertificateDer::from_pem_slice(pem).unwrap())
        .unwrap();
    store.roots.remove(0)
}

fn missing_compiled_in_roots(roots: &rustls::RootCertStore) -> usize {
    COMPILED_IN_ROOTS
        .iter()
        .filter(|root| !roots.roots.contains(root))
        .count()
}

/// FNV-1a over every compiled-in anchor (subject, key and name constraints,
/// each length-prefixed): stable across toolchains, unlike `DefaultHasher`.
fn compiled_in_roots_fingerprint() -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for byte in (bytes.len() as u64).to_le_bytes().iter().chain(bytes) {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for root in COMPILED_IN_ROOTS {
        feed(root.subject.as_ref());
        feed(root.subject_public_key_info.as_ref());
        feed(root.name_constraints.as_deref().unwrap_or_default());
    }
    hash
}

/// The compiled-in set is the one last reviewed. A root that upstream drops
/// carries no advisory, so `webpki-roots` is kept at its newest release
/// (Dependabot proposes each one, `vendor/README.md`), and a release that
/// adds, drops or replaces a root changes this count or fingerprint, which
/// shows the change in review.
#[test]
fn the_compiled_in_root_set_is_the_reviewed_one() {
    assert_eq!(
        (COMPILED_IN_ROOTS.len(), compiled_in_roots_fingerprint()),
        (112, 0xcb98_8681_ca09_14b7),
        "the compiled-in root set changed: review it and update this count and fingerprint"
    );
}

#[test]
fn the_default_roots_hold_every_compiled_in_public_root() {
    assert!(!COMPILED_IN_ROOTS.is_empty());
    for tls in [None, Some(TlsSpec::default())] {
        let roots = trusted_roots(tls.as_ref()).unwrap();
        assert_eq!(missing_compiled_in_roots(&roots), 0, "{tls:?}");
    }
}

#[test]
fn a_configured_ca_is_added_to_the_compiled_in_roots() {
    let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .unwrap()
        .cert
        .pem()
        .into_bytes();
    let roots = trusted_roots(Some(&TlsSpec {
        ca_pem: Some(ca.clone()),
        identity_pem: None,
    }))
    .unwrap();
    assert!(roots.roots.contains(&anchor(&ca)));
    assert_eq!(missing_compiled_in_roots(&roots), 0);
}
