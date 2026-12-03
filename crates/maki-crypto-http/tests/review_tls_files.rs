//! TLS material is read at attach, as root, from configured paths. A
//! combined certificate/private-key PEM (`client_cert_file` without
//! `client_key`, HTTP only) holds the mTLS private key, so it must pass the
//! same checks as a `file` credential: opened once without following a
//! symlink, a regular file owned by root or the process's user, and not
//! readable by group or others. Any TLS file must be a regular file, so a
//! FIFO cannot hang attach. Certificates and CA bundles may still be
//! symlinks (`/etc/ssl/certs`, certbot).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use maki_crypto_http::read_tls_file;

fn write(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn identity_pem() -> Vec<u8> {
    let identity = rcgen::generate_simple_self_signed(vec!["maki-client".into()]).unwrap();
    format!(
        "{}{}",
        identity.key_pair.serialize_pem(),
        identity.cert.pem()
    )
    .into_bytes()
}

#[test]
fn a_combined_identity_pem_readable_by_others_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id.pem");
    write(&path, &identity_pem(), 0o644);
    let error =
        read_tls_file("http", "client_cert_file", path.to_str().unwrap(), true).unwrap_err();
    assert!(error.to_string().contains("private key"), "{error}");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_tls_file("http", "client_cert_file", path.to_str().unwrap(), true).unwrap(),
        identity_pem_len_check(&path)
    );
}

fn identity_pem_len_check(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

#[test]
fn a_symlinked_combined_identity_pem_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.pem");
    write(&real, &identity_pem(), 0o600);
    let link = dir.path().join("id.pem");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(read_tls_file("http", "client_cert_file", link.to_str().unwrap(), true).is_err());
}

#[test]
fn certificates_may_be_symlinks_and_world_readable() {
    let identity = rcgen::generate_simple_self_signed(vec!["maki-client".into()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("cert.pem");
    write(&real, identity.cert.pem().as_bytes(), 0o644);
    let link = dir.path().join("link.pem");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    // A certificate paired with a separate client_key, or a CA bundle.
    read_tls_file("http", "client_cert_file", link.to_str().unwrap(), false).unwrap();
    read_tls_file("http", "ca_file", link.to_str().unwrap(), false).unwrap();
    // A certificate-only file in the combined slot is not a secret either.
    read_tls_file("http", "client_cert_file", real.to_str().unwrap(), true).unwrap();
}

#[test]
fn a_fifo_is_refused_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo.pem");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    assert!(read_tls_file("http", "ca_file", fifo.to_str().unwrap(), false).is_err());
    assert!(read_tls_file("http", "client_cert_file", fifo.to_str().unwrap(), true).is_err());
}

/// R5-028: a file read as a certificate or CA bundle (WebSocket and gRPC
/// `client_cert_file`, every `ca_file`) skipped the credential checks and
/// was never wiped, so a combined certificate/key PEM there put the mTLS
/// private key, unchecked, into ordinary memory. Such a file is refused
/// (and its bytes erased): the key belongs in its credential.
#[test]
fn a_private_key_in_a_certificate_only_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cert.pem");
    write(&path, &identity_pem(), 0o600);
    for (section, what) in [
        ("websocket", "client_cert_file"),
        ("grpc", "client_cert_file"),
        ("http", "ca_file"),
    ] {
        // Never print the bytes on failure: they hold a private key.
        let Err(error) = read_tls_file(section, what, path.to_str().unwrap(), false) else {
            panic!("{section} {what}: a file holding a private key was accepted");
        };
        assert!(
            error.to_string().contains("private key"),
            "{section} {what}: {error}"
        );
    }
}

/// SPEC §9: a secret file is root-only. The owner of a file can read and
/// rewrite it whatever its mode, so a `0600` combined identity PEM owned by
/// an unprivileged user is no secret file when root loads it: that user can
/// read the mTLS private key or swap in their own identity. The owner must
/// be root or the process's own user, as for a `file` credential.
#[test]
fn a_combined_identity_pem_owned_by_another_user_is_refused() {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("needs root to chown the fixture to uid 65534; skipping");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id.pem");
    write(&path, &identity_pem(), 0o600);
    std::os::unix::fs::chown(&path, Some(65534), Some(65534)).unwrap();
    // Never print the bytes on failure: they hold a private key.
    let Err(error) = read_tls_file("http", "client_cert_file", path.to_str().unwrap(), true) else {
        panic!("a combined identity PEM owned by uid 65534 was accepted");
    };
    assert!(error.to_string().contains("owned by uid 65534"), "{error}");
    // A certificate-only file in the combined slot is not a secret.
    let identity = rcgen::generate_simple_self_signed(vec!["maki-client".into()]).unwrap();
    write(&path, identity.cert.pem().as_bytes(), 0o644);
    read_tls_file("http", "client_cert_file", path.to_str().unwrap(), true).unwrap();
}

/// A CA bundle decides which endpoints receive plaintext, as the volume
/// configuration that names it does, yet only the configuration was
/// checked for write access: a world-writable `ca_file` let any local user
/// replace the trust root. A certificate or CA bundle that others may write
/// is refused (the descriptor that is read is checked, through a symlink
/// too); one only its group may write is still read, with a warning, and
/// any owner stays allowed.
#[test]
fn a_trust_file_writable_by_others_is_refused() {
    let identity = rcgen::generate_simple_self_signed(vec!["maki-client".into()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("ca.pem");
    let link = dir.path().join("link.pem");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    for mode in [0o646, 0o666, 0o602] {
        write(&real, identity.cert.pem().as_bytes(), mode);
        for (section, what, path, combined) in [
            ("http", "ca_file", &real, false),
            ("http", "ca_file", &link, false),
            ("websocket", "client_cert_file", &real, false),
            ("http", "client_cert_file", &real, true),
        ] {
            let Err(error) = read_tls_file(section, what, path.to_str().unwrap(), combined) else {
                panic!("{section} {what} with mode {mode:04o} was accepted");
            };
            let message = error.to_string();
            assert!(message.contains("writable by others"), "{message}");
            assert!(message.contains(&format!("{mode:04o}")), "{message}");
        }
    }
    write(&real, identity.cert.pem().as_bytes(), 0o664);
    read_tls_file("http", "ca_file", link.to_str().unwrap(), false).unwrap();
    read_tls_file("http", "client_cert_file", real.to_str().unwrap(), true).unwrap();
}
