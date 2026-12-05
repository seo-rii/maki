//! Write a witness TLS identity for a test: one fixture for every package
//! whose tests serve or call a witness (included with `#[path]` by the
//! tests of `maki-witness`, its unit tests, `maki-nbdkit`, `maki` and
//! `maki-witness-cli`), so that what the loader requires of credential files
//! is met in one place.
//!
//! The loader refuses a private key that is not owned by root or this
//! process's user or that its group or others may access, and a CA bundle
//! or certificate that others may write; it warns about one its group may
//! write. `std::fs::write` creates a file with the process umask, so
//! [`write`] sets the modes itself (`0600` for the key, `0644` for the
//! others), which `set_permissions` applies whatever the umask. A test of
//! one of those rules sets the mode or owner it needs itself.

use std::path::Path;

use maki_witness::TlsFiles;

/// Write `<name>.ca.pem` (the PEM bundle `ca`, the roots this identity
/// trusts), `<name>.cert.pem` and `<name>.key.pem` (`key`'s certificate and
/// private key) in `dir`, and return their paths.
pub fn write(dir: &Path, name: &str, key: &rcgen::CertifiedKey, ca: &str) -> TlsFiles {
    let files = TlsFiles {
        ca_file: dir.join(format!("{name}.ca.pem")),
        cert_file: dir.join(format!("{name}.cert.pem")),
        key_file: dir.join(format!("{name}.key.pem")),
    };
    std::fs::write(&files.ca_file, ca).unwrap();
    std::fs::write(&files.cert_file, key.cert.pem()).unwrap();
    std::fs::write(&files.key_file, key.key_pair.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in [
            (&files.ca_file, 0o644),
            (&files.cert_file, 0o644),
            (&files.key_file, 0o600),
        ] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
    files
}
