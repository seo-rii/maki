//! The remote witness client reads three files named in
//! `[backing.rollback_protection.remote]`. A missing one was reported as the
//! bare "No such file or directory (os error 2)", while the crypto
//! transports' TLS files are named with their section and field: the
//! refusal now names the section, the file's role and its path.

use std::path::{Path, PathBuf};

use maki_format::config::RemoteWitnessSection;
use maki_nbdkit::daemon::remote_witness_client;

struct Files {
    _dir: tempfile::TempDir,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

fn files() -> Files {
    let dir = tempfile::tempdir().unwrap();
    let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let files = Files {
        ca: dir.path().join("ca.pem"),
        cert: dir.path().join("cert.pem"),
        key: dir.path().join("key.pem"),
        _dir: dir,
    };
    std::fs::write(&files.ca, key.cert.pem()).unwrap();
    std::fs::write(&files.cert, key.cert.pem()).unwrap();
    std::fs::write(&files.key, key.key_pair.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&files.key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    files
}

fn section(ca: &Path, cert: &Path, key: &Path, failover: bool) -> RemoteWitnessSection {
    RemoteWitnessSection {
        address: if failover {
            String::new()
        } else {
            "127.0.0.1:1".into()
        },
        addresses: if failover {
            vec!["127.0.0.1:1".into(), "127.0.0.1:2".into()]
        } else {
            Vec::new()
        },
        storage_identity: failover.then(|| uuid::Uuid::from_u128(7)),
        server_name: "localhost".into(),
        timeout_ms: 1000,
        ca_file: ca.to_str().unwrap().into(),
        client_cert_file: cert.to_str().unwrap().into(),
        client_key_file: key.to_str().unwrap().into(),
    }
}

#[test]
fn a_missing_remote_witness_credential_is_named_with_its_section() {
    let files = files();
    let missing = files.ca.with_file_name("missing.pem");
    for failover in [false, true] {
        for (role, remote) in [
            (
                "TLS CA bundle",
                section(&missing, &files.cert, &files.key, failover),
            ),
            (
                "TLS certificate",
                section(&files.ca, &missing, &files.key, failover),
            ),
            (
                "TLS private key",
                section(&files.ca, &files.cert, &missing, failover),
            ),
        ] {
            let error = remote_witness_client(&remote)
                .err()
                .unwrap_or_else(|| panic!("{role}, failover {failover}: accepted"))
                .to_string();
            assert!(
                error.starts_with("[backing.rollback_protection.remote] "),
                "{role}, failover {failover}: {error}"
            );
            assert!(
                error.contains(&format!("{role} {missing:?}")),
                "{role}, failover {failover}: {error}"
            );
        }
        // Valid files still build a client.
        remote_witness_client(&section(&files.ca, &files.cert, &files.key, failover))
            .unwrap_or_else(|error| panic!("failover {failover}: {error}"));
    }
}
