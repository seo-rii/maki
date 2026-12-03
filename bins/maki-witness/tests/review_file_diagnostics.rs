//! Every refusal of a file names the file. `maki-witness` printed a missing
//! configuration, CA bundle, certificate or key as the bare
//! "No such file or directory (os error 2)", and a symlinked configuration
//! as "Too many levels of symbolic links (os error 40)", which reads as a
//! filesystem loop: a server configuration names up to six paths, so the
//! operator could not tell which one was wrong. The state directory and the
//! listen address were reported the same way.

#[path = "support/witness_config.rs"]
mod witness_config;

use std::path::{Path, PathBuf};
use std::process::Command;

use maki_witness::{Principal, Role, ServerOptions, TlsFiles};

/// Run the binary and return its stderr after checking that it failed.
fn refused(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_maki-witness"))
        .args(args)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
    stderr
}

fn quoted(path: &Path) -> String {
    format!("{path:?}")
}

struct Fixture {
    dir: tempfile::TempDir,
    tls: TlsFiles,
    fingerprint: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let tls = TlsFiles {
            ca_file: dir.path().join("ca.pem"),
            cert_file: dir.path().join("cert.pem"),
            key_file: dir.path().join("key.pem"),
        };
        std::fs::write(&tls.ca_file, key.cert.pem()).unwrap();
        std::fs::write(&tls.cert_file, key.cert.pem()).unwrap();
        std::fs::write(&tls.key_file, key.key_pair.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tls.key_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let fingerprint = maki_witness::certificate_fingerprint(key.cert.der());
        Self {
            dir,
            tls,
            fingerprint,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// A server configuration with these credentials, state directory and
    /// listen address.
    fn server_config(&self, tls: TlsFiles, state: &Path, listen: &str) -> PathBuf {
        let options = ServerOptions {
            tls,
            principals: vec![Principal {
                certificate_sha256: self.fingerprint.clone(),
                role: Role::Admin,
            }],
            timeout_ms: 1000,
            max_connections: 2,
        };
        let config = self.path("server.toml");
        let text = toml::to_string(
            &serde_json::json!({"state_dir": state, "listen": listen, "server": options}),
        )
        .unwrap();
        witness_config::write(&config, text).unwrap();
        config
    }
}

#[test]
fn a_missing_configuration_or_certificate_is_named() {
    let fixture = Fixture::new();
    let missing = fixture.path("missing.toml");
    for command in ["serve", "inspect"] {
        let stderr = refused(&[command, missing.to_str().unwrap()]);
        assert!(
            stderr.contains(&format!("configuration {}", quoted(&missing))),
            "{command}: {stderr}"
        );
        assert!(
            stderr.contains(&std::fs::metadata(&missing).unwrap_err().to_string()),
            "{command}: {stderr}"
        );
    }
    let stderr = refused(&["init-etcd", missing.to_str().unwrap(), &uuid()]);
    assert!(
        stderr.contains(&format!("configuration {}", quoted(&missing))),
        "{stderr}"
    );
    let pem = fixture.path("missing.pem");
    let stderr = refused(&["fingerprint", pem.to_str().unwrap()]);
    assert!(
        stderr.contains(&format!("certificate {}", quoted(&pem))),
        "{stderr}"
    );
    assert!(
        stderr.contains(&std::fs::metadata(&pem).unwrap_err().to_string()),
        "{stderr}"
    );
}

fn uuid() -> String {
    "01234567-89ab-cdef-0123-456789abcdef".to_owned()
}

#[test]
fn each_missing_credential_of_a_server_configuration_is_named() {
    let fixture = Fixture::new();
    let state = fixture.path("state");
    for (role, pick) in [
        (
            "TLS CA bundle",
            (|tls: &mut TlsFiles| &mut tls.ca_file) as fn(&mut TlsFiles) -> &mut PathBuf,
        ),
        ("TLS certificate", |tls| &mut tls.cert_file),
        ("TLS private key", |tls| &mut tls.key_file),
    ] {
        let mut tls = fixture.tls.clone();
        let missing = fixture.path(&format!("missing-{role}.pem").replace(' ', "-"));
        *pick(&mut tls) = missing.clone();
        let config = fixture.server_config(tls, &state, "127.0.0.1:0");
        let stderr = refused(&["serve", config.to_str().unwrap()]);
        assert!(
            stderr.contains(&format!("{role} {}", quoted(&missing))),
            "{role}: {stderr}"
        );
        assert!(
            stderr.contains(&std::fs::metadata(&missing).unwrap_err().to_string()),
            "{role}: {stderr}"
        );
        // Not one of the other roles.
        assert_eq!(stderr.matches("TLS ").count(), 1, "{role}: {stderr}");
    }
}

#[test]
fn a_missing_state_directory_and_a_taken_listen_address_are_named() {
    let fixture = Fixture::new();
    let state = fixture.path("state");
    let config = fixture.server_config(fixture.tls.clone(), &state, "127.0.0.1:0");
    let stderr = refused(&["serve", config.to_str().unwrap()]);
    assert!(
        stderr.contains(&format!("state_dir {}", quoted(&state))),
        "{stderr}"
    );
    assert!(!state.exists(), "serve initialized a missing authority");
    let init = Command::new(env!("CARGO_BIN_EXE_maki-witness"))
        .args(["init", state.to_str().unwrap(), &uuid()])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    // Held for the whole test, so the address stays taken.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    let config = fixture.server_config(fixture.tls.clone(), &state, &address);
    let stderr = refused(&["serve", config.to_str().unwrap()]);
    assert!(stderr.contains(&format!("listen {address}")), "{stderr}");
    drop(taken);
}

/// The configuration and the private key are opened without following a
/// symlink, and the refusal says so instead of reporting a loop.
#[cfg(unix)]
#[test]
fn a_symlinked_configuration_or_private_key_is_refused_as_a_symlink() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let state = fixture.path("state");
    let config = fixture.server_config(fixture.tls.clone(), &state, "127.0.0.1:0");
    let link = fixture.path("link.toml");
    symlink(&config, &link).unwrap();
    let stderr = refused(&["serve", link.to_str().unwrap()]);
    assert!(
        stderr.contains(&format!("configuration {}", quoted(&link))),
        "{stderr}"
    );
    assert!(stderr.contains("is a symbolic link"), "{stderr}");
    assert!(!stderr.contains("os error 40"), "{stderr}");

    // A loop in a directory above the file is no symlinked configuration:
    // it keeps the system's text.
    symlink(fixture.path("loop-b"), fixture.path("loop-a")).unwrap();
    symlink(fixture.path("loop-a"), fixture.path("loop-b")).unwrap();
    let looped = fixture.path("loop-a").join("server.toml");
    let stderr = refused(&["serve", looped.to_str().unwrap()]);
    assert!(
        stderr.contains(&format!("configuration {}: ", quoted(&looped))),
        "{stderr}"
    );
    assert!(!stderr.contains("is a symbolic link"), "{stderr}");

    let key_link = fixture.path("key-link.pem");
    symlink(&fixture.tls.key_file, &key_link).unwrap();
    let mut tls = fixture.tls.clone();
    tls.key_file = key_link.clone();
    let config = fixture.server_config(tls, &state, "127.0.0.1:0");
    let stderr = refused(&["serve", config.to_str().unwrap()]);
    assert!(
        stderr.contains(&format!("TLS private key {}", quoted(&key_link))),
        "{stderr}"
    );
    assert!(stderr.contains("is a symbolic link"), "{stderr}");
    assert!(!stderr.contains("os error 40"), "{stderr}");
}
