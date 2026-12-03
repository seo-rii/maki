//! BUG-122: a `file` credential's name and a TLS `ca_file` or
//! `client_cert_file` are paths, but validation accepted relative ones.
//! They resolve against the working directory of whichever process reads
//! them: `maki volume create` run from /etc/maki validated `ca.pem` there,
//! while the daemon under systemd (working directory `/`) read `/ca.pem`, and
//! a key file named relatively could be planted in a writable directory a
//! tool happened to run from. Every other path in the configuration (backing
//! root, sockets, witness TLS files) already has to be absolute.

use maki_format::config::parse_config;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// The working directory belongs to the whole process, and libtest runs this
/// file's tests on several threads. Every test here that changes it, or that
/// resolves a relative path, must hold a [`WorkingDirectory`] for as long as
/// it depends on the directory.
static WORKING_DIRECTORY: Mutex<()> = Mutex::new(());

/// Moves the process into a directory and back again on drop, also when the
/// test panics, so no other test runs inside a removed temporary directory.
struct WorkingDirectory {
    previous: PathBuf,
    _lock: MutexGuard<'static, ()>,
}

impl WorkingDirectory {
    fn enter(dir: &Path) -> Self {
        // A test that panicked while holding the lock has restored the
        // directory already; its poison says nothing about the state.
        let lock = WORKING_DIRECTORY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir).unwrap();
        Self {
            previous,
            _lock: lock,
        }
    }
}

impl Drop for WorkingDirectory {
    // Runs before the fields drop, so the lock is released only after the
    // directory is back.
    fn drop(&mut self) {
        let restored = std::env::set_current_dir(&self.previous);
        if !std::thread::panicking() {
            restored.unwrap();
        }
    }
}

fn local(key_name: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "secret-paths"
max_virtual_size = "1MiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "test"
key = {{ source = "file", name = "{key_name}" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = "/tmp/unused-secret-paths"
"#
    )
}

fn http_with_ca(ca_file: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "secret-paths"
max_virtual_size = "1MiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "test-profile-v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4104
[[crypto.http.endpoint]]
name = "primary"
url = "https://crypto.example"
[crypto.http.encrypt]
path = "/encrypt"
[crypto.http.encrypt.response]
data_path = "/ct"
[crypto.http.decrypt]
path = "/decrypt"
[crypto.http.decrypt.response]
data_path = "/pt"
[crypto.http.tls]
ca_file = "{ca_file}"
[backing]
root = "/tmp/unused-secret-paths"
"#
    )
}

fn validate(raw: &str) -> Result<(), String> {
    parse_config(raw)
        .map_err(|e| e.to_string())?
        .validate()
        .map_err(|e| e.to_string())
}

#[test]
fn a_file_credential_must_name_an_absolute_path() {
    for relative in ["volume.key", "secrets/volume.key", "./volume.key"] {
        let error = validate(&local(relative)).expect_err(relative);
        assert!(error.contains("absolute"), "{relative}: {error}");
    }
    validate(&local("/etc/maki/secrets/volume.key")).unwrap();
}

#[test]
fn tls_files_must_be_absolute_paths() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ca.pem"), b"pem").unwrap();
    // The relative name exists in this process's working directory; the
    // daemon would look elsewhere.
    let error = {
        let _cwd = WorkingDirectory::enter(dir.path());
        validate(&http_with_ca("ca.pem"))
    };
    let error = error.expect_err("a relative ca_file was accepted");
    assert!(error.contains("absolute"), "{error}");
    // Forward slashes keep a Windows path valid inside a TOML basic string.
    let absolute = dir
        .path()
        .join("ca.pem")
        .to_str()
        .unwrap()
        .replace('\\', "/");
    validate(&http_with_ca(&absolute)).unwrap();
}
