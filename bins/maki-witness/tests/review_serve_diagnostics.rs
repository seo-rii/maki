//! `maki-witness serve` printed its listening line and then nothing: the
//! library had no logging at all, so a refused certificate, a request
//! answered as unavailable or an accept loop failing on every connection
//! left no trace on the server, and the only sign was a failing volume on
//! another host. The server now logs through `tracing`, and `serve` sends
//! that to stderr.

#[path = "support/witness_config.rs"]
mod witness_config;

use std::io::{BufRead, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use maki_witness::{ClientOptions, Principal, Role, ServerOptions, TlsFiles};

fn command(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_maki-witness"))
        .args(args)
        .output()
        .unwrap()
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn serve_logs_a_certificate_the_allow_list_does_not_name() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let server_key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let writer_key = rcgen::generate_simple_self_signed(vec!["writer".to_owned()]).unwrap();
    let save = |name: &str, key: &rcgen::CertifiedKey, roots: &str| {
        let tls = TlsFiles {
            ca_file: dir.path().join(format!("{name}.ca")),
            cert_file: dir.path().join(format!("{name}.cert")),
            key_file: dir.path().join(format!("{name}.key")),
        };
        std::fs::write(&tls.ca_file, roots).unwrap();
        std::fs::write(&tls.cert_file, key.cert.pem()).unwrap();
        std::fs::write(&tls.key_file, key.key_pair.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tls.key_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        tls
    };
    let server = save("server", &server_key, &writer_key.cert.pem());
    let writer = save("writer", &writer_key, &server_key.cert.pem());
    let writer_fingerprint = maki_witness::certificate_fingerprint(writer_key.cert.der());
    // The CA trusts the writer's certificate, but the allow-list names
    // another one: a rotation mistake.
    let options = ServerOptions {
        tls: server,
        principals: vec![Principal {
            certificate_sha256: "ab".repeat(32),
            role: Role::Writer,
        }],
        timeout_ms: 5000,
        max_connections: 2,
    };
    let config = dir.path().join("server.toml");
    let text = toml::to_string(
        &serde_json::json!({"state_dir":state,"listen":"127.0.0.1:0","server":options}),
    )
    .unwrap();
    witness_config::write(&config, &text).unwrap();
    assert!(command(&[
        "init",
        state.to_str().unwrap(),
        "01234567-89ab-cdef-0123-456789abcdef"
    ])
    .status
    .success());
    let mut process = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_maki-witness"))
            .args(["serve", config.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let output = process.0.stdout.take().unwrap();
    let (ready, wait) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        std::io::BufReader::new(output)
            .read_line(&mut line)
            .unwrap();
        let _ = ready.send(line);
    });
    let ready = wait.recv_timeout(Duration::from_secs(5)).unwrap();
    reader.join().unwrap();
    let address = ready
        .trim()
        .strip_prefix("maki-witness listening ")
        .expect("missing service readiness")
        .parse()
        .unwrap();
    let client = ClientOptions {
        address,
        server_name: "localhost".into(),
        timeout_ms: 5000,
        tls: writer,
    };
    let client_path = dir.path().join("client.toml");
    witness_config::write(&client_path, toml::to_string(&client).unwrap()).unwrap();
    let inspect = command(&["inspect", client_path.to_str().unwrap()]);
    assert!(!inspect.status.success());
    // The denial is logged before the answer is written, so it is in the
    // pipe once the client has the answer.
    let _ = process.0.kill();
    let _ = process.0.wait();
    let mut diagnostics = String::new();
    process
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut diagnostics)
        .unwrap();
    assert!(
        diagnostics.contains(&writer_fingerprint) && diagnostics.contains("allow-list"),
        "{diagnostics}"
    );
}
