//! `serve` built the server from `[server] timeout_ms` and the quorum store
//! from `[etcd] timeout_ms` without relating them. An etcd operation ends by
//! the connection's deadline, which starts at accept and also pays for
//! admission, TLS and the wait for a worker; with an etcd timeout not below
//! the server's, an operation that uses most of its etcd budget ends at the
//! connection deadline instead, and its client sees its connection closed.
//! `serve` now warns about such a configuration.

#[path = "support/witness_config.rs"]
mod witness_config;

use std::process::Command;

use maki_witness::etcd::{EtcdEndpoint, EtcdOptions};
use maki_witness::{Principal, Role, ServerOptions, TlsFiles};

/// Run `serve` on a frontend configuration with these timeouts. Its TLS
/// files do not exist, so it stops after reading the configuration.
fn serve(server_timeout_ms: u64, etcd_timeout_ms: u64) -> String {
    let dir = tempfile::tempdir().unwrap();
    let tls = |name: &str| TlsFiles {
        ca_file: dir.path().join(format!("{name}.ca")),
        cert_file: dir.path().join(format!("{name}.cert")),
        key_file: dir.path().join(format!("{name}.key")),
    };
    let server = ServerOptions {
        tls: tls("server"),
        principals: vec![Principal {
            certificate_sha256: "ab".repeat(32),
            role: Role::Writer,
        }],
        timeout_ms: server_timeout_ms,
        max_connections: 1,
    };
    let etcd = EtcdOptions {
        endpoints: vec![EtcdEndpoint {
            address: "127.0.0.1:2379".parse().unwrap(),
            server_name: "localhost".into(),
        }],
        cluster_id: 42,
        storage_identity: uuid::Uuid::from_bytes([19; 16]),
        key: "/maki/witness/volume".into(),
        timeout_ms: etcd_timeout_ms,
        tls: tls("etcd"),
    };
    let config = dir.path().join("server.toml");
    let text =
        toml::to_string(&serde_json::json!({"listen":"127.0.0.1:0","server":server,"etcd":etcd}))
            .unwrap();
    witness_config::write(&config, text).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_maki-witness"))
        .args(["serve", config.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success(), "serve started without TLS files");
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn serve_warns_when_the_etcd_timeout_is_not_below_the_server_timeout() {
    for (server, etcd) in [(3000, 3000), (3000, 5000)] {
        let diagnostics = serve(server, etcd);
        assert!(
            diagnostics.contains("warning")
                && diagnostics.contains(&format!("[etcd] timeout_ms ({etcd})"))
                && diagnostics.contains(&format!("[server] timeout_ms ({server})")),
            "{diagnostics}"
        );
    }
    let diagnostics = serve(5000, 3000);
    assert!(!diagnostics.contains("timeout_ms"), "{diagnostics}");
}
