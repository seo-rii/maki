//! A cached channel sits idle between requests, and nothing is sent on it
//! meanwhile. A connection whose peer lost power, or whose mapping a NAT
//! gateway or load balancer dropped after its idle timeout, then looks open
//! until a request is written to it, and that request waits its whole
//! `timeout` for an answer and counts as sent. The connector therefore turns
//! on TCP keepalive: the kernel probes an idle connection, which also is
//! traffic to whatever counts idle time on the path, and closes one whose
//! probes go unanswered.
//!
//! The test reads the options from a socket made by the connector the
//! provider's connection cache dials with. That the kernel then closes a
//! silent connection is the kernel's part and is not exercised here: it
//! takes a path that drops packets and the probe times in real seconds.

use std::time::Duration;

use tonic::codegen::{http, Service};

use super::{GrpcCryptoProvider, GrpcProviderSpec};
use maki_crypto::{Capability, CryptoCapabilities};

fn provider(url: String) -> GrpcCryptoProvider {
    GrpcCryptoProvider::new(GrpcProviderSpec {
        url,
        encrypt_path: "/crypto/Encrypt".into(),
        decrypt_path: "/crypto/Decrypt".into(),
        metadata: vec![],
        capabilities: CryptoCapabilities {
            provider_id: "grpc-keepalive".into(),
            crypto_compatibility_id: "grpc-keepalive-v1".into(),
            supported_plaintext_sizes: vec![16],
            max_ciphertext_size: 16,
            stateless: true,
            retry_safe: false,
            batch: Default::default(),
            integrity: Capability::Absent,
            context_binding: Capability::Absent,
            replay_protection: Capability::Absent,
        },
        timeout: Duration::from_secs(10),
        max_message_bytes: 1 << 20,
    })
    .unwrap()
}

#[tokio::test]
async fn an_idle_connection_is_probed_by_the_kernel() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let provider = provider(url.clone());

    // The connector of the provider under test, not one built beside it.
    let mut connector = provider.connections.connector();
    std::future::poll_fn(|cx| connector.poll_ready(cx))
        .await
        .unwrap();
    let (connected, accepted) = tokio::join!(
        connector.call(url.parse::<http::Uri>().unwrap()),
        listener.accept()
    );
    let (connected, _accepted) = (connected.unwrap(), accepted.unwrap());
    let socket = socket2::SockRef::from(connected.inner());

    assert!(
        socket.keepalive().unwrap(),
        "SO_KEEPALIVE is off: a connection that died while idle is found \
         only by the request that waits its whole timeout on it"
    );
    // The probe times are read back where every one of them can be set and
    // read (Windows has no count to set, and no interval to read).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // A silent connection is closed 15 s + 3 x 5 s after its last
        // answer, and a probe every 15 s is far inside any idle timeout a
        // NAT gateway or load balancer applies to an established flow.
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(15)
        );
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(5)
        );
        assert_eq!(socket.tcp_keepalive_retries().unwrap(), 3);
    }
}
