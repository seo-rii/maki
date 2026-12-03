//! A failed connection attempt said only "grpc connection failed", and the
//! crate logged nothing: an operator could not tell a refused connection
//! from a name that does not resolve, from the error, the endpoint status or
//! the log at any level. The error now ends with the cause the operating
//! system or the resolver reported (never the URL), and the failed attempt
//! and the retired channel are logged at debug level.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use maki_crypto::{
    BatchCapability, Capability, CryptoCapabilities, CryptoContext, CryptoProvider, ErrorClass,
    PlaintextUnit, SecretBuffer,
};
use maki_crypto_grpc::{GrpcCryptoProvider, GrpcProviderSpec};

const UNIT: usize = 256;

fn spec(url: String) -> GrpcProviderSpec {
    GrpcProviderSpec {
        url,
        encrypt_path: "/maki.CryptoService/EncryptBatch".to_string(),
        decrypt_path: "/maki.CryptoService/DecryptBatch".to_string(),
        metadata: vec![],
        capabilities: CryptoCapabilities {
            provider_id: "remote-grpc-connect-cause".to_string(),
            crypto_compatibility_id: "grpc-connect-cause-v1".to_string(),
            supported_plaintext_sizes: vec![UNIT as u32],
            max_ciphertext_size: UNIT as u32,
            stateless: true,
            retry_safe: false,
            batch: BatchCapability {
                supported: true,
                max_items: 8,
                max_bytes: 1 << 20,
            },
            integrity: Capability::Absent,
            context_binding: Capability::Absent,
            replay_protection: Capability::Absent,
        },
        timeout: Duration::from_secs(5),
        max_message_bytes: 1 << 20,
    }
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x0c0e),
        format_version: 1,
        crypto_compatibility_id: "grpc-connect-cause-v1".to_string(),
    }
}

/// What the subscriber wrote.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// The current-thread runtime runs the connection worker on this thread, so
// the thread's default subscriber sees its events.
#[tokio::test]
async fn a_refused_connection_names_its_cause_in_the_error_and_the_log() {
    // Bound and never listening, for the whole test: the connect is refused,
    // and no other test can be handed the port.
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = closed.local_addr().unwrap();
    // The operating system's own text for this refusal.
    let refused = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(5))
        .expect_err("a bound socket that does not listen refuses a connection")
        .to_string();

    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _default = tracing::subscriber::set_default(subscriber);

    let provider = GrpcCryptoProvider::new(spec(format!("http://{address}"))).unwrap();
    let error = provider
        .encrypt_batch(
            &context(),
            &[PlaintextUnit {
                unit_index: 0,
                data: SecretBuffer::from_slice(&[0x42; UNIT]),
            }],
        )
        .await
        .expect_err("the connection is refused");
    assert_eq!(error.class(), ErrorClass::Retryable);
    assert_eq!(
        error.to_string(),
        format!("retryable: grpc connection failed: {refused}"),
        "the error names the operating system's cause"
    );

    let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains(&format!(
            "gRPC connection attempt failed: retryable: grpc connection failed: {refused}"
        )),
        "the failed attempt is logged: {log}"
    );
    assert!(
        log.contains("gRPC channel retired"),
        "the retired channel is logged: {log}"
    );
    // The provider's own lines: hyper-util logs the address it dials.
    let own: String = log
        .lines()
        .filter(|line| line.contains("maki_crypto_grpc"))
        .collect();
    let authority = address.to_string();
    for text in [&own, &error.to_string(), &format!("{error:?}")] {
        assert!(
            !text.contains("http://") && !text.contains(&authority),
            "neither the error nor the log holds the URL: {text}"
        );
    }
}
