//! F04: HTTP upgrade failures retain their HTTP error class and retry policy.
//! The transport asks for an upgrade once per call: a refusal, transient or
//! not, goes back to the dispatcher, which spaces a retry by its backoff and
//! charges it to the endpoint's retry budget; a retry-safe provider asked
//! again at once (`review_transparent_resend.rs`).
//!
//! The upgrade is the same static GET on every connection and carries no
//! crypto request, so a refusal is never the request's fault. A generic 4xx
//! (400, 422, 426, ...) is the endpoint's fault, like an authentication or
//! routing refusal: it must be `EndpointFatal`, which the dispatcher fails
//! over on and which quarantines the endpoint at attach. Only 408 and 429
//! keep their transient meaning.
use maki_crypto::{
    BatchCapability, Capability, CryptoCapabilities, CryptoContext, CryptoProvider, ErrorClass,
    PlaintextUnit, SecretBuffer,
};
use maki_crypto_websocket::{WsCryptoProvider, WsProviderSpec};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn f04_upgrade_status_controls_class_and_retry_count() {
    for (status, expected) in [
        (403, ErrorClass::EndpointFatal),
        (401, ErrorClass::EndpointFatal),
        (301, ErrorClass::EndpointFatal),
        (400, ErrorClass::EndpointFatal),
        (404, ErrorClass::EndpointFatal),
        (405, ErrorClass::EndpointFatal),
        (407, ErrorClass::EndpointFatal),
        (408, ErrorClass::Retryable),
        (410, ErrorClass::EndpointFatal),
        (422, ErrorClass::EndpointFatal),
        (426, ErrorClass::EndpointFatal),
        (429, ErrorClass::Throttled),
        (500, ErrorClass::Retryable),
        (503, ErrorClass::Retryable),
        (0, ErrorClass::Retryable), // Disconnect before an HTTP upgrade response.
    ] {
        for retry_safe in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = calls.clone();
            let server = tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let mut header = [0; 4096];
                    let mut used = 0;
                    loop {
                        assert!(
                            used < header.len(),
                            "upgrade request header exceeded fixture limit"
                        );
                        let received = socket.read(&mut header[used..]).await.unwrap();
                        if received == 0 {
                            return;
                        }
                        used += received;
                        if header[..used].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                            break;
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    if status == 0 {
                        continue;
                    }
                    socket.write_all(format!("HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nRetry-After: 1\r\nConnection: close\r\nX-Private: response-secret\r\n\r\n").as_bytes()).await.unwrap();
                }
            });
            let provider = WsCryptoProvider::new(WsProviderSpec {
                url: format!("ws://{address}/crypto?token=query-secret"),
                capabilities: CryptoCapabilities {
                    provider_id: "review-f04".into(),
                    crypto_compatibility_id: "review-f04".into(),
                    supported_plaintext_sizes: vec![512],
                    max_ciphertext_size: 512,
                    stateless: true,
                    retry_safe,
                    batch: BatchCapability::default(),
                    integrity: Capability::Absent,
                    context_binding: Capability::Absent,
                    replay_protection: Capability::Absent,
                },
                timeout: Duration::from_secs(2),
                max_frame_bytes: 4096,
                tls: None,
            });
            let context = CryptoContext {
                volume_uuid: uuid::Uuid::nil(),
                format_version: 1,
                crypto_compatibility_id: "review-f04".into(),
            };
            let input = [PlaintextUnit {
                unit_index: 0,
                data: SecretBuffer::from_slice(&[0x42; 512]),
            }];
            let error = provider.encrypt_batch(&context, &input).await.unwrap_err();
            server.abort();
            assert_eq!(
                error.class(),
                expected,
                "HTTP {status}, retry_safe={retry_safe}"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "HTTP {status}, retry_safe={retry_safe}: a refused upgrade is not asked again \
                 outside the dispatcher's backoff and retry budget"
            );
            let diagnostic = format!("{error:?}");
            assert!(
                !diagnostic.contains("query-secret") && !diagnostic.contains("response-secret")
            );
        }
    }
}

/// An upgrade reply that is not a valid WebSocket handshake answer (a
/// status other than 101 outside the refusal ranges, a 101 without the
/// upgrade headers or with the wrong accept key, a head that is not HTTP)
/// is the endpoint's fault like a refused upgrade: `EndpointFatal`, not a
/// contract violation, although it breaks the protocol. Only a head cut
/// off by the peer is a lost connection.
#[tokio::test]
async fn an_upgrade_reply_that_breaks_the_handshake_is_an_endpoint_failure() {
    for (reply, expected) in [
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            ErrorClass::EndpointFatal,
        ),
        (
            "HTTP/1.1 101 Switching Protocols\r\nContent-Length: 0\r\n\r\n",
            ErrorClass::EndpointFatal,
        ),
        (
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
            ErrorClass::EndpointFatal,
        ),
        ("SSH-2.0-OpenSSH_9.6\r\n\r\n", ErrorClass::EndpointFatal),
        ("HTTP/1.1 101 Swit", ErrorClass::Retryable),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut header = [0; 4096];
                let mut used = 0;
                while !header[..used].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let received = socket.read(&mut header[used..]).await.unwrap();
                    if received == 0 {
                        return;
                    }
                    used += received;
                }
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let provider = WsCryptoProvider::new(WsProviderSpec {
            url: format!("ws://{address}/crypto"),
            capabilities: CryptoCapabilities {
                provider_id: "review-upgrade".into(),
                crypto_compatibility_id: "review-upgrade".into(),
                supported_plaintext_sizes: vec![512],
                max_ciphertext_size: 512,
                stateless: true,
                retry_safe: false,
                batch: BatchCapability::default(),
                integrity: Capability::Absent,
                context_binding: Capability::Absent,
                replay_protection: Capability::Absent,
            },
            timeout: Duration::from_secs(2),
            max_frame_bytes: 4096,
            tls: None,
        });
        let context = CryptoContext {
            volume_uuid: uuid::Uuid::nil(),
            format_version: 1,
            crypto_compatibility_id: "review-upgrade".into(),
        };
        let input = [PlaintextUnit {
            unit_index: 0,
            data: SecretBuffer::from_slice(&[0x42; 512]),
        }];
        let error = provider.encrypt_batch(&context, &input).await.unwrap_err();
        server.abort();
        assert_eq!(error.class(), expected, "{reply:?}: {error:?}");
        assert!(error.is_not_sent(), "{reply:?}: {error:?}");
    }
}
