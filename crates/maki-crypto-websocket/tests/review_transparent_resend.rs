//! A retry-safe WebSocket provider sends a request once more on its own, at
//! once and outside the dispatcher, only when the connection it found open
//! (one an earlier request had opened) was lost under it: a peer may close
//! an idle connection just as a request is written to it, which says
//! nothing about the endpoint. Every other transport failure goes back to
//! the dispatcher, which spaces a retry by its backoff and charges it to
//! the endpoint's retry budget (SPEC §31, §32): a connection the attempt
//! opened itself that failed, and a request that timed out. The transport
//! used to repeat any retryable failure at once, so an endpoint too slow to
//! answer within the `timeout` was sent every request twice, outside the
//! budget that exists to cap that, and an upgrade refused with 429 was asked
//! again at once (`review_upgrade_errors.rs` counts those).
//!
//! These tests use loopback peers; the timeout test runs on virtual time.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use maki_crypto::{
    BatchCapability, Capability, CryptoCapabilities, CryptoContext, CryptoProvider, ErrorClass,
    PlaintextUnit, SecretBuffer,
};
use maki_crypto_websocket::{WsCryptoProvider, WsProviderSpec};

use maki_test_support::paused_time::without_advancing;

const UNIT: usize = 64;
const XOR: u8 = 0x5a;
const TIMEOUT: Duration = Duration::from_secs(2);

/// What a connection does with a request frame past the ones it answers.
#[derive(Clone, Copy)]
enum Then {
    /// Close the connection without answering.
    Drop,
    /// Keep the connection and never answer.
    Silent,
}

struct Peer {
    url: String,
    connections: Arc<AtomicUsize>,
    frames: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Peer {
    /// Every connection answers its first `answered` request frames and
    /// then does `then` with each further one.
    async fn start(answered: usize, then: Then) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let frames = Arc::new(AtomicUsize::new(0));
        let (connection_count, frame_count) = (connections.clone(), frames.clone());
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                connection_count.fetch_add(1, Ordering::SeqCst);
                let frames = frame_count.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(socket).await else {
                        return;
                    };
                    let mut seen = 0;
                    while let Some(Ok(message)) = ws.next().await {
                        let Ok(text) = message.into_text() else {
                            continue;
                        };
                        frames.fetch_add(1, Ordering::SeqCst);
                        seen += 1;
                        if seen > answered {
                            match then {
                                Then::Drop => return,
                                Then::Silent => continue,
                            }
                        }
                        let request: Value = serde_json::from_str(&text).unwrap();
                        let items: Vec<_> = request["items"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|item| {
                                let data: Vec<u8> = base64::engine::general_purpose::STANDARD
                                    .decode(item["data"].as_str().unwrap())
                                    .unwrap()
                                    .into_iter()
                                    .map(|byte| byte ^ XOR)
                                    .collect();
                                json!({
                                    "unit": item["unit"],
                                    "data": base64::engine::general_purpose::STANDARD.encode(data),
                                })
                            })
                            .collect();
                        let response = json!({"id": request["id"], "items": items});
                        if ws.send(response.to_string().into()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            url,
            connections,
            frames,
            task,
        }
    }

    fn provider(&self, retry_safe: bool) -> Arc<WsCryptoProvider> {
        Arc::new(WsCryptoProvider::new(WsProviderSpec {
            url: self.url.clone(),
            capabilities: CryptoCapabilities {
                provider_id: "review-transparent-resend".into(),
                crypto_compatibility_id: context().crypto_compatibility_id,
                supported_plaintext_sizes: vec![UNIT as u32],
                max_ciphertext_size: UNIT as u32,
                stateless: true,
                retry_safe,
                batch: BatchCapability {
                    supported: true,
                    max_items: 4,
                    max_bytes: 4096,
                },
                integrity: Capability::Absent,
                context_binding: Capability::Absent,
                replay_protection: Capability::Absent,
            },
            timeout: TIMEOUT,
            max_frame_bytes: 8192,
            tls: None,
        }))
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn frames(&self) -> usize {
        self.frames.load(Ordering::SeqCst)
    }
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x5e5e),
        format_version: 1,
        crypto_compatibility_id: "review-transparent-resend-v1".into(),
    }
}

fn input(unit: u64) -> [PlaintextUnit; 1] {
    [PlaintextUnit {
        unit_index: unit,
        data: SecretBuffer::from_slice(&[unit as u8; UNIT]),
    }]
}

#[tokio::test]
async fn a_lost_connection_from_an_earlier_request_is_sent_once_more_when_retry_safe() {
    let peer = Peer::start(1, Then::Drop).await;
    let provider = peer.provider(true);
    provider.encrypt_batch(&context(), &input(1)).await.unwrap();
    let output = provider.encrypt_batch(&context(), &input(2)).await.unwrap();
    assert_eq!(output[0].data, vec![2 ^ XOR; UNIT]);
    assert_eq!(peer.connections(), 2, "the request reconnected once");
    assert_eq!(peer.frames(), 3);
}

#[tokio::test]
async fn a_lost_connection_from_an_earlier_request_is_not_resent_unless_retry_safe() {
    let peer = Peer::start(1, Then::Drop).await;
    let provider = peer.provider(false);
    provider.encrypt_batch(&context(), &input(1)).await.unwrap();
    let error = provider
        .encrypt_batch(&context(), &input(2))
        .await
        .unwrap_err();
    assert_eq!(error.class(), ErrorClass::Retryable, "{error:?}");
    assert_eq!(peer.connections(), 1);
    assert_eq!(peer.frames(), 2);
}

#[tokio::test]
async fn a_failure_of_the_connection_the_request_opened_is_left_to_the_dispatcher() {
    let peer = Peer::start(0, Then::Drop).await;
    let error = peer
        .provider(true)
        .encrypt_batch(&context(), &input(1))
        .await
        .unwrap_err();
    assert_eq!(error.class(), ErrorClass::Retryable, "{error:?}");
    assert_eq!(
        (peer.connections(), peer.frames()),
        (1, 1),
        "the transport sent the request again on its own, outside the dispatcher's backoff \
         and retry budget"
    );
}

#[tokio::test(start_paused = true)]
async fn a_request_that_timed_out_is_not_sent_again() {
    without_advancing(async {
        let peer = Peer::start(1, Then::Silent).await;
        let provider = peer.provider(true);
        provider.encrypt_batch(&context(), &input(1)).await.unwrap();
        let call = tokio::spawn({
            let provider = provider.clone();
            async move { provider.encrypt_batch(&context(), &input(2)).await }
        });
        while peer.frames() < 2 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(TIMEOUT + Duration::from_millis(1)).await;
        let error = call.await.unwrap().expect_err(
            "the request was sent again after its timeout, outside the dispatcher's backoff and \
             retry budget",
        );
        assert_eq!(error.class(), ErrorClass::Retryable, "{error:?}");
        assert_eq!((peer.connections(), peer.frames()), (1, 2));
    })
    .await;
}
