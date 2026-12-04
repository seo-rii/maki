//! A call the peer answered with a status keeps the cached channel, also
//! when that status is retryable.
//!
//! The provider retires a channel after a failure that may have left it
//! unable to make progress: its own timeout, a cancelled call, an HTTP/2
//! reset or a lost connection (`connection.rs`). A status the peer delivered
//! is no such failure: a server shedding load answers `Unavailable`, a
//! backend restarting behind a proxy is answered with the proxy's 503, and
//! the connection that carried the answer still works. Retired, every such
//! answer made the next call open a new TCP connection and TLS handshake to
//! an endpoint that was already struggling. Whatever the status's class, the
//! next call now uses the same connection; a reset stream still retires it
//! (the control).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use maki_crypto::{
    BatchCapability, Capability, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider,
    ErrorClass, PlaintextUnit, SecretBuffer,
};
use maki_crypto_grpc::{CryptoBatchResponse, CryptoItem, GrpcCryptoProvider, GrpcProviderSpec};
use prost::Message;
use tokio::net::TcpListener;

const UNIT: usize = 512;

#[derive(Clone, Copy, Debug)]
enum Reply {
    /// One message and an OK status in the trailers.
    Ok,
    /// A trailers-only answer: the status in the response headers, which
    /// end the stream.
    TrailersOnly(&'static str),
    /// Response headers, then the status in the trailers, with no message.
    Trailers(&'static str),
    /// An intermediary's answer: this HTTP status, no gRPC status.
    Http(u16),
    /// The stream reset before any response headers.
    Reset(h2::Reason),
}

struct Peer {
    url: String,
    reply: Arc<Mutex<Reply>>,
    connections: Arc<AtomicUsize>,
}

/// An HTTP/2 peer that answers every call with the current `reply` and
/// counts the connections it accepts.
async fn peer() -> Peer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let reply = Arc::new(Mutex::new(Reply::Ok));
    let connections = Arc::new(AtomicUsize::new(0));
    tokio::spawn({
        let reply = reply.clone();
        let connections = connections.clone();
        async move {
            while let Ok((socket, _)) = listener.accept().await {
                connections.fetch_add(1, Ordering::SeqCst);
                let reply = reply.clone();
                tokio::spawn(async move {
                    let Ok(mut connection) = h2::server::handshake(socket).await else {
                        return;
                    };
                    while let Some(Ok((_request, respond))) = connection.accept().await {
                        let current = *reply.lock().unwrap();
                        answer(respond, current);
                    }
                });
            }
        }
    });
    Peer {
        url,
        reply,
        connections,
    }
}

fn answer(mut respond: h2::server::SendResponse<Bytes>, reply: Reply) {
    let grpc = |status: Option<&str>| {
        let mut response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc");
        if let Some(status) = status {
            response = response.header("grpc-status", status);
        }
        response.body(()).unwrap()
    };
    let trailers = |status: &str| {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", status.parse().unwrap());
        trailers
    };
    match reply {
        Reply::Ok => {
            let mut stream = respond.send_response(grpc(None), false).unwrap();
            let message = CryptoBatchResponse {
                items: vec![CryptoItem {
                    unit_index: 1,
                    data: vec![0x4a; UNIT],
                }],
            }
            .encode_to_vec();
            let mut framed = vec![0];
            framed.extend((message.len() as u32).to_be_bytes());
            framed.extend(message);
            stream.send_data(Bytes::from(framed), false).unwrap();
            stream.send_trailers(trailers("0")).unwrap();
        }
        Reply::TrailersOnly(status) => {
            respond.send_response(grpc(Some(status)), true).unwrap();
        }
        Reply::Trailers(status) => {
            let mut stream = respond.send_response(grpc(None), false).unwrap();
            stream.send_trailers(trailers(status)).unwrap();
        }
        Reply::Http(code) => {
            let response = http::Response::builder()
                .status(code)
                .header("content-type", "text/html")
                .body(())
                .unwrap();
            respond.send_response(response, true).unwrap();
        }
        Reply::Reset(reason) => respond.send_reset(reason),
    }
}

fn provider(url: String) -> GrpcCryptoProvider {
    GrpcCryptoProvider::new(GrpcProviderSpec {
        url,
        encrypt_path: "/maki.CryptoService/EncryptBatch".into(),
        decrypt_path: "/maki.CryptoService/DecryptBatch".into(),
        metadata: vec![],
        capabilities: CryptoCapabilities {
            provider_id: "grpc-answered-status".into(),
            crypto_compatibility_id: "grpc-answered-status-v1".into(),
            supported_plaintext_sizes: vec![UNIT as u32],
            max_ciphertext_size: UNIT as u32,
            stateless: true,
            retry_safe: true,
            batch: BatchCapability {
                supported: true,
                max_items: 4,
                max_bytes: 4096,
            },
            integrity: Capability::Absent,
            context_binding: Capability::Absent,
            replay_protection: Capability::Absent,
        },
        timeout: Duration::from_secs(5),
        max_message_bytes: 4096,
    })
    .unwrap()
}

async fn encrypt(provider: &GrpcCryptoProvider) -> Result<(), CryptoError> {
    let context = CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(3),
        format_version: 1,
        crypto_compatibility_id: "grpc-answered-status-v1".into(),
    };
    let item = PlaintextUnit {
        unit_index: 1,
        data: SecretBuffer::from_slice(&[9; UNIT]),
    };
    provider
        .encrypt_batch(&context, std::slice::from_ref(&item))
        .await
        .map(|out| assert_eq!(out.len(), 1))
}

/// The connections a provider opened for one successful call, three calls
/// answered with `failure` and a last successful call. The first call
/// completes an RPC, so the channel is past its initial progress window's
/// grace whatever the later calls do.
async fn connections_across(failure: Reply, class: ErrorClass) -> usize {
    let peer = peer().await;
    let provider = provider(peer.url.clone());
    encrypt(&provider).await.unwrap();
    *peer.reply.lock().unwrap() = failure;
    for _ in 0..3 {
        let error = encrypt(&provider).await.unwrap_err();
        assert_eq!(error.class(), class, "{failure:?}: {error:?}");
        assert!(!error.is_not_sent(), "{failure:?}: {error:?}");
    }
    *peer.reply.lock().unwrap() = Reply::Ok;
    encrypt(&provider).await.unwrap();
    peer.connections.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_retryable_status_the_peer_answered_keeps_the_connection() {
    let mut reconnected = Vec::new();
    // Unavailable, Internal, DeadlineExceeded, Aborted and Unknown: every
    // code the status table maps to retryable, in the response headers and
    // in the trailers.
    for status in ["14", "13", "4", "10", "2"] {
        for failure in [Reply::TrailersOnly(status), Reply::Trailers(status)] {
            let connections = connections_across(failure, ErrorClass::Retryable).await;
            if connections != 1 {
                reconnected.push(format!("{failure:?}: {connections} connections"));
            }
        }
    }
    assert!(
        reconnected.is_empty(),
        "an answered status retired the channel: {reconnected:#?}"
    );
}

#[tokio::test]
async fn an_intermediary_status_keeps_the_connection() {
    let mut reconnected = Vec::new();
    for code in [502, 503, 504, 429] {
        let connections = connections_across(Reply::Http(code), ErrorClass::Retryable).await;
        if connections != 1 {
            reconnected.push(format!("HTTP {code}: {connections} connections"));
        }
    }
    assert!(
        reconnected.is_empty(),
        "an intermediary's answer retired the channel: {reconnected:#?}"
    );
}

/// Statuses that are not retryable kept the connection before; they still do.
#[tokio::test]
async fn control_a_status_that_is_not_retryable_keeps_the_connection() {
    for (failure, class) in [
        (Reply::TrailersOnly("3"), ErrorClass::NonRetryableRequest),
        (Reply::Trailers("8"), ErrorClass::Throttled),
        (Reply::Http(403), ErrorClass::EndpointFatal),
    ] {
        assert_eq!(connections_across(failure, class).await, 1, "{failure:?}");
    }
}

/// A reset stream is a failure of HTTP/2, not an answer: the first one
/// retires the channel, and the next call opens a new connection. That new
/// channel has completed no RPC and is inside its initial progress window,
/// so the later resets keep it and the last call completes on it: two
/// connections.
#[tokio::test]
async fn control_a_reset_stream_retires_the_connection() {
    for reason in [h2::Reason::REFUSED_STREAM, h2::Reason::INTERNAL_ERROR] {
        assert_eq!(
            connections_across(Reply::Reset(reason), ErrorClass::Retryable).await,
            2,
            "{reason:?}"
        );
    }
}
