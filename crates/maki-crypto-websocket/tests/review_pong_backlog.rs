//! A WebSocket endpoint that sends ping frames and never reads its socket
//! grew the client's heap without bound. tungstenite answers every ping with
//! a pong, and while the socket cannot take more bytes each pong stays in
//! its output buffer, whose size limit (`max_write_buffer_size`) was left at
//! its default, unlimited: once the kernel's send buffer was full, the heap
//! grew by about one byte for each byte of pings, and an idle cached
//! connection has no timeout to retire it. The provider now bounds that
//! buffer to one request frame and the library's write buffer, so a pong
//! that would not fit waits in the library's single reply slot, where the
//! next ping's pong replaces it.
//!
//! A counting global allocator measures the peak live heap while the
//! endpoint, after answering one request, writes `FLOOD` bytes of pings with
//! a tiny receive buffer that it never reads.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use maki_crypto::{
    BatchCapability, Capability, CryptoCapabilities, CryptoContext, CryptoProvider, PlaintextUnit,
    SecretBuffer,
};
use maki_crypto_websocket::{WsCryptoProvider, WsProviderSpec};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpSocket;
use tokio::sync::oneshot;

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

// SAFETY: every operation delegates to System; the counters do not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            let size = layout.size() as isize;
            let now = LIVE.fetch_add(size, Ordering::SeqCst) + size;
            PEAK.fetch_max(now, Ordering::SeqCst);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::SeqCst);
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const UNIT: usize = 512;
const MAX_FRAME_BYTES: usize = 64 << 10;
/// Bytes of ping frames the endpoint writes after its answer.
const FLOOD: usize = 48 << 20;
/// What the pong backlog may add to the heap: the bounded output buffer
/// (one request frame and tungstenite's 128 KiB write buffer) with room to
/// spare for its growth by doubling and the read side's buffers. Unbounded,
/// the backlog grows by tens of MiB here: every byte of pings the client has
/// read beyond what its kernel send buffer holds.
const MAX_GROWTH: usize = 4 << 20;

fn provider(url: String) -> WsCryptoProvider {
    WsCryptoProvider::new(WsProviderSpec {
        url,
        capabilities: CryptoCapabilities {
            provider_id: "review-ws-pong-backlog".into(),
            crypto_compatibility_id: "review-pong-backlog-v1".into(),
            supported_plaintext_sizes: vec![UNIT as u32],
            max_ciphertext_size: UNIT as u32,
            stateless: true,
            retry_safe: true,
            batch: BatchCapability {
                supported: true,
                max_items: 1,
                max_bytes: UNIT as u64,
            },
            integrity: Capability::Absent,
            context_binding: Capability::Absent,
            replay_protection: Capability::Absent,
        },
        timeout: Duration::from_secs(60),
        max_frame_bytes: MAX_FRAME_BYTES,
        tls: None,
    })
}

/// A server that answers the first request, then writes `FLOOD` bytes of
/// ping frames straight to its socket and never reads again. `flooded`
/// fires once the last ping is in the server's socket, which needs the
/// client to have read all but what the two kernel buffers between them
/// hold.
async fn server() -> (String, oneshot::Receiver<()>, tokio::task::JoinHandle<()>) {
    let socket = TcpSocket::new_v4().unwrap();
    // The pongs the client sends back stop at once instead of filling a
    // large receive buffer first.
    socket.set_recv_buffer_size(4096).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let (flooded, flood_done) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
        let text = loop {
            match ws.next().await {
                Some(Ok(message)) if message.is_text() => break message.into_text().unwrap(),
                Some(Ok(_)) => continue,
                other => panic!("no request: {other:?}"),
            }
        };
        let request: Value = serde_json::from_str(text.as_str()).unwrap();
        let item = &request["items"][0];
        let data = base64::engine::general_purpose::STANDARD
            .decode(item["data"].as_str().unwrap())
            .unwrap();
        let data: Vec<u8> = data.iter().map(|byte| byte ^ 0x5a).collect();
        let answer = json!({
            "id": request["id"],
            "items": [{
                "unit": item["unit"],
                "data": base64::engine::general_purpose::STANDARD.encode(data),
            }],
        });
        ws.send(answer.to_string().into()).await.unwrap();
        // Unmasked server ping frames with the largest control payload.
        let ping = [&[0x89u8, 125][..], &[0x70; 125]].concat();
        let chunk = ping.repeat((1 << 20) / ping.len());
        let mut written = 0;
        while written < FLOOD {
            ws.get_mut().write_all(&chunk).await.unwrap();
            written += chunk.len();
        }
        let _ = flooded.send(());
        // Keep the connection open, unread, until the test ends.
        std::future::pending::<()>().await;
    });
    (url, flood_done, task)
}

/// One test, so no other test's allocations share the counters.
#[tokio::test(flavor = "current_thread")]
async fn pings_from_a_peer_that_never_reads_do_not_grow_the_heap() {
    let (url, flooded, server) = server().await;
    let provider = provider(url);
    let context = CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(1),
        format_version: 1,
        crypto_compatibility_id: "review-pong-backlog-v1".into(),
    };
    let units = [PlaintextUnit {
        unit_index: 3,
        data: SecretBuffer::from_slice(&[0x42; UNIT]),
    }];
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    // Opens the cached connection, whose reader then answers the pings.
    let ciphertext = provider
        .encrypt_batch(&context, &units)
        .await
        .expect("the endpoint answers the first request");
    assert_eq!(ciphertext[0].data, vec![0x42 ^ 0x5a; UNIT]);
    drop(ciphertext);
    // A client that stopped reading would leave the flood unfinished: fail
    // instead of waiting forever.
    tokio::time::timeout(Duration::from_secs(120), flooded)
        .await
        .expect("the client stopped reading the endpoint's pings")
        .expect("the endpoint wrote every ping");
    let growth = usize::try_from(PEAK.load(Ordering::SeqCst) - base).unwrap_or(0);
    drop(provider);
    server.abort();
    assert!(
        growth <= MAX_GROWTH,
        "the heap grew by {growth} bytes while the client answered {FLOOD} bytes of pings \
         nobody read (bound {MAX_GROWTH})"
    );
}
