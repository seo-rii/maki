//! A response whose Content-Length was read and checked against
//! `max_response_bytes` is received into one guarded allocation of that
//! length. Growing by doubling from the first chunk instead reallocated a
//! multi-megabyte body about log2(size / first chunk) times, copying,
//! erasing and page-locking it again at each step.
//!
//! A counting global allocator counts the allocations of at least 1 MiB
//! made while one 8 MiB raw response is received. hyper's read buffer stays
//! well below that size, so only the guarded body reaches it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use maki_crypto::{
    BatchCapability, Capability, CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoProvider,
};
use maki_crypto_http::{
    BodySpec, HttpCryptoProvider, HttpProviderSpec, OpSpec, PayloadEncoding, RespKind, RespSpec,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Counting;
static COUNTING: AtomicBool = AtomicBool::new(false);
static LARGE: AtomicUsize = AtomicUsize::new(0);
const LARGE_BYTES: usize = 1 << 20;

// SAFETY: every operation delegates to System; the counters do not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= LARGE_BYTES && COUNTING.load(Ordering::SeqCst) {
            LARGE.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= LARGE_BYTES && COUNTING.load(Ordering::SeqCst) {
            LARGE.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if size >= LARGE_BYTES && COUNTING.load(Ordering::SeqCst) {
            LARGE.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.realloc(pointer, layout, size) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const LIMIT: usize = maki_format::config::DEFAULT_HTTP_MAX_RESPONSE_BYTES as usize;
const UNIT: usize = 4096;

fn provider(url: &str) -> HttpCryptoProvider {
    let operation = OpSpec {
        method: "POST".into(),
        path: "/decrypt".into(),
        headers: vec![],
        query: vec![],
        body: BodySpec::Raw,
        response: RespSpec {
            kind: RespKind::Raw,
            data_path: None,
            encoding: PayloadEncoding::Base64,
            items_path: None,
            item_index_path: None,
        },
    };
    HttpCryptoProvider::new(HttpProviderSpec {
        base_url: url.into(),
        encrypt: operation.clone(),
        decrypt: operation,
        capabilities: CryptoCapabilities {
            provider_id: "response-preallocation".into(),
            crypto_compatibility_id: "response-preallocation-v1".into(),
            supported_plaintext_sizes: vec![UNIT as u32],
            max_ciphertext_size: UNIT as u32 + 28,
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
        max_response_bytes: LIMIT,
        tls: None,
    })
    .unwrap()
}

/// One test, so no other test's allocations share the counter.
#[tokio::test(flavor = "current_thread")]
async fn a_declared_response_length_is_received_into_one_allocation() {
    let body: Vec<u8> = (0..LIMIT).map(|byte| (byte % 251) as u8).collect();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\n\
         content-length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(&body);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut seen = Vec::new();
        let mut buffer = [0u8; 16384];
        loop {
            let length = socket.read(&mut buffer).await.unwrap();
            assert_ne!(length, 0, "the request ended early");
            seen.extend_from_slice(&buffer[..length]);
            if let Some(end) = seen.windows(4).position(|part| part == b"\r\n\r\n") {
                if seen.len() >= end + 4 + UNIT {
                    break;
                }
            }
        }
        // Several writes, so the client reads the body in many chunks.
        for part in response.chunks(64 << 10) {
            socket.write_all(part).await.unwrap();
            socket.flush().await.unwrap();
            tokio::task::yield_now().await;
        }
        socket
    });

    let provider = provider(&url);
    let context = CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(1),
        format_version: 1,
        crypto_compatibility_id: "response-preallocation-v1".into(),
    };
    let units = vec![CiphertextUnit {
        unit_index: 0,
        data: vec![7u8; UNIT],
    }];
    COUNTING.store(true, Ordering::SeqCst);
    let result = provider.decrypt_batch(&context, &units).await;
    COUNTING.store(false, Ordering::SeqCst);
    let large = LARGE.load(Ordering::SeqCst);
    let result = result.unwrap();
    drop(server.await.unwrap());

    assert_eq!(result.len(), 1);
    assert!(result[0].data.expose() == body.as_slice(), "body differs");
    assert_eq!(
        large, 1,
        "an {LIMIT}-byte response with a declared length made {large} allocation(s) of at least \
         {LARGE_BYTES} bytes; one, of the declared length, suffices"
    );
}
