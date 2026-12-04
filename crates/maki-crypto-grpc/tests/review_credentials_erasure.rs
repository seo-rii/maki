//! Every copy of a credential the provider makes must be erased before it
//! is freed: the specification's own, the validated metadata the
//! constructor parses, and the metadata value each RPC makes and hands to
//! tonic, hyper and h2.
//!
//! The global allocator scans every allocation this thread frees, while it
//! is still live, for a run of the credential's marker byte; no pointer is
//! read after deallocation. The default `realloc` moves through `alloc`, a
//! copy and `dealloc`, so a buffer that grew is scanned too. The fake
//! server runs on a thread of its own, which is not watched: what it
//! decodes is not the provider's.
use bytes::Bytes;
use maki_crypto::{
    BatchCapability, Capability, CryptoCapabilities, CryptoContext, CryptoProvider, PlaintextUnit,
    SecretBuffer,
};
use maki_crypto_grpc::{GrpcCryptoProvider, GrpcProviderSpec};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The credential: a run of this byte, longer than the scanned window.
const MARKER: u8 = b'M';
const WINDOW: usize = 64;

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static COPIES: Cell<usize> = const { Cell::new(0) };
}

struct Observer;
// SAFETY: every allocation is initialised by `System.alloc_zeroed`, and a
// live one is read only before it is handed to `System.dealloc`. The
// thread-local bookkeeping is const-initialised and allocates nothing.
unsafe impl GlobalAlloc for Observer {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if layout.size() >= WINDOW && WATCHING.try_with(Cell::get).unwrap_or(false) {
            let bytes = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
            if bytes
                .windows(WINDOW)
                .any(|window| window.iter().all(|byte| *byte == MARKER))
            {
                let _ = COPIES.try_with(|copies| copies.set(copies.get() + 1));
            }
        }
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Observer = Observer;

fn credential() -> String {
    credential_with(b"")
}

/// The credential followed by `suffix`, built in place: a copy the test
/// itself made and dropped would be counted.
fn credential_with(suffix: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(256 + suffix.len());
    bytes.resize(256, MARKER);
    bytes.extend_from_slice(suffix);
    String::from_utf8(bytes).unwrap()
}

/// The copies of the credential this thread freed unerased while `run` ran.
fn unerased_copies(run: impl FnOnce()) -> usize {
    COPIES.with(|copies| copies.set(0));
    WATCHING.with(|watching| watching.set(true));
    run();
    WATCHING.with(|watching| watching.set(false));
    COPIES.with(Cell::get)
}

fn spec(url: &str) -> GrpcProviderSpec {
    spec_with(url, "authorization", credential())
}

/// A specification whose one metadata entry is `key` and `value`. The value
/// is moved in, never replaced: the string replaced would be freed unerased.
fn spec_with(url: &str, key: &str, value: String) -> GrpcProviderSpec {
    GrpcProviderSpec {
        url: url.into(),
        encrypt_path: "/maki.CryptoService/EncryptBatch".into(),
        decrypt_path: "/maki.CryptoService/DecryptBatch".into(),
        metadata: vec![(key.into(), value)],
        capabilities: CryptoCapabilities {
            provider_id: "remote-grpc".into(),
            crypto_compatibility_id: "review-v1".into(),
            supported_plaintext_sizes: vec![4096],
            max_ciphertext_size: 4384,
            stateless: true,
            retry_safe: true,
            batch: BatchCapability::default(),
            integrity: Capability::Absent,
            context_binding: Capability::Absent,
            replay_protection: Capability::Absent,
        },
        timeout: Duration::from_secs(30),
        max_message_bytes: 65536,
    }
}

/// The scan sees a credential freed unerased: without this, a test that
/// finds no copy proves nothing.
#[test]
fn the_observer_sees_an_unerased_credential() {
    assert_eq!(unerased_copies(|| drop(credential())), 1);
}

/// A named step that builds and drops what it owns.
type Case = Box<dyn FnOnce()>;

#[test]
fn every_owned_spec_and_provider_erases_credentials() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let cases: [(&str, Case); 6] = [
        ("spec drop", Box::new(|| drop(spec("malformed-url")))),
        (
            "clone and original drop",
            Box::new(|| {
                let original = spec("malformed-url");
                drop(original.clone());
                drop(original);
            }),
        ),
        (
            "bad URL",
            Box::new(|| assert!(GrpcCryptoProvider::new(spec("malformed-url")).is_err())),
        ),
        (
            "provider drop",
            Box::new(|| drop(GrpcCryptoProvider::new(spec("http://127.0.0.1:7000")).unwrap())),
        ),
        (
            "bad metadata key",
            Box::new(|| {
                let invalid = spec_with("http://127.0.0.1:7000", "bad key", credential());
                assert!(GrpcCryptoProvider::new(invalid).is_err());
            }),
        ),
        (
            "bad metadata value",
            Box::new(|| {
                let invalid = spec_with(
                    "http://127.0.0.1:7000",
                    "authorization",
                    credential_with(b"\n"),
                );
                assert!(GrpcCryptoProvider::new(invalid).is_err());
            }),
        ),
    ];
    let mut failures = Vec::new();
    for (case, run) in cases {
        let copies = unerased_copies(run);
        if copies != 0 {
            failures.push(format!("{case}: {copies} credential copies freed unerased"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `CryptoItem { unit_index: 0, data: "AAAA" }` as a `CryptoBatchResponse`
/// field, length-prefixed as a gRPC body frames it.
fn response_message() -> Bytes {
    let message = [0x0a, 6, 0x12, 4, b'A', b'A', b'A', b'A'];
    let mut framed = vec![0, 0, 0, 0, message.len() as u8];
    framed.extend_from_slice(&message);
    Bytes::from(framed)
}

/// Answer every RPC on `listener` with one item, on a thread of its own.
/// `received` is set once a request carried the credential.
fn serve(listener: std::net::TcpListener, received: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let received = received.clone();
                tokio::spawn(async move {
                    let mut connection = h2::server::handshake(socket).await.unwrap();
                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        if request
                            .headers()
                            .get("authorization")
                            .is_some_and(|value| value.as_bytes() == credential().as_bytes())
                        {
                            received.store(true, Ordering::SeqCst);
                        }
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut stream = respond.send_response(response, false).unwrap();
                        stream.send_data(response_message(), false).unwrap();
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        let _ = stream.send_trailers(trailers);
                    }
                });
            }
        });
    });
}

/// Each RPC parses the credential into a metadata value of its own and hands
/// it to tonic, hyper and h2. Every copy freed while the provider is built,
/// sends a request, is dropped and its connection closes must be erased.
#[test]
fn a_request_erases_every_copy_of_its_credential() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let received = Arc::new(AtomicBool::new(false));
    serve(listener, received.clone());
    let context = CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(1),
        format_version: 1,
        crypto_compatibility_id: "review-v1".into(),
    };
    let units = vec![PlaintextUnit {
        unit_index: 0,
        data: SecretBuffer::from_slice(&[1; 16]),
    }];
    let mut sent = false;
    let copies = unerased_copies(|| {
        // The provider's channel and its connection run on this thread, and
        // dropping the runtime ends them here too.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let provider = GrpcCryptoProvider::new(spec(&url)).unwrap();
            let result = provider.encrypt_batch(&context, &units).await;
            sent = result.is_ok_and(|items| items.len() == 1);
            drop(provider);
        });
        drop(runtime);
    });
    assert!(sent, "the request did not succeed");
    assert!(
        received.load(Ordering::SeqCst),
        "the server did not receive the credential"
    );
    assert_eq!(copies, 0, "credential copies freed unerased");
}
