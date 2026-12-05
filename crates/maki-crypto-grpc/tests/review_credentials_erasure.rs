//! Inspect the specification's credential bytes immediately before deallocation.
use maki_crypto::{BatchCapability, Capability, CryptoCapabilities, CryptoError};
use maki_crypto_grpc::{GrpcCryptoProvider, GrpcProviderSpec};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

struct Observer;
static POINTER: AtomicUsize = AtomicUsize::new(0);
static LENGTH: AtomicUsize = AtomicUsize::new(0);
static RELEASED: AtomicBool = AtomicBool::new(false);
static ERASED: AtomicBool = AtomicBool::new(false);
// SAFETY: delegated allocations are read only when watch registered the byte
// range of a live String. The bytes in that range were initialized by the
// String, and are inspected before its allocation is freed.
unsafe impl GlobalAlloc for Observer {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if POINTER.load(Ordering::SeqCst) == pointer as usize {
            let length = LENGTH.load(Ordering::SeqCst);
            let erased = length <= layout.size()
                && unsafe { std::slice::from_raw_parts(pointer, length) }
                    .iter()
                    .all(|byte| *byte == 0);
            ERASED.store(erased, Ordering::SeqCst);
            RELEASED.store(true, Ordering::SeqCst);
            POINTER.store(0, Ordering::SeqCst);
        }
        unsafe { System.dealloc(pointer, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: Observer = Observer;

fn watch(value: &str) {
    RELEASED.store(false, Ordering::SeqCst);
    ERASED.store(false, Ordering::SeqCst);
    LENGTH.store(value.len(), Ordering::SeqCst);
    POINTER.store(value.as_ptr() as usize, Ordering::SeqCst);
}
fn spec() -> GrpcProviderSpec {
    let credential = "M".repeat(256);
    watch(&credential);
    GrpcProviderSpec {
        url: "malformed-url".into(),
        encrypt_path: "/maki.CryptoService/EncryptBatch".into(),
        decrypt_path: "/maki.CryptoService/DecryptBatch".into(),
        metadata: vec![("authorization".into(), credential)],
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
        timeout: Duration::from_secs(1),
        max_message_bytes: 65536,
    }
}
fn assert_erased(case: &str) {
    assert!(
        RELEASED.load(Ordering::SeqCst),
        "{case}: credential not released"
    );
    assert!(
        ERASED.load(Ordering::SeqCst),
        "{case}: credential survived in allocation"
    );
}
#[test]
fn every_owned_spec_and_provider_erases_credentials() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let unerased = "M".repeat(256);
    watch(&unerased);
    drop(unerased);
    assert!(RELEASED.load(Ordering::SeqCst));
    assert!(!ERASED.load(Ordering::SeqCst));

    drop(spec());
    assert_erased("spec drop");
    let original = spec();
    let cloned = original.clone();
    watch(&cloned.metadata[0].1);
    drop(cloned);
    assert_erased("clone drop");
    watch(&original.metadata[0].1);
    drop(original);
    assert_erased("original drop");
    assert!(GrpcCryptoProvider::new(spec()).is_err());
    assert_erased("bad URL");
    let mut valid = spec();
    valid.url = "http://127.0.0.1:7000".into();
    drop(GrpcCryptoProvider::new(valid).unwrap());
    assert_erased("provider drop");
    let mut invalid_metadata = spec();
    invalid_metadata.url = "http://127.0.0.1:7000".into();
    invalid_metadata.metadata[0].0 = "bad key".into();
    assert!(GrpcCryptoProvider::new(invalid_metadata).is_err());
    assert_erased("bad metadata key");
    let mut invalid_value = spec();
    invalid_value.url = "http://127.0.0.1:7000".into();
    invalid_value.metadata[0].1.push('\n');
    watch(&invalid_value.metadata[0].1);
    assert!(matches!(
        GrpcCryptoProvider::new(invalid_value),
        Err(CryptoError::ProviderFatal(message)) if message.contains("bad metadata value")
    ));
    assert_erased("bad metadata value");
}
