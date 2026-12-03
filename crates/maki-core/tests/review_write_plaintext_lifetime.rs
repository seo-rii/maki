//! A write needs its whole-unit plaintext only until the provider has
//! encrypted it. The write path kept those buffers (including the bytes a
//! read-modify-write copied from the old version) alive until its journal
//! task returned: across the volume-lock wait, the append, a FUA
//! `fdatasync`, a wait in the reclaim queue and an inline checkpoint, which
//! kept plaintext (page-locked under secure-buffers) resident next to its
//! ciphertext for seconds.
//!
//! The provider records the address of every plaintext buffer it encrypts;
//! the global allocator forgets an address once it is freed; the journal's
//! append failpoint counts the addresses still allocated.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit,
};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::failpoints::{self, FailpointAction};
use maki_test_support::{CrashableBacking, FakeCryptoProvider, ManualClock};

const UNIT: u32 = 1024;

/// Addresses of plaintext allocations handed to the provider and not yet
/// freed; 0 marks a free slot.
static WATCHED: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];

struct ForgetFreed;

// SAFETY: every call is forwarded to `System` unchanged; `dealloc` only
// compares the freed address with the watched ones first.
unsafe impl GlobalAlloc for ForgetFreed {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        for watched in &WATCHED {
            let _ = watched.compare_exchange(ptr as usize, 0, Ordering::SeqCst, Ordering::SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: ForgetFreed = ForgetFreed;

fn live_watched() -> usize {
    WATCHED
        .iter()
        .filter(|watched| watched.load(Ordering::SeqCst) != 0)
        .count()
}

/// Records the address of each plaintext buffer it encrypts while armed.
struct RecordingProvider {
    inner: FakeCryptoProvider,
    armed: AtomicBool,
    recorded: AtomicUsize,
}

#[async_trait]
impl CryptoProvider for RecordingProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }
    async fn encrypt_batch(
        &self,
        ctx: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        if self.armed.load(Ordering::SeqCst) {
            for item in items {
                let address = item.data.expose().as_ptr() as usize;
                let slot = WATCHED
                    .iter()
                    .find(|watched| {
                        watched
                            .compare_exchange(0, address, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                    })
                    .is_some();
                assert!(slot, "more plaintext buffers than watch slots");
                self.recorded.fetch_add(1, Ordering::SeqCst);
            }
        }
        self.inner.encrypt_batch(ctx, items).await
    }
    async fn decrypt_batch(
        &self,
        ctx: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.inner.decrypt_batch(ctx, items).await
    }
}

async fn fixture() -> (Arc<RecordingProvider>, Engine) {
    let backing = Arc::new(CrashableBacking::new().with_tearing(512));
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0x11fe),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, UNIT, 512, UNIT + 8, 64 * 1024, 16 * 1024).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let provider = Arc::new(RecordingProvider {
        inner: FakeCryptoProvider::new(UNIT),
        armed: AtomicBool::new(false),
        recorded: AtomicUsize::new(0),
    });
    let engine = Engine::attach(
        backing.process(),
        provider.clone() as Arc<dyn CryptoProvider>,
        EngineOptions {
            checkpoint: CheckpointPolicy {
                journal_high_watermark_bytes: u64::MAX,
                emergency_reserve_bytes: 0,
                low_space_checkpoint_bytes: 0,
                interval: Duration::from_secs(1 << 30),
                ..Default::default()
            },
            clock: Some(Arc::new(ManualClock::new())),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    (provider, engine)
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // failpoints are process-global
async fn a_write_frees_its_plaintext_before_the_journal_append() {
    let _lock = failpoints::test_lock();
    let (provider, engine) = fixture().await;
    engine
        .write(0, &[1; 3 * UNIT as usize], true)
        .await
        .unwrap();

    let appends = Arc::new(AtomicUsize::new(0));
    let live_at_append = Arc::new(AtomicUsize::new(0));
    let _append = {
        let (appends, live_at_append) = (appends.clone(), live_at_append.clone());
        failpoints::set(
            "journal.append.write",
            FailpointAction::Callback(Arc::new(move || {
                appends.fetch_add(1, Ordering::SeqCst);
                live_at_append.fetch_max(live_watched(), Ordering::SeqCst);
                None
            })),
        )
    };
    // Units 0 and 2 are partial (read, modified and re-encrypted), unit 1
    // is written whole.
    provider.armed.store(true, Ordering::SeqCst);
    engine
        .write(u64::from(UNIT) / 2, &[2; 2 * UNIT as usize], true)
        .await
        .unwrap();
    provider.armed.store(false, Ordering::SeqCst);

    assert_eq!(provider.recorded.load(Ordering::SeqCst), 3);
    assert_eq!(appends.load(Ordering::SeqCst), 3);
    assert_eq!(
        live_at_append.load(Ordering::SeqCst),
        0,
        "plaintext buffers were still allocated when the journal appended"
    );
    let mut expected = vec![1; 3 * UNIT as usize];
    expected[UNIT as usize / 2..UNIT as usize / 2 + 2 * UNIT as usize].fill(2);
    assert_eq!(engine.read(0, expected.len()).await.unwrap(), expected);
}
