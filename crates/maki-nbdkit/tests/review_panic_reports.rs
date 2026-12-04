//! A panic caught at the adapter's engine-call boundary fails the request
//! with EIO and its message, and is counted in `maki status`
//! (`panics_caught_total`) and `maki metrics` (`maki_panics_caught_total`):
//! nothing counted caught panics, so alerting on one needed log scraping.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use maki_control::server::ControlBackend;
use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit,
};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_nbdkit::adapter::{NbdAdapter, EIO};
use maki_test_support::{CrashableBacking, FakeCryptoProvider};

const UNIT: u32 = 1024;

/// Panics in `encrypt_batch` once armed.
struct PanickingProvider {
    inner: FakeCryptoProvider,
    armed: AtomicBool,
}

#[async_trait]
impl CryptoProvider for PanickingProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        if self.armed.load(Ordering::SeqCst) {
            panic!("fixture provider panic {}", items.len());
        }
        self.inner.encrypt_batch(context, items).await
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.inner.decrypt_batch(context, items).await
    }
}

fn fixture() -> (Arc<PanickingProvider>, NbdAdapter) {
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: Default::default(),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, UNIT, 512, UNIT + 8, 64 * UNIT as u64, 16384).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let provider = Arc::new(PanickingProvider {
        inner: FakeCryptoProvider::new(UNIT),
        armed: AtomicBool::new(false),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let engine = runtime
        .block_on(Engine::attach(
            backing,
            provider.clone(),
            EngineOptions {
                checkpoint: CheckpointPolicy {
                    emergency_reserve_bytes: 0,
                    low_space_checkpoint_bytes: 0,
                    ..Default::default()
                },
                ..Default::default()
            },
        ))
        .unwrap();
    runtime.block_on(engine.stop_checkpoint_worker());
    (provider, NbdAdapter::from_engine(engine, runtime))
}

fn counts(adapter: &NbdAdapter) -> (u64, u64) {
    let control = adapter.control_backend("panics").expect("attached");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let status = runtime.block_on(control.status());
    let metrics = runtime.block_on(control.metrics());
    let status = status["panics_caught_total"]
        .as_u64()
        .unwrap_or_else(|| panic!("no caught panic count in status: {status}"));
    let metrics = metrics["maki_panics_caught_total"]
        .as_u64()
        .unwrap_or_else(|| panic!("no caught panic counter in metrics: {metrics}"));
    (status, metrics)
}

#[test]
fn a_panic_caught_at_the_engine_boundary_is_reported_and_counted() {
    let (provider, adapter) = fixture();
    let (status_before, metrics_before) = counts(&adapter);
    provider.armed.store(true, Ordering::SeqCst);
    let error = adapter
        .pwrite(&[7; UNIT as usize], 0, true)
        .expect_err("the provider panicked");
    provider.armed.store(false, Ordering::SeqCst);
    assert_eq!(error.errno, EIO);
    assert_eq!(error.cause, "panic");
    assert!(
        error.message.contains("fixture provider panic 1"),
        "{}",
        error.message
    );
    let (status_after, metrics_after) = counts(&adapter);
    // Other tests of this binary may catch panics meanwhile: the counter is
    // process-wide, so only a lower bound holds.
    assert!(
        status_after > status_before,
        "{status_before} -> {status_after}"
    );
    assert!(
        metrics_after > metrics_before,
        "{metrics_before} -> {metrics_after}"
    );
}
