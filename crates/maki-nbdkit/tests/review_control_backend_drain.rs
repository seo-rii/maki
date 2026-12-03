//! A control backend for an adapter built from an engine drains that
//! adapter's NBD I/O. `EngineControlBackend::new` keeps a gate of its own,
//! which closes admission for control verbs only, so nothing public could
//! build a backend whose acknowledged drain stopped the adapter's writers.

use std::sync::Arc;

use maki_control::server::ControlBackend;
use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_nbdkit::adapter::{NbdAdapter, ESHUTDOWN};
use maki_test_support::{CrashableBacking, FakeCryptoProvider};
use serde_json::json;

const UNIT: usize = 4096;

fn adapter() -> NbdAdapter {
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0x5d),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, 4096, 512, 4104, 2 << 20, 256 << 10).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let engine = runtime
        .block_on(Engine::attach(
            backing.process(),
            Arc::new(FakeCryptoProvider::new(UNIT as u32)),
            EngineOptions {
                checkpoint: CheckpointPolicy {
                    emergency_reserve_bytes: 0,
                    ..Default::default()
                },
                ..Default::default()
            },
        ))
        .unwrap();
    NbdAdapter::from_engine(engine, runtime)
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn the_adapters_control_backend_drains_its_nbd_io() {
    let adapter = adapter();
    adapter.pwrite(&[0x5a; UNIT], 0, false).unwrap();
    let backend = adapter
        .control_backend("vol")
        .expect("a serving adapter has an engine");
    assert_eq!(block_on(backend.status())["io_state"], json!("running"));

    let drained = block_on(backend.drain()).unwrap();
    assert_eq!(block_on(backend.status())["io_state"], json!("drained"));
    assert!(drained > 0, "the drain checkpointed the acknowledged write");
    assert_eq!(
        adapter
            .pwrite(&[0x5b; UNIT], 0, false)
            .expect_err("a drained adapter admitted a write")
            .errno,
        ESHUTDOWN
    );
    assert_eq!(
        adapter
            .pread(&mut [0; UNIT], 0)
            .expect_err("a drained adapter admitted a read")
            .errno,
        ESHUTDOWN
    );
    adapter.shutdown().unwrap();
    assert!(
        adapter.control_backend("vol").is_none(),
        "a shut down adapter has no engine to report on"
    );
}
