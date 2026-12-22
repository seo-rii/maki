//! The size of a new container against what its volume really takes.

use super::*;
use maki_backing::MemBacking;
use maki_core::engine::Engine;
use maki_test_support::{FakeContainerKeys, FakeCryptoProvider};

fn config(unit: u32, size: &str, shard: &str, segment: &str, journal: &str) -> VolumeConfig {
    maki_format::config::parse_config(&format!(
        r#"
config_schema_version = 1
[volume]
name = "sizing"
max_virtual_size = "{size}"
crypto_unit_size = {unit}
shard_logical_size = "{shard}"
[crypto]
provider = "fake"
crypto_compatibility_id = "test-profile-v1"
[crypto.capabilities]
supported_plaintext_sizes = [{unit}]
max_ciphertext_size = {}
[backing]
root = "/unused"
metadata_key = {{ source = "env", name = "unused" }}
journal_segment_size = "{segment}"
journal_max_bytes = "{journal}"
[backing.container]
layout = "fixed"
write_buffer_bytes = "1MiB"
"#,
        unit + 64
    ))
    .unwrap()
}

/// Files, directories included, below `path`.
fn entries(backing: &dyn Backing, path: &str) -> u64 {
    backing
        .list(path)
        .unwrap()
        .iter()
        .map(|name| {
            let child = match path {
                "" => name.clone(),
                parent => format!("{parent}/{name}"),
            };
            1 + backing.list(&child).map_or(0, |_| entries(backing, &child))
        })
        .sum()
}

/// Write every unit over and over with a journal as full as it may become
/// and discards between the writes, which make its segments short. What the
/// volume takes at its largest stays within what its container counts on.
async fn stays_within_its_container(
    unit: u32,
    size: &str,
    shard: &str,
    segment: &str,
    journal: &str,
) {
    let config = config(unit, size, shard, segment, journal);
    let section = config.backing.container.clone().unwrap();
    let need = need(&config).unwrap();
    let shape = shape(&config, &section).unwrap();
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    let keys = FakeContainerKeys(1);
    let superblock = crate::daemon::new_superblock(&config).unwrap();
    ContainerBacking::create(&disk, &keys, shape, [1; 16], |inner| {
        crate::daemon::initialize_superblock(&*inner, superblock, true)
    })
    .unwrap();
    let container: Arc<dyn Backing> = Arc::new(ContainerBacking::open(&disk, &keys).unwrap());
    let mut options = crate::daemon::engine_options(&config);
    // Only the hard limit reclaims, so the journal reaches it.
    options.checkpoint.journal_high_watermark_bytes = u64::MAX;
    let provider = FakeCryptoProvider::new(unit);
    let engine = Engine::attach(container.clone(), Arc::new(provider), options)
        .await
        .unwrap();
    let unit = u64::from(unit);
    let units = engine.size() / unit;
    let (mut chunks, mut files) = (0, 0);
    for write in 0..units + units / 3 {
        let at = write * 7 % units;
        engine
            .write(at * unit, &vec![write as u8; unit as usize], false)
            .await
            .unwrap();
        engine
            .trim((at + units / 2) % units * unit, unit as usize, false)
            .await
            .unwrap();
        let free = container.free_bytes().unwrap().unwrap();
        chunks = chunks.max((shape.capacity_bytes() - free) / maki_container::CHUNK_BYTES);
        if write % 16 == 0 {
            files = files.max(entries(&*container, ""));
        }
    }
    let used = format!(
        "{chunks} of {} chunks, {files} of {} files",
        need.chunks, need.files
    );
    assert!(chunks <= need.chunks && files <= need.files, "{used}");
    // The bound is of the right order, not a guess far above it.
    assert!(2 * chunks > need.chunks && 3 * files > need.files, "{used}");
}

#[tokio::test]
async fn one_record_to_a_segment_fits() {
    stays_within_its_container(4096, "1MiB", "128KiB", "4KiB", "1MiB").await;
}

#[tokio::test]
async fn records_of_half_a_segment_and_more_fit() {
    stays_within_its_container(16384, "4MiB", "1MiB", "24KiB", "2MiB").await;
}

#[tokio::test]
async fn a_journal_of_large_segments_fits() {
    stays_within_its_container(4096, "3MiB", "1MiB", "256KiB", "1MiB").await;
}

/// Opening a container takes longer the larger it is, and systemd ends a
/// start that says nothing for `TimeoutStartSec`: an attach reports the
/// tables it has read beside what recovery reports on its own.
#[cfg(unix)]
#[tokio::test]
async fn opening_a_container_reports_progress() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut reports = Vec::new();
    for container in ["", "fixed", "write-oblivious", "oblivious"] {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, [0x88; 32]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let section = match container {
            "" => String::new(),
            layout => format!("[backing.container]\nlayout = \"{layout}\"\n"),
        };
        let raw = format!(
            r#"
config_schema_version = 1
[volume]
name = "contained"
max_virtual_size = "1MiB"
crypto_unit_size = 4096
shard_logical_size = "128KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-profile-v1"
key = {{ source = "file", name = {key:?} }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4124
[backing]
root = {:?}
metadata_key = {{ source = "file", name = {key:?} }}
journal_segment_size = "256KiB"
journal_max_bytes = "2MiB"
{section}"#,
            dir.path().join("volume")
        );
        let creation = crate::daemon::VolumeCreationConfig::parse(&raw).unwrap();
        creation.create(false).unwrap();
        let config = crate::daemon::parse_and_validate(&raw).unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let report = count.clone();
        let report = Arc::new(move || {
            report.fetch_add(1, Ordering::Relaxed);
        });
        crate::daemon::attach_from_config_with_progress(&config, Some(report), None)
            .await
            .unwrap();
        reports.push(count.load(Ordering::Relaxed));
    }
    let [directory, fixed, write_oblivious, oblivious] = reports[..] else {
        unreachable!()
    };
    assert!(directory < fixed, "{reports:?}");
    // These read a map beside the tables.
    assert!(fixed < write_oblivious.min(oblivious), "{reports:?}");
}

/// A daemon that locks all of its memory is told before it reads a container
/// that it cannot hold, and not ended by an allocation that fails.
#[test]
fn a_container_that_cannot_be_locked_is_refused() {
    let mut config = config(4096, "256MiB", "64MiB", "4MiB", "16MiB");
    let section = config.backing.container.as_mut().unwrap();
    section.layout = ContainerLayout::WriteOblivious;
    section.reads = ContainerReads::Resident;
    let resident = section.clone();
    section.reads = ContainerReads::Direct;
    let direct = section.clone();
    let shape = shape(&config, &resident).unwrap();
    let bound = shape.memory_bound(true, 1);
    assert!(bound > shape.capacity_bytes());
    check_room(&resident, &shape, bound).unwrap();
    let error = check_room(&resident, &shape, bound - 1).unwrap_err();
    let error = error.to_string();
    assert!(error.contains("LimitMEMLOCK, or do not set"), "{error}");
    assert!(error.contains(&bound.to_string()), "{error}");
    check_room(&direct, &shape, bound - 1).unwrap();
    let error = check_room(&direct, &shape, 0).unwrap_err().to_string();
    assert!(
        error.ends_with("raise the service's LimitMEMLOCK"),
        "{error}"
    );
}
