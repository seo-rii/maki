//! Physical journal boundaries with encrypted metadata. Exercise the whole
//! recovery path (including verified rewrites) against a framing test double.

use std::io;
use std::sync::Arc;

use maki_backing::{Backing, MetadataCipher, METADATA_OVERHEAD};
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::geometry::Geometry;
use maki_format::init::create_volume_with_discard;
use maki_format::journal::SegmentHeader;
use maki_format::layout;
use maki_format::sealed::SealedBacking;
use maki_format::superblock::Superblock;
use maki_test_support::crash_backing::FaultOp;
use maki_test_support::CrashableBacking;
use uuid::Uuid;

// The fixed overhead and path/offset checks are what matters to the
// scanner. The real AEAD is exercised by the daemon tests.
struct Framing;

impl MetadataCipher for Framing {
    fn seal(&self, path: &str, offset: u64, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mut checksum = crc32fast::Hasher::new();
        checksum.update(path.as_bytes());
        checksum.update(&offset.to_le_bytes());
        checksum.update(plaintext);
        let mut bytes = vec![0x97; METADATA_OVERHEAD];
        bytes[..4].copy_from_slice(&checksum.finalize().to_le_bytes());
        bytes.extend_from_slice(plaintext);
        Ok(bytes)
    }

    fn unseal(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<Vec<u8>> {
        if let Some(body) = bytes.get(METADATA_OVERHEAD..) {
            if self.seal(path, offset, body)? == bytes {
                return Ok(body.to_vec());
            }
        }
        Err(io::ErrorKind::InvalidData.into())
    }
}

fn backing(disk: &CrashableBacking) -> Arc<dyn Backing> {
    Arc::new(SealedBacking::new(
        disk.process(),
        Arc::new(Framing),
        Arc::new(Framing),
        Uuid::from_u128(0x57),
    ))
}

fn create(disk: &CrashableBacking) -> Volume {
    let geometry = Geometry::compute(512, 512, 512, 512, 16 << 10, 8 << 10).unwrap();
    create_volume_with_discard(
        backing(disk).as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: Uuid::from_u128(0x57),
            provider_type: "fake".into(),
            crypto_compatibility_id: "journal".into(),
            key_identity: "key".into(),
            geometry,
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    // Two ordinary records would fit. Two sealed records must roll.
    Volume::recover(
        backing(disk),
        VolumeOptions {
            journal_segment_size: 1160,
        },
    )
    .unwrap()
}

#[test]
fn sealed_frames_charge_every_header_and_recover_an_acknowledged_discard() {
    let disk = CrashableBacking::new().with_tearing(512);
    let mut volume = create(&disk);
    volume.write_ct(0, &[7; 512], false).unwrap();
    assert_eq!(volume.journal_pending_bytes(), 60 + 512);
    let next = volume.journal_record_len(512);
    assert_eq!(volume.journal_append_footprint([next]), 48 + 60 + 512);
    volume.write_ct(1, &[8; 512], false).unwrap();
    assert_eq!(volume.checkpoint_lag_bytes(), 60 + 512);
    volume.discard_ct(0, true).unwrap();
    assert_eq!(volume.checkpoint_lag_bytes(), 2 * (60 + 512) + 60);
    assert_eq!(volume.journal_total_bytes(), 2 * (48 + 60 + 512) + 60);
    drop(volume);
    disk.crash_all_lost();
    let reopened = Volume::recover(backing(&disk), VolumeOptions::default()).unwrap();
    assert_eq!(reopened.checkpoint_sequence(), 3);
    assert!(reopened.read_ct(0).unwrap().is_none());
    assert_eq!(reopened.read_ct(1).unwrap().unwrap().1, [8; 512]);
}

#[test]
fn an_invalid_sealed_header_is_only_a_torn_tail_outside_the_durable_boundary() {
    for durable in [false, true] {
        let disk = CrashableBacking::new().with_tearing(512);
        let mut volume = create(&disk);
        volume.write_ct(0, &[7; 512], true).unwrap();
        volume.discard_ct(0, durable).unwrap();
        drop(volume);
        let file = disk.open(&layout::journal_segment(0), false).unwrap();
        let offset = 48 + 60 + 512;
        let mut byte = [0];
        file.read_at(offset, &mut byte).unwrap();
        file.write_at(offset, &[byte[0] ^ 1]).unwrap();
        let reopened = Volume::recover(backing(&disk), VolumeOptions::default());
        if durable {
            assert!(reopened.is_err());
        } else {
            let reopened = reopened.unwrap();
            assert_eq!(reopened.checkpoint_sequence(), 1);
            assert_eq!(reopened.read_ct(0).unwrap().unwrap().1, [7; 512]);
        }
    }
}

#[test]
fn a_sealed_volume_refuses_an_intact_plain_segment_header() {
    let disk = CrashableBacking::new().with_tearing(512);
    let mut volume = create(&disk);
    volume.write_ct(1, &[7; 512], true).unwrap();
    let ordinary = SegmentHeader {
        segment_index: 0,
        volume_uuid: volume.superblock().volume_uuid,
        base_sequence: 1,
    };
    drop(volume);
    disk.open(&layout::journal_segment(0), false)
        .unwrap()
        .write_at(0, &ordinary.encode())
        .unwrap();
    assert!(Volume::recover(backing(&disk), VolumeOptions::default()).is_err());
}

#[test]
fn a_failed_sync_redirties_the_physical_sealed_frame() {
    let disk = CrashableBacking::new().with_tearing(512);
    let mut volume = create(&disk);
    volume.write_ct(1, &[7; 512], false).unwrap();
    disk.set_fault_hook(Some(Arc::new(|op| {
        matches!(op, FaultOp::SyncData { path } if path.starts_with("journal/seg-"))
            .then(|| io::Error::other("lost dirty bits"))
    })));
    assert!(volume.flush().is_err());
    disk.set_fault_hook(None);
    volume.flush().unwrap();
    drop(volume);
    disk.crash_all_lost();
    let reopened = Volume::recover(backing(&disk), VolumeOptions::default()).unwrap();
    assert_eq!(reopened.read_ct(1).unwrap().unwrap().1, [7; 512]);
}
