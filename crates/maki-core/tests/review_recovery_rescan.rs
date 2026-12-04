//! Recovery reads an accepted journal prefix more than once: the scan
//! validates it, the verified rewrite makes exactly those bytes durable, and
//! attach's replay reads the records again to write them into slots. Every
//! later read must prove that it sees the bytes the scan accepted, by the
//! scan's fingerprint, not only by the outcome, length and record count: a
//! record whose payload was replaced by another CRC-valid one of the same
//! length passes those, and replay would write ciphertext nobody
//! acknowledged into the slot.

use std::io;
use std::sync::{Arc, Mutex};

use maki_backing::{Backing, BackingFile, MemBacking, VolumeLock};
use maki_core::recovery::RecoveryError;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::geometry::Geometry;
use maki_format::journal::{encode_record_parts, SEGMENT_HEADER_SIZE};
use maki_format::superblock::Superblock;
use maki_format::{init, layout};

const CT_LEN: usize = 540;

/// Rewrites a journal segment's bytes when recovery opens the durable mark
/// to write it: after the verified rewrite of every accepted prefix, before
/// replay reads the records again.
#[derive(Default)]
struct SwapAfterRewrite {
    inner: MemBacking,
    swap: Mutex<Option<(String, u64, Vec<u8>)>>,
}

impl Backing for SwapAfterRewrite {
    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        if path == layout::JOURNAL_DURABLE_MARK && create {
            if let Some((segment, offset, bytes)) = self.swap.lock().unwrap().take() {
                self.inner.open(&segment, false)?.write_at(offset, &bytes)?;
            }
        }
        self.inner.open(path, create)
    }
    fn exists(&self, path: &str) -> io::Result<bool> {
        self.inner.exists(path)
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.inner.remove(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.inner.list(dir)
    }
    fn sync_dir(&self, dir: &str) -> io::Result<()> {
        self.inner.sync_dir(dir)
    }
    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock(path)
    }
}

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: uuid::Uuid::from_u128(0x2e5c_a11e),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, 512, 512, 544, 8192, 4096).unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

fn options() -> VolumeOptions {
    VolumeOptions {
        journal_segment_size: 4096,
    }
}

/// A volume whose journal holds one acknowledged record (unit 0, sequence
/// 1) that no checkpoint has applied, and the path of its segment.
fn volume_with_one_journaled_write() -> (Arc<SwapAfterRewrite>, String) {
    let backing = Arc::new(SwapAfterRewrite::default());
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    let mut volume = Volume::recover(backing.clone(), options()).unwrap();
    volume.write_ct(0, &[7; CT_LEN], true).unwrap();
    drop(volume);
    let segments: Vec<String> = backing
        .list(layout::JOURNAL_DIR)
        .unwrap()
        .into_iter()
        .filter(|name| layout::parse_journal_segment(name).is_some())
        .collect();
    assert_eq!(segments.len(), 1, "premise: one journal segment");
    let path = format!("{}/{}", layout::JOURNAL_DIR, segments[0]);
    (backing, path)
}

#[test]
fn replay_refuses_a_record_replaced_after_the_scan_accepted_it() {
    let (backing, segment) = volume_with_one_journaled_write();
    // The same sequence, unit and length, with valid CRCs: only the
    // payload differs from what was acknowledged and scanned.
    let replacement = encode_record_parts(1, 0, &[9; CT_LEN]).unwrap();
    *backing.swap.lock().unwrap() = Some((segment, SEGMENT_HEADER_SIZE as u64, replacement));

    let result = Volume::recover(backing.clone(), options());
    assert!(
        backing.swap.lock().unwrap().is_none(),
        "premise: the segment was rewritten between the verified rewrite and replay"
    );
    match result {
        Err(RecoveryError::Corrupt(message)) => assert!(
            message.contains("changed after validation"),
            "unexpected refusal: {message}"
        ),
        Err(other) => panic!("expected a corruption refusal, got {other:?}"),
        Ok(volume) => panic!(
            "recovery replayed a record it never validated: unit 0 now holds {:?}",
            volume.read_ct(0).unwrap().map(|(_, ct)| ct[0])
        ),
    }
}

#[test]
fn replay_of_the_unchanged_prefix_applies_the_acknowledged_record() {
    let (backing, _) = volume_with_one_journaled_write();
    let volume = Volume::recover(backing, options()).unwrap();
    assert_eq!(volume.read_ct(0).unwrap().unwrap().1, vec![7; CT_LEN]);
}
