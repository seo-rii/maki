//! File operations should either preserve a readable record or refuse the
//! change before touching the file.

mod common;

use std::io;
use std::sync::Arc;

use maki_backing::{Backing, MemBacking};
use maki_container::Layout;
use maki_crypto::SecretBuffer;
use maki_crypto_local::metadata::MetadataKey;
use maki_format::layout::{CHECKPOINT_DIR, CHECKPOINT_STATE_A as A, CHECKPOINT_STATE_B as B};
use maki_format::sealed::SealedBacking;
use uuid::Uuid;

const RECORD: &[u8] = b"original checkpoint contents";

fn open_records(disk: &Arc<dyn Backing>) -> SealedBacking {
    let id = Uuid::from_bytes(common::ID);
    let key = SecretBuffer::from_vec((1..=32).collect());
    SealedBacking::new(
        Arc::new(common::open(disk).unwrap()),
        Arc::new(MetadataKey::new(&key, None).unwrap()),
        Arc::new(MetadataKey::new(&key, Some(id)).unwrap()),
        id,
    )
}

fn populated() -> Arc<dyn Backing> {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    common::create(Layout::Fixed, &disk, 8);
    let view = open_records(&disk);
    view.create_dir_all(CHECKPOINT_DIR).unwrap();
    let file = view.open(A, true).unwrap();
    file.write_at(0, RECORD).unwrap();
    file.sync_all().unwrap();
    view.sync_dir(CHECKPOINT_DIR).unwrap();
    disk
}

fn expect_record(view: &dyn Backing, name: &str, want: &[u8]) {
    let file = view.open(name, false).unwrap();
    assert_eq!(file.len().unwrap(), want.len() as u64);
    let mut bytes = vec![0; want.len()];
    file.read_at(0, &mut bytes)
        .unwrap_or_else(|err| panic!("read {name} at length {}: {err}", want.len()));
    assert_eq!(bytes, want);
}

#[test]
fn review_a_successful_metadata_rename_preserves_the_record() {
    let disk = populated();
    let view = open_records(&disk);
    expect_record(&view, A, RECORD);
    let name = match view.rename(A, B) {
        Ok(()) => B,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) =>
        {
            A
        }
        Err(e) => panic!("rename failed: {e}"),
    };
    view.sync_dir(CHECKPOINT_DIR).unwrap();
    drop(view);

    let reopened = open_records(&disk);
    assert_eq!(reopened.exists(A).unwrap(), name == A);
    assert_eq!(reopened.exists(B).unwrap(), name == B);
    expect_record(&reopened, name, RECORD);
}

#[test]
fn review_a_hole_beyond_eof_leaves_a_record_intact() {
    let disk = populated();
    let view = open_records(&disk);
    expect_record(&view, A, RECORD);
    let file = view.open(A, false).unwrap();
    if let Err(e) = file.punch_hole(file.len().unwrap(), 4096) {
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }
    file.sync_all().unwrap();
    drop((file, view));
    expect_record(&open_records(&disk), A, RECORD);
}

#[test]
fn review_a_shorter_record_must_still_read_after_sync() {
    let disk = populated();
    let view = open_records(&disk);
    expect_record(&view, A, RECORD);
    let file = view.open(A, false).unwrap();
    let want = match file.set_len(8) {
        Ok(()) => &RECORD[..8],
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) =>
        {
            RECORD
        }
        Err(e) => panic!("set_len failed: {e}"),
    };
    file.sync_all().unwrap();
    drop((file, view));
    expect_record(&open_records(&disk), A, want);
}
