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
fn review_a_metadata_rename_must_keep_its_record_path() {
    let disk = populated();
    let view = open_records(&disk);
    expect_record(&view, A, RECORD);
    view.rename(A, A).unwrap();
    assert_eq!(
        view.rename(A, B).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    view.sync_dir(CHECKPOINT_DIR).unwrap();
    drop(view);

    let reopened = open_records(&disk);
    assert!(!reopened.exists(B).unwrap());
    expect_record(&reopened, A, RECORD);
}

#[test]
fn review_a_hole_beyond_eof_leaves_a_record_intact() {
    let disk = populated();
    let view = open_records(&disk);
    let file = view.open(A, false).unwrap();
    file.punch_hole(file.len().unwrap(), 4096).unwrap();
    file.punch_hole(1, 0).unwrap();
    assert_eq!(
        file.punch_hole(1, 1).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    file.sync_all().unwrap();
    drop((file, view));
    expect_record(&open_records(&disk), A, RECORD);
}

#[test]
fn review_only_a_whole_replacement_can_resize_a_live_record() {
    let disk = populated();
    let view = open_records(&disk);
    let file = view.open(A, false).unwrap();
    for n in [8, 4096] {
        assert_eq!(
            file.set_len(n).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
    file.sync_all().unwrap();
    drop((file, view));
    expect_record(&open_records(&disk), A, RECORD);

    // Catalogs can change length in both directions. Reassert each length
    // even when retrying the same contents.
    for bytes in [&RECORD[..8], RECORD] {
        let view = open_records(&disk);
        let file = view.open(A, false).unwrap();
        file.replace_contents(bytes).unwrap();
        file.replace_contents(bytes).unwrap();
        file.sync_data().unwrap();
        drop((file, view));
        expect_record(&open_records(&disk), A, bytes);
    }
}

#[test]
fn review_shard_storage_still_supports_byte_ranges() {
    use maki_format::layout;

    let disk = populated();
    let view = open_records(&disk);
    view.create_dir_all(layout::DATA_DIR).unwrap();
    let file = view.open(&layout::shard_data(1), true).unwrap();
    file.allocate_range(4, 4).unwrap();
    assert_eq!(file.len().unwrap(), 8);
    file.write_at(2, &[1; 6]).unwrap();
    file.set_len(6).unwrap();
    file.punch_hole(3, 2).unwrap();
    file.sync_all().unwrap();
    let mut bytes = [0; 6];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [0, 0, 1, 0, 0, 1]);
}

#[test]
fn review_a_metadata_reservation_covers_the_whole_record() {
    use maki_container::CHUNK_BYTES;
    use maki_format::layout;

    let disk = populated();
    let view = open_records(&disk);
    let file = view.open(B, true).unwrap();
    file.allocate_range(u64::MAX, 0).unwrap();
    assert_eq!(file.len().unwrap(), 0);
    file.allocate_range(0, CHUNK_BYTES).unwrap();
    file.sync_all().unwrap();
    assert_eq!(file.len().unwrap(), CHUNK_BYTES);
    // Another file takes all remaining space. The complete record must fit.
    view.create_dir_all(layout::DATA_DIR).unwrap();
    let spare = view.open(&layout::shard_data(1), true).unwrap();
    spare
        .allocate_range(0, view.free_bytes().unwrap().unwrap())
        .unwrap();
    assert_eq!(view.free_bytes().unwrap(), Some(0));
    let record = vec![9; CHUNK_BYTES as usize];
    file.write_at(0, &record).unwrap();
    file.sync_all().unwrap();
    drop((spare, file, view));
    expect_record(&open_records(&disk), B, &record);
}

#[test]
fn review_reservations_cannot_resize_an_existing_record() {
    let disk = populated();
    let view = open_records(&disk);
    let file = view.open(A, false).unwrap();
    file.allocate_range(0, 2).unwrap();
    assert!(file.allocate_range(0, u64::MAX).is_err());
    assert_eq!(
        file.allocate_range(1, 4).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        file.allocate_range(0, 4096).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    file.sync_all().unwrap();
    drop((file, view));
    expect_record(&open_records(&disk), A, RECORD);
}
