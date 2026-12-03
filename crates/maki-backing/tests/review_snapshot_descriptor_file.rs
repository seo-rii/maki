//! The descriptor file of a `maki volume snapshot` backup, `snapshot.json`:
//! the bare canonical JSON of the snapshot's [`Descriptor`], at most 64 KiB.
//! `maki volume restore` reads it back from backups written by earlier
//! releases, so its bytes are frozen here, beside the snapshot and restore
//! code, and not only by the CLI's tests.

use maki_backing::remote_witness::{
    read_snapshot_descriptor, write_snapshot_descriptor, Descriptor, SNAPSHOT_DESCRIPTOR,
    SNAPSHOT_DESCRIPTOR_LIMIT,
};
use maki_backing::witness::Anchor;

fn descriptor() -> Descriptor {
    Descriptor {
        anchor: Anchor {
            identity: [1; 16],
            generation: 4,
            root: [4; 32],
        },
        epoch: 2,
        namespace: "remote-0000000000000001-02020202020202020202020202020202".into(),
    }
}

const FROZEN: &str = concat!(
    r#"{"anchor":{"identity":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"generation":4,"#,
    r#""root":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4]},"#,
    r#""epoch":2,"namespace":"remote-0000000000000001-02020202020202020202020202020202"}"#,
);

#[test]
fn the_descriptor_file_has_frozen_bytes_and_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    write_snapshot_descriptor(dir.path(), &descriptor()).unwrap();
    assert_eq!(SNAPSHOT_DESCRIPTOR, "snapshot.json");
    assert_eq!(SNAPSHOT_DESCRIPTOR_LIMIT, 64 * 1024);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("snapshot.json")).unwrap(),
        FROZEN
    );
    assert_eq!(read_snapshot_descriptor(dir.path()).unwrap(), descriptor());
}

#[test]
fn an_existing_descriptor_is_never_replaced() {
    let dir = tempfile::tempdir().unwrap();
    write_snapshot_descriptor(dir.path(), &descriptor()).unwrap();
    let mut other = descriptor();
    other.epoch = 3;
    let error = write_snapshot_descriptor(dir.path(), &other).unwrap_err();
    assert_eq!(error.to_string(), "snapshot descriptor already exists");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("snapshot.json")).unwrap(),
        FROZEN
    );
}

#[test]
fn a_damaged_or_rewritten_descriptor_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot.json");
    let spaced = FROZEN.replace(",\"epoch\"", ", \"epoch\"");
    let unbounded = vec![b' '; SNAPSHOT_DESCRIPTOR_LIMIT as usize + 1];
    let invalid = FROZEN.replace("\"epoch\":2", "\"epoch\":5");
    for (bytes, expected) in [
        (Vec::new(), "invalid snapshot descriptor size"),
        (unbounded, "invalid snapshot descriptor size"),
        (b"{\"anchor\":".to_vec(), "invalid snapshot descriptor"),
        (
            spaced.into_bytes(),
            "snapshot descriptor is not canonical or changed while being read",
        ),
        (
            invalid.into_bytes(),
            "invalid remote descriptor identity or counters",
        ),
    ] {
        std::fs::write(&path, bytes).unwrap();
        let error = read_snapshot_descriptor(dir.path()).unwrap_err();
        assert_eq!(error.to_string(), expected);
    }
    let missing = dir.path().join("missing");
    assert_eq!(
        read_snapshot_descriptor(&missing).unwrap_err().to_string(),
        "snapshot directory does not exist"
    );
}
