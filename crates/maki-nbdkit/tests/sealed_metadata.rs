//! Encrypted backing metadata crosses the same daemon, checkpoint, recovery
//! and offline inspection paths as the ordinary v2/v3 formats.
use maki_nbdkit::daemon::{attach_from_config, parse_and_validate, VolumeCreationConfig};
use std::{fs, path::Path};

fn configuration(dir: &Path) -> String {
    let key = dir.join("data.key");
    fs::write(&key, [0x88; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let key = serde_json::to_string(&key).unwrap();
    let root = serde_json::to_string(&dir.join("volume")).unwrap();
    format!(
        r#"
config_schema_version = 1
[volume]
name = "sealed"
max_virtual_size = "1MiB"
device_block_size = 512
crypto_unit_size = 4096
shard_logical_size = "128KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-profile-v1"
key = {{ source = "file", name = {key} }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4124
[backing]
root = {root}
metadata_key = {{ source = "file", name = {key} }}
journal_emergency_reserve_bytes = "0B"
"#
    )
}

#[tokio::test]
async fn encrypted_volume_survives_checkpoint_and_journal_replay() {
    for discard in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let raw = configuration(dir.path());
        let sb = VolumeCreationConfig::parse(&raw)
            .unwrap()
            .create(discard)
            .unwrap();
        let cfg = parse_and_validate(&raw).unwrap();
        let root = &cfg.backing.root;
        let bytes = fs::read(Path::new(root).join("superblock.a")).unwrap();
        assert_eq!(&bytes[..8], b"MAKIMET1");
        assert!(!bytes.windows(16).any(|w| w == sb.volume_uuid.as_bytes()));
        let engine = attach_from_config(&cfg).await.unwrap();
        engine.write(0, &[42; 4096], true).await.unwrap();
        engine.checkpoint().await.unwrap();
        engine.write(4096, &[43; 4096], true).await.unwrap();
        drop(engine);
        let engine = attach_from_config(&cfg).await.unwrap();
        assert_eq!(engine.read(0, 4096).await.unwrap(), vec![42; 4096]);
        assert_eq!(engine.read(4096, 4096).await.unwrap(), vec![43; 4096]);
    }
}

/// Metadata is encrypted wherever the engine persists it, including the
/// v3 map, journal/slot headers and the duplicated proof of durable writes.
#[tokio::test]
async fn raw_records_hide_identifiers_and_their_inner_layouts() {
    use maki_format::layout;
    use maki_nbdkit::daemon::build_backing_to_read;

    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path());
    let cfg = parse_and_validate(&raw).unwrap();
    let sb = VolumeCreationConfig::parse(&raw)
        .unwrap()
        .create(true)
        .unwrap();
    let root = Path::new(&cfg.backing.root);
    let read = |name: &str| fs::read(root.join(name)).unwrap();
    let first = read(layout::SUPERBLOCK_A);
    let engine = attach_from_config(&cfg).await.unwrap();
    engine.write(0, &[0x2a; 8192], true).await.unwrap();
    engine.trim(4096, 4096, true).await.unwrap();
    engine.checkpoint().await.unwrap();
    engine.write(8192, &[0x37; 4096], true).await.unwrap();
    drop(engine);

    let unlocked = build_backing_to_read(&cfg).unwrap();
    assert_eq!(
        read(layout::SUPERBLOCK_A),
        first,
        "preservation must redirty the exact frame"
    );
    for dir in ["", "data", "journal", "checkpoint"] {
        for file in fs::read_dir(root.join(dir)).unwrap() {
            let file = file.unwrap();
            if !file.file_type().unwrap().is_file() {
                continue;
            }
            let path = file
                .path()
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = read(&path);
            if path == layout::VOLUME_LOCK {
                continue;
            }
            assert!(!bytes.is_empty(), "{path}");
            assert!(
                !bytes.windows(16).any(|w| w == sb.volume_uuid.as_bytes()),
                "{path}"
            );
            assert!(!bytes.windows(8).any(|w| w == b"data.key"), "{path}");
            if path.ends_with(".dat") {
                assert_ne!(&bytes[..8], b"MAKISLT1");
                assert_eq!(
                    bytes.len() as u64,
                    sb.geometry.slot_size * sb.geometry.units_per_shard()
                );
            } else if path.starts_with("journal/seg-") {
                assert_ne!(&bytes[..8], b"MAKIJSG1");
                assert_ne!(&bytes[48..52], b"MJR1");
            } else {
                let file = unlocked.open(&path, false).unwrap();
                let mut clear = vec![0; file.len().unwrap() as usize];
                file.read_at(0, &mut clear).unwrap();
                let extra = if path.starts_with("superblock.") {
                    36
                } else {
                    28
                };
                assert_eq!(bytes.len(), clear.len() + extra, "{path}");
                assert_ne!(bytes[..8], clear[..8], "{path}");
            }
        }
    }
    let report =
        maki_core::check::deep_check(unlocked, cfg.backing.journal_segment_size.0).unwrap();
    assert!(report.ok(), "{}", report.render());
    let engine = attach_from_config(&cfg).await.unwrap();
    assert_eq!(engine.read(0, 4096).await.unwrap(), vec![42; 4096]);
    assert_eq!(engine.read(4096, 4096).await.unwrap(), vec![0; 4096]);
    assert_eq!(engine.read(8192, 4096).await.unwrap(), vec![55; 4096]);
}

#[tokio::test]
async fn wrong_key_or_format_never_rewrites_the_volume() {
    for sealed in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let raw = configuration(dir.path());
        let ordinary = raw
            .lines()
            .filter(|l| !l.starts_with("metadata_key"))
            .collect::<Vec<_>>()
            .join("\n");
        let (create, other) = if sealed {
            (&raw, &ordinary)
        } else {
            (&ordinary, &raw)
        };
        VolumeCreationConfig::parse(create)
            .unwrap()
            .create(false)
            .unwrap();
        let path = dir.path().join("volume/superblock.a");
        let before = fs::read(&path).unwrap();
        assert!(attach_from_config(&parse_and_validate(other).unwrap())
            .await
            .is_err());
        if sealed {
            fs::write(dir.path().join("data.key"), [0x99; 32]).unwrap();
            let err = attach_from_config(&parse_and_validate(create).unwrap())
                .await
                .unwrap_err();
            assert!(err.to_string().contains("metadata key"), "{err}");
        }
        assert_eq!(fs::read(path).unwrap(), before);
    }
}

#[tokio::test]
async fn a_torn_copy_is_repaired_but_foreign_and_tampered_headers_never_serve_data() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path());
    let cfg = parse_and_validate(&raw).unwrap();
    VolumeCreationConfig::parse(&raw)
        .unwrap()
        .create(false)
        .unwrap();
    let root = Path::new(&cfg.backing.root);
    let a = root.join("superblock.a");
    let b = root.join("superblock.b");
    // The AAD of B must not verify in A. Recovery can still use B.
    fs::copy(&b, &a).unwrap();
    let engine = attach_from_config(&cfg).await.unwrap();
    assert_ne!(fs::read(&a).unwrap(), fs::read(&b).unwrap());
    engine.write(0, &[0x24; 4096], true).await.unwrap();
    engine.checkpoint().await.unwrap();
    drop(engine);
    let data = root.join(maki_format::layout::shard_data(0));
    let mut bytes = fs::read(&data).unwrap();
    bytes[39] ^= 1;
    fs::write(&data, bytes).unwrap();
    let engine = attach_from_config(&cfg).await.unwrap();
    assert!(engine.read(0, 4096).await.is_err());
    drop(engine);
    let mut bytes = fs::read(&a).unwrap();
    bytes[13] ^= 1;
    fs::write(&a, &bytes).unwrap();
    fs::write(&b, &bytes).unwrap();
    assert!(attach_from_config(&cfg).await.is_err());
}

#[test]
fn reject_incomplete_or_conflicting_metadata_key_settings() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path());
    for invalid in [
        raw.replace("metadata_key =", "offline_metadata_key ="),
        format!("{raw}\noffline_metadata_key = {{ source = \"credential\", name = \"secrets\" }}"),
        format!("{raw}\n[backing.rollback_protection]\ncapacity = \"1GiB\"\nwitness_root = \"/w\""),
        raw.replace("data.key", "volume/private.key"),
        format!("{raw}\n[limits]\nmax_journal_pending_bytes = \"4156B\""),
    ] {
        assert!(parse_and_validate(&invalid).is_err(), "{invalid}");
    }
}
