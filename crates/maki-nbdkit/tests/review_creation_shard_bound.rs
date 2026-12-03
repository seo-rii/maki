//! Every shard a volume has written into keeps its data file open while the
//! volume is attached, so `volume create` refuses a geometry with more
//! possible shards than `MAX_CREATION_SHARDS`, before it creates anything
//! under the backing root. Configuration validation, which attach of an
//! existing volume runs too, still accepts it up to the catalog limit.

#[path = "support/short_dir.rs"]
mod short_dir;

use maki_format::geometry::MAX_CREATION_SHARDS;
use maki_nbdkit::daemon::{create_volume_from_config_str, parse_and_validate};

fn raw(root: &std::path::Path, shards: u64) -> String {
    let size = shards * 4096;
    format!(
        r#"
config_schema_version = 1
[volume]
name = "many-shards"
max_virtual_size = {size}
device_block_size = 512
crypto_unit_size = 4096
shard_logical_size = "4KiB"
[crypto]
provider = "fake"
crypto_compatibility_id = "many-shards-v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4104
[backing]
root = {}
journal_emergency_reserve_bytes = "0B"
checkpoint_reserve_bytes = "0B"
[nbd]
minimum_io = 4096
preferred_io = 4096
"#,
        serde_json::to_string(root.to_str().unwrap()).unwrap(),
    )
}

#[test]
fn create_refuses_more_shards_than_can_be_held_open_before_touching_the_root() {
    let directory = short_dir::tempdir().unwrap();
    let root = directory.path().join("volume");
    let config = raw(&root, MAX_CREATION_SHARDS + 1);
    parse_and_validate(&config).expect("an existing volume's configuration still validates");
    let error = create_volume_from_config_str(&config)
        .expect_err("created a volume with more shards than can be held open");
    let text = error.to_string();
    assert!(text.contains("num_shards"), "{text}");
    assert!(text.contains(&MAX_CREATION_SHARDS.to_string()), "{text}");
    assert!(!root.exists(), "the refusal created backing state");
}
