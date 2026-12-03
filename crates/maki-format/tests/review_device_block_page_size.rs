//! `volume.device_block_size` accepts powers of two up to 65536, but the
//! attach helper connects the kernel NBD device with a block size of at
//! most the host's kernel page size, and the export refuses requests not
//! aligned to `nbd.minimum_io`, which is at least the device block size.
//! On a 4 KiB-page host a volume created with 8192 or more cannot be served
//! through the kernel device, and the setting is fixed at creation. The
//! configuration's warnings, which `maki volume create`, `maki check` and
//! attach report, say so; 4096 and below get no warning.

use maki_format::config::parse_config;

fn config(block: u32) -> String {
    let unit = block.max(4096);
    let minimum_io = block.max(4096);
    format!(
        r#"
config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1GiB"
device_block_size = {block}
crypto_unit_size = {unit}
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "v1"
key = {{ source = "env", name = "k" }}
[crypto.capabilities]
supported_plaintext_sizes = [{unit}]
max_ciphertext_size = {ciphertext}
[backing]
root = "/x"
[nbd]
minimum_io = {minimum_io}
"#,
        ciphertext = unit + 288
    )
}

fn warnings(block: u32) -> Vec<String> {
    let config = parse_config(&config(block)).unwrap();
    config.validate().unwrap();
    config.warnings()
}

#[test]
fn a_device_block_size_above_4096_is_warned_about() {
    for block in [8192, 16384, 65536] {
        assert_eq!(
            warnings(block),
            vec![format!(
                "[volume] device_block_size is {block}: maki-attach connects the kernel NBD \
                 device with a block size of at most the host's page size (4096 bytes on most \
                 Linux hosts) and the export refuses requests not aligned to {block} bytes, \
                 so the kernel device can serve this volume only on a host whose page size is \
                 at least {block} bytes; the setting is fixed at creation"
            )],
            "device_block_size {block}"
        );
    }
}

#[test]
fn a_device_block_size_of_4096_or_less_is_not_warned_about() {
    for block in [512, 1024, 2048, 4096] {
        assert_eq!(
            warnings(block),
            Vec::<String>::new(),
            "device_block_size {block}"
        );
    }
}
