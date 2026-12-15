//! The pure part of `maki-attach provision`: the record a later run
//! continues from, the plan, and the attach configuration a finished run
//! writes.

use super::*;
use crate::config::{AttachConfig, AttachOverrides};

/// A change a test makes to a value.
type Edit<'a, T> = &'a dyn Fn(&mut T);

pub(crate) const VOLUME_UUID: &str = "0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c";
pub(crate) const NONCE: &str = "11111111-2222-4333-8444-555555555555";
pub(crate) const BOOT_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
pub(crate) const PV_UUID: &str = "PvPvPv-1111-2222-3333-4444-5555-PvPvPv";
pub(crate) const VG_UUID: &str = "VgVgVg-1111-2222-3333-4444-5555-VgVgVg";
pub(crate) const LV_UUID: &str = "LvLvLv-1111-2222-3333-4444-5555-LvLvLv";
pub(crate) const FS_UUID: &str = "99999999-8888-4777-8666-555555555555";

pub(crate) fn request(volume: &str) -> ProvisionRequest {
    let attach = AttachConfig::default()
        .into_request(volume, AttachOverrides::default(), false)
        .unwrap();
    ProvisionRequest::new(&attach, None, None).unwrap()
}

pub(crate) fn finished(volume: &str) -> Record {
    let mut record = Record::new(
        &request(volume),
        VOLUME_UUID.into(),
        "/dev/nbd0".into(),
        NONCE,
        BOOT_ID.into(),
    );
    record.export_bytes = Some(8 << 30);
    record.wrote = true;
    record.pv_uuid = Some(PV_UUID.into());
    record.vg_uuid = Some(VG_UUID.into());
    record.lv_uuid = Some(LV_UUID.into());
    record.fs_uuid = Some(FS_UUID.into());
    record.sentinel = true;
    record
}

#[test]
fn the_request_takes_the_attach_defaults_of_the_volume() {
    let request = request("demo");
    assert_eq!(
        request,
        ProvisionRequest {
            volume: "demo".into(),
            volume_uuid: None,
            socket: "/run/maki/demo/nbd.sock".into(),
            nbd_device: None,
            block_size: 4096,
            vg: "vg_maki_demo".into(),
            lv: "data".into(),
            lv_bytes: None,
            mountpoint: "/srv/demo".into(),
        }
    );
    assert_eq!(request.lv_path(), "/dev/vg_maki_demo/data");

    let attach = AttachConfig::default()
        .into_request(
            "demo",
            AttachOverrides {
                nbd_device: Some("/dev/nbd3".into()),
                ..AttachOverrides::default()
            },
            false,
        )
        .unwrap();
    let pinned = ProvisionRequest::new(&attach, Some(VOLUME_UUID.into()), Some(6 << 30)).unwrap();
    assert_eq!(pinned.nbd_device.as_deref(), Some("/dev/nbd3"));
    assert_eq!(pinned.volume_uuid.as_deref(), Some(VOLUME_UUID));
    assert_eq!(pinned.lv_bytes, Some(6 << 30));
    for unaligned in [0, 1, 511, (6 << 30) + 1] {
        let error = ProvisionRequest::new(&attach, None, Some(unaligned)).unwrap_err();
        assert!(error.contains("multiple of 512"), "{error}");
    }
    let error = ProvisionRequest::new(&attach, Some("demo".into()), None).unwrap_err();
    assert!(error.contains("UUID"), "{error}");
}

#[test]
fn a_record_survives_its_encoding_and_nothing_else_decodes() {
    let fresh = Record::new(
        &request("demo"),
        VOLUME_UUID.into(),
        "/dev/nbd0".into(),
        NONCE,
        BOOT_ID.into(),
    );
    assert_eq!(fresh.connection_id, format!("maki-provision-{NONCE}"));
    // Never the form of an attach record's identifier.
    crate::config::check_raw_identifier(&fresh.connection_id).unwrap();
    for record in [fresh.clone(), finished("demo")] {
        let bytes = record.encode();
        assert_eq!(bytes.last(), Some(&b'\n'));
        assert_eq!(Record::decode("demo", &bytes).unwrap(), record);
        // Another volume's record is not this volume's.
        assert!(Record::decode("other", &bytes).is_err());
        // Every proper prefix is a record that was cut short.
        for cut in 0..bytes.len() - 2 {
            assert!(
                Record::decode("demo", &bytes[..cut]).is_err(),
                "prefix {cut}"
            );
        }
    }
    let unknown = String::from_utf8(fresh.encode())
        .unwrap()
        .replacen('{', "{\"extra\": 1,", 1);
    assert!(Record::decode("demo", unknown.as_bytes()).is_err());
}

#[test]
fn a_record_with_a_value_the_helper_never_writes_is_refused() {
    let change = |edit: &dyn Fn(&mut Record)| {
        let mut record = finished("demo");
        edit(&mut record);
        Record::decode("demo", &record.encode())
    };
    assert!(change(&|_| {}).is_ok());
    let refused: [(&str, Edit<Record>); 14] = [
        ("version", &|r| r.version = 2),
        ("UUID", &|r| r.volume_uuid = "not-a-uuid".into()),
        ("UUID", &|r| r.boot_id = "x".into()),
        // An attach record's identifier, another prefix, no UUID.
        ("provisioning run", &|r| {
            r.connection_id = format!("maki-{NONCE}")
        }),
        ("provisioning run", &|r| {
            r.connection_id = format!("maki-bootstrap-{NONCE}")
        }),
        ("UUID", &|r| r.connection_id = "maki-provision-1".into()),
        ("/dev/nbdN", &|r| r.device = "/dev/sda".into()),
        ("LVM name", &|r| r.vg = "vg/other".into()),
        ("LVM UUID", &|r| r.vg_uuid = Some("short".into())),
        ("UUID", &|r| r.fs_uuid = Some("short".into())),
        ("without all three", &|r| r.pv_uuid = None),
        ("without a filesystem", &|r| r.fs_uuid = None),
        ("never connected", &|r| r.export_bytes = None),
        ("never connected", &|r| r.wrote = false),
    ];
    for (index, (expected, edit)) in refused.iter().enumerate() {
        let error = change(edit).expect_err("the record was accepted");
        assert!(error.contains(expected), "case {index}: {error}");
    }
}

#[test]
fn a_later_run_must_have_the_options_that_made_the_record() {
    let record = finished("demo");
    let same = request("demo");
    assert_eq!(record.differs_from(&same), None);
    // An option the later run leaves out takes the record's value.
    let mut named = same.clone();
    named.volume_uuid = Some(VOLUME_UUID.into());
    named.nbd_device = Some("/dev/nbd0".into());
    assert_eq!(record.differs_from(&named), None);

    let cases: [(&str, Edit<ProvisionRequest>); 8] = [
        ("--socket", &|r| r.socket = "/run/other.sock".into()),
        ("--block-size", &|r| r.block_size = 512),
        ("--vg", &|r| r.vg = "vg_other".into()),
        ("--lv", &|r| r.lv = "other".into()),
        ("--size-bytes", &|r| r.lv_bytes = Some(4096)),
        ("--mountpoint", &|r| r.mountpoint = "/srv/other".into()),
        ("--nbd-device", &|r| r.nbd_device = Some("/dev/nbd1".into())),
        ("--uuid", &|r| r.volume_uuid = Some(FS_UUID.into())),
    ];
    for (option, edit) in cases {
        let mut other = same.clone();
        edit(&mut other);
        let reason = record.differs_from(&other).expect(option);
        assert!(reason.contains(option), "{reason}");
    }
}

/// The configuration a finished run writes is one `maki-attach attach`
/// accepts, names every identity the run read and never asks an attach to
/// plant a sentinel: the run planted it.
#[test]
fn the_attach_configuration_pins_everything_the_run_created() {
    let record = finished("demo");
    let text = record.attach_configuration().unwrap();
    let parsed = crate::config::parse(&text).unwrap();
    assert_eq!(parsed.volume_uuid.as_deref(), Some(VOLUME_UUID));
    assert_eq!(parsed.device_block_size, Some(4096));
    assert_eq!(parsed.vg_name.as_deref(), Some("vg_maki_demo"));
    assert_eq!(parsed.lv_name.as_deref(), Some("data"));
    assert_eq!(parsed.mountpoint.as_deref(), Some("/srv/demo"));
    assert_eq!(parsed.fs_uuid.as_deref(), Some(FS_UUID));
    assert!(!parsed.init_sentinel);
    // The device is allocated at each attach; the default socket is implied.
    assert_eq!((parsed.nbd_device, parsed.nbd_socket), (None, None));
    let pins = parsed.lvm_identity.clone().unwrap();
    assert_eq!(pins.pv_uuids, [PV_UUID]);
    assert_eq!(
        (pins.vg_uuid.as_str(), pins.lv_uuid.as_str()),
        (VG_UUID, LV_UUID)
    );
    let attach = crate::config::parse(&text)
        .unwrap()
        .into_request("demo", AttachOverrides::default(), true)
        .unwrap();
    assert_eq!(attach.fs_uuid.as_deref(), Some(FS_UUID));
    assert!(text.contains("init_sentinel = false"), "{text}");

    let mut elsewhere = finished("demo");
    elsewhere.socket = "/run/maki/demo/other \"quoted\\\".sock".into();
    let parsed = crate::config::parse(&elsewhere.attach_configuration().unwrap()).unwrap();
    assert_eq!(
        parsed.nbd_socket.as_deref(),
        Some(elsewhere.socket.as_str())
    );

    // No configuration for a layout that is not complete.
    let mut unfinished = finished("demo");
    unfinished.sentinel = false;
    assert_eq!(unfinished.attach_configuration(), None);
    assert_eq!(
        record.mapping_uuid().unwrap(),
        "LVM-VgVgVg11112222333344445555VgVgVgLvLvLv11112222333344445555LvLvLv"
    );
}

/// Every LVM command that acts on the export is restricted to that one
/// device, the VG is created with autoactivation off, and neither the PV
/// nor the filesystem creation uses force.
#[test]
fn the_commands_are_scoped_to_the_export() {
    let device = "/dev/nbd0";
    assert_eq!(
        commands::pvcreate(device).to_string(),
        "pvcreate --devices /dev/nbd0 /dev/nbd0"
    );
    assert_eq!(
        commands::vgcreate(device, "vg").to_string(),
        "vgcreate --devices /dev/nbd0 --setautoactivation n vg /dev/nbd0"
    );
    assert_eq!(
        commands::lvcreate(device, "vg", "data", None).to_string(),
        "lvcreate --devices /dev/nbd0 --type linear -l 100%FREE -n data vg"
    );
    assert_eq!(
        commands::lvcreate(device, "vg", "data", Some(6 << 30)).to_string(),
        "lvcreate --devices /dev/nbd0 --type linear -L 6442450944b -n data vg"
    );
    assert_eq!(
        commands::mkfs("/dev/dm-0").to_string(),
        "mkfs.xfs /dev/dm-0"
    );
    assert_eq!(
        commands::deactivate(device, "vg").to_string(),
        "vgchange --devices /dev/nbd0 -an vg"
    );
    for scoped in [
        commands::pv_uuid(device),
        commands::vg_uuid(device, "vg"),
        commands::lv_uuid(device, "vg", "data"),
    ] {
        let line = scoped.to_string();
        assert!(
            line.contains("--readonly --devices /dev/nbd0 --noheadings"),
            "{line}"
        );
    }
    assert_eq!(
        commands::start("maki@demo.service").program,
        "/usr/bin/systemctl"
    );
    assert_eq!(
        commands::start("maki@demo.service").to_string(),
        "systemctl start maki@demo.service"
    );
    for forced in [commands::pvcreate(device), commands::mkfs("/dev/dm-0")] {
        assert!(!forced
            .arguments
            .iter()
            .any(|argument| argument.starts_with("-f")));
    }
}

/// What a new volume group holds, as LVM's defaults give it: measured with
/// `vgs -o vg_free` on loop devices of 300, 304, 1024 and 1025 MiB.
#[test]
fn the_largest_logical_volume_is_whole_extents_after_the_metadata() {
    const MIB: u64 = 1 << 20;
    for (export, largest) in [
        (300, 296),
        (304, 300),
        (1024, 1020),
        (1025, 1024),
        (1, 0),
        (0, 0),
    ] {
        assert_eq!(largest_lv_bytes(export * MIB), largest * MIB, "{export}");
    }
    assert_eq!(largest_lv_bytes(SMALLEST_EXPORT_BYTES), XFS_MIN_BYTES);
    assert!(largest_lv_bytes(SMALLEST_EXPORT_BYTES - 1) < XFS_MIN_BYTES);
    for (asked, allocated) in [(1, 4 * MIB), (4 * MIB, 4 * MIB), (4 * MIB + 1, 8 * MIB)] {
        assert_eq!(allocated_lv_bytes(asked), allocated, "{asked}");
    }
    // More than any export holds, so such a size is refused, not wrapped.
    assert_eq!(allocated_lv_bytes(u64::MAX), u64::MAX);
}

#[test]
fn the_plan_lists_the_run_in_order() {
    let text = plan(&request("demo"));
    let order = [
        "# provision volume demo",
        "refuse unless /etc/maki/attach/demo.toml",
        "maki volume inspect /etc/maki/volumes/demo.toml",
        "systemctl show --property ActiveState --value maki@demo.service",
        "record the run in /etc/maki/attach/demo.provision",
        "systemctl start maki@demo.service",
        "connect 'nbd<auto>' to /run/maki/demo/nbd.sock",
        "is at least 300 MiB",
        "wipefs --no-act",
        "pvcreate --devices",
        "vgcreate --devices",
        "lvcreate --devices",
        "mkfs.xfs /dev/vg_maki_demo/data (never with force)",
        ".maki-sentinel",
        "vgchange --devices",
        "disconnect /dev/nbd<auto>",
        "systemctl stop maki@demo.service",
        "write /etc/maki/attach/demo.toml",
    ];
    let mut from = 0;
    for expected in order {
        let at = text[from..]
            .find(expected)
            .unwrap_or_else(|| panic!("{expected:?} is missing or out of order in:\n{text}"));
        from += at + expected.len();
    }
    let mut pinned = request("demo");
    pinned.volume_uuid = Some(VOLUME_UUID.into());
    pinned.nbd_device = Some("/dev/nbd2".into());
    let text = plan(&pinned);
    assert!(
        text.contains(&format!("use the volume UUID {VOLUME_UUID}")),
        "{text}"
    );
    assert!(!text.contains("volume inspect"), "{text}");
    assert!(
        text.contains("pvcreate --devices /dev/nbd2 /dev/nbd2"),
        "{text}"
    );
}
