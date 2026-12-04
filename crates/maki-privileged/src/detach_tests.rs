use super::*;

/// Fixture directories are named by pid + wall clock; the clock can repeat
/// within one process (coarse ticks), so a per-process sequence keeps them
/// unique.
static FIXTURE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
use crate::plan::AttachmentIdentity;
use std::os::unix::fs::PermissionsExt;

struct Fixture {
    root: std::path::PathBuf,
    record: BoundDeviceRecord,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "maki-detach-observe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                | (u128::from(FIXTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    << 96)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir_all(root.join("sys/nbd3/holders")).unwrap();
        std::fs::write(root.join("sys/nbd3/dev"), "43:3\n").unwrap();
        let mountpoint = root.join("mount");
        std::fs::create_dir(&mountpoint).unwrap();
        std::fs::write(
            mountpoint.join(crate::plan::SENTINEL_FILE),
            "0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c\n",
        )
        .unwrap();
        Self {
            root,
            record: BoundDeviceRecord {
                version: 1,
                volume: "pg".into(),
                attachment: AttachmentIdentity {
                    volume_uuid: "0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c".into(),
                    nbd_socket: "/run/maki/pg/nbd.sock".into(),
                    mountpoint: mountpoint.to_str().unwrap().into(),
                    vg_name: "vg-maki".into(),
                    lv_name: "data-lv".into(),
                    lvm_identity: None,
                },
                device: "/dev/nbd3".into(),
                connection_id: "maki-11111111-2222-4333-8444-555555555555".into(),
                recovery: None,
                recovery_intent: None,
            },
        }
    }

    fn mapping(&self, name: &str, slave: &str) {
        let map = self.root.join("sys/dm-0");
        std::fs::create_dir_all(map.join("dm")).unwrap();
        std::fs::create_dir_all(map.join("slaves")).unwrap();
        std::fs::write(map.join("dm/name"), name).unwrap();
        std::fs::write(map.join("dm/uuid"), "LVM-fixture-uuid\n").unwrap();
        std::fs::write(map.join("dev"), "253:0\n").unwrap();
        std::fs::write(map.join("slaves").join(slave), "").unwrap();
        std::fs::write(self.root.join("sys/nbd3/holders/dm-0"), "").unwrap();
    }

    fn mountinfo(&self, device: &str, root: &str, fs: &str) -> String {
        format!(
            "40 25 {device} {root} {} rw - {fs} /dev/mapper/vg--maki-data--lv rw\n",
            self.record.attachment.mountpoint
        )
    }

    fn observe(&self, mounts: &str) -> io::Result<DetachObservation> {
        observe_kernel(&self.record, mounts.as_bytes(), &self.root.join("sys"))
    }

    fn partition(&self) {
        std::fs::create_dir_all(self.root.join("sys/nbd3p1/holders")).unwrap();
        std::fs::write(self.root.join("sys/nbd3p1/partition"), "1\n").unwrap();
        std::fs::write(self.root.join("sys/nbd3p1/dev"), "43:4\n").unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn observation_distinguishes_complete_and_partial_detach() {
    let fixture = Fixture::new();
    let completed = fixture.observe("").unwrap();
    assert!(!completed.mounted && !completed.vg_active && !completed.nbd_in_use);
    fixture.mapping("vg--maki-data--lv", "nbd3");
    let unmounted = fixture.observe("").unwrap();
    assert!(!unmounted.mounted && unmounted.vg_active && unmounted.nbd_in_use);
    let attached = fixture
        .observe(&fixture.mountinfo("253:0", "/", "xfs"))
        .unwrap();
    assert!(attached.mounted && attached.vg_active && attached.nbd_in_use);
}

#[test]
fn replacement_mount_device_filesystem_or_subtree_is_rejected() {
    let fixture = Fixture::new();
    fixture.mapping("vg--maki-data--lv", "nbd3");
    for (device, root, fs) in [
        ("253:1", "/", "xfs"),
        ("253:0", "/subdir", "xfs"),
        ("253:0", "/", "ext4"),
    ] {
        assert!(fixture
            .observe(&fixture.mountinfo(device, root, fs))
            .is_err());
    }
}

#[test]
fn vg_mapping_on_a_different_device_or_unreadable_topology_is_rejected() {
    let fixture = Fixture::new();
    fixture.mapping("vg--maki-data--lv", "nbd4");
    std::fs::create_dir_all(fixture.root.join("sys/nbd4/slaves")).unwrap();
    assert!(fixture.observe("").is_err());
    std::fs::remove_file(fixture.root.join("sys/dm-0/slaves/nbd4")).unwrap();
    std::fs::write(fixture.root.join("sys/dm-0/slaves/dm-1"), "").unwrap();
    assert!(fixture.observe("").is_err());
}

#[test]
fn malformed_mountinfo_cannot_be_treated_as_an_absent_mount() {
    let fixture = Fixture::new();
    for text in [
        "malformed\n",
        "1 2 invalid / / rw - xfs /dev/x rw\n",
        "1 2 8:0 / / rw\n",
    ] {
        assert!(fixture.observe(text).is_err());
    }
}

#[test]
fn another_vg_with_an_escaped_hyphen_prefix_is_not_the_recorded_vg() {
    let fixture = Fixture::new();
    fixture.mapping("vg--maki--other-data--lv", "nbd4");
    std::fs::create_dir_all(fixture.root.join("sys/nbd4/slaves")).unwrap();
    std::fs::remove_file(fixture.root.join("sys/nbd3/holders/dm-0")).unwrap();
    let observed = fixture.observe("").unwrap();
    assert!(!observed.vg_active && !observed.nbd_in_use);
}

#[test]
fn an_active_holder_of_a_recorded_nbd_partition_prevents_disconnect() {
    let fixture = Fixture::new();
    fixture.partition();
    std::fs::write(fixture.root.join("sys/nbd3p1/holders/dm-9"), "").unwrap();
    let observed = fixture.observe("").unwrap();
    assert!(!observed.mounted && !observed.vg_active);
    assert!(
        observed.nbd_in_use,
        "a partition holder keeps the whole NBD device in use"
    );
}

#[test]
fn direct_mounts_of_the_recorded_nbd_or_its_partition_prevent_disconnect() {
    let fixture = Fixture::new();
    fixture.partition();
    for device in ["43:3", "43:4"] {
        let mounts = format!("44 25 {device} / /other-mount rw - xfs /dev/fixture rw\n");
        let observed = fixture.observe(&mounts).unwrap();
        assert!(!observed.mounted && !observed.vg_active);
        assert!(
            observed.nbd_in_use,
            "direct mount of {device} is still using the NBD device"
        );
    }
}

/// R5-006: the mount root belongs to the workload, so the sentinel in it is
/// workload-controlled. Detach and rollback identify the mount from the
/// kernel (the recorded LV by device number, root `/`, XFS, an exclusive
/// dependency on the recorded NBD device); deleting, rewriting or replacing
/// the sentinel must not block the cleanup of a verified mount.
#[test]
fn the_workload_cannot_block_detach_through_its_sentinel() {
    let fixture = Fixture::new();
    fixture.mapping("vg--maki-data--lv", "nbd3");
    let mounts = fixture.mountinfo("253:0", "/", "xfs");
    let sentinel =
        Path::new(&fixture.record.attachment.mountpoint).join(crate::plan::SENTINEL_FILE);
    std::fs::remove_file(&sentinel).unwrap();
    assert!(fixture.observe(&mounts).unwrap().mounted, "deleted");
    for contents in ["other-volume", "", "malformed\nvalue"] {
        std::fs::write(&sentinel, contents).unwrap();
        assert!(fixture.observe(&mounts).unwrap().mounted, "{contents:?}");
    }
    std::fs::remove_file(&sentinel).unwrap();
    std::os::unix::fs::symlink("absent-target", &sentinel).unwrap();
    assert!(fixture.observe(&mounts).unwrap().mounted, "symlink");
    std::fs::remove_file(&sentinel).unwrap();
    std::fs::create_dir(&sentinel).unwrap();
    assert!(fixture.observe(&mounts).unwrap().mounted, "directory");
    // The kernel identity still decides: another device is refused.
    assert!(fixture
        .observe(&fixture.mountinfo("253:1", "/", "xfs"))
        .is_err());
}

#[test]
fn mounts_below_the_mountpoint_are_observed_by_path_component() {
    let fixture = Fixture::new();
    let mountpoint = &fixture.record.attachment.mountpoint;
    let below = format!("41 25 253:9 / {mountpoint}/wal rw - xfs /dev/x rw\n");
    let sibling = format!("41 25 253:9 / {mountpoint}2 rw - xfs /dev/x rw\n");
    let observed = fixture.observe(&below).unwrap();
    assert!(observed.nested && !observed.mounted);
    assert!(!fixture.observe(&sibling).unwrap().nested);
    fixture.mapping("vg--maki-data--lv", "nbd3");
    let own = fixture.mountinfo("253:0", "/", "xfs");
    let observed = fixture.observe(&own).unwrap();
    assert!(observed.mounted && !observed.nested);
}

#[test]
fn mountinfo_unicode_whitespace_preserves_detach_mount_and_nested_identity() {
    let mut fixture = Fixture::new();
    fixture.mapping("vg--maki-data--lv", "nbd3");
    for space in ['\u{00a0}', '\u{2003}', '\u{3000}'] {
        fixture.record.attachment.mountpoint = format!("/srv/audit{space}data");
        let own = fixture.mountinfo("253:0", "/", "xfs");
        let observed = fixture.observe(&own).unwrap();
        assert!(observed.mounted && observed.vg_active && !observed.nested);

        let nested = format!(
            "{own}41 25 253:9 / {}/wal rw - xfs /dev/x rw\n",
            fixture.record.attachment.mountpoint
        );
        let observed = fixture.observe(&nested).unwrap();
        assert!(observed.mounted && observed.nested);
    }
}

#[test]
fn non_utf8_mount_records_are_compared_as_exact_bytes() {
    let mut fixture = Fixture::new();
    fixture.mapping("vg--maki-data--lv", "nbd3");
    let sys = fixture.root.join("sys");
    let record = |device: &str, path: &[u8], source: &[u8]| -> Vec<u8> {
        [
            format!("41 25 {device} / ").as_bytes(),
            path,
            b" rw - xfs ",
            source,
            b" rw\n",
        ]
        .concat()
    };
    let mountpoint = fixture.record.attachment.mountpoint.clone();
    let mountpoint = mountpoint.as_bytes();
    let volume = record("253:0", mountpoint, b"/dev/mapper/vg--maki-data--lv");

    // An unrelated mount whose path, source and type are not UTF-8 neither
    // fails the observation nor hides the volume.
    let foreign = b"42 25 0:61 / /home/user/fuse-\xff rw,nosuid,nodev - fuse.\xfe \xfd rw\n";
    let observed = observe_kernel(
        &fixture.record,
        &[foreign, volume.as_slice()].concat(),
        &sys,
    )
    .unwrap();
    assert!(observed.mounted && !observed.nested && observed.nbd_in_use);
    // The volume is identified by device number, not by its source text.
    assert!(
        observe_kernel(
            &fixture.record,
            &record("253:0", mountpoint, b"/dev/\xff"),
            &sys
        )
        .unwrap()
        .mounted
    );
    // A direct mount of the NBD device at a non-UTF-8 path occupies it.
    std::fs::remove_dir_all(fixture.root.join("sys/dm-0")).unwrap();
    std::fs::remove_file(fixture.root.join("sys/nbd3/holders/dm-0")).unwrap();
    let direct = record("43:3", b"/srv/\xff", b"/dev/nbd3");
    assert!(
        observe_kernel(&fixture.record, &direct, &sys)
            .unwrap()
            .nbd_in_use
    );

    // A non-UTF-8 name below the mountpoint is nested; one that only shares
    // its text prefix is a sibling.
    let below = record("0:62", &[mountpoint, b"/\xff"].concat(), b"tmpfs");
    assert!(
        observe_kernel(&fixture.record, &below, &sys)
            .unwrap()
            .nested
    );
    let sibling = record("0:62", &[mountpoint, b"\xff"].concat(), b"tmpfs");
    let observed = observe_kernel(&fixture.record, &sibling, &sys).unwrap();
    assert!(!observed.nested && !observed.mounted);

    // A replacement character in the configured path never stands for an
    // undecodable byte in the table.
    let configured = format!("{}\u{fffd}", fixture.record.attachment.mountpoint);
    fixture.record.attachment.mountpoint = configured;
    let lookalike = record("0:62", &[mountpoint, b"\xff"].concat(), b"tmpfs");
    let observed = observe_kernel(&fixture.record, &lookalike, &sys).unwrap();
    assert!(!observed.mounted && !observed.nested);
}

/// Linux prints a mount whose source string is empty (`mount -t tmpfs ''
/// /dir`) as an empty field: `- tmpfs  rw,...`. One such mount anywhere in
/// the namespace is ordinary state, and the fields after it keep their
/// meaning.
#[test]
fn empty_mount_sources_keep_detach_observation_exact() {
    let fixture = Fixture::new();
    let mountpoint = fixture.record.attachment.mountpoint.clone();
    let unrelated = "41 25 0:41 / /run/empty rw,relatime - tmpfs  rw,mode=755\n";
    let observed = fixture.observe(unrelated).unwrap();
    assert!(!observed.mounted && !observed.nested && !observed.nbd_in_use);
    let below = format!("41 25 0:41 / {mountpoint}/wal rw - tmpfs  rw\n");
    assert!(fixture.observe(&below).unwrap().nested);

    // The volume is identified by device number, root and type; an empty
    // source does not change that, and its super options are still read.
    fixture.mapping("vg--maki-data--lv", "nbd3");
    let volume = format!("40 25 253:0 / {mountpoint} rw - xfs  rw\n");
    let observed = fixture.observe(&format!("{unrelated}{volume}")).unwrap();
    assert!(observed.mounted && observed.writable && !observed.nested);
    let read_only = format!("40 25 253:0 / {mountpoint} rw - xfs  ro\n");
    let observed = fixture.observe(&read_only).unwrap();
    assert!(observed.mounted && !observed.writable);
}

/// Only the source field of a record can be empty. A record with any other
/// empty field could shift the mountpoint and hide a mount, so it fails the
/// observation, like a record without all three filesystem fields.
#[test]
fn records_with_other_empty_fields_fail_the_observation() {
    let fixture = Fixture::new();
    let mountpoint = &fixture.record.attachment.mountpoint;
    for mounts in [
        format!("41 25 253:9 /  {mountpoint} rw - xfs /dev/x rw\n"),
        format!("41 25 253:9 / {mountpoint}  rw - xfs /dev/x rw\n"),
        format!("41 25 253:9 / {mountpoint}2 rw  - xfs /dev/x rw\n"),
        format!("41 25 253:9 / {mountpoint}2 rw -  /dev/x rw\n"),
        format!("41 25 253:9 / {mountpoint}2 rw - xfs /dev/x \n"),
        format!("41 25 253:9 / {mountpoint}2 rw - xfs  \n"),
        format!("41 25 253:9 / {mountpoint}2 rw - xfs /dev/x\n"),
    ] {
        assert!(fixture.observe(&mounts).is_err(), "{mounts:?}");
    }
}

/// The kernel drops a disconnected device's partitions when the next opener
/// rescans the empty disk, which is when detach and cleanup observe it: a
/// partition listed and then gone is a listing that changed, not an
/// observation that cannot be made.
#[test]
fn a_partition_that_goes_between_the_listing_and_its_reads_is_observed_gone() {
    let fixture = Fixture::new();
    let sysfs = fixture.root.join("sys");
    for at in 1..=3 {
        // Held, the partition would make the device in use.
        fixture.partition();
        std::fs::write(sysfs.join("nbd3p1/holders/dm-0"), "").unwrap();
        let (_guard, uses) = crate::sysfs::remove_at_use(&sysfs, "nbd3p1", at);
        let observed = fixture
            .observe("")
            .unwrap_or_else(|error| panic!("removed at use {at}: {error}"));
        assert!(
            !observed.nbd_in_use && !observed.vg_active,
            "removed at use {at}"
        );
        assert!(uses.get() >= at, "never used {at} times");
        assert!(!sysfs.join("nbd3p1").exists());
    }
}

/// A device-mapper device's `dm/` directory is registered after its entry
/// appears: a mapping being created on the host is observed once it is
/// complete.
#[test]
fn a_mapping_whose_attributes_are_not_there_yet_is_observed_complete() {
    let fixture = Fixture::new();
    let mapping = fixture.root.join("sys/dm-5");
    std::fs::create_dir_all(mapping.join("slaves")).unwrap();
    std::fs::create_dir_all(mapping.join("holders")).unwrap();
    std::fs::write(mapping.join("dev"), "253:5\n").unwrap();
    let name = mapping.join("dm/name");
    let looks = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = looks.clone();
    let _guard = crate::sysfs::before_each_access(move |path| {
        if path == name {
            counted.set(counted.get() + 1);
            if counted.get() == 2 {
                let dm = name.parent().unwrap();
                std::fs::create_dir(dm).unwrap();
                std::fs::write(dm.join("name"), "other-root\n").unwrap();
                std::fs::write(dm.join("uuid"), "LVM-other\n").unwrap();
            }
        }
    });
    let observed = fixture.observe("").unwrap();
    assert!(!observed.vg_active && !observed.nbd_in_use);
    assert_eq!(looks.get(), 2);
}

/// What still fails after the walks are made again names the attribute.
#[test]
fn an_attribute_that_stays_missing_fails_the_observation_with_its_path() {
    let fixture = Fixture::new();
    fixture.partition();
    std::fs::remove_file(fixture.root.join("sys/nbd3p1/partition")).unwrap();
    let error = fixture.observe("").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("nbd3p1/partition"), "{error}");
}

/// One reading of an LVM device-mapper uuid for every caller: the VG and LV
/// UUIDs (32 alphanumerics each, as [`mapper_uuid`] writes them) and the
/// optional suffix of a layer below the LV.
#[test]
fn an_lvm_mapping_uuid_is_read_in_one_form() {
    let vg = "aaaaaabbbbccccddddeeeeffffgggggg";
    let lv = "hhhhhhiiiijjjjkkkkllllmmmmnnnnnn";
    let whole = format!("LVM-{vg}{lv}");
    let parsed = lvm_dm_uuid(&whole).unwrap();
    assert_eq!((parsed.vg, parsed.lv, parsed.suffix), (vg, lv, None));
    assert_eq!(
        lvm_dm_uuid(&mapper_uuid(
            "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg",
            "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn"
        )),
        Some(parsed)
    );
    for suffix in ["tdata", "real", "cow", "t_x"] {
        let layer = format!("LVM-{vg}{lv}-{suffix}");
        let parsed = lvm_dm_uuid(&layer).unwrap();
        assert_eq!(
            (parsed.vg, parsed.lv, parsed.suffix),
            (vg, lv, Some(suffix))
        );
    }
    for other in [
        String::new(),
        "LVM-".into(),
        format!("LVM-{vg}"),
        format!("LVM-{vg}{}", &lv[..31]),
        format!("LVM-{vg}{lv}x"),
        format!("LVM-{vg}{lv}-"),
        format!("LVM-{vg}{lv}-t-data"),
        format!("LVM-{vg}{lv}-t data"),
        format!("LVM-{}{lv}", vg.replace('a', "-")),
        format!("lvm-{vg}{lv}"),
        format!("CRYPT-LUKS2-{vg}{lv}"),
        format!("LVM-{vg}{}é", &lv[..30]),
    ] {
        assert_eq!(lvm_dm_uuid(&other), None, "{other}");
    }
}
