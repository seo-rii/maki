use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

/// The cases below observe the kernel only: no trusted record names a device.
fn choose(sysfs: &Path, mountinfo: &[u8]) -> Result<String, ExecError> {
    super::choose(sysfs, mountinfo, &BTreeSet::new())
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "maki-allocation-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let fixture = Self(root);
        fixture.device("nbd2", "43:32");
        fixture.device("nbd3", "43:48");
        fixture
    }

    fn device(&self, name: &str, number: &str) {
        let root = self.0.join(name);
        std::fs::create_dir_all(root.join("holders")).unwrap();
        std::fs::write(root.join("dev"), number).unwrap();
    }

    fn partition(&self) {
        self.device("nbd2p1", "43:33");
        std::fs::write(self.0.join("nbd2p1/partition"), "1\n").unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn review_auto_allocation_skips_disconnected_root_holders() {
    let fixture = Fixture::new();
    std::fs::write(fixture.0.join("nbd2/holders/dm-0"), "").unwrap();
    assert_eq!(choose(&fixture.0, b"").unwrap(), "/dev/nbd3");
}

#[test]
fn review_auto_allocation_skips_disconnected_partition_holders() {
    let fixture = Fixture::new();
    fixture.partition();
    std::fs::write(fixture.0.join("nbd2p1/holders/dm-0"), "").unwrap();
    assert_eq!(choose(&fixture.0, b"").unwrap(), "/dev/nbd3");
}

#[test]
fn review_auto_allocation_skips_direct_and_partition_mounts() {
    for number in ["43:32", "43:33"] {
        let fixture = Fixture::new();
        fixture.partition();
        let mounts = format!("91 20 {number} / /srv/old rw - xfs /dev/old rw\n");
        assert_eq!(choose(&fixture.0, mounts.as_bytes()).unwrap(), "/dev/nbd3");
    }
}

#[test]
fn mountinfo_whitespace_in_paths_keeps_mounted_devices_occupied() {
    let fixture = Fixture::new();
    fixture.partition();
    for number in ["43:32", "43:33"] {
        for space in [
            '\r', '\u{000b}', '\u{000c}', '\u{00a0}', '\u{2003}', '\u{3000}',
        ] {
            let mounts =
                format!("91 20 {number} / /srv/old{space}data rw - xfs /dev/old{space}device rw\n");
            assert_eq!(choose(&fixture.0, mounts.as_bytes()).unwrap(), "/dev/nbd3");
        }
    }
}

#[test]
fn review_auto_allocation_skips_backend_without_pid() {
    let fixture = Fixture::new();
    std::fs::write(fixture.0.join("nbd2/backend"), "old-connection\n").unwrap();
    assert_eq!(choose(&fixture.0, b"").unwrap(), "/dev/nbd3");
}

#[test]
fn review_auto_allocation_refuses_unreadable_or_malformed_observations() {
    for case in ["backend", "pid", "holders", "dev", "partition", "mountinfo"] {
        let fixture = Fixture::new();
        match case {
            "backend" | "pid" => {
                std::os::unix::fs::symlink(case, fixture.0.join("nbd2").join(case)).unwrap();
            }
            "holders" => {
                std::fs::remove_dir(fixture.0.join("nbd2/holders")).unwrap();
            }
            "dev" => {
                std::fs::write(fixture.0.join("nbd2/dev"), "not-a-device").unwrap();
            }
            "partition" => {
                fixture.partition();
                std::fs::write(fixture.0.join("nbd2p1/partition"), "2\n").unwrap();
            }
            _ => {}
        }
        let mounts = if case == "mountinfo" {
            "incomplete\n"
        } else {
            ""
        };
        assert!(
            choose(&fixture.0, mounts.as_bytes()).is_err(),
            "accepted {case}"
        );
    }
}

#[test]
fn review_auto_allocation_reports_no_device_when_all_are_occupied() {
    let fixture = Fixture::new();
    for name in ["nbd2", "nbd3"] {
        std::fs::write(fixture.0.join(name).join("holders/dm-0"), "").unwrap();
    }
    assert!(matches!(
        choose(&fixture.0, b""),
        Err(ExecError::NoFreeDevice)
    ));
}

#[test]
fn review_auto_allocation_uses_numeric_order_and_ignores_unrelated_mounts() {
    let fixture = Fixture::new();
    fixture.device("nbd10", "43:160");
    fixture.partition();
    assert_eq!(
        choose(&fixture.0, b"91 20 8:1 / /srv/old rw - xfs /dev/sda1 rw\n").unwrap(),
        "/dev/nbd2"
    );
    std::fs::write(fixture.0.join("nbd2/pid"), "123\n").unwrap();
    std::fs::write(fixture.0.join("nbd2/backend"), "old-connection\n").unwrap();
    assert_eq!(choose(&fixture.0, b"").unwrap(), "/dev/nbd3");
}

#[test]
fn review_auto_allocation_reads_mountinfo_before_choosing_a_device() {
    let fixture = Fixture::new();
    let mounts = fixture.0.join("mountinfo");
    assert!(allocate(&fixture.0, &mounts).is_err());
    std::fs::write(&mounts, "91 20 43:32 / /srv/old rw - xfs /dev/nbd2 rw\n").unwrap();
    assert_eq!(allocate(&fixture.0, &mounts).unwrap(), "/dev/nbd3");
}

#[test]
fn review_auto_allocation_reads_non_utf8_mount_paths_as_bytes() {
    let fixture = Fixture::new();
    let mounts = fixture.0.join("mountinfo");
    // Linux emits path and source bytes other than space, tab, newline and
    // backslash unescaped, so an unrelated user's FUSE mount can put any
    // byte sequence into the table.
    std::fs::write(
        &mounts,
        b"92 20 0:61 / /home/user/fuse-\xff rw,nosuid,nodev - fuse.x \xfe rw\n",
    )
    .unwrap();
    assert_eq!(allocate(&fixture.0, &mounts).unwrap(), "/dev/nbd2");
    // A mount of the device itself still occupies it, whatever its path.
    std::fs::write(
        &mounts,
        b"91 20 43:32 / /srv/old-\xff rw - xfs /dev/\xfe rw\n",
    )
    .unwrap();
    assert_eq!(allocate(&fixture.0, &mounts).unwrap(), "/dev/nbd3");
}

#[test]
fn review_auto_allocation_skips_pid_without_backend() {
    let fixture = Fixture::new();
    std::fs::write(fixture.0.join("nbd2/pid"), "123\n").unwrap();
    assert_eq!(choose(&fixture.0, b"").unwrap(), "/dev/nbd3");
}

#[test]
fn review_auto_allocation_refuses_oversized_mount_inventory() {
    let fixture = Fixture::new();
    let mounts = fixture.0.join("mountinfo");
    let file = std::fs::File::create(&mounts).unwrap();
    file.set_len(MAX_MOUNTINFO_BYTES as u64 + 1).unwrap();
    assert!(allocate(&fixture.0, &mounts).is_err());
}

/// Linux prints a mount whose source string is empty (`mount -t tmpfs ''
/// /dir`) as an empty field: `- tmpfs  rw,...`, the only place where it
/// writes two consecutive spaces. Such a record is an ordinary mount.
#[test]
fn review_auto_allocation_reads_empty_mount_sources_as_empty_fields() {
    let fixture = Fixture::new();
    let unrelated = b"92 20 0:41 / /run/empty rw,relatime - tmpfs  rw,mode=755\n";
    assert_eq!(choose(&fixture.0, unrelated).unwrap(), "/dev/nbd2");
    // A mount of the device itself still occupies it, whatever its source.
    let direct = b"91 20 43:32 / /srv/old rw - xfs  rw\n";
    assert_eq!(choose(&fixture.0, direct).unwrap(), "/dev/nbd3");
}

/// Only the source field of a record can be empty; any other empty field
/// or a missing filesystem field is not a kernel record and refuses.
#[test]
fn review_auto_allocation_refuses_records_with_other_empty_fields() {
    let fixture = Fixture::new();
    for mounts in [
        "92 20 0:41 /  /run/x rw - tmpfs tmpfs rw\n",
        "92 20 0:41 / /run/x rw  - tmpfs tmpfs rw\n",
        "92 20 0:41 / /run/x rw -  tmpfs rw\n",
        "92 20 0:41 / /run/x rw - tmpfs tmpfs \n",
        "92 20 0:41 / /run/x rw - tmpfs \n",
        "92 20 0:41 / /run/x rw - tmpfs tmpfs\n",
    ] {
        assert!(choose(&fixture.0, mounts.as_bytes()).is_err(), "{mounts:?}");
    }
}

/// A trusted record can outlive its connection, so the device it names
/// shows nothing in sysfs or the mount table and is still not free.
#[test]
fn devices_named_by_trusted_records_are_not_free() {
    let fixture = Fixture::new();
    let reserved =
        |devices: &[&str]| -> BTreeSet<String> { devices.iter().map(|d| d.to_string()).collect() };
    assert_eq!(
        super::choose(&fixture.0, b"", &reserved(&["/dev/nbd2"])).unwrap(),
        "/dev/nbd3"
    );
    // A record that names a later or an absent device reserves only that.
    assert_eq!(
        super::choose(&fixture.0, b"", &reserved(&["/dev/nbd3", "/dev/nbd9"])).unwrap(),
        "/dev/nbd2"
    );
    assert!(matches!(
        super::choose(&fixture.0, b"", &reserved(&["/dev/nbd2", "/dev/nbd3"])),
        Err(ExecError::NoFreeDevice)
    ));
    // The device after a recorded one is still held to every observation.
    let mounts = fixture.0.join("mountinfo");
    std::fs::write(&mounts, "91 20 43:48 / /srv/old rw - xfs /dev/nbd3 rw\n").unwrap();
    assert!(matches!(
        allocate_excluding(&fixture.0, &mounts, &reserved(&["/dev/nbd2"])),
        Err(ExecError::NoFreeDevice)
    ));
    std::fs::write(fixture.0.join("nbd3/dev"), "not-a-device").unwrap();
    assert!(super::choose(&fixture.0, b"", &reserved(&["/dev/nbd2"])).is_err());
}

/// A partition of a free device that goes between the listing and its reads
/// (the rescan after a disconnect) leaves the device free, not the
/// allocation failed.
#[test]
fn a_partition_that_goes_during_allocation_leaves_its_device_free() {
    for at in 1..=3 {
        let fixture = Fixture::new();
        fixture.partition();
        let (_guard, uses) = crate::sysfs::remove_at_use(&fixture.0, "nbd2p1", at);
        let chosen = choose(&fixture.0, b"");
        assert_eq!(
            chosen.as_deref().map_err(ToString::to_string),
            Ok("/dev/nbd2"),
            "removed at use {at}"
        );
        assert!(uses.get() >= at, "never used {at} times");
    }
}

/// Allocation reads at most 65,536 entries of the block inventory, whatever
/// they are: the limit counts every entry, NBD or not, and one more refuses
/// the allocation instead of choosing from a partial listing.
#[test]
fn allocation_refuses_a_block_inventory_beyond_its_observation_limit() {
    let fixture = Fixture::new();
    // The fixture holds nbd2 and nbd3; the rest of the listing is other
    // block devices, which allocation lists and skips.
    for index in 0..MAX_BLOCK_DEVICES - 2 {
        std::fs::File::create(fixture.0.join(format!("loop{index}"))).unwrap();
    }
    assert_eq!(
        choose(&fixture.0, b"").unwrap(),
        "/dev/nbd2",
        "the largest inventory allocation observes"
    );
    std::fs::File::create(fixture.0.join("sda")).unwrap();
    let refused = choose(&fixture.0, b"").unwrap_err().to_string();
    assert!(
        refused.contains("block inventory exceeds the allocation observation limit"),
        "{refused}"
    );
}
