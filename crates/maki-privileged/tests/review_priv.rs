//! Review M-006 / M-016 (pure parts, every platform): NBD device binding,
//! attach configuration and argument hygiene, and the parsers the Linux
//! executor feeds with mountinfo and sysfs.

use maki_privileged::config::{
    check_abs_path, check_argument, check_uuid, parse, AttachConfig, AttachOverrides,
};
use maki_privileged::plan::{
    plan_attach, plan_detach, LvmIdentityPins, PlannedStep, AUTO_NBD_DEVICE,
};
use maki_privileged::probe::{nbd_device_of, nbd_index, parse_mountinfo, resolve_leaf_devices};
use maki_privileged::verify::{
    verify_mount_device, verify_mount_identity, MountExpectation, MountObservation,
};

const UUID: &str = "0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c";

fn config_text() -> String {
    format!(
        r#"
volume_uuid = "{UUID}"
mountpoint = "/srv/pg"
vg_name = "vg_maki_pg"
device_block_size = 4096
"#
    )
}

fn pinned_config_text() -> String {
    format!(
        r#"
{}
[lvm_identity]
pv_uuids = [
  "888888-9999-aaaa-bbbb-cccc-dddd-eeeeee",
  "111111-2222-3333-4444-5555-6666-777777",
]
vg_uuid = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg"
lv_uuid = "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn"
"#,
        config_text()
    )
}

// ---------- configuration ----------

fn socket_accepted(socket: &std::path::Path) -> bool {
    parse(&config_text())
        .unwrap()
        .into_request(
            "pg",
            AttachOverrides {
                nbd_socket: Some(socket.to_str().unwrap().to_owned()),
                ..Default::default()
            },
            true,
        )
        .is_ok()
}

#[cfg(target_os = "linux")]
#[test]
fn new_attachments_require_a_socket_or_an_unprovisioned_path() {
    let dir = std::env::temp_dir().join(format!("maki-socket-kind-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("file");
    std::fs::write(&file, []).unwrap();
    let socket = dir.join("socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let missing = dir.join("missing");
    let results = [&dir, &file, &socket, &missing].map(|path| {
        let overrides = AttachOverrides {
            nbd_socket: Some(path.to_str().unwrap().to_owned()),
            ..Default::default()
        };
        parse(&config_text())
            .unwrap()
            .into_existing_request("pg", overrides, true)
            .unwrap();
        let raw = maki_privileged::config::check_raw_connection_socket(
            path.to_str().unwrap(),
            "/dev/nbd31",
        );
        (socket_accepted(path), raw.is_ok())
    });
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        results,
        [(false, false), (false, false), (true, true), (true, true)]
    );
}

#[test]
fn attachment_state_names_cannot_be_socket_paths() {
    for (socket, allowed) in [
        ("/run", false),
        ("/run/maki-attach", false),
        ("/run/maki-attach/attach.lock", false),
        ("/run/maki-attach/pg.nbd", false),
        ("/run/maki-attach/other.nbd/socket", false),
        ("/run/maki-attach/nbd.sock", true),
        ("/run/maki-attach/ordinary/data.nbd", true),
        ("/run/maki-attach-alt/pg.nbd", true),
    ] {
        assert_eq!(
            socket_accepted(std::path::Path::new(socket)),
            allowed,
            "{socket}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn attachment_state_names_are_reserved_through_directory_aliases() {
    use std::path::Path;
    let alias = std::env::temp_dir().join(format!("maki-state-socket-{}", std::process::id()));
    std::os::unix::fs::symlink("/run", &alias).unwrap();
    let mut prefixes = vec![alias.as_path()];
    let var_run = Path::new("/var/run");
    if var_run
        .canonicalize()
        .is_ok_and(|path| path == Path::new("/run"))
    {
        prefixes.push(var_run);
    }
    let mut observed = Vec::new();
    for prefix in prefixes {
        for (suffix, allowed) in [
            ("maki-attach", false),
            ("maki-attach/attach.lock", false),
            ("maki-attach/pg.nbd", false),
            ("maki-attach/nbd.sock", true),
        ] {
            let socket = prefix.join(suffix);
            observed.push((socket_accepted(&socket), allowed, socket));
        }
    }
    std::fs::remove_file(alias).unwrap();
    for (actual, allowed, socket) in observed {
        assert_eq!(actual, allowed, "{socket:?}");
    }
}

#[test]
fn config_resolves_defaults_and_auto_device() {
    let cfg = parse(&config_text()).unwrap();
    let request = cfg
        .into_request("pg", AttachOverrides::default(), true)
        .unwrap();
    assert_eq!(request.nbd_device, AUTO_NBD_DEVICE);
    assert_eq!(request.nbd_socket, "/run/maki/pg/nbd.sock");
    assert_eq!(request.lv_name, "data");
    assert_eq!(request.mountpoint, "/srv/pg");
    assert_eq!(request.volume_uuid, UUID);
    assert!(!request.init_sentinel);
    assert_eq!(request.lvm_identity, None);
}

#[test]
fn configured_lvm_identity_pins_are_normalized_and_carried_into_plans() {
    let request = parse(&pinned_config_text())
        .unwrap()
        .into_request("pg", AttachOverrides::default(), true)
        .unwrap();
    let pins = LvmIdentityPins {
        pv_uuids: vec![
            "111111-2222-3333-4444-5555-6666-777777".into(),
            "888888-9999-aaaa-bbbb-cccc-dddd-eeeeee".into(),
        ],
        vg_uuid: "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg".into(),
        lv_uuid: "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn".into(),
    };
    assert_eq!(request.lvm_identity.as_ref(), Some(&pins));
    assert_eq!(
        plan_attach(&request)
            .attachment
            .unwrap()
            .lvm_identity
            .as_ref(),
        Some(&pins)
    );
}

#[test]
fn configured_lvm_identity_rejects_missing_duplicate_and_malformed_pins() {
    for table in [
        r#"pv_uuids = []
vg_uuid = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg"
lv_uuid = "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn""#,
        r#"pv_uuids = ["111111-2222-3333-4444-5555-6666-777777", "111111-2222-3333-4444-5555-6666-777777"]
vg_uuid = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg"
lv_uuid = "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn""#,
        r#"pv_uuids = ["bad"]
vg_uuid = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg"
lv_uuid = "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn""#,
        r#"pv_uuids = ["111111-2222-3333-4444-5555-6666-777777"]
vg_uuid = "bad"
lv_uuid = "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn""#,
        r#"pv_uuids = ["111111-2222-3333-4444-5555-6666-777777"]
vg_uuid = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg"
lv_uuid = "bad""#,
    ] {
        let text = format!("{}\n[lvm_identity]\n{table}\n", config_text());
        let error = parse(&text)
            .unwrap()
            .into_request("pg", AttachOverrides::default(), true)
            .unwrap_err();
        assert!(error.to_string().contains("lvm_identity"), "{error}");
    }

    for incomplete in [
        r#"pv_uuids = ["111111-2222-3333-4444-5555-6666-777777"]
vg_uuid = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg""#,
        r#"vg_uuid = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg"
lv_uuid = "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn""#,
    ] {
        let text = format!("{}\n[lvm_identity]\n{incomplete}\n", config_text());
        assert!(parse(&text).is_err(), "accepted incomplete pins: {text}");
    }
}

#[test]
fn execution_requires_a_volume_uuid_but_plan_rendering_does_not() {
    let cfg = AttachConfig::default();
    let err = cfg
        .clone()
        .into_request("pg", AttachOverrides::default(), true)
        .unwrap_err();
    assert!(err.to_string().contains("volume_uuid"), "{err}");
    let request = cfg
        .into_request("pg", AttachOverrides::default(), false)
        .unwrap();
    assert_eq!(request.volume_uuid, "<unset>");
}

#[test]
fn overrides_win_and_are_validated() {
    let cfg = parse(&config_text()).unwrap();
    let request = cfg
        .clone()
        .into_request(
            "pg",
            AttachOverrides {
                nbd_device: Some("/dev/nbd7".into()),
                mountpoint: Some("/mnt/pg".into()),
                ..Default::default()
            },
            true,
        )
        .unwrap();
    assert_eq!(request.nbd_device, "/dev/nbd7");
    assert_eq!(request.mountpoint, "/mnt/pg");

    for (field, value) in [
        ("nbd_device", "-d"),
        ("nbd_device", "/dev/sda"),
        ("mountpoint", "srv/pg"),
        ("mountpoint", "/srv/../etc"),
        ("mountpoint", "/srv/pg/"),
        ("vg_name", "vg/evil"),
        ("vg_name", "--force"),
        ("volume_uuid", "not-a-uuid"),
        ("fs_uuid", "zz7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c"),
    ] {
        let mut overrides = AttachOverrides::default();
        match field {
            "nbd_device" => overrides.nbd_device = Some(value.into()),
            "mountpoint" => overrides.mountpoint = Some(value.into()),
            "vg_name" => overrides.vg_name = Some(value.into()),
            "volume_uuid" => overrides.volume_uuid = Some(value.into()),
            "fs_uuid" => overrides.fs_uuid = Some(value.into()),
            _ => unreachable!(),
        }
        let err = cfg
            .clone()
            .into_request("pg", overrides, true)
            .expect_err(&format!("{field}={value} must be rejected"));
        assert!(err.to_string().contains(field), "{field}: {err}");
    }
    assert!(parse(&config_text())
        .unwrap()
        .into_request("bad name", AttachOverrides::default(), true)
        .is_err());
    assert!(
        parse("unknown_key = 1\n").is_err(),
        "unknown fields rejected"
    );
}

#[test]
fn argument_hygiene() {
    assert!(check_argument("x", "value").is_ok());
    assert!(check_argument("x", "").is_err());
    assert!(check_argument("x", "-rf").is_err());
    assert!(check_argument("x", "a\nb").is_err());
    assert!(check_abs_path("p", "/a/b").is_ok());
    assert!(check_abs_path("p", "/").is_ok());
    assert!(check_abs_path("p", "a/b").is_err());
    assert!(check_abs_path("p", "/a//b").is_err());
    assert!(check_abs_path("p", "/a/./b").is_err());
    assert!(check_uuid("u", UUID).is_ok());
    assert!(check_uuid("u", &UUID.to_uppercase()).is_ok());
    assert!(check_uuid("u", "0f7c2b1a3d4e4f5a8b6c7d8e9f0a1b2c").is_err());
}

// ---------- plans ----------

fn request() -> maki_privileged::plan::AttachRequest {
    parse(&config_text())
        .unwrap()
        .into_request("pg", AttachOverrides::default(), true)
        .unwrap()
}

#[test]
fn attach_plan_binds_the_allocated_device_everywhere() {
    let mut plan = plan_attach(&request());
    assert!(plan.needs_device_allocation());
    assert!(plan.to_string().contains(AUTO_NBD_DEVICE));
    plan.bind_device("/dev/nbd3");
    assert!(!plan.needs_device_allocation());
    let rendered = plan.to_string();
    assert!(!rendered.contains("<auto>"), "{rendered}");
    assert!(
        rendered.contains("connect nbd3 to /run/maki/pg/nbd.sock over netlink (block size 4096"),
        "{rendered}"
    );
    assert!(rendered.contains("blockdev --setbsz 4096 /dev/nbd3"));
    assert!(rendered.contains("nbd /dev/nbd3)"), "{rendered}");
    let mut detach = plan_detach(&request());
    detach.bind_device("/dev/nbd3");
    assert!(detach.to_string().contains("disconnect nbd3 over netlink"));
    for plan in [rendered, detach.to_string()] {
        assert!(!plan.contains("nbd-client"), "{plan}");
    }
}

#[test]
fn nbd_connect_uses_the_configured_block_size() {
    let mut cfg = parse(&config_text()).unwrap();
    cfg.device_block_size = Some(512);
    let plan = plan_attach(
        &cfg.into_request("pg", AttachOverrides::default(), true)
            .unwrap(),
    );
    assert!(plan.to_string().contains("(block size 512,"), "{plan}");
    assert!(plan.to_string().contains("--setbsz 512"), "{plan}");
}

#[test]
fn init_sentinel_adds_a_write_step_before_verification() {
    let cfg = parse(&format!("{}\ninit_sentinel = true\n", config_text())).unwrap();
    let plan = plan_attach(
        &cfg.into_request("pg", AttachOverrides::default(), true)
            .unwrap(),
    );
    let kinds: Vec<&str> = plan.steps.iter().map(|s| s.kind()).collect();
    assert_eq!(
        kinds,
        [
            "modprobe-nbd",
            "nbd-connect",
            "set-block-size",
            "lvm-activate",
            "verify-filesystem-identity",
            "mount-xfs",
            // F02: the device check runs before anything touches the
            // filesystem, sentinel included.
            "verify-mount-device",
            "write-sentinel",
            "verify-mount-identity"
        ]
    );
}

// ---------- probes ----------

const MOUNTINFO: &str = "\
25 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
40 25 253:2 / /srv/pg rw,noatime - xfs /dev/mapper/vg_maki_pg-data rw
41 25 0:44 / /srv/my\\040vol rw - xfs /dev/mapper/vg-x rw
42 25 253:3 / /srv/pg rw - ext4 /dev/mapper/other rw
";

#[test]
fn mountinfo_parsing_finds_the_visible_mount_and_decodes_escapes() {
    let entry = parse_mountinfo(MOUNTINFO, "/srv/pg").unwrap();
    assert_eq!(entry.fstype, "ext4", "the last (topmost) mount wins");
    assert_eq!(entry.source, "/dev/mapper/other");
    let first_two: String = MOUNTINFO.lines().take(2).collect::<Vec<_>>().join("\n");
    let entry = parse_mountinfo(&first_two, "/srv/pg").unwrap();
    assert_eq!(entry.fstype, "xfs");
    assert_eq!(entry.source, "/dev/mapper/vg_maki_pg-data");
    let spaced = parse_mountinfo(MOUNTINFO, "/srv/my vol").unwrap();
    assert_eq!(spaced.source, "/dev/mapper/vg-x");
    assert!(parse_mountinfo(MOUNTINFO, "/srv/nothing").is_none());
    assert!(parse_mountinfo("garbage line\n", "/").is_none());
}

#[test]
fn nbd_names_and_mount_numbers_are_parsed() {
    assert_eq!(nbd_index("/dev/nbd12"), Some(12));
    assert_eq!(nbd_index("/dev/sda"), None);
}

// ---------- verifier stays strict ----------

#[test]
fn verifier_rejects_wrong_device_and_missing_sentinel() {
    let expected = MountExpectation {
        fs_uuid: Some(UUID.into()),
        volume_uuid: UUID.to_string(),
        nbd_device: "/dev/nbd0".to_string(),
    };
    let mut observed = MountObservation {
        mountpoint_exists: true,
        fstype: Some("xfs".into()),
        fs_uuid: Some(UUID.into()),
        sentinel_volume_uuid: Some(UUID.into()),
        nbd_connected: true,
        rw_probe: Ok(()),
        backing_devices: vec!["/dev/nbd0".into()],
        mount_options: vec!["nosuid".into(), "nodev".into()],
    };
    verify_mount_identity(&expected, &observed).unwrap();
    observed.sentinel_volume_uuid = None;
    assert!(verify_mount_identity(&expected, &observed).is_err());
    observed.sentinel_volume_uuid = Some(UUID.into());
    observed.fs_uuid = Some("other".into());
    assert!(verify_mount_identity(&expected, &observed).is_err());
    observed.fs_uuid = Some(UUID.into());
    observed.backing_devices = vec!["/dev/nbd1".into()];
    assert!(
        verify_mount_identity(&expected, &observed).is_err(),
        "a matching sentinel on the wrong device must not pass"
    );
}

// ---------- F02 (third review): the mount must be on the bound NBD device ----------

/// The mounted filesystem's UUID, sentinel and probe used to be checked
/// without ever asking which block device the filesystem is on. With
/// `init_sentinel`, the helper wrote the expected sentinel onto whatever
/// XFS it had mounted (a local LV named like the Maki one), then verified
/// its own sentinel: application data landed outside Maki in plaintext.
#[test]
fn a_filesystem_not_stored_only_on_the_bound_nbd_device_is_refused_before_it_is_touched() {
    let observed = |backing: Vec<&str>| MountObservation {
        mountpoint_exists: true,
        fstype: Some("xfs".into()),
        fs_uuid: None,
        sentinel_volume_uuid: None,
        nbd_connected: true,
        rw_probe: Err("probe failed".into()),
        backing_devices: backing.into_iter().map(String::from).collect(),
        mount_options: vec!["nosuid".into(), "nodev".into()],
    };
    verify_mount_device("/dev/nbd0", &observed(vec!["/dev/nbd0"])).unwrap();
    // A local disk, a volume group spanning the NBD device and a local
    // disk, an unresolved topology: all refused.
    for backing in [vec!["/dev/sda2"], vec!["/dev/nbd0", "/dev/sda2"], vec![]] {
        let err = verify_mount_device("/dev/nbd0", &observed(backing.clone())).unwrap_err();
        assert!(
            err.to_string().contains("backing") || err.to_string().contains("resolve"),
            "{backing:?}: {err}"
        );
    }
    // Another NBD device is another volume.
    assert!(verify_mount_device("/dev/nbd0", &observed(vec!["/dev/nbd1"])).is_err());
    let mut nothing_mounted = observed(vec!["/dev/nbd0"]);
    nothing_mounted.fstype = None;
    assert!(verify_mount_device("/dev/nbd0", &nothing_mounted).is_err());
}

#[test]
fn leaf_devices_are_resolved_through_the_device_mapper_stack() {
    let tree: std::collections::HashMap<&str, Vec<&str>> = [
        ("dm-2", vec!["dm-1"]),
        ("dm-1", vec!["nbd0"]),
        ("dm-3", vec!["nbd0", "sda2"]),
        ("dm-4", vec!["dm-5"]),
        ("dm-5", vec!["dm-4"]),
    ]
    .into_iter()
    .collect();
    let mut slaves_of = |name: &str| -> Vec<String> {
        tree.get(name)
            .map(|s| s.iter().map(|x| x.to_string()).collect())
            .unwrap_or_default()
    };
    assert_eq!(resolve_leaf_devices("dm-2", &mut slaves_of), ["nbd0"]);
    assert_eq!(
        resolve_leaf_devices("dm-3", &mut slaves_of),
        ["nbd0", "sda2"]
    );
    assert_eq!(resolve_leaf_devices("nbd0", &mut slaves_of), ["nbd0"]);
    assert!(
        resolve_leaf_devices("dm-4", &mut slaves_of).is_empty(),
        "a cyclic tree terminates with no leaves"
    );
    assert_eq!(nbd_device_of("nbd0").as_deref(), Some("/dev/nbd0"));
    assert_eq!(nbd_device_of("nbd12p3").as_deref(), Some("/dev/nbd12"));
    assert_eq!(nbd_device_of("nbd"), None);
    assert_eq!(nbd_device_of("nbd0x"), None);
    assert_eq!(nbd_device_of("nbd0p"), None);
    assert_eq!(nbd_device_of("sda"), None);
}

/// A sysfs topology deeper than the walker's bound must fail *closed*, not
/// drop the over-deep subtree. Dropping it can hide a foreign backing device
/// below the depth limit while the shallow NBD leaf is still returned, so
/// `verify_mount_device` would then pass on an incomplete picture and the
/// F02 guarantee ("bytes live only on the bound NBD device") is defeated.
/// Like `detach.rs::depends_only_on`, an unresolvable (too deep) tree must
/// resolve to no leaves so the caller refuses. Regression for the
/// resolve_leaf_devices fail-open.
#[test]
fn an_over_deep_topology_resolves_to_no_leaves_not_a_partial_set() {
    // `top` branches into the bound NBD device (a shallow leaf) and a long
    // chain that only reaches a foreign disk far below the depth bound.
    let mut tree: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    tree.insert(
        "top".to_string(),
        vec!["nbd0".to_string(), "chain-0".to_string()],
    );
    for i in 0..40u32 {
        tree.insert(format!("chain-{i}"), vec![format!("chain-{}", i + 1)]);
    }
    tree.insert("chain-40".to_string(), vec!["sda2".to_string()]);
    let mut slaves_of = |name: &str| -> Vec<String> { tree.get(name).cloned().unwrap_or_default() };

    // Must not silently return just ["nbd0"] (the foreign `sda2` hides below
    // the depth bound); an unresolvable tree yields no leaves so the caller
    // fails closed. Before the fix this returned ["nbd0"], letting
    // verify_mount_device pass on a filesystem partly backed by sda2.
    let leaves = resolve_leaf_devices("top", &mut slaves_of);
    assert!(
        leaves.is_empty(),
        "an over-deep topology must resolve to no leaves (fail closed), got {leaves:?}"
    );
    // The verifier then refuses (empty backing = "could not resolve").
    let observed = MountObservation {
        mountpoint_exists: true,
        fstype: Some("xfs".to_string()),
        fs_uuid: None,
        sentinel_volume_uuid: None,
        nbd_connected: true,
        rw_probe: Err("probe failed".into()),
        backing_devices: leaves
            .into_iter()
            .map(|l| nbd_device_of(&l).unwrap_or_else(|| format!("/dev/{l}")))
            .collect(),
        mount_options: vec!["nosuid".into(), "nodev".into()],
    };
    assert!(verify_mount_device("/dev/nbd0", &observed).is_err());
}

#[test]
fn mountinfo_parsing_exposes_the_device_number() {
    let first_two: String = MOUNTINFO.lines().take(2).collect::<Vec<_>>().join("\n");
    let entry = parse_mountinfo(&first_two, "/srv/pg").unwrap();
    assert_eq!(entry.major_minor, "253:2");
    assert_eq!(parse_mountinfo(MOUNTINFO, "/").unwrap().major_minor, "8:1");
}

// ---------- O-02: a detach never guesses its device ----------

/// With the packaged default (`nbd_device` unset) the detach plan carried
/// the auto placeholder, and the executor "allocated" the lowest free
/// device for it: a disconnect of an unrelated device, the real one left
/// connected. A detach must use the device recorded at attach or refuse;
/// the executor's refusal without a record is
/// `a_detach_without_a_record_is_refused_before_anything_runs`.
#[test]
fn detach_on_auto_binds_the_recorded_device() {
    let mut request = request();
    request.nbd_device = AUTO_NBD_DEVICE.to_string();
    request.volume = "no-such-volume-for-this-test".to_string();
    let detach = plan_detach(&request);
    // Binding the device recorded at attach resolves it.
    let mut bound = detach.clone();
    bound.bind_device("/dev/nbd3");
    assert!(!bound.needs_device_allocation());
    assert!(bound.steps.iter().any(|s| matches!(
        s,
        PlannedStep::NbdDisconnect { device } if device == "/dev/nbd3"
    )));
    let attach = plan_attach(&request);
    assert!(attach.needs_device_allocation());
    // The record lives under the run directory, keyed by volume.
    let record = maki_privileged::plan::bound_device_record_path("pgdata");
    assert!(record.starts_with(maki_privileged::plan::BOUND_DEVICE_RECORD_DIR));
    assert_eq!(record.file_name().unwrap().to_string_lossy(), "pgdata.nbd");
}

// ---------- O-01: root never follows a tenant's symlink under the mount root ----------

#[cfg(target_os = "linux")]
mod mount_root_hygiene {
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use maki_privileged::exec::{read_sentinel, rw_probe, SENTINEL_MAX_BYTES};
    use maki_privileged::plan::SENTINEL_FILE;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "maki-priv-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A symlink planted at the sentinel name must not be followed, and an
    /// oversized "sentinel" must not be read.
    #[test]
    fn sentinel_symlink_and_oversized_file_are_ignored() {
        let dir = scratch("sentinel");
        let target = dir.join("target");
        std::fs::write(
            &target,
            "11111111-2222-3333-4444-555555555555
",
        )
        .unwrap();
        symlink(&target, dir.join(SENTINEL_FILE)).unwrap();
        assert_eq!(
            read_sentinel(dir.to_str().unwrap()),
            None,
            "sentinel read through a symlink"
        );
        std::fs::remove_file(dir.join(SENTINEL_FILE)).unwrap();

        std::fs::write(
            dir.join(SENTINEL_FILE),
            vec![b'a'; SENTINEL_MAX_BYTES as usize + 1],
        )
        .unwrap();
        assert_eq!(
            read_sentinel(dir.to_str().unwrap()),
            None,
            "oversized sentinel read"
        );

        std::fs::write(
            dir.join(SENTINEL_FILE),
            "uuid-value
",
        )
        .unwrap();
        assert_eq!(
            read_sentinel(dir.to_str().unwrap()).as_deref(),
            Some("uuid-value")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A probe that cannot write says why, keeping the error's kind.
    #[test]
    fn rw_probe_reports_why_it_failed() {
        let dir = scratch("probe-cause");
        let error = rw_probe(dir.join("absent").to_str().unwrap()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The rw probe never truncates a planted file: its file is unnamed
    /// (`O_TMPFILE`), so no name the workload plants can be its.
    #[test]
    fn rw_probe_never_overwrites_a_planted_target() {
        let dir = scratch("probe");
        let planted = dir.join("victim");
        std::fs::write(&planted, "precious").unwrap();
        // The legacy fixed name points at the victim: the probe file has
        // no name, so no planted entry can be opened in its place.
        symlink(&planted, dir.join(".maki-rw-probe")).unwrap();
        rw_probe(dir.to_str().unwrap()).expect("healthy writable dir");
        assert_eq!(std::fs::read_to_string(&planted).unwrap(), "precious");
        // Nothing of ours is left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".maki-rw-probe."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A pinned NBD device must be spelled canonically: `/dev/nbd01` would be
/// connected as nbd1 (index 1), but identity checks compare the configured string
/// with kernel and mountinfo names, so a non-canonical spelling attached
/// and then failed every verification.
#[test]
fn pinned_nbd_devices_must_be_canonical() {
    assert_eq!(nbd_index("/dev/nbd0"), Some(0));
    assert_eq!(nbd_index("/dev/nbd15"), Some(15));
    assert_eq!(nbd_index("/dev/nbd1048575"), Some(1048575));
    for device in ["/dev/nbd1048576", "/dev/nbd4294967295"] {
        assert_eq!(nbd_index(device), None);
        assert!(AttachConfig::default()
            .into_request(
                "audit",
                AttachOverrides {
                    nbd_device: Some(device.into()),
                    ..Default::default()
                },
                false
            )
            .is_err());
    }
    for device in [
        "/dev/nbd01",
        "/dev/nbd+1",
        "/dev/nbd",
        "/dev/nbd1p1",
        "/dev/nbd 1",
    ] {
        assert_eq!(nbd_index(device), None, "{device}");
    }
    let cfg = parse(&config_text()).unwrap();
    for device in ["/dev/nbd01", "/dev/nbd+1", "/dev/nbdx"] {
        let result = cfg.clone().into_request(
            "pg",
            AttachOverrides {
                nbd_device: Some(device.into()),
                ..Default::default()
            },
            true,
        );
        assert!(result.is_err(), "{device} must be refused");
    }
}

#[test]
fn a_pinned_nbd_device_cannot_also_be_the_volume_group_directory() {
    let cfg = AttachConfig {
        vg_name: Some("nbd1048575".into()),
        ..Default::default()
    };
    let error = cfg
        .clone()
        .into_request(
            "audit",
            AttachOverrides {
                nbd_device: Some("/dev/nbd1048575".into()),
                ..Default::default()
            },
            false,
        )
        .unwrap_err();
    assert!(error.to_string().contains("nbd_device"));
    cfg.into_request(
        "audit",
        AttachOverrides {
            nbd_device: Some("/dev/nbd1048575".into()),
            vg_name: Some("nbd1048575_vg".into()),
            ..Default::default()
        },
        false,
    )
    .unwrap();
}

#[test]
fn attach_socket_must_end_in_a_filename() {
    for (path, valid) in [
        ("/run/nbd.sock", true),
        ("/", false),
        ("/run/nbd.sock/", false),
        ("/run/nbd.sock/.", false),
        ("/run/nbd.sock/..", false),
    ] {
        let cfg = AttachConfig {
            nbd_socket: Some(path.into()),
            ..Default::default()
        };
        assert_eq!(
            cfg.into_request("pg", AttachOverrides::default(), false)
                .is_ok(),
            valid,
            "{path}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn attach_checks_the_socket_path_byte_limit() {
    for (suffix, valid) in [("", true), ("x", false)] {
        let cfg = AttachConfig {
            nbd_socket: Some(format!("/{}{suffix}", "é".repeat(53))),
            ..Default::default()
        };
        assert_eq!(
            cfg.into_request("pg", AttachOverrides::default(), false)
                .is_ok(),
            valid
        );
    }
}

#[test]
fn attach_checks_device_block_size_before_planning() {
    for (size, valid) in [
        (256, false),
        (512, true),
        (768, false),
        (4096, true),
        (1 << 30, false),
    ] {
        let cfg = AttachConfig {
            device_block_size: Some(size),
            ..Default::default()
        };
        assert_eq!(
            cfg.into_request("pg", AttachOverrides::default(), false)
                .is_ok(),
            valid,
            "{size}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn attach_checks_mount_components_in_bytes_against_the_host_filesystem() {
    use std::os::unix::ffi::OsStrExt;
    let base = std::env::temp_dir();
    let path = std::ffi::CString::new(base.as_os_str().as_bytes()).unwrap();
    let limit = unsafe { libc::pathconf(path.as_ptr(), libc::_PC_NAME_MAX) };
    if limit < 1 {
        return;
    }
    let limit = usize::try_from(limit).unwrap();
    for (length, ok) in [(limit, true), (limit + 1, false)] {
        let name = "é".repeat(length / 2) + &"a".repeat(length % 2);
        let mount = base.join("maki-uncreated-mount-parent").join(name);
        let result = AttachConfig::default().into_request(
            "audit",
            AttachOverrides {
                mountpoint: Some(mount.to_str().unwrap().to_owned()),
                ..Default::default()
            },
            false,
        );
        assert_eq!(result.is_ok(), ok, "{result:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn attach_refuses_volume_groups_that_name_device_nodes() {
    let request = |vg: &str| {
        AttachConfig::default().into_request(
            "audit",
            AttachOverrides {
                vg_name: Some(vg.into()),
                ..Default::default()
            },
            false,
        )
    };
    for vg in ["null", "zero"] {
        assert!(request(vg).unwrap_err().to_string().contains("vg_name"));
    }
    if std::path::Path::new("/dev/shm").is_dir() {
        assert!(
            request("shm").is_ok(),
            "existing directories can be active VGs"
        );
    }
    assert!(request("vg_maki_new_group").is_ok());
}

/// BUG-299: an absent block device still needs its own pathname.
#[test]
fn review_explicit_nbd_device_requires_a_separate_path() {
    for path in ["/dev/nbd31", "/dev/nbd31/child", "/dev", "/dev/nbd31-other"] {
        for socket in [false, true] {
            let overrides = AttachOverrides {
                nbd_device: Some("/dev/nbd31".to_owned()),
                nbd_socket: socket.then(|| path.into()),
                mountpoint: (!socket).then(|| path.into()),
                ..Default::default()
            };
            let config = || parse(&config_text()).unwrap();
            // Existing connections must still be detachable.
            config()
                .into_existing_request("pg", overrides.clone(), true)
                .unwrap();
            assert_eq!(
                config().into_request("pg", overrides, true).is_ok(),
                path.ends_with("-other"),
                "{path}, socket={socket}"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn review_device_paths_are_reserved_through_socket_directory_aliases() {
    let alias = std::env::temp_dir().join(format!("maki-dev-alias-{}", std::process::id()));
    std::os::unix::fs::symlink("/dev", &alias).unwrap();
    let mut results = Vec::new();
    for (suffix, allowed) in [
        ("nbd31", false),
        ("nbd31-other", true),
        ("vg_maki_pg/data", false),
        ("mapper/vg_maki_pg-data", false),
    ] {
        let overrides = AttachOverrides {
            nbd_device: Some("/dev/nbd31".into()),
            nbd_socket: Some(alias.join(suffix).to_str().unwrap().into()),
            ..Default::default()
        };
        let result = parse(&config_text())
            .unwrap()
            .into_request("pg", overrides, true);
        results.push((suffix, allowed, result));
    }
    std::fs::remove_file(alias).unwrap();
    for (suffix, allowed, result) in results {
        assert_eq!(result.is_ok(), allowed, "{suffix}: {result:?}");
    }
}

/// BUG-401: the state files need their paths even before first attach.
#[test]
fn review_attachment_state_files_cannot_contain_mountpoints() {
    for (path, expected) in [
        ("/run/maki-attach/attach.lock", false),
        ("/run/maki-attach/attach.lock/subdir", false),
        ("/run/maki-attach/pg.nbd", false),
        ("/run/maki-attach/other.nbd/subdir", false),
        ("/run/maki-attach/other.nbd-data", true),
        ("/run/maki-attach/ordinary/data.nbd", true),
        ("/run/maki-attach-alt/pg.nbd", true),
    ] {
        let overrides = AttachOverrides {
            mountpoint: Some(path.into()),
            ..Default::default()
        };
        let config = || parse(&config_text()).unwrap();
        config()
            .into_existing_request("pg", overrides.clone(), true)
            .unwrap();
        assert_eq!(
            config().into_request("pg", overrides, true).is_ok(),
            expected,
            "{path}"
        );
    }
}

#[test]
fn attachment_equality_and_diagnostics_agree_on_case_and_order() {
    let request = parse(&pinned_config_text())
        .unwrap()
        .into_request("pg", Default::default(), true)
        .unwrap();
    let configured = maki_privileged::plan::AttachmentIdentity::from(&request);
    let mut recorded = configured.clone();
    recorded.volume_uuid.make_ascii_uppercase();
    assert_eq!(configured, recorded);
    assert!(configured.differences(&recorded).is_empty());
    recorded.mountpoint.make_ascii_uppercase();
    recorded.vg_name.make_ascii_uppercase();
    recorded
        .lvm_identity
        .as_mut()
        .unwrap()
        .vg_uuid
        .make_ascii_uppercase();
    assert_ne!(configured, recorded);
    assert_eq!(
        configured.differences(&recorded),
        ["vg_name", "lvm_identity", "mountpoint"]
    );
}
