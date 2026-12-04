use super::*;
use crate::plan::LvmIdentityPins;
use std::os::unix::process::ExitStatusExt;

const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
const LV: &str = "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn";
const PV1: &str = "111111-2222-3333-4444-5555-6666-777777";
const PV2: &str = "888888-9999-aaaa-bbbb-cccc-dddd-eeeeee";

fn devices() -> Vec<Device> {
    vec![
        Device {
            path: "/dev/nbd3".into(),
            number: (43, 3),
            start: 0,
            sectors: 4096,
        },
        Device {
            path: "/dev/nbd3p1".into(),
            number: (43, 4),
            start: 128,
            sectors: 512,
        },
        Device {
            path: "/dev/nbd3p2".into(),
            number: (43, 5),
            start: 1024,
            sectors: 512,
        },
    ]
}

fn labels() -> BTreeMap<String, String> {
    [
        ("/dev/nbd3p1".into(), PV1.into()),
        ("/dev/nbd3p2".into(), PV2.into()),
    ]
    .into()
}

fn fixture() -> serde_json::Value {
    serde_json::json!({"report": [{
        "vg": [{"vg_name":"vg_maki_pg","vg_uuid":VG,"vg_seqno":"17","pv_count":"2",
            "vg_missing_pv_count":"0","vg_partial":"0","vg_exported":"0","vg_systemid":"","vg_lock_type":""}],
        "pv": [
            {"pv_name":"/dev/nbd3p1","pv_uuid":PV1,"vg_uuid":VG,"pv_missing":"0","pv_duplicate":"0"},
            {"pv_name":"/dev/nbd3p2","pv_uuid":PV2,"vg_uuid":VG,"pv_missing":"0","pv_duplicate":"0"}],
        "lv": [
            {"lv_name":"data","lv_uuid":LV,"vg_uuid":VG,"lv_layout":"linear","lv_role":"public"},
            {"lv_name":"[pool_tdata]","lv_uuid":"111111-aaaa-bbbb-cccc-dddd-eeee-ffffff","vg_uuid":VG,"lv_layout":"striped","lv_role":"private,cache,pool,data"},
            {"lv_name":"[pool_tmeta]","lv_uuid":"222222-aaaa-bbbb-cccc-dddd-eeee-ffffff","vg_uuid":VG,"lv_layout":"raid,raid1","lv_role":"private,cache,pool,metadata"}],
        "pvseg": [], "seg": []
    }]})
}

fn check(value: &serde_json::Value) -> io::Result<VerifiedLvm> {
    validate(
        &serde_json::to_vec(value).unwrap(),
        devices(),
        labels(),
        "vg_maki_pg",
        "data",
        None,
        resolve_name,
    )
}

fn pins() -> LvmIdentityPins {
    LvmIdentityPins {
        pv_uuids: vec![PV1.into(), PV2.into()],
        vg_uuid: VG.into(),
        lv_uuid: LV.into(),
    }
}

fn check_pinned(value: &serde_json::Value, pins: &LvmIdentityPins) -> io::Result<VerifiedLvm> {
    validate(
        &serde_json::to_vec(value).unwrap(),
        devices(),
        labels(),
        "vg_maki_pg",
        "data",
        Some(pins),
        resolve_name,
    )
}

fn resolve_name(path: &str) -> io::Result<(u32, u32)> {
    if path == "/dev/disk/by-id/fixture-pv1" {
        return Ok((43, 4));
    }
    devices()
        .iter()
        .find(|device| device.path == path)
        .map(|device| device.number)
        .ok_or_else(|| invalid("fixture device is outside allowlist"))
}

#[test]
fn multiple_pvs_and_hidden_metadata_lvs_are_supported_without_layout_restriction() {
    let verified = check(&fixture()).unwrap();
    assert_eq!(verified.lvs.len(), 3);
    assert!(verified.lvs.contains_key("pool_tdata"));
    assert!(verified.lvs.contains_key("pool_tmeta"));
    assert_eq!(verified.vg_uuid, VG);
    assert_eq!(verified.lv_uuid, LV);
    let persisted: VerifiedLvm =
        serde_json::from_slice(&serde_json::to_vec(&verified).unwrap()).unwrap();
    validate_recovery_identity(&record(), &persisted).unwrap();
    let mut reordered = fixture();
    reordered["report"][0]["pv"]
        .as_array_mut()
        .unwrap()
        .reverse();
    reordered["report"][0]["lv"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(check(&reordered).unwrap(), verified);
}

#[test]
fn hidden_lv_display_normalization_does_not_admit_invalid_or_ambiguous_names() {
    for name in [
        "[bad/name]",
        "[[name]]",
        "[name",
        "name]",
        "[-option]",
        "[]",
        ".",
        "..",
    ] {
        let mut report = fixture();
        report["report"][0]["lv"][1]["lv_name"] = name.into();
        assert!(check(&report).is_err(), "accepted invalid LV name {name}");
    }
    let mut report = fixture();
    report["report"][0]["lv"][0]["lv_name"] = "[data]".into();
    assert!(check(&report).is_err(), "configured target became hidden");

    let mut report = fixture();
    report["report"][0]["lv"][1]["lv_name"] = "pool_tdata".into();
    report["report"][0]["lv"][2]["lv_name"] = "[pool_tdata]".into();
    assert!(check(&report).is_err(), "canonical LV names collided");

    let mut invalid_persisted = check(&fixture()).unwrap();
    let id = invalid_persisted.lvs.remove("pool_tdata").unwrap();
    invalid_persisted.lvs.insert("[pool_tdata]".into(), id);
    assert!(validate_recovery_identity(&record(), &invalid_persisted).is_err());
}

#[test]
fn administrator_lvm_pins_require_an_exact_pv_set_vg_and_target_lv() {
    let expected = pins();
    assert!(check_pinned(&fixture(), &expected).is_ok());

    let foreign = "333333-aaaa-bbbb-cccc-dddd-eeee-ffffff";
    for changed in [
        LvmIdentityPins {
            pv_uuids: vec![PV1.into()],
            ..expected.clone()
        },
        LvmIdentityPins {
            pv_uuids: vec![PV1.into(), foreign.into()],
            ..expected.clone()
        },
        LvmIdentityPins {
            pv_uuids: vec![PV1.into(), PV1.into()],
            ..expected.clone()
        },
        LvmIdentityPins {
            pv_uuids: vec![PV1.into(), "bad".into()],
            ..expected.clone()
        },
        LvmIdentityPins {
            vg_uuid: foreign.into(),
            ..expected.clone()
        },
        LvmIdentityPins {
            lv_uuid: foreign.into(),
            ..expected.clone()
        },
    ] {
        assert!(
            check_pinned(&fixture(), &changed).is_err(),
            "accepted non-exact administrator pins: {changed:?}"
        );
    }
}

#[test]
fn recovery_rechecks_persisted_lvm_identity_against_administrator_pins() {
    let mut report = fixture();
    report["report"][0]["lv"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    let verified = check(&report).unwrap();
    let mut record = record();
    record.attachment.lvm_identity = Some(pins());
    let result = validate_recovery_identity(&record, &verified);
    assert!(result.is_ok(), "{result:?}");

    record.attachment.lvm_identity.as_mut().unwrap().vg_uuid =
        "333333-aaaa-bbbb-cccc-dddd-eeee-ffffff".into();
    assert!(validate_recovery_identity(&record, &verified).is_err());
}

#[test]
fn metadata_rejection_covers_missing_foreign_duplicate_and_ambiguous_identity() {
    for (field, value) in [
        ("vg_partial", "1"),
        ("vg_partial", "unknown"),
        ("vg_exported", "1"),
        ("vg_missing_pv_count", "1"),
        ("pv_count", "3"),
        ("vg_systemid", "another-host"),
        ("vg_lock_type", "sanlock"),
        ("vg_uuid", "x || vg_name=foreign"),
        ("vg_seqno", "-1"),
    ] {
        let mut report = fixture();
        report["report"][0]["vg"][0][field] = value.into();
        assert!(check(&report).is_err(), "accepted invalid {field}");
    }
    for (field, value) in [
        ("pv_name", "/dev/sda"),
        ("pv_uuid", PV1),
        ("pv_missing", "1"),
        ("pv_duplicate", "1"),
        ("pv_duplicate", "unknown"),
        ("vg_uuid", PV1),
    ] {
        let mut report = fixture();
        report["report"][0]["pv"][1][field] = value.into();
        assert!(check(&report).is_err(), "accepted invalid PV {field}");
    }
    for (field, value) in [("lv_name", "other"), ("vg_uuid", PV1), ("lv_uuid", "bad")] {
        let mut report = fixture();
        report["report"][0]["lv"][0][field] = value.into();
        assert!(check(&report).is_err(), "accepted invalid LV {field}");
    }
    let mut duplicate = fixture();
    let group = duplicate["report"][0].clone();
    duplicate["report"].as_array_mut().unwrap().push(group);
    assert!(check(&duplicate).is_err());
}

#[test]
fn omitted_independent_label_cannot_be_hidden_by_a_clean_fullreport() {
    let mut report = fixture();
    report["report"][0]["pv"].as_array_mut().unwrap().pop();
    report["report"][0]["vg"][0]["pv_count"] = "1".into();
    assert!(check(&report).is_err());
    let mut independent = labels();
    independent.insert("/dev/nbd3p2".into(), PV1.into());
    assert!(validate(
        &serde_json::to_vec(&fixture()).unwrap(),
        devices(),
        independent,
        "vg_maki_pg",
        "data",
        None,
        resolve_name
    )
    .is_err());
}

fn output(code: i32, bytes: &[u8]) -> Output {
    Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: bytes.to_vec(),
        stderr: vec![],
    }
}

#[test]
fn blkid_requires_positive_unambiguous_identity_and_never_assumes_exit_two_is_empty() {
    let pv = format!("UUID={PV1}\nTYPE=LVM2_member\n");
    assert_eq!(
        probe_label(&output(0, pv.as_bytes())).unwrap().as_deref(),
        Some(PV1)
    );
    assert_eq!(probe_label(&output(0, b"PTTYPE=gpt\n")).unwrap(), None);
    assert_eq!(
        probe_label(&output(0, b"TYPE=ext4\nUUID=other\n")).unwrap(),
        None
    );
    for code in [2, 4, 8] {
        assert!(probe_label(&output(code, pv.as_bytes())).is_err());
    }
    for bad in [
        "",
        "TYPE=LVM2_member\n",
        "TYPE=LVM2_member\nUUID=bad\n",
        "TYPE=ext4\nTYPE=LVM2_member\n",
        "PART_ENTRY_SCHEME=gpt\n",
    ] {
        assert!(probe_label(&output(0, bad.as_bytes())).is_err());
    }
    assert!(probe_label(&output(0, format!("{pv}PTTYPE=gpt\n").as_bytes())).is_err());
}

#[test]
fn report_parse_is_bounded_and_required_fields_cannot_disappear() {
    let bytes = vec![b' '; MAX_REPORT + 1];
    assert!(validate(
        &bytes,
        devices(),
        labels(),
        "vg_maki_pg",
        "data",
        None,
        resolve_name
    )
    .is_err());
    let mut report = fixture();
    report["report"][0]["vg"][0]
        .as_object_mut()
        .unwrap()
        .remove("vg_partial");
    assert!(check(&report).is_err());
    assert!(validate(
        b"{",
        devices(),
        labels(),
        "vg_maki_pg",
        "data",
        None,
        resolve_name
    )
    .is_err());
}

#[test]
fn activation_always_uses_exact_validated_devices_uuid_and_complete_mode() {
    let verified = check(&fixture()).unwrap();
    let command = activation_command(&verified);
    let args: Vec<_> = command
        .get_args()
        .map(|arg| arg.to_str().unwrap())
        .collect();
    assert_eq!(
        args,
        [
            "--activate",
            "y",
            "--activationmode",
            "complete",
            "--devices",
            "/dev/nbd3,/dev/nbd3p1,/dev/nbd3p2",
            "--select",
            &format!("vg_uuid={VG}"),
            "--config",
            "devices { allow_changes_with_duplicate_pvs=0 }"
        ]
    );
    let report = report_command(&devices());
    let args: Vec<_> = report.get_args().map(|arg| arg.to_str().unwrap()).collect();
    assert!(args.contains(&"--readonly") && args.contains(&"--all") && args.contains(&"--devices"));
    assert!(!args.contains(&"--uuid"));

    let command = deactivation_command(&verified);
    let args: Vec<_> = command
        .get_args()
        .map(|arg| arg.to_str().unwrap())
        .collect();
    assert_eq!(
        args,
        [
            "--activate",
            "n",
            "--devices",
            "/dev/nbd3,/dev/nbd3p1,/dev/nbd3p2",
            "--select",
            &format!("vg_uuid={VG}"),
            "--config",
            "devices { allow_changes_with_duplicate_pvs=0 }"
        ]
    );
}

#[test]
fn independently_labelled_pvs_must_not_overlap_underlying_nbd_sectors() {
    let mut overlap = devices();
    overlap[2].start = 256;
    assert!(validate(
        &serde_json::to_vec(&fixture()).unwrap(),
        overlap,
        labels(),
        "vg_maki_pg",
        "data",
        None,
        resolve_name
    )
    .is_err());
}

#[test]
fn plan_describes_conditional_verified_activation_without_claiming_to_have_probed() {
    let step = crate::plan::PlannedStep::LvmActivate {
        vg_name: "vg_maki_pg".into(),
    };
    let description = step.to_string();
    assert!(
        description.contains("preflight")
            && description.contains("UUID")
            && description.contains("devices")
    );
}

struct Tree(std::path::PathBuf);
impl Tree {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "maki-lvm-preflight-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn mapping(&self, node: &str, name: &str, id: &str) {
        let path = self.0.join(node).join("dm");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("name"), name).unwrap();
        std::fs::write(path.join("uuid"), id).unwrap();
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn record() -> BoundDeviceRecord {
    BoundDeviceRecord {
        version: 1,
        volume: "pg".into(),
        device: "/dev/nbd3".into(),
        connection_id: "fixture".into(),
        attachment: crate::plan::AttachmentIdentity {
            volume_uuid: "fixture".into(),
            nbd_socket: "fixture".into(),
            mountpoint: "/mount".into(),
            vg_name: "vg_maki_pg".into(),
            lv_name: "data".into(),
            lvm_identity: None,
        },
        recovery: None,
        recovery_intent: None,
    }
}

#[test]
fn a_valid_target_uuid_does_not_authorize_an_unreported_same_vg_mapping() {
    let tree = Tree::new();
    tree.mapping(
        "dm-0",
        "vg_maki_pg-data",
        &format!("LVM-{}{}", VG.replace('-', ""), LV.replace('-', "")),
    );
    tree.mapping("dm-1", "vg_maki_pg-other", "LVM-foreign");
    assert!(verify_mapping(&record(), &check(&fixture()).unwrap(), &tree.0).is_err());
}

#[test]
fn pv_report_alias_is_matched_by_device_number() {
    let mut report = fixture();
    report["report"][0]["pv"][0]["pv_name"] = "/dev/disk/by-id/fixture-pv1".into();
    assert!(check(&report).is_ok());
}

#[test]
fn cachevol_synthetic_mapping_ids_are_rejected_before_activation() {
    let mut report = fixture();
    report["report"][0]["lv"][1]["lv_layout"] = "cache,cachevol".into();
    assert!(check(&report).is_err());
}

/// LVM activates a used thin pool, a VDO pool and a classic snapshot or its
/// origin as two devices, the lower one named `<vg>-<lv>-<layer>`, which
/// `verify_mappings` never owns: attach would fail after activation and its
/// rollback halt with the VG active. Preflight refuses them before then.
#[test]
fn layouts_that_activate_name_layered_mappings_are_refused_before_activation() {
    for (field, value) in [
        ("lv_layout", "thin,pool"),
        ("lv_layout", "thin,sparse"),
        ("lv_layout", "vdo,pool"),
        ("lv_layout", "vdo,sparse"),
        ("lv_role", "public,origin,thickorigin"),
        ("lv_role", "public,origin,thickorigin,multithickorigin"),
        ("lv_role", "public,snapshot,thicksnapshot"),
    ] {
        for index in [0, 1] {
            let mut report = fixture();
            report["report"][0]["lv"][index][field] = value.into();
            let error = check(&report).unwrap_err();
            assert!(
                error.to_string().contains("not supported by preflight"),
                "{field}={value} on LV {index}: {error}"
            );
        }
    }
    // Cache and writecache origins keep their plain name (the `-real` layer
    // is only in their UUID), so they stay admitted.
    for role in [
        "private,cache,origin,cacheorigin",
        "private,writecache,origin,writecacheorigin",
    ] {
        let mut report = fixture();
        report["report"][0]["lv"][1]["lv_role"] = role.into();
        assert!(check(&report).is_ok(), "{role}");
    }
}

#[test]
fn the_reported_role_is_required_and_its_tokens_are_checked() {
    let mut report = fixture();
    report["report"][0]["lv"][1]
        .as_object_mut()
        .unwrap()
        .remove("lv_role");
    assert!(check(&report).is_err());
    for role in [
        "",
        "private,,data",
        "Private",
        "private|data",
        "private,private",
    ] {
        let mut report = fixture();
        report["report"][0]["lv"][1]["lv_role"] = role.into();
        assert!(check(&report).is_err(), "{role:?}");
    }
    let command = report_command(&devices());
    assert!(command
        .get_args()
        .any(|arg| arg == "lv_name,lv_uuid,vg_uuid,lv_layout,lv_role"));
}

#[test]
fn kernel_partition_parent_geometry_device_number_and_holders_are_verified() {
    for fault in ["none", "parent", "number", "range", "overflow", "holder"] {
        let tree = Tree::new();
        let class = tree.0.join("class");
        let root = tree.0.join("block/nbd3");
        let partition = root.join("nbd3p1");
        std::fs::create_dir_all(root.join("holders")).unwrap();
        std::fs::create_dir_all(partition.join("holders")).unwrap();
        std::fs::create_dir(&class).unwrap();
        std::fs::write(root.join("dev"), "43:3").unwrap();
        std::fs::write(root.join("size"), "4096").unwrap();
        std::fs::write(partition.join("dev"), "43:4").unwrap();
        std::fs::write(partition.join("partition"), "1").unwrap();
        std::fs::write(partition.join("start"), "128").unwrap();
        std::fs::write(partition.join("size"), "512").unwrap();
        std::os::unix::fs::symlink(&root, class.join("nbd3")).unwrap();
        std::os::unix::fs::symlink(&partition, class.join("nbd3p1")).unwrap();
        match fault {
            "parent" => {
                let foreign = tree.0.join("foreign");
                std::fs::rename(&partition, &foreign).unwrap();
                std::fs::remove_file(class.join("nbd3p1")).unwrap();
                std::os::unix::fs::symlink(foreign, class.join("nbd3p1")).unwrap();
            }
            "range" => std::fs::write(partition.join("start"), "4000").unwrap(),
            "overflow" => std::fs::write(partition.join("start"), u64::MAX.to_string()).unwrap(),
            "holder" => std::fs::write(partition.join("holders/dm-0"), "").unwrap(),
            _ => {}
        }
        let result = discover_at(&class, "/dev/nbd3", |path| {
            if fault == "number" {
                Ok((8, 0))
            } else {
                resolve_name(path.to_str().unwrap())
            }
        });
        assert_eq!(
            result.is_ok(),
            fault == "none",
            "unexpected outcome for {fault}"
        );
    }
}

#[test]
fn known_internal_lvm_layers_are_owned_and_partial_activation_can_be_rolled_back() {
    let tree = Tree::new();
    let verified = check(&fixture()).unwrap();
    let internal = "111111aaaabbbbccccddddeeeeffffff";
    for layer in [
        "real", "tpool", "tdata", "tmeta", "cdata", "cmeta", "cvol", "pool",
    ] {
        tree.mapping(
            "dm-1",
            "vg_maki_pg-pool_tdata",
            &format!("LVM-{}{internal}-{layer}", VG.replace('-', "")),
        );
        assert!(verify_rollback_mapping(&record(), &verified, &tree.0).is_ok());
        assert!(
            verify_mapping(&record(), &verified, &tree.0).is_err(),
            "workload target must exist"
        );
        tree.mapping(
            "dm-0",
            "vg_maki_pg-data",
            &format!("LVM-{}{}", VG.replace('-', ""), LV.replace('-', "")),
        );
        assert!(verify_mapping(&record(), &verified, &tree.0).is_ok());
        std::fs::remove_dir_all(tree.0.join("dm-0")).unwrap();
    }
}

#[test]
fn unknown_internal_mapping_uuid_suffix_is_not_owned() {
    let tree = Tree::new();
    let verified = check(&fixture()).unwrap();
    let internal = "111111aaaabbbbccccddddeeeeffffff";
    tree.mapping(
        "dm-0",
        "vg_maki_pg-pool_tdata",
        &format!("LVM-{}{internal}-foreign", VG.replace('-', "")),
    );
    assert!(verify_rollback_mapping(&record(), &verified, &tree.0).is_err());
}

#[test]
fn layout_changes_participate_in_fresh_metadata_equality_and_separator_is_fixed() {
    let first = check(&fixture()).unwrap();
    let mut changed = fixture();
    changed["report"][0]["lv"][1]["lv_layout"] = "linear".into();
    assert_ne!(check(&changed).unwrap(), first);
    changed["report"][0]["lv"][1]["lv_layout"] = "cache|cachevol".into();
    assert!(check(&changed).is_err());
    changed["report"][0]["lv"][1]
        .as_object_mut()
        .unwrap()
        .remove("lv_layout");
    assert!(check(&changed).is_err());
    let command = report_command(&devices());
    assert!(command
        .get_args()
        .any(|arg| arg == r#"report { list_item_separator="," }"#));
}

#[test]
fn whole_device_pv_overlapping_a_partition_pv_is_rejected() {
    let mut report = fixture();
    report["report"][0]["pv"][0]["pv_name"] = "/dev/nbd3".into();
    let labels = [
        ("/dev/nbd3".into(), PV1.into()),
        ("/dev/nbd3p2".into(), PV2.into()),
    ]
    .into();
    assert!(validate(
        &serde_json::to_vec(&report).unwrap(),
        devices(),
        labels,
        "vg_maki_pg",
        "data",
        None,
        resolve_name
    )
    .is_err());
}

#[test]
fn discovery_counts_the_nbd_parent_separately_from_pv_partitions() {
    let tree = Tree::new();
    let class = tree.0.join("class");
    let nbd = tree.0.join("block/nbd3");
    std::fs::create_dir_all(nbd.join("holders")).unwrap();
    std::fs::write(nbd.join("dev"), "43:0").unwrap();
    std::fs::write(nbd.join("size"), "1024").unwrap();
    std::fs::create_dir(&class).unwrap();
    std::os::unix::fs::symlink(&nbd, class.join("nbd3")).unwrap();

    for index in 1..=65 {
        let name = format!("nbd3p{index}");
        let part = nbd.join(&name);
        std::fs::create_dir_all(part.join("holders")).unwrap();
        std::fs::write(part.join("dev"), format!("43:{index}")).unwrap();
        std::fs::write(part.join("partition"), index.to_string()).unwrap();
        std::fs::write(part.join("start"), index.to_string()).unwrap();
        std::fs::write(part.join("size"), "1").unwrap();
        std::os::unix::fs::symlink(part, class.join(name)).unwrap();
        if index >= 64 {
            let found = discover_at(&class, "/dev/nbd3", |path| {
                let name = path.file_name().unwrap();
                let number = std::fs::read_to_string(class.join(name).join("dev"))?;
                crate::detach::device_number(&number)
            });
            if index == 64 {
                assert_eq!(found.unwrap().len(), 65);
            } else {
                assert!(found.is_err());
            }
        }
    }
}

/// A partition listed for preflight and gone when read (the kernel rescans a
/// device's partition table when it is opened) is not a candidate, and its
/// absence is not a failed observation.
#[test]
fn a_partition_that_goes_during_discovery_is_not_a_candidate() {
    // The kernel removes the inventory link and the object behind it
    // together. The walk uses the link twice and the object four times.
    for (link, uses_of_it) in [(true, 2), (false, 4)] {
        for at in 1..=uses_of_it {
            let case = format!("{} use {at}", if link { "link" } else { "object" });
            let tree = Tree::new();
            let class = tree.0.join("class");
            let root = tree.0.join("block/nbd3");
            let partition = root.join("nbd3p1");
            std::fs::create_dir_all(root.join("holders")).unwrap();
            std::fs::create_dir_all(partition.join("holders")).unwrap();
            std::fs::create_dir(&class).unwrap();
            std::fs::write(root.join("dev"), "43:3").unwrap();
            std::fs::write(root.join("size"), "4096").unwrap();
            std::fs::write(partition.join("dev"), "43:4").unwrap();
            std::fs::write(partition.join("partition"), "1").unwrap();
            std::fs::write(partition.join("start"), "128").unwrap();
            std::fs::write(partition.join("size"), "512").unwrap();
            std::os::unix::fs::symlink(&root, class.join("nbd3")).unwrap();
            std::os::unix::fs::symlink(&partition, class.join("nbd3p1")).unwrap();
            let uses = std::rc::Rc::new(std::cell::Cell::new(0));
            let counted = uses.clone();
            let (watched, link_path) = (
                if link {
                    class.join("nbd3p1")
                } else {
                    partition.clone()
                },
                class.join("nbd3p1"),
            );
            let object = partition.clone();
            let _guard = crate::sysfs::before_each_access(move |path| {
                if path.starts_with(&watched) && object.exists() {
                    counted.set(counted.get() + 1);
                    if counted.get() == at {
                        std::fs::remove_file(&link_path).unwrap();
                        std::fs::remove_dir_all(&object).unwrap();
                    }
                }
            });
            let found = discover_at(&class, "/dev/nbd3", |path| match path.to_str() {
                Some("/dev/nbd3") => Ok((43, 3)),
                Some("/dev/nbd3p1") => Ok((43, 4)),
                _ => Err(io::Error::from(io::ErrorKind::NotFound)),
            })
            .unwrap_or_else(|error| panic!("{case}: {error}"));
            assert!(uses.get() >= at, "{case}: never used {at} times");
            assert_eq!(
                found.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(),
                ["/dev/nbd3"],
                "{case}"
            );
        }
    }
}

/// LVM finds an LV's mapping by its device-mapper uuid,
/// `LVM-<VG UUID><LV UUID>`, whatever the mapping is named, and makes the
/// node it finds the LV's (renaming and reloading it). Metadata served
/// through the NBD device can name the VG UUID of another VG on the host,
/// whose mappings `--devices` hides from LVM's scan but not from that
/// lookup: activating it would take the host's mapping over.
#[test]
fn a_host_mapping_under_another_name_that_carries_the_verified_vg_uuid_refuses_activation() {
    let verified = check(&fixture()).unwrap();
    let bare_vg = VG.replace('-', "");
    let other_lv = "zzzzzzyyyyxxxxwwwwvvvvuuuuttttss";
    for uuid in [
        format!("LVM-{bare_vg}{other_lv}"),
        format!("LVM-{bare_vg}{}", LV.replace('-', "")),
        format!("LVM-{bare_vg}{other_lv}-real"),
        // The form from before LVM prefixed its uuids, which LVM still
        // looks up.
        format!("{bare_vg}{other_lv}"),
        format!("{bare_vg}{other_lv}\n"),
    ] {
        let tree = Tree::new();
        std::fs::create_dir(tree.0.join("sda")).unwrap();
        tree.mapping("dm-0", "vg_host-swap", "LVM-somethingelse");
        tree.mapping("dm-7", "vg_host-root", &uuid);
        let error = ensure_vg_unmapped(&verified, &tree.0).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("dm-7") && message.contains("vg_host-root") && message.contains(VG),
            "{uuid:?}: {message}"
        );
    }
}

#[test]
fn host_mappings_of_other_volume_groups_do_not_refuse_activation() {
    let verified = check(&fixture()).unwrap();
    let tree = Tree::new();
    std::fs::create_dir(tree.0.join("sda")).unwrap();
    std::fs::create_dir(tree.0.join("nbd3")).unwrap();
    tree.mapping(
        "dm-0",
        "vg_host-root",
        &format!("LVM-{}{}", PV1.replace('-', ""), LV.replace('-', "")),
    );
    tree.mapping("dm-1", "luks-x", "CRYPT-LUKS2-0123456789abcdef-luks-x");
    tree.mapping("dm-2", "plain", "");
    // The VG UUID elsewhere in the uuid is not a prefix LVM looks up.
    tree.mapping(
        "dm-3",
        "vg_host-home",
        &format!("LVM-{}{}", LV.replace('-', ""), VG.replace('-', "")),
    );
    assert!(ensure_vg_unmapped(&verified, &tree.0).is_ok());
    assert!(ensure_vg_unmapped(&verified, &Tree::new().0).is_ok());
}
