//! An attach configuration without `[lvm_identity]` or `fs_uuid` is a
//! compatibility mode outside the production profile: the helper then
//! activates whatever PV, VG and LV identity it discovers on the device and
//! mounts an XFS filesystem whose UUID it does not check. It still attaches,
//! but the plan's activation line says that the LVM identity is unpinned, as
//! its filesystem lines already did, and an executing attach warns about
//! each missing pin, naming the configuration file and what to add.

use std::path::Path;

use maki_privileged::config::{parse, AttachOverrides};
use maki_privileged::plan::{plan_attach, unpinned_identity_warnings, AttachRequest};

const VOLUME_UUID: &str = "0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c";
const FS_UUID: &str = "11111111-2222-3333-4444-555555555555";
const LVM_IDENTITY: &str = "[lvm_identity]\n\
    pv_uuids = [\"111111-2222-3333-4444-5555-6666-777777\"]\n\
    vg_uuid = \"aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg\"\n\
    lv_uuid = \"hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn\"\n";
const CONFIG: &str = "/etc/maki/attach/pg.toml";

fn request(fs_uuid: bool, lvm_identity: bool) -> AttachRequest {
    let mut text = format!("volume_uuid = \"{VOLUME_UUID}\"\n");
    if fs_uuid {
        text += &format!("fs_uuid = \"{FS_UUID}\"\n");
    }
    if lvm_identity {
        text += LVM_IDENTITY;
    }
    parse(&text)
        .unwrap()
        .into_request("pg", AttachOverrides::default(), true)
        .unwrap()
}

fn activation_line(request: &AttachRequest) -> String {
    plan_attach(request)
        .to_string()
        .lines()
        .find(|line| line.contains("preflight all PVs"))
        .expect("an activation step")
        .to_owned()
}

#[test]
fn the_plan_says_whether_the_lvm_identity_is_pinned() {
    let unpinned = activation_line(&request(true, false));
    assert!(unpinned.contains("LVM identity unpinned"), "{unpinned}");
    let pinned = activation_line(&request(true, true));
    assert!(pinned.contains("LVM identity pinned"), "{pinned}");
    assert!(!pinned.contains("unpinned"), "{pinned}");
}

#[test]
fn a_fully_pinned_attach_has_nothing_to_warn_about() {
    let warnings = unpinned_identity_warnings(&request(true, true), Path::new(CONFIG));
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn each_missing_pin_is_warned_about_with_the_file_and_what_to_add() {
    let lvm = unpinned_identity_warnings(&request(true, false), Path::new(CONFIG));
    assert_eq!(lvm.len(), 1, "{lvm:?}");
    for expected in [CONFIG, "[lvm_identity]", "production profile", "volume pg"] {
        assert!(lvm[0].contains(expected), "{expected}: {}", lvm[0]);
    }

    let fs = unpinned_identity_warnings(&request(false, true), Path::new(CONFIG));
    assert_eq!(fs.len(), 1, "{fs:?}");
    for expected in [CONFIG, "fs_uuid", "production profile", "volume pg"] {
        assert!(fs[0].contains(expected), "{expected}: {}", fs[0]);
    }
    assert!(!fs[0].contains("[lvm_identity]"), "{}", fs[0]);

    let both = unpinned_identity_warnings(&request(false, false), Path::new(CONFIG));
    assert_eq!(both.len(), 2, "{both:?}");
}

/// `--fs-uuid` pins the filesystem as the file's `fs_uuid` does.
#[test]
fn a_filesystem_uuid_given_on_the_command_line_is_a_pin() {
    let text = format!("volume_uuid = \"{VOLUME_UUID}\"\n{LVM_IDENTITY}");
    let request = parse(&text)
        .unwrap()
        .into_request(
            "pg",
            AttachOverrides {
                fs_uuid: Some(FS_UUID.into()),
                ..AttachOverrides::default()
            },
            true,
        )
        .unwrap();
    let warnings = unpinned_identity_warnings(&request, Path::new(CONFIG));
    assert!(warnings.is_empty(), "{warnings:?}");
}
