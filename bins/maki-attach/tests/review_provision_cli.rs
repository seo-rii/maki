//! `maki-attach provision` replaces the Bash procedure the first-volume
//! guide had operators paste (about 250 lines: an attach lock taken by hand,
//! `nbd-connect`, `pvcreate`, `vgcreate`, `lvcreate`, `mkfs.xfs`, a record
//! of the run and the attach configuration). Its arguments are checked like
//! every other verb's before anything runs, and `--plan` prints the run
//! without reading or changing anything. What a run does to a host is
//! tested on a host built in a directory (`provision_exec_tests.rs` in
//! maki-privileged) and, on a real kernel, by CI's documented quick start.

use std::process::{Command, Output};

const UUID: &str = "0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_maki-attach"))
        .args(args)
        .output()
        .expect("spawn maki-attach")
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// One option names the volume; everything else has the default an attach
/// of that volume uses, so the two agree without a file between them.
#[test]
fn the_plan_of_a_volume_needs_only_its_name() {
    let out = run(&["provision", "--volume", "demo", "--plan"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(out.stderr.is_empty(), "{}", text(&out));
    let plan = String::from_utf8_lossy(&out.stdout);
    let order = [
        "# provision volume demo",
        "maki volume inspect /etc/maki/volumes/demo.toml",
        "record the run in /etc/maki/attach/demo.provision",
        "systemctl start maki@demo.service",
        "to /run/maki/demo/nbd.sock over netlink (block size 4096, backend identifier \
         'maki-provision-<generated-uuid>'",
        "wipefs --no-act",
        "pvcreate --devices",
        "vgcreate --devices /dev/nbd<auto> --setautoactivation n vg_maki_demo",
        "lvcreate --devices /dev/nbd<auto> --type linear -l 100%FREE -n data vg_maki_demo",
        "mkfs.xfs /dev/vg_maki_demo/data (never with force)",
        "mount it on /srv/demo (noatime,nosuid,nodev)",
        "vgchange --devices /dev/nbd<auto> -an vg_maki_demo",
        "systemctl stop maki@demo.service",
        "write /etc/maki/attach/demo.toml (root, 0600)",
        "init_sentinel = false",
    ];
    let mut from = 0;
    for expected in order {
        let at = plan[from..]
            .find(expected)
            .unwrap_or_else(|| panic!("{expected:?} is missing or out of order in:\n{plan}"));
        from += at + expected.len();
    }
    // No force, no signature erased, no nbd-client.
    for never in [" -f", "--force", "wipefs -a", "wipefs --all", "nbd-client"] {
        assert!(!plan.contains(never), "{never:?} in:\n{plan}");
    }
}

#[test]
fn the_options_reach_the_plan() {
    let out = run(&[
        "provision",
        "--volume",
        "pg",
        "--uuid",
        UUID,
        "--size-bytes",
        "6442450944",
        "--nbd-device",
        "/dev/nbd3",
        "--vg",
        "vg_pg",
        "--lv",
        "pgdata",
        "--mountpoint",
        "/srv/postgres",
        "--socket",
        "/run/maki/pg/other.sock",
        "--block-size",
        "512",
        "--plan",
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let plan = String::from_utf8_lossy(&out.stdout);
    for expected in [
        &format!("use the volume UUID {UUID}") as &str,
        "connect nbd3 to /run/maki/pg/other.sock over netlink (block size 512,",
        "pvcreate --devices /dev/nbd3 /dev/nbd3",
        "vgcreate --devices /dev/nbd3 --setautoactivation n vg_pg /dev/nbd3",
        "lvcreate --devices /dev/nbd3 --type linear -L 6442450944b -n pgdata vg_pg",
        "mkfs.xfs /dev/vg_pg/pgdata",
        "mount it on /srv/postgres",
        "write /etc/maki/attach/pg.toml",
    ] {
        assert!(
            plan.contains(expected),
            "{expected:?} is missing in:\n{plan}"
        );
    }
    assert!(!plan.contains("volume inspect"), "{plan}");
}

#[test]
fn misuse_is_answered_with_the_usage() {
    for args in [
        vec!["provision"],
        vec!["provision", "--plan"],
        vec!["provision", "--volume"],
        vec!["provision", "--volume", "demo", "--volume", "demo"],
        vec!["provision", "--volume", "demo", "--size-bytes"],
        vec!["provision", "--volume", "demo", "--size-bytes", "+4096"],
        vec!["provision", "--volume", "demo", "--size-bytes", "0"],
        vec!["provision", "--volume", "demo", "--block-size", "4k"],
        vec!["provision", "--volume", "demo", "--block-size", "+4096"],
        // Provisioning writes the volume's own configuration and plants the
        // sentinel itself: an attach's options for those are not its own.
        vec![
            "provision",
            "--volume",
            "demo",
            "--config",
            "/etc/maki/attach/x.toml",
        ],
        vec!["provision", "--volume", "demo", "--init-sentinel"],
        vec!["provision", "--volume", "demo", "--fs-uuid", UUID],
        vec!["provision", "--volume", "demo", "--force"],
        vec!["provision", "--volume", "bad/name"],
        vec!["provision", "demo"],
    ] {
        let mut args = args;
        args.push("--plan");
        if args.iter().filter(|arg| **arg == "--plan").count() > 1 {
            args.pop();
        }
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out));
        assert!(out.stdout.is_empty(), "{args:?}: {}", text(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.starts_with("error: "), "{args:?}: {stderr}");
        assert!(
            stderr.contains("maki-attach provision --volume <v>"),
            "{args:?}: {stderr}"
        );
    }
}

/// A value that is well formed and refused for what it is: status 2, the
/// reason, and no plan.
#[test]
fn a_refused_value_prints_no_plan() {
    for (option, value, reason) in [
        ("--uuid", "demo", "--uuid is not a hyphenated UUID"),
        ("--size-bytes", "1000", "not a multiple of 512"),
        ("--block-size", "1000", "power of two"),
        ("--nbd-device", "/dev/sda", "/dev/nbdN"),
        ("--nbd-device", "/dev/nbd04", "/dev/nbdN"),
        ("--vg", "vg/other", "valid LVM name"),
        ("--lv", "snapshot1", "reserved by LVM"),
        ("--mountpoint", "srv/demo", "absolute"),
        ("--mountpoint", "/", "host root"),
        (
            "--mountpoint",
            "/run/maki-attach",
            "attachment record directory",
        ),
        ("--socket", "run/maki.sock", "absolute"),
    ] {
        let out = run(&["provision", "--volume", "demo", option, value, "--plan"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{option} {value}: {}",
            text(&out)
        );
        assert!(out.stdout.is_empty(), "{option} {value}: {}", text(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(reason), "{option} {value}: {stderr}");
    }
}

#[test]
fn the_usage_lists_the_verb_first() {
    let out = run(&["--help"]);
    assert!(out.status.success());
    let usage = String::from_utf8_lossy(&out.stdout);
    let provision = usage
        .find("maki-attach provision --volume <v>")
        .expect("no provision verb");
    let attach = usage.find("maki-attach attach --volume <v>").unwrap();
    assert!(provision < attach, "{usage}");
}
