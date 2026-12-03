//! BUG-009: admin access depends on every parent directory, not just the
//! control socket mode. Model the packaged POSIX permissions without
//! creating system users, groups, directories or services.

use std::collections::HashMap;
use std::path::Path;

use maki_format::config::parse_config;
use maki_nbdkit::daemon::control_socket_path;

const UNIT: &str = include_str!("../../../packaging/systemd/maki@.service");
const TMPFILES: &str = include_str!("../../../packaging/tmpfiles.d/maki.conf");
const CONFIG: &str = include_str!("../../../packaging/examples/postgres-prod.toml");
const CI: &str = include_str!("../../../.github/workflows/ci.yml");

fn directive<'a>(source: &'a str, name: &str) -> &'a str {
    source
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key == name).then_some(value)
        })
        .unwrap_or_else(|| panic!("missing {name} directive"))
}

#[derive(Clone)]
struct Directory {
    owner: String,
    group: String,
    mode: u32,
}

fn directories(volume: &str) -> HashMap<String, Directory> {
    let mut directories = HashMap::new();
    for line in TMPFILES.lines().filter(|line| line.starts_with("d ")) {
        let fields: Vec<_> = line.split_whitespace().collect();
        directories.insert(
            fields[1].to_string(),
            Directory {
                owner: fields[3].into(),
                group: fields[4].into(),
                mode: u32::from_str_radix(fields[2], 8).unwrap(),
            },
        );
    }
    for runtime in directive(UNIT, "RuntimeDirectory").split_whitespace() {
        directories.insert(
            format!("/run/{}", runtime.replace("%i", volume)),
            Directory {
                owner: directive(UNIT, "User").into(),
                group: directive(UNIT, "Group").into(),
                mode: u32::from_str_radix(directive(UNIT, "RuntimeDirectoryMode"), 8).unwrap(),
            },
        );
    }
    directories
}

fn can_traverse(
    directories: &HashMap<String, Directory>,
    socket: &str,
    user: &str,
    groups: &[&str],
) -> bool {
    Path::new(socket)
        .parent()
        .unwrap()
        .ancestors()
        .take_while(|path| *path != Path::new("/run"))
        .all(|path| {
            let directory = directories.get(path.to_str().unwrap()).unwrap_or_else(|| {
                panic!("runtime ancestor {} is not provisioned", path.display())
            });
            let bit = if directory.owner == user {
                0o100
            } else if groups.contains(&directory.group.as_str()) {
                0o010
            } else {
                0o001
            };
            directory.mode & bit != 0
        })
}

#[test]
fn control_default_and_packaged_example_use_the_admin_runtime_tree() {
    let mut config = parse_config(CONFIG).unwrap();
    let expected = format!("/run/maki-control/{}/control.sock", config.volume.name);
    assert_eq!(config.control.socket.as_deref(), Some(expected.as_str()));
    config.control.socket = None;
    assert_eq!(control_socket_path(&config), expected);
    config.control.socket = Some("/tmp/rootless-maki-control.sock".into());
    assert_eq!(
        control_socket_path(&config),
        "/tmp/rootless-maki-control.sock"
    );
}

#[test]
fn service_start_waits_for_the_main_process_readiness_with_a_deadline() {
    assert_eq!(
        directive(UNIT, "Type"),
        "notify",
        "ordered attach must wait for recovery, provider validation, and control bind"
    );
    assert_eq!(directive(UNIT, "NotifyAccess"), "main");
    let seconds: u64 = directive(UNIT, "TimeoutStartSec").parse().unwrap();
    assert!(seconds > 0, "startup cannot wait indefinitely for READY");
    assert!(UNIT.lines().any(|line| line.trim() == "--foreground \\"));
}

#[test]
fn linux_pr_installs_native_test_tools_before_running_workspace_tests() {
    // Native tests may skip on developer machines without nbdkit. CI must
    // supply and check the tools, so a green Linux run exercises startup.
    let pr = CI.split("  nightly-gates:").next().unwrap();
    let install = pr
        .find("sudo apt-get install")
        .expect("Linux PR needs native tools");
    let tests = pr
        .find("run: python scripts/run_cargo_tests.py --workspace --locked")
        .expect("Linux PR must use the same-build native plugin test runner");
    assert!(install < tests);
    assert!(pr[..install].contains("if: runner.os == 'Linux'"));
    let setup = &pr[install..tests];
    for package in ["nbdkit", "nbdkit-plugin-dev", "libnbd-bin"] {
        assert!(setup
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .any(|word| word == package));
    }
    for command in ["nbdkit --version", "nbdinfo --version", "nbdcopy --version"] {
        assert!(
            setup.contains(command),
            "native prerequisite is not checked: {command}"
        );
    }
}

#[test]
fn admin_reaches_control_without_access_to_nbd_or_helper_state() {
    let mut config = parse_config(CONFIG).unwrap();
    config.control.socket = None;
    let paths = directories(&config.volume.name);
    let control = control_socket_path(&config);
    let nbd = format!("/run/maki/{}/nbd.sock", config.volume.name);
    assert!(
        can_traverse(&paths, &control, "administrator", &["maki-admin"]),
        "admin cannot reach {control}"
    );
    assert!(
        !can_traverse(&paths, &nbd, "administrator", &["maki-admin"]),
        "admin can reach NBD socket"
    );
    assert!(!can_traverse(
        &paths,
        "/run/maki-attach/attach.lock",
        "administrator",
        &["maki-admin"]
    ));
    assert!(!can_traverse(&paths, &control, "unrelated", &[]));
    assert!(can_traverse(
        &paths,
        &control,
        "maki",
        &["maki", "maki-admin"]
    ));
    assert!(can_traverse(&paths, &nbd, "maki", &["maki", "maki-admin"]));
    assert_eq!(
        directive(UNIT, "Group"),
        "maki",
        "daemon retains config/backing group access"
    );
    assert!(UNIT
        .lines()
        .any(|line| line == "ReadWritePaths=/run/maki-control/%i"));
}

/// R5-031: the data-plane daemon handles plaintext and keys and needs no
/// kernel log, clock, hostname, realtime or namespace access, no foreign
/// syscall ABI, and only UNIX, IP and (for getaddrinfo) netlink sockets.
/// R5-002's `DevicePolicy=closed` stays: no device node is ever opened.
#[test]
fn the_daemon_unit_is_sandboxed() {
    for (name, value) in [
        ("DevicePolicy", "closed"),
        ("ProtectKernelLogs", "yes"),
        ("ProtectClock", "yes"),
        ("ProtectHostname", "yes"),
        ("RestrictRealtime", "yes"),
        ("RestrictNamespaces", "yes"),
        ("SystemCallArchitectures", "native"),
        (
            "RestrictAddressFamilies",
            "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        ),
        ("NoNewPrivileges", "yes"),
        ("RestrictSUIDSGID", "yes"),
        // Adopted after three packaged PostgreSQL lifecycles ran under it
        // with no denial (2026-10-03); EPERM surfaces a missed syscall as an
        // error rather than killing the daemon.
        ("SystemCallFilter", "@system-service"),
        ("SystemCallErrorNumber", "EPERM"),
        // No JIT and no writable executable mappings: the local provider and
        // the HTTP, WebSocket and gRPC providers round-tripped data under it
        // (2026-10-04).
        ("MemoryDenyWriteExecute", "yes"),
    ] {
        assert_eq!(directive(UNIT, name), value, "{name}");
    }
}

#[test]
fn the_daemon_unit_is_not_the_oom_killers_first_choice() {
    // The daemon serves a kernel block device with a filesystem mounted on
    // it, and its page-locked buffers count toward its OOM badness. Killed
    // under host memory pressure, it fails every write in flight and the
    // recovery unit tears the workload down, where killing the workload's
    // process would have been recovered in place. The score is lowered, not
    // set to -1000 (never kill): a runaway daemon stays killable, and the
    // memory drop-in's MemoryMax remains the bound on the daemon itself.
    let adjust: i32 = directive(UNIT, "OOMScoreAdjust")
        .parse()
        .expect("OOMScoreAdjust is an integer");
    assert!((-999..=-500).contains(&adjust), "OOMScoreAdjust={adjust}");
}
