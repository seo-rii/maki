//! `maki key generate` and `maki volume setup` on a private layout: the
//! caller owns everything, so nothing is given to another user and no
//! privilege is needed or dropped. What they do with the packaged layout as
//! root, the documented quick start shows on a real host (CI's
//! `kernel-lifecycle` job and the booted guests).

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::*;

/// A private stand-in for `/etc/maki/secrets`, `/etc/maki/volumes` and
/// `/var/lib/maki`.
struct Host {
    directory: tempfile::TempDir,
    layout: Layout,
}

fn host() -> Host {
    let directory = tempfile::tempdir().unwrap();
    let layout = Layout {
        secrets: directory.path().join("secrets"),
        volumes: directory.path().join("volumes"),
        state: directory.path().join("state"),
        daemon: None,
    };
    for path in [&layout.secrets, &layout.volumes, &layout.state] {
        std::fs::create_dir(path).unwrap();
    }
    Host { directory, layout }
}

fn request<'a>(volume: &'a str, size: &'a str) -> Request<'a> {
    Request {
        volume,
        size,
        backing_root: None,
        discard: false,
        container: None,
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// Every entry below `root`, for "nothing changed".
fn tree(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() && !path.is_symlink() {
                pending.push(path.clone());
            }
            found.push(path);
        }
    }
    found.sort();
    found
}

#[test]
fn a_generated_key_is_a_complete_private_file() {
    let directory = tempfile::tempdir().unwrap();
    for (name, length) in [("gcm.token", 32usize), ("xts.token", 64)] {
        let key = directory.path().join(name);
        generate_key(&key, length).unwrap();
        let metadata = std::fs::symlink_metadata(&key).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.len(), length as u64);
        assert_eq!(metadata.mode() & 0o7777, 0o400, "{name}");
        assert_eq!(metadata.nlink(), 1, "the staged name is gone");
        assert!(std::fs::read(&key).unwrap().iter().any(|byte| *byte != 0));
    }
    // Nothing but the two keys: no staged file is left.
    assert_eq!(tree(directory.path()).len(), 2);
}

/// Without its key a volume is unreadable: nothing that already has the
/// name is replaced, written into or followed.
#[test]
fn a_key_is_never_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("demo.token");
    generate_key(&key, 32).unwrap();
    let first = std::fs::read(&key).unwrap();
    let error = generate_key(&key, 32).expect_err("replaced an existing key");
    assert!(error.contains("already exists"), "{error}");
    assert!(error.contains("never replaced"), "{error}");
    assert_eq!(std::fs::read(&key).unwrap(), first);

    // A symlink there, dangling or not, is an existing name too, and its
    // target is not written.
    let elsewhere = directory.path().join("elsewhere");
    let dangling = directory.path().join("dangling.token");
    std::os::unix::fs::symlink(&elsewhere, &dangling).unwrap();
    let error = generate_key(&dangling, 32).expect_err("followed a symlink");
    assert!(error.contains("already exists"), "{error}");
    assert!(!elsewhere.exists());
    let other = directory.path().join("directory.token");
    std::fs::create_dir(&other).unwrap();
    assert!(generate_key(&other, 32).is_err());
    assert_eq!(tree(directory.path()).len(), 3, "a staged file was left");
}

#[test]
fn concurrent_generation_has_one_winner_and_leaves_one_whole_key() {
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("demo.token");
    let results: Vec<Result<(), String>> = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| generate_key(&key, 32).map(drop)))
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    });
    assert_eq!(
        results.iter().filter(|result| result.is_ok()).count(),
        1,
        "{results:?}"
    );
    assert_eq!(std::fs::read(&key).unwrap().len(), 32);
    assert_eq!(mode(&key), 0o400);
    assert_eq!(
        tree(directory.path()),
        std::slice::from_ref(&key),
        "a staged file was left"
    );
}

#[test]
fn a_key_needs_a_local_provider_length_and_an_existing_directory() {
    let directory = tempfile::tempdir().unwrap();
    let error = generate_key(&directory.path().join("k"), 16).unwrap_err();
    assert!(error.contains("32 bytes"), "{error}");
    let missing = directory.path().join("missing").join("k");
    let error = generate_key(&missing, 32).unwrap_err();
    assert!(error.contains(missing.to_str().unwrap()), "{error}");
    assert!(tree(directory.path()).is_empty());
}

/// The written configuration is the quick start's: the settings the guide
/// gave by hand, which the daemon's own loader accepts for a new volume.
#[test]
fn the_configuration_is_the_documented_local_key_profile() {
    let text = volume_configuration("demo", "8GiB", "/var/lib/maki/demo", None).unwrap();
    let config = maki_format::config::parse_config(&text).unwrap();
    config.validate_document().unwrap();
    assert_eq!(config.volume.name, "demo");
    assert_eq!(config.volume.max_virtual_size.0, 8 << 30);
    assert_eq!(config.crypto.provider, "local-aes-gcm-siv");
    assert_eq!(
        config.crypto.crypto_compatibility_id,
        "local-aes-gcm-siv-v1"
    );
    let key = config.crypto.key.as_ref().unwrap();
    assert_eq!(
        (key.source.as_str(), key.name.as_str()),
        ("credential", "crypto-token"),
        "the key must never be a literal"
    );
    assert_eq!(config.backing.root, "/var/lib/maki/demo");
    assert_eq!(config.nbd_socket_path(), "/run/maki/demo/nbd.sock");
    assert_eq!(
        config.control_socket_path(),
        "/run/maki-control/demo/control.sock"
    );
    assert_eq!(config.nbd_device_block_size(), 4096);
    maki_nbdkit::daemon::VolumeCreationConfig::parse(&text.replace(
        "/var/lib/maki/demo",
        &std::env::temp_dir().join("maki-unused").to_string_lossy(),
    ))
    .expect("the daemon refuses the written configuration for a new volume");
}

/// Both quick starts show the reader the file the command wrote, and the
/// examples of the other documents are completed from the English one
/// (`review_docs_config_examples.rs`): what they show is what the command
/// writes for the volume they set up.
#[test]
fn the_quick_starts_show_the_configuration_setup_writes() {
    let written = volume_configuration("demo", "8GiB", "/var/lib/maki/demo", None).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for document in [
        "docs/getting-started/quickstart.md",
        "docs/ko/quickstart.md",
    ] {
        let text = std::fs::read_to_string(root.join(document)).unwrap();
        // A checkout may have CRLF line ends.
        let mut blocks: Vec<Vec<&str>> = Vec::new();
        let mut open = false;
        for line in text.lines().map(str::trim_end) {
            if open && line == "```" {
                open = false;
            } else if open {
                blocks.last_mut().unwrap().push(line);
            } else if line == "```toml" {
                open = true;
                blocks.push(Vec::new());
            }
        }
        let shown: Vec<_> = blocks
            .iter()
            .filter(|block| {
                block
                    .iter()
                    .any(|line| line.starts_with("config_schema_version"))
            })
            .collect();
        assert_eq!(shown.len(), 1, "{document}: one volume configuration");
        assert_eq!(
            *shown[0],
            written.lines().collect::<Vec<_>>(),
            "{document} shows another configuration than `maki volume setup demo --size 8GiB` \
             writes"
        );
    }
}

#[test]
fn a_name_or_size_that_gives_no_volume_is_refused() {
    for name in ["", "-demo", "a/b", "a b", "dé", "a\"b", &"x".repeat(65)] {
        let error = volume_configuration(name, "8GiB", "/var/lib/maki/x", None).unwrap_err();
        assert!(error.contains("volume name"), "{name:?}: {error}");
    }
    for size in ["", "8GB", "eight", "-1", "8 gigs"] {
        let error = volume_configuration("demo", size, "/var/lib/maki/demo", None).unwrap_err();
        assert!(error.starts_with("--size"), "{size:?}: {error}");
    }
    let error = volume_configuration("demo", "8GiB", "/var/lib/ma\nki", None).unwrap_err();
    assert!(error.contains("--backing-root"), "{error}");
    // A path is written as a TOML string whatever it holds.
    let text = volume_configuration("demo", "8GiB", "/srv/a \"quoted\" \\ root", None).unwrap();
    let config = maki_format::config::parse_config(&text).unwrap();
    assert_eq!(config.backing.root, "/srv/a \"quoted\" \\ root");
}

#[test]
fn setup_creates_the_key_the_configuration_and_the_volume() {
    let host = host();
    let created = setup(&host.layout, &request("demo", "64MiB")).unwrap();
    assert_eq!(created.key, host.layout.secrets.join("demo.token"));
    assert_eq!(created.config, host.layout.volumes.join("demo.toml"));
    assert_eq!(created.backing_root, host.layout.state.join("demo"));
    assert_eq!(created.superblock.geometry.max_virtual_size, 64 << 20);

    assert_eq!(mode(&created.key), 0o400);
    assert_eq!(std::fs::metadata(&created.key).unwrap().len(), 32);
    assert_eq!(mode(&created.config), 0o640);
    assert_eq!(mode(&created.backing_root), 0o700);

    // The configuration on disk is the one the volume was created from:
    // the daemon's loader accepts it, and the volume is there.
    let text = std::fs::read_to_string(&created.config).unwrap();
    let again = maki_nbdkit::daemon::VolumeCreationConfig::parse(&text).unwrap();
    assert_eq!(
        again.config().backing.root,
        created.backing_root.to_str().unwrap()
    );
    let error = again
        .create(false)
        .expect_err("no volume was created: a second creation succeeded");
    assert!(!error.to_string().is_empty());
    assert!(
        tree(host.directory.path())
            .iter()
            .all(|path| !path.to_string_lossy().ends_with(".maki-staged")),
        "a staged file was left"
    );
}

/// Setup creates new volumes only. Whatever of a volume's three paths
/// exists is named, and nothing is created beside it.
#[test]
fn setup_replaces_nothing_and_changes_nothing_when_refused() {
    let host = host();
    setup(&host.layout, &request("demo", "64MiB")).unwrap();
    let before = tree(host.directory.path());
    let key = std::fs::read(host.layout.key_file("demo")).unwrap();
    let error = setup(&host.layout, &request("demo", "64MiB")).expect_err("set up twice");
    assert!(error.contains("already set up"), "{error}");
    for path in [
        host.layout.key_file("demo"),
        host.layout.config_file("demo"),
        host.layout.state.join("demo"),
    ] {
        assert!(error.contains(path.to_str().unwrap()), "{error}");
    }
    assert_eq!(tree(host.directory.path()), before);
    assert_eq!(std::fs::read(host.layout.key_file("demo")).unwrap(), key);

    // One leftover is enough, and it is refused before anything is made.
    for leftover in ["key", "config"] {
        let host = host_with_leftover(leftover);
        let before = tree(host.directory.path());
        let error = setup(&host.layout, &request("demo", "64MiB")).unwrap_err();
        assert!(error.contains("already set up"), "{leftover}: {error}");
        assert_eq!(tree(host.directory.path()), before, "{leftover}");
    }
}

fn host_with_leftover(which: &str) -> Host {
    let host = host();
    let path = match which {
        "key" => host.layout.key_file("demo"),
        _ => host.layout.config_file("demo"),
    };
    std::fs::write(path, b"left by something else").unwrap();
    host
}

/// `--container` adds the section that keeps the volume in one file, and
/// leaves out the free-space reserves, which mean nothing inside one.
#[test]
fn a_container_is_set_up_on_request() {
    let plain = volume_configuration("demo", "8GiB", "/srv/demo", None).unwrap();
    assert!(!plain.contains("container"));
    assert!(plain.contains("journal_emergency_reserve_bytes"));
    for (name, layout) in [
        ("fixed", ContainerLayout::Fixed),
        ("write-oblivious", ContainerLayout::WriteOblivious),
        ("oblivious", ContainerLayout::Oblivious),
    ] {
        let text = volume_configuration("demo", "8GiB", "/srv/demo", Some(name)).unwrap();
        let config = maki_format::config::parse_config(&text).unwrap();
        config.validate_document().unwrap();
        assert_eq!(config.backing.container.unwrap().layout, layout);
        assert!(!text.contains("reserve"));
    }
    let error = volume_configuration("demo", "8GiB", "/srv/demo", Some("scattered")).unwrap_err();
    assert_eq!(
        error,
        "--container \"scattered\" is not a container layout; choose one of: fixed, \
         write-oblivious, oblivious"
    );
}

/// A backing root prepared beforehand, such as the mountpoint of a disk for
/// the volume, is used when it is empty; anything in it belongs to
/// something else.
#[test]
fn an_empty_backing_root_is_used_and_any_other_is_refused() {
    let host = host();
    let elsewhere = host.directory.path().join("disk");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755)).unwrap();
    let root = elsewhere.to_str().unwrap();
    let created = setup(
        &host.layout,
        &Request {
            backing_root: Some(root),
            ..request("demo", "64MiB")
        },
    )
    .unwrap();
    assert_eq!(created.backing_root, elsewhere);
    assert_eq!(mode(&elsewhere), 0o700, "the backing tree is owner-only");
    let text = std::fs::read_to_string(&created.config).unwrap();
    assert_eq!(
        maki_format::config::parse_config(&text)
            .unwrap()
            .backing
            .root,
        root
    );

    // The same directory now holds a volume: a second volume there is
    // refused, and so is a path that is no directory.
    let file = host.directory.path().join("file");
    std::fs::write(&file, b"").unwrap();
    for taken in [root, file.to_str().unwrap()] {
        let before = tree(host.directory.path());
        let error = setup(
            &host.layout,
            &Request {
                backing_root: Some(taken),
                ..request("other", "64MiB")
            },
        )
        .unwrap_err();
        assert!(error.contains("not an empty directory"), "{error}");
        assert_eq!(tree(host.directory.path()), before);
    }
}

/// A partition of the volume's own: its new filesystem is mounted at the
/// default backing root before setup. ext4 puts a root-only `lost+found`
/// there and the root of a new filesystem is root's, and neither is a
/// volume. Anything else in the directory is.
#[test]
fn a_new_filesystem_mounted_at_the_backing_root_is_used() {
    let host = host();
    let mounted = host.layout.state.join("demo");
    std::fs::create_dir(&mounted).unwrap();
    std::fs::set_permissions(&mounted, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::create_dir(mounted.join("lost+found")).unwrap();
    let created = setup(&host.layout, &request("demo", "64MiB")).unwrap();
    assert_eq!(created.backing_root, mounted);
    assert_eq!(mode(&mounted), 0o700);
    assert!(mounted.join("lost+found").is_dir());
    assert!(mounted.join("superblock.a").is_file());
    assert_eq!(created.warning(), None);

    for (name, prepare) in [
        (
            "a file named lost+found",
            Box::new(|root: &Path| std::fs::write(root.join("lost+found"), b"").unwrap())
                as Box<dyn Fn(&Path)>,
        ),
        (
            "an entry beside lost+found",
            Box::new(|root: &Path| {
                std::fs::create_dir(root.join("lost+found")).unwrap();
                std::fs::create_dir(root.join("data")).unwrap();
            }),
        ),
    ] {
        let host = self::host();
        let root = host.layout.state.join("demo");
        std::fs::create_dir(&root).unwrap();
        prepare(&root);
        let before = tree(host.directory.path());
        let error = setup(&host.layout, &request("demo", "64MiB")).unwrap_err();
        assert!(error.contains("not an empty directory"), "{name}: {error}");
        assert_eq!(tree(host.directory.path()), before, "{name}");
    }
}

/// An existing backing root is taken only from the daemon user, whose it
/// will be, or from root, whose the root of a new filesystem is.
#[test]
fn an_existing_backing_root_is_taken_only_from_root_or_the_daemon_user() {
    let daemon = Account { uid: 990, gid: 990 };
    assert!(may_take_from(0, Some(daemon)));
    assert!(may_take_from(990, Some(daemon)));
    assert!(!may_take_from(1000, Some(daemon)));
    assert!(
        may_take_from(1000, None),
        "tests leave everything with the caller"
    );
}

/// The backing root is handed over through a descriptor of the directory
/// itself. Where its parent is another user's, that user can put a link in
/// its place after the checks, and a mode set by path would follow it and
/// close whatever it names.
#[test]
fn the_backing_root_is_never_handed_over_through_a_link() {
    let host = host();
    let elsewhere = host.directory.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = host.layout.state.join("demo");
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    hand_over(&link, None).unwrap_err();
    assert_eq!(mode(&elsewhere), 0o755);

    // A file in its place is not a backing root either.
    std::fs::remove_file(&link).unwrap();
    std::fs::write(&link, b"").unwrap();
    std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o644)).unwrap();
    hand_over(&link, None).unwrap_err();
    assert_eq!(mode(&link), 0o644);

    std::fs::remove_file(&link).unwrap();
    std::fs::create_dir(&link).unwrap();
    std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o755)).unwrap();
    hand_over(&link, None).unwrap();
    assert_eq!(mode(&link), 0o700);
}

/// The packaged data-plane unit may write only below the default backing
/// root (`ReadWritePaths=/var/lib/maki/%i` under `ProtectSystem=strict`),
/// so a volume set up anywhere else says what the unit needs before
/// provisioning starts it.
#[test]
fn a_backing_root_the_packaged_unit_cannot_write_is_pointed_out() {
    let host = host();
    let elsewhere = host.directory.path().join("disk");
    let created = setup(
        &host.layout,
        &Request {
            backing_root: Some(elsewhere.to_str().unwrap()),
            ..request("demo", "64MiB")
        },
    )
    .unwrap();
    let warning = created.warning().expect("no warning");
    let default = host.layout.state.join("demo");
    assert!(!default.exists());
    for part in [
        "maki@demo.service",
        "ReadWritePaths alone cannot expose",
        "/tmp, /var/tmp, /home, /root or /run/user",
        default.to_str().unwrap(),
        "/etc/systemd/system/maki@demo.service.d/backing.conf",
        "systemctl daemon-reload",
    ] {
        assert!(warning.contains(part), "{part}: {warning}");
    }
    assert_eq!(
        warning.lines().skip(1).collect::<Vec<_>>(),
        [
            "[Service]",
            "ReadWritePaths=",
            "ReadWritePaths=/run/maki/%i /run/maki-control/%i",
            &format!(
                "ReadWritePaths=\"{}\"",
                elsewhere.canonicalize().unwrap().display()
            ),
        ],
    );

    // Naming the default root is not another root.
    let host = self::host();
    let default = host.layout.state.join("demo");
    let created = setup(
        &host.layout,
        &Request {
            backing_root: Some(default.to_str().unwrap()),
            ..request("demo", "64MiB")
        },
    )
    .unwrap();
    assert_eq!(created.warning(), None);
}

/// Everything that can be checked is checked before the first change: a
/// size the format refuses, a missing package directory.
#[test]
fn what_cannot_succeed_is_refused_before_anything_is_created() {
    let host = host();
    let before = tree(host.directory.path());
    // Not a multiple of the 4096-byte crypto unit.
    let error = setup(&host.layout, &request("demo", "1000001")).unwrap_err();
    assert!(error.contains("no valid volume"), "{error}");
    assert_eq!(tree(host.directory.path()), before);

    std::fs::remove_dir(&host.layout.secrets).unwrap();
    let before = tree(host.directory.path());
    let error = setup(&host.layout, &request("demo", "64MiB")).unwrap_err();
    assert!(
        error.contains(host.layout.secrets.to_str().unwrap()),
        "{error}"
    );
    assert_eq!(tree(host.directory.path()), before);
}

/// A failure after the key was written removes nothing and says how to
/// finish. Only root can read the offline key that setup published.
#[test]
fn a_failed_creation_keeps_the_key_and_says_how_to_finish() {
    for (discard, flags) in [(false, ""), (true, " --discard")] {
        let message = unfinished(
            Path::new("/etc/maki/secrets/demo.token"),
            Path::new("/etc/maki/volumes/demo.toml"),
            discard,
            "creating the volume failed: no space left on device",
        );
        assert!(message.starts_with("creating the volume failed: no space left on device. "));
        assert!(
            message.contains("/etc/maki/secrets/demo.token") && message.contains("are not removed"),
            "{message}"
        );
        let retry = format!("`maki volume create /etc/maki/volumes/demo.toml{flags}` as root");
        assert!(message.contains(&retry), "{message}");
        assert!(message.contains("Never replace the key"), "{message}");
    }
}

#[test]
fn setup_encrypts_metadata_for_both_inner_formats() {
    for discard in [false, true] {
        let host = host();
        let created = setup(
            &host.layout,
            &Request {
                discard,
                ..request("demo", "64MiB")
            },
        )
        .unwrap();
        for name in ["superblock.a", "superblock.b"] {
            let bytes = std::fs::read(created.backing_root.join(name)).unwrap();
            assert!(bytes.starts_with(b"MAKIMET1"), "{name}, discard={discard}");
        }
        let text = std::fs::read_to_string(&created.config).unwrap();
        let config = maki_nbdkit::daemon::parse_and_validate(&text).unwrap();
        let service = config.backing.metadata_key.as_ref().unwrap();
        assert_eq!(
            (service.source.as_str(), service.name.as_str()),
            ("credential", "crypto-token")
        );
        let offline = config.backing.offline_metadata_key.as_ref().unwrap();
        assert_eq!(offline.source, "file");
        assert_eq!(Path::new(&offline.name), created.key);
        let backing = maki_nbdkit::daemon::build_backing_to_read(&config).unwrap();
        let stored = maki_format::superblock::load_volume_superblock(backing.as_ref()).unwrap();
        assert_eq!(
            stored.superblock.volume_uuid,
            created.superblock.volume_uuid
        );
        assert_eq!(
            stored.metadata_envelope.to_string(),
            if discard { "3" } else { "2" }
        );
    }
}

#[test]
fn review_setup_under_the_packaged_tree_does_not_need_a_second_write_path() {
    let host = host();
    let default = host.layout.state.join("demo");
    std::fs::create_dir(&default).unwrap();
    let nested = default.join("data");
    let created = setup(
        &host.layout,
        &Request {
            backing_root: Some(nested.to_str().unwrap()),
            ..request("demo", "512MiB")
        },
    )
    .unwrap();
    assert!(created.backing_root.starts_with(&default));
    assert_eq!(created.warning(), None);
}

#[test]
fn review_the_setup_example_preserves_a_backing_path_with_spaces() {
    let host = host();
    let elsewhere = host.directory.path().join(r#"disk one "%i" \ data"#);
    let created = setup(
        &host.layout,
        &Request {
            backing_root: Some(elsewhere.to_str().unwrap()),
            ..request("demo", "512MiB")
        },
    )
    .unwrap();
    assert_eq!(created.backing_root, elsewhere);
    let warning = created.warning().expect("no external root guidance");
    let setting = warning.lines().last().unwrap();
    assert!(setting.starts_with("ReadWritePaths=\"/"), "{setting}");
    assert!(
        setting.ends_with(r#"/disk one \"%%i\" \\ data""#),
        "{setting}"
    );
}

#[test]
fn review_only_suggest_provisioning_when_the_volume_can_hold_the_filesystem() {
    for (size, fits) in [
        ("64MiB", false),
        ("300MiB", false),
        ("301MiB", true),
        ("8GiB", true),
    ] {
        let host = host();
        let created = setup(&host.layout, &request("demo", size)).unwrap();
        let next = created.next_step();
        assert_eq!(
            next.contains("maki-attach provision --volume demo"),
            fits,
            "{size}: {next}"
        );
        if !fits {
            assert!(next.contains("at least 301 MiB"), "{size}: {next}");
        }
    }
}
