//! `maki volume inspect` reports the stored identity and labels the name
//! supplied by the configuration. Container capacity checks still apply.

#[path = "support/volume_config.rs"]
mod volume_config;

use std::process::{Command, Output};

use maki_backing::FileBacking;
use maki_format::superblock::{load_volume_superblock, CRYPTO_FORMAT_VERSION};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_maki"))
        .args(args)
        .env(
            "MAKI_CREDENTIAL_INSPECT_METADATA_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        )
        .output()
        .expect("spawn maki")
}

fn config(name: &str, root: &std::path::Path) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "{name}"
max_virtual_size = "1MiB"
shard_logical_size = "64KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
key = {{ source = "env", name = "inspect-metadata-key" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = {}
"#,
        serde_json::to_string(root.to_str().unwrap()).unwrap()
    )
}

fn field<'a>(output: &'a str, name: &str) -> &'a str {
    output
        .lines()
        .find_map(|line| line.split_once(':').filter(|(key, _)| key.trim() == name))
        .map(|(_, value)| value.trim())
        .unwrap_or_else(|| panic!("missing {name:?} in inspect output:\n{output}"))
}

#[test]
fn inspect_labels_the_configured_name_and_prints_the_stored_identity() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("volume");
    let created = directory.path().join("created.toml");
    volume_config::write(&created, config("stored-volume", &root)).unwrap();
    let output = run(&["volume", "create", created.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stored = load_volume_superblock(&FileBacking::new(root.clone()).unwrap())
        .unwrap()
        .superblock;

    // A copied configuration under another name: inspect still reads the
    // volume, and the name it prints is the configuration's, labelled so.
    let copied = directory.path().join("copied.toml");
    volume_config::write(&copied, config("copied-config", &root)).unwrap();
    let output = run(&["volume", "inspect", copied.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(field(&text, "configured name"), "copied-config");
    assert!(
        !text.lines().any(|line| line.starts_with("volume:")),
        "an unlabelled name reads as stored metadata:\n{text}"
    );
    assert_eq!(field(&text, "uuid"), stored.volume_uuid.to_string());
    assert_eq!(field(&text, "key identity"), "\"inspect-metadata-key\"");
    assert_eq!(
        field(&text, "crypto format"),
        CRYPTO_FORMAT_VERSION.to_string()
    );
    assert!(
        field(&text, "created").ends_with(&format!("(unix {})", stored.created_unix)),
        "{text}"
    );
}

/// The packaged setup uses a credential in the daemon and an explicit file
/// for offline operations. These commands run without a systemd credential.
#[test]
fn offline_inspection_and_checks_use_only_the_configured_metadata_key() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("volume");
    let config_path = directory.path().join("volume.toml");
    let name = config_path.to_str().unwrap();
    let key = directory.path().join("demo.token");
    std::fs::write(&key, [0x54; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let protected = format!(
        "{}metadata_key = {{ source = \"credential\", name = \"crypto-token\" }}\n\
         offline_metadata_key = {{ source = \"file\", name = {} }}\n",
        config("sealed", &root),
        serde_json::to_string(key.to_str().unwrap()).unwrap()
    );
    volume_config::write(&config_path, &protected).unwrap();
    let offline = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_maki"))
            .args(args)
            .env_remove("CREDENTIALS_DIRECTORY")
            .output()
            .unwrap()
    };
    let output = offline(&["volume", "create", name, "--discard"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let inspect = offline(&["volume", "inspect", name]);
    assert!(
        inspect.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let printed = String::from_utf8(inspect.stdout).unwrap();
    assert_eq!(field(&printed, "metadata encryption"), "AES-256-GCM-SIV");
    // 16 shards with 16 units each, and 28 extra bytes per sealed copy.
    assert_eq!(field(&printed, "allocation map A/B bytes"), "1984");
    assert_eq!(field(&printed, "discard map A/B bytes"), "1984");
    assert_eq!(field(&printed, "catalog A/B bytes"), "368");
    let commands: &[&[&str]] = &[
        &["check", name],
        &["check", name, "--deep"],
        &["volume", "inspect", name],
    ];
    for command in commands {
        let output = offline(command);
        assert!(
            output.status.success(),
            "{command:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Missing key material, a different key, and removing both key references
    // from the configuration all refuse access to the encrypted volume.
    let file = root.join("superblock.a");
    let before = std::fs::read(&file).unwrap();
    let saved = key.with_extension("saved");
    std::fs::rename(&key, &saved).unwrap();
    for command in commands {
        assert!(!offline(command).status.success(), "{command:?}");
    }
    std::fs::rename(saved, &key).unwrap();
    std::fs::write(&key, [0x23; 32]).unwrap();
    for command in commands {
        assert!(!offline(command).status.success(), "{command:?}");
    }
    volume_config::write(&config_path, config("sealed", &root)).unwrap();
    for command in commands {
        assert!(!offline(command).status.success(), "{command:?}");
    }
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

/// Inspect and both checks read a volume in a container with the key alone,
/// and say what the container is; without its section they refuse it.
#[test]
fn a_volume_in_a_container_is_inspected_and_checked_offline() {
    contained_volume_is_read_offline("fixed", None);
    contained_volume_is_read_offline("write-oblivious", Some(16));
    contained_volume_is_read_offline("oblivious", Some(8));
}

fn container_config(
    directory: &std::path::Path,
    layout: &str,
    batch_pages: Option<u32>,
) -> (String, String) {
    let root = directory.join("volume");
    let key = directory.join("demo.token");
    std::fs::write(&key, [0x54; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let sealed = format!(
        "{}journal_segment_size = \"256KiB\"\njournal_max_bytes = \"2MiB\"\n\
         metadata_key = {{ source = \"file\", name = {} }}\n",
        config("contained", &root),
        serde_json::to_string(key.to_str().unwrap()).unwrap()
    );
    let batches = batch_pages.map_or(String::new(), |pages| format!("batch_pages = {pages}\n"));
    let contained = format!(
        "{sealed}[backing.container]\nlayout = {layout:?}\nwrite_buffer_bytes = \"1MiB\"\n\
         {batches}[limits]\nmax_plaintext_bytes = \"4MiB\"\n[nbd]\nmaximum_io = \"128KiB\"\n"
    );
    (sealed, contained)
}

fn contained_volume_is_read_offline(layout: &str, batch_pages: Option<u32>) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("volume");
    let config_path = directory.path().join("volume.toml");
    let name = config_path.to_str().unwrap();
    let (sealed, contained) = container_config(directory.path(), layout, batch_pages);
    volume_config::write(&config_path, &contained).unwrap();
    let maki = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_maki"))
            .args(args)
            .output()
            .unwrap()
    };
    let output = maki(&["volume", "create", name, "--discard"]);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{errors}");
    let container = root.join("container");
    let before = std::fs::read(&container).unwrap();
    // An offline backup contains just the container. Inspect must work
    // before any writable open can recreate the lock file.
    let lock = root.join("container.lock");
    std::fs::remove_file(&lock).unwrap();
    let inspect = maki(&["volume", "inspect", name]);
    assert!(
        inspect.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    assert!(!lock.exists());
    let printed = String::from_utf8(inspect.stdout).unwrap();
    assert_eq!(field(&printed, "metadata envelope"), "3");
    assert_eq!(
        field(&printed, "metadata encryption"),
        "AES-256-GCM-SIV (container)"
    );
    assert_eq!(field(&printed, "container layout"), layout);
    match batch_pages {
        Some(pages) => assert_eq!(field(&printed, "container batch pages"), pages.to_string()),
        None => assert!(!printed.contains("batch pages")),
    }
    assert_eq!(
        field(&printed, "container file bytes"),
        before.len().to_string()
    );
    assert_eq!(field(&printed, "container write buffer"), "1048576");
    let number = |name| field(&printed, name).parse::<u64>().unwrap();
    assert!(number("container usable bytes") < before.len() as u64);
    let bound = number("container memory bound");
    assert!(bound > 2 << 20);
    if let Some(pages) = batch_pages {
        // The cover is the attach's choice, so inspect goes by the file.
        assert!(!printed.contains("container write interval"));
        let oblivious = layout == "oblivious";
        let reads = if oblivious {
            ""
        } else {
            "reads = \"resident\"\n"
        };
        let paced = contained.replace(
            "[limits]",
            &format!("write_interval_ms = 50\nbatches_per_interval = 2\n{reads}[limits]"),
        );
        volume_config::write(&config_path, &paced).unwrap();
        let printed = maki(&["volume", "inspect", name]);
        let printed = String::from_utf8(printed.stdout).unwrap();
        assert_eq!(field(&printed, "container write interval"), "50 ms");
        let held: u64 = field(&printed, "container memory bound").parse().unwrap();
        let bytes = |name| field(&printed, name).parse::<u64>().unwrap();
        if oblivious {
            // Reads need no memory to be hidden, but they show as many bytes.
            assert!(!printed.contains("container reads"));
            assert_eq!(held, bound);
            assert!(bytes("container bytes read/s") > bytes("container bytes a second"));
            assert_eq!(bytes("container bytes a second") % (2 * 4096 * 20), 0);
        } else {
            assert_eq!(field(&printed, "container reads"), "resident");
            assert!(!printed.contains("container bytes read/s"));
            let beat = u64::from(2 * (1 + 2 * pages) + 2) * 4096;
            assert_eq!(bytes("container bytes a second"), beat * 20);
            assert!(held > bound + number("container usable bytes"));
        }
    }
    let commands: &[&[&str]] = &[
        &["check", name],
        &["check", name, "--deep"],
        &["volume", "inspect", name],
    ];
    for command in commands {
        let output = maki(command);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{command:?}: {errors}");
    }
    assert!(lock.exists(), "the writable check must recreate the lock");
    volume_config::write(&config_path, &sealed).unwrap();
    for command in commands {
        let output = maki(command);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{command:?}");
        assert!(errors.contains("requires [backing.container]"), "{errors}");
    }
}

#[test]
fn review_checks_report_a_larger_virtual_size_inside_a_container() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("volume.toml");
    let name = path.to_str().unwrap();
    let (_, raw) = container_config(directory.path(), "fixed", None);
    volume_config::write(&path, &raw).unwrap();
    let created = run(&["volume", "create", name]);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let changed = raw.replace(
        "max_virtual_size = \"1MiB\"",
        "max_virtual_size = \"64MiB\"",
    );
    volume_config::write(&path, changed).unwrap();
    for output in [run(&["check", name]), run(&["check", name, "--deep"])] {
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{error}");
        assert!(
            error.contains(
                "volume.max_virtual_size is 67108864 in the configuration, the volume has 1048576"
            ),
            "{error}"
        );
        assert!(!error.contains("journal_max_bytes"), "{error}");
    }
}

#[test]
fn review_inspect_reports_a_size_that_exceeds_container_capacity() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("volume.toml");
    let name = path.to_str().unwrap();
    let (_, raw) = container_config(directory.path(), "fixed", None);
    volume_config::write(&path, &raw).unwrap();
    let created = run(&["volume", "create", name]);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    // A smaller configured size still fits. Inspect shows the stored size.
    let resized = |size: &str| {
        let changed = raw.replace(
            "max_virtual_size = \"1MiB\"",
            &format!("max_virtual_size = \"{size}\""),
        );
        volume_config::write(&path, changed).unwrap();
        run(&["volume", "inspect", name])
    };
    let inspect = resized("512KiB");
    assert!(
        inspect.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let printed = String::from_utf8(inspect.stdout).unwrap();
    assert_eq!(field(&printed, "virtual size"), "1048576");

    // Opening the container enforces its capacity even for inspection.
    let inspect = resized("64MiB");
    let error = String::from_utf8_lossy(&inspect.stderr);
    assert_eq!(inspect.status.code(), Some(1), "{error}");
    assert!(
        error.contains(
            "volume.max_virtual_size is 67108864 in the configuration, the volume has 1048576"
        ),
        "{error}"
    );
}
