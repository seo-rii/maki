//! A volume in a container goes through the same daemon, checkpoint,
//! recovery and offline inspection paths as one in a directory.

use std::fs;
use std::path::Path;

use maki_nbdkit::daemon::{
    attach_from_config, build_backing_to_inspect, build_backing_to_read, parse_and_validate,
    volume_layout_present, VolumeCreationConfig,
};

const CONTAINER: &str = "[backing.container]\nlayout = \"fixed\"\nwrite_buffer_bytes = \"1MiB\"";
const WRITE_OBLIVIOUS: &str = "[backing.container]\nlayout = \"write-oblivious\"\n\
                               batch_pages = 8\nwrite_buffer_bytes = \"1MiB\"";
/// The same, written every 10 ms and held in memory.
const PACED: &str = "[backing.container]\nlayout = \"write-oblivious\"\nbatch_pages = 8\n\
                     write_interval_ms = 10\nbatches_per_interval = 4\nreads = \"resident\"\n\
                     write_buffer_bytes = \"1MiB\"";
const OBLIVIOUS: &str = "[backing.container]\nlayout = \"oblivious\"\nbatch_pages = 8\n\
                         write_buffer_bytes = \"1MiB\"";
const OBLIVIOUS_PACED: &str = "[backing.container]\nlayout = \"oblivious\"\nbatch_pages = 8\n\
                               write_interval_ms = 10\nbatches_per_interval = 4\n\
                               write_buffer_bytes = \"1MiB\"";
const LAYOUTS: [&str; 5] = [
    CONTAINER,
    WRITE_OBLIVIOUS,
    PACED,
    OBLIVIOUS,
    OBLIVIOUS_PACED,
];

fn configuration(dir: &Path, container: &str) -> String {
    let key = dir.join("data.key");
    if !key.exists() {
        fs::write(&key, [0x88; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let key = serde_json::to_string(&key).unwrap();
    let root = serde_json::to_string(&dir.join("volume")).unwrap();
    format!(
        r#"
config_schema_version = 1
[volume]
name = "contained"
max_virtual_size = "1MiB"
device_block_size = 512
crypto_unit_size = 4096
shard_logical_size = "128KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-profile-v1"
key = {{ source = "file", name = {key} }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4124
[limits]
max_plaintext_bytes = "4MiB"
[nbd]
maximum_io = "128KiB"
[backing]
root = {root}
metadata_key = {{ source = "file", name = {key} }}
journal_segment_size = "256KiB"
journal_max_bytes = "1MiB"
{container}
"#
    )
}

fn create(raw: &str, discard: bool) {
    VolumeCreationConfig::parse(raw)
        .unwrap()
        .create(discard)
        .unwrap();
}

fn names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Detach without a checkpoint; one still running would keep the volume's
/// lock.
async fn detach(engine: maki_core::engine::Engine) {
    engine.stop_checkpoint_worker().await;
    engine.release_writer().await.unwrap();
}

/// `Err` of anything as text; the values here have no `Debug`.
fn refusal<T, E: std::fmt::Display>(result: Result<T, E>) -> String {
    match result {
        Ok(_) => panic!("accepted"),
        Err(error) => error.to_string(),
    }
}

#[tokio::test]
async fn a_contained_volume_survives_checkpoint_replay_and_discard() {
    for (discard, container) in LAYOUTS
        .map(|layout| [(false, layout), (true, layout)])
        .concat()
    {
        let dir = tempfile::tempdir().unwrap();
        let raw = configuration(dir.path(), container);
        create(&raw, discard);
        let config = parse_and_validate(&raw).unwrap();
        let root = Path::new(&config.backing.root);
        let file = root.join("container");
        let len = fs::metadata(&file).unwrap().len();
        let engine = attach_from_config(&config).await.unwrap();
        engine.write(0, &[42; 4096], true).await.unwrap();
        engine.write(8192, &[44; 4096], true).await.unwrap();
        engine.checkpoint().await.unwrap();
        engine.write(4096, &[43; 4096], true).await.unwrap();
        if discard {
            engine.trim(8192, 4096, true).await.unwrap();
        }
        detach(engine).await;
        // The whole volume, however it was used, is this file.
        assert_eq!(names(root), ["container", "container.lock"]);
        assert_eq!(fs::metadata(&file).unwrap().len(), len);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            assert!(fs::metadata(&file).unwrap().blocks() * 512 >= len);
        }
        let engine = attach_from_config(&config).await.unwrap();
        for (offset, value) in [(0, 42), (4096, 43), (8192, if discard { 0 } else { 44 })] {
            assert_eq!(
                engine.read(offset, 4096).await.unwrap(),
                vec![value; 4096],
                "discard {discard}, offset {offset}"
            );
        }
    }
}

/// How a container is written is not a part of it: any attach chooses, and
/// one that is not used is written all the same.
#[tokio::test]
async fn a_pace_begins_and_ends_with_an_attach() {
    for layouts in [[WRITE_OBLIVIOUS, PACED], [OBLIVIOUS, OBLIVIOUS_PACED]] {
        begins_and_ends_with_an_attach(layouts).await;
    }
}

async fn begins_and_ends_with_an_attach(layouts: [&str; 2]) {
    let dir = tempfile::tempdir().unwrap();
    let [plain, paced] = layouts.map(|container| {
        let raw = configuration(dir.path(), container);
        parse_and_validate(&raw).unwrap()
    });
    create(&configuration(dir.path(), layouts[0]), false);
    let file = Path::new(&plain.backing.root).join("container");
    let mut expected = 0;
    for (attach, config) in [&plain, &paced, &plain, &paced].into_iter().enumerate() {
        let engine = attach_from_config(config).await.unwrap();
        assert_eq!(engine.read(0, 4096).await.unwrap(), vec![expected; 4096]);
        expected = attach as u8 + 1;
        engine.write(0, &[expected; 4096], true).await.unwrap();
        // Recovery and the checkpoint's worker are done.
        engine.checkpoint().await.unwrap();
        let before = fs::read(&file).unwrap();
        if attach % 2 == 1 {
            let started = std::time::Instant::now();
            while fs::read(&file).unwrap() == before {
                assert!(started.elapsed().as_secs() < 20, "nothing is written");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
        detach(engine).await;
        let after = fs::read(&file).unwrap();
        assert!(after == fs::read(&file).unwrap());
        // Nothing was read since the checkpoint, so there is nothing that
        // the oblivious layout moves at the end.
        assert_eq!(after == before, attach % 2 == 0, "attach {attach}");
    }
}

/// A volume written from end to end, several times over: the space its
/// container set aside for the slots and the journal is enough.
#[tokio::test]
async fn a_full_volume_and_its_journal_fit() {
    // The pace changes nothing here, and there are many syncs.
    for container in [CONTAINER, WRITE_OBLIVIOUS, OBLIVIOUS] {
        let dir = tempfile::tempdir().unwrap();
        let raw = configuration(dir.path(), container);
        create(&raw, true);
        let config = parse_and_validate(&raw).unwrap();
        for round in 1..=4u8 {
            let engine = attach_from_config(&config).await.unwrap();
            for at in 0..8u64 {
                let data = vec![round * 16 + at as u8; 128 << 10];
                engine
                    .write(at * (128 << 10), &data, at % 2 == 0)
                    .await
                    .unwrap();
            }
            engine.flush().await.unwrap();
            detach(engine).await;
        }
        let engine = attach_from_config(&config).await.unwrap();
        for at in 0..8u64 {
            assert_eq!(
                engine.read(at * (128 << 10), 4096).await.unwrap(),
                vec![64 + at as u8; 4096]
            );
        }
    }
}

/// Every attach that writes starts a journal segment, which takes at least a
/// chunk of the container however short it is. The container's size counts
/// on attach replaying and deleting the ones an earlier run left.
#[tokio::test]
async fn attaches_do_not_accumulate_journal_segments() {
    for container in LAYOUTS {
        let dir = tempfile::tempdir().unwrap();
        let raw = configuration(dir.path(), container);
        create(&raw, true);
        let config = parse_and_validate(&raw).unwrap();
        for round in 0..3u64 {
            let engine = attach_from_config(&config).await.unwrap();
            engine.write(round * 512, &[7; 512], true).await.unwrap();
            detach(engine).await;
            let journal = build_backing_to_read(&config)
                .unwrap()
                .list("journal")
                .unwrap();
            let segments = journal.iter().filter(|name| name.starts_with("seg-"));
            assert_eq!(segments.count(), 1, "{journal:?}");
        }
    }
}

/// Neither discard support nor anything else but the volume's capacity and
/// journal decides the container's size.
#[test]
fn the_containers_size_does_not_show_what_the_volume_supports() {
    let size = |discard, change: (&str, &str)| {
        let dir = tempfile::tempdir().unwrap();
        let raw = configuration(dir.path(), CONTAINER).replace(change.0, change.1);
        create(&raw, discard);
        fs::metadata(dir.path().join("volume/container"))
            .unwrap()
            .len()
    };
    let plain = size(false, ("", ""));
    assert_eq!(size(true, ("", "")), plain);
    // Another block size and a little less capacity, in the same class.
    assert_eq!(
        size(
            false,
            ("device_block_size = 512", "device_block_size = 4096")
        ),
        plain
    );
    assert_eq!(
        size(
            false,
            (
                "max_virtual_size = \"1MiB\"",
                "max_virtual_size = \"1020KiB\""
            )
        ),
        plain
    );
}

#[tokio::test]
async fn an_attached_container_is_refused_to_others_and_a_detached_one_is_read() {
    for container in LAYOUTS {
        let dir = tempfile::tempdir().unwrap();
        let raw = configuration(dir.path(), container);
        create(&raw, true);
        let config = parse_and_validate(&raw).unwrap();
        assert!(volume_layout_present(&config).unwrap());
        let engine = attach_from_config(&config).await.unwrap();
        engine.write(0, &[1; 4096], true).await.unwrap();
        let second = refusal(attach_from_config(&config).await);
        assert!(second.contains("VOLUME_ALREADY_ATTACHED"), "{second}");
        detach(engine).await;
        let backing = build_backing_to_read(&config).unwrap();
        let report = maki_format::checker::check_volume(backing.as_ref()).unwrap();
        assert!(report.ok(), "{}", report.render());
    }
}

/// An inspection writes nothing, although an attach would have the last
/// commit to finish here, and it admits others like it. While the volume is
/// attached its container changes, so it is refused then.
#[tokio::test]
async fn an_inspection_leaves_the_container_as_it_is() {
    for container in LAYOUTS {
        let dir = tempfile::tempdir().unwrap();
        let raw = configuration(dir.path(), container);
        create(&raw, false);
        let config = parse_and_validate(&raw).unwrap();
        let engine = attach_from_config(&config).await.unwrap();
        engine.write(0, &[1; 4096], true).await.unwrap();
        let error = refusal(build_backing_to_inspect(&config));
        assert!(error.contains("VOLUME_ALREADY_ATTACHED"), "{error}");
        detach(engine).await;
        let file = dir.path().join("volume/container");
        let before = fs::read(&file).unwrap();
        let first = build_backing_to_inspect(&config).unwrap();
        let second = build_backing_to_inspect(&config).unwrap();
        for backing in [first, second] {
            assert!(backing.is_read_only());
            maki_format::superblock::load_volume_superblock(backing.as_ref()).unwrap();
        }
        assert!(fs::read(&file).unwrap() == before, "an inspection wrote");
    }
}

#[tokio::test]
async fn a_configuration_that_does_not_match_the_container_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), CONTAINER);
    create(&raw, false);
    let len = fs::metadata(dir.path().join("volume/container"))
        .unwrap()
        .len();
    let size = |size: u64| CONTAINER.replace("layout", &format!("size = \"{size}B\"\nlayout"));
    attach_from_config(&parse_and_validate(&raw.replace(CONTAINER, &size(len))).unwrap())
        .await
        .unwrap();
    for (from, to, words) in [
        (CONTAINER, "", "requires [backing.container]"),
        (
            CONTAINER,
            size(2 * len).as_str(),
            "backing.container.size is",
        ),
        (
            "write_buffer_bytes = \"1MiB\"",
            "write_buffer_bytes = \"2MiB\"",
            "backing.container.write_buffer_bytes is 2097152",
        ),
        (
            "journal_max_bytes = \"1MiB\"",
            "journal_max_bytes = \"64MiB\"",
            "set backing.journal_max_bytes",
        ),
        (
            "max_virtual_size = \"1MiB\"",
            "max_virtual_size = \"896KiB\"",
            "max_virtual_size",
        ),
    ] {
        let config = parse_and_validate(&raw.replace(from, to)).unwrap();
        let error = refusal(attach_from_config(&config).await);
        assert!(error.contains(words), "{to}: {error}");
        assert_eq!(
            fs::metadata(dir.path().join("volume/container"))
                .unwrap()
                .len(),
            len
        );
    }
    // Another layout, and what not every layout has.
    let batches = |container: &str| container.replace("batch_pages = 8", "batch_pages = 16");
    let is = |layout: &str| format!("backing.container.layout is {layout:?}");
    let sixteen = "backing.container.batch_pages is 16, but the volume's container was created \
                   with 8";
    for (from, to, words) in [
        (WRITE_OBLIVIOUS, CONTAINER.to_owned(), is("fixed")),
        (OBLIVIOUS, CONTAINER.to_owned(), is("fixed")),
        (CONTAINER, WRITE_OBLIVIOUS.to_owned(), is("write-oblivious")),
        (OBLIVIOUS, WRITE_OBLIVIOUS.to_owned(), is("write-oblivious")),
        (CONTAINER, OBLIVIOUS.to_owned(), is("oblivious")),
        (WRITE_OBLIVIOUS, OBLIVIOUS.to_owned(), is("oblivious")),
        (
            WRITE_OBLIVIOUS,
            batches(WRITE_OBLIVIOUS),
            sixteen.to_owned(),
        ),
        (OBLIVIOUS, batches(OBLIVIOUS), sixteen.to_owned()),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let created = configuration(dir.path(), from);
        create(&created, false);
        let config = parse_and_validate(&created.replace(from, &to)).unwrap();
        let error = refusal(attach_from_config(&config).await);
        assert!(error.contains(&words), "{to}: {error}");
    }
    // Another key.
    fs::remove_file(dir.path().join("data.key")).unwrap();
    fs::write(dir.path().join("data.key"), [0x89; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::Permissions::from_mode(0o600);
        fs::set_permissions(dir.path().join("data.key"), mode).unwrap();
    }
    let error = refusal(attach_from_config(&parse_and_validate(&raw).unwrap()).await);
    assert!(error.contains("check the metadata key"), "{error}");
}

/// A volume in a directory stays one: nothing converts it, and a container
/// is never created over it.
#[tokio::test]
async fn an_existing_directory_volume_is_never_converted() {
    let dir = tempfile::tempdir().unwrap();
    let plain = configuration(dir.path(), "");
    create(&plain, true);
    let root = dir.path().join("volume");
    let before = names(&root);
    let contained = configuration(dir.path(), CONTAINER);
    let error = refusal(attach_from_config(&parse_and_validate(&contained).unwrap()).await);
    assert!(error.contains("holds no container"), "{error}");
    let error = refusal(
        VolumeCreationConfig::parse(&contained)
            .unwrap()
            .create(true),
    );
    assert!(error.contains("needs an empty directory"), "{error}");
    let left = names(&root);
    assert!(before.iter().all(|name| left.contains(name)));
    assert!(!left.contains(&"container".to_owned()));
    attach_from_config(&parse_and_validate(&plain).unwrap())
        .await
        .unwrap();

    // And the other way round.
    let dir = tempfile::tempdir().unwrap();
    create(&configuration(dir.path(), CONTAINER), true);
    let error = refusal(
        VolumeCreationConfig::parse(&configuration(dir.path(), ""))
            .unwrap()
            .create(true),
    );
    assert!(error.contains("requires [backing.container]"), "{error}");
    assert_eq!(
        names(&dir.path().join("volume")),
        ["container", "container.lock"]
    );
}

#[test]
fn container_settings_are_checked_before_anything_is_created() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), CONTAINER);
    let inside = dir.path().join("volume/control.sock");
    let inside = format!(
        "[control]\nsocket = {}\n",
        serde_json::to_string(&inside).unwrap()
    );
    let key_line = raw
        .lines()
        .find(|line| line.starts_with("metadata_key"))
        .unwrap();
    for (from, to, words) in [
        // A parse error never quotes the configuration.
        ("layout = \"fixed\"\n", "", "configuration schema"),
        ("\"fixed\"", "\"scattered\"", "configuration schema"),
        (
            key_line,
            "",
            "backing.container requires backing.metadata_key",
        ),
        ("= \"1MiB\"\n\n", "= \"4KiB\"\n", "write_buffer_bytes 4096"),
        (
            "layout",
            "size = \"3000000B\"\nlayout",
            "3000000 is not a size class",
        ),
        ("layout", "size = \"2MiB\"\nlayout", "too small"),
        (
            "layout",
            "batch_pages = 8\nlayout",
            "batch_pages belongs to layout",
        ),
        (
            CONTAINER,
            &WRITE_OBLIVIOUS.replace("batch_pages = 8", "batch_pages = 9"),
            "batch_pages 9 must be one of [8, 16, 32, 64]",
        ),
        (
            CONTAINER,
            &OBLIVIOUS.replace("batch_pages = 8", "batch_pages = 128"),
            "batch_pages 128 must be one of [8, 16, 32, 64]",
        ),
        (
            CONTAINER,
            &format!("{OBLIVIOUS}\nreads = \"resident\""),
            "layout \"oblivious\" hides reads without it",
        ),
        (
            "layout",
            "write_interval_ms = 100\nlayout",
            "write_interval_ms belongs to layout",
        ),
        (
            "layout",
            "reads = \"resident\"\nlayout",
            "reads = \"resident\" belongs to layout",
        ),
        (
            CONTAINER,
            &format!("{WRITE_OBLIVIOUS}\nbatches_per_interval = 2"),
            "batches_per_interval needs write_interval_ms",
        ),
        (
            CONTAINER,
            &PACED.replace("interval = 4", "interval = 9"),
            "batches_per_interval 9 must be between 1 and 8",
        ),
        (
            CONTAINER,
            &PACED.replace("_ms = 10", "_ms = 9"),
            "write_interval_ms 9 must be between 10 and 1000",
        ),
        (
            CONTAINER,
            &PACED
                .replace("_ms = 10", "_ms = 1000")
                .replace("interval = 4", "interval = 1"),
            "a full write buffer takes",
        ),
        (
            CONTAINER,
            &OBLIVIOUS_PACED
                .replace("_ms = 10", "_ms = 1000")
                .replace("interval = 4", "interval = 1"),
            "a full write buffer takes",
        ),
        (
            "[backing]\n",
            &format!("{inside}[backing]\n"),
            "control.socket",
        ),
    ] {
        let changed = match from {
            "= \"1MiB\"\n\n" => raw.replace(
                "write_buffer_bytes = \"1MiB\"",
                "write_buffer_bytes = \"4KiB\"",
            ),
            _ => raw.replacen(from, to, 1),
        };
        let error = refusal(parse_and_validate(&changed));
        assert!(error.contains(words), "{words}: {error}");
    }
    #[cfg(target_os = "linux")]
    {
        let rollback = "[backing.rollback_protection]\nwitness_root = \"/w\"\ncapacity = \"8MiB\"";
        let changed = raw.replace(CONTAINER, &format!("{CONTAINER}\n{rollback}"));
        let error = refusal(parse_and_validate(&changed));
        assert!(error.contains("incompatible outer formats"), "{error}");
    }
    assert!(!dir.path().join("volume").exists());
}

#[test]
fn review_full_buffer_at_one_batch_per_beat_fits_the_documented_limit() {
    let dir = tempfile::tempdir().unwrap();
    let section = WRITE_OBLIVIOUS.replace("batch_pages = 8", "batch_pages = 16");
    let raw = configuration(
        dir.path(),
        &format!("{section}\nwrite_interval_ms = 1000\nbatches_per_interval = 1"),
    );
    parse_and_validate(&raw)
        .expect("264 pages in groups of 16 at one per second should take 17 seconds");
}

#[test]
fn the_pace_counts_pending_reads_and_groups_steps_by_beat() {
    let dir = tempfile::tempdir().unwrap();
    let check = |layout: &str, interval: u32, batches: u32| {
        let section =
            format!("{layout}\nwrite_interval_ms = {interval}\nbatches_per_interval = {batches}");
        parse_and_validate(&configuration(dir.path(), &section))
    };
    // The 264 pages fill 33 batches. An oblivious container can need
    // one step for earlier reads before the first batch of new pages.
    check(WRITE_OBLIVIOUS, 600, 1).unwrap();
    let error = refusal(check(OBLIVIOUS, 600, 1));
    assert!(error.contains("34 intervals, 20.4 s"), "{error}");
    check(OBLIVIOUS, 1000, 2).unwrap();
}

#[test]
fn review_offline_inspection_reports_the_capacity_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), CONTAINER);
    create(&raw, false);
    let cfg = raw.replace(
        "journal_max_bytes = \"1MiB\"",
        "journal_max_bytes = \"9223372036854775807B\"",
    );
    let config = maki_format::config::parse_config(&cfg).unwrap();
    config.validate().unwrap();
    let error = refusal(build_backing_to_inspect(&config));
    let need = error
        .strip_prefix("the volume and its journal can need ")
        .unwrap();
    let (bytes, _) = need.split_once(" bytes in ").unwrap();
    assert!(
        bytes.parse::<u128>().unwrap() > u128::from(u64::MAX),
        "{error}"
    );
}

#[tokio::test]
async fn review_a_rejected_buffer_setting_does_not_rewrite_the_container() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), CONTAINER);
    create(&raw, false);
    let path = dir.path().join("volume/container");
    let before = fs::read(&path).unwrap();
    let bad = raw.replace(
        "write_buffer_bytes = \"1MiB\"",
        "write_buffer_bytes = \"2MiB\"",
    );
    let config = parse_and_validate(&bad).unwrap();
    let error = refusal(attach_from_config(&config).await);
    assert!(
        error.contains("backing.container.write_buffer_bytes is 2097152"),
        "{error}"
    );
    assert!(
        fs::read(&path).unwrap() == before,
        "attach changed the file"
    );

    // A writable offline check can finish a commit, too.
    let error = refusal(build_backing_to_read(&config));
    assert!(
        error.contains("backing.container.write_buffer_bytes is 2097152"),
        "{error}"
    );
    assert!(
        fs::read(&path).unwrap() == before,
        "offline check changed the file"
    );
}

#[cfg(unix)]
#[test]
fn review_inspection_keeps_the_layout_of_the_open_volume() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), CONTAINER);
    create(&raw, false);
    let cfg = parse_and_validate(&raw).unwrap();
    let inspection = maki_nbdkit::daemon::open_for_inspection(&cfg).unwrap();
    let view = inspection.backing;
    let old = maki_nbdkit::daemon::container_shape(&cfg).unwrap().unwrap();
    let before = maki_format::superblock::load_volume_superblock(view.as_ref()).unwrap();
    fs::rename(dir.path().join("volume"), dir.path().join("archived")).unwrap();
    create(&raw.replace(CONTAINER, WRITE_OBLIVIOUS), false);
    let now = maki_nbdkit::daemon::container_shape(&cfg).unwrap().unwrap();
    let still = maki_format::superblock::load_volume_superblock(view.as_ref()).unwrap();
    assert_eq!(before.superblock.volume_uuid, still.superblock.volume_uuid);
    assert_ne!(now.layout, old.layout);
    assert_eq!(inspection.container, Some(old));
}

/// A library caller can change the configuration after parsing it.
#[tokio::test]
async fn review_container_attach_rechecks_the_interval() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), PACED);
    create(&raw, false);
    let mut config = parse_and_validate(&raw).unwrap();
    for interval in [0, 9, 1001, u64::MAX] {
        config.backing.container.as_mut().unwrap().write_interval_ms = Some(interval);
        let expected = refusal(config.validate());
        assert!(expected.contains("backing.container.write_interval_ms"));
        assert_eq!(refusal(attach_from_config(&config).await), expected);
    }
}

#[test]
fn review_container_inspection_rechecks_the_batch_count() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), PACED);
    create(&raw, false);
    let mut config = parse_and_validate(&raw).unwrap();
    for batches in [0, 9, u32::MAX] {
        config
            .backing
            .container
            .as_mut()
            .unwrap()
            .batches_per_interval = Some(batches);
        let expected = refusal(config.validate());
        assert!(expected.contains("backing.container.batches_per_interval"));
        assert_eq!(refusal(build_backing_to_inspect(&config)), expected);
    }
}

#[test]
fn review_container_open_rechecks_the_journal_segment_size() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), CONTAINER);
    create(&raw, false);
    let mut config = parse_and_validate(&raw).unwrap();
    for segment in [0, 4095, (1 << 30) + 1, u64::MAX] {
        config.backing.journal_segment_size.0 = segment;
        let expected = refusal(config.validate());
        assert!(expected.contains("backing.journal_segment_size"));
        assert_eq!(refusal(build_backing_to_read(&config)), expected);
        assert_eq!(refusal(build_backing_to_inspect(&config)), expected);
    }
}

#[tokio::test]
async fn review_attach_rechecks_the_journal_progress_bound() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), CONTAINER);
    create(&raw, false);
    let mut config = parse_and_validate(&raw).unwrap();
    config.backing.journal_segment_size.0 = 4096;
    config.backing.journal_max_bytes.0 = 8192;
    let expected = refusal(config.validate());
    assert!(expected.contains("backing.journal_max_bytes"), "{expected}");
    assert_eq!(refusal(attach_from_config(&config).await), expected);
    assert_eq!(refusal(build_backing_to_read(&config)), expected);
    assert_eq!(refusal(build_backing_to_inspect(&config)), expected);
}

#[tokio::test]
async fn an_oversized_configuration_is_diagnosed_without_rewriting_the_container() {
    let dir = tempfile::tempdir().unwrap();
    let raw = configuration(dir.path(), CONTAINER);
    create(&raw, false);
    let path = dir.path().join("volume/container");
    let before = fs::read(&path).unwrap();
    for (field, expected) in [
        ("max_virtual_size", "volume.max_virtual_size is 67108864"),
        ("journal_max_bytes", "set backing.journal_max_bytes"),
    ] {
        let changed = raw.replace(
            &format!("{field} = \"1MiB\""),
            &format!("{field} = \"64MiB\""),
        );
        let config = parse_and_validate(&changed).unwrap();
        for error in [
            refusal(attach_from_config(&config).await),
            refusal(build_backing_to_read(&config)),
            refusal(build_backing_to_inspect(&config)),
        ] {
            assert!(error.contains(expected), "{error}");
        }
        assert!(
            fs::read(&path).unwrap() == before,
            "{field} changed the file"
        );
    }
}
