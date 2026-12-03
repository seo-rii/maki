use maki_format::config::{parse_config, ByteSize};

fn config(backing: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "rollback"
max_virtual_size = "1GiB"
shard_logical_size = "8MiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "v1"
key = {{ source = "env", name = "MAKI_TEST_KEY" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = "/var/lib/maki/rollback"
journal_segment_size = "64KiB"
journal_max_bytes = "1MiB"
checkpoint_reserve_bytes = "64KiB"
journal_emergency_reserve_bytes = "64KiB"
{backing}
[nbd]
maximum_io = "64KiB"
"#
    )
}

fn error(backing: &str) -> String {
    let parsed = parse_config(&config(backing)).unwrap();
    parsed.validate().unwrap_err().to_string()
}

#[test]
fn rollback_protection_parses_without_changing_plain_backing_defaults() {
    let plain = parse_config(&config("")).unwrap();
    assert!(plain.backing.rollback_protection.is_none());

    let protected = parse_config(&config(
        r#"[backing.rollback_protection]
witness_root = "/var/lib/maki-witness/rollback"
capacity = "64MiB""#,
    ))
    .unwrap();
    let rollback = protected.backing.rollback_protection.unwrap();
    assert_eq!(rollback.witness_root, "/var/lib/maki-witness/rollback");
    assert_eq!(rollback.capacity, ByteSize(64 << 20));
}

#[test]
fn rollback_protection_requires_safe_absolute_distinct_paths() {
    for (section, needle) in [
        (
            "[backing.rollback_protection]\nwitness_root = \"relative\"\ncapacity = \"4KiB\"",
            "absolute",
        ),
        (
            "[backing.rollback_protection]\nwitness_root = \"/var/lib/maki/rollback\"\ncapacity = \"4KiB\"",
            "distinct",
        ),
        (
            "[backing.rollback_protection]\nwitness_root = \"/var/lib/maki/rollback/witness\"\ncapacity = \"4KiB\"",
            "nested",
        ),
        (
            "[backing.rollback_protection]\nwitness_root = \"/var/lib/maki\"\ncapacity = \"4KiB\"",
            "nested",
        ),
    ] {
        assert!(error(section).contains(needle), "section: {section}");
    }
}

#[test]
fn rollback_capacity_is_positive_page_aligned_and_bounded() {
    for capacity in ["0", "4095", "1073745920"] {
        let expected = if capacity == "1073745920" {
            "at most"
        } else {
            "positive multiple"
        };
        let section = format!(
            "[backing.rollback_protection]\nwitness_root = \"/witness\"\ncapacity = \"{capacity}\""
        );
        assert!(error(&section).contains(expected), "capacity: {capacity}");
    }

    let parsed = parse_config(&config(
        "[backing.rollback_protection]\nwitness_root = \"/witness\"\ncapacity = \"1048572KiB\"",
    ))
    .unwrap();
    parsed.validate().unwrap();
}

#[test]
fn rollback_capacity_must_cover_progress_reserves() {
    let message =
        error("[backing.rollback_protection]\nwitness_root = \"/witness\"\ncapacity = \"128KiB\"");
    assert!(message.contains("exceed"), "unexpected error: {message}");
    assert!(message.contains("reserve"), "unexpected error: {message}");
}

#[test]
fn rollback_compares_resolved_root_paths() {
    let mut cfg = parse_config(&config(
        "[backing.rollback_protection]\nwitness_root = \"/var/lib/maki/rollback/../other\"\ncapacity = \"64MiB\"",
    )).unwrap();
    cfg.validate().unwrap();
    cfg.backing
        .rollback_protection
        .as_mut()
        .unwrap()
        .witness_root = "/var/lib/maki/else/../rollback".into();
    assert!(cfg.validate().unwrap_err().to_string().contains("distinct"));
}

/// A protected volume's journal lives inside `capacity`, which also holds
/// the slots and metadata. The active segment is retired only by rolling,
/// once it is full: a journal that cannot reach its own bound within the
/// capacity left after the two reserves never rolls, a checkpoint never
/// frees it, and every write ends in ENOSPC until a restart. The default
/// journal sizes (256 MiB segments, 4 GiB bound) are such a journal inside
/// any capacity, which is at most 1 GiB.
#[test]
fn rollback_capacity_must_hold_the_journal_bound() {
    let with = |journal: &str| {
        config("[backing.rollback_protection]\nwitness_root = \"/witness\"\ncapacity = \"128MiB\"")
            .replace(
                "journal_segment_size = \"64KiB\"\njournal_max_bytes = \"1MiB\"\n\
             checkpoint_reserve_bytes = \"64KiB\"\njournal_emergency_reserve_bytes = \"64KiB\"\n",
                &format!(
                    "{journal}checkpoint_reserve_bytes = \"2MiB\"\n\
                 journal_emergency_reserve_bytes = \"2MiB\"\n"
                ),
            )
    };
    let usable = (128u64 << 20) - (4 << 20);

    // The defaults, with the reserves lowered as the capacity requires.
    let defaults = parse_config(&with("")).unwrap();
    assert_eq!(defaults.backing.journal_segment_size, ByteSize(256 << 20));
    let message = defaults.validate().unwrap_err().to_string();
    for needle in [
        "backing.journal_max_bytes 4294967296".to_string(),
        format!("at most {usable}"),
        "backing.rollback_protection.capacity 134217728".to_string(),
    ] {
        assert!(message.contains(&needle), "{needle:?} in {message}");
    }

    // A segment that fits, under a bound beyond the capacity.
    let message = parse_config(&with(
        "journal_segment_size = \"1MiB\"\njournal_max_bytes = \"256MiB\"\n",
    ))
    .unwrap()
    .validate()
    .unwrap_err()
    .to_string();
    assert!(
        message.contains(&format!("at most {usable}")),
        "unexpected error: {message}"
    );

    // A bound that uses all of it is accepted, one byte more is not.
    for (max, accepted) in [(usable, true), (usable + 4096, false)] {
        let result = parse_config(&with(&format!(
            "journal_segment_size = \"1MiB\"\njournal_max_bytes = {max}\n"
        )))
        .unwrap()
        .validate();
        assert_eq!(
            result.is_ok(),
            accepted,
            "journal_max_bytes {max}: {result:?}"
        );
    }
}
