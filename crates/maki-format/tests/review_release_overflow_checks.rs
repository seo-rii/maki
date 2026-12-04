//! Offset, sequence and length arithmetic in the codecs, the journal, the
//! store and the engine must not wrap silently in the packaged build while
//! the default (debug) suite panics on the same overflow. The workspace's
//! release profile therefore keeps integer overflow checks on for its own
//! crates; a checked overflow in the nbdkit plugin becomes EIO for that
//! request at the callback's panic boundary instead of a wrapped offset.
//! Third-party dependencies keep the release arithmetic their upstreams ship.
//!
//! The same profile builds the packaged binaries, which both packages carry
//! byte for byte, unstripped: it emits line tables only (symbolised
//! backtraces with file and line), not full debug info, which made each
//! package about 95 MB. The `dev` profile, which builds the hundreds of
//! test executables of the default suite, emits line tables only as well.

use std::panic;
use std::path::Path;

/// The `[section]` headers of the workspace manifest, each with its
/// `key = value` lines, trimmed (a Windows checkout has CRLF line ends).
fn workspace_profile_sections() -> Vec<(String, Vec<String>)> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let text = std::fs::read_to_string(&manifest).expect("the workspace manifest is readable");
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push((header.trim().to_string(), Vec::new()));
        } else if let Some((_, lines)) = sections.last_mut() {
            lines.push(line.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    sections
        .into_iter()
        .filter(|(header, _)| header.starts_with("profile."))
        .collect()
}

#[test]
fn the_release_profile_checks_integer_overflow_in_workspace_crates() {
    let sections = workspace_profile_sections();
    let release = sections
        .iter()
        .find(|(header, _)| header == "profile.release")
        .expect("the workspace manifest defines [profile.release]");
    assert!(
        release
            .1
            .iter()
            .any(|line| line == "overflow-checks = true"),
        "[profile.release] must set overflow-checks = true: {:?}",
        release.1
    );
    // Only the wildcard, which Cargo applies to packages outside the
    // workspace, may turn the checks off again; an override naming a
    // workspace crate, or another profile the release gates build with
    // (`bench` inherits from `release`), must not.
    for (header, lines) in &sections {
        if lines.iter().any(|line| line == "overflow-checks = false") {
            assert_eq!(
                header, "profile.release.package.\"*\"",
                "[{header}] turns overflow checks off for workspace code"
            );
        }
    }
}

#[test]
fn the_release_profile_emits_line_tables_only() {
    let sections = workspace_profile_sections();
    let release = sections
        .iter()
        .find(|(header, _)| header == "profile.release")
        .expect("the workspace manifest defines [profile.release]");
    assert!(
        release
            .1
            .iter()
            .any(|line| line == "debug = \"line-tables-only\""),
        "[profile.release] must set debug = \"line-tables-only\": {:?}",
        release.1
    );
    // No release-derived profile or package override may bring full debug
    // info back into the packaged binaries.
    for (header, lines) in &sections {
        if !header.starts_with("profile.release") && !header.starts_with("profile.bench") {
            continue;
        }
        for line in lines {
            if let Some(value) = line.strip_prefix("debug = ") {
                assert!(
                    matches!(
                        value,
                        "\"line-tables-only\""
                            | "\"line-directives-only\""
                            | "false"
                            | "0"
                            | "\"none\""
                    ),
                    "[{header}] sets {line}: the packaged binaries would carry full debug info"
                );
            }
        }
    }
}

/// The default suite builds hundreds of test executables with the `dev`
/// profile (`test` inherits from it); with full debug info an all-targets
/// debug build took tens of gigabytes of disk. Line tables keep panic
/// backtraces symbolised with file and line.
#[test]
fn the_dev_profile_emits_line_tables_only() {
    let sections = workspace_profile_sections();
    let dev = sections
        .iter()
        .find(|(header, _)| header == "profile.dev")
        .expect("the workspace manifest defines [profile.dev]");
    assert!(
        dev.1
            .iter()
            .any(|line| line == "debug = \"line-tables-only\""),
        "[profile.dev] must set debug = \"line-tables-only\": {:?}",
        dev.1
    );
    // No dev-derived profile or package override may bring full debug info
    // back into the debug test executables.
    for (header, lines) in &sections {
        if !header.starts_with("profile.dev") && !header.starts_with("profile.test") {
            continue;
        }
        for line in lines {
            if let Some(value) = line.strip_prefix("debug = ") {
                assert!(
                    matches!(
                        value,
                        "\"line-tables-only\""
                            | "\"line-directives-only\""
                            | "false"
                            | "0"
                            | "\"none\""
                    ),
                    "[{header}] sets {line}: every debug test executable would carry full debug info"
                );
            }
        }
    }
}

#[test]
#[ignore = "release gate: the build under test panics on integer overflow"]
fn this_build_panics_on_integer_overflow() {
    // `black_box` keeps the operands opaque, so the addition is compiled
    // with whatever overflow behaviour this build's profile selects.
    let sum = panic::catch_unwind(|| std::hint::black_box(u64::MAX) + std::hint::black_box(1u64));
    assert!(
        sum.is_err(),
        "u64::MAX + 1 wrapped to {:?}: overflow checks are off in this build",
        sum.ok()
    );
    let difference =
        panic::catch_unwind(|| std::hint::black_box(0usize) - std::hint::black_box(1usize));
    assert!(
        difference.is_err(),
        "0usize - 1 wrapped to {:?}: overflow checks are off in this build",
        difference.ok()
    );
}
