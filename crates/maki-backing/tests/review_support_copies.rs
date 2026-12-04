//! Test helpers copied between crates must not drift apart.
//!
//! A helper under `tests/support/` or `tests/common/` that several crates'
//! integration tests need is copied into each of them rather than shared
//! through a crate. A fix made in one copy and not in the others would leave
//! the other crates' tests on the old helper without any failure. Every file
//! found under the same relative path (`support/<name>.rs`,
//! `common/<name>.rs`) in more than one crate's `tests/` directory must
//! therefore be byte for byte the same; a crate's `mod.rs` is its own and is
//! not compared. `review_other_filesystem.rs`
//! keeps its own check of `other_filesystem.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The copied families when this check was added, each with the number of
/// copies it had. Finding at least these proves the walk below reaches the
/// workspace, so that the check cannot pass by comparing nothing.
const KNOWN: &[(&str, usize)] = &[
    ("support/other_filesystem.rs", 5),
    ("support/short_dir.rs", 4),
    ("support/shared_dir.rs", 4),
    ("support/private_dir.rs", 3),
    ("support/volume_config.rs", 3),
    ("common/integrity.rs", 3),
];

/// Every `tests/support/*.rs` and `tests/common/*.rs` of the workspace's
/// crates and binaries, by its path below `tests/`.
fn helpers(workspace: &Path) -> BTreeMap<String, Vec<PathBuf>> {
    let mut found: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for group in ["crates", "bins"] {
        let entries = std::fs::read_dir(workspace.join(group))
            .unwrap_or_else(|error| panic!("{group}: {error}"));
        for package in entries {
            let package = package.unwrap().path();
            for kind in ["support", "common"] {
                let Ok(files) = std::fs::read_dir(package.join("tests").join(kind)) else {
                    continue;
                };
                for file in files {
                    let file = file.unwrap().path();
                    let Some(name) = file.file_name().and_then(|name| name.to_str()) else {
                        continue;
                    };
                    if !file.is_file() || !name.ends_with(".rs") || name == "mod.rs" {
                        continue;
                    }
                    found
                        .entry(format!("{kind}/{name}"))
                        .or_default()
                        .push(file);
                }
            }
        }
    }
    for copies in found.values_mut() {
        copies.sort();
    }
    found
}

#[test]
fn every_copied_test_helper_is_the_same_in_each_crate() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = helpers(&workspace);
    for (helper, copies) in KNOWN {
        let count = found.get(*helper).map_or(0, Vec::len);
        assert!(
            count >= *copies,
            "{helper}: found {count} copies, expected at least {copies}: {found:#?}"
        );
    }
    for (helper, copies) in &found {
        let [first, rest @ ..] = copies.as_slice() else {
            unreachable!()
        };
        let original =
            std::fs::read(first).unwrap_or_else(|error| panic!("{}: {error}", first.display()));
        for copy in rest {
            let bytes =
                std::fs::read(copy).unwrap_or_else(|error| panic!("{}: {error}", copy.display()));
            let name = |path: &Path| path.strip_prefix(&workspace).unwrap().display().to_string();
            assert!(
                bytes == original,
                "{helper}: {} differs from {}; make the same change in every copy",
                name(copy),
                name(first)
            );
        }
    }
}
