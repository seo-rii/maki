//! Detect drift between integration-test helpers copied into multiple crates.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const KNOWN: &[(&str, usize)] = &[
    ("support/other_filesystem.rs", 5),
    ("support/short_dir.rs", 4),
    ("support/shared_dir.rs", 4),
    ("support/private_dir.rs", 3),
    ("support/other_user.rs", 3),
    ("support/volume_config.rs", 3),
    ("common/integrity.rs", 3),
];

/// Collects helpers under `tests/support` and `tests/common`, by relative path. Build
/// output (`target`), third-party sources (`vendor`) and hidden directories
/// are not searched.
fn collect_support_files(dir: &Path, found: &mut BTreeMap<String, Vec<PathBuf>>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !entry.file_type().unwrap().is_dir()
            || name.starts_with('.')
            || name == "target"
            || name == "vendor"
        {
            continue;
        }
        if matches!(name.as_str(), "support" | "common")
            && dir.file_name().is_some_and(|parent| parent == "tests")
        {
            for file in std::fs::read_dir(&path).unwrap() {
                let file = file.unwrap().path();
                if file.is_file() && file.extension().is_some_and(|extension| extension == "rs") {
                    let file_name = file.file_name().unwrap().to_string_lossy();
                    if file_name != "mod.rs" {
                        found
                            .entry(format!("{name}/{file_name}"))
                            .or_default()
                            .push(file);
                    }
                }
            }
        }
        collect_support_files(&path, found);
    }
}

/// Test helpers are copied into each crate that uses them (`tests/support/` and `tests/common/`);
/// copies of the same name, `other_filesystem.rs` among them, must not drift
/// apart, wherever they are. Line ends are compared as text: a Windows
/// checkout has CRLF in every file.
#[test]
fn every_copy_of_the_helper_is_the_same() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = BTreeMap::new();
    collect_support_files(&workspace, &mut found);
    for paths in found.values_mut() {
        paths.sort();
    }
    for &(family, minimum) in KNOWN {
        let count = found.get(family).map_or(0, Vec::len);
        assert!(
            count >= minimum,
            "{family}: found {count} copies, expected at least {minimum}"
        );
    }
    let read = |path: &Path| {
        std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
            .replace("\r\n", "\n")
    };
    let mut drifted = Vec::new();
    for (name, paths) in &found {
        let (first, rest) = paths.split_first().unwrap();
        let original = read(first);
        for path in rest {
            if read(path) != original {
                let shown =
                    |path: &Path| path.strip_prefix(&workspace).unwrap().display().to_string();
                drifted.push(format!(
                    "{name}: {} differs from {}",
                    shown(path),
                    shown(first)
                ));
            }
        }
    }
    assert!(drifted.is_empty(), "{}", drifted.join("\n"));
}
