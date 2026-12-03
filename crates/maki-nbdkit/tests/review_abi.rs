//! F08 (third review): the nbdkit C ABI the shim mirrors by hand is checked
//! against the *installed* header, not against comments. A C probe is
//! compiled with the distribution's `nbdkit-plugin.h` at API version 2 and
//! prints every constant and field offset the shim depends on, up to and
//! including the `block_size` callback the published prefix now covers
//! (BUG-011); they must equal what `maki_nbdkit::plugin::abi_layout`
//! reports. Without the header or a C compiler it is skipped with a notice;
//! `MAKI_TEST_REQUIRE_NBD_HEADERS=1`, which CI sets for every job that runs
//! it (each installs the header and a C compiler), makes that a failure.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

const REQUIRE: &str = "MAKI_TEST_REQUIRE_NBD_HEADERS";
const HEADER: &str = "/usr/include/nbdkit-plugin.h";

const PROBE: &str = r#"
#define NBDKIT_API_VERSION 2
#include <nbdkit-plugin.h>
#include <stddef.h>
#include <stdio.h>
#define OFF(f) printf("%s %zu\n", #f, offsetof(struct nbdkit_plugin, f))
int main(void) {
  printf("NBDKIT_API_VERSION %d\n", NBDKIT_API_VERSION);
  printf("NBDKIT_THREAD_MODEL_PARALLEL %d\n", NBDKIT_THREAD_MODEL_PARALLEL);
  printf("NBDKIT_FUA_NONE %d\n", NBDKIT_FUA_NONE);
  printf("NBDKIT_FUA_EMULATE %d\n", NBDKIT_FUA_EMULATE);
  printf("NBDKIT_FUA_NATIVE %d\n", NBDKIT_FUA_NATIVE);
  printf("NBDKIT_FLAG_FUA %d\n", NBDKIT_FLAG_FUA);
  printf("NBDKIT_FLAG_MAY_TRIM %d\n", NBDKIT_FLAG_MAY_TRIM);
  printf("NBDKIT_FLAG_FAST_ZERO %d\n", NBDKIT_FLAG_FAST_ZERO);
  OFF(_struct_size); OFF(_api_version); OFF(_thread_model);
  OFF(name); OFF(longname); OFF(version); OFF(description);
  OFF(load); OFF(unload); OFF(config); OFF(config_complete); OFF(config_help);
  OFF(open); OFF(close); OFF(get_size);
  OFF(can_write); OFF(can_flush); OFF(is_rotational); OFF(can_trim);
  OFF(_pread_v1); OFF(_pwrite_v1); OFF(_flush_v1); OFF(_trim_v1); OFF(_zero_v1);
  OFF(errno_is_preserved); OFF(dump_plugin); OFF(can_zero); OFF(can_fua);
  OFF(pread); OFF(pwrite); OFF(flush); OFF(trim); OFF(zero);
  OFF(magic_config_key); OFF(can_multi_conn); OFF(can_extents); OFF(extents);
  OFF(can_cache); OFF(cache); OFF(thread_model); OFF(can_fast_zero);
  OFF(preconnect); OFF(get_ready); OFF(after_fork); OFF(list_exports);
  OFF(default_export); OFF(export_description); OFF(cleanup); OFF(block_size);
  printf("sizeof_full %zu\n", sizeof(struct nbdkit_plugin));
  return 0;
}
"#;

/// The notice of a check that cannot run for `reason`, or the failure when
/// the check is required. Deciding prints nothing, so the test of this
/// decision shows no skip notice of its own.
fn skip_notice(reason: &str, required: bool) -> Result<String, String> {
    if required {
        return Err(format!(
            "{REQUIRE}=1 requires the nbdkit ABI check, but {reason}"
        ));
    }
    Ok(format!(
        "skipping the nbdkit ABI check: {reason} (set {REQUIRE}=1 to fail instead)"
    ))
}

/// Skip with `reason`, or fail when the check is required.
fn unavailable(reason: &str, required: bool) -> Result<(), String> {
    eprintln!("{}", skip_notice(reason, required)?);
    Ok(())
}

/// The constants and offsets the C probe prints, compiled by `cc` once
/// `header` exists; `None` when the check cannot run and is not required.
fn probe_header(
    header: &Path,
    cc: &str,
    required: bool,
) -> Result<Option<BTreeMap<String, usize>>, String> {
    if !header.is_file() {
        unavailable(
            &format!("{} is not installed (nbdkit-plugin-dev)", header.display()),
            required,
        )?;
        return Ok(None);
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("probe.c");
    let bin = dir.path().join("probe");
    std::fs::write(&src, PROBE).unwrap();
    let compiled = match Command::new(cc).arg(&src).arg("-o").arg(&bin).output() {
        Ok(out) => out,
        Err(e) => {
            unavailable(&format!("the C compiler {cc:?} cannot run ({e})"), required)?;
            return Ok(None);
        }
    };
    assert!(
        compiled.status.success(),
        "probe failed to compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let out = Command::new(&bin).output().unwrap();
    assert!(out.status.success());
    let mut map = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let (k, v) = line.split_once(' ').unwrap();
        map.insert(k.to_string(), v.parse::<usize>().unwrap());
    }
    Ok(Some(map))
}

#[test]
fn shim_constants_and_layout_match_the_installed_header() {
    let required = std::env::var_os(REQUIRE).is_some_and(|value| value == "1");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let Some(header) =
        probe_header(Path::new(HEADER), &cc, required).unwrap_or_else(|error| panic!("{error}"))
    else {
        return;
    };
    let mut mismatches = Vec::new();
    for (name, ours) in maki_nbdkit::plugin::abi_layout() {
        if name == "sizeof_prefix" {
            continue;
        }
        match header.get(name) {
            Some(theirs) if *theirs == ours => {}
            Some(theirs) => mismatches.push(format!("{name}: shim {ours}, header {theirs}")),
            None => mismatches.push(format!("{name}: not in the header probe")),
        }
    }
    assert!(
        mismatches.is_empty(),
        "ABI mismatch:\n{}",
        mismatches.join("\n")
    );
    let prefix = maki_nbdkit::plugin::abi_layout()
        .into_iter()
        .find(|(k, _)| *k == "sizeof_prefix")
        .unwrap()
        .1;
    assert!(
        header["sizeof_full"] >= prefix,
        "declared prefix {prefix} exceeds the header's struct ({})",
        header["sizeof_full"]
    );
    assert_eq!(
        maki_nbdkit::plugin::can_fua_value() as usize,
        header["NBDKIT_FUA_NATIVE"],
        "can_fua must answer NBDKIT_FUA_NATIVE"
    );
}

#[test]
fn a_missing_header_or_compiler_fails_when_the_check_is_required() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nbdkit-plugin.h");
    let error = probe_header(&missing, "cc", true).unwrap_err();
    assert!(
        error.contains(REQUIRE) && error.contains("nbdkit-plugin.h"),
        "{error}"
    );
    let present = dir.path().join("present.h");
    std::fs::write(&present, "").unwrap();
    let error = probe_header(&present, "/nonexistent/maki-no-cc", true).unwrap_err();
    assert!(
        error.contains(REQUIRE) && error.contains("maki-no-cc"),
        "{error}"
    );
    // Not required, it is a notice; deciding prints nothing, so this test
    // shows no skip notice of its own.
    let notice = skip_notice("a reason", false).unwrap();
    assert!(
        notice.contains("a reason") && notice.contains(REQUIRE),
        "{notice}"
    );
}
