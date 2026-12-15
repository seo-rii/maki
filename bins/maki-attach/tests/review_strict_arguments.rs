use std::process::Command;

#[test]
fn malformed_options_fail_before_config_or_plan() {
    for verb in ["attach", "detach", "recover", "cleanup", "grow", "verify"] {
        let cases: &[&[&str]] = &[
            &["--mountpoint"],
            &["--config"],
            &["--unknown"],
            &["--mountpoint", "/srv/first", "--mountpoint", "/srv/second"],
            &["--volume", "second"],
            &["--plan"],
            &["extra-position"],
            &["--config", "--uuid"],
        ];
        for extra in cases {
            let output = Command::new(env!("CARGO_BIN_EXE_maki-attach"))
                .args([verb, "--volume", "strict-audit-missing-config", "--plan"])
                .args(*extra)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(2),
                "{verb} {extra:?}: {}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(output.stdout.is_empty(), "invalid arguments printed a plan");
        }
    }
}

/// A volume name outside the instance-name rule (or, for `attach` and
/// `verify`, longer than 64 bytes) is misuse for every verb, refused before
/// any configuration is read. With a `--config` that cannot be read it was
/// reported as that read's failure, status 1, and `recover-failed-start`
/// refused every malformed name with status 1.
#[test]
fn a_malformed_volume_name_is_refused_before_any_configuration_is_read() {
    let long = "v".repeat(65);
    let mut cases = Vec::new();
    for verb in ["attach", "detach", "recover", "cleanup", "grow", "verify"] {
        for name in ["a.b", "../other", "pg.service"] {
            cases.push((verb, name, true));
        }
    }
    for name in ["a.b", "../other", "pg.service"] {
        cases.push(("recover-failed-start", name, false));
    }
    cases.push(("attach", long.as_str(), true));
    cases.push(("verify", long.as_str(), true));
    for (verb, name, with_config) in cases {
        let mut command = Command::new(env!("CARGO_BIN_EXE_maki-attach"));
        command.env_clear().args([verb, "--volume", name, "--plan"]);
        if with_config {
            command.args(["--config", "/nonexistent-maki-attach/attach.toml"]);
        }
        if verb == "grow" {
            command.args(["--size-bytes", "4096"]);
        }
        let output = command.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{verb} {name}: {stderr}");
        assert!(stderr.contains("volume name"), "{verb} {name}: {stderr}");
        assert!(output.stdout.is_empty(), "{verb} {name} printed a plan");
    }
}

#[test]
fn flags_specific_to_another_verb_are_rejected() {
    for (verb, flag, value) in [
        ("attach", "--size-bytes", Some("4096")),
        ("detach", "--init-sentinel", None),
        ("recover", "--init-sentinel", None),
        ("cleanup", "--size-bytes", Some("4096")),
        ("grow", "--init-sentinel", None),
        (
            "verify",
            "--uuid",
            Some("11111111-2222-3333-4444-555555555555"),
        ),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_maki-attach"));
        command.args([
            verb,
            "--volume",
            "strict-audit-missing-config",
            "--plan",
            flag,
        ]);
        if let Some(value) = value {
            command.arg(value);
        }
        assert_eq!(command.output().unwrap().status.code(), Some(2));
    }
}

#[test]
fn valid_plans_keep_defaults_and_growth_arguments() {
    for verb in ["attach", "detach", "recover", "cleanup", "verify", "grow"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_maki-attach"));
        command.args([verb, "--volume", "strict-audit-missing-config", "--plan"]);
        if verb == "grow" {
            command.args(["--size-bytes", "1048576"]);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{verb}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// BUG-116: `--size-bytes` was parsed with `u64::from_str`, which accepts a
/// leading `+`. An operator typing `+10737418240` to mean "add 10 GiB" got
/// an absolute 10 GiB target, which an existing larger LV already exceeds,
/// so grow did nothing and reported success. Only plain decimal digits are
/// a size; relative growth stays refused as it is for `--add-bytes`.
#[test]
fn grow_size_must_be_plain_decimal_digits() {
    for size in [
        "+1048576",
        " 1048576",
        "1048576 ",
        "0x100000",
        "1_048_576",
        "1e6",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_maki-attach"))
            .args(["grow", "--volume", "strict-audit-missing-config", "--plan"])
            .args(["--size-bytes", size])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{size:?} was accepted");
        assert!(output.stdout.is_empty(), "{size:?} printed a plan");
        assert!(
            stderr.contains(&format!(
                "error: --size-bytes {size:?} is not a size: plain decimal bytes greater than 0"
            )),
            "{size:?}: the refusal names the argument: {stderr}"
        );
    }
}

/// A malformed `--size-bytes` was refused only once the configuration had
/// been read, with the bare usage and no word on which argument was wrong:
/// `grow --size-bytes 10G` printed seventeen lines of usage, and with a
/// configuration that could not be read the same misuse exited 1 for the
/// file. Its syntax is misuse, refused with its reason before any
/// configuration is read.
#[test]
fn a_malformed_grow_size_is_refused_with_its_reason_before_any_configuration_is_read() {
    for size in ["10G", "0", "1e6", "18446744073709551616"] {
        let output = Command::new(env!("CARGO_BIN_EXE_maki-attach"))
            .args(["grow", "--volume", "strict-audit-missing-config", "--plan"])
            .args(["--config", "/nonexistent-maki-attach/attach.toml"])
            .args(["--size-bytes", size])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{size:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{size:?} printed a plan");
        assert!(
            stderr.contains(&format!("error: --size-bytes {size:?} is not a size")),
            "{size:?}: {stderr}"
        );
        assert!(!stderr.contains("nonexistent"), "{size:?}: {stderr}");
    }
}

/// BUG-116 (follow-up): LVM refuses a byte size that is not a multiple of
/// 512 ("Size is not a multiple of 512"), so a plan with such a target
/// printed and then failed on every attempt, including the documented retry
/// with the same target. Such a size is refused before any plan is printed.
#[test]
fn grow_size_must_be_a_multiple_of_512() {
    for size in ["1000", "1048577", "513"] {
        let output = Command::new(env!("CARGO_BIN_EXE_maki-attach"))
            .args(["grow", "--volume", "strict-audit-missing-config", "--plan"])
            .args(["--size-bytes", size])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{size} was accepted");
        assert!(output.stdout.is_empty(), "{size} printed a plan");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("512"),
            "{size}: the refusal names the rule"
        );
    }
}

/// The former relative option is refused with its reason, not as an unknown
/// flag: `unsupported argument "--add-bytes"` does not tell an operator
/// following an old runbook that the absolute `--size-bytes` replaces it, or
/// why. Strict validation refused the flag first and left the explanation
/// unreachable.
#[test]
fn relative_growth_is_refused_with_its_reason() {
    for arguments in [
        &["--add-bytes", "1073741824"][..],
        &["--add-bytes", "1073741824", "--size-bytes", "2147483648"],
        &["--size-bytes", "2147483648", "--add-bytes", "1073741824"],
        &["--add-bytes"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_maki-attach"))
            .args(["grow", "--volume", "strict-audit-missing-config", "--plan"])
            .args(arguments)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{arguments:?} printed a plan");
        assert!(
            stderr.contains(
                "error: relative growth is unsupported; use --size-bytes with the absolute \
                 desired LV size and reuse it on retry"
            ),
            "{arguments:?}: {stderr}"
        );
    }
    // Only `grow` ever had the option.
    let output = Command::new(env!("CARGO_BIN_EXE_maki-attach"))
        .args([
            "attach",
            "--volume",
            "strict-audit-missing-config",
            "--plan",
        ])
        .args(["--add-bytes", "1073741824"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("unsupported argument \"--add-bytes\" for attach"));
}

/// BUG-269: the NBD export size is a signed 64-bit byte count.
#[test]
fn review_grow_refuses_targets_above_the_export_limit() {
    let plan = |bytes: u64| {
        Command::new(env!("CARGO_BIN_EXE_maki-attach"))
            .args(["grow", "--volume", "strict-audit-missing-config", "--plan"])
            .args(["--size-bytes", &bytes.to_string()])
            .output()
            .unwrap()
    };
    assert!(plan((1 << 63) - 512).status.success());
    for bytes in [1 << 63, u64::MAX - 511] {
        let output = plan(bytes);
        assert_eq!(output.status.code(), Some(2), "{bytes}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("NBD"));
    }
}
