//! End-to-end tests of the `maki` administrative CLI (SPEC §7) as a real
//! process: volume lifecycle (create → inspect → check), fail-closed exits
//! on double-create / corruption / bad configs, with a real filesystem
//! backing and real AES-GCM-SIV keyed from the environment.

#[path = "support/volume_config.rs"]
mod volume_config;

#[path = "support/short_dir.rs"]
mod short_dir;

use std::io::{Seek, SeekFrom, Write};
use std::process::{Command, Output};

const KEY_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn config(root: &str, name: &str, key_name: &str) -> String {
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
key = {{ source = "env", name = "{key_name}" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = "{root}"
"#
    )
}

fn maki(args: &[&str], key_env: Option<(&str, &str)>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_maki"));
    cmd.args(args);
    if let Some((k, v)) = key_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn maki")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

struct Volume {
    _dir: tempfile::TempDir,
    root: String,
    config_path: String,
}

fn setup(name: &str, key_name: &str) -> Volume {
    // Short: some tests bind the control socket in this directory.
    let dir = short_dir::tempdir().unwrap();
    let root = dir.path().join("vol").to_string_lossy().replace('\\', "/");
    let config_path = dir
        .path()
        .join("volume.toml")
        .to_string_lossy()
        .into_owned();
    volume_config::write(&config_path, config(&root, name, key_name)).unwrap();
    Volume {
        _dir: dir,
        root,
        config_path,
    }
}

fn scribble(path: &str, offset: u64) {
    let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&[0xFF; 16]).unwrap();
}

#[test]
fn volume_lifecycle_create_inspect_check() {
    let vol = setup("e2evol", "e2e-cli-key");
    let key = ("MAKI_CREDENTIAL_E2E_CLI_KEY", KEY_HEX);

    // Inspecting a not-yet-created volume fails closed.
    let out = maki(&["volume", "inspect", &vol.config_path], Some(key));
    assert!(!out.status.success(), "inspect before create must fail");

    let out = maki(&["volume", "create", &vol.config_path], Some(key));
    assert!(out.status.success(), "create failed: {}", stderr(&out));
    // The line names the volume, not the provider type in its place.
    assert!(
        stdout(&out).contains("created volume e2evol "),
        "{}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("provider local-aes"),
        "{}",
        stdout(&out)
    );

    // A second create must refuse — never reinitialize an existing volume.
    let out = maki(&["volume", "create", &vol.config_path], Some(key));
    assert!(!out.status.success(), "double create must fail");
    assert!(stderr(&out).contains("already"), "{}", stderr(&out));

    let out = maki(&["volume", "inspect", &vol.config_path], Some(key));
    assert!(out.status.success(), "inspect failed: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("e2evol"), "{text}");
    assert!(text.contains("local-aes-gcm-siv"), "{text}");
    assert!(text.contains("generation"), "{text}");
    assert!(text.contains("maximum units:             256"), "{text}");
    assert!(text.contains("maximum shards:            16"), "{text}");
    assert!(
        text.contains("full slot span bytes:      1179648"),
        "{text}"
    );
    assert!(text.contains("allocation map A/B bytes: 1088"), "{text}");
    assert!(text.contains("catalog A/B bytes:        312"), "{text}");

    let out = maki(&["check", &vol.config_path], Some(key));
    assert!(out.status.success(), "check failed: {}", stderr(&out));
    assert!(stdout(&out).contains("check passed"), "{}", stdout(&out));
}

#[test]
fn check_survives_one_corrupt_superblock_copy_and_fails_on_both() {
    let vol = setup("e2ecorrupt", "e2e-corrupt-key");
    let key = ("MAKI_CREDENTIAL_E2E_CORRUPT_KEY", KEY_HEX);
    let out = maki(&["volume", "create", &vol.config_path], Some(key));
    assert!(out.status.success(), "create failed: {}", stderr(&out));

    // One corrupt copy: the A/B protocol falls back and the check passes.
    scribble(&format!("{}/superblock.a", vol.root), 100);
    let out = maki(&["check", &vol.config_path], Some(key));
    assert!(
        out.status.success(),
        "single corrupt copy must fall back to the sibling: {}",
        stdout(&out)
    );

    // Both copies corrupt: fail closed, non-zero exit.
    scribble(&format!("{}/superblock.b", vol.root), 100);
    let out = maki(&["check", &vol.config_path], Some(key));
    assert!(!out.status.success(), "check must fail with no valid copy");
    assert!(stdout(&out).contains("check FAILED"), "{}", stdout(&out));
}

fn create_with_stdout(stdout: std::process::Stdio) -> String {
    let vol = setup("output-test", "output-key");
    let key = ("MAKI_CREDENTIAL_OUTPUT_KEY", KEY_HEX);
    let out = Command::new(env!("CARGO_BIN_EXE_maki"))
        .args(["volume", "create", &vol.config_path])
        .env(key.0, key.1)
        .stdout(stdout)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));

    let inspect = maki(&["volume", "inspect", &vol.config_path], Some(key));
    assert!(inspect.status.success(), "{}", stderr(&inspect));
    let retry = maki(&["volume", "create", &vol.config_path], Some(key));
    assert!(!retry.status.success());
    assert!(
        stderr(&retry).contains("already exists"),
        "{}",
        stderr(&retry)
    );
    stderr(&out)
}

#[test]
fn create_succeeds_when_stdout_reader_closes() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let warnings = create_with_stdout(writer.into());
    assert!(!warnings.contains("creation summary"), "{warnings}");
}

#[cfg(target_os = "linux")]
#[test]
fn create_warns_when_its_output_cannot_be_saved() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let warnings = create_with_stdout(full.into());
    assert!(
        warnings.contains("volume output-test was created"),
        "{warnings}"
    );
    assert!(warnings.contains("creation summary"), "{warnings}");
}

#[test]
fn usage_and_bad_inputs_fail_closed() {
    let out = maki(&[], None);
    assert_eq!(out.status.code(), Some(2), "no args -> usage, exit 2");
    assert!(stderr(&out).contains("usage"), "{}", stderr(&out));

    let out = maki(&["check", "does-not-exist.toml"], None);
    // A failed command naming the file it could not read, not misuse (2)
    // or a panic (101).
    assert_eq!(out.status.code(), Some(1), "missing config must fail");
    assert!(
        stderr(&out)
            .lines()
            .any(|line| line.starts_with("error: does-not-exist.toml: ")),
        "{}",
        stderr(&out)
    );

    // Invalid config (unknown provider) is rejected by validation.
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.toml").to_string_lossy().into_owned();
    let root = dir.path().join("vol").to_string_lossy().replace('\\', "/");
    volume_config::write(
        &bad,
        config(&root, "badvol", "k").replace("local-aes-gcm-siv\"", "no-such-provider\""),
    )
    .unwrap();
    let out = maki(&["check", &bad], None);
    assert!(!out.status.success(), "unknown provider must fail");
    assert!(stderr(&out).contains("error"), "{}", stderr(&out));
}

/// Fourth pass: a control command against a daemon that accepts but never
/// answers must not hang the operator's shell; `--timeout` bounds the
/// round trip and the failure names the socket and the bound.
#[cfg(unix)]
#[test]
fn control_commands_time_out_against_a_silent_daemon() {
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    let vol = setup("silentvol", "MAKI_CREDENTIAL_SILENT");
    let socket = vol._dir.path().join("control.sock");
    let socket_str = socket.to_string_lossy().into_owned();
    let mut cfg = std::fs::read_to_string(&vol.config_path).unwrap();
    cfg.push_str(&format!("\n[control]\nsocket = \"{socket_str}\"\n"));
    volume_config::write(&vol.config_path, cfg).unwrap();
    // Bound but never served: connects land in the backlog and get no reply.
    let listener = UnixListener::bind(&socket).unwrap();

    let started = Instant::now();
    let out = maki(&["status", &vol.config_path, "--timeout", "1"], None);
    assert!(!out.status.success(), "a silent daemon must be an error");
    let err = stderr(&out);
    assert!(
        err.contains("within 1s") && err.contains(&socket_str),
        "{err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "the command must return around the timeout, took {:?}",
        started.elapsed()
    );

    let out = maki(&["status", &vol.config_path, "--timeout", "0"], None);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--timeout"), "{}", stderr(&out));
    drop(listener);
}

/// R3-008: the CLI must send drain and propagate both acknowledgement and failure.
#[cfg(unix)]
#[test]
fn drain_command_propagates_the_control_result() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    for success in [true, false] {
        let vol = setup("drain-cli", "drain-cli-key");
        let socket = vol._dir.path().join("control.sock");
        let mut cfg = std::fs::read_to_string(&vol.config_path).unwrap();
        cfg.push_str(&format!(
            "\n[control]\nsocket = {:?}\n",
            socket.to_str().unwrap()
        ));
        volume_config::write(&vol.config_path, cfg).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let peer = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut request = String::new();
                        BufReader::new(&mut stream).read_line(&mut request).unwrap();
                        assert_eq!(
                            serde_json::from_str::<serde_json::Value>(&request).unwrap()["command"],
                            "drain"
                        );
                        let response = if success {
                            r#"{"ok":true,"data":{"checkpoint_sequence":7}}"#
                        } else {
                            r#"{"ok":false,"error":"checkpoint failed"}"#
                        };
                        writeln!(stream, "{response}").unwrap();
                        return true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            }
            false
        });
        let out = maki(&["drain", &vol.config_path, "--timeout", "2"], None);
        assert!(
            peer.join().unwrap(),
            "CLI did not send drain: {}",
            stderr(&out)
        );
        assert_eq!(out.status.success(), success, "{}", stderr(&out));
        if success {
            assert!(stdout(&out).contains('7'));
        } else {
            assert!(stdout(&out).contains("checkpoint failed"));
        }
    }
}

#[test]
fn helper_hint_preserves_the_operation_and_shell_arguments() {
    for verb in ["attach", "detach", "grow"] {
        let result = maki(
            &[
                verb,
                "--volume",
                "example",
                "--mountpoint",
                "/srv/dog's bed",
            ],
            None,
        );
        assert_eq!(result.status.code(), Some(3));
        let hint = stderr(&result);
        assert!(
            hint.contains(&format!(
                "maki-attach {verb} --volume example --mountpoint '/srv/dog'\\''s bed'"
            )),
            "{hint}"
        );
        assert!(!hint.contains("systemctl"), "{hint}");
    }
}

#[cfg(unix)]
#[test]
fn volume_and_control_commands_preserve_native_path_operands() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    let vol = setup("nativepath", "e2e-cli-key");
    let path = vol._dir.path().join(OsStr::from_bytes(b"caf\xe9.toml"));
    let control = vol._dir.path().join("native-control.sock");
    let mut cfg = std::fs::read_to_string(&vol.config_path).unwrap();
    cfg.push_str(&format!(
        "\n[control]\nsocket = {:?}\n",
        control.to_str().unwrap()
    ));
    volume_config::write(&vol.config_path, cfg).unwrap();
    std::fs::rename(&vol.config_path, &path).unwrap();

    let run = |args: &[&OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_maki"))
            .args(args)
            .env("MAKI_CREDENTIAL_E2E_CLI_KEY", KEY_HEX)
            .output()
            .unwrap()
    };
    for (args, expected) in [
        (
            vec![
                OsStr::new("volume"),
                OsStr::new("create"),
                path.as_os_str(),
                OsStr::new("--discard"),
            ],
            "created volume nativepath",
        ),
        (
            vec![
                OsStr::new("volume"),
                OsStr::new("inspect"),
                path.as_os_str(),
            ],
            "nativepath",
        ),
        (
            vec![OsStr::new("check"), path.as_os_str(), OsStr::new("--deep")],
            "check passed",
        ),
    ] {
        let result = run(&args);
        assert!(result.status.success(), "{}", stderr(&result));
        assert!(stdout(&result).contains(expected), "{}", stdout(&result));
    }

    for verb in ["status", "metrics", "checkpoint", "drain"] {
        let result = run(&[
            OsStr::new("--timeout"),
            OsStr::new("2"),
            OsStr::new(verb),
            path.as_os_str(),
        ]);
        assert_eq!(result.status.code(), Some(1));
        assert!(
            stderr(&result).contains(control.to_str().unwrap()),
            "{}",
            stderr(&result)
        );
    }
    let backup = vol._dir.path().join(OsStr::from_bytes(b"backup-\xff"));
    let snapshot = run(&[
        OsStr::new("volume"),
        OsStr::new("snapshot"),
        path.as_os_str(),
        backup.as_os_str(),
    ]);
    assert!(
        stderr(&snapshot).contains("requires remote rollback protection"),
        "{}",
        stderr(&snapshot)
    );

    // A stale socket has a different error from a missing, lossily converted pathname.
    let socket = vol._dir.path().join(OsStr::from_bytes(b"sock-\xff"));
    drop(UnixListener::bind(&socket).unwrap());
    let expected = UnixStream::connect(&socket).unwrap_err().to_string();
    let result = run(&[
        OsStr::new("status"),
        OsStr::new("--socket"),
        socket.as_os_str(),
        OsStr::new("--timeout"),
        OsStr::new("2"),
    ]);
    assert_eq!(result.status.code(), Some(1));
    assert!(stderr(&result).contains(&expected), "{}", stderr(&result));
}
