//! Safe subprocess fixtures: even the baseline implementation finishes within
//! three seconds. These tests never call a storage utility or touch a device.
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::command::{capture, finish_by, step_deadline, Policy};

/// Fixture directories are named by pid + wall clock; the clock can repeat
/// within one process (coarse ticks), so a per-process sequence keeps them
/// unique.
static FIXTURE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn policy() -> Policy {
    Policy {
        timeout: Duration::from_millis(150),
        terminate_grace: Duration::from_millis(50),
        reap_timeout: Duration::from_millis(500),
        max_output_bytes: 64 * 1024,
    }
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "maki-command-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                | (u128::from(FIXTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    << 96)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn command(&self, scenario: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "exec::command_tests::child_fixture",
            "--ignored",
            "--nocapture",
        ])
        .env("MAKI_COMMAND_SCENARIO", scenario)
        .env("MAKI_COMMAND_FIXTURE_DIR", &self.0)
        .process_group(0);
        cmd
    }
    fn pid(&self, name: &str) -> i32 {
        std::fs::read_to_string(self.0.join(name))
            .unwrap()
            .parse()
            .unwrap()
    }
    fn assert_reaped(&self, name: &str) {
        let pid = self.pid(name);
        assert_eq!(
            unsafe { libc::kill(pid, 0) },
            -1,
            "fixture {name} still exists"
        );
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Each fixture also exits naturally after three seconds. Clean up
        // the known descendant if an assertion fails before its normal exit.
        if let Ok(pid) = std::fs::read_to_string(self.0.join("descendant")) {
            if let Ok(pid) = pid.parse::<i32>() {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                unsafe {
                    libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn hung_command_has_a_deadline_and_is_reaped() {
    let fixture = Fixture::new();
    let started = Instant::now();
    let error = capture(&mut fixture.command("hang"), policy()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(2));
    fixture.assert_reaped("parent");
}

/// A caller with its own time limit bounds every command it starts: one
/// that would otherwise be allowed to run longer is ended at that limit, and
/// none is started once it has passed.
#[test]
fn a_callers_deadline_ends_a_command_before_its_own_timeout() {
    let patient = Policy {
        timeout: Duration::from_secs(3),
        ..policy()
    };
    let fixture = Fixture::new();
    let started = Instant::now();
    {
        let _bounded = finish_by(Instant::now() + Duration::from_millis(150));
        let error = capture(&mut fixture.command("hang"), patient).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        fixture.assert_reaped("parent");

        // Past the deadline nothing is spawned: a program that does not
        // exist is not even looked up.
        std::thread::sleep(Duration::from_millis(150));
        let error = capture(&mut Command::new("/nonexistent/maki-command"), patient).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
    // The limit ends with its guard.
    let error = capture(&mut Command::new("/nonexistent/maki-command"), patient).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let fixture = Fixture::new();
    let output = capture(&mut fixture.command("failure"), patient).unwrap();
    assert_eq!(output.status.code(), Some(7));
}

#[test]
fn excessive_stdout_is_rejected_and_child_is_reaped() {
    let fixture = Fixture::new();
    let error = capture(&mut fixture.command("stdout"), policy()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    fixture.assert_reaped("parent");
}

#[test]
fn excessive_stderr_is_rejected_and_child_is_reaped() {
    let fixture = Fixture::new();
    let error = capture(&mut fixture.command("stderr"), policy()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    fixture.assert_reaped("parent");
}

#[test]
fn exited_parent_with_descendant_holding_pipe_still_times_out() {
    let fixture = Fixture::new();
    let started = Instant::now();
    let error = capture(&mut fixture.command("descendant"), policy()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(2));
    fixture.assert_reaped("parent");
    fixture.assert_reaped("descendant");
}

#[test]
fn successful_daemonization_preserves_the_daemon() {
    let fixture = Fixture::new();
    let output = capture(&mut fixture.command("daemon"), policy()).unwrap();
    assert!(output.status.success());
    fixture.assert_reaped("parent");
    assert_eq!(unsafe { libc::kill(fixture.pid("descendant"), 0) }, 0);
}

#[test]
fn ordinary_exit_status_and_captured_output_are_preserved() {
    let fixture = Fixture::new();
    let output = capture(&mut fixture.command("failure"), policy()).unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert!(output.stdout.ends_with(b"fixture stdout\n"));
    assert_eq!(output.stderr, b"fixture stderr\n");
    fixture.assert_reaped("parent");
}

/// A caller can hand the helper an ignored SIGCHLD through exec (a wrapper
/// that ignores it and runs `maki-attach` directly, through sudo or through
/// bash). The kernel then reaps every exited command itself, so waiting for
/// one fails with ECHILD: a command that succeeded was reported failed and
/// its process group signalled although nothing of it was left.
#[test]
fn an_inherited_ignored_sigchld_does_not_fail_a_command_that_succeeded() {
    let fixture = Fixture::new();
    let mut command = fixture.command("ignored-sigchld");
    unsafe {
        command.pre_exec(|| {
            if libc::signal(libc::SIGCHLD, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "subprocess fixture, invoked explicitly by the command tests"]
fn child_fixture() {
    // The release gate runs every ignored test directly (`-- --ignored`);
    // invoked without a driving test there is nothing to do.
    let Ok(scenario) = std::env::var("MAKI_COMMAND_SCENARIO") else {
        return;
    };
    let directory = PathBuf::from(std::env::var_os("MAKI_COMMAND_FIXTURE_DIR").unwrap());
    std::fs::write(directory.join("parent"), std::process::id().to_string()).unwrap();
    match scenario.as_str() {
        "hang" => {
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_IGN);
            }
            std::thread::sleep(Duration::from_secs(3));
        }
        "stdout" => io::stdout().write_all(&vec![b'x'; 70 * 1024]).unwrap(),
        "stderr" => io::stderr().write_all(&vec![b'x'; 70 * 1024]).unwrap(),
        "descendant" | "daemon" => {
            let mut descendant = Command::new("/bin/sleep");
            descendant.arg("3").stdin(Stdio::null());
            if scenario == "daemon" {
                descendant.stdout(Stdio::null()).stderr(Stdio::null());
            }
            // This fixture must exit before its child to reproduce inherited
            // pipes and successful daemonization. The harness owns cleanup.
            #[allow(clippy::zombie_processes)]
            let child = descendant.spawn().unwrap();
            std::fs::write(directory.join("descendant"), child.id().to_string()).unwrap();
        }
        "ignored-sigchld" => {
            // The precondition: this process started with SIGCHLD ignored.
            let mut inherited: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut inherited) },
                0
            );
            assert_eq!(inherited.sa_sigaction, libc::SIG_IGN);
            let patient = Policy {
                timeout: Duration::from_secs(2),
                ..policy()
            };
            let output = capture(&mut Command::new("/bin/true"), patient)
                .expect("a command that succeeded is reported as such");
            assert!(output.status.success());
            let output = capture(&mut fixture_failure(), patient).unwrap();
            assert_eq!(output.status.code(), Some(3));
        }
        "failure" => {
            println!("fixture stdout");
            eprintln!("fixture stderr");
            std::process::exit(7);
        }
        _ => panic!("unknown fixture scenario"),
    }
    std::process::exit(0);
}

/// A command that exits with status 3 and writes nothing.
fn fixture_failure() -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "exit 3"]);
    command
}

/// A step the helper runs itself (the NBD connect and disconnect) ends at the
/// step limit, or at the thread's `finish_by` deadline when that is sooner:
/// the failed-start hook bounds its NBD disconnect that way.
#[test]
fn an_nbd_steps_deadline_is_the_step_limit_or_an_earlier_finish_by() {
    let before = Instant::now();
    let unbounded = step_deadline().unwrap();
    assert!(
        unbounded >= before + Policy::STEP.timeout
            && unbounded <= Instant::now() + Policy::STEP.timeout,
        "{:?}",
        unbounded - before
    );
    let limit = Instant::now() + Duration::from_secs(1);
    {
        let _bounded = finish_by(limit);
        assert_eq!(step_deadline().unwrap(), limit);
    }
    // A later finish_by deadline leaves the step limit.
    {
        let later = Instant::now() + Policy::STEP.timeout * 2;
        let _bounded = finish_by(later);
        assert!(step_deadline().unwrap() < later);
    }
    {
        let _bounded = finish_by(Instant::now());
        assert_eq!(step_deadline().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}

/// A descriptor the helper inherited without close-on-exec reaches every
/// command it runs (a wrapper's `exec 9>lock; flock 9`, a shell started as
/// root without sudo). LVM closes such a descriptor and, unless
/// `LVM_SUPPRESS_FD_WARNINGS` is set, prints "File descriptor N (...) leaked
/// on lvm invocation" on standard error, which the LVM preflight takes for a
/// failed report: every attach from such a context was refused. The script
/// stands in for LVM's check (`_close_stray_fds` in `tools/lvmcmdline.c`,
/// which tests only that the variable is set) on a descriptor given to this
/// child alone.
#[test]
fn lvm_is_told_not_to_warn_about_a_descriptor_the_helper_inherited() {
    let mut command = super::command::controlled("sh");
    command.args([
        "-c",
        "[ -e /proc/self/fd/9 ] || exit 3; \
         [ -n \"${LVM_SUPPRESS_FD_WARNINGS+set}\" ] || \
         echo 'File descriptor 9 (/dev/null) leaked on lvm invocation.' >&2",
    ]);
    // In the child only, after its standard streams are set up: dup2 leaves
    // the new descriptor without close-on-exec, as an inherited one is.
    unsafe {
        command.pre_exec(|| {
            if libc::dup2(0, 9) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = capture(&mut command, Policy::PROBE).unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "the descriptor was not inherited"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "",
        "the LVM preflight refuses a report with anything on standard error"
    );
}

/// A caller outside the executor (the failed-start hook's `systemctl`
/// calls) runs its commands as the executor runs its own: in the clean
/// environment, within the limit it names and with bounded output, and a
/// refusal carries the end of what the command wrote to stderr.
#[test]
fn a_bounded_command_runs_as_the_executors_own_commands_do() {
    let environment =
        super::run_bounded("environment", "env", &[], Duration::from_secs(15)).unwrap();
    let mut names: Vec<_> = String::from_utf8(environment)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name.to_owned()))
        .collect();
    names.sort();
    assert_eq!(names, ["LC_ALL", "LVM_SUPPRESS_FD_WARNINGS", "PATH"]);

    let refusal = super::run_bounded(
        "refusal",
        "sh",
        &["-c", "echo 'Unit is masked.' >&2; exit 1"],
        Duration::from_secs(15),
    )
    .unwrap_err();
    assert!(
        matches!(&refusal, super::ExecError::StepFailed { step, status: Some(1), detail }
            if step == "refusal" && detail == "Unit is masked."),
        "{refusal}"
    );

    let flood = super::run_bounded(
        "flood",
        "sh",
        &["-c", "head -c 1000000 /dev/zero"],
        Duration::from_secs(15),
    )
    .unwrap_err();
    assert!(
        matches!(&flood, super::ExecError::Io(error) if error.kind() == io::ErrorKind::InvalidData),
        "{flood}"
    );

    let started = Instant::now();
    let stalled =
        super::run_bounded("stalled", "sleep", &["30"], Duration::from_millis(150)).unwrap_err();
    assert!(
        matches!(&stalled, super::ExecError::Io(error) if error.kind() == io::ErrorKind::TimedOut),
        "{stalled}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}
