//! Safe subprocess fixtures: even the baseline implementation finishes within
//! ten seconds. These tests never call a storage utility or touch a device.
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::command::{
    capture, finish_by, state_parent_and_group, step_deadline, Policy, CLEANUP_UNFINISHED,
};

/// Fixture directories are named by pid + wall clock; the clock can repeat
/// within one process (coarse ticks), so a per-process sequence keeps them
/// unique.
static FIXTURE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The limit a timed fixture runs under. Each fixture is a fresh copy of
/// this test binary, which must start, pass libtest's dispatch and write its
/// pid file within that limit while the rest of the suite runs beside it, so
/// the limit is far above a normal start; the scenarios that hang outlast it
/// by far ([`HANG`]).
const TIMEOUT: Duration = Duration::from_secs(1);
/// How long a hanging fixture, or the descendant it leaves, runs on its own.
const HANG: Duration = Duration::from_secs(10);
/// A timed-out command has been ended well before it would have ended on its
/// own.
const ENDED_WITHIN: Duration = Duration::from_secs(5);

fn policy() -> Policy {
    Policy {
        timeout: TIMEOUT,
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
        let pid = std::fs::read_to_string(self.0.join(name)).unwrap_or_else(|error| {
            panic!(
                "the fixture wrote no {name} pid file ({error}): the child did not start \
                 before the command was ended, so this run tested nothing about reaping"
            )
        });
        pid.parse().unwrap()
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
        // Each fixture also exits naturally after ten seconds. Clean up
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
    assert!(started.elapsed() < ENDED_WITHIN, "{:?}", started.elapsed());
    fixture.assert_reaped("parent");
}

/// A caller with its own time limit bounds every command it starts: one
/// that would otherwise be allowed to run longer is ended at that limit, and
/// none is started once it has passed.
#[test]
fn a_callers_deadline_ends_a_command_before_its_own_timeout() {
    // Longer than the bound below, so only the caller's deadline ends the
    // command within it.
    let patient = Policy {
        timeout: Duration::from_secs(8),
        ..policy()
    };
    let fixture = Fixture::new();
    let started = Instant::now();
    {
        let deadline = Instant::now() + TIMEOUT;
        let _bounded = finish_by(deadline);
        let error = capture(&mut fixture.command("hang"), patient).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < ENDED_WITHIN, "{:?}", started.elapsed());
        fixture.assert_reaped("parent");

        // Past the deadline nothing is spawned: a program that does not
        // exist is not even looked up.
        std::thread::sleep(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(1),
        );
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
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    fixture.assert_reaped("parent");
}

#[test]
fn excessive_stderr_is_rejected_and_child_is_reaped() {
    let fixture = Fixture::new();
    let error = capture(&mut fixture.command("stderr"), policy()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    fixture.assert_reaped("parent");
}

#[test]
fn exited_parent_with_descendant_holding_pipe_still_times_out() {
    let fixture = Fixture::new();
    let started = Instant::now();
    let error = capture(&mut fixture.command("descendant"), policy()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < ENDED_WITHIN, "{:?}", started.elapsed());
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

/// A command that merely exits non-zero leaves nothing to end but its
/// unreaped leader, so its failure is returned without waiting out the
/// termination grace: waiting it cost every failing step a second, mostly
/// under the attach lock (cleanup's `vgchange` on a dead daemon among them).
#[test]
fn a_command_that_exits_non_zero_is_not_held_for_the_termination_grace() {
    let patient = Policy {
        timeout: Duration::from_secs(5),
        terminate_grace: Duration::from_secs(3),
        ..policy()
    };
    let fixture = Fixture::new();
    let started = Instant::now();
    let output = capture(&mut fixture.command("failure"), patient).unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    fixture.assert_reaped("parent");
    let started = Instant::now();
    let output = capture(&mut fixture_failure(), patient).unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

/// A member of a failed command's group that is still running keeps its
/// grace after SIGTERM, and only for as long as it runs: one that takes a
/// moment to end on SIGTERM ends on its own, and the result follows as soon
/// as it has, not when the whole grace has passed.
#[test]
fn a_running_group_member_keeps_its_grace_and_no_more() {
    let patient = Policy {
        timeout: Duration::from_secs(5),
        terminate_grace: Duration::from_secs(3),
        ..policy()
    };
    let fixture = Fixture::new();
    let started = Instant::now();
    let output = capture(&mut fixture.command("graceful-descendant"), patient).unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert!(
        fixture.0.join("graceful").exists(),
        "the descendant was killed before its SIGTERM handler finished"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    fixture.assert_reaped("parent");
    fixture.assert_reaped("descendant");
}

/// A member of the group that has ended on SIGTERM but that its parent, a
/// process outside the group, has not reaped yet still counts: the group is
/// gone only once it is reaped, and the cleanup checks that the group is
/// gone after reaping the leader. Going on at the first look that found no
/// running member turned the command's own failure into a failed cleanup.
#[test]
fn an_ended_member_its_parent_has_not_reaped_yet_still_holds_the_group() {
    let patient = Policy {
        timeout: Duration::from_secs(5),
        terminate_grace: Duration::from_secs(4),
        ..policy()
    };
    let fixture = Fixture::new();
    let started = Instant::now();
    let output = capture(&mut fixture.command("late-reaper"), patient)
        .expect("the command's own failure is reported");
    assert_eq!(output.status.code(), Some(7));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    fixture.assert_reaped("parent");
    fixture.assert_reaped("descendant");
}

/// A member of a failed command's group that the cleanup cannot get rid of
/// within its bounds fails the command with a result of its own, which says
/// that the command may not be over. Here the member ended on SIGTERM but
/// its parent, a process outside the group, does not reap it in time; in
/// production it is more likely a task that SIGKILL cannot end, `mount`,
/// `umount`, `vgchange` or `blkid` in an uninterruptible wait on an NBD
/// device nobody serves, which can still take effect afterwards. The
/// cleanup must neither wait for it without bound nor report the command's
/// own exit status as if the group were gone.
#[test]
fn a_group_member_the_cleanup_cannot_reap_fails_the_command_as_unfinished() {
    let patient = Policy {
        timeout: Duration::from_secs(5),
        ..policy()
    };
    let fixture = Fixture::new();
    let started = Instant::now();
    let error = capture(&mut fixture.command("unreaped-member"), patient)
        .expect_err("a group that is still there is not a finished command");
    assert_eq!(error.kind(), io::ErrorKind::Other, "{error}");
    assert_eq!(error.to_string(), CLEANUP_UNFINISHED);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the cleanup waited for the member: {:?}",
        started.elapsed()
    );
    fixture.assert_reaped("parent");
    // The member is still there, a zombie in the command's group whose
    // parent is the reaper. Ending the reaper hands both to this process,
    // the child subreaper of everything its commands leave.
    let member = fixture.pid("descendant");
    assert_eq!(unsafe { libc::kill(member, 0) }, 0, "the member is gone");
    let reaper = fixture.pid("reaper");
    unsafe {
        libc::kill(reaper, libc::SIGKILL);
        assert_eq!(libc::waitpid(reaper, std::ptr::null_mut(), 0), reaper);
        assert_eq!(libc::waitpid(member, std::ptr::null_mut(), 0), member);
    }
    fixture.assert_reaped("descendant");
    // Its pid may be reused now: the fixture's drop must not signal it.
    std::fs::remove_file(fixture.0.join("descendant")).unwrap();

    // The reap bound itself: a member that SIGKILL does not end keeps every
    // look at the group from finding it gone until the bound has passed. A
    // zero bound stands for it here, after the first look.
    let unbounded = Policy {
        reap_timeout: Duration::ZERO,
        ..patient
    };
    let error = capture(&mut fixture_failure(), unbounded)
        .expect_err("a cleanup out of time is not a finished command");
    assert_eq!(error.to_string(), CLEANUP_UNFINISHED);
}

/// A process's group is read from its `/proc` status line, whose command
/// name can hold parentheses and spaces of its own.
#[test]
fn a_process_group_is_read_after_the_last_parenthesis_of_the_name() {
    assert_eq!(
        state_parent_and_group(b"4242 (a) b (c)) Z 1 77 77 0 -1 4194560 0\n"),
        Some((b'Z', 1, 77))
    );
    assert_eq!(
        state_parent_and_group(b"7 (sh) S 1 7 7 0"),
        Some((b'S', 1, 7))
    );
    for unreadable in [
        &b"7 sh S 1 7"[..],
        b"7 (sh) S 1",
        b"7 (sh) SS 1 7",
        b"7 (sh) S 1 x",
        b"7 (sh) S x 7",
    ] {
        assert_eq!(state_parent_and_group(unreadable), None);
    }
    let own = std::fs::read("/proc/self/stat").unwrap();
    assert_eq!(
        state_parent_and_group(&own).map(|(_, parent, group)| (parent, group)),
        Some(unsafe { (libc::getppid(), libc::getpgrp()) })
    );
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
            std::thread::sleep(HANG);
        }
        "stdout" => io::stdout().write_all(&vec![b'x'; 70 * 1024]).unwrap(),
        "stderr" => io::stderr().write_all(&vec![b'x'; 70 * 1024]).unwrap(),
        "descendant" | "daemon" => {
            let mut descendant = Command::new("/bin/sleep");
            descendant
                .arg(HANG.as_secs().to_string())
                .stdin(Stdio::null());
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
        "graceful-descendant" => {
            // A member of the group that outlives the leader and ends on
            // SIGTERM only after a moment: its handler runs another process.
            let mut descendant = Command::new("/bin/sh");
            descendant
                .args([
                    "-c",
                    "trap 'sleep 0.2; : > \"$MAKI_COMMAND_FIXTURE_DIR/graceful\"; exit 0' TERM; \
                     : > \"$MAKI_COMMAND_FIXTURE_DIR/ready\"; \
                     while :; do sleep 0.05; done",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[allow(clippy::zombie_processes)]
            let child = descendant.spawn().unwrap();
            std::fs::write(directory.join("descendant"), child.id().to_string()).unwrap();
            // Only once its handler is installed does SIGTERM test the grace.
            let waited = Instant::now();
            while !directory.join("ready").exists() {
                assert!(waited.elapsed() < Duration::from_secs(3));
                std::thread::sleep(Duration::from_millis(5));
            }
            std::process::exit(7);
        }
        "late-reaper" | "unreaped-member" => {
            // A reaper in a group of its own starts a member of this group
            // that ends at once on SIGTERM, and reaps it only a second later,
            // or, for the second scenario, long after any cleanup has given
            // up on it.
            let reap_after = if scenario == "late-reaper" { 1 } else { 3 };
            let mut reaper = Command::new(std::env::current_exe().unwrap());
            reaper
                .args([
                    "--exact",
                    "exec::command_tests::child_fixture",
                    "--ignored",
                    "--nocapture",
                ])
                .env("MAKI_COMMAND_SCENARIO", "reaper")
                .env("MAKI_COMMAND_GROUP", std::process::id().to_string())
                .env("MAKI_COMMAND_REAP_AFTER", reap_after.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0);
            #[allow(clippy::zombie_processes)]
            let _reaper = reaper.spawn().unwrap();
            let waited = Instant::now();
            while !directory.join("ready").exists() {
                assert!(waited.elapsed() < Duration::from_secs(3));
                std::thread::sleep(Duration::from_millis(5));
            }
            std::process::exit(7);
        }
        "reaper" => {
            let group: i32 = std::env::var("MAKI_COMMAND_GROUP")
                .unwrap()
                .parse()
                .unwrap();
            let reap_after: u64 = std::env::var("MAKI_COMMAND_REAP_AFTER")
                .unwrap()
                .parse()
                .unwrap();
            // The reaper overwrote "parent"; the leader is the one to check.
            std::fs::write(directory.join("parent"), group.to_string()).unwrap();
            std::fs::write(directory.join("reaper"), std::process::id().to_string()).unwrap();
            let mut member = Command::new("/bin/sh");
            member
                .args([
                    "-c",
                    "trap 'exit 0' TERM; : > \"$MAKI_COMMAND_FIXTURE_DIR/ready\"; \
                     while :; do sleep 0.05; done",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(group);
            let mut member = member.spawn().unwrap();
            std::fs::write(directory.join("descendant"), member.id().to_string()).unwrap();
            std::thread::sleep(Duration::from_secs(reap_after));
            member.wait().unwrap();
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
