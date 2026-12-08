#!/usr/bin/env python3
"""Run the test targets that need root as root, from an unprivileged build.

Some regression tests give a fixture to another user, run a binary as the
daemon user, enter a private mount or network namespace, set the immutable
flag or connect a kernel NBD device.
Without root they print why they are skipped and pass, so the ordinary
workspace run says nothing about the behaviour they protect. ROOT_TARGETS
names every test target with such a case;
scripts/test_root_tests_validation.py fails for a target that probes its
privilege and is neither listed here nor classified there.

Usage: run_root_tests.py [--open-build-tree] <cargo test options> [-- <harness arguments>]

The cargo options select what is compiled, as for `cargo test`. Give the
ones of the unprivileged run (`--workspace --locked` in CI) and nothing is
rebuilt. Cargo always runs as the calling user; only the listed test
executables run as root, directly when the caller is root and through
`sudo -n` otherwise. There is no unprivileged fallback: without root the
run fails before anything is compiled.

Each executable starts in its package directory with a minimal environment
(PATH, the Rust runtime library directories, the harness settings and the MAKI_TEST_REQUIRE_* switches that
turn a missing second filesystem, nbdkit, NBD headers, kernel NBD, IPv6
loopback address, seccomp filter or hole punching from a skip into a
failure) and a scratch TMPDIR under /tmp that other users can
search (the fixtures hand files to uid 65534) and that is removed as root
afterwards. Some of
the targets run a built binary (`maki`, `maki-check`) as that user, so other
users must be able to reach the built executables. A directory in the way
(a 0750 home directory) fails the run; --open-build-tree adds search
permission for others to such directories for the duration of the run.

Anything a test still reports as skipped is listed at the end. A test that
reports it needs root although it ran as root fails the run, and so does an
execution that selects no runnable tests. It also rejects an entry owned
by root left in the checkout or the build tree, which later
unprivileged steps and the build cache could not replace.
"""

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parent.parent
OWN_OPTION = "--open-build-tree"
# Other users can search /tmp; some fixtures hard-code it as well.
SCRATCH_PARENT = "/tmp"

# Source file of every test target with a case that skips without root.
ROOT_TARGETS = (
    # Files and directories root creates for, or refuses to take from, the
    # daemon user (uid 65534); the three under bins/ also run the built
    # binary as that user.
    "bins/maki-check/tests/review_root_created_ownership.rs",
    "bins/maki/tests/review_local_witness_owner.rs",
    "bins/maki/tests/review_root_created_ownership.rs",
    "crates/maki-backing/tests/review_local_witness_owner.rs",
    "crates/maki-backing/tests/review_root_created_ownership.rs",
    # "Owned by another user" refusals: the fixture is given away with chown.
    "bins/maki-benchmark/tests/review_volume_config_file.rs",
    "bins/maki-witness/tests/review_config_owner.rs",
    "bins/maki-witness/tests/review_state_owner.rs",
    "bins/maki/tests/review_volume_config_file.rs",
    "crates/maki-backing/tests/review_witness_state_owner.rs",
    "crates/maki-crypto-http/tests/review_tls_files.rs",
    "crates/maki-crypto-local/tests/review_secret_file_owner.rs",
    "crates/maki-nbdkit/tests/review_volume_config_file.rs",
    "crates/maki-witness/tests/review_tls_key_owner.rs",
    # A root-run takeover killed at its fchown, then attaches and GC as the
    # daemon user (the test re-executes itself as uid 65534).
    "crates/maki-backing/tests/review_remote_gc_unreadable.rs",
    # What a root-run local creation leaves when it is killed at its fchown,
    # continued or refused by the daemon user's creation (re-executed as uid
    # 65534).
    "crates/maki-backing/tests/review_root_staged_marker.rs",
    # The explanation a refused start as uid 65534 gives (the helper the
    # targets above start their commands as that user with).
    "crates/maki-backing/tests/review_other_user_spawn.rs",
    # A private mount namespace (and a cgroup for the memory budget), a
    # read-only bind mount, the immutable flag.
    "bins/maki-check/tests/review_read_only_backing.rs",
    "bins/maki/tests/review_read_only_backing.rs",
    "crates/maki-backing/tests/review_restore_read_only_source.rs",
    "crates/maki-nbdkit/tests/review_memory_budget_mount_table.rs",
    "crates/maki-nbdkit/tests/review_memory_budget_mountinfo.rs",
    "crates/maki-privileged/tests/review_mountinfo_bytes.rs",
    "crates/maki-privileged/tests/review_mountinfo_empty_source.rs",
    # Unit tests: connect_tests.rs gives a thread a private network
    # namespace whose packet filter drops the SYNs sent to one loopback
    # address, a route that drops packets.
    "crates/maki-crypto-http/src/lib.rs",
    # The helper's own NBD connect and disconnect through the kernel's nbd
    # netlink family, which requires CAP_SYS_ADMIN (and the nbd module).
    "crates/maki-privileged/tests/review_nbd_kernel.rs",
    # Unit tests: workload_verify_tests.rs gives the sentinel to uid 65534;
    # the witness tests in maki-backing check root's owner rules for the
    # temporary anchor record (owners are recorded, not applied), and
    # root_directory_tests.rs opens a root below immutable ancestors.
    "crates/maki-backing/src/lib.rs",
    "crates/maki-privileged/src/lib.rs",
)

# What a test prints when it leaves part of its work out, and the subset
# that blames missing root. `--show-output` prints a passing test's output
# below a header naming the test.
SKIP_NOTICE = re.compile(r"\bskip(?:s|ped|ping)?\b", re.IGNORECASE)
NEEDS_ROOT = re.compile(r"\bneeds? root\b", re.IGNORECASE)
TEST_RESULT = re.compile(r"^test result: (?:ok|FAILED)\. ([0-9]+) passed; ([0-9]+) failed\b")
ANSI_COLOR = re.compile(r"\x1b\[[0-9;]*m")
OUTPUT_HEADER = re.compile(r"^---- (\S+) stdout ----$")


def fail(message):
    print(f"run_root_tests.py: {message}", file=sys.stderr)
    return 1


def compiled(lines):
    """Test executables by source file, and ordinary binaries; preserve diagnostics."""
    tests, binaries = {}, []
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            print(line, end="", file=sys.stderr)
            continue
        if not isinstance(event, dict):
            continue
        if event.get("reason") == "compiler-message":
            rendered = event.get("message", {}).get("rendered")
            if rendered:
                print(rendered, end="", file=sys.stderr)
        executable = event.get("executable")
        if event.get("reason") != "compiler-artifact" or not executable:
            continue
        target = event.get("target", {})
        if event.get("profile", {}).get("test") is True:
            source = Path(target.get("src_path") or "")
            manifest = event.get("manifest_path")
            if manifest and source.is_absolute() and source.resolve().is_relative_to(ROOT):
                name = source.resolve().relative_to(ROOT).as_posix()
                tests[name] = (Path(executable), Path(manifest).resolve().parent)
        elif "bin" in target.get("kind", []):
            binaries.append(Path(executable))
    return tests, binaries


def target_libdirs(cargo, arguments, scratch):
    """Ask Cargo's configured compiler for the standard libraries of its build target."""
    # Keep the probe independent of workspace packages and build outputs.
    # Running Cargo in ROOT preserves its config discovery and rustup overrides.
    probe = scratch / "toolchain"
    probe.mkdir(mode=0o700)
    manifest = probe / "Cargo.toml"
    manifest.write_text('[workspace]\n[package]\nname = "maki-root-libdir"\n'
                        'version = "0.0.0"\nedition = "2021"\n[lib]\npath = "lib.rs"\n')
    (probe / "lib.rs").touch()
    options = []
    for index, value in enumerate(arguments):
        if value in ("--target", "--config"):
            options.extend((value, arguments[index + 1]))
        elif value.startswith(("--target=", "--config=")):
            options.append(value)
    result = subprocess.run([cargo, "rustc", "--offline", "--quiet", "--lib", "--manifest-path",
                             str(manifest), *options, "--", "--print", "target-libdir"],
                            cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True,
                            env=dict(os.environ, CARGO_TARGET_DIR=str(probe / "target"),
                                     CARGO_BUILD_BUILD_DIR=str(probe / "build")))
    directories = [Path(line) for line in result.stdout.splitlines() if line]
    if not directories or not all(path.is_absolute() and path.is_dir() for path in directories):
        raise ValueError("Cargo did not report a target library directory")
    return directories


def root_command():
    """The prefix that starts a command as root, or None where there is none."""
    if os.geteuid() == 0:
        return []
    try:
        probe = subprocess.run(["sudo", "-n", "id", "-u"], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True)
    except OSError:
        return None
    if probe.returncode != 0 or probe.stdout.strip() != "0":
        return None
    return ["sudo", "-n"]


def closed_to_others(paths):
    """Entries among `paths` and the directories above them that others cannot search or run."""
    closed = []
    for path in paths:
        path = Path(path).resolve()
        for entry in (*reversed(path.parents), path):
            if not os.stat(entry).st_mode & stat.S_IXOTH and entry not in closed:
                closed.append(entry)
    return closed


def build_tree(executables):
    """Cargo's target directories holding `executables`: it tags them with CACHEDIR.TAG."""
    trees = set()
    for executable in executables:
        parents = Path(executable).resolve().parents
        trees.add(next((parent for parent in parents if (parent / "CACHEDIR.TAG").is_file()),
                       parents[0]))
    return trees


def owned_by(uid, trees):
    """Every entry below `trees` (and the trees themselves) that `uid` owns."""
    found = set()
    for tree in trees:
        if os.lstat(tree).st_uid == uid:
            found.add(str(tree))
        for directory, directories, files in os.walk(tree):
            for name in (*directories, *files):
                path = os.path.join(directory, name)
                try:
                    if os.lstat(path).st_uid == uid:
                        found.add(path)
                except FileNotFoundError:
                    pass
    return found


def harness_count(line):
    """Executed cases in a plain, terse, JSON or JUnit libtest result."""
    summary = TEST_RESULT.match(ANSI_COLOR.sub("", line))
    if summary:
        return int(summary[1]) + int(summary[2])
    if line.startswith("{"):
        try:
            event = json.loads(line)
        except ValueError:
            return None
        if isinstance(event, dict) and event.get("type") == "suite" and event.get("event") in ("ok", "failed"):
            if all(type(event.get(key)) is int and event[key] >= 0 for key in ("passed", "failed")):
                return event["passed"] + event["failed"]
    if line.startswith("<?xml") or line.startswith("<testsuites>") or line.startswith("<testsuite "):
        # Test output can span lines. All counts are in the suite's opening tag.
        tag = re.search(r"<testsuite\s[^>]+>", line)
        if tag:
            try:
                suite = ElementTree.fromstring(tag[0][:-1] + "/>")
                return int(suite.attrib["tests"]) - int(suite.attrib["skipped"])
            except (ElementTree.ParseError, ValueError, KeyError):
                pass
    return None


def run_target(command, directory):
    """Run one test executable, forward its output, return its status, skip notices and executed count."""
    notices, test, executed = [], None, None
    live_output = any(arg in ("--nocapture", "--no-capture") for arg in command)
    output_format = next((arg.partition("=")[2] if "=" in arg else command[i + 1]
                          for i, arg in enumerate(command)
                          if arg.startswith("--format=") or (arg == "--format" and i + 1 < len(command))), None)
    xml = None
    xml_failed = False

    def inspect_output(name, output):
        for message in output.splitlines():
            if SKIP_NOTICE.search(message) or NEEDS_ROOT.search(message):
                notices.append(f"{name}: {message.strip()}")

    with subprocess.Popen(command, cwd=directory, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                          encoding="utf-8", errors="replace") as process:
        for line in process.stdout:
            print(line, end="", flush=True)
            count = harness_count(line) if output_format != "junit" else None
            if count is not None:
                executed = count
            if output_format == "json" and line.startswith("{"):
                try:
                    event = json.loads(line)
                except ValueError:
                    event = None
                if isinstance(event, dict) and event.get("type") == "test":
                    output = event.get("stdout")
                    if isinstance(output, str):
                        inspect_output(event.get("name", "?"), output)
                    continue
                if isinstance(event, dict) and event.get("type") == "suite":
                    continue
            if output_format == "junit" and xml is None:
                # With --nocapture libtest writes the declaration before running
                # the tests, then emits the document after their live output.
                if line.startswith("<?xml "):
                    line = line.partition("?>")[2]
                if live_output and "<testsuites>" in line and not line.startswith("<testsuites>"):
                    prefix, opening, rest = line.partition("<testsuites>")
                    if SKIP_NOTICE.search(prefix) or NEEDS_ROOT.search(prefix):
                        notices.append(prefix.strip())
                    line = opening + rest
            if output_format == "junit" and not xml_failed and (
                    xml is not None or line.lstrip().startswith(("<testsuites", "<testsuite "))):
                # Captured output can span lines and contain XML escaping or CDATA.
                try:
                    if xml is None:
                        xml = ElementTree.XMLPullParser(events=("end",))
                    xml.feed(line)
                    for _, element in xml.read_events():
                        if element.tag == "testcase":
                            for tag in ("system-out", "system-err", "failure", "error"):
                                inspect_output(element.get("name", "?"), element.findtext(tag) or "")
                            element.clear()
                        elif element.tag == "testsuite":
                            executed = (executed or 0) + int(element.attrib["tests"]) - int(element.attrib["skipped"])
                    continue
                except (ElementTree.ParseError, ValueError, KeyError):
                    xml_failed = True
            header = OUTPUT_HEADER.match(line)
            if header:
                test = header.group(1)
            elif line.rstrip() in ("successes:", "failures:"):
                test = None  # the list of test names that follows is not output
            elif test and (SKIP_NOTICE.search(line) or NEEDS_ROOT.search(line)):
                notices.append(f"{test}: {line.strip()}")
            elif live_output:
                # Uncaptured output can share a line with libtest's status prefix.
                message = re.sub(r"^test \S+ \.\.\. ", "", line).strip()
                if not re.match(r"^test result:|^test \S+ \.\.\.", message) and (
                        SKIP_NOTICE.search(message) or NEEDS_ROOT.search(message)):
                    notices.append(message)
        if output_format == "junit":
            try:
                if xml is not None and not xml_failed:
                    xml.close()
                else:
                    executed = None
            except ElementTree.ParseError:
                executed = None
        return process.wait(), notices, executed


def run(arguments):
    if not sys.platform.startswith("linux"):
        return fail("the root-only test targets are Linux-only")
    arguments = list(arguments)
    open_build_tree = OWN_OPTION in arguments
    arguments = [argument for argument in arguments if argument != OWN_OPTION]
    separator = arguments.index("--") if "--" in arguments else len(arguments)
    cargo_arguments, harness_arguments = arguments[:separator], arguments[separator + 1:]
    if any(arg == "--no-run" or arg.startswith("--message-format") for arg in cargo_arguments):
        return fail("--no-run and --message-format are set by this script")
    sudo = root_command()
    if sudo is None:
        return fail("these tests skip without root, so they are not run without it: "
                    "run as root or as a user `sudo -n` accepts without a password")

    compile_command = [os.environ.get("CARGO", "cargo"), "test", *cargo_arguments,
                       "--no-run", "--message-format=json"]
    with subprocess.Popen(compile_command, cwd=ROOT, stdout=subprocess.PIPE, text=True,
                          encoding="utf-8", errors="replace") as compiler:
        tests, binaries = compiled(compiler.stdout)
        status = compiler.wait()
    if status:
        return status
    missing = [target for target in ROOT_TARGETS if target not in tests]
    if missing:
        return fail("this compilation does not build every root-only test target "
                    "(select the workspace): " + ", ".join(missing))

    executables = [*binaries, *(tests[target][0] for target in ROOT_TARGETS)]
    scratch = Path(tempfile.mkdtemp(prefix="maki-root-tests-", dir=SCRATCH_PARENT))
    scratch.chmod(0o755)
    opened, failed, skipped, left = [], [], [], []
    counts = []
    passed = 0
    reporting_only = any(arg in ("--list", "--help", "-h") for arg in harness_arguments)
    try:
        closed = closed_to_others([scratch, *executables])
        if closed and not open_build_tree:
            return fail("the fixture users cannot reach the scratch directory or the built "
                        "executables; closed to other users: " + ", ".join(map(str, closed))
                        + f" (chmod o+x them, or pass {OWN_OPTION} to do so for this run)")
        for entry in closed:
            mode = stat.S_IMODE(os.stat(entry).st_mode)
            if subprocess.call([*sudo, "chmod", "o+x", "--", str(entry)]):
                return fail(f"cannot open {entry} to other users")
            opened.append((entry, mode))

        # Compare ownership only for a caller who is not root itself.
        trees = set()
        if sudo:
            trees = {ROOT, *build_tree(executables)}
            trees = {tree for tree in trees if not any(other in tree.parents for other in trees)}
        before = owned_by(0, trees)
        environment = [f"PATH={os.environ.get('PATH', os.defpath)}", f"TMPDIR={scratch}"]
        environment += [f"{name}={os.environ[name]}"
                        for name in ("RUST_BACKTRACE", "RUST_TEST_THREADS",
                                     "MAKI_TEST_REQUIRE_OTHER_FILESYSTEM",
                                     "MAKI_TEST_REQUIRE_NBD", "MAKI_TEST_REQUIRE_NBDKIT",
                                     "MAKI_TEST_REQUIRE_NBD_HEADERS", "MAKI_TEST_REQUIRE_IPV6",
                                     "MAKI_TEST_REQUIRE_SECCOMP",
                                     "MAKI_TEST_REQUIRE_PUNCH_HOLE")
                        if name in os.environ]
        try:
            libdirs = target_libdirs(compile_command[0], cargo_arguments, scratch)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            return fail(f"cannot resolve the Rust runtime libraries: {error}")
        for target in ROOT_TARGETS:
            executable, package = tests[target]
            library_path = os.pathsep.join(map(str, [executable.parent, executable.parent.parent, *libdirs]))
            print(f"\nroot: {target}", flush=True)
            status, notices, executed = run_target(
                [*sudo, "env", "-i", *environment, f"CARGO_MANIFEST_DIR={package}",
                 f"LD_LIBRARY_PATH={library_path}", str(executable), "--show-output", *harness_arguments], package)
            counts.append(executed)
            if status:
                failed.append(target)
            elif executed:
                passed += 1
            skipped += [f"{target}: {notice}" for notice in notices]
        left = sorted(owned_by(0, trees) - before)
    finally:
        restored = [subprocess.call([*sudo, "chmod", f"{mode:o}", "--", str(entry)])
                    for entry, mode in reversed(opened)]
        removal = subprocess.call([*sudo, "rm", "-rf", "--", str(scratch)])

    if None in counts:
        # Listing tests and printing help do not execute any cases.
        print(f"\nroot-only targets: {len(counts) - len(failed)} of {len(counts)} exited successfully",
              flush=True)
    else:
        print(f"\nroot-only tests: {passed} of {len(counts)} targets passed as root "
              f"({sum(counts)} tests ran)", flush=True)
    print("still reported as skipped (see docs/testing.md):\n  "
          + "\n  ".join(skipped or ["nothing"]), flush=True)
    status = 0
    if None in counts and not failed and not reporting_only:
        status = fail("a root test target printed no libtest result")
    elif not reporting_only and not any(counts):
        status = fail("no test ran as root; check the harness filter and ignored tests")
    if failed:
        status = fail("failed as root: " + ", ".join(failed))
    unprivileged = [notice for notice in skipped if NEEDS_ROOT.search(notice)]
    if unprivileged:
        status = fail("ran as root, but a test reports that it needs root:\n  "
                      + "\n  ".join(unprivileged))
    if left:
        status = fail("the root run left entries owned by root, which later unprivileged "
                      "steps and the build cache cannot replace:\n  " + "\n  ".join(left[:20]))
    if removal or any(restored):
        status = fail(f"could not remove the scratch directory {scratch} or restore the "
                      "modes of " + ", ".join(str(entry) for entry, _ in opened))
    return status


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
