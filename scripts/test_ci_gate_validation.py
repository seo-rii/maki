"""The scheduled job must run every ignored release gate to completion, the
pull-request job every script test module, the RHEL 9 job the packaged
build, the native suites and the RPM in a RHEL 9 userspace, the kernel
lifecycle job a whole attachment and the documented quick start on the
runner's kernel, the booted-host jobs the guides and the privileged runner in
booted Debian 12 and EL9 guests, the fuzz job every fuzz target from its
committed seeds, the big-endian job the replay of those seeds on s390x, the
fuzz qualification workflow the CPU-hours of SPEC §56 per target, recorded,
and the workspace manifest the baseline toolchain the jobs pin."""

import fnmatch
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
FUZZ_MANIFEST = ROOT / "fuzz" / "Cargo.toml"
FUZZ_STEP = "run every fuzz target from its seeds"
QUALIFICATION = ROOT / ".github" / "workflows" / "fuzz-qualification.yml"
CAMPAIGN = ROOT / "scripts" / "fuzz_campaign.py"
WITNESS_MANIFEST = ROOT / "crates" / "maki-witness" / "Cargo.toml"
ETCD_GATE = ROOT / "crates" / "maki-witness" / "tests" / "etcd_ha.rs"
ETCD_CFG = '#[cfg(all(unix, feature = "etcd-qualification"))]'
DAEMON = ROOT / "crates" / "maki-nbdkit" / "src" / "daemon.rs"
PLUGIN_STEP = "nbdkit plugin build (cdylib + plugin_init symbol)"
BYTECODE_STEP = "Python suites leave no bytecode in the checkout (Linux)"
LINT_STEP = "Python lint (Linux)"
LINT_CONFIG = ROOT / "ruff.toml"
LINT_REQUIREMENTS = ROOT / "scripts" / "lint-requirements.txt"
FAKE_STEP = 'release build refuses provider = "fake"'
KERNEL_RUNNER_STEP = "attach lifecycle through the privileged runner"
QUICKSTART_STEP = "documented quick start on the installed package"
STOPPED_STEP = "documented quick start stopped once and continued from its record"
TOGETHER_STEP = "several volumes stopping together on the installed package"
RUNNER = ROOT / "scripts" / "privileged-linux-validation.sh"
# What the kernel-lifecycle job requires after each quick start and the stop
# together: nothing of the named volumes' attachments left.
LEFTOVER_CHECK = "scripts/no-attachment-left.sh"
# What `maki volume create` prints for provider = "fake" without the feature.
FAKE_REFUSAL = ('error: config invalid: provider "fake" is not compiled into this build '
                "(feature `fake-provider`); it is a test-only, non-cryptographic provider")

NM = r'''#!/usr/bin/env python3
import json
import os
import sys
arguments = sys.argv[1:]
if "-D" not in arguments or arguments[-1] != "target/release/libmaki_nbdkit.so":
    sys.exit("fixture: unexpected nm arguments: " + " ".join(arguments))
for kind, name in json.loads(os.environ["NM_SYMBOLS"]):
    if kind == "U":
        if "--defined-only" not in arguments:
            print(" " * 16 + " U " + name)
    else:
        print("0000000000012340 " + kind + " " + name)
'''

MAKI = r'''#!/usr/bin/env python3
import json
import os
import pathlib
import sys
import tomllib
arguments = sys.argv[1:]
if len(arguments) != 3 or arguments[:2] != ["volume", "create"]:
    sys.exit("fixture: unexpected maki arguments: " + " ".join(arguments))
config = tomllib.loads(pathlib.Path(arguments[2]).read_text())
pathlib.Path(os.environ["OBSERVED"]).write_text(json.dumps(config))
mode = os.environ["MAKI_MODE"]
if mode in ("accepted", "refused-after-writing"):
    root = pathlib.Path(config["backing"]["root"])
    root.mkdir(parents=True)
    (root / "superblock.a").write_bytes(b"fixture")
if mode == "accepted":
    print("created volume fakevol (provider fake)")
    sys.exit(0)
print({"refused": os.environ["FAKE_REFUSAL"],
       "refused-after-writing": os.environ["FAKE_REFUSAL"],
       "schema": "error: config invalid: volume.device_block_size must be a power of two",
       "parse": "error: config parse error: unknown field at line 3, column 1",
       "io": "error: Permission denied (os error 13)"}[mode], file=sys.stderr)
sys.exit(1)
'''


def campaign():
    """scripts/fuzz_campaign.py, which plans and records the fuzz qualification."""
    spec = importlib.util.spec_from_file_location("fuzz_campaign", CAMPAIGN)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def step_script(name, workflow=WORKFLOW):
    """The `run` block of a workflow step, as the runner's shell receives it."""
    step = workflow.read_text().split(f"      - name: {name}\n", 1)[1]
    run = re.search(r"(?m)^        run: \|\n((?:          .*\n)+)", step)
    assert run is not None, f"{name} must have an executable shell block"
    return "".join(line[10:] + "\n" for line in run.group(1).splitlines())


def run_step(name, root, environment, replacements=()):
    script = step_script(name)
    for old, new in replacements:
        script = script.replace(old, new)
    binary = root / "bin"
    binary.mkdir(exist_ok=True)
    cargo = binary / "cargo"
    cargo.write_text("#!/bin/sh\nexit 0\n")
    cargo.chmod(0o700)
    environment = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"],
                       **environment)
    # A `run` step without `shell:` executes as `bash -e {0}` on Linux runners.
    return subprocess.run(["bash", "-e", "-c", script], cwd=root, env=environment,
                          capture_output=True, text=True, timeout=10)


class ReleaseGateContract(unittest.TestCase):
    def test_each_nbdkit_header_is_checked_once(self):
        # The pr job's workspace suite runs review_abi.rs against Ubuntu's
        # nbdkit-plugin.h with the baseline toolchain, failing without the
        # header or a C compiler, and rhel9 runs it against EL9's. A
        # nightly step against Ubuntu's header again proved nothing more.
        pr = jobs()["pr"]
        self.assertIn("nbdkit-plugin-dev", pr)
        self.assertIn("test -f /usr/include/nbdkit-plugin.h\n", pr)
        self.assertIn("run: python scripts/run_cargo_tests.py --workspace --locked --no-fail-fast\n", pr)
        self.assertNotRegex(pr, r"(?m)^    if:")
        self.assertRegex(WORKFLOW.read_text(), r'(?m)^  MAKI_TEST_REQUIRE_NBD_HEADERS: "1"$')
        self.assertIn("--test review_abi", jobs()["rhel9"])
        for name, body in jobs().items():
            if name != "rhel9":
                with self.subTest(job=name):
                    self.assertNotIn("--test review_abi", body)

    def test_nightly_does_not_stop_at_the_first_failing_gate_binary(self):
        command = gate_command()
        self.assertEqual(command[:6], ["cargo", "test", "--workspace", "--release",
                                       "--locked", "--no-fail-fast"])
        # Every ignored test of the listed binaries runs: no name filter.
        self.assertEqual(command[command.index("--"):], ["--", "--ignored"])

    def test_nightly_links_exactly_the_test_binaries_that_hold_ignored_tests(self):
        # Linking every test binary of the workspace again in release (about
        # 500) to run the few that hold ignored tests cost most of the job,
        # so it names those binaries. A name filter once dropped gates
        # silently; this list cannot: a new ignored test outside it fails
        # here, and a listed binary that no longer exists fails cargo.
        # `--workspace` keeps the features unified as in the default suite.
        found, unmapped = ignored_test_targets()
        self.assertEqual(unmapped, [], "ignored tests outside a test target this "
                         "check can name; list them as gates or as fixtures here")
        command = gate_command()
        listed = [command[i + 1] for i, word in enumerate(command[:command.index("--")])
                  if word == "--test"]
        self.assertEqual(len(listed), len(set(listed)))
        self.assertEqual(sorted(listed), sorted(found))
        self.assertGreaterEqual(len(listed), 14)
        # Only test targets: no `--lib`, `--bins`, `--tests` or `--all-targets`
        # widening the build back to every binary.
        self.assertEqual([word for word in command[:command.index("--")]
                          if word.startswith("--") and word not in (
                              "--workspace", "--release", "--locked", "--no-fail-fast",
                              "--test")], [])

    def test_a_scheduled_run_moves_the_randomized_gates_to_seeds_of_its_own(self):
        # Fixed seed ranges re-ran the same sequential schedules every night.
        # A scheduled run sets a base a million seeds past the last run's;
        # every other run (dispatch, integration pull request) keeps the
        # committed seeds the coverage floors were measured on.
        step = dict(steps(jobs()["nightly-gates"]))[GATE_STEP]
        self.assertIn(
            "        env:\n          MAKI_SWEEP_SEED_BASE: ${{ github.event_name == 'schedule'"
            " && format('{0}000000', github.run_number) || '0' }}\n", step)
        # A gate that reads the base must run fewer seeds than the stride, or
        # two nights' ranges overlap.
        gates = sorted((ROOT / "crates").glob("*/tests/*.rs"))
        counts = []
        for path in gates:
            for count in re.findall(r"seeds::gate\(([\d_]+)\)", path.read_text(encoding="utf-8")):
                counts.append((path.name, int(count.replace("_", ""))))
        self.assertGreaterEqual(len(counts), 14, counts)
        self.assertLess(max(count for _, count in counts), 1_000_000, counts)

    def test_the_core_gates_also_run_with_the_debug_sanitizers(self):
        # The overlay, journal and volume sanitizers are compiled only with
        # debug assertions, which the release profile turns off, so the
        # release gates run the long sweeps without them. Every maki-core
        # binary that holds an ignored test runs again under a profile that
        # is the release profile with debug assertions on.
        command = gate_command(SANITIZER_GATE_STEP)
        self.assertEqual(command[:7], ["cargo", "test", "--workspace", "--profile",
                                       SANITIZER_PROFILE, "--locked", "--no-fail-fast"])
        self.assertEqual(command[command.index("--"):], ["--", "--ignored"])
        listed = [command[i + 1] for i, word in enumerate(command[:command.index("--")])
                  if word == "--test"]
        self.assertEqual(len(listed), len(set(listed)))
        found, _ = ignored_test_targets(members=["crates/maki-core"])
        self.assertEqual(sorted(listed), sorted(found))
        self.assertGreaterEqual(len(listed), 8)
        self.assertEqual([word for word in command[:command.index("--")]
                          if word.startswith("--") and word not in (
                              "--workspace", "--profile", "--locked", "--no-fail-fast",
                              "--test")], [])
        # It runs after a failing release gate as well.
        step = dict(steps(jobs()["nightly-gates"]))[SANITIZER_GATE_STEP]
        self.assertEqual(step_condition(step), NOT_CANCELLED)

    def test_the_sanitizer_profile_is_release_with_debug_assertions(self):
        import tomllib
        profiles = tomllib.loads((ROOT / "Cargo.toml").read_text())["profile"]
        profile = profiles[SANITIZER_PROFILE]
        # Only what makes it the release build with the checks compiled in:
        # the release overflow checks and line tables come by inheritance.
        self.assertEqual({key: value for key, value in profile.items() if key != "package"},
                         {"inherits": "release", "debug-assertions": True})
        # Dependencies stay as release ships them; no override reaches a
        # workspace crate.
        self.assertEqual(profile.get("package", {}), {"*": {"debug-assertions": False}})

    def test_the_gate_target_discovery_sees_every_form_of_ignore(self):
        for text, ignored in (
            ("#[test]\n#[ignore]\nfn gate() {}\n", True),
            ('#[ignore = "release gate"]\n', True),
            ("#[ ignore ]\n", True),
            ('#[cfg_attr(not(feature = "x"), ignore)]\n', True),
            ('#[cfg_attr(miri, ignore = "slow")]\n', True),
            ("#[test]\nfn ignores_nothing() {}\n", False),
            ("// a test the gate job does not ignore\n", False),
        ):
            with self.subTest(text=text):
                self.assertIs(bool(IGNORE_ATTRIBUTE.search(text)), ignored)

    def test_integration_gate_opt_in_requires_a_same_repository_pull_request(self):
        workflow = WORKFLOW.read_text()
        for job in ("nightly-gates", "etcd-qualification", "fuzz"):
            match = re.search(rf"^  {job}:\n    if: ([^\n]+)", workflow, re.MULTILINE)
            self.assertIsNotNone(match)
            for event, repository, branch, enabled in (
                ("schedule", "", "", True),
                ("workflow_dispatch", "", "", True),
                ("push", "seo-rii/maki", "review/integration-test", False),
                ("pull_request", "seo-rii/maki", "review/integration-test", True),
                ("pull_request", "external/fork", "review/integration-test", False),
                ("pull_request", "seo-rii/maki", "fix/ordinary", False),
            ):
                with self.subTest(job=job, event=event, repository=repository, branch=branch):
                    expression = match.group(1)
                    values = {
                        "github.event.pull_request.head.repo.full_name": repository,
                        "github.event_name": event,
                        "github.repository": "seo-rii/maki",
                        "github.head_ref": branch,
                    }
                    for name, value in values.items():
                        expression = expression.replace(name, repr(value))
                    expression = expression.replace("||", "or").replace("&&", "and")
                    actual = eval(expression, {"__builtins__": {}}, {
                        "startsWith": lambda value, prefix: value.startswith(prefix),
                    })
                    self.assertIs(actual, enabled)

    def test_etcd_quorum_gate_is_an_opt_in_feature(self):
        # The quorum gate refuses to skip without an operator-provided etcd
        # binary, so the nightly `-- --ignored` run must not compile it.
        self.assertIn("\netcd-qualification = []\n", WITNESS_MANIFEST.read_text())
        gate = ETCD_GATE.read_text()
        self.assertIn(f"{ETCD_CFG}\nmod quorum {{", gate)
        self.assertNotIn("#[cfg(unix)]\nmod quorum", gate)

    def test_the_etcd_gates_run_one_at_a_time(self):
        # Each gate starts a three-member etcd cluster and a frontend on ports
        # it chose by binding port 0 and releasing it, so two gates started at
        # once can take each other's ports: in one of seven runs on a shared
        # host a member exited during startup.
        job = jobs()["etcd-qualification"]
        commands = [" ".join(line.split()) for line in job.splitlines()
                    if "--test etcd_ha" in line and not line.lstrip().startswith("#")]
        self.assertEqual(commands, [
            "cargo test --release --locked -p maki-witness --features etcd-qualification "
            "--test etcd_ha -- --ignored --test-threads=1"
        ])
        gate = ETCD_GATE.read_text()
        self.assertGreaterEqual(gate.count("#[ignore = \"requires verified MAKI_ETCD_BIN"), 2)


class WorkspaceRustVersion(unittest.TestCase):
    """The workspace declares the baseline toolchain the jobs pin, so an older
    Cargo refuses the build in one line and Clippy's `incompatible_msrv`
    reports, on a newer stable, a standard library API the baseline lacks."""

    @staticmethod
    def manifest():
        import tomllib
        return tomllib.loads((ROOT / "Cargo.toml").read_text())

    def test_every_pinned_baseline_toolchain_is_the_workspace_rust_version(self):
        declared = self.manifest()["workspace"]["package"].get("rust-version")
        self.assertIsNotNone(declared, "[workspace.package] declares no rust-version")
        pins = []
        for workflow in (WORKFLOW, ROOT / ".github" / "workflows" / "release.yml"):
            for line in workflow.read_text().splitlines():
                match = re.fullmatch(r"\s+toolchain: (\S+)", line)
                if match and match.group(1) != "stable" \
                        and not match.group(1).startswith("nightly-"):
                    pins.append((workflow.name, match.group(1)))
        self.assertGreater(len(pins), 0)
        for workflow, pin in pins:
            with self.subTest(workflow=workflow):
                self.assertEqual(pin, declared)

    def test_every_member_inherits_the_rust_version_and_is_not_published(self):
        import tomllib
        members = self.manifest()["workspace"]["members"]
        self.assertGreater(len(members), 0)
        for member in members:
            with self.subTest(member=member):
                package = tomllib.loads((ROOT / member / "Cargo.toml").read_text())["package"]
                for key in ("version", "edition", "license", "authors", "rust-version"):
                    self.assertEqual(package.get(key), {"workspace": True}, key)
                self.assertIs(package.get("publish"), False)


class PythonSuites(unittest.TestCase):
    def pull_request_job(self):
        """The always-on `pr` job without its comments."""
        workflow = WORKFLOW.read_text()
        job = workflow[workflow.index("\n  pr:\n"):workflow.index("\n  latest-stable:\n")]
        return "".join(line for line in job.splitlines(keepends=True)
                       if not line.lstrip().startswith("#"))

    def python_suite_runs(self):
        """Each command of the pr job that runs script tests: whether it runs
        under sudo, the skips it allows and its unittest arguments."""
        runs = []
        for line in self.pull_request_job().replace("\\\n", " ").splitlines():
            if "run_python_tests.py" not in line:
                continue
            words = shlex.split(line.strip().removeprefix("run: "))
            root = words[0] == "sudo"
            words = words[1:] if root else words
            self.assertEqual(words[:3], ["python3", "-B", "scripts/run_python_tests.py"], line)
            words, allowed = words[3:], []
            while words[:1] == ["--allow-skip"]:
                allowed.append(words[1])
                words = words[2:]
            runs.append((root, allowed, words))
        return runs

    def test_the_pull_request_job_runs_every_script_test_module(self):
        # Most modules run because their name matches a discovery pattern
        # and the rest are named: a module that does neither would never run.
        job = self.pull_request_job()
        self.assertNotIn("continue-on-error", job)
        patterns, named = [], set()
        for root, _, arguments in self.python_suite_runs():
            if root:
                continue
            if arguments[0] == "discover":
                self.assertEqual(arguments[1:3], ["-s", "scripts"], arguments)
                patterns.append(arguments[arguments.index("-p") + 1])
            named.update(argument.removeprefix("scripts.") for argument in arguments
                         if re.fullmatch(r"scripts\.test_\w+", argument))
        modules = sorted(path.stem for path in (ROOT / "scripts").glob("test_*.py"))
        self.assertGreater(len(modules), 20)
        self.assertIn("test_*validation.py", patterns)
        self.assertEqual(
            [module for module in modules if module not in named and not any(
                fnmatch.fnmatchcase(module + ".py", pattern) for pattern in patterns)],
            [], "name these modules in a Linux step of the pr job, or rename them to match "
                f"one of {patterns}")
        self.assertEqual(sorted(named - set(modules)), [],
                         "the workflow names script test modules that do not exist")

    def test_every_script_suite_fails_on_a_skip_it_does_not_allow(self):
        # unittest passes a suite whose tools or privileges are missing as
        # `OK (skipped=N)`; only the runner fails such a run.
        job = self.pull_request_job()
        self.assertIsNone(re.search(r"-m\s+unittest", job))
        self.assertGreaterEqual(len(self.python_suite_runs()), 7)

    def test_each_skip_allowed_to_the_runner_user_runs_as_root(self):
        job = self.pull_request_job()
        allowed, as_root = set(), []
        for root, permitted, arguments in self.python_suite_runs():
            if root:
                self.assertEqual(permitted, [], "a root run must not skip")
                as_root.extend(argument for argument in arguments if argument != "-v")
            else:
                allowed.update(name.removeprefix("scripts.") for name in permitted)
        self.assertTrue(as_root)
        self.assertTrue(all(name.startswith("scripts.test_") for name in as_root), as_root)
        self.assertEqual(sorted(name.removeprefix("scripts.") for name in as_root),
                         sorted(allowed))
        # On Linux only, and before the bytecode gate, which covers it too.
        step = job.index("      - name: script tests that need root (Linux)\n"
                         "        if: ${{ !cancelled() && runner.os == 'Linux' }}\n")
        self.assertLess(step, job.index("sudo python3 -B scripts/run_python_tests.py"))
        self.assertLess(job.index("sudo python3 -B scripts/run_python_tests.py"),
                        job.index(f"      - name: {BYTECODE_STEP}\n"))

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_bytecode_gate_follows_the_suites_and_rejects_a_cache_directory(self):
        job = self.pull_request_job()
        gate = job.index(f"      - name: {BYTECODE_STEP}\n"
                         "        if: ${{ !cancelled() && runner.os == 'Linux' }}\n")
        self.assertLess(job.rindex("scripts/run_python_tests.py"), gate)
        with tempfile.TemporaryDirectory(prefix="maki-ci-gate-") as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            result = run_step(BYTECODE_STEP, root, {})
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            cache = root / "scripts" / "__pycache__"
            cache.mkdir()
            (cache / "campaign_io.cpython-311.opt-1.pyc").write_bytes(b"fixture")
            result = run_step(BYTECODE_STEP, root, {})
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("campaign_io.cpython-311.opt-1.pyc", result.stderr)


class PythonLint(unittest.TestCase):
    """The script and packaging tooling is linted on every change: ruff with
    pyflakes' checks and pycodestyle's error classes, installed from PyPI by
    exact version and wheel hash."""

    def test_the_configuration_selects_the_error_classes_for_the_oldest_python(self):
        config = [line for line in LINT_CONFIG.read_text().splitlines()
                  if line.strip() and not line.lstrip().startswith("#")]
        # EL9's Python 3.9 runs the RPM builder and its suite (the rhel9
        # job); vendor/ holds upstream sources, which are not ours to lint.
        self.assertEqual(config, ['target-version = "py39"',
                                  'extend-exclude = ["vendor"]',
                                  "[lint]",
                                  'select = ["E4", "E7", "E9", "F"]'])

    def test_the_linter_is_installed_by_exact_version_and_wheel_hash(self):
        text = LINT_REQUIREMENTS.read_text().replace("\\\n", " ")
        requirements = [line.split() for line in text.splitlines()
                        if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(len(requirements), 1, requirements)
        requirement, *hashes = requirements[0]
        self.assertRegex(requirement, r"^ruff==\d+\.\d+\.\d+$")
        self.assertGreater(len(hashes), 0)
        self.assertEqual(len(set(hashes)), len(hashes))
        for value in hashes:
            self.assertRegex(value, r"^--hash=sha256:[0-9a-f]{64}$")

    def test_the_pull_request_job_lints_on_linux(self):
        # Hashes are required, so pip refuses a wheel the file does not
        # name, and only wheels are taken: no build runs on the runner.
        self.assertEqual(step_script(LINT_STEP),
                         "python3 -m pip install --require-hashes --only-binary :all: --no-deps \\\n"
                         "  -r scripts/lint-requirements.txt\n"
                         "python3 -m ruff check --no-cache\n")
        job = PythonSuites.pull_request_job(self)
        self.assertLess(job.index("uses: actions/setup-python@"), job.index(f"- name: {LINT_STEP}\n"))
        self.assertIn(f"      - name: {LINT_STEP}\n"
                      "        if: ${{ !cancelled() && runner.os == 'Linux' }}\n", job)


@unittest.skipUnless(os.name == "posix", "the nightly steps run in bash on Linux runners")
class NightlyArtifactGates(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="maki-ci-gate-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def plugin_gate(self, symbols):
        case = Path(tempfile.mkdtemp(dir=self.root))
        (case / "bin").mkdir()
        nm = case / "bin" / "nm"
        nm.write_text(NM)
        nm.chmod(0o700)
        return run_step(PLUGIN_STEP, case, {"NM_SYMBOLS": json.dumps(symbols)})

    def test_plugin_gate_accepts_a_defined_plugin_init_function(self):
        result = self.plugin_gate([["U", "nbdkit_debug"], ["T", "plugin_init"],
                                   ["T", "maki_plugin_shutdown"]])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_plugin_gate_rejects_undefined_prefixed_or_data_symbols(self):
        for symbols in ([["U", "plugin_init"]],
                        [["T", "nbdkit_plugin_init"]],
                        [["T", "plugin_init_v2"]],
                        [["D", "plugin_init"]],
                        []):
            with self.subTest(symbols=symbols):
                result = self.plugin_gate(symbols)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def fake_gate(self, mode):
        case = self.root / mode
        (case / "target" / "release").mkdir(parents=True)
        (case / "tmp").mkdir()
        maki = case / "target" / "release" / "maki"
        maki.write_text(MAKI)
        maki.chmod(0o700)
        observed = case / "observed.json"
        result = run_step(FAKE_STEP, case,
                          {"MAKI_MODE": mode, "OBSERVED": str(observed),
                           "FAKE_REFUSAL": FAKE_REFUSAL},
                          replacements=(("/tmp/", f"{case}/tmp/"),))
        self.assertTrue(observed.exists(), result.stdout + result.stderr)
        config = json.loads(observed.read_text())
        self.assertEqual(config["crypto"]["provider"], "fake", "the gate must ask for fake")
        self.assertEqual(config["backing"]["root"], f"{case}/tmp/fakevol")
        return result

    def test_fake_gate_accepts_only_the_compiled_out_refusal(self):
        result = self.fake_gate("refused")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fake_gate_rejects_other_create_failures(self):
        # A config drifting out of schema fails before the provider check
        # and must not keep the gate green.
        for mode in ("schema", "parse", "io"):
            with self.subTest(mode=mode):
                result = self.fake_gate(mode)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fake_gate_rejects_an_accepted_or_written_volume(self):
        for mode in ("accepted", "refused-after-writing"):
            with self.subTest(mode=mode):
                result = self.fake_gate(mode)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fake_refusal_matches_the_daemon_message(self):
        # The gate greps a stable part of this message; rewording it in the
        # daemon must update the gate in the same change.
        self.assertIn('"provider \\"fake\\" is not compiled into this build (feature '
                      '`fake-provider`); \\\n', DAEMON.read_text())
        self.assertIn("provider \"fake\" is not compiled into this build", FAKE_REFUSAL)


GATE_STEP = "phase gates (release)"
SANITIZER_GATE_STEP = "core gates with the debug sanitizers (release-checked)"
SANITIZER_PROFILE = "release-checked"
# An `#[ignore]` attribute, plain or under `cfg_attr`.
IGNORE_ATTRIBUTE = re.compile(r"#\[\s*(?:ignore\b|cfg_attr\((?:[^\]]*[,(\s])?ignore\b)")
# Ignored tests outside a test target that are not release gates: the
# subprocess fixture the command tests start (a no-op run on its own).
FIXTURE_PATH = "crates/maki-privileged/src/command_tests.rs"
FIXTURE_ATTRIBUTE = '#[ignore = "subprocess fixture, invoked explicitly by the command tests"]'


def gate_command(name=GATE_STEP):
    """A nightly gate step's command, as words: one command, plain or
    folded (`>-`) over several lines."""
    step = dict(steps(jobs()["nightly-gates"]))[name]
    run = re.search(r"(?m)^        run: (?:>-\n((?:          .*\n)+)|(.+)\n)", step)
    assert run is not None, f"{name} must run one command"
    return shlex.split(run.group(1) or run.group(2))


def ignored_test_targets(members=None):
    """The test targets of the workspace members (or of the members named)
    that hold an ignored test, and the files holding one that map to no test
    target the gate step can name (a `src/` file other than a known fixture,
    a shared module under `tests/`)."""
    import tomllib
    found, unmapped = set(), []
    if members is None:
        members = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["members"]
    for member in members:
        manifest = (ROOT / member / "Cargo.toml").read_text()
        # Test targets are discovered by file name: a target declared in the
        # manifest would need its own mapping here.
        assert "[[test]]" not in manifest and "autotests" not in manifest, member
        for path in sorted((ROOT / member).rglob("*.rs")):
            relative = path.relative_to(ROOT / member).parts
            if relative[0] == "target":
                continue
            name = path.relative_to(ROOT).as_posix()
            source = path.read_text(encoding="utf-8")
            if name == FIXTURE_PATH:
                source = source.replace(FIXTURE_ATTRIBUTE + "\nfn child_fixture()", "", 1)
            if not IGNORE_ATTRIBUTE.search(source):
                continue
            if relative[0] == "tests" and len(relative) == 2:
                found.add(path.stem)
            elif relative[0] == "tests" and (ROOT / member / "tests" / relative[1]
                                             / "main.rs").is_file():
                found.add(relative[1])
            else:
                unmapped.append(name)
    return found, unmapped


def jobs():
    """Each job's body, by name."""
    return dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)", WORKFLOW.read_text()))


def steps(job):
    """(name or action, body) of each step of a job, comments removed. An
    action is named without the commit it is pinned to
    (test_ci_security_validation checks the pins)."""
    body = "".join(line for line in job.splitlines(keepends=True)
                   if not line.lstrip().startswith("#"))
    found = re.findall(r"(?ms)^      - (?:name: ([^\n]+)|uses: ([^\n]+))\n(.*?)(?=^      - |\Z)", body)
    return [(name or uses.split("@", 1)[0], rest) for name, uses, rest in found]


def toolchains(job):
    """The toolchain each Rust toolchain step of a job installs."""
    return [re.search(r"(?m)^          toolchain: (\S+)$", rest)[1]
            for name, rest in steps(job) if name == "dtolnay/rust-toolchain"]


class RhelUserspaceJob(unittest.TestCase):
    """A RHEL 9 userspace (glibc 2.34, nbdkit 1.38, lvm2, rpm 4.16) on every change."""

    def setUp(self):
        self.job = jobs()["rhel9"]
        self.steps = steps(self.job)
        self.names = [name for name, _ in self.steps]

    def step(self, name):
        return dict(self.steps)[name]

    def test_runs_on_every_change_in_a_centos_stream_9_container(self):
        self.assertIn("\n    runs-on: ubuntu-latest\n", "\n" + self.job)
        self.assertIn("\n    container: quay.io/centos/centos:stream9\n", "\n" + self.job)
        self.assertRegex(self.job, r"(?m)^    timeout-minutes: \d+$")
        self.assertNotRegex(self.job, r"(?m)^    (?:if|continue-on-error):")
        self.assertNotIn("continue-on-error", self.job)
        # It installs the RPM the EL9 guests install, which el9-package
        # builds; it builds no release binaries and no package of its own.
        self.assertIn("\n    needs: el9-package\n", "\n" + self.job)
        self.assertNotIn("--release", self.job)
        self.assertNotIn("build-rpm.py", self.job)

    def test_uses_the_baseline_toolchain_and_its_own_cache(self):
        self.assertEqual([name for name in self.names if name.startswith("dtolnay/")],
                         ["dtolnay/rust-toolchain"])
        self.assertEqual(toolchains(self.job), toolchains(jobs()["pr"])[:1])
        self.assertIn("actions/checkout", self.names)
        self.assertIn("Swatinem/rust-cache", self.names)
        self.assertIn("key: rhel9", self.step("Swatinem/rust-cache"))

    def test_installs_from_baseos_appstream_and_crb_only(self):
        install = self.step(self.names[0])
        self.assertLess(self.names.index(self.names[0]), self.names.index("actions/checkout"),
                        "git must be installed before the checkout")
        commands = re.findall(r"(?m)^\s*dnf (.*?)\\?$", install)
        self.assertTrue(commands, "the first step installs the dependencies with dnf")
        self.assertNotIn("epel", install.lower())
        self.assertEqual(re.findall(r"--enablerepo=(\S+)", install), ["crb"],
                         "CRB only, for nbdkit-devel")
        packages = set(re.findall(r"[\w.+-]+", " ".join(
            line for line in install.splitlines() if not line.strip().startswith(("nbdkit --", "test ")))))
        # Test tools: nbdkit-server as the RPM requires it, the basic plugins
        # for the tests' memory and eval exports, the UAPI headers and a C
        # compiler for the header probes.
        for package in ("gcc", "git-core", "python3", "rpm-build", "cpio", "nbdkit-server",
                        "nbdkit-basic-plugins", "nbdkit-devel", "libnbd", "util-linux", "systemd",
                        "kernel-headers"):
            self.assertIn(package, packages)
        # The nbdkit metapackage is what the guide says not to install; the
        # rest of the runtime must come from the RPM's own Requires.
        for package in ("nbdkit", "nbdkit-selinux", "lvm2", "xfsprogs", "kmod"):
            self.assertNotIn(package, packages)
        for check in ("nbdkit --version", "nbdinfo --version", "nbdcopy --version",
                      "test -f /usr/include/nbdkit-plugin.h", "test -f /usr/include/linux/nbd.h",
                      "test -f /usr/include/linux/nbd-netlink.h",
                      'test "$(command -v nbdkit)" = /usr/sbin/nbdkit'):
            self.assertIn(check, install)

    def test_root_in_the_runner_owned_workspace(self):
        # Container steps run as root, but /__w (the workspace, RUNNER_TEMP)
        # and /github/home belong to the runner's uid 1001. actions/checkout
        # trusts the workspace only in a temporary git config, so root's git
        # refuses it, and fixtures that require root-owned ancestors closed
        # to others (regression_mount_target.rs) refuse the workspace, HOME
        # and the world-writable /tmp.
        name = "root in the runner-owned workspace"
        position = self.names.index(name)
        self.assertEqual(position, self.names.index("actions/checkout") + 1)
        self.assertLess(position, self.names.index("actions/download-artifact"))
        script = self.step(name)
        self.assertIn('git config --global --add safe.directory "$GITHUB_WORKSPACE"', script)
        created = re.findall(r"install -d -o root -g root -m 0755 (/\S+)", script)
        self.assertEqual(len(created), 1, script)
        directory = created[0]
        # 0755 like the root runner's scratch directory: fixtures hand files
        # to uid 65534, which must be able to reach them.
        for unsuitable in ("/tmp", "/var/tmp", "/dev/shm", "/__w", "/github", "/home", "/root"):
            self.assertFalse(directory == unsuitable or directory.startswith(unsuitable + "/"),
                             directory)
        self.assertIn(f'echo "TMPDIR={directory}" >> "$GITHUB_ENV"', script)

    def test_tests_and_installs_the_package_the_el9_guests_install(self):
        order = [self.names.index(name) for name in (
            "actions/checkout", "actions/download-artifact", "nbdkit ABI against the EL9 header",
            "helper, attach and plugin suites", "RPM package contract",
            "install and remove the RPM")]
        self.assertEqual(order, sorted(order))
        self.assertNotIn("packaged binaries", self.names)
        # A fixed path: in a container job the runner.temp and
        # github.workspace contexts name the host's paths, not the
        # container's.
        download = self.step("actions/download-artifact")
        self.assertIn("name: el9-package\n", download)
        self.assertIn("path: /var/lib/maki-ci-package\n", download)
        self.assertIn("run: cargo test --locked -p maki-nbdkit --test review_abi -- --nocapture\n",
                      self.step("nbdkit ABI against the EL9 header"))
        # One failing test binary must not hide the verdict of the others.
        self.assertIn("run: python3 -B scripts/run_cargo_tests.py --locked --no-fail-fast "
                      "-p maki-privileged -p maki-attach -p maki-nbdkit\n",
                      self.step("helper, attach and plugin suites"))
        # The RPM tests skip where a tool is missing; here the runner fails
        # such a skip. Only the comparison with the Debian package may skip:
        # EL9 has no dpkg-deb, and the pr job compares the two.
        self.assertIn("run: |\n"
                      "          python3 -B scripts/run_python_tests.py \\\n"
                      "            --allow-skip scripts.test_rpm_package.SameFilesAsTheDebianPackage \\\n"
                      "            scripts.test_rpm_package -v\n",
                      self.step("RPM package contract"))
        self.assertIsNone(re.search(r"-m\s+unittest", self.job))

    def test_the_built_rpm_is_installed_checked_and_refuses_removal_under_a_record(self):
        script = self.step("install and remove the RPM")
        self.assertIn("set -euo pipefail", script)
        # The el9-package artifact, checked against its checksums and built
        # from this commit, before anything reads the package.
        self.assertIn('package=/var/lib/maki-ci-package/maki.rpm\n', script)
        verify = script.index('(cd /var/lib/maki-ci-package && sha256sum --check --strict SHA256SUMS)\n')
        revision = script.index('test "$(cat /var/lib/maki-ci-package/source-revision)" = '
                                '"$(git rev-parse --verify \'HEAD^{commit}\')"\n')
        self.assertLess(max(verify, revision), script.index('rpm -qp --requires "$package"'))
        self.assertNotIn("build-rpm.py", script)
        for check in ("grep -qx glibc", "GLIBC_2\\.34", "dnf install -y", "rpm -V maki",
                      "systemd-analyze verify", "/usr/lib/systemd/system/maki@.service",
                      "/run/maki-attach/", "rpm -e maki"):
            self.assertIn(check, script)
        # The user and groups the package creates are provided, each once
        # (scripts/test_rpm_package.py checks that they do not come from a
        # dependency generator of the build host).
        self.assertIn('rpm -qp --provides "$package" | tee "$RUNNER_TEMP/provides"\n', script)
        self.assertRegex(script, r"for provided in 'user\(maki\)' 'group\(maki\)' 'group\(maki-admin\)'; do\n"
                                 r"\s*test \"\$\(grep -cxF \"\$provided\" \"\$RUNNER_TEMP/provides\"\)\" = 1\n"
                                 r"\s*done\n")
        # The RPM's Requires bring the rest of the runtime, without the
        # nbdkit metapackage.
        install = script.index("dnf install -y")
        self.assertLess(install, script.index("rpm -q nbdkit-server lvm2 xfsprogs util-linux systemd kmod\n"))
        self.assertRegex(script, r"for unwanted in nbdkit nbdkit-selinux; do\n\s*if rpm -q \"\$unwanted\"; "
                                 r"then exit 1; fi\n\s*done")
        # dnf refuses nbdkit-selinux beside the installed package.
        self.assertIn('if dnf install --assumeno nbdkit-selinux > "$RUNNER_TEMP/selinux" 2>&1; then exit 1; fi\n',
                      script)
        self.assertIn("grep -q 'conflicts with nbdkit-selinux' \"$RUNNER_TEMP/selinux\"\n", script)
        self.assertLess(install, script.index("--assumeno nbdkit-selinux"))
        record = script.index("echo '{}' > /run/maki-attach/ci.nbd\n")
        self.assertLess(record, script.index("rpm -e maki"))
        self.assertRegex(script, r"if rpm -e maki; then[^\n]*\n[^\n]*exit 1")
        # rpm cannot stop a transaction from %preun. Under the record dnf
        # must refuse, before it changes anything, to remove Maki, to remove
        # what it requires, and to put the nbdkit metapackage in its place;
        # the checks that follow fail if the runtime was erased after all.
        refusals = [
            ('if dnf remove -y maki > "$RUNNER_TEMP/remove" 2>&1; then exit 1; fi\n',
             "grep -q 'removing the following protected packages: maki' \"$RUNNER_TEMP/remove\"\n"),
            ('if dnf remove -y lvm2 > "$RUNNER_TEMP/remove-lvm2" 2>&1; then exit 1; fi\n',
             "grep -q 'broken dependencies for the following protected packages: maki' "
             "\"$RUNNER_TEMP/remove-lvm2\"\n"),
            ('if dnf install -y --allowerasing nbdkit > "$RUNNER_TEMP/metapackage" 2>&1; then exit 1; fi\n',
             "grep -q 'conflicts with nbdkit provided by' \"$RUNNER_TEMP/metapackage\"\n"),
        ]
        position = record
        for attempt, reason in refusals:
            with self.subTest(attempt=attempt):
                # Each refusal is checked for its reason on the next line.
                self.assertRegex(script, re.escape(attempt) + r"\s*" + re.escape(reason))
                self.assertLess(position, script.index(attempt))
                position = script.index(attempt)
        intact = script.index("rpm -q maki nbdkit-server lvm2 xfsprogs kmod\n")
        self.assertLess(position, intact)
        self.assertLess(intact, script.index("rpm -V maki\n", intact))
        self.assertLess(script.index("rpm -V maki\n", intact), script.index("if rpm -e maki; then"))
        self.assertEqual(script.count("for unwanted in nbdkit nbdkit-selinux; do\n"), 2,
                         "neither may be installed before or after the refused transactions")
        # An upgrade or reinstallation is never refused, also under the record.
        reinstall = script.index('dnf reinstall -y -q "$package"\n')
        self.assertLess(record, reinstall)
        self.assertLess(reinstall, script.index("rm /run/maki-attach/ci.nbd\n"))
        # Without a record dnf still refuses and rpm removes the package,
        # with its entry in /etc/dnf/protected.d.
        idle = script.index('if dnf remove -y maki > "$RUNNER_TEMP/remove-idle" 2>&1; then exit 1; fi\n')
        self.assertLess(script.index("rm /run/maki-attach/ci.nbd\n"), idle)
        removal = script.index("rpm -e maki\n", idle)
        self.assertLess(removal, script.index("test ! -e /etc/dnf/protected.d/maki.conf\n"))


# Stands in for every command the quick start step runs, by the name it is
# called by; it records each call with the directory it ran in.
QUICKSTART_STUB = r"""#!@PYTHON@
import json
import os
from pathlib import Path
import sys
name = Path(sys.argv[0]).name
args = sys.argv[1:]
root = Path(os.environ["FIXTURE"])
with (root / "calls.jsonl").open("a") as calls:
    calls.write(json.dumps([name, os.getcwd(), *args]) + "\n")
if name == "sudo":
    if args[:1] == ["bash"]:
        print("the documented program's output")
        if not os.environ.get("NO_COMPLETION"):
            print("\n==> every documented step succeeded")
        sys.exit(int(os.environ.get("QUICKSTART_STATUS", "0")))
    if args[:3] == ["python3", "-B", "scripts/stop-together-validation.py"]:
        print("the stop-together driver's output")
        sys.exit(int(os.environ.get("TOGETHER_STATUS", "0")))
    if args[:1] == ["test"]:
        assert args[1:3] == ["!", "-e"], args
        sys.exit(1 if Path(args[3]).exists() else 0)
    assert args[:1] == ["apt-get"], args
elif name == "python3":
    if args[:2] == ["-B", "scripts/documented_quickstart.py"]:
        directory = Path(args[-1])
        directory.mkdir(parents=True)
        (directory / "quickstart.sh").write_text("program\n")
        (directory / "demo.toml").write_text("configuration\n")
    else:
        assert args[:2] == ["-B", "packaging/debian/build-deb.py"], args
        assert "--no-shlibdeps" not in args, args
        Path(args[args.index("--output") + 1]).write_text("package\n")
elif name == "git":
    print("1700000000")
elif name == "dpkg":
    print("amd64")
elif name == "dpkg-deb":
    print("nbdkit (>= 1.32.5), lvm2, xfsprogs, util-linux, systemd (>= 249), kmod")
elif name == "findmnt":
    sys.exit(0 if os.environ.get("MOUNTED") else 1)
elif name == "systemctl":
    print(os.environ.get("ACTIVE_STATE", "inactive"))
"""


class CgroupLeafRequirement(unittest.TestCase):
    """The memory-budget test of the live leaf `memory.max` passes with a
    notice where the process has no cgroup-v2 group of its own (a container's
    namespace root): the runner VMs have one, so their workspace tests require
    it, and the container jobs, which run the same suites, must not."""

    VARIABLE = "MAKI_TEST_REQUIRE_CGROUP_V2_LEAF"

    def test_the_host_jobs_workspace_tests_require_a_cgroup_v2_leaf(self):
        for job in ("pr", "latest-stable"):
            step = dict(steps(jobs()[job]))["workspace tests"]
            self.assertIn(f'          {self.VARIABLE}: "1"\n', step, job)

    def test_no_container_job_requires_it(self):
        workflow = WORKFLOW.read_text()
        environment = workflow[workflow.index("\nenv:\n"):workflow.index("\njobs:\n")]
        self.assertNotIn(self.VARIABLE, environment)
        for name, body in jobs().items():
            if "\n    container:" in "\n" + body:
                self.assertNotIn(self.VARIABLE, body, name)
        self.assertEqual(workflow.count(f"{self.VARIABLE}:"), 2)

    def test_the_test_reads_the_variable(self):
        source = (ROOT / "crates" / "maki-nbdkit" / "src" / "security" / "memory.rs").read_text()
        self.assertIn(f'const REQUIRE_CGROUP_V2_LEAF: &str = "{self.VARIABLE}";', source)


class ReleaseFeatureSetTests(unittest.TestCase):
    """`cargo test --workspace` unifies maki-nbdkit's dev-dependency feature
    `fake-provider` into the `maki` binary, so the test that `volume
    resume-enrollment` refuses a provider the build cannot construct skips
    there and libtest shows the skip as a pass. The pr job runs it once more
    with `maki` built alone, the feature set a release has, where the switch
    turns that skip into a failure."""

    VARIABLE = "MAKI_TEST_REQUIRE_RELEASE_FEATURES"
    STEP = "release feature set CLI tests (Linux)"
    SOURCE = ROOT / "bins" / "maki" / "tests" / "remote_admin.rs"

    def test_the_pr_job_tests_maki_alone_and_requires_the_release_feature_set(self):
        listed = steps(jobs()["pr"])
        names = [name for name, _ in listed]
        self.assertIn(self.STEP, names)
        self.assertLess(names.index("workspace tests"), names.index(self.STEP))
        step = dict(listed)[self.STEP]
        self.assertEqual(step_condition(step), "${{ !cancelled() && runner.os == 'Linux' }}")
        self.assertIn(f'        env:\n          {self.VARIABLE}: "1"\n', step)
        # Only `-p maki`: another package, `--workspace` or a feature flag
        # would unify the fake provider back in.
        self.assertIn("        run: cargo test --locked -p maki --test remote_admin\n", step)

    def test_only_that_step_sets_the_variable(self):
        # Set for the whole workflow, it would fail every workspace run.
        workflow = WORKFLOW.read_text()
        self.assertEqual(workflow.count(f"{self.VARIABLE}:"), 1)
        environment = workflow[workflow.index("\nenv:\n"):workflow.index("\njobs:\n")]
        self.assertNotIn(self.VARIABLE, environment)

    def test_the_test_fails_instead_of_skipping_when_the_variable_is_set(self):
        source = self.SOURCE.read_text()
        self.assertIn(f'const REQUIRE_RELEASE_FEATURES: &str = "{self.VARIABLE}";', source)
        test = source.split("fn resume_enrollment_refuses_a_provider_this_build_cannot_construct()",
                            1)[1]
        skip = test.index("if fake_provider_compiled(")
        self.assertLess(test.index('std::env::var(REQUIRE_RELEASE_FEATURES).as_deref() != Ok("1")',
                                   skip),
                        test.index("return;", skip))


def install_leftover_check(root):
    """scripts/no-attachment-left.sh in the checkout `root`, looking for attach
    records below root/run/maki-attach and NBD devices below root/sys/block."""
    script = (ROOT / LEFTOVER_CHECK).read_text()
    for path in ("/run/maki-attach/", "/sys/block/"):
        assert path in script, path
        script = script.replace(path, f"{root}{path}")
    check = root / LEFTOVER_CHECK
    check.parent.mkdir(parents=True, exist_ok=True)
    check.write_text(script)
    check.chmod(0o700)
    (root / "run/maki-attach").mkdir(parents=True, exist_ok=True)
    (root / "sys/block").mkdir(parents=True, exist_ok=True)
    return check


LEFTOVER_STUB = r"""#!@PYTHON@
import json
import os
from pathlib import Path
import sys
name = Path(sys.argv[0]).name
args = sys.argv[1:]
root = Path(os.environ["FIXTURE"])
with (root / "calls.jsonl").open("a") as calls:
    calls.write(json.dumps([name, *args]) + "\n")
if name == "sudo":
    if os.environ.get("SUDO_FAILS"):
        sys.exit(1)
    assert args[:3] == ["test", "!", "-e"] and len(args) == 4, args
    sys.exit(1 if Path(args[3]).exists() else 0)
elif name == "findmnt":
    assert len(args) == 1, args
    status = int(os.environ.get("FINDMNT_STATUS", "1"))
    if status == 0:
        print(f"TARGET SOURCE\n{args[0]} /dev/mapper/vg-lv")
    sys.exit(status)
elif name == "systemctl":
    assert args[:3] == ["show", "-P", "ActiveState"] and len(args) == 4, args
    if args[3] == os.environ.get("SYSTEMCTL_FAILS_FOR"):
        sys.exit(1)
    print(json.loads(os.environ.get("ACTIVE_STATES", "{}")).get(args[3], "inactive"))
"""


@unittest.skipUnless(os.name == "posix", "the check runs in bash on Linux runners")
class LeftoverCheck(unittest.TestCase):
    """scripts/no-attachment-left.sh: the one check the kernel-lifecycle job
    runs after each quick start and the stop together."""

    def check(self, *volumes, devices=None, records=(), **environment):
        directory = tempfile.TemporaryDirectory(prefix="maki-ci-leftover-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        check = install_leftover_check(root)
        binary = root / "bin"
        binary.mkdir()
        stub = binary / "stub"
        stub.write_text(LEFTOVER_STUB.replace("@PYTHON@", sys.executable))
        stub.chmod(0o700)
        for name in ("sudo", "findmnt", "systemctl"):
            (binary / name).symlink_to(stub)
        for device, backend in (devices or {"nbd0": "", "nbd15": ""}).items():
            (root / "sys/block" / device).mkdir()
            (root / "sys/block" / device / "backend").write_text(backend)
        for volume in records:
            (root / f"run/maki-attach/{volume}.nbd").write_text("{}")
        env = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"], FIXTURE=str(root),
                   **environment)
        result = subprocess.run([str(check), *volumes], cwd=root, env=env, capture_output=True,
                                text=True, timeout=30)
        log = root / "calls.jsonl"
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, calls, root

    def test_a_clean_host_passes_and_every_volume_is_looked_at(self):
        result, calls, root = self.check("stop1", "stop2")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        expected = []
        for volume in ("stop1", "stop2"):
            expected += [["sudo", "test", "!", "-e", str(root / f"run/maki-attach/{volume}.nbd")],
                         ["findmnt", f"/srv/{volume}"]]
            expected += [["systemctl", "show", "-P", "ActiveState", unit] for unit in (
                f"maki@{volume}.service", f"maki-attach@{volume}.service",
                f"maki-recover@{volume}.service", f"maki-workload@{volume}.target")]
        self.assertEqual(calls, expected)
        # Also on a host without NBD devices.
        result, _, _ = self.check("demo", devices={})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_call_without_volumes_is_refused(self):
        result, calls, _ = self.check()
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)
        self.assertEqual(calls, [])

    def test_everything_left_is_named_and_fails_the_check(self):
        cases = [
            ({"records": ("stop2",)}, "stop2: its attach record"),
            ({"SUDO_FAILS": "1"}, "stop1: its attach record"),
            ({"FINDMNT_STATUS": "0"}, "stop1: /srv/stop1 is still mounted"),
            ({"FINDMNT_STATUS": "32"}, "stop1: could not check whether /srv/stop1 is mounted"),
            ({"ACTIVE_STATES": json.dumps({"maki-recover@stop2.service": "failed"})},
             "stop2: maki-recover@stop2.service is failed, not inactive"),
            ({"ACTIVE_STATES": json.dumps({"maki-workload@stop1.target": ""})},
             "stop1: maki-workload@stop1.target is in no state, not inactive"),
            ({"SYSTEMCTL_FAILS_FOR": "maki@stop2.service"},
             "stop2: could not read the state of maki@stop2.service"),
            # Any device's connection, not only the volume's.
            ({"devices": {"nbd0": "", "nbd3": "maki-other\n"}},
             "/backend shows a connection: maki-other"),
        ]
        for arguments, message in cases:
            with self.subTest(left=arguments):
                result, calls, _ = self.check("stop1", "stop2", **arguments)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
                # A finding does not end the look at the other volumes.
                self.assertIn(["findmnt", "/srv/stop2"], calls)
                self.assertIn(["systemctl", "show", "-P", "ActiveState", "maki-workload@stop2.target"],
                              calls)


def workflow_jobs():
    """Each job's body by name, from the `jobs:` section only (the triggers
    under `on:` are indented like jobs)."""
    workflow = WORKFLOW.read_text()
    section = workflow[workflow.index("\njobs:\n"):]
    return dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)", section))


def workflow_values(body, indent, key):
    """Scalar values at this mapping depth, including quoted YAML keys."""
    margin = ' ' * indent
    return re.findall(rf"""(?m)^{margin}(?:{key}|'{key}'|"{key}")[ \t]*:[ \t]*(.*)$""", body)


def step_condition(body):
    """A step's condition, or None."""
    conditions = workflow_values(body, 8, "if")
    if len(conditions) > 1:
        raise ValueError("duplicate step condition")
    return conditions[0] if conditions else None


class RunLimits(unittest.TestCase):
    """What a run costs and what it reports: a superseded pull-request run is
    cancelled, every job has a time limit, and the host test jobs report every
    failing step and test binary, not only the first."""

    HOST_JOBS = ("pr", "latest-stable")
    SHIPPED_CLIPPY = "shipped feature set clippy (release)"

    def test_a_newer_push_to_a_pull_request_cancels_its_older_run_only(self):
        workflow = WORKFLOW.read_text()
        top = workflow[:workflow.index("\njobs:\n")]
        # Keyed on the pull request; every other run (a push to main, the
        # schedule, a dispatch) has a group of its own, which nothing queued
        # after it can cancel or hold back.
        self.assertIn(
            "\nconcurrency:\n"
            "  group: ${{ github.event_name == 'pull_request' && "
            "format('ci-pr-{0}', github.event.pull_request.number) || "
            "format('ci-run-{0}', github.run_id) }}\n"
            "  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n",
            top)
        self.assertEqual(workflow.count("concurrency:"), 1)
        for other in ("release.yml", "fuzz-qualification.yml"):
            with self.subTest(workflow=other):
                group = re.search(r"(?m)^  group: (\S+)$",
                                  (WORKFLOW.parent / other).read_text()).group(1)
                self.assertFalse(group.startswith("ci-"), group)

    def test_every_job_has_a_time_limit_below_the_hosted_default(self):
        found = workflow_jobs()
        self.assertGreater(len(found), 10)
        for job, body in found.items():
            with self.subTest(job=job):
                if "    uses: ./.github/workflows/booted-guest.yml" in body:
                    body = guest_workflow_job()
                limit = re.findall(r"(?m)^    timeout-minutes: (\d+)$", body)
                self.assertEqual(len(limit), 1)
                # GitHub ends a job at 360 minutes anyway.
                self.assertLess(int(limit[0]), 360)

    def test_the_host_jobs_run_every_check_after_a_failing_one(self):
        for job in self.HOST_JOBS:
            with self.subTest(job=job):
                listed = steps(workflow_jobs()[job])
                names = [name for name, _ in listed]
                # Setup ends with formatting, the first check; every step after
                # it runs whatever failed before it, unless the run was
                # cancelled.
                first = names.index("fmt (Linux)")
                self.assertLess(first, names.index("clippy"))
                for name, body in listed[first + 1:]:
                    condition = step_condition(body)
                    self.assertIsNotNone(condition, name)
                    self.assertTrue(condition.startswith("${{ !cancelled()"), (name, condition))
                    self.assertTrue(condition.endswith(" }}"), (name, condition))
                for name, body in listed[:first + 1]:
                    self.assertNotIn("cancelled()", body, name)
                tests = dict(listed)["workspace tests"]
                self.assertIn("        run: python scripts/run_cargo_tests.py --workspace --locked "
                              "--no-fail-fast\n", tests)

    def test_the_host_jobs_lint_the_shipped_feature_set(self):
        # The workspace's clippy unifies features: the fuzz harness turns on
        # `fuzzing` and the test dev-dependencies `failpoints` and
        # `fake-provider`. The shipped packages alone, without their tests,
        # are what the release builds compile.
        workflow = WORKFLOW.read_text()
        shipped = set()
        for line in re.findall(r"cargo build --release --locked ((?:-p [\w-]+ ?)+)\n", workflow):
            shipped.update(line.split()[1::2])
        self.assertEqual(shipped, {"maki", "maki-attach", "maki-check", "maki-nbdkit",
                                   "maki-witness-cli"})
        for job in self.HOST_JOBS:
            with self.subTest(job=job):
                listed = dict(steps(workflow_jobs()[job]))
                step = listed[self.SHIPPED_CLIPPY]
                self.assertEqual(step_condition(step), "${{ !cancelled() }}")
                run = re.search(r"(?m)^        run: (.+)$", step).group(1)
                words = run.split()
                self.assertEqual(words[:4], ["cargo", "clippy", "--locked", "--release"])
                self.assertEqual(words[-3:], ["--", "-D", "warnings"])
                packages = words[4:-3]
                self.assertEqual(packages[0::2], ["-p"] * (len(packages) // 2))
                self.assertEqual(set(packages[1::2]), shipped)
                self.assertEqual(len(packages), 2 * len(shipped))
                self.assertNotIn("fuzz", run)


# Every step of every ci.yml job, in order, with its `if:` exactly (None: it
# runs unless a step before it failed). A step's condition is part of the
# gate: `${{ !cancelled() && false }}`, or a plain `false` left from
# debugging, skips the step and leaves the job green. A step added, moved,
# removed or conditioned differently is a change to this table.
ALWAYS, NOT_CANCELLED = "always()", "${{ !cancelled() }}"
LINUX, NOT_CANCELLED_LINUX = "runner.os == 'Linux'", "${{ !cancelled() && runner.os == 'Linux' }}"
AFTER_QUICKSTART = "${{ !cancelled() && steps.quickstart.outcome == 'success' }}"
SETUP = [("actions/checkout", None), ("dtolnay/rust-toolchain", None),
         ("Swatinem/rust-cache", None)]
PACKAGE_STEPS = [("build dependencies", None), ("actions/checkout", None),
                 ("root in the runner-owned workspace", None), ("dtolnay/rust-toolchain", None),
                 ("Swatinem/rust-cache", None), ("packaged binaries", None),
                 ("guest package", None), ("actions/upload-artifact", None)]
STEP_CONDITIONS = {
    "dependency-audit": SETUP + [
        ("install pinned RustSec auditor (Linux)", LINUX),
        ("RustSec dependency audit (Linux)", LINUX),
    ],
    "systemd-lifecycle": SETUP + [
        ("fixture contracts", None),
        ("build the actual recovery hook", None),
        ("packaged systemd lifecycle", None),
        ("collect private fixture results", ALWAYS),
        ("actions/upload-artifact", ALWAYS),
    ],
    "pr": SETUP + [
        ("fmt (Linux)", LINUX),
        ("clippy", NOT_CANCELLED),
        ("shipped feature set clippy (release)", NOT_CANCELLED),
        ("native NBD test tools (Linux)", NOT_CANCELLED_LINUX),
        ("actions/setup-python", NOT_CANCELLED),
        ("workspace tests", NOT_CANCELLED),
        ("load the NBD kernel module (Linux)", NOT_CANCELLED_LINUX),
        ("root-only tests (Linux)", NOT_CANCELLED_LINUX),
        ("release feature set CLI tests (Linux)", NOT_CANCELLED_LINUX),
        ("standalone gRPC TLS provider selection (Linux)", NOT_CANCELLED_LINUX),
        ("pinned plaintext-erasure dependency contract (Linux)", NOT_CANCELLED_LINUX),
        ("parser erasure and upstream compatibility (Linux)", NOT_CANCELLED_LINUX),
        ("TLS erasure and upstream compatibility (Linux)", NOT_CANCELLED_LINUX),
        ("transport framing erasure and upstream compatibility (Linux)", NOT_CANCELLED_LINUX),
        (LINT_STEP, NOT_CANCELLED_LINUX),
        ("fault campaign oracles (Linux)", NOT_CANCELLED_LINUX),
        ("Debian package contract (Linux)", NOT_CANCELLED_LINUX),
        ("RPM package contract (Linux)", NOT_CANCELLED_LINUX),
        ("release candidate preparation contract (Linux)", NOT_CANCELLED_LINUX),
        ("documentation links (Linux)", NOT_CANCELLED_LINUX),
        ("frozen golden vectors unchanged (Linux)", NOT_CANCELLED_LINUX),
        ("script tests that need root (Linux)", NOT_CANCELLED_LINUX),
        (BYTECODE_STEP, NOT_CANCELLED_LINUX),
    ],
    "latest-stable": SETUP + [
        ("native NBD test tools (Linux)", LINUX),
        ("fmt (Linux)", LINUX),
        ("clippy", NOT_CANCELLED),
        ("shipped feature set clippy (release)", NOT_CANCELLED),
        ("actions/setup-python", NOT_CANCELLED),
        ("workspace tests", NOT_CANCELLED),
    ],
    "rhel9": [
        ("build and test dependencies", None),
        ("actions/checkout", None),
        ("root in the runner-owned workspace", None),
        ("dtolnay/rust-toolchain", None),
        ("Swatinem/rust-cache", None),
        ("actions/download-artifact", None),
        ("nbdkit ABI against the EL9 header", None),
        ("helper, attach and plugin suites", None),
        ("RPM package contract", None),
        ("install and remove the RPM", None),
    ],
    "kernel-lifecycle": SETUP + [
        ("runner host", None),
        ("load the NBD module", None),
        (KERNEL_RUNNER_STEP, None),
        ("packaged binaries", NOT_CANCELLED),
        (QUICKSTART_STEP, NOT_CANCELLED),
        (STOPPED_STEP, AFTER_QUICKSTART),
        (TOGETHER_STEP, AFTER_QUICKSTART),
        ("diagnostics on failure", "${{ failure() || cancelled() }}"),
        ("collect logs", ALWAYS),
        ("actions/upload-artifact", ALWAYS),
    ],
    "debian12-package": PACKAGE_STEPS,
    "el9-package": PACKAGE_STEPS,
    # They call booted-guest.yml (BootedHostJobs).
    "debian12-guest": [],
    "el9-guest": [],
    "nightly-gates": SETUP + [
        ("phase gates (release)", None),
        (SANITIZER_GATE_STEP, NOT_CANCELLED),
        (PLUGIN_STEP, NOT_CANCELLED),
        (FAKE_STEP, NOT_CANCELLED),
    ],
    "fuzz": SETUP + [
        ("install pinned cargo-fuzz", None),
        ("build every fuzz target", None),
        (FUZZ_STEP, None),
        ("actions/upload-artifact", "failure()"),
    ],
    "big-endian-seeds": SETUP + [
        ("s390x cross compiler and qemu-user", None),
        ("the target is big-endian", None),
        ("replay every committed seed on s390x", None),
    ],
    "etcd-qualification": SETUP + [
        ("install verified etcd and matching etcdctl", None),
        ("build witness frontend from the checked out revision", None),
        ("real three-member quorum and frontend qualification", None),
    ],
}
# The jobs that run only where a job-level `if:` lets them
# (test_integration_gate_opt_in_requires_a_same_repository_pull_request), and
# the jobs that wait for another.
OPT_IN_JOBS = ("nightly-gates", "fuzz", "etcd-qualification")
JOB_NEEDS = {"rhel9": "el9-package", "debian12-guest": "debian12-package",
             "el9-guest": "el9-package"}


class StepConditions(unittest.TestCase):
    """No job or step of ci.yml is skipped or made non-fatal by a condition
    nobody reviewed: each step runs under exactly the condition the table
    names, only the opt-in jobs have a job-level `if:`, and nothing may
    continue on an error."""

    def test_every_step_runs_under_exactly_its_condition(self):
        found = workflow_jobs()
        self.assertEqual(sorted(found), sorted(STEP_CONDITIONS))
        for job, body in found.items():
            with self.subTest(job=job):
                code = "".join(line for line in body.splitlines(keepends=True)
                               if not line.lstrip().startswith("#"))
                listed = steps(body)
                # Every step starts with its name or its action, or the
                # table could not tell it from the step before it.
                self.assertEqual(len(re.findall(r"(?m)^      - ", code)), len(listed))
                self.assertEqual([(name, step_condition(step)) for name, step in listed],
                                 STEP_CONDITIONS[job])

    def test_only_the_opt_in_jobs_have_a_condition_and_only_the_named_jobs_wait(self):
        for job, body in workflow_jobs().items():
            with self.subTest(job=job):
                conditions = workflow_values(body, 4, "if")
                self.assertEqual(len(conditions), int(job in OPT_IN_JOBS))
                self.assertEqual(workflow_values(body, 4, "needs"),
                                 [JOB_NEEDS[job]] if job in JOB_NEEDS else [])

    def test_no_job_or_step_continues_on_an_error(self):
        for workflow in (WORKFLOW, WORKFLOW.parent / "booted-guest.yml"):
            with self.subTest(workflow=workflow.name):
                self.assertNotIn("continue-on-error", workflow.read_text())


class SystemdLifecycleJob(unittest.TestCase):
    """The packaged units' failed-start hook against a real systemd on every
    change: the hook built from the commit, run by the fixture as root on a
    disposable runner VM."""

    def setUp(self):
        self.job = workflow_jobs().get("systemd-lifecycle")
        self.assertIsNotNone(self.job, "ci.yml has no systemd-lifecycle job")
        self.steps = steps(self.job)
        self.names = [name for name, _ in self.steps]

    def step(self, name):
        self.assertIn(name, self.names)
        return dict(self.steps)[name]

    def test_runs_on_every_change_on_a_runner_vm(self):
        # systemd as PID 1: not a container.
        self.assertIn("\n    runs-on: ubuntu-latest\n", "\n" + self.job)
        self.assertNotIn("container:", self.job)
        self.assertRegex(self.job, r"(?m)^    timeout-minutes: \d+$")
        self.assertNotRegex(self.job, r"(?m)^    (?:if|needs|continue-on-error|strategy):")
        self.assertNotIn("continue-on-error", self.job)

    def test_the_fixture_runs_the_hook_built_from_the_commit_as_root(self):
        self.assertEqual(self.step("fixture contracts").strip(),
                         "run: python3 -B -m unittest scripts.test_systemd_lifecycle_validation -v")
        self.assertEqual(self.step("build the actual recovery hook").strip(),
                         "run: cargo build --locked -p maki-attach")
        lifecycle = self.step("packaged systemd lifecycle")
        self.assertIsNone(step_condition(lifecycle))
        command = shlex.split(step_script("packaged systemd lifecycle").replace("\\\n", " "))
        self.assertEqual(command[:3], ["sudo", "python3", "-B"])
        self.assertEqual(command[3:5], ["scripts/systemd-lifecycle-validation.py",
                                        "--disposable-host"])
        self.assertEqual(command[command.index("--helper-binary") + 1],
                         "$PWD/target/debug/maki-attach")
        self.assertLess(self.names.index("build the actual recovery hook"),
                        self.names.index("packaged systemd lifecycle"))

    def test_the_results_are_kept_also_after_a_failure(self):
        output = "$RUNNER_TEMP/maki-systemd-fixture"
        command = shlex.split(step_script("packaged systemd lifecycle").replace("\\\n", " "))
        self.assertEqual(command[command.index("--output") + 1], output)
        self.assertIn(f'sudo test -d "{output}"', self.step("collect private fixture results"))
        upload = self.step("actions/upload-artifact")
        self.assertIn("path: ${{ runner.temp }}/maki-systemd-fixture.tar.gz\n", upload)
        self.assertEqual(self.names[-2:], ["collect private fixture results",
                                           "actions/upload-artifact"])


class KernelLifecycleJob(unittest.TestCase):
    """A whole attachment on the runner's own kernel on every change: the
    privileged runner's lifecycle, then the package built from the commit
    running the documented install steps, quick start and bootstrap."""

    def setUp(self):
        self.job = jobs().get("kernel-lifecycle")
        self.assertIsNotNone(self.job, "ci.yml has no kernel-lifecycle job")
        self.steps = steps(self.job)
        self.names = [name for name, _ in self.steps]

    def step(self, name):
        self.assertIn(name, self.names)
        return dict(self.steps)[name]

    def test_runs_on_every_change_on_a_runner_vm(self):
        # A VM with systemd as PID 1, udev and the nbd module: not a container.
        self.assertIn("\n    runs-on: ubuntu-latest\n", "\n" + self.job)
        self.assertNotIn("container:", self.job)
        self.assertRegex(self.job, r"(?m)^    timeout-minutes: \d+$")
        self.assertNotRegex(self.job, r"(?m)^    (?:if|needs|continue-on-error):")
        self.assertNotIn("continue-on-error", self.job)
        # pipefail: a command whose output goes through tee keeps its status.
        self.assertRegex(self.job, r"(?m)^    defaults:\n      run:\n        shell: bash\n")
        workflow = WORKFLOW.read_text()
        triggers = workflow[workflow.index("\non:\n"):workflow.index("\njobs:\n")]
        for trigger in ("\n  pull_request:", "\n  workflow_dispatch:",
                        "\n  push:\n    branches: [main, master]\n"):
            self.assertIn(trigger, triggers)

    def test_uses_the_baseline_toolchain_and_its_own_cache(self):
        self.assertEqual([name for name in self.names if name.startswith("dtolnay/")],
                         ["dtolnay/rust-toolchain"])
        self.assertEqual(toolchains(self.job), toolchains(jobs()["pr"])[:1])
        self.assertIn("actions/checkout", self.names)
        self.assertIn("key: kernel-lifecycle", self.step("Swatinem/rust-cache"))

    def test_loads_the_nbd_module_as_the_runner_asks_before_it_runs(self):
        load = self.step("load the NBD module")
        self.assertIn("sudo modprobe nbd nbds_max=16 max_part=8", load)
        self.assertIn('sudo apt-get install -y -q "linux-modules-extra-$(uname -r)"', load)
        self.assertIn("test -d /sys/module/nbd", load)
        # What the runner loads it with for /dev/nbd15, its device here.
        self.assertIn('requested_devices=$((nbd_index + 1))\n((requested_devices >= 16)) || '
                      'requested_devices=16\nsudo -n modprobe nbd "nbds_max=$requested_devices" '
                      'max_part=8\n', RUNNER.read_text())
        self.assertLess(self.names.index("load the NBD module"), self.names.index(KERNEL_RUNNER_STEP))

    def runner_command(self):
        run = step_script(KERNEL_RUNNER_STEP).replace("\\\n", " ")
        lines = [line for line in run.splitlines() if "privileged-linux-validation.sh" in line]
        self.assertEqual(len(lines), 1, run)
        return shlex.split(lines[0])

    def test_the_privileged_runner_drives_the_whole_lifecycle_as_the_runner_user(self):
        self.assertRegex(self.step(KERNEL_RUNNER_STEP), r"(?m)^        timeout-minutes: \d+$")
        words = self.runner_command()
        # Not through sudo: the runner refuses root and calls sudo itself.
        self.assertEqual(words[0], "scripts/privileged-linux-validation.sh")
        # In the foreground, so that the step's status is the run's.
        self.assertNotIn("--background", words)
        self.assertIn("--install-missing", words)
        # The detach and second attach run in every run; this adds the
        # cleanup after a killed daemon, a third attach and a final detach.
        self.assertIn("--kill-daemon", words)
        self.assertIn("--kill-daemon)\n            kill_daemon=true\n", RUNNER.read_text())
        device = words[words.index("--device") + 1]
        self.assertRegex(device, r"^/dev/nbd(?:[0-9]|1[0-5])$", "a device the module loaded")
        self.assertEqual(words[words.index("--confirm-wipe") + 1], device)
        self.assertIn(f"test -b {device}\n", self.step("load the NBD module"))
        # The quick start's attachment takes the lowest free device.
        self.assertNotEqual(device, "/dev/nbd0")

    def test_the_essential_steps_are_not_skipped(self):
        conditions = {name: re.findall(r"(?m)^        if: (.*)$", body) for name, body in self.steps}
        for name in ("runner host", "load the NBD module", KERNEL_RUNNER_STEP):
            self.assertEqual(conditions[name], [], name)
        # Also after the runner failed: the quick start's verdict is its own.
        for name in ("packaged binaries", QUICKSTART_STEP):
            self.assertEqual(conditions[name], ["${{ !cancelled() }}"], name)
        # The later runs on the installed package need the host the quick
        # start's clean-up leaves, whatever the runner's step did.
        self.assertRegex(self.step(QUICKSTART_STEP), r"(?m)^        id: quickstart$")
        for name in (STOPPED_STEP, TOGETHER_STEP):
            self.assertEqual(conditions[name],
                             ["${{ !cancelled() && steps.quickstart.outcome == 'success' }}"], name)

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_the_runners_status_is_the_steps(self):
        for status in ("0", "7"):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "scripts").mkdir()
                runner = root / "scripts/privileged-linux-validation.sh"
                runner.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$(dirname "$0")/../arguments"\n'
                                  f'exit {status}\n')
                runner.chmod(0o700)
                result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
                                         step_script(KERNEL_RUNNER_STEP)], cwd=root,
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode == 0, status == "0", result.stdout + result.stderr)
                self.assertEqual((root / "arguments").read_text().split(), self.runner_command()[1:])

    def test_the_package_from_this_commit_runs_the_documented_quick_start(self):
        # The package's tmpfiles close /run/maki to the runner's own nbdkit.
        order = [self.names.index(name) for name in (
            KERNEL_RUNNER_STEP, "packaged binaries", QUICKSTART_STEP)]
        self.assertEqual(order, sorted(order))
        self.assertIn("run: cargo build --release --locked -p maki -p maki-attach -p maki-check "
                      "-p maki-nbdkit\n", self.step("packaged binaries"))
        script = step_script(QUICKSTART_STEP)
        self.assertRegex(self.step(QUICKSTART_STEP), r"(?m)^        timeout-minutes: \d+$")
        self.assertIn("python3 -B packaging/debian/build-deb.py --release-dir target/release", script)
        # The guide's own block installs the package, from the directory it
        # runs in, so the step does not.
        self.assertIn('--output "$workdir/maki.deb"', script)
        self.assertNotRegex(script, r"(?m)\b(?:apt|apt-get|dpkg) (?:-\S+ )*(?:install|-i)\b.*maki")
        self.assertIn("sudo bash quickstart.sh 2>&1 | tee quickstart.log\n", script)

    def test_the_stopped_quick_starts_and_the_stop_together_follow_the_quick_start(self):
        order = [self.names.index(name) for name in (
            QUICKSTART_STEP, STOPPED_STEP, TOGETHER_STEP, "diagnostics on failure")]
        self.assertEqual(order, sorted(order))
        for name in (STOPPED_STEP, TOGETHER_STEP):
            self.assertRegex(self.step(name), r"(?m)^        timeout-minutes: \d+$")
        stopped = step_script(STOPPED_STEP)
        self.assertIn("for command in mkfs.xfs vgchange; do\n", stopped)
        self.assertIn('python3 -B scripts/documented_quickstart.py --stop-once "$command" "$workdir"\n',
                      stopped)
        together = step_script(TOGETHER_STEP)
        self.assertIn("sudo python3 -B scripts/stop-together-validation.py --volumes 3 --hold 10 "
                      '"$workdir" 2>&1 |', together)
        # The job's own limit is above the sum of its steps' and the build.
        limits = sum(int(limit) for limit in re.findall(r"(?m)^        timeout-minutes: (\d+)$",
                                                         self.job))
        job_limit = int(re.search(r"(?m)^    timeout-minutes: (\d+)$", self.job).group(1))
        self.assertGreater(job_limit, limits + 10)

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_each_stopped_quick_start_runs_in_its_directory_with_the_package(self):
        result, calls, root = self.run_quickstart_step(step=STOPPED_STEP)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        writers = [call for call in calls if call[0] == "python3"]
        self.assertEqual([call[2:] for call in writers], [
            ["-B", "scripts/documented_quickstart.py", "--stop-once", command,
             str(root / "temp" / f"quickstart-stop-{command}")] for command in ("mkfs.xfs", "vgchange")])
        runs = [call for call in calls if call[:1] == ["sudo"] and call[2:3] == ["bash"]]
        self.assertEqual([call[1:] for call in runs], [
            [str(root / "temp" / f"quickstart-stop-{command}"), "bash", "quickstart.sh"]
            for command in ("mkfs.xfs", "vgchange")])
        for command in ("mkfs.xfs", "vgchange"):
            workdir = root / "temp" / f"quickstart-stop-{command}"
            self.assertEqual((workdir / "maki.deb").read_text(), "package\n")
            self.assertIn("the documented program's output", (workdir / "quickstart.log").read_text())
        # A failed program, or one that leaves the attachment, fails the step
        # before the next program runs.
        for failure in ({"QUICKSTART_STATUS": "3"}, {"NO_COMPLETION": "1"}, {"RECORD": "1"},
                        {"ACTIVE_STATE": "active"}, {"BACKEND": "1"}, {"MOUNTED": "1"}):
            with self.subTest(failure=failure):
                result, calls, _ = self.run_quickstart_step(step=STOPPED_STEP, **failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len([call for call in calls if call[:1] == ["sudo"]
                                      and call[2:3] == ["bash"]]), 1, calls)

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_the_stop_together_runs_as_root_and_its_failure_fails_the_step(self):
        result, calls, root = self.run_quickstart_step(step=TOGETHER_STEP)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        workdir = str(root / "temp" / "stop-together")
        [driver] = [call for call in calls if call[:1] == ["sudo"] and call[2:3] == ["python3"]]
        self.assertEqual(driver[2:], ["python3", "-B", "scripts/stop-together-validation.py",
                                      "--volumes", "3", "--hold", "10", workdir])
        self.assertIn("the stop-together driver's output",
                      (Path(workdir) / "stop-together.log").read_text())
        # Each volume is checked, and so is every device's connection.
        checks = [call for call in calls if call[0] in ("findmnt", "systemctl")
                  or call[2:3] == ["test"]]
        self.assertEqual([call[-1] for call in checks if call[0] == "findmnt"],
                         ["/srv/stop1", "/srv/stop2", "/srv/stop3"])
        self.assertEqual([call[-1] for call in checks if call[2:3] == ["test"]],
                         [str(root / f"run/maki-attach/stop{n}.nbd") for n in (1, 2, 3)])
        for failure in ({"TOGETHER_STATUS": "1"}, {"MOUNTED": "1"}, {"ACTIVE_STATE": "failed"},
                        {"BACKEND": "1"}, {"RECORD": "stop2"}):
            with self.subTest(failure=failure):
                result, _, _ = self.run_quickstart_step(step=TOGETHER_STEP, **failure)
                self.assertNotEqual(result.returncode, 0)

    def run_quickstart_step(self, step=QUICKSTART_STEP, **environment):
        directory = tempfile.TemporaryDirectory(prefix="maki-ci-quickstart-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        binary = root / "bin"
        binary.mkdir()
        stub = binary / "stub"
        stub.write_text(QUICKSTART_STUB.replace("@PYTHON@", sys.executable))
        stub.chmod(0o700)
        for name in ("sudo", "python3", "git", "dpkg", "dpkg-deb", "findmnt", "systemctl", "nbdkit"):
            (binary / name).symlink_to(stub)
        (root / "run/maki-attach").mkdir(parents=True)
        (root / "sys/block/nbd0").mkdir(parents=True)
        record = environment.pop("RECORD", None)
        if record:
            (root / f"run/maki-attach/{'demo' if record == '1' else record}.nbd").write_text("{}")
        if environment.pop("BACKEND", None):
            (root / "sys/block/nbd0/backend").write_text("maki-demo\n")
        if step != QUICKSTART_STEP:
            # What the quick start's step leaves for the later ones.
            (root / "temp/quickstart").mkdir(parents=True)
            (root / "temp/quickstart/maki.deb").write_text("package\n")
        # The step's check of what is left, in the checkout the step runs in,
        # looking at the fixture's records and devices.
        install_leftover_check(root)
        script = step_script(step)
        self.assertIn(f'"$GITHUB_WORKSPACE/{LEFTOVER_CHECK}" ', script)
        env = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"],
                   FIXTURE=str(root), RUNNER_TEMP=str(root / "temp"), GITHUB_WORKSPACE=str(root),
                   **environment)
        # A `run` step under `defaults: run: shell: bash`.
        result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                                cwd=root, env=env, capture_output=True, text=True, timeout=60)
        calls = [json.loads(line) for line in (root / "calls.jsonl").read_text().splitlines()]
        return result, calls, root

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_the_quick_start_runs_in_its_directory_and_its_failure_fails_the_step(self):
        result, calls, root = self.run_quickstart_step()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        workdir = str(root / "temp" / "quickstart")
        programs = [call for call in calls if call[0] == "python3"]
        self.assertEqual([call[2:4] for call in programs],
                         [["-B", "scripts/documented_quickstart.py"],
                          ["-B", "packaging/debian/build-deb.py"]])
        self.assertEqual(programs[1][programs[1].index("--output") + 1], workdir + "/maki.deb")
        [run] = [call for call in calls if call[:1] == ["sudo"] and call[2:3] == ["bash"]]
        self.assertEqual(run[1:], [workdir, "bash", "quickstart.sh"])
        self.assertLess(calls.index(programs[1]), calls.index(run))
        self.assertIn("the documented program's output", (Path(workdir) / "quickstart.log").read_text())
        # Through tee, the program's failure is still the step's, and nothing
        # after it runs.
        result, calls, _ = self.run_quickstart_step(QUICKSTART_STATUS="3")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse([call for call in calls if call[0] in ("findmnt", "systemctl")], calls)
        # A program that ended with status 0 before its last step (a block
        # that replaced the shell) printed no completion line: that fails too.
        result, calls, _ = self.run_quickstart_step(NO_COMPLETION="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not run every step", result.stderr)
        self.assertFalse([call for call in calls if call[0] in ("findmnt", "systemctl")], calls)

    def test_the_quick_start_steps_require_the_writers_completion_line(self):
        spec = importlib.util.spec_from_file_location(
            "documented_quickstart", Path(__file__).with_name("documented_quickstart.py"))
        writer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(writer)
        for name in (QUICKSTART_STEP, STOPPED_STEP):
            with self.subTest(step=name):
                self.assertIn(f"{shlex.quote(writer.COMPLETION)} ]; then", step_script(name))

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_an_attachment_the_quick_start_left_fails_the_step(self):
        for leftover in ({"RECORD": "1"}, {"MOUNTED": "1"}, {"ACTIVE_STATE": "active"},
                         {"ACTIVE_STATE": "failed"}, {"BACKEND": "1"}):
            with self.subTest(leftover=leftover):
                result, _, _ = self.run_quickstart_step(**leftover)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_failure_prints_the_kernel_log_units_devices_and_helper_output(self):
        diagnostics = self.step("diagnostics on failure")
        # Also when a time limit cancels the job, as a hung kernel request would.
        self.assertIn("if: ${{ failure() || cancelled() }}", diagnostics)
        self.assertRegex(diagnostics, r"(?m)^        timeout-minutes: \d+$")
        self.assertEqual(self.names.index("diagnostics on failure"), self.names.index(TOGETHER_STEP) + 1)
        for needed in ('latest="$HOME/logs/maki-privileged-validation.latest"', 'cat "$latest/status"',
                       '"$latest"/*.txt', "sudo dmesg", "journalctl -b", "-u 'maki*'",
                       "/sys/block/nbd*", "dmsetup", "sudo ls -la /run/maki-attach", "fuser -v /dev/nbd*"):
            self.assertIn(needed, diagnostics)

    def test_logs_are_kept_without_the_source_build_keys_or_backings(self):
        collect = self.step("collect logs")
        upload = self.step("actions/upload-artifact")
        self.assertIn("if: always()", collect)
        self.assertIn("if: always()", upload)
        self.assertIn('> "$out/versions.txt"', collect)
        self.assertIn("path: ${{ runner.temp }}/kernel-lifecycle-logs\n", upload)
        self.assertLess(self.names.index("collect logs"), self.names.index("actions/upload-artifact"))
        self.assertIn("--exclude=./source --exclude=./target --exclude=./build", collect)
        self.assertIn("--exclude=./maki.deb", collect)
        # The stopped quick starts' programs and output, and the stop
        # together's report and openers, also without the package.
        for directory in ('"$RUNNER_TEMP"/quickstart-stop-*', '"$RUNNER_TEMP/stop-together"'):
            self.assertIn(directory, collect)
        for needed in ("journalctl -b --no-pager -o short-monotonic -k",
                       "journalctl -b --no-pager -o short-monotonic -u 'maki*'"):
            self.assertIn(needed, collect)
        # The runner's key lives in its work tree below /var/tmp, the quick
        # start's in /etc/maki/secrets, the backings below /var/tmp and
        # /var/lib/maki.
        for kept_out in ("/var/tmp", "/etc/maki", "/var/lib/maki", "work_dir"):
            self.assertNotIn(kept_out, collect)

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_the_collected_run_directory_leaves_out_the_snapshot_and_builds(self):
        with tempfile.TemporaryDirectory(prefix="maki-ci-collect-") as directory:
            root = Path(directory)
            run = root / "home/logs/maki-privileged-validation-20261126T000000Z-1"
            for name in ("source/scripts", "target/release", "build/debug"):
                (run / name).mkdir(parents=True)
                (run / name / "file").write_text("large\n")
            for name in ("run.log", "status", "maki-detach.txt", "detach-opener.txt"):
                (run / name).write_text("evidence\n")
            (root / "home/logs/maki-privileged-validation.latest").symlink_to(run.name)
            binary = root / "bin"
            binary.mkdir()
            (binary / "sudo").write_text("#!/bin/sh\necho journal\n")
            (binary / "sudo").chmod(0o700)
            env = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"],
                       HOME=str(root / "home"), RUNNER_TEMP=str(root / "temp"))
            result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
                                     step_script("collect logs")], cwd=root, env=env,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            archive = root / "temp/kernel-lifecycle-logs/privileged-run.tar.gz"
            members = subprocess.run(["tar", "-tzf", str(archive)], capture_output=True, text=True,
                                     check=True).stdout.split()
            self.assertEqual(sorted(member.removeprefix("./") for member in members if member != "./"),
                             ["detach-opener.txt", "maki-detach.txt", "run.log", "status"])
            for name in ("kernel.log", "maki-units.log", "udev.log"):
                self.assertEqual((root / "temp/kernel-lifecycle-logs" / name).read_text(), "journal\n")
            # Each tool's version under the command that printed it, also
            # where the tool is missing, and in the job's log.
            versions = (root / "temp/kernel-lifecycle-logs/versions.txt").read_text()
            # LVM's version lines need root (it opens /dev/mapper/control)
            # and its warnings about inherited descriptors suppressed.
            for command in ("uname -srvm", "nbdkit --version",
                            "sudo env LVM_SUPPRESS_FD_WARNINGS=1 lvm version", "mkfs.xfs -V",
                            "udevadm --version", "sudo --version"):
                self.assertIn(f"$ {command}\n", versions)
            self.assertIn(versions, result.stdout)


# The booted-host jobs: each guest's package built on its own distribution,
# then a fresh guest per suite booted from a pinned cloud image under KVM.
BOOTED_GUESTS = {
    # guest: (package job, guest job, build container, package file, builder)
    "debian12": ("debian12-package", "debian12-guest", "debian:12", "maki.deb",
                 "packaging/debian/build-deb.py"),
    "el9": ("el9-package", "el9-guest", "quay.io/centos/centos:stream9", "maki.rpm",
            "packaging/rpm/build-rpm.py"),
}
# The workflow both guest jobs call, and its one job.
GUEST_WORKFLOW = ROOT / ".github" / "workflows" / "booted-guest.yml"
GUEST_CALL = "./.github/workflows/booted-guest.yml"
GUEST_WORKFLOW_JOB = "booted-guest.yml: guest"
BOOTED_DRIVER = "python3 -B scripts/booted-host-validation.py"
BOOTED_GUEST_STEPS = [
    "actions/checkout", "runner host", "enable KVM", "QEMU and seed tools",
    "actions/download-artifact", "image cache key", "actions/cache/restore", "guest image",
    "actions/cache/save", "guest payload", "boot the guest", "guest facts",
    "guest package manager", "installation guide and quick start", "privileged runner lifecycle",
    "guest versions", "collect guest logs", "actions/upload-artifact",
]


def guest_workflow_job():
    """The body of booted-guest.yml's one job, `guest`."""
    found = dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)",
                            GUEST_WORKFLOW.read_text().split("\njobs:\n", 1)[1]))
    assert list(found) == ["guest"], list(found)
    return found["guest"]


def guest_phase(phase, timeout, *extra):
    """The command a guest step runs: one phase of the guest script, as root,
    under a time limit that runs as root too (--root puts `timeout` inside
    sudo, so it reaches the phase's root children)."""
    return (f'{BOOTED_DRIVER} run --work "$RUNNER_TEMP/guest" --timeout {timeout} --root -- python3 -B '
            f'/var/tmp/maki-ci/booted-host-guest.py {phase} --guest "$GUEST"' + "".join(
                f" {word}" for word in extra))


# How much later than a command's own limit the driver gives up on the
# connection (CONNECTION_MARGIN), and how far an SSH probe of the boot can
# overrun the boot's deadline.
BOOTED_CONNECTION_MARGIN = 90
BOOTED_PROBE_OVERRUN = 60


class BootedHostJobs(unittest.TestCase):
    """A booted Debian 12 and a booted EL9 guest per suite, on every change:
    the guides' install steps, the quick start and the first-volume bootstrap
    with the package from the commit, and the privileged runner's lifecycle
    with that package's binaries; on EL9 with SELinux enforcing. Both guest
    jobs call one workflow, booted-guest.yml, so their steps cannot drift."""

    def setUp(self):
        self.jobs = jobs()
        for guest, (package, guest_job, *_rest) in BOOTED_GUESTS.items():
            self.assertIn(package, self.jobs, f"ci.yml has no {package} job")
            self.assertIn(guest_job, self.jobs, f"ci.yml has no {guest_job} job")
        self.guest = guest_workflow_job()
        self.jobs[GUEST_WORKFLOW_JOB] = self.guest

    def steps_of(self, job):
        return steps(self.jobs[job])

    def step(self, job, name):
        found = dict(self.steps_of(job))
        self.assertIn(name, found, f"{job} has no step {name!r}")
        return found[name]

    def run_line(self, job, name):
        """A step's `run:` command, which must be a single line."""
        body = self.step(job, name)
        match = re.search(r"(?m)^        run: (?!\|)(.+)$", body)
        self.assertIsNotNone(match, f"{job}'s {name!r} runs one command")
        return match.group(1)

    def test_each_guest_job_calls_the_guest_workflow_after_its_own_package(self):
        for guest, (package, guest_job, *_rest) in BOOTED_GUESTS.items():
            with self.subTest(guest=guest):
                # The guest job waits for its own package only: one
                # distribution's failure does not hide the other's verdict.
                code = "".join(line for line in self.jobs[guest_job].splitlines(keepends=True)
                               if not line.lstrip().startswith("#"))
                self.assertEqual(code.strip(), f"needs: {package}\n    uses: {GUEST_CALL}\n"
                                               f"    with:\n      guest: {guest}")
                # The workflow downloads the artifact <guest>-package.
                self.assertEqual(package, f"{guest}-package")
        workflow = GUEST_WORKFLOW.read_text()
        # Called only, with the guest as its one input.
        self.assertIn("\non:\n  workflow_call:\n    inputs:\n      guest:\n", workflow)
        triggers = workflow[workflow.index("\non:\n"):workflow.index("\npermissions:\n")]
        self.assertEqual(re.findall(r"(?m)^  (\S+):", triggers), ["workflow_call"])
        self.assertEqual(re.findall(r"(?m)^      (\S+):", triggers), ["guest"])
        self.assertIn("        required: true\n        type: string\n", triggers)

    def test_every_job_runs_on_every_change_with_a_time_limit_and_bash(self):
        for guest, (package, guest_job, *_rest) in BOOTED_GUESTS.items():
            for job in (package, guest_job, GUEST_WORKFLOW_JOB):
                with self.subTest(job=job):
                    body = self.jobs[job]
                    self.assertNotRegex(body, r"(?m)^    (?:if|continue-on-error):")
                    self.assertNotIn("continue-on-error", body)
                    if job == guest_job:
                        continue
                    self.assertIn("\n    runs-on: ubuntu-latest\n", "\n" + body)
                    self.assertRegex(body, r"(?m)^    timeout-minutes: \d+$")
                    self.assertRegex(body, r"(?m)^    defaults:\n      run:\n        shell: bash\n")
            self.assertNotRegex(self.jobs[package], r"(?m)^    needs:")

    def test_every_step_has_a_time_limit_and_the_job_outlasts_them(self):
        # A hung step fails by its own limit, so the steps after it, the log
        # collection above all, still run within the job's.
        packages = [package for package, *_rest in BOOTED_GUESTS.values()]
        for job in (*packages, GUEST_WORKFLOW_JOB):
            total = int(re.search(r"(?m)^    timeout-minutes: (\d+)$", self.jobs[job]).group(1))
            limits = {}
            for name, body in self.steps_of(job):
                with self.subTest(job=job, step=name):
                    found = re.findall(r"(?m)^        timeout-minutes: (\d+)$", body)
                    self.assertEqual(len(found), 1, body)
                    limits[name] = int(found[0])
            running = sum(limits.values())
            if job == GUEST_WORKFLOW_JOB:
                # One of the two suite steps runs in each of the job's guests.
                running -= min(limits["installation guide and quick start"],
                               limits["privileged runner lifecycle"])
            with self.subTest(job=job):
                self.assertLess(running, total)

    def test_each_package_is_built_from_the_commit_on_its_own_distribution(self):
        baseline = [name for name, _ in steps(self.jobs["pr"]) if name.startswith("dtolnay/")][:1]
        for guest, (package, _job, container, filename, builder) in BOOTED_GUESTS.items():
            with self.subTest(guest=guest):
                body = self.jobs[package]
                self.assertIn(f"\n    container: {container}\n", "\n" + body)
                names = [name for name, _ in self.steps_of(package)]
                self.assertEqual([name for name in names if name.startswith("dtolnay/")], baseline)
                self.assertEqual(toolchains(body), toolchains(self.jobs["pr"])[:1])
                self.assertIn(f"key: {package}", self.step(package, "Swatinem/rust-cache"))
                # git before the checkout, and root's git trusts the workspace.
                self.assertLess(names.index("build dependencies"), names.index("actions/checkout"))
                self.assertIn('git config --global --add safe.directory "$GITHUB_WORKSPACE"',
                              self.step(package, "root in the runner-owned workspace"))
                self.assertIn("run: cargo build --release --locked -p maki -p maki-attach -p maki-check "
                              "-p maki-nbdkit\n", self.step(package, "packaged binaries"))
                build = self.step(package, "guest package")
                self.assertIn(f"python3 -B {builder} --release-dir target/release", build)
                self.assertIn(f"--output dist/{filename}", build)
                # The installed package keeps its native library requirements.
                self.assertNotIn("--no-shlibdeps", build)
                self.assertNotIn("--no-autoreq", build)
                self.assertIn("git rev-parse --verify 'HEAD^{commit}' > dist/source-revision", build)
                self.assertIn(f"sha256sum {filename} source-revision | tee SHA256SUMS", build)
                upload = self.step(package, "actions/upload-artifact")
                self.assertIn(f"name: {package}\n", upload)
                self.assertIn("path: dist\n", upload)
                self.assertIn("if-no-files-found: error\n", upload)
                self.assertEqual(names[-1], "actions/upload-artifact")

    def test_each_suite_gets_a_fresh_guest_on_a_runner_vm(self):
        # QEMU runs on the runner VM itself, not in a container.
        self.assertNotIn("container:", self.guest)
        self.assertRegex(self.guest, r"(?m)^    strategy:\n      fail-fast: false\n      matrix:\n"
                                     r"        suite: \[guides, runner\]\n")
        self.assertRegex(self.guest, r"(?m)^    env:\n      GUEST: \$\{\{ inputs\.guest \}\}\n"
                                     r"      SUITE: \$\{\{ matrix\.suite \}\}\n")

    def test_the_guest_steps_run_in_order(self):
        expected = list(BOOTED_GUEST_STEPS)
        expected.insert(expected.index("guest versions"), "SELinux")
        self.assertEqual([name for name, _ in self.steps_of(GUEST_WORKFLOW_JOB)], expected)

    def test_kvm_is_opened_to_the_runner_user_and_required(self):
        kvm = self.step(GUEST_WORKFLOW_JOB, "enable KVM")
        self.assertIn('KERNEL=="kvm", GROUP="kvm", MODE="0666"', kvm)
        self.assertIn("sudo udevadm trigger --name-match=kvm", kvm)
        for check in ("test -r /dev/kvm", "test -w /dev/kvm"):
            self.assertIn(check, kvm)
        tools = self.step(GUEST_WORKFLOW_JOB, "QEMU and seed tools")
        for tool in ("qemu-system-x86", "qemu-utils", "genisoimage", "openssh-client"):
            self.assertIn(tool, tools)
        boot = self.step(GUEST_WORKFLOW_JOB, "boot the guest")
        # KVM is the driver's default; TCG is for a local trial only.
        self.assertNotIn("--accel", boot)
        self.assertIn(f'{BOOTED_DRIVER} boot --guest "$GUEST" --images "$RUNNER_TEMP/images" '
                      '--work "$RUNNER_TEMP/guest"', boot)
        self.assertIn(f'{BOOTED_DRIVER} copy-in --work "$RUNNER_TEMP/guest" --timeout ', boot)
        self.assertIn(' "$RUNNER_TEMP/payload"\n', boot)

    def test_the_boot_and_the_copy_end_within_the_boot_steps_limit(self):
        body = self.step(GUEST_WORKFLOW_JOB, "boot the guest")
        minutes = int(re.search(r"(?m)^        timeout-minutes: (\d+)$", body).group(1))
        boot = int(re.search(r" boot --guest .*--timeout (\d+)\n", body).group(1))
        copy = int(re.search(r" copy-in --work \S+ --timeout (\d+) ", body).group(1))
        # The boot's deadline, a probe that overruns it, cloud-init's wait
        # given up after its margin, then the copy, and a minute for the
        # keys, the seed and QEMU's start.
        self.assertLess(boot + BOOTED_PROBE_OVERRUN + BOOTED_CONNECTION_MARGIN + copy + 60,
                        minutes * 60)

    def test_the_image_is_cached_by_its_pin_and_verified_after_a_hit(self):
        job = GUEST_WORKFLOW_JOB
        names = [name for name, _ in self.steps_of(job)]
        key = self.step(job, "image cache key")
        self.assertIn("        id: image\n", key)
        self.assertEqual(self.run_line(job, "image cache key"),
                         f'{BOOTED_DRIVER} image-key --guest "$GUEST" >> "$GITHUB_OUTPUT"')
        restore = self.step(job, "actions/cache/restore")
        save = self.step(job, "actions/cache/save")
        for body in (restore, save):
            self.assertIn("          key: ${{ steps.image.outputs.key }}\n", body)
            self.assertIn("          path: ${{ runner.temp }}/images\n", body)
            # Only the pinned image: never an older pin's.
            self.assertNotIn("restore-keys", body)
        self.assertIn("        id: image-cache\n", restore)
        self.assertIn("        if: steps.image-cache.outputs.cache-hit != 'true'\n", save)
        # fetch checks a restored image's digest as it checks a download.
        self.assertLess(names.index("image cache key"), names.index("actions/cache/restore"))
        self.assertLess(names.index("actions/cache/restore"), names.index("guest image"))
        self.assertLess(names.index("guest image"), names.index("actions/cache/save"))

    def test_the_guest_gets_the_package_its_package_job_built(self):
        job = GUEST_WORKFLOW_JOB
        download = self.step(job, "actions/download-artifact")
        # The caller's package job (the call test requires <guest>-package).
        self.assertIn("name: ${{ inputs.guest }}-package\n", download)
        self.assertIn("path: ${{ runner.temp }}/package\n", download)
        self.assertEqual(self.run_line(job, "guest image"),
                         f'{BOOTED_DRIVER} fetch --guest "$GUEST" --directory "$RUNNER_TEMP/images"')
        self.assertEqual(self.run_line(job, "guest payload"),
                         f'{BOOTED_DRIVER} payload --guest "$GUEST" --suite "$SUITE" --package '
                         '"$RUNNER_TEMP/package" --output "$RUNNER_TEMP/payload"')

    def test_each_phase_runs_as_root_in_the_guest_within_its_steps_limit(self):
        phases = {"guest facts": ("facts", None), "guest package manager": ("prepare", None),
                  "installation guide and quick start": ("guides", "matrix.suite == 'guides'"),
                  "privileged runner lifecycle": ("runner", "matrix.suite == 'runner'"),
                  "SELinux": ("selinux", "${{ !cancelled() && inputs.guest == 'el9' }}"),
                  "guest versions": ("versions", "${{ !cancelled() }}")}
        for name, (phase, condition) in phases.items():
            with self.subTest(step=name):
                body = self.step(GUEST_WORKFLOW_JOB, name)
                self.assertEqual(re.findall(r"(?m)^        if: (.*)$", body),
                                 [condition] if condition else [])
                line = self.run_line(GUEST_WORKFLOW_JOB, name)
                timeout = int(re.search(r"--timeout (\d+) ", line).group(1))
                extra = ('--suite "$SUITE"',) if phase == "selinux" else ()
                self.assertEqual(line, guest_phase(phase, timeout, *extra))
                # The guest's own limit ends the phase before the step's.
                minutes = int(re.search(r"(?m)^        timeout-minutes: (\d+)$", body).group(1))
                self.assertLess(timeout + 90, minutes * 60)

    def test_only_the_el9_guest_records_selinux(self):
        # The guest reaches the steps only through the input: as $GUEST, in
        # the artifacts' names and in the SELinux step's condition.
        selinux = self.step(GUEST_WORKFLOW_JOB, "SELinux")
        self.assertIn("inputs.guest == 'el9'", selinux)
        for name, body in self.steps_of(GUEST_WORKFLOW_JOB):
            with self.subTest(step=name):
                if name != "SELinux":
                    self.assertNotIn("selinux", body.lower())
                    self.assertNotIn("el9", body)
                self.assertNotIn("debian12", body)
                self.assertNotIn("matrix.guest", body)
        self.assertEqual(self.guest.count("inputs.guest"), 4)

    def test_the_logs_are_always_collected_and_kept(self):
        job = GUEST_WORKFLOW_JOB
        collect = self.step(job, "collect guest logs")
        self.assertIn("if: always()", collect)
        self.assertEqual(self.run_line(job, "collect guest logs"),
                         f'{BOOTED_DRIVER} finish --work "$RUNNER_TEMP/guest" '
                         '--output "$RUNNER_TEMP/guest-logs"')
        upload = self.step(job, "actions/upload-artifact")
        self.assertIn("if: always()", upload)
        # <guest>-guest-<suite>-logs, as the testing guide names them.
        self.assertIn("name: ${{ inputs.guest }}-guest-${{ matrix.suite }}-logs\n", upload)
        self.assertIn("path: ${{ runner.temp }}/guest-logs\n", upload)
        for kept_out in ("/etc/maki", "/var/lib/maki", "id_ed25519", "seed"):
            self.assertNotIn(kept_out, collect + upload)


FAKE_CARGO_FUZZ = r'''#!/usr/bin/env python3
import json
import os
import sys
arguments = sys.argv[1:]
if arguments == ["fuzz", "list"]:
    listing = os.environ.get("FUZZ_LIST", "")
    if listing == "fail":
        sys.exit(2)
    if listing != "empty":
        print("\n".join(json.loads(os.environ["FUZZ_TARGETS"])))
    sys.exit(0)
if arguments[:2] != ["fuzz", "run"]:
    sys.exit("fixture: unexpected cargo arguments: " + " ".join(arguments))
with open(os.environ["FUZZ_CALLS"], "a") as calls:
    calls.write(json.dumps(arguments[2:]) + "\n")
sys.exit(1 if arguments[2] == os.environ.get("FUZZ_FAIL", "") else 0)
'''


def fuzz_targets():
    """The [[bin]] names of fuzz/Cargo.toml, in order."""
    return re.findall(r'(?m)^\[\[bin\]\]\nname = "([^"]+)"$', FUZZ_MANIFEST.read_text())


class FuzzJob(unittest.TestCase):
    """Every fuzz target runs from its committed seeds on a pinned nightly,
    where the release gates run and never on the pull-request path."""

    def setUp(self):
        self.job = jobs().get("fuzz")
        self.assertIsNotNone(self.job, "ci.yml has no fuzz job")
        self.steps = steps(self.job)
        self.names = [name for name, _ in self.steps]

    def step(self, name):
        return dict(self.steps)[name]

    def test_a_pinned_nightly_and_cargo_fuzz_off_the_pull_request_path(self):
        self.assertIn("\n    runs-on: ubuntu-latest\n", "\n" + self.job)
        self.assertRegex(self.job, r"(?m)^    timeout-minutes: \d+$")
        self.assertNotIn("continue-on-error", self.job)
        self.assertRegex(self.step("dtolnay/rust-toolchain"),
                         r"(?m)^          toolchain: nightly-\d{4}-\d{2}-\d{2}$")
        self.assertIn("run: cargo install cargo-fuzz --version 0.13.2 --locked\n",
                      self.step("install pinned cargo-fuzz"))
        self.assertIn("key: fuzz", self.step("Swatinem/rust-cache"))
        for job in ("pr", "latest-stable", "rhel9"):
            self.assertNotIn("cargo fuzz", jobs()[job])
            self.assertNotIn("nightly", jobs()[job])

    def test_the_fuzz_build_starts_from_the_workspace_lockfile(self):
        build = self.step("build every fuzz target")
        self.assertIn("cp Cargo.lock fuzz/Cargo.lock\n", build)
        self.assertLess(build.index("cp Cargo.lock fuzz/Cargo.lock\n"), build.index("cargo fuzz build"))
        self.assertLess(self.names.index("build every fuzz target"), self.names.index(FUZZ_STEP))

    def test_crates_the_workspace_lockfile_cannot_pin_are_pinned_exactly(self):
        # After `cp Cargo.lock fuzz/Cargo.lock` Cargo adds libFuzzer's crate
        # and its `arbitrary` at whatever version is newest unless the
        # manifest names one.
        lockfile = (ROOT / "Cargo.lock").read_text()
        for name in ("libfuzzer-sys", "arbitrary"):
            with self.subTest(name=name):
                self.assertNotIn(f'name = "{name}"', lockfile)
                self.assertRegex(FUZZ_MANIFEST.read_text(), rf'(?m)^{name} = "=\d+\.\d+\.\d+"$')

    def test_the_job_reads_the_repository_and_writes_nothing(self):
        self.assertRegex(self.job, r"(?m)^    permissions:\n      contents: read\n    [a-z]")

    def test_the_fuzzed_code_uses_the_workspace_patches(self):
        # Without them the fuzzed serde_json, bytes, hyper, rustls and
        # tungstenite would be the crates.io releases, not the vendored
        # copies production uses. The witness's and the remote providers'
        # targets put every patched crate in the fuzz crate's graph.
        root = re.search(r"(?ms)^\[patch\.crates-io\]\n(.*?)(?=^\[|\Z)", (ROOT / "Cargo.toml").read_text())
        fuzz = re.search(r"(?ms)^\[patch\.crates-io\]\n(.*?)(?=^\[|\Z)", FUZZ_MANIFEST.read_text())
        self.assertIsNotNone(fuzz, "fuzz/Cargo.toml patches nothing")
        patches = dict(re.findall(r'(?m)^(\w+) = \{ path = "([^"]+)" \}$', root.group(1)))
        for name, path in re.findall(r'(?m)^(\w+) = \{ path = "([^"]+)" \}$', fuzz.group(1)):
            self.assertEqual("../" + patches[name], path, name)
        self.assertGreaterEqual(set(patches), {"serde_json", "bytes", "hyper", "rustls", "tungstenite"})
        for name in patches:
            with self.subTest(name=name):
                self.assertRegex(fuzz.group(1), rf"(?m)^{name} = ")

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_every_target_runs_briefly_from_its_seeds_and_a_crash_fails_the_job(self):
        self.assertIn("shell: bash", self.step(FUZZ_STEP))
        targets = fuzz_targets()
        self.assertGreaterEqual(len(targets), 16)
        for target in ("witness_rpc", "witness_etcd", "http_response", "websocket_response",
                       "grpc_response", "helper_reports", "helper_sysfs"):
            self.assertIn(target, targets)
        lengths = campaign()
        for failing in ("", targets[len(targets) // 2]):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory(prefix="maki-ci-fuzz-") as directory:
                root = Path(directory)
                binary = root / "bin"
                binary.mkdir()
                cargo = binary / "cargo"
                cargo.write_text(FAKE_CARGO_FUZZ)
                cargo.chmod(0o700)
                (root / "scripts").mkdir()
                shutil.copy(CAMPAIGN, root / "scripts" / "fuzz_campaign.py")
                # One target has a corpus kept from a campaign; the others
                # have none yet.
                kept = targets[1]
                (root / "fuzz" / "corpus-min" / kept).mkdir(parents=True)
                (root / "fuzz" / "corpus-min" / kept / "input").write_bytes(b"kept")
                calls = root / "calls.jsonl"
                environment = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"],
                                   FUZZ_TARGETS=json.dumps(targets), FUZZ_CALLS=str(calls),
                                   FUZZ_FAIL=failing)
                result = subprocess.run(["bash", "-e", "-c", step_script(FUZZ_STEP)], cwd=root,
                                        env=environment, capture_output=True, text=True, timeout=60)
                ran = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
                if failing:
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(ran[-1][0], failing)
                    continue
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual([call[0] for call in ran], targets)
                for call in ran:
                    target = call[0]
                    # New inputs go to the uncommitted corpus; the seeds and
                    # the corpus kept from a campaign, where there is one,
                    # are only read.
                    self.assertEqual(call[1:call.index("--")],
                                     [f"fuzz/corpus/{target}", f"fuzz/seeds/{target}"]
                                     + ([f"fuzz/corpus-min/{target}"] if target == kept else []))
                    self.assertTrue((root / "fuzz" / "corpus" / target).is_dir())
                    options = call[call.index("--") + 1:]
                    self.assertTrue(any(re.fullmatch(r"-max_total_time=\d+", option) for option in options),
                                    options)
                    self.assertTrue(any(re.fullmatch(r"-timeout=\d+", option) for option in options), options)
                    length = [option for option in options if option.startswith("-max_len=")]
                    self.assertEqual(len(length), 1, options)
                    # The qualification's length: beyond the bounds the
                    # target's readers check, and no committed seed is cut
                    # to it (scripts/test_fuzz_qualification_validation.py).
                    self.assertEqual(int(length[0].split("=")[1]), lengths.max_len(target), target)
                    if target in ("format_decoders", "format_records"):
                        # A superblock frame is 4096 bytes after the selector.
                        self.assertGreater(int(length[0].split("=")[1]), 4097)
                    if target == "nbd_handshake":
                        # Beyond the client's 64 KiB byte limit.
                        self.assertGreater(int(length[0].split("=")[1]), 64 * 1024)

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_a_target_list_that_fails_or_is_empty_fails_the_step(self):
        for listing in ("fail", "empty"):
            with self.subTest(listing=listing), tempfile.TemporaryDirectory(prefix="maki-ci-fuzz-") as directory:
                root = Path(directory)
                binary = root / "bin"
                binary.mkdir()
                cargo = binary / "cargo"
                cargo.write_text(FAKE_CARGO_FUZZ)
                cargo.chmod(0o700)
                calls = root / "calls.jsonl"
                environment = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"],
                                   FUZZ_TARGETS=json.dumps(fuzz_targets()), FUZZ_CALLS=str(calls),
                                   FUZZ_LIST=listing)
                result = subprocess.run(["bash", "-e", "-c", step_script(FUZZ_STEP)], cwd=root,
                                        env=environment, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse(calls.exists(), "a target ran without a list")

    def test_a_crash_input_is_kept(self):
        upload = self.step("actions/upload-artifact")
        self.assertIn("if: failure()", upload)
        self.assertIn("path: fuzz/artifacts", upload)



class BigEndianSeedReplay(unittest.TestCase):
    """Every committed fuzz seed replayed on a big-endian host, s390x under
    qemu-user, on every change: the netlink seeds are a little-endian
    host's, and the replay of a big-endian host takes another path."""

    def setUp(self):
        self.job = jobs().get("big-endian-seeds")
        self.assertIsNotNone(self.job, "ci.yml has no big-endian-seeds job")
        self.steps = steps(self.job)
        self.names = [name for name, _ in self.steps]

    def step(self, name):
        return dict(self.steps)[name]

    def test_runs_on_every_change_on_the_baseline_toolchain(self):
        self.assertNotRegex(self.job, r"(?m)^    if:")
        self.assertIn("\n    runs-on: ubuntu-latest\n", "\n" + self.job)
        self.assertRegex(self.job, r"(?m)^    timeout-minutes: \d+$")
        self.assertNotIn("continue-on-error", self.job)
        self.assertIn("          targets: s390x-unknown-linux-gnu\n",
                      self.step("dtolnay/rust-toolchain"))
        self.assertEqual(toolchains(self.job), toolchains(jobs()["pr"])[:1])
        self.assertIn("key: big-endian-seeds", self.step("Swatinem/rust-cache"))

    def test_the_replay_is_cross_built_and_run_under_qemu(self):
        tools = self.step("s390x cross compiler and qemu-user")
        for package in ("gcc-s390x-linux-gnu", "libc6-dev-s390x-cross", "qemu-user"):
            self.assertRegex(tools, rf"apt-get install [^\n]*\b{package}\b")
        replay = self.step("replay every committed seed on s390x")
        for line in ("CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER: s390x-linux-gnu-gcc\n",
                     "CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER: qemu-s390x -L /usr/s390x-linux-gnu\n",
                     "CC_s390x_unknown_linux_gnu: s390x-linux-gnu-gcc\n"):
            self.assertIn(line, replay)
        self.assertIn("cargo test --locked -p maki-fuzz-harness --target s390x-unknown-linux-gnu "
                      "--test review_fuzz_corpus", replay)
        self.assertLess(self.names.index("s390x cross compiler and qemu-user"),
                        self.names.index("the target is big-endian"))
        self.assertLess(self.names.index("the target is big-endian"),
                        self.names.index("replay every committed seed on s390x"))

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_a_target_that_is_not_big_endian_fails_the_job(self):
        for endian, passes in (("big", True), ("little", False)):
            with self.subTest(endian=endian), tempfile.TemporaryDirectory(prefix="maki-ci-be-") as directory:
                root = Path(directory)
                binary = root / "bin"
                binary.mkdir()
                for tool, text in (("rustc", f'target_arch="s390x"\ntarget_endian="{endian}"\n'),
                                   ("qemu-s390x", "qemu-s390x version 8.2.2\n")):
                    (binary / tool).write_text(f"#!/bin/sh\nprintf '%s' '{text}'\n")
                    (binary / tool).chmod(0o700)
                environment = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"])
                result = subprocess.run(["bash", "-e", "-c", step_script("the target is big-endian")],
                                        cwd=root, env=environment, capture_output=True, text=True,
                                        timeout=10)
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)


def qualification_jobs():
    """Each job of the qualification workflow, by name, in order."""
    text = QUALIFICATION.read_text().split("\njobs:\n", 1)[1]
    return dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)", text))


def job_step_script(job, name):
    """The `run` block of the step `name` of a job's body."""
    step = job.split(f"      - name: {name}\n", 1)[1]
    run = re.search(r"(?m)^        run: \|\n((?:          .*\n)+)", step)
    assert run is not None, f"{name} must have an executable shell block"
    return "".join(line[10:] + "\n" for line in run.group(1).splitlines())


def run_bash(script, root, environment):
    # The workflow's default shell: bash with -e and pipefail.
    return subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                          cwd=root, env=dict(os.environ, **environment), capture_output=True,
                          text=True, timeout=60)


class FuzzQualificationWorkflow(unittest.TestCase):
    """SPEC §56's 24 CPU-hours per fuzz target, on hosted runners, dispatched
    by hand: shards of one build, merged corpora and a recorded verdict."""

    def setUp(self):
        self.assertTrue(QUALIFICATION.is_file(), "there is no .github/workflows/fuzz-qualification.yml")
        self.text = QUALIFICATION.read_text()
        self.jobs = qualification_jobs()

    def step(self, job, name):
        return dict(steps(self.jobs[job]))[name]

    def names(self, job):
        return [name for name, _ in steps(self.jobs[job])]

    def test_it_runs_only_when_dispatched_with_the_campaigns_inputs(self):
        on = self.text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(re.findall(r"(?m)^  (\w+):", on), ["workflow_dispatch"])
        inputs = dict(re.findall(r'(?ms)^      (\w+):\n(?:        [^\n]*\n)*?        default: "?([^"\n]+)"?\n', on))
        self.assertEqual(inputs, {"targets": "all", "cpu_hours": "24", "shard_hours": "5",
                                  "max_parallel": "16"})
        self.assertRegex((ROOT / "SPEC.md").read_text(), r"\nparser fuzz +24 CPU-hours / target\n")

    def test_it_reads_the_repository_and_writes_nothing(self):
        self.assertIn("\npermissions:\n  contents: read\n\n", self.text)
        self.assertNotRegex(self.text, r"(?m)^    permissions:")
        self.assertNotIn("secrets.", self.text)
        self.assertIn("\ndefaults:\n  run:\n    shell: bash\n", self.text)
        self.assertIn("\nconcurrency:\n  group: fuzz-qualification\n  cancel-in-progress: false\n",
                      self.text)

    def test_inputs_and_matrix_values_reach_the_shell_only_through_the_environment(self):
        for job, body in self.jobs.items():
            for name, step in steps(body):
                run = re.search(r"(?ms)^        run: (.*?)(?=^        [\w-]+:|\Z)", step)
                if run:
                    with self.subTest(job=job, step=name):
                        self.assertNotIn("${{", run.group(1))

    def test_every_job_has_a_time_limit_a_hosted_runner_allows(self):
        self.assertEqual(list(self.jobs), ["plan", "build", "fuzz", "merge", "summary"])
        for job, body in self.jobs.items():
            with self.subTest(job=job):
                limit = re.search(r"(?m)^    timeout-minutes: (\d+)$", body)
                self.assertIsNotNone(limit)
                self.assertLessEqual(int(limit.group(1)), 360)
                self.assertIn("\n    runs-on: ubuntu-latest\n", "\n" + body)
                self.assertNotIn("continue-on-error", body)

    def test_the_jobs_run_plan_build_fuzz_merge_summary(self):
        needs = {job: re.search(r"(?m)^    needs: (.+)$", body) for job, body in self.jobs.items()}
        self.assertIsNone(needs["plan"])
        self.assertEqual({job: match.group(1) for job, match in needs.items() if match}, {
            "build": "plan", "fuzz": "[plan, build]", "merge": "[plan, build, fuzz]",
            "summary": "[plan, build, fuzz, merge]"})
        # A failed shard's corpus is still merged; the summary runs whatever
        # the other jobs did, and reports what is missing.
        self.assertIn("    if: ${{ !cancelled() && needs.build.result == 'success' }}\n", self.jobs["merge"])
        self.assertIn("    if: ${{ always() && needs.plan.result == 'success' }}\n", self.jobs["summary"])
        self.assertRegex(self.jobs["plan"], r"(?m)^      (plan|matrix|targets|max_parallel): "
                                            r"\$\{\{ steps\.plan\.outputs\.\1 \}\}$")
        self.assertEqual(len(re.findall(r"(?m)^      (\w+): \$\{\{ steps\.plan\.outputs\.\1 \}\}$",
                                        self.jobs["plan"])), 4)

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_the_plan_step_hands_the_dispatched_inputs_to_the_script(self):
        with tempfile.TemporaryDirectory(prefix="maki-ci-qualification-") as directory:
            temp = Path(directory)
            output = temp / "output"
            environment = {"TARGETS": "all", "CPU_HOURS": "24", "SHARD_HOURS": "5",
                           "MAX_PARALLEL": "16", "RUNNER_TEMP": str(temp), "GITHUB_OUTPUT": str(output)}
            result = run_bash(job_step_script(self.jobs["plan"], "plan the shards"), ROOT, environment)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
            plan = json.loads(outputs["plan"])
            self.assertEqual(plan["targets"], fuzz_targets())
            self.assertEqual(json.loads(outputs["matrix"]), plan["matrix"])
            self.assertEqual(len(plan["matrix"]), 2 * len(fuzz_targets()))
            self.assertEqual(outputs["max_parallel"], "16")
            output.unlink()
            environment["CPU_HOURS"] = "0"
            result = run_bash(job_step_script(self.jobs["plan"], "plan the shards"), ROOT, environment)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists() and output.read_text(), "a refused plan wrote outputs")

    def test_the_build_is_the_fuzz_jobs(self):
        ci = dict(steps(jobs()["fuzz"]))
        for name in ("dtolnay/rust-toolchain", "install pinned cargo-fuzz"):
            with self.subTest(step=name):
                self.assertEqual(self.step("build", name), ci[name])
        build = self.step("build", "build every fuzz target")
        self.assertLess(build.index("cp Cargo.lock fuzz/Cargo.lock\n"), build.index("cargo fuzz build\n"))
        self.assertEqual(self.names("build")[-2:], ["actions/upload-artifact"] * 2)
        uploads = [step for name, step in steps(self.jobs["build"]) if name == "actions/upload-artifact"]
        self.assertIn("name: fuzz-binaries\n", uploads[0])
        self.assertIn("name: fuzz-build\n", uploads[1])

    @unittest.skipUnless(os.name == "posix", "the steps run in bash on Linux runners")
    def test_the_planned_binaries_are_packed_with_their_digests_and_checked_unpacked(self):
        with tempfile.TemporaryDirectory(prefix="maki-ci-qualification-") as directory:
            root = Path(directory)
            release = root / "fuzz/target/x86_64-unknown-linux-gnu/release"
            release.mkdir(parents=True)
            for target in ("format_decoders", "witness_etcd", "helper_sysfs"):
                (release / target).write_text(f"#!/bin/sh\necho {target}\n")
                (release / target).chmod(0o755)
            binary = root / "bin"
            binary.mkdir()
            for tool, text in (("rustc", "rustc 1.102.0-nightly"), ("cargo", "cargo-fuzz 0.13.2")):
                (binary / tool).write_text(f"#!/bin/sh\necho '{text}'\n")
                (binary / tool).chmod(0o700)
            temp = root / "temp"
            temp.mkdir()
            environment = {"PATH": str(binary) + os.pathsep + os.environ["PATH"],
                           "TARGETS": json.dumps(["format_decoders", "witness_etcd"]),
                           "RUNNER_TEMP": str(temp), "GITHUB_SHA": "f" * 40}
            result = run_bash(job_step_script(self.jobs["build"], "package the planned targets"),
                              root, environment)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            members = subprocess.run(["tar", "-tvf", str(temp / "fuzz-binaries.tar")],
                                     capture_output=True, text=True, check=True).stdout
            self.assertRegex(members, r"(?m)^-rwxr-xr-x .* binaries/witness_etcd$")
            self.assertNotIn("helper_sysfs", members)
            sums = (temp / "build-record" / "SHA256SUMS").read_text()
            self.assertEqual([line.split()[1] for line in sums.splitlines()],
                             ["format_decoders", "witness_etcd"])
            self.assertIn("revision " + "f" * 40, (temp / "build-record" / "versions.txt").read_text())
            # Each shard and merge unpacks and checks that build.
            unpack = job_step_script(self.jobs["fuzz"], "unpack the build")
            self.assertEqual(job_step_script(self.jobs["merge"], "unpack the build"),
                             "\n".join(unpack.splitlines()[:3]) + "\n")
            shutil.rmtree(temp / "binaries")
            result = run_bash(unpack, root, environment)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(os.access(temp / "binaries" / "witness_etcd", os.X_OK))
            (temp / "binaries" / "witness_etcd").write_text("#!/bin/sh\necho changed\n")
            subprocess.run(["tar", "-C", str(temp), "-cf", str(temp / "fuzz-binaries.tar"), "binaries"],
                           check=True)
            result = run_bash(unpack, root, environment)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_each_shard_fuzzes_the_build_on_its_matrix_entry(self):
        fuzz = self.jobs["fuzz"]
        self.assertIn("    strategy:\n      fail-fast: false\n"
                      "      max-parallel: ${{ fromJSON(needs.plan.outputs.max_parallel) }}\n"
                      "      matrix:\n        include: ${{ fromJSON(needs.plan.outputs.matrix) }}\n", fuzz)
        self.assertEqual(self.names("fuzz")[:4], ["actions/checkout", "actions/download-artifact",
                                                  "unpack the build", "fuzz the shard"])
        shard = self.step("fuzz", "fuzz the shard")
        self.assertIn("        timeout-minutes: ${{ matrix.minutes }}\n", shard)
        for variable, value in (("TARGET", "matrix.target"), ("SHARD", "matrix.shard"),
                                ("CPU_SECONDS", "matrix.cpu_seconds"),
                                ("WALL_SECONDS", "matrix.wall_seconds"), ("WORKERS", "matrix.workers")):
            self.assertIn(f"          {variable}: ${{{{ {value} }}}}\n", shard)
        script = job_step_script(fuzz, "fuzz the shard")
        # The script itself is the step's process, which alone the runner
        # signals when it interrupts the step (StepCancellation in
        # scripts/test_fuzz_qualification_validation.py).
        self.assertEqual(shlex.split(script.replace("\\\n", " ")), [
            "exec", "python3", "-B", "scripts/fuzz_campaign.py", "run", "--binary", "$RUNNER_TEMP/binaries/$TARGET",
            "--target", "$TARGET", "--shard", "$SHARD", "--cpu-seconds", "$CPU_SECONDS",
            "--wall-seconds", "$WALL_SECONDS", "--workers", "$WORKERS", "--seeds", "fuzz/seeds/$TARGET",
            "--kept", "fuzz/corpus-min/$TARGET", "--out", "$RUNNER_TEMP/shard"])
        # Every key the step reads is in the plan's matrix entries.
        entry = campaign().plan("journal_scan", "1", "5", "4")["matrix"][0]
        for key in re.findall(r"\$\{\{ matrix\.(\w+) \}\}", fuzz):
            self.assertIn(key, entry)
        # The shard's output is uploaded as one archive, packed whatever the
        # fuzzing step did, and the merge reads it by the script's name.
        self.assertEqual(self.names("fuzz")[4:6], ["pack the shard", "actions/upload-artifact"])
        self.assertIn("        if: always()\n", self.step("fuzz", "pack the shard"))
        self.assertEqual(campaign().SHARD_ARCHIVE, "shard.tar")
        uploads = [step for name, step in steps(fuzz) if name == "actions/upload-artifact"]
        self.assertEqual(len(uploads), 3)
        for upload, condition, name, path in (
                (uploads[0], "always()", "fuzz-shard-${{ matrix.target }}-${{ matrix.shard }}",
                 "${{ runner.temp }}/shard.tar"),
                (uploads[1], "always()", "fuzz-stats-${{ matrix.target }}-${{ matrix.shard }}",
                 "${{ runner.temp }}/shard/shard.json"),
                (uploads[2], "failure()", "fuzz-crashes-${{ matrix.target }}-${{ matrix.shard }}",
                 "${{ runner.temp }}/shard/artifacts")):
            with self.subTest(name=name):
                self.assertIn(f"        if: {condition}\n", upload)
                self.assertIn(f"          name: {name}\n", upload)
                self.assertIn(f"          path: {path}\n", upload)

    def test_each_targets_shard_corpora_are_merged_with_its_seeds(self):
        merge = self.jobs["merge"]
        self.assertIn("      matrix:\n        target: ${{ fromJSON(needs.plan.outputs.targets) }}\n", merge)
        # Each shard's artifact to a directory of its own, named after it.
        download = [step for name, step in steps(merge) if name == "actions/download-artifact"][1]
        self.assertIn("          pattern: fuzz-shard-${{ matrix.target }}-*\n", download)
        self.assertIn("          path: ${{ runner.temp }}/shards\n", download)
        self.assertNotIn("merge-multiple", download)
        script = job_step_script(merge, "merge the seeds and the shard corpora")
        self.assertEqual(shlex.split(script.replace("\\\n", " ")), [
            "exec", "python3", "-B", "scripts/fuzz_campaign.py", "merge", "--binary", "$RUNNER_TEMP/binaries/$TARGET",
            "--target", "$TARGET", "--seeds", "fuzz/seeds/$TARGET", "--kept", "fuzz/corpus-min/$TARGET",
            "--shards", "$RUNNER_TEMP/shards", "--planned-shards", "$SHARDS", "--out", "$RUNNER_TEMP/merged"])
        # The merge needs a corpus of every shard the plan has.
        step = self.step("merge", "merge the seeds and the shard corpora")
        self.assertIn("          SHARDS: ${{ fromJSON(needs.plan.outputs.plan).shards }}\n", step)
        self.assertIn("shards", campaign().plan("journal_scan", "1", "5", "4"))
        # The merged corpus is uploaded as one archive too.
        self.assertEqual(self.names("merge")[-3:], ["pack the merged corpus", "actions/upload-artifact",
                                                    "actions/upload-artifact"])
        self.assertIn("        if: always()\n", self.step("merge", "pack the merged corpus"))
        uploads = [step for name, step in steps(merge) if name == "actions/upload-artifact"]
        self.assertEqual(len(uploads), 2)
        for upload, name, path in ((uploads[0], "fuzz-corpus-${{ matrix.target }}",
                                    "${{ runner.temp }}/merged.tar"),
                                   (uploads[1], "fuzz-coverage-${{ matrix.target }}",
                                    "${{ runner.temp }}/merged/coverage.json")):
            self.assertIn("        if: always()\n", upload)
            self.assertIn(f"          name: {name}\n", upload)
            self.assertIn(f"          path: {path}\n", upload)

    def packed(self, job, step, directory, files, tar=None):
        """Write `files` ({path: bytes}, or None for no directory at all)
        below RUNNER_TEMP/`directory`, run the job's step that packs it, with
        the shell script `tar` in place of tar if given, and return the
        step's result and the regular files of the archive it left ({path:
        bytes}), or None if it left none."""
        with tempfile.TemporaryDirectory(prefix="maki-ci-qualification-") as temp:
            temp = Path(temp)
            for name, data in (files or {}).items():
                (temp / directory / name).parent.mkdir(parents=True, exist_ok=True)
                (temp / directory / name).write_bytes(data)
            environment = {"RUNNER_TEMP": str(temp)}
            if tar is not None:
                (temp / "bin").mkdir()
                (temp / "bin" / "tar").write_text(tar)
                (temp / "bin" / "tar").chmod(0o700)
                environment["PATH"] = str(temp / "bin") + os.pathsep + os.environ["PATH"]
            result = run_bash(job_step_script(self.jobs[job], step), ROOT, environment)
            archive = temp / f"{directory}.tar"
            if not archive.exists():
                return result, None
            with tarfile.open(archive) as handle:
                found = {member.name: handle.extractfile(member).read()
                         for member in handle.getmembers() if member.isfile()}
            if directory == "shard":
                # What the merge reads of it once downloaded: the artifact
                # in a directory named after it.
                downloaded = temp / "shards" / "fuzz-shard-journal_scan-1"
                downloaded.mkdir(parents=True)
                shutil.copy(archive, downloaded / "shard.tar")
                sources, unmerged = campaign().shard_corpora(temp / "shards", "journal_scan", 1)
                self.assertEqual(unmerged, [])
                self.assertEqual([(source["shard"], source["inputs"]) for source in sources],
                                 [(1, sum(name.startswith("corpus/") for name in files))])
            return result, found

    @unittest.skipUnless(os.name == "posix", "the steps run in bash on Linux runners")
    def test_a_shards_output_and_the_merged_corpus_are_packed_into_one_archive_each(self):
        # A 24 CPU-hour shard's corpus held up to 405,750 inputs, and
        # upload-artifact@v4 fails on a directory of more than about 123,000.
        corpus = {f"corpus/{index:040x}": index.to_bytes(4, "big") * (index % 7) for index in range(3000)}
        shard = dict(corpus, **{"logs/worker-1-round-1.log": b"INFO: Seed: 1\n",
                                "artifacts/slow-unit-01": b"slow", "shard.json": b"{}\n"})
        merged = dict(corpus, **{"artifacts/crash-01": b"boom", "merge.log": b"MERGE-OUTER: attempt 1\n",
                                 "coverage.log": b"", "coverage.json": b"{}\n"})
        for job, step, directory, files in (("fuzz", "pack the shard", "shard", shard),
                                            ("merge", "pack the merged corpus", "merged", merged)):
            with self.subTest(step=step):
                result, found = self.packed(job, step, directory, files)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(found, {f"{directory}/{name}": data for name, data in files.items()})
                # A pack that fails leaves no archive to upload: without the
                # directory, tar writes an empty archive, and when it cannot
                # read a file, one without it, and fails.
                failing = (f'#!/bin/sh\n"{shutil.which("tar")}" "$@"\n'
                           f'echo "tar: {directory}/corpus/0: Cannot open: Permission denied" >&2\n'
                           "exit 2\n")
                for case, present, tar in (("no directory", None, None), ("tar failed", files, failing)):
                    with self.subTest(case=case):
                        result, found = self.packed(job, step, directory, present, tar)
                        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                        self.assertIsNone(found)

    @unittest.skipUnless(os.name == "posix", "the step runs in bash on Linux runners")
    def test_the_summary_is_kept_and_its_status_is_the_verdict(self):
        summary = self.jobs["summary"]
        for pattern in ("fuzz-stats-*", "fuzz-coverage-*"):
            self.assertIn(f"          pattern: {pattern}\n", summary)
        self.assertIn("          name: fuzz-build\n", summary)
        self.assertIn("        if: ${{ !cancelled() }}\n", self.step("summary", "summarize the campaign"))
        upload = self.step("summary", "actions/upload-artifact")
        self.assertIn("        if: always()\n", upload)
        self.assertIn("          name: fuzz-qualification-summary\n", upload)
        plan = campaign().plan("journal_scan", "0.001", "5", "4")
        with tempfile.TemporaryDirectory(prefix="maki-ci-qualification-") as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            shutil.copy(CAMPAIGN, root / "scripts" / "fuzz_campaign.py")
            temp = root / "temp"
            digest = "ab" * 32
            revision = "f" * 40
            (temp / "build").mkdir(parents=True)
            (temp / "build" / "versions.txt").write_text(f"revision {revision}\n")
            (temp / "build" / "SHA256SUMS").write_text(f"{digest}  journal_scan\n")
            (temp / "stats" / "fuzz-stats-journal_scan-1").mkdir(parents=True)
            (temp / "coverage" / "fuzz-coverage-journal_scan").mkdir(parents=True)
            (temp / "coverage" / "fuzz-coverage-journal_scan" / "coverage.json").write_text(json.dumps({
                "target": "journal_scan", "binary_sha256": digest, "merge_exit": 0, "attempts": 1,
                "max_len": plan["matrix"][0]["max_len"],
                "artifacts": [], "coverage_exit": 0, "cov": 169, "ft": 300, "inputs": 9, "bytes": 900,
                "seeds": 7, "planned_shards": 1, "unmerged": [],
                "sources": [{"shard": 1, "artifact": "fuzz-shard-journal_scan-1", "inputs": 4,
                             "bytes": 400}]}))
            step_summary = temp / "step-summary.md"
            for cpu, status in ((plan["cpu_seconds"], 0), (0.5, 1)):
                with self.subTest(cpu=cpu):
                    (temp / "stats" / "fuzz-stats-journal_scan-1" / "shard.json").write_text(json.dumps({
                        "target": "journal_scan", "shard": 1, "binary_sha256": digest, "artifacts": [],
                        "max_len": plan["matrix"][0]["max_len"],
                        "corpus": {"inputs": 4, "bytes": 400}, "seeds": {"inputs": 1, "bytes": 3},
                        "cpu_seconds": plan["cpu_seconds"], "wall_seconds": plan["wall_seconds"],
                        "workers": [{"worker": worker, "exit": 0, "stopped": False, "cpu_seconds": cpu,
                                     "wall_seconds": cpu, "executions": 10, "rounds_run": 1,
                                     "rounds": [{"round": 1, "exit": 0, "signal": None, "stopped": False,
                                                 "executions": 10}]} for worker in range(1, 5)]}))
                    step_summary.write_text("")
                    result = run_bash(job_step_script(summary, "summarize the campaign"), root, {
                        "PLAN": json.dumps(plan), "RUNNER_TEMP": str(temp), "GITHUB_SHA": revision,
                        "GITHUB_STEP_SUMMARY": str(step_summary)})
                    self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                    self.assertIn("| `journal_scan` | 70,000 |", step_summary.read_text())
                    self.assertTrue((temp / "summary" / "summary.json").is_file())


if __name__ == "__main__":
    unittest.main()
