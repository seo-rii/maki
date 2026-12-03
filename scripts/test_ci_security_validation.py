"""CI must reject vulnerable or informationally unsafe Rust dependencies, and
run only the action code its workflows name by commit."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


WORKFLOW = Path(__file__).parents[1] / ".github" / "workflows" / "ci.yml"
WORKFLOWS = sorted(WORKFLOW.parent.glob("*.yml"))
DEPENDABOT = WORKFLOW.parents[1] / "dependabot.yml"
# owner/repo[/path]@<full commit> # <the tag or branch it was taken from>
PINNED = re.compile(r"(?P<action>[\w.-]+/[\w.-]+(?:/[\w.-]+)*)@(?P<commit>[0-9a-f]{40}) # (?P<ref>[\w.-]+)")
# A workflow of this repository that a job calls: it is read from the same
# commit as the caller, so nothing outside the repository can move it.
LOCAL_WORKFLOW = re.compile(r"\./\.github/workflows/(?P<file>[\w.-]+\.yml)")


def called_workflows():
    """The workflows of this repository that ci.yml's jobs call."""
    return [WORKFLOW.parent / match["file"]
            for match in LOCAL_WORKFLOW.finditer(WORKFLOW.read_text())]


class DependencyAuditContract(unittest.TestCase):
    def test_audit_is_an_independent_always_enabled_job(self):
        workflow = WORKFLOW.read_text()
        jobs = dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)", workflow))
        audit = jobs["dependency-audit"]
        self.assertIn("runs-on: ubuntu-latest", audit)
        self.assertIn('cargo audit --deny warnings --file "$lockfile"', audit)
        self.assertNotRegex(audit, r"(?m)^    (?:if|needs|continue-on-error):")
        self.assertNotRegex(audit, r"(?m)^        continue-on-error:")
        self.assertNotIn("cargo audit", jobs["pr"])
        self.assertNotRegex(jobs["pr"], r"(?m)^    needs:")

    def test_linux_ci_installs_a_pinned_auditor_and_denies_all_warnings(self):
        workflow = WORKFLOW.read_text()
        install = """      - name: install pinned RustSec auditor (Linux)
        if: runner.os == 'Linux'
        run: cargo install cargo-audit --version 0.22.1 --locked
"""
        audit = """      - name: RustSec dependency audit (Linux)
        if: runner.os == 'Linux'
        shell: bash
"""
        self.assertIn(install, workflow)
        self.assertIn(audit, workflow)
        self.assertLess(workflow.index(install), workflow.index(audit))

    def run_audit_step(self, fail_on=""):
        step = WORKFLOW.read_text().split("      - name: RustSec dependency audit (Linux)\n", 1)[1]
        step = step.split("      - name:", 1)[0]
        run = re.search(r"(?m)^        run: \|\n((?:          .*\n)+)", step)
        self.assertIsNotNone(run, "audit must have an executable shell block")
        script = "\n".join(line[10:] for line in run.group(1).splitlines())
        repo = WORKFLOW.parents[2]
        # Include a new vendor fixture so future standalone crates are covered.
        lockfiles = ["Cargo.lock", *sorted(str(path.relative_to(repo))
                                         for path in (repo / "vendor").glob("*/Cargo.lock")),
                     "vendor/new-fixture/Cargo.lock"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for lockfile in lockfiles:
                path = root / lockfile
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            binary = root / "bin"
            binary.mkdir()
            cargo = binary / "cargo"
            cargo.write_text("""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
args = sys.argv[1:]
if len(args) != 5 or args[:4] != ["audit", "--deny", "warnings", "--file"]:
    raise SystemExit("audit must retain --deny warnings and select a lockfile")
with open(os.environ["AUDIT_CALLS"], "a") as output:
    output.write(json.dumps(args[4]) + "\\n")
if not Path(args[4]).is_file():
    raise SystemExit(24)
if args[4] == os.environ["AUDIT_FAIL_ON"]:
    raise SystemExit(23)
""")
            cargo.chmod(0o700)
            calls = root / "audit-calls.jsonl"
            env = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"],
                       AUDIT_CALLS=str(calls), AUDIT_FAIL_ON=fail_on)
            result = subprocess.run(["bash", "--noprofile", "--norc", "-c", script],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=10)
            actual = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
        return result, actual, lockfiles

    def test_audit_covers_root_and_every_standalone_vendor_lockfile(self):
        result, calls, lockfiles = self.run_audit_step()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["Cargo.lock", *sorted(lockfiles[1:])])

    def test_a_vendor_audit_failure_stops_before_later_lockfiles(self):
        result, calls, _ = self.run_audit_step(fail_on="vendor/bytes/Cargo.lock")
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertEqual(calls, ["Cargo.lock", "vendor/bytes/Cargo.lock"])


def uses():
    """(workflow, step, `uses:` value) of every `uses:` key, wherever it is: a
    step's first key or a later one, or a job's (a reusable workflow). The step
    is the whole list entry that holds the key."""
    found = []
    for workflow in WORKFLOWS:
        text = "".join(line for line in workflow.read_text().splitlines(keepends=True)
                       if not line.lstrip().startswith("#"))
        keys = re.findall(r"(?m)^ *(?:- )?uses:", text)
        entries = re.findall(r"(?ms)^( *)- (.*?)(?=^\1- |^(?!\1  )(?! *$)|\Z)", text)
        for _, entry in entries:
            for value in re.findall(r"(?m)^ *uses: *([^\n]*)$", entry):
                found.append((workflow.name, entry, value.strip()))
        for value in re.findall(r"(?m)^ {4}uses: *([^\n]*)$", text):
            found.append((workflow.name, "", value.strip()))
        if len(keys) != sum(1 for name, _, _ in found if name == workflow.name):
            raise AssertionError(f"{workflow.name}: a `uses:` key outside a step or a job")
    return found


class ActionPinning(unittest.TestCase):
    """A tag or branch can be moved by whoever controls the action's repository,
    and the release jobs build the published packages after running it: every
    action is named by a full commit, with the tag or branch it was taken from
    in a comment, which Dependabot moves along with the commit."""

    def test_every_action_is_pinned_to_a_full_commit(self):
        found = uses()
        self.assertGreater(len(found), 50)
        for workflow, step, value in found:
            with self.subTest(workflow=workflow, uses=value):
                local = LOCAL_WORKFLOW.fullmatch(value)
                if local:
                    # Only a job calls a workflow, and only one that exists
                    # and may be called.
                    self.assertEqual(step, "")
                    called = WORKFLOW.parent / local["file"]
                    self.assertTrue(called.is_file(), called)
                    self.assertIn("\non:\n  workflow_call:\n", called.read_text())
                    continue
                self.assertRegex(value, r"\A" + PINNED.pattern + r"\Z")

    def test_each_action_is_pinned_to_one_commit_in_every_workflow(self):
        commits = {}
        for workflow, _, value in uses():
            if LOCAL_WORKFLOW.fullmatch(value):
                continue
            match = PINNED.fullmatch(value)
            self.assertIsNotNone(match, value)
            commits.setdefault(match["action"], set()).add((match["commit"], match["ref"]))
        for action, pins in commits.items():
            with self.subTest(action=action):
                self.assertEqual(len(pins), 1, pins)

    def test_the_rust_toolchain_action_is_given_its_toolchain(self):
        # Pinned to a commit of its default branch, the action has no default
        # toolchain (each of its version branches only sets one) and fails
        # without the input.
        steps = [(workflow, rest) for workflow, rest, value in uses()
                 if value.startswith("dtolnay/rust-toolchain@")]
        self.assertGreater(len(steps), 10)
        for workflow, rest in steps:
            with self.subTest(workflow=workflow, step=rest):
                self.assertRegex(rest, r"(?m)^ +with:\n(?: {10}\S.*\n)*? {10}toolchain: "
                                       r"(?:1\.94\.0|stable|nightly-\d{4}-\d{2}-\d{2})\n")

    def test_dependabot_moves_the_pins(self):
        # Actions weekly, and of the Cargo graph only the compiled-in TLS
        # roots, whose removals carry no advisory for `cargo audit` to see.
        self.assertEqual(DEPENDABOT.read_text(), """version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
  # A root that upstream drops from webpki-roots carries no RustSec
  # advisory, so `cargo audit` never moves this pin: propose each release.
  - package-ecosystem: cargo
    directory: /
    schedule:
      interval: weekly
    allow:
      - dependency-name: webpki-roots
""")


class WorkflowToken(unittest.TestCase):
    """The scope of the jobs' GITHUB_TOKEN is set by the file, not by a
    repository setting that a transfer or a fork can change: every job may only
    read the repository, and no checkout leaves the token in the workspace's git
    configuration, where the build scripts, tests and actions after it run.
    That holds for ci.yml and for every workflow its jobs call."""

    def setUp(self):
        self.called = called_workflows()
        self.assertIn(WORKFLOW.parent / "booted-guest.yml", self.called)
        self.texts = {path.name: path.read_text() for path in [WORKFLOW, *self.called]}

    def test_the_workflow_reads_the_repository_and_no_job_writes(self):
        for name, text in self.texts.items():
            with self.subTest(workflow=name):
                self.assertIn("\npermissions:\n  contents: read\n\n", text)
                self.assertLess(text.index("\npermissions:\n"), text.index("\njobs:\n"))
                blocks = re.findall(r"(?m)^( *)permissions:([^\n]*)\n((?:\1  [^\n]*\n)*)", text)
                self.assertGreaterEqual(len(blocks), 1)
                for _, inline, granted in blocks:
                    with self.subTest(granted=granted):
                        self.assertEqual(inline.strip(), "")
                        for line in granted.splitlines():
                            self.assertRegex(line.strip(), r"\A[\w-]+: (?:read|none)\Z")
                self.assertNotRegex(text, r"(?m)^[^#\n]*\b(?:write-all|read-all)\b")
                self.assertNotRegex(text, r"(?m)^[^#\n]*: *write\b")
                # A call passes no secret on, the token included.
                self.assertNotRegex(text, r"(?m)^[^#\n]*\bsecrets:")

    def test_no_checkout_keeps_the_token(self):
        checkouts = []
        for name, text in self.texts.items():
            code = "".join(line for line in text.splitlines(keepends=True)
                           if not line.lstrip().startswith("#"))
            found = [step for step in re.findall(r"(?ms)^      - (.*?)(?=^      - |^ {0,6}[^ \n]|\Z)", code)
                     if re.search(r"(?m)^(?:        )?uses: actions/checkout@", step)]
            self.assertEqual(len(found), code.count("actions/checkout@"), name)
            checkouts += found
        self.assertGreaterEqual(len(checkouts), 13)
        for step in checkouts:
            with self.subTest(step=step):
                self.assertRegex(step, r"(?m)^        with:\n(?:          [^\n]*\n)*?"
                                       r"          persist-credentials: false$")


if __name__ == "__main__":
    unittest.main()
