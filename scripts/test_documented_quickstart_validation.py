"""CI runs the documented installation (Debian's, or RHEL's on EL9) and quick
start as written: every block of the guides, in
order, in one root shell that stops at the first command that fails. These tests compose the program
from the guides and run its mechanics with stand-in blocks; nothing here
installs, attaches or runs as root."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts import fixtures
from scripts.fixtures import bash_blocks


ROOT = Path(__file__).resolve().parents[1]
DRIVER = Path(__file__).with_name("documented_quickstart.py")
GUIDES = ROOT / "docs" / "getting-started"


def load_driver():
    return fixtures.load_script(DRIVER)


class DocumentedSteps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.driver = load_driver()
        cls.steps = cls.driver.steps()
        cls.blocks = [block for _, block in cls.steps]

    def test_the_debian_install_steps_come_first(self):
        installation = (GUIDES / "installation-debian.md").read_text()
        section = installation.split("\n## Install the Maki package\n", 1)[1].split("\n## ", 1)[0]
        expected = bash_blocks(section)
        self.assertEqual(len(expected), 3)
        self.assertEqual(self.blocks[:3], expected)
        self.assertIn('apt install -y "./${maki_release_asset:-maki.deb}"\n', expected[0])
        self.assertIn("systemd-analyze verify maki@demo.service", expected[2])

    def test_every_quick_start_block_runs_in_order(self):
        quickstart = bash_blocks((GUIDES / "quickstart.md").read_text())
        self.assertGreaterEqual(len(quickstart), 9)
        self.assertEqual(self.blocks[3:], quickstart)
        labels = [label for label, _ in self.steps]
        self.assertEqual(labels[3], "quickstart.md, 1. Create the volume, block 1")
        self.assertEqual(labels[5], "quickstart.md, 2. Provision LVM and XFS on the export, block 1")
        self.assertTrue(labels[6].startswith("quickstart.md, 3. Review the attach configuration"))
        self.assertTrue(labels[-1].startswith("quickstart.md, 7. Clean up"))

    def test_the_volume_is_set_up_by_two_commands(self):
        # The quick start's whole setup: no key, configuration or layout is
        # written by hand, and nothing is edited afterwards.
        self.assertEqual(self.blocks[3], "maki volume setup demo --size 8GiB\n")
        self.assertEqual(self.blocks[5], "maki-attach provision --volume demo\n")
        self.assertEqual(self.driver.provisioned_volume(self.blocks[5]), "demo")
        every = "".join(self.blocks)
        for gone in ("python3", "install -m", "init_sentinel", "pvcreate", "mkfs", "nbd-connect"):
            with self.subTest(gone=gone):
                self.assertNotIn(gone, every)
        with self.assertRaisesRegex(ValueError, "no longer the one command"):
            self.driver.provisioned_volume("maki-attach provision --volume demo --vg other\n")

    def test_the_korean_quick_start_runs_the_same_two_commands(self):
        guide = (GUIDES.parent / "ko" / "quickstart.md").read_text(encoding="utf-8")
        blocks = bash_blocks(guide)
        for command in (self.blocks[3], self.blocks[5]):
            with self.subTest(command=command.strip()):
                self.assertEqual(sum(command.strip() in block.splitlines() for block in blocks), 1)

    def test_the_partition_example_is_shown_and_never_run(self):
        # Both quick starts show how to put the volume on a partition of its
        # own before the setup command, with the commands of the provisioning
        # guide. The example formats a device, so it is no Bash block: the
        # program, which runs every Bash block, must never hold it.
        guide = (GUIDES / "first-volume.md").read_text(encoding="utf-8")
        heading = "### Keeping the volume on a partition of its own\n"
        section = guide[guide.index(heading) + len(heading):]
        [block] = self.driver.fenced(section[:section.index("\n#")], "bash")
        commands = [line.strip().removesuffix("&&").strip() for line in block.splitlines()]
        self.assertEqual(commands[-1], self.blocks[3].strip())
        self.assertTrue(commands[0].startswith("mkfs.ext4 "), commands)
        for name in ("quickstart.md", "../ko/quickstart.md"):
            with self.subTest(guide=name):
                text = (GUIDES / name).read_text(encoding="utf-8")
                shown = [example for example in self.driver.fenced(text, "text") if "mkfs" in example]
                self.assertEqual(len(shown), 1, "one partition example")
                self.assertEqual([line.strip() for line in shown[0].splitlines()], commands[:-1])
                self.assertLess(text.index(shown[0]), text.index(self.blocks[3]),
                                "the partition is prepared before the volume is set up")
                self.assertNotIn("mkfs", "".join(self.driver.fenced(text, "bash")))

    def test_the_helpers_names_are_the_ones_the_program_reads(self):
        # The program finds the run's record and connection by the helper's
        # own names, and puts its shim first on the PATH the helper gives
        # its commands.
        crate = ROOT / "crates" / "maki-privileged" / "src"
        provision = (crate / "provision.rs").read_text(encoding="utf-8")
        self.assertIn(f'pub const CONNECTION_PREFIX: &str = "{self.driver.CONNECTION_PREFIX}";',
                      provision)
        self.assertIn(f'pub const ATTACH_DIRECTORY: &str = "{self.driver.ATTACH_DIRECTORY}";',
                      provision)
        self.assertIn('format!("{volume}.provision")', provision)
        self.assertEqual(self.driver.record_of("demo"), "/etc/maki/attach/demo.provision")
        [path] = re.findall(r'"PATH",\s*"([^"]+)"', (crate / "command.rs").read_text(encoding="utf-8"))
        self.assertEqual(path.split(":")[0], self.driver.SHIM_DIRECTORY)
        # The record is JSON with one member a line, which the program reads
        # with sed and grep.
        self.assertIn("serde_json::to_vec_pretty(self)", provision)

    @unittest.skipUnless(shutil.which("bash"), "the writer reads each block with Bash")
    def test_the_program_holds_each_block_verbatim_in_order(self):
        program = self.driver.program(self.steps)
        position = 0
        for label, block in self.steps:
            with self.subTest(label=label):
                found = program.find(block, position)
                self.assertGreaterEqual(found, position, "missing or out of order")
                position = found + len(block)

    def test_a_guide_without_its_steps_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            guides = Path(directory)
            for name in ("installation-debian.md", "quickstart.md", "first-volume.md"):
                shutil.copyfile(GUIDES / name, guides / name)
            quickstart = guides / "quickstart.md"
            text = quickstart.read_text()
            with mock.patch.multiple(self.driver, INSTALLATION=guides / "installation-debian.md",
                                              QUICKSTART=quickstart,
                                              FIRST_VOLUME=guides / "first-volume.md"):
                self.assertEqual(len(self.driver.steps()), len(self.steps))
                quickstart.write_text(text.replace("## 2. Provision LVM and XFS on the export",
                                                   "## 2. Provision the export"))
                with self.assertRaisesRegex(ValueError, "0 sections named"):
                    self.driver.steps()
                quickstart.write_text(text.replace("```bash\nmaki-attach provision --volume demo\n```",
                                                   "Run `maki-attach provision --volume demo`."))
                with self.assertRaisesRegex(ValueError, "has no bash block"):
                    self.driver.steps()

    @unittest.skipUnless(shutil.which("bash"), "the writer reads each block with Bash")
    def test_the_program_is_written_once(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "quickstart"
            with mock.patch("builtins.print"):
                self.assertEqual(self.driver.main([str(target)]), 0)
            self.assertEqual((target / "quickstart.sh").read_text(), self.driver.program(self.steps))
            # The program is all there is: the volume configuration is the
            # one `maki volume setup` writes on the host.
            self.assertEqual([path.name for path in target.iterdir()], ["quickstart.sh"])
        # What an earlier run left is evidence of that run: it is never
        # replaced.
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "quickstart.sh").write_text("an earlier run's\n")
            with self.assertRaises(FileExistsError), mock.patch("builtins.print"):
                self.driver.main([str(target)])
            self.assertEqual((target / "quickstart.sh").read_text(), "an earlier run's\n")

    def test_a_program_that_cannot_be_written_leaves_no_file(self):
        # A refused block leaves no empty program that a person could take
        # for the writer's output.
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "quickstart"
            with mock.patch.object(self.driver, "program", side_effect=ValueError("refused")), \
                    mock.patch("builtins.print"), self.assertRaisesRegex(ValueError, "refused"):
                self.driver.main([str(target)])
            self.assertEqual(list(target.iterdir()) if target.exists() else [], [])


class RhelInstallation(unittest.TestCase):
    """On EL9 the RHEL 9 guide's repository and install steps come first; it
    sends its reader on to the same quick start."""

    @classmethod
    def setUpClass(cls):
        cls.driver = load_driver()

    def test_the_rhel_host_steps_come_first_and_then_the_same_quick_start(self):
        guide = (GUIDES / "installation-rhel.md").read_text()
        repositories = guide.split("\n## Repositories\n", 1)[1].split("\n## ", 1)[0]
        install = guide.split("\n## Install the Maki package\n", 1)[1].split("\n## ", 1)[0]
        expected = bash_blocks(repositories) + bash_blocks(install)
        self.assertEqual(len(expected), 4)
        self.assertIn("dnf repolist", expected[0])
        self.assertIn('dnf install -y "./${maki_release_asset:-maki.rpm}"\n', expected[1])
        self.assertIn("systemd-analyze verify maki@demo.service", expected[3])
        # Building the package is the build host's: not a step on the target.
        self.assertNotIn("build-rpm.py", "".join(expected))
        rhel = self.driver.steps("rhel")
        debian = self.driver.steps()
        self.assertEqual([block for _, block in rhel[:4]], expected)
        self.assertEqual(rhel[4:], debian[3:])
        self.assertEqual([label for label, _ in rhel[:4]],
                         ["installation-rhel.md, Repositories, block 1",
                          "installation-rhel.md, Install the Maki package, block 1",
                          "installation-rhel.md, Install the Maki package, block 2",
                          "installation-rhel.md, Install the Maki package, block 3"])
        self.assertEqual(self.driver.steps("debian"), debian)

    @unittest.skipUnless(shutil.which("bash"), "the writer reads each block with Bash")
    @unittest.skipUnless(shutil.which("bash") and shutil.which("sha256sum"), "the guides use bash and sha256sum")
    def test_the_verified_release_asset_is_the_package_given_to_the_installer(self):
        import hashlib
        for distro, manager, package in (("debian", "apt", "maki.deb"), ("rhel", "dnf", "maki.rpm")):
            with self.subTest(distro=distro), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                asset = "release-" + package
                (root / asset).write_bytes(b"candidate")
                (root / package).write_bytes(b"older local build")
                (root / "SHA256SUMS").write_text(f"{hashlib.sha256(b'candidate').hexdigest()}  {asset}\n")
                step = next(code for label, code in self.driver.steps(distro)
                            if "Install the Maki package, block 1" in label)
                script = f'{manager}() {{ printf "%s\n" "$@" > installed; }}\nrpm() {{ return 1; }}\n' + step
                env = {**os.environ, "maki_release_asset": asset}
                subprocess.run(["bash", "-c", script], cwd=root, env=env, check=True, capture_output=True)
                self.assertEqual((root / "installed").read_text().splitlines()[-1], "./" + asset)
                (root / "installed").unlink()
                (root / asset).write_bytes(b"changed")
                result = subprocess.run(["bash", "-c", script], cwd=root, env=env, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root / "installed").exists())

    def test_the_program_names_the_package_its_install_step_installs(self):
        for installation, package in (("debian", "maki.deb"), ("rhel", "maki.rpm")):
            with self.subTest(installation=installation):
                program = self.driver.program(self.driver.steps(installation), installation)
                self.assertIn(f"# in the directory that holds {package}, on a disposable host",
                              program)
                self.assertIn(f'./${{maki_release_asset:-{package}}}"\n', program)

    @unittest.skipUnless(shutil.which("bash"), "the writer reads each block with Bash")
    def test_main_writes_the_rhel_program_when_asked(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "quickstart"
            with mock.patch("builtins.print"):
                self.assertEqual(self.driver.main(["--installation", "rhel", str(target)]), 0)
            self.assertEqual((target / "quickstart.sh").read_text(),
                             self.driver.program(self.driver.steps("rhel"), "rhel"))

    @unittest.skipUnless(shutil.which("bash"), "the writer reads each block with Bash")
    def test_the_rhel_program_passes_the_list_check_at_every_depth_and_stops_once(self):
        # The RHEL guide's host blocks hold no && or || at any depth, so
        # DEEPER_LISTS names none of them; the quick start's blocks keep
        # their labels and their entries.
        rhel = self.driver.steps("rhel")
        for label, block in rhel[:4]:
            with self.subTest(label=label):
                lines = self.driver.printed_lines(label, block)
                self.assertEqual(self.driver.deeper_lists(lines), [])
                self.assertFalse(self.driver.has_unguarded_list(lines))
        self.assertFalse([label for label, _ in self.driver.DEEPER_LISTS
                          if label.startswith("installation-")])
        program = self.driver.program(rhel, "rhel")
        self.assertIn('dnf install -y "./${maki_release_asset:-maki.rpm}"\n', program)
        for command in sorted(self.driver.STOP_ONCE):
            with self.subTest(stop_once=command), tempfile.TemporaryDirectory() as directory:
                interrupted = self.driver.program(rhel, "rhel", stop_once=command)
                self.assertIn(f"{command} fails", interrupted)
                self.assertIn("holds maki.rpm, on", interrupted)
                target = Path(directory) / "quickstart"
                with mock.patch("builtins.print"):
                    self.assertEqual(self.driver.main(["--installation", "rhel", "--stop-once", command,
                                                       str(target)]), 0)
                self.assertEqual((target / "quickstart.sh").read_text(), interrupted)

    @unittest.skipUnless(shutil.which("bash"), "the program runs in Bash")
    def test_the_install_step_stops_the_program_only_when_the_selinux_module_is_installed(self):
        # The block's status is the program's verdict on it: the module check
        # must succeed while nbdkit-selinux is absent, as the guide expects,
        # and fail if it is installed.
        label, block = self.driver.steps("rhel")[1]
        self.assertIn("rpm -q nbdkit-selinux", block)
        for installed in (False, True):
            with self.subTest(installed=installed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                binary = root / "bin"
                binary.mkdir()
                (binary / "dnf").write_text("#!/bin/sh\nexit 0\n")
                if installed:
                    rpm = "#!/bin/sh\necho nbdkit-selinux-1.38.5-5.el9.noarch\nexit 0\n"
                else:
                    rpm = "#!/bin/sh\necho \"package $2 is not installed\"\nexit 1\n"
                (binary / "rpm").write_text(rpm)
                for name in ("dnf", "rpm"):
                    (binary / name).chmod(0o700)
                program = self.driver.program([(label, block), ("after", "touch after")], "rhel")
                result = subprocess.run(["bash", "-c", program], cwd=root, capture_output=True, text=True,
                                        env=dict(os.environ, PATH=f"{binary}{os.pathsep}{os.environ['PATH']}"),
                                        timeout=10)
                self.assertEqual(result.returncode == 0, not installed, result.stdout + result.stderr)
                self.assertEqual((root / "after").exists(), not installed)


@unittest.skipUnless(shutil.which("bash"), "requires Bash")
class UnguardedLists(unittest.TestCase):
    """set -e does not stop at a failed command in an && or || list that is
    not the last of its block, and the block's status is its last command's:
    the program would go on. The writer refuses && or || text at a block's
    own level before its last command, read from Bash's printing of the
    block (declare -f); a change of that layout shows here."""

    @classmethod
    def setUpClass(cls):
        cls.driver = load_driver()

    def test_a_list_before_the_last_command_is_refused(self):
        for block in ("false && true\ntouch after", "false || false\ntouch after",
                      "true\na && b; c", "{ a; } && b\nc",
                      # Inside a subshell set -e does not stop at it either.
                      "(\nset -e\na && b\nc\n)\nd"):
            with self.subTest(block=block):
                with self.assertRaises(ValueError) as raised:
                    self.driver.program([("block one", "true"), ("block two", block)])
                self.assertIn("block two has && or || at its own level before its last command",
                              str(raised.exception))

    def test_a_block_bash_cannot_read_is_refused_before_anything_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "ran"
            for block in ("}\ntouch " + str(marker), "if true; then"):
                with self.subTest(block=block):
                    with self.assertRaisesRegex(ValueError, "Bash cannot read block two"):
                        self.driver.program([("block two", block)])
            self.assertFalse(marker.exists())

    def test_lists_that_end_their_block_or_never_run_at_its_level_are_accepted(self):
        for block in ("a && b && c", "a\nb || c", "f() {\n  a\n  b\n}\nc && d",
                      "bash <<'BASH'\na && b\nc || d\nBASH",
                      "python3 - <<PY\nx = 1 if a and b else 2\nPY\nok",
                      "if a; then\n  b\nfi\nc"):
            with self.subTest(block=block):
                self.driver.program([("block", block)])

    def test_literal_here_document_text_does_not_hide_a_failing_list(self):
        for command in ("printf '%s' '<<EOF'", 'printf "%s" "<<EOF"',
                        'printf "%s" "two lines\n<<EOF"', "true # <<EOF",
                        "cat <<< '<<EOF'"):
            with self.subTest(command=command):
                with self.assertRaisesRegex(ValueError, "&& or"):
                    self.driver.program([("block", command + "\nfalse && true\ntrue")])

    def test_real_here_documents_after_quoted_delimiters_keep_their_own_terminators(self):
        block = "cat '<<LITERAL' <<LEFT <<'RIGHT'\nleft && body\nLEFT\nright || body\nRIGHT\ntrue"
        self.assertEqual(self.driver.without_heredoc_bodies(block),
                         "cat '<<LITERAL' <<LEFT <<'RIGHT'\nLEFT\nRIGHT\ntrue\n")

    def test_any_list_text_at_the_blocks_level_before_its_last_command_is_refused(self):
        # The check matches && and || as text on the lines Bash prints at
        # the block's level: a condition, a test expression, quoted text or
        # a command substitution there is refused too, though set -e would
        # see its failure or there is none.
        for block in ("if a && b; then\n  c\nfi\nd", "while a || b; do\n  c\ndone\nd",
                      "[[ -n $x && -n $y ]] || exit 1\nd", "echo 'a && b'\nd", "x=$(a || b)\nd",
                      "false | cat && true\ntouch after"):
            with self.subTest(block=block):
                with self.assertRaises(ValueError):
                    self.driver.program([("block", block)])

    # Lists that Bash prints below a block's level: in the bodies of
    # compound commands, brace groups and functions. set -e does not stop at
    # their failure there either, and the program would go on.
    DEEPER = ("{\n  false && true\n  echo inner\n}\ntouch after",
              "if true; then\n  false && true\n  echo inner\nfi\ntouch after",
              "for i in 1; do\n  false && true\n  echo inner\ndone\ntouch after",
              "while true; do\n  false || break\ndone\ntouch after",
              "f() {\n  false && true\n  echo inner\n}\nf\ntouch after",
              "f() {\n  a || return 1\n  b\n}\nc && d",
              "case x in\n x) false && true\n echo inner;;\nesac\ntouch after",
              "{ findmnt /srv/demo || echo unmounted; }",
              "(\n  if a; then\n    b && c\n  fi\n  d\n)\ne")

    def test_lists_below_the_blocks_level_are_refused_at_every_depth(self):
        for block in self.DEEPER:
            with self.subTest(block=block):
                with self.assertRaises(ValueError) as raised:
                    self.driver.program([("block one", "true"), ("block two", block)])
                self.assertIn("block two has && or || below its own level", str(raised.exception))

    def test_only_the_lists_read_for_a_block_are_accepted_below_its_level(self):
        # An entry of the allow-list holds for its own block, by its label,
        # and for nothing else: the same text in another block is refused,
        # and so is another list beside it in its own.
        (label, line), *_ = sorted(self.driver.DEEPER_LISTS)
        _, block = next(step for step in self.driver.steps() if step[0] == label)
        self.driver.program([(label, block)])
        with self.assertRaisesRegex(ValueError, "below its own level"):
            self.driver.program([(label.replace("block 1", "block 2"), block)])
        with self.assertRaisesRegex(ValueError, "below its own level"):
            self.driver.program([(label, "f() {\n  a && b\n  c\n}\n" + block)])

    def test_a_negated_or_a_background_command_is_not_seen(self):
        # set -e's other exemptions are a known gap: the check reads only
        # && and ||, so these are accepted and a failure there lets the
        # program go on.
        for block in ("! true\ntouch after", "false &\ntouch after"):
            with self.subTest(block=block), tempfile.TemporaryDirectory() as directory:
                program = self.driver.program([("block", block)])
                result = subprocess.run(["bash", "-c", program], cwd=directory, capture_output=True,
                                        text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((Path(directory) / "after").exists())
                self.assertIn("every documented step succeeded", result.stdout)

    def test_the_allow_list_is_the_guides_lists_below_the_block_level(self):
        # Below a block's level (here-document bodies, which run in a shell
        # of their own under `set -euo pipefail`, left out) the guides hold
        # only wait_stopped's early returns. The allow-list names those: a
        # new one must be read and added, or the block reworded, and one the
        # guides no longer hold must go.
        bash = shutil.which("bash")
        deeper = []
        for label, block in self.driver.steps():
            printed = subprocess.run(
                [bash, "--noprofile", "--norc", "-c",
                 'eval "documented_block() {\n$1\n}" && declare -f documented_block', "bash",
                 self.driver.without_heredoc_bodies(block)],
                capture_output=True, text=True, check=True, timeout=10).stdout
            deeper += [(label, line.strip()) for line in printed.splitlines()
                       if line.startswith("     ") and ("&&" in line or "||" in line)]
        stop = "quickstart.md, 5. Planned stop with a durability acknowledgement, block 1"
        self.assertEqual(deeper, [
            (stop, 'state=$(systemctl show -P ActiveState "$unit") || return 1;'),
            (stop, '[ -n "$pending" ] || return 0;'),
        ])
        self.assertEqual(self.driver.DEEPER_LISTS, set(deeper))

    def test_the_guides_have_no_unguarded_list(self):
        # The program CI runs is written from them, so this is what CI runs.
        self.driver.program(self.driver.steps())


@unittest.skipUnless(shutil.which("bash"), "requires Bash")
class ProgramMechanics(unittest.TestCase):
    """The composed program with stand-in blocks."""

    @classmethod
    def setUpClass(cls):
        cls.driver = load_driver()

    def run_program(self, blocks):
        directory = tempfile.TemporaryDirectory(prefix="maki-documented-")
        self.addCleanup(directory.cleanup)
        program = self.driver.program([(f"block {name}", block) for name, block in blocks])
        result = subprocess.run(["bash", "-c", program], cwd=directory.name, capture_output=True,
                                text=True, timeout=10)
        return result, Path(directory.name)

    def test_every_block_runs_in_one_shell(self):
        result, root = self.run_program([
            ("one", "wait_for() { touch defined; }\nexport FROM_ONE=1\n"),
            ("two", 'wait_for && test "$FROM_ONE" = 1 && touch two'),
            ("three", "(\nset -euo pipefail\ntouch three\n)"),
        ])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((root / "defined").exists() and (root / "two").exists()
                        and (root / "three").exists())
        self.assertIn("==> [1/3] block one\n", result.stdout)
        self.assertIn("==> [3/3] block three\n", result.stdout)
        self.assertTrue(result.stdout.endswith("==> every documented step succeeded\n"))
        self.assertNotIn("stopped in", result.stderr)

    def test_the_first_failure_stops_the_program_and_names_its_step(self):
        cases = {
            # An && list that ends the block: set -e does not stop at it, the
            # block's status check does.
            "chain": "true && false && touch after-chain",
            # A command before the block's last.
            "sequence": "false\ntouch after-sequence",
            # Any stage of a pipeline, before the block's last command too.
            "pipeline": "false | cat\ntouch after-pipeline",
            "subshell": "(\nset -euo pipefail\nfalse\n)",
            "heredoc": "bash <<'BASH'\nexit 4\nBASH",
        }
        for name, block in cases.items():
            with self.subTest(case=name):
                result, root = self.run_program([("before", "touch before"), (name, block),
                                                 ("after", "touch later")])
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"stopped in [2/3] block {name} with status", result.stderr)
                self.assertTrue((root / "before").exists())
                self.assertFalse(any(root.glob("after*")) or (root / "later").exists())
                self.assertNotIn("every documented step succeeded", result.stdout)

    def test_a_block_that_ends_the_shell_with_status_zero_fails_the_program(self):
        # The writer does not look for `exit` at a block's own level: the
        # program ends with a failure when its shell exits inside a step.
        for name, block in (("exit", "if [ -e /nonexistent ]; then echo x; else exit 0; fi"),
                            ("bare-exit", "true\nexit")):
            with self.subTest(case=name):
                result, root = self.run_program([("before", "touch before"), (name, block),
                                                 ("after", "touch later")])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"ended inside [2/3] block {name} with status 0", result.stderr)
                self.assertTrue((root / "before").exists())
                self.assertFalse((root / "later").exists())
                self.assertNotIn("every documented step succeeded", result.stdout)

    def test_a_block_that_turns_the_stops_off_does_not_turn_them_off_for_the_next(self):
        for name, block in (("errexit", "set +e"), ("pipefail", "set +o pipefail")):
            with self.subTest(case=name):
                result, root = self.run_program([(name, block),
                                                 ("failing", "false | true\ntouch after-failing"),
                                                 ("after", "touch later")])
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("stopped in [2/3] block failing with status", result.stderr)
                self.assertFalse((root / "after-failing").exists() or (root / "later").exists())
                self.assertNotIn("every documented step succeeded", result.stdout)

    def test_a_block_that_replaces_the_shell_never_prints_the_completion_line(self):
        # `exec` ends the program without its EXIT trap, with the status of
        # what it ran: only the completion line, which every consumer
        # requires, tells that run from a finished one.
        result, root = self.run_program([("before", "touch before"), ("exec", "exec true"),
                                         ("after", "touch later")])
        self.assertEqual(result.returncode, 0)
        self.assertFalse((root / "later").exists())
        self.assertNotIn(self.driver.COMPLETION, result.stdout)
        result, _ = self.run_program([("only", "true")])
        self.assertEqual(result.stdout.splitlines()[-1], self.driver.COMPLETION)


# A stand-in for `maki-attach`, with the helper's behaviour as the
# first-volume guide describes it. It runs its commands with a PATH of its
# own, whose first directory is where the program puts its shim. A run
# without a record records itself and the connection, creates the layout and
# releases; one whose `mkfs.xfs` fails releases, removes the record and
# fails; one whose release fails keeps the record and fails; a run that
# finds a record releases and finishes. The knobs make it break what the
# program checks.
STAND_IN_HELPER = r"""#!/bin/bash
set -euo pipefail
PATH=$FIXTURE/shim:$FIXTURE/tools:/usr/bin:/bin
record=$FIXTURE/attach/demo.provision
backend=$FIXTURE/sys/block/nbd0/backend
echo "maki-attach $*" >> "$FIXTURE/log"
write_record() {
    printf '{\n  "volume": "demo",\n  "device": "/dev/nbd0",\n' > "$record"
    printf '  "connection_id": "maki-provision-1",\n  "sentinel": %s\n}\n' "$1" >> "$record"
}
release() {
    if ! vgchange; then
        [[ -z ${DROP_BACKEND:-} ]] || rm "$backend"
        [[ -z ${NO_RECORD:-} ]] || rm "$record"
        [[ -n ${NO_STOP:-} ]] || exit 1
    fi
    rm -f "$backend"
}
if [[ ! -e $record ]]; then
    write_record false
    echo maki-provision-1 > "$backend"
    pvcreate
    if ! mkfs.xfs; then
        [[ -n ${KEEP_BACKEND:-} ]] || rm "$backend"
        [[ -n ${KEEP_RECORD:-} ]] || rm "$record"
        echo released >> "$FIXTURE/log"
        [[ -n ${NO_STOP:-} ]] || exit 1
        exit 0
    fi
    [[ -n ${NO_SENTINEL:-} ]] || write_record true
fi
release
rm -f "$record"
echo created >> "$FIXTURE/log"
"""
# A stand-in for a command the helper or the program runs; the one FAIL_ONCE
# names fails the first time, on its own. `systemctl` shows SYSTEMCTL_STATE.
FAKE_TOOL = """#!/bin/sh
echo "${0##*/} $*" >> "$FIXTURE/log"
if [ "${0##*/}" = systemctl ]; then
    echo "${SYSTEMCTL_STATE:-inactive}"
fi
if [ "${0##*/}" = "${FAIL_ONCE:-}" ] && [ ! -e "$FIXTURE/failed-once" ]; then
    : > "$FIXTURE/failed-once"
    echo "${0##*/}: failed on its own" >&2
    exit 5
fi
"""


@unittest.skipUnless(shutil.which("bash"), "requires Bash")
class StoppedProvisioning(unittest.TestCase):
    """--stop-once: the provisioning's first run stops where a shim fails one
    command, the program checks what it left, and the command runs again as
    the first-volume guide's recovery section says, before the rest of the
    quick start."""

    @classmethod
    def setUpClass(cls):
        cls.driver = load_driver()
        cls.steps = cls.driver.steps()
        cls.provision = cls.steps[5][1]

    def test_the_guides_reset_is_read(self):
        block = self.driver.recovery_reset("demo")
        self.assertEqual(block, bash_blocks(
            (GUIDES / "first-volume.md").read_text().split(
                "\n## Recovering from a failed provisioning\n", 1)[1])[0])
        self.assertIn("rm -rf /var/lib/maki/demo &&", block)
        # Root can read the offline key. Maki creates each backing file
        # for the owner of the pre-created directory on Linux.
        self.assertIn("install -d -o maki -g maki -m 0700 /var/lib/maki/demo &&\n"
                      "    maki volume create /etc/maki/volumes/demo.toml", block)
        self.assertNotIn("runuser", block)
        # The reset keeps the key and the configuration: neither is removed
        # or written again.
        self.assertNotIn("secrets", block)
        self.assertNotIn("volume setup", block)
        # The helper's own messages send the operator to this section.
        executor = (ROOT / "crates/maki-privileged/src/provision_exec.rs").read_text(encoding="utf-8")
        self.assertIn('\\"Recovering from a failed provisioning\\"', executor)
        self.assertIn("docs/getting-started/first-volume.md", executor)
        with self.assertRaisesRegex(ValueError, "no longer"):
            self.driver.recovery_reset("other")
        with tempfile.TemporaryDirectory() as directory:
            guide = Path(directory) / "first-volume.md"
            guide.write_text((GUIDES / "first-volume.md").read_text() + "\n```bash\ntrue\n```\n")
            with mock.patch.object(self.driver, "FIRST_VOLUME", guide), \
                    self.assertRaisesRegex(ValueError, "2 bash blocks"):
                self.driver.recovery_reset("demo")

    def test_the_command_runs_again_as_the_recovery_section_says(self):
        for command, between in (("mkfs.xfs", 1), ("vgchange", 0)):
            with self.subTest(command=command):
                program = self.driver.program(self.steps, stop_once=command)
                labels = re.findall(r"(?m)^step='\[\d+/\d+\] (.*)'$", program)
                self.assertEqual(len(labels), len(self.steps) + 1 + between)
                label = self.steps[5][0]
                expected = [f"{label} (run 1 of 2: {command} fails)"]
                if between:
                    expected += ["first-volume.md, Recovering from a failed provisioning: reset the "
                                 "volume, which never held data", f"{label} (run 2 of 2: starts over)"]
                else:
                    expected += [f"{label} (run 2 of 2: continues from the record)"]
                start = labels.index(expected[0])
                self.assertEqual(labels[start:start + len(expected)], expected)
                self.assertEqual(labels[:start], [label for label, _ in self.steps[:5]])
                self.assertEqual(labels[start + len(expected):], [label for label, _ in self.steps[6:]])
                # Each run is the block itself, and only the first finds the
                # shim, which goes before anything is judged.
                self.assertEqual(program.count("\n" + self.provision), 2)
                shim = f"/usr/local/sbin/{command}"
                self.assertEqual(program.count(f"chmod 0755 {shim}\n"), 1)
                first = program.index("\n" + self.provision)
                self.assertLess(program.index(f"chmod 0755 {shim}\n"), first)
                removed = program.index(f"rm -f -- {shim} {shim}.ran\n")
                self.assertLess(first, removed)
                self.assertLess(removed, program.index("\n" + self.provision, first + 1))
                self.assertEqual(self.driver.recovery_reset("demo") in program, bool(between))

    def run_stopped(self, command, existing_shim=False, **environment):
        directory = tempfile.TemporaryDirectory(prefix="maki-stopped-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for name in ("sys/block/nbd0", "sys/block/nbd1", "attach", "tools", "bin"):
            (root / name).mkdir(parents=True)
        for name in ("mkfs.xfs", "vgchange", "pvcreate"):
            (root / "tools" / name).write_text(FAKE_TOOL)
            (root / "tools" / name).chmod(0o700)
        for name, text in (("systemctl", FAKE_TOOL), ("maki-attach", STAND_IN_HELPER)):
            (root / "bin" / name).write_text(text)
            (root / "bin" / name).chmod(0o700)
        if existing_shim:
            (root / "shim").mkdir()
            (root / "shim" / command).write_text("the host's own\n")
        found = [("before", "echo before >> " + str(root / "log")),
                 (self.steps[5][0], self.provision),
                 ("after", "echo after >> " + str(root / "log"))]
        with mock.patch.multiple(self.driver, SYSFS=str(root / "sys/block"),
                                 SHIM_DIRECTORY=str(root / "shim"),
                                 ATTACH_DIRECTORY=str(root / "attach"),
                                 recovery_reset=lambda volume: f"echo reset {volume} >> {root}/log\n"):
            program = self.driver.program(found, stop_once=command)
        env = dict(os.environ, PATH=str(root / "bin") + os.pathsep + os.environ["PATH"],
                   FIXTURE=str(root), **environment)
        result = subprocess.run(["bash", "-c", program], cwd=root, env=env, capture_output=True,
                                text=True, timeout=20)
        log = (root / "log").read_text().splitlines() if (root / "log").exists() else []
        return result, log, root

    RUN = "maki-attach provision --volume demo"
    STATE = "systemctl show -P ActiveState maki@demo.service"

    def test_a_stop_before_the_filesystem_is_released_reset_and_started_over(self):
        result, log, root = self.run_stopped("mkfs.xfs")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(log, ["before", self.RUN, "pvcreate ", "released", self.STATE, "reset demo",
                               self.RUN, "pvcreate ", "mkfs.xfs ", "vgchange ", "created", "after"])
        self.assertEqual(list((root / "shim").iterdir()), [])
        self.assertIn("mkfs.xfs: failed once by documented_quickstart.py", result.stderr)
        self.assertIn("the run released the export, stopped maki@demo.service and removed its record",
                      result.stdout)
        self.assertIn("every documented step succeeded", result.stdout)

    def test_a_stop_at_the_release_is_finished_by_the_next_run(self):
        result, log, root = self.run_stopped("vgchange")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(log, ["before", self.RUN, "pvcreate ", "mkfs.xfs ", self.RUN, "vgchange ",
                               "created", "after"])
        self.assertEqual(list((root / "shim").iterdir()), [])
        self.assertIn("vgchange: failed once by documented_quickstart.py", result.stderr)
        self.assertIn('"sentinel": true', result.stdout)
        self.assertIn("/dev/nbd0 shows the recorded connection maki-provision-1", result.stdout)
        self.assertNotIn("reset", log)

    def test_a_run_that_breaks_the_recovery_section_stops_the_program(self):
        cases = {
            ("mkfs.xfs", "NO_STOP"): "the provisioning did not stop where mkfs.xfs failed",
            ("vgchange", "NO_STOP"): "the provisioning did not stop where vgchange failed",
            # A run that stops before it has a filesystem releases everything.
            ("mkfs.xfs", "KEEP_RECORD"): "kept its record",
            ("mkfs.xfs", "KEEP_BACKEND"): "nbd0/backend still shows the run's connection",
            ("mkfs.xfs", "SYSTEMCTL_STATE"): "maki@demo.service is active, not stopped",
            # A run that cannot release keeps the record of the whole layout
            # and the connection it names.
            ("vgchange", "NO_RECORD"): "the run that could not release left no record",
            ("vgchange", "NO_SENTINEL"):
                "the record of a run stopped at its release must name the whole layout",
            ("vgchange", "DROP_BACKEND"): "/dev/nbd0 does not show the recorded connection (none)",
        }
        for (command, knob), message in cases.items():
            with self.subTest(command=command, knob=knob):
                result, log, root = self.run_stopped(
                    command, **{knob: "active" if knob == "SYSTEMCTL_STATE" else "1"})
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message, result.stderr)
                self.assertIn("stopped in [", result.stderr)
                # Nothing runs after the judgement: no reset, no second run.
                self.assertEqual(log.count(self.RUN), 1)
                self.assertNotIn("reset demo", log)
                self.assertNotIn("after", log)
                self.assertNotIn("every documented step succeeded", result.stdout)
                self.assertEqual(list((root / "shim").iterdir()), [])

    def test_a_run_that_stopped_before_the_shim_ran_stops_the_program(self):
        # A command before the one the shim fails fails once on its own: the
        # run stops, but the shim never ran, and the program would go on
        # from a stop it did not make.
        for command in sorted(self.driver.STOP_ONCE):
            with self.subTest(command=command):
                result, log, root = self.run_stopped(command, FAIL_ONCE="pvcreate")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"the provisioning stopped with status 5 before it ran {command}: the "
                              "shim that fails it never ran", result.stderr)
                self.assertNotIn("failed once by documented_quickstart.py", result.stderr)
                self.assertIn("pvcreate: failed on its own", result.stderr)
                self.assertIn("stopped in [", result.stderr)
                self.assertEqual(log, ["before", self.RUN, "pvcreate "])
                self.assertNotIn("every documented step succeeded", result.stdout)
                # The shim goes all the same.
                self.assertEqual(list((root / "shim").iterdir()), [])

    def test_a_host_that_has_the_command_where_the_shim_goes_is_refused(self):
        # The shim is removed after the run: a file that was there before
        # would be replaced and then lost.
        for command in sorted(self.driver.STOP_ONCE):
            with self.subTest(command=command):
                result, log, root = self.run_stopped(command, existing_shim=True)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"{root}/shim/{command} exists", result.stderr)
                self.assertEqual(log, ["before"])
                self.assertEqual((root / "shim" / command).read_text(), "the host's own\n")

    def test_the_writer_takes_the_command_to_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "stopped"
            with mock.patch("builtins.print"):
                self.assertEqual(self.driver.main(["--stop-once", "mkfs.xfs", str(target)]), 0)
            self.assertEqual((target / "quickstart.sh").read_text(),
                             self.driver.program(self.steps, stop_once="mkfs.xfs"))
            with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                self.driver.main(["--stop-once", "lvcreate", str(Path(directory) / "other")])


if __name__ == "__main__":
    unittest.main()
