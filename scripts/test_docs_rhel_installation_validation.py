"""The RHEL 9 installation guide must match the RPM it installs.

It quotes the spec's static Requires, installs from BaseOS and AppStream
only, never installs the nbdkit metapackage (whose SELinux module would stop
systemd from starting nbdkit), calls the RPM builder only with options it
accepts, says that RHEL 9 is not qualified, and is linked from the pages
that list installation guides.
"""

import os
import pathlib
import re
import subprocess
import sys
import unittest

from scripts.fixtures import bash_blocks


ROOT = pathlib.Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs/getting-started/installation-rhel.md"
SPEC = ROOT / "packaging/rpm/maki.spec"
BUILDER = ROOT / "packaging/rpm/build-rpm.py"
RPM_README = ROOT / "packaging/rpm/README.md"
LINKED_FROM = (
    "README.md", "docs/README.md", "docs/status.md", "docs/deployment/support-matrix.md",
    "docs/getting-started/operator-guide.md", "docs/getting-started/quickstart.md",
    "docs/getting-started/first-volume.md", "docs/operations.md",
    "docs/ko/README.md", "docs/ko/quickstart.md",
)


def commands(path):
    """Shell commands of the bash blocks, continuation lines joined."""
    joined = [block.replace("\\\n", " ") for block in bash_blocks(path.read_text())]
    return [line.strip() for block in joined for line in block.splitlines()
            if line.strip() and not line.strip().startswith("#")]


def static_requires():
    return spec_tag("Requires")


def spec_tag(tag):
    return [line.split(":", 1)[1].strip() for line in SPEC.read_text().splitlines()
            if line.startswith(f"{tag}:")]


class RhelInstallationGuide(unittest.TestCase):
    def test_guide_and_package_readme_quote_the_spec_static_requires(self):
        expected = ", ".join(static_requires())
        self.assertIn("nbdkit-server", expected)
        for path in (GUIDE, RPM_README):
            with self.subTest(path=path.name):
                self.assertEqual(re.findall(r"^Requires: (.+)$", path.read_text(), re.M), [expected])

    def test_guide_and_package_readme_quote_the_spec_conflicts(self):
        expected = ", ".join(spec_tag("Conflicts"))
        self.assertEqual(expected, "nbdkit-selinux, nbdkit")
        for path in (GUIDE, RPM_README):
            with self.subTest(path=path.name):
                self.assertEqual(re.findall(r"^Conflicts: (.+)$", path.read_text(), re.M), [expected])

    def test_guide_and_package_readme_quote_the_spec_provides(self):
        # The user and groups of the sysusers file, for packages that
        # require them; declared in the spec, not left to the build host.
        expected = ", ".join(spec_tag("Provides"))
        self.assertEqual(expected, "user(maki), group(maki), group(maki-admin)")
        for path in (GUIDE, RPM_README):
            with self.subTest(path=path.name):
                self.assertEqual(re.findall(r"^Provides: (.+)$", path.read_text(), re.M), [expected])

    def test_guide_and_package_readme_say_how_the_package_is_removed(self):
        # rpm cannot stop a transaction from %preun: dnf is told not to
        # remove the package, and rpm removes it.
        for path in (GUIDE, RPM_README):
            with self.subTest(path=path.name):
                text = path.read_text()
                self.assertIn("/etc/dnf/protected.d/maki.conf", text)
                self.assertIn("rpm -e maki", text)
        self.assertIn("rpm -e maki", commands(GUIDE))
        for command in commands(GUIDE):
            with self.subTest(command=command):
                self.assertNotRegex(command, r"^(?:sudo )?(?:dnf|yum|microdnf) .*\b(?:remove|erase)\b")

    def test_packages_come_from_baseos_and_appstream_only(self):
        dnf = [command for command in commands(GUIDE) if re.match(r"(?:sudo )?dnf\b", command)]
        self.assertTrue([command for command in dnf if " install " in f" {command} "], dnf)
        for command in dnf:
            with self.subTest(command=command):
                self.assertNotRegex(command, r"--enablerepo|config-manager|copr|epel")
        self.assertNotIn("epel-release", GUIDE.read_text())

    def test_the_nbdkit_metapackage_is_never_installed(self):
        for command in commands(GUIDE):
            if re.match(r"(?:sudo )?dnf .*\binstall\b", command):
                with self.subTest(command=command):
                    self.assertNotIn("nbdkit", re.split(r"\s+", command))
        self.assertIn("nbdkit-selinux", GUIDE.read_text())

    def test_rpm_builder_calls_use_options_it_accepts(self):
        usage = subprocess.run([sys.executable, "-B", str(BUILDER), "--help"], check=True,
                               capture_output=True, text=True).stdout
        accepted = set(re.findall(r"--[a-z][a-z-]*", usage))
        for path in (GUIDE, RPM_README):
            calls = [command for command in commands(path) if "packaging/rpm/build-rpm.py" in command]
            with self.subTest(path=path.name):
                self.assertEqual(len(calls), 1, calls)
                arguments = re.sub(r"\$\([^)]*\)", "", calls[0].split("build-rpm.py", 1)[1])
                used = set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", arguments))
                self.assertTrue({"--release-dir", "--version", "--architecture", "--output"} <= used)
                self.assertEqual(sorted(used - accepted), [])
                self.assertNotIn("--no-autoreq", used, "an installed package keeps its requirements")

    def test_guide_says_rhel_9_is_not_qualified(self):
        text = GUIDE.read_text()
        self.assertIn("## Status: not qualified", text)
        for missing in ("enforcing", "attach", "kernel"):
            self.assertIn(missing, text.split("## What Maki needs", 1)[0])
        matrix = (ROOT / "docs/deployment/support-matrix.md").read_text()
        rows = [line for line in matrix.splitlines() if line.startswith("| RHEL 9")]
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0].split("|")[2].strip(), "Not qualified")

    def test_support_matrix_uses_the_packaged_nbdkit_minimum(self):
        [minimum] = re.findall(r"^nbdkit-server >= ([0-9.]+)$", "\n".join(static_requires()), re.M)
        matrix = (ROOT / "docs/deployment/support-matrix.md").read_text()
        self.assertIn(f"nbdkit {minimum} or later", " ".join(matrix.split()))

    def test_shared_guides_link_both_installation_paths(self):
        for name in LINKED_FROM:
            path = ROOT / name
            for guide in (GUIDE, GUIDE.with_name("installation-debian.md")):
                target = os.path.relpath(guide, path.parent).replace(os.sep, "/")
                with self.subTest(page=name, guide=guide.name):
                    self.assertTrue(f"]({target})" in path.read_text(), f"{name} does not link {target}")


if __name__ == "__main__":
    unittest.main()
