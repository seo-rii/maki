"""The Debian guide installs Maki without nbd-client.

The privileged helper negotiates with the daemon's socket and connects the
kernel device over netlink itself, so neither the package nor the guide may
ask for nbd-client, and the guide quotes the package builder's dependencies
exactly.
"""

import ast
import pathlib
import re
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs/getting-started/installation-debian.md"


# A fenced code block of any language, also indented under a list item or
# inside a block quote: (info string, content).
FENCE = re.compile(r"^[ \t>]*(`{3,}|~{3,})(.*)$")
SHELL = {"bash", "sh", "shell", "console"}


def fenced_blocks(text):
    blocks = []
    opening = None
    for line in text.splitlines(keepends=True):
        fence = FENCE.match(line)
        if opening is None:
            if fence:
                opening, info = fence.groups()
                content = []
        elif fence and fence[1].startswith(opening) and not fence[2].strip():
            blocks.append((info.strip(), "".join(content)))
            opening = None
        else:
            content.append(line)
    if opening is not None:
        blocks.append((info.strip(), "".join(content)))
    return blocks


class NoNbdClient(unittest.TestCase):
    def test_no_step_of_the_guide_builds_or_installs_nbd_client(self):
        blocks = fenced_blocks(GUIDE.read_text())
        # The guide's steps are four shell blocks: a loop over none would pass.
        self.assertGreaterEqual(len([info for info, _ in blocks if info.split(" ", 1)[0] in SHELL]), 4)
        for info, block in blocks:
            with self.subTest(block=info):
                self.assertNotIn("nbd-client", block)
                self.assertNotIn("dpkg-buildpackage", block)

    def test_every_fenced_block_is_inspected(self):
        # Indented under a list item, in another language or in a block
        # quote, a step is still checked.
        text = ("1. Install:\n\n   ```console\n   $ apt install nbd-client\n   ```\n\n"
                "> ~~~sh\n> dpkg-buildpackage\n> ~~~~\n\n```\nplain\n")
        self.assertEqual(fenced_blocks(text), [("console", "   $ apt install nbd-client\n"),
                                               ("sh", "> dpkg-buildpackage\n"), ("", "plain\n")])

    def test_the_guide_says_a_source_built_nbd_client_is_no_longer_used(self):
        text = " ".join(GUIDE.read_text().split())
        self.assertNotIn("## nbd-client", GUIDE.read_text())
        self.assertIn("no longer used", text)
        self.assertIn("stay detachable", text)


class PackageDependencyQuote(unittest.TestCase):
    def test_guide_quotes_the_package_builder_static_depends(self):
        tree = ast.parse((ROOT / "packaging/debian/build-deb.py").read_text())
        static = [ast.literal_eval(node.value) for node in ast.walk(tree) if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == "depends" for target in node.targets)]
        self.assertEqual(len(static), 1, "build-deb.py must assign its static Depends list once")
        quoted = re.findall(r"^Depends: (.+)$", GUIDE.read_text(), re.M)
        self.assertEqual(quoted, [", ".join(static[0])])


if __name__ == "__main__":
    unittest.main()
