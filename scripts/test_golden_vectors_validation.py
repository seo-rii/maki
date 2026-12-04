"""A change may add golden format vectors but never edit or delete one, and
CI checks every pull request's change for that."""

import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from scripts.check_golden_vectors import GOLDEN, main


ROOT = Path(__file__).parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
STEP = "frozen golden vectors unchanged (Linux)"


def git(root, *arguments):
    return subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *arguments],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout.strip()


class GoldenVectorGuard(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        git(self.root, "init", "-q")
        self.golden = self.root / GOLDEN
        self.golden.mkdir(parents=True)
        (self.golden / "slot_header_v1.crc").write_text("0xb82b4185\n")
        (self.golden / "durable_mark_v1.crc").write_text("0xb00e4ea0\n")
        (self.root / "README").write_text("base\n")
        self.base = self.commit("base")

    def commit(self, message):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "--allow-empty", "-m", message)
        return git(self.root, "rev-parse", "HEAD")

    def check(self, base=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(["--root", str(self.root), "--base", base or self.base])
        return status, out.getvalue() + err.getvalue()

    def test_an_unchanged_or_extended_set_passes(self):
        self.assertEqual(self.check()[0], 0)
        (self.golden / "durable_mark_v2.crc").write_text("0x01020304\n")
        (self.root / "README").write_text("other\n")
        self.commit("a format bump adds a vector")
        status, output = self.check()
        self.assertEqual(status, 0, output)
        self.assertIn("2 golden vectors", output)

    def test_an_edited_vector_fails(self):
        (self.golden / "slot_header_v1.crc").write_text("0x12345678\n")
        self.commit("replace the constant the failing test printed")
        status, output = self.check()
        self.assertEqual(status, 1)
        self.assertIn(f"{GOLDEN}slot_header_v1.crc: changed", output)
        self.assertNotIn("durable_mark_v1.crc", output)

    def test_a_deleted_or_renamed_vector_fails(self):
        (self.golden / "durable_mark_v1.crc").rename(self.golden / "durable_mark_v2.crc")
        self.commit("rename")
        status, output = self.check()
        self.assertEqual(status, 1)
        self.assertIn(f"{GOLDEN}durable_mark_v1.crc: deleted", output)

    def test_a_vector_changed_into_a_link_fails(self):
        target = self.golden / "slot_header_v1.crc"
        content = target.read_text()
        target.unlink()
        (self.golden / "elsewhere").write_text(content)
        target.symlink_to("elsewhere")
        self.commit("same bytes, through a link")
        self.assertEqual(self.check()[0], 1)

    def test_a_change_undone_later_in_the_same_change_passes(self):
        # Only the result is compared with the base, as a pull request's
        # merge commit is.
        (self.golden / "slot_header_v1.crc").write_text("0x12345678\n")
        self.commit("edit")
        (self.golden / "slot_header_v1.crc").write_text("0xb82b4185\n")
        self.commit("revert")
        self.assertEqual(self.check()[0], 0)

    def test_a_base_without_vectors_or_an_unknown_base_is_an_error(self):
        empty = self.root / "empty"
        empty.mkdir()
        git(empty, "init", "-q")
        (empty / "README").write_text("nothing\n")
        git(empty, "add", "-A")
        git(empty, "commit", "-q", "-m", "no vectors")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(["--root", str(empty), "--base", "HEAD"]), 2)
        self.assertIn("has no file below", err.getvalue())
        self.assertEqual(self.check(base="0" * 40)[0], 2)

    def test_the_repository_keeps_its_vectors_where_the_guard_reads_them(self):
        vectors = sorted(path.name for path in (ROOT / GOLDEN).iterdir())
        self.assertGreaterEqual(len(vectors), 14)
        self.assertTrue(all(re.fullmatch(r"\w+_v\d+\.crc", name) for name in vectors), vectors)


class GoldenVectorStep(unittest.TestCase):
    """The pr job compares each change with the commit it is made on."""

    def setUp(self):
        workflow = WORKFLOW.read_text()
        section = workflow[workflow.index("\njobs:\n"):]
        self.job = dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)", section))["pr"]

    def test_the_checkout_holds_the_base_of_the_whole_change(self):
        checkout = re.search(r"(?ms)^      - uses: actions/checkout@.*?(?=^      - )", self.job)[0]
        self.assertIn("fetch-depth: ${{ github.event_name == 'push' && runner.os == 'Linux'"
                      " && '0' || '2' }}", checkout)

    def test_the_step_runs_the_guard_against_the_previous_tip_or_first_parent(self):
        step = re.search(rf"(?ms)^      - name: {re.escape(STEP)}\n(.*?)(?=^      - |\Z)",
                         self.job)
        self.assertIsNotNone(step, f"the pr job has no step {STEP!r}")
        body = step[1]
        self.assertIn("        if: ${{ !cancelled() && runner.os == 'Linux' }}\n", body)
        self.assertIn("GOLDEN_BASE: ${{ github.event.before != '" + "0" * 40
                      + "' && github.event.before || 'HEAD^1' }}", body)
        self.assertIn('run: python3 -B scripts/check_golden_vectors.py --base "$GOLDEN_BASE"', body)


if __name__ == "__main__":
    unittest.main()
