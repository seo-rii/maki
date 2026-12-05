"""The readers the script test modules share (scripts/fixtures.py): a job is
taken from the `jobs:` section only, a step by a name exactly one step has,
and a step's script with its blank lines and shell comments, as the
runner's shell receives it."""

from pathlib import Path
import tempfile
import unittest

from scripts import fixtures


WORKFLOW = """\
name: fixture

on:
  pull_request:
  push:
    branches: [main]

env:
  SHARED: "1"

jobs:
  first:
    runs-on: ubuntu-latest
    steps:
      # A comment between steps belongs to no step.
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
      - name: two paragraphs
        if: runner.os == 'Linux'
        run: |
          echo one
          # a shell comment

          echo two

      - name: one line
        run: echo single
      - uses: actions/upload-artifact@0123456789abcdef0123456789abcdef01234567
        with:
          name: first
      - uses: actions/upload-artifact@0123456789abcdef0123456789abcdef01234567
        with:
          name: second
  second:
    needs: first
    steps:
      - name: one line
        run: echo again
"""


class WorkflowReaders(unittest.TestCase):
    def test_jobs_come_from_the_jobs_section_only(self):
        self.assertEqual(list(fixtures.jobs(WORKFLOW)), ["first", "second"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ci.yml"
            path.write_text(WORKFLOW)
            self.assertEqual(fixtures.jobs(path), fixtures.jobs(WORKFLOW))

    def test_a_job_defined_twice_or_no_jobs_section_is_refused(self):
        with self.assertRaisesRegex(ValueError, "second is defined twice"):
            fixtures.jobs(WORKFLOW + "  second:\n    steps: []\n")
        with self.assertRaisesRegex(ValueError, "no jobs"):
            fixtures.jobs(WORKFLOW.split("jobs:\n", 1)[0])

    def test_steps_are_named_by_name_or_unpinned_action(self):
        names = [name for name, _ in fixtures.steps(fixtures.jobs(WORKFLOW)["first"])]
        self.assertEqual(names, ["actions/checkout", "two paragraphs", "one line",
                                 "actions/upload-artifact", "actions/upload-artifact"])

    def test_a_step_is_found_only_by_a_name_one_step_has(self):
        first = fixtures.jobs(WORKFLOW)["first"]
        self.assertIn("run: echo single", fixtures.step(first, "one line"))
        for name in ("actions/upload-artifact", "missing"):
            with self.subTest(name=name), self.assertRaises(AssertionError):
                fixtures.step(first, name)
        self.assertEqual(fixtures.run_script(fixtures.workflow_step(WORKFLOW, "two paragraphs")),
                         "echo one\n# a shell comment\n\necho two\n")
        with self.assertRaises(AssertionError):
            fixtures.workflow_step(WORKFLOW, "one line")

    def test_a_script_keeps_its_blank_lines_and_comments_and_drops_trailing_ones(self):
        first = fixtures.jobs(WORKFLOW)["first"]
        body = fixtures.step(first, "two paragraphs")
        self.assertNotIn("A comment between steps", body)
        self.assertEqual(fixtures.run_script(body), "echo one\n# a shell comment\n\necho two\n")
        self.assertEqual(fixtures.run_script(fixtures.step(first, "one line")), "echo single\n")
        with self.assertRaises(AssertionError):
            fixtures.run_script(fixtures.step(first, "actions/checkout"))


class ScriptLoader(unittest.TestCase):
    def test_a_script_is_loaded_by_file_name_or_path_and_not_registered(self):
        import sys
        loaded = fixtures.load_script("release_assets.py")
        self.assertEqual(loaded.__name__, "release_assets")
        self.assertIsNot(loaded, fixtures.load_script("release_assets.py"))
        hyphenated = fixtures.load_script(fixtures.SCRIPTS / "stop-together-validation.py")
        self.assertEqual(hyphenated.__name__, "stop_together_validation")
        self.assertNotIn("stop_together_validation", sys.modules)
        self.assertEqual(fixtures.load_script("release_assets.py", "assets").__name__, "assets")


if __name__ == "__main__":
    unittest.main()
