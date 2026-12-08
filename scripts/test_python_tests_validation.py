"""A script suite that skips a test must say so and fail, unless the skip is
one the workflow allows by name: unittest reports `OK (skipped=N)` and exits
0, so a missing tool or privilege would otherwise pass unseen."""

from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest


RUNNER = Path(__file__).resolve().with_name("run_python_tests.py")

SUITE = '''
import unittest


class Plain(unittest.TestCase):
    def test_runs(self):
        pass


class Tools(unittest.TestCase):
    def test_needs_a_tool(self):
        self.skipTest("the tool is not installed")

    def test_runs_too(self):
        pass


@unittest.skip("the whole class needs root")
class Root(unittest.TestCase):
    def test_one(self):
        pass

    def test_two(self):
        pass


class Cases(unittest.TestCase):
    def test_each_case(self):
        for case in (1, 2):
            with self.subTest(case=case):
                if case == 2:
                    self.skipTest("the second case needs a kernel feature")
'''


class PythonTestRunner(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="maki-python-tests-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "fixture").mkdir()
        (self.root / "fixture" / "__init__.py").write_text("")

    def module(self, name, source):
        (self.root / "fixture" / f"{name}.py").write_text(textwrap.dedent(source))

    def run_tests(self, *arguments):
        # As the workflow runs it: from the checkout, with -B.
        return subprocess.run([sys.executable, "-B", str(RUNNER), *arguments], cwd=self.root,
                              capture_output=True, text=True, timeout=60)

    def assert_passes(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_fails(self, result, *texts):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        for text in texts:
            self.assertIn(text, result.stderr)

    def test_a_run_without_skips_passes_and_says_how_many_ran(self):
        self.module("test_plain", '''
            import unittest
            class Plain(unittest.TestCase):
                def test_one(self):
                    pass
                def test_two(self):
                    pass
            ''')
        result = self.run_tests("fixture.test_plain", "-v")
        self.assert_passes(result)
        self.assertIn("test_one", result.stderr)
        self.assertIn("2 tests ran, none skipped", result.stderr)

    def test_a_skip_that_is_not_allowed_fails_and_names_the_test_and_its_reason(self):
        self.module("test_suite", SUITE)
        result = self.run_tests("fixture.test_suite.Tools")
        self.assert_fails(result, "fixture.test_suite.Tools.test_needs_a_tool",
                          "the tool is not installed", "not allowed: ")

    def test_a_skip_allowed_by_its_test_id_passes_and_is_listed(self):
        self.module("test_suite", SUITE)
        result = self.run_tests("--allow-skip", "fixture.test_suite.Tools.test_needs_a_tool",
                                "fixture.test_suite.Tools")
        self.assert_passes(result)
        self.assertIn("fixture.test_suite.Tools.test_needs_a_tool: the tool is not installed",
                      result.stderr)
        self.assertIn("1 allowed", result.stderr)

    def test_an_allowed_skip_does_not_allow_another_tests_skip(self):
        self.module("test_suite", SUITE)
        result = self.run_tests("--allow-skip", "fixture.test_suite.Tools.test_needs_a_tool",
                                "fixture.test_suite")
        self.assert_fails(result, "fixture.test_suite.Root.test_one",
                          "the whole class needs root")
        self.assertIn("allowed: fixture.test_suite.Tools.test_needs_a_tool", result.stderr)
        self.assertNotIn("not allowed: fixture.test_suite.Tools", result.stderr)

    def test_a_class_id_allows_the_skip_of_each_of_its_tests(self):
        self.module("test_suite", SUITE)
        result = self.run_tests("--allow-skip", "fixture.test_suite.Root",
                                "fixture.test_suite.Root")
        self.assert_passes(result)
        self.assertIn("2 allowed", result.stderr)

    def test_setup_class_skip_requires_its_scope_and_counts_no_executed_cases(self):
        self.module("test_setup", """
            import unittest
            class Deferred(unittest.TestCase):
                @classmethod
                def setUpClass(cls):
                    raise unittest.SkipTest("missing class fixture")
                def test_first(self): pass
                def test_second(self): pass
            """)
        scope = "fixture.test_setup.Deferred"
        result = self.run_tests("--allow-skip", scope, scope)
        self.assert_passes(result)
        self.assertIn("0 tests ran, 1 skipped (1 allowed)", result.stderr)
        self.assert_fails(self.run_tests("--allow-skip", scope + ".test_first", scope),
                          "not allowed", "missing class fixture")

    def test_setup_module_skip_is_allowed_by_module_id(self):
        self.module("test_setup", """
            import unittest
            def setUpModule():
                raise unittest.SkipTest("missing module fixture")
            class Deferred(unittest.TestCase):
                def test_one(self): pass
            """)
        scope = "fixture.test_setup"
        result = self.run_tests("--allow-skip", scope, scope)
        self.assert_passes(result)
        self.assertIn("0 tests ran, 1 skipped (1 allowed)", result.stderr)

    def test_a_prefix_of_a_name_allows_nothing(self):
        self.module("test_suite", SUITE)
        result = self.run_tests("--allow-skip", "fixture.test_suite.Too",
                                "fixture.test_suite.Tools")
        self.assert_fails(result, "fixture.test_suite.Tools.test_needs_a_tool")

    def test_parent_package_cannot_allow_skips_in_distinct_modules(self):
        self.module("first", SUITE)
        self.module("second", SUITE)
        result = self.run_tests("--allow-skip", "fixture", "fixture.first.Tools", "fixture.second.Tools")
        self.assert_fails(result, "names no test", "2 skipped tests are not allowed")

    def test_interrupt_stopping_an_otherwise_passing_run_fails(self):
        self.module("stopped", '''
            import signal, unittest
            class Cases(unittest.TestCase):
                def test_a_interrupt(self):
                    signal.raise_signal(signal.SIGINT)
                def test_b_unreached(self):
                    self.fail("unexpected second test")
            ''')
        result = self.run_tests("-c", "fixture.stopped")
        self.assert_fails(result, "1 tests ran", "test run stopped")

    def test_a_skipped_subtest_is_a_skip_its_test_id_allows(self):
        self.module("test_suite", SUITE)
        refused = self.run_tests("fixture.test_suite.Cases")
        self.assert_fails(refused, "fixture.test_suite.Cases.test_each_case",
                          "the second case needs a kernel feature")
        allowed = self.run_tests("--allow-skip", "fixture.test_suite.Cases.test_each_case",
                                 "fixture.test_suite.Cases")
        self.assert_passes(allowed)

    def test_an_allowance_that_names_no_test_of_the_run_fails(self):
        # A renamed or moved test would leave a permission nothing uses.
        self.module("test_suite", SUITE)
        result = self.run_tests("--allow-skip", "fixture.test_suite.Plain.test_renamed",
                                "fixture.test_suite.Plain")
        self.assert_fails(result, "fixture.test_suite.Plain.test_renamed")

    def test_discovery_runs_and_checks_the_skips_as_unittest_discovers_them(self):
        self.module("test_suite_validation", SUITE)
        self.module("test_other", "raise SystemExit('a module the pattern leaves out')\n")
        result = self.run_tests("discover", "-s", "fixture", "-p", "test_*validation.py")
        self.assert_fails(result, "test_suite_validation.Tools.test_needs_a_tool")
        allowed = self.run_tests(
            "--allow-skip", "test_suite_validation.Tools.test_needs_a_tool",
            "--allow-skip", "test_suite_validation.Root",
            "--allow-skip", "test_suite_validation.Cases.test_each_case",
            "discover", "-s", "fixture", "-p", "test_*validation.py")
        self.assert_passes(allowed)
        self.assertIn("4 allowed", allowed.stderr)

    def test_a_failure_or_an_import_error_fails_the_run(self):
        self.module("test_failing", '''
            import unittest
            class Failing(unittest.TestCase):
                def test_fails(self):
                    self.fail("expected")
            ''')
        self.assert_fails(self.run_tests("fixture.test_failing"), "expected")
        self.assert_fails(self.run_tests("fixture.test_missing"), "test_missing")

    def test_a_run_that_loads_no_test_fails(self):
        self.module("test_suite", SUITE)
        result = self.run_tests("discover", "-s", "fixture", "-p", "test_*nothing.py")
        self.assert_fails(result, "no test")

    def test_an_allowance_without_a_test_id_is_refused(self):
        self.module("test_suite", SUITE)
        result = self.run_tests("--allow-skip")
        self.assert_fails(result, "--allow-skip")


if __name__ == "__main__":
    unittest.main()
