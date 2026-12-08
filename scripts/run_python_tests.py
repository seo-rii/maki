#!/usr/bin/env python3
"""Run script test suites as `python3 -m unittest` does, and fail on a skip.

unittest reports skipped tests as `OK (skipped=N)` and exits 0, so a suite
whose tool, privilege or kernel feature is missing on a runner would pass
without running. This runner takes unittest's own arguments (module, class
or test names, or `discover ...`, and `-v`) and fails the run when a test is
skipped, unless an `--allow-skip ID` before them names the test, or its
class or module, by the id unittest gives it. It also fails a run that loads
no test and an `--allow-skip` that names no test of the run, so a renamed
test cannot leave a permission behind. Every skip is listed with its reason.

    python3 -B scripts/run_python_tests.py [--allow-skip ID]... UNITTEST-ARGUMENTS
"""

import os
import sys
import unittest

USAGE = "usage: run_python_tests.py [--allow-skip TEST-ID]... UNITTEST-ARGUMENTS"


def test_ids(suite):
    """The id of every test case in a suite, nested suites included."""
    if isinstance(suite, unittest.TestSuite):
        for test in suite:
            yield from test_ids(test)
    elif suite is not None:
        yield suite.id()


def covers(allowed, test_id):
    """Whether an allowance names this test, or its class or module."""
    return test_id == allowed or test_id.startswith(allowed + ".")


class Runner(unittest.TextTestRunner):
    """unittest's runner, which keeps the ids of the tests it was given."""

    def run(self, test):
        loaded = list(test_ids(test))
        result = super().run(test)
        result.loaded_ids = loaded
        return result


def parse(arguments):
    allowed = []
    while arguments and arguments[0] == "--allow-skip":
        if len(arguments) < 2 or arguments[1].startswith("-") or not arguments[1]:
            raise ValueError("--allow-skip needs the id of a test, a class or a module")
        allowed.append(arguments[1])
        arguments = arguments[2:]
    return allowed, arguments


def skipped_id(test):
    # A skipped subtest is reported with its parameters; the test it belongs
    # to is what an allowance names.
    case = getattr(test, "test_case", test)
    identifier = case.id()
    # unittest gives a skipped class/module fixture a synthetic id such as
    # "setUpClass (package.TestClass)". Its allowance must cover that scope.
    for fixture in ("setUpClass", "tearDownClass", "setUpModule", "tearDownModule"):
        prefix = fixture + " ("
        if identifier.startswith(prefix) and identifier.endswith(")"):
            return identifier[len(prefix):-1]
    return identifier


def main(arguments):
    try:
        allowed, unittest_arguments = parse(arguments)
    except ValueError as error:
        print(f"error: {error}\n{USAGE}", file=sys.stderr)
        return 2
    # `python3 -m unittest` imports the named modules from the current
    # directory, not from the directory of this script.
    sys.path[0] = os.getcwd()
    program = unittest.main(module=None, argv=["run_python_tests.py", *unittest_arguments],
                            testRunner=Runner, exit=False)
    result = program.result
    loaded = getattr(result, "loaded_ids", [])
    problems = []
    if not loaded:
        problems.append("no test was loaded")
    for entry in allowed:
        if not any(covers(entry, test_id) for test_id in loaded):
            problems.append(f"--allow-skip {entry} names no test of this run")
    skips = [(skipped_id(test), test.id(), reason) for test, reason in result.skipped]
    refused = [skip for skip in skips if not any(covers(entry, skip[0]) for entry in allowed)]
    if skips:
        print(f"python tests: {result.testsRun} tests ran, {len(skips)} skipped "
              f"({len(skips) - len(refused)} allowed)", file=sys.stderr)
        for owner, test_id, reason in skips:
            verdict = "not allowed" if (owner, test_id, reason) in refused else "allowed"
            print(f"  {verdict}: {test_id}: {reason}", file=sys.stderr)
    else:
        print(f"python tests: {result.testsRun} tests ran, none skipped", file=sys.stderr)
    if refused:
        problems.append(f"{len(refused)} skipped tests are not allowed to skip here: install "
                        "what they need, or run them where they can run")
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    return 0 if result.wasSuccessful() and not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
