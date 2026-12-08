"""Statements in the maintained documents that a file in the tree decides.

A refusal a guide quotes is a string in the sources, the tier table of the
testing guide describes steps of the workflow, a layout lists directories,
the release pages describe what the release workflow tags, and a command a
guide runs must exist on a host that has only the package's dependencies.

The operations examples run with simulated storage, service and Cargo commands.
Two of the source comparisons check structures and hold
what they say: the directories SPEC §11 lists against `packaging/`, and the
commands of the guides against the forms `DaemonUserCommands` names. The
others pin prose by an exact phrase, present or absent. They keep a quoted
message equal to the string its source returns and keep a corrected sentence
from being put back as it was; a page that says the same false thing in
other words passes, and so does a false statement no phrase was written for.
"""

import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from scripts import fixtures


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"


def prose(path):
    """A document's text with every run of whitespace as one space."""
    return " ".join((ROOT / path).read_text().split())


def rust_strings(path):
    """A Rust source's text with string continuations joined."""
    return re.sub(r"\\\n\s*", "", (ROOT / path).read_text())


FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")


def code_of(markdown):
    """(lines of the fenced blocks, inline code spans outside them) of a Markdown text."""
    lines, prose, fence = [], [], None
    for line in markdown.splitlines():
        marker, stripped = FENCE.match(line), line.strip()
        if fence is None:
            if marker:
                fence = marker.group(1)
            else:
                prose.append(line)
        elif stripped.startswith(fence) and not stripped.strip(fence[0]):
            fence = None  # the same marker, at least as long, and nothing else
        else:
            lines.append(line)
    # A span may wrap with its paragraph; a stray backtick ends with it.
    spans = [" ".join(span.group(2).split())
             for paragraph in re.split(r"\n[ \t]*\n", "\n".join(prose))
             for span in CODE_SPAN.finditer(" ".join(paragraph.split()))]
    return lines, spans


# `sudo` as a command word and the words up to the end of its command.
SUDO = re.compile(r"(?<![\w./-])sudo(?![\w.-])([^\n|;&`]*)")
# sudo's own options that take a value: the word after one is not the command.
SUDO_VALUE_FLAGS = "CDghpRrTtU"
SUDO_VALUE_OPTIONS = ("--chdir", "--chroot", "--close-from", "--command-timeout", "--group",
                      "--host", "--other-user", "--prompt", "--role", "--type")


def sudo_selects_a_user(words):
    """Whether sudo's own options, the words before its command, name a user."""
    words = iter(words)
    for word in words:
        if word == "--" or not word.startswith("-"):
            return False  # the command starts here: `sudo journalctl -u unit`
        if word.startswith("--"):
            if word.split("=")[0] == "--user":
                return True
            if word in SUDO_VALUE_OPTIONS:
                next(words, None)
            continue
        for position, flag in enumerate(word[1:], 1):
            if flag == "u":
                return True
            if flag in SUDO_VALUE_FLAGS:
                if position == len(word) - 1:
                    next(words, None)  # its value is the next word
                break
    return False


def sudo_user_switches(line):
    """Each `sudo` of a line that runs its command as a user it names."""
    return [found.group(0).strip() for found in SUDO.finditer(line)
            if sudo_selects_a_user(found.group(1).split())]


# The programs of an operator's procedure. A guide runs them as root, as its
# other commands, so one given through sudo says the bare ones need no root.
ROOT_PROGRAMS = ("maki", "maki-attach", "maki-check", "maki-witness", "systemctl", "journalctl")


def sudo_command(words):
    """The command word sudo runs, after its own options, or None."""
    words = iter(words)
    for word in words:
        if word == "--":
            return next(words, None)
        if not word.startswith("-"):
            return word
        if word.startswith("--"):
            if word in SUDO_VALUE_OPTIONS + ("--user",):
                next(words, None)
            continue
        for position, flag in enumerate(word[1:], 1):
            if flag in SUDO_VALUE_FLAGS + "u":
                if position == len(word) - 1:
                    next(words, None)
                break
    return None


def sudo_root_commands(line):
    """Each `sudo` of a line that runs one of the procedures' programs."""
    return [found.group(0).strip() for found in SUDO.finditer(line)
            if sudo_command(found.group(1).split()) in ROOT_PROGRAMS]


# `runuser` as a command word, and the one form the guides give it.
RUNUSER = re.compile(r"(?<![\w./-])runuser(?![\w.-])")
RUNUSER_FORM = re.compile(r"(?<![\w./-])runuser -u (maki|maki-witness) -- \S")


def runuser_commands(text, markdown=True):
    """The commands of a page that run `runuser`.

    In Markdown a command is a line of a fenced block that names the program
    outside a shell comment, or an inline code span that starts with it. The
    word in prose, in a table or alone in a code span is a mention. A manual
    page marks no code, so each of its lines that names the program counts.
    """
    if not markdown:
        return [line.replace("\\-", "-").strip() for line in text.splitlines()
                if RUNUSER.search(line)]
    lines, spans = code_of(text)
    commands = [line.split(" #")[0].strip() for line in lines if not line.lstrip().startswith("#")]
    return ([command for command in commands if RUNUSER.search(command)]
            + [span for span in spans if span.startswith("runuser ")])


def runuser_users(command):
    """The accounts a command reaches, or None when one of its `runuser` has another form."""
    users = RUNUSER_FORM.findall(command)
    return users if len(users) == len(RUNUSER.findall(command)) else None


class DocumentTest(unittest.TestCase):
    """Assertions on whole documents that name the document, not its text."""

    def has(self, text, phrase, where):
        self.assertTrue(phrase in text, f"{where} does not contain {phrase!r}")

    def lacks(self, text, phrase, where):
        self.assertFalse(phrase in text, f"{where} contains {phrase!r}")


class QuotedRefusals(DocumentTest):
    """The refusals the rollback guide quotes for an interrupted creation."""

    GUIDE = "docs/rollback-protection.md"
    # The message and the source that returns it.
    REFUSALS = (
        ("remote enrollment requires an empty backing",
         "crates/maki-backing/src/rollback/remote.rs"),
        ("remote witness already enrolled or occupied",
         "crates/maki-backing/src/rollback/remote.rs"),
        ("rollback enrollment requires empty backing and witness directories",
         "crates/maki-backing/src/rollback.rs"),
    )

    def test_each_refusal_of_volume_create_is_quoted_as_the_source_returns_it(self):
        guide = prose(self.GUIDE)
        for message, source in self.REFUSALS:
            with self.subTest(message=message):
                self.has(rust_strings(source), f'"{message}"', source)
                self.has(guide, f"`{message}`", self.GUIDE)

    def test_the_refusal_of_a_claimed_authority_is_told_apart_from_the_backing_check(self):
        # `create_remote` asks the authority before it looks at the backing
        # root, so a creation that stopped after its claim is answered by
        # the authority's state, never by the backing check.
        source = rust_strings("crates/maki-backing/src/rollback/remote.rs")
        create = source[source.index("pub fn create_remote("):]
        self.assertLess(create.index("remote witness already enrolled or occupied"),
                        create.index("initialize_remote_root("))
        guide = prose(self.GUIDE)
        occupied = "`remote witness already enrolled or occupied`"
        self.has(guide, occupied, self.GUIDE)
        at = guide.index(occupied)
        sentence = guide[guide.rindex(". ", 0, at):guide.index(". ", at)]
        before, after = sentence.split(occupied)
        self.assertIn("`remote enrollment requires an empty backing`", before)
        self.assertIn("unclaimed", before)
        self.assertIn("claimed the authority", after)

    def test_the_refusal_after_activation_is_told_apart_from_the_one_resume_continues(self):
        # `create_remote` gives the same answer to an authority with a
        # current descriptor, which `resume-enrollment` refuses, so the
        # paragraph that quotes it says how `maki volume witness` tells the
        # two apart, by the root it prints.
        source = rust_strings("crates/maki-backing/src/rollback/remote.rs")
        create = source[source.index("pub fn create_remote("):]
        check = create[:create.index("remote witness already enrolled or occupied")]
        self.assertIn("expected.current.is_some()", check)
        cli = rust_strings("bins/maki/src/main.rs")
        self.assertIn('"info: fence {}, current root {root}, storage identity {}"', cli)
        self.assertIn('"none".to_owned()', cli)
        occupied = "`remote witness already enrolled or occupied`"
        paragraphs = [" ".join(paragraph.split()) for paragraph in
                      re.split(r"\n[ \t]*\n", (ROOT / self.GUIDE).read_text())]
        paragraph = next(p for p in paragraphs if occupied in p)
        for phrase in ("after activation", "`maki volume witness`", "`current root none`"):
            self.has(paragraph, phrase, f"the paragraph of {self.GUIDE} that quotes {occupied}")
        # What follows activation is described, not left to a procedure the
        # guides never give.
        self.lacks(prose(self.GUIDE), "choosing an explicit recovery procedure", self.GUIDE)


class DaemonUserCommands(DocumentTest):
    """How the guides, which run as root, run a command as another user.

    Neither package depends on sudo, and a minimal Debian 12 or RHEL 9
    installation has none; `runuser` comes with util-linux, which both
    packages require. No guide may have sudo select a user, wherever the
    option stands among sudo's own (`sudo -u maki`, `sudo -H -u maki`,
    `sudo --user=maki`), and since the guides run as root none gives a
    procedure's program (`maki-attach`, `systemctl`, ...) through sudo,
    which would tell an operator that the bare commands beside it need no
    root; sudo running anything else as root is left alone. Every
    `runuser` command must name the daemon user or the witness account and
    end its options with `--`. `su` is not checked: util-linux ships it as
    well, so it is not a program a host may lack.
    """

    maxDiff = None

    def guides(self):
        """Every maintained guide; dated reports and records keep their text."""
        pages = [ROOT / "README.md", ROOT / "SECURITY.md", ROOT / "CONTRIBUTING.md", ROOT / "SPEC.md"]
        pages += sorted((ROOT / "docs").rglob("*.md"))
        pages += sorted((ROOT / "packaging").rglob("*.md")) + sorted((ROOT / "packaging").rglob("*.8"))
        pages += sorted((ROOT / "examples").rglob("*.md"))
        return [page for page in pages
                if "qualification" not in page.parts and not page.name.startswith("review-")]

    def test_no_guide_switches_user_through_sudo(self):
        guides = self.guides()
        for expected in ("docs/getting-started/quickstart.md", "docs/operations.md",
                         "docs/deployment/postgres.md", "docs/rollback-protection.md",
                         "docs/remote-witness-service.md", "README.md"):
            self.assertIn(ROOT / expected, guides)
        # Prose and code alike; a manual page writes its hyphens as `\\-`.
        found = [f"{page.relative_to(ROOT)}:{number}: {line.strip()}"
                 for page in guides
                 for number, line in enumerate(page.read_text().splitlines(), 1)
                 if sudo_user_switches(line.replace("\\-", "-"))]
        self.assertEqual(found, [], "use `runuser -u <user> -- <command>`")

    def test_no_guide_runs_a_procedure_command_through_sudo(self):
        # The guides run as root: a `sudo maki-attach` beside a bare
        # `maki drain` tells an unprivileged operator that the bare one
        # needs no root, and a `--plan` without sudo still opens the
        # root-only attach configuration.
        found = []
        for page in self.guides():
            text = page.read_text()
            if page.suffix == ".md":
                lines, spans = code_of(text)
            else:
                lines, spans = text.replace("\\-", "-").splitlines(), []
            found += [f"{page.relative_to(ROOT)}: {command.strip()}"
                      for command in lines + spans if sudo_root_commands(command)]
        self.assertEqual(found, [], "say once that the page runs as root and drop sudo")

    def test_sudo_is_judged_by_the_command_it_runs(self):
        for line in ("sudo maki-attach verify --volume pg",
                     "   sudo systemctl stop maki-workload@pg.target",
                     "sudo -n -- maki drain /etc/maki/volumes/pg.toml",
                     "sudo -u maki maki check demo.toml",
                     "sudo -E journalctl -u maki@pg.service",
                     "true && sudo maki status --socket /run/maki-control/pg/control.sock"):
            with self.subTest(line=line):
                self.assertEqual(len(sudo_root_commands(line)), 1)
        for line in ("sudo timeout 600 ./phase.sh", "sudo -n true", "sudo",
                     "pseudo maki-attach verify", "sudo -C 5 id", "sudo --user maki true"):
            with self.subTest(line=line):
                self.assertEqual(sudo_root_commands(line), [])

    def test_sudo_is_judged_by_its_own_options_and_not_by_those_of_its_command(self):
        for line in ("sudo -u maki maki volume create /etc/maki/volumes/demo.toml",
                     "sudo -H -u maki maki check demo.toml --deep",
                     "sudo -Hu maki true",
                     "sudo -umaki true",
                     "sudo --user=maki true",
                     "sudo --user maki true",
                     "sudo -g maki -u maki true",
                     "sudo -n -- true && sudo -iu maki-witness",
                     "the daemon user (`sudo -H -u maki`), but",
                     "install -d /var/lib/maki/demo; sudo -u maki true"):
            with self.subTest(line=line):
                self.assertEqual(len(sudo_user_switches(line)), 1)
        for line in ("sudo journalctl -u maki@demo.service",
                     "sudo maki-attach verify --volume pg",
                     "sudo systemctl --user status",
                     "sudo -n true",
                     "sudo -g maki true",
                     "sudo -- id -u",
                     "same as root or with passwordless `sudo`. A new test -u that",
                     "pseudo -u maki"):
            with self.subTest(line=line):
                self.assertEqual(sudo_user_switches(line), [])

    def test_every_runuser_command_names_the_user_and_ends_its_options(self):
        users = set()
        for page in self.guides():
            for command in runuser_commands(page.read_text(), markdown=page.suffix == ".md"):
                with self.subTest(page=str(page.relative_to(ROOT)), command=command):
                    reached = runuser_users(command)
                    self.assertIsNotNone(reached, "use `runuser -u <user> -- <command>`")
                    users.update(reached)
        # The daemon user in the volume guides, the witness account in its own.
        self.assertEqual(users, {"maki", "maki-witness"})

    def test_a_mention_of_runuser_is_no_command_and_a_malformed_command_is_found(self):
        page = "\n".join((
            "`runuser` comes with util-linux; runuser needs no password as root.",
            "",
            "| Package | Programs the guides use |",
            "|---|---|",
            "| util-linux | `runuser`, `mount` and /etc/pam.d/runuser |",
            "",
            "Run it as the daemon user (`runuser -u maki -- …`), or give the whole",
            "command to the witness account (`runuser -u maki-witness --",
            "maki-witness init /var/lib/maki-witness/volume`).",
            "",
            "   ```bash",
            "   # runuser, not sudo: the packages do not depend on sudo",
            "   install -d -o maki /x &&",
            "       runuser -u maki -- maki volume create demo.toml  # as the daemon user",
            "   ```",
        ))
        commands = runuser_commands(page)
        self.assertEqual(commands, [
            "runuser -u maki -- maki volume create demo.toml",
            "runuser -u maki -- …",
            "runuser -u maki-witness -- maki-witness init /var/lib/maki-witness/volume",
        ])
        self.assertEqual([runuser_users(command) for command in commands],
                         [["maki"], ["maki"], ["maki-witness"]])
        for malformed in ("as that user (`runuser -u maki maki check demo.toml`), but",
                          "`runuser maki -- true`",
                          "```\nrunuser -u postgres -- true\n```",
                          "```bash\nrunuser -u maki -- true && runuser -l maki\n```"):
            with self.subTest(malformed=malformed):
                commands = runuser_commands(malformed)
                self.assertEqual(len(commands), 1)
                self.assertIsNone(runuser_users(commands[0]))
        # A manual page: every line that names the program, hyphens unescaped.
        self.assertEqual(runuser_commands(".B runuser \\-u maki \\-\\- maki check\n", markdown=False),
                         [".B runuser -u maki -- maki check"])
        self.assertIsNone(runuser_users(runuser_commands("runuser maki\n", markdown=False)[0]))

    def test_both_packages_require_the_package_that_ships_runuser(self):
        deb = (ROOT / "packaging/debian/build-deb.py").read_text()
        depends, = re.findall(r"(?m)^    depends = \[([^\]]*)\]$", deb)
        self.assertIn('"util-linux"', depends)
        spec = (ROOT / "packaging/rpm/maki.spec").read_text()
        self.assertRegex(spec, r"(?m)^Requires:\s+util-linux$")


class LogFilterWarning(DocumentTest):
    """What the `MAKI_LOG` fallback warning carries."""

    WARNING = "MAKI_LOG is not a valid filter"

    def test_the_documents_say_the_warning_gives_a_reason_and_never_the_value(self):
        for sink in ("crates/maki-core/src/logging.rs", "crates/maki-privileged/src/logging.rs"):
            source = rust_strings(sink)
            self.has(source, f'"{self.WARNING}; ', sink)
            self.has(source, "fn invalid_filter_diagnostics_never_expose_selector_values", sink)
        for document in ("docs/operations.md", "docs/testing.md"):
            with self.subTest(document=document):
                text = prose(document)
                self.has(text, f"`{self.WARNING}`", document)
                self.lacks(text, "naming the value", document)


class CiTierTable(unittest.TestCase):
    """The tier table of the testing guide against the workflow's steps."""

    def formatting_steps(self):
        """{job: condition of its `cargo fmt` step} for the two matrix jobs."""
        jobs = fixtures.jobs(WORKFLOW)
        found = {}
        for job in ("pr", "latest-stable"):
            self.assertRegex(jobs[job], r"os: \[ubuntu-latest, windows-latest\]")
            step, = re.findall(r"(?m)^      - name: ([^\n]+)\n((?:        [^\n]*\n)*?)        run: cargo fmt --all --check\n",
                               jobs[job])
            found[job] = step[1].strip()
        return found

    def test_rows_of_jobs_that_format_on_linux_only_say_so(self):
        rows = dict(re.findall(r"(?m)^\| (Baseline|Compatibility) \|[^|]*\|[^|]*\| ([^|]*) \|$",
                               (ROOT / "docs/testing.md").read_text()))
        self.assertEqual(set(rows), {"Baseline", "Compatibility"})
        conditions = self.formatting_steps()
        for row, job in (("Baseline", "pr"), ("Compatibility", "latest-stable")):
            with self.subTest(row=row):
                self.assertEqual(conditions[job], "if: runner.os == 'Linux'")
                self.assertIn("formatting on Ubuntu", rows[row])
                self.assertNotRegex(rows[row], r"^Formatting\b",
                                    "formatting does not run on Windows")


class Layouts(unittest.TestCase):
    """The directory listings of SPEC §11 and the README."""

    def test_the_specification_lists_every_packaging_directory(self):
        spec = (ROOT / "SPEC.md").read_text()
        section = spec[spec.index("# 11. Project Layout"):spec.index("# 12. ")]
        tree = section[section.index("packaging/"):section.index("```", section.index("packaging/"))]
        listed = re.findall(r"(?m)^ +[├└]── ([\w.-]+)/$", tree)
        present = sorted(entry.name for entry in (ROOT / "packaging").iterdir() if entry.is_dir())
        self.assertEqual(sorted(listed), present)

    def test_the_readme_names_both_package_builders(self):
        row, = re.findall(r"(?m)^\| `packaging/` \| ([^|]*) \|$", (ROOT / "README.md").read_text())
        for builder, name in (("debian/build-deb.py", "Debian"), ("rpm/build-rpm.py", "RPM")):
            self.assertTrue((ROOT / "packaging" / builder).is_file())
            self.assertIn(name, row)


class ReleaseCandidates(DocumentTest):
    """The release workflow tags candidates, so no page may deny a tag."""

    def test_no_document_says_there_is_no_tagged_release(self):
        workflow = RELEASE_WORKFLOW.read_text()
        self.has(workflow, "-F prerelease=true", "release.yml")
        self.lacks(workflow, "-F prerelease=false", "release.yml")
        self.has(workflow, "v<workspace version>-rc.<n>", "release.yml")
        version, = re.findall(r'(?ms)^\[workspace\.package\]\n.*?^version = "([^"]+)"$',
                              (ROOT / "Cargo.toml").read_text())
        for document in ("SECURITY.md", "CHANGELOG.md", "README.md", "docs/status.md"):
            with self.subTest(document=document):
                self.lacks(prose(document), "no tagged release", document)
        for document in ("SECURITY.md", "CHANGELOG.md", "docs/status.md"):
            with self.subTest(document=document):
                self.has(prose(document).lower(), "no final release", document)
                self.has(prose(document), f"`v{version}-rc.<n>`", document)

    def test_every_changelog_subsection_marks_the_candidates_newest_first(self):
        # NEWS.gz in both packages is the changelog: a reader of one
        # candidate finds what a step from another changes between the lines
        # that mark where each candidate's entries begin.
        marker = re.compile(r"^\*First published in `v(\d+\.\d+\.\d+)-rc\.(\d+)`, "
                            r"tagged (\d{4}-\d{2}-\d{2}) at `([0-9a-f]{7})`:\*$")
        sections, current = {}, None
        for line in (ROOT / "CHANGELOG.md").read_text().splitlines():
            if line.startswith("### "):
                current = sections.setdefault(line[4:], [])
            elif line.startswith("## "):
                current = None
            elif line.startswith("*First published"):
                self.assertIsNotNone(current, f"a candidate line outside a subsection: {line}")
                match = marker.match(line.strip())
                self.assertIsNotNone(match, f"not a candidate line: {line}")
                current.append(match.groups())
        self.assertTrue(sections)
        tags = {}
        for name, marks in sections.items():
            with self.subTest(section=name):
                self.assertTrue(marks, "no candidate line")
                numbers = [int(candidate) for _, candidate, _, _ in marks]
                self.assertEqual(numbers, sorted(numbers, reverse=True))
                self.assertEqual(len(numbers), len(set(numbers)))
                for version, candidate, date, commit in marks:
                    tags.setdefault(candidate, (version, date, commit))
                    self.assertEqual(tags[candidate], (version, date, commit),
                                     "a candidate's tag date and commit differ between subsections")
        self.assertIn("1", tags)


class HelperAndWitnessStatements(DocumentTest):
    """What the helper's man page and the witness guide say its code does."""

    MAN = "packaging/debian/man/maki-attach.8"

    def test_the_run_as_root_hint_comes_with_the_state_files_and_the_gates_configuration(self):
        # `state::named` adds the hint to a refusal for a caller that is not
        # the files' owner; it is the one place the hint is written.
        sources = sorted((ROOT / "crates/maki-privileged/src").rglob("*.rs"))
        sources += sorted((ROOT / "bins/maki-attach/src").rglob("*.rs"))
        sources = [path for path in sources if not path.name.endswith("_tests.rs")
                   and not path.name.startswith("review_")]
        hinted = [path.relative_to(ROOT).as_posix() for path in sources
                  if "; run this command as root" in rust_strings(path.relative_to(ROOT))]
        self.assertEqual(hinted, ["crates/maki-privileged/src/state.rs"])
        callers = {}
        for path in sources:
            text = rust_strings(path.relative_to(ROOT))
            calls = re.findall(r"(?<![\w:.])named\(\s*(\"[^\"]*\"|\w+)", text)
            if calls:
                callers[path.relative_to(ROOT).as_posix()] = calls
        # The state directory, its lock and its records, and the attachment
        # file `verify` reads (`gate_config`); the other commands read theirs
        # through `config::load` or `exec::load_trusted_config`, which do not.
        self.assertEqual(sorted(callers), ["crates/maki-privileged/src/state.rs",
                                           "crates/maki-privileged/src/workload_verify.rs"])
        self.assertEqual(callers["crates/maki-privileged/src/workload_verify.rs"],
                         ['"attach config"'])
        man = prose(self.MAN)
        self.lacks(man, "or its lock names that path, and says to run the command as root", self.MAN)
        self.lacks(man, "one about the state directory or its lock also says", self.MAN)
        self.has(man, "one about the state directory, its lock or the attachment file that .B verify "
                      "reads also says to run the command as root", self.MAN)

    def test_the_block_size_bound_is_the_kernel_page_size(self):
        config = rust_strings("crates/maki-privileged/src/config.rs")
        check = config[config.index("pub fn check_device_block_size"):]
        self.has(check[:check.index("\n}")], "_SC_PAGESIZE", "check_device_block_size")
        self.has(rust_strings("bins/maki-attach/src/main.rs"),
                 'check_device_block_size("--block-size"', "maki-attach main.rs")
        self.has(prose(self.MAN), "a power of two from 512 up to the kernel's page size", self.MAN)

    def test_a_changed_witness_state_is_refused_first_as_invalid(self):
        # What the code does is a Rust test's to hold, not this one's:
        # maki-witness's server_tests.rs
        # (`a_state_changed_while_locked_is_refused_as_invalid_then_as_unavailable`)
        # refuses the next request as invalid, a final answer to the client,
        # and later ones as unavailable.
        guide = prose("docs/remote-witness-service.md")
        self.lacks(guide, "stops decoding while `serve` holds its lock also makes it answer "
                          "unavailable until a restart", "remote-witness-service.md")
        self.has(guide, "makes it refuse the next request as invalid", "remote-witness-service.md")

    def test_the_pages_that_list_the_package_say_the_witness_server_is_not_in_it(self):
        # Neither package installs the server; a page that lists what they
        # contain says so, until a change packages it and must say otherwise.
        for packaging in ("packaging/common.py", "packaging/debian/build-deb.py", "packaging/rpm/build-rpm.py",
                          "packaging/rpm/maki.spec"):
            self.lacks((ROOT / packaging).read_text(), "maki-witness", packaging)
        for path in ("packaging/systemd", "packaging/examples", "packaging/sysusers.d",
                     "packaging/debian/man"):
            for entry in (ROOT / path).rglob("*"):
                self.assertNotIn("witness", entry.name, entry)
        pages = {
            "docs/releasing.md": "The remote witness server `maki-witness` "
                                 "(package `maki-witness-cli`) is not packaged",
            "docs/remote-witness-service.md": "They do not contain the `maki-witness` server",
            "docs/getting-started/installation-debian.md":
                "The package does not contain the `maki-witness` server",
            "docs/getting-started/installation-rhel.md":
                "it does not contain the `maki-witness` server",
            "packaging/debian/README.md": "It does not contain the `maki-witness` server",
        }
        for path, phrase in pages.items():
            self.has(prose(path), phrase, path)


class OperationsExamples(unittest.TestCase):
    """Run the operations guide’s Bash blocks against a simulated build and storage stack."""

    def block_with(self, command):
        blocks = fixtures.bash_blocks((ROOT / "docs/operations.md").read_text())
        block, = [block for block in blocks if command in block]
        return block

    def test_maintenance_mount_requires_the_recorded_device_and_the_attach_lock(self):
        block = self.block_with("vg=vg_maki_pg lv=data")
        # Redirect only the lockfile. No host storage, LVM or mount command is on PATH.
        block = block.replace("/run/maki-attach/attach.lock", "attach.lock")
        vg_pin = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg"
        lv_pin = "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn"
        setup = r"""
set -e
scenario=$1 expected_vg=$2 expected_lv=$3
lock_tool=$(command -v flock)
PATH=/nonexistent
flock() { "$lock_tool" "$@"; }
if [[ $scenario == busy ]]; then exec 7>attach.lock; flock -n 7 || exit 99; fi
step() { echo "$1" >> calls; [[ "$scenario" != "$1" ]]; }
maki-attach() { step connect; }
cat() {
    case "$1" in
        /proc/sys/kernel/random/uuid) echo fixture;;
        */backend) step backend && { [[ $scenario == wrong-backend ]] && echo other || echo "$id"; };;
        */dm/uuid) step mapping && echo "LVM-${expected_vg//-/}${expected_lv//-/}";;
        *) return 1;;
    esac
}
vgs() { step vgs && printf '  %s  \n' "$expected_vg"; }
vgchange() { step activate; }
readlink() { step resolve && echo /dev/dm-42; }
ls() { step slaves && echo nbd0 && { [[ $scenario != extra-slave ]] || echo nbd1; }; }
mkdir() { step mkdir && [[ $scenario != resume ]]; }
mount() { step mount; }
"""
        observed = """
status=$?
if [[ $scenario == resume && $status != 0 ]]; then
    scenario=success
    mount_pg_for_maintenance
    status=$?
fi
if { : >&9; } 2>/dev/null; then echo open; else echo closed; fi
exit "$status"
"""
        stages = ["connect", "backend", "vgs", "activate", "resolve", "mapping", "slaves", "mkdir", "mount"]
        cases = [("invalid-input", [], "closed"), ("busy", [], "closed"),
                 ("wrong-backend", stages[:2], "open"), ("wrong-vg", stages[:3], "open"),
                 ("wrong-lv", stages[:6], "open"),
                 ("extra-slave", stages[:7], "open"), ("success", stages, "open"),
                 ("resume", stages[:-1] + stages[1:], "open")]
        cases.extend((stage, stages[:index + 1], "open") for index, stage in enumerate(stages))
        with tempfile.TemporaryDirectory() as directory:
            calls = Path(directory) / "calls"
            for scenario, reached, fd in cases:
                with self.subTest(scenario=scenario):
                    calls.write_text("")
                    entered = {"invalid-input": "invalid", "wrong-vg": f"{lv_pin} {lv_pin}",
                               "wrong-lv": f"{vg_pin} {vg_pin}"}.get(scenario, f"{vg_pin} {lv_pin}")
                    result = subprocess.run(["bash", "-c", setup + block + observed, "test",
                                             scenario, vg_pin, lv_pin], input=entered + "\n", cwd=directory,
                                            text=True, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode == 0, scenario in ("success", "resume"), result.stderr)
                    self.assertEqual(result.stdout.strip(), fd)
                    self.assertEqual(calls.read_text().splitlines(), reached)

    def test_full_filesystem_cleanup_holds_the_lock_until_storage_is_released(self):
        block = self.block_with("umount /root/maki-pg-full")
        operations = ["umount", "vgchange", "nbd-disconnect", "stop", "reset-failed", "unmask", "start"]
        setup = """
fail=$1
vg=fixture dev=/dev/nbd0 id=fixture
exec 9>attach.lock
flock -n 9 || exit 99
lock_tool=$(command -v flock)
PATH=/nonexistent
step() { echo "$1"; [[ "$1" != "$fail" ]]; }
umount() { step umount; }
vgchange() { step vgchange; }
maki-attach() { step "$1"; }
systemctl() { step "$1"; }
"""
        check_lock = """
status=$?
if { : >&9; } 2>/dev/null; then echo open; else echo closed; fi
if "$lock_tool" -n attach.lock /bin/true; then echo released; else echo held; fi
exit "$status"
"""
        with tempfile.TemporaryDirectory() as directory:
            for index, failure in enumerate([*operations, "success"]):
                with self.subTest(failure=failure):
                    result = subprocess.run(["bash", "-c", setup + block + check_lock, "test", failure],
                                            cwd=directory, text=True, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, int(failure != "success"), result.stderr)
                    locks = ["open", "held"] if index < 3 else ["closed", "released"]
                    self.assertEqual(result.stdout.splitlines(), operations[:index + 1] + locks)

    def test_plugin_check_inspects_the_artifact_of_a_successful_build(self):
        block = self.block_with("cargo build --release --locked -p maki-nbdkit")
        setup = r"""
events=$1 build_status=$2
cargo() { printf '%s\n' "$events"; return "$build_status"; }
nm() { echo "checking ${!#}" >&2; command nm "$@"; }
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stale = root / "target/release/libmaki_nbdkit.so"
            plugin = root / "custom target/release/libmaki_nbdkit.so"
            missing_symbol = root / "other target/release/libmaki_nbdkit.so"
            for artifact, symbol in [(stale, "plugin_init"), (plugin, "plugin_init"), (missing_symbol, "other")]:
                artifact.parent.mkdir(parents=True)
                subprocess.run(["cc", "-shared", "-fPIC", "-x", "c", "-", "-o", str(artifact)],
                               input=f"void {symbol}(void) {{}}", text=True, check=True)
            cases = [
                ("custom target", [plugin], 0, True, plugin),
                ("failed build", [plugin], 101, False, None),
                ("missing symbol", [missing_symbol], 0, False, missing_symbol),
                ("missing artifact", [], 0, False, None),
                ("ambiguous artifacts", [plugin, missing_symbol], 0, False, None),
            ]
            for name, files, status, succeeds, checked in cases:
                with self.subTest(name=name):
                    event = json.dumps({"reason": "compiler-artifact", "target": {"name": "maki_nbdkit"},
                                        "filenames": [str(path) for path in files]})
                    result = subprocess.run(["bash", "-c", setup + block, "test", event, str(status)],
                                            cwd=root, text=True, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                    checks = [line for line in result.stderr.splitlines() if line.startswith("checking ")]
                    self.assertEqual(checks, [f"checking {checked}"] if checked else [])


class PackageRemovalOrder(DocumentTest):
    """The order of a removal: stop the lifecycle target, never drain first.

    A drain before the unmount closes the admission XFS still needs for its
    writeback, and leaves the stop to cleanup's single-mapping fallback. The
    Debian package notes and both packages' removal refusals give the same
    order.
    """

    GUIDE = "docs/operations.md"

    def test_each_removal_text_stops_the_target_and_does_not_drain_first(self):
        guide = prose(self.GUIDE)
        self.lacks(guide, "Drain and deactivate every volume first", self.GUIDE)
        removal = guide[guide.index("Removing the package (`apt remove maki`)"):]
        removal = removal[:removal.index("Upgrades are not blocked")]
        self.has(removal, "Stop each volume's `maki-workload@<volume>.target` first", self.GUIDE)
        self.has(removal, "Do not drain before the unmount", self.GUIDE)
        readme = "packaging/debian/README.md"
        self.has(prose(readme), "Do not explicitly drain before unmount", readme)
        self.has(prose("packaging/common.py"), "then let daemon shutdown perform the final drain/checkpoint",
                 "packaging/common.py")
        for script in ("packaging/debian/build-deb.py", "packaging/rpm/build-rpm.py"):
            self.has(prose(script), "common.removal_guard(", script)


if __name__ == "__main__":
    unittest.main()
