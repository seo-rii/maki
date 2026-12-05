"""What the script test modules share: readers of the GitHub workflows, a
loader for the scripts under test, and the stand-ins the package tests build
their release artifacts and host tools from.

A test module imports it as `scripts.fixtures` (the suites run from the
repository root, so `scripts` is a namespace package) instead of copying a
parser, so a fix to one reading reaches every test, and no test module is
executed by path as another's library.

The workflow readers know the layout of this repository's workflows, not
YAML: a job is a two-space key below `jobs:`, a step a `      - ` item of its
`steps:`, and a step's script its `        run:` value, either a literal block
(`run: |`) indented ten spaces or a plain one-line scalar.
"""

import importlib.util
from pathlib import Path
import re
import struct


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"

_JOB = re.compile(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)")
_STEP = re.compile(r"(?ms)^      - (?:name: ([^\n]+)|uses: ([^\n]+))\n(.*?)(?=^      - |\Z)")
# A key whose value is a block scalar (`run: |`, `script: >-`); the item
# marker `- ` of a sequence counts as indentation.
_BLOCK_KEY = re.compile(r"^( *(?:- )?)[\w-]+: *[|>][-+0-9]*$")
_RUN_BLOCK = "        run: |"
_RUN_LINE = re.compile(r"(?m)^        run: (?![|>])(.+)$")
_SCRIPT_INDENT = 10


def jobs(workflow):
    """Each job's body by name, in order, from the `jobs:` section only (the
    triggers under `on:` are indented like jobs). `workflow` is the path of
    a workflow or its text. A job defined twice is refused."""
    text = workflow.read_text() if isinstance(workflow, Path) else workflow
    if "\njobs:\n" not in text:
        raise ValueError("the workflow has no jobs: section")
    found = {}
    for name, body in _JOB.findall(text.split("\njobs:\n", 1)[1]):
        if name in found:
            raise ValueError(f"the job {name} is defined twice")
        found[name] = body
    return found


def _without_comments(job):
    """A job's body without its YAML comment lines. A line inside a block
    scalar is the scalar's text, so a script keeps its shell comments, and a
    blank line does not end the scalar."""
    kept, block = [], None
    for line in job.splitlines(keepends=True):
        indent = len(line) - len(line.lstrip(" "))
        if block is not None:
            if not line.strip() or indent > block:
                kept.append(line)
                continue
            block = None
        if line.lstrip().startswith("#"):
            continue
        kept.append(line)
        key = _BLOCK_KEY.match(line.rstrip("\n"))
        if key:
            block = len(key.group(1))
    return "".join(kept)


def steps(job):
    """(name or action, body) of each step of a job's body, in order, YAML
    comments removed. An action is named without the commit it is pinned to
    (test_ci_security_validation checks the pins). Several steps may share
    a name, as unnamed uses of one action do; `step` refuses that."""
    return [(name or uses.split("@", 1)[0], rest)
            for name, uses, rest in _STEP.findall(_without_comments(job))]


def step(job, name):
    """The body of the one step of a job named `name` (or using the action
    `name`); a name that no step or several steps have is refused."""
    found = [body for step_name, body in steps(job) if step_name == name]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} steps are named {name!r}, not one")
    return found[0]


def workflow_step(workflow, name):
    """The body of the one step named `name` among all jobs of a workflow."""
    found = [body for job in jobs(workflow).values()
             for step_name, body in steps(job) if step_name == name]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} steps of the workflow are named {name!r}, not one")
    return found[0]


def run_script(step_body):
    """The `run` value of a step's body as the runner's shell receives it:
    a literal block with its indentation removed, blank lines inside it
    kept and those after it dropped, or a one-line scalar."""
    lines = step_body.splitlines()
    if _RUN_BLOCK in lines:
        script = []
        for line in lines[lines.index(_RUN_BLOCK) + 1:]:
            if line.strip() and not line.startswith(" " * _SCRIPT_INDENT):
                break
            script.append(line[_SCRIPT_INDENT:])
        while script and not script[-1].strip():
            script.pop()
        if not script:
            raise AssertionError("the step's run block is empty")
        return "".join(line + "\n" for line in script)
    line = _RUN_LINE.search(step_body)
    if line is None:
        raise AssertionError("the step runs no shell script")
    return line.group(1) + "\n"


def load_script(path, name=None):
    """Execute a script as a module and return it: `path` is a file name
    under scripts/ or a Path. Scripts whose names hold a hyphen cannot be
    imported, and the others are loaded the same way, so that each test
    module gets the module afresh and none of them is registered in
    sys.modules. `name` defaults to the file's stem, hyphens as
    underscores."""
    path = path if isinstance(path, Path) else SCRIPTS / path
    spec = importlib.util.spec_from_file_location(name or path.stem.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fragment(source, start, end):
    """The text of `source` from the first `start` up to the first `end`
    after it, `end` excluded."""
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


def bash_blocks(markdown):
    """The text of each fenced `bash` code block of a Markdown document, as
    scripts/documented_quickstart.py reads them."""
    return re.findall(r"```bash\n(.*?)```", markdown, re.S)


# Package fixtures: the release artifacts both package builders take, as ELF
# images without sections, and a stand-in `systemctl` for the removal guard.

RELEASE_NAMES = ("maki", "maki-attach", "maki-check", "libmaki_nbdkit.so")
ET_EXEC = 2
ET_DYN = 3
EM_386 = 0x03
EM_PPC64 = 0x15
EM_ARM = 0x28
EM_X86_64 = 0x3E
EM_AARCH64 = 0xB7
DF_1_PIE = 0x08000000


def elf_stub(machine, e_type, elf_class=64, endian="little", e_flags=0):
    """A minimal ELF header (no sections) with the given identity fields."""
    order = "<" if endian == "little" else ">"
    ident = b"\x7fELF" + bytes([2 if elf_class == 64 else 1, 1 if endian == "little" else 2, 1, 0])
    ident += b"\0" * 8
    if elf_class == 64:
        header = struct.pack(f"{order}HHIQQQIHHHHHH",
                             e_type, machine, 1, 0x1000, 0, 0, e_flags, 64, 56, 0, 64, 0, 0)
    else:
        header = struct.pack(f"{order}HHIIIIIHHHHHH",
                             e_type, machine, 1, 0x1000, 0, 0, e_flags, 52, 32, 0, 40, 0, 0)
    return ident + header


def elf_with_segments(machine, elf_class=64, endian="little", *, interpreter=False, flags_1=None,
                      extra_segments=(), e_type=ET_DYN):
    """An ELF image with program headers, deliberately without section
    headers: `extra_segments` as (type, contents), then a PT_INTERP with
    `interpreter` and a PT_DYNAMIC holding DT_FLAGS_1 with `flags_1`."""
    order = "<" if endian == "little" else ">"
    header = bytearray(elf_stub(machine, e_type, elf_class, endian))
    segments = list(extra_segments)
    if interpreter:
        segments.append((3, b"/fixture/ld.so\0"))  # PT_INTERP
    if flags_1 is not None:
        dynamic_format = f"{order}{'qQ' if elf_class == 64 else 'iI'}"
        segments.append((2, struct.pack(dynamic_format, 0x6FFFFFFB, flags_1)
                         + struct.pack(dynamic_format, 0, 0)))  # DT_FLAGS_1, DT_NULL
    program_size = 56 if elf_class == 64 else 32
    struct.pack_into(f"{order}{'Q' if elf_class == 64 else 'I'}", header,
                     32 if elf_class == 64 else 28, len(header))
    struct.pack_into(f"{order}HH", header, 54 if elf_class == 64 else 42,
                     program_size, len(segments))
    programs = bytearray()
    payload = bytearray()
    for kind, contents in segments:
        offset = len(header) + program_size * len(segments) + len(payload)
        if elf_class == 64:
            programs.extend(struct.pack(f"{order}IIQQQQQQ", kind, 4, offset, 0, 0,
                                        len(contents), len(contents), 1))
        else:
            programs.extend(struct.pack(f"{order}IIIIIIII", kind, offset, 0, 0,
                                        len(contents), len(contents), 4, 1))
        payload.extend(contents)
    return header + programs + payload


def write_release_files(release, machine=EM_X86_64, elf_class=64, endian="little", e_flags=0):
    """The four release artifacts in `release`, each an ELF stub of the given
    identity (the plugin a shared object, the binaries executables) followed
    by a line naming it, executable by everyone."""
    for name in RELEASE_NAMES:
        e_type = ET_DYN if name.endswith(".so") else ET_EXEC
        path = release / name
        path.write_bytes(elf_stub(machine, e_type, elf_class, endian, e_flags)
                         + f"artifact:{name}\n".encode())
        path.chmod(0o755)


def fake_systemctl(path, active_units=()):
    """A stand-in `systemctl` whose `list-units` prints the given unit names."""
    lines = "".join(f"echo '{unit} loaded active running Maki fixture'\n" for unit in active_units)
    path.write_text("#!/bin/sh\n" + lines + "exit 0\n")
    path.chmod(0o755)
    return path


# The host paths the shipped removal guard reads. The guard takes neither
# from the environment, so the tests run a copy of it with both moved into
# their own directory, and find their stand-in `systemctl` first on PATH.
GUARD_PATHS = ("/run/maki-attach", "/run/systemd/system")


def guard_under_test(script, state_dir, systemd_dir):
    """The removal guard `script` with its state directory and its "systemd
    is running" directory replaced by the test's own."""
    for shipped, replacement in zip(GUARD_PATHS, (state_dir, systemd_dir)):
        assert script.count(shipped) == 1, (shipped, script)
        script = script.replace(shipped, str(replacement))
    return script
