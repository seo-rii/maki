"""Write the documented installation and quick start as one Bash program, as
an operator pastes them in order into one root shell.

The steps are the guides' own blocks, read the way the documentation tests
read them (each ```bash fence): the Debian guide's "Install the Maki
package" section, then every step of the quick start, whose first two
blocks are `maki volume setup` and `maki-attach provision`. With
`--installation rhel` the RHEL 9 guide's "Repositories" and "Install the
Maki package" sections come first instead; that guide sends its reader on to
the same quick start.

    python3 -B scripts/documented_quickstart.py [--installation rhel] [--stop-once COMMAND] DIRECTORY

writes DIRECTORY/quickstart.sh. Run the program as root in DIRECTORY, beside
the package as `maki.deb` (`maki.rpm` for RHEL), on a disposable host:
`sudo bash quickstart.sh`. With `--stop-once mkfs.xfs` or `--stop-once
vgchange`, the first run of the provisioning command finds a shim that
fails that command. The helper runs its commands with a fixed PATH, which a
directory put first on the caller's PATH does not reach, so the shim is a
file in the first directory of that PATH, /usr/local/sbin, for that one run
(the program refuses a host that has the command there already). The
program requires that the run stopped there: that the shim ran (it leaves a
mark the program reads) and that the run failed, and then that the run left
what the first-volume guide's recovery section says. After `mkfs.xfs` the
run must have released the export, stopped the daemon and removed its
record; the volume is then reset with that section's block and the command
run again, which must finish. After `vgchange`, which fails the release, the
run must have kept its record, naming the whole layout, with the device
showing the recorded connection; the same command run again must finish. It sets
`set -e -o pipefail` again before each block and checks
each block's status after it, so it stops at a failed command that `set -e`
stops at (a pipeline included, whichever of its commands failed) and at a
block whose last command failed, an `&&` list that ends the block included,
and says which step it was in. `set -e` does not stop at a failure inside an
`&&` or `||` list before a block's last command. A block that ends the shell
with status 0 (`exit`) fails the program; one that replaces the shell
(`exec`) ends it with the status of what it ran and without its last line
(`COMPLETION`), which whoever runs the program must therefore require. The writer refuses a block
that Bash cannot read, and one with `&&` or `||`, matched as text, on any line that Bash's `declare -f`
prints at the block's own level (a subshell's commands print there too) up to
the last such line, before the last line it prints at that level, that ends in `;` or
holds a here-document's command; so a condition, a test expression, quoted
text or a command substitution there is refused too. Below the block's level
(the bodies of `if`, `while`, `for` or `case`, brace groups and functions,
at any depth) it refuses every line with `&&` or `||` that `DEEPER_LISTS`
does not name for that block: the guides' current ones, each read. It does
not see `set -e`'s other exemptions (a negated or a background command), nor
a `set +e` inside a block: a failure there lets the program, or the rest of
that block, go on. Here-document bodies run in a shell of
their own and are not read. The check relies on the layout of `declare -f`.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
GUIDES = ROOT / "docs" / "getting-started"
INSTALLATION = GUIDES / "installation-debian.md"
RHEL_INSTALLATION = GUIDES / "installation-rhel.md"
QUICKSTART = GUIDES / "quickstart.md"
FIRST_VOLUME = GUIDES / "first-volume.md"
INSTALL_SECTION = "Install the Maki package"
# The sections an operator runs on the host, in order, and the package the
# install step names; building the package belongs to the build host.
INSTALLATIONS = {"debian": ((INSTALL_SECTION,), "maki.deb"),
                 "rhel": (("Repositories", INSTALL_SECTION), "maki.rpm")}
CREATION_STEP = "1. Create the volume"
PROVISION_STEP = "2. Provision LVM and XFS on the export"
RECOVERY_SECTION = "Recovering from a failed provisioning"

# The program's last line, and only once every step has run: a block that
# replaces the shell (`exec`) ends the program without its EXIT trap and with
# the status of what it ran, so whoever runs the program requires this line.
COMPLETION = "==> every documented step succeeded"
PRELUDE = """\
# Written by scripts/documented_quickstart.py from the guides. Run it as root
# in the directory that holds @PACKAGE@, on a disposable host.
set -e -o pipefail
step=''
documented_stop() {
    documented_status=$?
    if [ "$documented_status" -ne 0 ]; then
        printf '\\nstopped in %s with status %s\\n' "$step" "$documented_status" >&2
    elif [ -n "$step" ]; then
        printf '\\nended inside %s with status 0\\n' "$step" >&2
        exit 1
    fi
}
trap documented_stop EXIT
"""


def installation_guide(installation):
    return INSTALLATION if installation == "debian" else RHEL_INSTALLATION


def sections(path):
    """(heading, body) of each `## ` section of a guide, in order."""
    parts = re.split(r"(?m)^## (.+)\n", path.read_text(encoding="utf-8"))
    return list(zip(parts[1::2], parts[2::2]))


def fenced(body, language):
    return re.findall(rf"```{language}\n(.*?)```", body, re.S)


def section(path, heading):
    found = [body for name, body in sections(path) if name == heading]
    if len(found) != 1:
        raise ValueError(f"{path.name} has {len(found)} sections named {heading!r}")
    return found[0]


def steps(installation="debian"):
    """(label, block) for each block, in the order an operator runs them."""
    guide = installation_guide(installation)
    found = [(f"{guide.name}, {heading}, block {index}", block)
             for heading in INSTALLATIONS[installation][0]
             for index, block in enumerate(fenced(section(guide, heading), "bash"), 1)]
    found.extend((f"{QUICKSTART.name}, {heading}, block {index}", block)
                 for heading, body in sections(QUICKSTART)
                 for index, block in enumerate(fenced(body, "bash"), 1))
    for heading in (CREATION_STEP, PROVISION_STEP):
        if not fenced(section(QUICKSTART, heading), "bash"):
            raise ValueError(f"{QUICKSTART.name} step {heading!r} has no bash block")
    return found


def pending_heredocs(source):
    """The delimiters Bash is waiting for at the end of this source prefix."""
    parsed = subprocess.run(["bash", "--noprofile", "--norc", "-n"], input=source + "\n",
                            env={"PATH": os.defpath, "LC_ALL": "C"}, capture_output=True,
                            text=True, timeout=10)
    return re.findall(r"warning: here-document at line [0-9]+ delimited by end-of-file "
                      r"\(wanted `(.*)'\)$", parsed.stderr, re.MULTILINE)


def without_heredoc_bodies(block):
    """Keep command lines and real here-document terminators, dropping body text."""
    lines, terminators = [], []
    for line in block.splitlines():
        if terminators:
            if line.lstrip("\t") == terminators[0]:
                lines.append(line)
                terminators.pop(0)
            continue
        lines.append(line)
        if "<<" in line:
            terminators = pending_heredocs("\n".join(lines))
    return "\n".join(lines) + "\n"


# The `&&` and `||` lists the guides hold below a block's own level, as
# `declare -f` prints them (stripped), by the label of their block. Each was
# read, and handles its own failure where it is: `wait_stopped`'s returns
# give the function's status to its caller. Any other list below a block's
# level is refused: read a new one and add it here, or reword the block.
DEEPER_LISTS = {
    ("quickstart.md, 5. Planned stop with a durability acknowledgement, block 1",
     'state=$(systemctl show -P ActiveState "$unit") || return 1;'),
    ("quickstart.md, 5. Planned stop with a durability acknowledgement, block 1",
     '[ -n "$pending" ] || return 0;'),
}


def printed_lines(label, block):
    """The lines Bash prints for `block`, without its here-document
    bodies, as the body of a function (`declare -f`), each without the
    function's own four spaces of indentation: a line printed at the block's
    own level starts with no space, one printed deeper with one or more.

    The block is first only read (`bash -n`): a block that Bash reads alone
    cannot close the function it is put in, so defining that function runs
    none of it."""
    bash = shutil.which("bash")
    if bash is None:
        raise ValueError("Bash is needed to read the guides' blocks")
    body = without_heredoc_bodies(block)
    environment = {"PATH": os.defpath, "LC_ALL": "C"}
    read = subprocess.run([bash, "--noprofile", "--norc", "-n"], input=body, env=environment,
                          capture_output=True, text=True, timeout=10)
    if read.returncode:
        raise ValueError(f"Bash cannot read {label}: {read.stderr.strip()}")
    printed = subprocess.run(
        [bash, "--noprofile", "--norc", "-c",
         'eval "documented_block() {\n$1\n}" && declare -f documented_block', "bash", body],
        env=environment, capture_output=True, text=True, timeout=10, check=True).stdout
    return [line[4:] for line in printed.splitlines() if line.startswith("    ")]


def has_unguarded_list(lines):
    """Whether `lines` (`printed_lines`) have `&&` or `||`, matched as text,
    on a line printed at the block's own level up to the last such line,
    before the last line printed at that level, that ends in `;` or holds a
    here-document's command. The block-level lines after that one are not
    read."""
    level = [line for line in lines if not line.startswith(" ")]
    ends = [index for index, line in enumerate(level[:-1])
            if line.endswith(";") or ("<<" in line and pending_heredocs(line))]
    return bool(ends) and any("&&" in line or "||" in line for line in level[:ends[-1] + 1])


def deeper_lists(lines):
    """The lines of `lines` (`printed_lines`) printed below the block's own
    level that have `&&` or `||`, matched as text, stripped."""
    return [line.strip() for line in lines
            if line.startswith(" ") and ("&&" in line or "||" in line)]


# A command of the provisioning helper that a shim fails in the helper's
# first run (`--stop-once`), by what the first-volume guide's recovery
# section says that run leaves.
STOP_ONCE = {
    # The run stops before it has a filesystem: it releases the export, stops
    # the daemon, removes its record and fails, and since it had written to
    # the export, the volume is reset with the section's block before the
    # command is run again.
    "mkfs.xfs": "released",
    # The run stops at the release, with the whole layout recorded: it keeps
    # the record, and the same command run again finishes.
    "vgchange": "kept",
}
# Where the program looks for a device's backend identifier.
SYSFS = "/sys/block"
# The first directory of the fixed PATH the helper gives its commands
# (`command::controlled` in crates/maki-privileged), which the packages put
# nothing in.
SHIM_DIRECTORY = "/usr/local/sbin"
# What the helper names its connection, and where it records a run
# (`CONNECTION_PREFIX`, `ATTACH_DIRECTORY` and `record_name` in
# crates/maki-privileged/src/provision.rs).
CONNECTION_PREFIX = "maki-provision-"
ATTACH_DIRECTORY = "/etc/maki/attach"
PROVISION = re.compile(r"maki-attach provision --volume ([a-z0-9][a-z0-9_-]*)")


def record_of(volume):
    return f"{ATTACH_DIRECTORY}/{volume}.provision"


def provisioned_volume(block):
    """The volume the quick start's provisioning block provisions: the block
    is that one command."""
    found = PROVISION.fullmatch(block.strip())
    if found is None:
        raise ValueError(f"{QUICKSTART.name} step {PROVISION_STEP!r} is no longer the one command "
                         "`maki-attach provision --volume <name>`")
    return found.group(1)


def recovery_reset(volume):
    """The first-volume guide's reset of a volume that never held data: the
    one bash block of its recovery section, which removes the backing
    directory and creates the volume again."""
    blocks = fenced(section(FIRST_VOLUME, RECOVERY_SECTION), "bash")
    if len(blocks) != 1:
        raise ValueError(f"{FIRST_VOLUME.name}, {RECOVERY_SECTION} has {len(blocks)} bash blocks: "
                         "its one block resets a volume that never held data")
    [block] = blocks
    for needed in (f"rm -rf /var/lib/maki/{volume}",
                   f"maki volume create /etc/maki/volumes/{volume}.toml"):
        if needed not in block:
            raise ValueError(f"{FIRST_VOLUME.name}, {RECOVERY_SECTION}: the reset block no longer "
                             f"runs `{needed}`")
    return block


def shim(command):
    return f"{SHIM_DIRECTORY}/{command}"


def shimmed(command):
    """Program text that puts a `command` that fails where the helper's
    fixed PATH finds it first. When it runs, it leaves a mark beside itself
    (`mark`), which `stopped` reads."""
    path = shlex.quote(shim(command))
    return (f"if [ -e {path} ] || [ -L {path} ]; then\n"
            f"    echo '{shim(command)} exists: this host is not the disposable one the run needs' >&2\n"
            "    exit 1\nfi\n"
            f"install -d -m 0755 {shlex.quote(SHIM_DIRECTORY)}\n"
            "printf '#!/bin/sh\\n: > \"$0.ran\"\\n"
            f"echo \"%s: failed once by documented_quickstart.py\" >&2\\n"
            f"exit 97\\n' {shlex.quote(command)} >{path}\n"
            f"chmod 0755 {path}\n"
            "set +e\n")


def mark(command):
    """Where the shim of `command` leaves its mark: beside itself, as the
    path it runs from ($0 of a script found on PATH) with `.ran` added."""
    return shlex.quote(shim(command) + ".ran")


def stopped(command):
    """Program text that judges, first of all, that the first run stopped at
    `command`: it failed, and the shim ran (its mark is read before the shim
    goes)."""
    return ("documented_status=$?\nset -e\n"
            f"if [ -e {mark(command)} ]; then documented_shimmed=yes; "
            "else documented_shimmed=no; fi\n"
            f"rm -f -- {shlex.quote(shim(command))} {mark(command)}\n"
            'if [ "$documented_status" -eq 0 ]; then\n'
            f"    echo 'the provisioning did not stop where {command} failed' >&2\n    exit 1\nfi\n"
            'if [ "$documented_shimmed" != yes ]; then\n'
            f'    echo "the provisioning stopped with status $documented_status before it ran {command}: '
            'the shim that fails it never ran" >&2\n    exit 1\nfi\n')


def released(volume):
    """Program text that judges what a run that stopped before it had a
    filesystem left: no record, no device showing a connection of a
    provisioning run, and a stopped daemon."""
    record = shlex.quote(record_of(volume))
    unit = f"maki@{volume}.service"
    return (f"if [ -e {record} ] || [ -L {record} ]; then\n"
            f"    echo 'the run that stopped before it had a filesystem kept its record' >&2\n"
            f"    cat {record} >&2\n    exit 1\nfi\n"
            f"for documented_backend in {SYSFS}/nbd*/backend; do\n"
            '    if [ -e "$documented_backend" ]; then\n'
            '        case "$(cat "$documented_backend")" in\n'
            f"            {CONNECTION_PREFIX}*) echo \"$documented_backend still shows the run's "
            'connection" >&2\n               exit 1 ;;\n'
            "        esac\n    fi\ndone\n"
            f"documented_state=$(systemctl show -P ActiveState {unit})\n"
            'if [ "$documented_state" != inactive ]; then\n'
            f'    echo "{unit} is $documented_state, not stopped" >&2\n    exit 1\nfi\n'
            f"echo 'the run released the export, stopped {unit} and removed its record'\n")


def kept(volume):
    """Program text that judges what a run that could not release left: its
    record, naming the whole layout, and the recorded device showing the
    recorded connection."""
    path = record_of(volume)
    record = shlex.quote(path)
    # The record is JSON, one member a line (`Record::encode`).
    member = "sed -n 's/^ *\"{name}\": \"\\([^\"]*\\)\",\\{{0,1\\}}$/\\1/p' " + record
    return (f"if [ ! -f {record} ]; then\n"
            f"    echo 'the run that could not release left no record {path}' >&2\n    exit 1\nfi\n"
            f"echo 'the record of the run that could not release, {path}:'\ncat {record}\n"
            f"if ! grep -q '^ *\"sentinel\": true,\\{{0,1\\}}$' {record}; then\n"
            "    echo 'the record of a run stopped at its release must name the whole layout' >&2\n"
            "    exit 1\nfi\n"
            f"documented_device=$({member.format(name='device')})\n"
            f"documented_connection=$({member.format(name='connection_id')})\n"
            'case "$documented_device" in\n'
            "    /dev/nbd[0-9]*) ;;\n"
            '    *) echo "the record names no device ($documented_device)" >&2\n       exit 1 ;;\nesac\n'
            'case "$documented_connection" in\n'
            f"    {CONNECTION_PREFIX}?*) ;;\n"
            '    *) echo "the record names no connection ($documented_connection)" >&2\n'
            "       exit 1 ;;\nesac\n"
            f'documented_backend=$(cat "{SYSFS}/${{documented_device#/dev/}}/backend" 2>/dev/null '
            "|| true)\n"
            'if [ "$documented_backend" != "$documented_connection" ]; then\n'
            '    echo "$documented_device does not show the recorded connection '
            '(${documented_backend:-none})" >&2\n    exit 1\nfi\n'
            'echo "$documented_device shows the recorded connection $documented_backend"\n')


def interrupted(found, command):
    """(label, text) of each step of `found` with the provisioning stopped
    once, in its first run, by a failure of `command`, and continued as the
    first-volume guide's recovery section says. A block keeps its label, or
    has the run it is added to it; `text` is what the program runs for it.
    The text of the run that must fail judges its status itself and ends
    with a status of 0 once it has, so that the program's usual check after
    each step holds for every step."""
    provision = f"{QUICKSTART.name}, {PROVISION_STEP}, block 1"
    [index] = [index for index, (label, _) in enumerate(found) if label == provision]
    label, block = found[index]
    volume = provisioned_volume(block)
    outcome = STOP_ONCE[command]
    judge = released if outcome == "released" else kept
    block = block if block.endswith("\n") else block + "\n"
    steps = list(found[:index])
    steps.append((f"{label} (run 1 of 2: {command} fails)",
                  shimmed(command) + block + stopped(command) + judge(volume)))
    if outcome == "released":
        steps.append((f"{FIRST_VOLUME.name}, {RECOVERY_SECTION}: reset the volume, which never "
                      "held data", recovery_reset(volume)))
        steps.append((f"{label} (run 2 of 2: starts over)", block))
    else:
        steps.append((f"{label} (run 2 of 2: continues from the record)", block))
    steps.extend(found[index + 1:])
    return steps


def program(found, installation="debian", stop_once=None):
    """One Bash program that runs each (label, block) in order in one shell.

    `set -e -o pipefail` stops at a failed command or pipeline; one inside an
    `&&` or `||` list does not trigger it, so each block's own status is
    checked after it, and a block that `has_unguarded_list` finds with `&&`
    or `||` at its own level before its last command is refused, as is one
    with a list below its level (in a compound command's body, a brace group
    or a function, at any depth) that `DEEPER_LISTS` does not name for it.

    With `stop_once`, a command of `STOP_ONCE`, the provisioning's first
    run finds a shim that fails that command, and the program checks that
    the shim ran and the run stopped there, that it left what the
    first-volume guide's recovery section says, and that the command run
    again finishes (`interrupted`)."""
    for label, block in found:
        lines = printed_lines(label, block)
        if has_unguarded_list(lines):
            raise ValueError(f"{label} has && or || at its own level before its last command: "
                             "set -e does not stop at a failed list there, and the block's status "
                             "is its last command's")
        unread = [line for line in deeper_lists(lines) if (label, line) not in DEEPER_LISTS]
        if unread:
            raise ValueError(f"{label} has && or || below its own level that DEEPER_LISTS does not "
                             f"name for it: {unread[0]!r}. set -e does not stop at a failed list "
                             "there either: read it and add it, or reword the block")
    if stop_once is not None:
        found = interrupted(found, stop_once)
    lines = [PRELUDE.replace("@PACKAGE@", INSTALLATIONS[installation][1])]
    for number, (label, block) in enumerate(found, 1):
        lines.append(f"step={shlex.quote(f'[{number}/{len(found)}] {label}')}\n")
        lines.append("printf '\\n==> %s\\n' \"$step\"\n")
        # An earlier block's `set +e` or `set +o pipefail` stays in that block.
        lines.append("set -e -o pipefail\n")
        lines.append(block if block.endswith("\n") else block + "\n")
        lines.append('documented_status=$?\n'
                     'if [ "$documented_status" -ne 0 ]; then exit "$documented_status"; fi\n')
    lines.append(f"step=''\nprintf '\\n%s\\n' {shlex.quote(COMPLETION)}\n")
    return "".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--installation", choices=sorted(INSTALLATIONS), default="debian",
                        help="the installation guide whose host steps come first (default debian)")
    parser.add_argument("--stop-once", choices=sorted(STOP_ONCE),
                        help="fail this command in the provisioning's first run, and continue "
                             "as the first-volume guide's recovery section says")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    # The text first: a refused block leaves no file a person could run.
    text = program(steps(args.installation), args.installation, stop_once=args.stop_once)
    args.directory.mkdir(parents=True, exist_ok=True)
    # Never replace what an earlier run left: it is evidence of that run.
    with open(args.directory / "quickstart.sh", "x", encoding="utf-8") as output:
        output.write(text)
    print(args.directory / "quickstart.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
