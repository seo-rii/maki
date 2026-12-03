"""Capture what the helper's readers parse on a real attachment, for
privileged-linux-validation.sh only.

The fuzz targets `helper_reports` and `helper_sysfs` feed the readers of
`maki-attach` with command output and block topology made up from what the
code expects. This runs, as root and read-only, the commands those readers
are handed, as the helper runs them: the same arguments, an environment of
only `PATH` (systemd's default), `LC_ALL=C` and
`LVM_SUPPRESS_FD_WARNINGS=1`, no standard input and no inherited
descriptors, and a probe's 15 seconds. The helper also refuses
output beyond 64 KiB as it reads it; this reads each command's whole output
and keeps the first 64 KiB of each stream, marking a longer one truncated.
The mount table and the sysfs attributes are read whole (an attribute is at
most a page). The label probe reads the device through a descriptor this
process holds (`/proc/<pid>/fd/<n>`), as the helper's does.
It prints one JSON document: each command's argument vector, exit status,
standard output and standard error; the device's nodes below
/sys/class/block (the device, its partitions and every mapping above them)
in the `helper_sysfs` input's line format (`path=content`, `path/`,
`path>target`, relative to /sys/class/block); and the mount table the helper
reads. Nothing it captures is a key or a payload.

The document is written whatever the probes did, and the exit status is 1
when one of them could not be run or was truncated, or when one the attach
that has just succeeded depends on (every probe but the mount source's UUID
value) exited nonzero: such a capture is no record of what the helper read.
Each one is named on standard error; any other nonzero status is kept as
evidence.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import selectors
import time

try:
    import privileged_validation_nbd as nbd
except ModuleNotFoundError:
    from scripts import privileged_validation_nbd as nbd


SYSFS = Path("/sys/class/block")
MOUNTINFO = Path("/proc/self/mountinfo")
# What `command::controlled` gives every command the helper runs.
ENVIRONMENT = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
               "LC_ALL": "C", "LVM_SUPPRESS_FD_WARNINGS": "1"}
# `command::Policy::PROBE`.
TIMEOUT = 15
MAX_OUTPUT = 64 * 1024
# The attributes the helper's sysfs readers open.
ATTRIBUTES = ("dev", "size", "partition", "start", "pid", "backend", "dm/name", "dm/uuid")
# The probes that answer with status 0 on a live, mounted attachment: the
# helper refuses the attach, or reads the mapping, on any other status.
REQUIRED = ("lvm_report", "pv_label", "filesystem", "dm_info", "lv_size")


def lvm_report(devices):
    """`lvm_preflight::report_command`."""
    return ["lvm", "fullreport", "--readonly", "--all", "--foreign", "--shared",
            "--reportformat", "json", "--binary", "--devices", ",".join(devices),
            "--config", 'report { list_item_separator="," }',
            "--configreport", "vg", "--options",
            "vg_name,vg_uuid,vg_seqno,pv_count,vg_missing_pv_count,vg_partial,vg_exported,"
            "vg_systemid,vg_lock_type",
            "--configreport", "pv", "--options", "pv_name,pv_uuid,vg_uuid,pv_missing,pv_duplicate",
            "--configreport", "lv", "--options", "lv_name,lv_uuid,vg_uuid,lv_layout,lv_role",
            "--configreport", "pvseg", "--options", "pv_uuid",
            "--configreport", "seg", "--options", "lv_uuid"]


def label_probe(path):
    """`lvm_preflight::read_labels`, on the descriptor path it pins."""
    return ["blkid", "--probe", "--output", "export", "--match-tag", "TYPE", "--match-tag", "UUID",
            "--match-tag", "PTTYPE", path]


def filesystem_probe(device):
    """The `VerifyFilesystemIdentity` step's probe."""
    return ["blkid", "--probe", "--output", "export", "--match-tag", "TYPE", "--match-tag", "UUID",
            device]


def mapping_info(name):
    """`recover::dmsetup_info_command`."""
    return ["dmsetup", "info", "--noheadings", "--columns", "--separator", "\t", "-o",
            "name,uuid,major,minor,open", name]


def lv_size(vg, lv):
    """The probe whose output `lv_size_of` reads."""
    return ["blockdev", "--getsize64", f"/dev/{vg}/{lv}"]


def uuid_value(source):
    """`blkid_uuid_command`, for a mount source."""
    return ["blkid", "-o", "value", "-s", "UUID", "--", source]


def run(argv):
    """Run `argv` as the helper runs a probe."""
    captured = [bytearray(), bytearray()]
    try:
        deadline = time.monotonic() + TIMEOUT
        with subprocess.Popen(argv, env=ENVIRONMENT, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                with selectors.DefaultSelector() as selector:
                    for stream, prefix in zip((child.stdout, child.stderr), captured):
                        selector.register(stream, selectors.EVENT_READ, prefix)
                    while selector.get_map():
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise subprocess.TimeoutExpired(argv, TIMEOUT)
                        for key, _ in selector.select(remaining):
                            chunk = os.read(key.fd, 65536)
                            if chunk:
                                prefix = key.data
                                prefix.extend(chunk[:MAX_OUTPUT + 1 - len(prefix)])
                            else:
                                selector.unregister(key.fileobj)
                status = child.wait(timeout=max(0, deadline - time.monotonic()))
            finally:
                if child.poll() is None:
                    child.kill()
        out, err = captured
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"argv": argv, "error": str(error)}
    return {"argv": argv, "status": status,
            "stdout": out[:MAX_OUTPUT].decode("utf-8", "backslashreplace"),
            "stderr": err[:MAX_OUTPUT].decode("utf-8", "backslashreplace"),
            "truncated": len(out) > MAX_OUTPUT or len(err) > MAX_OUTPUT}


def nodes(sysfs, name):
    """The device `name`, its partitions and every node above them, by
    their names in `sysfs`, in the order found."""
    found = [name] + sorted(entry.name for entry in sysfs.iterdir()
                            if re.fullmatch(re.escape(name) + r"p[0-9]+", entry.name))
    for node in found:
        holders = sysfs / node / "holders"
        if holders.is_dir():
            found += [holder for holder in sorted(entry.name for entry in holders.iterdir())
                      if holder not in found]
    return found


def tree(sysfs, name):
    """The lines of the `helper_sysfs` input that make `nodes(sysfs, name)`
    as they are."""
    lines = []
    for node in nodes(sysfs, name):
        lines.append(f"{node}/")
        for attribute in ATTRIBUTES:
            path = sysfs / node / attribute
            if path.is_file():
                lines.append(f"{node}/{attribute}={path.read_text(errors='backslashreplace').strip()}")
        for directory in ("holders", "slaves"):
            if (sysfs / node / directory).is_dir():
                lines.append(f"{node}/{directory}/")
                lines += [f"{node}/{directory}/{entry}>{entry}" for entry in
                          sorted(entry.name for entry in (sysfs / node / directory).iterdir())]
    return lines


def mount_source(mountinfo, mountpoint):
    """The source of the mount at `mountpoint` in `mountinfo`, or None."""
    def unescape(field):
        return re.sub(r"\\(040|011|012|134)", lambda match: chr(int(match[1], 8)), field)

    for line in mountinfo.splitlines():
        fields = line.split(" ")
        if len(fields) > 4 and unescape(fields[4]) == mountpoint and " - " in line:
            after = line.split(" - ", 1)[1].split(" ")
            if len(after) > 1:
                return unescape(after[1])
    return None


def capture(device, vg, lv, mountpoint, *, sysfs=SYSFS, mountinfo=MOUNTINFO, execute=run):
    name = os.path.basename(device)
    table = mountinfo.read_text(errors="backslashreplace")
    mapping = f"{vg.replace('-', '--')}-{lv.replace('-', '--')}"
    partitions = [f"/dev/{node}" for node in nodes(sysfs, name)[1:] if node.startswith(name + "p")]
    # The probe opens the device through this process's descriptor.
    descriptor = os.open(device, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        label = execute(label_probe(f"/proc/{os.getpid()}/fd/{descriptor}"))
    finally:
        os.close(descriptor)
    commands = {
        "lvm_report": execute(lvm_report([device, *partitions])),
        "pv_label": label,
        "filesystem": execute(filesystem_probe(f"/dev/{vg}/{lv}")),
        "dm_info": execute(mapping_info(mapping)),
        "lv_size": execute(lv_size(vg, lv)),
    }
    source = mount_source(table, mountpoint)
    if source is not None:
        commands["blkid_value"] = execute(uuid_value(source))
    return {"device": device, "vg": vg, "lv": lv, "mountpoint": mountpoint,
            "commands": commands, "sysfs": "\n".join(tree(sysfs, name)) + "\n",
            "mountinfo": table}


def problems(captured):
    """Why the commands of `captured` are no record of what the helper read,
    one line per command."""
    found = []
    for name, entry in captured["commands"].items():
        if "error" in entry:
            found.append(f"{name}: could not be run: {entry['error']}")
        elif entry["truncated"]:
            found.append(f"{name}: output was truncated at {MAX_OUTPUT} bytes")
        elif name in REQUIRED and entry["status"] != 0:
            found.append(f"{name}: exit status {entry['status']}")
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--device", required=True)
    parser.add_argument("--vg", required=True)
    parser.add_argument("--lv", required=True)
    parser.add_argument("--mountpoint", required=True)
    args = parser.parse_args(argv)
    if nbd.device_index(args.device) is None:
        parser.error("device must be a canonical /dev/nbdN with N <= 255")
    captured = capture(args.device, args.vg, args.lv, args.mountpoint)
    json.dump(captured, sys.stdout, indent=2)
    sys.stdout.write("\n")
    found = problems(captured)
    for line in found:
        print(f"capture: {line}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
