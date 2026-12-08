#!/usr/bin/env bash
# Usage: scripts/no-attachment-left.sh VOLUME...
#
# Requires that nothing of an attachment is left on this host after each
# named volume was stopped with the installed units: no attach record in
# /run/maki-attach, nothing mounted at /srv/VOLUME (where the quick start
# mounts it), the volume's daemon, attach, recovery and workload units
# inactive, and no NBD device, the volume's or another, that still shows a
# connection. CI's kernel-lifecycle job runs it after each documented quick
# start and after the stop together. It runs as a user with passwordless
# sudo, which it takes only to look for the record (the directory is root's).
#
# It names everything it finds and exits 1 if it found anything, also when a
# look could not be made (a failed sudo, findmnt or systemctl), and 2 on a
# usage error.
set -uo pipefail

if (($# == 0)); then
    echo "usage: $0 VOLUME..." >&2
    exit 2
fi

left=0
for volume in "$@"; do
    record="/run/maki-attach/$volume.nbd"
    # Negated inside sudo: a sudo that fails is a finding, not "no record".
    if ! sudo test ! -e "$record"; then
        echo "$volume: its attach record $record remains, or could not be looked for" >&2
        left=1
    fi
    mount_output="$(findmnt "/srv/$volume" 2>&1)"
    mount_status=$?
    if ((mount_status == 0)); then
        echo "$mount_output"
        echo "$volume: /srv/$volume is still mounted" >&2
        left=1
    elif ((mount_status != 1)) || [[ -n "$mount_output" ]]; then
        echo "$volume: could not check whether /srv/$volume is mounted (findmnt $mount_status): $mount_output" >&2
        left=1
    fi
    for unit in "maki@$volume.service" "maki-attach@$volume.service" \
        "maki-recover@$volume.service" "maki-workload@$volume.target"; do
        if ! state="$(systemctl show -P ActiveState "$unit")"; then
            echo "$volume: could not read the state of $unit" >&2
            left=1
        elif [ "$state" != inactive ]; then
            echo "$volume: $unit is ${state:-in no state}, not inactive" >&2
            left=1
        fi
    done
done
for attribute in /sys/block/nbd*/backend; do
    # Without an NBD device the pattern stays as written and names nothing.
    [ -e "$attribute" ] || continue
    if ! backend="$(cat "$attribute")"; then
        echo "could not read $attribute" >&2
        left=1
    elif [ -n "$backend" ]; then
        echo "$attribute shows a connection: $backend" >&2
        left=1
    fi
done
# The kernel can expose a connection PID without a backend identifier.
for pid in /sys/block/nbd*/pid; do
    [ -e "$pid" ] || continue
    echo "$pid shows a connection" >&2
    left=1
done
exit "$left"
