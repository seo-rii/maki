# Per-volume identities and TPM2-wrapped keys

This optional profile provisions a **new** local AES-256-GCM-SIV volume
named `postgres` on Debian 12 with systemd 252 and a TPM2. Each daemon gets
its own Unix identity, backing directory, two socket directories and data
encryption key (DEK). The system manager unwraps the DEK at service start.
Host root and the workload with access to the mounted database remain trusted.
This deployment variant has no booted database qualification.

Use this page in place of steps 2 and 3 of the
[PostgreSQL guide](postgres.md#2-volume-configuration). Run the commands as
root from the matching release checkout. Use a fresh instance name and
unused paths. For another volume substitute its own instance, account,
credential name, escrow entry and storage paths throughout.

## Create the private identity and configuration

Start from the [local provider configuration](../../examples/postgres-local/volume.toml).
Choose the size, limits and reserves for the cluster. In that file set
`crypto.key.name` to `postgres-dek` (keep `source = "credential"`) and
`control.group` to `maki-postgres`. Save the result as `postgres.toml` in
your current root-controlled working directory. Keep the example's backing
and socket paths.

```bash
(
set -eu
test ! -e /etc/maki/volumes/postgres.toml && test ! -L /etc/maki/volumes/postgres.toml || exit 1
useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell /usr/sbin/nologin maki-postgres
test "$(id -Gn maki-postgres)" = maki-postgres
mkdir -m 0700 /var/lib/maki/postgres
chown maki-postgres:maki-postgres /var/lib/maki/postgres
install -m 0640 -o root -g maki-postgres postgres.toml /etc/maki/volumes/postgres.toml
maki volume create /etc/maki/volumes/postgres.toml
maki volume inspect /etc/maki/volumes/postgres.toml
)
```

The root-run create gives new backing entries to the owner of the backing
directory. The dedicated account needs no login, device group, shared
`maki` or `maki-admin` membership. Keep its primary group private. Use a
different database OS account per tenant and mode `0700` for its data
directory. Limit the raw NBD and LV device nodes to trusted host operators.

## Wrap a recoverable DEK

Generate **32 independent random bytes per volume** in the deployment's
secret store. A separate recovery system can use the
[random key creation procedure](postgres.md#3-credential). Record the volume
UUID with the key's recovery entry. Grant access to the recovery copy
separately from backing backups. Have the store deliver those exact binary
bytes to a root-only, read-only secret mount at `/run/key-escrow/postgres.dek`
for this procedure. Use a host with protected swap and dumps.

```bash
(
set -euo pipefail
umask 077
source_key=/run/key-escrow/postgres.dek
directory=/etc/maki/secrets
test -f "$source_key" && test "$(stat -Lc %s "$source_key")" = 32 || exit 1
install -d -m 0700 -o root -g root "$directory"
staged=$(mktemp "$directory/.postgres.XXXXXXXX")
trap 'rm -f -- "$staged"' EXIT
systemd-creds encrypt --with-key=tpm2 --name=postgres-dek "$source_key" - >"$staged"
systemd-creds decrypt --name=postgres-dek "$staged" - | cmp -s -- "$source_key" -
chmod 0400 "$staged"
sync "$staged"
ln -T -- "$staged" "$directory/postgres.cred"
sync "$directory"
)
```

Continue only after both the round trip and publication succeed. The hard link
refuses an existing file or symlink. A directory sync failure can leave the
complete wrapper in place. Preserve it and verify it with the escrow key
before proceeding. Release the temporary secret mount after wrapping. The
only credential file kept in `/etc/maki/secrets` for this instance is
`postgres.cred`. The required TPM2, its PCR policy and the embedded credential
name govern unwrap. On systemd 252 the default PCR policy binds to PCR 7.
Verify the host measures its boot policy into that PCR. Stop if
`systemd-creds` reports that the selected PCRs are uninitialized or the
policy is unenforced. A TPM replacement or a boot policy change can require
wrapping the escrowed key again. See
[systemd-creds(1) for systemd 252](https://www.freedesktop.org/software/systemd/man/252/systemd-creds.html).

## Install and verify the service

Install the [instance drop-in](../../examples/postgres-local/maki@postgres.service.d/30-isolation.conf)
before the first daemon start.

```bash
(
set -eu
install -D -m 0644 examples/postgres-local/maki@postgres.service.d/30-isolation.conf \
    /etc/systemd/system/maki@postgres.service.d/30-isolation.conf
systemctl daemon-reload
systemd-analyze verify maki@postgres.service
systemctl cat maki@postgres.service
)
```

Review the effective unit for this account, its single encrypted credential
source and the private mounts. The host retains the packaged parent
permissions. Inside the unit, systemd makes only this volume's configuration,
backing and runtime directories visible beneath the four Maki parent paths.
The host's root attach helper reaches the NBD socket at its usual address.
The control directory is also private. Run control commands as root on the
host. When replacing the TOML by rename, fully stop and start the lifecycle
to bind the new file into the unit.

Continue with [storage layout and attachment](postgres.md#4-storage-layout-and-attach-configuration).
After the first successful start, check the real owner, directory modes and
readiness without reading the credential:

```bash
(
set -eu
test "$(systemctl show --property=User --value maki@postgres.service)" = maki-postgres
for dir in /var/lib/maki/postgres /run/maki/postgres /run/maki-control/postgres; do
    test "$(stat -c %U:%G:%a "$dir")" = maki-postgres:maki-postgres:700
done
maki status --socket /run/maki-control/postgres/control.sock
maki-attach verify --volume postgres
)
```

For a second running instance named `analytics`, check access in its actual
mount namespace as its service user. The positive check verifies that the
test reached the intended instance. None of the PostgreSQL paths should be
visible there.

```bash
(
set -eu
test "$(id -u maki-postgres)" != "$(id -u maki-analytics)"
test "$(id -Gn maki-analytics)" = maki-analytics
pid=$(systemctl show --property=MainPID --value maki@analytics.service)
test "$pid" -gt 0
nsenter --target "$pid" --mount -- \
    setpriv --reuid=maki-analytics --regid=maki-analytics --init-groups \
    sh -ec '
        test -S /run/maki/analytics/nbd.sock
        test -S /run/maki-control/analytics/control.sock
        test ! -e /run/maki/postgres
        test ! -e /run/maki-control/postgres
        test ! -e /var/lib/maki/postgres
        test ! -e /etc/maki/volumes/postgres.toml
    '
)
```

Repeat with the two instance names exchanged. Check device-group memberships
and access to the mounted database files as well. Store the two configurations, the drop-in, account mapping and volume UUID with the backing
backup. Rehearse a restore on a different host by wrapping the **same**
escrowed DEK for that host's TPM and checking the restored data against an
independent ledger. Changing the DEK requires
[migration to a new volume](../key-rotation.md#migrate-to-a-different-encryption-key).
