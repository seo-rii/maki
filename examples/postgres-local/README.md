# Example: PostgreSQL 15 on one Maki volume, local provider

A complete production-profile file set for one Debian PostgreSQL cluster
(`postgresql@15-main.service`) whose data directory and WAL live on one Maki
volume named `postgres`, encrypted with the local AES-256-GCM-SIV provider.

For a [RHEL 9 RPM](../../docs/getting-started/installation-rhel.md)
evaluation, review the [AppStream unit and data directory](../../docs/deployment/postgres.md#rhel-9-appstream)
before using these files. The drop-in's installation comments and the
checklist below name Debian's cluster service. PostgreSQL on EL9 has no
Maki qualification results.

| File | Installs as | Owner and mode |
|---|---|---|
| [`volume.toml`](volume.toml) | `/etc/maki/volumes/postgres.toml` | `root:maki 0640` |
| [`attach.toml`](attach.toml) | Not installed: `maki-attach provision` writes `/etc/maki/attach/postgres.toml`; review that file against this one | `root:root 0600` |
| [`postgresql.service.d/10-maki.conf`](postgresql.service.d/10-maki.conf) | `/etc/systemd/system/postgresql@15-main.service.d/10-maki.conf` | `root:root 0644` |
| [`checklist.md`](checklist.md) | — | Tick before go-live |

The credential is not a file in this bundle. Create
`/etc/maki/secrets/postgres.token` with `maki key generate`
([credential](../../docs/deployment/postgres.md#3-credential)), which
publishes the key with mode `0400` and refuses to replace existing files or
symlinks. Continue only on success; preserve an existing key instead of
deleting it to retry. Keep a copy in the deployment's secret store.

The order in which to use these files, the decisions each `decide` marker
asks for, and the planned-stop and recovery runbooks are in the
[PostgreSQL deployment guide](../../docs/deployment/postgres.md). The
one-time LVM/XFS provisioning, `maki-attach provision`, which writes the
attach configuration with the UUIDs it observed, is described in
[provisioning the first volume](../../docs/getting-started/first-volume.md).

For a remote HTTP provider, replace the `[crypto]` sections with
[`packaging/examples/postgres-prod.toml`](../../packaging/examples/postgres-prod.toml)
and read [key rotation](../../docs/key-rotation.md) before choosing a vendor.
