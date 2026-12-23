# Maki

Maki is a crash-consistent encrypted block-storage layer for Linux. It exposes
a standard NBD device through nbdkit, stores encrypted payloads alongside volume metadata, and can
use local AES-256-GCM-SIV or a remote HTTP, WebSocket or gRPC crypto service.

[한국어 운영 안내](docs/ko/README.md) · [English operator guide](docs/getting-started/operator-guide.md)

```text
 database / files            root-owned helper: attach, verify, detach, grow
        │                                     │
   XFS on LVM on /dev/nbdN  ◀─── netlink ◀────┘
        │
   nbdkit + maki plugin (unprivileged `maki` user)
        │   ciphertext journal ─ checkpoint ─ A/B metadata
   /var/lib/maki/<volume>  (local filesystem)     ⇄  crypto provider (local or remote)
```

## Why Maki

- With a trusted encryption provider, filesystem and database contents reach
  the backing as ciphertext. New `maki volume setup` volumes also encrypt
  [volume metadata](docs/configuration.md#sealed-metadata). File sizes, holes
  and [access patterns](docs/storage-threat-model.md) remain observable; an
  optional [fixed-size container](docs/access-pattern-protection.md) hides the
  volume's structure and use from a single look at the disk. Its other
  layouts also hide which data was written, or read, from whoever watches the
  I/O, and at a constant rate even whether the volume is in use, at a growing
  cost.
  Maki zeroizes owned key and plaintext buffers. Page locking and library-owned copies
  have documented [memory limits](docs/transport-memory.md).
- Every acknowledged FLUSH and FUA survives a crash: journal, mirrored
  durable proofs and checkpoint ordering are verified by an executable
  durability model, crash simulation and fault injection.
- Explicit request, queue, retry and overlay limits; recovery replays payloads
  in bounded batches. Total process memory still needs qualification for the
  selected geometry, provider and cache settings.
- Privilege separation: the data plane runs without root; NBD, LVM and mount
  operations run in a separate helper that has no crypto code and pins the
  storage identity it manages.
- Provider contracts are probed at attach and every response is validated for
  shape, size and ordering. Remote providers receive plaintext and must be
  trusted for confidentiality and correct cryptographic behavior; these checks
  do not establish that a provider encrypts securely.

## Status

Maki is **not production-qualified**. Its most-tested environment is Debian 12
on Google Compute Engine with one XFS data LV on one NBD device; scoped
campaigns there covered nbdkit crashes, whole-instance resets, package
upgrades, SQLite and PostgreSQL 15 crashes. Debian 13 also passed scoped
remote-transport and PostgreSQL 17 campaigns under the packaged lifecycle.
All three remote transports passed cross-host sandbox and provider-host reset
campaigns with a reference provider. Physical power loss, commercial crypto
vendors, additional platforms, production workload profiles and long soaks
remain open.

- [Current status](docs/status.md): the one page that states what is supported.
- [Support matrix](docs/deployment/support-matrix.md): hosts, backing stores,
  storage topologies, RAID.
- [Qualification evidence](docs/qualification/README.md): dated campaign reports.

## Installation

Choose the guide for your host. Each covers both building from source and
installing an unsigned [GitHub pre-release](https://github.com/seo-rii/maki/releases).
For a prebuilt package, download its matching `SHA256SUMS` and follow the
guide's verification step.

| Installation guide | Pre-release package | Runtime dependency |
|---|---|---|
| [Debian 12](docs/getting-started/installation-debian.md) | `maki-*-debian12-amd64.deb` | `apt` installs `nbdkit` |
| [RHEL 9 and related EL9 distributions](docs/getting-started/installation-rhel.md) | `maki-*-el9-x86_64.rpm` | `dnf` installs `nbdkit-server`. The RPM conflicts with `nbdkit` and `nbdkit-selinux` |

Debian 12 is the primary platform. [CI](docs/testing.md#automated-ci) checks
EL9 userspace on CentOS Stream 9 and runs the quick start in a Rocky Linux 9
VM with SELinux enforcing. RHEL 9 itself has not been tested or qualified.

## Quick start

Both packages use the same [quick start](docs/getting-started/quickstart.md).
It creates a local-key volume and reads back a file after a full systemd
stop and start. The helper connects the kernel device itself, so neither
host needs an NBD client package.

Two commands set a volume up, as root. Neither replaces anything that
exists: preserve an existing key instead of deleting it to retry
([what each does](docs/getting-started/first-volume.md)).

```bash
# Key, configuration, backing directory and volume.
maki volume setup demo --size 8GiB
# One time: LVM and XFS on the export, UUIDs pinned in /etc/maki/attach/demo.toml.
maki-attach provision --volume demo
systemctl start maki-workload@demo.target
maki-attach verify --volume demo && echo hello > /srv/demo/hello.txt
# Keep I/O admission open for filesystem unmount; daemon unload drains afterward.
systemctl stop maki-workload@demo.target
```

## Production deployment

- [PostgreSQL deployment guide](docs/deployment/postgres.md) and the matching
  file bundle in [`examples/postgres-local/`](examples/postgres-local/README.md).
- [Operations](docs/operations.md): lifecycle, control socket, recovery,
  growth, upgrades.
- [Configuration](docs/configuration.md): every section and validation rule.

## Documentation

| Audience | Start at |
|---|---|
| New users | [Getting started](docs/README.md#getting-started) |
| Operators | [Operations](docs/operations.md), [storage recovery](docs/storage-recovery.md), [key rotation](docs/key-rotation.md) |
| Architects and reviewers | [Architecture](docs/architecture.md), [technical specification](SPEC.md), [durable recovery](docs/durable-recovery.md) |
| Release and QA | [Testing and qualification](docs/testing.md), [qualification evidence](docs/qualification/README.md) |

The full index is [`docs/README.md`](docs/README.md).

## Development

CI builds and tests the Rust workspace on Linux and Windows; the nbdkit plugin
and the privileged helper are Linux-only. Nothing is built or tested on macOS:
its portable crates are expected to build there, but no run has shown it.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --locked --release -p maki -p maki-attach -p maki-check -p maki-nbdkit -p maki-witness-cli -- -D warnings   # shipped features
python3 -B scripts/run_cargo_tests.py --workspace --locked
cargo test --workspace --release --locked -- --ignored   # release gates
```

Development follows the test-first rules in SPEC §41; see
[CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).
Format and behaviour changes: [CHANGELOG.md](CHANGELOG.md).

## Repository layout

| Path | Purpose |
|---|---|
| `crates/` | Storage engine, format, crypto providers, control plane, remote witness, test support |
| `bins/` | `maki`, `maki-attach`, `maki-check`, `maki-benchmark`, `maki-witness` |
| `packaging/` | Debian and RPM package builders, systemd, sysusers, tmpfiles, provider examples |
| `examples/` | Complete deployment bundles |
| `docs/` | User, operator, reference and qualification documentation |
| `scripts/` | Validation harnesses and repository checks |

## License

Apache License 2.0; see [LICENSE](LICENSE).
