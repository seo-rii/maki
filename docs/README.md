# Maki documentation

Documentation is organized by what the reader is trying to do. Two rules
hold everywhere:

- [`status.md`](status.md) is the only document that states what Maki
  currently supports. Everything under [`qualification/`](qualification/README.md)
  is dated evidence and never claims current state.
- [`SPEC.md`](../SPEC.md) is normative for storage, durability, provider and
  security requirements; these pages explain and operate it.

## Getting started

Install the package for your host, then follow the same quick start on
either platform. The [operator guide](getting-started/operator-guide.md)
continues through a restore test and removal. [한국어 운영 안내](ko/README.md)

| Task | Document |
|---|---|
| Install the Debian 12 package (`.deb`) | [Debian 12 installation](getting-started/installation-debian.md) |
| Install the EL9 package (`.rpm`) for evaluation | [RHEL 9 installation](getting-started/installation-rhel.md), [SELinux](getting-started/installation-rhel.md#selinux), [LVM devices file](getting-started/installation-rhel.md#the-lvm-devices-file) |
| Run one volume end to end and survive a restart | [Quick start](getting-started/quickstart.md) |
| Create a volume and its first LVM/XFS layout with `maki volume setup` and `maki-attach provision` | [Provisioning the first volume](getting-started/first-volume.md) |

## Deployment

| Task | Document |
|---|---|
| Find out whether a host, backing store or topology is supported | [Support matrix](deployment/support-matrix.md) |
| Understand RAID below, across or above Maki | [RAID and Maki](deployment/raid.md) |
| Deploy PostgreSQL with the production profile | [PostgreSQL deployment guide](deployment/postgres.md), [Debian example bundle](../examples/postgres-local/README.md) |
| Use a remote HTTP/WSS/gRPC crypto provider | [Configuration: providers](configuration.md#providers), [`postgres-prod.toml`](../packaging/examples/postgres-prod.toml) |
| Define acceptance criteria for the actual host, provider and workload | [Deployment qualification profile](deployment/qualification-profile.md) |
| Plan the first production candidate's campaign (results pending) | [First production candidate campaign](deployment/first-production-candidate.md) |
| Measure throughput, tail latency, memory and capacity | [Performance profiles](performance.md) |
| Run `maki-benchmark` and read its verified report | [Concurrent engine benchmarks](benchmark.md) |

## Operations

| Task | Document |
|---|---|
| Volume lifecycle, nbdkit, systemd, control socket, growth, upgrades | [Operations](operations.md) |
| Clean up a disconnected attachment; helper limits | [Storage recovery](storage-recovery.md) |
| Gate a workload start on storage identity | [Repeatable attachment verification](storage-recovery.md#checking-storage-before-each-workload-start) |
| Replace credentials or move to a new key | [Credential rotation and key migration](key-rotation.md) |
| Interpret status and metrics during a stall | [Observability](observability.md) |
| Enable TRIM and space reclamation (v3) | [Discard and space reclamation](space-reclamation.md) |
| Restore or migrate a volume, legacy v1 handling | [Durable recovery and compatibility](durable-recovery.md) |
| Set up, fail over and restore a remote witness authority (experimental) | [Remote witness service](remote-witness-service.md) |

## Reference

| Topic | Document |
|---|---|
| Every configuration section and validation rule | [Configuration](configuration.md) |
| Data path, durability model, provider boundary, security model | [Architecture](architecture.md) |
| Normative requirements | [Technical specification](../SPEC.md) |
| Remote plaintext buffer lifetimes | [Transport memory](transport-memory.md) |
| Backing snapshots, live I/O and plaintext file descriptors | [Storage threat model](storage-threat-model.md) |
| Hiding a volume's structure and use from the storage | [Access-pattern protection](access-pattern-protection.md) |
| Optional random plaintext prefix per crypto unit | [Random plaintext prefixes](random-plaintext-prefix.md) |
| Rollback-protected backing (experimental) | [Rollback protection](rollback-protection.md), [design proposal](rollback-protection-design.md) |
| Format and behaviour changes | [Changelog](../CHANGELOG.md) |

## Testing and qualification

| Topic | Document |
|---|---|
| Automated tiers, release gates, current qualification status | [Testing and qualification](testing.md) |
| Dated external campaigns, reviews and readiness records | [Qualification evidence](qualification/README.md) |
| Unattended local repetition of storage suites | [Background storage runs](background-storage-validation.md) |
| Review findings and their regression tests | [Review remediation log](review-remediation.md) |
| October boundary findings, merged fixes and same-revision CI | [Boundary review verification](review-boundaries-2026-10-15.md#main-verification--2026-10-19) |
| October follow-up review: F01–F09 fixes, backlog and proposals | [Review follow-up 2026-10-19](review-followup-2026-10-19.md) |

## Contributing and policy

| Topic | Document |
|---|---|
| Build, test, TDD and documentation rules | [Contributing](../CONTRIBUTING.md) |
| Prepare an auditable release candidate without publishing | [Release preparation](releasing.md) |
| Reporting a vulnerability | [Security policy](../SECURITY.md) |
| Repository-level development guide | [`CLAUDE.md`](../CLAUDE.md) |

## Layout

```text
docs/
├── status.md                 current state (authoritative)
├── getting-started/          install, quick start, first volume
├── ko/                       한국어 빠른 시작, 설정, 장애 복구, 백업 및 제거
├── deployment/               support matrix, RAID, PostgreSQL guide,
│                             qualification profile, first candidate plan
├── *.md                      operations and reference pages, the review
│                             remediation log and the two October review
│                             records it links to
└── qualification/            dated campaign reports
    └── historical-reviews/   external and internal reviews up to the R3
                              record (2026-09-20)
```

Reviews after 2026-09-20 are recorded in the
[review remediation log](review-remediation.md), which has a section for each
round; the two October records above sit beside it, not under
`qualification/`.

Historical `phase*` test filenames and `phase*_gate_full` gate names remain
stable internal identifiers and do not define this structure.
