# Hiding a volume's structure and use from the storage observer

[Sealed metadata](configuration.md#sealed-metadata) encrypts what a volume's
files say. Their names, sizes, number and holes still show how large the
volume is, how much of it is in use and how it grows. A **container** removes
that: the whole volume, journal and metadata included, lives in one file of a
fixed, coarse size, and every byte of it is authenticated ciphertext or random
bytes that look the same.

A container of the `fixed` layout hides a volume's structure and use from
someone who sees the disk **once**. It does not hide which parts change over
time, and it is no protection of access patterns. The tables below say what
each observer still learns.

## Which observer do you have?

| | Observer | Typical position |
|---|---|---|
| A1 | One copy of the disk, once | A stolen or discarded disk, one leaked backup |
| A2 | Several copies over time | Snapshots, repeated backups, versioned or replicated storage |
| A3 | Every write as it happens: place, size, time | A storage server, a hypervisor or a network path that logs writes |
| A4 | Every read and write as it happens | The same, logging reads too |

Take A1 only if older versions of the disk cannot exist. Storage snapshots,
RAID and SSD remapping, a copy-on-write filesystem and a backup tool that
keeps versions all make an A2 of someone who gets the disk once.

An observer who can also change the disk can do no more to its contents than
before: a changed page fails authentication and reads as an error. Putting an
older copy back is a different attack ([below](#rollback)).

## What each observer learns

"Hidden" means that nothing this observer sees depends on it. It rests on
AES-256-GCM-SIV under a secret, random 32-byte key and on the operating
system's random number generator.

| Information | Sealed directory | `fixed` container |
|---|---|---|
| Contents, exact geometry, maps, sequence numbers | Hidden from all | Hidden from all |
| That Maki is used, and in which format | Visible | Visible: the eight bytes `MAKICTR1` at both ends |
| Names, number and sizes of the volume's files | Visible | Hidden from all: one file `container` and an empty `container.lock` |
| Block size, discard support | Often follows from file sizes | Hidden from all, except as far as A3 and A4 can infer it from the pattern |
| Logical capacity | Follows from file sizes and shard numbers | Only the size class: steps of 14 to 25 % |
| Space in use, free space, holes, growth | Visible as extents | A1: hidden. A2 to A4: see the next row |
| Which places changed, and how many | A2 to A4 | A2 to A4: every changed page. The places are fixed, so repeated changes of one place, regions never written so far and growth into new regions show |
| Order and time of writes | A3, A4 | A3, A4: when each commit happened and how many pages it carried |
| What is read, and when | A4 | A4: the places read. One place always holds the same part of the volume |
| Discards | Visible as holes | A1: hidden, no hole is ever made. A2 to A4: a discard changes journal and map pages, and the pages at both ends of the discarded range, like small writes there |

In a `fixed` container the first places hold the container's own tables. A2
to A4 can tell changes of those tables from changes of data.

What no layout hides: that a volume exists, its size class, the timestamps of
the container file, whether the daemon runs, and everything visible above
the backing, such as the NBD export, the filesystem on it, logs and metrics.

## Costs

| | `fixed` container |
|---|---|
| Disk space | All of it from the start: every unit's slot (1.125 times the volume at 4 KiB units with the local GCM-SIV provider), the journal at its limit, 1.6 % framing, the redo log, rounded up to a size class |
| Space back from a discard | None on the disk. The freed blocks are reused inside the volume |
| Time to create | One write of the whole container, about 1 GiB/s on the machine measured below |
| Memory | At most 2 × (write buffer + tables) + 1 MiB of pages, 64 bytes for every 252 KiB of capacity and 512 bytes for every file slot. `maki volume inspect` prints the bound as `container memory bound` |
| Writes | Every changed page is written twice, to the log and to its place, and each FLUSH, FUA write and journal roll adds two syncs, descriptors and a root pair |

`maki-benchmark` on one 4-vCPU cloud VM with one virtio disk, December 2026:
a 256 MiB volume, 4 KiB units, local GCM-SIV, 256 MiB journal limit. The
bytes written are the disk's own count, divided by the bytes the benchmark
wrote. Take the ratios, not the numbers.

| Workload | Sealed directory | `fixed` container |
|---|---|---|
| 4 KiB random write, FUA, 1 at a time | 1207/s, p99 2.9 ms, 5.6 × written | 954/s, p99 2.4 ms, 17 × written |
| 4 KiB random write, FUA, 16 at a time | 1772/s, p99 12 ms, 5.5 × written | 1140/s, p99 19 ms, 17 × written |
| 4 KiB random write, FLUSH every 64 | 12650/s, p99 1.4 ms, 2.1 × written | 9962/s, p99 1.4 ms, 6.8 × written |
| 128 KiB sequential write, FLUSH every 16 | 131 MiB/s, p99 4.9 ms, 1.9 × written | 79 MiB/s, p99 32 ms, 4 × written |
| 4 KiB random read, 16 at a time | 33582/s | 37539/s |
| Disk space after creation | 0.04 MiB | 640 MiB |

## Create a volume in a container

```bash
maki volume setup demo --size 8GiB --container fixed
```

or, for `maki volume create`, before the first creation:

```toml
[backing]
root = "/var/lib/maki/demo"
metadata_key = { source = "credential", name = "crypto-token" }
offline_metadata_key = { source = "file", name = "/etc/maki/secrets/demo.token" }
journal_segment_size = "64MiB"
journal_max_bytes = "512MiB"

[backing.container]
layout = "fixed"
```

- The directory must be empty (`lost+found` aside), and its filesystem needs
  the container's whole size free. Creation reserves it before anything else.
- The container is sized for the volume with every unit written and the
  journal at `journal_max_bytes`, so it never runs out of space, and the two
  free-space reserves of `[backing]` have no effect. Lower
  `journal_max_bytes` from its default of 4 GiB for a small volume, and keep
  `journal_segment_size` at 1 MiB or more: a segment takes at least 252 KiB.
- Set `size` to a larger [size class](configuration.md#backingcontainer) to
  tell even less about the capacity.
- An interrupted creation leaves `container.next`, which the next
  `maki volume create` with the same configuration removes and starts over.
- Layout, size and write buffer are fixed at creation, and attach refuses a
  configuration that differs.
- An existing volume is never converted. Create a new volume and
  [restore the data into it](durable-recovery.md#sealed-metadata-v1).

Back up a container by copying the file while the daemon is stopped, or
through the filesystem on the volume. Every copy you keep makes an A2 of
whoever can read the copies.

`maki volume inspect <config>` and `maki check <config> [--deep]` read a
detached container with the key; `maki-check <directory>` cannot. They hold
`container.lock` while they run, so they are refused while the volume is
attached, and a daemon that starts during one is refused. Inspect writes
nothing. Check first finishes what the last run left, as attach does; it
writes nothing where the directory is read-only for the user.

## What a crash leaves

Every sync commits all files of the volume at once: the changed pages go to
the redo log, then a root page names them, and only then are they written to
their places. After a crash the volume's files are exactly as they were at
some moment no earlier than the last acknowledged FLUSH or FUA write. The
journal, checkpoint and recovery rules of the
[volume format](durable-recovery.md) run unchanged above that. Two details
differ from a directory:

- Writes that no FLUSH covered wait in the daemon's memory, up to the write
  buffer. A killed daemon loses them, not only a power loss. No acknowledged
  FLUSH or FUA write is ever among them.
- One damaged page is 4032 damaged bytes of one file, with the same
  consequences as in a directory: the other copy of a map or superblock is
  used, a damaged block reads as an error until it is written again, and
  damage to an acknowledged journal record refuses the attach. Damage to the
  container's own tables, which are not stored twice, makes the volume
  unreadable unless the redo log still repeats them.

## Rollback

A container authenticates every page in its place, not its age. Putting the
whole container back to an earlier copy, or single places back to earlier
contents, passes authentication as it does for a sealed directory. Only an
independent witness detects that. The
[rollback-protected backing](rollback-protection.md) keeps its own on-disk
format and is not available together with a container; the configuration is
refused.

## Why this design

| Approach | Hides | Cost | Decision |
|---|---|---|---|
| Pad and preallocate the existing files | Holes; sizes in part | Space | Not enough: names, number and roles of the files stay |
| One fixed container, pages in fixed places | Structure and use, from A1 | Space in full; writes twice | This layout. Every later one needs its fixed file, page format and atomic commits |
| Relocate each written block to a random free place | Little: the new places show how much was written, and the old ones what became free | A map, garbage collection | Rejected. Random relocation alone is not access-pattern protection |
| Write-only ORAM: the places written follow a public schedule | Which data was written, from A2 and A3 | A constant factor in writes and space | Suits a log-structured container |
| Constant-rate I/O with dummy batches | When and how much was written | Bandwidth spent while idle | Combines with the previous one |
| Full ORAM ([Path ORAM](https://arxiv.org/abs/1202.5150)) | Reads as well, from A4 | A logarithmic factor in every access, memory for a stash and position map | For small volumes at most |

`fixed` is the only layout this release has. The rows below it are not
implemented; choose a volume's storage for what the tables above say today.

The container sits below the volume format, at the `Backing` trait, so the
journal, checkpoint, recovery and every codec stay as they are, and a volume
outside a container is untouched. The on-disk format is normative in
[SPEC §21](../SPEC.md#container-v1).
