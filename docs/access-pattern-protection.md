# Hiding a volume's structure and use from the storage observer

[Sealed metadata](configuration.md#sealed-metadata) encrypts what a volume's
files say. Their names, sizes, number and holes still show how large the
volume is, how much of it is in use and how it grows. A **container** removes
that: the whole volume, journal and metadata included, lives in one file of a
fixed, coarse size, and every byte of it is authenticated ciphertext or random
bytes that look the same.

A container has one of two layouts, chosen at creation:

- `fixed` hides the volume's structure and use from someone who sees the disk
  **once**. It does not hide which parts change over time.
- `write-oblivious` also hides **which** data was written from someone who
  compares copies or watches every write. How much was written, and when,
  still shows, and so do reads.

Two settings of `write-oblivious`, chosen at each attach, hide more while the
volume is attached, for bandwidth and memory: a
[steady pace](#write-at-a-steady-pace) hides **when and how much** is written,
and [holding the container in memory](#hold-the-container-in-memory) hides
**reads**. With both, a disk that is watched shows the same whether the volume
is in use or idle. The tables below say what each observer still learns; none
of this is complete.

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

| Information | Sealed directory | `fixed` container | `write-oblivious` container |
|---|---|---|---|
| Contents, exact geometry, maps, sequence numbers | Hidden from all | Hidden from all | Hidden from all |
| That Maki is used, and in which format | Visible | Visible: the eight bytes `MAKICTR1` at both ends | As `fixed`; A2 to A4 also tell the layout and its batch size |
| Names, number and sizes of the volume's files | Visible | Hidden from all: one file `container` and an empty `container.lock` | As `fixed` |
| Block size, discard support | Often follows from file sizes | Hidden from all, except as far as A3 and A4 can infer it from the pattern | Hidden from A1 and A2. A3 and A4: only through the number and time of batches, and A4 through reads |
| Logical capacity | Follows from file sizes and shard numbers | Only the size class: steps of 14 to 25 % | As `fixed` |
| Space in use, free space, holes, growth | Visible as extents | A1: hidden. A2 to A4: see the next row | Hidden from A1 to A3 |
| Which places changed | A2 to A4 | A2 to A4: every changed page. The places are fixed, so repeated changes of one place, regions never written so far and growth into new regions show | The places that changed are the next ones in turn, whatever was written. A1 to A3 cannot link them to data or to each other |
| How much was written | A2 to A4 | A2 to A4: the number of changed pages | A2 to A4: the number of batches. Hidden with a [steady pace](#write-at-a-steady-pace) |
| Order and time of writes | A3, A4 | A3, A4: when each commit happened and how many pages it carried | A3, A4: when each commit happened and how many batches it took. Not the order inside it. Hidden with a steady pace |
| What is read, and when | A4 | A4: the places read. One place always holds the same part of the volume | A4: the places read, and from them which data was written: [see below](#why-watching-reads-undoes-it). Hidden with the container [in memory](#hold-the-container-in-memory) |
| Discards | Visible as holes | A1: hidden, no hole is ever made. A2 to A4: a discard changes journal and map pages, and the pages at both ends of the discarded range, like small writes there | A discard is a small write like any other |

In a `fixed` container the first places hold the container's own tables. A2
to A4 can tell changes of those tables from changes of data.

### What `write-oblivious` still tells

Every commit is a run of batches of one size. Each holds `batch_pages` places
for new content and moves as many pages that nobody wrote; what is not needed
is a dummy. The batches go around the container in order. Two workloads that
commit equally often and need equally many batches leave exactly the same
trace of writes, byte for byte in place and size (tested:
`write_oblivious.rs`). What remains without a [steady
pace](#write-at-a-steady-pace):

- **Time.** Each FLUSH, FUA write and journal roll is a commit, so a busy
  moment differs from an idle one, and a workload's rhythm shows.
- **Volume.** A commit takes one batch for every `batch_pages` changed pages.
  A checkpoint, a large sequential write and a single small write therefore
  look different. Larger batches make steps coarser: below one batch, all
  commits look the same.
- **A crash.** The first commit after a crash repeats places that an
  interrupted one wrote before.

### Why watching reads undoes it

A read goes to the page's current place, which the observer saw being written,
so they learn when that content was written. And before a batch is written,
its moved pages are read from where they were. Which logical page moves when
is public, so these reads tell, for each place, which page it holds. After one
turn, A4 can follow every page. By itself, `write-oblivious` protects against
A2 and A3 only: where the observer sees reads too, it hides no more than
`fixed`. Then hold the container [in memory](#hold-the-container-in-memory).

What no layout hides: that a volume exists, its size class, the timestamps of
the container file, whether the daemon runs, and everything visible above
the backing, such as the NBD export, the filesystem on it, logs and metrics.

## Hide when and how much

These settings belong to `[backing.container]` with
`layout = "write-oblivious"`. They change nothing on the disk: any attach can
use other values than the last, and offline commands ignore them.

```toml
[backing.container]
layout = "write-oblivious"
write_interval_ms = 100
batches_per_interval = 1
reads = "resident"
```

| What A2 to A4 see while attached | Neither | `write_interval_ms` | And `reads = "resident"` |
|---|---|---|---|
| Whether the volume is in use, when, and how much is written | Visible | Hidden, except from A4 as far as reads show it | Hidden |
| Which data is written | Hidden from A2 and A3 | As before | Hidden from A4 too |
| What is read, and when | Visible to A4 | Visible to A4 | Hidden |

`reads = "resident"` without a pace is possible too. It leaves A4 with what A3
sees: the times and amounts of writes.

### Write at a steady pace

With `write_interval_ms`, the container is written at every tick of a clock:
`batches_per_interval` batches, a sync, a pair of root pages, a sync. What
nobody needs is filled with dummies. Nothing is written in between, however
long somebody waits. A commit that needs more batches takes several ticks and
counts only when its last one is through.

This costs, all the time and whether the volume is used or not,
`(batches_per_interval × (1 + 2 × batch_pages) + 2) × 4` KiB for each tick, and
it bounds how fast the volume can be written:

| `batch_pages` | `batches_per_interval` | `write_interval_ms` | Written while idle | New pages at most |
|---|---|---|---|---|
| 8 | 1 | 1000 | 76 KiB/s, 6.3 GiB a day | 32 KiB/s |
| 16 | 1 | 100 | 1.4 MiB/s, 115 GiB a day | 630 KiB/s |
| 32 | 2 | 50 | 10 MiB/s, 870 GiB a day | 5 MiB/s |
| 64 | 8 | 20 | 202 MiB/s, 17 TiB a day | 98 MiB/s |

New pages carry the journal, its proofs and the checkpoint as well as the data,
so a volume gets a half to a quarter of the last column. Mind the endurance of
an SSD. `maki volume inspect` prints the rate as `container bytes a second`.

A FLUSH or FUA write is one commit, so it takes one tick, two if it just
missed the first, and more while a lot is waiting. Reads that come meanwhile
wait with it. Give a database fewer, larger transactions, or a shorter
interval. Attach refuses a pace at which a full write buffer would take more
than 20 seconds.

A detach takes its time, too. The filesystem writes back what it holds when it
is unmounted, and the daemon then checkpoints up to
[`limits.max_overlay_bytes`](configuration.md#limits) (256 MiB unless set)
through the same ticks: at 630 KiB/s that is seven minutes, and lowering the
limit shortens it. The daemon keeps systemd waiting for as long as it gets on
with it. The attach unit, which unmounts, has 120 seconds: run `sync` on the
filesystem before a stop, or raise its `TimeoutStopSec` in a drop-in.

### Hold the container in memory

With `reads = "resident"`, attach reads the whole capacity of the container
once, in the same order whatever it holds, and keeps it. Afterwards nothing is
read from the disk. The pages stay encrypted in memory, and each read
authenticates its page as it does from the disk. This takes 1.02 times the
`container usable bytes` of `maki volume inspect`; the bound it prints as
`container memory bound` includes it. Attach takes as long as reading that
much. For a container larger than memory, there is no setting that hides reads.

Do not let the daemon swap: pages read back from a swap device show which ones
were needed. Turn swap off, or set
[`security.memory_lock_mode = "all"`](configuration.md#security-settings). The
packaged service may lock 512 MiB. For a larger `container memory bound`, raise
its `LimitMEMLOCK` in a drop-in to that bound plus the daemon's address space
without it, which can be more than 2 GiB (`VmLck` in `/proc/PID/status`). An
attach whose limit leaves less than the bound is refused.

### What still shows

- When the volume is attached and detached, the interval, the batches at each
  tick and the size class.
- **A crash.** The next attach writes again from the first place of the commit
  that was interrupted. How many places are repeated tells how far that commit
  had come, and so that something was being written.
- **A tick that is missed**, because the disk or the machine is too slow. It is
  left out, not made up for, so the gap is all that shows. Load can cause it,
  from the volume or from elsewhere. A slow disk alone makes an unused
  container miss as many as a used one: what a tick reads and writes is the
  same for both, at the same time. The daemon logs
  `the container's writes missed their beat`; a machine that logs it regularly
  needs a longer interval.
- The exact time of each write after its tick: a few milliseconds that depend
  on how busy the machine is. The daemon gets each commit ready before its
  tick to keep them apart from the size of the commit.
- **Errors and damage.** A failed write is repeated at the next tick, and a
  damaged page is looked for on the disk again.
- Anything that others write to the same disk because of what the volume does,
  above all logs.

## Costs

| | `fixed` container | `write-oblivious` container |
|---|---|---|
| Disk space | All of it from the start: every unit's slot (1.125 times the volume at 4 KiB units with the local GCM-SIV provider), the journal at its limit, 1.6 % framing, the redo log, rounded up to a size class | About twice that: two places for every page, 1.5 to 6 % for descriptors, and room for two of the largest commits |
| Largest container | 16 TiB of slots and journal | 4 TiB |
| Space back from a discard | None on the disk. The freed blocks are reused inside the volume | None |
| Time to create | One write of the whole container, about 1 GiB/s on the machine measured below | The same for its size |
| Memory | At most 2 × (write buffer + tables) + 1 MiB of pages, 64 bytes for every 252 KiB of capacity and 512 bytes for every file slot. `maki volume inspect` prints the bound as `container memory bound` | Half of the first part, and 4 bytes for each 4032-byte page: 1 MiB for each GiB of capacity |
| Writes | Every changed page is written twice, to the log and to its place, and each FLUSH, FUA write, journal roll and checkpoint adds two syncs, descriptors and a root pair | Each batch writes `1 + 2 × batch_pages` pages, however few of them are needed, and reads those it moves. The same two syncs and root pair |
| Time to attach | Reads the tables and the last commit | Also reads one page for every 900 pages of capacity, 16 at a time: about 34,000 for a 100 GiB volume |

`maki-benchmark` on one 4-vCPU cloud VM with one virtio disk, December 2026:
a 256 MiB volume, 4 KiB units, local GCM-SIV, 256 MiB journal limit. The
bytes written are the disk's own count, divided by the bytes the benchmark
wrote. The FUA rows are the middle of three runs, which differed by up to a
third. Take the ratios, not the numbers. The last three columns are
`write-oblivious`.

| Workload | Sealed directory | `fixed` | Batches of 8 | Batches of 16 | Batches of 64 |
|---|---|---|---|---|---|
| 4 KiB random write, FUA, 1 at a time | 1517/s, p99 1.9 ms, 5.5 × | 1945/s, p99 1.3 ms, 9.7 × | 1785/s, p99 1.5 ms, 11 × | 1565/s, p99 1.6 ms, 19 × | 659/s, p99 3.1 ms, 67 × |
| 4 KiB random write, FUA, 16 at a time | 1585/s, p99 16 ms, 5.5 × | 1963/s, p99 14 ms, 9.6 × | 2336/s, p99 13 ms, 11 × | 1682/s, p99 14 ms, 19 × | 735/s, p99 31 ms, 67 × |
| 4 KiB random write, FLUSH every 64 | 9933/s, p99 1.9 ms, 2.1 × | 11453/s, p99 1.3 ms, 2.2 × | 11547/s, p99 1.2 ms, 2.3 × | 10801/s, p99 1.1 ms, 2.4 × | 9512/s, p99 1.9 ms, 3.1 × |
| 128 KiB sequential write, FLUSH every 16 | 151 MiB/s, p99 5 ms, 1.9 × | 76 MiB/s, p99 34 ms, 3.9 × | 77 MiB/s, p99 33 ms, 4.1 × | 83 MiB/s, p99 35 ms, 4 × | 83 MiB/s, p99 35 ms, 4 × |
| 4 KiB random read, 16 at a time | 39885/s | 37136/s | 37122/s | 37005/s | 36897/s |
| Disk space after creation | 0.035 MiB | 640 MiB | 1280 MiB | 1280 MiB | 1280 MiB |

A FUA write or FLUSH of the volume is one commit, and each commit takes at
least one batch. Small synchronous writes therefore cost the most, and they
cost in proportion to the batch size; large ones cost little more than in
`fixed`.

The same volume with batches of 16, held in memory and at a [steady
pace](#write-at-a-steady-pace):

| Workload | No pace | 1 batch every 100 ms | 4 every 20 ms | 8 every 10 ms |
|---|---|---|---|---|
| Written while idle | Nothing | 1.4 MiB/s | 26 MiB/s | 104 MiB/s |
| 4 KiB random write, FUA, 1 at a time | 1597/s, p50 0.6 ms | 10/s, p50 101 ms | 50/s, p50 20 ms | 100/s, p50 10 ms |
| 4 KiB random write, FUA, 16 at a time | 1960/s, p50 7.7 ms | 10/s, p50 1.5 s | 50/s, p50 0.32 s | 99/s, p50 0.16 s |
| 4 KiB random write, FLUSH every 64 | 12292/s | 128/s | 1612/s | 6124/s |
| 128 KiB sequential write, FLUSH every 16 | 76 MiB/s | 0.6 MiB/s | 11 MiB/s | 34 MiB/s |

Reads of 4 KiB from memory, 16 at a time, reach 40,000/s whatever the pace.
FUA writes take their turns, a tick each, so more of them at once only wait
longer.

## Create a volume in a container

```bash
maki volume setup demo --size 8GiB --container write-oblivious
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
layout = "write-oblivious"
batch_pages = 16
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
- `batch_pages` belongs to `write-oblivious` alone. Small batches cost less
  for each small FLUSH, large ones less for each byte of a large one and tell
  less about its size.
- Layout, size, write buffer and batch size are fixed at creation, and attach
  refuses a configuration that differs. `write_interval_ms`,
  `batches_per_interval` and `reads` may change at every attach.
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

Every commit takes all files of the volume at once. In `fixed`, the changed
pages go to the redo log, then a root page names them, and only then are they
written to their places. In `write-oblivious`, the batches go to places that
nothing current occupies, and then a root page names the last of them. After a
crash the volume's files are exactly as they were at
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

In `write-oblivious`, a damaged page that nobody rewrites is also moved again
and again. A page that is damaged on its way, or that the disk cannot read,
is read again from the disk after the disk has taken the new batches. Only if
it is still not there is it given up: the log says `a damaged container page
is given up`, and the page stays an error, never older content, until it is
written again. Nothing else is affected. If the disk does not read the new
batches back either, the commit fails and nothing is given up. A damaged or
unreadable descriptor is made up for from the rest of its batch and from its
repetition a turn earlier.

## Rollback

A container authenticates every page in its place, not its age. Putting the
whole container back to an earlier copy passes authentication as it does for
a sealed directory. So does putting single places of a `fixed` container back
to earlier contents; in `write-oblivious` the place of a page names the batch
it must be from, and an older one is damage. Only an independent witness
detects the rollback of the whole. The
[rollback-protected backing](rollback-protection.md) keeps its own on-disk
format and is not available together with a container; the configuration is
refused.

## Why this design

| Approach | Hides | Cost | Decision |
|---|---|---|---|
| Pad and preallocate the existing files | Holes; sizes in part | Space | Not enough: names, number and roles of the files stay |
| One fixed container, pages in fixed places | Structure and use, from A1 | Space in full; writes twice | `fixed`. Every other layout needs its fixed file, page format and atomic commits |
| Relocate each written block to a random free place | Little: the new places show how much was written, and the old ones what became free | A map, garbage collection | Rejected. Random relocation alone is not access-pattern protection |
| Write-only ORAM: the places written follow a public schedule | Which data was written, from A2 and A3 | A constant factor in writes and space | `write-oblivious`: the deterministic kind ([DetWoORAM](https://arxiv.org/abs/1706.03827)), which needs no search for free places, no garbage collection and no stash |
| Dummy I/O at random times | Little: real work still adds to it, and averages show it | Bandwidth | Rejected |
| Constant-rate I/O with dummy batches | When and how much was written | Bandwidth spent while idle, latency | `write_interval_ms`. It needs the previous one: a constant rate of writes to telling places hides little |
| The whole container in memory | Reads, from A4 | Memory for the capacity, and one read of it at attach | `reads = "resident"` |
| Full ORAM ([Path ORAM](https://arxiv.org/abs/1202.5150)) | Reads as well, from A4 | A logarithmic factor in every access, memory for a stash and position map | For volumes that do not fit into memory and can take a hundredfold cost in I/O |

Full ORAM is not implemented. Choose a volume's storage for what the tables
above say today.

The container sits below the volume format, at the `Backing` trait, so the
journal, checkpoint, recovery and every codec stay as they are, and a volume
outside a container is untouched. The on-disk format is normative in
[SPEC §21](../SPEC.md#container-v1).
