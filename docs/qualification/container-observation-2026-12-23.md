# What a container shows and costs — 2026-12-23

## Result

A real nbdkit served small volumes to libnbd, and
`scripts/container-observation.py` looked at what the disk got. For the volumes
and the work below:

- One copy of a container had the same files, sizes and extents whether the
  volume was new or full, and no page of it stood out.
- Several copies of `fixed` showed which places were written. Those of
  `write-oblivious` and `oblivious` did not, but showed how much was done. At a
  steady pace they showed only how long the volume was attached.
- At a steady pace, every one of 4,425 beats had the same calls of the same
  sizes in the same order, whether the volume was idle, written or read, and no
  beat was missed. The mean time that a beat takes differed between them by up
  to 0.9 ms (2.3 %) in `oblivious` and by up to 0.7 ms in `write-oblivious`.
- Without a pace, `write-oblivious` served between 13 % fewer and 17 % more
  requests a second than an ordinary directory, and wrote 3.6 times as much to
  the disk for a FUA write. `oblivious` was 9 to 48 times slower for random
  reads, 99 to 134 times for sequential ones and 9 to 43 times for FUA writes.

This is one tool on one virtual machine with one small volume. It is no
security review, and nobody but the authors of the format has looked for what
it shows.

## Environment and inputs

- Product revision `7221e1e` (the merge of
  [#952](https://github.com/seo-rii/maki/pull/952)), built with `cargo build
  --release --locked`, Rust 1.97.0.
- `scripts/container-observation.py`, SHA-256
  `234d8a673aa863632a85c1f72c172cde48589461435e065680c41aaa58ed6d5d`;
  nbdkit 1.36.3, libnbd 1.20.0, strace 6.8.
- One cloud virtual machine: Linux `6.18.44`, 4 vCPUs of an Intel Xeon at
  2.30 GHz, 15 GiB of memory, one virtio disk with ext4, mounted `nobarrier`.
  A sync there writes the data to the disk and does not make the disk empty
  its cache. Synchronous writes are slower where it does.
- Local AES-256-GCM-SIV, 4 KiB units, sealed metadata. `copies` and `trace`
  use a discard volume of 64 MiB with 16 MiB shards, 4 MiB journal segments
  and a 32 MiB journal; `speed` one of 256 MiB with one shard, 64 MiB
  segments and a 256 MiB journal.
- `sealed` is a volume with sealed metadata in an ordinary directory, for
  comparison.

The tables below are what is kept of the results. The
[tool](../testing.md#container-observation) measures them again on any host.

## One copy (observer A1)

Each volume was copied when it was new and after all of it had been written.

| | Files | Bytes, new | Bytes, full | Allocated, full | In holes | Zero pages | Bits per byte, full |
|---|---:|---:|---:|---:|---:|---:|---:|
| Sealed directory | 9, then 33 | 8,624 | 76,996,644 | 77,115,392 | 0 | 0 | 7.697677 |
| `fixed` | 2 | 167,772,160 | 167,772,160 | 167,772,160 | 0 | 0 | 7.999999 |
| `write-oblivious` | 2 | 335,544,320 | 335,544,320 | 335,548,416 | 0 | 0 | 7.999999 |
| `oblivious` | 2 | 335,544,320 | 335,544,320 | 335,544,320 | 0 | 0 | 7.999999 |
| `write-oblivious`, paced, in memory | 2 | 335,544,320 | 335,544,320 | 335,548,416 | 0 | 0 | 8.000000 |

The two files of a container are the container and its lock. The empty copy
measured the same number of bits per byte to within 0.000001. An ordinary
directory shows how many shards and segments there are, how large they are, and
that every slot ends in zeros.

## Several copies (A2)

Between two copies, the daemon was attached once and a client did one kind of
work: 200 writes of 4 KiB to one place, each followed by a FLUSH; the same to
200 places across the volume; 200 reads; or 200 discards, each with a FLUSH.
The paced volume was attached for at least 50 seconds each time, whatever the
work. "Runs" are unbroken stretches of changed pages of 4 KiB. "Again" is the share
of the changed pages that had also changed when the same work was done before,
with other work in between.

| | Sealed directory | `fixed` | `write-oblivious` | `oblivious` | `write-oblivious`, paced, in memory |
|---|---|---|---|---|---|
| Writes to one place | 593 in 27 runs | 781 in 37 runs | 7,396 in 3 runs | 71,535 in 2 runs | 17,230 in 3 runs |
| Writes to many | 836 in 226 runs | 1,482 in 236 runs | 8,122 in 3 runs | 71,535 in 2 runs | 17,131 in 3 runs |
| Writes to one place, once more | 438 in 27 runs, 6 % again | 697 in 37 runs, 70 % again | 7,297 in 3 runs, 0 % again | 70,380 in 3 runs, 100 % again | 17,131 in 3 runs, 0 % again |
| Writes to many, once more | 836 in 226 runs, 51 % again | 1,481 in 236 runs, 100 % again | 8,122 in 3 runs, 0 % again | 71,535 in 2 runs, 100 % again | 17,131 in 3 runs, 0 % again |
| Reads | 229 in 23 runs | 483 in 35 runs | 631 in 3 runs | 25,155 in 7 runs | 17,131 in 3 runs |
| Discards | 429 in 225 runs | 773 in 235 runs | 7,594 in 3 runs | 68,994 in 3 runs | 16,702 in 3 runs |

- `fixed`: writes to many places are many runs, and the same work changes the same
  pages again. That is what it does not hide.
- `write-oblivious`: the changes are one stretch of pages and the roots at both
  ends, wherever the writes went. The stretch goes on where the last one ended,
  so almost none of it is where the same work was before.
  The length of the stretch tells how much was committed.
- `oblivious`: 200 commits rewrite almost all of so small a container. The number
  of pages tells how many steps there were, and reads count among them.
- Paced: the pages are those of the beats in the time attached, 33 for each,
  and the roots. The
  difference between 17,131 and 16,702 is 13 beats: before the discards, the
  volume had only been read, so that attach had no journal to read and took 1.3
  seconds less. In a second measurement, an attach after writes took 2.0 to 2.3
  seconds and one after reads 0.7 to 0.8, a detach after writes or discards 2.5
  to 2.7 seconds and one after reads 0.1. Who knows when an attach or a detach
  was asked for can tell from this that something was written.

## Every read and write (A4)

`strace` recorded every system call on the container's file of an attached
volume of 64 MiB that was full, for at least 30 seconds each while a client did
nothing, wrote random blocks with a FLUSH every 16, and read random blocks. Each
case was measured three times.

| | Client | Beats | Missed | Apart, ms | One beat takes, ms, mean of each round | Written and read by a beat |
|---|---|---:|---:|---|---|---|
| `oblivious`, 16 pages every 200 ms | Idle | 450 | 0 | 198 to 201 | 41.3, 43.5, 39.1 | 2,695,168 and 5,861,376 bytes |
| `oblivious`, 16 pages every 200 ms | Random write | 459 | 0 | 196 to 204 | 41.0, 42.7, 38.4 | 2,695,168 and 5,861,376 bytes |
| `oblivious`, 16 pages every 200 ms | Random read | 450 | 0 | 198 to 202 | 41.0, 43.0, 39.3 | 2,695,168 and 5,861,376 bytes |
| `write-oblivious`, 16 pages every 100 ms, in memory | Idle | 900 | 0 | 98 to 102 | 1.4, 1.9, 1.5 | 143,360 and 0 bytes |
| `write-oblivious`, 16 pages every 100 ms, in memory | Random write | 1266 | 0 | 98 to 102 | 1.8, 1.7, 1.7 | 143,360 and 0 bytes |
| `write-oblivious`, 16 pages every 100 ms, in memory | Random read | 900 | 0 | 97 to 103 | 1.3, 1.2, 1.4 | 143,360 and 0 bytes |

Each case had one shape in all nine runs. In `write-oblivious` it is one write of
33 pages, a sync, the two roots and a sync. A path in `oblivious` is 53 pages in
9 places here. A beat writes the 11 paths that the one before read last, 73 more
pages, a sync, the two roots and a sync. Then it reads 16 paths, one after the
other, and 11 at once, each announced before it is read.

A beat is timed from the start of its first call to the end of its last, with
`strace` stopping the daemon at each of them, so it is longer than without. In
all three rounds of `oblivious`, the beats of the idle volume took longer than
those of the written one, by 0.3 to 0.9 ms. In `write-oblivious` they took less
in two rounds of three. Whether an observer could tell the volumes apart by
these times was not examined further.

Almost all that `oblivious` read came from the page cache here: the disk itself
counted 12.9 MiB written and less than 0.1 MiB read a second, against 28 MiB a
second that the daemon asked for. A container larger than memory reads from the
disk.

## Costs

A volume of 256 MiB was created and filled. Before each load, the daemon was
restarted and the container dropped from the page cache. A load used no place
twice and ran for 12 seconds, or until it had read all of the volume. What was
written for it includes the detach. The medians of three rounds, in which the
cases took turns:

| Workload | Sealed directory | `fixed` | `write-oblivious`, 16 | `oblivious`, 8 | `oblivious`, 16 | `oblivious`, 64 |
|---|---|---|---|---|---|---|
| 4 KiB random read, 1 at a time | 5472/s, p99 0.4 ms | 5427/s, p99 0.4 ms | 4784/s, p99 0.5 ms | 445/s, p99 8.6 ms | 502/s, p99 11 ms | 581/s, p99 31 ms |
| 4 KiB random read, 16 at a time | 21082/s | 25734/s | 24713/s | 436/s | 534/s | 620/s |
| 128 KiB sequential read, 4 at a time | 243 MiB/s | 248 MiB/s | 227 MiB/s | 1.8 MiB/s | 2.2 MiB/s | 2.5 MiB/s |
| Read from and written to the disk for each byte read at random | 1.1 and 0 | 1.2 and 0 | 2.6 and 0 | 26 and 87 | 30 and 66 | 27 and 52 |
| 4 KiB random write, FUA, 1 at a time | 1033/s, p99 1.9 ms | 1404/s, p99 2.9 ms | 1168/s, p99 1.8 ms | 112/s, p99 13 ms | 88/s, p99 16 ms | 29/s, p99 44 ms |
| 4 KiB random write, FUA, 16 at a time | 1383/s, p99 19 ms | 2418/s, p99 22 ms | 1579/s, p99 17 ms | 126/s, p99 174 ms | 90/s, p99 207 ms | 32/s, p99 546 ms |
| Written to the disk for each byte written with FUA | 11 | 21 | 39 | 640 | 840 | 2300 |
| Fill the 256 MiB sequentially | 3 s | 4 s | 4 s | 185 s | 152 s | 119 s |
| Written to the disk for each byte filled | 2.2 | 4.4 | 4.5 | 190 | 140 | 110 |
| Attach after a clean stop | 0.03 s | 0.05 s | 0.07 s | 3.7 s | 3.2 s | 2.7 s |
| Most memory of the daemon (RSS) | 80 MiB | 89 MiB | 90 MiB | 29 MiB | 30 MiB | 57 MiB |
| Disk space | 293 MiB | 640 MiB | 1280 MiB | 1280 MiB | 1536 MiB | 1536 MiB |

Most rounds were within a tenth of the median in requests a second. The farthest
were the sequential reads of the ordinary directory (46 % above) and the FUA
writes of `oblivious` with batches of 64 (22 % below). Of the 99th percentiles,
one round of the latter had 503 ms where the median is 44.

At a steady pace, `oblivious` only, one round:

| Workload | `oblivious`, 16 every 100 ms | 64 every 200 ms | 64 every 1000 ms |
|---|---|---|---|
| 4 KiB random read, 1 at a time | 27/s, p99 99 ms | 53/s, p99 188 ms | 10/s, p99 987 ms |
| 4 KiB random read, 16 at a time | 53/s, p50 300 ms | 106/s, p50 193 ms | 21/s, p50 994 ms |
| 128 KiB sequential read, 4 at a time | 0.2 MiB/s | 0.4 MiB/s | 0.1 MiB/s |
| 4 KiB random write, FUA, 1 at a time | 9.2/s, p50 100 ms | 4.9/s, p50 200 ms | 0.9/s, p50 1 s |
| 4 KiB random write, FUA, 16 at a time | 9.4/s, p50 1.7 s | 4.9/s, p50 3.2 s | 1/s, p50 15 s |
| Attach after a clean stop | 28 s | 15 s | 75 s |

These tables replace those that the [cost
section](../access-pattern-protection.md#costs) had since #952, which came from
an earlier script. Its client kept every buffer that it had read into, because
libnbd's Python binding does not free them. It held 12 GiB when it came to
`oblivious`, which was left with little page cache. That is probably why those
tables had 72 to 84 bytes read from the disk for each byte, and these 26 to 30.
The script also left the checkpoint of a load out of what that load had written.

## Power loss, kill and damage

These suites ran on `22f3db6`, whose product code is that of `7221e1e`:

- `container_power_loss_gate_full` and `container_volume_power_loss_gate_full`
  in the crash model, for all three layouts, and
  `paced_container_volume_power_loss_gate_full`: every write and sync cut as a
  restart, as a power loss that loses all that was not synced, and as torn
  ones. 7 of 7 passed.
- `a_container_keeps_acknowledged_writes_across_repeated_sigkill_restart`: a
  native nbdkit killed again and again under a libnbd client, with an oracle
  of the acknowledged writes outside the volume. Passed.
- The workspace's tests, and CI's jobs on Debian 12, Rocky Linux 9, CentOS
  Stream 9, Ubuntu and Windows. Passed; on Windows after a test that needed a
  sparse file of 32 GiB was changed (`6f08504`).

No real power was cut. The crash model tears any write that was not synced and
keeps the rest in any order, but a disk that lies about a sync is outside it.

## Boundary of the result

- The traces are system calls, not what the disk's controller saw. The page
  cache answers some reads, and the kernel merges and splits requests. In
  `oblivious`, which paths are read does not depend on the data, so neither
  does what the cache answers.
- Equal shapes do not show that the *places* of the calls tell nothing. That
  the places that are written follow a public order, and that those that are
  read are drawn at random, is tested below the container
  (`write_oblivious.rs`, `oblivious.rs`), and rests on the design.
- Times were compared only as far as the tables say.
- Volumes of 64 and 256 MiB fit into memory. A larger container has longer
  paths, and more of it comes from the disk.
- No kernel NBD device, filesystem or database was above the volume, and no
  rollback-protected backing below it: a configuration with both a container
  and rollback protection is refused.
