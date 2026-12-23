# What a container shows and costs — 2026-12-23

## Result

A real nbdkit served small volumes to libnbd, and
`scripts/container-observation.py` looked at what the disk got. For the volumes
and the work below:

- One copy of a container had the same files, sizes and space whether the
  volume was new or full, without holes. No page of it stood out by its bytes,
  except for the public marker `MAKICTR1` in the four root pages.
- Several copies of `fixed` showed which places were written. In
  `write-oblivious` and `oblivious`, the changed places were the next ones of a
  fixed order whatever was written, and their number showed how much was done.
  At a steady pace, their number followed from how long the volume was attached.
- At a steady pace, every one of 8,854 beats had the same calls of the same
  sizes in the same order, whether the volume was idle, written or read, and no
  beat was missed.
- The time that a beat takes was not quite the same. In `write-oblivious` held in
  memory, the beats of a volume that was read took 1.22 ms on average and those
  of an idle one 1.45 ms, shorter in five rounds of six. An observer who
  measures tenths of milliseconds over some hundred beats could take that for a
  sign of reads.
- Without a pace, `write-oblivious` served 20 to 43 % fewer reads a second than
  an ordinary directory and 12 % fewer to 4 % more FUA writes, and wrote 3.6
  times as much to the disk for one. `oblivious` was 10 to 57 times slower for
  random reads, 144 to 210 times for sequential ones and 9 to 42 times for FUA
  writes.

This is one tool on one virtual machine with small volumes. It is no security
review, and nobody but the authors of the format has looked for what it shows.

## Environment and inputs

- Product revision `7221e1e` (the merge of
  [#952](https://github.com/seo-rii/maki/pull/952)), built with `cargo build
  --release --locked`, Rust 1.97.0.
- `scripts/container-observation.py` of
  [#953](https://github.com/seo-rii/maki/pull/953). `copies` is from the version
  with the SHA-256
  `480c22d4de51bfec8c97ef9863d8ef1d3b602b3159758f2f7ee198098aabeedf`,
  `trace` and `speed` from the one before it (commit `4375151`),
  `e94cf005837922db933effdeb15685ce16323a2aa1dda7614e074a7f89928e61`.
  What lies between them for these two is a stricter check for other programs
  that write to the disk, which the traces here meet, and one more line of
  output.
- nbdkit 1.36.3, libnbd 1.20.0, strace 6.8.
- One cloud virtual machine: Linux `6.18.44`, 4 vCPUs of an Intel Xeon at
  2.30 GHz, 15 GiB of memory, one virtio disk with ext4, mounted `nobarrier`.
  A sync there writes the data to the disk and does not make the disk empty
  its cache. Synchronous writes are slower where it does.
- Local AES-256-GCM-SIV, 4 KiB units, sealed metadata, discard support. `copies`
  and `trace` use a volume of 64 MiB with 16 MiB shards, 4 MiB journal segments
  and a 32 MiB journal; `speed` one of 256 MiB with one shard, 64 MiB segments
  and a 256 MiB journal. Batches are of 16 pages where nothing else is said.
- "Sealed directory" is a volume with sealed metadata in an ordinary directory,
  for comparison.

The tables below are what is kept of the results. The
[tool](../testing.md#container-observation) measures them again on any host.

## One copy (observer A1)

Each volume was copied when it was new and after all of it had been written.

| | Files | Bytes, new | Bytes, full | Allocated, full | Pages that stand out, full | Pages with a marker, full | Bits per byte, full |
|---|---:|---:|---:|---:|---:|---:|---:|
| Sealed directory | 9, then 33 | 8,624 | 76,996,644 | 77,119,488 | 16,384 | 2 | 7.697667 |
| `fixed` | 2 | 167,772,160 | 167,772,160 | 167,776,256 | 0 | 4 | 7.999999 |
| `write-oblivious` | 2 | 335,544,320 | 335,544,320 | 335,548,416 | 0 | 4 | 8.000000 |
| `oblivious` | 2 | 335,544,320 | 335,544,320 | 335,548,416 | 0 | 4 | 7.999999 |
| `write-oblivious`, paced, in memory | 2 | 335,544,320 | 335,544,320 | 335,548,416 | 0 | 4 | 7.999999 |
| `oblivious`, paced | 2 | 335,544,320 | 335,544,320 | 335,548,416 | 0 | 4 | 7.999999 |

No volume had a hole or a page of zeros. A page stands out if its bytes are
spread as in no random page (a chi square above 500, where 255 is the average).
That finds text, zeros and Maki's own markers in a page, but no clear header of
some 40 bytes; if every page had one, the bits per byte would show it. The two
files of a container are the container and its lock. Whether the volume was new
or full changed none of a container's numbers, up to a millionth of a bit for
each byte.

An ordinary directory shows how many shards and segments there are and how large
they are, and every slot of it ends in 420 zeros: these are the pages that stand
out.

## Several copies (A2)

Between two copies, the daemon was attached once and a client did one kind of
work: 200 writes of 4 KiB to one place, each followed by a FLUSH; the same to
200 places across the volume; 200 reads; or 200 discards, each with a FLUSH. In
the last column it was 20 of each. "Runs" are unbroken stretches of changed pages
of 4 KiB. "Again" is the share of the changed pages that had also changed when
the same work was done before, with other work in between.

| | Sealed directory | `fixed` | `write-oblivious` | `oblivious` | `oblivious`, 20 requests |
|---|---|---|---|---|---|
| Writes to one place | 593 in 27 runs | 781 in 37 runs | 7,396 in 3 runs | 71,535 in 2 runs | 28,202 in 7 runs |
| Writes to many | 836 in 226 runs | 1,482 in 236 runs | 8,122 in 3 runs | 71,535 in 2 runs | 15,701 in 8 runs |
| Writes to one place, once more | 438 in 27 runs, 6 % again | 697 in 37 runs, 70 % again | 7,297 in 3 runs, 0 % again | 70,380 in 3 runs, 100 % again | 15,059 in 8 runs, 40 % again |
| Writes to many, once more | 836 in 226 runs, 51 % again | 1,481 in 236 runs, 100 % again | 8,122 in 3 runs, 0 % again | 71,535 in 2 runs, 100 % again | 15,701 in 8 runs, 28 % again |
| Reads | 229 in 23 runs | 483 in 35 runs | 631 in 3 runs | 25,155 in 7 runs | 7,935 in 9 runs |
| Discards | 429 in 225 runs | 773 in 235 runs | 7,594 in 3 runs | 68,994 in 3 runs | 14,738 in 8 runs |

- `fixed`: writes to many places are many runs, and the same work changes the
  same pages again. That is what it does not hide.
- `write-oblivious`: the changes are one stretch of pages and the roots at both
  ends, wherever the writes went. The stretch goes on where the last one ended,
  so almost none of it is where the same work was before: after the first writes
  it went from page 662 to 8,780, then to 16,073, 24,191, 24,818 and 32,408. Its
  length tells how much was committed, and a little more: the same number of
  writes took about a tenth more pages when they were spread, since they change
  more of the volume's own tables.
- `oblivious`: each depth of the trees has a stretch, which also goes on where
  the last one ended; the longest one of the last column ended at page 35,272,
  44,281, 52,828, 61,837, 65,764 and 71,318. The number of pages tells how many
  steps there were, and reads count among them. 200 commits go once around so
  small a container and change 84 to 87 % of it, wherever they went. The first
  row of the last column has more steps because that attach had the journal of
  the fill to read.

The same with a pace: `write-oblivious` in memory with a beat every 100 ms, and
`oblivious` with one every 200 ms and `write_buffer_bytes = "1MiB"`. After each
attach the daemon stayed for 500 beats, whatever the work, which was over by
then. What an attach has to read is what the work of the row above it left.

| | `write-oblivious`, paced, in memory | Attach, detach | `oblivious`, paced | Attach, detach |
|---|---|---|---|---|
| Writes to one place | 17,230 in 3 runs | 2.3 s, 0.0 s | 71,317 in 2 runs | 17.0 s, 0.0 s |
| Writes to many | 17,131 in 3 runs | 2.0 s, 0.0 s | 71,317 in 2 runs | 9.8 s, 0.0 s |
| Writes to one place, once more | 17,131 in 3 runs, 0 % again | 2.0 s, 0.0 s | 71,317 in 2 runs, 100 % again | 14.6 s, 0.0 s |
| Writes to many, once more | 17,131 in 3 runs, 0 % again | 2.0 s, 0.0 s | 71,317 in 2 runs, 100 % again | 10.0 s, 0.0 s |
| Reads | 17,131 in 3 runs | 2.0 s, 0.0 s | 71,317 in 2 runs | 14.6 s, 0.0 s |
| Discards | 16,702 in 3 runs | 0.7 s, 0.0 s | 71,317 in 2 runs | 3.2 s, 2.2 s |

- The pages of `write-oblivious` are those of the beats in the time attached, 33
  for each, and the roots. 17,131 and 16,702 are 13 beats apart. The volume had
  only been read before the discards, so that attach had no journal to read, and
  took 1.3 seconds less.
- `oblivious` goes around in this time, so the number of pages could not have
  told anything. Its attach took longer after writes, too.
- The detach waited for nothing here, because the volume had written its
  checkpoint meanwhile, except after the discards in `oblivious`, which had ended
  only 12 seconds before. Right after FUA writes it takes longer: 1.6 and 1.8 s
  against 0.2 s after reads for a `write-oblivious` volume of 256 MiB, and
  3.1 and 3.5 s against 0.4 s for an `oblivious` one, both with a beat
  every 100 ms ([costs](#costs)). Who knows when an attach or a detach was asked
  for can tell from this that something was written.

## Every read and write (A4)

`strace` recorded every system call on the container's file of an attached
volume of 64 MiB that was full, for at least 30 seconds each while a client did
nothing, wrote random blocks with a FLUSH every 16, and read random blocks. Each
case was measured six times, with these three in each of their six orders.
`oblivious` had `write_buffer_bytes = "1MiB"`: attach refuses this pace with a
larger one.

| | Client | Beats | Missed | Apart, ms | One beat takes, ms: mean of each round, and of all | Written and read by a beat, bytes |
|---|---|---:|---:|---|---|---|
| `oblivious`, 16 pages every 200 ms | Idle | 900 | 0 | 197 to 203 | 39.4, 36.1, 37.7, 39.3, 37.5, 41.5; 38.6 | 2,695,168 and 5,861,376 |
| `oblivious`, 16 pages every 200 ms | Random write | 922 | 0 | 199 to 201 | 36.8, 38.4, 35.0, 37.9, 37.4, 39.3; 37.5 | 2,695,168 and 5,861,376 |
| `oblivious`, 16 pages every 200 ms | Random read | 900 | 0 | 198 to 202 | 36.9, 37.1, 37.5, 40.0, 37.4, 38.3; 37.9 | 2,695,168 and 5,861,376 |
| `write-oblivious`, 16 pages every 100 ms, in memory | Idle | 1,800 | 0 | 97 to 103 | 1.51, 1.25, 1.65, 1.31, 1.42, 1.57; 1.45 | 143,360 and 0 |
| `write-oblivious`, 16 pages every 100 ms, in memory | Random write | 2,532 | 0 | 97 to 103 | 1.58, 1.52, 1.42, 1.63, 1.38, 1.69; 1.54 | 143,360 and 0 |
| `write-oblivious`, 16 pages every 100 ms, in memory | Random read | 1,800 | 0 | 98 to 102 | 1.15, 1.27, 1.27, 1.19, 1.17, 1.26; 1.22 | 143,360 and 0 |

Each case had one shape in all 18 runs. In `write-oblivious` it is one write of
33 pages, a sync, the two roots and a sync. A path in `oblivious` is 53 pages in
9 places here. A beat writes the 11 paths that the one before read last, 73 more
pages, a sync, the two roots and a sync. Then it reads 16 paths, one after the
other, and 11 at once, each announced before it is read.

A beat is timed from the start of its first call to the end of its last, with
`strace` stopping the daemon at each of them, so it is longer than without. How
far the differences are there without `strace` was not measured.

- `write-oblivious` in memory: the volume that was read had the shortest beats in
  five rounds of six, by 0.12 to 0.38 ms against the idle one; in the sixth they
  were 0.02 ms longer. Against the written one they were shorter in all six, by
  0.15 to 0.44 ms. An idle processor sleeps and wakes up for the beat,
  which is probably why. The idle volume had shorter beats
  than the written one in four rounds and longer ones in two.
- `oblivious`: the written volume had shorter beats than the idle one in five
  rounds of six, by up to 2.7 ms, and longer ones by 2.3 ms in the sixth. The
  volume that was read had shorter ones than the idle one in four rounds, by up
  to 3.3 ms, and longer ones in two, by up to 1.1 ms. Rounds of the same work
  differed by up to 5.5 ms. Six rounds do not tell whether there is a difference.

In an earlier version of the guide, an idle volume took 28.6 ms and one in use
32.0 ms. That was measured with `strace -p`, which stops the daemon at every call
that it makes, also at those for the client, and so slowed down the one in use.

Almost all that `oblivious` read came from the page cache here: the disk itself
counted 12.9 MiB written and less than 0.1 MiB read a second, against 28 MiB a
second that the daemon asked for. A container larger than memory reads from the
disk.

## Costs

A volume of 256 MiB was created and filled. Each load had an attach of its own,
with the container dropped from the page cache before and after it. A load used
no place twice and ran for 12 seconds, or until it had read all of the volume.
What was written for it includes the detach. The medians of three rounds, in
which the cases took turns:

| Workload | Sealed directory | `fixed` | `write-oblivious`, 16 | `oblivious`, 8 | `oblivious`, 16 | `oblivious`, 64 |
|---|---|---|---|---|---|---|
| 4 KiB random read, 1 at a time | 5918/s, p99 0.4 ms | 4838/s, p99 0.5 ms | 4546/s, p99 0.4 ms | 426/s, p99 8.5 ms | 527/s, p99 11 ms | 587/s, p99 31 ms |
| 4 KiB random read, 16 at a time | 25274/s | 18907/s | 20337/s | 445/s | 547/s | 677/s |
| 128 KiB sequential read, 4 at a time | 369 MiB/s | 224 MiB/s | 209 MiB/s | 1.8 MiB/s | 2.2 MiB/s | 2.6 MiB/s |
| 4 KiB random read, 1 at a time: read from and written to the disk for each byte | 1.1 and 0 | 1.3 and 0 | 2.8 and 0 | 52 and 87 | 46 and 66 | 42 and 52 |
| 4 KiB random write, FUA, 1 at a time | 1166/s, p99 1.9 ms | 1660/s, p99 2.3 ms | 1026/s, p99 2 ms | 123/s, p99 12 ms | 86/s, p99 16 ms | 32/s, p99 40 ms |
| 4 KiB random write, FUA, 16 at a time | 1381/s, p99 64 ms | 2247/s, p99 24 ms | 1430/s, p99 20 ms | 126/s, p99 154 ms | 92/s, p99 199 ms | 33/s, p99 540 ms |
| 4 KiB random write, FUA, 1 at a time: written to the disk for each byte | 11 | 21 | 39 | 640 | 840 | 2300 |
| Fill the 256 MiB sequentially | 3.4 s | 4.1 s | 4.1 s | 188 s | 145 s | 116 s |
| Written to the disk for each byte filled | 2.2 | 4.4 | 4.5 | 190 | 140 | 110 |
| Attach after the fill | 0.03 s | 0.06 s | 0.07 s | 3.7 s | 2.9 s | 2.8 s |
| Attach after it was only read | 0.02 s | 0.02 s | 0.02 s | 0.2 s | 0.2 s | 0.3 s |
| Most memory of the daemon (RSS), during the fill | 122 MiB | 161 MiB | 142 MiB | 211 MiB | 212 MiB | 220 MiB |
| Most memory of the daemon (RSS), during the other loads | 81 MiB | 115 MiB | 97 MiB | 38 MiB | 31 MiB | 57 MiB |
| Disk space | 293 MiB | 640 MiB | 1280 MiB | 1280 MiB | 1536 MiB | 1536 MiB |

In requests a second, 41 of the 60 results beside the medians were within a tenth
of them, and all within 26 %. The 99th percentiles vary more. "Attach after the
fill" includes reading the journal that the fill left. The client tries to
connect every 20 ms, so 0.02 s means no more than that the second try worked.

At a steady pace, one round. The container of the last column is held in memory,
which is what its daemon needs the memory for: 487 MiB during the fill.

| Workload | `oblivious`, 16 every 100 ms | `oblivious`, 64 every 200 ms | `oblivious`, 64 every 1000 ms, `write_buffer_bytes = "1MiB"` | `write-oblivious`, 16 every 100 ms, in memory |
|---|---|---|---|---|
| 4 KiB random read, 1 at a time | 29/s, p99 98 ms | 57/s, p99 186 ms | 11/s, p99 984 ms | 5858/s, p99 0.3 ms |
| 4 KiB random read, 16 at a time | 53/s, p50 300 ms | 106/s, p50 194 ms | 21/s, p50 993 ms | 27119/s, p50 0.5 ms |
| 128 KiB sequential read, 4 at a time | 0.2 MiB/s | 0.4 MiB/s | 0.1 MiB/s | 272 MiB/s |
| 4 KiB random write, FUA, 1 at a time | 9.6/s, p50 100 ms | 4.9/s, p50 200 ms | 0.9/s, p50 1 s | 9.9/s, p50 100 ms |
| 4 KiB random write, FUA, 16 at a time | 9.7/s, p50 1.6 s | 4.9/s, p50 3.2 s | 1/s, p50 15 s | 9.9/s, p50 1.6 s |
| Attach after the fill | 28 s | 15 s | 75 s | 7.3 s |
| Attach after it was only read | 1.8 s | 1.8 s | 9 s | 1.4 s |
| Attach after FUA writes | 5.2 s | 2.6 s | 10 s | 2.1 s |
| Detach after reads, after FUA writes | 0.4 s, 3.1 s | 0.4 s, 1.2 s | 2.0 s, 3.1 s | 0.2 s, 1.6 s |
| Most memory of the daemon (RSS), during the loads | 24 MiB | 32 MiB | 28 MiB | 386 MiB |

These tables replace those that the [cost
section](../access-pattern-protection.md#costs) had since #952, which came from
an earlier script. Its client kept every buffer that it had read into, because
libnbd's Python binding does not free them. It held 12 GiB when it came to
`oblivious`, which was left with little page cache. That is probably why those
tables had 72 to 84 bytes read from the disk for each byte, and these 42 to 52.
The script also left the checkpoint of a load out of what that load had written.

## Power loss, kill and damage

These suites ran on `22f3db6`, whose product code is that of `7221e1e`:

- In the crash model, `container_volume_power_loss_gate_full` for all three
  layouts and `paced_container_volume_power_loss_gate_full`: every write and
  sync of a volume cut as a restart, as a power loss that loses all that was not
  synced, and as torn ones. At a steady pace, which of them a cut meets differs
  from run to run. `container_power_loss_gate_full` does the same to the
  container's own files, for `oblivious` at about 200 of some thousand writes
  and syncs in each run. 7 of 7 passed.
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
