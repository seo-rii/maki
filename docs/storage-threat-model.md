# What an observer can learn from a Maki volume

For a database on XFS and LVM, Maki encrypts the logical blocks beneath the
filesystem. A database file header, table definition or likely column value gives
an observer a guess about the plaintext. With a secret, randomly generated
32-byte key, the local AES-256-GCM-SIV provider gives the observer of the
backing no practical way to confirm that guess from the ciphertext alone.

## Which side of the device can the observer read?

| Access | What it reveals |
| --- | --- |
| One ordinary v2/v3 backing copy, or readable backing file descriptors | Ciphertext, volume UUID, geometry, provider and key identifiers, allocation and v3 discard maps, unit positions, stored lengths and write sequence numbers. The backing holds filesystem names and database contents inside encrypted blocks. |
| One [sealed backing](configuration.md#sealed-metadata) without the key | Public `MAKIMET1` marker, file names, lengths, segment and shard indices, physical extents and holes. These can reveal usage, discard support and approximate geometry. The volume UUID, exact geometry fields, maps and per-record unit and sequence fields are encrypted. |
| One backing copy in a [container](access-pattern-protection.md) without the key | Public `MAKICTR1` marker and one file of a coarse size class. Names, sizes, exact geometry, discard support and the space in use are hidden. |
| Several backing copies | Which slots and maps changed between copies. Rewriting identical plaintext with a fresh GCM-SIV nonce ordinarily changes the ciphertext too. A sequence number orders writes within the volume and does not give a wall-clock time. |
| Live physical storage I/O | Locations, sizes and times of requests that reach storage. Filesystem buffering, journal and checkpoint I/O affect how those events correspond to database operations. An observer with a table-to-block map or an event timeline can correlate the two. |
| Read access to the NBD export, device or LV | Plaintext logical blocks, including filesystem metadata. |
| A readable database file on the mounted filesystem | The file's plaintext through the normal I/O path. |
| Sufficient access to daemon or database memory | Live plaintext. Maki and a remote provider can also hold keys or credentials specific to their roles. |

Seeing a file descriptor number is different from holding a readable descriptor.
Linux checks access to another process's descriptor links, and opening the
underlying object can require additional permissions. Control the NBD socket,
device nodes, mount traversal, database files and process access at their
respective layers. Choose opaque key names when the identifiers themselves are
sensitive. [Linux proc_pid_fd(5)](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)

The daemon's default `secure-buffers` mode attempts to lock registered buffers.
Monitor `maki_secret_buffer_lock_failures_total` for allocations that continued
unlocked. A deployment that needs whole-process locking can select `all`,
measure its memlock requirement, and enable `require_secure_swap_policy`.
Protect database buffers, kernel and transport copies, swap and dumps at the
host and workload boundaries as well. [Memory protection](transport-memory.md).

## Provider and key choices

With `local-aes-gcm-siv`, each encryption draws a 12-byte nonce. The 16-byte
tag authenticates the payload along with the volume UUID, unit index, crypto
format version and compatibility ID. The provider returns plaintext after it
verifies the tag. Use the default `crypto.random_prefix_bytes = 0` for this
provider. A 32-character password can have far less entropy than 32 random
bytes. Generate an independent key per volume, keep key recovery material
under separate access and backup controls, and rotate a data key through
migration to a new volume. [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452.html#section-9)
and [key migration](key-rotation.md).

With `local-aes-xts`, equal 16-byte plaintext blocks encrypt equally at the same
block position with the same key and unit tweak. XTS provides no authentication
tag. A fixed-length, block-aligned random prefix leaves the following blocks
at the same positions across writes. For a remote provider, the service
receives plaintext on encryption. TLS authenticates the peer and protects the
connection. Attach probes exercise specific provider behavior. The algorithm
and the service's handling of plaintext both require independent assessment.
[Provider and prefix behavior](random-plaintext-prefix.md).

## Integrity and freshness

On ordinary v2/v3 backings, CRCs and redundant copies detect damage. Their
values can be recomputed without a secret. A valid GCM-SIV tag authenticates
one ciphertext in its context. A logical zero from a hole or discard has no
ciphertext tag to check. An older valid ciphertext from the same context, or an
earlier consistent image, can still pass the available checks. Including a
sequence in authenticated data would still allow an old sequence and ciphertext
to be restored together. In a container a page tag also covers holes and
discards, and it proves the page's place, not its age.

Sealed metadata authenticates each stored metadata frame in its path and
offset. Recovery can select a surviving copy or discard an uncommitted
journal tail under the ordinary recovery rules. A valid earlier frame at
the same location can still authenticate. Protect the live configuration,
logs and command output too. Authorized inspection displays decrypted fields.

For new Linux volumes, the experimental witness backing authenticates the
manifest and referenced pages, including the metadata that distinguishes
written data from holes and discards. The witness must survive a backing
restore independently. Its 1 GiB capacity limit counts logical backing pages
used by metadata, journal and slots. Size the experiment for all three. For
release and qualification evidence, see [rollback protection](rollback-protection.md)
and [project status](status.md).

## If the storage observer must not see the access pattern

Sealed metadata conceals allocation-map contents. Sparse extents and
reclaimed space can still reveal which regions are in use. A
[container](access-pattern-protection.md) hides the volume's structure and
use from someone who gets one copy of the disk, for the price of its full
size. Its `write-oblivious` layout also hides which data was written from
someone who compares several copies or watches every write, for twice the
space, and its `oblivious` layout which data is read from someone who watches
reads too, for about a hundred times the I/O. Times and amounts remain
observable, and in `write-oblivious` the places that are read, unless an attach
pays for more: a constant rate of I/O, used or not, and the whole
`write-oblivious` container in memory. [Which observer learns what, and what
it costs](access-pattern-protection.md#what-each-observer-learns). Increasing
the plaintext prefix affects none of these external observations.
