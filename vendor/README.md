# Pinned plaintext-erasure patches

Maki uses local patches of `serde_json` 1.0.157, `rustls` 0.23.46, `bytes`
1.12.2, `hyper` 1.11.1 and `tungstenite` 0.26.2. Their
published sources and licenses are retained here. `upstream.json` records the
published crate archive SHA-256 and every original file hash; the archive hashes
were checked against the pre-patch workspace lockfile. These patches change
buffer ownership, not the TLS wire protocol or JSON syntax.

`serde_json` erases its private string/number scratch before reuse and its full
allocation before growth or release. Integer128 scanning and error-message
formatting use the same ownership. Reading a message's trailing line and
column validates the guarded text once, so building an error stays linear in
the message length. Parsed values, borrowed input and messages
formatted by callers remain caller-owned. A caller-retained `Deserializer`
keeps its latest scratch until reuse or Drop; a visitor may still borrow it.
The optional `raw_value` path also guards reader accumulation, owned map/seed
storage, internal Value conversions, display/serialization temporaries and
abandoned storage during String-to-Box conversion. Guards survive parsing,
UTF-8, serializer and seed errors and normal unwinding. Borrowed raw input and
public `Box<RawValue>` outputs keep their upstream ownership. Passing an owned
String to an arbitrary visitor transfers cleanup responsibility at
`visit_string`; the library's own visitors immediately adopt it again.
The borrowed `&RawValue` seed also adopts owned text before rejecting it.
The `arbitrary_precision` path guards scanned number text, owned number-map
and seed storage, and internal number-visitor handoffs. Canonical float
comparisons use a stack buffer. Consuming a `Number` as a deserializer adopts its
owned string through conversion, errors and unwinding; borrowing a `Number` preserves its
original storage. Visitor-created public `Number` values keep their ordinary
Drop, including outputs discarded after a later trailing-input error.
The `float_roundtrip` lexical path guards 32-bit and 64-bit limb arrays,
including growth, removed limbs, clones, multiplication/Karatsuba temporaries,
result replacement and final full-capacity release. Float rounding behavior is
preserved. Maki's resolved configuration enables `raw_value`, which the witness
protocol uses to borrow its request payload; `arbitrary_precision` and
`float_roundtrip` stay disabled.

`rustls` erases consumed plaintext queues and deframer regions, including
obsolete compaction tails. Replacing or releasing these buffers erases their
full capacity, a released plaintext chunk in one pass. The queue of encoded
records for the transport (`sendable_tls`) holds only bytes written to the
socket as they are, so it is not erased. Inbound payload guards erase data on
errors and erase excluded ranges on truncation; encryption staging is guarded
through errors and growth.
Successful API transfers retain the receiving caller's ownership.

The 0.23.46 update imports the published upstream fixes for
[RUSTSEC-2026-0346](https://rustsec.org/advisories/RUSTSEC-2026-0346.html),
[RUSTSEC-2026-0347](https://rustsec.org/advisories/RUSTSEC-2026-0347.html),
[RUSTSEC-2026-0348](https://rustsec.org/advisories/RUSTSEC-2026-0348.html), and
[RUSTSEC-2026-0349](https://rustsec.org/advisories/RUSTSEC-2026-0349.html).
All seven source files with local plaintext-erasure edits retain those edits;
upstream handshake, record-limit, and decompression changes remain intact.

The certificate-distrust follow-up requires `rustls-webpki` 0.103.16 and
`webpki-roots` 1.0.10 for
[RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382.html) and
[RUSTSEC-2026-0381](https://rustsec.org/advisories/RUSTSEC-2026-0381.html).
The workspace and standalone vendor lockfiles resolve these fixed versions.
They also resolve `webpki-roots` 1.0.12, the newest root set when they were
last refreshed: a root that upstream drops carries no advisory, so
Dependabot proposes each new `webpki-roots` release for the workspace
lockfile, and the standalone lockfiles follow it (their hashes are recorded
in `patches.json`).
The optional `tungstenite` bundled-root feature uses the same 1.x root package;
Maki supplies its own WebSocket TLS connector and does not enable
`tokio-tungstenite`'s fallback bundled roots from the older 0.26 line.
These dependency-manifest changes are recorded in `patches.json`; the original
archive inventory and plaintext-erasure source patches remain intact.
The standalone `tungstenite` test graph also updates its registry `rustls`,
`crossbeam-epoch`, and `rand` dependencies and replaces a yanked `yoke-derive`
release. These test-only resolutions are separate from the workspace lockfile.

The workspace and standalone `hyper` lockfiles resolve Tokio 1.53.3, which
addresses the I/O-safety warning
[RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386.html).
The standalone lockfile hash is recorded in `patches.json`; the vendored
plaintext-erasure source patches are unchanged.

The standalone `hyper` and `tungstenite` test graphs use `env_logger` 0.11.11
instead of logger versions that depend on unmaintained `humantime`
([RUSTSEC-2026-0542](https://rustsec.org/advisories/RUSTSEC-2026-0542.html)).
Hyper keeps the upstream `pretty_env_logger` dependency name as an alias for
`env_logger`, whose `try_init` API its tests already use. Tungstenite's lockfile
also updates the Serde and procedural-macro dependencies required by the new
logger's timestamp dependency. These changes affect standalone vendor tests;
the workspace lockfile, production logging and plaintext-erasure code are
unchanged. The manifest and lockfile hashes are recorded in `patches.json`.

The unbuffered TLS 1.3 regression tests lower the record limit and send the
bytes returned by `WriteTraffic::encrypt` directly to a peer. They verify that
an automatic KeyUpdate precedes application data in the same output, including
a retry after an insufficient-buffer error. The queued KeyUpdate contributes
to the required buffer size; the retry preserves the wire order. These tests
retain upstream record encryption and output behavior.

`common_state.rs`, `conn.rs`, `client/client_conn.rs` and `error.rs` also carry
the TLS 1.2 record-limit fix of upstream 0.23.47. In 0.23.46, a TLS 1.2
connection whose traffic keys had encrypted as many records as the cipher
suite's confidentiality limit allows (2^24 for AES-GCM) queued a
`close_notify` and then reported the refused write, and every later one, as
written although none of it was encrypted. As in 0.23.47, that write now
fails with `Error::EncryptError` inside an `io::Error` and sends none of its
bytes, and every later write fails the same way; Maki's transports classify
it as a lost connection, not an endpoint failure. The rest of 0.23.47 changes
the QUIC handshake and a TLS 1.3 server's handling of `EndOfEarlyData`; Maki
uses neither QUIC nor early data, and that part is not taken. The tests in
`conn/maki_tls12_record_limit_tests.rs` lower the limit of every TLS 1.2 suite
and verify the refusal, the `close_notify` and a write that would cross the
limit.

`bytes` erases discarded exclusive `BytesMut` regions and retired backing
allocations, including growth and compaction. Shared backing storage is erased
before its last owner releases it. Live immutable `Bytes` aliases keep their
contents; wiping them would invalidate other users. Static slices and arbitrary
`Bytes::from_owner` owners keep their original ownership contract. Unsafe
`BytesMut::set_len` retains its documented no-write behavior and requires the
caller to manage initialized and discarded data. Ordinary `Vec` output transfers
remain caller-owned. The patch is unconditional, including transitive users.

The 1.12.2 update keeps every local erasure edit and takes the upstream
fixes: `Chain::chunks_vectored` no longer lists the second buffer's slices
after a first buffer that exposed only part of its bytes, which a vectored
write would have sent out of order; `try_get_int` and `try_get_int_le` sign
extend; and `Bytes::truncate(0)` releases its reference at once, so the last
owner's allocation is erased then rather than when the empty view is dropped.
Its new `BytesMut` write paths (`extend` of a Vec-backed buffer through
`Vec::extend`, the `put_u8` fast path, the cold `put` reuse path) write only
into capacity already reserved and grow through the erasing `reserve`; the
erasure regressions cover both the truncation and the growth of `extend`.

`hyper` uses the patched mutable backing for its HTTP/1 serialized headers,
trailers and flattened body queue. Consuming output, compacting the cursor and
reusing storage erase discarded bytes. `tungstenite` guards its output queue,
fragment collectors, masked formatting temporaries and handshake read/write
storage before they can contain payload data. Their growth and error paths
erase retired allocations. Public message/HTTP values remain caller-owned.
Like hyper, tungstenite's frame reader reads into its buffer's spare capacity
and keeps only the reported byte count. That capacity is zero-filled once per
allocation instead of being zero-filled and wiped again on every read, which
made each read rewrite whatever capacity a large frame left behind.

Hyper's HTTP/1 body decoder also retains typed parse-error provenance for
invalid chunk sizes, delimiters, extensions and trailers. These errors keep
their original I/O kind and owned diagnostic beneath a `hyper::Error` whose
`is_parse()` returns true; formatted trailer diagnostics retain their erasure
owner. Maki uses the type to refuse retries of malformed HTTP responses without
matching error text. Underlying transport I/O and incomplete bodies retain
their original error types and retry policy. The decoder's accepted wire
syntax is unchanged.

HTTP/2's h2/tokio-util frame storage and tonic's gRPC encode/decode buffers use
the patched `BytesMut`/`Bytes` backing. They do not require a separate protocol
fork. These guarantees cover those byte allocations, not every container,
header table, optional compressor or caller-supplied body type in a transport.
Hyper's HTTP/2 upgraded-tunnel send queue also uses the patched mutable owner.
The owner exists before copying, erases consumed prefixes, and wipes its full
backing on failed send, queued cancellation, unwinding or final release. Maki
does not currently use upgraded tunnels; this coverage preserves their existing
flow-control and wire behavior without enabling them in a provider.

The test-only `maki-test-allocator` observes initialized live allocations just
before release. It initializes spare capacity so observation is defined, stores
watch metadata in fixed thread-local records, and never reads freed memory.
It is not used as a production allocator. `test-ca` contains public upstream
test certificates and keys, with additional `rustls/src/testdata`, message
corpus and RFC 9180 fixtures,
from the exact rustls source commit recorded in
`test-ca-provenance.json`; these are fixtures, not deployed credentials.

The ownership guarantee covers these libraries' application-data heap buffers.
Stack/register copies made by parsing or cryptographic code, caller-owned
buffers and kernel buffers are separate owners. Compiler-created copies of
inline values or moved temporaries are outside
allocation-owner tracking. Shared immutable views retain
their allocation until the last owner releases it. Process termination that
skips destructors cannot provide
normal Drop cleanup. Page locking and total memory bounds remain separate.

To update a patched library, start from the new published archive, verify its
checksum, reapply and review each ownership change, and rerun the erasure
regressions and protocol tests before changing the pinned version. Inspect new
features and new allocation/clear/consume/shrink paths; an unchanged public API
does not prove the same internal lifetimes. Update the upstream inventory and
patch manifest together. `python3 -B scripts/vendor_upstream.py` downloads each
package's recorded archive from crates.io (or reads `--archives <directory>`),
requires its `crate_sha256`, requires every file of the archive to be recorded
with its hash as an upstream or a patched file, and prints the package's patch,
a diff from the archive to `vendor/<package>` (`--patch <package>`, or
`--write-patches <directory>` for every package). A rebase can start from that
patch, and an update can be reviewed as the difference of the old and the new
patch. It needs the network and CI does not run it. The dependency contract
(`scripts/check_vendor_erasure.py`) also compares each patched package's
Cargo features, resolved with every workspace feature enabled, with its reviewed
feature list; enabling any other feature, directly, through a dependency or
through an optional workspace feature, fails until that feature's paths are
reviewed and added. CI runs the dependency contract and the explicit vendor
tests because these packages are excluded from workspace membership.

Project documentation links are checked separately from preserved archive
references. An original document with a matching SHA-256 in `upstream.json` may
link to a package-local source file omitted from that published crate, such as
hyper's `CONTRIBUTING.md`. The checker does not rewrite the archive or exempt
modified vendor documents, this guide, or missing packaged files/directories.
Nonignored new Markdown files are also checked before they are git-staged.
