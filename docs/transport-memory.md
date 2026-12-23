# Remote crypto buffer lifetime

`SecretBuffer` erases its allocation before releasing its optional page lock.
Remote serialization can create other representations of the same plaintext.
The `secure-buffers` setting covers registered buffers, and does not prove that
every transport allocation is locked or erased. Logical request budgets also
do not measure total resident memory.

## HTTP decoded payloads

HTTP response payloads are decoded into an exactly sized
`SecretBuffer`. The guard exists before the first Base64, Base64URL, or
hex byte is written, and the fixed allocation cannot reallocate while decoding.
A malformed symbol therefore erases partial output before returning the error;
successful extraction moves the same guard into the provider result. Dropping a
partly built batch also erases payloads decoded before a later item fails.
Streamed HTTP chunks first attempt a unique ownership transfer. A unique
allocation, including a sliced view's full backing capacity, becomes a
page-lock-capable `SecretBuffer` before copying or size rejection. The first
chunk reuses that allocation when its capacity fits `max_response_bytes` and,
for a body with a Content-Length, holds that whole length. Later chunks and
backing allocations larger than the limit copy into bounded guarded storage,
then erase the source owner. A Content-Length, once checked against
`max_response_bytes`, sizes that storage once at the declared length, which is
then reserved (and page-locked, when enabled) before the bytes arrive; a
chunked body's storage doubles as it grows. Shared chunks preserve surviving
aliases and copy into guarded storage; their library backing is erased on its
final release. An empty response allocates no aggregate buffer.
After a per-item or batch JSON response has been parsed into its owned guarded
tree of selected values, the original guarded HTTP body is dropped before
payload decoding starts. This shortens the overlap between the wire
representation and decoded outputs; the tree still holds its encoded strings
until extraction finishes. A `type = "text"` response is decoded straight from
the guarded HTTP body, which is erased once its payload has been decoded or
refused.

Focused allocation regressions observe the selected output immediately before
deallocation and show that malformed Base64 and hex inputs no longer release a
partial plaintext prefix. Response growth allocates a new guarded owner, copies
into it, wipes the replaced owner, then swaps.
`maki-crypto-http/tests/review_response_preallocation.rs` checks that an 8 MiB
body with a Content-Length is received into one allocation; doubling from the
first chunk had made four of at least 1 MiB.

HTTP JSON requests use a mapping plan whose scalar leaves borrow payloads,
compatibility identifiers and UUIDs from the input context. The plan owns only
object keys and structural storage; it does not build a `serde_json::Value`
request document or an owned base64/hex payload string. Dynamic JSON pointers
retain their sequential replacement rules, decoded key ordering and batch
insertion order. Owned decoded keys are erased on replacement, error and drop.

A `type = "text"` request is the encoded payload alone, written once into a
fixed `SecretBuffer` of its exact length.

A counting pass streams the same borrowed plan without allocating encoded
output. Checked arithmetic rejects overflow and capacities beyond the
addressable range. A second pass writes directly into a fixed `SecretBuffer`,
with the optional page lock acquired before its first byte is written.
Partial writer errors and cancellation erase the completed output owner.
HTTP has no separate request-size limit; the response limit does not cap
request serialization. Base64 formatter and hex encoder stack scratch remain
outside the heap-owner erasure guarantee.

The public `PayloadEncoding::encode` convenience API still returns a
caller-owned `String`. Its hex implementation preallocates the complete output
and writes digits without intermediate strings or growth. Provider requests
use borrowed serialization instead of that convenience API.

Resolved header and query values are erased when their operation specification
is dropped. Header values are guarded while the specification is assembled, so
a later mapping error also erases values already resolved. Credential bytes are
validated as UTF-8 by borrowing the key-source buffer rather than copying it to
an intermediate vector. Credential templates compute and reserve the checked final
size before copying secret fragments into a zeroizing owner. Suffixes and repeated
placeholders therefore cannot release unguarded intermediate allocations during
string growth; invalid header values also erase the completed buffer. The combined
mTLS certificate/private-key PEM is
guarded during construction and erased when its TLS specification is dropped,
including construction and client-builder errors.
The TLS-file reader owns erasure before its first read, so an I/O error after
reading a combined PEM prefix also erases that buffer before returning.

Maki-owned payloads, serialized request bodies, streamed response buffers and
decoded outputs use page-lock-capable `SecretBuffer`s. Fixed-capacity allocation
locks the whole allocation before plaintext is appended, when locking is
enabled and succeeds. Response growth acquires a new guarded allocation before
copying, then erases and releases the old owner. `Bytes::from_owner` retains the
request-body guard until the last HTTP body clone is released. Raw decryption
responses transfer their owner directly to the caller.

Response JSON is deserialized directly into a guarded tree that keeps only
what the response mapping reads: the payload string and echoed unit index at
their configured pointers, the objects and arrays on the way to them, and for
a batch at most as many elements as were requested (later elements are only
counted). Every kept string and object key is copied into a `SecretBuffer`
allocated before its first byte is written, with page locking when enabled and
successful. Both per-item and batched responses use that tree. Every other
string, key, number and container is validated exactly like a kept one
(syntax, UTF-8, number range and the recursion limit) but never copied out of
the guarded wire body. A body of many small values therefore cannot multiply
its size in memory: kept strings never exceed the body, and the structure adds
a fixed amount per configured pointer and requested batch element. Dropping an
incomplete object or array after a syntax error erases its completed kept
strings and keys; duplicate values are erased as they are replaced. A
repeated key is matched against its configured pointer token and never copied
again. Each new guarded allocation is a page lock, so a replaced value gives
its erased strings and keys back to the parse, and a later kept string or key
is written into one of those that holds it: a body that repeats a selected
member as often as `max_response_bytes` allows, with or without other values
in between, costs no lock per repeat. A new allocation is made only for a
string longer than every one given back, and each still comes from a distinct
string of the body. The tree also owns cleanup after success, response-contract
errors and unwinding, rather than relying on a wipe after parsing completes.
JSON pointer lookup along the configured pointers, duplicate last-value-wins
behavior, number validation and recursion limits are unchanged.

Request mapping keys, credential-value strings and combined identity PEMs still
have zeroizing ownership without per-allocation page locks. The HTTP provider
splits a combined identity PEM itself and erases a decoded private key that
rustls does not take; it releases and erases the identity PEM once its client
is built, while rustls keeps the decoded key in the client's configuration for
the life of the provider. Plain source configuration strings, the PEM decoder's
scratch buffer and copies made inside reqwest, hyper, rustls or the kernel
remain separate owners. The pinned parser and TLS patches described below
extend erasure to their application-data heap buffers, including unfinished
escaped strings rejected before the visitor sees them. Admission does not
account for simultaneous decoded, encoded and library copies. MAKI-015 and
the total-memory
work in MAKI-032 therefore remain open.

The 2026-10-07 response-tree regressions first observed unzeroized deallocation
of completed strings in malformed JSON and of duplicate keys and values through
the real per-item response parser. They now require those allocations to be
erased, together with successful response trees and a batch's earlier decoded
payloads when a later item fails. Since the parser keeps only selected values,
they place the sensitive strings and keys on configured pointers and also
require unselected ones never to be copied. Focused checks cover response
key/value page locks, JSON pointer compatibility with the complete document,
malformed UTF-8 and recursion limits inside skipped values.
`maki-crypto-http/tests/review_response_memory.rs` bounds the peak heap of one
response within the default cap to three times its body size, which covers
the guarded body (and, for a chunked body, its growth while chunks arrive); a
body of empty arrays previously held 43 times its size as tree nodes.

Linux page-lifetime tests verify that spare-capacity pages remain locked, that
shared-page owners retain their locks, and that memory is erased before
deallocation. The local run of 2026-09-20 is recorded in
[local validation runs](qualification/local-validation-runs-2026-09.md#transport-memory-2026-09-12-and-2026-09-20).

## WebSocket requests

Request serialization borrows input units and streams base64 and JSON directly
into fixed `SecretBuffer` storage. It does not create the former intermediate
request JSON tree or owned base64 strings. A counting pass uses the same
serializer to enforce the frame limit, checked arithmetic and addressable
buffer capacity before allocating the output. It writes each payload as an
empty string and adds the payload's base64 length by checked arithmetic, which
is exact because the base64 alphabet needs no JSON escaping, so the payloads
are encoded once per attempt, not twice. A second pass cannot grow the
buffer and refuses a length other than the counted one; partial errors erase
anything already written.

The encoded allocation remains owned through the WebSocket message queue and
`Bytes`/`Message` clones. Its last owner erases the buffer before releasing its
optional page lock. Cancellation before connecting also drops the owner. The
existing wire order, escaping and payload encoding are preserved.

Cancelling a multiplexed request removes its reply entry and clears its queued
frame owner immediately. Its connection stops admitting new requests, while
existing callers retain it until they finish; the final owner retires the
socket and reader/writer task. A late response to the cancelled request is
discarded through the guarded response path. A frame already handed to the
socket writer may finish while live siblings keep that connection; its framing
buffers retain their existing consumption/Drop cleanup. Cancelling the final
caller aborts that writer immediately. New callers can use a replacement while
the old connection drains, without resending any retry-unsafe request.

This protects Maki's owned request storage. Stack serializer/base64 scratch
remains outside this guarantee. Tungstenite's internal output/framing copies
have separate guarded owners described below.
Incoming response ownership is described below. The final request unit passed all
35 WebSocket package tests and strict Clippy on 2026-09-12, including actual
request cancellation, rejection before output allocation, partial writer
failure, exact wire compatibility and final clone ownership.

## WebSocket decoded responses

Base64 output is decoded directly into an exactly sized `SecretBuffer`, with
the guard installed before any plaintext is written. Invalid base64 erases
partially decoded output. If a later response item has a wrong unit, missing
data, or invalid encoding, the earlier decoded items are also erased.
Successful decryption transfers these guards to the caller without copying;
encryption transfers the known ciphertext into ordinary output vectors.

The decoded-output guard is separate from the incoming JSON and frame owners
described below. Library-private copies remain outside both guarantees.
MAKI-015 and the total-memory work in MAKI-032 remain open.

The `decoded_response_tests` unit suite observes initialized allocations
immediately before deallocation, including partial decoder output and a later
item failure. It also checks canonical padding, exact output lengths, invalid
alphabet and trailing bits. These tests do not inspect freed memory or claim
to observe library-private copies. The complete WebSocket package passed
28 tests and all-targets strict Clippy on 2026-09-12; exact logs are recorded
in the [readiness review](qualification/historical-reviews/production-readiness-review-2026-09-08.md).

## WebSocket incoming responses

The reader takes ownership of every received message payload, whatever its
kind, before deciding by that kind. When `Bytes` proves the allocation unique,
it transfers that allocation into `SecretBuffer`; otherwise it copies into an
already guarded buffer without modifying the shared source. A refused binary
frame therefore also drops the owned guard. Taking ownership does not scan the
bytes: only text frames are parsed, tungstenite has validated their UTF-8, and
the parser's own check refuses, never panics on, a payload that is not.
Frames rejected inside tungstenite before reaching the reader remain outside
the provider guard; their library-owned backing is separately erased by the
framing patches described below.
The frame parser consumes this guard and releases the original frame before
returning the fully owned response tree or a syntax error. Routing, probe
envelope validation and payload decoding therefore retain the tree without
also retaining the provider's source frame. A shared library source keeps its
own lifetime; releasing the provider copy does not modify surviving aliases.

The private response tree keeps only what the response handling reads: the
numeric `id`, the `error` object's `class` and `reason` strings, and the
`unit` and `data` of each response item. Items are kept up to the largest item
count among the requests registered on that connection generation when the
frame arrives; later items are only counted. A request registers before it is
sent, so no response that could be delivered loses an item, and a longer array
still fails the existing count check. Every other string, key, number and
container, including error message text and unknown fields, is validated like
a kept one (syntax, UTF-8, number range and the recursion limit) but never
copied out of the guarded frame. A frame of many small values therefore cannot
multiply its size in memory: kept strings never exceed the frame, and the
structure adds a fixed amount per kept item.

Every kept string is stored in `SecretBuffer`. Borrowed strings copy directly
into guarded storage; owned strings transfer their allocation, and an owned
string nothing reads is adopted and erased at once. Object keys are not kept:
a key the response handling reads is one of the protocol's constant member
names, so it is matched where it lies in the guarded frame and each object
keeps its read members in fixed fields (an owned key handed over by a
deserializer is still adopted and erased at once). Dropping malformed partial
trees, overwritten duplicate values, stale responses or responses to
cancelled receivers erases these owners. Debug output is
redacted. Ordinary object lookups still select the last duplicate value; an
overwritten value gives its erased strings back to the parse, and a later
kept string is written into one of those that holds it, so a frame that
repeats a read member, with or without other values in between, costs no new
page lock per repeat.
Negative self-test errors retain their stricter known field uniqueness and
type checks without a second parse or remote strings in type-error messages.
JSON syntax, recursion and frame limits are unchanged.

Allocation tests inspect initialized bytes immediately before deallocation,
including unique sliced payloads whose original prefix and suffix become
spare capacity. Drop erases the adopted vector's full capacity. Optional page
locking covers the entire allocation, including pages of spare capacity.
Shared source owners and tungstenite read/framing buffers retain
library-controlled lifetimes, with backing erasure described below. The pinned
parser patch separately erases its
private escape-decoding scratch. These changes do not close MAKI-015 or
MAKI-032.

The incoming-response unit adds 14 focused regressions. The complete
WebSocket package passed 49 tests and all-targets strict Clippy on 2026-09-12.
Since the parser keeps only what is read, the erasure regressions place their
sensitive strings on read fields (item data, error reason) and also require
unread strings and keys, and the read keys, never to be copied.
`maki-crypto-websocket/tests/review_response_memory.rs` bounds the peak heap of
one response within the default frame cap to three times the frame; a frame of
small values previously held 43 times its size as tree nodes.
`maki-crypto-websocket/tests/review_pong_backlog.rs` bounds what pings from a
peer that never reads its socket add to the heap: tungstenite's output buffer,
which took one pong per ping once the socket stopped taking bytes, is limited
to one request frame and its 128 KiB write buffer (unlimited, 48 MiB of pings
grew the heap by 84 MB).

## gRPC provider-owned messages

The provider uses private protobuf items backed by `SecretBuffer` that erase
their full data capacity on Drop, `Message::clear`, and replacement of the
singular bytes field. The
replacement path erases the old value before validating or reserving space
for new data, and copies directly from the decoder input. A replacement that
fits is written into the same allocation, so a field repeated as often as the
message limit allows costs no new page lock per repeat; a larger one replaces
the allocation, whose drop erases all of it, and a malformed one releases it. Each child
owns this protection even when decoding fails before it joins its parent.

Request size rejection, response count/unit rejection, and cancellation also
drop these owners. Successful decryption transfers the allocation into
`SecretBuffer` without copying; successful encryption transfers ciphertext
to the caller. Private Debug output redacts bytes. Public `CryptoItem`,
`CryptoBatchRequest`, and `CryptoBatchResponse` retain their existing API and
wire encoding; external callers using those public structs are responsible
for their own allocation lifetime.

The response decoder knows how many items the request carried and refuses the
first item beyond that count before decoding it, as a receive-contract error
charged to the endpoint; items already decoded are erased with the rejected
response. An empty item is two bytes on the wire but a whole guarded item in
memory, so collecting every item a message within `max_message_bytes` can
carry before the count check held up to 49 times the message in heap.
Unknown fields were, and still are, skipped without allocating. A response
with fewer items, or an item echoing the wrong unit, still fails the existing
checks after decoding.
`maki-crypto-grpc/tests/review_response_memory.rs` bounds the peak heap of one
response within the default message cap to three times the message; it now
measures about 1.3 times, which is tonic's message buffer and its growth.

The private item is page-lock-capable before its first decoded byte is written,
and retains that owner through rejection, cancellation and successful transfer.
Tonic's encoded/decoded buffers and HTTP framing buffers remain separate
allocations. The pinned TLS patch separately erases rustls-owned plaintext.
These changes do not establish complete transport zeroization, page locking, or
a total resident-memory cap.

Fourteen focused regressions cover full-capacity deallocation, duplicate and
malformed fields, partial nested decoding, public wire compatibility, actual
tonic encoding and cancellation before encoding or while awaiting trailers,
and real loopback RPC rejection/success. The local runs of 2026-09-12 and
2026-09-20 are recorded in
[local validation runs](qualification/local-validation-runs-2026-09.md#transport-memory-2026-09-12-and-2026-09-20).

## Local providers and key material

The local providers produce plaintext only inside guarded buffers (R4-002).
`local-aes-gcm-siv` copies the ciphertext body into a `SecretBuffer` that is
page-locked (when enabled) *before* decryption and decrypts it in place with
the detached-tag AEAD API; on an authentication failure the cipher re-encrypts
the buffer and the buffer is zeroized when dropped. Encryption copies the
caller's plaintext into a guarded working buffer and encrypts in place, so no
unlocked copy of the plaintext exists at any point. `local-aes-xts` follows
the same pattern. The earlier implementation used the allocating AEAD API,
which decrypted into an ordinary vector and wrapped it afterwards.

The encryption working buffer (the GCM-SIV frame, the XTS working copy) holds
secret bytes for one cipher pass only, and the ciphertext is copied out of it.
Each provider keeps these buffers in a `maki_crypto::secret::ScratchPool`: a
buffer is erased when its unit is done and handed to the next unit, so a warm
provider makes no `mlock`/`munlock` call, and takes no process-wide page-lock
registry lock, per encrypted unit. Only buffers whose lock succeeded are kept,
at most one per available CPU (64 at most) for each provider, so they add up to
that many frames of locked memory while idle; they are unlocked when the
provider is dropped. A buffer whose lock failed is dropped as before, so the
next unit tries again. Decryption output and the engine's own plaintext buffers
outlive the provider call and are still locked and unlocked one by one;
`maki_crypto::secret::page_lock_attempts()` counts every lock attempted, and
`review_scratch_page_locks.rs` (maki-crypto-local) requires a warm provider's
encryption to attempt none.

Before an encrypt result is accepted, the caller searches it for its own
plaintext (`CheckedProvider`, each `EndpointSet` endpoint and the self-test).
The search is two-way string matching: it allocates nothing, and its only
plaintext-dependent state is a few positions in registers or on the stack.
When the result is at most 256 bytes longer than the plaintext (a unit-sized
ciphertext, or one framed by a nonce and a tag), the first 16 plaintext bytes
are first compared at each possible offset, and the search runs only if one
matches; it keeps no state either, and spares a real ciphertext the search's
two passes over the whole unit. The earlier search built a failure table of one
machine word per plaintext byte in an ordinary vector, which was not
page-locked, was freed without erasure and, for a unit whose bytes take two
values (an allocation bitmap), reproduced the plaintext. `review_plaintext_scan_memory.rs` (maki-crypto) requires an accepted
result to be checked without a heap allocation and no check, accepted or
refused, to free an unerased block.

Key files (`file`, systemd `credential`) are read directly into a guarded
buffer and hex-decoded into another; `env` keys are copied out of the
environment string, which is then erased (the environment block itself is
outside the daemon's control and is a development-only source).
`maki_crypto::secret::unguarded_wraps()` counts buffers that were wrapped
after the fact; `review_r4_guarded_buffers.rs` requires it to stay constant
through encryption, decryption, key loading and the attach self-test and
conformance suite, which build their probe units in guarded buffers too.

The cipher objects holding the expanded AES key schedules (`Aes256GcmSiv`,
the XTS pair of `Aes256` instances) live in a `maki_crypto::SecretBox`: a heap
allocation that is page-locked under `secure-buffers` before the cipher is
moved into it and stays locked until the cipher has been dropped and the
allocation erased. The box zeroizes every byte of the allocation itself after
the cipher's own `Drop` (which, with the AES crate's `zeroize` feature, erases
the schedule too), so the erasure does not depend on a crate feature; it also
erases the staging copy the move leaves behind. Lock failures are counted with
every other `SecretBuffer` failure. `AesGcmSivProvider::key_schedule_locked()`
and `AesXtsProvider::key_schedule_locked()` report the state;
`key_schedules_are_page_locked_under_secure_buffers` requires it, and
`review_key_schedule_erasure.rs` requires each provider's cipher block to be
all zeros when it is freed.

**Residual.** Temporaries the cipher crates create on the stack while
expanding the key, and stack or register state during encryption and the
plaintext search, are outside the page-lock claim; `memory_lock_mode = "all"`
(`mlockall`) or the secure-swap policy covers them.

## Parser and TLS library-owned copies

Maki pins local patches of `serde_json` 1.0.157 and `rustls` 0.23.46 through
workspace dependency overrides. All HTTP and WebSocket JSON parsing, and all
rustls-based HTTP, WebSocket and gRPC TLS connections resolve to these patched
sources. The [vendor guide](../vendor/README.md) records the covered owners and
upgrade procedure. Published archive checksums record the original sources;
source inventories, patch hashes, resolved dependency paths and each patched
library's Cargo features, resolved with every workspace feature enabled, are
checked in CI. Silently replacing a patch, resolving a second library version
or enabling a feature outside the reviewed list, even only through an optional
workspace feature, fails the contract.

The JSON parser's escaped-string scratch, reader scratch, integer128 scanning
and formatted error-message heap buffers erase removed bytes before reuse.
Growth creates a guarded replacement before copying and wipes the old full
allocation before release. Drop also wipes the full capacity, including an
unfinished escape that never reaches a visitor. Valid JSON escapes, Unicode
surrogates, duplicate keys, error text and locations retain upstream behavior.
The optional `raw_value` path guards reader accumulation, owned map and seed
storage, internal conversions to/from `Value`, display/serialization
temporaries and discarded source storage during String-to-Box conversion.
Growth and error cleanup retain the guard, including invalid UTF-8, partially
serialized output and a seed that rejects its deserializer before consuming
it. Borrowed raw slices and public returned `Box<RawValue>` keep their original
ownership. An arbitrary visitor receives ownership when its `visit_string`
callback is invoked; its subsequent cleanup is the caller's responsibility.
The parser's own conversion visitors immediately adopt that String again;
the borrowed `&RawValue` seed adopts it before rejecting text it cannot borrow.
Owned-string and enum callbacks retain upstream behavior.

The `arbitrary_precision` path also guards scanned number text, owned number-map
and seed storage, and the library's internal number visitor. Canonical float
comparisons use a stack buffer. Consuming a `Number` as a deserializer adopts its
string allocation through scalar conversion, type/parse errors and unwinding. A borrowed `Number`
keeps its original allocation and guards only additional internal copies.
Visitor-created public `Number` values retain their ordinary ownership and Drop,
including parsed outputs discarded by a later trailing-input error. This is the
same ownership boundary as other public parsed values.

The `float_roundtrip` lexical path guards its 32-bit and 64-bit limb arrays.
Growth copies directly into a guarded replacement and erases the old full
allocation. Removed limbs, cloned arrays, multiplication and Karatsuba
temporaries, replaced results and final Drop retain this protection. Float
results remain ordinary scalar values with the upstream rounding behavior.
Maki's resolved configuration enables `raw_value`, which the witness protocol
uses to borrow its request payload, and neither `arbitrary_precision` nor
`float_roundtrip`. This protection covers owned heap arrays; stack arithmetic
and compiler temporaries remain outside the allocation guards.

The convenience `from_slice`/`from_str` functions drop their parser before
returning. A caller that keeps a `Deserializer` alive retains its latest
scratch until reuse or Drop; a visitor can borrow that scratch during parsing.

TLS plaintext queues erase consumed bytes immediately and wipe a chunk’s full
allocation in one pass when they release it. The outbound record queue keeps
encoded bytes as they will be written to the socket. These include encrypted
records and cleartext TLS control records such as ClientHello, alerts sent
before encryption starts, and ChangeCipherSpec. The queue releases those
encoded bytes without wiping them. Deframer compaction erases obsolete tails;
growth and shrink copy into a replacement and erase the retired allocation.
Encryption staging and owned record payloads retain guards through errors and
unwinding. Inbound borrowed payloads erase data on decryption errors, and
truncation or range extraction erases excluded bytes. Successful transfers to
API callers retain the caller's buffer ownership. These changes apply to both
the ring and aws-lc providers without changing their cryptographic algorithms.

Allocation regressions observe initialized storage immediately before release,
and inspect still-live tails after consumption/reuse. The observer initializes
spare capacity and never reads freed storage. Existing upstream JSON and TLS
unit tests and Maki's local HTTPS/WSS/gRPC TLS and mTLS tests provide protocol
compatibility checks. This is local evidence, not a new external campaign.

This covers library-owned application-data heap copies in these two patches.
It does not establish complete process-wide plaintext erasure. The additional
framing patches below cover hyper/h2, tungstenite and tonic byte storage;
shared source buffers and caller-owned parsed values or output remain
independent.
Parser/crypto stack and registers, kernel buffers, and process termination
that skips destructors also remain outside normal heap-owner cleanup. No
production global allocator is installed. Wiping only on allocator release
would miss stale plaintext in live reused framing buffers. These patches do
not page-lock library buffers or establish a total resident-memory cap, so
MAKI-015 and the total-memory work in MAKI-032 remain open.

## Transport framing copies

The pinned `bytes` 1.12.2 patch extends allocation cleanup to library-owned
framing storage shared by hyper, h2, tokio-util, tonic and tungstenite. Mutable
buffers erase discarded exclusive ranges before clear, truncate, consumption
and reuse. Growth copies live bytes into a new allocation, then erases the
retired storage. Compaction erases obsolete tails; split operations preserve
transferred views. Drop erases mutable views and the complete backing allocation
before its last owner releases it.
Growing storage temporarily keeps both allocations alive and copies the
retained bytes; these patches do not impose a peak-memory budget.

Immutable `Bytes` clones and slices can overlap. Their backing allocation must
remain intact while another owner is alive; it is erased on final release.
This may retain stale bytes for the lifetime of a surviving shared response.
Static data and `Bytes::from_owner` retain their original owner contract. The
unsafe `BytesMut::set_len` API still performs no writes, as documented upstream;
callers using it to discard data are responsible for that lifetime. Successful
conversion into ordinary `Vec` output transfers the visible data to its caller.
These distinctions prevent a wipe from corrupting an unrelated live message.

The pinned `hyper` 1.11.1 patch uses this mutable backing for HTTP/1's serialized
header/trailer buffer and flattened output body queue. Output consumption and
cursor compaction erase discarded ranges. Header unfolding and internal error
formatting also retain cleanup owners. HTTP/1 input is already `BytesMut`;
HTTP/2 frame input/output and tonic's encoded/decoded protobuf buffers use the
same patched backing. HTTP/2 upgraded tunnels now use it for their owned
send queue too, replacing the separate boxed cursor. The owner exists before
copying and survives queued cancellation, failed sends and unwinding; consuming
data erases its exclusive prefix and final release wipes the entire backing.
Maki providers do not enable upgraded tunnels. The gRPC provider's decoded
fields retain their existing `SecretBuffer` ownership.

The pinned `tungstenite` 0.26.2 patch guards its output queue, fragmented message
collectors, masked-formatting temporaries and handshake read/write buffers.
Guards exist before copying and survive growth, rejection, partial writes,
cancellation and Drop. Incoming frame allocations use patched `BytesMut`;
returned messages and shared frame views preserve caller ownership and wire
contents. The frame reader reads directly into that buffer's spare capacity,
zero-filled once per allocation, and keeps only the byte count the stream
reports, so a read no longer rewrites the capacity a large frame left behind.
Maki's TCP and TLS streams write exactly the reported bytes. Anything a
non-conforming stream writes beyond them stays in that library-owned spare
capacity until a later read overwrites it or the allocation is erased on
growth, compaction or release.

These changes cover application-data byte allocations on Maki's active framing
paths. Public HTTP header/URI values, arbitrary user-supplied body buffers,
optional compression libraries remain outside this coverage. Application-owned
results, stack/register and kernel copies still have separate lifetimes.
Allocation guards do not track compiler-created copies of inline values or
moved temporaries.
The patches do not add page locks
or a total resident-memory bound. Wiping a shared allocation on every clone
Drop, or installing an allocator that only wipes on free, cannot safely provide
immediate erasure of all live copies. The [vendor guide](../vendor/README.md)
records the pinned owners and maintenance requirements.

## Further copy reduction options

HTTP chunk adoption, borrowed HTTP request serialization and early release of
the original HTTP/WebSocket response bodies are implemented above. These
changes remove avoidable copies and shorten overlapping ownership while
preserving the wire contract. They do not account for every process allocation.

The daemon already uses `Engine::read_secret` through nbdkit's `pread`; replacing
the convenience `Engine::read` API is not needed for that path. The final copy
into nbdkit's caller-owned output remains outside `SecretBuffer` ownership.
Likewise, caller-owned transport values and stack/kernel copies cannot all
be erased by provider-owned buffers or the library patches. Process memory
locking, core-dump suppression and the
secure-swap policy mitigate disk exposure of residual copies; they do not erase
those copies or establish a total memory bound. On Linux the existing
`memory_lock_mode = "all"` uses `mlockall(MCL_CURRENT | MCL_FUTURE)` and refuses
attach if that call fails. It covers process mappings without adding locks to
each library's allocation; `secure-buffers` instead locks registered owners on
a best-effort basis. Neither mode imposes a total RSS bound. A deployment cgroup
memory ceiling and an adequate `LimitMEMLOCK` are separate policies selected
from measured peak memory and required headroom, as described in the
[memory envelope procedure](performance.md). No memory default or deployment
limit is changed by these copy reductions.
