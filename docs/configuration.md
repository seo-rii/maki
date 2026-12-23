# Configuration

[한국어 설정 안내](ko/configuration.md)

Maki uses a versioned TOML configuration per volume. Parsing rejects unknown
fields, and validation checks geometry, limits, provider capabilities, endpoint
contracts, and credential references before a volume is created or attached.

The schema is the set of section structs in
[`crates/maki-format/src/config.rs`](../crates/maki-format/src/config.rs);
the [key reference](#key-reference) below lists every key they accept, with
its type and default. SPEC §57 is one complete `remote-http` example, not the
schema: it has no `crypto.key`, WebSocket, gRPC, rollback-protection or
memory-budget section, and it sets `integrity`, `context_binding` and
`require_secure_swap_policy` to values other than their defaults. A
production-oriented remote HTTP example is available at
[`packaging/examples/postgres-prod.toml`](../packaging/examples/postgres-prod.toml).

## Top-level sections

| Section | Purpose |
|---|---|
| `volume` | Name, maximum virtual size, block size, crypto unit size, and shard size |
| `crypto` | Provider selection, compatibility identity, availability policy, and capabilities |
| `crypto.http` | HTTP endpoints, request/response mapping, credentials, and TLS |
| `crypto.websocket` | WebSocket endpoints, TLS, timeout, and frame-size limit |
| `crypto.grpc` | gRPC endpoints, TLS, method paths, metadata, and message-size limit |
| `crypto.batch` | Coalescing of requests into provider calls |
| `crypto.retry` | Backoff between attempts |
| `crypto.retry_budget` | Per-endpoint retry token bucket and minimum probe rate |
| `crypto.circuit_breaker` | Per-endpoint circuit thresholds and open times |
| `limits` | Request, byte, queue, batch, endpoint concurrency, and in-memory overlay bounds |
| `backing` | Backing root, slot alignment, journal sizing, and reserves |
| `backing.rollback_protection` | Experimental Linux COW format: preallocated logical-page `capacity` and exactly one independent local `witness_root` or mTLS `remote` authority (new volumes only; [remote service](remote-witness-service.md)) |
| `cache` | Read-cache mode, size, TTL, and hit verification (`lock_memory` and `zeroize_on_evict` are accepted but select nothing; see [read cache](#read-cache)) |
| `nbd` | Socket, negotiated I/O geometry, and Tokio runtime worker count |
| `control` | Administrative socket and group |
| `security` | Core-dump, memory-lock, and secure-swap policy |
| `security.memory_budget` | Optional measured cgroup and memlock admission check |

Byte sizes use values such as `4096`, `256KiB`, `64MiB`, or `16TiB`: a bare
integer number of bytes, or a quoted string with the unit `B`, `KiB`, `MiB`,
`GiB` or `TiB`. Nine byte-valued keys are plain integers and take only the
bare number (`4096`, never `"4KiB"`): `volume.device_block_size`,
`volume.crypto_unit_size`, `crypto.random_prefix_bytes`,
`crypto.capabilities.supported_plaintext_sizes`,
`crypto.capabilities.max_ciphertext_size`, `backing.slot_alignment`,
`nbd.device_block_size`, `nbd.minimum_io` and `nbd.preferred_io`. A string
there is a schema error, reported with its line and column only.
Durations use values such as `150us`, `50ms`, `5s`, or `2m` (minutes), always
as a quoted string with a unit. Unlike byte sizes, a bare integer is rejected.
No duration has an upper bound, so a slipped unit (`10m` for `10ms`)
validates; a remote transport `timeout` above 60 s and a remote provider's
`crypto.batch.max_wait` above 1 s are accepted with a warning that names the
key and the value, which `maki volume create` and `maki check` print and attach
logs.
(The remote witness `timeout_ms` is not such a duration: it is an integer
number of milliseconds.)
Rates (`crypto.retry_budget.minimum_probe_rate`) are events per second,
written as a quoted `"N/s"` or a bare number.

`volume.name` is an operational identifier of 1–64 ASCII bytes, using only
letters, digits, `_` and `-`, and must not start with `-`, matching the
privileged helper's argument contract. Validation rejects invalid names before creating
or opening the backing. The bound leaves room for the default control socket
pathname and the name in the official bounded status response.

See [Rollback-protected backing](rollback-protection.md) for the witness trust
boundary, capacity/reserve sizing, creation and systemd access requirements.
This option is off by default and does not upgrade existing volumes.

## Configuration file

The configuration decides where a volume's plaintext goes: the provider and
its endpoints, TLS trust, credential references, the backing root and the
rollback witness. Every loader (the daemon, each `maki` command that takes a
`<config.toml>`, and `maki-benchmark`) therefore refuses, before parsing it, a
file that another user could change or substitute (SPEC §8). On Unix the file
must be:

- named by its own path: a final symlink is refused (directories above it may
  be symlinks; they are not checked);
- a regular file with exactly one hard link, of at most 1 MiB;
- owned by root or by the user the loading process runs as;
- not writable by its group or by others (no `0020` or `0002` bit; a POSIX ACL
  that grants write access sets the group bits too).

Group and other read are allowed, because the file holds credential
references, never secrets. Install it as `root:maki 0640`:

```bash
install -m 0640 -o root -g maki volume.toml /etc/maki/volumes/<volume>.toml
```

The daemon user reads that file through its group, and commands run as root or
as the daemon user accept it. A file owned by the daemon user is accepted by
the daemon and by commands run as that user (`runuser -u maki -- …`), but
refused by commands run as root. A configuration a user writes for
their own runs, such as a disposable one below `/tmp`, is accepted with the
usual `0600` or `0644`. A configuration tool that installs the file as a
symlink, or as a hard link into a store, must copy it instead. Keep the
directory holding it root-owned and not writable by others, as the package's
`/etc/maki/volumes` (`root:maki 0750`) is. The error names the file and the
problem, for example `has mode 0664: it is writable by the group or by others`.
Non-Unix builds check only that the file is a regular file of at most 1 MiB.


## Remote witness endpoint sets

A single authority retains the existing numeric `address` field. To share one
etcd-backed authority through several frontends, replace it with an explicit
endpoint set and independently approved outer storage identity:

```toml
[backing.rollback_protection.remote]
addresses = ["192.0.2.10:9443", "192.0.2.11:9443"]
storage_identity = "01234567-89ab-cdef-0123-456789abcdef"
server_name = "witness.example.test"
timeout_ms = 5000
ca_file = "/etc/maki/witness-ca.pem"
client_cert_file = "/etc/maki/writer.cert.pem"
client_key_file = "/etc/maki/witness/writer.key.pem"
```

Select exactly one of `address` or `addresses`; an endpoint set contains 1–8
unique numeric socket addresses with nonzero ports. `storage_identity` is
mandatory for a set, optional for a single address, and cannot be nil. It pins
the outer witness identity, distinct from the inner superblock UUID. All
frontends use the same verified `server_name`, approved identity and shared
etcd key. Independently copied local witness directories cannot provide HA.

`client_key_file` is a secret file: it is opened without following a symlink,
must be a regular file owned by root or by the user the loading process runs
as (the daemon user for the packaged service), and must not be accessible to
group or others (0600 or 0400). A key owned by any other user is refused
whatever its mode, because its owner can read or replace it. `ca_file` and
`client_cert_file` are public and may have any owner, but must not contain a
private key and must not be writable by others: a CA bundle decides which
witness is trusted, so one any local user may rewrite is refused (for example
`has mode 0666: it is writable by others`). One only its group may write is
read with a warning; make it `0644`.

One deadline of `timeout_ms` (1–60000 ms) covers the entire endpoint attempt
sequence. A stalled frontend receives a bounded share, leaving time for later
frontends. Transport failures retry the identical operation ID and predecessor;
permission, identity, malformed-response and comparison errors stop immediately.
Backend quorum loss refuses freshness checks and durable advances. See the
[service guide](remote-witness-service.md) for backend initialization and TLS
configuration; this configuration creates no infrastructure.

## Providers

| `crypto.provider` | Transport | Integrity | TLS status |
|---|---|---|---|
| `local-aes-gcm-siv` | Local | Authenticated and context-bound | Not applicable |
| `local-aes-xts` | Local | No authenticated integrity | Not applicable |
| `remote-http` | HTTP | Declared by provider contract | HTTPS, custom CA, and mTLS supported |
| `remote-websocket` | WebSocket | Declared by provider contract | WSS, custom CA, and mTLS supported |
| `remote-grpc` | gRPC | Declared by provider contract | HTTPS, custom CA, and mTLS supported |
| `fake` | In-process test provider | Test-only | Refused unless built with `--features fake-provider` |

Set `crypto.provider_policy` to choose which provider guarantees the volume
requires. Configuration validation applies the policy before creation or attach.

| Policy | Accepted providers |
|---|---|
| `local-aead` | The built-in `local-aes-gcm-siv` authenticates the ciphertext, volume UUID, unit index, format version and compatibility ID. |
| `local-aead-or-remote-contract` | The same local provider, or a remote provider declaring both `integrity` and `context_binding`. Attach exercises both declarations against each endpoint before admitting it. |
| `unrestricted` (default) | All otherwise valid and available providers, including `local-aes-xts`. |

Choose `local-aead` when plaintext must stay with the local provider. Under
the remote-contract policy the service receives plaintext and the operator
trusts its algorithm and key handling. Writing `verified` in the configuration
counts as a contract, even after the attach probes succeed. Both policies
cover provider payloads. Freshness requires separate
[rollback protection](rollback-protection.md).

The policy is an admission rule in the trusted volume configuration. An
existing volume can enable a policy its provider satisfies on the next attach.
Changing the provider requires migration to a new volume.

The `fake` provider is not compiled into a default build; `maki volume create`,
`maki volume resume-enrollment` and attach reject it at validation time,
before the backing or a remote witness changes. Enable the `fake-provider`
feature of `maki-nbdkit` only for development and benchmark builds.

All three remote transports verify server certificates and the hostname in the
endpoint URL, and all three trust the same roots:

- the host's trust store: the system CA bundle, or the files that
  `SSL_CERT_FILE` and `SSL_CERT_DIR` name when either is set. It is read best
  effort: a missing store adds nothing and a certificate in it that does not
  parse is skipped;
- the public roots compiled into the binary (the `webpki-roots` set);
- the certificates of a configured `ca_file`, which add to the other two and
  replace neither. Every certificate in it must parse, and a file without one
  is refused at attach.

The TLS section is therefore optional when the endpoint's chain leads to a
public root or to a private CA installed in the host's trust store. Because the
compiled-in roots are always there, a provider is built even on a host whose
trust store is empty; an endpoint that none of the roots vouches for is refused
at the TLS handshake. The roots are read when the provider is built at daemon
start, so a CA added to the host's store later takes effect at the next
restart (a WebSocket provider without a TLS section also reads the host's
store again for each new connection). There is no certificate-verification
bypass setting. The [remote witness](#remote-witness-endpoint-sets) is
different: it trusts only its own `ca_file`.

For example, a WebSocket endpoint with private-CA trust and mutual TLS uses:

```toml
[[crypto.websocket.endpoint]]
name = "primary"
url = "wss://crypto.example:8443"

[crypto.websocket.tls]
ca_file = "/etc/maki/crypto-ca.pem"
client_cert_file = "/etc/maki/client-cert.pem"
client_key = { source = "credential", name = "crypto-client-key" }
```

For gRPC, use `crypto.grpc.endpoint`, an `https://` URL and `crypto.grpc.tls`
with the same fields. A gRPC endpoint named by an IP literal
(`https://192.0.2.10:7443`, `https://[2001:db8::10]:7443`) is verified against
the certificate's IP-address SANs; a DNS SAN does not match it.
WebSocket and gRPC require `client_cert_file` and
`client_key` together; the private key is loaded through the existing credential
router. Omit both for server-only TLS. HTTP also retains support for a combined
certificate/private-key PEM in `client_cert_file`; such a file is a secret file
like a `file` credential: it is opened without following a symlink and, when it
holds a private key, must be owned by root or by the user the process runs as
and must not be readable by group or others (0600 or 0400).
Every TLS file must be a regular file of at most 1 MiB, not writable by
others: a CA bundle decides which endpoints receive plaintext, so one that any
local user may rewrite is refused at attach, whatever its owner (CA bundles
and certificates may have any owner). A file only its group may write, as
`umask 002` creates it, is read with a warning; make it `0644`. CA bundles and
certificates paired with `client_key` may be symlinks; the file they name is
checked. A CA bundle, or a
WebSocket/gRPC `client_cert_file`, that contains a private key is refused at
attach: those files are read as public material, so the key must come through
`client_key`.

These transports have local certificate, hostname, mTLS and actual daemon I/O
regressions. All three also passed scoped cross-host reference-provider
campaigns under the shipped sandbox; see [current status](status.md#crypto-providers).
Those results do not qualify a commercial service or a different deployment.

## Capability declarations and checks

`crypto.capabilities.mode` supports only `declared` (also the default).
`hybrid` and `probed` are rejected because endpoint capability discovery is
not implemented. Replace either old mode with `declared` and confirm the
configured limits against the endpoint's documented contract.

| Mode / claim | Runtime behavior |
|---|---|
| `declared` | Use configured limits; mandatory round-trip, response-shape, declared security and cross-endpoint checks still run. |
| `hybrid`, `probed` | Configuration error; no discovery or volume attach occurs. |
| Remote `none` | Capability is absent. |
| Remote `contractual` or legacy `verified` | Capability is contractual; a TOML declaration is not independent verification. |
| Intrinsic local AEAD capability | Remains verified by the local implementation. |

Endpoint status `validated` means the configured volume's conformance and
key checks passed, and that the endpoint's circuit has not opened since: an
endpoint whose circuit opened reports `false` until it has passed them again
([WebSocket and gRPC contracts](#websocket-and-grpc-contracts) says when).
It does not mean that every limit was discovered, that all possible inputs
were checked, or that replay protection was proven.
Changing a mode cannot bypass the mandatory integrity/context tests.

## Validation rules

`validate()` runs before a volume is created and before every attach. TOML and
schema parse errors report only `invalid TOML or configuration schema`, with
line and column when available. Their Display and Debug output omit the source
text, values, unknown field names and the parser's free-form message; inspect
the configuration locally at the reported location to diagnose the problem.
A key missing inside a section is reported at that section's header. A
missing required top-level item is named instead, since its location would be
the start of the document: `missing required section [volume]` (likewise
`[crypto]` and `[backing]`) or `missing required key config_schema_version`;
an error the parser locates elsewhere is still reported at its location.
Semantic validation errors can name a known field or endpoint. An error about
a credential reference, a header or metadata entry or an HTTP response mapping
names the key or section it is in, such as `crypto.key`,
`[crypto.http.encrypt.headers]`, `[crypto.grpc.tls] client_key` or
`[crypto.http.decrypt.response]`. Endpoint URLs are shown as
`scheme://host[:port]` without userinfo, path or query; HTTP operation paths,
header and metadata names and values, credential names and credential
templates are never shown.
Beyond schema, geometry, and secret-literal checks validation rejects:

- any zero count or byte limit under `[limits]`, `[crypto.batch]`,
  `[crypto.circuit_breaker]`, and `[crypto.retry_budget]` (except
  `limits.max_overlay_bytes` and `limits.max_overlay_entries`, where `0`
  disables the bound), a non-finite or
  negative `retry_ratio`, a `minimum_probe_rate` outside `(0, 1000]/s` or whose reciprocal cannot
  be represented by `Duration`, an
  `initial_delay` above `max_delay`, an `open_initial` above `open_max`, batch
  targets above their maxima;
- for a remote provider, a batch that its budgets cannot hold: a
  `crypto.batch.max_bytes` smaller than one provider plaintext unit
  (`volume.crypto_unit_size + crypto.random_prefix_bytes`), a
  `limits.max_pending_crypto_items` below `crypto.batch.max_items`, a
  `limits.max_pending_crypto_bytes` below `crypto.batch.max_bytes`, and a
  `limits.max_ciphertext_bytes`, `max_crypto_inflight_bytes` or
  `max_inflight_bytes_per_endpoint` below the largest ciphertext batch: its
  units (at most `crypto.batch.max_items`, one for a `remote-http` mapping
  without `items_path`, and no more than fit `crypto.batch.max_bytes`) times
  `max_ciphertext_size`. A local provider is called directly, without the
  batch scheduler or the endpoint dispatcher, so these settings do not apply
  to it and its unit may exceed them;
- a retry strategy other than `exponential-full-jitter`, a
  `capabilities.mode` other than `declared`, `availability_policy = "bounded-error"` without a
  positive `max_operation_time`, and a `security.memory_lock_mode` outside
  `secure-buffers | all | off`;
- a `backing.root` that is not an absolute path;
- an `nbd.threads` value outside `1..=256`; the worker count is never
  silently reduced;
- NBD I/O sizes that are not powers of two or not ordered
  `device_block_size <= minimum_io <= preferred_io <= maximum_io` (an unset
  `nbd.preferred_io` is the crypto unit size, raised to `minimum_io`, so a
  crypto unit that is not a power of two needs an explicit `preferred_io`), an
  `nbd.device_block_size` that differs from the volume's, a `minimum_io`
  above 64 KiB, a configured or defaulted `preferred_io` above 32 MiB (nbdkit
  refuses a larger preferred block size, failing every client handshake), an
  export size that is not a multiple of `minimum_io`, a `maximum_io` that does
  not fit in the NBD 32-bit wire field, or a `limits.max_plaintext_bytes` too
  small for every crypto unit touched by one permitted NBD request. The charge
  rounds to whole crypto units, including partial units at both ends, and
  accounts for `minimum_io` alignment and the export size. For example, 1 KiB
  requests with 512-byte alignment and 4 KiB crypto units can touch two units
  and need 8 KiB, not 5 KiB;
- a `cache.mode = "read"` with a zero size or TTL, and empty `control` values;
- missing or foreign provider sections: local providers need `[crypto].key` and
  must not carry transport sections; `remote-http` needs `[crypto.http]` with at
  least one endpoint and both `encrypt` and `decrypt` mappings; `remote-websocket`
  and `remote-grpc` need their section with at least one endpoint;
- endpoint URLs without a scheme or host, with userinfo, with duplicate or empty
  names, or with a scheme the transport does not speak;
- **plaintext transports to non-loopback hosts**: `http://`, `ws://`, and gRPC
  `http://` endpoints are accepted only for `localhost`, `127.0.0.0/8`, and
  `::1`. Use `https://` or `wss://` for remote endpoints. The HTTP, WebSocket
  and gRPC providers refuse such an endpoint themselves too, whatever builds
  them. An explicit TLS section
  requires encrypted URLs for every endpoint in that transport, including
  loopback, so TLS options cannot be silently ignored;
- HTTP batch layouts (`body.items_path`) whose response mapping lacks
  `items_path` or `item_index_path`: every batch element must echo its unit
  index so reordered, dropped, or duplicated results are detected. Only a
  `type = "json"` body with `items_path` is a batch; a raw or text body is sent one
  item per request;
- HTTP JSON body mappings the provider cannot build or send as written
  (validation and the provider use one parser): an unknown field `source` or
  payload `encoding`, an `encoding` on a source other than `payload`, a
  request pointer or `items_path` that does not start with `/`, and request
  pointers that would replace one another on the wire. After RFC 6901
  decoding, no pointer of one JSON object may equal another or address a
  field inside it (`/volume` with `/volume/profile`, or `/x~2` with `/x~02`),
  and no top-level field may sit at, under or above the batch `items_path`;
  each batch element's `item_fields` are checked as their own object.
  `/vol` and `/volume`, or `/a~1b` (the key `a/b`) and `/a/b`, are distinct;
- `type = "text"` on an HTTP body or response with a key of a JSON mapping
  (`fields`, `items_path` or `item_fields`; `data_path`, `items_path` or
  `item_index_path`), as the response to a batch, or with an unknown
  `encoding`; and `body.encoding` with another type, since a JSON body sets
  the encoding in its payload field and a raw body has none;
- HTTP JSON body fields that no request carries: a `payload`, `unit_index`
  or `batch_index` source among the top-level `fields` of a batch (they are
  evaluated once per request, with no item, and would be sent as an empty
  payload or zero; map them in `item_fields`), and a non-empty
  `item_fields` table on a per-item body, which sends only `fields`;
- a gRPC `encrypt_path` or `decrypt_path` that the provider would not send
  as written (validation and the provider apply one rule): it must start
  with `/`, be at most 65534 bytes long, and contain only RFC 3986 path and
  query characters (letters, digits, `-._~!$&'()*+,;=:@/?` and `%XX`
  escapes), as HTTP/2 requires of the `:path` it is sent as. A `#` fragment
  (never sent), a space or other character that needs escaping, and `*` or
  a bare `?query` (no method) are refused. Errors never quote the path;
- an HTTP operation `path` that the provider would not send as written
  (validation and the provider apply one rule): it must start with `/` and
  contain only the characters a gRPC path may, and none of its segments
  before the query may be `.` or `..` (also spelled with `%2e`), which the
  URL parser removes; a `'` in its query, which the parser sends as `%27`, is
  refused too. A space, a tab, a `\` (which the parser reads as `/`) and any
  other character that needs escaping are refused, `%XX` escapes are sent as
  written, and a `#` fragment is accepted and not sent. Errors never quote
  the path;
- a declared `capabilities.context_binding` whose context does not reach
  the provider: each of `volume_id`, `compatibility_id` and `format_version`
  must be a source in the JSON `fields`, or in `item_fields` of a batch
  layout (a raw or text body sends no fields), and the attach self-test's
  unit-index probe needs a per-item `unit_index`: in `fields` of a per-item
  body, in `item_fields` of a batch;
- a transport limit that cannot carry one full crypto batch, including the
  declared maximum ciphertext size. The maximum batch is bounded by both
  `crypto.batch.max_items` and the number of provider plaintext units that fit
  `crypto.batch.max_bytes`; unused byte capacity does not enlarge it. Thus a
  one-item batch can use a smaller transport cap even if its plaintext-byte
  ceiling is large. gRPC `max_message_bytes` (default 4 MiB)
  includes protobuf field tags, lengths, indices, context and the singleton
  negative profile probe used by attach self-tests. WebSocket
  `max_frame_bytes` (default 8 MiB) includes each item's base64 padding, JSON
  structure, escaped profile, and maximum-width numeric fields. HTTP
  `max_response_bytes` (default 8 MiB) covers each operation's response mapping,
  base64/base64url/hex encoding, JSON pointer wrappers and echoed indices; raw,
  text and single-item responses are checked too. JSON bounds cover compact documents
  containing the declared fields, including the required null-filled
  array prefixes selected by numeric JSON-pointer tokens. Response pointers
  accept only the RFC 6901 `~0` and `~1` escapes (a request pointer keeps any
  other `~` literally, as in `/x~2` above). Optional provider metadata, non-null
  data in unmapped array siblings, whitespace and redundant escaping need
  additional response capacity. Remote responses still obey the hard
  runtime cap. A zero limit is rejected;
- a zero `timeout` for any remote transport;
- TLS material that does not exist, cannot be read or is larger than the
  1 MiB the transports read, `client_key` without `client_cert_file`, and
  `server_name` (unsupported: put the certificate's name in the endpoint URL);
- the `keyring` credential source, which this build does not implement, the
  same credential name declared with different sources, a credential name the
  loaders cannot read or an `env` name no environment variable can have, and
  a credential `format` without exactly one `{}`
  placeholder, with a control character other than tab, or on a reference
  that is not a header or metadata value (see
  [credentials](#credentials-and-secrets)).

Two of these rules read the host that validates: the TLS files must be
readable there, and the control and NBD sockets, a local key file, the backing
root and a local witness are compared with the symlinks in their existing
ancestors resolved. The verdict can therefore differ by user and by time: a
`maki check` run by an operator who cannot read a TLS file only the daemon's
user can read refuses a configuration the daemon accepts. The library's
`VolumeConfig::validate_document` applies the same rules to the document
alone (paths as written, TLS paths only checked for being absolute); the
`config_parse` fuzz target uses it. The remote witness's TLS files are only
checked for being absolute paths.

The providers additionally refuse unreadable or invalid TLS material at
construction or handshake, and read `client_key` from its credential source to
complete the client identity. Certificate and hostname failures prevent
successful attachment; they do not trigger a plaintext fallback.

## Compatibility identity

`crypto.random_prefix_bytes` can prepend random bytes to each plaintext unit
before encryption. It defaults to zero; enabled lengths are 16–256 in multiples
of 16. Provider plaintext capabilities must include the expanded unit size, and
the ciphertext bound must include the provider's full result. Enabled volumes
use a derived compatibility ID that includes the prefix length, so changing
this option requires a new volume. See [random plaintext prefixes](random-plaintext-prefix.md)
for configuration, batch accounting and security limits.

`crypto_compatibility_id` identifies the cryptographic profile rather than a
network endpoint. Every endpoint in a failover set must decrypt ciphertext from
every other endpoint. Two endpoints of one transport whose URLs name the same
server (the same scheme, host, port, path and query, the scheme's default port
and a trailing `/` included) are one server listed twice, not a failover set;
they validate, but `maki volume create` and `maki check` print, and attach
logs, the warning "[crypto.http] endpoints "a" and "b" have the same URL: they
are one server, not a failover set, and the cross-endpoint check compares it
with itself". Different names for one server are not detected. Changing keys,
algorithms, nonce layout, context binding, or payload encoding without a
compatible migration requires a new identity and must not attach to an
existing volume.

Maki stores the provider type, compatibility identity, and key name in the
superblock and refuses attach when the configuration disagrees, before it
loads any provider credential or builds a provider transport. Process
hardening (the memory budget, core dumps, memory locking and the swap policy)
comes first, and so do opening the backing and recovery, since the superblock
that is compared is the one recovery selects inside the backing. With a remote
witness, opening the backing claims a writer at the authority, so attach
compares first, before the claim: once the open has inspected the authority
(which loads the witness client's TLS identity) and authenticated its current
generation in the root, attach reads that generation's superblock copies and
refuses a configuration that differs from it, or whose
`backing.rollback_protection.capacity` does, with nothing claimed (an
authority that a writer holds refuses the claim, as before). `maki check`
reports each setting that disagrees (see
[Operations](operations.md#volume-lifecycle)). The provider
self-test verifies supported unit sizes, ciphertext bounds, response ordering,
round trips, and integrity claims; the key canary (see
[Operations](operations.md#key-binding-at-first-attach)) then proves that the
key material itself matches, which the self-test alone cannot.

## Credentials and secrets

Sensitive values must be credential references. Literal authorization headers,
API keys, tokens, and similar fields are rejected during validation. An HTTP
header or gRPC metadata name counts as sensitive when it is one of the classic
names (`Authorization`, `Cookie`, `X-Api-Key`, ...), ends in `key`, contains
`auth`, `token`, `secret`, `passw`, `cookie`, `session`, `signature`,
`credential`, `apikey`, `api_key`, `-key`, `_key`, `jwt`, `bearer` or
`passcode`, or has `otp` as one of its `-` or `_` separated words, which
covers vendor headers such as `X-Vault-Token`, `X-Goog-Api-Key`,
`Ocp-Apim-Subscription-Key` and `X-AccessKey`. A literal value of any header
or metadata entry that starts with an authorization scheme and whitespace
(`Bearer `, `Basic `, `Token `, in any case) is refused as well; send such a
value from a credential reference with `format = "Bearer {}"`. The check
recognizes only these shapes: keep a credential under any other name or value
out of the file too. Any other header may still use a credential reference,
and every reference is validated.
Query parameters (`[crypto.http.*.query]`) accept only literals, so never put a
secret there. A [constant](#remote-http-mapping) in a JSON body is checked by
a stricter rule, but a body takes no credential reference. Production
deployments should use systemd credentials; environment-backed credentials are
intended for development.

The data-plane service receives credentials through `LoadCredential`;
systemd 257 and later write those files `0440` for the service's group, which
Maki accepts in the credentials directory only (R5-037). The
privileged attach helper has no crypto dependency and no credential directive.

A `file` credential must be a regular file with no group or other permission
bits (for example `0600` or `0400`), and
every credential file, in the credentials directory too, must be owned by root
or by the user the loading process runs as (the daemon user for the packaged
service). A file owned by any other user is refused whatever its mode, because
its owner can read or replace it; a process run as root therefore refuses a
key owned by the daemon user, so run it as that user instead.

Every credential reference is loaded from exactly the `source` it declares:
`credential` reads `$CREDENTIALS_DIRECTORY/<name>` and fails closed when the
directory is unset, `file` reads the named file (an absolute path: a relative
one would resolve against whichever process's working directory reads it), `env`
reads `MAKI_CREDENTIAL_<NAME>`. TLS `ca_file` and `client_cert_file` paths must
be absolute for the same reason. There is no fallback between sources, so a production
daemon cannot attach on a stray environment variable.
A `credential` name, and the file name that ends a `file` path, may contain
only ASCII letters, digits, `.`, `_` and `-` and must not start with `.`;
the loaders refuse any other name, so validation refuses it before a volume is
created (a key's name is stored as the volume's immutable key identity).
A file credential path must end in the file name. If an older volume was
created with a key path such as `/etc/maki/key/` or `/etc/maki/key/.`, remove
the trailing directory suffix from the configuration before reattaching.
The old loader opened `/etc/maki/key` in both cases. Maki recognizes that
stored spelling for the corrected file path and verifies the key as usual.
An `env` name is upper-cased, with `-` and `.` replaced by `_`, to form the
variable name. It must not contain `=` or a NUL character, which no
environment variable name can hold (a lookup of `A=B` would even return part
of variable `A`); any other name is accepted, since the source is meant for
development only.
A local provider key may be stored raw or as a hex string (decoded on load).
A local key that is all zero bytes (for AES-256-XTS, a key with either
32-byte half all zero) is refused when the provider is built, so a
zero-filled placeholder (`truncate -s 32`, `fallocate`, or a template's `0`
hex digits) stops `volume create` and attach instead of encrypting the volume
under a key anyone can guess. An AES-256-XTS key whose two halves are
identical is refused too.
Every other credential (a header or metadata value, a `client_key` PEM) is
text and is used exactly as stored, surrounding whitespace aside for header
and metadata values, so a token generated with `openssl rand -hex 32` is sent
as that hex text.
A credential that is empty or holds only whitespace is refused like a missing
one, whatever its source and use, so a token file truncated by a failed
rotation stops attach instead of sending a header or metadata value without
its token.
A header or metadata reference may add `format`, a template with exactly one
`{}` placeholder that the credential replaces (`format = "Bearer {}"`). The
rest of the template is sent literally, so never put a secret there.
Validation refuses a template with no placeholder or with several, a template
that is not a valid header value (a control character other than tab, such as
a pasted line end), and `format` on `crypto.key`, `backing.metadata_key`,
`backing.offline_metadata_key` and `tls.client_key`.
Within one volume configuration, references may reuse a name only when they
declare the same source. For example, `name = "token"` in both the encrypt and
decrypt mappings is valid with `source = "credential"` on both. Combining that
name with `source = "env"` is rejected during validation and provider
construction; use distinct names for distinct sources.
Do not place plaintext keys or bearer tokens in TOML, command lines, logs, or
operation plans.

## Remote HTTP mapping

HTTP, WebSocket and gRPC endpoint lists must fit the control plane's aggregate
output budget. The endpoint allowance is 48 KiB; each entry costs a conservative
384 bytes plus four times its JSON-encoded name length. The remaining 16 KiB
is reserved for fixed fields and the response envelope. Validation accounts for
all endpoint names, their JSON escaping and their repeated appearances in
status and metrics. Excessive lists or long
names are rejected before the volume opens; reducing only one name may not
make a large list fit. Accepted lists retain complete endpoint reports within
the existing 64 KiB control line limit. The server returns an explicit error
if a backend's runtime data produces a larger response.

The HTTP provider maps logical fields into a vendor request without interpreting
the vendor cipher. The body and the response of each operation are described
apart, so an endpoint may take one shape and return another:

| The endpoint takes, or returns | `body` | `response` |
|---|---|---|
| The payload's own bytes | `type = "raw"` | `type = "raw"` |
| The payload as bare text, nothing around it | `type = "text"`, `encoding = "base64"` | `type = "text"`, `encoding = "base64"` |
| A JSON object, such as `{"input": {"blob": "…"}}` | `fields = { "/input/blob" = { source = "payload", encoding = "base64" } }` | `data_path = "/input/blob"`, `encoding = "base64"` |
| A JSON string, `"…"` | not supported | `data_path = ""`, `encoding = "base64"` |
| Several units in one JSON array | `items_path` and `item_fields` | `items_path`, `item_index_path` and `data_path` |

Field names and nesting are the endpoint's own. The payload takes one of these
encodings, in JSON and as text:

| `encoding` | Payload text |
|---|---|
| `base64` (default) | RFC 4648 §4, padded: Python's `b64encode`, Go's `StdEncoding`, Java's `getEncoder` |
| `base64-unpadded` | The same alphabet without padding: Go's `RawStdEncoding` |
| `base64url` | RFC 4648 §5, unpadded: Node.js's `base64url`, Go's `RawURLEncoding` |
| `base64url-padded` | The same alphabet with padding: Python's `urlsafe_b64encode`, Go's `URLEncoding`, Java's `getUrlEncoder` |
| `hex-lower` (alias `hex`), `hex-upper` | Two digits for each byte; a response may use either case |

A response is read strictly: another alphabet, missing or surplus padding, or
line breaks inside the payload are contract errors. A `text` response is the
payload to its last byte, so a line end or quotes around it are refused as
well. The attach self-test shows such a mismatch before the volume opens.

The fields of a JSON request (JSON pointer = `{ source, encoding }`, or
`{ source = "constant", value }`) carry one of these sources:

| `source` | Sent as |
|---|---|
| `payload` | the item's plaintext or ciphertext, as a string in its `encoding` |
| `unit_index` | the item's unit index, an unsigned JSON integer |
| `volume_id` | the volume UUID, a lowercase hyphenated string |
| `compatibility_id` | the crypto compatibility ID, a string |
| `format_version` | the on-disk format version, an unsigned JSON integer |
| `batch_index` | the item's position in its request, an unsigned JSON integer (always 0 in a per-item request, which carries one item) |
| `constant` | its `value`, a string, an integer or a boolean, as written |

A constant is for what the endpoint wants in every request and Maki does not
know, such as the key to use or the algorithm:

```toml
[crypto.http.encrypt]
path = "/encrypt"

[crypto.http.encrypt.body.fields]
"/plaintext" = { source = "payload", encoding = "base64" }
"/key_id" = { source = "constant", value = "volume-key-7" }
"/options/auth_tag_length" = { source = "constant", value = 128 }

[crypto.http.encrypt.response]
data_path = "/ciphertext"
```

This request is `{"plaintext": "…", "key_id": "volume-key-7", "options":
{"auth_tag_length": 128}}`. `decrypt` has a mapping of its own: write there the
constants that it needs too. Everyone who can read the configuration can read them, so they must not be
secrets. A string or an integer is refused in a field whose name, or that of an
object around it, looks like a credential's: by the [header
rule](#credentials-and-secrets), or with one of the words `key`, `keys`, `otp`,
`pass`, `passphrase`, `pin`, `pwd`, `cred` or `creds` in it, in any spelling
(`key_material`, `keyMaterial`). Names whose last word only describes a
credential (`auth_tag_length`, `key_algorithm`, `keyVersion`) or identifies a
key (`key_id`, `key_name`, `keyArn`) are accepted. The check knows names, not
values: keep a secret under any other name out of the file too. An endpoint
that calls its key identifier plainly `key` cannot be given one as a constant.
A credential goes in a header, from a credential reference; a JSON body cannot
carry one. A constant that selects another key is found by the [key
canary](operations.md#key-binding-at-first-attach), which refuses the attach.

Every JSON request maps a per-item `payload`. Batch requests also map the volume
`unit_index` so the server can echo it, including when context binding is disabled.
Only `payload` takes an `encoding`. A per-item body sends `fields` once per
item and takes no `item_fields`. A batch body sends `fields` once per request,
so they may carry only `volume_id`, `compatibility_id`, `format_version` and
constants (validation refuses a `payload`, `unit_index` or `batch_index`
there, which would describe no item), and the array of `item_fields` objects at
`items_path`.

Every token of a request pointer names an object member, numeric ones
included: the request is built from objects, and the only array in it is the
batch array at `items_path`, one `item_fields` object per item. A request
field `/requests/0/data` is therefore sent as
`{"requests": {"0": {"data": ...}}}`, not as an array holding one object, and
`/-` names a member called `-`. A response pointer instead follows the
structure the server sends: `/results/0/data` reads the `data` field of
the first element when `results` is an array, or of the member named `0`
when `results` is an object. A vendor API that takes its items as an array of
objects is mapped as a batch: `items_path = "/requests"`, `item_fields`
mapping `/data` to the `payload` and `/unit` to the `unit_index`, and the
response's `items_path` and `item_index_path` (the server must echo each unit
index). Each call then sends an array of those objects, which holds one object
when the call carries a single unit.

JSON requests default to `Content-Type: application/json`. An explicitly
configured `Content-Type` overrides that default, including vendor media types;
header-name matching is case-insensitive. This applies to single-item and batch
operations. Text requests default to `Content-Type: text/plain` in the same way.
Raw requests retain their configured headers without a default.

The endpoint URL's path is a prefix for each operation path. For example,
`https://crypto.example/gateway?tenant=demo` with `/encrypt` requests
`/gateway/encrypt?tenant=demo`. Endpoint and operation-path queries are preserved,
then `[crypto.http.*.query]` is appended. Trailing slash removal applies only to
the endpoint path, and URL fragments are not sent. Configuration accepts `POST`
and `PUT` in any ASCII case and sends their uppercase spelling; programmatic
`OpSpec` methods retain their explicit spelling.

Responses can be single-item or batched. For JSON responses, a configured
`item_index_path` requires an unsigned integer echo matching the requested unit
index, relative to the whole single-item response or each batch element. Missing,
wrong, or non-integer echoes are provider contract errors. Single-item mappings
may omit this setting; batch mappings require it. Raw responses remain unchanged.
Keys that the selected `type` or layout never reads are accepted with a
warning that names the section and the keys, which `maki volume create` and
`maki check` print and attach logs: `fields`, `items_path` or `item_fields`
on a `type = "raw"` body, which sends the payload alone; `data_path`,
`encoding`, `items_path` or `item_index_path` on a `type = "raw"` response,
whose whole body is the payload (no unit echo is checked); and a response
`items_path` when the body has none, since each request then carries one
unit.
`type = "text"` refuses such keys instead: a body takes `encoding` alone, and
so does a response. A text body, like a raw one, sends no context and no unit
index, so it cannot be used with a declared `context_binding`: the endpoint
cannot tell that a ciphertext was moved to another unit.
The response-size limit includes the configured echo and JSON wrappers. Missing,
duplicate, reordered, oversized, or partial batch responses are provider contract
errors. Response bodies are read under a hard size limit.
A successful response must frame its body with `Content-Length` or chunked
transfer coding. A body that only the connection close ends is a provider
contract error, because it cannot be told apart from an endpoint that died
mid-response. A raw encrypt response shorter than its plaintext is a contract
error too: the whole body becomes the unit's ciphertext, and nothing else in it
distinguishes ciphertext from, for example, a proxy's error page. So is a text
encrypt response whose decoded payload is shorter. Contract
errors charge the endpoint that answered, and a retry-safe request fails over.
JSON responses are parsed against the response mapping: values that no
configured pointer reaches are validated but not kept, so the size limit also
bounds the memory a response takes, not only its wire bytes.
Transport error messages omit the request URL, including its query values,
for connection failures, timeouts, and response-body failures. They end with
the cause where the transport reports one: the operating system's error for a
connection that failed (a refused connection, a name that does not resolve),
or the HTTP library's description (a connection closed before the response,
a body cut short), as in "transport error: error sending request: connection
closed before message completed".
How each response status is classified, and the `maki-crypto-error` header
that reports an integrity failure or a context refusal, is listed under
[provider error signals](#provider-error-signals).

An HTTP request's `timeout` covers the connection it opens. Its connector
(hyper-util's, as for gRPC) resolves the endpoint's host; the family of the
first address goes first, and the other family starts 300 ms later, or at once
when the first family has failed. Within a family the addresses are tried one
at a time, in the resolver's order, and each of the family's `n` addresses may
take `timeout / n` to connect, so an address that does not answer leaves the
next one time: half the `timeout` for two. These shares are fixed: one refused
at once does not leave its time to those after it, and a live address slower to
accept the connection than its share is given up. When every address has
failed within its share, the request fails then, before its `timeout`, as a
connection failure that was not sent. hyper-util reports the family's first
failure, so the error reads "connect timeout" when the first address's share
ran out and "transport error" when the first address refused the connection,
whatever the later ones did. When an address is still connecting at the
`timeout`, the request fails as a request timeout. A host with one address
per family keeps the whole `timeout` for it, and a resolution that never
returns or a TLS handshake that never completes ends at the `timeout` too, as
a request timeout: none of these is marked as unsent. Keep `timeout` well
above `n` times the time a connect is expected to take: with a short
`timeout`, a host with many addresses can have every live one given up, and on
Linux one lost SYN already delays a connect by 1 s. With a `timeout` of 300 ms
or less the other family is never tried when the first one does not answer,
and below 600 ms it has `timeout` minus 300 ms, less than half. Such a
`timeout` is accepted with a warning that names it, which `maki volume
create` and `maki check` print and attach logs: "[crypto.http] timeout is
300ms: while the first address family of an endpoint's host does not answer,
the other family gets less than half of a timeout under 600 ms and is never
tried at 300 ms or less, so such a host can fail every connect".

Maki cannot shorten those 300 ms over HTTP: reqwest builds hyper-util's
connector and offers no way to set its other-family delay
([architecture](architecture.md#provider-boundary) says why). The gRPC
transport builds hyper-util's connector itself and sets the delay (below).

A server closes an idle connection when its keep-alive timeout runs out, and
a request written while that close is on its way fails after it may have been
sent: a retry-safe provider retries it, and one that is not retry-safe would
return an I/O error although the endpoint is healthy. A provider declared
`retry_safe` therefore reuses an HTTP connection only while it has been idle
for less than 1 s (reqwest's default is 90 s), so a server whose keep-alive
timeout is longer than 1 s plus a round trip (Node.js and uvicorn keep 5 s,
gunicorn 2 s) never closes a connection a request is written to. A provider
that is not retry-safe keeps no idle connection: every request opens its own
connection, TLS handshake included, and Maki normally closes it first, so each
one holds a local port in TCP's `TIME_WAIT` (60 s on Linux) afterwards. A
sustained rate of some hundreds of HTTP calls a second to one endpoint address
can then use up the host's ephemeral port range; batching
(`body.items_path`) lowers the call rate. The bound is fixed; there is no
setting.

A per-item mapping without `body.items_path` sends one unit per HTTP call.
Units within a parent request run concurrently only within the existing
`limits.max_active_callbacks` budget. Declaring a larger batch size does not
turn a single-item vendor API into a batched one. Prefer a real batch mapping
when available, and establish throughput and tail latency with the
[performance profile](performance.md#compare-remote-mappings).

## WebSocket and gRPC contracts

WebSocket uses one JSON request per text frame with a correlation ID. Unknown or
stale response IDs are discarded; a binary frame, a text frame that is not JSON,
or a response without a numeric ID breaks the contract and fails every request
on that connection at once as a contract error. An `integrity` or
`unsupported-context` error frame whose envelope is not exact (see
[provider error signals](#provider-error-signals)) fails only the request it
answers, as a contract error, and that request is not sent again; the
connection then takes no new request and is released once the requests already
on it finish, as after a cancelled request (below). Any other malformed answer
to one request, such as an unknown error class or reason or a missing item, is
a contract error for that request and leaves the connection in use. Ping and
pong frames are ignored, and a close frame ends the connection. Pending requests are scoped to a connection
generation, and both inbound and outbound frame sizes are bounded. The client
answers each ping with a pong; its output buffer holds at most one request
frame of `max_frame_bytes` beside a 128 KiB write buffer, so the pongs to a peer
that sends pings and never reads stop there (a newer pong replaces the one
waiting), and a request that no longer fits ends that connection. Each
response item must carry the `unit` of the request item it answers, in request
order; a missing, reordered, or mislabelled item is a contract error.
A response frame is parsed against this protocol: only its `id`, the error's
`class` and `reason`, and the `unit` and `data` of at most as many items as the
largest request awaiting a response on that connection are kept. Other values
are validated but not kept, so the frame-size limit also bounds the memory a
response takes, not only its wire bytes.
Once a request has registered on an established connection, cancelling it,
or its attempt deadline expiring while it waits for room in the send queue or
for its response, removes that request and stops new requests from joining
its connection generation.
Other in-flight requests
keep their socket and reader/writer task until they finish; the final request
then releases the draining generation. New requests use a replacement
generation, whose socket and requests are unaffected by cleanup of the old
one. Dropping the provider also closes an otherwise idle connection.

Connection loss, a send failure reported by the transport, or a fatal frame
error still fails the requests on that generation whose responses have not
already arrived. Connection loss is retryable, while
malformed frames are contract errors as described above. A provider with
`retry_safe = false` returns errors without resending those requests. A
`retry_safe` provider sends a request once more on a new connection, at once,
only when the connection it found open, which an earlier request opened, is
lost under it: a peer may close an idle connection just as a request is
written to it. That resend bypasses the dispatcher's backoff and the
endpoint's retry budget, so it is kept to that case; every other failure, of
a connection the request opened itself (a refused upgrade, 429 included, or a
connection lost before it answered) or a timeout, goes back to the
dispatcher, which retries it with backoff and charges the retry to the
endpoint's budget. An
individual request cancellation does not make its live siblings fail or
require them to be resent.

The HTTP upgrade that opens a connection is the same request every time and
carries no crypto request, so its refusal is never blamed on a request: HTTP
408 and 5xx are retryable, 429 is throttling, and every other status (a
redirect, an authentication refusal, or a generic 4xx such as 400 or 426 from
a proxy that cannot upgrade) is an endpoint failure. The dispatcher opens that
endpoint's circuit, so later requests go to a peer, and attach quarantines it
like an unreachable endpoint. The refused request itself fails over at once,
even with `retry_safe = false`: no byte of it was sent (see below).

A gRPC request gives up after `timeout`, but the connection attempt behind it
(TCP connect and TLS handshake together) may continue for up to four times
`timeout`, so a slow handshake still serves the next request; a peer that never
completes the handshake is abandoned then and the next request reconnects.
Its TCP connector is hyper-util's, as for HTTP, built by the provider: each
of a family's `n` addresses may take `timeout / n`, and the other family
starts 300 ms after the first, or halfway through the `timeout` when that is
under 600 ms, or at once when the first family has failed. The first family
keeps connecting meanwhile, and the first connection made is used. The delay
is fixed when the provider is built: half the `timeout`, counted from the
start of the dial, after the name is resolved, where the WebSocket transport
halves what is left of its deadline then. The connection attempt starts with
the request that needs it, so with a `timeout` of 300 ms or less, a request
whose first family does not answer can still be served by the other family,
which has the second half of that `timeout`.

The gRPC transport keeps a connection for the next request and sends nothing
on it between requests, so every connection it opens has TCP keepalive on:
the kernel probes a connection after 15 s without traffic and then every 5 s,
and closes one that has left three probes unanswered (Windows keeps its own
count), about 30 s after the peer's last answer. A connection whose peer lost
power, or that a NAT gateway or load balancer dropped without a word, is so
closed while it is idle, and the next request makes the gRPC library open a
new one instead of waiting its whole `timeout` for an answer that cannot
come. The probes are also traffic to such a device, far inside the idle
timeout it applies to an established connection, which normally keeps the
connection there in the first place. Two requests still wait their `timeout`
and count as sent (below): one started in those 30 s on a connection that has
just died, and one whose reconnect finds the endpoint unreachable, since the
library holds the request while it reconnects. The request after either opens
a connection through Maki's own attempt, whose failure counts as unsent. The
probe times are fixed. A server neither sees nor can refuse TCP probes, and
the transport sends no HTTP/2 PING frames, which a gRPC server's keepalive
policy answers with `ENHANCE_YOUR_CALM` when they come more often than it
allows ([provider error signals](#provider-error-signals)).

A gRPC request the endpoint answers with an error status keeps the
connection for the next request, whatever the status's class: `Unavailable`
or `Internal` from a server that sheds load, or an intermediary's 502 or 503
while a backend restarts. A retryable failure that no answer explains (the
request's `timeout`, a cancelled request, an HTTP/2 reset, a lost connection)
gives the connection up, and the next request opens a new one; a connection no
request has completed on yet is kept until four times `timeout` after its
attempt started, for a slow handshake. A TLS failure inside a call gives it up
at once ([provider error signals](#provider-error-signals)). A server that
wants its clients to move to another backend closes their connections with a
GOAWAY.

A WebSocket request's `timeout` covers the connection it opens, including the
time the request waited for the connection. The endpoint's host is resolved;
the family of the first address goes first, and the other family starts 300 ms
later, as in the gRPC transport's connector with a `timeout` of 600 ms or more,
or at once when the first family has failed. With less than 600 ms of the
request left when the addresses are dialed, it starts once half of what is
left has passed instead, so it always
has at least half of that time, also with a `timeout` of 300 ms or less. Within
a family the addresses are tried one at a time, in the
resolver's order: each but the last may take an equal share of what is left of
the request's `timeout`, and the last has the rest, so an address that does not
answer leaves the next one time and one refused at once leaves its share to
those after it. (The gRPC connector gives every address of a family, the last
one too, a fixed share of its timeout, and keeps a family's first failure.)
The first connection made wins and the other attempt
is dropped; when none connects, the last failure is reported. The TLS handshake
and the upgrade then run on that connection, with the certificate verified for
the URL's host, never for the address it resolved to; their failure is not
retried at another address. No proxy is used.

A connection attempt that fails ends its error with the cause where the
operating system or the resolver reported one, as the HTTP transport does,
as in "grpc connection failed: Connection refused (os error 111)" or
"websocket connection failed before upgrade completed: failed to lookup
address information: Name or service not known". A WebSocket peer that
closes the connection during the upgrade reads "... the connection ended
during the upgrade". The endpoint URL is never shown, and neither is any
cause when the failure holds a TLS error, whose text can name what the
peer's certificate presents. A gRPC connection attempt still unfinished four
times `timeout` after it started, its TLS handshake included, is given up as
"grpc connection timed out".

Providers that do not declare `retry_safe` are sent every request at most
once (`crypto.capabilities.retry_safe` defaults to `false`; declare
`retry_safe = true` only for a provider whose operations may be repeated
without harm): the dispatcher performs no retry or failover after a request
may have been sent, and the WebSocket transport does not resend over a fresh
connection.
A request that provably never left Maki has not been sent, so it fails over to
another endpoint and is retried under the availability policy like any request
not yet sent. The transports claim this only where they can prove it: HTTP
when reqwest reports a connect error (the TCP connection or the TLS handshake
failed), gRPC when the connection, TLS handshake or channel readiness fails,
or the request timeout expires, before the request is handed to the
established connection, and WebSocket when the TCP connection, TLS, the
upgrade or the send queue fails, or the request timeout expires or the
connection is lost, before the connection's writer takes the request frame
from its send queue (a frame waiting there behind one the writer is still
writing is erased and never written). A timeout, reset or error status after
that point counts as sent, as does a later unit of an HTTP per-item mapping
once an earlier unit was sent. With
`availability_policy = "bounded-error"`, `max_operation_time` is an absolute
wall-clock deadline: backoff never sleeps past it and an expired caller receives
the last error an endpoint returned before the deadline for the RPC batch in
progress (one batch of items with its retries and failovers; a call sent as
several RPC batches reports only the current one), with that error's class, or
`operation deadline exceeded` when no endpoint failed that batch; either way
it counts once in `maki_crypto_deadline_exceeded_total`. A shared RPC
remains active while it still has a live caller. An RPC still in flight at
the deadline is abandoned without a verdict: it charges its endpoint no
failure, and only the transport's own `timeout` turns an endpoint that never
answers into a circuit-breaker failure and a failover. So with two or more
endpoints, set `max_operation_time` above the transport `timeout` (above twice
it for a `retry_safe` WebSocket provider, whose call may be sent once more on
a new connection with a timeout of its own), with room for the batch wait and
the queueing the deadline also covers. A deadline between one and two WebSocket
timeouts can allow the first attempt to time out, but can interrupt a call
that resends after losing a reused connection. A call still waiting at the
deadline leaves no time to try a healthy peer. Such a
configuration is accepted with a warning that names both values. Under
`stall`, the default, `max_operation_time` is not applied: provider calls are
retried without a deadline, and a configuration that sets it draws a warning
that says so.
Endpoints that could not be cross-validated at attach
(unreachable at the time) are quarantined and start serving only after the
cross-endpoint check succeeds against a validated endpoint. Each endpoint, a
lone one included, is probed on its own at attach (three attempts, spaced by
`retry.initial_delay`, for a `retry_safe` provider; one otherwise). The
endpoints are probed at the same time, so endpoints that do not answer delay
the attach by about one probe however many are listed: for a `retry_safe`
provider three times `timeout` and the two delays, about 30 s at the default
10 s. Each probe ends with the key canary check, which the
endpoints take one at a time in configuration order: an endpoint that
answers its self-test but fails its canary check with a transport failure
keeps the endpoints after it waiting through its remaining attempts, so
such endpoints still delay the attach one after another. Each probe request
that ends extends the service's start deadline
([data-plane readiness](operations.md#data-plane-readiness)). When none
is reachable the attach is refused with "no remote endpoint is reachable;
attach refused" followed by each endpoint's name and failure (the first
endpoint failure among its attempts, otherwise the last failure), in
configuration order. A refusal of the attach names the endpoint it came
from: "endpoint "<name>" failed its self-test: …", "key canary verification
failed: endpoint "<name>": …", and for the cross-endpoint check both
endpoints, as the check's text calls them, and the one whose reply refused
it: "cross-endpoint check of "<name>" (A) and "<name>" (B), refused by
"<name>": …". The endpoint set lists its endpoints in configuration order,
whatever their state at attach, and that order breaks ties between equally
loaded endpoints: a request goes to the serving endpoint with the fewest
requests admitted, the earliest configured among equals, so with one request
at a time every request goes to the first, and the others serve only
overlapping requests and failover. List first the endpoint that should carry
the load. A fault that a later endpoint develops after attach (an expired
certificate, a wrong route) shows in `status` and opens its circuit only once
a request reaches it. A lone
endpoint is the exception when none of its attempts gave an endpoint
failure and its probe request may be sent again: the provider is
`retry_safe`, or every attempt failed before the request left Maki (a
refused connection, a refused WebSocket upgrade). The attach then logs a
warning, "endpoint "<name>" unreachable at attach (<error>); it is the only
endpoint, so the attach keeps retrying it under the <policy> availability
policy", and retries it like any request, so `stall` waits for it and
`bounded-error` gives up at `max_operation_time`. Otherwise the probe's
failure refuses the attach under either policy: an endpoint failure (a TLS
authentication failure, a 401, 403 or 404) in any attempt, or, when the
provider is not `retry_safe`, a failure after the request may have reached
the endpoint (a 5xx, a timeout, a lost response), which is never sent
again. The policy also governs the engine's own self-test that follows the
probe, so under `stall` an endpoint that fails after passing its probe is
waited for as well.
Each background validation RPC shares the serving RPC count and resident-byte
budgets, and its probe batches are narrowed to fit those budgets. The dispatcher
owns these validation tasks and cancels them when its final owner is dropped.
Only proof that the candidate serves another contract excludes it until the
daemon restarts (`rejected: true` in its status): another key (either endpoint
refuses the other's ciphertext with an integrity failure or decrypts it to the
wrong plaintext, or the candidate does so with the volume canary), another
compatibility id, a claimed capability it does not honour, or an explicit
refusal of the volume's context. Anything else shows only that an exchange
failed and is inconclusive: a transport error or timeout, a reply that does
not parse or is truncated (a proxy error page, an endpoint restarting
mid-response) or a request refused without an integrity failure (a generic 4xx
such as 400 or 421, a WebSocket `bad-request`, a gRPC `InvalidArgument`) from
either endpoint, whatever the request, or any other failure of the validated
reference. The
candidate then stays quarantined and is validated again after
`circuit_breaker.open_initial`, the spacing doubling after each further
inconclusive attempt up to `circuit_breaker.open_max`; it serves only once a
later validation succeeds in full. Attach itself is stricter: a generic
refusal of a tamper or context probe, or of the other endpoint's ciphertext,
refuses the attach.
An endpoint whose circuit opened after it was validated may return from its
outage as another backend (redeployed with another key, a load balancer now
pointing elsewhere), so it takes no volume request until the same
validation, with the same verdicts and backoff, has passed it again, no
earlier than its circuit would admit a probe (`validated: false` in its
status meanwhile). The reference is a validated endpoint whose circuit has
not opened since and that admits requests; with none (every circuit opened
together, or a lone endpoint) the endpoint is checked against itself, where
its self-test and the volume's key canary are the evidence. Once every
endpoint validated before is excluded, every request fails as provider-fatal
instead of waiting. A key changed while the circuit stays closed is found
only at the next attach.
HalfOpen breaker probes return their admission slots on every exit, including
operation deadlines, cancellation, request/provider errors, and refusal by the
retry budget. These neutral outcomes leave the endpoint's failure count
unchanged, so later requests can still probe for recovery.

For a batched crypto call, the operation budget begins before scheduler
admission and includes coalescing, waiting for an RPC slot, and the RPC itself.
Dispatch does not reset the caller's budget. Cancellation removes that caller's
queued payload and admission charge; an in-flight coalesced RPC is abandoned
when its final caller leaves. Other callers in that batch can still complete.

The gRPC transport uses the message shape in
[`packaging/examples/maki-crypto.proto`](../packaging/examples/maki-crypto.proto).
A gateway endpoint path prefixes the method path. Endpoint query parameters precede
method query parameters on the request. ASCII metadata names are case-insensitive
and unique. Binary keys ending in `-bin` and the protocol fields `te`,
`content-type`, `user-agent`, `grpc-message`, `grpc-message-type`, and
`grpc-status` are rejected in configured metadata.

Service method paths are configurable (`encrypt_path` and `decrypt_path`,
default `/maki.CryptoService/EncryptBatch` and `/maki.CryptoService/DecryptBatch`;
a gateway prefix or a query is sent unchanged), but request and response
messages must match that contract and responses must preserve unit identity
and order.
The message-size limit bounds each received gRPC frame before decoding, and
decoding refuses the first item beyond the number the request carried, so the
limit also bounds the memory a response's items take. Locally rejected
oversized frames, extra items and invalid protobuf results are endpoint
contract failures: their breaker is charged, and only retry-safe requests may
move to another peer. An actual remote `OutOfRange` status remains a request
error, regardless of its message text. Remote status text (`grpc-message`) and
details (`grpc-status-details-bin`) are discarded before the status is read:
an error's class follows only its `grpc-status` code and `maki-crypto-error`
metadata, and text or details that do not decode neither change that class nor
turn an OK status into an error.

## Provider error signals

A remote provider reports a failure through its transport's status, never
through text: an HTTP error body, a gRPC status message or its details, and a
WebSocket `error.message` are ignored. This section lists every signal the
transports recognise and the error each becomes
([SPEC §18](../SPEC.md#18-remote-crypto) is normative).

Two failures carry an explicit token:

| Failure | Token | Meaning |
|---|---|---|
| Integrity | `auth-tag-mismatch` | The ciphertext failed authentication |
| Integrity | `context-mismatch` | The ciphertext is not bound to the context it was presented under |
| Context refusal | `unsupported-format-version` | The provider does not accept the request's format version |
| Context refusal | `unsupported-compatibility-id` | The provider does not accept the request's compatibility ID |

| Transport | Where the token goes |
|---|---|
| HTTP | Status 422 with exactly one `maki-crypto-error` response header whose value is the token |
| gRPC | Status `FailedPrecondition` with exactly one `maki-crypto-error` metadata value |
| WebSocket | `{"id": n, "error": {"class": "integrity", "reason": "<token>"}}`, or `"class": "unsupported-context"` for a context refusal |

A token is compared exactly. A missing, unknown, repeated or comma-joined
value, or a token on any other HTTP or gRPC status, is not one of these
signals: the response is classified by its status alone. A WebSocket frame
that repeats a member is read from its last occurrence, so its class is the
last `class` of its last `error`. An `integrity` or `unsupported-context`
class selected this way is a contract error when its `reason` is absent, is
not a string or is not one of that class's two tokens, or when the frame
repeats `id`, `error`, `class` or `reason`.

In each table below a row applies only when no row above it does.

| HTTP response | Error |
|---|---|
| 2xx | None; the body must satisfy the response mapping, or it is a contract error |
| 422 with exactly one `maki-crypto-error` header, holding a token | Integrity failure or unsupported context, by the token |
| 429 | Throttled |
| 408 | Retryable |
| 3xx, 401, 403, 404, 405, 407, 410 | Endpoint failure; a redirect is never followed |
| Any other 4xx, such as 400, 409, 413 or a 422 without one token | Request error |
| Any other status, such as 500, 502, 503 or 504 | Retryable |

| gRPC status | Error |
|---|---|
| `OK` | None; the reply must be one message that answers the request's items, or it is a contract error |
| `FailedPrecondition` with exactly one `maki-crypto-error` metadata value, holding a token | Integrity failure or unsupported context, by the token |
| `ResourceExhausted` | Throttled |
| `Unauthenticated`, `PermissionDenied`, `Unimplemented` | Endpoint failure |
| `InvalidArgument`, `NotFound`, `OutOfRange`, any other `FailedPrecondition` | Request error |
| Any other status: `Unavailable`, `DeadlineExceeded`, `Aborted`, `Internal`, `Cancelled`, `Unknown`, `AlreadyExists`, `DataLoss` | Retryable |

A gRPC response with an HTTP status other than 200 and no `grpc-status`, such
as a proxy's error page, is classified by that HTTP status: 401, 403 and 404
are endpoint failures and every other status is retryable.

| WebSocket `error.class` | Error |
|---|---|
| `integrity` with one of its two `reason` tokens | Integrity failure |
| `unsupported-context` with one of its two `reason` tokens | Unsupported context |
| `throttled` | Throttled |
| `retryable` | Retryable |
| `bad-request` | Request error |
| Anything else, a missing class included | Contract error |

A WebSocket response whose `error` is `null`, as serializers that write an
absent optional field as `null` send it, is not an error frame: it is read as
if `error` were absent, so its `items` must answer the request. Any other
`error` value, one that is not an object included, makes the frame an error
frame, classified by the table above.

A WebSocket error frame cannot report an endpoint failure. The upgrade that
opens a connection can, as described [above](#websocket-and-grpc-contracts).

A failure without such an answer is classified the same way on all three
transports: a timeout or a lost connection, also one that cuts a reply short,
is retryable, and a TLS authentication or protocol failure is an endpoint
failure. On an established connection, a reply that breaks the framing of the
transport's messages or its size limit (`max_response_bytes`,
`max_message_bytes`, `max_frame_bytes`) is a contract error: an HTTP/1.1
response head or chunked body that does not parse, or a body that only the
connection's close ends; a gRPC message whose length prefix, count or final
status breaks the gRPC protocol, or a stream that ends inside a message; a
WebSocket frame that breaks the WebSocket protocol or is not a JSON text frame
with a numeric ID. A TLS failure is recognised wherever the TLS error reaches
the transport: in the connection attempt; for HTTP and WebSocket also on an
established connection while a request waits for its reply (a record that
does not decrypt, a fatal alert from the server); and for gRPC when the
library reconnects inside an established channel (a server restarted with a
certificate Maki does not trust). On an established connection the request
was handed over and counts as sent; so does the gRPC reconnect, since the
library holds the request while it reconnects. No later call uses that gRPC
channel, also one no call has completed on yet: the next call opens a new
connection through Maki's own connection attempt, which sends no request
before the connection is ready, and whose failure therefore counts as unsent.
Over HTTP the endpoint failure names what failed, from the TLS library's typed
error, as in "TLS authentication or protocol failure: invalid peer
certificate: expired" (or "unknown issuer", "not valid for the endpoint's
name", "received fatal alert: BadCertificate"); the names a certificate
presents are never shown.
Four failures are classified otherwise:

- A WebSocket upgrade reply that is not a valid upgrade (a 101 without the
  upgrade headers or with the wrong accept key, a status below 300 or above
  599, a head that is not HTTP) is an endpoint failure, like a refused upgrade.
  An upgrade reply cut short by a lost connection is retryable.
- An HTTP/2 error under a gRPC call, a reset stream or a GOAWAY, becomes the
  gRPC status that the gRPC library derives from it and is classified by the
  gRPC table above. A reset, and a GOAWAY that refuses the call (its last
  stream ID is below the call's stream, so the server did not process it), is
  classified by its error code: `ENHANCE_YOUR_CALM` is throttled
  (`ResourceExhausted`; a gRPC server's keepalive policy sends it to a client
  that pings too often), `INADEQUATE_SECURITY` is an endpoint failure
  (`PermissionDenied`), and every other code is retryable. A GOAWAY that
  accepted the call and then closes the connection under it is retryable
  whatever its code. Either way the request was handed to the connection and
  counts as sent, so a call that a GOAWAY refused is sent to another endpoint
  only when the provider is `retry_safe`. The next call opens a new
  connection.
- A TLS failure on an established gRPC connection, while a call waits for
  its reply (a record that does not decrypt, a fatal alert from the server),
  does not reach Maki as one. The HTTP/2 library keeps only the kind and text
  of that connection error, or cancels the call with "connection closed", and
  Maki never classifies by text: the call is classified by the status the
  library derives, usually `Unknown`, `Cancelled` or `Unavailable`, which is
  retryable and counts as sent. A gRPC server that refuses the client
  certificate under TLS 1.3 is such a failure: it refuses it after the client
  has finished its side of the handshake, so the refusal reaches the first
  call, not the connection attempt. The server's log names the refusal. Under
  TLS 1.2 the refusal happens inside the handshake and is an endpoint
  failure, and HTTP and WebSocket report it as one when the server's alert is
  read before the connection is lost. On any transport, a server that resets
  the connection before the client has read its alert leaves only a lost
  connection, which is retryable.
- A TLS 1.2 connection whose traffic keys have encrypted as many records as
  the cipher suite allows (2^24 for AES-GCM, rustls's limit) is closed by
  rustls with `close_notify`. The write that would exceed the limit fails at
  once, before any of it is sent, and the requests in flight on that
  connection fail as a lost connection: retryable and counted as sent (over
  gRPC, with the status the library derives). It is not an endpoint failure,
  and the next request opens a new connection. Such a request of a provider
  that is not `retry_safe` is not sent again, and its operation fails. TLS
  1.3 connections update their keys instead and never reach the limit.

Each error's message carries a fixed prefix, and the dispatcher handles each
kind differently:

| Error | Message prefix | What the dispatcher does |
|---|---|---|
| Retryable | `retryable:` | Counts a failure on the endpoint's circuit breaker, fails over to another endpoint, then retries with backoff under the availability policy |
| Throttled | `throttled:` | The same as retryable, with no extra backoff |
| Endpoint failure | `endpoint fatal:` | Opens the endpoint's circuit at once; the request fails over like a retryable one |
| Request error | `non-retryable request:` | Fails the operation at once: no retry, no failover, no breaker charge |
| Integrity failure | `integrity failure:` | The same as a request error |
| Unsupported context | `unsupported crypto context:` | Fails the operation at once: no retry, no failover, no breaker charge |
| Contract error | `provider contract violation:` | Counts a failure on the breaker and never sends this operation to that endpoint again; it moves to another validated endpoint only when the provider is `retry_safe` |

With `retry_safe = false`, a retryable, throttled or endpoint-failure error on
a request that may have been sent is returned without another attempt (see
[above](#websocket-and-grpc-contracts)).

At attach, a provider that declares `integrity` or `context_binding` is
given negative probes: tampered ciphertexts to decrypt, and an intact one to
decrypt under a changed unit index, volume UUID, format version or
compatibility ID. The tampered ciphertexts, sent one at a time, are an intact
one with one bit of its middle byte flipped, with its last byte changed and,
when it is shorter than `max_ciphertext_size`, with one zero byte appended.
The changed volume UUID differs from the volume's in its last 12 hexadecimal
digits only, so it is a well-formed UUID of the same version and variant.
Only these answers pass:

| Probe | Passes with |
|---|---|
| Tampered ciphertext (`integrity`) | An integrity failure, to each of them. Any successful reply fails the probe, whatever plaintext it carries |
| Changed unit index or volume UUID (`context_binding`) | An integrity failure, or a well-formed reply whose plaintext differs from the original |
| Changed format version or compatibility ID (`context_binding`) | The same, or a context refusal that names the changed field |

A retryable, throttled or endpoint-failure answer to a probe is inconclusive:
the endpoint is quarantined, or the attach fails when no other endpoint is
reachable (a lone endpoint that answered only retryable or throttled errors
and whose probe request may be sent again is retried under the availability
policy instead, as described [above](#websocket-and-grpc-contracts)). A contract error fails the
self-test and the attach. Any other answer, such as a 400, a 422 without a
token, a gRPC `InvalidArgument` or a WebSocket `bad-request`, refuses the
attach, because the declared capability was not proven. The cross-endpoint
check reads a refusal the other way: an endpoint that answers another
endpoint's ciphertext with an integrity failure or a request error is not
interchangeable with it, and the attach is refused.

## Sealed metadata

New `maki volume setup` configurations select sealed metadata v1. The
[quick start](getting-started/quickstart.md) shows both references. The
daemon reads `backing.metadata_key` through the usual credential source.
Offline creation, inspection and checking read `backing.offline_metadata_key`
when set, otherwise `backing.metadata_key`. An explicit offline reference
must name a file holding the same secret. A read failure stops the command.
Keep that file outside the backing, restrict its permissions and back it up
separately. The packaged setup uses a root-only file and makes its contents
available to the daemon as the systemd credential `crypto-token`.

Supply 32 or 64 random bytes in the local key format. Setup reuses the
local data key as input to HKDF with separate metadata labels. With a
remote provider, provision a separate local metadata key. If the provider
uses `crypto-token` for authorization, give the metadata key its own systemd
credential and file. Maki rejects reuse of either metadata key reference
for HTTP headers, gRPC metadata or a TLS client key. It compares credential
references and cannot detect a copy of a secret stored under another name.
Losing the metadata key makes even the volume geometry unavailable to Maki.

Manual `maki volume create` selects this format only when `metadata_key` is
set. The setting is incompatible with `rollback_protection`. Leave the
configuration of existing volumes unchanged. Changing formats or keys
requires [migration](durable-recovery.md#sealed-metadata-v1).

Each catalog or map copy costs 28 extra bytes. Slot and segment header
sizes stay fixed. Each journal record costs 28 extra bytes. Allow for
whole-copy authentication buffers and additional reads when persisting
metadata. File names, lengths, sparse allocation and I/O activity remain
[observable](storage-threat-model.md).

## Container

`[backing.container]` keeps a new volume, journal and metadata included, in
one encrypted file of a fixed size, so that the backing directory shows
neither the volume's structure nor how much of it is in use. It needs
`backing.metadata_key`, whose secret then protects the container's pages
instead of single metadata files, and is refused together with
`rollback_protection`. `maki volume setup --container <layout>` writes the
section. [What each layout hides from whom, its costs and its
limits](access-pattern-protection.md) come first: `fixed` is no protection
against someone who compares several copies of the disk or watches its I/O,
`write-oblivious` none against someone who watches reads, unless
`reads = "resident"`, and `oblivious`, which is, costs a hundred times the I/O.

Attach and the offline commands refuse a container without the section, the
section without a container, and a `layout`, `size`, `write_buffer_bytes` or
`batch_pages` other than the container's. `write_interval_ms`,
`batches_per_interval` and `reads` say how an attached container is
[written and read](access-pattern-protection.md#hide-when-and-how-much); they
may change at every attach. The container holds the volume and its journal at
their largest, so `checkpoint_reserve_bytes` and
`journal_emergency_reserve_bytes` have no effect in it. A `journal_max_bytes`
raised, or a `journal_segment_size` lowered, beyond what the container was
made for is refused too.

## Backing directory identity

On Linux, `backing.root` and its ancestors must be real directories; symlink
aliases are refused. The backing pins the selected directory with an open
descriptor. Subsequent file, lock, rename, removal, listing, directory sync,
and free-space operations resolve through directory descriptors without
following symlinks. Renaming the root and replacing its old pathname cannot
redirect an existing backing instance to another volume.

Only a command that creates a volume, such as `volume create`, makes a
missing root; attach, `check` and `volume inspect` refuse it with its path and setting
([volume lifecycle](operations.md#volume-lifecycle)).
When the backing creates missing root directories, it synchronizes their
directory entries before returning. Creation therefore requires read access
to each parent that will receive a new directory, as well as write and search
access. Existing ancestors still need only search access; one the process may
not write, because of its mode or because it is immutable (`chattr +i`), is
not an error. Opening a root also
retries directory synchronization on writable, readable ancestors on its own
filesystem, so a previously failed creation cannot bypass the durability
barrier merely because its directories now exist. The directory that holds the
root's own name, when it is on the root's filesystem, is synchronized whenever
the process can read it, even when the process may not write it: in the
packaged layout root creates the volume directory in `/var/lib/maki`
(`root:maki 0750`, and read-only in the service's view), and opening the
volume as the daemon user makes that name durable. It is skipped on a
read-only filesystem.

Keep the backing tree writable only by its owner. Descriptor confinement does
not authenticate file contents or prevent a process with direct write access
from altering the volume. Other development platforms retain pathname-based
checks; this Linux confinement guarantee does not apply to them.

## NBD request limits

`nbd.socket`, when set, is a startup contract with the native nbdkit
listener. The plugin verifies the actual listening descriptor's pathname
before recovery, control binding and READY; a mismatching `nbdkit -U` path
fails startup. Merely creating another socket at the configured path does not
satisfy that check. The packaged unit uses `/run/maki/<volume>/nbd.sock`;
custom paths require a matching service launch and directory/sandbox policy.
When unset, the manual launch chooses the listener's path. Set or unset,
every listener nbdkit has must be a Unix pathname socket: a TCP listener
(nbdkit started without `-U` listens on TCP port 10809 on every interface), a
vsock listener or an abstract Unix socket fails startup before recovery,
control binding and READY, also when socket activation hands it over beside
the configured socket. Native control `status` reports the
observed pathname as `nbd_socket` (or null if there is no unique pathname
listener, as under `nbdkit -s`). Non-native adapter contexts have no observed
listener.

`nbd.connections` must be `1`; multi-connection operation is disabled.

`nbd.threads` sets the number of Tokio runtime worker threads used by the
plugin. The default is 64, and the supported range is `1..=256`. This is
not the process's total thread count: nbdkit owns its native callback
thread pool, and Tokio may also create blocking-operation threads. The
plugin allows parallel nbdkit callbacks; changing `nbd.threads` does not
configure nbdkit's callback pool.

Request admission is controlled separately by `limits.max_active_callbacks`
and `limits.max_plaintext_bytes`. Increasing the runtime worker count does
not increase those limits or establish a tested throughput guarantee.

nbdkit bounds the callbacks before either: on the one connection it runs at
most `--threads` of them at once, 16 when the option is not given (nbdkit(1)),
and the packaged `maki@.service` does not give it. Each NBD request holds one
callback until it is answered, a request longer than `maximum_io` included
(its pieces run one after another), so the packaged daemon serves at most 16
requests at once. With the defaults `limits.max_active_callbacks` (64) never
holds a request back on count: its slots above 16 serve only the further
provider batches of requests that split into several
([batching](#batching-and-pending-bounds)). At most 16 of the 64 runtime
workers have a request to serve, and raising `nbd.threads` or
`max_active_callbacks` admits no more requests. With a remote provider that
coalesces, 16 single-unit requests of 4 KiB reach neither
`crypto.batch.target_items` (64) nor `target_bytes` (256 KiB), so `max_wait`
closes each such batch.

To serve more requests at once, replace the packaged command in a drop-in
that adds `--threads` and keeps everything else (`systemctl cat
maki@<volume>.service` shows it; the RPM's unit runs `/usr/sbin/nbdkit`
instead of Debian's `/usr/bin/nbdkit`):

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/nbdkit \
    --foreground \
    --threads 64 \
    -U /run/maki/%i/nbd.sock \
    /usr/lib/maki/maki-nbdkit.so \
    config=/etc/maki/volumes/%i.toml
```

Choose the value together with `limits.max_active_callbacks`: callbacks above
that limit wait for admission on nbdkit's threads, and each admitted request
takes a slot that the further batches of another could have used. nbdkit
keeps each request's data, written or read, in a buffer of its own, outside
the plugin's page-locked buffers, so more threads hold more plaintext and more
memory there: measure the [memory envelope](performance.md#establish-a-memory-and-capacity-envelope)
again at the new value. A replaced `ExecStart` does not follow later changes
the package makes to its command; compare it with the packaged unit at each
upgrade.

The plugin advertises `minimum_io`, `preferred_io`, and `maximum_io` through
nbdkit's block-size callback. The configured and stored export size must be a
multiple of `minimum_io`, so every exported byte is accessible. A larger
minimum can therefore require a different setting for an existing small volume.
The adapter rejects read/write requests with zero
length, invalid minimum-size alignment or an out-of-range end with EINVAL,
before copying write plaintext or entering the engine. Negotiation is advisory
and the Linux NBD driver does not honour the maximum (Debian 13's 6.12 kernel
sends writes up to `max_sectors_kb`, 1280 KiB by default), so a read or write
longer than `maximum_io` is served in chunks of at most `maximum_io`, each
copied and admitted on its own; FUA applies to the last chunk, whose journal
sync covers the others (R5-038). The engine itself still refuses anything
larger, so the value keeps bounding the plaintext and journal headroom of one
engine request. A trim or zero request is chunked the same way (the Linux nbd
driver sends much larger discards). `preferred_io` remains a performance
hint.

The kernel device takes its block size from the attach configuration's
`device_block_size` (default 4096), which `maki-attach` refuses above the
host's kernel page size (4096 bytes on x86-64 and most other Linux hosts). The
kernel then aligns its requests to that block size only, and the adapter
refuses every request not aligned to `minimum_io`, which is at least
`volume.device_block_size`. A volume created with `volume.device_block_size`
above the host's page size therefore cannot be served through the kernel
device on that host, and the setting is fixed at creation: `maki volume
create`, `maki check` and attach warn about a value above 4096. A userspace
NBD client that honours the advertised minimum is not affected.

This negotiation path was verified with the installed nbdkit header and a real
rootless nbdkit/libnbd connection. Older clients can still connect, but requests
outside the configured constraints fail cleanly.

## Read cache

`cache.mode = "read"` keeps decrypted units in a versioned LRU keyed by
`(unit, write_sequence)`, bounded by `cache.max_bytes` and `cache.ttl`, with
entries in zeroizing buffers that are page-locked as
`security.memory_lock_mode` selects. `cache.lock_memory` and
`cache.zeroize_on_evict` are accepted but select neither: an entry is zeroized
when its last owner drops it whatever `zeroize_on_evict` says, and
`lock_memory = false` does not unlock entries (validation only refuses
`lock_memory = true` with `memory_lock_mode = "off"`). A read
first establishes each unit's current version — the overlay entry, or the
64-byte slot header — and serves a hit without reading the ciphertext
payload or calling the provider; a miss reads, verifies and decrypts the
payload and caches the result. A newer write changes the sequence, so a
stale entry can never be served.

Two consequences to know:

- The cache saves the payload read and the crypto call, not the header
  read: a hit still costs one small read (usually from the page cache).
- A hit does not re-verify the on-disk payload CRC of a version that was
  verified when it was cached. Payload-only damage that appears afterwards
  is therefore served from the cache until the entry is evicted by TTL,
  LRU pressure, a resize, or a newer write; header-level damage (an
  undecodable header, a foreign unit) still refuses the read, and
  `maki check --deep` reports the payload damage. Set `cache.ttl` with that
  window in mind, set `cache.verify_on_hit = true`, or keep `mode = "off"`
  for a workload with its own cache.

`cache.verify_on_hit = true` (default `false`) closes that window: every read
reads and CRC-checks the ciphertext payload exactly as a miss does, so payload
damage is EIO at once, and a hit saves only the provider call. Use it when the
decryption, not the storage read, is the cost you want the cache to remove
(a remote provider, for example). It is read at attach; changing it needs a
restart.

The size and TTL are runtime settings:

```sh
maki reload <config> cache --max-bytes 1048576 --ttl 1s
maki reload <config> cache --ttl 1s
```

Omitting `--ttl` preserves the current TTL, and omitting `--max-bytes` preserves
the current size; at least one is required. `--max-bytes` takes the byte-size
syntax of `cache.max_bytes` (`1048576` or `1MiB`), and the CLI sends it as a
byte count. The control payload takes an integer
`max_bytes`, a `ttl` string using the same duration syntax as this
configuration, or both. Startup accepts a `cache.max_bytes` of at least one crypto unit, even one
larger than the device (such a cache can at most hold every unit), but a reload
refuses a size larger than the device: on a volume smaller than its configured
cache, change only the TTL, or give a size no larger than the device. Both
settings are validated before either changes; unknown fields, an empty payload,
zero or invalid TTL, a size below `volume.crypto_unit_size` or
above the device size, and a disabled cache are refused. A new TTL applies to
existing entries using their original insertion times; it does not refresh them.

## Journal bounds

| Setting | Enforced as |
|---|---|
| `backing.journal_segment_size` | Size at which the journal writer starts a new segment (4096 bytes to 1 GiB). It may be changed between attaches, lowered included: recovery accepts segments of any size up to that maximum |
| `backing.journal_max_bytes` | Hard limit on journal bytes on disk (at least twice the segment size; under `backing.rollback_protection`, at most the capacity less both reserves, see [capacity and durability](rollback-protection.md#capacity-and-durability)). The worker checkpoints at half of it; a write that would exceed it checkpoints inline and fails with ENOSPC only if that cannot make room (see the inline reclaim paragraph below) |
| `backing.journal_emergency_reserve_bytes` | Enables write-admission free-space checks; writes fail with ENOSPC unless a fresh sample covers this reserve, checkpoint headroom, and the projected record/segment-header footprint |
| `backing.checkpoint_reserve_bytes` | Headroom preserved by write admission while the emergency reserve is enabled; the worker also checkpoints eagerly below this value |
| `limits.max_journal_pending_bytes` | Appended-but-unsynced journal bytes; checked before every record, including inside one request. Must hold a maximum ciphertext plus a 32-byte record header (60 bytes with sealed metadata) |
| `limits.max_overlay_bytes` (default 256 MiB) | Ciphertext held in memory by the overlay (journaled, not yet checkpointed records; each unit's latest and durable copy). A write whose projected charge would exceed it syncs and checkpoints inline first, and fails with ENOSPC only when that reclaim cannot make room; the worker checkpoints at half of it. Must hold twice the ciphertext for the greatest number of crypto units a legal request can touch, respecting export size and minimum I/O alignment, or be `0` to disable |
| `limits.max_overlay_entries` (default 262144) | Units the overlay may hold, whatever their payload (a v3 discard tombstone has none but still costs an entry). Same inline-checkpoint and ENOSPC behaviour; must hold the largest request in crypto units, or be `0` to disable |

An inline reclaim keeps what it frees for the write that ran it. From the
moment a write is refused for the journal or overlay bound until it has
appended, it holds a reclaim gate, and every other write or discard queues
behind it in arrival order instead of appending; reads, FLUSH and the
background worker do not wait. The writes that queued go on one at a time in
that order once it has appended; a later write that is within both bounds does
not queue behind them. Only admitted requests queue, so
`limits.max_active_callbacks` bounds the queue. Nothing is appended between
the reclaiming write's journal sync and its retry, so its checkpoint covers
every appended record, and ENOSPC means that the request does not fit even
then. The validated minimums of both bounds are therefore sized for one
maximal request, not one per concurrent callback.

The hard journal limit also has a configuration-dependent minimum for forward
progress after reclaim. It includes the largest request, the retained active
segment and every segment header that appending the request can create.
Small segment sizes can require many headers for one large request; twice the
segment size plus record bytes alone is not a sufficient minimum.

A request may contain more record bytes than the pending budget: the engine
syncs between records to keep the tail bounded. Configuration validation and
direct core attach both reject a budget smaller than one maximum framed record.
An intermediate sync failure stops further appends and is returned to the caller.

The default checkpoint worker interval is 30 seconds. An administrative
checkpoint applies durable records; a successful call that advances no sequence
does not postpone the worker's periodic sync of pending writes. After a failed
pass the worker waits one interval before it tries again, however many writes
cross the watermark meanwhile; a write that reaches `journal_max_bytes` still
checkpoints inline, and a success clears the wait. Each pass syncs unsynced
records before it checkpoints; a failed sync counts as a failed pass, but the
pass still checkpoints the records that were durable before it, whatever started
it (applying them, deleting the sealed segments they cover and shrinking the
overlay), and then waits, so a journal whose syncs keep failing still gives that
space and memory back. With nothing durable left to apply or reclaim, a pass
whose sync fails runs no checkpoint. The watermark counts only journal a
checkpoint can delete: the active segment is never deleted, so the worker
checkpoints for size only once a sealed segment exists. Half of
`journal_max_bytes` is always above one segment, so this only matters to an
engine embedded with a lower watermark, which then checkpoints once per sealed
segment instead of on every write.

The overlay bounds exist because `journal_max_bytes` is a *disk* budget: with
a slow or failing checkpoint the overlay would otherwise grow toward the whole
journal, and `limits.max_ciphertext_bytes` only governs the remote scheduler's
queue (reported as `maki_ciphertext_bytes`), not this structure. `maki metrics`
reports `maki_overlay_bytes` and `maki_overlay_units` (`maki status` does
not); the byte figure is the logical charge (a shared version is counted
twice), not process RSS, and the bound applies to that projection.

Free space is read with `statvfs` on Unix hosts. When the emergency reserve is
enabled, an unavailable or failed query fails write admission with ENOSPC,
and the refusal says which of the two it was, with a failed query's error;
`maki_backing_free_bytes` is null until a usable observation is available.

When the emergency reserve is enabled, every write admission refreshes free
space while holding the volume write lock. It requires enough space for the
configured emergency reserve and checkpoint headroom after all record bytes and
segment headers created by that request. A discard (v3) needs only the
emergency reserve: its tombstones carry no payload and their checkpoint writes
no slot data, so a raw discard of the exported device is still admitted when
free space is inside the checkpoint headroom. A filesystem on the volume
cannot use that: deleting a file is itself a write, and XFS `fstrim` forces a
log write before it discards, so both are refused there and the filesystem
sees I/O errors ([known limitations](status.md#known-limitations)). Keep
backing free space above the reserve plus the headroom, and recover from that
state by freeing space on the backing
filesystem, not inside the volume. Checked arithmetic fails closed on an
overflow. It does not reuse the statistics cache, so space lost or restored
between consecutive writes is observed even within the same second. Setting
the emergency reserve to zero retains the explicit admission opt-out; the
checkpoint threshold still controls the worker. Status and metrics read cached
observations and never initiate this filesystem query.

The thresholds do not reserve the volume's entire maximum layout. On Linux,
each write additionally uses `posix_fallocate` for its exact journal range and
the complete destination slot before the journal accepts the record. A new
shard also has both allocation-map copies and its catalog entry created and
synced first. An unrelated filesystem consumer therefore cannot take the
already allocated journal or slot blocks before checkpoint completes. That
holds only where the backing filesystem overwrites allocated blocks in place:
not for extents shared with a reflink copy, and not on a copy-on-write
filesystem ([backing store](deployment/support-matrix.md#backing-store-below-maki)).
One metadata store is an exception there too: an A/B copy that a power loss
left undecodable is emptied before it is written again, which releases its
blocks, so on a filesystem with no free block that store can fail with ENOSPC,
and with it the checkpoint, barrier or attach that needed it. The other copy
is untouched, acknowledged writes stay in the journal, and the operation
succeeds once space is available.
A reservation failure returns ENOSPC without consuming a journal sequence and
is retryable.

Untouched slots remain sparse and unreserved. Filesystem directory metadata,
copy-on-write amplification, snapshots, journal/checkpoint headroom beyond the
exact admitted ranges, and application or database temporary space still need
deployment capacity. Non-Linux development backings extend the file but do not
claim the Linux physical-allocation guarantee. Include the remaining costs in
capacity qualification instead of equating exported virtual size with backing
space.

## Batching and pending bounds

The serving endpoint set is bound to the selected provider plaintext unit:
`volume.crypto_unit_size + crypto.random_prefix_bytes`. Encrypt inputs and
decrypt results must match that size even when the provider profile advertises
other supported sizes, and the set reports that size alone to the layers above
it. Decrypt batching uses the selected logical plaintext
size; actual ciphertext bytes still count toward memory and dispatch admission
limits. A larger unused supported size does not prevent a smaller volume from
using its valid batch limit.

Remote providers are called through a batch scheduler (SPEC §30). Concurrent
requests are coalesced into one provider call when their items fit
`crypto.batch.max_items` / `max_bytes`; a batch is dispatched as soon as
`target_items` or `target_bytes` is reached, subject to dispatch capacity.
Otherwise, coalescing stops `max_wait` after the oldest live request entered
the admitted queue. Time spent queued behind other batches counts toward this
window, while time waiting for queue admission does not. A full lane can delay
dispatch beyond that deadline; available capacity does not start a new window,
but compatible requests that have already arrived then join the batch, up to
the targets, instead of each becoming a provider call of its own.
The daemon waits a window shorter than a millisecond, such as the default
150 µs, on a dedicated timer thread. The kernel's timer slack (50 µs by
default on Linux) and scheduling delays can postpone its wakeup. Tokio rounds every
deadline up to a whole millisecond; a `max_wait` of a millisecond or more
stays on tokio's timer and can end up to about a millisecond late.
A request's items are never split and keep
their order. Requests that touch the same unit are never coalesced: one
provider call never carries a unit twice. A single request with a repeated unit
number is rejected before queue admission. So is a request with a unit that the
dispatcher or the random-prefix wrapper refuses before sending anything: an
empty ciphertext (a damaged slot can record one), a ciphertext above the
provider's maximum, or plaintext of a size the provider does not accept or
that is not the selected unit. Such a request fails alone.
A rejection the provider itself returns for a coalesced
call reaches each request separately only when the provider is `retry_safe`
(each request is then re-sent alone); otherwise it reaches every request in
the call. Each lane keeps up to `limits.max_crypto_inflight_batches`
batches in flight at once (the dispatcher's own limits bound what reaches the
endpoints), so one slow batch does not serialize the requests behind it.
`limits.max_pending_crypto_items` bounds queued items per lane (one permit per
item, so a request of eight items counts as eight),
`limits.max_pending_crypto_bytes` bounds queued plaintext (encrypt lane) and
`limits.max_ciphertext_bytes` bounds queued ciphertext (decrypt lane); a full
queue applies backpressure. Local providers are called directly, since
coalescing an in-process cipher only adds latency: `[crypto.batch]`, the
pending bounds and the in-flight limits apply to remote providers only, and
validation holds only those to the batch. `maki status` reports the
scheduler under `crypto`, and metrics expose `maki_crypto_pending_items`,
`maki_crypto_pending_bytes` (both lanes; `maki_submission_queue_*` are their
aliases), the decrypt lane's queued ciphertext as `maki_ciphertext_bytes`, and
batch counters.

The engine splits a request into batches of at most the provider's
`max_items` and runs them concurrently: the request's own admission covers
the first, and each further batch runs only under an idle
`limits.max_active_callbacks` slot taken without waiting, so that limit still
bounds provider calls and a waiting request is never starved (R5-039). A
`remote-http` mapping without `items_path` sends one HTTP request per unit,
so it counts as `max_items = 1` whatever `[crypto.batch]` says, and the
scheduler dispatches each unit at once instead of coalescing it; the
per-endpoint and in-flight limits bound how many reach the vendor. With
10 ms of provider latency this took sequential 128 KiB reads and writes from
about 330 KiB/s to 2.8 MiB/s. A batched mapping (`items_path`) is still
cheaper per unit.

## Security settings

The default administrative socket is
`/run/maki-control/<volume>/control.sock`. The shipped runtime directories allow
`maki-admin` to traverse this tree while the NBD socket remains under the
daemon group's `/run/maki` tree. `control.socket` can override the path; its
parent directories must permit traversal by the configured control group.

The daemon applies `[security]` before attach and reports its posture under
`security` in `maki status`. Offline `maki` commands that use a remote witness
apply the volume's core-dump, memory-lock and swap settings to the CLI process
before loading its witness TLS identity. This includes volume creation,
inspection, checks and witness administration. They can run outside the
daemon's cgroup. Local metadata commands need no encryption key.

| Setting | Effect on Linux |
|---|---|
| `disable_core_dump` (default true) | `prctl(PR_SET_DUMPABLE, 0)` and `RLIMIT_CORE = 0`, verified after the call |
| `madv_dontdump` (default true) | Honoured through `disable_core_dump`; validation refuses it when core dumps stay enabled |
| `memory_lock_mode = "secure-buffers"` (default) | Attempts to `mlock` registered `SecretBuffer` allocations (including plaintext, keys and cache entries); shared pages stay locked until their last buffer owner releases them. A buffer whose `mlock` fails (`RLIMIT_MEMLOCK` exhausted) is used unlocked: it is counted in `security.secret_buffer_lock_failures` of `maki status` and in the `maki_secret_buffer_lock_failures_total` metric, and logged as a `WARN` at the first failure and each time the count doubles. `security.secret_buffers_locked` reports that the mode is in force, not that every buffer was locked. Local providers produce plaintext in place inside such buffers and encrypt in page-locked working buffers they keep for reuse (up to one per CPU, at most 64, per provider, unlocked when the provider is dropped), so encryption does not lock and unlock pages per unit; their expanded AES key schedules are page-locked in a `SecretBox` and zeroized on drop (see [local providers and key material](transport-memory.md#local-providers-and-key-material)). Separate transport allocations are described in [buffer lifetime limits](transport-memory.md) |
| `memory_lock_mode = "all"` | `mlockall(MCL_CURRENT \| MCL_FUTURE)`; a failure refuses attach (raise `LimitMEMLOCK`) |
| `memory_lock_mode = "off"` | No locking. `cache.lock_memory` defaults to `true` (also with the cache off), which validation refuses with this mode, so set `cache.lock_memory = false` too |
| `require_secure_swap_policy` (default false) | Requires readable, parseable `/proc/swaps` and accepts only RAM-only zram or dm-crypt with proven independent physical backing, including zram writeback. NBD ancestors, cycles, and unknown backing are refused. Device identity determines classification; keep the topology fixed while attached. See [swap dependency checks](operations.md#swap-dependency-checks). The shipped production example enables this policy |

Buffers are zeroized before their page-lock ownership is released. Exporting a
buffer as a plain vector releases that buffer's ownership and transfers the
zeroization obligation to the caller; other buffers sharing its pages retain
their locks.

Use process-wide locking when the daemon and offline witness commands must pin
current and future mappings. Set these fields in the volume configuration.

```toml
[security]
memory_lock_mode = "all"
require_secure_swap_policy = true
disable_core_dump = true
```

Size the service's `LimitMEMLOCK=` and the offline operator process's soft
memlock limit for their respective address-space peaks. Startup refuses a
failed `mlockall`. Later allocations and thread creation can fail when the
limit is reached. Exercise recovery and the intended peak workload before
selecting the limit. After attach, verify `security.process_locked = true` and
the enforced `security.swap_policy` in `maki status`. With the default
`secure-buffers` mode, alert on increases in
`maki_secret_buffer_lock_failures_total`.

A database runs in a separate process and the kernel also handles plaintext.
Set the database service's dump policy and the host's swap and hibernation
policy accordingly. See [buffer lifetime limits](transport-memory.md).

On non-Linux hosts, `all` and `require_secure_swap_policy = true` refuse
attach or use of offline witness credentials. A daemon with an explicit memory
budget also refuses attach. Other configurations allow portable development
and report `platform = "unsupported-platform"` with a warning.

### Measured memory budget

An optional `[security.memory_budget]` makes attach conditional on the actual
Linux cgroup-v2 and memlock policy. All three fields are required. Values below
illustrate the syntax; select them from measurements of the deployment's
recovery, I/O, checkpoint and provider-stall peaks:

```toml
[security.memory_budget]
max_bytes = "256MiB"
startup_headroom_bytes = "16MiB"
required_memlock_bytes = "32MiB"
```

`max_bytes` must be positive and exactly match the service cgroup's finite
`memory.max`. Headroom must be positive and less than that ceiling. The daemon
requires at least that much remaining charged memory in the leaf and every
visible finite ancestor, before hardening/recovery and again before returning
the recovered engine. A smaller ancestor ceiling is rejected because it changes
the configured envelope. The kernel throttles and reclaims a group above its
`memory.high` before `memory.max` is reached, so admission reads `memory.high`
at the same levels: a finite `memory.high` below `max_bytes` in the leaf or a
visible ancestor is rejected for the same reason, and the remaining memory of
a level is measured to the lower of its finite `memory.max` and `memory.high`
(leave `MemoryHigh=` unset, or at least `max_bytes`). Missing, malformed,
unreadable or unlimited leaf `memory.max` limits fail attach, and so does a
missing, malformed or unreadable `memory.high`. Ancestors may be unlimited; the
real hierarchy root has neither file. Paths come from `/proc/self/cgroup` and
`/proc/self/mountinfo`, including mountinfo escaping. Other mounts are compared with the cgroup-v2 mount
by their exact path bytes, so one elsewhere whose path is not UTF-8, contains a
newline or is deeply nested does not affect admission. Records are split by the
kernel's field layout, so a mount whose source is empty (printed as an empty
field) is read like any other. The table is read as a stream, so the number of
mounts does not limit admission; one record longer than 1 MiB is refused.
Admission reads the table again after the controller files and refuses when its
SHA-256 digest changed. Ambiguous mounts, subtree
mounts hiding ancestors, root membership, nested mounts shadowing controller
files and escaping paths are refused. Run under the host cgroup
namespace with the complete hierarchy visible; a container can hide further
ancestors, and visibility is not a proof of their headroom.

The actual soft `RLIMIT_MEMLOCK` must cover `required_memlock_bytes`. Use a
positive requirement for `secure-buffers`; `all` requires at least `max_bytes`,
and `off` requires zero. This admission check does not turn best-effort per-buffer
locking into guaranteed success: mapping/page overhead, privileges and subsequent
allocations can still cause failures. `mlockall` still must succeed in `all` mode,
and its virtual-address-space accounting can require more than the cgroup cap.

Set matching systemd limits with the
[opt-in drop-in template](../packaging/examples/maki@.service.d/20-memory-budget.conf).
Replace its placeholders before installation. The application reads kernel
state; it never changes cgroups or resource limits for this policy. Existing
configurations omit the section and retain their current behavior. On unsupported
platforms an explicit budget refuses attach. `maki status` reports the observed
limits and admission snapshot under `security.memory_budget`.

`MemoryMax` bounds cgroup-charged memory (including charged file cache and
descendants), not literal process RSS. Headroom is a startup snapshot, not a
reservation or a promise against OOM. Keep service membership and limits fixed
while attached; kernel enforcement continues after admission. Choose swap policy
separately. See the [measurement procedure](performance.md#establish-a-memory-and-capacity-envelope).

`maki@.service` sets `OOMScoreAdjust=-900`, so under host-wide memory pressure
the kernel's OOM killer picks processes at the default score, the workload's
among them, well before the daemon, whose death fails every write in flight and
starts `maki-recover@`. It is not
`-1000`: a daemon that grows without bound can still be killed. The score does
not bound the daemon's own memory; `MemoryMax` in the drop-in does, and an OOM
inside the daemon's own cgroup still kills the daemon.

## Capacity and limits

`volume.max_virtual_size`, `crypto_unit_size`, provider ciphertext bounds, slot
alignment, and NBD block sizes jointly define immutable volume geometry. Treat
geometry or on-disk format changes as migrations, not hot reloads. Attach
compares configured device block size, crypto unit size, shard logical size,
slot alignment, maximum ciphertext size and virtual size with the recovered
superblock before provider initialization. A mismatch refuses readiness with
the field and both values, and `maki check` reports every such mismatch.
Advertised NBD minimum I/O must also be a multiple
of, and at least as large as, the stored device block size. Mutable request and
resource limits remain independently validated operational settings.

`maki volume inspect` reports maximum units and shards, the full slot-file span,
and the A/B allocation-map and catalog bytes calculated from that geometry. For
the 16 TiB example with 4 KiB units, 4384-byte maximum ciphertext, 4608-byte
slots and 64 GiB shards, the full slot span is 18 TiB. Its allocation maps use
1,073,758,208 bytes across both copies at full allocation; the two full catalog
copies use 4,152 bytes. The last partial logical shard still contributes a full
shard file because shard files are created at their complete fixed length.

Every shard in the catalog keeps one open file descriptor while the volume is
attached. The daemon, `maki` and `maki-check` raise their soft
`RLIMIT_NOFILE` to the hard limit (at most 2^20) before opening a volume;
systemd's default hard limit is 524288 (2^19). `volume create` therefore
refuses a geometry with more than 262,144 (2^18) possible shards, half of that
default, and names the smallest `shard_logical_size` that fits. The bound
allows 16 PiB with the default 64 GiB shards and 16 TiB with 64 MiB shards.
Configuration validation and attach still accept an existing volume up to the
catalog limit of 2^24 shards. A lower hard limit (`LimitNOFILE=`) must leave
room for the shards plus the journal and connections, or writes into a new
shard fail and attach fails with `Too many open files`. That error names no
damage: raise the limit and attach again.

These values describe format files at maximum allocation. Add journal and
checkpoint headroom, filesystem allocation and metadata overhead,
copy-on-write behavior, and database temporary space when sizing the backing
filesystem. Sparse file lengths do not reserve those blocks. Geometry
validation rejects a possible shard count above the catalog limit and any
maximum-layout byte calculation that overflows `u64`.

Set request-count and byte limits together. In particular, size global and
per-endpoint concurrency below the memory and provider capacity available to a
single volume. The cache can be resized at runtime; provider identity, backing
root, geometry, and journal layout cannot.

## Key reference

Every key the parser accepts, by section. A default in code form is the value
an omitted key takes (`review_docs_config_reference.rs` in maki-format checks
each against the parser, and that every key of the configuration structs has
a row); `required` means the file does not parse without it, and *unset* means
the key has no value unless the note says what is used instead. A section
whose keys all have defaults may be left out. *Fixed at creation* marks the
settings that attach and `maki check` compare with the volume and refuse to
change (see [capacity and limits](#capacity-and-limits)); everything else is
read at each attach, and only the cache size and TTL change while attached
([read cache](#read-cache)). Byte sizes, durations and rates use the syntax
described at the top of this guide.

### Top level

| Key | Type | Default | Notes |
|---|---|---|---|
| `config_schema_version` | integer | required | Must be `1`. Read before the rest of the document, so a configuration written for another schema version is refused as `unsupported config_schema_version <N>`, not at its first key this release does not know |
| `volume` | table | required | |
| `crypto` | table | required | |
| `limits` | table | every key's default | |
| `backing` | table | required | |
| `cache` | table | every key's default | |
| `nbd` | table | every key's default | |
| `control` | table | every key's default | |
| `security` | table | every key's default | |

### `[volume]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `name` | string | required | 1–64 ASCII letters, digits, `_` and `-`, not starting with `-` |
| `max_virtual_size` | byte size | required | Size of the exported device; a positive multiple of `crypto_unit_size` and of `nbd.minimum_io`. Fixed at creation |
| `device_block_size` | integer | `4096` | A power of two from 512 to 65536. Fixed at creation. Above 4096 a warning: the attach helper gives the kernel device at most the host's page size ([NBD request limits](#nbd-request-limits)) |
| `crypto_unit_size` | integer | `4096` | Plaintext bytes encrypted as one unit; a multiple of `device_block_size`. Fixed at creation |
| `shard_logical_size` | byte size | `"64GiB"` | Logical bytes per shard data file; a positive multiple of `crypto_unit_size`. Fixed at creation |

### `[crypto]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `provider` | string | required | One of the [providers](#providers). Fixed at creation |
| `provider_policy` | string | `"unrestricted"` | `local-aead`, `local-aead-or-remote-contract` or `unrestricted` ([provider guarantees](#providers)) |
| `crypto_compatibility_id` | string | required | See [compatibility identity](#compatibility-identity). Fixed at creation |
| `random_prefix_bytes` | integer | `0` | `0`, or 16 to 256 in multiples of 16 ([random plaintext prefixes](random-plaintext-prefix.md)). Fixed at creation |
| `availability_policy` | string | `"stall"` | `stall` or `bounded-error` |
| `max_operation_time` | duration | unset | Required, and positive, with `bounded-error`; under `stall` it is not applied, and setting it draws a warning. With `bounded-error` and two or more endpoints, not longer than the transport `timeout` (twice it for a `retry_safe` WebSocket provider) draws a warning: the deadline can cut off a call before failover |
| `key` | credential reference | unset | The local providers' key, required by them ([credentials](#credentials-and-secrets)); its `name` is fixed at creation |
| `capabilities` | table | required | |
| `http` | table | unset | Required by `remote-http` |
| `websocket` | table | unset | Required by `remote-websocket` |
| `grpc` | table | unset | Required by `remote-grpc` |
| `batch` | table | every key's default | |
| `retry` | table | every key's default | |
| `retry_budget` | table | every key's default | |
| `circuit_breaker` | table | every key's default | |

### `[crypto.capabilities]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `mode` | string | `"declared"` | Only `declared` is accepted ([capability declarations](#capability-declarations-and-checks)) |
| `supported_plaintext_sizes` | array of integers | required | Must include `volume.crypto_unit_size + crypto.random_prefix_bytes` |
| `max_ciphertext_size` | integer | required | The largest ciphertext the provider returns for one unit; at least the provider plaintext size (`volume.crypto_unit_size + crypto.random_prefix_bytes`), and 28 bytes more for `local-aes-gcm-siv`. Fixed at creation |
| `stateless` | boolean | `true` | Reported with the provider's capabilities; nothing in this release depends on it. `false` is accepted with a warning, which `maki volume create` and `maki check` print and attach logs: every endpoint is still treated as able to decrypt what any endpoint encrypted |
| `retry_safe` | boolean | `false` | Whether a request that may have been sent can be sent again: by a retry, a failover or a WebSocket resend ([WebSocket and gRPC contracts](#websocket-and-grpc-contracts)) |
| `integrity` | string | `"none"` | `none`, `contractual`, or the legacy `verified`, which counts as `contractual` |
| `context_binding` | string | `"none"` | Same values; a declaration requires the context on the wire ([validation rules](#validation-rules)) |
| `replay_protection` | string | `"none"` | Same values. Reported with the provider's capabilities; nothing in this release depends on it |

### `[crypto.batch]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `target_items` | integer | `64` | A batch is dispatched once it holds this many items; at most `max_items` |
| `target_bytes` | byte size | `"256KiB"` | Or this many bytes; at most `max_bytes` |
| `max_items` | integer | `128` | Items per provider call |
| `max_bytes` | byte size | `"1MiB"` | Plaintext bytes per provider call; at least one provider plaintext unit for a remote provider |
| `max_wait` | duration | `"150us"` | How long coalescing waits after the oldest request ([batching](#batching-and-pending-bounds)); above 1 s draws a warning with a remote provider |

### `[crypto.retry]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `strategy` | string | `"exponential-full-jitter"` | The only strategy |
| `initial_delay` | duration | `"50ms"` | At most `max_delay`; also the spacing of an endpoint's attach probes |
| `max_delay` | duration | `"5s"` | Ceiling of one backoff |

### `[crypto.retry_budget]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `retry_ratio` | number | `0.20` | Retry tokens an endpoint earns per first attempt; finite and not negative |
| `burst` | integer | `16` | Most tokens an endpoint holds; the bucket is filled when the endpoint's circuit closes (unless `retry_ratio` is 0), and until its next failure a retry that succeeds returns its token |
| `minimum_probe_rate` | rate | `"1/s"` | Retries allowed with no token left; in `(0, 1000]` per second |

### `[crypto.circuit_breaker]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `failure_threshold` | integer | `8` | Consecutive failures that open an endpoint's circuit |
| `open_initial` | duration | `"1s"` | How long a circuit first stays open; also the first revalidation delay of a quarantined endpoint. At most `open_max` |
| `open_max` | duration | `"30s"` | Ceiling of the open time, which doubles after each failed probe |
| `half_open_max_requests` | integer | `2` | Probe requests in flight while half open |
| `success_threshold` | integer | `2` | Successful probes that close the circuit |

### `[crypto.http]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `endpoint` | array of tables | `[]` | `remote-http` needs at least one |
| `encrypt` | table | unset | Required by `remote-http`, as is `decrypt` ([remote HTTP mapping](#remote-http-mapping)) |
| `decrypt` | table | unset | |
| `tls` | table | unset | |
| `timeout` | duration | unset: 10 s | Not zero; under 600 ms or above 60 s draws a warning |
| `max_response_bytes` | byte size | unset: 8 MiB | Must hold the response to a full batch |

### `[crypto.http.<operation>]`

`<operation>` is `encrypt` or `decrypt`.

| Key | Type | Default | Notes |
|---|---|---|---|
| `method` | string | `"POST"` | `POST` or `PUT`, in any case |
| `path` | string | required | Starts with `/`; appended to the endpoint URL's path |
| `headers` | table | `{}` | Header name = string or credential reference; a sensitive name needs a reference ([credentials](#credentials-and-secrets)). The transport sets `Content-Length`, `Transfer-Encoding`, `Connection`, `TE`, `Upgrade`, `Expect` and `Trailer`, which are refused here; `Host` may be set |
| `query` | table | `{}` | Parameter name = string; never a secret |
| `body` | table | unset: a raw body | |
| `response` | table | unset: a raw response | |

### `[crypto.http.<operation>.body]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `type` | string | `"json"` | `json`, `raw` or `text` ([remote HTTP mapping](#remote-http-mapping)) |
| `encoding` | string | unset: base64 | Encoding of the payload; only with `type = "text"` |
| `fields` | table | `{}` | JSON pointer = field mapping, sent once per request (per item without `items_path`) |
| `items_path` | string | unset | JSON pointer of the batch array; unset sends one item per request |
| `item_fields` | table | `{}` | JSON pointer = field mapping, inside each batch element |

### Field mappings

The values of `body.fields` and `body.item_fields`, such as
`{ source = "payload", encoding = "base64" }`.

| Key | Type | Default | Notes |
|---|---|---|---|
| `source` | string | required | One of the sources in the [remote HTTP mapping](#remote-http-mapping) |
| `encoding` | string | unset: base64 | Only with `source = "payload"` |
| `value` | string, integer or boolean | unset | Required with `source = "constant"`, and only there |

### `[crypto.http.<operation>.response]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `type` | string | `"json"` | `json`, `raw` or `text` ([remote HTTP mapping](#remote-http-mapping)) |
| `data_path` | string | unset | JSON pointer of the payload, in the response or in each batch element. A per-item JSON response needs it (without it every response is refused); unset in a batch, each element is the payload string itself |
| `encoding` | string | unset: base64 | Encoding of the payload; not used with `type = "raw"` |
| `items_path` | string | unset | JSON pointer of the batch array; required with a batch body |
| `item_index_path` | string | unset | JSON pointer of the unit-index echo; required with a batch body |

### `[crypto.websocket]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `endpoint` | array of tables | `[]` | `remote-websocket` needs at least one |
| `tls` | table | unset | |
| `timeout` | duration | unset: 10 s | Not zero; covers the connection a request opens; above 60 s draws a warning |
| `max_frame_bytes` | byte size | unset: 8 MiB | Must hold a full batch |

### `[crypto.grpc]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `endpoint` | array of tables | `[]` | `remote-grpc` needs at least one |
| `tls` | table | unset | |
| `timeout` | duration | unset: 10 s | Not zero; above 60 s draws a warning |
| `max_message_bytes` | byte size | unset: 4 MiB | Must hold a full batch |
| `encrypt_path` | string | unset: `/maki.CryptoService/EncryptBatch` | Method path ([validation rules](#validation-rules)) |
| `decrypt_path` | string | unset: `/maki.CryptoService/DecryptBatch` | |
| `metadata` | table | `{}` | Key = string or credential reference; a sensitive key needs a reference |

### `[[crypto.<transport>.endpoint]]`

`<transport>` is `http`, `websocket` or `grpc`; each endpoint is one table of
the array.

| Key | Type | Default | Notes |
|---|---|---|---|
| `name` | string | required | Unique within the transport |
| `url` | string | required | A scheme the transport speaks; plaintext schemes only to loopback hosts; one already listed draws a warning |

### `[crypto.<transport>.tls]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `ca_file` | path | unset | Certificates added to the host's and the compiled-in roots; at most 1 MiB |
| `client_cert_file` | path | unset | Client certificate (over HTTP, also a combined certificate and key); at most 1 MiB |
| `client_key` | credential reference | unset | Client private key; WebSocket and gRPC require it with `client_cert_file` |
| `server_name` | string | unset | Refused: put the certificate's name in the endpoint URL |

### Credential references

An inline table such as `{ source = "credential", name = "crypto-token" }`,
used by `crypto.key`, `backing.metadata_key`, `backing.offline_metadata_key`,
`tls.client_key`, and HTTP header and gRPC metadata values ([credentials](#credentials-and-secrets)).

| Key | Type | Default | Notes |
|---|---|---|---|
| `source` | string | required | `credential`, `file` or `env` (`keyring` is refused) |
| `name` | string | required | The credential's name, or a `file` credential's absolute path |
| `format` | string | unset | Header and metadata values only: a template with exactly one `{}` and no control character but tab |

### `[limits]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `max_active_callbacks` | integer | `64` | NBD requests admitted at once; nbdkit's `--threads` (16 when not given) bounds them first ([NBD request limits](#nbd-request-limits)) |
| `max_plaintext_bytes` | byte size | `"128MiB"` | Plaintext of the admitted requests; must hold the largest request |
| `max_ciphertext_bytes` | byte size | `"160MiB"` | Ciphertext queued in the decrypt lane |
| `max_pending_crypto_items` | integer | `4096` | Items queued per lane |
| `max_pending_crypto_bytes` | byte size | `"128MiB"` | Plaintext queued in the encrypt lane |
| `max_crypto_inflight_batches` | integer | `32` | Batches in flight in each scheduler lane, and provider calls in flight across all endpoints |
| `max_crypto_inflight_bytes` | byte size | `"32MiB"` | Bytes of the provider calls in flight across all endpoints |
| `max_inflight_per_endpoint` | integer | `8` | Provider calls in flight to one endpoint |
| `max_inflight_bytes_per_endpoint` | byte size | `"8MiB"` | Bytes in flight to one endpoint |
| `max_journal_pending_bytes` | byte size | `"64MiB"` | See [journal bounds](#journal-bounds) |
| `max_overlay_bytes` | byte size | `"256MiB"` | `0` disables it ([journal bounds](#journal-bounds)) |
| `max_overlay_entries` | integer | `262144` | `0` disables it |

None of the other limits may be `0`.

### `[backing]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `root` | path | required | Absolute ([backing directory identity](#backing-directory-identity)) |
| `metadata_key` | credential | unset | Selects [sealed metadata](#sealed-metadata) on a new directory volume, or protects the [container](#container) |
| `offline_metadata_key` | file credential | unset | Offline source of the same secret, requires `metadata_key` |
| `rollback_protection` | table | unset | New volumes only ([rollback-protected backing](rollback-protection.md)) |
| `container` | table | unset | New volumes only ([container](#container)); requires `metadata_key` |
| `slot_alignment` | integer | `512` | A power of two of at least 512. Fixed at creation |
| `journal_segment_size` | byte size | `"256MiB"` | 4096 bytes to 1 GiB ([journal bounds](#journal-bounds)) |
| `journal_max_bytes` | byte size | `"4GiB"` | At least twice `journal_segment_size` |
| `checkpoint_reserve_bytes` | byte size | `"4GiB"` | Free-space headroom write admission keeps; the worker checkpoints early below it |
| `journal_emergency_reserve_bytes` | byte size | `"1GiB"` | `0` turns write admission's free-space check off |

### `[backing.container]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `layout` | string | required | `fixed`, `write-oblivious` or `oblivious` ([what each hides](access-pattern-protection.md#what-each-observer-learns)). Fixed at creation |
| `size` | byte size | unset | A size class: 4, 5, 6 or 7 times a power of two, at least `"1MiB"`. Unset takes the smallest that holds the volume and its journal. Fixed at creation |
| `write_buffer_bytes` | byte size | `"8MiB"` | Written data held in memory until a sync commits it, `"1MiB"` to `"1GiB"`. `fixed` uses twice this much memory and log space, the others four times as much space. Fixed at creation |
| `batch_pages` | integer | unset, which is 16 | Not with `fixed`: new pages in each batch or step, and as many moved ones; `8`, `16`, `32` or `64` ([costs](access-pattern-protection.md#costs)). Fixed at creation |
| `write_interval_ms` | integer | unset | Not with `fixed`: write the same amount every so many milliseconds, used or not, and nothing in between; `oblivious` also reads only then; 10 to 1000 ([steady pace](access-pattern-protection.md#write-at-a-steady-pace)). A full write buffer and the container's tables must be written within 20 seconds |
| `batches_per_interval` | integer | unset, which is 1 | Batches or steps at each interval, 1 to 8; requires `write_interval_ms` |
| `reads` | string | `"direct"` | `"resident"`, `write-oblivious` only, holds the whole container in memory, so that reads do not show on the disk ([memory](access-pattern-protection.md#hold-the-container-in-memory)) |

### `[backing.rollback_protection]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `witness_root` | path | `""` | A local witness directory; set exactly one of it and `remote` |
| `remote` | table | unset | A remote witness authority |
| `capacity` | byte size | required | A positive multiple of 4096, at most 1 GiB, and more than `backing.checkpoint_reserve_bytes` plus `journal_emergency_reserve_bytes`, so their defaults (5 GiB together) must be lowered. Fixed at creation |

### `[backing.rollback_protection.remote]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `address` | string | `""` | One numeric socket address; set exactly one of it and `addresses` |
| `addresses` | array of strings | `[]` | 1 to 8 numeric socket addresses ([endpoint sets](#remote-witness-endpoint-sets)) |
| `storage_identity` | UUID string | unset | Required with `addresses` |
| `server_name` | string | required | Name the witness certificate is verified for |
| `timeout_ms` | integer | required | Milliseconds, 1 to 60000, for the whole attempt sequence |
| `ca_file` | path | required | |
| `client_cert_file` | path | required | |
| `client_key_file` | path | required | A secret file (`0600` or `0400`) |

### `[cache]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `mode` | string | `"off"` | `off` or `read` ([read cache](#read-cache)) |
| `max_bytes` | byte size | `"256MiB"` | At least `volume.crypto_unit_size` when `mode = "read"`. Changeable while attached |
| `ttl` | duration | `"30s"` | Changeable while attached |
| `lock_memory` | boolean | `true` | Selects nothing; `true` is refused with `security.memory_lock_mode = "off"` |
| `zeroize_on_evict` | boolean | `true` | Selects nothing: entries are always zeroized |
| `verify_on_hit` | boolean | `false` | Re-reads and checks the ciphertext on every hit |

### `[nbd]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `socket` | path | unset | When set, the listener nbdkit must have ([NBD request limits](#nbd-request-limits)) |
| `device_block_size` | integer | unset: `volume.device_block_size` | Must equal it when set |
| `minimum_io` | integer | `4096` | A power of two from `device_block_size` to 65536 |
| `preferred_io` | integer | unset: `volume.crypto_unit_size`, at least `minimum_io` | At most 32 MiB |
| `maximum_io` | byte size | `"1MiB"` | Largest piece of a request the engine takes at once; longer NBD requests are served in pieces |
| `threads` | integer | `64` | Tokio worker threads, 1 to 256; not nbdkit's `--threads` ([NBD request limits](#nbd-request-limits)) |
| `connections` | integer | `1` | Must be `1` |

### `[control]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `socket` | path | unset: `/run/maki-control/<volume>/control.sock` | |
| `group` | string | unset: the daemon's group | Group of the control socket ([control plane](operations.md#control-plane)) |

### `[security]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `memory_lock_mode` | string | `"secure-buffers"` | `secure-buffers`, `all` or `off` ([security settings](#security-settings)) |
| `disable_core_dump` | boolean | `true` | |
| `madv_dontdump` | boolean | `true` | Refused when core dumps stay enabled |
| `require_secure_swap_policy` | boolean | `false` | |
| `memory_budget` | table | unset | |

### `[security.memory_budget]`

| Key | Type | Default | Notes |
|---|---|---|---|
| `max_bytes` | byte size | required | The service cgroup's `memory.max` ([measured memory budget](#measured-memory-budget)) |
| `startup_headroom_bytes` | byte size | required | |
| `required_memlock_bytes` | byte size | required | |

## Validate before use

Use a disposable backing root while reviewing a new configuration:

```bash
cargo run --locked -p maki -- volume create path/to/config.toml
cargo run --locked -p maki -- volume inspect path/to/config.toml
cargo run --locked -p maki -- check path/to/config.toml
```

Creating a volume writes metadata to the configured backing root. Do not point
an unreviewed configuration at an existing volume. Each command reads the file
under the [configuration file](#configuration-file) rules.

## Privileged attachment identity

The root-owned `/etc/maki/attach/<volume>.toml` is separate from the data-plane
volume configuration. Its template is
[`packaging/examples/attach.toml`](../packaging/examples/attach.toml). A
production attachment must pin the filesystem UUID and the LVM identity:

```toml
fs_uuid = "11111111-2222-3333-4444-555555555555"

[lvm_identity]
pv_uuids = ["111111-2222-3333-4444-5555-6666-777777"]
vg_uuid = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg"
lv_uuid = "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn"
```

When `[lvm_identity]` is present, all three fields are required. `pv_uuids`
must list the complete PV set without duplicates; its order is normalized.
Attach refuses a missing, additional, malformed or changed PV, VG or configured
target-LV UUID before activation. The pins are stored in the trusted attachment
record. Recovery does not read LVM metadata again: it checks the identity
attach persisted before activation against them, and the live mappings against
that identity or the post-activation mapping proof. Grow and detach also
require the current configuration, including the pins, to match that record
before any mutation.

Omitting the table remains accepted for old configurations and records, but
does not authenticate the discovered LVM metadata against an administrator's
expected identity. Do not use that compatibility mode for the production
profile. An executing attach without `[lvm_identity]`, or without `fs_uuid`
(or `--fs-uuid`), still runs but writes one `warning:` line for each missing
pin to stderr, the unit's journal, naming the attach configuration file and
what to add, and the plan's activation step ends in
`(LVM identity unpinned)`. Obtain the identifiers from a separately verified
host inventory; the helper never learns or rewrites them.
