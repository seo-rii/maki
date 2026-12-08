# Remote witness service

`maki-witness` is a single-volume freshness authority with TLS 1.3 mutual
certificate authentication, writer/admin roles and exact-predecessor
transactions. It supports either a durable local state directory or a pinned
etcd quorum shared by multiple stateless witness frontends. The quorum backend
provides replication and automatic leader failover; volume clients can also
fail over between frontends. The authority and its restore administration must
remain independent of backing snapshots. Recreating it from an older snapshot
can defeat freshness protection.

The rollback backing coordinates attach, takeover, enrollment recovery and
restore with this authority. See [rollback protection](rollback-protection.md)
and [the protocol design](rollback-protection-design.md). This page describes
executable setup and operator procedures. It does not report a production
deployment or an external qualification campaign.

The Debian and RPM packages hold only the client side: `maki volume witness`,
`takeover` and `restore`, and the `[backing.rollback_protection.remote]`
backing. They do not contain the `maki-witness` server, and nothing in them
provides its service account, state directory, systemd unit or manual page.
Build the server from the source archive of the release whose clients it will
serve (`maki-<tag>-source.tar.gz`, see
[rebuilding from a published source archive](releasing.md#rebuilding-from-a-published-source-archive)),
so that both ends speak the same
[authority protocol](#authority-protocol-compatibility), and provision its
account, directories, hardening and restart policy yourself.

## Initialize a local authority

Build the binary with `cargo build --release --locked -p maki-witness-cli`
from that source (it is not packaged).
Initialize one authority directory with a fresh, nonzero storage-identity UUID.
This identity differs from the inner volume superblock UUID. Run it as the
service account that will serve the authority (`maki-witness` here), below a
directory that account owns:

```sh
install -d -o maki-witness -g maki-witness -m 0700 /var/lib/maki-witness
runuser -u maki-witness -- maki-witness init /var/lib/maki-witness/volume 01234567-89ab-cdef-0123-456789abcdef
```

Initialization refuses existing state. Local `serve` holds the authority's
exclusive process lock (`remote.lock` in the state directory) until exit; a
second `serve` or an `init` on the same directory meanwhile is refused with
"the remote witness state directory's remote.lock is held by another
process". Copied local directories are separate
histories; they cannot be used as failover replicas.

`init` publishes the first record the way `serve` publishes every later one:
it writes and syncs `remote.next`, renames it to `remote.state` and syncs the
directory. An `init` that fails (on a full disk, for example), is killed or
loses power before the rename leaves no `remote.state`. Nothing was enrolled:
run the same `init` command again. Whatever it left in `remote.next` is
written over and is never read as state, and `serve` on such a directory
answers `remote witness is not initialized`. If `init` did not report success
and `remote.state` exists, the record was published: a second `init` answers
`remote witness already enrolled`, and `serve` makes the record durable
before it answers a request.

An empty `remote.state` is the one state neither command continues. `init`
and `serve` both refuse it, change nothing and say so:
`remote witness state file remote.state is empty`. The files cannot show
which of two things happened. Either an `init` of an older binary, which
created the file before writing it, stopped in between, or an enrolled
authority's state file was truncated. Only you can tell them apart. If this
authority has never been served (no `serve` ever reported readiness for this
directory), no volume can have been enrolled with it: remove `remote.state`
and `remote.next` from the state directory and run `init` again. If it has
served a volume, or you cannot rule that out, remove nothing and do not
initialize it again. A new authority starts at fence 0 without a current
root, so it accepts none of the volume's existing backing: attach, takeover,
restore and enrollment recovery all refuse, and the record of which state
was current is gone with the old file.

Whoever can write the state directory or its `remote.*` files can put an older
record back and roll the authority back. On Unix, `init` and `serve` therefore
require the directory (checked on the opened directory, without following a
symlink) and those files to be owned by root or by the user the command runs
as, and not writable by group or others; a sticky bit does not make shared
write access safe. Anything else is refused before state is written or the
listener is bound, with an error naming the owner. `init` creates missing
directories owner-only (`0700`) as the user that runs it, so an authority
initialized as root must be handed over with `chown -R` before the service
account serves it, and a `serve` run as root refuses a directory owned by the
service account. Group and other read access is allowed: the files hold the
public record that any authenticated client can inspect and SHA-256 digests of
the last request and of the current random 256-bit session capability, which do
not reveal the capability. The check covers the state directory, not its
ancestors; keep those writable only by root or the service account.

Provision a server certificate with the intended DNS name or IP address in its
subject alternative names, plus separate writer and administrator client
certificates. The server CA bundle trusts the client issuers, and clients trust
the server issuer. Each client must also appear in every frontend's explicit
leaf-certificate allow-list. Calculate fingerprints with:

```sh
maki-witness fingerprint /etc/maki-witness/writer.cert.pem
maki-witness fingerprint /etc/maki-witness/admin.cert.pem
```

A local `server.toml` contains:

```toml
state_dir = "/var/lib/maki-witness/volume"
listen = "127.0.0.1:9443"

[server]
timeout_ms = 5000
max_connections = 16

[server.tls]
ca_file = "/etc/maki-witness/client-ca.pem"
cert_file = "/etc/maki-witness/server.cert.pem"
key_file = "/etc/maki-witness/server.key.pem"

[[server.principals]]
certificate_sha256 = "REPLACE_WITH_WRITER_CERTIFICATE_SHA256"
role = "writer"

[[server.principals]]
certificate_sha256 = "REPLACE_WITH_ADMIN_CERTIFICATE_SHA256"
role = "admin"
```

Replace fingerprints with the printed 64-character lower-case SHA-256 values.
Run the authority under its intended service account:

```sh
maki-witness serve /etc/maki-witness/server.toml
```

Readiness follows credential validation, durable state open and socket bind.
The line includes the actual listening address. Service-manager integration
(no unit is shipped), network policy and independently managed persistent
storage are operator provisioning steps.

### Server log

After the listening line, `serve` logs to stderr (the service manager's
journal) at `info`:

- a refused request, before it is answered, with the client certificate's
  SHA-256 fingerprint: a certificate the CA trusts but the allow-list does
  not name (`WARN`, the fingerprint to add), or a resumed client certificate
  chain that no longer verifies at the current time (`WARN`, check the clock
  and certificate validity); and, with the role and the
  action name, a denial, a request answered as unavailable or rejected as
  invalid (`WARN`) and one that does not match the current record (`INFO`),
  each with the server's own error;
- once, as an `ERROR`, the moment a local authority's state can no longer be
  trusted and every later request is answered as unavailable until a
  restart, with its cause;
- a connection that failed before it was answered (a client that hung up,
  an untrusted or missing certificate, a timeout, an eviction from a full
  handshake table),
  a failed `accept` and a failed thread creation, each with its peer address
  where there is one and the error. Anyone who can reach the port can fail a
  connection, so each of these three kinds logs at most one line a minute;
  `omitted` counts the lines of that kind held back since the last one.

Requests that succeed are not logged. No request payload, credential or text
a peer sent is logged.

A local authority answers a change only after writing and syncing
`remote.next`, renaming it over `remote.state` and syncing the directory. A
failure before the rename (EMFILE, ENOSPC or EIO while opening, writing or
syncing `remote.next`, or a refused open of it) leaves `remote.state`
unchanged: that request is answered as unavailable and later requests are
served normally. So is a failure to read `remote.state` again, which `serve`
does before every request, that does not show the file changed: EMFILE or
EIO, but also a refused open (EACCES or EPERM from a re-owned file or
directory, or an SELinux denial) and a second hard link to the file, which a
backup that hard-links the directory (`cp -al`, rsnapshot) adds and the store
refuses. None of these is answered as a denial or a rejection, which a client
would take as final; `serve` logs nothing about them, so look for such a
cause on the server when clients report the witness unavailable. After a
failed rename or directory sync either state may be the published one, so
`serve` answers every request as unavailable until it is restarted; it keeps
running and does not exit by itself. The restart serves and re-publishes the
state it reads, and clients resolve their pending request against it. A
`remote.state` that changes or stops decoding while `serve` holds its lock
makes it refuse the next request as invalid, which a client takes as final
(it stops the session that sent it), and answer every later request as
unavailable until a restart; one that disappears is answered as unavailable.
`serve` logs the request answered as unavailable or invalid and, once, that
every later request is answered as unavailable until a restart, with the
cause. The restart then serves whatever valid state the file holds: find out
what changed it first.

## Initialize a replicated authority

Provision an independently managed, persistent etcd cluster with at least three
members and a working majority quorum. The backend uses etcd's TLS-protected
v3 KV gateway with linearizable reads and transactions. Every witness frontend
for this volume must use the same pinned cluster ID, storage identity and key.
No frontend maintains a local witness replica or initializes a missing key at
startup. A minority partition or unavailable quorum refuses freshness checks
and writes.

Use a dedicated etcd client CA that issues backend credentials only to the
witness service. Backend credentials grant access to the authority's KV state;
never distribute them to volume writers or administrators. Restrict direct
etcd access to trusted service processes. Frontend writer/admin certificates
and allow-lists govern the public witness protocol; they do not restrict a
client that has direct backend access. This feature does not configure etcd
membership, storage, network policy or authentication infrastructure.

Every FLUSH or FUA, like every other backing sync such as a checkpoint,
advances the authority record with an etcd transaction, so etcd's revision
history grows with the volume's write rate. Enable etcd auto-compaction and
monitor the backend quota: at the quota, etcd raises a `NOSPACE` alarm and
refuses writes, and the volume stops.

Record the actual cluster ID from trusted operator inspection. Configure it as
a quoted canonical decimal string so the full unsigned 64-bit range fits TOML.
Replace the example cluster ID and addresses below. The storage identity must be a fresh,
nonzero UUID. Create a standalone `etcd.toml`:

```toml
cluster_id = "1234567890123456789"
storage_identity = "01234567-89ab-cdef-0123-456789abcdef"
key = "/maki/witness/volume"
timeout_ms = 3000

[[endpoints]]
address = "192.0.2.21:2379"
server_name = "etcd-1.example.net"

[[endpoints]]
address = "192.0.2.22:2379"
server_name = "etcd-2.example.net"

[[endpoints]]
address = "192.0.2.23:2379"
server_name = "etcd-3.example.net"

[tls]
ca_file = "/etc/maki-witness/etcd-server-ca.pem"
cert_file = "/etc/maki-witness/etcd-service.cert.pem"
key_file = "/etc/maki-witness/etcd-service.key.pem"
```

Initialize the absent key explicitly. The command UUID must equal the pinned
`storage_identity`:

```sh
maki-witness init-etcd /etc/maki-witness/etcd.toml 01234567-89ab-cdef-0123-456789abcdef
```

This transaction refuses an existing key. If its reply is lost, inspect the
already enrolled key through a frontend; do not delete it and retry enrollment.
The authority value has no expiring lease.

For each frontend, retain `listen` and the `[server]` TLS/allow-list sections
shown above, remove `state_dir`, and add the following instead. The frontend's
listener address and server certificate can differ, but all client-facing
certificates must cover the configured common witness server name:

```toml
[etcd]
cluster_id = "1234567890123456789"
storage_identity = "01234567-89ab-cdef-0123-456789abcdef"
key = "/maki/witness/volume"
timeout_ms = 3000

[[etcd.endpoints]]
address = "192.0.2.21:2379"
server_name = "etcd-1.example.net"

[[etcd.endpoints]]
address = "192.0.2.22:2379"
server_name = "etcd-2.example.net"

[[etcd.endpoints]]
address = "192.0.2.23:2379"
server_name = "etcd-3.example.net"

[etcd.tls]
ca_file = "/etc/maki-witness/etcd-server-ca.pem"
cert_file = "/etc/maki-witness/etcd-service.cert.pem"
key_file = "/etc/maki-witness/etcd-service.key.pem"
```

Exactly one of `state_dir` and `[etcd]` is required. `serve` opens and verifies
existing quorum state before binding its listener. Keep `[etcd] timeout_ms`
below `[server] timeout_ms`, as in these examples (3000 and 5000): an etcd
operation also ends at the connection's deadline, which starts when the
connection is accepted, so with an etcd budget that is not below it an
operation that needs its whole budget ends there and its client gets no
answer. `serve` warns about such a configuration on stderr when it starts
(see [Failure and resource behavior](#failure-and-resource-behavior)).
Multiple frontends can serve this shared key; etcd serializes their
concurrent full-state CAS transactions. The same deterministic state machine
and canonical version 2 value serve both backends. Each transaction compares
its predecessor's complete bytes and modification revision. Each response
verifies the pinned cluster ID, and every selected record verifies the pinned
storage identity. An endpoint's cluster pin is checked by a read before
mutation on that endpoint.

Etcd leader failover and frontend failover retain the same history. Etcd
snapshot rollback, cluster recreation and changing the cluster pin require a
separate explicit authority migration; never reset a pin to accept an older
snapshot. The pin detects a different cluster, not a restore of the same one:
restoring an etcd snapshot with the original `--initial-cluster-token` and peer
URLs reproduces the same cluster ID, so frontends accept the older authority
state it holds. Such a restore is an administrator action outside the freshness
guarantee and belongs only in that explicit migration, never in routine etcd
recovery. Never restore the quorum with a volume backup. To move an existing file-backed authority volume to quorum mode, create a
separate destination with a fresh storage identity and perform a verified
logical data migration. Copying an existing local authority value into etcd
while its old service can still run would fork trusted history and is refused
as a migration procedure. Retire the old service and its credentials through
operator-controlled cutover after destination verification.

## Credential and configuration files

Configuration files are bounded to 64 KiB and reject unknown fields. On Unix,
they must not be symlinks or writable by group/others, and must be owned by
root or by the user that runs the command (`serve`, `init-etcd` or `inspect`).
A configuration owned by any other user is refused whatever its mode, because
its owner can rewrite the administrator allow-list, the key path or the
authority it names. A root-owned `0644` file suits both the service account
and root; a command run as root refuses a configuration owned by the service
account. Configurations hold no secrets, so group and other read access is
allowed. The writer and administrator configurations that the `maki volume`
commands read are volume configurations and follow the same owner and mode
rule, with exactly one hard link and at most 1 MiB
([configuration file](configuration.md#configuration-file)). Credential files are
regular files bounded to 1 MiB. Private-key files must not be symlinks or
accessible to group/others (`0600` is appropriate), and must be owned by root
or by the user the loading process runs as. A key owned by any other user is
refused whatever its mode, because its owner can read or replace it; a process
run as root therefore refuses a key owned by the service or daemon user. Run
the server as its service account. The remote `maki volume` commands load
their configuration's client key before they contact the authority, so run
`witness`, `snapshot` and `gc` with the daemon's writer configuration as the
daemon user (from a root shell, `runuser -u maki -- …`); a snapshot also
needs a backup directory that user can create. `witness` may instead use the
administrator configuration as
root. `takeover`, `restore` and `resume-enrollment` need the administrator
configuration: run them as root; they create the new writer namespace for the
daemon user that owns the backing root
([below](#snapshot-takeover-and-restore)). Certificates and CA bundles may have
any owner, but one that others may write is refused, and one its group may
write is read with a warning. The key loader accepts one
unencrypted PKCS#8, PKCS#1 RSA or SEC1 EC PEM block. Encrypted keys, bag
attributes, extra blocks and trailing non-whitespace text are refused.
Private-key PEM, base64 scratch and decoded DER are erased on drop; the pinned
rustls/ring path owns the signer. Certificate bundles cannot contain private
keys. Use absolute paths to avoid service-manager working-directory ambiguity.
A file that cannot be used is named in the refusal with its role and path
(`configuration`, `TLS CA bundle`, `TLS certificate`, `TLS private key`,
`state_dir`, and `listen` for an address that cannot be bound), and a
symlinked configuration or private key is refused as a symbolic link; `maki`
puts `[backing.rollback_protection.remote]` before the client's refusal.

The nbdkit process's opt-in memory admission policy is separate from the witness
service. Choose service-manager memory and locked-memory limits for the
frontends' workload and TLS credentials. The protocol limits below apply
independently of those deployment limits.

## Inspect through an authenticated endpoint

A standalone client configuration selects one frontend:

```toml
address = "192.0.2.10:9443"
server_name = "witness.example.net"
timeout_ms = 7000

[tls]
ca_file = "/etc/maki-witness/server-ca.pem"
cert_file = "/etc/maki-witness/writer.cert.pem"
key_file = "/etc/maki-witness/writer.key.pem"
```

```sh
maki-witness inspect /etc/maki-witness/client.toml
```

Numeric socket addresses keep DNS resolution outside the RPC path;
`server_name` is verified against the endpoint certificate. Inspection prints
the metadata record as JSON without claiming a writer session. Writer
certificates cannot authorize takeover, enrollment recovery or restoration.
Use the volume commands for administrative transitions so physical storage
preparation remains coordinated with authority activation.

Each successful claim installs a fresh random 256-bit session authorization
capability. The owning process keeps it only in zeroizing memory; the authority
stores its domain-separated digest separately from the public record. Activation,
advance and release require that capability in addition to the exact public
predecessor and authenticated role. Inspection never returns the capability or
its digest. Knowing the current session ID or sharing a writer certificate does
not authorize another process to release or modify that session. Administrative
takeover, enrollment recovery and restore install new capabilities and retain
their existing role and predecessor checks. Ambiguous commits resolve only the
same request, including its capability; losing the process's capability requires
the normal explicit administrative recovery procedure.

## Authority protocol compatibility

The authorization boundary uses wire version 2 and the `MAKIRW02` canonical
authority envelope (`format = 2`) for both local files and etcd. Version 1
requests and authority envelopes are refused, including an already active v1
session. There is no in-place upgrade: v1 has no private session authorization
that can be safely assigned to a v2 process. The outer remote COW marker and
manifest format, enrollment binding and inner volume formats are unchanged.

For an existing v1 deployment, keep its old service and client binaries together
and use them to read the exact trusted source. Initialize an independent v2
destination with a fresh storage identity, copy logical data with a trusted
reader/writer, and verify that destination before retiring the old service and
credentials. Do not copy or rewrite an authority record, clear its active claim,
reuse its identity, or convert a backing snapshot into fresh enrollment. A
new frontend refuses legacy state before binding its listener. Upgrade every
frontend and client for a given destination together; mixed wire versions do not
silently downgrade. A frontend answers a request of another wire version, or
one whose envelope has a field it does not know, with a refusal bound to the
request's id (`invalid_request`, or a denial for a certificate the allow-list
does not name) and logs the refusal, instead of closing the connection,
which looks like an outage. A client of this release reports either answer as
final and does not try the other frontends; one of another release receives
an answer in a version it does not read.

## Configure frontend failover

The volume configuration accepts either the existing single `address` or a
list of 1–8 unique `addresses`. A list requires the independently approved
`storage_identity` pin. Do not set both address forms:

```toml
[backing.rollback_protection]
capacity = "128MiB"

[backing.rollback_protection.remote]
addresses = ["192.0.2.10:9443", "192.0.2.11:9443", "192.0.2.12:9443"]
storage_identity = "01234567-89ab-cdef-0123-456789abcdef"
server_name = "witness.example.net"
timeout_ms = 21000
ca_file = "/etc/maki/witness/server-ca.pem"
client_cert_file = "/etc/maki/witness/writer.cert.pem"
client_key_file = "/etc/maki/witness/writer.key.pem"
```

Every listed frontend must use the same authority and role allow-list. Keep a
writer configuration for the daemon and a separate administrator configuration
with the administrator certificate/key, describing the same backing, identity,
geometry and capacity. Normal daemon operation needs no administrator key.
The volume client tries another authenticated frontend within its RPC deadline
on transport failure, keeping the exact operation ID and predecessor. A reply
from a different storage identity is refused. A list of independent local
state directories does not provide safe HA, even when they share an identity;
use a shared pinned quorum backend.

The client starts each call with the last frontend that returned a validated
record. This is only a routing hint: every call still reads the authority, and
all mutation retries preserve their exact operation and session authorization.
If the preferred frontend fails, the remaining frontends share the original
overall deadline and a successful alternate becomes the next preferred address.
Authentication failures, malformed records and predecessor conflicts remain
terminal: the client returns them without trying another frontend. That
includes the client's own refusal of a frontend's server certificate (one its
CA bundle does not trust, or one that does not name `server_name`): the
handshake fails on the client's side, which reports `InvalidData`, so one
frontend with a wrong or untrusted certificate stops failover, and a running
remote session stops at its next freshness check, as the frontend's etcd
client stops at a backend certificate it rejects. A
stalled former first address therefore consumes time once during
failover rather than on every later successful call. A local socket error, such
as the EPERM Linux returns from `connect()` when a firewall drops the
connection, is a transport failure like a refused connection, not a denial. A
trusted client certificate that a frontend's allow-list does not name is a
denial: the frontend answers it, so an allow-list mistake is reported as
`PermissionDenied`, not as an unavailable witness. A certificate that the
frontend's CA bundle does not trust is refused during the TLS handshake with a
fatal alert, which the client reports as `PermissionDenied` once its side of
the full handshake reaches the client authentication messages. Earlier alerts,
alerts on resumed handshakes, and generic `HandshakeFailure` alerts report
`InvalidData`. Both error kinds stop frontend failover. In TLS 1.3 the
client writes its request before the frontend has checked its certificate, so
the frontend has often closed the connection by then; the client then reads the
alert the frontend sent before closing instead of reporting the broken pipe or
reset. This relies on Linux keeping received data readable after a reset. A
connection that closes without an alert remains a transport failure.

Clients and frontends keep TLS session resumption, so a client that calls
again does not repeat the certificate signatures of a full handshake. A
resumed handshake carries no certificate, and TLS restores the chain the
session started with without checking it again; both sides therefore verify
that chain again at the current time against their CA bundle, the client also
against its `server_name`. A writer or administrator certificate past its
notAfter stops authenticating at its expiry, not at the next restart: a
frontend answers a resumed connection with an expired certificate with a
denial, reported as `PermissionDenied` like an unlisted certificate, and a
client refuses a resumed session with a frontend whose certificate has expired
with a TLS error (`InvalidData`), as a full handshake would. The frontend's
etcd client does not resume sessions; each new backend connection verifies the
backend certificate in a full handshake.

Inspect through the configured client without claiming a session:

```sh
runuser -u maki -- maki volume witness /etc/maki/volume-writer.toml
```

## Snapshot, takeover and restore

Stop the volume daemon before an ordinary snapshot while keeping the authority
online. Snapshot refuses a live writer and an occupied backup directory. Run it
as the daemon user, who owns the writer key (a process run as root refuses
that key), into a location that user can create:

```sh
install -d -o maki -g maki -m 0700 /backup/maki
runuser -u maki -- maki volume snapshot /etc/maki/volume-writer.toml /backup/maki/snapshot-001
```

The command only reads the volume. It opens the backing root as `check` does
([below](#diagnostic-commands-and-writer-ownership)), copies the authority's
current generation from where it is, authenticating each page as it copies it, and asks the
authority again once the copy is durable. It claims no writer, creates
nothing in the backing root and leaves the authority's record, its fence
included, as it was. It refuses an authority that is not released: stop the
writer first, or take over one that stopped without releasing it. It then
durably writes the bounded canonical `snapshot.json` descriptor and prints it
as JSON. Choose an empty or new directory outside the live backing tree.
For a backup on the same filesystem, use the same Linux mount for both
paths. A second bind mount of that filesystem can expose a subtree of the
live backing under an unrelated name. Maki refuses an ambiguous mount
before creating the destination and requires Linux mount identity support
for this same-filesystem check. A separate backup filesystem is supported.
Let the command finish before rotating the backup directory. The copy and descriptor
are written through one open directory. If the destination name is moved or
replaced before the final check, the command reports failure. A failed copy
may leave a partial directory; use a fresh destination for another attempt.
Keep the approved root in a separate independently controlled record. A root stored next to the
backup is not its own approval. In the JSON, roots and identities are arrays
of bytes; the commands below take them in another form, which `snapshot` and
`maki volume witness` print on stderr after the JSON: `snapshot` prints
`info: snapshot root <hex>`, and `witness` prints
`info: fence <fence>, current root <hex>, storage identity <uuid>` (`current
root none` for an authority that was never activated). Roots are 64
lower-case hexadecimal characters, the storage identity a hyphenated UUID.

Takeover and restore fence whichever writer currently holds the authority,
a healthy one included: its next commit is refused and its mounted filesystem
sees I/O errors. The packaged recovery unit may then start a new daemon that
claims the new state before you have inspected it, and after a restore that
state is the older snapshot. Quiesce first:

1. Stop the workload lifecycle with `systemctl stop maki-workload@<volume>.target`
   and wait until the workloads, `maki-attach@<volume>.service` and
   `maki@<volume>.service` all report `inactive`
   ([planned shutdown](deployment/postgres.md#6-planned-stop-and-start)).
2. Run takeover or restore below, then inspect the result with
   `maki volume witness`.
3. Only then start the target again.

These commands, and `resume-enrollment`, create the new writer namespace
owner-only (`0700` directories, `0600` files). They run as root, which an
administrator key readable only by root requires, and a process run as root
creates every file and directory below the backing root for the owner of the
directory it creates it in: in a backing root that belongs to the daemon user,
the new `remote-*` tree is the daemon's, so nothing has to be handed back
unless a crash interrupted the command
([volume lifecycle](operations.md#volume-lifecycle)). Keep the administrator
key unreadable to the daemon user.

For a stale or failed writer, review the current fence/root and replace the
placeholders:

```sh
maki volume takeover /etc/maki/volume-admin.toml EXPECTED_FENCE EXPECTED_CURRENT_ROOT_HEX
```

Takeover authenticates and durably copies the selected state to a new writer
namespace, activates its higher fence, and releases the temporary session.
The previous session fails freshness checks. The command reports success after
an authority read confirms the released new session. A concurrent new claim can
cause confirmation failure even when the transition completed; inspect before
proceeding. A release the authority does not answer is sent once more; if that
fails too, takeover and restore fail with `the takeover completed, but the
release of its writer session at the remote witness failed: <cause>` (or `the
restore completed, ...`). The transition stands and must not be approved
again: inspect the authority with `maki volume witness`, and once you have
confirmed that the active writer it names is the command's own, which no
process holds any more, take it over with the fence and root it prints.

A restore cannot be undone from the backing root. Once the restored state is
activated, the automatic GC pass ([below](#retire-old-writer-namespaces))
retires every lower-fence namespace whose lifetime lock is free. With the
daemon stopped (step 1), that includes the namespace holding the newer state
the restore replaces, so the restore command itself deletes it; a process
that still holds it open only defers the deletion to a later GC. The snapshot
you restore from stays in its backup directory, which GC never touches. If
the newer state may be needed again, as data or as evidence, first snapshot
it into a new backup directory as described above and keep its approved
root. That snapshot changes neither the fence nor the current root, so the
values you reviewed for the restore stay valid. A current generation that no
longer authenticates cannot be snapshotted; preserve a copy of the stopped
backing directory as evidence instead.

An intentional older-snapshot restoration requires its independently approved
root as well:

```sh
maki volume restore /etc/maki/volume-admin.toml /backup/maki/snapshot-001 EXPECTED_FENCE EXPECTED_CURRENT_ROOT_HEX APPROVED_SNAPSHOT_ROOT_HEX
```

Restore validates the canonical descriptor and approved root before requesting
an epoch change. It increases fence, generation and epoch. Malformed,
truncated, oversized, noncanonical or symlinked descriptors are refused. Wrong
approval values and writer credentials cannot authorize restore or takeover.
Snapshot, takeover and restore require Linux.

Restore only reads the snapshot directory: it opens its files read-only and
shares the snapshot's `remote.operation.lock`, which an operation that changes
that directory holds exclusively. The snapshot can therefore stay where nothing
can change it, such as a read-only mount, immutable files, a read-only export,
or files the administrator may not write. Keep the empty lock file in copies:
restore creates a missing one, which needs write access.

Only `volume create` creates the backing root. Attach, the read-only view of
`check` and `volume inspect`, `snapshot`, `takeover`, `restore`, `gc` and
`resume-enrollment` refuse a backing root that does not exist, is not a
directory or that the user running them may not open, with its path and
`backing.root`, before they ask the authority anything that changes it. A
root that exists but holds no `rollback.format`, such as an empty mount point,
is refused as holding no remote rollback format marker (`resume-enrollment`
says instead what continues a creation that stopped before its marker). A
backing root that is missing or empty after a reboot usually means that its
filesystem is not mounted. Restore names the snapshot directory it is given in
the same way.

The configured `backing.root` must belong to the approved storage identity.
Restore checks its immutable `remote.enrollment` identity and capacity before
claiming the authority, so accidentally selecting another volume's root is
refused. A matching binding allows recovery when the current generation is
damaged. For older roots without that file, the exact current generation must
still authenticate in the target; otherwise restore refuses before changing
the authority. Do not delete or replace a binding to bypass this check.
GC refuses a root whose existing binding conflicts with its current generation,
including one containing a foreign namespace left by an earlier faulty restore.

## Resume interrupted initial enrollment

An initialized descriptor can never be cleared through enrollment recovery,
including when its activation reply was lost. If authority inspection shows
`current = null`, preserve the failed backing and review its exact fence,
storage identity and original configuration capacity. `maki volume witness`
prints the fence and the storage identity, as a UUID, on stderr
([above](#snapshot-takeover-and-restore)). Then use administrator
credentials:

```sh
maki volume resume-enrollment /etc/maki/volume-admin.toml EXPECTED_FENCE APPROVED_STORAGE_UUID
```

Add `--discard` for an inner v3 volume; the default initializes inner v2. The
command compares the full authority record, recovers the same storage identity
under a higher fence/session, synchronizes a fresh namespace, and completes
normal initial volume creation. Earlier claim candidates remain fenced out.
A durable `remote.enrollment` binding fixes the approved identity and capacity
before the claim. Explicit recovery can create a missing binding for a valid
legacy marker-only attempt; a different or corrupt existing binding refuses
rather than being silently replaced. Because older activated roots also lack
a binding, recovery first refuses a root holding a GC tombstone or any
namespace manifest other than this identity's empty initial candidate, so a
`backing.root` that names another volume's data changes neither authority nor
root. Only the quiescent lower-fence candidates that check examined may be
retired by the subsequent GC pass; live handles and unknown artifacts are
preserved. Quarantine damaged binding evidence for explicit operator
investigation.

If activation actually succeeded, use exact-current takeover and inspect the
selected state. This command does not reset it or automatically finish inner
volume initialization that stopped after outer activation; the daemon and the
offline commands report such a creation as one that did not complete, and
the way out is a new authority and an emptied backing root
([after activation](rollback-protection.md#a-creation-that-stopped-after-activation)). A creation that
stopped before it published `rollback.format` claimed nothing and is not
resumed this way: run `maki volume create` again. See
[enrollment recovery](rollback-protection.md#resume-interrupted-initial-enrollment)
for both cases and the compatibility and initialization limits.

## Retire old writer namespaces

A GC pass runs automatically after successful remote activation. To collect
again after old processes have exited, run it with the writer configuration as
the daemon user (a process run as root refuses the daemon-owned writer key):

```sh
runuser -u maki -- maki volume gc /etc/maki/volume-writer.toml
```

The JSON report separates `removed`, `skipped_live`, `skipped_unrecognized`
and `retained` namespace arrays, and `skipped_unreadable` and `unfinished`,
arrays of `{"name", "error"}` objects. Each array retains at most the first 4,096
entries in that category. The corresponding fields in `counts` give the total
numbers processed, including any omitted details; `details_truncated` is true
if any array omitted entries. Use `counts`, not array lengths, for totals.
An entry whose name is not valid UTF-8 is never a namespace: GC keeps it,
lists it under `skipped_unrecognized` with U+FFFD in place of each invalid
byte sequence, and goes on.

A lower-fence namespace, or the tombstone of one, that GC cannot open or
examine is kept and listed under `skipped_unreadable` with the step that
failed and the system error, for example
`opening the namespace directory: Permission denied (os error 13)` or
`opening rollback.arena: Is a directory (os error 21)`, and GC goes on to the
next entry. Nothing about such a namespace has been changed, and a later pass
examines it again. A lifetime lock file that cannot be opened or tried is
such an error, never a free lock. The usual cause is an owner: a `takeover`,
`restore` or `resume-enrollment` run as root that a crash interrupted while
it was creating the new namespace leaves an empty root-owned `0700`
directory, which the daemon user's GC then reports with `Permission denied`
on every pass. Remove that directory with `rmdir`, which removes only an
empty one, or hand the tree back with `chown -R`
([volume lifecycle](operations.md#volume-lifecycle)); an empty namespace
directory without a lock file is then listed under `skipped_unrecognized`
until it is removed.

A namespace that passed examination and whose retirement stopped at a step
that changes it alone is kept as that step left it and listed under
`unfinished`, and GC goes on to the next entry. The step is renaming it to
its tombstone when its own directory is immutable or append-only and the
root is neither, which changes nothing
(`renaming the immutable or append-only namespace directory to its tombstone: Operation not permitted (os error 1)`),
or, once the durable tombstone exists, unlinking one of its files, syncing
its directory or removing it (for a directory the daemon user may read but
not write, `unlinking rollback.arena: Permission denied (os error 13)`).
`name` is the entry as GC left it: the namespace if the rename failed, its
`.remote-gc-` tombstone otherwise. Tombstones sort before every namespace,
so a later pass meets the entry first and resumes its retirement. Correct
the mode, owner or flag the error points to on that entry (`chmod u+w`,
`chown -R`, `chattr -i` or `-a`) and run GC again, rather than removing the
files by hand: GC removes them only while it holds the namespace's lifetime
lock. Renaming a namespace needs write permission on the root, not on the
namespace, so a rename that fails for any other reason (no write permission
on the root, a read-only or full filesystem, an append-only or immutable
root, an I/O error) concerns the root and ends the pass, as described
below.

GC walks the root in sorted pages of at most 4,096 names and continues past
pages containing only retained, live or unrecognized entries. Each page scans
the directory anew, so enumeration scratch and report details stay bounded,
while total scan time grows with directory size and page count. This is not a
wall-clock deadline or a bound on the entire process's memory.

GC authenticates the current physical root against its authority,
retains current/pending/restore-source namespaces and unknown entries, and only
considers namespaces with a lower fence. An old writer's lifetime lock keeps
its namespace live even after revocation; GC skips it until every handle has
closed. The current arena's fixed footprint remains allocated.

A root operation lock excludes source-copy races. A retired namespace is
renamed without replacement to a tombstone and the root directory is synced
before unlinking its contents. Later passes can finish partial tombstones.
Unsafe paths, unexpected files, namespaces that cannot be examined and
retirements stopped at a step that changes that namespace alone postpone the
reclamation of that namespace only: every other namespace is retired on its
own examination, lifetime lock and durable tombstone. A pass ends with an
error, keeping every namespace it has not yet retired, when it cannot tell
what may be deleted or cannot delete it durably: an authority failure or a
changed record, a root whose marker, current generation, binding, listing or
mount identity it cannot read, a rename into a tombstone that the root or its
filesystem refuses, a failed sync of the root directory, or an entry that
changed identity while GC was retiring it, which the error names.
A failed automatic pass does not turn successful activation into an
unacknowledged commit, and only the log reports it: a `WARN` event gives the
error that ended the pass, and one names the first namespace the pass could
not examine, or the first whose retirement it could not finish, and says how
many there were. GC never removes external backups.

The confined retirement path requires Linux kernel 5.8 or later with `statx`
mount identity support, a local backing filesystem and same-host lifetime
locks. Do not use it across hosts on a filesystem whose lock semantics do not
provide this exclusion. See [format compatibility](durable-recovery.md#protected-outer-backing-formats)
for tombstone durability details.

## Failure and resource behavior

Each frontend connection carries one versioned, request-ID-bound JSON RPC.
Frames and serialization output are limited to 64 KiB. All timeout fields must
be in `1..=60000` milliseconds. Single-endpoint clients share a deadline across
connect, TLS handshake, request and response. Failover clients share a deadline
across frontend attempts. Backend operations share a deadline across quorum
reads, exact-CAS attempts and backend endpoint failures: `[etcd] timeout_ms`
from the start of the operation, or the connection's deadline if that comes
first. Each range read gives every endpoint not yet tried an equal share of
what is left. A transaction, sent to the endpoint whose read just answered,
waits for half of what is left and keeps the other half for resolving an
unanswered commit through a fresh read on the next endpoint; the last of the
2n + 2 attempts (n endpoints) waits for all of it. Backend state is limited to
64 KiB, JSON envelopes to 256 KiB and key paths to 1024 ASCII bytes under
`/maki/witness/`; 1–8 unique backend endpoints are supported.

A lost reply may follow a durable mutation. Failover and the volume protocol
retry the exact request; the authority remembers its latest role-bound
operation digest, so an identical retry cannot apply it twice. A reused ID
with different content or role is refused, and an old operation after an
intervening mutation cannot be replayed. Clients never infer that a failed
connection rolled a transaction back. Quorum unavailability stops service;
there is no stale replica or offline fallback.

The server admits 1–256 connection workers and requires 1–256 distinct
allow-listed certificate identities. A connection takes a worker only after
TLS has authenticated an allow-listed certificate. A trusted certificate that
the allow-list does not name never takes one: the server reads its single
request while it holds a pending slot and answers it with a denial bound to that
request, never calling the authority. Until it acquires a worker,
it occupies one of four pending slots per worker, including while waiting after
authentication. Authenticated connections waiting for a worker take one in the
order they began waiting, as soon as a worker is released. If these slots
fill, a new arrival evicts the oldest pending connection and closes its
socket. An authenticated waiter can therefore be
disconnected before its deadline; it observes eviction as `ConnectionAborted`
on the server, not as a guaranteed protocol error response to the client.

A separate lifetime limit allows at most five connection tasks per worker,
including active requests, pending connections, and evicted tasks that have not
yet exited. Eviction does not release this capacity: the task retains its charge
until its TLS state and request processing end, including error and unwinding
paths. The accept loop waits for capacity before creating another thread, within
the accepted connection's deadline. Accept and thread-creation failures are
retried with backoff; a failed thread creation releases that connection's socket
and capacity. One absolute deadline, `[server] timeout_ms` from accept, covers
admission, authentication, worker waiting, framing, the authority's work and
the reply; slow fragments cannot extend it, and an answer ready after it is
never sent.
An etcd operation ends by it, and a local authority does not apply an
operation whose deadline passed while it waited for the state lock. A blocked
local filesystem operation cannot be forcibly cancelled by the socket
deadline, but workers remain bounded and clients time out. Order the
timeouts so that each layer finishes before the one that waits for it: the
etcd timeout below the server's, which leaves the rest for admission, TLS and
the wait for a worker. Give the client additional time to connect and
receive the reply. For one address the example allows 7000 ms with a 5000 ms
server timeout. For three addresses the example allows 21000 ms in total:
the first attempt gets up to 7000 ms, and each subsequent attempt gets the
time still available divided by the number of addresses still to try.

TLS/protocol failures are logged without request payloads or peer-provided
error text (see [Server log](#server-log)).
Missing or untrusted certificates, unknown identities, wrong server names,
wrong roles, unsupported versions, unknown fields, oversized or truncated
frames, and mismatched response identities fail closed. Credential and
allow-list changes require controlled frontend restarts.

Local state, transport and volume tests exercise persistence faults, concurrent
CAS, real TLS authentication and role enforcement, uncertain replies, writer
fencing, snapshots and enrollment recovery. Quorum tests additionally exercise
leader/front-end loss and loss of majority. These results do not replace
independent-host, persistent-disk or disruptive campaign qualification.

## Diagnostic commands and writer ownership

`maki volume witness <config.toml>` inspects the authority without claiming a
writer. Opening the normal remote backing claims a writer and creates a new
namespace; diagnostic commands must not do that implicitly, including when
they fail or are killed. So `maki volume inspect`, `maki check`, and `maki
check --deep` read a remote rollback backing through a read-only view, on a
root that can be written or not
([checking a backing that cannot be written](operations.md#checking-a-backing-that-cannot-be-written)).
The view sends the authority nothing but inspections. It reads the authority's
current generation where it is, in the namespace the current descriptor names,
after authenticating it as attach does (the manifest the descriptor selects,
exact and canonical, the sizes of its slot and of the arena, and every committed
page), and creates, writes, syncs and removes nothing in the root. It takes the
root's `remote.operation.lock` and the current namespace's `rollback.lock`
shared, and never creates either, before it reads anything in the root but its
format marker: it refuses a volume whose writer is still running (an attached
volume), reads one whose active writer has gone without releasing it (after a
crash, before a takeover), and while it runs an attach, takeover, restore or
GC of that root fails to take the operation lock. `maki volume snapshot`
reads the volume it copies through the same view, so it and these commands
admit each other. It reads the authority's record again once it holds both
locks and refuses one that changed in between. Every later read is authenticated against the manifest it read,
and the authority is asked again once the command has read everything, before
it reports (`check --deep` asks once more, before its verdict): `volume
inspect` and `check` send three inspections and `check --deep` four, however
large the volume, where the view used to send one before every backing
operation as a writer's operations do. A command that fails once the view
has read the record asks the authority again before it reports the failure,
also when the failure stopped the view (a page that no longer
authenticates).
A record that changed since the open fails the command and is reported
instead of what it read or of the failure; because a record never
takes an earlier value again, one that is the same at the end was the same
throughout
([checking a backing that cannot be written](operations.md#checking-a-backing-that-cannot-be-written)).
What the command logs while it reads (the store's warnings about repairs
recovery would make, for example) is held back until the authority has
answered, written once it has answered that it still selects what was read,
and otherwise dropped, with a warning that says how many lines were.
Its deep verdict is `unproven`. It loads the witness client's TLS identity to
ask the authority, but no volume key, and decrypts nothing, so it does not
replace an offline data-integrity check. A configuration whose root is a
snapshot destination is refused: while the authority still names the
namespace the snapshot copied, because that namespace holds no
`rollback.lock` (`… is missing, and a read-only open cannot create it`), and
once the volume has been opened to write again, because the snapshot does
not hold the namespace the authority names (`this backing root does not hold
the remote authority's current generation …`). No open recreates a
namespace's `rollback.lock`, which its writer creates when it forks the
namespace, so the first refusal says that the root is probably not the
volume's live root but a copy of its current namespace, such as a snapshot
destination, and not to attach it or open it to write: attach of that
configuration would claim a writer at the authority and fork the current
generation inside the snapshot directory. `maki volume snapshot` of that
configuration reads through the same view and is refused the same way.
Attach, `check`, `volume inspect`, `volume snapshot`, `volume takeover` and
`volume gc` would then refuse the volume's own root as one that does not
hold the current generation; `volume restore` does not, since the root's
`remote.enrollment` identifies it (a root without that binding is refused
by restore too), and a snapshot of the copy restored onto
the volume's root, as [above](#snapshot-takeover-and-restore), puts the
volume back with what was written on the copy. A root without
`remote.operation.lock`, which every operation that changes a remote root
creates, is refused as either a live root whose file was removed or a copy
made by a tool that left lock files out, and not to be attached if it is a
copy.

Attach, which claims a writer, compares the configuration with the volume
before its claim: with the root's operation lock held and the authority's
current generation authenticated in the root, it reads that generation's
superblock copies and refuses a configuration whose immutable settings or
`backing.rollback_protection.capacity` differ, so a mismatched configuration
raises no fence and creates no namespace (SPEC §20).
