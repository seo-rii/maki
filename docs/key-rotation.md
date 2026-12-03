# Credential rotation and key migration

Check [format compatibility](durable-recovery.md) before restarting a volume
with the current binary. Writable recovery requires v2 or v3 metadata; a legacy
v1 volume needs the separate preservation and migration procedure. Credential
rotation alone does not upgrade its format or prove ambiguous legacy history.

An authentication credential can be replaced on an existing volume only when
the provider still uses the same encryption key and cryptographic profile.
Changing the actual encryption key requires a new volume and a data migration.
Maki has no in-place re-encryption command or mixed-key epoch support.

This procedure describes the current implementation and the steps exercised by
scoped reference-provider qualifications. It is not a general production
approval. Use a maintenance window and the deployment's tested database backup,
shutdown, mount, and restart procedures. The commands below use the packaged
`example` service instance; substitute the existing instance and its
configuration paths. Do not run storage commands against an unreviewed target.
Run every command below as root: `maki-attach` and `systemctl` need it, and
the volume configuration that `maki drain`, `maki status` and
`maki volume inspect` read is readable only by root and group `maki`. A member
of `maki-admin` reaches the running daemon with
`maki drain --socket /run/maki-control/example/control.sock` and
`maki status --socket /run/maki-control/example/control.sock` instead
([control plane](operations.md#control-plane)).

## What can change

| Change | Required procedure |
| --- | --- |
| Bearer token, client authentication credential, or credential source reference that retains access to exactly the same key/profile | Quiesce the application, unmount while I/O admission is open, acknowledge drain, stop the lifecycle target, update credentials, and reattach with verification. |
| Server certificate or private server CA with the same key/profile | Use separate stopped stages for overlapping trust, server-chain replacement, and old-root removal; verify fresh handshakes and every configured peer at each stage. |
| Endpoint address that serves the same key/profile | The same stopped procedure, with verification of every configured peer against the existing volume. Preserve the required transport security and capability contract. |
| Actual key bytes or provider-side key version, algorithm, incompatible ciphertext encoding/context binding, or provider identity | Create a separate volume and restore a database-native backup into it. |
| Immutable volume geometry or on-disk format | A separately planned volume migration. |

`maki reload <config> credentials` and `maki reload <config> endpoints` return
errors: this build does not apply those changes at runtime. Transport
credentials and local keys are loaded when providers are constructed. Replacing
a credential file alone does not update an attached daemon or perform new key
verification. Do not change a provider's key routing or mutable key alias behind
a running endpoint; an already validated endpoint is not continually rechecked
for a new credential/key epoch.

The superblock binds the provider type, compatibility identity, configured key
name where present, format, and geometry. Retain those values during credential
rotation. The actual key must also remain unchanged: preserving a name or
`crypto_compatibility_id` does not make a different key compatible. Never edit
the superblock or delete `canary.a`/`canary.b` to bypass a mismatch.

## Rotate a credential while retaining the encryption key

1. Prepare a replacement credential through the existing secret-management
   process. Confirm that every peer maps it to the same existing encryption key
   and profile. Keep the previous credential valid through the rollback window
   when that is permitted; do not keep using a revoked or compromised
   credential. Retain the old configuration and a tested database-native
   backup. Record the volume UUID, provider/profile, peer names, and non-secret
   credential version references in the change record.

   For mTLS client rotation, prepare the new client certificate/private key and
   update every provider peer's trusted client CA before starting the new Maki
   process. Keep server-certificate and server-CA rotation as a separate change:
   it changes the trust material Maki uses to authenticate the server. Follow
   the separate sequence below. Record non-secret certificate
   subjects, issuers, serials, and fingerprints for both sides of the change.

2. Quiesce database writers through the application's own shutdown interface,
   close their files, and prevent automatic restarts. Release container bind
   mounts in every relevant mount namespace. Do not issue systemd stop jobs for
   the workload, attach or daemon units before the acknowledgement: those jobs
   can propagate through the target's dependencies and stop the daemon before
   `drain` can reach its control socket. The daemon must remain running through
   unmount and the acknowledgement.

   Verify the intended attachment:

   ```sh
   maki-attach verify --volume example
   ```

   Unmount the verified filesystem at the mountpoint from the trusted attach
   configuration, using the deployment's reviewed unmount procedure while the
   daemon and I/O admission remain available. Confirm unmount succeeded before
   continuing; a prior `sync` does not remove unmount's need for writeback.
   Do not stop the attach unit yet: the later target stop will deactivate the
   VG and disconnect NBD after the acknowledgement. The drained daemon no
   longer serves LVM's reads by then, so that stop depends on cleanup's
   single-mapping fallback and completes only on the one-LV topology. If the
   VG holds an additional LV, run `maki-attach detach --volume example`
   here instead of unmounting by hand: the command (not a stop of the attach
   unit) unmounts, deactivates the VG and disconnects NBD, and leaves the
   daemon running for step 3
   ([planned stop](operations.md#privileged-helper)). If unmount fails, keep
   admission open and resolve it before rotating;
   [disconnected storage recovery](storage-recovery.md) has additional limits.

3. With the filesystem unmounted and the daemon still running, request and
   record the explicit durability acknowledgement:

   ```sh
   maki drain /etc/maki/volumes/example.toml
   maki status /etc/maki/volumes/example.toml
   ```

   Require a successful CLI exit and `ok: true` with `data.checkpoint_sequence`
   in the drain response. Status must report `data.io_state: "drained"`.
   A timeout, failed drain, removed socket, or eventual process exit is not an
   acknowledgement. Keep the process alive, correct the failure, and retry
   drain. Successful drain closes I/O admission for that attachment; only a
   new attachment can resume I/O.

4. After the acknowledgement, block automatic recovery for the rest of this
   procedure, then stop the lifecycle target:

   ```sh
   systemctl mask --runtime maki-recover@example.service
   systemctl stop maki-workload@example.target
   ```

   The packaged daemon unit starts the recovery coordinator through
   `OnFailure=`, and a failed attach start requests it too. With nothing
   attached its cleanup succeeds, and its `OnSuccess=` starts
   `maki-workload@example.target`, registered workloads included. Unmasked, a
   failed start in step 5 or 6 would make systemd retry the whole lifecycle
   until it succeeds or reaches the start limits, without the checks those
   steps require. The runtime mask makes those requests fail until step 6
   removes it; a reboot also removes it
   ([maintenance mask](operations.md#systemd-deployment)).

   Wait for every registered workload, `maki-attach@example.service` and
   `maki@example.service` to report `ActiveState=inactive`, using the bounded
   [stop wait](operations.md#privileged-helper). A failed unit or timeout stops
   the procedure. The target's own stop job can finish before those units do;
   confirm the daemon has exited and released the volume lock before inspecting
   the offline volume:

   ```sh
   maki volume inspect /etc/maki/volumes/example.toml
   ```

   Inspect records the on-disk UUID/profile/geometry; it is not a lock or key
   verification command. Preserve the backing tree. Apply the prepared change
   to the existing root-controlled secret source and configuration. The
   packaged service loads `crypto-token` from `/etc/maki/secrets/example.token`
   through `LoadCredential`; an existing service drop-in may select another
   source. Use the deployment's atomic secret-installation procedure with
   restricted permissions. Do not edit the service's transient
   `$CREDENTIALS_DIRECTORY`, put tokens in TOML or command arguments, or give
   crypto credentials to `maki-attach`. See
   [credential source rules](configuration.md#credentials-and-secrets).

5. Start only the data-plane daemon and keep application writers stopped:

   ```sh
   systemctl start maki@example.service
   maki status /etc/maki/volumes/example.toml
   ```

   The packaged `Type=notify` service waits for initial recovery, provider
   checks, and control binding. Recheck current status after it starts:
   require an attached engine with `data.observability.volume_snapshot: "current"`,
   `data.state: "ready"`, and `data.io_state: "running"`.
   For a remote provider, require every intended peer in
   `data.crypto.endpoints` to have `validated: true`, `rejected: false`, and a
   healthy closed circuit. Keep writers stopped on any identity, canary,
   conformance, or credential error. Do not weaken capability declarations or
   remove a failing peer merely to make this rotation pass.

   These observations are prerequisites, not proof that a workload can start;
   the mount and database checks in step 6 remain required.

   Attach checks the real, locked volume UUID, format, compatibility identity,
   and geometry. Reachable peers undergo individual self-tests, actual-volume
   canary verification, and cross-peer checks. A single peer is checked through
   the engine attach path. An unreachable peer may remain quarantined while
   the daemon attaches with others; that is not verification of that peer.
   Restore its availability and perform another stopped, acknowledged restart
   before accepting the rotation if it was not validated. There is no separate
   administrative command that proves an arbitrary peer against a volume.

6. Reattach the kernel storage through the normal guarded helper, still with
   dependent workloads held stopped:

   ```sh
   systemctl start maki-attach@example.service
   ```

   Verify the trusted attachment and mount identity. Recreate container bind
   mounts when necessary; a host remount does not establish that an existing
   container sees the new mount. Complete the deployment's database recovery
   and read verification before enabling application writes. Once this
   evidence is accepted, re-enable automatic recovery before the workloads
   return to normal service:

   ```sh
   systemctl unmask --runtime maki-recover@example.service
   ```

   Retire the old authentication credential only after this evidence is
   accepted. Preserve access to the encryption key for retained backups and
   the existing volume.

7. Return the workloads to service through the lifecycle target, once
   recovery is unmasked:

   ```sh
   systemctl start maki-workload@example.target
   ```

   The target starts every registered workload that is not already running,
   each behind its `ExecStartPre=!/usr/bin/maki-attach verify` identity gate.
   Wait until the target and every registered workload report
   `ActiveState=active`; a failed gate or a failed unit is a failed rotation
   step, to be resolved before writers return. A workload unit that the
   database checks of step 6 started directly keeps running, and this start
   makes the target active again. Do not leave the target inactive with
   workloads started by hand: the planned stop and recovery act through the
   target ([systemd deployment](operations.md#systemd-deployment)).

## Rotate server certificates and a private server CA

Keep the encryption key/profile, bearer token, and mTLS client identity fixed
while qualifying this change. Record each endpoint's expected hostname or IP
SAN and non-secret old/new server and CA fingerprints. Prepare a PEM bundle
containing the old and new private roots for the configured `ca_file`.
If providers are shared, distribute overlapping trust to every affected client
before replacing a server certificate and coordinate their maintenance windows.

Use the stopped sequence above for each stage: quiesce writers, unmount,
acknowledge drain, mask recovery, stop the target and wait for every unit,
change inputs, restart with full peer, mount, and database verification
before unmasking recovery, and then start the target again. This implementation
reads the CA file at construction;
changing it does not reload a running connection pool.

1. Install the overlapping old/new trust bundle while the client is stopped.
   A peer may then change to a new-CA server certificate while another retains
   its old-CA certificate. After restart, require both peers to validate against
   the existing volume. Record fresh TLS handshakes and exact leaf fingerprints
   as well as the actual daemon's peer status and database readback.
2. During another stopped window, move the remaining peers to new-CA server
   certificates. Verify all peers and the database again with overlapping
   trust. For a replacement chain independent of the old root, a probe using
   only the old private root should now refuse the new-CA server, while the
   same listener succeeds with the correct root. Cross-signed or alternate
   chains need their own expected trust results.
3. Only after every intended peer has switched, stop again and replace the
   bundle with the new private root. Validate every peer, reattach, and verify
   the database before resuming writers. Where a controlled old-certificate
   listener is available, confirm that it remains reachable with old trust but
   is refused with new-only trust. Isolate an intentional attach refusal from
   the packaged production unit and its automatic recovery handler.

Removing this private root from `ca_file` is not certificate revocation and
does not remove the roots every transport trusts without it: the compiled-in
public roots and the host's trust store ([providers](configuration.md#providers)).
A private root that is also installed in the host's trust store stays trusted
until it is removed there too. Qualify the deployment's actual chain,
DNS/IP names, proxy, trust policy, and rollback procedure separately. Retain
old trust or certificates for rollback only when the security policy permits.

## Replace an endpoint address with the same key

Provision the replacement with the exact existing encryption key/profile and
a valid server identity for its new address. Preserve the volume UUID and
immutable configuration. During the stopped sequence, change the endpoint URL
and relevant trust inputs, then restart and require every configured peer to
validate against the existing canary. Confirm the trusted mount, read the
pre-change database contents, permit new writes, and repeat restart readback.

Use an explicit test to distinguish replacement validation from surviving-peer
availability. Keeping one old peer in the new configuration can prove that the
replacement passes attach checks, but does not prove it can serve the complete
workload alone. Record whether the retired listener, backend, or entire VM was
stopped; test independent failover and full-provider loss separately.

## Roll back a credential change

Keep writers stopped and `maki-recover@example.service` masked (step 4) if the
new credential or any peer fails validation. If a new daemon attached, repeat
the unmount, acknowledged drain, and target-stop sequence before changing its
inputs again. If attach itself failed, confirm
that the process exited and the volume lock is released; no successful drain
can be inferred from that failure.

Restore the previous root-controlled credential/configuration only when the
old credential is valid and still resolves to the original encryption key.
Repeat all attach, peer, canary, mount, and database checks before unmasking
recovery and resuming.
If the old key is unavailable or the old credential was revoked, restoring a
file or an endpoint name cannot recover access. Preserve the original volume
and escalate through the key custodian and tested restore procedure. Do not
initialize that backing path, erase recovery evidence, or rebind its canary.

## Migrate to a different encryption key

1. Prepare a database-consistent native backup and the required recovery logs,
   and prove a restore with the relevant database version. Retain the original
   volume and old key. Keep backup data protected according to its own storage
   and encryption policy; it may contain plaintext independent of Maki.
2. Define a new volume with a separate empty backing root, sockets, service
   instance, attachment configuration, and new key/profile. Provision its
   capacity and LVM/XFS layout through the deployment's reviewed procedure.
   `maki volume create <new-config.toml>` creates the Maki backing format only;
   it does not create a filesystem or migrate a database. Run creation with
   the ownership described in [volume lifecycle](operations.md#volume-lifecycle).
3. Attach the new volume with the intended new key, verify all peers and its
   newly established canary, then restore the native backup. Do not copy raw
   encrypted shards or rewrite the old volume's identity: those ciphertexts
   remain bound to the old UUID/key/profile.
4. At cutover, stop old-volume writers and complete the database-specific
   final backup/log synchronization. Unmount, acknowledge drain, and stop the
   old lifecycle target as above. Validate database recovery and application
   data on the new volume before redirecting the workload and permitting writes.
5. Retain the old volume, configuration, and key through the agreed retention
   window. Once the new database accepts writes, switching back to the old
   volume can lose those writes; rollback then needs a database-level data
   reconciliation or restore plan. Key retirement requires verified access
   to every retained backup that still depends on that key.

## Evidence and limits

Record the before/after volume identity, non-secret configuration versions,
drain acknowledgement, service exit, per-peer validation results, trusted
mount identity, database recovery/read checks, and a rollback rehearsal. An
offline `maki check <config.toml> --deep` checks stored structure and checksums; it does not
decrypt or authenticate the database and cannot replace those checks.

The [2026-09-19 three-host qualification](qualification/credential-rotation-key-migration-validation-2026-09-19.md)
exercised a stopped rotation in the order its report records: writers held
stopped, the trusted attachment cleaned up, an explicit drain acknowledgement
received, then the daemon stopped. The attachment was therefore cleaned up
before the acknowledgement, not by the lifecycle-target stop after it as in
step 4 of the [credential rotation](#rotate-a-credential-while-retaining-the-encryption-key)
above. The run used bearer and mTLS client credentials, two
reference-provider hosts, actual kernel NBD/LVM/XFS, trusted attach/verify,
SQLite external acknowledgements, and a DB-native restore into a distinct K2
volume. It also proved old-credential refusal, unchanged superblock/canary
hashes across the authentication change, provider-side distinct key
fingerprints, wrong-key
canary refusal with unchanged superblock/canary hashes, 24-row restart
readback, and zero invalid slots on both volumes.

The separate [four-host server-CA and endpoint campaign](qualification/server-ca-endpoint-rotation-validation-2026-09-19.md)
then exercised old/new private-CA overlap, sequential server-leaf replacement,
old-root removal, and A/B-to-C/B address replacement with A's old listener
stopped. Both trust-direction negative controls refused actual NBD negotiation,
all configured peers validated on each restart, and 48 exact ACK rows survived.
It retained the encryption key/profile, client credentials, and volume identity.

These campaigns did not use a commercial provider. Provider credential overlap,
key retention, target network behavior, shared-client coordination, actual
mount/container restart ordering, rollback after the new database accepts
writes, and failure at each transition still require deployment-specific
execution evidence. Trust removal does not qualify CA revocation, and the C/B
configuration does not establish C-only workload availability. This runbook
does not close those remaining requirements.
