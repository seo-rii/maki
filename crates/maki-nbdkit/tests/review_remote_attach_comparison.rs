//! Attach refuses a configuration that does not match a remote-protected
//! volume before it claims a writer at the authority.
//!
//! Attach compared the configuration with the superblock that recovery
//! selects, after opening the backing, and opening a remote-protected
//! backing to write claims a writer at the authority (`Action::Claim`),
//! activates a namespace of its own with a copy of the current generation
//! and releases it again when the refusal drops it. A configuration that
//! attach then refused (another compatibility id, another geometry, another
//! capacity) still raised the authority's fence, replaced its session and
//! current namespace, copied every page of the generation there and
//! recovered the volume in it, which advanced the authority's generation:
//! each refusal sent `claim`, `activate`, `advance` several times and
//! `release`, besides its inspections. Attach now
//! reads the superblock of the authority's current generation where the
//! claim would be sent, under the root's operation lock and once the
//! generation authenticates, and refuses before the claim: the authority is
//! sent its one inspection and nothing else, and its record and the root are
//! unchanged. A matching configuration still claims, as before. A remote
//! provider built on its own (`build_provider_with_endpoints`) recovers the
//! volume to probe its endpoints against it, and compares the same way. The
//! authority here is a real TLS witness server whose handler records the
//! action of every request.
#![cfg(target_os = "linux")]

#[path = "support/private_dir.rs"]
mod private_dir;

use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use maki_backing::remote_witness::{Action, Phase, Record, Request, StateStore};
use maki_core::engine::AttachError;
use maki_nbdkit::daemon::{
    attach_from_config, build_backing_to_read, build_provider_with_endpoints,
    create_volume_from_config_str, parse_and_validate, DaemonError,
};
use maki_witness::{certificate_fingerprint, Principal, Role, Server, ServerOptions, TlsFiles};

fn files(root: &Path, name: &str, key: &rcgen::CertifiedKey, ca: &str) -> TlsFiles {
    let ca_file = root.join(format!("{name}.ca.pem"));
    let cert_file = root.join(format!("{name}.cert.pem"));
    let key_file = root.join(format!("{name}.key.pem"));
    std::fs::write(&ca_file, ca).unwrap();
    std::fs::write(&cert_file, key.cert.pem()).unwrap();
    std::fs::write(&key_file, key.key_pair.serialize_pem()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    TlsFiles {
        ca_file,
        cert_file,
        key_file,
    }
}

fn action_name(action: &Action) -> &'static str {
    match action {
        Action::Inspect => "inspect",
        Action::Claim => "claim",
        Action::Takeover => "takeover",
        Action::RecoverEnrollment => "recover-enrollment",
        Action::ClaimRestore { .. } => "claim-restore",
        Action::Activate { .. } => "activate",
        Action::Advance { .. } => "advance",
        Action::Release => "release",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReleaseFault {
    BeforeCommit,
    AfterCommit,
}

/// A TLS witness server over a local state store, recording the action of
/// every request it is sent, and a volume configuration that uses it.
struct Authority {
    address: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    state: Arc<Mutex<StateStore>>,
    actions: Arc<Mutex<Vec<&'static str>>>,
    release_fault: Arc<Mutex<Option<ReleaseFault>>>,
    /// `Some(n)`: once an `activate` was sent, let `n` inspections through
    /// and answer the next one as a witness that timed out, once.
    inspect_fault: Arc<Mutex<Option<usize>>>,
    _witness: tempfile::TempDir,
    tls: tempfile::TempDir,
    root: tempfile::TempDir,
}

impl Drop for Authority {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}

impl Authority {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let witness = private_dir::tempdir().unwrap();
        let tls = tempfile::tempdir().unwrap();
        let server_key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let writer_key = rcgen::generate_simple_self_signed(vec!["writer".into()]).unwrap();
        let server_files = files(tls.path(), "server", &server_key, &writer_key.cert.pem());
        files(tls.path(), "writer", &writer_key, &server_key.cert.pem());
        let server = Server::new(ServerOptions {
            tls: server_files,
            principals: vec![Principal {
                certificate_sha256: certificate_fingerprint(writer_key.cert.der()),
                role: Role::Writer,
            }],
            timeout_ms: 2000,
            max_connections: 2,
        })
        .unwrap();
        let state = Arc::new(Mutex::new(
            StateStore::create(witness.path(), [9; 16]).unwrap(),
        ));
        let actions = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let release_fault = Arc::new(Mutex::new(None));
        let inspect_fault = Arc::new(Mutex::new(None::<usize>));
        let worker = std::thread::spawn({
            let (release_fault, inspect_fault) = (release_fault.clone(), inspect_fault.clone());
            let (state, actions, stop) = (state.clone(), actions.clone(), stop.clone());
            move || {
                let handler = move |role, value: &[u8], _| {
                    let request: Request =
                        serde_json::from_slice(value).map_err(std::io::Error::other)?;
                    let activated = {
                        let mut actions = actions.lock().unwrap();
                        actions.push(action_name(&request.action));
                        actions.contains(&"activate")
                    };
                    if request.action == Action::Inspect && activated {
                        let mut fault = inspect_fault.lock().unwrap();
                        match *fault {
                            Some(0) => {
                                *fault = None;
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "witness inspection timed out",
                                ));
                            }
                            Some(passed) => *fault = Some(passed - 1),
                            None => {}
                        }
                    }
                    let fault = if request.action == Action::Release {
                        *release_fault.lock().unwrap()
                    } else {
                        None
                    };
                    if fault == Some(ReleaseFault::BeforeCommit) {
                        return Err(std::io::Error::other("witness unavailable before release"));
                    }
                    let record = state.lock().unwrap().handle(role, &request)?;
                    if fault == Some(ReleaseFault::AfterCommit) {
                        return Err(std::io::Error::other("release reply unavailable"));
                    }
                    serde_json::to_value(record).map_err(std::io::Error::other)
                };
                for socket in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = server.handle_connection(socket.unwrap(), &handler);
                }
            }
        });
        Self {
            address,
            stop,
            worker: Some(worker),
            state,
            actions,
            release_fault,
            inspect_fault,
            _witness: witness,
            tls,
            root,
        }
    }

    /// The configuration of the volume with the fake provider, with
    /// `replace` applied to its text.
    fn config(&self, replace: (&str, &str)) -> String {
        self.config_with(FAKE, replace)
    }

    /// The configuration of the volume with the `crypto` section, with
    /// `replace` applied to its text.
    fn config_with(&self, crypto: &str, replace: (&str, &str)) -> String {
        let tls = |name: &str| {
            self.tls
                .path()
                .join(format!("writer.{name}.pem"))
                .display()
                .to_string()
        };
        let text = format!(
            r#"config_schema_version=1
[volume]
name="remote-compare"
max_virtual_size="16MiB"
shard_logical_size="8MiB"
{crypto}[backing]
root={:?}
journal_segment_size="64KiB"
journal_max_bytes="1MiB"
checkpoint_reserve_bytes="64KiB"
journal_emergency_reserve_bytes="64KiB"
[backing.rollback_protection]
capacity="16MiB"
[backing.rollback_protection.remote]
address="{}"
server_name="localhost"
timeout_ms=2000
ca_file={:?}
client_cert_file={:?}
client_key_file={:?}
[nbd]
maximum_io="64KiB"
"#,
            self.root.path().display().to_string(),
            self.address,
            tls("ca"),
            tls("cert"),
            tls("key"),
        );
        assert!(text.contains(replace.0), "{replace:?}");
        text.replace(replace.0, replace.1)
    }

    /// The authority's record, read from its store without a request.
    fn record(&self) -> Record {
        self.state
            .lock()
            .unwrap()
            .handle(
                Role::Writer,
                &Request {
                    operation_id: *uuid::Uuid::new_v4().as_bytes(),
                    expected: None,
                    action: Action::Inspect,
                    authorization: None,
                },
            )
            .unwrap()
    }

    /// Forget the actions sent so far and return them.
    fn take_actions(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.actions.lock().unwrap())
    }

    /// Every entry of the backing root, with its bytes if it is a file.
    fn tree(&self) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut entries = Vec::new();
        let mut pending = vec![self.root.path().to_path_buf()];
        while let Some(path) = pending.pop() {
            if path.is_dir() {
                for entry in std::fs::read_dir(&path).unwrap() {
                    pending.push(entry.unwrap().path());
                }
                entries.push((path, None));
            } else {
                let bytes = std::fs::read(&path).unwrap();
                entries.push((path, Some(bytes)));
            }
        }
        entries.sort();
        entries
    }
}

const FAKE: &str = r#"[crypto]
provider="fake"
crypto_compatibility_id="v1"
[crypto.capabilities]
supported_plaintext_sizes=[4096]
max_ciphertext_size=4384
"#;

/// A remote provider whose one endpoint nothing listens on: nothing may be
/// sent to it for a configuration the volume refuses.
const REMOTE_HTTP: &str = r#"[crypto]
provider="remote-http"
crypto_compatibility_id="v1"
availability_policy="bounded-error"
max_operation_time="1s"
[crypto.capabilities]
supported_plaintext_sizes=[4096]
max_ciphertext_size=4384
retry_safe=true
stateless=true
[crypto.batch]
max_items=1
target_items=1
max_bytes=4384
target_bytes=4384
max_wait="0ms"
[crypto.http]
max_response_bytes=8192
timeout="1s"
[[crypto.http.endpoint]]
name="only"
url="http://127.0.0.1:1"
[crypto.http.encrypt]
path="/encrypt"
[crypto.http.decrypt]
path="/decrypt"
[cache]
mode="off"
"#;

/// The volume, created and then written through the engine once, released.
async fn volume() -> Authority {
    let authority = Authority::new();
    let config = authority.config(("", ""));
    create_volume_from_config_str(&config).unwrap();
    let engine = attach_from_config(&parse_and_validate(&config).unwrap())
        .await
        .unwrap();
    engine.write(0, &[0x5a; 4096], true).await.unwrap();
    engine.checkpoint().await.unwrap();
    drop(engine);
    assert_eq!(authority.record().phase, Phase::Released);
    authority
}

/// The configurations that attach refuses for this volume, each with what
/// the refusal says.
const MISMATCHES: [((&str, &str), &str); 3] = [
    (
        (
            r#"crypto_compatibility_id="v1""#,
            r#"crypto_compatibility_id="v2""#,
        ),
        r#"volume was created with compatibility id "v1", configuration says "v2""#,
    ),
    (
        (
            r#"shard_logical_size="8MiB""#,
            r#"shard_logical_size="4MiB""#,
        ),
        "volume geometry shard_logical_size mismatch: configuration 4194304, stored 8388608",
    ),
    (
        (r#"capacity="16MiB""#, r#"capacity="32MiB""#),
        "protected backing capacity mismatch: configuration 33554432, stored 16777216",
    ),
];

#[tokio::test]
async fn a_mismatched_configuration_is_refused_before_a_writer_is_claimed() {
    let authority = volume().await;
    for (replace, expected) in MISMATCHES {
        let config = parse_and_validate(&authority.config(replace)).unwrap();
        let (record, tree) = (authority.record(), authority.tree());
        authority.take_actions();
        let error = match attach_from_config(&config).await {
            Ok(_) => panic!("attach accepted {replace:?}"),
            Err(error) => error,
        };
        assert!(error.to_string().contains(expected), "{replace:?}: {error}");
        if replace.0.starts_with("crypto_compatibility_id") {
            assert!(
                matches!(error, DaemonError::Attach(AttachError::IdentityMismatch(_))),
                "{error:?}"
            );
        } else {
            assert!(matches!(error, DaemonError::Refused(_)), "{error:?}");
        }
        assert_eq!(
            authority.take_actions(),
            ["inspect"],
            "{replace:?}: the authority was sent more than the open's inspection"
        );
        assert_eq!(authority.record(), record, "{replace:?}");
        assert_eq!(authority.tree(), tree, "{replace:?}: the root changed");
    }
    // A matching configuration is claimed as before, and reads what was
    // written.
    let config = parse_and_validate(&authority.config(("", ""))).unwrap();
    let engine = attach_from_config(&config).await.unwrap();
    let actions = authority.take_actions();
    assert_eq!(
        actions[..3],
        ["inspect", "claim", "activate"],
        "{actions:?}"
    );
    assert_eq!(authority.record().phase, Phase::Active);
    assert_eq!(engine.read(0, 4096).await.unwrap(), [0x5a; 4096]);
}

/// While a writer is active the claim is refused anyway, and the
/// comparison does not run: a second attach, of a configuration that does
/// not match, is refused by the claim as it was.
#[tokio::test]
async fn an_occupied_authority_keeps_the_claim_refusal() {
    let authority = volume().await;
    let config = parse_and_validate(&authority.config(("", ""))).unwrap();
    let engine = attach_from_config(&config).await.unwrap();
    let (replace, _) = MISMATCHES[0];
    let mismatched = parse_and_validate(&authority.config(replace)).unwrap();
    authority.take_actions();
    let error = match attach_from_config(&mismatched).await {
        Ok(_) => panic!("a second writer attached"),
        Err(error) => error,
    };
    assert!(
        !error.to_string().contains("compatibility id"),
        "the comparison ran against an occupied authority: {error}"
    );
    // The active writer may ask the authority meanwhile.
    let actions = authority.take_actions();
    let sent: Vec<_> = actions
        .iter()
        .filter(|action| **action != "inspect")
        .collect();
    assert_eq!(sent, [&"claim"], "{actions:?}");
    assert_eq!(authority.record().phase, Phase::Active);
    drop(engine);
}

/// A remote provider built on its own recovers the volume to probe its
/// endpoints against it, after the same comparison: a configuration the
/// volume refuses is refused before the claim there too, and its endpoint
/// is never asked (nothing listens on it).
#[tokio::test]
async fn a_remote_provider_built_on_its_own_compares_before_the_claim_too() {
    let authority = Authority::new();
    create_volume_from_config_str(&authority.config_with(REMOTE_HTTP, ("", ""))).unwrap();
    for (replace, expected) in MISMATCHES {
        let config = parse_and_validate(&authority.config_with(REMOTE_HTTP, replace)).unwrap();
        let (record, tree) = (authority.record(), authority.tree());
        authority.take_actions();
        let error = match build_provider_with_endpoints(&config).await {
            Ok(_) => panic!("built a provider for {replace:?}"),
            Err(error) => error,
        };
        assert!(error.to_string().contains(expected), "{replace:?}: {error}");
        assert_eq!(authority.take_actions(), ["inspect"], "{replace:?}");
        assert_eq!(authority.record(), record, "{replace:?}");
        assert_eq!(authority.tree(), tree, "{replace:?}: the root changed");
    }
}

/// A superblock page that does not authenticate is refused before the
/// claim too, where the comparison reads it: the claim was granted and the
/// copy into the new namespace then failed on the page, which left the
/// authority claimed and the root holding a namespace that nothing
/// activated.
#[tokio::test]
async fn a_superblock_page_that_does_not_authenticate_is_refused_before_the_claim() {
    let authority = volume().await;
    let record = authority.record();
    let current = record.current.as_ref().unwrap();
    let namespace = authority.root.path().join(&current.namespace);
    let manifest = (0..2)
        .filter_map(|index| {
            let bytes = std::fs::read(namespace.join(format!("rollback.manifest.{index}"))).ok()?;
            let len = u64::from_le_bytes(bytes.get(..8)?.try_into().unwrap()) as usize;
            serde_json::from_slice::<serde_json::Value>(bytes.get(8..8 + len)?).ok()
        })
        .find(|manifest| manifest["generation"] == current.anchor.generation)
        .expect("the current generation's manifest");
    let id = manifest["entries"]["superblock.a"]["File"]
        .as_u64()
        .unwrap();
    let slot = manifest["files"][id.to_string()]["pages"]["0"]["slot"]
        .as_u64()
        .unwrap();
    let arena = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(namespace.join("rollback.arena"))
        .unwrap();
    use std::os::unix::fs::FileExt;
    let mut byte = [0];
    arena.read_exact_at(&mut byte, slot * 4096 + 17).unwrap();
    arena
        .write_all_at(&[byte[0] ^ 1], slot * 4096 + 17)
        .unwrap();
    drop(arena);
    let config = parse_and_validate(&authority.config(("", ""))).unwrap();
    let tree = authority.tree();
    authority.take_actions();
    let error = match attach_from_config(&config).await {
        Ok(_) => panic!("attached a volume whose superblock page does not authenticate"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("rollback arena page authentication failed"),
        "{error}"
    );
    assert_eq!(authority.take_actions(), ["inspect"]);
    assert_eq!(authority.record(), record);
    assert_eq!(authority.tree(), tree, "the root changed");
}

#[test]
fn shutdown_retries_remote_release_before_acknowledging_detach() {
    use maki_nbdkit::adapter::NbdAdapter;
    for (fault, phase) in [
        (ReleaseFault::BeforeCommit, Phase::Active),
        (ReleaseFault::AfterCommit, Phase::Released),
    ] {
        let authority = Authority::new();
        let config = authority.config(("", ""));
        create_volume_from_config_str(&config).unwrap();
        let config = parse_and_validate(&config).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let engine = runtime.block_on(attach_from_config(&config)).unwrap();
        let adapter = NbdAdapter::from_engine(engine, runtime);
        *authority.release_fault.lock().unwrap() = Some(fault);
        let error = adapter.shutdown().expect_err("unconfirmed release");
        assert!(error.message.contains("release"), "{error}");
        assert_eq!(authority.record().phase, phase);
        assert!(
            adapter.flush().is_err(),
            "admission reopened after a failed detach"
        );
        *authority.release_fault.lock().unwrap() = None;
        adapter.shutdown().unwrap();
        assert_eq!(authority.record().phase, Phase::Released);
        authority.take_actions();
        adapter.shutdown().unwrap();
        assert!(
            authority.take_actions().is_empty(),
            "completed shutdown sent another release"
        );
    }
}

/// `volume create` claims a writer while it initializes the volume and left
/// its release to the drop of the backing, which discards a failure: with an
/// authority that did not take the release, the creation reported success
/// and the first attach was then refused by an authority still held by a
/// session nobody has. The creation now confirms the release and fails,
/// saying that the volume exists, when it cannot.
#[tokio::test]
async fn a_creation_fails_when_the_release_of_its_writer_is_not_confirmed() {
    for (fault, phase) in [
        (ReleaseFault::BeforeCommit, Phase::Active),
        (ReleaseFault::AfterCommit, Phase::Released),
    ] {
        let authority = Authority::new();
        let config = authority.config(("", ""));
        *authority.release_fault.lock().unwrap() = Some(fault);
        let error = match create_volume_from_config_str(&config) {
            Ok(_) => panic!("a creation whose release was not confirmed succeeded"),
            Err(error) => error,
        };
        let message = error.to_string();
        assert!(
            message.contains("volume remote-compare was created")
                && message.contains("release of its writer session")
                && message.contains("maki volume witness"),
            "{message}"
        );
        assert!(matches!(error, DaemonError::Io(_)), "{error:?}");
        let record = authority.record();
        assert_eq!(record.phase, phase);
        assert!(record.current.is_some(), "the volume was not activated");
        // Whatever the authority holds, the volume exists and is never
        // created again.
        *authority.release_fault.lock().unwrap() = None;
        assert!(create_volume_from_config_str(&config).is_err());
        assert_eq!(authority.record(), record);
        let attached = attach_from_config(&parse_and_validate(&config).unwrap()).await;
        match phase {
            // The release reached the authority: the volume attaches.
            Phase::Released => drop(attached.unwrap()),
            // It did not: the authority is held until a takeover.
            _ => assert!(attached.is_err(), "an occupied authority was claimed"),
        }
    }
}

/// A remote `volume create` that stops after the authority's first
/// activation (here one inspection that times out while the volume is
/// initialized inside the backing; a kill or a power loss leaves the same)
/// leaves an authority with a current generation that holds no volume.
/// Neither `volume create` nor `resume-enrollment` continues it. Attach
/// claimed a writer, copied the generation into a namespace of its own and
/// then failed recovery with a bare "no valid superblock"; the read-only
/// commands said the same. Each now says that the creation did not complete
/// and what the way out is, and attach says so before it claims a writer:
/// the authority is sent its one inspection, and the root is unchanged.
#[tokio::test]
async fn a_creation_stopped_after_activation_is_named_before_a_writer_is_claimed() {
    let mut stopped = 0;
    // Whether a creation cut earlier had committed its superblock already.
    let mut committed = false;
    // The creation sends about 130 inspections after its activation, the
    // last nine or so after its superblock: cut at every fifth one.
    for passed in (0..).step_by(5) {
        let authority = Authority::new();
        let raw = authority.config(("", ""));
        *authority.inspect_fault.lock().unwrap() = Some(passed);
        let created = create_volume_from_config_str(&raw);
        if authority.inspect_fault.lock().unwrap().is_some() {
            // The creation sends fewer inspections: every point was cut.
            created.unwrap();
            break;
        }
        let record = authority.record();
        if created.is_ok() || record.current.is_none() {
            continue;
        }
        assert_eq!(record.phase, Phase::Released, "after {passed}: {record:?}");
        stopped += 1;
        let config = parse_and_validate(&raw).unwrap();
        let tree = authority.tree();
        authority.take_actions();
        let error = match attach_from_config(&config).await {
            // The command failed after the superblock, the volume's commit
            // point: the volume exists, and so it does for every later cut.
            Ok(engine) => {
                drop(engine);
                committed = true;
                continue;
            }
            Err(error) => error.to_string(),
        };
        assert!(!committed, "after {passed}: a later cut holds no volume");
        for expected in [
            "no valid superblock",
            "creation did not complete",
            "initialize a new authority",
        ] {
            assert!(error.contains(expected), "after {passed}: {error}");
        }
        assert_eq!(
            authority.take_actions(),
            ["inspect"],
            "after {passed}: the authority was sent more than the open's inspection"
        );
        assert_eq!(authority.record(), record, "after {passed}");
        assert_eq!(authority.tree(), tree, "after {passed}: the root changed");
        let error = build_backing_to_read(&config).err().unwrap().to_string();
        assert!(
            error.contains("creation did not complete"),
            "after {passed}: {error}"
        );
        // Also under a configuration that names another capacity: there is
        // no volume whose capacity it could contradict.
        let other =
            parse_and_validate(&authority.config((r#"capacity="16MiB""#, r#"capacity="32MiB""#)))
                .unwrap();
        let error = match attach_from_config(&other).await {
            Ok(_) => panic!("attach accepted a volume that was never created"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("creation did not complete"),
            "after {passed}: {error}"
        );
        assert_eq!(authority.record(), record, "after {passed}");
        assert_eq!(authority.tree(), tree, "after {passed}: the root changed");
    }
    assert!(stopped > 0, "no creation stopped after its activation");
    assert!(committed, "no creation stopped after its superblock");
}
