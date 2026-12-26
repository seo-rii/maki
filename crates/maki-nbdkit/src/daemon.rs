//! Config-driven daemon assembly: backing + provider + engine.

use std::path::Path;
use std::sync::Arc;

use maki_backing::{Backing, FileBacking, WitnessAnswer};
#[cfg(target_os = "linux")]
use maki_backing::{ReadOnlyRollbackBacking, RollbackBacking};
use maki_core::engine::{AttachError, Engine, EngineLimits, EngineOptions};
use maki_core::volume::{Volume, VolumeOptions};
use maki_crypto::endpoint::EndpointSet;
use maki_crypto::{Clock, CryptoProvider, SystemClock};
use maki_crypto_local::keysource::{
    systemd_credential_source, EnvKeySource, FileKeySource, KeySource,
};
use maki_crypto_local::metadata::MetadataKey;
use maki_crypto_local::{AesGcmSivProvider, AesXtsProvider};
use maki_format::checker::CheckReport;
use maki_format::config::{parse_config, ConfigError, VolumeConfig};
use maki_format::sealed::{has_sealed_superblock, SealedBacking};
use maki_format::superblock::Superblock;
use maki_format::{init, FormatError};

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Format(#[from] FormatError),
    #[error(transparent)]
    Attach(#[from] AttachError),
    #[error(transparent)]
    Crypto(#[from] maki_crypto::CryptoError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A platform or a feature this build does not have.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// A configuration, a volume or a host this daemon will not attach or
    /// create: what the message names must change first.
    #[error("{0}")]
    Refused(String),
    /// No remote endpoint answered: an outage, which may pass.
    #[error("{0}")]
    Unreachable(String),
    /// A failed worker or a broken invariant of this program, not a
    /// property of the configuration or the volume.
    #[error("internal error: {0}")]
    Internal(String),
}

pub fn parse_and_validate(raw: &str) -> Result<VolumeConfig, ConfigError> {
    let config = parse_config(raw)?;
    config.validate()?;
    #[cfg(not(target_os = "linux"))]
    if config.backing.rollback_protection.is_some() {
        return Err(ConfigError::Invalid(
            "backing rollback protection is supported only on Linux".to_string(),
        ));
    }
    check_provider_compiled(&config)?;
    if let Some(section) = &config.backing.container {
        crate::container::shape(&config, section)?;
    }
    Ok(config)
}

/// [`check_provider_available`] for the providers compiled into this build.
/// Every entry point that initializes a volume records the configured
/// provider in its superblock, so it calls this before changing the backing
/// or the remote authority.
pub fn check_provider_compiled(config: &VolumeConfig) -> Result<(), ConfigError> {
    check_provider_available(config, cfg!(feature = "fake-provider"))
}

/// Providers a build can actually construct. The non-cryptographic `fake`
/// provider exists only behind the `fake-provider` feature (review M-008);
/// a release build must refuse it at validation time, not at attach.
pub fn check_provider_available(
    config: &VolumeConfig,
    fake_enabled: bool,
) -> Result<(), ConfigError> {
    if config.crypto.provider == "fake" && !fake_enabled {
        return Err(ConfigError::Invalid(
            "provider \"fake\" is not compiled into this build (feature `fake-provider`); \
             it is a test-only, non-cryptographic provider"
                .to_string(),
        ));
    }
    Ok(())
}

/// Construct the authenticated remote authority shared by volume lifecycle
/// operations and explicit administrative recovery commands. A standalone
/// caller applies [`crate::security::protect_credentials`] in its process
/// before loading this TLS identity.
pub fn remote_witness_client(
    remote: &maki_format::config::RemoteWitnessSection,
) -> Result<Arc<dyn maki_backing::remote_witness::Rpc>, DaemonError> {
    let addresses = if remote.addresses.is_empty() {
        std::slice::from_ref(&remote.address)
    } else {
        remote.addresses.as_slice()
    };
    let options = addresses
        .iter()
        .map(|address| {
            Ok(maki_witness::ClientOptions {
                address: address.parse().map_err(|_| {
                    DaemonError::Refused("remote witness requires a numeric socket address".into())
                })?,
                server_name: remote.server_name.clone(),
                timeout_ms: remote.timeout_ms,
                tls: maki_witness::TlsFiles {
                    ca_file: (&remote.ca_file).into(),
                    cert_file: (&remote.client_cert_file).into(),
                    key_file: (&remote.client_key_file).into(),
                },
            })
        })
        .collect::<Result<Vec<_>, DaemonError>>()?;
    // The client names the file it could not use (its role and path), as
    // the transports' `read_tls_file` does; this names the section.
    let in_section = |error: std::io::Error| {
        std::io::Error::new(
            error.kind(),
            format!("[backing.rollback_protection.remote] {error}"),
        )
    };
    if let Some(identity) = remote.storage_identity {
        Ok(Arc::new(
            maki_witness::failover::FailoverClient::new(
                options,
                *identity.as_bytes(),
                remote.timeout_ms,
            )
            .map_err(in_section)?,
        ))
    } else if options.len() == 1 && remote.addresses.is_empty() {
        Ok(Arc::new(
            maki_witness::Client::new(options.into_iter().next().expect("checked singleton"))
                .map_err(in_section)?,
        ))
    } else {
        Err(DaemonError::Refused(
            "witness failover requires an explicit storage_identity".into(),
        ))
    }
}

/// Open the configured backing for writing. A plain root that is missing is
/// created, as `volume create` needs: an existing volume is opened through
/// `build_backing_to_attach` or [`build_backing_to_read`], which never
/// create one.
pub fn build_backing(config: &VolumeConfig) -> Result<Arc<dyn Backing>, DaemonError> {
    open_backing(config, None)
}

/// [`build_backing`] for a writer that then compares the configuration with
/// the recovered volume ([`refuse_configuration_mismatch`]): attach, and a
/// remote provider built on its own. With remote rollback protection,
/// opening the backing claims a writer at the authority and copies the
/// current generation into a namespace of its own; the configuration is
/// compared with that generation first, and one that differs is refused with
/// nothing claimed ([`refuse_before_claim`]). A plain root is opened only
/// if it exists: attach never creates one, and a root it cannot open is
/// refused with its path and setting, as the rollback-protected open and the
/// read-only commands refuse it. When attach created it, a mistyped root,
/// or one on a filesystem that is not mounted, failed recovery with "no
/// valid superblock", which reads like a destroyed volume.
///
/// Opening a container restores a map whose size follows from the volume's,
/// and reports each completed part of it to `progress`. A paced container
/// reports batches of reads during recovery and commits for as long as it
/// is open.
fn build_backing_to_attach(
    config: &VolumeConfig,
    progress: &AttachProgress,
) -> Result<Arc<dyn Backing>, DaemonError> {
    open_backing(config, Some(progress))
}

/// Told of each completed part of an attach, and of what a paced container
/// wrote.
pub(crate) type WorkProgress = maki_core::recovery::RecoveryProgress<'static>;

/// Reads extend startup only during recovery. Commits still report work
/// when the daemon stops and has to finish writing the volume.
pub(crate) struct AttachProgress {
    pub(crate) recovering: Arc<WorkProgress>,
    pub(crate) wrote: Arc<WorkProgress>,
}

/// `attach`: the open of an existing volume by a writer
/// ([`build_backing_to_attach`]), otherwise [`build_backing`]'s.
fn open_backing(
    config: &VolumeConfig,
    attach: Option<&AttachProgress>,
) -> Result<Arc<dyn Backing>, DaemonError> {
    let to_attach = attach.is_some();
    if let Some(rollback) = &config.backing.rollback_protection {
        #[cfg(target_os = "linux")]
        {
            let backing = match &rollback.remote {
                Some(remote) => RollbackBacking::open_remote_checked(
                    Path::new(&config.backing.root),
                    remote_witness_client(remote)?,
                    |current| {
                        if to_attach {
                            refuse_before_claim(config, rollback, current)
                        } else {
                            refuse_unfinished_remote_creation(current)
                        }
                    },
                )?,
                None => RollbackBacking::open(
                    Path::new(&config.backing.root),
                    Path::new(&rollback.witness_root),
                )?,
            };
            if rollback.remote.is_none() {
                refuse_unfinished_creation(&backing)?;
            }
            check_protected_capacity(rollback, backing.capacity()?)?;
            return Ok(Arc::new(backing));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (rollback, to_attach);
            return Err(DaemonError::Unsupported(
                "backing rollback protection is supported only on Linux".to_string(),
            ));
        }
    }

    let backing = directory_backing(config, to_attach)?;
    unlock_directory(config, backing, attach)
}

/// A metadata key must be available before opening either superblock. The
/// service uses only its configured credential. Offline commands may name
/// a different source of the same bytes, with no fallback on failure.
fn load_metadata_key(
    config: &VolumeConfig,
    offline: bool,
) -> Result<maki_crypto::SecretBuffer, DaemonError> {
    config.validate_credential_sources()?;
    let reference = if offline {
        config
            .backing
            .offline_metadata_key
            .as_ref()
            .or(config.backing.metadata_key.as_ref())
    } else {
        config.backing.metadata_key.as_ref()
    }
    .ok_or_else(|| DaemonError::Refused("sealed backing requires backing.metadata_key".into()))?;
    Ok(RoutedKeySource::from_config(config).load(&reference.name)?)
}

/// `attach` is the progress of an attach; without it, this is an offline
/// command.
fn unlock_directory(
    config: &VolumeConfig,
    backing: Arc<dyn Backing>,
    attach: Option<&AttachProgress>,
) -> Result<Arc<dyn Backing>, DaemonError> {
    let offline = attach.is_none();
    if let Some(section) = &config.backing.container {
        let key = load_metadata_key(config, offline)?;
        return Ok(Arc::new(crate::container::open(
            config, section, backing, &key, attach,
        )?));
    }
    let sealed = has_sealed_superblock(backing.as_ref())?;
    match (sealed, config.backing.metadata_key.is_some()) {
        (false, false) => return Ok(backing),
        (true, false) => {
            return Err(DaemonError::Refused(
                "sealed backing requires backing.metadata_key".into(),
            ))
        }
        (false, true) => {
            return Err(DaemonError::Refused(
                "backing.metadata_key requires a sealed volume: no sealed superblock was found"
                    .into(),
            ))
        }
        (true, true) => {}
    }
    let key = load_metadata_key(config, offline)?;
    let bootstrap = Arc::new(MetadataKey::new(&key, None)?);
    let sb = SealedBacking::read_superblock(backing.clone(), bootstrap.clone())?;
    let volume = Arc::new(MetadataKey::new(&key, Some(sb.volume_uuid))?);
    Ok(Arc::new(SealedBacking::new(
        backing,
        bootstrap,
        volume,
        sb.volume_uuid,
    )))
}

fn directory_backing(
    config: &VolumeConfig,
    to_attach: bool,
) -> Result<Arc<dyn Backing>, DaemonError> {
    use maki_backing::configured::BACKING_ROOT;
    let root = Path::new(&config.backing.root);
    if to_attach {
        BACKING_ROOT.reachable(root)?;
    }
    // A protected root is never silently reinterpreted as a plain directory
    // if its configuration stanza is accidentally removed.
    if root
        .join(maki_backing::ROLLBACK_MARKER)
        .try_exists()
        .map_err(|error| BACKING_ROOT.refusal(root, error))?
    {
        return Err(DaemonError::Refused(
            "protected backing requires [backing.rollback_protection]".to_string(),
        ));
    }
    let backing = FileBacking::new(root)?;
    refuse_unconfigured_container(config, &backing)?;
    Ok(Arc::new(backing))
}

/// Read the container shape on its own. To report it with volume metadata
/// from the same open file, use [`open_for_inspection`].
pub fn container_shape(
    config: &VolumeConfig,
) -> Result<Option<maki_container::Shape>, DaemonError> {
    if config.backing.container.is_none() {
        return Ok(None);
    }
    let disk = FileBacking::read_only(Path::new(&config.backing.root))?;
    let keys =
        maki_crypto_local::container::LocalContainerKeys::new(&load_metadata_key(config, true)?)?;
    Ok(Some(maki_container::stored_shape(&disk, &keys)?))
}

/// As a protected root: a container is never taken for an empty or a
/// damaged plain root because its configuration stanza went missing.
fn refuse_unconfigured_container(
    config: &VolumeConfig,
    backing: &dyn Backing,
) -> Result<(), DaemonError> {
    if config.backing.container.is_none() && maki_container::is_container(backing)? {
        return Err(DaemonError::Refused(
            "this volume is in a container and requires [backing.container]".into(),
        ));
    }
    Ok(())
}

/// A local creation that stopped after its witness anchor left a pair that
/// opens and holds no volume. Say so, and what continues it, in place of a
/// bare "no valid superblock", and before the capacity is compared: there
/// is no volume yet whose capacity a configuration could contradict, and
/// `create` names both values when it continues the pair.
#[cfg(target_os = "linux")]
fn refuse_unfinished_creation(backing: &dyn Backing) -> Result<(), DaemonError> {
    if init::unfinished_creation(backing)? {
        return Err(DaemonError::Format(FormatError::Invalid(
            "no valid superblock: this volume's creation did not complete (its \
             rollback-protected backing holds only an unfinished creation); run `maki \
             volume create` again, which continues it"
                .to_string(),
        )));
    }
    Ok(())
}

/// A remote `volume create` that stopped after the authority's first
/// activation (killed, a power loss, or one witness request that failed
/// while the volume was initialized inside the backing) left an authority
/// whose current generation holds no volume. Neither `volume create` nor
/// `resume-enrollment` continues it, so say what it is and the way out, in
/// place of a bare "no valid superblock", before a writer is claimed.
///
/// `current` is the authority's current generation, authenticated against
/// its descriptor, as a local pair is against its anchor: what judges it
/// ([`init::unfinished_creation`]) is exactly what was committed, and a
/// volume that was ever attached holds a superblock copy, so it is never
/// judged unfinished.
#[cfg(target_os = "linux")]
fn refuse_unfinished_remote_creation(current: &dyn Backing) -> Result<(), DaemonError> {
    if init::unfinished_creation(current)? {
        return Err(DaemonError::Format(FormatError::Invalid(
            "no valid superblock: this volume's creation did not complete (the remote \
             witness authority's current generation holds only an unfinished creation, which \
             was never attached); neither `maki volume create` nor `maki volume \
             resume-enrollment` continues it: initialize a new authority with a new storage \
             identity, empty the backing root and run `maki volume create` again"
                .to_string(),
        )));
    }
    Ok(())
}

/// What attach refuses once it has opened and recovered a remote-protected
/// volume, refused before it claims a writer: a configured capacity that is
/// not the stored one, then a setting fixed at creation that the superblock
/// of the authority's `current` generation does not store. That superblock
/// is the one recovery selects after the claim, which copies the generation
/// unchanged, and its fixed settings are the same in every valid copy;
/// attach compares again after recovery all the same.
///
/// Only the two superblock copies are read, each page authenticated against
/// the manifest the authority selects (at most two 4 KiB pages), and
/// nothing else (when neither holds a valid superblock, the manifest's
/// entries and the durable mark's length are looked at too, which reads no
/// page): the open has already sent its one inspection and read and
/// authenticated the manifest, as it did before. A read that fails (a page
/// that does not authenticate) is refused here too, where the claim would
/// otherwise have been sent and the copy then failed. A generation that
/// holds no valid superblock has nothing to compare with: one that holds
/// only an unfinished creation is refused here
/// ([`refuse_unfinished_remote_creation`]), any other by recovery after the
/// claim, as before.
#[cfg(target_os = "linux")]
fn refuse_before_claim(
    config: &VolumeConfig,
    rollback: &maki_format::config::RollbackProtectionSection,
    current: &ReadOnlyRollbackBacking,
) -> Result<(), DaemonError> {
    // Read before the superblock: a page that does not authenticate stops
    // the view.
    let stored = current.capacity()?;
    let loaded = maki_format::superblock::load_volume_superblock(current);
    // There is no volume yet whose capacity a configuration could
    // contradict: name the unfinished creation first, as the local open does.
    if matches!(loaded, Err(ref error) if !matches!(error, FormatError::Io(_))) {
        refuse_unfinished_remote_creation(current)?;
    }
    check_protected_capacity(rollback, stored)?;
    match loaded {
        Ok(envelope) => refuse_configuration_mismatch(config, &envelope.superblock),
        Err(error @ FormatError::Io(_)) => Err(error.into()),
        Err(_) => Ok(()),
    }
}

/// Refuse a configured capacity that differs from the `stored` one.
#[cfg(target_os = "linux")]
fn check_protected_capacity(
    rollback: &maki_format::config::RollbackProtectionSection,
    stored: u64,
) -> Result<(), DaemonError> {
    if rollback.capacity.0 != stored {
        return Err(DaemonError::Refused(format!(
            "protected backing capacity mismatch: configuration {}, stored {stored}; migration is required",
            rollback.capacity.0
        )));
    }
    Ok(())
}

/// The backing of an existing volume for a command that only reads it
/// (`maki check`, `maki check --deep`, `maki volume inspect`).
///
/// Where this process may write the backing root (and, with local rollback
/// protection, the witness directory) this is [`build_backing`], exactly as
/// before. Where it may not ([`FileBacking::may_write`], Linux only: a read-only
/// mount, a read-only bind mount, a directory it may not write, an immutable
/// one), a plain root opens as a [`FileBacking::read_only`] view, which
/// creates, writes, syncs and removes nothing; a check through it says so
/// and claims less (`maki_format::checker::READ_ONLY_CHECK`). The commands
/// cannot work through a writable backing there: every file would be opened
/// read-write, which such a root refuses.
///
/// A local rollback-protected backing whose root or witness directory this
/// process may not write, either of them, opens as a
/// [`ReadOnlyRollbackBacking`]: the same authentication against the witness
/// as [`build_backing`]'s open, without its rewrites of the authenticated
/// state and of the witness anchor (the failed writeback rule, K-01), with
/// the locks taken shared. The directories decide, as the root does for a
/// plain backing: beside a root it may write, in a witness directory it may
/// not write, that open fails at the witness, when it takes `witness.lock`
/// or publishes the anchor (after taking the root's `rollback.lock`, which
/// it creates if it is missing), and a root it may not write is read
/// read-only even where its files could be rewritten. Where both can be
/// written it is [`build_backing`], as before. A remote one always opens as
/// a [`ReadOnlyRollbackBacking`], which sends the authority only
/// inspections: [`build_backing`] claims a writer at the authority and
/// copies the current generation into a namespace of its own, which a
/// command that only reads must never do. That view asks the authority
/// again only when it is asked ([`Backing::check_freshness`]): a command
/// that reports what it read through the backing returned here calls it
/// once it has read everything, before it reports.
pub fn build_backing_to_read(config: &VolumeConfig) -> Result<Arc<dyn Backing>, DaemonError> {
    open_backing_for_check(config, false)
}

/// [`build_backing_to_read`] for `maki volume inspect`, which reports what
/// is stored and claims nothing about its durability. A container opens
/// without the writes that finish its last commit: opening it to write
/// changes pages on every run, which whoever compares copies would see.
pub fn build_backing_to_inspect(config: &VolumeConfig) -> Result<Arc<dyn Backing>, DaemonError> {
    Ok(open_for_inspection(config)?.backing)
}

/// An open volume and the layout read from the same container, if any.
pub struct Inspection {
    /// The view to read the volume superblock through.
    pub backing: Arc<dyn Backing>,
    /// The shape used to open this view.
    pub container: Option<maki_container::Shape>,
}

/// Open as for [`build_backing_to_inspect`] and keep the shape with the
/// view. A later lookup by name could open a different volume.
pub fn open_for_inspection(config: &VolumeConfig) -> Result<Inspection, DaemonError> {
    let Some(section) = &config.backing.container else {
        return Ok(Inspection {
            backing: build_backing_to_read(config)?,
            container: None,
        });
    };
    let view = FileBacking::read_only(Path::new(&config.backing.root))?;
    let key = load_metadata_key(config, true)?;
    let container = crate::container::open(config, section, Arc::new(view), &key, None)?;
    Ok(Inspection {
        container: Some(*container.shape()),
        backing: Arc::new(container),
    })
}

/// Open only a witness-authenticated backing, always read-only. The caller
/// must confirm freshness once more before reporting its findings, as for
/// [`build_backing_to_read`].
pub fn build_witnessed_backing_to_read(
    config: &VolumeConfig,
) -> Result<Arc<dyn Backing>, DaemonError> {
    open_backing_for_check(config, true)
}

fn open_backing_for_check(
    config: &VolumeConfig,
    require_witness: bool,
) -> Result<Arc<dyn Backing>, DaemonError> {
    use maki_backing::configured::BACKING_ROOT;
    let root = Path::new(&config.backing.root);
    if let Some(rollback) = &config.backing.rollback_protection {
        #[cfg(target_os = "linux")]
        {
            use maki_backing::configured::WITNESS_ROOT;
            let backing = match &rollback.remote {
                Some(remote) => {
                    let backing =
                        ReadOnlyRollbackBacking::open_remote(root, remote_witness_client(remote)?)?;
                    refuse_unfinished_remote_creation(&backing)
                        .map_err(|error| refused_after_reading(&backing, error))?;
                    backing
                }
                None => {
                    let witness = Path::new(&rollback.witness_root);
                    BACKING_ROOT.reachable(root)?;
                    WITNESS_ROOT.reachable(witness)?;
                    if !require_witness
                        && BACKING_ROOT.may_write(root)?
                        && WITNESS_ROOT.may_write(witness)?
                    {
                        return build_backing(config);
                    }
                    let backing = ReadOnlyRollbackBacking::open(root, witness)?;
                    refuse_unfinished_creation(&backing)
                        .map_err(|error| refused_after_reading(&backing, error))?;
                    backing
                }
            };
            check_protected_capacity(rollback, backing.capacity()?)
                .map_err(|error| refused_after_reading(&backing, error))?;
            return Ok(Arc::new(backing));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = rollback;
            return build_backing(config);
        }
    }
    if require_witness {
        return Err(DaemonError::Refused(
            "--require-witness requires [backing.rollback_protection] in the volume configuration"
                .into(),
        ));
    }
    // Ask about the view that is then read, through its pinned descriptor:
    // the directory found unwritable is the one checked. A root that becomes
    // unwritable before `build_backing` opens it again fails there, as it
    // did before; nothing is opened for writing on the read-only path.
    let view = FileBacking::read_only(root).map_err(|error| BACKING_ROOT.refusal(root, error))?;
    if view
        .may_write()
        .map_err(|error| BACKING_ROOT.refusal(root, error))?
    {
        return build_backing(config);
    }
    // As `build_backing` refuses it: a protected root is never read as a
    // plain one because its configuration stanza went missing.
    if view.exists(maki_backing::ROLLBACK_MARKER)? {
        return Err(DaemonError::Refused(
            "protected backing requires [backing.rollback_protection]".to_string(),
        ));
    }
    refuse_unconfigured_container(config, &view)?;
    unlock_directory(config, Arc::new(view), None)
}

/// How a command that reads a backing through [`build_backing_to_read`]
/// reports `failure`, met after the backing was opened, and whether the
/// witness still selects what the command read ([`Reported`]). A remote view asks
/// its authority only while it opens and when asked, and a command asks it
/// before it reports what it read (SPEC §27); it asks before it reports a
/// failure too ([`Backing::ask_witness_again`]), also when the failure
/// stopped the view (a page that no longer authenticates). If the witness no
/// longer selects what was read, or answered so that the view stopped (a
/// denial, an invalid answer), that answer is reported instead of the
/// failure; if it cannot be asked, the failure is, saying so. A view that
/// stopped on what it read is reported by its stop reason, which names
/// that. Any other backing answers as it answers before each of its
/// operations.
pub fn read_failure(backing: &dyn Backing, failure: String) -> Reported {
    match after_asking(backing, &failure) {
        AfterAsking::Failure => Reported {
            error: failure,
            witness_selects: true,
        },
        AfterAsking::Stopped {
            reason,
            witness_selects,
        } => Reported {
            error: reason,
            witness_selects,
        },
        AfterAsking::Unanswered(error) => Reported {
            error,
            witness_selects: false,
        },
    }
}

/// What a command that read through a backing reports in place of a
/// failure once it has asked the witness again ([`read_failure`]): the one
/// precedence (SPEC §27) that [`read_failure`] and `refused_after_reading`
/// each express in their own error type.
enum AfterAsking {
    /// The witness still selects what was read and the view has not
    /// stopped: the failure stands.
    Failure,
    /// The view stopped for `reason`, which is reported instead of the
    /// failure: the witness's own answer when it no longer selects what was
    /// read, otherwise the reason the view stopped on what it read.
    Stopped {
        reason: String,
        witness_selects: bool,
    },
    /// The witness could not be asked: the failure, or the reason the view
    /// stopped, saying so.
    Unanswered(String),
}

fn after_asking(backing: &dyn Backing, failure: &dyn std::fmt::Display) -> AfterAsking {
    match backing.ask_witness_again() {
        WitnessAnswer::Selects => match backing.session_stopped() {
            Some(reason) => AfterAsking::Stopped {
                reason,
                witness_selects: true,
            },
            None => AfterAsking::Failure,
        },
        WitnessAnswer::Stopped(reason) => AfterAsking::Stopped {
            reason,
            witness_selects: false,
        },
        WitnessAnswer::Unanswered(error) => AfterAsking::Unanswered(format!(
            "{}; the witness could not be asked again whether it still selects what was \
             read: {error}",
            backing
                .session_stopped()
                .unwrap_or_else(|| failure.to_string()),
        )),
    }
}

/// Whether the witness still selects what a command read through a backing
/// that [`build_backing_to_read`] opened, asked once the command has read
/// everything it reports, before it reports (SPEC §27): one inspection of a
/// remote authority, however much was read. A record that changed since the
/// view was opened fails the command, and so does a view that stopped, after
/// its witness has been asked again as for any failure ([`read_failure`]),
/// and a witness that cannot be asked.
pub fn still_current(backing: &dyn Backing) -> Result<(), Reported> {
    match backing.check_freshness() {
        Ok(()) => Ok(()),
        Err(error) => Err(match backing.session_stopped() {
            None => Reported {
                error: error.to_string(),
                witness_selects: false,
            },
            Some(_) => read_failure(backing, error.to_string()),
        }),
    }
}

/// A failure as a command that read through [`build_backing_to_read`]
/// reports it once it has asked the witness again ([`read_failure`],
/// [`still_current`]).
#[derive(Debug)]
pub struct Reported {
    /// What the command reports.
    pub error: String,
    /// Whether the witness answered that it still selects what the command
    /// read (or the backing has no witness to ask): then what the command
    /// logged while it read describes the volume's state, also when it
    /// failed on an error of its own. False when the witness no longer
    /// selects it, answered so that the view stopped, or could not be asked.
    pub witness_selects: bool,
}

impl std::fmt::Display for Reported {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.error)
    }
}

/// [`read_failure`] for a refusal of [`build_backing_to_read`] itself.
#[cfg(target_os = "linux")]
fn refused_after_reading(backing: &dyn Backing, refusal: DaemonError) -> DaemonError {
    match after_asking(backing, &refusal) {
        AfterAsking::Failure => refusal,
        AfterAsking::Stopped { reason, .. } => {
            DaemonError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, reason))
        }
        AfterAsking::Unanswered(error) => DaemonError::Io(std::io::Error::other(error)),
    }
}

/// Check for volume markers without opening a writer session or contacting the witness.
/// A marker is sufficient to require explicit authorization before benchmarking.
pub fn volume_layout_present(config: &VolumeConfig) -> Result<bool, DaemonError> {
    config.validate()?;
    let root = Path::new(&config.backing.root);
    // A missing root holds no volume, and creation makes it. Any other root
    // that cannot be looked at is refused with its path and setting.
    match std::fs::metadata(root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        _ => maki_backing::configured::BACKING_ROOT.reachable(root)?,
    }
    let present = |name: &str| {
        root.join(name)
            .try_exists()
            .map_err(|error| maki_backing::configured::BACKING_ROOT.refusal(root, error))
    };
    Ok(present(maki_backing::ROLLBACK_MARKER)?
        || present(maki_container::CONTAINER)?
        || present(maki_format::layout::SUPERBLOCK_A)?
        || present(maki_format::layout::SUPERBLOCK_B)?)
}

/// Build the configured crypto provider. A remote provider's endpoints are
/// probed against the volume, which is recovered for them and compared with
/// the configuration (`configuration_mismatches`) before any probe; a local
/// provider is only built, and attach compares the configuration before it
/// builds one.
///
/// A library entry point (SPEC §20, "a remote provider built on its own"):
/// no binary of this workspace calls it, the daemon builds its provider
/// inside attach ([`attach_from_config`]), and only tests reach it. It takes
/// a configuration that may never have been validated, so the credential
/// references and the `bounded-error` deadline are checked again on this
/// path. A standalone caller applies [`crate::security::protect_credentials`]
/// before constructing the provider, as attach does through [`crate::security::apply`].
pub async fn build_provider(config: &VolumeConfig) -> Result<Arc<dyn CryptoProvider>, DaemonError> {
    Ok(build_provider_with_endpoints(config).await?.0)
}

/// Build the configured provider; for remote providers also return the
/// endpoint dispatcher itself, whose per-endpoint state and retry counters
/// the control plane reports (SPEC §40).
pub async fn build_provider_with_endpoints(
    config: &VolumeConfig,
) -> Result<(Arc<dyn CryptoProvider>, Option<Arc<EndpointSet>>), DaemonError> {
    config
        .crypto
        .check_provider_policy(&config.crypto.provider)?;
    prepare_provider(config)
        .await?
        .verify(config, None, None, Arc::new(SystemClock::new()))
        .await
}

enum PreparedProvider {
    Local(Arc<dyn CryptoProvider>),
    Remote(Vec<NamedEndpoint>),
}

impl PreparedProvider {
    async fn verify(
        self,
        config: &VolumeConfig,
        volume: Option<&Arc<Volume>>,
        progress: Option<Arc<ProbeProgress>>,
        clock: Arc<dyn Clock>,
    ) -> Result<(Arc<dyn CryptoProvider>, Option<Arc<EndpointSet>>), DaemonError> {
        let set = match self {
            Self::Local(provider) => return Ok((provider, None)),
            Self::Remote(endpoints) => {
                dispatch_endpoint_set(config, endpoints, volume, progress, clock).await?
            }
        };
        // Expand before entering the dispatcher, so retry and admission account
        // for the actual provider payload and reuse one prepared prefix per call.
        let provider = apply_random_prefix(
            set.clone(),
            config.volume.crypto_unit_size,
            config.crypto.random_prefix_bytes,
            &config.crypto.effective_compatibility_id(),
        )
        .await?;
        Ok((provider, Some(set)))
    }
}

async fn prepare_provider(config: &VolumeConfig) -> Result<PreparedProvider, DaemonError> {
    // Public callers can supply an unvalidated configuration. Refuse name
    // collisions before the name-only credential router loads any secret.
    config.validate_credential_sources()?;
    let keys = RoutedKeySource::from_config(config);
    let unit = config.provider_plaintext_size()?;
    let compat = config.crypto.crypto_compatibility_id.as_str();
    let provider: Arc<dyn CryptoProvider> = match config.crypto.provider.as_str() {
        #[cfg(feature = "fake-provider")]
        "fake" => Arc::new(maki_test_support::FakeCryptoProvider::new(unit).with_compat_id(compat)),
        "local-aes-gcm-siv" | "local-aes-xts" => {
            let cred = config.crypto.key.as_ref().ok_or_else(|| {
                DaemonError::Refused("local provider requires [crypto].key".to_string())
            })?;
            let (source, name) = keys.route(&cred.name)?;
            if config.crypto.provider == "local-aes-gcm-siv" {
                Arc::new(AesGcmSivProvider::new(
                    source.as_ref(),
                    &name,
                    unit,
                    compat,
                )?)
            } else {
                Arc::new(AesXtsProvider::new(source.as_ref(), &name, unit, compat)?)
            }
        }
        "remote-http" => return Ok(PreparedProvider::Remote(http_endpoints(config, &keys)?)),
        "remote-websocket" => {
            return Ok(PreparedProvider::Remote(websocket_endpoints(
                config, &keys,
            )?))
        }
        "remote-grpc" => return Ok(PreparedProvider::Remote(grpc_endpoints(config, &keys)?)),
        other => return Err(DaemonError::Unsupported(format!("provider {other:?}"))),
    };
    Ok(PreparedProvider::Local(
        apply_random_prefix(
            provider,
            config.volume.crypto_unit_size,
            config.crypto.random_prefix_bytes,
            &config.crypto.effective_compatibility_id(),
        )
        .await?,
    ))
}

async fn apply_random_prefix(
    provider: Arc<dyn CryptoProvider>,
    logical_unit_size: u32,
    prefix_bytes: u32,
    compatibility_id: &str,
) -> Result<Arc<dyn CryptoProvider>, maki_crypto::CryptoError> {
    if prefix_bytes == 0 {
        return Ok(provider);
    }
    Ok(Arc::new(
        maki_crypto::RandomPrefixProvider::new(
            provider,
            logical_unit_size,
            prefix_bytes,
            compatibility_id.to_owned(),
        )
        .await?,
    ))
}

/// Credential router for header, metadata and TLS-key secrets (SPEC 9).
/// Every credential is loaded from exactly the source its reference
/// declares — `credential` (systemd credentials directory, failing closed
/// when it is unset), `file`, or `env` — never from a fallback (O-06: a
/// production daemon must not attach on a stray environment variable).
struct RoutedKeySource {
    /// credential name -> declared source
    sources: std::collections::HashMap<String, String>,
}

impl RoutedKeySource {
    fn from_config(config: &VolumeConfig) -> Self {
        Self {
            sources: config
                .credential_refs()
                .into_iter()
                .map(|c| (c.name.clone(), c.source.clone()))
                .collect(),
        }
    }
}

impl KeySource for RoutedKeySource {
    fn load(&self, name: &str) -> Result<maki_crypto::SecretBuffer, maki_crypto::CryptoError> {
        let (source, leaf) = self.route(name)?;
        source.load(&leaf)
    }

    fn load_text(&self, name: &str) -> Result<maki_crypto::SecretBuffer, maki_crypto::CryptoError> {
        let (source, leaf) = self.route(name)?;
        source.load_text(&leaf)
    }
}

impl RoutedKeySource {
    /// The source a credential name is declared with, and the name to look
    /// up in it: the one rule for the local provider's key and every remote
    /// provider's header, metadata and TLS-key secret.
    fn route(&self, name: &str) -> Result<(Box<dyn KeySource>, String), maki_crypto::CryptoError> {
        let fatal = |m: String| maki_crypto::CryptoError::ProviderFatal(m);
        let Some(source) = self.sources.get(name) else {
            return Err(fatal(format!(
                "credential {name:?} is not declared in the configuration"
            )));
        };
        let path = std::path::Path::new(name);
        match (source.as_str(), path.parent(), path.file_name()) {
            ("env", ..) => Ok((Box::new(EnvKeySource), name.to_string())),
            ("file", Some(dir), Some(file)) => Ok((
                Box::new(FileKeySource::new(dir)),
                file.to_string_lossy().into_owned(),
            )),
            ("credential", ..) => {
                let source = systemd_credential_source().ok_or_else(|| {
                    fatal(format!(
                        "credential {name:?}: CREDENTIALS_DIRECTORY not set, failing closed"
                    ))
                })?;
                Ok((Box::new(source), name.to_string()))
            }
            // `validate_credential_sources`, which `prepare_provider` runs
            // before it builds a router, refuses any other source and a
            // `file` name that is not an absolute path ending in a file name.
            (other, ..) => Err(fatal(format!(
                "credential {name:?}: source {other:?} with this name is refused by \
                 configuration validation"
            ))),
        }
    }
}

/// Construct the HTTP transports and resolve their local configuration.
fn http_endpoints(
    config: &VolumeConfig,
    keys: &RoutedKeySource,
) -> Result<Vec<NamedEndpoint>, DaemonError> {
    let http = config
        .crypto
        .http
        .as_ref()
        .ok_or_else(|| DaemonError::Refused("missing [crypto.http]".to_string()))?;
    if http.endpoint.is_empty() {
        return Err(DaemonError::Refused(
            "remote-http requires at least one [[crypto.http.endpoint]]".to_string(),
        ));
    }
    let mut endpoints: Vec<NamedEndpoint> = Vec::new();
    for endpoint in &http.endpoint {
        let provider =
            maki_crypto_http::HttpCryptoProvider::from_config(config, &endpoint.url, keys)?;
        endpoints.push((endpoint.name.clone(), Arc::new(provider)));
    }
    Ok(endpoints)
}

fn read_tls_file(
    section: &str,
    field: &str,
    path: Option<&String>,
) -> Result<Option<Vec<u8>>, DaemonError> {
    // WebSocket and gRPC take the private key from a credential, so these
    // files are certificates or CA bundles: regular files, read without
    // blocking on a FIFO (same rules as HTTP).
    path.map(|path| {
        maki_crypto_http::read_tls_file(section, field, path, false)
            .map_err(|error| DaemonError::Refused(error.to_string()))
    })
    .transpose()
}

/// Construct the WS/WSS transports and verify their TLS configuration.
fn websocket_endpoints(
    config: &VolumeConfig,
    keys: &RoutedKeySource,
) -> Result<Vec<NamedEndpoint>, DaemonError> {
    let ws = config
        .crypto
        .websocket
        .as_ref()
        .ok_or_else(|| DaemonError::Refused("missing [crypto.websocket]".to_string()))?;
    if ws.endpoint.is_empty() {
        return Err(DaemonError::Refused(
            "remote-websocket requires at least one [[crypto.websocket.endpoint]]".to_string(),
        ));
    }
    let max_frame_bytes = ws.frame_byte_limit()?;
    let tls = ws
        .tls
        .as_ref()
        .map(|tls| -> Result<_, DaemonError> {
            Ok(maki_crypto_websocket::WsTlsOptions {
                ca_pem: read_tls_file("websocket", "ca_file", tls.ca_file.as_ref())?,
                client_cert_pem: read_tls_file(
                    "websocket",
                    "client_cert_file",
                    tls.client_cert_file.as_ref(),
                )?,
                client_key_pem: tls
                    .client_key
                    .as_ref()
                    .map(|key| keys.load_text(&key.name))
                    .transpose()?
                    .map(Arc::new),
            })
        })
        .transpose()?;
    let mut endpoints: Vec<NamedEndpoint> = Vec::new();
    for endpoint in &ws.endpoint {
        let provider = maki_crypto_websocket::WsCryptoProvider::new_checked(
            maki_crypto_websocket::WsProviderSpec {
                url: endpoint.url.clone(),
                capabilities: maki_crypto_http::capabilities_from_config(
                    config,
                    "remote-websocket",
                ),
                timeout: ws
                    .timeout
                    .map(|d| d.0)
                    .unwrap_or(maki_format::config::DEFAULT_REMOTE_TIMEOUT),
                max_frame_bytes,
                tls: tls.clone(),
            },
        )?;
        endpoints.push((endpoint.name.clone(), Arc::new(provider)));
    }
    Ok(endpoints)
}

/// `remote-grpc`: fixed reference contract
/// (`packaging/examples/maki-crypto.proto`) at configurable method paths,
/// with credential-resolved ASCII metadata and verified HTTPS/mTLS support.
fn grpc_endpoints(
    config: &VolumeConfig,
    keys: &RoutedKeySource,
) -> Result<Vec<NamedEndpoint>, DaemonError> {
    let grpc = config
        .crypto
        .grpc
        .as_ref()
        .ok_or_else(|| DaemonError::Refused("missing [crypto.grpc]".to_string()))?;
    if grpc.endpoint.is_empty() {
        return Err(DaemonError::Refused(
            "remote-grpc requires at least one [[crypto.grpc.endpoint]]".to_string(),
        ));
    }
    let tls = grpc
        .tls
        .as_ref()
        .map(|tls| -> Result<_, DaemonError> {
            let client_identity = match (&tls.client_cert_file, &tls.client_key) {
                (Some(cert), Some(key)) => Some(maki_crypto_grpc::GrpcClientIdentity {
                    certificate_pem: read_tls_file("grpc", "client_cert_file", Some(cert))?
                        .expect("certificate path is present"),
                    private_key_pem: keys.load_text(&key.name)?,
                }),
                (None, None) => None,
                _ => return Err(DaemonError::Refused(
                    "[crypto.grpc.tls] client certificate and private key must be configured together".into(),
                )),
            };
            Ok(maki_crypto_grpc::GrpcTlsConfig {
                ca_certificate_pem: read_tls_file("grpc", "ca_file", tls.ca_file.as_ref())?,
                client_identity,
            })
        })
        .transpose()?;
    // The template owns and erases the original resolved metadata, including
    // early errors while resolving later keys or building another endpoint.
    let mut template = maki_crypto_grpc::GrpcProviderSpec {
        url: String::new(),
        encrypt_path: grpc
            .encrypt_path
            .clone()
            .unwrap_or_else(|| maki_format::config::DEFAULT_GRPC_ENCRYPT_PATH.to_string()),
        decrypt_path: grpc
            .decrypt_path
            .clone()
            .unwrap_or_else(|| maki_format::config::DEFAULT_GRPC_DECRYPT_PATH.to_string()),
        metadata: Vec::new(),
        capabilities: maki_crypto_http::capabilities_from_config(config, "remote-grpc"),
        timeout: grpc
            .timeout
            .map(|d| d.0)
            .unwrap_or(maki_format::config::DEFAULT_REMOTE_TIMEOUT),
        max_message_bytes: grpc.message_byte_limit()?,
    };
    for (name, value) in &grpc.metadata {
        template
            .metadata
            .push((name.clone(), resolve_metadata_value(keys, value)?));
    }
    let mut endpoints: Vec<NamedEndpoint> = Vec::new();
    for endpoint in &grpc.endpoint {
        let mut spec = template.clone();
        spec.url = endpoint.url.clone();
        let encrypted = endpoint
            .url
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"));
        let provider = if encrypted || tls.is_some() {
            maki_crypto_grpc::GrpcCryptoProvider::new_with_tls(
                spec,
                tls.clone().unwrap_or_default(),
            )?
        } else {
            maki_crypto_grpc::GrpcCryptoProvider::new(spec)?
        };
        endpoints.push((endpoint.name.clone(), Arc::new(provider)));
    }
    Ok(endpoints)
}

/// Resolve a metadata value: literal as-is (validation already rejected
/// literals for sensitive keys, SPEC §9), credential via the key router.
fn resolve_metadata_value(
    keys: &RoutedKeySource,
    value: &maki_format::config::HeaderValue,
) -> Result<String, DaemonError> {
    match value {
        maki_format::config::HeaderValue::Literal(v) => Ok(v.clone()),
        maki_format::config::HeaderValue::Credential(cred) => {
            let secret = keys.load_text(&cred.name)?;
            // Borrow the guarded key bytes, including on invalid UTF-8. A
            // temporary String/from_utf8 error would release an unguarded copy.
            let text = std::str::from_utf8(secret.expose())
                .map_err(|_| DaemonError::Refused("credential is not valid UTF-8".to_string()))?
                .trim();
            match &cred.format {
                Some(template) => {
                    let replacements = template.matches("{}").count();
                    let length = replacements
                        .checked_mul(text.len())
                        .and_then(|bytes| bytes.checked_add(template.len() - replacements * 2))
                        .ok_or_else(|| {
                            DaemonError::Refused("formatted credential is too large".into())
                        })?;
                    // Allocate the final size once: growing String::replace
                    // can free earlier allocations containing credential bytes.
                    let mut value = String::with_capacity(length);
                    for (index, part) in template.split("{}").enumerate() {
                        if index != 0 {
                            value.push_str(text);
                        }
                        value.push_str(part);
                    }
                    Ok(value)
                }
                None => Ok(text.to_string()),
            }
        }
    }
}

fn transport_failure(e: &maki_crypto::CryptoError) -> bool {
    matches!(
        e.class(),
        maki_crypto::ErrorClass::Retryable
            | maki_crypto::ErrorClass::Throttled
            | maki_crypto::ErrorClass::EndpointFatal
    )
}

type NamedEndpoint = (String, Arc<dyn CryptoProvider>);

/// Record one failed reachability probe attempt: keep the first endpoint
/// failure among the attempts, and note whether the attempt may have reached
/// the endpoint.
fn note_probe_failure(
    error: &maki_crypto::CryptoError,
    endpoint_fatal: &mut Option<maki_crypto::CryptoError>,
    maybe_sent: &mut bool,
) {
    if endpoint_fatal.is_none() && error.class() == maki_crypto::ErrorClass::EndpointFatal {
        *endpoint_fatal = Some(error.duplicate());
    }
    *maybe_sent |= !error.is_not_sent();
}

/// Called each time a request of an endpoint probe or of a cross-endpoint
/// check ends at attach, whatever its answer, so that the native plugin
/// extends systemd's start deadline while the probes make progress
/// (`startup.rs`). Every such request ends within the transport's
/// `timeout` (twice that over WebSocket, where a retry-safe provider sends a
/// request once more when the connection an earlier request opened is lost
/// under it), and the probes make a bounded number of them; the
/// endpoint set's own requests never report.
pub(crate) type ProbeProgress = dyn Fn() + Send + Sync;

/// An endpoint's view for the attach probes and checks that reports each
/// of its requests that ends ([`ProbeProgress`]), and is otherwise the
/// endpoint itself. It sits on the transport, below the random-prefix
/// wrapper. The self-test hooks a provider may override
/// (`checks_plaintext_echo`, `decrypt_compatibility_probe`) are sealed in
/// `maki-crypto`, so neither this view nor a transport, which comes from
/// another crate, overrides them: both keep the defaults, and the endpoint is
/// sent and answers exactly what it would be without the view.
struct ReportingEndpoint {
    inner: Arc<dyn CryptoProvider>,
    progress: Arc<ProbeProgress>,
}

fn reporting(
    inner: Arc<dyn CryptoProvider>,
    progress: &Arc<ProbeProgress>,
) -> Arc<dyn CryptoProvider> {
    Arc::new(ReportingEndpoint {
        inner,
        progress: progress.clone(),
    })
}

#[async_trait::async_trait]
impl CryptoProvider for ReportingEndpoint {
    fn max_operation_time(&self) -> Option<std::time::Duration> {
        self.inner.max_operation_time()
    }

    async fn capabilities(
        &self,
    ) -> Result<maki_crypto::CryptoCapabilities, maki_crypto::CryptoError> {
        self.inner.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        context: &maki_crypto::CryptoContext,
        items: &[maki_crypto::PlaintextUnit],
    ) -> Result<Vec<maki_crypto::CiphertextUnit>, maki_crypto::CryptoError> {
        let result = self.inner.encrypt_batch(context, items).await;
        (self.progress)();
        result
    }

    async fn decrypt_batch(
        &self,
        context: &maki_crypto::CryptoContext,
        items: &[maki_crypto::CiphertextUnit],
    ) -> Result<Vec<maki_crypto::PlaintextUnit>, maki_crypto::CryptoError> {
        let result = self.inner.decrypt_batch(context, items).await;
        (self.progress)();
        result
    }
}

/// What one endpoint's attach probe found, when it did not refuse the
/// attach.
enum ProbeOutcome {
    Reachable,
    /// Every attempt failed with a transport failure: the failure to report
    /// (the first endpoint failure among the attempts, otherwise the last)
    /// and whether the dispatcher may send the probe's request again.
    Failed(maki_crypto::CryptoError, bool),
}

/// The attach probe of a set's endpoints, which every endpoint's probe
/// shares. The probes run at once; their key canary checks, which load the
/// volume's canary and may write it, take turns in configuration order.
struct EndpointProbe<'a> {
    volume: &'a Arc<Volume>,
    context: &'a maki_crypto::CryptoContext,
    unit: usize,
    prefix_bytes: u32,
    compat: &'a str,
    delay: std::time::Duration,
    progress: &'a Arc<ProbeProgress>,
    /// How many endpoints, counted from the first in configuration order,
    /// have finished their probe without refusing the attach.
    finished: tokio::sync::watch::Sender<usize>,
    /// The endpoint whose canary check established the volume's key canary
    /// in this attach, if one did: the canary stays when a later endpoint
    /// cannot decrypt it, and that refusal names it.
    established: std::sync::Mutex<Option<String>>,
}

impl EndpointProbe<'_> {
    /// `message`, of a key canary refusal, with the endpoint that
    /// established the canary in this attach, if one did. The canary stays
    /// (SPEC §34 makes the first endpoint in configuration order whose
    /// check succeeds establish it), so the volume is bound to that
    /// endpoint's key, which may be the wrong one: the endpoint the refusal
    /// names is only the one that disagrees with it.
    fn binding(&self, message: String) -> String {
        match &*self.established.lock().expect("established endpoint") {
            Some(first) => format!(
                "{message} (the key canary was established in this attach by endpoint \
                 {first:?}, which bound the volume to that endpoint's key and stays bound; if \
                 {first:?} holds the wrong key, delete and recreate the volume)"
            ),
            None => message,
        }
    }

    /// Wait until every endpoint listed before endpoint `index` has
    /// finished its probe without refusing the attach. An endpoint whose
    /// probe refuses the attach never ends its turn, so no endpoint after it
    /// reaches the volume, as when the probe stopped at it.
    async fn turn(&self, index: usize) -> Result<(), DaemonError> {
        let mut finished = self.finished.subscribe();
        if finished.wait_for(|done| *done >= index).await.is_ok() {
            Ok(())
        } else {
            Err(DaemonError::Internal(
                "the endpoint probes ended before this endpoint's turn".into(),
            ))
        }
    }

    /// Probe one endpoint on its own: a self-test and the key canary check,
    /// three attempts spaced by `retry.initial_delay` for a retry-safe
    /// provider, one otherwise. Any failure other than a transport failure
    /// refuses the attach, and the refusal names the endpoint
    /// ([`refused_at_endpoint`]).
    async fn run(
        &self,
        index: usize,
        name: &str,
        provider: &Arc<dyn CryptoProvider>,
    ) -> Result<ProbeOutcome, DaemonError> {
        self.probe(index, name, provider)
            .await
            .map_err(|error| refused_at_endpoint(name, error))
    }

    async fn probe(
        &self,
        index: usize,
        name: &str,
        provider: &Arc<dyn CryptoProvider>,
    ) -> Result<ProbeOutcome, DaemonError> {
        use maki_crypto::checked::CheckedProvider;
        use maki_crypto::selftest::provider_self_test;

        let (unit, context, compat) = (self.unit, self.context, self.compat);
        let validation_provider = apply_random_prefix(
            reporting(provider.clone(), self.progress),
            unit as u32,
            self.prefix_bytes,
            compat,
        )
        .await?;
        // Self-tests and canary checks make real RPCs. A lost response does
        // not prove the operation was unapplied, so the whole probe must not
        // be restarted for a provider that does not promise retry safety.
        let retry_safe = validation_provider.capabilities().await?.retry_safe;
        let probe_attempts = if retry_safe { 3 } else { 1 };
        let mut last: Option<maki_crypto::CryptoError> = None;
        // Across the attempts: the first endpoint failure, and whether any
        // attempt may have reached the endpoint.
        let mut endpoint_fatal: Option<maki_crypto::CryptoError> = None;
        let mut maybe_sent = false;
        // Whether every endpoint before this one has finished its probe.
        let mut turn = false;
        for attempt in 0..probe_attempts {
            match provider_self_test(validation_provider.as_ref(), context, unit, compat).await {
                Ok(()) => {
                    // The canary check loads the volume's canary, rewrites
                    // it (the first check of this attach that verifies it),
                    // and on a new volume establishes it: one endpoint
                    // at a time, in configuration order, so the first
                    // endpoint whose check succeeds establishes it, as when
                    // the endpoints were probed one after another. A check
                    // that fails keeps the turn through the attempts left.
                    if !turn {
                        self.turn(index).await?;
                        turn = true;
                    }
                    let caps = validation_provider.capabilities().await?;
                    let checked = CheckedProvider::pinned(validation_provider.clone(), unit as u32);
                    match maki_core::engine::check_key_canary(
                        self.volume.clone(),
                        &checked,
                        context,
                        caps.integrity.present(),
                    )
                    .await
                    {
                        Ok(check) => {
                            if check == maki_core::engine::KeyCanaryCheck::Established {
                                *self.established.lock().expect("established endpoint") =
                                    Some(name.to_owned());
                            }
                            last = None;
                            break;
                        }
                        Err(AttachError::Crypto(e)) if transport_failure(&e) => {
                            note_probe_failure(&e, &mut endpoint_fatal, &mut maybe_sent);
                            last = Some(e);
                        }
                        Err(AttachError::KeyMismatch(message)) => {
                            return Err(AttachError::KeyMismatch(self.binding(message)).into())
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                Err(e) if transport_failure(&e) => {
                    note_probe_failure(&e, &mut endpoint_fatal, &mut maybe_sent);
                    last = Some(e);
                }
                Err(e) => {
                    return Err(DaemonError::Refused(format!(
                        "endpoint {name:?} failed its self-test: {e}"
                    )))
                }
            }
            if attempt + 1 < probe_attempts {
                tokio::time::sleep(self.delay).await;
            }
        }
        if !turn {
            self.turn(index).await?;
        }
        self.finished.send_replace(index + 1);
        Ok(match last {
            None => ProbeOutcome::Reachable,
            Some(last) => {
                let resendable = endpoint_fatal.is_none() && (retry_safe || !maybe_sent);
                ProbeOutcome::Failed(endpoint_fatal.unwrap_or(last), resendable)
            }
        })
    }
}

/// `message`, of a refusal met at endpoint `name`, naming the endpoint.
fn naming_endpoint(name: &str, message: String) -> String {
    format!("endpoint {name:?}: {message}")
}

/// `error`, met by an endpoint, with `name` before its message and its class
/// kept: the classes say what failed, the name which endpoint. A context
/// refusal carries no message and stays as it is.
fn crypto_error_naming(
    error: maki_crypto::CryptoError,
    name: impl FnOnce(String) -> String,
) -> maki_crypto::CryptoError {
    use maki_crypto::CryptoError as E;
    match error {
        E::Retryable(message) => E::Retryable(name(message)),
        E::Throttled(message) => E::Throttled(name(message)),
        E::NonRetryableRequest(message) => E::NonRetryableRequest(name(message)),
        E::EndpointFatal(message) => E::EndpointFatal(name(message)),
        E::ProviderFatal(message) => E::ProviderFatal(name(message)),
        E::Integrity(message) => E::Integrity(name(message)),
        E::Contract(message) => E::Contract(name(message)),
        other @ (E::UnsupportedContext(_) | E::NotSent(_)) => other,
    }
}

/// `error`, which refused the attach at endpoint `name`'s probe, naming the
/// endpoint where it is the endpoint's failure: with several endpoints the
/// operator must know which one holds another key. The class is kept
/// (`AttachError::KeyMismatch` stays a key mismatch). A self-test refusal
/// names the endpoint already, and a failure of the volume's own storage
/// is not the endpoint's.
fn refused_at_endpoint(name: &str, error: DaemonError) -> DaemonError {
    let named = |message| naming_endpoint(name, message);
    match error {
        DaemonError::Attach(AttachError::KeyMismatch(message)) => {
            DaemonError::Attach(AttachError::KeyMismatch(named(message)))
        }
        DaemonError::Attach(AttachError::MissingCanary(message)) => {
            DaemonError::Attach(AttachError::MissingCanary(named(message)))
        }
        DaemonError::Attach(AttachError::Crypto(error)) => {
            DaemonError::Attach(AttachError::Crypto(crypto_error_naming(error, named)))
        }
        DaemonError::Crypto(error) => DaemonError::Crypto(crypto_error_naming(error, named)),
        other => other,
    }
}

type CheckedEndpoint = (String, Arc<dyn CryptoProvider>, bool);

async fn cross_validate_reachable(
    reachable: Vec<NamedEndpoint>,
    context: &maki_crypto::CryptoContext,
    unit: usize,
    prefix_bytes: u32,
    progress: &Arc<ProbeProgress>,
) -> Result<Vec<CheckedEndpoint>, maki_crypto::CryptoError> {
    use maki_crypto::selftest::{cross_endpoint_self_test_attributed, CrossCheckSide};
    // Compatibility need not be transitive: a provider may read both
    // peers' formats even when they cannot read each other's. Check each
    // surviving pair exactly once, removing only an unreachable peer.
    let mut verified: Vec<NamedEndpoint> = Vec::new();
    let mut quarantined = Vec::new();
    'candidates: for candidate in reachable {
        let mut index = 0;
        while index < verified.len() {
            let reference = &verified[index];
            let a = apply_random_prefix(
                reporting(reference.1.clone(), progress),
                unit as u32,
                prefix_bytes,
                &context.crypto_compatibility_id,
            )
            .await?;
            let b = apply_random_prefix(
                reporting(candidate.1.clone(), progress),
                unit as u32,
                prefix_bytes,
                &context.crypto_compatibility_id,
            )
            .await?;
            match cross_endpoint_self_test_attributed(a.as_ref(), b.as_ref(), context, unit).await {
                Ok(()) => index += 1,
                Err((side, error)) if transport_failure(&error) => {
                    let unavailable = match side {
                        CrossCheckSide::Reference => &reference.0,
                        CrossCheckSide::Candidate => &candidate.0,
                    };
                    tracing::warn!(endpoint = %unavailable, "quarantined: cross-endpoint self-test could not run ({error})");
                    match side {
                        CrossCheckSide::Candidate => {
                            quarantined.push(candidate);
                            continue 'candidates;
                        }
                        CrossCheckSide::Reference => {
                            quarantined.push(verified.remove(index));
                        }
                    }
                }
                Err((side, error)) => {
                    let refused = match side {
                        CrossCheckSide::Reference => &reference.0,
                        CrossCheckSide::Candidate => &candidate.0,
                    };
                    return Err(crypto_error_naming(error, |message| {
                        format!("cross-endpoint check of {:?} (A) and {:?} (B), refused by {refused:?}: {message}", reference.0, candidate.0)
                    }));
                }
            }
        }
        verified.push(candidate);
    }
    let mut flagged: Vec<_> = verified
        .into_iter()
        .map(|(name, provider)| (name, provider, true))
        .collect();
    flagged.extend(
        quarantined
            .into_iter()
            .map(|(name, provider)| (name, provider, false)),
    );
    Ok(flagged)
}

/// Cross-endpoint interchangeability check (SPEC 34) plus the dispatcher
/// (retry/budget/breaker/failover) shared by every remote transport.
///
/// Each endpoint, a lone one included, is first probed on its own (a
/// single-endpoint self-test and the key canary check), all of them at once
/// ([`EndpointProbe`]): endpoints that are unreachable right now are
/// *quarantined* (review M-011) and enter the set unvalidated; they only
/// start serving once the cross-endpoint check succeeds against a validated
/// endpoint under the real volume context. At startup, every pair of
/// endpoints that stays reachable must pass the cross-check. A proven
/// mismatch or a misconfigured endpoint refuses attach. At
/// least one endpoint must be reachable, and the refusal names each
/// endpoint's failure. The one exception is a lone endpoint that failed
/// only transiently and whose probe request may be sent again: it is
/// retried under the availability policy.
///
/// `volume` is `None` only for a provider built on its own
/// ([`build_provider_with_endpoints`]), which recovers the volume here as
/// attach does ([`recover_volume`]). `clock` is the set's clock; attach
/// passes the one its engine and batch scheduler use.
async fn dispatch_endpoint_set(
    config: &VolumeConfig,
    endpoints: Vec<(String, Arc<dyn CryptoProvider>)>,
    volume: Option<&Arc<Volume>>,
    progress: Option<Arc<ProbeProgress>>,
    clock: Arc<dyn Clock>,
) -> Result<Arc<EndpointSet>, DaemonError> {
    // Validation requires a deadline under `bounded-error`; a provider built
    // on its own may be handed a configuration that never was validated, and
    // is refused as validation refuses it, before any volume is opened.
    let dispatch = dispatch_config(config)?;
    // Provider-only construction still needs a real, exclusively held volume;
    // constructing transports first retains early credential/config errors.
    let recovered;
    let volume = match volume {
        Some(volume) => volume,
        None => {
            recovered = recover_volume(config, engine_options(config).volume, None).await?;
            &recovered
        }
    };
    refuse_configuration_mismatch(config, volume.superblock())?;

    let unit = config.volume.crypto_unit_size as usize;
    let prefix_bytes = config.crypto.random_prefix_bytes;
    let compat = config.crypto.effective_compatibility_id();
    let superblock = volume.superblock();
    let context = maki_crypto::CryptoContext {
        volume_uuid: superblock.volume_uuid,
        format_version: superblock.format_version,
        crypto_compatibility_id: superblock.crypto_compatibility_id.clone(),
    };

    // 1. Reachability: every endpoint on its own, a lone one included,
    //    tolerating a few transient failures only when it permits resending
    //    a request. Left to the engine self-test, which runs through the
    //    dispatcher, a lone endpoint that cannot serve as configured made
    //    `stall` wait at attach forever, with nothing logged and no control
    //    socket to ask. The endpoints are probed at once: one after another,
    //    each endpoint that did not answer held the next one's probe for all
    //    its attempts, and three such WebSocket endpoints before one that
    //    served passed `maki@.service`'s start deadline at the default
    //    timeout. The results are taken in configuration order; the first
    //    refusal in that order refuses the attach and drops the other probes.
    let progress = progress.unwrap_or_else(|| Arc::new(|| {}));
    let probe = EndpointProbe {
        volume,
        context: &context,
        unit,
        prefix_bytes,
        compat: &compat,
        delay: config.crypto.retry.initial_delay.0,
        progress: &progress,
        finished: tokio::sync::watch::Sender::new(0),
        established: std::sync::Mutex::new(None),
    };
    let mut outcomes = Vec::with_capacity(endpoints.len());
    {
        use futures_util::StreamExt as _;
        let mut probes: futures_util::stream::FuturesOrdered<_> = endpoints
            .iter()
            .enumerate()
            .map(|(index, (name, provider))| probe.run(index, name, provider))
            .collect();
        while let Some(outcome) = probes.next().await {
            outcomes.push(outcome?);
        }
    }
    let configured: std::collections::HashMap<_, _> = endpoints
        .iter()
        .enumerate()
        .map(|(index, (name, _))| (name.clone(), index))
        .collect();
    let ProbedEndpoints {
        reachable,
        quarantined,
    } = classify_probe_outcomes(endpoints, outcomes, config.crypto.availability_policy)?;

    // 2. Interchangeability among the reachable ones (SPEC 34).
    let mut flagged =
        cross_validate_reachable(reachable, &context, unit, prefix_bytes, &progress).await?;
    flagged.extend(
        quarantined
            .into_iter()
            .map(|(name, provider)| (name, provider, false)),
    );
    // The set keeps its endpoints in configuration order, whatever their
    // health at attach: the order breaks ties between equally loaded
    // endpoints and orders status, which must not depend on which endpoint
    // was unreachable, or replaced as the cross-check's reference, when the
    // daemon started. Configuration validation makes the names unique.
    flagged.sort_by_cached_key(|(name, _, _)| configured[name]);

    // Successful probes already published the durable record. If a lone
    // probe was deferred, keep any pre-existing canary for validation
    // during startup. Once the engine establishes or restores one, always
    // use its publication, even for a dispatcher built before it existed.
    let current = volume.durable_canary_reader();
    let fallback = if current().is_none() {
        let reading = volume.clone();
        tokio::task::spawn_blocking(move || {
            maki_format::canary::key_canary_store(&reading.superblock().geometry)
                .load::<maki_format::canary::KeyCanary>(reading.backing().as_ref())
        })
        .await
        .map_err(|e| DaemonError::Internal(format!("canary storage worker failed: {e}")))??
        .map(Arc::new)
    } else {
        None
    };
    let validator = endpoint_validator(
        context,
        move || current().or_else(|| fallback.clone()),
        unit,
        prefix_bytes,
    );
    Ok(Arc::new(
        EndpointSet::with_quarantine(flagged, Some(validator), dispatch, clock)
            .with_plaintext_size(config.provider_plaintext_size()?),
    ))
}

/// The endpoints the attach probes leave a set with: those the cross-check
/// validates against each other, in configuration order, and those it
/// quarantines as unreachable.
struct ProbedEndpoints {
    reachable: Vec<NamedEndpoint>,
    quarantined: Vec<NamedEndpoint>,
}

/// Sort the endpoints by their probe's outcome (`outcomes` holds one per
/// endpoint, in the same order), logging each one quarantined. At least
/// one endpoint must be reachable, or the attach is refused with each
/// endpoint's failure.
fn classify_probe_outcomes(
    endpoints: Vec<NamedEndpoint>,
    outcomes: Vec<ProbeOutcome>,
    policy: maki_format::config::AvailabilityPolicy,
) -> Result<ProbedEndpoints, DaemonError> {
    let mut reachable: Vec<NamedEndpoint> = Vec::new();
    // A failed endpoint with the failure to report and whether the
    // dispatcher may send the probe's request to it again.
    let mut failed: Vec<(
        String,
        Arc<dyn CryptoProvider>,
        maki_crypto::CryptoError,
        bool,
    )> = Vec::new();
    let lone = endpoints.len() == 1;
    for ((name, provider), outcome) in endpoints.into_iter().zip(outcomes) {
        match outcome {
            ProbeOutcome::Reachable => reachable.push((name, provider)),
            ProbeOutcome::Failed(e, resendable) => failed.push((name, provider, e, resendable)),
        }
    }
    // A lone endpoint has no peer to serve while it is away. When no probe
    // attempt gave an endpoint failure and the dispatcher may send the
    // probe's request again (the provider is retry-safe, or no attempt may
    // have reached the endpoint), the engine self-test retries it through
    // the dispatcher under the availability policy: `stall` waits for it,
    // `bounded-error` gives up at `max_operation_time`. Otherwise the
    // probe's failure is final, as the dispatcher would make it: an endpoint
    // failure (TLS authentication, a refused or misrouted request) in any
    // attempt shows the endpoint cannot serve as configured, and a request of
    // a provider that is not retry-safe that may have reached the endpoint
    // is never sent again (SPEC §18).
    if lone && matches!(&failed[..], [(_, _, _, true)]) {
        let (name, provider, e, _) = failed.pop().expect("one failed endpoint");
        let policy = match policy {
            maki_format::config::AvailabilityPolicy::Stall => "stall",
            maki_format::config::AvailabilityPolicy::BoundedError => "bounded-error",
        };
        tracing::warn!(
            "endpoint {name:?} unreachable at attach ({e}); it is the only endpoint, so the \
             attach keeps retrying it under the `{policy}` availability policy"
        );
        reachable.push((name, provider));
    }
    let mut quarantined: Vec<NamedEndpoint> = Vec::new();
    let mut unreachable: Vec<String> = Vec::new();
    for (name, provider, e, _) in failed {
        // A lone endpoint left here refuses the attach, whose error says why.
        if !lone {
            tracing::warn!("endpoint {name:?} quarantined: unreachable at attach ({e})");
        }
        unreachable.push(format!("{name:?}: {e}"));
        quarantined.push((name, provider));
    }
    if reachable.is_empty() {
        return Err(DaemonError::Unreachable(format!(
            "no remote endpoint is reachable; attach refused ({})",
            unreachable.join("; ")
        )));
    }
    Ok(ProbedEndpoints {
        reachable,
        quarantined,
    })
}

/// The validation an [`EndpointSet`] runs for an endpoint quarantined at
/// attach and again for one whose circuit opened, which may have come back
/// as another backend; with no other validated endpoint admitting requests
/// the latter is its own reference, so the decrypt of the volume's key
/// `canary` (none before the volume has one) is what tells its key. The set
/// excludes the candidate for good when this validation fails with
/// `ProviderFatal` or `UnsupportedContext` (`EndpointValidator`).
///
/// `reference` and `candidate` are the set's validation views, which
/// relabel every failure an endpoint returns that proves nothing, so the
/// checks below reach such a verdict only from the candidate's own
/// replies. The random-prefix wrapper stacked on the views here has
/// errors of its own, but none that a configuration attach accepted can
/// produce: it checks the capabilities, unit size and RPC byte budgets
/// that configuration validation, the reachability probe and `verify`
/// already checked, and the checks split their requests by its batch
/// limits. Its one runtime failure, an operating-system random source
/// that fails, fails every encrypt the volume serves as well.
fn endpoint_validator(
    context: maki_crypto::CryptoContext,
    canary: impl Fn() -> Option<Arc<maki_format::canary::KeyCanary>> + Send + Sync + 'static,
    unit: usize,
    prefix_bytes: u32,
) -> maki_crypto::endpoint::EndpointValidator {
    use maki_core::engine::{decrypt_key_canary, KeyCanaryDecrypt};
    use maki_crypto::checked::CheckedProvider;
    use maki_crypto::selftest::{cross_endpoint_self_test, provider_self_test};

    Arc::new(move |reference, candidate, _request_context| {
        let context = context.clone();
        let canary = canary();
        Box::pin(async move {
            let candidate = apply_random_prefix(
                candidate,
                unit as u32,
                prefix_bytes,
                &context.crypto_compatibility_id,
            )
            .await?;
            let reference = apply_random_prefix(
                reference,
                unit as u32,
                prefix_bytes,
                &context.crypto_compatibility_id,
            )
            .await?;
            provider_self_test(
                candidate.as_ref(),
                &context,
                unit,
                &context.crypto_compatibility_id,
            )
            .await?;
            if let Some(canary) = canary {
                let checked = CheckedProvider::pinned(candidate.clone(), unit as u32);
                match decrypt_key_canary(&checked, &context, unit, &canary).await {
                    KeyCanaryDecrypt::Matches => {}
                    KeyCanaryDecrypt::WrongPlaintext => {
                        return Err(maki_crypto::CryptoError::ProviderFatal(
                            "endpoint does not match the volume key canary".into(),
                        ));
                    }
                    // The validated endpoints authenticated this canary
                    // under the volume context at attach, so its refusal
                    // proves another key, like a wrong plaintext.
                    KeyCanaryDecrypt::Unauthenticated(error) => {
                        return Err(maki_crypto::CryptoError::ProviderFatal(format!(
                            "endpoint does not match the volume key canary: {error}"
                        )));
                    }
                    // The attach check refused such a record, so this
                    // snapshot never holds one; were it to, the record,
                    // not the candidate, is wrong, which must not exclude
                    // the candidate.
                    KeyCanaryDecrypt::Foreign(reason) => {
                        return Err(maki_crypto::CryptoError::NonRetryableRequest(format!(
                            "the volume key canary cannot validate an endpoint: {reason}"
                        )));
                    }
                    // Any other failure proves no other key and keeps its
                    // own class: a failed exchange, or a refusal the views
                    // judged inconclusive, is validated again later.
                    KeyCanaryDecrypt::Refused(error) | KeyCanaryDecrypt::Failed(error) => {
                        return Err(error);
                    }
                }
            }
            cross_endpoint_self_test(reference.as_ref(), candidate.as_ref(), &context, unit).await
        })
    })
}

/// The endpoint set's retry, retry budget, circuit breaker, inflight
/// limits and deadline, as `[crypto]` and `[limits]` configure them.
fn dispatch_config(
    config: &VolumeConfig,
) -> Result<maki_crypto::endpoint::DispatchConfig, ConfigError> {
    let retry = &config.crypto.retry;
    let budget = &config.crypto.retry_budget;
    let breaker = &config.crypto.circuit_breaker;
    let limits = &config.limits;
    Ok(maki_crypto::endpoint::DispatchConfig {
        retry: maki_crypto::retry::RetryPolicy {
            initial_delay: retry.initial_delay.0,
            max_delay: retry.max_delay.0,
        },
        budget: maki_crypto::retry::RetryBudgetConfig {
            retry_ratio: budget.retry_ratio,
            burst: budget.burst,
            min_probe_per_sec: budget.minimum_probe_rate.0,
        },
        breaker: maki_crypto::breaker::BreakerConfig {
            failure_threshold: breaker.failure_threshold,
            open_initial: breaker.open_initial.0,
            open_max: breaker.open_max.0,
            half_open_max_requests: breaker.half_open_max_requests,
            success_threshold: breaker.success_threshold,
        },
        global_max_inflight_batches: limits.max_crypto_inflight_batches,
        global_max_inflight_bytes: limits.max_crypto_inflight_bytes.0,
        per_endpoint_max_inflight: limits.max_inflight_per_endpoint,
        per_endpoint_max_bytes: limits.max_inflight_bytes_per_endpoint.0,
        max_attempts: None,
        max_operation_time: config.crypto.effective_max_operation_time()?,
        retry_safe: config.crypto.capabilities.retry_safe,
        validation_interval: breaker.open_initial.0,
    })
}

pub fn engine_options(config: &VolumeConfig) -> EngineOptions {
    // A container set aside all the space its volume can need, so nothing
    // has to be kept free of what other users of a filesystem might take.
    let reserve = |bytes: u64| match config.backing.container {
        Some(_) => 0,
        None => bytes,
    };
    EngineOptions {
        checkpoint: maki_core::engine::CheckpointPolicy {
            journal_high_watermark_bytes: config.backing.journal_max_bytes.0 / 2,
            journal_max_bytes: config.backing.journal_max_bytes.0,
            max_pending_bytes: config.limits.max_journal_pending_bytes.0,
            emergency_reserve_bytes: reserve(config.backing.journal_emergency_reserve_bytes.0),
            low_space_checkpoint_bytes: reserve(config.backing.checkpoint_reserve_bytes.0),
            interval: std::time::Duration::from_secs(30),
        },
        clock: None,
        identity: Some(maki_core::engine::AttachIdentity {
            provider_type: config.crypto.provider.clone(),
            key_identity: config
                .crypto
                .key
                .as_ref()
                .map(|k| k.name.clone())
                .unwrap_or_default(),
        }),
        volume: VolumeOptions {
            journal_segment_size: config.backing.journal_segment_size.0,
        },
        limits: EngineLimits {
            max_active_callbacks: config.limits.max_active_callbacks,
            max_plaintext_bytes: config.limits.max_plaintext_bytes.0,
            max_request_bytes: config.nbd.maximum_io.0,
            max_overlay_bytes: config.limits.max_overlay_bytes.0,
            max_overlay_entries: config.limits.max_overlay_entries,
        },
        cache: match config.cache.mode {
            maki_format::config::CacheMode::Off => None,
            maki_format::config::CacheMode::Read => Some(maki_core::engine::EngineCacheConfig {
                max_bytes: config.cache.max_bytes.0,
                ttl: config.cache.ttl.0,
                verify_on_hit: config.cache.verify_on_hit,
            }),
        },
    }
}

/// A setting fixed at creation (SPEC §20) whose configured value differs
/// from what the volume's superblock stores. Attach refuses the
/// configuration at the first one, before it loads any provider credential
/// or builds a provider transport, and
/// `maki check` reports every one: both go through
/// `configuration_mismatches`, so the check cannot pass a configuration
/// that attach refuses for its identity or geometry. The values are sizes,
/// provider names, credential names and compatibility ids, which the
/// configuration and the superblock hold in plain text; never key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurationMismatch {
    /// The setting, as the configuration file names it.
    pub setting: &'static str,
    /// The configured value, as a volume created now would store it.
    pub configured: String,
    /// What the volume stores.
    pub stored: String,
    refusal: Refusal,
}

/// How attach refuses a [`ConfigurationMismatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refusal {
    /// Geometry, or an NBD size the stored geometry cannot serve.
    Geometry(String),
    /// The crypto identity: provider type, key identity, compatibility id.
    Identity(String),
}

impl std::fmt::Display for ConfigurationMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is {} in the configuration, the volume has {}",
            self.setting, self.configured, self.stored
        )
    }
}

impl From<ConfigurationMismatch> for DaemonError {
    fn from(mismatch: ConfigurationMismatch) -> Self {
        match mismatch.refusal {
            Refusal::Geometry(message) => DaemonError::Refused(message),
            Refusal::Identity(message) => {
                DaemonError::Attach(AttachError::IdentityMismatch(message))
            }
        }
    }
}

/// Every setting fixed at creation whose configured value `superblock`
/// does not store, in the order attach compares them: the geometry, the NBD
/// sizes it must serve, the provider type, the key identity and the
/// compatibility id. Nothing here loads a credential or contacts a provider.
pub(crate) fn configuration_mismatches(
    config: &VolumeConfig,
    superblock: &Superblock,
) -> Result<Vec<ConfigurationMismatch>, DaemonError> {
    let mut mismatches = Vec::new();
    let expected = config.geometry()?;
    let stored = &superblock.geometry;
    for (field, setting, configured, recovered) in [
        (
            "device_block_size",
            "volume.device_block_size",
            u64::from(expected.device_block_size),
            u64::from(stored.device_block_size),
        ),
        (
            "crypto_unit_size",
            "volume.crypto_unit_size",
            u64::from(expected.crypto_unit_size),
            u64::from(stored.crypto_unit_size),
        ),
        (
            "shard_logical_size",
            "volume.shard_logical_size",
            expected.shard_logical_size,
            stored.shard_logical_size,
        ),
        (
            "slot_alignment",
            "backing.slot_alignment",
            u64::from(expected.slot_alignment),
            u64::from(stored.slot_alignment),
        ),
        (
            "max_ciphertext_size",
            "crypto.capabilities.max_ciphertext_size",
            u64::from(expected.max_ciphertext_size),
            u64::from(stored.max_ciphertext_size),
        ),
        (
            "max_virtual_size",
            "volume.max_virtual_size",
            expected.max_virtual_size,
            stored.max_virtual_size,
        ),
    ] {
        if configured != recovered {
            mismatches.push(ConfigurationMismatch {
                setting,
                configured: configured.to_string(),
                stored: recovered.to_string(),
                refusal: Refusal::Geometry(format!(
                    "volume geometry {field} mismatch: configuration {configured}, stored \
                     {recovered}; migration is required"
                )),
            });
        }
    }
    // Validation ties the NBD sizes to the configured geometry, so only a
    // configuration that did not go through it can fail these once the
    // geometry matches; with a geometry mismatch they would say it again.
    if mismatches.is_empty() {
        let block = stored.device_block_size;
        let minimum = config.nbd.minimum_io;
        if minimum < block || !minimum.is_multiple_of(block) {
            mismatches.push(ConfigurationMismatch {
                setting: "nbd.minimum_io",
                configured: minimum.to_string(),
                stored: format!("device_block_size {block}, which it must be a multiple of"),
                refusal: Refusal::Geometry(format!(
                    "NBD minimum_io {minimum} is incompatible with stored volume geometry \
                     device_block_size {block}"
                )),
            });
        }
        if !stored.max_virtual_size.is_multiple_of(u64::from(minimum)) {
            mismatches.push(ConfigurationMismatch {
                setting: "nbd.minimum_io",
                configured: minimum.to_string(),
                stored: format!(
                    "max_virtual_size {}, which it must divide",
                    stored.max_virtual_size
                ),
                refusal: Refusal::Geometry(format!(
                    "NBD minimum_io {minimum} is incompatible with stored volume geometry \
                     max_virtual_size {}; every exported byte must be accessible",
                    stored.max_virtual_size
                )),
            });
        }
    }
    if config.crypto.provider != superblock.provider_type {
        mismatches.push(ConfigurationMismatch {
            setting: "crypto.provider",
            configured: format!("{:?}", config.crypto.provider),
            stored: format!("{:?}", superblock.provider_type),
            refusal: Refusal::Identity(format!(
                "volume was created with provider {:?}, configuration says {:?}",
                superblock.provider_type, config.crypto.provider
            )),
        });
    }
    // A remote configuration has no `[crypto].key` (validation refuses one)
    // and a volume it created stores an empty key identity: say which side
    // has none rather than show an empty name.
    let key_identity = configured_key_identity(config, &superblock.key_identity);
    if key_identity != superblock.key_identity {
        let name = |identity: &str, missing: &str| match identity {
            "" => missing.to_owned(),
            identity => format!("{identity:?}"),
        };
        mismatches.push(ConfigurationMismatch {
            setting: "crypto.key.name",
            configured: name(&key_identity, "unset"),
            stored: name(&superblock.key_identity, "none"),
            refusal: Refusal::Identity(format!(
                "volume was created with key identity {:?}, configuration says {:?}",
                superblock.key_identity, key_identity
            )),
        });
    }
    // The provider reports the configured id, derived with the prefix
    // length; its self-test then compares it with the volume's. Name the
    // setting that differs.
    let compatibility_id = config.crypto.effective_compatibility_id();
    if compatibility_id != superblock.crypto_compatibility_id {
        let refusal = Refusal::Identity(format!(
            "volume was created with compatibility id {:?}, configuration says \
             {compatibility_id:?}",
            superblock.crypto_compatibility_id
        ));
        let (prefix, base) = split_random_prefix(&superblock.crypto_compatibility_id);
        let prefix_differs = config.crypto.random_prefix_bytes != prefix;
        if prefix_differs {
            mismatches.push(ConfigurationMismatch {
                setting: "crypto.random_prefix_bytes",
                configured: config.crypto.random_prefix_bytes.to_string(),
                stored: prefix.to_string(),
                refusal: refusal.clone(),
            });
        }
        if config.crypto.crypto_compatibility_id != base {
            mismatches.push(ConfigurationMismatch {
                setting: "crypto.crypto_compatibility_id",
                configured: format!("{:?}", config.crypto.crypto_compatibility_id),
                stored: format!("{base:?}"),
                refusal,
            });
        } else if !prefix_differs {
            // A derived id this build would spell otherwise: both in full.
            mismatches.push(ConfigurationMismatch {
                setting: "crypto.crypto_compatibility_id",
                configured: format!("{compatibility_id:?}"),
                stored: format!("{:?}", superblock.crypto_compatibility_id),
                refusal,
            });
        }
    }
    Ok(mismatches)
}

/// The prefix length and base id of a stored compatibility id, as
/// [`maki_format::config::CryptoSection::effective_compatibility_id`]
/// derives it; an id without a prefix has length 0. Validation keeps a
/// configured base id out of the reserved namespace.
fn split_random_prefix(id: &str) -> (u32, &str) {
    id.strip_prefix("maki-random-prefix-v1:")
        .and_then(|rest| rest.split_once(':'))
        .and_then(|(bytes, base)| Some((bytes.parse().ok()?, base)))
        .unwrap_or((0, id))
}

/// The key identity attach compares with `stored`: the configured key's
/// name, or `stored` itself when it is that file path followed only by the
/// trailing directory syntax older builds persisted (`key/`, `key/.`) and
/// opened as `key`. The caller still supplies the validated file path and
/// the engine still verifies the key canary.
fn configured_key_identity(config: &VolumeConfig, stored: &str) -> String {
    let Some(key) = &config.crypto.key else {
        return String::new();
    };
    let legacy = key.source == "file"
        && stored.strip_prefix(&key.name).is_some_and(|suffix| {
            suffix.starts_with(std::path::is_separator)
                && suffix
                    .split(std::path::is_separator)
                    .all(|part| part.is_empty() || part == ".")
        });
    if legacy {
        stored.to_owned()
    } else {
        key.name.clone()
    }
}

/// Refuse a configuration that does not match the recovered volume, with
/// the first [`ConfigurationMismatch`]. Compare before constructing any
/// provider.
fn refuse_configuration_mismatch(
    config: &VolumeConfig,
    superblock: &Superblock,
) -> Result<(), DaemonError> {
    match configuration_mismatches(config, superblock)?
        .into_iter()
        .next()
    {
        Some(mismatch) => Err(mismatch.into()),
        None => Ok(()),
    }
}

/// Add every [`ConfigurationMismatch`] between `config` and the volume in
/// `backing` to `report` as an error, as `maki check` and `maki check
/// --deep` do after the format checks, and the configuration's own
/// warnings ([`VolumeConfig::warnings`]) as warnings. The report's other
/// lines, and the deep check's verdict, describe the volume; a mismatch
/// means the configuration is wrong for it. A backing without a valid
/// superblock has nothing to compare with, and the format checks have said
/// so.
pub fn report_configuration_mismatches(
    config: &VolumeConfig,
    backing: &dyn Backing,
    report: &mut CheckReport,
) -> Result<(), DaemonError> {
    report.warnings.extend(config.warnings());
    let superblock = match maki_format::superblock::load_volume_superblock(backing) {
        Ok(envelope) => envelope.superblock,
        Err(error @ FormatError::Io(_)) => return Err(error.into()),
        Err(error) => {
            if report.ok() {
                report.errors.push(format!("superblock: {error}"));
            }
            return Ok(());
        }
    };
    let mismatches = configuration_mismatches(config, &superblock)?;
    if mismatches.is_empty() {
        report.info.push(
            "configuration matches the volume's provider, key identity, compatibility id and \
             geometry"
                .to_string(),
        );
    }
    for mismatch in mismatches {
        report.errors.push(format!(
            "configuration mismatch: {mismatch}; attach refuses this configuration"
        ));
    }
    Ok(())
}

/// An attached volume: the ready engine, and when the provider is remote
/// the batch scheduler's stats handle and the endpoint dispatcher (SPEC 30:
/// remote calls are coalesced through a bounded batch scheduler; local
/// providers are called directly). Both feed the control plane's metrics.
pub struct Attached {
    pub engine: Engine,
    pub scheduler_stats: Option<Arc<maki_crypto::scheduler::SchedulerStats>>,
    pub endpoints: Option<Arc<EndpointSet>>,
}

/// Recovery + provider verification + ready engine (SPEC §27).
pub async fn attach_from_config(config: &VolumeConfig) -> Result<Engine, DaemonError> {
    Ok(attach_from_config_with_stats(config).await?.engine)
}

/// Like [`attach_from_config`], also returning the batch scheduler's stats
/// handle and the endpoint dispatcher when the provider is remote
/// ([`Attached`]).
pub async fn attach_from_config_with_stats(config: &VolumeConfig) -> Result<Attached, DaemonError> {
    attach_from_config_with_progress(config, None, None).await
}

/// Attach, reporting each completed unit of recovery work to `recovery` and
/// each request of the endpoint probes that ends to `probing`.
pub(crate) async fn attach_from_config_with_progress(
    config: &VolumeConfig,
    recovery: Option<Arc<WorkProgress>>,
    probing: Option<Arc<ProbeProgress>>,
) -> Result<Attached, DaemonError> {
    config
        .crypto
        .check_provider_policy(&config.crypto.provider)?;
    // Process hardening first (SPEC 36-37): nothing secret exists yet.
    crate::security::apply(config)?;
    attach_hardened(config, recovery, probing, None).await
}

async fn attach_hardened(
    config: &VolumeConfig,
    progress: Option<Arc<WorkProgress>>,
    probing: Option<Arc<ProbeProgress>>,
    prepared: Option<PreparedProvider>,
) -> Result<Attached, DaemonError> {
    // Every cataloged shard keeps a descriptor (BUG-124). A refusal leaves
    // the inherited limit; an open that then fails reports EMFILE.
    if let Err(e) = maki_backing::raise_open_file_limit() {
        tracing::warn!("cannot raise the open-file soft limit: {e}");
    }
    let mut options = engine_options(config);
    // One clock for the engine, the batch scheduler and the endpoint set, so
    // the assembled daemon runs on one timeline.
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    options.clock = Some(clock.clone());
    let volume = recover_volume(config, options.volume.clone(), progress).await?;
    // Everything the configuration fixes at creation, before any provider
    // credential is loaded or transport built; `maki check` reports the same
    // comparison. Opening the backing and recovery come first: the
    // superblock is inside the backing. With a remote witness the open
    // (which loads the witness client's TLS identity to ask the authority)
    // has compared already, before its writer claim.
    refuse_configuration_mismatch(config, volume.superblock())?;
    for warning in config.warnings() {
        tracing::warn!("{warning}");
    }
    if let Some(identity) = &mut options.identity {
        identity.key_identity = configured_key_identity(config, &volume.superblock().key_identity);
    }
    let prepared = match prepared {
        Some(provider) => provider,
        None => prepare_provider(config).await?,
    };
    let (provider, endpoints) = prepared
        .verify(config, Some(&volume), probing, clock.clone())
        .await?;
    let (provider, scheduler_stats) = if config.crypto.provider.starts_with("remote-") {
        let scheduler = maki_crypto::scheduler::BatchScheduler::with_unit_size(
            provider,
            scheduler_config(config),
            clock,
            config.volume.crypto_unit_size,
        );
        let stats = scheduler.stats();
        (Arc::new(scheduler) as Arc<dyn CryptoProvider>, Some(stats))
    } else {
        (provider, None)
    };
    let volume = Arc::try_unwrap(volume).map_err(|_| {
        DaemonError::Internal("endpoint verification retained the recovered volume".into())
    })?;
    let engine = Engine::attach_recovered(volume, provider, options).await?;
    crate::security::recheck_memory_budget(config)?;
    Ok(Attached {
        engine,
        scheduler_stats,
        endpoints,
    })
}

/// Open the configured backing for a writer ([`build_backing_to_attach`])
/// and recover the volume in it on a blocking worker, reporting each
/// completed unit of recovery work to `progress`: attach, and a remote
/// provider built on its own.
async fn recover_volume(
    config: &VolumeConfig,
    options: VolumeOptions,
    progress: Option<Arc<WorkProgress>>,
) -> Result<Arc<Volume>, DaemonError> {
    let wrote = progress.unwrap_or_else(|| Arc::new(|| {}));
    // A separate Arc gives the read observer a lifetime that ends when
    // the recovery worker returns, even while the pacer keeps `wrote`.
    let progress = AttachProgress {
        wrote: wrote.clone(),
        recovering: Arc::new(move || wrote()),
    };
    let backing = build_backing_to_attach(config, &progress)?;
    let volume = tokio::task::spawn_blocking(move || {
        Volume::recover_with_progress(backing, options, progress.recovering.as_ref())
    })
    .await
    .map_err(|e| DaemonError::Internal(format!("recovery worker failed: {e}")))?
    .map_err(AttachError::from)?;
    Ok(Arc::new(volume))
}

/// `[crypto.batch]` targets and maxima plus the `[limits]` pending bounds
/// (`max_pending_crypto_items`, `max_pending_crypto_bytes` for plaintext,
/// `max_ciphertext_bytes` for ciphertext).
pub fn scheduler_config(config: &VolumeConfig) -> maki_crypto::scheduler::SchedulerConfig {
    let batch = &config.crypto.batch;
    let limits = &config.limits;
    // The scheduler holds logical plaintext; its inner prefix wrapper exposes
    // fewer usable bytes/items than the raw provider. Cap aggregation as well
    // as individual callers, or concurrent valid groups can form an oversized
    // expanded batch. Configuration validation guarantees one unit fits.
    let (max_items, max_bytes, max_pending_plaintext_bytes) =
        if config.crypto.random_prefix_bytes == 0 {
            (
                batch.max_items as usize,
                batch.max_bytes.0,
                limits.max_pending_crypto_bytes.0,
            )
        } else {
            let logical = u64::from(config.volume.crypto_unit_size);
            let expanded = logical + u64::from(config.crypto.random_prefix_bytes);
            let items = u64::from(batch.max_items).min(batch.max_bytes.0 / expanded);
            (
                items as usize,
                items * logical,
                // Reserve each queued unit's expanded cost even though its prefix
                // is generated only once this group enters the wrapper.
                (limits.max_pending_crypto_bytes.0 / expanded) * logical,
            )
        };
    maki_crypto::scheduler::SchedulerConfig {
        // A per-item provider gains nothing from coalescing: dispatch each
        // single-unit call at once (R5-039).
        target_items: (batch.target_items as usize)
            .min(max_items)
            .min(config.effective_batch_max_items() as usize),
        target_bytes: batch.target_bytes.0.min(max_bytes),
        max_items,
        max_bytes,
        max_wait: batch.max_wait.0,
        max_pending_items: limits.max_pending_crypto_items,
        max_pending_plaintext_bytes,
        max_pending_ciphertext_bytes: limits.max_ciphertext_bytes.0,
        max_inflight_batches: limits.max_crypto_inflight_batches,
    }
}

/// Configuration checked for volume creation with the providers in this build.
/// Keep it immutable so the options inspected by the CLI are those used on disk.
pub struct VolumeCreationConfig(VolumeConfig);

impl VolumeCreationConfig {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let config = parse_and_validate(raw)?;
        check_creatable(&config)?;
        Ok(Self(config))
    }

    pub fn config(&self) -> &VolumeConfig {
        &self.0
    }

    /// Initialize the layout. Discard support is chosen only at creation.
    pub fn create(&self, discard: bool) -> Result<Superblock, DaemonError> {
        if self.0.backing.metadata_key.is_some() {
            let key = load_metadata_key(&self.0, true)?;
            return self.create_with_metadata_key(discard, &key);
        }
        create_volume_from_config(&self.0, discard)
    }

    /// Setup holds the freshly published key across its privilege drop.
    /// The daemon user never needs access to the root-only source file.
    pub fn create_with_metadata_key(
        &self,
        discard: bool,
        key: &maki_crypto::SecretBuffer,
    ) -> Result<Superblock, DaemonError> {
        let config = self.config();
        if config.backing.metadata_key.is_none() || config.backing.rollback_protection.is_some() {
            return Err(DaemonError::Refused(
                "expected a sealed directory configuration".into(),
            ));
        }
        let sb = new_superblock(config)?;
        if let Some(section) = &config.backing.container {
            let disk = directory_backing(config, false)?;
            return crate::container::create(config, section, &disk, key, sb, discard);
        }
        let bootstrap = Arc::new(MetadataKey::new(key, None)?);
        let volume = Arc::new(MetadataKey::new(key, Some(sb.volume_uuid))?);
        let backing = SealedBacking::new(
            directory_backing(config, false)?,
            bootstrap,
            volume,
            sb.volume_uuid,
        );
        initialize_superblock(&backing, sb, discard)
    }

    /// Resolve credentials and construct transports before publishing the layout.
    /// Remote endpoint self-tests then use the recovered volume's identity.
    pub async fn create_and_attach(&self) -> Result<Engine, DaemonError> {
        crate::security::apply(&self.0)?;
        let prepared = prepare_provider(&self.0).await?;
        if self.0.backing.metadata_key.is_some() {
            let key = load_metadata_key(&self.0, false)?;
            self.create_with_metadata_key(false, &key)?;
        } else {
            self.create(false)?;
        }
        Ok(attach_hardened(&self.0, None, None, Some(prepared))
            .await?
            .engine)
    }
}

/// Refuse a configuration whose geometry a new volume may not have
/// ([`maki_format::geometry::Geometry::check_creatable`]), before any backing
/// state or remote authority is created. Validation accepts it, since attach
/// of an existing volume validates the same configuration.
fn check_creatable(config: &VolumeConfig) -> Result<(), ConfigError> {
    config
        .geometry()
        .and_then(|geometry| geometry.check_creatable())
        .map_err(|error| ConfigError::Invalid(error.to_string()))
}

/// Initialize the on-disk layout for a configured volume.
pub fn create_volume_from_config_str(raw: &str) -> Result<Superblock, DaemonError> {
    VolumeCreationConfig::parse(raw)?.create(false)
}

/// Initialize a new v3 volume with discard support.
pub fn create_volume_with_discard_from_config_str(raw: &str) -> Result<Superblock, DaemonError> {
    VolumeCreationConfig::parse(raw)?.create(true)
}

fn create_volume_from_config(
    config: &VolumeConfig,
    discard: bool,
) -> Result<Superblock, DaemonError> {
    let backing: Arc<dyn Backing> = match &config.backing.rollback_protection {
        Some(rollback) => {
            #[cfg(target_os = "linux")]
            {
                match &rollback.remote {
                    Some(remote) => {
                        let backing = RollbackBacking::create_remote(
                            Path::new(&config.backing.root),
                            remote_witness_client(remote)?,
                            rollback.capacity.0,
                        )?;
                        let superblock = initialize_volume(config, &backing, discard)?;
                        release_created_writer(config, &backing)?;
                        return Ok(superblock);
                    }
                    None => {
                        let root = Path::new(&config.backing.root);
                        let witness = Path::new(&rollback.witness_root);
                        let capacity = rollback.capacity.0;
                        return init::create_in_rollback_backing(
                            || RollbackBacking::create(root, witness, capacity),
                            || RollbackBacking::open(root, witness),
                            capacity,
                            new_superblock(config)?,
                            discard,
                        )
                        .map(|(_, superblock)| superblock)
                        .map_err(|error| match error {
                            init::RollbackCreateError::Backing(error) => DaemonError::Io(error),
                            init::RollbackCreateError::Volume(error) => DaemonError::Format(error),
                        });
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = rollback;
                return Err(DaemonError::Unsupported(
                    "backing rollback protection is supported only on Linux".to_string(),
                ));
            }
        }
        None => build_backing(config)?,
    };
    initialize_volume(config, backing.as_ref(), discard)
}

/// Release the writer session that created the volume of `config`.
/// Dropping the backing releases it too, but discards a failure, and an
/// authority that did not take the release stays held by a session that
/// ends with the command: the first attach is then refused.
fn release_created_writer(config: &VolumeConfig, backing: &dyn Backing) -> Result<(), DaemonError> {
    backing.release_writer().map_err(|error| {
        DaemonError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "volume {} was created, but the release of its writer \
                 session at the remote witness could not be confirmed \
                 ({error}); do not create it again: inspect the authority \
                 with `maki volume witness` and confirm that any active \
                 writer is stale before takeover",
                config.volume.name
            ),
        ))
    })
}

/// Finish initial registration only after an explicitly approved, never-active
/// witness recovery. Existing witnessed roots are never reset by this entrypoint.
pub fn resume_enrollment_from_config(
    config: &VolumeConfig,
    rpc: Arc<dyn maki_backing::remote_witness::Rpc>,
    expected: &maki_backing::remote_witness::Record,
    discard: bool,
) -> Result<Superblock, DaemonError> {
    resume_enrollment(
        config,
        rpc,
        expected,
        discard,
        cfg!(feature = "fake-provider"),
    )
}

fn resume_enrollment(
    config: &VolumeConfig,
    rpc: Arc<dyn maki_backing::remote_witness::Rpc>,
    expected: &maki_backing::remote_witness::Record,
    discard: bool,
    fake_enabled: bool,
) -> Result<Superblock, DaemonError> {
    config.validate()?;
    check_creatable(config)?;
    // Recovery consumes the enrollment and initialization records the
    // provider: refuse one this build cannot construct before either (M-008).
    check_provider_available(config, fake_enabled)?;
    let rollback = config
        .backing
        .rollback_protection
        .as_ref()
        .filter(|rollback| rollback.remote.is_some())
        .ok_or_else(|| {
            DaemonError::Refused("enrollment recovery requires remote rollback protection".into())
        })?;
    let backing = maki_backing::RollbackBacking::recover_enrollment_remote(
        Path::new(&config.backing.root),
        rpc,
        rollback.capacity.0,
        expected,
    )?;
    let superblock = initialize_volume(config, &backing, discard)?;
    release_created_writer(config, &backing)?;
    Ok(superblock)
}

fn initialize_volume(
    config: &VolumeConfig,
    backing: &dyn Backing,
    discard: bool,
) -> Result<Superblock, DaemonError> {
    initialize_superblock(backing, new_superblock(config)?, discard)
}

pub(crate) fn initialize_superblock(
    backing: &dyn Backing,
    superblock: Superblock,
    discard: bool,
) -> Result<Superblock, DaemonError> {
    Ok(if discard {
        init::create_volume_with_discard(backing, superblock)?
    } else {
        init::create_volume(backing, superblock)?
    })
}

/// The superblock of a new volume for `config`, with a new identity.
pub(crate) fn new_superblock(config: &VolumeConfig) -> Result<Superblock, DaemonError> {
    let geometry = config.geometry()?;
    Ok(Superblock {
        generation: 0,
        volume_uuid: uuid::Uuid::new_v4(),
        provider_type: config.crypto.provider.clone(),
        crypto_compatibility_id: config.crypto.effective_compatibility_id(),
        key_identity: config
            .crypto
            .key
            .as_ref()
            .map(|k| k.name.clone())
            .unwrap_or_default(),
        geometry,
        format_version: maki_format::superblock::CRYPTO_FORMAT_VERSION,
        created_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    })
}

/// The per-volume control socket path (SPEC §7): `control.socket`, or
/// `/run/maki-control/<volume>/control.sock`.
pub fn control_socket_path(config: &VolumeConfig) -> String {
    config.control_socket_path()
}

#[cfg(all(test, target_os = "linux"))]
mod resume_enrollment_provider_tests {
    use super::*;
    use maki_backing::remote_witness::{Action, Record, Request, Role, Rpc, StateStore};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct Authority {
        store: Arc<std::sync::Mutex<StateStore>>,
        role: Role,
        lose_claims: AtomicBool,
        calls: AtomicUsize,
    }

    impl Rpc for Authority {
        fn call(&self, request: &Request) -> std::io::Result<Record> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let record = self.store.lock().unwrap().handle(self.role, request)?;
            if request.action == Action::Claim && self.lose_claims.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "lost claim reply",
                ));
            }
            Ok(record)
        }
    }

    fn inspect(rpc: &dyn Rpc) -> Record {
        rpc.call(&Request {
            authorization: None,
            operation_id: *uuid::Uuid::new_v4().as_bytes(),
            expected: None,
            action: Action::Inspect,
        })
        .unwrap()
    }

    #[test]
    fn resume_enrollment_refuses_an_unavailable_provider_before_any_witness_call() {
        let root = tempfile::tempdir().unwrap();
        let store = Arc::new(std::sync::Mutex::new(
            StateStore::create_backing(Arc::new(maki_backing::MemBacking::new()), [1; 16]).unwrap(),
        ));
        let authority = |role, lose_claims| {
            Arc::new(Authority {
                store: store.clone(),
                role,
                lose_claims: AtomicBool::new(lose_claims),
                calls: AtomicUsize::new(0),
            })
        };
        let writer = authority(Role::Writer, true);
        assert!(RollbackBacking::create_remote(root.path(), writer.clone(), 2 << 20).is_err());
        let admin = authority(Role::Admin, false);
        let expected = inspect(admin.as_ref());
        assert!(expected.current.is_none());
        let config = parse_config(&format!(
            r#"config_schema_version=1
[volume]
name="fake-enroll"
max_virtual_size="1MiB"
shard_logical_size="64KiB"
[crypto]
provider="fake"
crypto_compatibility_id="test-profile-v1"
[crypto.capabilities]
supported_plaintext_sizes=[4096]
max_ciphertext_size=4104
[backing]
root={:?}
journal_segment_size="64KiB"
journal_max_bytes="2MiB"
checkpoint_reserve_bytes="0B"
journal_emergency_reserve_bytes="0B"
[backing.rollback_protection]
capacity="2MiB"
[backing.rollback_protection.remote]
address="127.0.0.1:9"
server_name="localhost"
timeout_ms=2000
ca_file="/unused/ca.pem"
client_cert_file="/unused/admin.pem"
client_key_file="/unused/admin.key"
"#,
            root.path().to_str().unwrap()
        ))
        .unwrap();
        let entries = || {
            let mut names: Vec<_> = std::fs::read_dir(root.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = entries();
        let calls = admin.calls.load(Ordering::SeqCst);
        let error = resume_enrollment(&config, admin.clone(), &expected, false, false).unwrap_err();
        assert!(
            matches!(&error, DaemonError::Config(ConfigError::Invalid(message)) if message.contains("not compiled")),
            "{error}"
        );
        assert_eq!(
            admin.calls.load(Ordering::SeqCst),
            calls,
            "witness was called"
        );
        assert_eq!(inspect(admin.as_ref()), expected);
        assert_eq!(entries(), before);
        // The availability check is the only difference: a build that has
        // the provider completes the same approved recovery.
        let created = resume_enrollment(&config, admin.clone(), &expected, false, true).unwrap();
        assert_eq!(created.provider_type, "fake");
        assert!(inspect(admin.as_ref()).current.is_some());
    }
}

#[cfg(test)]
mod capability_mode_tests {
    use super::*;
    use maki_crypto::Capability;

    #[test]
    fn websocket_and_grpc_security_declarations_are_at_most_contractual() {
        let mut config = maki_format::config::parse_config(include_str!(
            "../../maki-format/tests/data/full_config.toml"
        ))
        .unwrap();
        for provider in ["remote-websocket", "remote-grpc"] {
            for (level, expected) in [
                ("none", Capability::Absent),
                ("contractual", Capability::Contractual),
                ("verified", Capability::Contractual),
            ] {
                config.crypto.capabilities.integrity = level.into();
                config.crypto.capabilities.context_binding = level.into();
                config.crypto.capabilities.replay_protection = level.into();
                let capabilities = maki_crypto_http::capabilities_from_config(&config, provider);
                assert_eq!(capabilities.integrity, expected, "{provider}: {level}");
                assert_eq!(
                    capabilities.context_binding, expected,
                    "{provider}: {level}"
                );
                assert_eq!(
                    capabilities.replay_protection, expected,
                    "{provider}: {level}"
                );
            }
        }
    }

    #[tokio::test]
    async fn intrinsic_local_verification_remains_verified() {
        let mut keys = maki_crypto_local::keysource::MapKeySource::new();
        keys.insert("test", vec![0x42; 32]);
        let provider =
            maki_crypto_local::AesGcmSivProvider::new(&keys, "test", 512, "test-v1").unwrap();
        let capabilities = provider.capabilities().await.unwrap();
        assert_eq!(capabilities.integrity, Capability::Verified);
        assert_eq!(capabilities.context_binding, Capability::Verified);
        assert_eq!(capabilities.replay_protection, Capability::Absent);
    }
}

#[cfg(all(test, feature = "fake-provider"))]
#[path = "endpoint_probe_tests.rs"]
mod endpoint_probe_tests;

#[cfg(all(test, feature = "fake-provider"))]
#[path = "endpoint_set_tests.rs"]
mod endpoint_set_tests;

#[cfg(all(test, feature = "fake-provider"))]
mod startup_reference_tests {
    use super::*;
    use maki_test_support::fake_provider::FakeCryptoProvider;

    #[tokio::test]
    async fn elects_a_healthy_pair_after_the_reference_goes_offline() {
        let context = maki_crypto::CryptoContext {
            volume_uuid: uuid::Uuid::nil(),
            format_version: 1,
            crypto_compatibility_id: "test-profile-v1".into(),
        };
        let a = Arc::new(FakeCryptoProvider::new(512));
        a.fail_next([maki_crypto::CryptoError::Retryable("offline".into())]);
        let peers: Vec<NamedEndpoint> = vec![
            ("a".into(), a),
            ("b".into(), Arc::new(FakeCryptoProvider::new(512))),
            ("c".into(), Arc::new(FakeCryptoProvider::new(512))),
        ];
        let progress: Arc<ProbeProgress> = Arc::new(|| {});
        let checked = cross_validate_reachable(peers, &context, 512, 0, &progress)
            .await
            .unwrap();
        let flags: std::collections::BTreeMap<_, _> = checked
            .into_iter()
            .map(|(name, _, accepted)| (name, accepted))
            .collect();
        assert!(!flags["a"]);
        assert!(flags["b"] && flags["c"]);
    }

    /// Serves like a `FakeCryptoProvider` until it is taken offline, then
    /// fails every request as unreachable. Its first contact (the
    /// `capabilities` call that opens every cross-check) takes the
    /// endpoints in `trips` offline, so an endpoint can pass one
    /// cross-check and fail the next.
    struct Tripwire {
        inner: FakeCryptoProvider,
        offline: std::sync::atomic::AtomicBool,
        trips: Vec<Arc<Tripwire>>,
        contacts: std::sync::atomic::AtomicUsize,
    }

    impl Tripwire {
        fn new(trips: Vec<Arc<Tripwire>>) -> Arc<Self> {
            Arc::new(Self {
                inner: FakeCryptoProvider::new(512),
                offline: Default::default(),
                trips,
                contacts: Default::default(),
            })
        }

        fn contacts(&self) -> usize {
            self.contacts.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn reachable(&self) -> Result<(), maki_crypto::CryptoError> {
            if self.offline.load(std::sync::atomic::Ordering::SeqCst) {
                Err(maki_crypto::CryptoError::Retryable("offline".into()))
            } else {
                Ok(())
            }
        }
    }

    #[async_trait::async_trait]
    impl CryptoProvider for Tripwire {
        async fn capabilities(
            &self,
        ) -> Result<maki_crypto::CryptoCapabilities, maki_crypto::CryptoError> {
            self.contacts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            for endpoint in &self.trips {
                endpoint
                    .offline
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            self.reachable()?;
            self.inner.capabilities().await
        }

        async fn encrypt_batch(
            &self,
            context: &maki_crypto::CryptoContext,
            items: &[maki_crypto::PlaintextUnit],
        ) -> Result<Vec<maki_crypto::CiphertextUnit>, maki_crypto::CryptoError> {
            self.reachable()?;
            self.inner.encrypt_batch(context, items).await
        }

        async fn decrypt_batch(
            &self,
            context: &maki_crypto::CryptoContext,
            items: &[maki_crypto::CiphertextUnit],
        ) -> Result<Vec<maki_crypto::PlaintextUnit>, maki_crypto::CryptoError> {
            self.reachable()?;
            self.inner.decrypt_batch(context, items).await
        }
    }

    /// Cross-validate `peers` in order; the reference's name first, then
    /// each endpoint's flag.
    async fn cross_validate(
        peers: &[(&str, &Arc<Tripwire>)],
    ) -> (String, std::collections::BTreeMap<String, bool>) {
        let context = maki_crypto::CryptoContext {
            volume_uuid: uuid::Uuid::nil(),
            format_version: 1,
            crypto_compatibility_id: "test-profile-v1".into(),
        };
        let peers: Vec<NamedEndpoint> = peers
            .iter()
            .map(|(name, provider)| {
                (
                    name.to_string(),
                    Arc::clone(provider) as Arc<dyn CryptoProvider>,
                )
            })
            .collect();
        let progress: Arc<ProbeProgress> = Arc::new(|| {});
        let checked = cross_validate_reachable(peers, &context, 512, 0, &progress)
            .await
            .unwrap();
        let reference = checked[0].0.clone();
        assert_eq!(checked.len(), 4, "every endpoint is kept, flagged");
        let flags = checked
            .into_iter()
            .map(|(name, _, accepted)| (name, accepted))
            .collect();
        (reference, flags)
    }

    #[tokio::test]
    async fn every_reachable_pair_is_checked_even_when_the_reference_stays_online() {
        let peers = ["a", "b", "c", "d"].map(|name| (name, Tripwire::new(Vec::new())));
        let named = peers.each_ref().map(|(name, peer)| (*name, peer));
        let (_, flags) = cross_validate(&named).await;
        assert!(flags.values().all(|flag| *flag));
        for (name, peer) in peers {
            assert_eq!(peer.contacts(), 3, "cross-checks for {name}");
        }
    }

    /// The reference passes its check against `b` and goes offline at the
    /// start of the check against `c`: the verified `b` becomes the
    /// reference, and `c`, whose check proved nothing, is checked again,
    /// against `b`, before `d` is.
    #[tokio::test]
    async fn a_verified_peer_replaces_a_reference_that_fails_after_it() {
        let a = Tripwire::new(Vec::new());
        let b = Tripwire::new(Vec::new());
        let c = Tripwire::new(vec![a.clone()]);
        let d = Tripwire::new(Vec::new());
        let (reference, flags) =
            cross_validate(&[("a", &a), ("b", &b), ("c", &c), ("d", &d)]).await;
        assert_eq!(reference, "b");
        assert!(!flags["a"], "the failed reference is quarantined");
        assert!(flags["b"] && flags["c"] && flags["d"], "{flags:?}");
        // a: against b, then against c; b: against a, as the reference
        // against c and against d; c: against a, b, then d.
        assert_eq!((a.contacts(), b.contacts()), (2, 3));
        assert_eq!((c.contacts(), d.contacts()), (3, 2));
    }

    /// As above, but the new reference `b` goes offline too, at the same
    /// moment: with no verified peer left, the candidate `c`, which passed
    /// its own probe, starts a new reference and `d` is checked against it.
    #[tokio::test]
    async fn the_candidate_becomes_the_reference_when_the_replacement_fails_too() {
        let a = Tripwire::new(Vec::new());
        let b = Tripwire::new(Vec::new());
        let c = Tripwire::new(vec![a.clone(), b.clone()]);
        let d = Tripwire::new(Vec::new());
        let (reference, flags) =
            cross_validate(&[("a", &a), ("b", &b), ("c", &c), ("d", &d)]).await;
        assert_eq!(reference, "c");
        assert!(!flags["a"] && !flags["b"], "{flags:?}");
        assert!(flags["c"] && flags["d"], "{flags:?}");
        // b failed at its first call as the reference, before c was asked.
        assert_eq!((c.contacts(), d.contacts()), (2, 1));
    }
}

#[cfg(test)]
mod configuration_mismatch_tests {
    use super::*;

    fn config(prefix: u32) -> VolumeConfig {
        let config = parse_config(&format!(
            r#"
config_schema_version = 1
[volume]
name = "mismatch"
max_virtual_size = "1MiB"
device_block_size = 512
crypto_unit_size = 4096
shard_logical_size = "64KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-profile-v1"
random_prefix_bytes = {prefix}
key = {{ source = "env", name = "mismatch-key" }}
[crypto.capabilities]
supported_plaintext_sizes = [{}]
max_ciphertext_size = 4384
[backing]
root = "/unused-mismatch"
"#,
            4096 + prefix
        ))
        .unwrap();
        config.validate().unwrap();
        config
    }

    fn settings(config: &VolumeConfig, superblock: &Superblock) -> Vec<String> {
        configuration_mismatches(config, superblock)
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn a_configuration_matches_the_superblock_its_creation_writes() {
        for prefix in [0, 32] {
            let config = config(prefix);
            let superblock = new_superblock(&config).unwrap();
            assert_eq!(settings(&config, &superblock), Vec::<String>::new());
        }
    }

    #[test]
    fn attach_refuses_with_the_words_and_kinds_it_used_before() {
        let config = config(0);
        let mut superblock = new_superblock(&config).unwrap();
        superblock.geometry.max_virtual_size = 2 << 20;
        superblock.provider_type = "local-aes-xts".into();
        let error = refuse_configuration_mismatch(&config, &superblock).unwrap_err();
        assert!(
            matches!(&error, DaemonError::Refused(message) if message ==
                "volume geometry max_virtual_size mismatch: configuration 1048576, stored \
                 2097152; migration is required"),
            "{error}"
        );
        superblock.geometry = config.geometry().unwrap();
        let error = refuse_configuration_mismatch(&config, &superblock).unwrap_err();
        assert!(
            matches!(&error, DaemonError::Attach(AttachError::IdentityMismatch(message))
                if message == "volume was created with provider \"local-aes-xts\", \
                               configuration says \"local-aes-gcm-siv\""),
            "{error}"
        );
    }

    /// The daemon log prints these after "startup failed": an endpoint
    /// outage or a refused configuration read "unsupported: ..." as if the
    /// build lacked a feature, and a failed worker looked like either.
    #[test]
    fn each_kind_of_failure_says_what_it_is() {
        for (error, text) in [
            (DaemonError::Unsupported("x".into()), "unsupported: x"),
            (DaemonError::Refused("x".into()), "x"),
            (DaemonError::Unreachable("x".into()), "x"),
            (DaemonError::Internal("x".into()), "internal error: x"),
        ] {
            assert_eq!(error.to_string(), text);
        }
    }

    /// Validation keeps the NBD sizes within the configured geometry, so
    /// these refusals are reached only by a configuration that skipped it.
    #[test]
    fn nbd_sizes_are_compared_once_the_geometry_matches() {
        let mut config = config(0);
        let superblock = new_superblock(&config).unwrap();
        config.nbd.minimum_io = 256;
        assert_eq!(
            settings(&config, &superblock),
            [
                "nbd.minimum_io is 256 in the configuration, the volume has device_block_size \
              512, which it must be a multiple of"
            ]
        );
        config.nbd.minimum_io = 3 << 20;
        assert_eq!(
            settings(&config, &superblock),
            [
                "nbd.minimum_io is 3145728 in the configuration, the volume has \
              max_virtual_size 1048576, which it must divide"
            ]
        );
        assert!(matches!(
            refuse_configuration_mismatch(&config, &superblock),
            Err(DaemonError::Refused(message)) if message.contains("minimum_io 3145728")
        ));
        // A geometry mismatch says what is wrong; the sizes would repeat it.
        config.volume.device_block_size = 4096;
        assert_eq!(
            settings(&config, &superblock),
            ["volume.device_block_size is 4096 in the configuration, the volume has 512"]
        );
    }

    #[test]
    fn a_derived_id_spelled_otherwise_is_named_in_full() {
        let config = config(16);
        let mut superblock = new_superblock(&config).unwrap();
        superblock.crypto_compatibility_id = "maki-random-prefix-v1:016:local-profile-v1".into();
        assert_eq!(
            settings(&config, &superblock),
            [
                "crypto.crypto_compatibility_id is \"maki-random-prefix-v1:16:local-profile-v1\" \
              in the configuration, the volume has \
              \"maki-random-prefix-v1:016:local-profile-v1\""
            ]
        );
        // Both parts differ: both settings are named, with the base ids.
        superblock.crypto_compatibility_id = "maki-random-prefix-v1:32:local-profile-v0".into();
        assert_eq!(
            settings(&config, &superblock),
            [
                "crypto.random_prefix_bytes is 16 in the configuration, the volume has 32",
                "crypto.crypto_compatibility_id is \"local-profile-v1\" in the configuration, \
                 the volume has \"local-profile-v0\"",
            ]
        );
    }

    #[test]
    fn a_stored_id_is_split_only_where_the_derivation_put_a_prefix() {
        for (id, split) in [
            ("local-profile-v1", (0, "local-profile-v1")),
            ("maki-random-prefix-v1:32:local", (32, "local")),
            ("maki-random-prefix-v1:32:a:b", (32, "a:b")),
            (
                "maki-random-prefix-v1:local",
                (0, "maki-random-prefix-v1:local"),
            ),
            (
                "maki-random-prefix-v1:x:local",
                (0, "maki-random-prefix-v1:x:local"),
            ),
            (
                "x-maki-random-prefix-v1:32:local",
                (0, "x-maki-random-prefix-v1:32:local"),
            ),
        ] {
            assert_eq!(split_random_prefix(id), split, "{id}");
        }
    }
}
