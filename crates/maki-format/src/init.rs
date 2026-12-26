//! Volume initialization (mkfs): create the durable on-disk layout (SPEC §21).

use maki_backing::{container, try_lock_volume, Backing, RollbackBacking, VolumeLock};

use crate::ab::AbStore;
use crate::catalog::ShardCatalog;
use crate::checkpoint::CheckpointState;
use crate::durable_proof::DurableProofStore;
use crate::error::FormatError;
use crate::layout;
use crate::superblock::{load_volume_superblock, MetadataEnvelope, Superblock, VolumeSuperblock};

/// Why [`create_in_rollback_backing`] failed.
#[derive(Debug, thiserror::Error)]
pub enum RollbackCreateError {
    /// The backing or its witness refused the creation, or failed.
    #[error(transparent)]
    Backing(std::io::Error),
    /// The volume inside the backing could not be initialized.
    #[error(transparent)]
    Volume(#[from] FormatError),
}

/// Create a volume in a local rollback-protected backing: `create` enrolls
/// the backing with its witness (and continues an enrollment that stopped
/// before its witness anchor), and the volume is then initialized inside
/// it. `open` must open the existing pair against its witness
/// (`RollbackBacking::open`).
///
/// A command that stopped after the anchor and before the volume's
/// superblock left a pair that `create` refuses, because it never writes
/// over an anchor, and that holds no volume. Running the command again
/// continues it: when `create` refuses an existing pair, the pair is
/// opened, and if it holds nothing but an unfinished creation
/// ([`unfinished_creation`]) what that creation left is removed and the
/// volume is initialized anew.
///
/// That judgement is only made on a pair that opens. Opening authenticates
/// the manifest and every committed page against the witness anchor, so
/// what is judged is exactly what was committed: damage to a used volume
/// (its superblock pages, its manifest slots, its anchor, a witness that is
/// not mounted) fails the open and keeps the refusal, it never looks like
/// an unfinished creation. And a volume that was ever attached cannot hold
/// what is required: no superblock copy and nothing a creation does not
/// write before its superblock. Every other pair is refused with `create`'s
/// own error and left as it is.
pub fn create_in_rollback_backing(
    create: impl FnOnce() -> std::io::Result<RollbackBacking>,
    open: impl FnOnce() -> std::io::Result<RollbackBacking>,
    capacity: u64,
    superblock: Superblock,
    discard: bool,
) -> Result<(RollbackBacking, Superblock), RollbackCreateError> {
    let backing = match create() {
        Ok(backing) => backing,
        Err(refusal) if refusal.kind() == std::io::ErrorKind::AlreadyExists => {
            continue_creation(open, capacity, refusal)?
        }
        Err(error) => return Err(RollbackCreateError::Backing(error)),
    };
    let superblock = if discard {
        create_volume_with_discard(&backing, superblock)?
    } else {
        create_volume(&backing, superblock)?
    };
    Ok((backing, superblock))
}

/// The pair `create` refused with `refusal`, opened and emptied of an
/// unfinished creation, or `refusal`.
fn continue_creation(
    open: impl FnOnce() -> std::io::Result<RollbackBacking>,
    capacity: u64,
    refusal: std::io::Error,
) -> Result<RollbackBacking, RollbackCreateError> {
    // A pair that does not open is not judged at all. The refusal alone
    // reads as "empty both directories", so say why the pair does not open:
    // the cause may be one to repair (a witness that is not mounted, a lock
    // another command holds, an I/O error).
    let backing = match open() {
        Ok(backing) => backing,
        Err(opened) => {
            return Err(RollbackCreateError::Backing(std::io::Error::new(
                refusal.kind(),
                format!(
                    "{refusal}; the existing pair does not open against its witness either: \
                     {opened}"
                ),
            )))
        }
    };
    // Serialize with a creation and an attach inside the backing, as
    // `create_volume` does.
    let volume_lock = maki_backing::try_lock_volume(&backing, layout::VOLUME_LOCK)
        .map_err(RollbackCreateError::Backing)?;
    if !unfinished_creation(&backing)? {
        return Err(RollbackCreateError::Backing(refusal));
    }
    // The witnessed manifest fixes the capacity the interrupted creation
    // reserved; the daemon refuses a configuration that names another.
    let reserved = backing.capacity().map_err(RollbackCreateError::Backing)?;
    if reserved != capacity {
        return Err(RollbackCreateError::Backing(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "an interrupted creation of this volume reserved capacity {reserved}, the \
                 configuration names {capacity}: create the volume with capacity {reserved}, or \
                 empty the backing and witness directories to start over"
            ),
        )));
    }
    // Start over inside the backing: the new volume has a new identity, and
    // records of the interrupted one (its durable proof) would not match it.
    for name in creation_entries(Created::Record) {
        match backing.remove(name) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(FormatError::from(error).into()),
        }
    }
    for dir in creation_entries(Created::Directory) {
        if backing.exists(dir).map_err(FormatError::from)? {
            backing.sync_dir(dir).map_err(FormatError::from)?;
        }
    }
    backing.sync_dir("").map_err(FormatError::from)?;
    drop(volume_lock);
    Ok(backing)
}

/// What an entry [`create_volume`] makes before its superblock is to a
/// continued creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Created {
    /// The volume lock: the continuation holds it, so it stays.
    Lock,
    /// A layout directory: it stays, emptied of the records in it.
    Directory,
    /// A record of the interrupted volume, whose identity the new one does
    /// not share: removed before the volume is initialized anew.
    Record,
}

/// Every entry [`create_volume`] makes before its superblock, its commit
/// point, and nothing else: [`unfinished_creation`] tolerates exactly these
/// and [`continue_creation`] removes the records among them, in this order.
/// A new file a creation writes before its superblock must be listed here,
/// and a new one at the root in [`layout::ROOT_METADATA`] too (both checked
/// by this module's tests against a real creation).
const BEFORE_SUPERBLOCK: [(&str, Created); 11] = [
    (layout::VOLUME_LOCK, Created::Lock),
    (layout::DATA_DIR, Created::Directory),
    (layout::JOURNAL_DIR, Created::Directory),
    (layout::CHECKPOINT_DIR, Created::Directory),
    (layout::SHARD_CATALOG_A, Created::Record),
    (layout::SUPERBLOCK_NEXT, Created::Record),
    (layout::DURABLE_PROOF_A, Created::Record),
    (layout::DURABLE_PROOF_B, Created::Record),
    (layout::JOURNAL_DURABLE_MARK, Created::Record),
    (layout::CHECKPOINT_STATE_A, Created::Record),
    (layout::CHECKPOINT_STATE_B, Created::Record),
];

/// The paths of the [`BEFORE_SUPERBLOCK`] entries of one kind, in order.
fn creation_entries(kind: Created) -> impl Iterator<Item = &'static str> {
    BEFORE_SUPERBLOCK
        .into_iter()
        .filter(move |(_, created)| *created == kind)
        .map(|(path, _)| path)
}

/// Whether a creation makes `path` (a root entry, or `dir/entry` below a
/// layout directory) before its superblock.
fn made_before_superblock(path: &str) -> bool {
    BEFORE_SUPERBLOCK.iter().any(|(entry, _)| *entry == path)
}

/// Whether `backing` holds nothing but what [`create_volume`] leaves when it
/// stops before its superblock, its commit point: no superblock copy, and
/// no entry other than the lock, the first shard-catalog copy, the staged
/// first superblock copy, the three layout directories, the durable proof,
/// the initial checkpoint state and the journal's durable mark, still
/// empty. An empty backing qualifies.
///
/// A volume that was ever attached holds a superblock copy; one that
/// acknowledged a write also holds a journal segment or a shard, and a
/// durable mark that was written. So this is evidence of an unfinished
/// creation only where the content of `backing` is authenticated, as a
/// rollback-protected backing's is once it has opened against its witness.
/// On a plain directory the same files are also what a used volume whose
/// superblock copies were lost or damaged looks like: never judge one with
/// this.
pub fn unfinished_creation(backing: &dyn Backing) -> Result<bool, FormatError> {
    for name in backing.list("")? {
        if !made_before_superblock(&name) {
            return Ok(false);
        }
    }
    for dir in creation_entries(Created::Directory) {
        let entries = match backing.list(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if entries
            .iter()
            .any(|entry| !made_before_superblock(&format!("{dir}/{entry}")))
        {
            return Ok(false);
        }
    }
    match backing.open(layout::JOURNAL_DURABLE_MARK, false) {
        Ok(mark) => Ok(mark.len()? == 0),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

/// Create a new volume in an empty backing root. Everything created here is
/// durable when this returns (dirs synced), so a crash immediately after
/// creation leaves a valid volume.
pub fn create_volume(
    backing: &dyn Backing,
    superblock: Superblock,
) -> Result<Superblock, FormatError> {
    create_volume_with_envelope(backing, superblock, MetadataEnvelope::V2)
}

/// Create a new volume whose v3 envelope opts into per-shard discard metadata.
pub fn create_volume_with_discard(
    backing: &dyn Backing,
    superblock: Superblock,
) -> Result<Superblock, FormatError> {
    create_volume_with_envelope(backing, superblock, MetadataEnvelope::V3)
}

/// Both creators take `container.lock` before claiming an empty directory.
/// The directory creator then takes `volume.lock`. Its name alone excludes
/// a container at the empty-directory check under `container.lock`.
fn lock_for_creation(backing: &dyn Backing) -> Result<Box<dyn VolumeLock>, FormatError> {
    let refuse_container = || {
        for name in [container::STAGED, container::CONTAINER] {
            if backing.exists(name)? {
                return Err(FormatError::AlreadyExists(format!(
                    "backing root holds {name}, use an empty root"
                )));
            }
        }
        Ok(())
    };
    if backing.exists(layout::VOLUME_LOCK)? {
        let lock = try_lock_volume(backing, layout::VOLUME_LOCK)?;
        refuse_container()?;
        return Ok(lock);
    }
    // A restored container need not have its lock yet. Leave it as it is.
    refuse_container()?;
    let existed = backing.exists(container::LOCK)?;
    let _choice = try_lock_volume(backing, container::LOCK)?;
    // A creator that has just let go may have published its container.
    refuse_container()?;
    // If another directory creator has already made the handoff, the
    // descriptor we locked may refer to its now unlinked lock file.
    // In that case the name is no longer ours to remove.
    let temporary = !existed && !backing.exists(layout::VOLUME_LOCK)?;
    let lock = try_lock_volume(backing, layout::VOLUME_LOCK)?;
    if temporary {
        backing.remove(container::LOCK)?;
    }
    Ok(lock)
}

fn create_volume_with_envelope(
    backing: &dyn Backing,
    mut superblock: Superblock,
    metadata_envelope: MetadataEnvelope,
) -> Result<Superblock, FormatError> {
    // Library callers can supply a model directly, including its derived
    // geometry. Check the exact envelope with the reader before touching the
    // backing, so every successful initialization yields a readable volume.
    Superblock::decode(&superblock.encode_envelope(metadata_envelope)?)?;
    // The reader accepts every shard count the catalog can hold, so an
    // existing volume still opens; a new one must fit its open shards
    // within the descriptor limit.
    superblock.geometry.check_creatable()?;
    // Serialize the empty-root checks with initialization and attach. The
    // guard remains live through the final directory sync: a lock file's
    // presence alone does not prevent another creator from publishing a
    // different UUID over this volume's metadata (BUG-039).
    let _volume_lock = lock_for_creation(backing)?;
    if backing.exists(layout::SUPERBLOCK_A)? || backing.exists(layout::SUPERBLOCK_B)? {
        // A superblock file that holds no superblock is not a volume to
        // report as present, and never one to initialize again: a release
        // that created the first copy before writing it can have left it,
        // and so can damage to both copies of a volume that holds data.
        // Each refusal keeps its cause: a volume another release wrote and
        // copies that could not be read are not "an earlier release stopped
        // or the copies are damaged".
        return Err(FormatError::AlreadyExists(
            match crate::superblock::select_volume_superblock(backing) {
                Ok(Ok(_)) => "volume superblock already present".to_string(),
                // An intact copy this release refuses is not damage: a
                // backup holds the same bytes and is refused the same way.
                Ok(Err(none)) if none.intact_copy_refused() => format!(
                    "a superblock file is present that this release refuses although its \
                     checksum is intact ({none}); it was written by a release with other \
                     rules, so use that release. The root is not initialized again"
                ),
                Ok(Err(none)) => format!(
                    "a superblock file is present but holds no valid superblock ({none}): \
                     either a volume create of an earlier release stopped while it wrote the \
                     first copy, or this volume's superblock copies are damaged. Only if the \
                     volume was never attached, empty the backing root and create it again; \
                     otherwise restore the root from a backup"
                ),
                Err(error @ FormatError::Unsupported(_)) => format!(
                    "a volume superblock is present that this release cannot use ({error}); \
                     the root is not initialized again"
                ),
                Err(FormatError::Io(error)) => format!(
                    "a superblock file is present but could not be read ({error}); the root is \
                     not initialized again"
                ),
                Err(error) => format!(
                    "a superblock file is present but holds no valid superblock ({error}): \
                     either a volume create of an earlier release stopped while it wrote the \
                     first copy, or this volume's superblock copies are damaged. Only if the \
                     volume was never attached, empty the backing root and create it again; \
                     otherwise restore the root from a backup"
                ),
            },
        ));
    }
    // The rest of an earlier volume's root-level metadata is refused too: a
    // stale key canary would fail the new volume's first attach as a key
    // mismatch, and a stale shard-catalog copy would remain the fallback
    // side until the first catalog commit. The volume lock carries no
    // volume state (and was just taken), so it may exist.
    for name in layout::ROOT_METADATA {
        if backing.exists(name)? {
            return Err(FormatError::AlreadyExists(format!(
                "backing root is not empty: {name} belongs to an earlier volume; \
                 use an empty root"
            )));
        }
    }
    // Any file left in the layout directories belongs to an earlier volume:
    // slot headers carry no volume UUID, so the new volume would adopt its
    // shards and serve their ciphertext instead of zeros (R5-018). Every
    // entry counts, so `list` refuses a name that is not UTF-8 here instead
    // of skipping it.
    for dir in [
        layout::DATA_DIR,
        layout::JOURNAL_DIR,
        layout::CHECKPOINT_DIR,
    ] {
        let entries = match backing.list(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if let Some(entry) = entries.first() {
            return Err(FormatError::AlreadyExists(format!(
                "backing root is not empty: {dir}/{entry} belongs to an earlier volume; \
                 use an empty root"
            )));
        }
    }

    for dir in [
        layout::DATA_DIR,
        layout::JOURNAL_DIR,
        layout::CHECKPOINT_DIR,
    ] {
        backing.create_dir_all(dir)?;
    }

    // The exclusion API does not promise that its lock file is durable.
    // Persist it explicitly; the root sync below stabilizes its dirent.
    let lock_file = backing.open(layout::VOLUME_LOCK, true)?;
    lock_file.sync_data()?;

    // The superblock is the commit point and is published last: until a
    // copy of it is durable the root is not a volume, so an interrupted
    // creation never resembles an initialized volume missing its catalog,
    // checkpoint state or durable proof (BUG-100). Required evidence is
    // initialized first, too: an interrupted initialization must never
    // resemble a legacy volume or an empty history whose proof files were
    // simply lost.
    DurableProofStore::initialize(backing, superblock.volume_uuid)?;

    // Empty shard catalog (single copy now; second side written on first
    // update).
    let cat_ab = AbStore::new(layout::SHARD_CATALOG_A, layout::SHARD_CATALOG_B);
    let mut catalog = ShardCatalog::new();
    cat_ab.store(backing, &mut catalog)?;

    // Initial checkpoint state (sequence 0), both copies: recovery requires
    // a valid copy on every initialized volume, so that losing the state
    // can never be mistaken for "never checkpointed".
    let ck_ab = AbStore::new(layout::CHECKPOINT_STATE_A, layout::CHECKPOINT_STATE_B);
    let mut state = CheckpointState::default();
    ck_ab.store(backing, &mut state)?;
    ck_ab.store(backing, &mut state)?;

    // The journal writer's durable mark (empty = no information yet); its
    // dirent is made durable here so the first mark write never depends on
    // a later directory fsync.
    let mark = backing.open(layout::JOURNAL_DURABLE_MARK, true)?;
    mark.set_len(0)?;
    mark.sync_data()?;

    // Make every dirent above durable before the superblock can be.
    backing.sync_dir(layout::DATA_DIR)?;
    backing.sync_dir(layout::JOURNAL_DIR)?;
    backing.sync_dir(layout::CHECKPOINT_DIR)?;
    backing.sync_dir("")?;

    // Both superblock copies, so a single later torn write can never leave
    // the volume unreadable. A failure or a kill from here on can leave a
    // readable copy that is not durable (or only copy A): the root is then a
    // volume this function refuses, and writable recovery makes both copies
    // durable before anything else (`persist_volume_superblock`).
    //
    // The first copy has no other to fall back on, so it is never written
    // under its own name: it is written and synced as `superblock.next` and
    // renamed into place. `superblock.a` therefore never names an empty or
    // torn copy, whatever kills this process, cuts the power or fails in
    // between: the root holds a superblock or no superblock file. The
    // second copy's store then rewrites and syncs the first and syncs the
    // directory before it touches its own side (the preserve-first rule).
    superblock.generation = 0;
    let sb_ab = AbStore::new(layout::SUPERBLOCK_A, layout::SUPERBLOCK_B);
    let mut envelope = VolumeSuperblock {
        superblock,
        metadata_envelope,
    };
    {
        use crate::ab::AbRecord;
        envelope.set_generation(1);
        let first = AbRecord::encode(&envelope);
        let staged = backing.open(layout::SUPERBLOCK_NEXT, true)?;
        staged.set_len(first.len() as u64)?;
        staged.write_at(0, &first)?;
        staged.sync_data()?;
        // Closed before it is renamed, as the other staged records are.
        drop(staged);
        backing.rename(layout::SUPERBLOCK_NEXT, layout::SUPERBLOCK_A)?; // side A, gen 1
    }
    sb_ab.store(backing, &mut envelope)?; // side B, gen 2
    backing.sync_dir("")?;

    Ok(envelope.superblock)
}

/// Load the current superblock of an existing volume.
pub fn load_superblock(backing: &dyn Backing) -> Result<Superblock, FormatError> {
    Ok(load_volume_superblock(backing)?.superblock)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use maki_backing::mem::MemBacking;
    use uuid::Uuid;

    use super::*;
    use crate::geometry::Geometry;

    fn superblock() -> Superblock {
        Superblock {
            generation: 1,
            volume_uuid: Uuid::from_u128(0x5eed),
            provider_type: "local".into(),
            crypto_compatibility_id: "profile-v1".into(),
            key_identity: "key-1".into(),
            geometry: Geometry::compute(4096, 4096, 512, 4384, 16 << 40, 64 << 30).unwrap(),
            format_version: 1,
            created_unix: 1_756_684_800,
        }
    }

    /// Every entry below the root, layout directories descended into.
    fn entries(backing: &dyn Backing) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for name in backing.list("").unwrap() {
            if creation_entries(Created::Directory).any(|dir| dir == name) {
                for entry in backing.list(&name).unwrap() {
                    found.insert(format!("{name}/{entry}"));
                }
            }
            found.insert(name);
        }
        found
    }

    /// The table is what a creation makes: a completed one holds exactly
    /// its entries, with the staged first superblock copy renamed and the
    /// second copy beside it.
    #[test]
    fn the_creation_table_lists_every_entry_a_creation_makes() {
        for discard in [false, true] {
            let backing = MemBacking::new();
            if discard {
                create_volume_with_discard(&backing, superblock()).unwrap();
            } else {
                create_volume(&backing, superblock()).unwrap();
            }
            let expected: BTreeSet<String> = BEFORE_SUPERBLOCK
                .iter()
                .map(|(path, _)| *path)
                .filter(|path| *path != layout::SUPERBLOCK_NEXT)
                .chain([layout::SUPERBLOCK_A, layout::SUPERBLOCK_B])
                .map(String::from)
                .collect();
            assert_eq!(entries(&backing), expected, "discard {discard}");
        }
    }

    /// Creation refuses a root holding an earlier volume's root-level
    /// records, so each one a creation writes is in `ROOT_METADATA`; the
    /// lock and the layout directories are not records.
    #[test]
    fn every_root_record_of_a_creation_is_root_metadata() {
        for path in creation_entries(Created::Record).filter(|path| !path.contains('/')) {
            assert!(layout::ROOT_METADATA.contains(&path), "{path}");
        }
        for path in creation_entries(Created::Record).filter(|path| path.contains('/')) {
            let dir = path.split('/').next().unwrap();
            assert!(
                creation_entries(Created::Directory).any(|made| made == dir),
                "{path}"
            );
        }
    }
}
