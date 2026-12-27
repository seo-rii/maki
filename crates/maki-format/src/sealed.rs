//! Versioned outer envelope for directory backings. A/B selection, length
//! bounds and recovery policy stay in the inner v2/v3 codecs. The superblock
//! gets its own key so its UUID can select the key for everything else.

use std::io::{self, ErrorKind};
use std::sync::Arc;

use maki_backing::{
    Backing, BackingFile, Barrier, FileOwner, MetadataCipher, VolumeLock, WitnessAnswer,
    METADATA_OVERHEAD,
};
use uuid::Uuid;

use crate::layout;
use crate::superblock::{load_volume_superblock, Superblock, SUPERBLOCK_MAGIC};
use crate::FormatError;

pub const METADATA_MAGIC: &[u8; 8] = b"MAKIMET1";

/// Detection never unlocks a volume. Check both sides so a damaged A cannot
/// let an unkeyed caller overwrite or diagnose a sealed B as ordinary v2.
pub fn has_sealed_superblock(backing: &dyn Backing) -> io::Result<bool> {
    let mut sealed = false;
    let mut plain = false;
    for path in [layout::SUPERBLOCK_A, layout::SUPERBLOCK_B] {
        let file = match backing.open(path, false) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            result => result?,
        };
        let mut magic = [0; 8];
        match file.read_at(0, &mut magic) {
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => continue,
            result => result?,
        }
        if &magic == METADATA_MAGIC {
            sealed = true;
        } else if &magic == SUPERBLOCK_MAGIC {
            plain = true;
        } else if magic.starts_with(b"MAKIMET") {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "unknown sealed metadata version",
            ));
        }
    }
    if sealed && plain {
        return Err(invalid("mixed sealed and ordinary superblock copies"));
    }
    Ok(sealed)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

pub struct SealedBacking {
    inner: Arc<dyn Backing>,
    bootstrap: Arc<dyn MetadataCipher>,
    volume: Option<(Uuid, Arc<dyn MetadataCipher>)>,
}

impl SealedBacking {
    /// The temporary view has no volume key and can only open superblocks.
    /// The normal loader still checks both generations and the inner format.
    pub fn read_superblock(
        inner: Arc<dyn Backing>,
        bootstrap: Arc<dyn MetadataCipher>,
    ) -> Result<Superblock, FormatError> {
        let view = Self {
            inner,
            bootstrap,
            volume: None,
        };
        let envelope = load_volume_superblock(&view).map_err(|error| match error {
            FormatError::Invalid(reason) => FormatError::Invalid(format!(
                "cannot open sealed metadata: check the metadata key and superblock copies ({reason})"
            )),
            other => other,
        })?;
        Ok(envelope.superblock)
    }

    /// Construct the view before creation with the new volume's identity,
    /// or with the identity just authenticated by [Self::read_superblock].
    pub fn new(
        inner: Arc<dyn Backing>,
        bootstrap: Arc<dyn MetadataCipher>,
        volume: Arc<dyn MetadataCipher>,
        id: Uuid,
    ) -> Self {
        Self {
            inner,
            bootstrap,
            volume: Some((id, volume)),
        }
    }
}

impl Backing for SealedBacking {
    fn metadata_cipher(&self) -> Option<&dyn MetadataCipher> {
        self.volume.as_ref().map(|(_, key)| key.as_ref())
    }

    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        // The staged superblock's final name is its authenticated identity.
        let name = match path {
            layout::SUPERBLOCK_NEXT => layout::SUPERBLOCK_A,
            other => other,
        };
        let bootstrap = matches!(name, layout::SUPERBLOCK_A | layout::SUPERBLOCK_B);
        let (cipher, kind) = if bootstrap {
            (
                self.bootstrap.clone(),
                Kind::Superblock(self.volume.as_ref().map(|(id, _)| *id)),
            )
        } else {
            let (_, key) = self
                .volume
                .as_ref()
                .ok_or_else(|| invalid("volume key unavailable"))?;
            // The journal writer/scanner frame segment and record headers
            // themselves. Their byte offsets are physical, including tags.
            if name == layout::VOLUME_LOCK
                || name
                    .strip_prefix("journal/")
                    .and_then(layout::parse_journal_segment)
                    .is_some()
            {
                return self.inner.open(path, create);
            }
            let kind = if name
                .strip_prefix("data/")
                .and_then(layout::parse_shard_data)
                .is_some()
            {
                Kind::Slots
            } else {
                Kind::Record
            };
            (key.clone(), kind)
        };
        Ok(Arc::new(File {
            inner: self.inner.open(path, create)?,
            path: name.to_owned(),
            cipher,
            kind,
        }))
    }

    fn has_independent_file_syncs(&self) -> bool {
        self.inner.has_independent_file_syncs()
    }
    fn begin_barrier(&self) -> Box<dyn Barrier + '_> {
        self.inner.begin_barrier()
    }
    fn check_freshness(&self) -> io::Result<()> {
        self.inner.check_freshness()
    }
    fn has_freshness_authority(&self) -> bool {
        self.inner.has_freshness_authority()
    }
    fn release_writer(&self) -> io::Result<()> {
        self.inner.release_writer()
    }
    fn session_stopped(&self) -> Option<String> {
        self.inner.session_stopped()
    }
    fn ask_witness_again(&self) -> WitnessAnswer {
        self.inner.ask_witness_again()
    }
    fn exists(&self, path: &str) -> io::Result<bool> {
        self.inner.exists(path)
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.inner.remove(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        // A change of name cannot change the path stored with a record.
        // The staged superblock already uses its final name in open().
        if from != to && (from, to) != (layout::SUPERBLOCK_NEXT, layout::SUPERBLOCK_A) {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "sealed files cannot change their record path",
            ));
        }
        self.inner.rename(from, to)
    }
    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.inner.list(dir)
    }
    fn list_skipping_non_utf8(&self, dir: &str) -> io::Result<Vec<String>> {
        self.inner.list_skipping_non_utf8(dir)
    }
    fn sync_dir(&self, path: &str) -> io::Result<()> {
        self.inner.sync_dir(path)
    }
    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock(path)
    }
    fn try_lock_shared_existing(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock_shared_existing(path)
    }
    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
    fn free_bytes(&self) -> io::Result<Option<u64>> {
        self.inner.free_bytes()
    }
    fn directory_owner(&self, dir: &str) -> io::Result<Option<FileOwner>> {
        self.inner.directory_owner(dir)
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Superblock(Option<Uuid>),
    Record,
    // Slot headers are framed by the slot codec. Sparse probes and physical
    // reservations operate directly on the original span.
    Slots,
}

struct File {
    inner: Arc<dyn BackingFile>,
    path: String,
    cipher: Arc<dyn MetadataCipher>,
    kind: Kind,
}

impl File {
    fn prefix(&self) -> &'static [u8] {
        if matches!(self.kind, Kind::Superblock(_)) {
            METADATA_MAGIC
        } else {
            &[]
        }
    }

    fn physical_len(&self, len: u64) -> io::Result<u64> {
        if len == 0 || matches!(self.kind, Kind::Slots) {
            return Ok(len);
        }
        len.checked_add((METADATA_OVERHEAD + self.prefix().len()) as u64)
            .ok_or_else(|| invalid("metadata length overflow"))
    }

    // Only allocate for the size the bounded inner decoder asks for. An
    // invalid frame is a torn copy. Underlying I/O errors stay hard errors.
    fn image(&self, logical: usize, stored: u64) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
        let size = self.physical_len(logical as u64)?;
        if stored != size || logical == 0 {
            return Ok(None);
        }
        let mut frame =
            vec![0; usize::try_from(size).map_err(|_| invalid("metadata length overflow"))?];
        self.inner.read_at(0, &mut frame)?;
        let Some(bytes) = frame.strip_prefix(self.prefix()) else {
            return Ok(None);
        };
        let clear = match self.cipher.unseal(&self.path, 0, bytes) {
            Ok(clear) if clear.len() == logical => clear,
            Ok(_) => return Err(invalid("wrong metadata plaintext length")),
            Err(e) if e.kind() == ErrorKind::InvalidData => return Ok(None),
            Err(e) => return Err(e),
        };
        self.check_identity(&clear)?;
        Ok(Some((frame, clear)))
    }

    fn frame(&self, data: &[u8], stored: u64) -> io::Result<Vec<u8>> {
        self.check_identity(data)?;
        // A/B preservation and recovery redirty a validated copy before
        // syncing it. Re-randomizing that exact copy would let a torn
        // rewrite destroy the only durable generation.
        if let Some((frame, current)) = self.image(data.len(), stored)? {
            if current == data {
                return Ok(frame);
            }
        }
        let mut frame = self.cipher.seal(&self.path, 0, data)?;
        if frame.len() != data.len() + METADATA_OVERHEAD {
            return Err(invalid("wrong metadata frame length"));
        }
        if !self.prefix().is_empty() {
            frame.splice(..0, self.prefix().iter().copied());
        }
        Ok(frame)
    }

    fn check_identity(&self, data: &[u8]) -> io::Result<()> {
        if let Kind::Superblock(Some(id)) = self.kind {
            let sb = Superblock::decode(data).map_err(|_| invalid("invalid sealed superblock"))?;
            if sb.volume_uuid != id {
                return Err(invalid(
                    "sealed volume changed after metadata key selection",
                ));
            }
        }
        Ok(())
    }
}

impl BackingFile for File {
    fn slot_cipher(&self) -> Option<(&dyn MetadataCipher, &str)> {
        matches!(self.kind, Kind::Slots).then_some((self.cipher.as_ref(), &self.path))
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if matches!(self.kind, Kind::Slots) {
            return self.inner.read_at(offset, buf);
        }
        // The metadata codecs read a whole copy at a time. Partial probes
        // of wrongly sized copies cannot authenticate an inner prefix.
        if offset != 0 {
            return Err(invalid("partial metadata read"));
        }
        let (_, clear) = self.image(buf.len(), self.inner.len()?)?.ok_or_else(|| {
            io::Error::new(
                ErrorKind::UnexpectedEof,
                "incomplete or unauthenticated metadata copy",
            )
        })?;
        buf.copy_from_slice(&clear);
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if matches!(self.kind, Kind::Slots) {
            return self.inner.write_at(offset, data);
        }
        if offset != 0 || data.is_empty() {
            return Err(invalid("partial metadata write"));
        }
        let stored = self.inner.len()?;
        if self.physical_len(data.len() as u64)? < stored {
            return Err(invalid("partial metadata write"));
        }
        self.inner.write_at(0, &self.frame(data, stored)?)
    }

    fn replace_contents(&self, data: &[u8]) -> io::Result<()> {
        if matches!(self.kind, Kind::Slots) || data.is_empty() {
            return self.inner.replace_contents(data);
        }
        let frame = self.frame(data, self.inner.len()?)?;
        self.inner.replace_contents(&frame)
    }

    fn len(&self) -> io::Result<u64> {
        let len = self.inner.len()?;
        if matches!(self.kind, Kind::Slots) {
            return Ok(len);
        }
        Ok(len.saturating_sub((self.prefix().len() + METADATA_OVERHEAD) as u64))
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        let physical = self.physical_len(len)?;
        if !matches!(self.kind, Kind::Slots) && len != 0 {
            let stored = self.inner.len()?;
            if stored != 0 && stored != physical {
                return Err(io::Error::new(
                    ErrorKind::Unsupported,
                    "replace the complete metadata record to change its length",
                ));
            }
        }
        self.inner.set_len(physical)
    }
    fn allocate_range(&self, offset: u64, len: u64) -> io::Result<()> {
        if matches!(self.kind, Kind::Slots) || len == 0 {
            return self.inner.allocate_range(offset, len);
        }
        // A record is always written from its first byte, including any
        // superblock prefix. Extending a live frame would make it unreadable.
        if offset != 0 {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "reserve a whole metadata record from offset zero",
            ));
        }
        let physical = self.physical_len(len)?;
        let stored = self.inner.len()?;
        if stored != 0 && physical > stored {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "cannot extend a live metadata record by reservation",
            ));
        }
        self.inner.allocate_range(0, physical)
    }
    fn punch_hole(&self, offset: u64, len: u64) -> io::Result<()> {
        if matches!(self.kind, Kind::Slots) || len == 0 {
            return self.inner.punch_hole(offset, len);
        }
        offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "hole-punch overflow"))?;
        if offset >= self.len()? {
            return Ok(());
        }
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "cannot punch a hole in a sealed metadata record",
        ))
    }
    fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data()
    }
    fn sync_all(&self) -> io::Result<()> {
        self.inner.sync_all()
    }
    fn owner(&self) -> io::Result<Option<FileOwner>> {
        self.inner.owner()
    }
    fn set_owner(&self, owner: FileOwner) -> io::Result<()> {
        self.inner.set_owner(owner)
    }
}
