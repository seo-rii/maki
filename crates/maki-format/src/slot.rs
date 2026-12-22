//! Ciphertext slot header (SPEC §14). Fixed 64 bytes, CRC-protected.

use maki_backing::{BackingFile, METADATA_OVERHEAD};

use crate::codec::{Reader, Writer};
use crate::error::FormatError;

pub const SLOT_HEADER_SIZE: u32 = crate::geometry::SLOT_HEADER_SIZE;
pub const SLOT_MAGIC: &[u8; 8] = b"MAKISLT1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotHeader {
    pub unit_index: u64,
    pub write_sequence: u64,
    pub ciphertext_len: u32,
    pub flags: u32,
    pub ciphertext_crc: u32,
}

// The first 36 bytes include every live field. The outer tag and nonce
// occupy the old reserved bytes and CRC, leaving slots and alignment intact.
const LIVE: usize = SLOT_HEADER_SIZE as usize - METADATA_OVERHEAD;
const _: () = assert!(LIVE == 36);

impl SlotHeader {
    /// Write the canonical header at its final shard offset. A sparse hole
    /// never passes through this encoder.
    pub fn write_at(
        file: &dyn BackingFile,
        offset: u64,
        header: &[u8; SLOT_HEADER_SIZE as usize],
    ) -> Result<(), FormatError> {
        if let Some((cipher, path)) = file.slot_cipher() {
            let frame = cipher.seal(path, offset, &header[..LIVE])?;
            if frame.len() != header.len() {
                return Err(FormatError::Invalid(
                    "wrong sealed slot header length".into(),
                ));
            }
            file.write_at(offset, &frame)?;
        } else {
            file.write_at(offset, header)?;
        }
        Ok(())
    }

    /// Authenticate a physical header before using its index, sequence or
    /// length. A failed check remains a damaged header for the slot probe.
    pub fn decode_at(
        file: &dyn BackingFile,
        offset: u64,
        data: &[u8],
    ) -> Result<Self, FormatError> {
        let Some((cipher, path)) = file.slot_cipher() else {
            return Self::decode(data);
        };
        if data.len() != SLOT_HEADER_SIZE as usize {
            return Err(FormatError::Invalid(
                "wrong sealed slot header length".into(),
            ));
        }
        let live = cipher.unseal(path, offset, data)?;
        if live.len() != LIVE {
            return Err(FormatError::Invalid("wrong slot plaintext length".into()));
        }
        Self::decode_fields(&live)
    }

    /// Encode a header whose write sequence is known to be positive.
    ///
    /// # Panics
    /// Panics on a zero write sequence. Use `try_encode` for unvalidated input.
    pub fn encode(&self) -> [u8; SLOT_HEADER_SIZE as usize] {
        self.try_encode().expect("validated slot write sequence")
    }

    pub fn try_encode(&self) -> Result<[u8; SLOT_HEADER_SIZE as usize], FormatError> {
        if self.write_sequence == 0 {
            return Err(FormatError::Invalid(
                "slot write sequence must be positive".into(),
            ));
        }
        let mut w = Writer::new();
        w.bytes(SLOT_MAGIC)
            .u64(self.unit_index)
            .u64(self.write_sequence)
            .u32(self.ciphertext_len)
            .u32(self.flags)
            .u32(self.ciphertext_crc)
            .bytes(&[0u8; 24]); // reserved
        let out = w.finish_with_crc();
        Ok(out.try_into().expect("slot header is 64 bytes"))
    }

    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        if data.len() < SLOT_HEADER_SIZE as usize {
            return Err(FormatError::Truncated(format!(
                "slot header: {} < {SLOT_HEADER_SIZE}",
                data.len()
            )));
        }
        let data = &data[..SLOT_HEADER_SIZE as usize];
        if &data[0..8] != SLOT_MAGIC {
            return Err(FormatError::BadMagic("slot header".to_string()));
        }
        let payload = crate::codec::strip_verify_crc(data, "slot header")?;
        Self::decode_fields(payload)
    }

    fn decode_fields(payload: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(payload);
        if r.take(8)? != SLOT_MAGIC {
            return Err(FormatError::BadMagic("slot header".to_string()));
        }
        let unit_index = r.u64()?;
        let write_sequence = r.u64()?;
        if write_sequence == 0 {
            return Err(FormatError::Invalid(
                "slot write sequence must be positive".into(),
            ));
        }
        let ciphertext_len = r.u32()?;
        let flags = r.u32()?;
        let ciphertext_crc = r.u32()?;
        // `flags` (always 0 so far) and the reserved bytes are not checked:
        // nothing interprets them, and refusing them could make a slot an
        // earlier writer produced unreadable (`review_codec_canonical.rs`).
        Ok(Self {
            unit_index,
            write_sequence,
            ciphertext_len,
            flags,
            ciphertext_crc,
        })
    }
}
