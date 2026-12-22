//! Device geometry and slot-size calculation (SPEC §13–14).
//! All arithmetic is checked; invalid or overflowing inputs are errors.

use crate::error::FormatError;
use crate::superblock::MetadataEnvelope;

pub const SLOT_HEADER_SIZE: u32 = 64;

/// The most possible shards a new volume may have (2^18).
///
/// Every shard a volume has written into keeps its data file open while the
/// volume is attached, and the binaries raise their soft `RLIMIT_NOFILE`
/// only to the hard limit, at most 2^20 (systemd's default hard limit is
/// 2^19). A volume with more shards than descriptors accepts writes until
/// its shards fill the table, then fails every write into a new shard with
/// EMFILE and cannot be attached again. This bound is half of systemd's
/// default hard limit, leaving the rest for the journal, the metadata and
/// connections. It applies to creation only: an existing superblock decodes
/// up to the catalog limit ([`crate::catalog::MAX_SHARDS`]).
pub const MAX_CREATION_SHARDS: u64 = 1 << 18;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Geometry {
    pub device_block_size: u32,
    pub crypto_unit_size: u32,
    pub slot_alignment: u32,
    pub max_ciphertext_size: u32,
    pub slot_header_size: u32,
    /// `align_up(slot_header_size + max_ciphertext_size, slot_alignment)`
    pub slot_size: u64,
    pub max_virtual_size: u64,
    pub shard_logical_size: u64,
}

/// Upper bounds for the slot files and fixed-format A/B metadata when every
/// unit in a volume has been allocated. Filesystem metadata, journal and
/// checkpoint headroom, and application temporary space are separate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityPlan {
    pub num_units: u64,
    pub num_shards: u64,
    pub full_slot_span_bytes: u64,
    pub allocation_map_ab_bytes: u64,
    /// The discard maps' A/B bytes: the allocation maps' again under an
    /// envelope with discard maps (they share the encoding), else 0.
    pub discard_map_ab_bytes: u64,
    pub catalog_ab_bytes: u64,
}

fn is_pow2(v: u64) -> bool {
    v != 0 && (v & (v - 1)) == 0
}

fn align_up(v: u64, align: u64) -> Result<u64, FormatError> {
    debug_assert!(is_pow2(align));
    let sum = v
        .checked_add(align - 1)
        .ok_or_else(|| FormatError::Overflow("align_up".to_string()))?;
    Ok(sum & !(align - 1))
}

impl Geometry {
    pub fn compute(
        device_block_size: u32,
        crypto_unit_size: u32,
        slot_alignment: u32,
        max_ciphertext_size: u32,
        max_virtual_size: u64,
        shard_logical_size: u64,
    ) -> Result<Self, FormatError> {
        if !is_pow2(device_block_size as u64) || !(512..=65536).contains(&device_block_size) {
            return Err(FormatError::Invalid(format!(
                "device_block_size {device_block_size} must be a power of two in [512, 65536]"
            )));
        }
        if crypto_unit_size == 0
            || crypto_unit_size < device_block_size
            || !crypto_unit_size.is_multiple_of(device_block_size)
        {
            return Err(FormatError::Invalid(format!(
                "crypto_unit_size {crypto_unit_size} must be a positive multiple of device_block_size {device_block_size}"
            )));
        }
        if !is_pow2(slot_alignment as u64) || slot_alignment < 512 {
            return Err(FormatError::Invalid(format!(
                "slot_alignment {slot_alignment} must be a power of two >= 512"
            )));
        }
        if max_ciphertext_size < crypto_unit_size {
            return Err(FormatError::Invalid(format!(
                "max_ciphertext_size {max_ciphertext_size} < crypto_unit_size {crypto_unit_size}"
            )));
        }
        // One unit's ciphertext is one journal record; the scanner refuses
        // records above its payload bound, so such a volume would accept
        // writes and then be unattachable.
        if max_ciphertext_size > crate::journal::MAX_PAYLOAD {
            return Err(FormatError::Invalid(format!(
                "max_ciphertext_size {max_ciphertext_size} exceeds the journal record bound {} \
                 (crypto_unit_size too large)",
                crate::journal::MAX_PAYLOAD
            )));
        }
        if max_virtual_size == 0 || !max_virtual_size.is_multiple_of(crypto_unit_size as u64) {
            return Err(FormatError::Invalid(format!(
                "max_virtual_size {max_virtual_size} must be a positive multiple of crypto_unit_size"
            )));
        }
        // nbdkit's get_size callback returns a signed 64-bit byte count.
        // Reject an unexportable geometry at creation and superblock decode,
        // before its size could wrap into the callback's error range.
        if max_virtual_size > i64::MAX as u64 {
            return Err(FormatError::Invalid(format!(
                "max_virtual_size {max_virtual_size} exceeds the signed NBD export size limit"
            )));
        }
        // The key canary is encrypted at a reserved unit index that no data
        // unit may reach. Attach refuses such a volume, so refuse it at
        // creation and superblock decode, as for the size limit above.
        let num_units = max_virtual_size / crypto_unit_size as u64;
        if num_units > crate::canary::CANARY_UNIT_INDEX {
            return Err(FormatError::Invalid(format!(
                "max_virtual_size {max_virtual_size} addresses {num_units} units of \
                 {crypto_unit_size} bytes, which reaches the reserved key-canary unit index {}",
                crate::canary::CANARY_UNIT_INDEX
            )));
        }
        if shard_logical_size == 0 || !shard_logical_size.is_multiple_of(crypto_unit_size as u64) {
            return Err(FormatError::Invalid(format!(
                "shard_logical_size {shard_logical_size} must be a positive multiple of crypto_unit_size"
            )));
        }

        let slot_size = align_up(
            SLOT_HEADER_SIZE as u64 + max_ciphertext_size as u64,
            slot_alignment as u64,
        )?;

        let geometry = Self {
            device_block_size,
            crypto_unit_size,
            slot_alignment,
            max_ciphertext_size,
            slot_header_size: SLOT_HEADER_SIZE,
            slot_size,
            max_virtual_size,
            shard_logical_size,
        };

        // A full shard's physical byte size must be representable, and its
        // unit count must fit the allocation map's index space.
        geometry
            .units_per_shard()
            .checked_mul(slot_size)
            .ok_or_else(|| FormatError::Overflow("shard physical size".to_string()))?;
        if geometry.units_per_shard() > u32::MAX as u64 {
            return Err(FormatError::Invalid(format!(
                "units_per_shard {} exceeds the allocation map limit {} (shard_logical_size too \
                 large for crypto_unit_size {crypto_unit_size})",
                geometry.units_per_shard(),
                u32::MAX
            )));
        }
        // A discard map repeats its allocation map's size, so the envelope
        // with discard maps checks every bound any envelope has.
        geometry.capacity_plan(MetadataEnvelope::V3)?;

        Ok(geometry)
    }

    /// Include the outer nonce and tag on each A/B copy. Slot headers
    /// retain their original footprint.
    pub fn sealed_capacity_plan(
        &self,
        envelope: MetadataEnvelope,
    ) -> Result<CapacityPlan, FormatError> {
        let mut plan = self.capacity_plan(envelope)?;
        let pair = 2 * maki_backing::METADATA_OVERHEAD as u64;
        let overflow = || FormatError::Overflow("sealed metadata capacity".into());
        let maps = plan.num_shards.checked_mul(pair).ok_or_else(overflow)?;
        plan.allocation_map_ab_bytes = plan
            .allocation_map_ab_bytes
            .checked_add(maps)
            .ok_or_else(overflow)?;
        if envelope.has_discard_maps() {
            plan.discard_map_ab_bytes = plan.allocation_map_ab_bytes;
        }
        plan.catalog_ab_bytes = plan
            .catalog_ab_bytes
            .checked_add(pair)
            .ok_or_else(overflow)?;
        Ok(plan)
    }

    pub fn num_units(&self) -> u64 {
        self.max_virtual_size / self.crypto_unit_size as u64
    }

    pub fn units_per_shard(&self) -> u64 {
        self.shard_logical_size / self.crypto_unit_size as u64
    }

    pub fn num_shards(&self) -> u64 {
        self.num_units().div_ceil(self.units_per_shard())
    }

    /// The plan of a volume of this geometry under `envelope`.
    pub fn capacity_plan(&self, envelope: MetadataEnvelope) -> Result<CapacityPlan, FormatError> {
        let num_units = self.num_units();
        let num_shards = self.num_shards();
        if num_shards > crate::catalog::MAX_SHARDS {
            return Err(FormatError::Invalid(format!(
                "num_shards {num_shards} exceeds the shard catalog limit {}",
                crate::catalog::MAX_SHARDS
            )));
        }

        let shard_slot_bytes = self
            .units_per_shard()
            .checked_mul(self.slot_size)
            .ok_or_else(|| FormatError::Overflow("shard physical size".to_string()))?;
        let full_slot_span_bytes = num_shards
            .checked_mul(shard_slot_bytes)
            .ok_or_else(|| FormatError::Overflow("full slot span".to_string()))?;

        let allocation_copy_bytes = crate::allocation::ENCODED_FIXED_BYTES
            .checked_add(self.units_per_shard().div_ceil(8))
            .ok_or_else(|| FormatError::Overflow("allocation map size".to_string()))?;
        let allocation_map_ab_bytes = num_shards
            .checked_mul(2)
            .and_then(|copies| copies.checked_mul(allocation_copy_bytes))
            .ok_or_else(|| FormatError::Overflow("allocation map A/B bytes".to_string()))?;
        let discard_map_ab_bytes = if envelope.has_discard_maps() {
            allocation_map_ab_bytes
        } else {
            0
        };

        let catalog_copy_bytes = num_shards
            .checked_mul(8)
            .and_then(|entries| entries.checked_add(crate::catalog::ENCODED_FIXED_BYTES))
            .ok_or_else(|| FormatError::Overflow("shard catalog size".to_string()))?;
        let catalog_ab_bytes = catalog_copy_bytes
            .checked_mul(2)
            .ok_or_else(|| FormatError::Overflow("shard catalog A/B bytes".to_string()))?;

        Ok(CapacityPlan {
            num_units,
            num_shards,
            full_slot_span_bytes,
            allocation_map_ab_bytes,
            discard_map_ab_bytes,
            catalog_ab_bytes,
        })
    }

    /// Refuse a geometry a new volume may not have: more possible shards
    /// than [`MAX_CREATION_SHARDS`]. [`Geometry::compute`] does not, so an
    /// existing volume's superblock still decodes.
    pub fn check_creatable(&self) -> Result<(), FormatError> {
        let num_shards = self.num_shards();
        if num_shards > MAX_CREATION_SHARDS {
            return Err(FormatError::Invalid(format!(
                "num_shards {num_shards} exceeds the limit {MAX_CREATION_SHARDS} for a new \
                 volume: every shard written keeps an open file descriptor while the volume \
                 is attached; raise shard_logical_size to at least {} bytes",
                self.min_creatable_shard_size()
            )));
        }
        Ok(())
    }

    /// The smallest `shard_logical_size` that keeps this volume within
    /// [`MAX_CREATION_SHARDS`] shards.
    fn min_creatable_shard_size(&self) -> u64 {
        let unit = u64::from(self.crypto_unit_size);
        self.num_units()
            .div_ceil(MAX_CREATION_SHARDS)
            .saturating_mul(unit)
    }

    /// (shard index, unit index within the shard)
    pub fn shard_of_unit(&self, unit: u64) -> (u64, u64) {
        let per = self.units_per_shard();
        (unit / per, unit % per)
    }

    /// Byte offset of a slot within its shard data file.
    pub fn slot_offset(&self, index_in_shard: u64) -> u64 {
        index_in_shard * self.slot_size
    }
}
