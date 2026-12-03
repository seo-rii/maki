//! AES-256-GCM-SIV provider (SPEC §17).
//!
//! Ciphertext layout: `nonce[12] ‖ aead_ciphertext(pt) ‖ tag[16]` (28 bytes
//! overhead). AAD binds volume UUID, crypto unit index, format version, and
//! crypto compatibility ID, so ciphertext relocated to another unit, volume,
//! or profile fails authentication.
//!
//! Plaintext only ever exists inside a [`SecretBuffer`] (R4-002): encryption
//! copies the input into a guarded buffer and encrypts it in place, and
//! decryption copies the ciphertext body into a guarded buffer and decrypts
//! it in place. The allocating `Aead` API would instead produce plaintext in
//! an ordinary, unlocked `Vec` and wrap it afterwards. The cipher object, with
//! its expanded AES key schedule, lives in a [`SecretBox`]: page-locked under
//! `secure-buffers` and zeroized on drop by the box itself.

use aes_gcm_siv::aead::{AeadInPlace, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Nonce, Tag};
use async_trait::async_trait;
use rand::RngCore;

use maki_crypto::{
    secret::ScratchPool, BatchCapability, Capability, CiphertextUnit, CryptoCapabilities,
    CryptoContext, CryptoError, CryptoProvider, PlaintextUnit, SecretBox, SecretBuffer,
};

use crate::keysource::KeySource;

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
pub const GCM_SIV_OVERHEAD: u32 = (NONCE_LEN + TAG_LEN) as u32;

pub struct AesGcmSivProvider {
    cipher: SecretBox<Aes256GcmSiv>,
    /// Page-locked frames encryption works in, reused across units.
    frames: ScratchPool,
    unit_size: u32,
    max_ciphertext_size: u32,
    compatibility_id: String,
    key_name: String,
}

impl std::fmt::Debug for AesGcmSivProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AesGcmSivProvider")
            .field("unit_size", &self.unit_size)
            .field("compatibility_id", &self.compatibility_id)
            .field("key_name", &self.key_name)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl AesGcmSivProvider {
    /// Rejects unit sizes whose nonce, ciphertext, and tag length cannot be
    /// represented by [`CryptoCapabilities::max_ciphertext_size`].
    pub fn new(
        keys: &dyn KeySource,
        key_name: &str,
        unit_size: u32,
        compatibility_id: &str,
    ) -> Result<Self, CryptoError> {
        let max_ciphertext_size = unit_size.checked_add(GCM_SIV_OVERHEAD).ok_or_else(|| {
            CryptoError::ProviderFatal(
                "AES-256-GCM-SIV ciphertext size exceeds u32::MAX".to_string(),
            )
        })?;
        let key = keys.load(key_name)?;
        if key.len() != 32 {
            return Err(CryptoError::ProviderFatal(format!(
                "AES-256-GCM-SIV key {key_name:?} has wrong length {} (need 32 bytes)",
                key.len()
            )));
        }
        if crate::is_all_zero(key.expose()) {
            return Err(CryptoError::ProviderFatal(format!(
                "AES-256-GCM-SIV key {key_name:?} is all zero bytes, a placeholder rather \
                 than a key; write 32 random bytes into it"
            )));
        }
        let cipher = SecretBox::new(
            Aes256GcmSiv::new_from_slice(key.expose())
                .map_err(|_| CryptoError::ProviderFatal("cipher init failed".to_string()))?,
        );
        Ok(Self {
            cipher,
            frames: ScratchPool::new(max_ciphertext_size as usize),
            unit_size,
            max_ciphertext_size,
            compatibility_id: compatibility_id.to_string(),
            key_name: key_name.to_string(),
        })
    }

    /// Whether the cipher object (the expanded key schedule) is pinned in
    /// RAM: true only when `secure-buffers` locking was on at construction
    /// and the lock succeeded.
    pub fn key_schedule_locked(&self) -> bool {
        self.cipher.is_page_locked()
    }

    /// The volume, version and profile are shared by every item in the batch.
    /// Initialize the buffer at the first valid unit, then replace only its index.
    fn aad_for_unit<'a>(
        context: &CryptoContext,
        unit_index: u64,
        aad: &'a mut Vec<u8>,
    ) -> &'a [u8] {
        if aad.is_empty() {
            aad.reserve_exact(16 + 8 + 4 + context.crypto_compatibility_id.len());
            aad.extend_from_slice(context.volume_uuid.as_bytes());
            aad.extend_from_slice(&unit_index.to_le_bytes());
            aad.extend_from_slice(&context.format_version.to_le_bytes());
            aad.extend_from_slice(context.crypto_compatibility_id.as_bytes());
        } else {
            aad[16..24].copy_from_slice(&unit_index.to_le_bytes());
        }
        aad
    }

    fn check_context(&self, context: &CryptoContext) -> Result<(), CryptoError> {
        if context.crypto_compatibility_id != self.compatibility_id {
            return Err(CryptoError::UnsupportedContext(
                maki_crypto::ContextField::CompatibilityId,
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl CryptoProvider for AesGcmSivProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        Ok(CryptoCapabilities {
            provider_id: "local-aes-256-gcm-siv".to_string(),
            crypto_compatibility_id: self.compatibility_id.clone(),
            supported_plaintext_sizes: vec![self.unit_size],
            max_ciphertext_size: self.max_ciphertext_size,
            stateless: true,
            retry_safe: true,
            batch: BatchCapability {
                supported: true,
                max_items: 4096,
                max_bytes: (64 << 20).max(u64::from(self.unit_size)),
            },
            integrity: Capability::Verified,
            context_binding: Capability::Verified,
            replay_protection: Capability::Absent,
        })
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        self.check_context(context)?;
        let mut out = Vec::with_capacity(items.len());
        let mut batch_aad = Vec::new();
        let mut rng = rand::rng();
        for item in items {
            let pt = item.data.expose();
            if pt.len() != self.unit_size as usize {
                return Err(CryptoError::NonRetryableRequest(format!(
                    "unsupported plaintext size {}",
                    pt.len()
                )));
            }
            let mut nonce = [0u8; NONCE_LEN];
            rng.fill_bytes(&mut nonce);
            let aad = Self::aad_for_unit(context, item.unit_index, &mut batch_aad);
            // Build the frame in a guarded working buffer before copying
            // plaintext into its body, and copy out only the ciphertext. The
            // working buffer is erased and kept for the next unit, so a warm
            // provider locks and unlocks no pages per unit.
            let mut frame = self.frames.take();
            let (nonce_field, rest) = frame.expose_mut().split_at_mut(NONCE_LEN);
            nonce_field.copy_from_slice(&nonce);
            let (body, tag_field) = rest.split_at_mut(pt.len());
            body.copy_from_slice(pt);
            let tag = self
                .cipher
                .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, body)
                .map_err(|_| CryptoError::ProviderFatal("AEAD encryption failed".to_string()))?;
            tag_field.copy_from_slice(&tag);
            out.push(CiphertextUnit {
                unit_index: item.unit_index,
                data: frame.expose().to_vec(),
            });
        }
        Ok(out)
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.check_context(context)?;
        let mut out = Vec::with_capacity(items.len());
        let mut batch_aad = Vec::new();
        for item in items {
            if item.data.len() < NONCE_LEN + TAG_LEN {
                return Err(CryptoError::Integrity("ciphertext too short".to_string()));
            }
            let (nonce, body) = item.data.split_at(NONCE_LEN);
            let (ciphertext, tag) = body.split_at(body.len() - TAG_LEN);
            // The length is fixed by the layout, so refuse a wrong size
            // before allocating or touching the key.
            if ciphertext.len() != self.unit_size as usize {
                return Err(CryptoError::Integrity(
                    "decrypted length mismatch".to_string(),
                ));
            }
            let aad = Self::aad_for_unit(context, item.unit_index, &mut batch_aad);
            // Plaintext is produced inside a buffer that was guarded before
            // decryption started; on failure the cipher re-encrypts the
            // buffer and the buffer is zeroized when dropped here.
            let mut pt = SecretBuffer::from_slice(ciphertext);
            self.cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(nonce),
                    aad,
                    pt.expose_mut(),
                    Tag::from_slice(tag),
                )
                // Never include any data in the message: authentication
                // failure yields no information.
                .map_err(|_| CryptoError::Integrity("AEAD authentication failed".to_string()))?;
            out.push(PlaintextUnit {
                unit_index: item.unit_index,
                data: pt,
            });
        }
        Ok(out)
    }
}
