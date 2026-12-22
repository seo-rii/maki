//! Local authenticated encryption of backing metadata. The v1 frame is
//! `nonce[12] || ciphertext || tag[16]`. The scope, path and byte offset
//! are implicit and must match on read.

use std::io;

use aes_gcm_siv::aead::{AeadInPlace, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Nonce, Tag};
use maki_backing::{MetadataCipher, METADATA_OVERHEAD};
use maki_crypto::{secret::ScratchPool, CryptoError, SecretBox, SecretBuffer};
use rand::{rngs::OsRng, TryRngCore};
use ring::hkdf::{Salt, HKDF_SHA256};
use uuid::Uuid;

const FORMAT: &[u8] = b"maki-metadata-v1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const _: () = assert!(METADATA_OVERHEAD == NONCE_LEN + TAG_LEN);

/// One metadata scope's expanded AES key, erased on drop.
pub struct MetadataKey {
    cipher: SecretBox<Aes256GcmSiv>,
    headers: ScratchPool,
}

impl MetadataKey {
    /// The superblock must open before its UUID is available. It has a
    /// dedicated HKDF label. Every subsequent record uses the authenticated
    /// UUID from that superblock as part of its key derivation.
    pub fn new(key: &SecretBuffer, volume: Option<Uuid>) -> Result<Self, CryptoError> {
        if !matches!(key.len(), 32 | 64) || crate::is_all_zero(key.expose()) {
            return Err(CryptoError::ProviderFatal(
                "metadata encryption requires a nonzero 32- or 64-byte key".into(),
            ));
        }
        let info: [&[u8]; 2] = match &volume {
            None => [b"superblock", b""],
            Some(id) => [b"volume", id.as_bytes()],
        };
        let prk = SecretBox::new(Salt::new(HKDF_SHA256, FORMAT).extract(key.expose()));
        let mut derived = SecretBuffer::zeroed(32);
        prk.expand(&info, HKDF_SHA256)
            .and_then(|okm| okm.fill(derived.expose_mut()))
            .map_err(|_| CryptoError::ProviderFatal("metadata key derivation failed".into()))?;
        let cipher = Aes256GcmSiv::new_from_slice(derived.expose())
            .map_err(|_| CryptoError::ProviderFatal("metadata cipher init failed".into()))?;
        Ok(Self {
            cipher: SecretBox::new(cipher),
            headers: ScratchPool::new(64 + METADATA_OVERHEAD),
        })
    }

    // Keep the frequent slot and journal operations off the page-lock path.
    // Larger records, such as allocation maps, use the result buffer itself.
    fn transform(
        &self,
        len: usize,
        operation: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        if len <= self.headers.buffer_len() {
            let mut scratch = self.headers.take();
            let bytes = &mut scratch.expose_mut()[..len];
            operation(bytes)?;
            return Ok(bytes.to_vec());
        }
        let mut bytes = SecretBuffer::zeroed(len);
        operation(bytes.expose_mut())?;
        Ok(bytes.into_vec())
    }
}

fn aad(path: &str, offset: u64) -> Vec<u8> {
    [FORMAT, &offset.to_le_bytes(), path.as_bytes()].concat()
}

impl MetadataCipher for MetadataKey {
    fn seal(&self, path: &str, offset: u64, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        self.transform(plaintext.len() + METADATA_OVERHEAD, |frame| {
            let (nonce, rest) = frame.split_at_mut(NONCE_LEN);
            OsRng
                .try_fill_bytes(nonce)
                .map_err(|_| io::Error::other("metadata nonce generation failed"))?;
            let (body, tag) = rest.split_at_mut(plaintext.len());
            body.copy_from_slice(plaintext);
            let mac = self
                .cipher
                .encrypt_in_place_detached(Nonce::from_slice(nonce), &aad(path, offset), body)
                .map_err(|_| io::Error::other("metadata encryption failed"))?;
            tag.copy_from_slice(&mac);
            Ok(())
        })
    }

    fn unseal(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<Vec<u8>> {
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "metadata authentication failed");
        if bytes.len() < METADATA_OVERHEAD {
            return Err(invalid());
        }
        let (nonce, rest) = bytes.split_at(NONCE_LEN);
        let (body, tag) = rest.split_at(rest.len() - TAG_LEN);
        self.transform(body.len(), |clear| {
            clear.copy_from_slice(body);
            self.cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(nonce),
                    &aad(path, offset),
                    clear,
                    Tag::from_slice(tag),
                )
                .map_err(|_| invalid())
        })
    }
}
