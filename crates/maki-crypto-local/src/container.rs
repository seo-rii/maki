//! Keys and page encryption of a container backing (container format v1).
//!
//! The container shares its secret with sealed metadata, but not a key: the
//! HKDF salt names this format, and the info separates the root page's key
//! from the key of every other page, which also binds the container's
//! identity. A page is `nonce[12] || ciphertext || tag[16]`, encrypted in
//! place, with its position authenticated.

use std::io;
use std::sync::Arc;

use aes_gcm_siv::aead::{AeadInPlace, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Nonce, Tag};
use maki_backing::{ContainerKeys, PageCipher, PAGE_CIPHER_OVERHEAD};
use maki_crypto::{CryptoError, SecretBox, SecretBuffer};
use rand::{rngs::OsRng, TryRngCore};
use ring::hkdf::{Prk, Salt, HKDF_SHA256};

const FORMAT: &[u8] = b"maki-container-v1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const _: () = assert!(PAGE_CIPHER_OVERHEAD == NONCE_LEN + TAG_LEN);

/// The keys derived from one container secret, erased on drop.
pub struct LocalContainerKeys {
    prk: SecretBox<Prk>,
}

impl LocalContainerKeys {
    /// `key` is the volume's metadata key: 32 or 64 bytes, not all zero.
    pub fn new(key: &SecretBuffer) -> Result<Self, CryptoError> {
        if !matches!(key.len(), 32 | 64) || crate::is_all_zero(key.expose()) {
            return Err(CryptoError::ProviderFatal(
                "container encryption requires a nonzero 32- or 64-byte key".into(),
            ));
        }
        Ok(Self {
            prk: SecretBox::new(Salt::new(HKDF_SHA256, FORMAT).extract(key.expose())),
        })
    }

    fn derive(&self, info: &[&[u8]]) -> io::Result<Arc<dyn PageCipher>> {
        let mut derived = SecretBuffer::zeroed(32);
        self.prk
            .expand(info, HKDF_SHA256)
            .and_then(|okm| okm.fill(derived.expose_mut()))
            .map_err(|_| io::Error::other("container key derivation failed"))?;
        let cipher = Aes256GcmSiv::new_from_slice(derived.expose())
            .map_err(|_| io::Error::other("container cipher init failed"))?;
        Ok(Arc::new(PageKey(SecretBox::new(cipher))))
    }
}

impl ContainerKeys for LocalContainerKeys {
    fn root(&self) -> io::Result<Arc<dyn PageCipher>> {
        self.derive(&[b"root"])
    }

    fn pages(&self, container: &[u8; 16]) -> io::Result<Arc<dyn PageCipher>> {
        self.derive(&[b"pages", container])
    }
}

/// One expanded AES key.
struct PageKey(SecretBox<Aes256GcmSiv>);

fn aad(position: u64) -> [u8; FORMAT.len() + 8] {
    let mut aad = [0; FORMAT.len() + 8];
    aad[..FORMAT.len()].copy_from_slice(FORMAT);
    aad[FORMAT.len()..].copy_from_slice(&position.to_le_bytes());
    aad
}

/// The nonce, content and tag of a page.
fn parts(page: &mut [u8]) -> io::Result<(&mut [u8], &mut [u8], &mut [u8])> {
    if page.len() < PAGE_CIPHER_OVERHEAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "container page is shorter than its framing",
        ));
    }
    let (nonce, rest) = page.split_at_mut(NONCE_LEN);
    let (content, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
    Ok((nonce, content, tag))
}

impl PageCipher for PageKey {
    fn seal(&self, position: u64, page: &mut [u8]) -> io::Result<()> {
        let (nonce, content, tag) = parts(page)?;
        OsRng
            .try_fill_bytes(nonce)
            .map_err(|_| io::Error::other("container nonce generation failed"))?;
        let mac = self
            .0
            .encrypt_in_place_detached(Nonce::from_slice(nonce), &aad(position), content)
            .map_err(|_| io::Error::other("container page encryption failed"))?;
        tag.copy_from_slice(&mac);
        Ok(())
    }

    fn open(&self, position: u64, page: &mut [u8]) -> io::Result<()> {
        let (nonce, content, tag) = parts(page)?;
        self.0
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                &aad(position),
                content,
                Tag::from_slice(tag),
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "container page authentication failed",
                )
            })
    }
}
