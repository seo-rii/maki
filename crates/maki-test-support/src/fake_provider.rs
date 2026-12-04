//! `FakeCryptoProvider` — deterministic crypto fake (SPEC §42).
//!
//! Ciphertext layout: `MAGIC(4) || crc32(plaintext)(4) || plaintext ⊕ keystream || pad`.
//! The pad fills every ciphertext to `unit_size + overhead` bytes, or, with
//! [`FakeCryptoProvider::with_variable_ciphertext`], to a length the seed,
//! the unit and its content choose, as a provider that returns shorter
//! ciphertext than its maximum does.
//! The keystream is seeded from the provider key and (when context binding is
//! enabled) the volume UUID, compatibility ID and unit index — so ciphertext
//! moved to another unit or volume fails integrity, like a real bound AEAD.
//! Fixed-length padding is zero; variable-length padding is keystream.
//! With integrity disabled neither the magic, the
//! CRC nor the padding is checked: like an unauthenticated cipher, any
//! ciphertext of the right length decrypts.
//!
//! Injection points: queued errors, per-call latency via a `Clock`, and
//! deliberate contract misbehavior (reorder / drop / duplicate / oversize)
//! used to test the caller-side batch validator.

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use rand::RngCore;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

use maki_crypto::clock::Clock;
use maki_crypto::{
    BatchCapability, Capability, CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError,
    CryptoProvider, PlaintextUnit, SecretBuffer,
};

const MAGIC: &[u8; 4] = b"MKF1";

/// Deliberate provider-contract violations, for validator tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Misbehavior {
    /// Swap the first two results.
    ReorderResults,
    /// Drop the last result.
    DropLastItem,
    /// Duplicate the first result.
    DuplicateFirstItem,
    /// Return ciphertext larger than max_ciphertext_size.
    OversizeCiphertext,
    /// Return results with a wrong unit_index.
    MismatchedIndex,
}

pub struct FakeCryptoProvider {
    unit_size: u32,
    overhead: u32,
    context_binding: bool,
    key_seed: u64,
    compat_id: String,
    integrity_check: bool,
    /// Seed of the per-unit ciphertext length, when it varies.
    variable_ciphertext: Option<u64>,
    max_batch_items: u32,
    max_batch_bytes: u64,
    fail_queue: Mutex<VecDeque<CryptoError>>,
    latency: Mutex<Option<(Arc<dyn Clock>, Duration)>>,
    misbehavior: Mutex<Option<Misbehavior>>,
    encrypt_calls: AtomicUsize,
    decrypt_calls: AtomicUsize,
    current_calls: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
}

/// RAII guard tracking concurrent provider calls.
struct ConcurrencyGuard {
    current: Arc<AtomicUsize>,
}

impl ConcurrencyGuard {
    fn enter(current: &Arc<AtomicUsize>, max: &Arc<AtomicUsize>) -> Self {
        let now = current.fetch_add(1, Ordering::SeqCst) + 1;
        max.fetch_max(now, Ordering::SeqCst);
        Self {
            current: current.clone(),
        }
    }
}

impl Drop for ConcurrencyGuard {
    fn drop(&mut self) {
        self.current.fetch_sub(1, Ordering::SeqCst);
    }
}

impl FakeCryptoProvider {
    pub fn new(unit_size: u32) -> Self {
        Self {
            unit_size,
            overhead: 8,
            context_binding: true,
            key_seed: 0x6d616b69,
            compat_id: "test-profile-v1".to_string(),
            integrity_check: true,
            variable_ciphertext: None,
            max_batch_items: 128,
            max_batch_bytes: 1 << 20,
            fail_queue: Mutex::new(VecDeque::new()),
            latency: Mutex::new(None),
            misbehavior: Mutex::new(None),
            encrypt_calls: AtomicUsize::new(0),
            decrypt_calls: AtomicUsize::new(0),
            current_calls: Arc::new(AtomicUsize::new(0)),
            max_concurrent: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Highest number of overlapping encrypt/decrypt calls observed.
    pub fn max_concurrent_calls(&self) -> usize {
        self.max_concurrent.load(Ordering::SeqCst)
    }

    pub fn with_key(mut self, key_seed: u64) -> Self {
        self.key_seed = key_seed;
        self
    }

    pub fn with_compat_id(mut self, id: &str) -> Self {
        self.compat_id = id.to_string();
        self
    }

    pub fn with_overhead(mut self, overhead: u32) -> Self {
        assert!(overhead >= 8);
        self.overhead = overhead;
        self
    }

    /// Disable the decrypt-side checks (magic, CRC and padding): like an
    /// unauthenticated cipher (XTS), every ciphertext of the right length
    /// decrypts, so a wrong key or a zeroed, overwritten or damaged unit
    /// yields garbage plaintext without an error. Only a wrong length is
    /// still refused (`Integrity`), as XTS does. `integrity` is reported
    /// `Absent`.
    pub fn with_integrity_check(mut self, on: bool) -> Self {
        self.integrity_check = on;
        self
    }

    /// Return ciphertext of varying length: each unit's pad is between none
    /// and `overhead - 8` bytes (filled from the keystream), chosen by
    /// `seed`, the unit index and the plaintext's CRC, so the same write
    /// gives the same ciphertext again and a rewrite of a unit usually
    /// another length. The maximum it reports stays `unit_size + overhead`;
    /// give it room with [`with_overhead`](Self::with_overhead), or every
    /// length is the same.
    ///
    /// Decrypt accepts the lengths in that range only. With integrity on it
    /// also refuses a ciphertext whose length is not the one its CRC and
    /// unit chose, so a caller that stores or reads back the wrong length
    /// is caught rather than served the prefix; with integrity off, like an
    /// unauthenticated cipher, any length in the range decrypts.
    pub fn with_variable_ciphertext(mut self, seed: u64) -> Self {
        self.variable_ciphertext = Some(seed);
        self
    }

    pub fn with_context_binding(mut self, on: bool) -> Self {
        self.context_binding = on;
        self
    }

    /// Declare (and enforce, as a vendor endpoint would) the batch limits:
    /// a larger batch is refused with `NonRetryableRequest`.
    pub fn with_max_batch(mut self, items: u32, bytes: u64) -> Self {
        self.max_batch_items = items;
        self.max_batch_bytes = bytes;
        self
    }

    /// Queue errors returned (one per call) before real work resumes.
    pub fn fail_next(&self, errors: impl IntoIterator<Item = CryptoError>) {
        self.fail_queue.lock().extend(errors);
    }

    pub fn queued_failures(&self) -> usize {
        self.fail_queue.lock().len()
    }

    pub fn set_latency(&self, clock: Arc<dyn Clock>, d: Duration) {
        *self.latency.lock() = Some((clock, d));
    }

    pub fn set_misbehavior(&self, m: Option<Misbehavior>) {
        *self.misbehavior.lock() = m;
    }

    pub fn encrypt_calls(&self) -> usize {
        self.encrypt_calls.load(Ordering::SeqCst)
    }

    pub fn decrypt_calls(&self) -> usize {
        self.decrypt_calls.load(Ordering::SeqCst)
    }

    fn keystream(&self, context: &CryptoContext, unit_index: u64, len: usize) -> Vec<u8> {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.key_seed.hash(&mut hasher);
        if self.context_binding {
            context.volume_uuid.hash(&mut hasher);
            context.format_version.hash(&mut hasher);
            context.crypto_compatibility_id.hash(&mut hasher);
            unit_index.hash(&mut hasher);
        }
        let mut rng = ChaCha8Rng::seed_from_u64(hasher.finish());
        let mut out = vec![0u8; len];
        rng.fill_bytes(&mut out);
        out
    }

    fn ciphertext_size(&self) -> Result<u32, CryptoError> {
        self.unit_size.checked_add(self.overhead).ok_or_else(|| {
            CryptoError::ProviderFatal("fake provider ciphertext size exceeds u32".into())
        })
    }

    /// The length of the ciphertext of `unit_index` whose plaintext has
    /// `crc`: the maximum, or with variable ciphertext a length between the
    /// framed unit and the maximum.
    fn ciphertext_len(&self, unit_index: u64, crc: u32) -> Result<usize, CryptoError> {
        let max = self.ciphertext_size()? as usize;
        let Some(seed) = self.variable_ciphertext else {
            return Ok(max);
        };
        let min = 8 + self.unit_size as usize;
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (seed, unit_index, crc).hash(&mut hasher);
        Ok(min + (hasher.finish() % (max - min + 1) as u64) as usize)
    }

    /// Checks every call makes before doing work. `plaintext_bytes` is what
    /// the batch carries against `batch.max_bytes`: the plaintext sent for
    /// an encrypt, one unit of plaintext per item for a decrypt (the
    /// dispatcher sizes decrypt chunks the same way).
    async fn common(
        &self,
        context: &CryptoContext,
        items: usize,
        plaintext_bytes: u64,
    ) -> Result<(), CryptoError> {
        let latency = { self.latency.lock().clone() };
        if let Some((clock, d)) = latency {
            clock.sleep(d).await;
        }
        if let Some(err) = self.fail_queue.lock().pop_front() {
            return Err(err);
        }
        if context.crypto_compatibility_id != self.compat_id {
            return Err(CryptoError::UnsupportedContext(
                maki_crypto::ContextField::CompatibilityId,
            ));
        }
        if items as u32 > self.max_batch_items {
            return Err(CryptoError::NonRetryableRequest(format!(
                "batch of {items} exceeds max_items {}",
                self.max_batch_items
            )));
        }
        if plaintext_bytes > self.max_batch_bytes {
            return Err(CryptoError::NonRetryableRequest(format!(
                "batch of {plaintext_bytes} plaintext bytes exceeds max_bytes {}",
                self.max_batch_bytes
            )));
        }
        Ok(())
    }

    fn alter_batch<T>(
        mut out: Vec<T>,
        fault: Option<Misbehavior>,
        duplicate: impl FnOnce(&T) -> T,
        index: impl FnOnce(&mut T) -> &mut u64,
    ) -> Vec<T> {
        match fault {
            Some(Misbehavior::ReorderResults) if out.len() >= 2 => out.swap(0, 1),
            Some(Misbehavior::DropLastItem) => {
                out.pop();
            }
            Some(Misbehavior::DuplicateFirstItem) => {
                if let Some(first) = out.first() {
                    out.push(duplicate(first));
                }
            }
            Some(Misbehavior::MismatchedIndex) => {
                if let Some(first) = out.first_mut() {
                    let value = index(first);
                    *value = value.wrapping_add(1_000_000);
                }
            }
            _ => (),
        }
        out
    }
}

#[async_trait]
impl CryptoProvider for FakeCryptoProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        Ok(CryptoCapabilities {
            provider_id: "fake".to_string(),
            crypto_compatibility_id: self.compat_id.clone(),
            supported_plaintext_sizes: vec![self.unit_size],
            max_ciphertext_size: self.ciphertext_size()?,
            stateless: true,
            retry_safe: true,
            batch: BatchCapability {
                supported: true,
                max_items: self.max_batch_items,
                max_bytes: self.max_batch_bytes,
            },
            integrity: if self.integrity_check {
                Capability::Contractual
            } else {
                Capability::Absent
            },
            context_binding: if self.context_binding {
                Capability::Contractual
            } else {
                Capability::Absent
            },
            replay_protection: Capability::Absent,
        })
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        let _guard = ConcurrencyGuard::enter(&self.current_calls, &self.max_concurrent);
        self.encrypt_calls.fetch_add(1, Ordering::SeqCst);
        let plaintext_bytes = items
            .iter()
            .fold(0u64, |sum, item| sum.saturating_add(item.data.len() as u64));
        self.common(context, items.len(), plaintext_bytes).await?;
        // An unrepresentable geometry fails the call even with no item.
        self.ciphertext_size()?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let pt = item.data.expose();
            if pt.len() != self.unit_size as usize {
                return Err(CryptoError::NonRetryableRequest(format!(
                    "unsupported plaintext size {}",
                    pt.len()
                )));
            }
            let crc = crc32fast::hash(pt);
            let len = self.ciphertext_len(item.unit_index, crc)?;
            let mut data = Vec::with_capacity(len);
            data.extend_from_slice(MAGIC);
            data.extend_from_slice(&crc.to_le_bytes());
            if self.variable_ciphertext.is_some() {
                // The pad is keystream, not zeros: a shorter rewrite leaves
                // bytes of the longer one behind it in a slot.
                let ks = self.keystream(context, item.unit_index, len - 8);
                data.extend(pt.iter().zip(ks.iter()).map(|(p, k)| p ^ k));
                data.extend_from_slice(&ks[pt.len()..]);
            } else {
                let ks = self.keystream(context, item.unit_index, pt.len());
                data.extend(pt.iter().zip(ks.iter()).map(|(p, k)| p ^ k));
                data.resize(len, 0);
            }
            out.push(CiphertextUnit {
                unit_index: item.unit_index,
                data,
            });
        }
        let fault = *self.misbehavior.lock();
        if fault == Some(Misbehavior::OversizeCiphertext) {
            if let Some(first) = out.first_mut() {
                first
                    .data
                    .extend(std::iter::repeat_n(0u8, self.overhead as usize + 64));
            }
        }
        Ok(Self::alter_batch(out, fault, Clone::clone, |item| {
            &mut item.unit_index
        }))
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let _guard = ConcurrencyGuard::enter(&self.current_calls, &self.max_concurrent);
        self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
        let plaintext_bytes = (items.len() as u64).saturating_mul(u64::from(self.unit_size));
        self.common(context, items.len(), plaintext_bytes).await?;
        let max_len = self.ciphertext_size()? as usize;
        let min_len = if self.variable_ciphertext.is_some() {
            8 + self.unit_size as usize
        } else {
            max_len
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let ct = &item.data;
            if ct.len() < min_len || ct.len() > max_len {
                return Err(CryptoError::Integrity(format!(
                    "ciphertext length {} outside {min_len}..={max_len}",
                    ct.len(),
                )));
            }
            if self.integrity_check && &ct[0..4] != MAGIC {
                return Err(CryptoError::Integrity("bad magic".to_string()));
            }
            let crc = u32::from_le_bytes(ct[4..8].try_into().unwrap());
            if self.integrity_check && ct.len() != self.ciphertext_len(item.unit_index, crc)? {
                return Err(CryptoError::Integrity(format!(
                    "ciphertext length {} is not the one encrypt chose",
                    ct.len()
                )));
            }
            let (body, pad) = ct[8..].split_at(self.unit_size as usize);
            let variable = self.variable_ciphertext.is_some();
            let stream_len = if variable { ct.len() - 8 } else { body.len() };
            let ks = self.keystream(context, item.unit_index, stream_len);
            if self.integrity_check {
                let valid_padding = if variable {
                    pad == &ks[body.len()..]
                } else {
                    pad.iter().all(|&byte| byte == 0)
                };
                if !valid_padding {
                    return Err(CryptoError::Integrity("bad padding".to_string()));
                }
            }
            let pt: Vec<u8> = body.iter().zip(ks.iter()).map(|(c, k)| c ^ k).collect();
            if self.integrity_check && crc32fast::hash(&pt) != crc {
                return Err(CryptoError::Integrity(
                    "ciphertext failed integrity verification".to_string(),
                ));
            }
            out.push(PlaintextUnit {
                unit_index: item.unit_index,
                data: SecretBuffer::from_vec(pt),
            });
        }
        let fault = *self.misbehavior.lock();
        Ok(Self::alter_batch(
            out,
            fault,
            |item| PlaintextUnit {
                unit_index: item.unit_index,
                data: item.data.duplicate(),
            },
            |item| &mut item.unit_index,
        ))
    }
}
