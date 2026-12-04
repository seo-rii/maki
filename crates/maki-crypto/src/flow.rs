//! Flow-control primitives (SPEC §30): a dual count+byte semaphore. The
//! engine's request admission and the batch scheduler's lanes bound their
//! queues with it, by item count and by bytes (SPEC §12).

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::CryptoError;

/// A semaphore bounding both item count and total bytes.
pub struct DualSemaphore {
    items: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    max_items: usize,
    max_bytes: u64,
}

/// Held capacity; released on drop (permit leak = 0 by construction).
pub struct DualPermit {
    _items: OwnedSemaphorePermit,
    _bytes: OwnedSemaphorePermit,
}

/// The largest byte budget an admission supports: one acquisition of a
/// Tokio semaphore takes at most `u32::MAX` permits. A configured byte limit
/// above it is refused by maki-format's validation, which keeps its own copy
/// of this value (`maki_format::config::MAX_ADMISSION_BYTES`; the crates do
/// not depend on each other, and maki-nbdkit's `review_admission_ceiling.rs`
/// checks that the two agree).
pub const MAX_ADMISSION_BYTES: u64 = (u32::MAX >> 1) as u64;

/// Count and byte ceilings supported by both local and global admission.
/// Tokio bounds the permit count and each multi-permit acquisition.
pub(crate) fn semaphore_limits(max_items: u32, max_bytes: u64) -> (usize, u64) {
    (
        (max_items as usize).min(Semaphore::MAX_PERMITS),
        max_bytes
            .min(MAX_ADMISSION_BYTES)
            .min(Semaphore::MAX_PERMITS as u64),
    )
}

impl DualSemaphore {
    pub fn new(max_items: u32, max_bytes: u64) -> Self {
        let (max_items, max_bytes) = semaphore_limits(max_items, max_bytes);
        Self {
            items: Arc::new(Semaphore::new(max_items)),
            bytes: Arc::new(Semaphore::new(max_bytes as usize)),
            max_items,
            max_bytes,
        }
    }

    fn check_request(&self, items: u32, bytes: u64) -> Result<(), CryptoError> {
        if items == 0 || items as usize > self.max_items || bytes > self.max_bytes {
            return Err(CryptoError::NonRetryableRequest(format!(
                "admission request of {items} item(s) / {bytes} byte(s) exceeds \
                 capacity of {} item(s) / {} byte(s), or has no items",
                self.max_items, self.max_bytes
            )));
        }
        Ok(())
    }

    /// Acquire one item slot plus `bytes` of byte budget.
    /// Returns a non-retryable request error if it cannot fit the total budget.
    pub async fn acquire(&self, bytes: u64) -> Result<DualPermit, CryptoError> {
        self.acquire_n(1, bytes).await
    }

    /// Acquire `items` item slots plus `bytes` of byte budget. Oversized or
    /// zero-item requests fail before acquiring any capacity.
    pub async fn acquire_n(&self, items: u32, bytes: u64) -> Result<DualPermit, CryptoError> {
        self.check_request(items, bytes)?;
        let items = self
            .items
            .clone()
            .acquire_many_owned(items)
            .await
            .expect("semaphore closed");
        let bytes = self
            .bytes
            .clone()
            .acquire_many_owned(bytes as u32)
            .await
            .expect("semaphore closed");
        Ok(DualPermit {
            _items: items,
            _bytes: bytes,
        })
    }

    /// Non-blocking acquire. Returns `None` when capacity is unavailable or
    /// the request exceeds the total byte budget.
    pub fn try_acquire(&self, bytes: u64) -> Option<DualPermit> {
        if self.check_request(1, bytes).is_err() {
            return None;
        }
        let items = self.items.clone().try_acquire_owned().ok()?;
        let bytes = self
            .bytes
            .clone()
            .try_acquire_many_owned(bytes as u32)
            .ok()?;
        Some(DualPermit {
            _items: items,
            _bytes: bytes,
        })
    }

    pub fn available_items(&self) -> usize {
        self.items.available_permits()
    }

    pub fn available_bytes(&self) -> u64 {
        self.bytes.available_permits() as u64
    }

    pub fn max_items(&self) -> usize {
        self.max_items
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }
}
