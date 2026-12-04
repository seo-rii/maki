//! Borrowed request serialization into a fixed, owned secret buffer. No
//! request Value tree or owned base64 string is constructed. Library-private
//! serializer/base64 scratch and tungstenite's framing buffers remain outside
//! this owner's zeroization guarantee.

use std::io::{self, Cursor, Write};

use base64::display::Base64Display;
use base64::engine::general_purpose::STANDARD;
use maki_crypto::{CryptoContext, CryptoError, SecretBuffer};
use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use tokio_tungstenite::tungstenite::{Bytes, Message, Utf8Bytes};

// Match the key order of the existing serde_json Value wire representation.
#[derive(Serialize)]
struct Request<'a> {
    format: u32,
    id: u64,
    items: Items<'a>,
    op: &'a str,
    profile: &'a str,
    volume: &'a uuid::Uuid,
}

struct Items<'a> {
    items: &'a [(u64, &'a [u8])],
    /// Whether the payloads are encoded, or written as empty strings for
    /// the length pass, which adds their encoded lengths by arithmetic.
    encoded: bool,
}

impl Serialize for Items<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.items.len()))?;
        for (unit, data) in self.items {
            sequence.serialize_element(&Item {
                data: EncodedPayload(if self.encoded { data } else { &[] }),
                unit: *unit,
            })?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct Item<'a> {
    data: EncodedPayload<'a>,
    unit: u64,
}

struct EncodedPayload<'a>(&'a [u8]);

impl Serialize for EncodedPayload<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // serde_json streams collect_str directly to its writer; Display's
        // chunked base64 encoder does not construct an owned payload string.
        serializer.collect_str(&Base64Display::new(self.0, &STANDARD))
    }
}

pub(super) struct LengthCounter {
    pub(super) bytes: usize,
    pub(super) limit: usize,
}

impl Write for LengthCounter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let next = self
            .bytes
            .checked_add(bytes.len())
            .filter(|next| *next <= self.limit && *next <= isize::MAX as usize)
            .ok_or_else(|| io::Error::other("request exceeds frame limit"))?;
        self.bytes = next;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn request<'a>(
    id: u64,
    op: &'a str,
    context: &'a CryptoContext,
    items: &'a [(u64, &'a [u8])],
    encoded: bool,
) -> Request<'a> {
    Request {
        format: context.format_version,
        id,
        items: Items { items, encoded },
        op,
        profile: &context.crypto_compatibility_id,
        volume: &context.volume_uuid,
    }
}

/// The length of standard, padded base64 for `len` bytes, or `None` when it
/// does not fit in `usize`.
pub(super) fn base64_length(len: usize) -> Option<usize> {
    len.div_ceil(3).checked_mul(4)
}

/// The exact length of the encoded request, refused beyond the frame limit
/// or Vec's addressable range. The envelope (ids, `op`, `profile` with its
/// escapes, the UUID) is counted by the same serializer with every payload
/// written as an empty string; each payload then adds its base64 length,
/// which is exact because the base64 alphabet and padding need no JSON
/// escaping. No payload byte is read or encoded.
pub(super) fn encoded_length(
    id: u64,
    op: &str,
    context: &CryptoContext,
    items: &[(u64, &[u8])],
    max_frame_bytes: usize,
) -> Result<usize, CryptoError> {
    let too_large = || {
        CryptoError::NonRetryableRequest(format!("request exceeds frame limit {max_frame_bytes}"))
    };
    let mut counter = LengthCounter {
        bytes: 0,
        limit: max_frame_bytes,
    };
    serde_json::to_writer(&mut counter, &request(id, op, context, items, false))
        .map_err(|_| too_large())?;
    items
        .iter()
        .try_fold(counter.bytes, |total, (_, data)| {
            base64_length(data.len())
                .and_then(|payload| total.checked_add(payload))
                .filter(|total| *total <= max_frame_bytes && *total <= isize::MAX as usize)
        })
        .ok_or_else(too_large)
}

pub(super) fn encode_request(
    id: u64,
    op: &str,
    context: &CryptoContext,
    items: &[(u64, &[u8])],
    max_frame_bytes: usize,
) -> Result<SecretBuffer, CryptoError> {
    // Count before any output allocation: checked arithmetic, Vec's
    // addressable range, and the frame limit reject impossible capacities
    // before SecretBuffer allocates its storage. The immutable borrowed
    // request makes the length exact, and serialize_fixed fails closed if
    // the written length differs from it anyway.
    let length = encoded_length(id, op, context, items, max_frame_bytes)?;
    serialize_fixed(&request(id, op, context, items, true), length)
}

pub(super) fn serialize_fixed<T: Serialize>(
    value: &T,
    length: usize,
) -> Result<SecretBuffer, CryptoError> {
    // A growing Vec could free old plaintext allocations during reallocation.
    // This initialized, fixed buffer is guarded before its first write and
    // its Cursor refuses to grow, including on a partial serialization error.
    let mut encoded = SecretBuffer::zeroed(length);
    let mut writer = Cursor::new(encoded.expose_mut());
    serde_json::to_writer(&mut writer, value)
        .map_err(|_| CryptoError::NonRetryableRequest("request serialization failed".into()))?;
    if writer.position() != length as u64 {
        return Err(CryptoError::NonRetryableRequest(
            "request serialization length mismatch".into(),
        ));
    }
    Ok(encoded)
}

struct FrameOwner(SecretBuffer);

impl AsRef<[u8]> for FrameOwner {
    fn as_ref(&self) -> &[u8] {
        self.0.expose()
    }
}

pub(super) fn into_message(encoded: SecretBuffer) -> Result<Message, CryptoError> {
    // Bytes retains the owner through queueing, Message clones, and transport
    // handoff; the original allocation is wiped when its last reference dies.
    let bytes = Bytes::from_owner(FrameOwner(encoded));
    let text = Utf8Bytes::try_from(bytes).map_err(|_| {
        CryptoError::NonRetryableRequest("request serialization is not UTF-8".into())
    })?;
    Ok(Message::Text(text))
}
