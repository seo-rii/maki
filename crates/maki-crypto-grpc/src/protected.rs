//! Provider-owned protobuf items. Public fixture/protocol structs keep their
//! existing API; only the provider's codec uses these allocation owners.
//!
//! Protection belongs on each item: Prost can fail while decoding a child
//! before adding it to a request/response. A parent-only Drop misses that child.
//! Tonic's encoding, decoding and HTTP/TLS buffers remain separate allocations.

use maki_crypto::{CryptoContext, SecretBuffer};
use prost::bytes::{Buf, BufMut};
use prost::encoding::{self, DecodeContext, WireType};
use prost::{DecodeError, Message};

#[derive(PartialEq)]
pub(super) struct WireItem {
    pub(super) unit_index: u64,
    pub(super) data: SecretBuffer,
}

impl WireItem {
    fn payload_encoded_len(unit_index: u64, data_len: usize) -> usize {
        let unit_len = if unit_index == 0 {
            0
        } else {
            encoding::uint64::encoded_len(1, &unit_index)
        };
        unit_len
            + if data_len == 0 {
                0
            } else {
                encoding::key_len(2) + encoding::encoded_len_varint(data_len as u64) + data_len
            }
    }
}

/// Read one occurrence of an item's `data` into `data`, which is empty.
///
/// A server can repeat the field as often as the message limit allows, and
/// every fresh guarded allocation is a page lock (an `mlock`, and usually a
/// `munlock` at release, under one process-wide lock). A replacement that
/// fits the allocation is written into it, so repeats cost no new lock; a
/// larger one replaces the allocation, whose drop erases all of it.
fn merge_data(
    data: &mut SecretBuffer,
    wire_type: WireType,
    buf: &mut impl Buf,
) -> Result<(), DecodeError> {
    encoding::check_wire_type(WireType::LengthDelimited, wire_type)?;
    let len = encoding::decode_varint(buf)?;
    if len > buf.remaining() as u64 {
        return Err(DecodeError::new("buffer underflow"));
    }
    // The comparison bounds the conversion by an existing usize.
    let mut remaining = len as usize;
    if remaining > data.capacity() {
        *data = SecretBuffer::with_capacity(remaining)
            .map_err(|_| DecodeError::new("bytes field allocation failed"))?;
    }
    // Do not use bytes::merge's intermediate copy_to_bytes: a generic Buf
    // may allocate an unprotected temporary there. Copy from its chunks.
    while remaining > 0 {
        let chunk = buf.chunk();
        let count = chunk.len().min(remaining);
        if count == 0 {
            return Err(DecodeError::new("buffer underflow"));
        }
        data.try_extend_from_slice(&chunk[..count])
            .map_err(|_| DecodeError::new("bytes field exceeds its allocation"))?;
        buf.advance(count);
        remaining -= count;
    }
    Ok(())
}

impl Default for WireItem {
    fn default() -> Self {
        Self {
            unit_index: 0,
            data: SecretBuffer::zeroed(0),
        }
    }
}

impl std::fmt::Debug for WireItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireItem")
            .field("unit_index", &self.unit_index)
            .field("data_len", &self.data.len())
            .field("data", &"<redacted>")
            .finish()
    }
}

impl Message for WireItem {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        if self.unit_index != 0 {
            encoding::uint64::encode(1, &self.unit_index, buf);
        }
        if !self.data.is_empty() {
            encoding::encode_key(2, WireType::LengthDelimited, buf);
            encoding::encode_varint(self.data.len() as u64, buf);
            buf.put_slice(self.data.expose());
        }
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        match tag {
            1 => encoding::uint64::merge(wire_type, &mut self.unit_index, buf, ctx),
            2 => {
                // A repeated singular bytes field replaces its prior value.
                // Erase it BEFORE validation or growth: a bad replacement
                // also retires the old secret (its allocation is released),
                // and realloc must never abandon it.
                self.data.truncate(0);
                let merged = merge_data(&mut self.data, wire_type, buf);
                if merged.is_err() {
                    self.data = SecretBuffer::zeroed(0);
                }
                merged
            }
            _ => encoding::skip_field(wire_type, tag, buf, ctx),
        }
    }

    fn encoded_len(&self) -> usize {
        Self::payload_encoded_len(self.unit_index, self.data.len())
    }

    fn clear(&mut self) {
        self.unit_index = 0;
        self.data = SecretBuffer::zeroed(0);
    }
}

#[derive(PartialEq, Message)]
pub(super) struct WireRequest {
    #[prost(string, tag = "1")]
    pub(super) volume_id: String,
    #[prost(string, tag = "2")]
    pub(super) compatibility_id: String,
    #[prost(message, repeated, tag = "3")]
    pub(super) items: Vec<WireItem>,
    #[prost(uint32, tag = "4")]
    pub(super) format_version: u32,
}

impl WireRequest {
    pub(super) fn with_context(context: &CryptoContext) -> Self {
        Self {
            volume_id: context.volume_uuid.to_string(),
            compatibility_id: context.crypto_compatibility_id.clone(),
            format_version: context.format_version,
            items: Vec::new(),
        }
    }

    pub(super) fn prepare<'a>(
        context: &CryptoContext,
        items: impl Iterator<Item = (u64, &'a [u8])> + Clone,
        limit: usize,
    ) -> Option<Self> {
        let mut request = Self::with_context(context);
        let mut size = request.encoded_len();
        if size > limit {
            return None;
        }
        for (unit, data) in items.clone() {
            let len = WireItem::payload_encoded_len(unit, data.len());
            size = size
                .checked_add(encoding::key_len(3) + encoding::encoded_len_varint(len as u64))?
                .checked_add(len)?;
            if size > limit {
                return None;
            }
        }
        request.items = items
            .map(|(unit_index, data)| WireItem {
                unit_index,
                data: SecretBuffer::from_slice(data),
            })
            .collect();
        Some(request)
    }
}

#[derive(PartialEq, Message)]
pub(super) struct WireResponse {
    #[prost(message, repeated, tag = "1")]
    pub(super) items: Vec<WireItem>,
}

/// Why a response message was refused while decoding.
#[derive(Debug, PartialEq)]
pub(super) enum ResponseDecodeError {
    /// It carries an item beyond the number the request had.
    ExtraItem,
    /// It is not a valid `CryptoBatchResponse`.
    Malformed,
}

impl WireResponse {
    /// Decode the response to a request of `requested` items, refusing the
    /// first item beyond that count before decoding it. A two-byte empty item
    /// becomes a whole guarded item in memory, so collecting every item a
    /// message within the size limit can carry, then comparing the count,
    /// held many times the message in heap. Otherwise this is
    /// `Message::decode`; items already decoded are erased on refusal.
    pub(super) fn decode_bounded(
        mut buf: impl Buf,
        requested: usize,
    ) -> Result<Self, ResponseDecodeError> {
        let mut response = Self::default();
        let ctx = DecodeContext::default();
        while buf.has_remaining() {
            let (tag, wire_type) =
                encoding::decode_key(&mut buf).map_err(|_| ResponseDecodeError::Malformed)?;
            if tag == 1 && response.items.len() == requested {
                return Err(ResponseDecodeError::ExtraItem);
            }
            response
                .merge_field(tag, wire_type, &mut buf, ctx.clone())
                .map_err(|_| ResponseDecodeError::Malformed)?;
        }
        Ok(response)
    }
}
