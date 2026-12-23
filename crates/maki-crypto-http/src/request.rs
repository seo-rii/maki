//! Dynamic request mappings contain only borrowed payloads and metadata.
//! Serialization counts first, then writes directly into fixed guarded storage.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Write as _;

use base64::display::Base64Display;
use maki_crypto::remote::{FixedRequestWriter, RequestLength};
use maki_crypto::{CryptoContext, CryptoError, SecretBuffer};
use maki_format::config::ConstantValue;
use serde::ser::{Error as _, SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use zeroize::Zeroize;

use super::{decode_pointer_token, fatal, FieldSource, PayloadEncoding};

// Keys are configuration metadata, but retain the previous request tree's
// erasure on duplicate keys, replaced subtrees, errors and normal completion.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Key(String);

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

enum MappedValue<'a> {
    Object(BTreeMap<Key, Self>),
    Array(Vec<Self>),
    Scalar(Scalar<'a>),
}

impl<'a> MappedValue<'a> {
    fn object() -> Self {
        Self::Object(BTreeMap::new())
    }

    fn set(&mut self, pointer: &str, value: Self) -> Result<(), CryptoError> {
        let mut tokens = pointer
            .strip_prefix('/')
            .ok_or_else(|| fatal(format!("JSON pointer {pointer:?} must start with '/'")))?
            .split('/')
            .peekable();
        let mut current = self;
        while let Some(token) = tokens.next() {
            if !matches!(current, Self::Object(_)) {
                *current = Self::object();
            }
            let Self::Object(map) = current else {
                unreachable!("request pointer descent creates an object")
            };
            let key = Key(decode_pointer_token(token));
            if tokens.peek().is_none() {
                // BTreeMap retains the original key on replacement. Key's
                // Drop erases the unused incoming key as well as old subtrees.
                map.insert(key, value);
                return Ok(());
            }
            current = map.entry(key).or_insert_with(Self::object);
        }
        Err(fatal(format!("empty JSON pointer {pointer:?}")))
    }
}

/// Count only mappings that survived pointer replacements. During the
/// length pass the serializer emits the same keys, metadata and quotes,
/// with an empty string in place of each encoded payload. Neither base64
/// alphabet, padding nor hexadecimal digits require JSON escaping.
struct Wire<'a> {
    value: &'a MappedValue<'a>,
    payload_bytes: Option<&'a Cell<usize>>,
}

impl Serialize for Wire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.value {
            MappedValue::Object(fields) => {
                // Match serde_json's default Value object key order, after
                // decoding reference tokens rather than sorting raw pointers.
                let mut map = serializer.serialize_map(Some(fields.len()))?;
                for (key, value) in fields {
                    map.serialize_entry(&key.0, &Self { value, ..*self })?;
                }
                map.end()
            }
            MappedValue::Array(items) => {
                let mut sequence = serializer.serialize_seq(Some(items.len()))?;
                for value in items {
                    sequence.serialize_element(&Self { value, ..*self })?;
                }
                sequence.end()
            }
            MappedValue::Scalar(value) => {
                if let (Some(total), Scalar::Payload(encoding, data)) = (self.payload_bytes, value)
                {
                    let next = encoding
                        .encoded_len(data.len())
                        .and_then(|n| total.get().checked_add(n))
                        .ok_or_else(|| S::Error::custom("serialized request size overflow"))?;
                    total.set(next);
                    serializer.serialize_str("")
                } else {
                    value.serialize(serializer)
                }
            }
        }
    }
}

enum Scalar<'a> {
    Payload(PayloadEncoding, &'a [u8]),
    Number(u64),
    Constant(&'a ConstantValue),
    Text(&'a str),
    Uuid(&'a uuid::Uuid),
}

impl<'a> Scalar<'a> {
    fn from_source(
        source: &'a FieldSource,
        context: &'a CryptoContext,
        unit_index: u64,
        batch_index: usize,
        payload: &'a [u8],
    ) -> Self {
        match source {
            FieldSource::Payload(encoding) => Self::Payload(*encoding, payload),
            FieldSource::UnitIndex => Self::Number(unit_index),
            FieldSource::VolumeId => Self::Uuid(&context.volume_uuid),
            FieldSource::CompatibilityId => Self::Text(&context.crypto_compatibility_id),
            FieldSource::FormatVersion => Self::Number(u64::from(context.format_version)),
            FieldSource::BatchIndex => Self::Number(batch_index as u64),
            FieldSource::Constant(value) => Self::Constant(value),
        }
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static PAYLOADS_ENCODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Serialize for Scalar<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[cfg(test)]
        if matches!(self, Self::Payload(..)) {
            PAYLOADS_ENCODED.set(PAYLOADS_ENCODED.get() + 1);
        }
        match self {
            Self::Payload(encoding, payload) => serializer.collect_str(&Encoded {
                encoding: *encoding,
                bytes: payload,
            }),
            Self::Number(number) => serializer.serialize_u64(*number),
            Self::Constant(ConstantValue::Boolean(value)) => serializer.serialize_bool(*value),
            Self::Constant(ConstantValue::Integer(value)) => serializer.serialize_i64(*value),
            Self::Constant(ConstantValue::Text(text)) => serializer.serialize_str(text),
            Self::Text(text) => serializer.serialize_str(text),
            Self::Uuid(uuid) => uuid.serialize(serializer),
        }
    }
}

/// A payload written in its encoding, chunk by chunk from the stack: no
/// owned string of it exists.
struct Encoded<'a> {
    encoding: PayloadEncoding,
    bytes: &'a [u8],
}

impl fmt::Display for Encoded<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.encoding.base64() {
            Some(form) => Base64Display::new(self.bytes, form.engine).fmt(formatter),
            None => HexDisplay {
                bytes: self.bytes,
                upper: matches!(self.encoding, PayloadEncoding::HexUpper),
            }
            .fmt(formatter),
        }
    }
}

struct HexDisplay<'a> {
    bytes: &'a [u8],
    upper: bool,
}

impl fmt::Display for HexDisplay<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digits = if self.upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        let mut encoded = [0; 128];
        for chunk in self.bytes.chunks(encoded.len() / 2) {
            for (byte, pair) in chunk.iter().zip(encoded.as_chunks_mut::<2>().0.iter_mut()) {
                pair[0] = digits[usize::from(byte >> 4)];
                pair[1] = digits[usize::from(byte & 0x0f)];
            }
            let text = std::str::from_utf8(&encoded[..chunk.len() * 2])
                .expect("hexadecimal digits are ASCII");
            formatter.write_str(text)?;
        }
        Ok(())
    }
}

/// A text body: the encoded payload alone, in guarded storage of its exact
/// length.
pub(super) fn encode_text(
    encoding: PayloadEncoding,
    payload: &[u8],
) -> Result<SecretBuffer, CryptoError> {
    let length = encoding.encoded_len(payload.len()).ok_or_else(|| {
        CryptoError::NonRetryableRequest("request encode failed: request size overflow".into())
    })?;
    let mut writer = FixedRequestWriter::new(length)?;
    let encoded = Encoded {
        encoding,
        bytes: payload,
    };
    write!(writer, "{encoded}")
        .map_err(|e| CryptoError::NonRetryableRequest(format!("request encode failed: {e}")))?;
    finish(writer)
}

pub(super) fn encode_single(
    fields: &[(String, FieldSource)],
    context: &CryptoContext,
    unit_index: u64,
    batch_index: usize,
    payload: &[u8],
) -> Result<SecretBuffer, CryptoError> {
    let mut root = MappedValue::object();
    for (pointer, source) in fields {
        root.set(
            pointer,
            MappedValue::Scalar(Scalar::from_source(
                source,
                context,
                unit_index,
                batch_index,
                payload,
            )),
        )?;
    }
    encode(&root)
}

pub(super) fn encode_batch(
    fields: &[(String, FieldSource)],
    items_path: &str,
    item_fields: &[(String, FieldSource)],
    context: &CryptoContext,
    items: &[(u64, &[u8])],
) -> Result<SecretBuffer, CryptoError> {
    let mut root = MappedValue::object();
    for (pointer, source) in fields {
        root.set(
            pointer,
            MappedValue::Scalar(Scalar::from_source(source, context, 0, 0, &[])),
        )?;
    }
    let mut array = Vec::with_capacity(items.len());
    for (batch_index, (unit_index, payload)) in items.iter().enumerate() {
        let mut element = MappedValue::object();
        for (pointer, source) in item_fields {
            element.set(
                pointer,
                MappedValue::Scalar(Scalar::from_source(
                    source,
                    context,
                    *unit_index,
                    batch_index,
                    payload,
                )),
            )?;
        }
        array.push(element);
    }
    // The batch insertion deliberately occurs last and may replace earlier
    // scalars or subtrees. Empty batches do not evaluate any item mappings.
    root.set(items_path, MappedValue::Array(array))?;
    encode(&root)
}

fn encode(value: &MappedValue<'_>) -> Result<SecretBuffer, CryptoError> {
    let mut counter = RequestLength::new(usize::MAX);
    let payload_bytes = Cell::new(0);
    let envelope = Wire {
        value,
        payload_bytes: Some(&payload_bytes),
    };
    serde_json::to_writer(&mut counter, &envelope)
        .map_err(|e| CryptoError::NonRetryableRequest(format!("request encode failed: {e}")))?;
    counter
        .add_bytes(payload_bytes.get())
        .map_err(|e| CryptoError::NonRetryableRequest(format!("request encode failed: {e}")))?;
    serialize_fixed(
        &Wire {
            value,
            payload_bytes: None,
        },
        counter.bytes(),
    )
}

pub(super) fn serialize_fixed(
    value: &impl Serialize,
    length: usize,
) -> Result<SecretBuffer, CryptoError> {
    let mut writer = FixedRequestWriter::new(length)?;
    serde_json::to_writer(&mut writer, value)
        .map_err(|e| CryptoError::NonRetryableRequest(format!("request encode failed: {e}")))?;
    finish(writer)
}

fn finish(writer: FixedRequestWriter) -> Result<SecretBuffer, CryptoError> {
    writer.finish().ok_or_else(|| {
        CryptoError::NonRetryableRequest(
            "request encode failed: serialized request size changed".into(),
        )
    })
}
