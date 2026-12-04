//! Provider-owned response payloads and JSON strings. Library read buffers and
//! transport framing copies remain separate owners. The pinned serde_json
//! patch separately erases escape-decoding scratch; see docs/transport-memory.md.
//!
//! A frame is parsed against the response protocol. Only what the response
//! handling reads is kept: the `id`, the `error` object's `class` and
//! `reason`, and the `unit` and `data` of at most a given number of `items`
//! (later items are only counted). Everything else is validated exactly as
//! before (syntax, numbers, UTF-8, recursion limit) and dropped without being
//! copied. A frame therefore costs memory in proportion to what is read from
//! it, not to its node count, which `max_frame_bytes` alone does not bound.

use std::collections::BTreeMap;
use std::fmt;

use maki_crypto::SecretBuffer;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use tokio_tungstenite::tungstenite::{Bytes, Message};

pub(super) struct Frame(SecretBuffer);

impl Frame {
    pub(super) fn expose(&self) -> &[u8] {
        self.0.expose()
    }

    // The returned tree owns its strings. Consuming the source owner
    // releases it before routing, payload decoding or a parse error reaches
    // the caller, rather than retaining both representations in the reader.
    /// Keep at most `items` response items; later ones are only counted.
    pub(super) fn parse(self, items: usize) -> serde_json::Result<Value> {
        // The one UTF-8 check after tungstenite's: the reader parses text
        // frames only, so it never fails there, but it refuses rather than
        // panics should another payload reach it.
        let text = std::str::from_utf8(self.expose()).map_err(|_| {
            <serde_json::Error as serde::de::Error>::custom("response frame is not UTF-8")
        })?;
        parse(text, items)
    }
}

fn own_frame(bytes: Bytes) -> Frame {
    let buffer = match bytes.try_into_mut() {
        Ok(unique) => SecretBuffer::from_vec(unique.into()),
        Err(shared) => {
            // Never modify a Bytes allocation that still has another owner.
            // Our copy is guarded immediately; the library's shared source
            // retains its own lifetime and cannot be wiped here.
            let mut buffer = SecretBuffer::zeroed(shared.len());
            buffer.expose_mut().copy_from_slice(&shared);
            buffer
        }
    };
    Frame(buffer)
}

pub(super) fn own_message(message: Message) -> Frame {
    // into_data selects the same payload as into_text, including Close
    // reasons, and guards every kind of payload before it is dropped. It does
    // not scan the bytes: the reader decides by the message's kind, parses
    // text frames only, whose UTF-8 tungstenite has already validated, and
    // refuses every other data frame whatever its bytes.
    own_frame(message.into_data())
}

pub(super) struct SecretString(SecretBuffer);

impl SecretString {
    fn from_str(value: &str) -> Self {
        let mut buffer = SecretBuffer::zeroed(value.len());
        buffer.expose_mut().copy_from_slice(value.as_bytes());
        Self(buffer)
    }

    fn from_string(value: String) -> Self {
        Self(SecretBuffer::from_vec(value.into_bytes()))
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(self.0.expose()).expect("JSON strings are UTF-8")
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(redacted)")
    }
}

const ID: u8 = 1;
const ERROR: u8 = 2;
const CLASS: u8 = 4;
const REASON: u8 = 8;

/// What the response handling reads at one position of a frame.
#[derive(Clone, Copy)]
enum Shape {
    /// The frame: `id`, `error` and `items`, keeping at most `items` items.
    Response {
        items: usize,
    },
    /// The `error` object: `class` and `reason`.
    Error,
    /// The `items` array: the first `n` elements are items, the rest are
    /// only counted.
    Items(usize),
    /// One item: `unit` and `data`.
    Item,
    Number,
    String,
}

impl Shape {
    /// The members the response handling reads in an object read as `self`,
    /// by field index, or `None` when `self` is not an object.
    fn fields(self) -> Option<&'static [&'static str]> {
        match self {
            Self::Response { .. } => Some(&["id", "error", "items"]),
            Self::Error => Some(&["class", "reason"]),
            Self::Item => Some(&["unit", "data"]),
            _ => None,
        }
    }

    /// The field index of the member `key` of an object read as `self`, the
    /// shape of its value and the probe-envelope field it is, or `None` when
    /// nothing reads that member.
    fn member(self, key: &str) -> Option<(usize, Self, u8)> {
        match (self, key) {
            (Self::Response { .. }, "id") => Some((0, Self::Number, ID)),
            (Self::Response { .. }, "error") => Some((1, Self::Error, ERROR)),
            (Self::Response { items }, "items") => Some((2, Self::Items(items), 0)),
            (Self::Error, "class") => Some((0, Self::String, CLASS)),
            (Self::Error, "reason") => Some((1, Self::String, REASON)),
            (Self::Item, "unit") => Some((0, Self::Number, 0)),
            (Self::Item, "data") => Some((1, Self::String, 0)),
            _ => None,
        }
    }
}

/// An object's read members, by field index. Their names are protocol
/// constants, so keys are matched where they lie in the frame, never copied.
pub(super) struct Object {
    names: &'static [&'static str],
    values: Box<[Option<Value>]>,
    duplicate_probe_fields: u8,
}

impl Object {
    fn get(&self, key: &str) -> Option<&Value> {
        let index = self.names.iter().position(|name| *name == key)?;
        self.values[index].as_ref()
    }
}

/// The parts of a frame the response handling reads. Lookups of those parts
/// give the same result as on the complete document.
pub(super) enum Value {
    /// A value nothing reads here: another type, or a container no read
    /// enters. It was validated, never copied.
    Skipped,
    /// A JSON `null`, kept apart from the values nothing reads: an `error`
    /// member holding it is no error (see [`decode`]).
    Null,
    Number(serde_json::Number),
    String(SecretString),
    /// The array's length and its kept leading elements.
    Array(usize, Vec<Value>),
    Object(Object),
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResponseValue(redacted)")
    }
}

impl Value {
    pub(super) fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(object) => object.get(key),
            _ => None,
        }
    }

    pub(super) fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(string) => Some(string.as_str()),
            _ => None,
        }
    }

    pub(super) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(number) => number.as_u64(),
            _ => None,
        }
    }

    /// The array's full length and the leading elements that were kept.
    pub(super) fn as_array(&self) -> Option<(usize, &[Self])> {
        match self {
            Self::Array(length, values) => Some((*length, values)),
            _ => None,
        }
    }

    // Ordinary responses keep last-value-wins semantics. Negative self-tests
    // require the same unambiguous object envelope as the previous derived
    // structs: only their four known fields reject duplicates, at their own
    // nesting level. Inspecting the guarded tree avoids a second deserialize
    // that could copy secret strings into fields or type-error diagnostics.
    pub(super) fn valid_probe_envelope(&self) -> bool {
        let Self::Object(root) = self else {
            return false;
        };
        if root.duplicate_probe_fields & (ID | ERROR) != 0
            || self.get("id").and_then(Self::as_u64).is_none()
        {
            return false;
        }
        let Some(Self::Object(error)) = self.get("error") else {
            return false;
        };
        error.duplicate_probe_fields & (CLASS | REASON) == 0
            && error.get("class").and_then(Self::as_str).is_some()
            && error.get("reason").and_then(Self::as_str).is_some()
    }
}

/// Guarded string storage that values replaced by a later occurrence of
/// their member gave back during one parse, erased, by capacity.
///
/// A frame can repeat a read member as often as `max_frame_bytes` allows,
/// and only the last occurrence counts. Every fresh guarded allocation is a
/// page lock (an `mlock`, and usually a `munlock` at release, under one
/// process-wide lock), so a kept string is written into a spare allocation
/// that holds it before a new one is made. A new allocation is made only for
/// a string longer than every spare one, so the allocations of one parse
/// stay few, and each still comes from a distinct string of the frame:
/// together they never exceed it. Dropping the pool, after the parse or on
/// its error, releases them.
#[derive(Default)]
struct Spare(BTreeMap<usize, Vec<SecretBuffer>>);

impl Spare {
    /// `value` in guarded storage: the smallest spare allocation that holds
    /// it, or a new one.
    fn string(&mut self, value: &str) -> SecretString {
        if value.is_empty() {
            return SecretString::from_str(value);
        }
        let Some((&capacity, buffers)) = self.0.range_mut(value.len()..).next() else {
            return SecretString::from_str(value);
        };
        let mut buffer = buffers.pop().expect("the pool keeps no empty list");
        if buffers.is_empty() {
            self.0.remove(&capacity);
        }
        buffer
            .try_extend_from_slice(value.as_bytes())
            .expect("the capacity was checked");
        SecretString(buffer)
    }

    /// Take back the guarded strings of a replaced value, erased at once.
    fn recycle(&mut self, value: Value) {
        match value {
            Value::String(SecretString(mut buffer)) => {
                buffer.truncate(0);
                if buffer.capacity() != 0 {
                    self.0.entry(buffer.capacity()).or_default().push(buffer);
                }
            }
            Value::Array(_, values) => values.into_iter().for_each(|value| self.recycle(value)),
            Value::Object(object) => object
                .values
                .into_vec()
                .into_iter()
                .flatten()
                .for_each(|value| self.recycle(value)),
            Value::Skipped | Value::Null | Value::Number(_) => {}
        }
    }
}

/// Parse one value, keeping what its shape reads. Kept strings are written
/// into the parse's spare storage where it holds them (see [`Spare`]).
struct Select<'p> {
    shape: Shape,
    spare: &'p mut Spare,
}

impl<'de> DeserializeSeed<'de> for Select<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Select<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<Value, E> {
        Ok(Value::Skipped)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(match self.shape {
            Shape::Number => Value::Number(value.into()),
            _ => Value::Skipped,
        })
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(match self.shape {
            Shape::Number => Value::Number(value.into()),
            _ => Value::Skipped,
        })
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Value, E> {
        Ok(match self.shape {
            Shape::Number => {
                serde_json::Number::from_f64(value).map_or(Value::Skipped, Value::Number)
            }
            _ => Value::Skipped,
        })
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(match self.shape {
            Shape::String => Value::String(self.spare.string(value)),
            _ => Value::Skipped,
        })
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Value, E> {
        // Adopt the owned string either way, so an unread one is erased.
        let value = SecretString::from_string(value);
        Ok(match self.shape {
            Shape::String => Value::String(value),
            _ => Value::Skipped,
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let Shape::Items(limit) = self.shape else {
            while sequence.next_element::<Skip>()?.is_some() {}
            return Ok(Value::Skipped);
        };
        let mut kept = Vec::new();
        let mut length = 0usize;
        loop {
            if length < limit {
                let seed = Select {
                    shape: Shape::Item,
                    spare: &mut *self.spare,
                };
                match sequence.next_element_seed(seed)? {
                    Some(item) => kept.push(item),
                    None => break,
                }
            } else if sequence.next_element::<Skip>()?.is_none() {
                break;
            }
            length += 1;
        }
        Ok(Value::Array(length, kept))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let Some(names) = self.shape.fields() else {
            while map.next_entry::<Skip, Skip>()?.is_some() {}
            return Ok(Value::Skipped);
        };
        let mut values: Box<[Option<Value>]> = names.iter().map(|_| None).collect();
        let mut duplicate_probe_fields = 0;
        while let Some(member) = map.next_key_seed(Member(self.shape))? {
            match member {
                Some((index, shape, field)) => {
                    // Preserve serde_json::Value's last-value-wins lookups.
                    // The replaced value gives its erased strings back.
                    if let Some(replaced) = values[index].take() {
                        duplicate_probe_fields |= field;
                        self.spare.recycle(replaced);
                    }
                    let seed = Select {
                        shape,
                        spare: &mut *self.spare,
                    };
                    values[index] = Some(map.next_value_seed(seed)?);
                }
                None => {
                    map.next_value::<Skip>()?;
                }
            }
        }
        Ok(Value::Object(Object {
            names,
            values,
            duplicate_probe_fields,
        }))
    }
}

/// An object key, resolved to its field index and the shape of its value
/// only when the response handling reads that member. No key is kept: a read
/// one is a protocol constant.
struct Member(Shape);

impl<'de> DeserializeSeed<'de> for Member {
    type Value = Option<(usize, Shape, u8)>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Member {
    type Value = Option<(usize, Shape, u8)>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object key")
    }

    fn visit_str<E: serde::de::Error>(self, key: &str) -> Result<Self::Value, E> {
        Ok(self.0.member(key))
    }

    fn visit_string<E: serde::de::Error>(self, key: String) -> Result<Self::Value, E> {
        // Adopt the owned key either way, so it is erased once matched.
        let key = SecretString::from_string(key);
        Ok(self.0.member(key.as_str()))
    }
}

/// A value nothing reads. It is parsed through `deserialize_any` like a kept
/// value, not `deserialize_ignored_any`: the latter skips serde_json's
/// recursion limit and number range checks.
struct Skip;

impl<'de> Deserialize<'de> for Skip {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Skip)
    }
}

impl<'de> Visitor<'de> for Skip {
    type Value = Skip;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_str<E: serde::de::Error>(self, _value: &str) -> Result<Skip, E> {
        Ok(Skip)
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Skip, E> {
        drop(SecretString::from_string(value));
        Ok(Skip)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Skip, A::Error> {
        while sequence.next_element::<Skip>()?.is_some() {}
        Ok(Skip)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Skip, A::Error> {
        while map.next_entry::<Skip, Skip>()?.is_some() {}
        Ok(Skip)
    }
}

/// Parse a response frame, keeping at most `items` response items.
pub(super) fn parse(text: &str, items: usize) -> serde_json::Result<Value> {
    // Preserve serde_json's syntax, number, trailing-input and recursion-limit
    // checks (serde_json::from_str with a seed).
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = Select {
        shape: Shape::Response { items },
        spare: &mut Spare::default(),
    }
    .deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// The output of the units `requested` that a parsed response carries, or
/// the error it signals. Every response item must echo its request unit, in
/// request order (review M-012): a reordered, duplicated, dropped, or
/// foreign item is a contract violation, never silently re-labelled by
/// position.
pub(super) fn decode(
    response: &Value,
    requested: &[(u64, &[u8])],
) -> Result<Vec<SecretBuffer>, maki_crypto::CryptoError> {
    use base64::Engine as _;
    use maki_crypto::CryptoError;

    let expected = requested.len();
    // Serializers that write an absent optional member as `null` (Go without
    // `omitempty`, Jackson's defaults) put `"error": null` on success frames:
    // that member is absent. Any other `error` value selects the error path,
    // where a value without a recognized class is a contract violation.
    let error = response.get("error").filter(|error| !error.is_null());
    if let Some(error) = error {
        // The remote error *message* is untrusted and may reflect secrets
        // or inject log lines: it is dropped. Only the allowlisted `class`
        // token (from our own protocol) selects the error, and the message
        // is a fixed description — no remote text (MAKI-016 / FUP-006).
        let class = error.get("class").and_then(|c| c.as_str()).unwrap_or("");
        // The error a `reason` token names, the same in every transport.
        let reason = |error: &Value| {
            error
                .get("reason")
                .and_then(Value::as_str)
                .and_then(|reason| maki_crypto::remote::refusal_reason(reason.as_bytes()))
        };
        return Err(match class {
            "throttled" => {
                CryptoError::Throttled("remote crypto provider signalled throttling".into())
            }
            "retryable" => {
                CryptoError::Retryable("remote crypto provider signalled a retryable error".into())
            }
            "bad-request" => CryptoError::NonRetryableRequest(
                "remote crypto provider rejected the request".into(),
            ),
            // Each class takes only its own tokens.
            "integrity" => match reason(error) {
                Some(error @ CryptoError::Integrity(_)) => error,
                _ => CryptoError::Contract(
                    "remote crypto provider returned an unrecognized integrity reason".into(),
                ),
            },
            "unsupported-context" => match reason(error) {
                Some(error @ CryptoError::UnsupportedContext(_)) => error,
                _ => CryptoError::Contract(
                    "remote crypto provider returned an unrecognized context refusal".into(),
                ),
            },
            _ => CryptoError::Contract(
                "remote crypto provider returned an unrecognized error class".into(),
            ),
        });
    }
    let (length, items) = response
        .get("items")
        .and_then(|i| i.as_array())
        .ok_or_else(|| CryptoError::Contract("response missing items array".to_string()))?;
    if length != expected {
        return Err(CryptoError::Contract(format!(
            "response has {length} item(s), expected {expected}"
        )));
    }
    // The reader keeps as many items as the largest request registered
    // when the frame arrived. Fewer than this request's own count means
    // the frame arrived before the request was sent.
    if items.len() != length {
        return Err(CryptoError::Contract(
            "response arrived before its request was sent".into(),
        ));
    }
    items
        .iter()
        .zip(requested.iter())
        .enumerate()
        .map(|(position, (item, (unit, _)))| {
            let echoed = item.get("unit").and_then(|u| u.as_u64());
            if echoed != Some(*unit) {
                return Err(CryptoError::Contract(format!(
                    "response item {position} echoes unit {echoed:?}, expected {unit}"
                )));
            }
            let data = item
                .get("data")
                .and_then(|d| d.as_str())
                .ok_or_else(|| CryptoError::Contract("item missing data".to_string()))?;
            // STANDARD requires complete four-byte groups, including
            // canonical padding. Divide before multiplying so the exact
            // output length cannot overflow. A nonempty group yields
            // three bytes before subtracting at most two padding bytes.
            let bytes = data.as_bytes();
            if !bytes.len().is_multiple_of(4) {
                return Err(CryptoError::Contract(
                    "bad base64: invalid encoded length".into(),
                ));
            }
            let padding = usize::from(bytes.ends_with(b"=")) + usize::from(bytes.ends_with(b"=="));
            let decoded_len = bytes.len() / 4 * 3 - padding;
            // Own the zeroization/page-lock guard before the first
            // decoded byte. A late decoder failure wipes partial output;
            // a later item failure also wipes all earlier decoded items.
            let mut decoded = SecretBuffer::zeroed(decoded_len);
            let written = base64::engine::general_purpose::STANDARD
                .decode_slice(data, decoded.expose_mut())
                .map_err(|e| {
                    CryptoError::Contract(format!("bad base64: {}", base64_refusal(&e)))
                })?;
            if written != decoded_len {
                return Err(CryptoError::Contract(
                    "bad base64: decoded length mismatch".into(),
                ));
            }
            Ok(decoded)
        })
        .collect()
}

/// A fixed description of a base64 decode failure. The crate's own text
/// names the offending symbol and its offset, and the payload of a decrypt
/// response is the unit's plaintext, so that text never reaches an error.
fn base64_refusal(error: &base64::DecodeSliceError) -> &'static str {
    use base64::{DecodeError, DecodeSliceError};
    match error {
        DecodeSliceError::DecodeError(DecodeError::InvalidByte(..)) => {
            "a symbol outside the base64 alphabet, or misplaced padding"
        }
        DecodeSliceError::DecodeError(DecodeError::InvalidLastSymbol(..)) => {
            "non-zero trailing bits in the last base64 symbol"
        }
        DecodeSliceError::DecodeError(DecodeError::InvalidLength(_)) => "invalid encoded length",
        DecodeSliceError::DecodeError(DecodeError::InvalidPadding) => "invalid padding",
        DecodeSliceError::OutputSliceTooSmall => "decoded length mismatch",
    }
}

/// Parse one string where it is read (`kept`) or where nothing reads it, for
/// tests of owned-string adoption.
#[cfg(test)]
pub(super) fn deserialize_string<'de, D: Deserializer<'de>>(
    deserializer: D,
    kept: bool,
) -> Result<Value, D::Error> {
    let shape = if kept { Shape::String } else { Shape::Number };
    Select {
        shape,
        spare: &mut Spare::default(),
    }
    .deserialize(deserializer)
}

#[cfg(test)]
mod shape_tests {
    use super::Shape;

    const SHAPES: [Shape; 6] = [
        Shape::Response { items: 1 },
        Shape::Error,
        Shape::Items(1),
        Shape::Item,
        Shape::Number,
        Shape::String,
    ];

    /// `Shape::member` and `Shape::fields` both encode the field order: every
    /// read member must resolve to its own position, and nothing else to any.
    #[test]
    fn member_indexes_match_the_field_order() {
        let every_name: Vec<&str> = SHAPES
            .iter()
            .filter_map(|shape| shape.fields())
            .flatten()
            .copied()
            .collect();
        for shape in SHAPES {
            let fields = shape.fields().unwrap_or(&[]);
            for name in &every_name {
                let index = shape.member(name).map(|(index, _, _)| index);
                assert_eq!(index, fields.iter().position(|field| field == name));
            }
            assert_eq!(shape.member("unknown").map(|(index, _, _)| index), None);
        }
    }
}
