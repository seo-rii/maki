//! HTTP request field mappings (SPEC §18–§19).
//!
//! Configuration validation and the HTTP provider build a JSON request
//! mapping with the same [`BodyConfig::request_mapping`], so a body mapping
//! that validates is exactly one the provider constructs, and every mapped
//! field reaches the wire: an unknown source or encoding, an `encoding` or a
//! `value` the source would ignore, a pointer the request builder cannot apply,
//! pointers that would replace one another, an item source the batch
//! encoder evaluates with no item, and `item_fields` a per-item body never
//! sends are all refused before a volume is created.

use std::collections::BTreeMap;

use super::{
    invalid, is_credential_value, is_sensitive_header, names_non_key_credential, BodyConfig,
    ConfigError, ConstantValue, FieldMapping, ResponseConfig,
};

/// Encoding of a binary payload in a JSON field, or as a whole text body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpPayloadEncoding {
    /// `base64`: RFC 4648 §4 alphabet, padded. The default.
    Base64,
    /// `base64-unpadded`: RFC 4648 §4 alphabet, unpadded.
    Base64Unpadded,
    /// `base64url`: RFC 4648 §5 alphabet, unpadded.
    Base64Url,
    /// `base64url-padded`: RFC 4648 §5 alphabet, padded.
    Base64UrlPadded,
    /// `hex-lower` (alias `hex`).
    HexLower,
    /// `hex-upper`.
    HexUpper,
}

impl HttpPayloadEncoding {
    /// The configuration spelling of a payload encoding, or `None` for a
    /// name the provider does not implement.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "base64" => Some(Self::Base64),
            "base64-unpadded" => Some(Self::Base64Unpadded),
            "base64url" => Some(Self::Base64Url),
            "base64url-padded" => Some(Self::Base64UrlPadded),
            "hex-lower" | "hex" => Some(Self::HexLower),
            "hex-upper" => Some(Self::HexUpper),
            _ => None,
        }
    }

    /// `parse`, with the default for an unset name and the supported names
    /// in the error, which names no configuration section.
    fn parse_or_default(name: Option<&str>) -> Result<Self, String> {
        let name = name.unwrap_or("base64");
        Self::parse(name).ok_or_else(|| {
            format!(
                "unknown payload encoding {name:?} (supported: base64, base64-unpadded, \
                 base64url, base64url-padded, hex-lower, hex-upper)"
            )
        })
    }
}

/// What a JSON request field carries. Only the payload is encoded; every
/// other source has one fixed JSON representation and takes no `encoding`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpFieldSource {
    /// The item's plaintext (encrypt) or ciphertext (decrypt), encoded.
    Payload(HttpPayloadEncoding),
    /// The item's unit index: an unsigned JSON integer.
    UnitIndex,
    /// The volume UUID: a lowercase, hyphenated JSON string.
    VolumeId,
    /// The crypto compatibility ID: a JSON string.
    CompatibilityId,
    /// The volume's on-disk format version: an unsigned JSON integer.
    FormatVersion,
    /// The item's position within its request: an unsigned JSON integer,
    /// always 0 in a per-item request, which carries one item.
    BatchIndex,
    /// The configured `value`, as the JSON string, integer or boolean it
    /// is: the same in every request.
    Constant(ConstantValue),
}

impl HttpFieldSource {
    /// Whether the value belongs to one item (its payload, unit index or
    /// position) and so must be evaluated for each item: in `fields` of a
    /// per-item body, in `item_fields` of a batch.
    pub fn is_per_item(&self) -> bool {
        matches!(self, Self::Payload(_) | Self::UnitIndex | Self::BatchIndex)
    }

    /// Parse a field mapping. The error says what is wrong, without a
    /// configuration section or a constant's value.
    pub fn parse(mapping: &FieldMapping) -> Result<Self, String> {
        let source = mapping.source.as_str();
        let encoding = mapping.encoding.as_deref();
        if source == "constant" {
            if encoding.is_some() {
                return Err(
                    "source \"constant\" takes no encoding: its value is sent as written".into(),
                );
            }
            return mapping.value.clone().map(Self::Constant).ok_or_else(|| {
                "source \"constant\" needs a value: a string, an integer or a boolean".into()
            });
        }
        let fixed = |parsed: Self, representation: &str| match encoding {
            None => Ok(parsed),
            Some(encoding) => Err(format!(
                "source {source:?} takes no encoding (got {encoding:?}): it is always sent as \
                 {representation}; only source = \"payload\" is encoded"
            )),
        };
        let parsed = match source {
            "payload" => HttpPayloadEncoding::parse_or_default(encoding).map(Self::Payload),
            "unit_index" => fixed(Self::UnitIndex, "an unsigned JSON integer"),
            "volume_id" => fixed(Self::VolumeId, "a hyphenated UUID string"),
            "compatibility_id" => fixed(Self::CompatibilityId, "a JSON string"),
            "format_version" => fixed(Self::FormatVersion, "an unsigned JSON integer"),
            "batch_index" => fixed(Self::BatchIndex, "an unsigned JSON integer"),
            other => Err(format!(
                "unknown field source {other:?} (supported: payload, unit_index, volume_id, \
                 compatibility_id, format_version, batch_index, constant)"
            )),
        }?;
        if mapping.value.is_some() {
            return Err(format!(
                "source {source:?} takes no value; only source = \"constant\" does"
            ));
        }
        Ok(parsed)
    }
}

/// Decode one JSON Pointer reference token (RFC 6901 §4): `~1` is `/` and
/// `~0` is `~`, in that order, so `~01` decodes to `~1` and a literal
/// slash or tilde in a field name round-trips. The response side reads
/// with `serde_json`'s `Value::pointer`, which decodes the same way; the
/// request side must match it or a vendor field named `key/slot` is sent
/// as the wrong field `key~1slot` (BUG-024). Any other `~` is kept as is.
pub fn decode_pointer_token(token: &str) -> String {
    // A single allocation also avoids abandoning an intermediate decoded key
    // before the request mapping takes over its wipe duty.
    let mut decoded = String::with_capacity(token.len());
    let mut chars = token.chars().peekable();
    while let Some(ch) = chars.next() {
        let replacement = if ch == '~' {
            match chars.peek() {
                Some('1') => Some('/'),
                Some('0') => Some('~'),
                _ => None,
            }
        } else {
            None
        };
        if let Some(replacement) = replacement {
            chars.next();
            decoded.push(replacement);
        } else {
            decoded.push(ch);
        }
    }
    decoded
}

/// The object keys a request pointer descends through, decoded; `None`
/// when the request builder cannot apply it (no leading `/`).
fn pointer_keys(pointer: &str) -> Option<Vec<String>> {
    pointer
        .strip_prefix('/')
        .map(|tokens| tokens.split('/').map(decode_pointer_token).collect())
}

/// A JSON request mapping, parsed exactly as the HTTP provider builds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestMapping {
    /// Top-level fields, in the order the provider applies them.
    pub fields: Vec<(String, HttpFieldSource)>,
    /// Batch layout: where the array of per-item objects is inserted.
    pub items_path: Option<String>,
    /// Fields of each batch element; always empty without `items_path`
    /// (a per-item body would never send them, so they are refused).
    pub item_fields: Vec<(String, HttpFieldSource)>,
}

impl HttpRequestMapping {
    /// Fields evaluated once per item: `fields` of a per-item body,
    /// `item_fields` of a batch. Top-level batch fields are evaluated once
    /// per request, so they may carry only the context, never an item's
    /// payload, unit or position.
    pub fn per_item_fields(&self) -> &[(String, HttpFieldSource)] {
        match self.items_path {
            Some(_) => &self.item_fields,
            None => &self.fields,
        }
    }

    /// Every field the provider serializes.
    pub fn sent_fields(&self) -> impl Iterator<Item = &(String, HttpFieldSource)> {
        let items = self.items_path.as_ref().map(|_| &self.item_fields);
        self.fields.iter().chain(items.into_iter().flatten())
    }
}

struct Parsed {
    fields: Vec<(String, HttpFieldSource)>,
    keys: Vec<Vec<String>>,
}

fn parse_fields(
    section: &str,
    fields: &BTreeMap<String, FieldMapping>,
) -> Result<Parsed, ConfigError> {
    let mut parsed = Parsed {
        fields: Vec::with_capacity(fields.len()),
        keys: Vec::with_capacity(fields.len()),
    };
    for (pointer, mapping) in fields {
        let keys = pointer_keys(pointer).ok_or_else(|| {
            invalid(format!(
                "[{section}] request pointer {pointer:?} must start with '/'"
            ))
        })?;
        let source = HttpFieldSource::parse(mapping)
            .and_then(|source| match &source {
                HttpFieldSource::Constant(value) => {
                    refuse_literal_secret(&keys, value).map(|()| source)
                }
                _ => Ok(source),
            })
            .map_err(|error| invalid(format!("[{section}] {pointer:?}: {error}")))?;
        parsed.fields.push((pointer.clone(), source));
        parsed.keys.push(keys);
    }
    Ok(parsed)
}

/// Words of a field name that mark a credential, beside those of a header.
/// `key` marks one as well, by the rules of [`is_sensitive_field`].
const CREDENTIAL_WORDS: &[&str] = &["cred", "creds", "otp", "pass", "passphrase", "pin", "pwd"];

/// Last words of a field name whose value describes a credential and is
/// none: `auth_tag_length`, `key_algorithm`.
const DESCRIPTIVE_WORDS: &[&str] = &[
    "alg",
    "algorithm",
    "bits",
    "encoding",
    "format",
    "kind",
    "len",
    "length",
    "method",
    "mode",
    "purpose",
    "size",
    "spec",
    "type",
    "usage",
    "use",
    "version",
];

/// Last words of a field name whose value tells one key from another:
/// `kms_key_id`. Only of a key: a `secret_id` or a `session_id` may be all
/// it takes to be let in.
const KEY_IDENTIFIER_WORDS: &[&str] = &[
    "alias", "arn", "handle", "id", "index", "label", "name", "ref", "ring", "slot", "uri", "url",
    "vault",
];

/// The words of a JSON member's name, in lower case: runs of letters, split
/// where the case changes too (`KMSKeyID` is `kms`, `key`, `id`). Digits
/// and punctuation only separate.
fn words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut words: Vec<String> = Vec::new();
    let mut joined = false;
    for (at, &ch) in chars.iter().enumerate() {
        if !ch.is_alphabetic() {
            joined = false;
            continue;
        }
        // `keyId`, or the last capital before a small letter: `KMSKey`.
        let starts = ch.is_uppercase()
            && at > 0
            && (chars[at - 1].is_lowercase()
                || chars.get(at + 1).is_some_and(|next| next.is_lowercase()));
        if !joined || starts {
            words.push(String::new());
        }
        joined = true;
        if let Some(word) = words.last_mut() {
            word.extend(ch.to_lowercase());
        }
    }
    words
}

/// Whether a JSON request field at the object members `keys` is named like
/// a credential, so that a constant in it would be a literal secret (SPEC
/// §9). A header's rule holds for every member. It tells no words apart in
/// JSON's spelling (`keyMaterial`), so any name with the word `key` is a
/// key's as well. A field has no credential reference to fall back on, so a
/// name that only describes a credential or identifies a key is let through.
fn is_sensitive_field(keys: &[String]) -> bool {
    let named: Vec<Vec<String>> = keys.iter().map(|key| words(key)).collect();
    let has = |marks: &[&str]| {
        named
            .iter()
            .flatten()
            .any(|word| marks.contains(&word.as_str()))
    };
    let ends = |endings: &[&str]| {
        named
            .last()
            .and_then(|words| words.last())
            .is_some_and(|word| endings.contains(&word.as_str()))
    };
    let other_than_a_key = has(CREDENTIAL_WORDS)
        || keys
            .iter()
            .any(|key| names_non_key_credential(&key.to_ascii_lowercase()));
    let a_key = has(&["key", "keys"]) || keys.iter().any(|key| is_sensitive_header(key));
    if ends(DESCRIPTIVE_WORDS) {
        return false;
    }
    other_than_a_key || (a_key && !ends(KEY_IDENTIFIER_WORDS))
}

/// SPEC §9 for a constant in the field at `keys`: the rule of a literal
/// header value. Never quotes the value, which may be the secret this
/// refuses. A boolean is none.
fn refuse_literal_secret(keys: &[String], value: &ConstantValue) -> Result<(), String> {
    let wrong = match value {
        ConstantValue::Boolean(_) => return Ok(()),
        ConstantValue::Text(text) if is_credential_value(text) => {
            "a value starting with an authorization scheme (Bearer, Basic, Token) is a credential"
        }
        _ if is_sensitive_field(keys) => "the field is named like a credential",
        _ => return Ok(()),
    };
    Err(format!(
        "{wrong}, and a constant stands in plain text in the configuration (SPEC §9); a \
         credential can be sent in a header, from a credential reference"
    ))
}

/// One pointer applied to a JSON object: a mapped field, or the batch
/// `items_path`.
struct Applied<'a> {
    pointer: &'a str,
    keys: &'a [String],
    items_path: bool,
}

fn applied<'a>(parsed: &'a Parsed) -> impl Iterator<Item = Applied<'a>> {
    parsed
        .fields
        .iter()
        .zip(&parsed.keys)
        .map(|((pointer, _), keys)| Applied {
            pointer,
            keys,
            items_path: false,
        })
}

/// Refuse two pointers of one JSON object when one addresses the other or
/// a field inside it. The request builder applies pointers in order and
/// replaces: a later pointer below an earlier value turns that value into
/// an object, and a later equal or enclosing pointer overwrites the
/// earlier value or subtree. Either way a mapped field never reaches the
/// wire. Keys are compared decoded, so `~2` and `~02` are one key.
fn refuse_overlap(section: &str, mut entries: Vec<Applied<'_>>) -> Result<(), ConfigError> {
    // A pointer sorts directly before the pointers it is a prefix of, so
    // adjacent pairs are enough to find every overlap.
    entries.sort_by(|a, b| a.keys.cmp(b.keys));
    for pair in entries.windows(2) {
        let (first, second) = (&pair[0], &pair[1]);
        if !second.keys.starts_with(first.keys) {
            continue;
        }
        let message = if first.items_path || second.items_path {
            let (field, items) = if first.items_path {
                (second, first)
            } else {
                (first, second)
            };
            format!(
                "[{section}] field {:?} overlaps items_path {:?}: the batch array is inserted \
                 last and replaces any field at, under or above it, so the field never \
                 reaches the wire",
                field.pointer, items.pointer
            )
        } else {
            format!(
                "[{section}] request pointers {:?} and {:?} overlap: one addresses the other \
                 or a field inside it, so one mapped value replaces the other and never \
                 reaches the wire",
                first.pointer, second.pointer
            )
        };
        return Err(invalid(message));
    }
    Ok(())
}

impl BodyConfig {
    /// Parse a JSON body mapping as the HTTP provider builds it, refusing
    /// any mapping the provider cannot build or send as written: unknown
    /// sources and payload encodings, an `encoding` on a non-payload
    /// source, a `value` on any but a constant, a constant that would be a
    /// literal secret, request pointers without a leading `/`, pointers whose
    /// fields would replace one another on the wire (including fields at,
    /// under or above a batch `items_path`), an item source (payload, unit
    /// index, position) among the top-level fields of a batch,
    /// `item_fields` on a per-item body, and an `encoding` of the body,
    /// which only a text body has. `op` names the operation in errors.
    /// Does not look at `type`: a raw or text body sends no fields.
    pub fn request_mapping(&self, op: &str) -> Result<HttpRequestMapping, ConfigError> {
        let body = format!("crypto.http.{op}.body");
        if self.encoding.is_some() {
            return Err(invalid(format!(
                "[{body}] encoding applies to type = \"text\" alone; a JSON body encodes its \
                 payload field: set encoding in that entry of fields or item_fields"
            )));
        }
        let fields = parse_fields(&format!("{body}.fields"), &self.fields)?;
        let item_fields = parse_fields(&format!("{body}.item_fields"), &self.item_fields)?;
        if self.items_path.is_some() {
            // The batch encoder evaluates top-level fields once per request,
            // with no item: an item source there is sent as an empty payload
            // or 0 in every request.
            if let Some((pointer, _)) = fields.fields.iter().find(|(_, s)| s.is_per_item()) {
                return Err(invalid(format!(
                    "[{body}.fields] {pointer:?}: source {:?} describes one item, but a batch \
                     evaluates its top-level fields once per request, with no item, and would \
                     send an empty payload or 0; map it in item_fields",
                    self.fields[pointer].source
                )));
            }
        } else if !item_fields.fields.is_empty() {
            // A per-item body sends `fields` for each item and nothing else.
            return Err(invalid(format!(
                "[{body}.item_fields] are sent only inside a batch (items_path); a per-item \
                 body sends its fields once per item and would drop them, so map them in fields"
            )));
        }
        let items_keys = match &self.items_path {
            Some(path) => Some(pointer_keys(path).ok_or_else(|| {
                invalid(format!("[{body}] items_path {path:?} must start with '/'"))
            })?),
            None => None,
        };

        let mut top: Vec<Applied<'_>> = applied(&fields).collect();
        if let (Some(pointer), Some(keys)) = (&self.items_path, &items_keys) {
            top.push(Applied {
                pointer,
                keys,
                items_path: true,
            });
            // Each batch element is its own object.
            refuse_overlap(
                &format!("{body}.item_fields"),
                applied(&item_fields).collect(),
            )?;
        }
        refuse_overlap(&body, top)?;

        let mapping = HttpRequestMapping {
            fields: fields.fields,
            items_path: self.items_path.clone(),
            item_fields: item_fields.fields,
        };
        let sources = mapping.per_item_fields();
        if !sources
            .iter()
            .any(|(_, source)| matches!(source, HttpFieldSource::Payload(_)))
        {
            return Err(invalid(format!(
                "[{body}] must send a payload field for each item"
            )));
        }
        if mapping.items_path.is_some()
            && !sources
                .iter()
                .any(|(_, source)| *source == HttpFieldSource::UnitIndex)
        {
            return Err(invalid(format!("[{body}.item_fields] must send unit_index for the required response echo, independent of context_binding")));
        }
        Ok(mapping)
    }

    /// SPEC §9 for the constants of a raw body. It sends no field, so its
    /// mappings are ignored with a warning, but a secret in one of them
    /// stands in the configuration all the same.
    pub(super) fn refuse_literal_secrets(&self, op: &str) -> Result<(), ConfigError> {
        for (table, fields) in [("fields", &self.fields), ("item_fields", &self.item_fields)] {
            for (pointer, mapping) in fields {
                let Some(value) = &mapping.value else {
                    continue;
                };
                // A pointer nothing applies need not start with '/'.
                let keys: Vec<String> = pointer.split('/').map(decode_pointer_token).collect();
                refuse_literal_secret(&keys, value).map_err(|error| {
                    invalid(format!(
                        "[crypto.http.{op}.body.{table}] {pointer:?}: {error}"
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// The encoding of a `type = "text"` body, whose whole content is one
    /// item's payload, parsed as the HTTP provider sends it. Refuses the
    /// keys of a JSON mapping: no field would reach the wire. `op` names
    /// the operation in errors.
    pub fn text_encoding(&self, op: &str) -> Result<HttpPayloadEncoding, ConfigError> {
        refuse_text_keys(
            &format!("crypto.http.{op}.body"),
            "sends the encoded payload alone, one unit per request",
            &[
                ("fields", !self.fields.is_empty()),
                ("items_path", self.items_path.is_some()),
                ("item_fields", !self.item_fields.is_empty()),
            ],
        )?;
        HttpPayloadEncoding::parse_or_default(self.encoding.as_deref())
            .map_err(|error| invalid(format!("[crypto.http.{op}.body] {error}")))
    }
}

impl ResponseConfig {
    /// The encoding of a `type = "text"` response, as
    /// [`BodyConfig::text_encoding`].
    pub fn text_encoding(&self, op: &str) -> Result<HttpPayloadEncoding, ConfigError> {
        refuse_text_keys(
            &format!("crypto.http.{op}.response"),
            "is the encoded payload alone, with no unit echo",
            &[
                ("data_path", self.data_path.is_some()),
                ("items_path", self.items_path.is_some()),
                ("item_index_path", self.item_index_path.is_some()),
            ],
        )?;
        HttpPayloadEncoding::parse_or_default(self.encoding.as_deref())
            .map_err(|error| invalid(format!("[crypto.http.{op}.response] {error}")))
    }
}

/// Refuse the keys of a JSON mapping, each with whether it is set, in a
/// `type = "text"` section. Names the keys, never their values.
fn refuse_text_keys(section: &str, is: &str, keys: &[(&str, bool)]) -> Result<(), ConfigError> {
    let set: Vec<&str> = keys
        .iter()
        .filter_map(|(key, set)| set.then_some(*key))
        .collect();
    if set.is_empty() {
        return Ok(());
    }
    Err(invalid(format!(
        "[{section}] type = \"text\" {is}, and takes no {}; remove them or use type = \"json\"",
        set.join(", ")
    )))
}
