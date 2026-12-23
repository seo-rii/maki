//! Wire and dynamic mapping compatibility for borrowed HTTP serialization.

use std::io::Write;

use maki_crypto::{CryptoContext, CryptoError, SecretBuffer};
use maki_format::config::{decode_pointer_token, ConstantValue};
use serde_json::{json, Value};

use super::{request, FieldSource, PayloadEncoding};

/// The golden oracle: the `serde_json::Value` tree the provider built its
/// requests with before `request.rs` serialized them from borrowed input.
/// Each pointer is applied in order, creating intermediate objects and
/// replacing whatever stands in the way, and the tree is serialized once.
/// The borrowed serializer must produce the same bytes and the same errors.
/// Test data only: nothing here holds a secret, so nothing is wiped.
mod oracle {
    use maki_crypto::{CryptoContext, CryptoError};
    use maki_format::config::{decode_pointer_token, ConstantValue};
    use serde_json::{Map, Value};

    use super::FieldSource;

    /// Insert `value` at a JSON pointer, creating intermediate objects.
    pub fn pointer_set(root: &mut Value, pointer: &str, value: Value) -> Result<(), CryptoError> {
        let tokens: Vec<&str> = pointer
            .strip_prefix('/')
            .ok_or_else(|| {
                CryptoError::ProviderFatal(format!("JSON pointer {pointer:?} must start with '/'"))
            })?
            .split('/')
            .collect();
        let mut current = root;
        for (i, token) in tokens.iter().enumerate() {
            if !current.is_object() {
                *current = Value::Object(Map::new());
            }
            let map = current.as_object_mut().unwrap();
            let key = decode_pointer_token(token);
            if i + 1 == tokens.len() {
                map.insert(key, value);
                return Ok(());
            }
            current = map.entry(key).or_insert_with(|| Value::Object(Map::new()));
        }
        unreachable!("splitting a string yields at least one token")
    }

    pub fn scalar(
        source: &FieldSource,
        context: &CryptoContext,
        unit_index: u64,
        batch_index: usize,
        payload: &[u8],
    ) -> Value {
        match source {
            FieldSource::Payload(encoding) => Value::String(encoding.encode(payload)),
            FieldSource::UnitIndex => Value::from(unit_index),
            FieldSource::VolumeId => Value::String(context.volume_uuid.to_string()),
            FieldSource::CompatibilityId => Value::String(context.crypto_compatibility_id.clone()),
            FieldSource::FormatVersion => Value::from(u64::from(context.format_version)),
            FieldSource::BatchIndex => Value::from(batch_index as u64),
            FieldSource::Constant(ConstantValue::Boolean(value)) => Value::Bool(*value),
            FieldSource::Constant(ConstantValue::Integer(value)) => Value::from(*value),
            FieldSource::Constant(ConstantValue::Text(text)) => Value::String(text.clone()),
        }
    }
}

fn context(profile: &str) -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::parse_str("37c891de-8744-4b8e-b9f1-f9d6d485433a").unwrap(),
        format_version: u32::MAX,
        crypto_compatibility_id: profile.into(),
    }
}

fn golden_single(
    fields: &[(String, FieldSource)],
    context: &CryptoContext,
    unit: u64,
    ordinal: usize,
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut root = Value::Object(Default::default());
    for (pointer, source) in fields {
        oracle::pointer_set(
            &mut root,
            pointer,
            oracle::scalar(source, context, unit, ordinal, payload),
        )?;
    }
    Ok(serde_json::to_vec(&root).unwrap())
}

fn golden_batch(
    fields: &[(String, FieldSource)],
    items_path: &str,
    item_fields: &[(String, FieldSource)],
    context: &CryptoContext,
    items: &[(u64, &[u8])],
) -> Result<Vec<u8>, CryptoError> {
    let mut root = Value::Object(Default::default());
    for (pointer, source) in fields {
        oracle::pointer_set(
            &mut root,
            pointer,
            oracle::scalar(source, context, 0, 0, &[]),
        )?;
    }
    let mut array = Vec::with_capacity(items.len());
    for (ordinal, (unit, payload)) in items.iter().enumerate() {
        let mut element = Value::Object(Default::default());
        for (pointer, source) in item_fields {
            oracle::pointer_set(
                &mut element,
                pointer,
                oracle::scalar(source, context, *unit, ordinal, payload),
            )?;
        }
        array.push(element);
    }
    oracle::pointer_set(&mut root, items_path, Value::Array(array))?;
    Ok(serde_json::to_vec(&root).unwrap())
}

/// BUG-024: request pointers decode RFC 6901 escapes (`~1` → `/`, `~0` →
/// `~`) the same way `Value::pointer` does on the response side. A vendor
/// field literally named `key/slot` is addressed as `/key~1slot` and must
/// be sent as the field `key/slot`, not `key~1slot`.
#[test]
fn request_pointers_decode_rfc6901_escapes() {
    let context = context("profile");
    let fields = vec![
        ("/key~1slot".into(), FieldSource::UnitIndex),
        ("/tilde~0field".into(), FieldSource::BatchIndex),
        ("/nested/~01combo".into(), FieldSource::CompatibilityId),
        (
            "/a/b".into(),
            FieldSource::Payload(PayloadEncoding::HexLower),
        ),
    ];
    let encoded = request::encode_single(&fields, &context, 13, 7, b"\x01").unwrap();
    let root: Value = serde_json::from_slice(encoded.expose()).unwrap();

    // The written field names are the decoded ones.
    assert_eq!(root["key/slot"], json!(13));
    assert_eq!(root["tilde~field"], json!(7));
    assert_eq!(root["nested"]["~1combo"], json!("profile"));
    assert_eq!(root["a"]["b"], json!("01"));
    assert!(root.get("key~1slot").is_none(), "escape was not decoded");
    assert!(root.get("tilde~0field").is_none(), "escape was not decoded");

    // Request and response rules agree: what the request wrote is exactly
    // what Value::pointer reads back for the same pointer string.
    for (pointer, value) in [
        ("/key~1slot", json!(13)),
        ("/tilde~0field", json!(7)),
        ("/nested/~01combo", json!("profile")),
        ("/a/b", json!("01")),
    ] {
        assert_eq!(root.pointer(pointer), Some(&value), "{pointer}");
    }
}

#[test]
fn decode_pointer_token_matches_rfc6901_order() {
    assert_eq!(decode_pointer_token("~01"), "~1");
    assert_eq!(decode_pointer_token("~1~0"), "/~");
    assert_eq!(decode_pointer_token("plain"), "plain");
    for first in ["", "~0", "~1", "~01", "~2", "~~", "/", "한글"] {
        for second in ["", "~0", "~1", "~01", "~2", "~~", "/", "한글"] {
            let token = format!("{first}{second}");
            assert_eq!(
                decode_pointer_token(&token),
                token.replace("~1", "/").replace("~0", "~"),
                "{token:?}"
            );
        }
    }
}

#[test]
fn borrowed_request_preserves_wire_bytes_for_all_payload_encodings() {
    for profile in ["borrowed-http", "quotes\" slash\\ line\n nul\0 한글"] {
        let context = context(profile);
        for encoding in [
            PayloadEncoding::Base64,
            PayloadEncoding::Base64Unpadded,
            PayloadEncoding::Base64Url,
            PayloadEncoding::Base64UrlPadded,
            PayloadEncoding::HexLower,
            PayloadEncoding::HexUpper,
        ] {
            let fields = vec![
                ("/z/data".into(), FieldSource::Payload(encoding)),
                ("/unit".into(), FieldSource::UnitIndex),
                ("/profile".into(), FieldSource::CompatibilityId),
                ("/volume".into(), FieldSource::VolumeId),
                ("/format".into(), FieldSource::FormatVersion),
                ("/ordinal".into(), FieldSource::BatchIndex),
            ];
            for length in [0, 1, 2, 3, 767, 768, 769, 4096] {
                let payload: Vec<_> = (0..length).map(|index| index as u8).collect();
                let expected =
                    golden_single(&fields, &context, u64::MAX, usize::MAX, &payload).unwrap();
                let encoded =
                    request::encode_single(&fields, &context, u64::MAX, usize::MAX, &payload)
                        .unwrap();
                assert_eq!(
                    encoded.expose(),
                    expected.as_slice(),
                    "{encoding:?} {length}"
                );
            }
        }
    }
}

/// The length pass counts a constant as the bytes the second pass writes,
/// escapes included.
#[test]
fn constants_keep_their_json_type_and_exact_length() {
    let context = context("profile");
    let constants = [
        ConstantValue::Boolean(true),
        ConstantValue::Boolean(false),
        ConstantValue::Integer(0),
        ConstantValue::Integer(i64::MIN),
        ConstantValue::Integer(i64::MAX),
        ConstantValue::Text(String::new()),
        ConstantValue::Text("quotes\" slash\\ line\n nul\0 한글".into()),
    ];
    let fields: Vec<_> = constants
        .into_iter()
        .enumerate()
        .map(|(at, value)| (format!("/constant/{at}"), FieldSource::Constant(value)))
        .chain([(
            "/data".into(),
            FieldSource::Payload(PayloadEncoding::Base64),
        )])
        .collect();
    let expected = golden_single(&fields, &context, 1, 0, b"payload").unwrap();
    let encoded = request::encode_single(&fields, &context, 1, 0, b"payload").unwrap();
    assert_eq!(encoded.expose(), expected.as_slice());

    let items = [(1, &b"a"[..]), (2, &b"bc"[..])];
    let expected = golden_batch(&fields[..7], "/items", &fields, &context, &items).unwrap();
    let encoded = request::encode_batch(&fields[..7], "/items", &fields, &context, &items).unwrap();
    assert_eq!(encoded.expose(), expected.as_slice());

    // As for a literal header or query value: the name check cannot know
    // every secret, so the value is in no debug output.
    let debug = format!("{fields:?}");
    assert!(
        !debug.contains("quotes") && !debug.contains("9223372036854775807"),
        "{debug}"
    );
}

#[test]
fn borrowed_request_preserves_decoded_key_order_and_replacement_semantics() {
    let context = context("profile");
    let payload = b"reversible payload";
    let field_sets = [
        vec![
            ("/~".into(), FieldSource::Payload(PayloadEncoding::Base64)),
            ("/~0".into(), FieldSource::UnitIndex),
            ("/Z".into(), FieldSource::UnitIndex),
            ("/~1".into(), FieldSource::CompatibilityId),
            ("/~01".into(), FieldSource::VolumeId),
            ("/a//b".into(), FieldSource::BatchIndex),
            ("/".into(), FieldSource::FormatVersion),
            ("/0".into(), FieldSource::UnitIndex),
            ("/-".into(), FieldSource::BatchIndex),
            ("/한글\"\\\n".into(), FieldSource::CompatibilityId),
            ("/invalid~2escape".into(), FieldSource::VolumeId),
        ],
        vec![
            ("/a".into(), FieldSource::Payload(PayloadEncoding::HexLower)),
            ("/a/b".into(), FieldSource::CompatibilityId),
            ("/a".into(), FieldSource::VolumeId),
            ("/a/c".into(), FieldSource::UnitIndex),
            ("/a/c".into(), FieldSource::FormatVersion),
        ],
        vec![
            ("/a/b".into(), FieldSource::Payload(PayloadEncoding::Base64)),
            ("/a/c".into(), FieldSource::CompatibilityId),
            ("/a".into(), FieldSource::UnitIndex),
        ],
        Vec::new(),
    ];
    for fields in field_sets {
        let expected = golden_single(&fields, &context, 13, 7, payload).unwrap();
        let encoded = request::encode_single(&fields, &context, 13, 7, payload).unwrap();
        assert_eq!(encoded.expose(), expected.as_slice());
    }
}

#[test]
fn borrowed_batch_preserves_root_collisions_item_order_and_empty_payloads() {
    let context = context("quotes\" 한글");
    let item_fields = vec![
        ("/unit".into(), FieldSource::UnitIndex),
        ("/ordinal".into(), FieldSource::BatchIndex),
        ("/data/overwritten".into(), FieldSource::CompatibilityId),
        (
            "/data".into(),
            FieldSource::Payload(PayloadEncoding::Base64Url),
        ),
    ];
    for (fields, items_path) in [
        (
            vec![
                ("/items/tail".into(), FieldSource::UnitIndex),
                (
                    "/root_data".into(),
                    FieldSource::Payload(PayloadEncoding::HexUpper),
                ),
            ],
            "/items",
        ),
        (
            vec![("/envelope".into(), FieldSource::VolumeId)],
            "/envelope/items",
        ),
        (vec![("/a/b".into(), FieldSource::FormatVersion)], "/a"),
        (vec![("/".into(), FieldSource::CompatibilityId)], "/"),
    ] {
        for lengths in [&[][..], &[0][..], &[1, 2, 3, 769][..]] {
            let items: Vec<_> = lengths
                .iter()
                .enumerate()
                .map(|(index, length)| {
                    (
                        u64::MAX - index as u64,
                        SecretBuffer::from_slice(&vec![index as u8; *length]),
                    )
                })
                .collect();
            let items: Vec<_> = items
                .iter()
                .map(|(unit, data)| (*unit, data.expose()))
                .collect();
            let expected =
                golden_batch(&fields, items_path, &item_fields, &context, &items).unwrap();
            let encoded =
                request::encode_batch(&fields, items_path, &item_fields, &context, &items).unwrap();
            assert_eq!(encoded.expose(), expected.as_slice());
        }
    }
}

#[test]
fn borrowed_batch_preserves_mapping_error_order_for_empty_and_nonempty_items() {
    let context = context("profile");
    let malformed_root = vec![("bad-root".into(), FieldSource::CompatibilityId)];
    let malformed_item = vec![(
        "bad-item".into(),
        FieldSource::Payload(PayloadEncoding::HexLower),
    )];
    let valid = vec![("/field".into(), FieldSource::UnitIndex)];
    let empty = [];
    let one = [(1, &b"payload"[..])];
    for (fields, path, item_fields, items) in [
        (&malformed_root, "bad-items", &malformed_item, &one[..]),
        (&valid, "bad-items", &malformed_item, &one[..]),
        (&valid, "bad-items", &malformed_item, &empty[..]),
        (&valid, "/items", &malformed_item, &empty[..]),
    ] {
        let expected = golden_batch(fields, path, item_fields, &context, items);
        let encoded = request::encode_batch(fields, path, item_fields, &context, items);
        match (expected, encoded) {
            (Ok(expected), Ok(encoded)) => assert_eq!(encoded.expose(), expected.as_slice()),
            (Err(expected), Err(encoded)) => {
                assert!(matches!(encoded, CryptoError::ProviderFatal(_)));
                assert_eq!(encoded.to_string(), expected.to_string());
            }
            other => panic!("mapping outcome changed: {other:?}"),
        }
    }
    for pointer in ["", "missing-leading-slash"] {
        let fields = vec![(
            pointer.into(),
            FieldSource::Payload(PayloadEncoding::Base64),
        )];
        let expected = golden_single(&fields, &context, 0, 0, b"payload").unwrap_err();
        let encoded = request::encode_single(&fields, &context, 0, 0, b"payload").unwrap_err();
        assert_eq!(encoded.to_string(), expected.to_string());
    }
}

#[test]
fn http_request_length_counting_rejects_overflow_before_advancing() {
    let mut counter = maki_crypto::remote::RequestLength::new(usize::MAX);
    counter.write_all(&[1, 2, 3]).unwrap();
    assert_eq!(counter.bytes(), 3);
    assert!(counter.add_bytes(usize::MAX).is_err());
    assert_eq!(counter.bytes(), 3);
    counter.add_bytes(isize::MAX as usize - 3).unwrap();
    assert!(counter.write_all(&[1, 2]).is_err());
    assert_eq!(counter.bytes(), isize::MAX as usize);
}

#[test]
fn only_surviving_payload_mappings_are_encoded_once() {
    let context = context("profile\n\"\\");
    let bytes = [0xfc; 65];
    let items = [(0, &bytes[..63]), (1, &bytes[..64]), (2, &bytes[..])];
    for encoding in [
        PayloadEncoding::Base64,
        PayloadEncoding::Base64Unpadded,
        PayloadEncoding::Base64Url,
        PayloadEncoding::Base64UrlPadded,
        PayloadEncoding::HexLower,
        PayloadEncoding::HexUpper,
    ] {
        let fields = [
            ("/data".into(), FieldSource::Payload(encoding)),
            ("/meta".into(), FieldSource::Payload(encoding)),
            ("/meta/id".into(), FieldSource::CompatibilityId),
        ];
        request::PAYLOADS_ENCODED.set(0);
        let batch = request::encode_batch(&[], "/items", &fields, &context, &items).unwrap();
        assert_eq!(request::PAYLOADS_ENCODED.get(), items.len());
        assert_eq!(
            batch.expose(),
            golden_batch(&[], "/items", &fields, &context, &items).unwrap()
        );
        request::PAYLOADS_ENCODED.set(0);
        let single = request::encode_single(&fields, &context, 0, 0, &bytes).unwrap();
        assert_eq!(request::PAYLOADS_ENCODED.get(), 1);
        assert_eq!(
            single.expose(),
            golden_single(&fields, &context, 0, 0, &bytes).unwrap()
        );
    }
}
