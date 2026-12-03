//! The packaged `.proto` is the contract vendors implement from, and nothing
//! generates code from it: the provider's codec (`WireRequest`,
//! `WireResponse`, `WireItem`) and the public `CryptoBatchRequest`,
//! `CryptoBatchResponse` and `CryptoItem` are written by hand. These tests
//! read `packaging/examples/maki-crypto.proto` and compare every message,
//! field name, type, label and tag with what those structs put on the wire,
//! and its service with the default method paths, so a field added or
//! renumbered on one side alone fails here instead of at a vendor's attach.

use std::collections::BTreeSet;

use prost::bytes::Buf;
use prost::encoding::{decode_key, decode_varint, WireType};
use prost::Message;

use super::protected::{WireItem, WireRequest, WireResponse};
use super::{CryptoBatchRequest, CryptoBatchResponse, CryptoItem};
use maki_crypto::SecretBuffer;
use maki_format::config::{DEFAULT_GRPC_DECRYPT_PATH, DEFAULT_GRPC_ENCRYPT_PATH};

const PROTO_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/examples/maki-crypto.proto"
);

// ------------------------------------------------------------ the .proto

#[derive(Debug, Default)]
struct Proto {
    syntax: Option<String>,
    package: Option<String>,
    services: Vec<ServiceDef>,
    messages: Vec<MessageDef>,
}

#[derive(Debug)]
struct ServiceDef {
    name: String,
    rpcs: Vec<RpcDef>,
}

#[derive(Debug, PartialEq)]
struct RpcDef {
    name: String,
    request: String,
    response: String,
}

#[derive(Debug)]
struct MessageDef {
    name: String,
    fields: Vec<FieldDef>,
}

#[derive(Debug)]
struct FieldDef {
    repeated: bool,
    ty: String,
    name: String,
    tag: u32,
}

impl Proto {
    fn message(&self, name: &str) -> &MessageDef {
        self.messages
            .iter()
            .find(|message| message.name == name)
            .unwrap_or_else(|| panic!("the .proto declares no message {name}"))
    }
}

fn identifier(text: &str, line: usize) -> String {
    let ok = text
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    assert!(ok, "line {line}: `{text}` is not a plain identifier");
    text.to_owned()
}

/// `Name {` → `Name`.
fn block_name(rest: &str, line: usize) -> String {
    let name = rest
        .strip_suffix('{')
        .unwrap_or_else(|| panic!("line {line}: expected `{{` at the end"));
    identifier(name.trim(), line)
}

/// `(Type)` → `Type`.
fn parenthesized(text: &str, line: usize) -> String {
    let inner = text
        .trim()
        .strip_prefix('(')
        .and_then(|t| t.strip_suffix(')'))
        .unwrap_or_else(|| panic!("line {line}: expected a parenthesized type"));
    identifier(inner.trim(), line)
}

/// The subset of proto3 the contract uses. Anything else (options, oneof,
/// map, optional, nested or block-commented declarations) fails the parse,
/// so the comparison below never passes by skipping a construct it does not
/// understand.
fn parse_proto(text: &str) -> Proto {
    enum Scope {
        Top,
        Service,
        Message,
    }
    let mut proto = Proto::default();
    let mut scope = Scope::Top;
    // `str::lines` also ends a line at `\r\n`: a Windows checkout has CRLF.
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        assert!(
            !raw.contains("/*"),
            "line {line}: block comments are not supported"
        );
        let code = raw.split("//").next().unwrap_or_default().trim();
        if code.is_empty() {
            continue;
        }
        match scope {
            Scope::Top => {
                if let Some(rest) = code.strip_prefix("syntax") {
                    let value = rest
                        .trim()
                        .strip_prefix('=')
                        .and_then(|v| v.trim().strip_suffix(';'))
                        .unwrap_or_else(|| panic!("line {line}: malformed syntax statement"));
                    assert!(proto.syntax.is_none(), "line {line}: second syntax");
                    proto.syntax = Some(value.trim().trim_matches('"').to_owned());
                } else if let Some(rest) = code.strip_prefix("package ") {
                    let name = rest
                        .strip_suffix(';')
                        .unwrap_or_else(|| panic!("line {line}: malformed package"));
                    assert!(proto.package.is_none(), "line {line}: second package");
                    proto.package = Some(identifier(name.trim(), line));
                } else if let Some(rest) = code.strip_prefix("service ") {
                    proto.services.push(ServiceDef {
                        name: block_name(rest, line),
                        rpcs: Vec::new(),
                    });
                    scope = Scope::Service;
                } else if let Some(rest) = code.strip_prefix("message ") {
                    proto.messages.push(MessageDef {
                        name: block_name(rest, line),
                        fields: Vec::new(),
                    });
                    scope = Scope::Message;
                } else {
                    panic!("line {line}: unsupported top-level statement `{code}`");
                }
            }
            Scope::Service => {
                if code == "}" {
                    scope = Scope::Top;
                    continue;
                }
                // rpc Name(Request) returns (Response);
                let rest = code
                    .strip_prefix("rpc ")
                    .and_then(|r| r.strip_suffix(';'))
                    .unwrap_or_else(|| panic!("line {line}: unsupported service entry `{code}`"));
                let open = rest
                    .find('(')
                    .unwrap_or_else(|| panic!("line {line}: rpc without a request type"));
                let (name, rest) = rest.split_at(open);
                let (request, response) = rest
                    .split_once(" returns ")
                    .unwrap_or_else(|| panic!("line {line}: rpc without `returns`"));
                let rpc = RpcDef {
                    name: identifier(name.trim(), line),
                    request: parenthesized(request, line),
                    response: parenthesized(response, line),
                };
                proto.services.last_mut().unwrap().rpcs.push(rpc);
            }
            Scope::Message => {
                if code == "}" {
                    scope = Scope::Top;
                    continue;
                }
                // [repeated] type name = tag;
                let (declaration, tag) = code
                    .strip_suffix(';')
                    .and_then(|c| c.split_once('='))
                    .unwrap_or_else(|| panic!("line {line}: unsupported message entry `{code}`"));
                let tag: u32 = tag
                    .trim()
                    .parse()
                    .unwrap_or_else(|_| panic!("line {line}: `{}` is not a tag", tag.trim()));
                let words: Vec<&str> = declaration.split_whitespace().collect();
                let (repeated, ty, name) = match words.as_slice() {
                    ["repeated", ty, name] => (true, *ty, *name),
                    [ty, name] => (false, *ty, *name),
                    _ => panic!("line {line}: unsupported field `{code}`"),
                };
                let field = FieldDef {
                    repeated,
                    ty: identifier(ty, line),
                    name: identifier(name, line),
                    tag,
                };
                proto.messages.last_mut().unwrap().fields.push(field);
            }
        }
    }
    assert!(
        matches!(scope, Scope::Top),
        "the .proto ends inside a block"
    );
    proto
}

fn packaged_proto() -> Proto {
    let text = std::fs::read_to_string(PROTO_PATH)
        .unwrap_or_else(|e| panic!("cannot read {PROTO_PATH}: {e}"));
    parse_proto(&text)
}

// ------------------------------------------------------------ the wire

#[derive(Debug)]
enum WireValue {
    Varint(u64),
    Delimited(Vec<u8>),
}

/// Every field of an encoded message, in order, by tag.
fn wire_fields(mut buf: &[u8]) -> Vec<(u32, WireValue)> {
    let mut fields = Vec::new();
    while buf.has_remaining() {
        let (tag, wire_type) = decode_key(&mut buf).expect("a field key");
        let value = match wire_type {
            WireType::Varint => WireValue::Varint(decode_varint(&mut buf).expect("a varint")),
            WireType::LengthDelimited => {
                let len = decode_varint(&mut buf).expect("a length") as usize;
                assert!(len <= buf.len(), "a length past the end of the message");
                let (value, rest) = buf.split_at(len);
                buf = rest;
                WireValue::Delimited(value.to_vec())
            }
            other => panic!("field {tag} is encoded as {other:?}, which the contract never uses"),
        };
        fields.push((tag, value));
    }
    fields
}

/// What one occurrence of a field was set to in the Rust struct. Each
/// variant takes the struct's field typed as the variant expects, so a
/// change of a field's Rust type fails to compile here.
enum Value<'a> {
    U64(u64),
    U32(u32),
    Str(&'a str),
    Bytes(&'a [u8]),
    Message(Fields<'a>),
}

/// The fields of one message by `.proto` name, with every occurrence.
type Fields<'a> = Vec<(&'static str, Vec<Value<'a>>)>;

/// Check an encoded message of the `.proto` message `name` against what its
/// struct was set to. The structs set every field to a value proto3 encodes
/// (no defaults), and every repeated field to more than one element.
fn check_message(proto: &Proto, name: &str, encoded: &[u8], expected: &Fields<'_>) {
    let message = proto.message(name);
    let declared: BTreeSet<&str> = message.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        declared.len(),
        message.fields.len(),
        "{name}: a field name occurs twice in the .proto"
    );
    let tags: BTreeSet<u32> = message.fields.iter().map(|f| f.tag).collect();
    assert_eq!(
        tags.len(),
        message.fields.len(),
        "{name}: a tag occurs twice in the .proto"
    );
    let set: BTreeSet<&str> = expected.iter().map(|(field, _)| *field).collect();
    assert_eq!(
        declared, set,
        "{name}: the .proto's fields differ from the Rust struct's"
    );

    let encoded = wire_fields(encoded);
    for (tag, _) in &encoded {
        assert!(
            tags.contains(tag),
            "{name}: the Rust struct encodes field {tag}, which the .proto does not declare"
        );
    }
    for field in &message.fields {
        let values = &expected
            .iter()
            .find(|(name, _)| *name == field.name)
            .unwrap()
            .1;
        if field.repeated {
            assert!(
                values.len() > 1,
                "{name}.{} is repeated in the .proto, but the Rust struct holds one",
                field.name
            );
        } else {
            assert_eq!(
                values.len(),
                1,
                "{name}.{} is not repeated in the .proto",
                field.name
            );
        }
        let occurrences: Vec<&WireValue> = encoded
            .iter()
            .filter(|(tag, _)| *tag == field.tag)
            .map(|(_, value)| value)
            .collect();
        assert_eq!(
            occurrences.len(),
            values.len(),
            "{name}.{}: the Rust struct does not encode it as field {}",
            field.name,
            field.tag
        );
        for (value, wire) in values.iter().zip(occurrences) {
            let context = format!("{name}.{} = {} ({})", field.name, field.tag, field.ty);
            match (field.ty.as_str(), value, wire) {
                ("uint64", Value::U64(v), WireValue::Varint(w)) => assert_eq!(w, v, "{context}"),
                ("uint32", Value::U32(v), WireValue::Varint(w)) => {
                    assert_eq!(*w, u64::from(*v), "{context}")
                }
                ("string", Value::Str(v), WireValue::Delimited(w)) => {
                    assert_eq!(w.as_slice(), v.as_bytes(), "{context}")
                }
                ("bytes", Value::Bytes(v), WireValue::Delimited(w)) => {
                    assert_eq!(w.as_slice(), *v, "{context}")
                }
                (ty, Value::Message(fields), WireValue::Delimited(w))
                    if proto.messages.iter().any(|m| m.name == ty) =>
                {
                    check_message(proto, ty, w, fields)
                }
                (_, _, wire) => {
                    panic!("{context}: the Rust struct holds another type, encoded as {wire:?}")
                }
            }
        }
    }
}

fn wire_item_fields(item: &WireItem) -> Fields<'_> {
    vec![
        ("unit_index", vec![Value::U64(item.unit_index)]),
        ("data", vec![Value::Bytes(item.data.expose())]),
    ]
}

fn public_item_fields(item: &CryptoItem) -> Fields<'_> {
    vec![
        ("unit_index", vec![Value::U64(item.unit_index)]),
        ("data", vec![Value::Bytes(&item.data)]),
    ]
}

fn wire_items() -> Vec<WireItem> {
    vec![
        WireItem {
            unit_index: 300,
            data: SecretBuffer::from_slice(&[0x00, 0x7f, 0xff]),
        },
        WireItem {
            unit_index: u64::MAX,
            data: SecretBuffer::from_slice(&[0x5a]),
        },
    ]
}

fn public_items() -> Vec<CryptoItem> {
    vec![
        CryptoItem {
            unit_index: 300,
            data: vec![0x00, 0x7f, 0xff],
        },
        CryptoItem {
            unit_index: u64::MAX,
            data: vec![0x5a],
        },
    ]
}

// ------------------------------------------------------------ the tests

#[test]
fn the_packaged_proto_declares_the_messages_the_provider_encodes() {
    let proto = packaged_proto();
    assert_eq!(proto.syntax.as_deref(), Some("proto3"));
    let names: BTreeSet<&str> = proto.messages.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(
        names,
        BTreeSet::from(["CryptoItem", "CryptoBatchRequest", "CryptoBatchResponse"]),
        "the .proto declares other messages than the provider sends and reads"
    );

    // The provider's codec: what is sent and read.
    let request = WireRequest {
        volume_id: "6f1c2a0e-5d3b-4a7e-9c11-2b8d4e6f0a13".into(),
        compatibility_id: "profile-1".into(),
        items: wire_items(),
        format_version: 4,
    };
    check_message(
        &proto,
        "CryptoBatchRequest",
        &request.encode_to_vec(),
        &vec![
            ("volume_id", vec![Value::Str(&request.volume_id)]),
            (
                "compatibility_id",
                vec![Value::Str(&request.compatibility_id)],
            ),
            (
                "items",
                request
                    .items
                    .iter()
                    .map(|item| Value::Message(wire_item_fields(item)))
                    .collect(),
            ),
            ("format_version", vec![Value::U32(request.format_version)]),
        ],
    );
    let response = WireResponse {
        items: wire_items(),
    };
    check_message(
        &proto,
        "CryptoBatchResponse",
        &response.encode_to_vec(),
        &vec![(
            "items",
            response
                .items
                .iter()
                .map(|item| Value::Message(wire_item_fields(item)))
                .collect(),
        )],
    );

    // The public structs the tests' fake servers use.
    let request = CryptoBatchRequest {
        volume_id: "6f1c2a0e-5d3b-4a7e-9c11-2b8d4e6f0a13".into(),
        compatibility_id: "profile-1".into(),
        items: public_items(),
        format_version: 4,
    };
    check_message(
        &proto,
        "CryptoBatchRequest",
        &request.encode_to_vec(),
        &vec![
            ("volume_id", vec![Value::Str(&request.volume_id)]),
            (
                "compatibility_id",
                vec![Value::Str(&request.compatibility_id)],
            ),
            (
                "items",
                request
                    .items
                    .iter()
                    .map(|item| Value::Message(public_item_fields(item)))
                    .collect(),
            ),
            ("format_version", vec![Value::U32(request.format_version)]),
        ],
    );
    let response = CryptoBatchResponse {
        items: public_items(),
    };
    check_message(
        &proto,
        "CryptoBatchResponse",
        &response.encode_to_vec(),
        &vec![(
            "items",
            response
                .items
                .iter()
                .map(|item| Value::Message(public_item_fields(item)))
                .collect(),
        )],
    );
}

#[test]
fn the_packaged_proto_serves_the_default_method_paths() {
    let proto = packaged_proto();
    let package = proto
        .package
        .as_deref()
        .expect("the .proto names a package");
    assert_eq!(proto.services.len(), 1, "one service");
    let service = &proto.services[0];
    let rpc = |name: &str| RpcDef {
        name: name.into(),
        request: "CryptoBatchRequest".into(),
        response: "CryptoBatchResponse".into(),
    };
    assert_eq!(service.rpcs, [rpc("EncryptBatch"), rpc("DecryptBatch")]);
    let path = |rpc: &str| format!("/{package}.{}/{rpc}", service.name);
    assert_eq!(path("EncryptBatch"), DEFAULT_GRPC_ENCRYPT_PATH);
    assert_eq!(path("DecryptBatch"), DEFAULT_GRPC_DECRYPT_PATH);
}

#[test]
fn the_proto_reader_refuses_what_it_does_not_compare() {
    let header = "syntax = \"proto3\";\r\npackage maki;\r\n";
    // CRLF line ends parse.
    let proto = parse_proto(&format!(
        "{header}message M {{\r\n  repeated CryptoItem items = 3; // note\r\n}}\r\n"
    ));
    let field = &proto.message("M").fields[0];
    assert!(field.repeated);
    assert_eq!(
        (field.ty.as_str(), field.name.as_str(), field.tag),
        ("CryptoItem", "items", 3)
    );

    for body in [
        "message M {\n  optional uint32 a = 1;\n}\n",
        "message M {\n  uint32 a = 1 [deprecated = true];\n}\n",
        "message M {\n  map<string, string> a = 1;\n}\n",
        "message M {\n  oneof o {\n  }\n}\n",
        "message M {\n  message N {\n  }\n}\n",
        "message M {\n  reserved 5;\n}\n",
        "/* x */ message M {\n}\n",
        "option java_package = \"x\";\n",
        "import \"other.proto\";\n",
        "message M {\n",
    ] {
        let text = format!("{header}{body}");
        assert!(
            std::panic::catch_unwind(|| parse_proto(&text)).is_err(),
            "accepted:\n{text}"
        );
    }
}
