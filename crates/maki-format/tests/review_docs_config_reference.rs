//! The key reference of `docs/configuration.md` must list exactly the keys
//! the configuration structs accept, and state the defaults they apply.
//!
//! The keys come from the structs themselves: serde's derive hands every
//! struct's field names (after renaming) to `deserialize_struct`, which a
//! recording deserializer captures, so a new field fails here until the
//! reference has a row for it. A default written as a code span is a TOML
//! value: setting the key to it must parse to the same configuration as
//! leaving it out. A default of `required` must be a key the parser cannot do
//! without, and any other key must be one it can.

use std::collections::BTreeSet;
use std::path::Path;

use maki_format::config::{
    parse_config, BackingSection, BatchSection, BodyConfig, CacheSection, CapabilitiesSection,
    CircuitBreakerSection, ContainerSection, ControlSection, CredentialRef, CryptoSection,
    EndpointConfig, FieldMapping, GrpcSection, HttpOpConfig, HttpSection, LimitsSection,
    MemoryBudgetSection, NbdSection, RemoteWitnessSection, ResponseConfig, RetryBudgetSection,
    RetrySection, RollbackProtectionSection, SecuritySection, TlsConfig, TransportSection,
    VolumeConfig, VolumeSection,
};
use serde::de::{self, DeserializeOwned, Deserializer, Visitor};
use toml::{Table, Value};

/// A deserializer that records the field list a derived struct asks for.
struct Recorder<'a>(&'a mut Option<&'static [&'static str]>);

impl<'de> Deserializer<'de> for Recorder<'_> {
    type Error = de::value::Error;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(de::Error::custom("not a struct"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        *self.0 = Some(fields);
        Err(de::Error::custom("recorded"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

fn fields<T: DeserializeOwned>() -> BTreeSet<String> {
    let mut recorded = None;
    let _ = T::deserialize(Recorder(&mut recorded));
    recorded
        .expect("a derived struct")
        .iter()
        .map(|field| field.to_string())
        .collect()
}

/// One subsection of the reference: its heading, the keys its struct
/// accepts, and where the keys sit in a configuration, or `None` where a
/// default cannot be set on its own (array elements, inline references).
struct Section {
    heading: &'static str,
    keys: BTreeSet<String>,
    path: Option<&'static [&'static str]>,
}

fn sections() -> Vec<Section> {
    fn section<T: DeserializeOwned>(
        heading: &'static str,
        path: Option<&'static [&'static str]>,
    ) -> Section {
        Section {
            heading,
            keys: fields::<T>(),
            path,
        }
    }
    vec![
        section::<VolumeConfig>("Top level", Some(&[])),
        section::<VolumeSection>("`[volume]`", Some(&["volume"])),
        section::<CryptoSection>("`[crypto]`", Some(&["crypto"])),
        section::<CapabilitiesSection>(
            "`[crypto.capabilities]`",
            Some(&["crypto", "capabilities"]),
        ),
        section::<BatchSection>("`[crypto.batch]`", Some(&["crypto", "batch"])),
        section::<RetrySection>("`[crypto.retry]`", Some(&["crypto", "retry"])),
        section::<RetryBudgetSection>("`[crypto.retry_budget]`", Some(&["crypto", "retry_budget"])),
        section::<CircuitBreakerSection>(
            "`[crypto.circuit_breaker]`",
            Some(&["crypto", "circuit_breaker"]),
        ),
        section::<HttpSection>("`[crypto.http]`", Some(&["crypto", "http"])),
        section::<HttpOpConfig>(
            "`[crypto.http.<operation>]`",
            Some(&["crypto", "http", "encrypt"]),
        ),
        section::<BodyConfig>(
            "`[crypto.http.<operation>.body]`",
            Some(&["crypto", "http", "encrypt", "body"]),
        ),
        section::<FieldMapping>("Field mappings", None),
        section::<ResponseConfig>(
            "`[crypto.http.<operation>.response]`",
            Some(&["crypto", "http", "encrypt", "response"]),
        ),
        section::<TransportSection>("`[crypto.websocket]`", Some(&["crypto", "websocket"])),
        section::<GrpcSection>("`[crypto.grpc]`", Some(&["crypto", "grpc"])),
        section::<EndpointConfig>("`[[crypto.<transport>.endpoint]]`", None),
        section::<TlsConfig>(
            "`[crypto.<transport>.tls]`",
            Some(&["crypto", "http", "tls"]),
        ),
        section::<CredentialRef>("Credential references", None),
        section::<LimitsSection>("`[limits]`", Some(&["limits"])),
        section::<BackingSection>("`[backing]`", Some(&["backing"])),
        section::<ContainerSection>("`[backing.container]`", Some(&["backing", "container"])),
        section::<RollbackProtectionSection>(
            "`[backing.rollback_protection]`",
            Some(&["backing", "rollback_protection"]),
        ),
        section::<RemoteWitnessSection>(
            "`[backing.rollback_protection.remote]`",
            Some(&["backing", "rollback_protection", "remote"]),
        ),
        section::<CacheSection>("`[cache]`", Some(&["cache"])),
        section::<NbdSection>("`[nbd]`", Some(&["nbd"])),
        section::<ControlSection>("`[control]`", Some(&["control"])),
        section::<SecuritySection>("`[security]`", Some(&["security"])),
        section::<MemoryBudgetSection>(
            "`[security.memory_budget]`",
            Some(&["security", "memory_budget"]),
        ),
    ]
}

/// Every table the reference describes, each holding only its required
/// keys. It is parsed, never validated: the sections of three transports
/// and both witness kinds cannot be valid together.
const BASE: &str = r#"
config_schema_version = 1

[volume]
name = "reference"
max_virtual_size = "1GiB"

[crypto]
provider = "remote-http"
crypto_compatibility_id = "reference-v1"

[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4128

[crypto.http]
[crypto.http.tls]
[crypto.http.encrypt]
path = "/encrypt"
[crypto.http.encrypt.body]
[crypto.http.encrypt.response]
[crypto.http.decrypt]
path = "/decrypt"

[crypto.websocket]
[crypto.grpc]

[backing]
root = "/var/lib/maki/reference"

[backing.container]
layout = "write-oblivious"

[backing.rollback_protection]
capacity = "64MiB"

[backing.rollback_protection.remote]
server_name = "witness.example.test"
timeout_ms = 5000
ca_file = "/etc/maki/witness-ca.pem"
client_cert_file = "/etc/maki/writer.cert.pem"
client_key_file = "/etc/maki/witness/writer.key.pem"

[security.memory_budget]
max_bytes = "256MiB"
startup_headroom_bytes = "16MiB"
required_memlock_bytes = "32MiB"
"#;

struct Row {
    key: String,
    default: String,
}

/// The `### ` subsections of `## Key reference` and their table rows.
fn reference() -> Vec<(String, Vec<Row>)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/configuration.md");
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines = text.lines().map(str::trim_end);
    assert!(
        lines.any(|line| line == "## Key reference"),
        "docs/configuration.md has no \"## Key reference\" section"
    );
    let mut found: Vec<(String, Vec<Row>)> = Vec::new();
    for line in lines {
        if line.starts_with("## ") {
            break;
        }
        if let Some(heading) = line.strip_prefix("### ") {
            found.push((heading.to_string(), Vec::new()));
            continue;
        }
        if !line.starts_with('|') {
            continue;
        }
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        if cells.first() == Some(&"Key") || cells.iter().all(|cell| cell.starts_with("---")) {
            continue;
        }
        assert_eq!(cells.len(), 4, "a key reference row needs 4 cells: {line}");
        let key = cells[0]
            .strip_prefix('`')
            .and_then(|key| key.strip_suffix('`'))
            .unwrap_or_else(|| panic!("the key cell is not a code span: {line}"));
        let (_, rows) = found
            .last_mut()
            .unwrap_or_else(|| panic!("a row before the first subsection: {line}"));
        rows.push(Row {
            key: key.to_string(),
            default: cells[2].to_string(),
        });
    }
    found
}

/// A code-span default, as the TOML value it spells.
fn code_value(default: &str) -> Option<Value> {
    let inner = default.strip_prefix('`')?.strip_suffix('`')?;
    if inner.contains('`') {
        return None;
    }
    let table: Table = format!("value = {inner}")
        .parse()
        .unwrap_or_else(|_| panic!("default {default} is not a TOML value"));
    Some(table["value"].clone())
}

fn table_at<'a>(table: &'a mut Table, path: &[&str]) -> &'a mut Table {
    path.iter().fold(table, |table, key| {
        table
            .entry(key.to_string())
            .or_insert_with(|| Value::Table(Table::new()))
            .as_table_mut()
            .unwrap()
    })
}

fn parsed(table: &Table) -> Result<String, String> {
    parse_config(&toml::to_string(table).unwrap())
        .map(|config| format!("{config:?}"))
        .map_err(|error| error.to_string())
}

#[test]
fn the_key_reference_lists_every_key_the_parser_accepts() {
    let documented = reference();
    let expected = sections();
    let headings: Vec<&str> = documented.iter().map(|(h, _)| h.as_str()).collect();
    let wanted: Vec<&str> = expected.iter().map(|s| s.heading).collect();
    assert_eq!(headings, wanted, "key reference subsections");
    for ((heading, rows), section) in documented.iter().zip(&expected) {
        let keys: Vec<&str> = rows.iter().map(|row| row.key.as_str()).collect();
        let unique: BTreeSet<String> = keys.iter().map(|key| key.to_string()).collect();
        assert_eq!(unique.len(), keys.len(), "{heading}: a key is listed twice");
        let missing: Vec<_> = section.keys.difference(&unique).collect();
        let unknown: Vec<_> = unique.difference(&section.keys).collect();
        assert!(
            missing.is_empty() && unknown.is_empty(),
            "{heading}: undocumented keys {missing:?}, keys the parser refuses {unknown:?}"
        );
    }
}

#[test]
fn the_key_reference_states_the_defaults_the_parser_applies() {
    let base: Table = BASE.parse().unwrap();
    let baseline = parsed(&base).expect("the base configuration parses");
    let documented = reference();
    let mut checked = 0;
    for ((heading, rows), section) in documented.iter().zip(sections()) {
        assert_eq!(heading, section.heading, "key reference subsections");
        for row in rows {
            let at = format!("{heading} `{}`", row.key);
            let value = code_value(&row.default);
            let Some(path) = section.path else {
                assert!(
                    value.is_none(),
                    "{at}: the default {} cannot be checked here; describe it in words",
                    row.default
                );
                continue;
            };
            let mut without = base.clone();
            let present = table_at(&mut without, path).remove(&row.key).is_some();
            if row.default == "required" {
                assert!(present, "{at}: a required key missing from BASE");
                assert!(
                    parsed(&without).is_err(),
                    "{at}: documented as required, but the parser accepts it missing"
                );
                continue;
            }
            assert_eq!(
                parsed(&without).map(|_| ()),
                Ok(()),
                "{at}: documented with a default ({}), but the parser requires it",
                row.default
            );
            if let Some(value) = value {
                let mut with = without.clone();
                table_at(&mut with, path).insert(row.key.clone(), value);
                let explicit =
                    parsed(&with).unwrap_or_else(|error| panic!("{at} = {}: {error}", row.default));
                assert!(
                    explicit == parsed(&without).unwrap(),
                    "{at}: setting the documented default {} changes the configuration",
                    row.default
                );
                checked += 1;
            }
        }
    }
    assert_eq!(parsed(&base), Ok(baseline));
    assert!(checked >= 60, "only {checked} defaults were compared");
}
