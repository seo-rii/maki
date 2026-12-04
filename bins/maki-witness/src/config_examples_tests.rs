//! The TOML examples of docs/remote-witness-service.md must load as the
//! configurations they are, with the structs `read_config` deserializes
//! (each refuses unknown keys), so a renamed or removed key cannot leave the
//! guide's copy-and-paste configurations behind. maki-format's
//! `review_docs_config_examples.rs` lists these blocks as owned by this test;
//! the guide's `[backing.rollback_protection]` block is a volume
//! configuration, which that test loads.

use std::path::Path;

use maki_witness::etcd::EtcdOptions;
use maki_witness::ClientOptions;
use serde::de::DeserializeOwned;
use toml::Table;

use super::ServiceConfig;

const DOCUMENT: &str = "docs/remote-witness-service.md";

/// The guide's ```` ```toml ```` blocks, each parsed as a table.
fn blocks() -> Vec<Table> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(DOCUMENT);
    let text = std::fs::read_to_string(path).unwrap();
    let mut blocks = Vec::new();
    let mut open: Option<(bool, String)> = None;
    for line in text.lines() {
        match (&mut open, line.trim_start().strip_prefix("```")) {
            (None, Some(info)) => open = Some((info.trim() == "toml", String::new())),
            (Some(_), Some(_)) => {
                let (toml, block) = open.take().unwrap();
                if toml {
                    blocks.push(
                        block
                            .parse::<Table>()
                            .unwrap_or_else(|error| panic!("{DOCUMENT}: {error}\n{block}")),
                    );
                }
            }
            (Some((_, block)), None) => {
                block.push_str(line);
                block.push('\n');
            }
            (None, None) => {}
        }
    }
    assert!(open.is_none(), "{DOCUMENT}: unterminated code block");
    blocks
}

/// The one block that has `key` at its top level.
fn block_with(blocks: &[Table], key: &str) -> Table {
    let mut found = blocks.iter().filter(|block| block.contains_key(key));
    let block = found
        .next()
        .unwrap_or_else(|| panic!("{DOCUMENT}: no example with `{key}`"))
        .clone();
    assert!(
        found.next().is_none(),
        "{DOCUMENT}: several examples with `{key}`"
    );
    block
}

/// Deserialized from its text, as `read_config` does.
fn load<T: DeserializeOwned>(what: &str, table: &Table) -> T {
    let text = toml::to_string(table).unwrap();
    toml::from_str(&text).unwrap_or_else(|error| panic!("{DOCUMENT}: {what}: {error}\n{text}"))
}

#[test]
fn the_documented_witness_configurations_load() {
    let blocks = blocks();
    let mut checked = 0;

    // `maki-witness serve` with a local state directory.
    let local = block_with(&blocks, "state_dir");
    let config: ServiceConfig = load("local server.toml", &local);
    assert!(config.state_dir.is_some() && config.etcd.is_none());
    checked += 1;

    // `maki-witness init-etcd`: a standalone etcd.toml.
    let etcd = block_with(&blocks, "endpoints");
    let options: EtcdOptions = load("etcd.toml", &etcd);
    assert_eq!(options.endpoints.len(), 3);
    checked += 1;

    // A frontend: "retain `listen` and the `[server]` TLS/allow-list
    // sections shown above, remove `state_dir`, and add the following".
    let fragment = block_with(&blocks, "etcd");
    let mut frontend = local.clone();
    frontend.remove("state_dir");
    frontend.extend(fragment);
    let config: ServiceConfig = load("frontend server.toml", &frontend);
    assert!(config.state_dir.is_none() && config.etcd.is_some());
    checked += 1;

    // `maki-witness inspect`: a standalone client.toml.
    let client = block_with(&blocks, "address");
    let _: ClientOptions = load("client.toml", &client);
    checked += 1;

    // Every other block is a volume configuration (maki-format's test).
    let volume = blocks
        .iter()
        .filter(|block| block.contains_key("backing"))
        .count();
    assert_eq!(
        checked + volume,
        blocks.len(),
        "{DOCUMENT}: a TOML example this test does not know"
    );
}
