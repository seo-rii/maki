//! Two endpoints of one transport with the same URL are one server listed
//! twice, not a failover set: the volume has no redundancy while status shows
//! two endpoints, the cross-endpoint check compares the server with itself,
//! and the per-endpoint limits and breakers apply twice to it. A copy-paste
//! slip of this kind validated without a word. It still validates (one URL
//! listed twice, such as a load balancer's, attached before and must keep
//! attaching, and no textual comparison sees aliases), but now draws a
//! warning naming both endpoints, never the URL, which can carry tokens.

use maki_format::config::{parse_config, VolumeConfig};

const TOKEN: &str = "T0KEN0123456789abcdef";

fn config(transport: &str, urls: &[&str]) -> VolumeConfig {
    let mapping = if transport == "http" {
        "[crypto.http.encrypt]\npath = \"/encrypt\"\n[crypto.http.encrypt.response]\ndata_path = \"/ct\"\n[crypto.http.decrypt]\npath = \"/decrypt\"\n[crypto.http.decrypt.response]\ndata_path = \"/pt\"\n"
    } else {
        ""
    };
    let endpoints: String = urls
        .iter()
        .enumerate()
        .map(|(index, url)| {
            format!("[[crypto.{transport}.endpoint]]\nname = \"e{index}\"\nurl = \"{url}\"\n")
        })
        .collect();
    let raw = format!(
        r#"
config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1MiB"
[crypto]
provider = "remote-{transport}"
crypto_compatibility_id = "v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4104
{endpoints}{mapping}
[backing]
root = "/tmp/unused-duplicate-url"
"#
    );
    let config = parse_config(&raw).unwrap_or_else(|e| panic!("parse: {e}\n{raw}"));
    // A warning, never a refusal.
    config
        .validate()
        .unwrap_or_else(|e| panic!("validate: {e}\n{raw}"));
    config
}

fn duplicate_warnings(config: &VolumeConfig) -> Vec<String> {
    config
        .warnings()
        .into_iter()
        .filter(|warning| warning.contains("same URL"))
        .collect()
}

#[test]
fn two_endpoints_with_one_url_draw_a_warning_naming_both() {
    for (transport, scheme) in [("http", "https"), ("websocket", "wss"), ("grpc", "https")] {
        for (first, second) in [
            (
                format!("{scheme}://crypto-a.internal/{TOKEN}?k={TOKEN}"),
                format!("{scheme}://crypto-a.internal/{TOKEN}?k={TOKEN}"),
            ),
            // The same server spelled differently: host case and the
            // scheme's default port.
            (
                format!("{scheme}://crypto-a.internal"),
                format!("{scheme}://CRYPTO-A.internal:443/"),
            ),
        ] {
            let config = config(
                transport,
                &[&first, &format!("{scheme}://127.0.0.1:9"), &second],
            );
            let warnings = duplicate_warnings(&config);
            assert_eq!(warnings.len(), 1, "{transport}: {warnings:?}");
            let warning = &warnings[0];
            assert!(
                warning.starts_with(&format!("[crypto.{transport}] endpoints \"e0\" and \"e2\"")),
                "{warning}"
            );
            assert!(
                !warning.contains(TOKEN),
                "the warning echoed the URL: {warning}"
            );
        }
    }
}

#[test]
fn distinct_servers_draw_no_warning() {
    for (transport, scheme) in [("http", "https"), ("websocket", "wss"), ("grpc", "https")] {
        let base = format!("{scheme}://crypto.internal");
        for other in [
            format!("{scheme}://crypto-b.internal"),
            format!("{scheme}://crypto.internal:8443"),
            format!("{scheme}://crypto.internal/b"),
            format!("{scheme}://crypto.internal/?shard=b"),
        ] {
            let config = config(transport, &[&base, &other]);
            assert!(
                duplicate_warnings(&config).is_empty(),
                "{transport} {other}: {:?}",
                config.warnings()
            );
        }
    }
}
