//! `config_parse`'s verdict must depend on its input alone. It ran the
//! host-consulting `validate()`, which opens every configured TLS file, so a
//! document naming a CA file was accepted on a host that had that file and
//! refused on one that had not (the committed seeds avoided such documents).
//! The target now validates the document alone (`validate_document`).

use maki_fuzz_harness::config_parse;

#[test]
fn a_document_is_judged_without_the_files_it_names() {
    let seed = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../seeds/config_parse/valid-remote-websocket");
    let seed = std::fs::read_to_string(seed).unwrap();
    assert!(config_parse(seed.as_bytes()), "the seed itself is accepted");

    // An absolute path that names no file on this host.
    let missing = std::env::temp_dir().join(format!(
        "maki-config-parse-no-such-ca-{}.pem",
        std::process::id()
    ));
    assert!(!missing.exists());
    let document = format!(
        "{seed}\n[crypto.websocket.tls]\nca_file = {:?}\n",
        missing.to_str().unwrap()
    );
    assert!(
        config_parse(document.as_bytes()),
        "a CA file this host lacks decided the verdict"
    );
}
