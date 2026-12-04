//! `build_provider_with_endpoints` accepts a configuration that was never
//! validated. Validation refuses `availability_policy = "bounded-error"`
//! without `max_operation_time`; the provider path instead served such a
//! configuration with a 30 s deadline nobody configured, after recovering
//! the volume and probing its endpoint. It must refuse it as validation
//! does, before any request reaches the endpoint.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use maki_format::config::{parse_config, ConfigError};
use maki_nbdkit::daemon::{
    build_provider_with_endpoints, create_volume_from_config_str, parse_and_validate, DaemonError,
};
use maki_test_support::http_chaos::{ResponseSpec, TestServer};

fn remote_config(root: &str, url: &str, operation_time: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "operation-time"
max_virtual_size = "1MiB"
device_block_size = 512
crypto_unit_size = 512
shard_logical_size = "64KiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "remote-v1"
availability_policy = "bounded-error"
{operation_time}
[crypto.capabilities]
supported_plaintext_sizes = [512]
max_ciphertext_size = 528
retry_safe = true
stateless = true
[crypto.batch]
max_items = 1
target_items = 1
max_bytes = 528
target_bytes = 528
max_wait = "0ms"
[crypto.http]
max_response_bytes = 4096
timeout = "1s"
[[crypto.http.endpoint]]
name = "only"
url = "{url}"
[crypto.http.encrypt]
path = "/encrypt"
[crypto.http.decrypt]
path = "/decrypt"
[backing]
root = "{root}"
journal_emergency_reserve_bytes = "0B"
[cache]
mode = "off"
"#
    )
}

#[tokio::test]
async fn an_unvalidated_bounded_error_configuration_without_a_deadline_is_refused() {
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = requests.clone();
    let server = TestServer::start(Arc::new(move |request| {
        counted.fetch_add(1, Ordering::SeqCst);
        ResponseSpec::raw(request.body.iter().map(|byte| byte ^ 0x5a).collect())
    }))
    .await;
    let directory = tempfile::tempdir().unwrap();
    let root = directory
        .path()
        .join("volume")
        .to_string_lossy()
        .replace('\\', "/");
    let configured = remote_config(&root, &server.url(), "max_operation_time = \"1s\"");
    create_volume_from_config_str(&configured).unwrap();

    let unset = parse_config(&remote_config(&root, &server.url(), "")).unwrap();
    let validated = unset.validate().unwrap_err().to_string();
    assert!(
        validated.contains("requires max_operation_time"),
        "{validated}"
    );
    let error = match build_provider_with_endpoints(&unset).await {
        Ok(_) => panic!("served bounded-error without max_operation_time"),
        Err(error) => error,
    };
    assert!(
        matches!(&error, DaemonError::Config(ConfigError::Invalid(message))
            if message.contains("requires max_operation_time")),
        "{error}"
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        0,
        "the endpoint was probed"
    );

    // The same volume and endpoint serve the configuration that sets it.
    build_provider_with_endpoints(&parse_and_validate(&configured).unwrap())
        .await
        .unwrap();
    assert!(requests.load(Ordering::SeqCst) > 0);
}
