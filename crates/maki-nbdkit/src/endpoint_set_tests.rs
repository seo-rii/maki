//! The parts of `dispatch_endpoint_set` that do not need a volume or a
//! probe: the sorting of probe outcomes into reachable and quarantined
//! endpoints, the endpoint set's validator and its dispatch settings.

use super::*;
use maki_crypto::endpoint::EndpointValidator;
use maki_crypto::{CryptoContext, CryptoError, ErrorClass, PlaintextUnit, SecretBuffer};
use maki_format::canary::{canary_plaintext, KeyCanary, CANARY_UNIT_INDEX};
use maki_format::config::{AvailabilityPolicy, ByteSize, MakiDuration, Rate};
use maki_test_support::fake_provider::FakeCryptoProvider;
use std::time::Duration;

const COMPATIBILITY_ID: &str = "endpoint-set-v1";
const UNIT: usize = 512;

fn endpoint(key: u64) -> Arc<dyn CryptoProvider> {
    Arc::new(
        FakeCryptoProvider::new(UNIT as u32)
            .with_compat_id(COMPATIBILITY_ID)
            .with_key(key),
    )
}

fn endpoints(count: usize) -> Vec<NamedEndpoint> {
    (0..count)
        .map(|index| (format!("ep{index}"), endpoint(1)))
        .collect()
}

fn names(endpoints: &[NamedEndpoint]) -> Vec<&str> {
    endpoints.iter().map(|(name, _)| name.as_str()).collect()
}

fn away(resendable: bool) -> ProbeOutcome {
    ProbeOutcome::Failed(CryptoError::Retryable("timed out".into()), resendable)
}

fn unreachable(result: Result<ProbedEndpoints, DaemonError>) -> String {
    match result {
        Err(DaemonError::Unreachable(message)) => message,
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(probed) => panic!("accepted with {:?} reachable", names(&probed.reachable)),
    }
}

#[test]
fn unreachable_endpoints_beside_a_reachable_one_are_quarantined() {
    let probed = classify_probe_outcomes(
        endpoints(3),
        vec![away(true), ProbeOutcome::Reachable, away(false)],
        AvailabilityPolicy::Stall,
    )
    .unwrap();
    assert_eq!(names(&probed.reachable), ["ep1"]);
    assert_eq!(names(&probed.quarantined), ["ep0", "ep2"]);
}

#[test]
fn no_reachable_endpoint_refuses_the_attach_naming_each_failure() {
    let message = unreachable(classify_probe_outcomes(
        endpoints(2),
        vec![away(true), away(true)],
        AvailabilityPolicy::Stall,
    ));
    assert!(
        message.contains("no remote endpoint is reachable"),
        "{message}"
    );
    assert!(message.contains("\"ep0\": "), "{message}");
    assert!(message.contains("\"ep1\": "), "{message}");
}

#[test]
fn a_lone_endpoint_that_may_be_sent_the_probe_again_is_kept_for_the_dispatcher() {
    for policy in [AvailabilityPolicy::Stall, AvailabilityPolicy::BoundedError] {
        let probed = classify_probe_outcomes(endpoints(1), vec![away(true)], policy).unwrap();
        assert_eq!(names(&probed.reachable), ["ep0"]);
        assert!(probed.quarantined.is_empty());
    }
}

#[test]
fn a_lone_endpoint_whose_probe_may_not_be_sent_again_refuses_the_attach() {
    let message = unreachable(classify_probe_outcomes(
        endpoints(1),
        vec![away(false)],
        AvailabilityPolicy::Stall,
    ));
    assert!(message.contains("\"ep0\": "), "{message}");
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x6d61_6b69_656e_6470_6f69_6e74_7365_7431),
        format_version: 3,
        crypto_compatibility_id: COMPATIBILITY_ID.to_string(),
    }
}

/// The volume's key canary as an endpoint holding `key` encrypts it.
async fn canary(key: u64) -> KeyCanary {
    let context = context();
    let ciphertext = endpoint(key)
        .encrypt_batch(
            &context,
            &[PlaintextUnit {
                unit_index: CANARY_UNIT_INDEX,
                data: SecretBuffer::from_vec(canary_plaintext(&context.volume_uuid, UNIT)),
            }],
        )
        .await
        .unwrap()
        .remove(0);
    KeyCanary {
        generation: 1,
        volume_uuid: context.volume_uuid,
        unit_index: CANARY_UNIT_INDEX,
        ciphertext: ciphertext.data,
    }
}

async fn validate(
    validator: &EndpointValidator,
    reference: u64,
    candidate: u64,
) -> Result<(), CryptoError> {
    validator(endpoint(reference), endpoint(candidate), context()).await
}

fn fixed_canary(record: KeyCanary) -> impl Fn() -> Option<Arc<KeyCanary>> {
    let record = Arc::new(record);
    move || Some(record.clone())
}

#[tokio::test]
async fn the_validator_accepts_a_candidate_with_the_volume_key() {
    let validator = endpoint_validator(context(), fixed_canary(canary(1).await), UNIT, 0);
    validate(&validator, 1, 1).await.unwrap();
}

#[tokio::test]
async fn the_validator_excludes_a_candidate_that_does_not_decrypt_the_canary() {
    let validator = endpoint_validator(context(), fixed_canary(canary(1).await), UNIT, 0);
    // Its own reference: the canary alone tells that it holds another key.
    let error = validate(&validator, 2, 2).await.unwrap_err();
    assert_eq!(error.class(), ErrorClass::ProviderFatal, "{error}");
    assert!(error.to_string().contains("volume key canary"), "{error}");
}

#[tokio::test]
async fn the_validator_excludes_a_candidate_with_an_integrity_free_other_key() {
    // Without integrity another key decrypts the canary to other bytes.
    let other = Arc::new(
        FakeCryptoProvider::new(UNIT as u32)
            .with_compat_id(COMPATIBILITY_ID)
            .with_key(2)
            .with_integrity_check(false),
    ) as Arc<dyn CryptoProvider>;
    let validator = endpoint_validator(context(), fixed_canary(canary(1).await), UNIT, 0);
    let error = validator(other.clone(), other, context())
        .await
        .unwrap_err();
    assert_eq!(error.class(), ErrorClass::ProviderFatal, "{error}");
    assert!(error.to_string().contains("volume key canary"), "{error}");
}

#[tokio::test]
async fn a_canary_record_of_another_volume_never_excludes_a_candidate() {
    // The attach check refuses such a record, so the validator never holds
    // one; were it to, the record, not the candidate, is wrong.
    for foreign in [
        KeyCanary {
            volume_uuid: uuid::Uuid::from_u128(7),
            ..canary(1).await
        },
        KeyCanary {
            unit_index: 0,
            ..canary(1).await
        },
    ] {
        let validator = endpoint_validator(context(), fixed_canary(foreign), UNIT, 0);
        let error = validate(&validator, 1, 1).await.unwrap_err();
        assert!(
            !matches!(
                error,
                CryptoError::ProviderFatal(_) | CryptoError::UnsupportedContext(_)
            ),
            "{error}"
        );
        assert!(error.to_string().contains("volume key canary"), "{error}");
    }
}

#[tokio::test]
async fn without_a_canary_the_validator_compares_the_candidate_with_its_reference() {
    let validator = endpoint_validator(context(), || None, UNIT, 0);
    validate(&validator, 2, 2).await.unwrap();
    let error = validate(&validator, 1, 2).await.unwrap_err();
    assert_eq!(error.class(), ErrorClass::ProviderFatal, "{error}");
}

fn remote_config() -> VolumeConfig {
    parse_and_validate(&format!(
        r#"
config_schema_version = 1
[volume]
name = "endpoint-set"
max_virtual_size = "1MiB"
device_block_size = 512
crypto_unit_size = 512
shard_logical_size = "64KiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "{COMPATIBILITY_ID}"
[crypto.capabilities]
supported_plaintext_sizes = [512]
max_ciphertext_size = 520
retry_safe = true
stateless = true
[[crypto.http.endpoint]]
name = "configured"
url = "http://127.0.0.1:9"
[crypto.http.encrypt]
path = "/encrypt"
[crypto.http.decrypt]
path = "/decrypt"
[backing]
root = "/nonexistent/endpoint-set"
"#
    ))
    .unwrap()
}

#[test]
fn the_dispatch_settings_are_the_configured_ones() {
    let mut config = remote_config();
    let crypto = &mut config.crypto;
    crypto.retry.initial_delay = MakiDuration(Duration::from_millis(11));
    crypto.retry.max_delay = MakiDuration(Duration::from_millis(12));
    crypto.retry_budget.retry_ratio = 0.13;
    crypto.retry_budget.burst = 14;
    crypto.retry_budget.minimum_probe_rate = Rate(15.0);
    crypto.circuit_breaker.failure_threshold = 16;
    crypto.circuit_breaker.open_initial = MakiDuration(Duration::from_millis(17));
    crypto.circuit_breaker.open_max = MakiDuration(Duration::from_millis(18));
    crypto.circuit_breaker.half_open_max_requests = 19;
    crypto.circuit_breaker.success_threshold = 20;
    crypto.capabilities.retry_safe = false;
    let limits = &mut config.limits;
    limits.max_crypto_inflight_batches = 21;
    limits.max_crypto_inflight_bytes = ByteSize(22);
    limits.max_inflight_per_endpoint = 23;
    limits.max_inflight_bytes_per_endpoint = ByteSize(24);

    let dispatch = dispatch_config(&config).unwrap();
    assert_eq!(dispatch.retry.initial_delay, Duration::from_millis(11));
    assert_eq!(dispatch.retry.max_delay, Duration::from_millis(12));
    assert_eq!(dispatch.budget.retry_ratio, 0.13);
    assert_eq!(dispatch.budget.burst, 14);
    assert_eq!(dispatch.budget.min_probe_per_sec, 15.0);
    assert_eq!(dispatch.breaker.failure_threshold, 16);
    assert_eq!(dispatch.breaker.open_initial, Duration::from_millis(17));
    assert_eq!(dispatch.breaker.open_max, Duration::from_millis(18));
    assert_eq!(dispatch.breaker.half_open_max_requests, 19);
    assert_eq!(dispatch.breaker.success_threshold, 20);
    assert_eq!(dispatch.global_max_inflight_batches, 21);
    assert_eq!(dispatch.global_max_inflight_bytes, 22);
    assert_eq!(dispatch.per_endpoint_max_inflight, 23);
    assert_eq!(dispatch.per_endpoint_max_bytes, 24);
    assert_eq!(dispatch.max_attempts, None);
    assert!(!dispatch.retry_safe);
    // An endpoint whose circuit opened is validated again after the
    // breaker's first open interval.
    assert_eq!(dispatch.validation_interval, Duration::from_millis(17));
}

#[test]
fn only_bounded_error_gives_the_dispatcher_a_deadline() {
    let mut config = remote_config();
    config.crypto.max_operation_time = Some(MakiDuration(Duration::from_secs(7)));
    config.crypto.availability_policy = AvailabilityPolicy::Stall;
    assert_eq!(dispatch_config(&config).unwrap().max_operation_time, None);
    config.crypto.availability_policy = AvailabilityPolicy::BoundedError;
    assert_eq!(
        dispatch_config(&config).unwrap().max_operation_time,
        Some(Duration::from_secs(7))
    );
}
