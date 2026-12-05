//! Provider self-test, run before a volume attaches (SPEC §27, §34, §44).

use crate::checked::{validate_decrypt_result, validate_owned_encrypt_result};
use crate::error::{ContextField, CryptoError, ErrorClass};
use crate::provider::{private::SelfTestCaller, CryptoProvider};
use crate::types::{CiphertextUnit, CryptoCapabilities, CryptoContext, PlaintextUnit};
use crate::SecretBuffer;

/// Consecutive sub-ranges of `items`, each within the provider's batch limits
/// (`effective_max_items` items, so one when batching is unsupported, and
/// `max_bytes` by `size`), always at least one item.
/// The self-test must respect a provider's advertised limits — a single-item
/// or small-batch provider is still valid — so it splits its fixed patterns
/// into admissible RPCs rather than sending one oversized batch the provider
/// then rejects (MAKI-010).
fn batch_ranges<T>(
    items: &[T],
    caps: &CryptoCapabilities,
    size: impl Fn(&T) -> u64,
) -> Vec<std::ops::Range<usize>> {
    let max_items = caps.batch.effective_max_items().max(1) as usize;
    let max_bytes = caps.batch.max_bytes.max(1);
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < items.len() {
        let mut end = start;
        let mut bytes = 0u64;
        while end < items.len() {
            let next = bytes.saturating_add(size(&items[end]));
            // Keep at least one item per batch even if it alone exceeds the
            // byte budget (the provider's own oversize handling applies then).
            if end > start && (end - start + 1 > max_items || next > max_bytes) {
                break;
            }
            bytes = next;
            end += 1;
            if end - start >= max_items {
                break;
            }
        }
        ranges.push(start..end);
        start = end;
    }
    ranges
}

/// Encrypt `items` in capability-respecting batches, validating each batch's
/// shape, preserving order (MAKI-010).
async fn encrypt_chunked(
    provider: &dyn CryptoProvider,
    context: &CryptoContext,
    items: &[PlaintextUnit],
    caps: &CryptoCapabilities,
) -> Result<Vec<CiphertextUnit>, CryptoError> {
    let mut out = Vec::with_capacity(items.len());
    for range in batch_ranges(items, caps, |p| p.data.len() as u64) {
        let chunk = &items[range];
        let cts = provider.encrypt_batch(context, chunk).await?;
        out.extend(validate_owned_encrypt_result(provider, chunk, cts, caps)?);
    }
    Ok(out)
}

/// Decrypt `items` in capability-respecting batches, validating each batch's
/// shape, preserving order (MAKI-010).
async fn decrypt_chunked(
    provider: &dyn CryptoProvider,
    context: &CryptoContext,
    items: &[CiphertextUnit],
    caps: &CryptoCapabilities,
    unit_size: usize,
) -> Result<Vec<PlaintextUnit>, CryptoError> {
    let mut out = Vec::with_capacity(items.len());
    // BatchCapability counts the original plaintext, not encoded bytes.
    // The caller knows the size of every probe unit; resident ciphertext
    // limits remain independently enforced by the provider/scheduler.
    for range in batch_ranges(items, caps, |_| unit_size as u64) {
        let chunk = &items[range];
        let pts = provider.decrypt_batch(context, chunk).await?;
        validate_decrypt_result(chunk, &pts, caps)?;
        out.extend(pts);
    }
    Ok(out)
}

/// A probe unit of `unit_size` bytes of `fill`, built in place: the probe
/// patterns are not secret, but wrapping a bare `Vec` would count as
/// plaintext leaving guarded memory (`unguarded_wraps`).
fn filled(unit_index: u64, unit_size: usize, fill: u8) -> PlaintextUnit {
    let mut data = SecretBuffer::zeroed(unit_size);
    data.expose_mut().fill(fill);
    PlaintextUnit { unit_index, data }
}

fn patterns(unit_size: usize) -> Vec<PlaintextUnit> {
    let mut pseudo = SecretBuffer::zeroed(unit_size);
    let mut x: u32 = 0x2545_F491;
    for b in pseudo.expose_mut() {
        // xorshift — deterministic, not secret
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = x as u8;
    }
    vec![
        filled(0, unit_size, 0x00),
        filled(1, unit_size, 0xFF),
        PlaintextUnit {
            unit_index: 2,
            data: pseudo,
        },
    ]
}

/// Classify the error of a negative self-test probe (a tampered or moved
/// ciphertext that must *not* decrypt to the original plaintext):
///
/// - a definitive integrity/authentication failure proves the capability
///   (`Ok(())`) — only `CryptoError::Integrity` counts, not the broader
///   `NonRetryableRequest` class which also carries generic bad-request /
///   not-found errors (FUP-009);
/// - a transport/availability error is *inconclusive* and returned unchanged,
///   so the dispatcher retries and quarantines this one endpoint rather than
///   failing the whole attach as if the provider were proven wrong (FUP-008);
/// - a malformed reply (`Contract`) is not an answer at all and is returned
///   unchanged: it fails the self-test without proving that the provider
///   lacks the capability;
/// - any other error is not integrity evidence and refuses attach. That
///   includes a request refused without an integrity verdict (a generic
///   bad request) and a provider failure; background validation of a
///   quarantined endpoint, which must not take either for proof, relabels
///   them before they get here (`ValidationProvider` in `endpoint.rs`).
fn classify_probe_err(e: CryptoError, what: &str) -> Result<(), CryptoError> {
    if matches!(e, CryptoError::Integrity(_)) {
        return Ok(());
    }
    match e.class() {
        ErrorClass::Retryable | ErrorClass::Throttled | ErrorClass::EndpointFatal => Err(e),
        _ if matches!(e, CryptoError::Contract(_)) => Err(e),
        _ => Err(CryptoError::ProviderFatal(format!(
            "{what} self-test: the negative probe was rejected with a {:?}-class error, not a \
             definitive integrity failure — the capability is not proven; attach refused",
            e.class()
        ))),
    }
}

/// The context of the compatibility-id probe at the layer that sends the
/// id: the same volume, format version and unit, under an id the volume does
/// not use.
pub(crate) fn foreign_compatibility_context(context: &CryptoContext) -> CryptoContext {
    let mut foreign = context.clone();
    foreign.crypto_compatibility_id = format!("{}.selftest-probe", context.crypto_compatibility_id);
    foreign
}

/// The volume UUID of the volume-UUID context probe: the volume's UUID with
/// its 48 node bits inverted. Version and variant are kept, so a provider
/// that validates the UUIDs it is sent receives a well-formed UUID of the
/// volume's own kind, and a refusal of it cannot stand for a refusal of its
/// shape.
fn foreign_volume_uuid(volume: uuid::Uuid) -> uuid::Uuid {
    uuid::Uuid::from_u128(volume.as_u128() ^ 0xFFFF_FFFF_FFFF)
}

/// The tamper probes' ciphertexts, made from the intact `ct`: one bit
/// flipped in the middle, the last byte changed (where a tag, nonce or
/// trailer often sits) and, when the provider's bound leaves room, one byte
/// appended. A longer ciphertext is never sent: the endpoint set and the
/// batch scheduler refuse a decrypt input above `max_ciphertext_size` before
/// any provider sees it, so its refusal would prove nothing.
fn tampered_ciphertexts(ct: &CiphertextUnit, caps: &CryptoCapabilities) -> Vec<CiphertextUnit> {
    let mut out = Vec::with_capacity(3);
    let mut middle = ct.clone();
    let mid = middle.data.len() / 2;
    middle.data[mid] ^= 0x01;
    out.push(middle);
    let mut last = ct.clone();
    if let Some(byte) = last.data.last_mut() {
        *byte ^= 0x80;
    }
    out.push(last);
    if ct.data.len() < caps.max_ciphertext_size as usize {
        let mut appended = ct.clone();
        appended.data.push(0);
        out.push(appended);
    }
    out
}

/// One context-binding probe: decrypt `probe` under `probe_context` and require
/// that it does not reproduce `original` (see [`judge_context_probe`]).
async fn check_context_probe(
    provider: &dyn CryptoProvider,
    probe_context: &CryptoContext,
    probe: &CiphertextUnit,
    original: &SecretBuffer,
    caps: &CryptoCapabilities,
    what: &str,
    refused_field: Option<ContextField>,
) -> Result<(), CryptoError> {
    let result = provider
        .decrypt_batch(probe_context, std::slice::from_ref(probe))
        .await;
    judge_context_probe(result, probe, original, caps, what, refused_field)
}

/// The verdict on one context-binding probe's decrypt `result`: it must not
/// reproduce `original`. An `Ok` response is shape-validated first (an empty
/// or malformed success is a contract violation, never proof — FUP-009); a
/// matching plaintext means the claimed binding is not enforced.
///
/// `refused_field` permits an explicit schema refusal only for the field this
/// probe changed. Generic request/provider failures and refusals of a different
/// field do not prove context binding. Schema refusal never proves integrity.
fn judge_context_probe(
    result: Result<Vec<PlaintextUnit>, CryptoError>,
    probe: &CiphertextUnit,
    original: &SecretBuffer,
    caps: &CryptoCapabilities,
    what: &str,
    refused_field: Option<ContextField>,
) -> Result<(), CryptoError> {
    match result {
        Ok(pts) => {
            validate_decrypt_result(std::slice::from_ref(probe), &pts, caps)?;
            if pts.first().map(|p| p.data == *original).unwrap_or(false) {
                return Err(CryptoError::ProviderFatal(format!(
                    "provider claims context binding but {what} decrypts to the original plaintext"
                )));
            }
            Ok(())
        }
        Err(CryptoError::UnsupportedContext(field)) if refused_field == Some(field) => Ok(()),
        Err(e) => classify_probe_err(e, what),
    }
}

/// Full pre-attach self-test of one provider:
/// capability coherence, round trip, batch order, size limits, and (when
/// integrity is claimed) tamper detection.
pub async fn provider_self_test(
    provider: &dyn CryptoProvider,
    context: &CryptoContext,
    unit_size: usize,
    expected_compatibility_id: &str,
) -> Result<(), CryptoError> {
    let caps = provider.capabilities().await?;

    if caps.crypto_compatibility_id != expected_compatibility_id {
        return Err(CryptoError::ProviderFatal(format!(
            "crypto compatibility mismatch: provider reports {:?}, volume requires {:?} — attach refused",
            caps.crypto_compatibility_id, expected_compatibility_id
        )));
    }
    if context.crypto_compatibility_id != expected_compatibility_id {
        return Err(CryptoError::ProviderFatal(
            "volume context compatibility id does not match configuration".to_string(),
        ));
    }
    if !caps.accepts_plaintext_size(unit_size) {
        return Err(CryptoError::ProviderFatal(format!(
            "provider does not support plaintext size {unit_size}"
        )));
    }
    let items = patterns(unit_size);
    let cts = encrypt_chunked(provider, context, &items, &caps).await?;
    let pts = decrypt_chunked(provider, context, &cts, &caps, unit_size).await?;
    for (orig, got) in items.iter().zip(pts.iter()) {
        if orig.data != got.data {
            return Err(CryptoError::ProviderFatal(
                "self-test round trip mismatch".to_string(),
            ));
        }
    }

    // A provider in pass-through mode (debug/no-op endpoint, a response
    // mapping that echoes the request) round-trips perfectly; attaching it
    // would persist plaintext (C-09). `encrypt_chunked` has already refused
    // any ciphertext that carries its plaintext, in `check_encrypt_result`
    // here or in the wrapper that reports checking it (BUG-105).
    debug_assert!(cts
        .iter()
        .zip(items.iter())
        .all(|(ct, pt)| ct.data != pt.data.expose()));

    // A claimed context binding is *exercised*, not trusted. The capability
    // (per `CryptoContext`) binds the ciphertext to the whole context, so
    // every field is probed: the same ciphertext under a different unit
    // index, volume UUID, format version or compatibility id must not
    // reproduce the original plaintext (FUP-011, R3-006). Each probe
    // distinguishes a definitive rejection / correct rebinding (pass) from an
    // inconclusive transport error (quarantine) and an empty or malformed
    // success (refuse). The schema-level fields may also be refused outright.
    // The compatibility id is the one field a layer of the stack translates
    // (the random-prefix wrapper sends the base id below the volume's derived
    // one), so its probe asks the stack to pick the foreign id where the id
    // goes on the wire: the provider then receives the probe it receives
    // without the wrapper, rather than the wrapper refusing a foreign outer
    // id it does not bind.
    if caps.context_binding.present() {
        let mut moved_index = cts[0].clone();
        moved_index.unit_index = cts[0].unit_index.wrapping_add(1);
        check_context_probe(
            provider,
            context,
            &moved_index,
            &items[0].data,
            &caps,
            "context-binding (unit index)",
            None,
        )
        .await?;

        let mut other_volume = context.clone();
        other_volume.volume_uuid = foreign_volume_uuid(context.volume_uuid);
        check_context_probe(
            provider,
            &other_volume,
            &cts[0],
            &items[0].data,
            &caps,
            "context-binding (volume uuid)",
            None,
        )
        .await?;

        let mut other_format = context.clone();
        other_format.format_version = context.format_version.wrapping_add(1);
        check_context_probe(
            provider,
            &other_format,
            &cts[0],
            &items[0].data,
            &caps,
            "context-binding (format version)",
            Some(ContextField::FormatVersion),
        )
        .await?;

        let probe = std::slice::from_ref(&cts[0]);
        judge_context_probe(
            provider
                .decrypt_compatibility_probe(SelfTestCaller, context, probe)
                .await,
            &cts[0],
            &items[0].data,
            &caps,
            "context-binding (compatibility id)",
            Some(ContextField::CompatibilityId),
        )?;
    }

    // Tamper detection: every tampered ciphertext must be rejected with a
    // *definitive* integrity failure. Any Ok is fatal (the provider returned
    // plaintext for corrupt input); a transport error is inconclusive and is
    // propagated so the endpoint is quarantined, not the whole attach refused
    // (FUP-008); a non-integrity rejection does not prove integrity (FUP-009).
    if caps.integrity.present() {
        for tampered in tampered_ciphertexts(&cts[2], &caps) {
            match provider
                .decrypt_batch(context, std::slice::from_ref(&tampered))
                .await
            {
                Ok(_) => {
                    return Err(CryptoError::ProviderFatal(
                        "provider claims integrity but accepted tampered ciphertext".to_string(),
                    ))
                }
                Err(e) => classify_probe_err(e, "integrity")?,
            }
        }
    }

    Ok(())
}

/// Transport-agnostic provider conformance suite (SPEC §51): every
/// transport (local, HTTP, WebSocket, gRPC) must pass identically.
pub async fn provider_conformance(
    provider: &dyn CryptoProvider,
    context: &CryptoContext,
    unit_size: usize,
    expected_compatibility_id: &str,
) -> Result<(), CryptoError> {
    // Core self-test: capabilities, round trips, order, size, tamper.
    provider_self_test(provider, context, unit_size, expected_compatibility_id).await?;

    // Wider batch with distinctive per-unit content, split into
    // capability-respecting RPCs (MAKI-010).
    let caps = provider.capabilities().await?;
    let n = 32usize;
    let items: Vec<PlaintextUnit> = (0..n)
        .map(|i| filled(1000 + i as u64, unit_size, i as u8 ^ 0x5A))
        .collect();
    let cts = encrypt_chunked(provider, context, &items, &caps).await?;
    let pts = decrypt_chunked(provider, context, &cts, &caps, unit_size).await?;
    for (orig, got) in items.iter().zip(pts.iter()) {
        if orig.data != got.data {
            return Err(CryptoError::ProviderFatal(
                "conformance: wide-batch round trip mismatch".to_string(),
            ));
        }
    }

    // Statelessness: encrypting the same unit again must leave both
    // ciphertexts decryptable. Maki reads an older ciphertext of a unit after
    // a newer one exists (the latest-durable overlay version, recovery after
    // a crash lost the newer slot write), so the earlier ciphertext is
    // decrypted again *after* the second encryption: a provider whose
    // re-encryption replaces per-unit state (a nonce, a key version) fails
    // here, not on a volume.
    let repeated = std::slice::from_ref(&items[0]);
    let again = encrypt_chunked(provider, context, repeated, &caps).await?;
    let back = decrypt_chunked(provider, context, &again, &caps, unit_size).await?;
    if back[0].data != items[0].data {
        return Err(CryptoError::ProviderFatal(
            "conformance: repeated encryption round trip mismatch".to_string(),
        ));
    }
    let earlier = std::slice::from_ref(&cts[0]);
    let stale = "conformance: the earlier ciphertext of a re-encrypted unit no longer decrypts";
    let back = match decrypt_chunked(provider, context, earlier, &caps, unit_size).await {
        Ok(back) => back,
        Err(CryptoError::Integrity(_)) => {
            return Err(CryptoError::ProviderFatal(format!(
                "{stale}: it fails integrity verification"
            )))
        }
        Err(error) => return Err(error),
    };
    if back[0].data != items[0].data {
        return Err(CryptoError::ProviderFatal(format!(
            "{stale} to its plaintext"
        )));
    }
    Ok(())
}

/// Cross-endpoint interchangeability (SPEC §34): ciphertext encrypted by A
/// must decrypt on B and vice versa. Run for every endpoint pair before
/// attach.
pub async fn cross_endpoint_self_test(
    a: &dyn CryptoProvider,
    b: &dyn CryptoProvider,
    context: &CryptoContext,
    unit_size: usize,
) -> Result<(), CryptoError> {
    cross_endpoint_self_test_attributed(a, b, context, unit_size)
        .await
        .map_err(|(_, error)| error)
}

/// Side performing the RPC when a cross-check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrossCheckSide {
    Reference,
    Candidate,
}

/// Preserve the failing RPC's side so startup can replace an unavailable reference.
pub async fn cross_endpoint_self_test_attributed(
    a: &dyn CryptoProvider,
    b: &dyn CryptoProvider,
    context: &CryptoContext,
    unit_size: usize,
) -> Result<(), (CrossCheckSide, CryptoError)> {
    let a_error = |error| (CrossCheckSide::Reference, error);
    let b_error = |error| (CrossCheckSide::Candidate, error);
    let caps_a = a.capabilities().await.map_err(a_error)?;
    let caps_b = b.capabilities().await.map_err(b_error)?;
    if caps_a.crypto_compatibility_id != caps_b.crypto_compatibility_id {
        return Err(b_error(CryptoError::ProviderFatal(format!(
            "endpoints report different compatibility ids: {:?} vs {:?}",
            caps_a.crypto_compatibility_id, caps_b.crypto_compatibility_id
        ))));
    }
    for (enc, caps_enc, dec, caps_dec, dir, enc_side, dec_side) in [
        (
            a,
            &caps_a,
            b,
            &caps_b,
            "A→B",
            CrossCheckSide::Reference,
            CrossCheckSide::Candidate,
        ),
        (
            b,
            &caps_b,
            a,
            &caps_a,
            "B→A",
            CrossCheckSide::Candidate,
            CrossCheckSide::Reference,
        ),
    ] {
        let items = patterns(unit_size);
        let cts = encrypt_chunked(enc, context, &items, caps_enc)
            .await
            .map_err(|error| (enc_side, error))?;
        for range in batch_ranges(&cts, caps_dec, |_| unit_size as u64) {
            let chunk = &cts[range.clone()];
            let got = dec.decrypt_batch(context, chunk).await.map_err(|error| {
                // A refusal of the peer's ciphertext leaves the endpoints
                // unproven and refuses attach; a transport failure or a
                // malformed reply (`Contract`) only shows that this
                // exchange failed. Background validation, where this
                // verdict excludes the candidate for good, lets only an
                // integrity failure, or the candidate's explicit refusal of
                // the volume's context, reach it as a refusal (see
                // `ValidationProvider` in `endpoint.rs`).
                let error = if error.is_retryable()
                    || matches!(error.class(), ErrorClass::EndpointFatal)
                    || matches!(error, CryptoError::Contract(_))
                {
                    error
                } else {
                    CryptoError::ProviderFatal(format!(
                        "cross-endpoint decrypt {dir} failed: {error} — endpoints are not interchangeable"
                    ))
                };
                (dec_side, error)
            })?;
            validate_decrypt_result(chunk, &got, caps_dec).map_err(|error| (dec_side, error))?;
            if items[range]
                .iter()
                .zip(&got)
                .any(|(orig, got)| orig.data != got.data)
            {
                return Err((
                    dec_side,
                    CryptoError::ProviderFatal(format!(
                        "cross-endpoint round trip {dir} produced different plaintext"
                    )),
                ));
            }
        }
    }
    Ok(())
}
