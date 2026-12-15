//! The key canary (SPEC §12, §27): attach proves that the provider and key
//! are the ones the volume was written with before the volume is exposed.

use std::sync::Arc;

use maki_crypto::checked::CheckedProvider;
use maki_crypto::{
    CiphertextUnit, CryptoContext, CryptoError, CryptoProvider, ErrorClass, PlaintextUnit,
    SecretBuffer,
};
use maki_format::canary::{canary_plaintext, key_canary_store, KeyCanary, CANARY_UNIT_INDEX};

use super::{storage_task, AttachError};
use crate::volume::Volume;

/// Key-canary check (SPEC §12, review M-001).
///
/// All backing access runs on blocking workers, including legacy ciphertext
/// probing and both metadata copies. The owned volume keeps its exclusive
/// lock alive until any in-flight storage operation finishes on cancellation.
///
/// - Canary present: decrypt it and compare with the known plaintext; any
///   mismatch or integrity failure refuses attach. Transport-class errors
///   are surfaced as such rather than as a key mismatch.
/// - Canary absent on a pristine volume: establish it now. The first attach
///   binds the provider and key to the volume.
/// - Canary absent on a volume with data (written before canaries existed):
///   with an integrity-capable provider, decrypt one existing unit as the
///   proof instead, then establish the canary; without integrity there is
///   no proof, so attach is refused.
pub async fn verify_key_canary(
    volume: Arc<Volume>,
    provider: &CheckedProvider,
    context: &CryptoContext,
    provider_has_integrity: bool,
) -> Result<(), AttachError> {
    check_key_canary(volume, provider, context, provider_has_integrity)
        .await
        .map(|_| ())
}

/// What [`check_key_canary`] did with the volume's key canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCanaryCheck {
    /// The volume had a canary, and the provider decrypted it.
    Verified,
    /// The volume had none: the provider's key was bound to it now.
    Established,
}

/// [`verify_key_canary`], which also says whether the canary was verified
/// or established by this call: an attach that checks several endpoints in
/// turn names the one whose key it bound when a later one disagrees.
/// The provider context must name the volume in its superblock.
pub async fn check_key_canary(
    volume: Arc<Volume>,
    provider: &CheckedProvider,
    context: &CryptoContext,
    provider_has_integrity: bool,
) -> Result<KeyCanaryCheck, AttachError> {
    let superblock = volume.superblock().clone();
    if context.volume_uuid != superblock.volume_uuid {
        return Err(AttachError::IdentityMismatch(
            "crypto context names a different volume".to_string(),
        ));
    }
    let unit_size = superblock.geometry.crypto_unit_size as usize;
    let canary_ab = key_canary_store(&superblock.geometry);
    let existing = storage_task({
        let loading = volume.clone();
        move || canary_ab.load::<KeyCanary>(loading.backing().as_ref())
    })
    .await??;

    if let Some(canary) = existing {
        match decrypt_key_canary(provider, context, unit_size, &canary).await {
            KeyCanaryDecrypt::Matches => {}
            KeyCanaryDecrypt::Foreign(reason) => return Err(AttachError::KeyMismatch(reason)),
            KeyCanaryDecrypt::WrongPlaintext => {
                return Err(AttachError::KeyMismatch(
                    "canary decrypted to unexpected plaintext (wrong key or provider)".to_string(),
                ))
            }
            KeyCanaryDecrypt::Unauthenticated(error) | KeyCanaryDecrypt::Refused(error) => {
                return Err(AttachError::KeyMismatch(error.to_string()))
            }
            KeyCanaryDecrypt::Failed(error) => return Err(AttachError::Crypto(error)),
        }
        // A failed first publication can leave a valid canary only in the
        // page cache. Verification proves the key, not durability: restore
        // both copies and their dirents before accepting data that needs
        // this canary to reopen after a power loss (BUG-085). Keep this
        // after the identity/plaintext checks so a wrong key cannot publish.
        // The restore is owed once per attach: a later check of the same
        // volume (the next endpoint, the engine) that loads the very record
        // an earlier one made durable only verifies it.
        if !volume.key_canary_is_durable(&canary) {
            persist_key_canary(volume, canary).await?;
        }
        return Ok(KeyCanaryCheck::Verified);
    }

    if !volume.is_pristine() {
        if !provider_has_integrity {
            return Err(AttachError::MissingCanary(
                "the provider offers no integrity, so existing ciphertext cannot prove the key; \
                 attach with the integrity-capable provider the volume was written with"
                    .to_string(),
            ));
        }
        let probing = volume.clone();
        let Some((unit, data)) = storage_task(move || probing.first_ciphertext_unit()).await??
        else {
            return Err(AttachError::MissingCanary(
                "volume has history but no readable ciphertext to probe".to_string(),
            ));
        };
        // Authenticated decrypt of real data is the proof; the plaintext is
        // discarded (dropped as a SecretBuffer).
        let _ = decrypt_probe(
            provider,
            context,
            CiphertextUnit {
                unit_index: unit,
                data,
            },
        )
        .await?;
    }

    // Establish: encrypt the fixed plaintext at the reserved index and make
    // both copies plus their dirents durable before the volume is exposed.
    let expected = canary_plaintext(&superblock.volume_uuid, unit_size);
    let cts = provider
        .encrypt_batch(
            context,
            &[PlaintextUnit {
                unit_index: CANARY_UNIT_INDEX,
                data: SecretBuffer::from_slice(&expected),
            }],
        )
        .await?;
    let ct = cts.into_iter().next().ok_or_else(|| {
        AttachError::Crypto(CryptoError::Contract(
            "canary encrypt returned no item".to_string(),
        ))
    })?;
    // Verify the freshly-written canary decrypts back to its known plaintext at
    // the reserved index *before* publishing it. The self-test exercises unit
    // indices 0..2, never this large reserved index, so a provider that
    // mishandles it (or a wrong key routing) would otherwise persist an
    // unverifiable canary that only surfaces as a key mismatch on the next
    // attach (FUP-010). The daemon separately verifies every remote endpoint
    // against this same persisted canary before it can serve volume I/O.
    let decrypted = decrypt_probe(
        provider,
        context,
        CiphertextUnit {
            unit_index: CANARY_UNIT_INDEX,
            data: ct.data.clone(),
        },
    )
    .await?;
    if decrypted.expose() != expected.as_slice() {
        return Err(AttachError::KeyMismatch(
            "the freshly written key canary did not decrypt back to its known plaintext at the \
             reserved index; refusing to publish an unverifiable canary"
                .to_string(),
        ));
    }
    let record = KeyCanary {
        generation: 0,
        volume_uuid: superblock.volume_uuid,
        unit_index: CANARY_UNIT_INDEX,
        ciphertext: ct.data,
    };
    persist_key_canary(volume, record).await?;
    Ok(KeyCanaryCheck::Established)
}

/// Retain the volume lock with the blocking operation even if its async
/// caller is cancelled during metadata publication.
async fn persist_key_canary(volume: Arc<Volume>, mut record: KeyCanary) -> Result<(), AttachError> {
    storage_task(move || {
        let backing = volume.backing();
        let ab = key_canary_store(&volume.superblock().geometry);
        ab.store(backing.as_ref(), &mut record)?;
        ab.store(backing.as_ref(), &mut record)?;
        backing.sync_dir("")?;
        volume.note_key_canary_durable(record);
        Ok::<_, AttachError>(())
    })
    .await?
}

/// What decrypting a volume's key canary through one provider showed
/// ([`decrypt_key_canary`]). Each caller maps it to its own errors: the
/// attach check refuses the attach on every outcome but a transport
/// failure, and the daemon's endpoint validator excludes an endpoint only
/// on the outcomes that prove another key.
#[derive(Debug)]
pub enum KeyCanaryDecrypt {
    /// The provider decrypted the canary to the volume's known plaintext.
    Matches,
    /// The record names another volume or a unit index other than the
    /// reserved one (SPEC §27): it is not this volume's canary, so it
    /// proves nothing about the provider, which was not asked.
    Foreign(String),
    /// The provider decrypted the canary to another plaintext: another key
    /// (or provider) without integrity.
    WrongPlaintext,
    /// The provider refused to authenticate the canary (`Integrity`): with
    /// a record the volume's key authenticated, another key.
    Unauthenticated(CryptoError),
    /// Any other refusal that is not a failed exchange: a request, provider
    /// or context refusal, or a contract violation `CheckedProvider` found.
    Refused(CryptoError),
    /// A transport-class failure (retryable, throttled, endpoint-fatal):
    /// the exchange failed, and the key is not known.
    Failed(CryptoError),
}

/// Decrypt the volume's key `canary` through `provider` under the volume's
/// `context` (whose UUID is the volume's) and say what that showed: the one
/// place that decides what a canary decrypt proves, for the attach check
/// and for the daemon's revalidation of an endpoint. The record's identity
/// is checked before anything is sent.
pub async fn decrypt_key_canary(
    provider: &CheckedProvider,
    context: &CryptoContext,
    unit_size: usize,
    canary: &KeyCanary,
) -> KeyCanaryDecrypt {
    if canary.volume_uuid != context.volume_uuid {
        return KeyCanaryDecrypt::Foreign("canary belongs to a different volume".to_string());
    }
    // SPEC §27 fixes the index; only establishment writes one.
    if canary.unit_index != CANARY_UNIT_INDEX {
        return KeyCanaryDecrypt::Foreign(format!(
            "canary names unit index {:#x}, not the reserved unit index {CANARY_UNIT_INDEX:#x}",
            canary.unit_index
        ));
    }
    let unit = CiphertextUnit {
        unit_index: canary.unit_index,
        data: canary.ciphertext.clone(),
    };
    match provider.decrypt_batch(context, &[unit]).await {
        Ok(mut plain) => {
            if plain.remove(0).data.expose()
                == canary_plaintext(&context.volume_uuid, unit_size).as_slice()
            {
                KeyCanaryDecrypt::Matches
            } else {
                KeyCanaryDecrypt::WrongPlaintext
            }
        }
        Err(error) if is_transport_failure(&error) => KeyCanaryDecrypt::Failed(error),
        Err(error @ CryptoError::Integrity(_)) => KeyCanaryDecrypt::Unauthenticated(error),
        Err(error) => KeyCanaryDecrypt::Refused(error),
    }
}

/// A failure that shows only a failed exchange, not the provider's answer.
fn is_transport_failure(error: &CryptoError) -> bool {
    matches!(
        error.class(),
        ErrorClass::Retryable | ErrorClass::Throttled | ErrorClass::EndpointFatal
    )
}

/// Decrypt one unit for verification, classifying failures as
/// [`decrypt_key_canary`] does: integrity, request, provider-fatal and
/// contract errors mean the key/provider does not match; transport-class
/// errors are reported as themselves.
async fn decrypt_probe(
    provider: &CheckedProvider,
    context: &CryptoContext,
    unit: CiphertextUnit,
) -> Result<SecretBuffer, AttachError> {
    match provider.decrypt_batch(context, &[unit]).await {
        Ok(mut pts) => Ok(pts.remove(0).data),
        Err(e) if is_transport_failure(&e) => Err(AttachError::Crypto(e)),
        Err(e) => Err(AttachError::KeyMismatch(e.to_string())),
    }
}
