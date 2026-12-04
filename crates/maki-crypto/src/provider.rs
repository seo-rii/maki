//! The `CryptoProvider` interface (SPEC §15).

use async_trait::async_trait;
use std::time::Duration;

use crate::error::CryptoError;
use crate::types::{CiphertextUnit, CryptoCapabilities, CryptoContext, PlaintextUnit};

// A private argument seals just the validation and self-test hooks.
// Third-party providers can implement CryptoProvider, but cannot exempt their
// output from scanning or answer the self-test's probe differently from an
// ordinary decrypt.
pub(crate) mod private {
    pub struct ValidationCaller;
    pub struct SelfTestCaller;
}

/// A local or remote cryptographic provider.
///
/// Contract (SPEC §44; validated by the caller — see `validate_encrypt_result`
/// and `validate_decrypt_result` in `checked.rs`, applied by `CheckedProvider`
/// on every call and by the attach self-test in `selftest.rs` to each of its
/// batches). A result that breaks it is `CryptoError::Contract`: it is never
/// retried against the endpoint that sent it, it charges that endpoint's
/// breaker in an `EndpointSet`, and during the attach self-test it refuses the
/// attach (see "Provider error signals" in `docs/configuration.md`).
/// - the result vector has exactly one entry per input item,
/// - in the same order, with matching `unit_index`,
/// - each ciphertext is non-empty (`validate_encrypt_result`),
/// - ciphertext never exceeds `capabilities().max_ciphertext_size`
///   (`validate_encrypt_result`),
/// - no ciphertext contains its unit's plaintext anywhere, whether exactly,
///   behind a nonce, before a tag or both (`validate_encrypt_result`): a
///   provider must encrypt, so an integrity-only or framing-only profile,
///   which carries the plaintext through, is a violation, not a weaker mode,
/// - each decrypted unit is one of `capabilities().supported_plaintext_sizes`
///   (`validate_decrypt_result`) and, under `CheckedProvider::pinned`, which
///   the engine and the daemon's attach checks wrap every stack in, exactly
///   the volume's unit size (`CheckedProvider`'s decrypt check), so a
///   decrypt returns the length that was encrypted,
/// - no decrypted unit is byte for byte its own ciphertext
///   (`validate_decrypt_result`): on a length-preserving profile an endpoint
///   that echoes its request would otherwise serve stored ciphertext as data,
/// - a decrypt of corrupted ciphertext returns `CryptoError::Integrity`
///   (or another error) — never fabricated plaintext.
///
/// `capabilities().batch` bounds every call in plaintext terms, both ways:
/// `max_items` counts units and `max_bytes` counts plaintext unit bytes, for
/// a decrypt batch too, where each item counts as the plaintext unit size it
/// decrypts to rather than its ciphertext length (the attach self-test's
/// batching and the `BatchScheduler`/`EndpointSet` chunking count it so). A
/// provider can therefore receive a decrypt batch whose ciphertext totals
/// more than `max_bytes`: up to `max_items` units of at most
/// `max_ciphertext_size` each.
#[async_trait]
pub trait CryptoProvider: Send + Sync {
    /// Only report a completed scan when each returned ciphertext was checked
    /// against these exact plaintext bytes. Transforming wrappers need a new scan.
    #[doc(hidden)]
    fn checks_plaintext_echo(&self, _: private::ValidationCaller) -> bool {
        false
    }

    /// Maximum elapsed time for one caller operation, including admission
    /// and batching in outer wrappers. `None` keeps stall semantics.
    fn max_operation_time(&self) -> Option<Duration> {
        None
    }

    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError>;

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError>;

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError>;

    /// The attach self-test's compatibility-id probe (SPEC §18): decrypt
    /// `items`, made under `context`, under a compatibility id the volume
    /// does not use. The probe must reach the provider that binds the id, so
    /// the foreign id is chosen where the id goes on the wire, not by the
    /// caller: the random-prefix wrapper, which translates the id, forwards
    /// the probe with the context it sends below, and `BatchScheduler` and
    /// `CheckedProvider` forward the probe as they receive it (the scheduler
    /// under the caller's deadline, the checker with its result checks).
    /// This default, for a provider that receives the id itself, decrypts
    /// under `<compatibility id>.selftest-probe`. `EndpointSet` and the
    /// validation view of one of its endpoints keep the default, so the
    /// probe reaches their endpoints as an ordinary decrypt under the
    /// foreign id: in the stacks the daemon builds they sit below the
    /// random-prefix wrapper, where the id is the one on the wire. Above a
    /// random-prefix wrapper, a layer with this default (a wrapper from
    /// another crate, say) hands the wrapper an ordinary decrypt under a
    /// foreign id, which it refuses; that refusal is not field evidence, so
    /// the self-test fails closed.
    #[doc(hidden)]
    async fn decrypt_compatibility_probe(
        &self,
        _caller: private::SelfTestCaller,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.decrypt_batch(
            &crate::selftest::foreign_compatibility_context(context),
            items,
        )
        .await
    }
}
