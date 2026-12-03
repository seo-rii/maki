//! The shape of the attach self-test's negative probes.
//!
//! The volume-UUID context probe must send a well-formed UUID of the volume's
//! own version and variant: a provider that validates the `volume_id` it is
//! sent refuses anything else as a malformed request, which is no verdict on
//! context binding and refused every attach of a provider that binds the
//! context correctly.
//!
//! The integrity probe must reach the end of the ciphertext, where a nonce,
//! header or tag normally sits: a provider that authenticates the body but
//! not its last byte, or that ignores bytes appended to a ciphertext, passed
//! the one flipped bit in the middle and was reported integrity-capable.
use std::sync::Mutex;

use async_trait::async_trait;
use maki_crypto::selftest::provider_self_test;
use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit,
};
use maki_test_support::fake_provider::FakeCryptoProvider;
use uuid::{Uuid, Variant};

const UNIT: usize = 256;
const PROFILE: &str = "test-profile-v1";

fn context(volume_uuid: Uuid) -> CryptoContext {
    CryptoContext {
        volume_uuid,
        format_version: 1,
        crypto_compatibility_id: PROFILE.into(),
    }
}

/// Version-4 UUIDs whose variant bits and other bytes cover the values a
/// careless derivation would break (all ones, all zeros, mixed).
fn v4_volumes() -> Vec<Uuid> {
    [[0x00u8; 16], [0xFF; 16], [0x5A; 16], [0xA5; 16]]
        .into_iter()
        .map(|bytes| uuid::Builder::from_random_bytes(bytes).into_uuid())
        .chain([Uuid::new_v4(), Uuid::new_v4()])
        .collect()
}

/// A provider that binds the context and, like many vendors, validates the
/// volume id as an RFC 9562 UUID: anything else is a malformed request.
struct StrictVolumeId {
    inner: FakeCryptoProvider,
    volume: Uuid,
    seen: Mutex<Vec<Uuid>>,
}

#[async_trait]
impl CryptoProvider for StrictVolumeId {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }
    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        self.inner.encrypt_batch(context, items).await
    }
    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let id = context.volume_uuid;
        if id != self.volume {
            self.seen.lock().unwrap().push(id);
        }
        if id.get_variant() != Variant::RFC4122 || id.get_version_num() != 4 {
            return Err(CryptoError::NonRetryableRequest(
                "volume_id is not a version-4 UUID".into(),
            ));
        }
        self.inner.decrypt_batch(context, items).await
    }
}

#[tokio::test]
async fn the_volume_uuid_probe_sends_a_uuid_of_the_volumes_version_and_variant() {
    for volume in v4_volumes() {
        let provider = StrictVolumeId {
            inner: FakeCryptoProvider::new(UNIT as u32),
            volume,
            seen: Mutex::default(),
        };
        provider_self_test(&provider, &context(volume), UNIT, PROFILE)
            .await
            .unwrap_or_else(|error| {
                panic!("a provider that validates the volume id refused {volume}: {error}")
            });
        let seen = provider.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "one volume-UUID probe for {volume}");
        let probe = seen[0];
        assert_ne!(probe, volume);
        assert_eq!(probe.get_version(), volume.get_version(), "{probe}");
        assert_eq!(probe.get_variant(), volume.get_variant(), "{probe}");
    }
}

/// The probe keeps the version and variant of any volume UUID, not only a
/// version-4 one, and still changes it.
#[tokio::test]
async fn the_volume_uuid_probe_keeps_any_volumes_version_and_variant() {
    let volumes = [
        Uuid::nil(),
        Uuid::max(),
        Uuid::from_u128(0x6006),
        Uuid::from_u128(0x0123_4567_89ab_7def_8123_4567_89ab_cdef),
        Uuid::from_u128(0x0123_4567_89ab_1def_c123_4567_89ab_cdef),
    ];
    for volume in volumes {
        let provider = StrictVolumeId {
            inner: FakeCryptoProvider::new(UNIT as u32),
            volume,
            seen: Mutex::default(),
        };
        // The strict check refuses every non-v4 UUID, the volume's own
        // included, so only what is sent is judged here.
        provider_self_test(&RecordOnly(&provider), &context(volume), UNIT, PROFILE)
            .await
            .unwrap();
        let seen = provider.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "one volume-UUID probe for {volume}");
        let probe = seen[0];
        assert_ne!(probe, volume);
        assert_eq!(probe.get_version_num(), volume.get_version_num(), "{probe}");
        assert_eq!(probe.get_variant(), volume.get_variant(), "{probe}");
    }
}

/// [`StrictVolumeId`] without its check: it records the probe's UUID and
/// otherwise behaves as the fake.
struct RecordOnly<'a>(&'a StrictVolumeId);

#[async_trait]
impl CryptoProvider for RecordOnly<'_> {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.0.inner.capabilities().await
    }
    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        self.0.inner.encrypt_batch(context, items).await
    }
    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        if context.volume_uuid != self.0.volume {
            self.0.seen.lock().unwrap().push(context.volume_uuid);
        }
        self.0.inner.decrypt_batch(context, items).await
    }
}

/// How a provider in front of the fake fails to authenticate the whole
/// ciphertext it is given.
#[derive(Clone, Copy, Debug)]
enum Gap {
    /// Its envelope ends in a byte it never checks: the fake's ciphertext
    /// plus one trailing byte, dropped unread on decrypt.
    UncheckedLastByte,
    /// It reads the fake's ciphertext length and ignores whatever follows.
    IgnoresAppendedBytes,
}

struct Unauthenticated {
    inner: FakeCryptoProvider,
    gap: Gap,
}

impl Unauthenticated {
    fn new(gap: Gap) -> Self {
        Self {
            inner: FakeCryptoProvider::new(UNIT as u32),
            gap,
        }
    }
    const FAKE_CIPHERTEXT: usize = UNIT + 8;
}

#[async_trait]
impl CryptoProvider for Unauthenticated {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let mut caps = self.inner.capabilities().await?;
        // Room for the trailing byte, and for the second gap a bound above
        // the fixed size its ciphertexts have, as many configurations set.
        caps.max_ciphertext_size += 16;
        Ok(caps)
    }
    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        let mut cts = self.inner.encrypt_batch(context, items).await?;
        if let Gap::UncheckedLastByte = self.gap {
            for ct in &mut cts {
                ct.data.push(0xA5);
            }
        }
        Ok(cts)
    }
    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let read: Vec<CiphertextUnit> = items
            .iter()
            .map(|item| {
                let keep = match self.gap {
                    Gap::UncheckedLastByte => item.data.len().saturating_sub(1),
                    Gap::IgnoresAppendedBytes => item.data.len().min(Self::FAKE_CIPHERTEXT),
                };
                CiphertextUnit {
                    unit_index: item.unit_index,
                    data: item.data[..keep].to_vec(),
                }
            })
            .collect();
        self.inner.decrypt_batch(context, &read).await
    }
}

#[tokio::test]
async fn an_integrity_claim_that_leaves_the_end_of_the_ciphertext_unauthenticated_is_refused() {
    let volume = uuid::Builder::from_random_bytes([0x42; 16]).into_uuid();
    for gap in [Gap::UncheckedLastByte, Gap::IgnoresAppendedBytes] {
        let provider = Unauthenticated::new(gap);
        let error = provider_self_test(&provider, &context(volume), UNIT, PROFILE)
            .await
            .expect_err("a provider that ignores part of its ciphertext claims integrity");
        assert!(
            matches!(&error, CryptoError::ProviderFatal(message)
                if message.contains("accepted tampered ciphertext")),
            "{gap:?}: {error}"
        );
    }
}

/// Controls: the fake authenticates every byte it issues and refuses any
/// other length, also with padding after its body and room to append, and
/// passes every tamper probe.
#[tokio::test]
async fn a_provider_that_authenticates_the_whole_ciphertext_passes_every_tamper_probe() {
    let volume = uuid::Builder::from_random_bytes([0x24; 16]).into_uuid();
    for overhead in [8, 32] {
        let provider = FakeCryptoProvider::new(UNIT as u32).with_overhead(overhead);
        provider_self_test(&provider, &context(volume), UNIT, PROFILE)
            .await
            .unwrap_or_else(|error| panic!("overhead {overhead}: {error}"));
    }
    let provider = RoomToAppend(FakeCryptoProvider::new(UNIT as u32));
    provider_self_test(&provider, &context(volume), UNIT, PROFILE)
        .await
        .unwrap();
}

/// The fake with a ciphertext bound above the fixed size its ciphertexts
/// have, so the self-test also appends a byte to one.
struct RoomToAppend(FakeCryptoProvider);

#[async_trait]
impl CryptoProvider for RoomToAppend {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let mut caps = self.0.capabilities().await?;
        caps.max_ciphertext_size += 16;
        Ok(caps)
    }
    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        self.0.encrypt_batch(context, items).await
    }
    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.0.decrypt_batch(context, items).await
    }
}

/// A ciphertext already at the provider's bound gets no byte appended: no
/// layer would send it (the dispatcher and the scheduler refuse a decrypt
/// input above `max_ciphertext_size` before any transport sees it), so its
/// refusal would prove nothing about the provider.
#[tokio::test]
async fn no_byte_is_appended_beyond_the_ciphertext_bound() {
    struct Bounded {
        inner: FakeCryptoProvider,
        max: usize,
    }
    #[async_trait]
    impl CryptoProvider for Bounded {
        async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
            self.inner.capabilities().await
        }
        async fn encrypt_batch(
            &self,
            context: &CryptoContext,
            items: &[PlaintextUnit],
        ) -> Result<Vec<CiphertextUnit>, CryptoError> {
            self.inner.encrypt_batch(context, items).await
        }
        async fn decrypt_batch(
            &self,
            context: &CryptoContext,
            items: &[CiphertextUnit],
        ) -> Result<Vec<PlaintextUnit>, CryptoError> {
            if items.iter().any(|item| item.data.len() > self.max) {
                return Err(CryptoError::NonRetryableRequest(
                    "ciphertext exceeds max_ciphertext_size".into(),
                ));
            }
            self.inner.decrypt_batch(context, items).await
        }
    }
    let inner = FakeCryptoProvider::new(UNIT as u32);
    let max = inner.capabilities().await.unwrap().max_ciphertext_size as usize;
    let volume = uuid::Builder::from_random_bytes([0x11; 16]).into_uuid();
    provider_self_test(&Bounded { inner, max }, &context(volume), UNIT, PROFILE)
        .await
        .unwrap();
}
