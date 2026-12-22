//! Under `secure-buffers` every `SecretBuffer` is `mlock`ed when it is
//! created and `munlock`ed when it is dropped, both under one process-wide
//! lock. The local providers created such a buffer for every unit they
//! encrypted, only as a working area for one cipher pass (the GCM-SIV frame,
//! the XTS working copy), so each unit paid that pair of system calls and
//! every worker serialised on the lock. Encryption now works in page-locked
//! buffers the provider keeps and reuses: once warm, encrypting attempts no
//! page lock at all, and dropping the provider releases what it kept.

// The process-global counters are measured under one lock for the whole test
// body; the local providers never yield inside their batch calls.
#![allow(clippy::await_holding_lock)]

use std::sync::{Mutex, MutexGuard, OnceLock};

use maki_crypto::{
    secret::{page_lock_attempts, page_lock_failures, set_page_locking},
    CryptoContext, CryptoProvider, PlaintextUnit, SecretBuffer,
};
use maki_crypto_local::keysource::MapKeySource;
use maki_crypto_local::{AesGcmSivProvider, AesXtsProvider};

const UNIT: u32 = 4096;
const UNITS: u64 = 8;
const ROUNDS: u64 = 3;

/// Page locking and the counters are process-global.
fn serial() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn ctx(compat: &str) -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x5c4a),
        format_version: 1,
        crypto_compatibility_id: compat.to_string(),
    }
}

fn keys() -> MapKeySource {
    let mut keys = MapKeySource::new();
    keys.insert("gcm", (0..32u8).collect());
    keys.insert("xts", (0..64u8).collect());
    keys
}

fn plaintexts() -> Vec<PlaintextUnit> {
    (0..UNITS)
        .map(|unit| {
            let pattern: Vec<u8> = (0..UNIT).map(|i| (i as u8) ^ (unit as u8)).collect();
            PlaintextUnit {
                unit_index: unit,
                data: SecretBuffer::from_slice(&pattern),
            }
        })
        .collect()
}

/// Encrypts the same batch `ROUNDS` times after one warm-up batch and
/// returns the page locks those rounds attempted. Every round must still
/// decrypt to the original plaintext.
async fn attempts_after_warm_up(
    provider: &dyn CryptoProvider,
    context: &CryptoContext,
    items: &[PlaintextUnit],
) -> (u64, bool) {
    let failures = page_lock_failures();
    provider.encrypt_batch(context, items).await.unwrap();
    let locked = page_lock_failures() == failures;
    let before = page_lock_attempts();
    let mut rounds = Vec::new();
    for _ in 0..ROUNDS {
        rounds.push(provider.encrypt_batch(context, items).await.unwrap());
    }
    let attempts = page_lock_attempts() - before;
    for cts in rounds {
        let pts = provider.decrypt_batch(context, &cts).await.unwrap();
        for (decrypted, original) in pts.iter().zip(items) {
            assert_eq!(decrypted.unit_index, original.unit_index);
            assert_eq!(decrypted.data, original.data);
        }
    }
    (attempts, locked)
}

fn check(name: &str, attempts: u64, locked: bool) {
    if locked {
        assert_eq!(
            attempts,
            0,
            "{name}: encrypting {} units after a warm-up attempted {attempts} page locks; \
             the working buffers must be reused, not locked and unlocked per unit",
            ROUNDS * UNITS
        );
    } else {
        // Where mlock fails (an exhausted RLIMIT_MEMLOCK, a non-Unix host)
        // an unlocked working buffer is never kept: each unit tries again,
        // as it did before, so a lock that becomes possible is taken.
        assert_eq!(attempts, ROUNDS * UNITS, "{name}");
    }
}

#[tokio::test]
async fn gcm_siv_encryption_reuses_its_locked_frames() {
    let _serial = serial();
    set_page_locking(true);
    let provider = AesGcmSivProvider::new(&keys(), "gcm", UNIT, "gcm-v1").unwrap();
    let items = plaintexts();
    let (attempts, locked) = attempts_after_warm_up(&provider, &ctx("gcm-v1"), &items).await;
    set_page_locking(false);
    check("local-aes-gcm-siv", attempts, locked);
}

#[tokio::test]
async fn xts_encryption_reuses_its_locked_working_copies() {
    let _serial = serial();
    set_page_locking(true);
    let provider = AesXtsProvider::new(&keys(), "xts", UNIT, "xts-v1").unwrap();
    let items = plaintexts();
    let (attempts, locked) = attempts_after_warm_up(&provider, &ctx("xts-v1"), &items).await;
    set_page_locking(false);
    check("local-aes-xts", attempts, locked);
}

/// Memory this process holds page-locked, in KiB (`VmLck`).
#[cfg(target_os = "linux")]
fn locked_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse().ok())
        .expect("/proc/self/status reports VmLck in kB")
}

/// The kept working buffers stay locked only as long as their provider:
/// dropping it returns the kernel's count of locked memory to where it was.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn dropping_a_provider_unlocks_the_working_buffers_it_kept() {
    let _serial = serial();
    set_page_locking(true);
    let baseline = locked_kib();
    let failures = page_lock_failures();
    {
        let gcm = AesGcmSivProvider::new(&keys(), "gcm", UNIT, "gcm-v1").unwrap();
        let xts = AesXtsProvider::new(&keys(), "xts", UNIT, "xts-v1").unwrap();
        let items = plaintexts();
        gcm.encrypt_batch(&ctx("gcm-v1"), &items).await.unwrap();
        xts.encrypt_batch(&ctx("xts-v1"), &items).await.unwrap();
        drop(items);
        if page_lock_failures() == failures {
            assert!(
                locked_kib() > baseline,
                "the providers keep their working buffers locked while they live"
            );
        }
    }
    set_page_locking(false);
    assert_eq!(
        locked_kib(),
        baseline,
        "dropped providers left their working buffers locked"
    );
}

#[test]
fn metadata_reuses_locked_scratch_for_small_headers() {
    use maki_backing::MetadataCipher;
    use maki_crypto_local::metadata::MetadataKey;

    let _serial = serial();
    set_page_locking(true);
    let key =
        MetadataKey::new(&SecretBuffer::from_slice(&[5; 32]), Some(uuid::Uuid::nil())).unwrap();
    let roundtrip = || {
        for size in [20, 32, 36, 64] {
            let body = &[4; 64][..size];
            let frame = key.seal("record", 0, body).unwrap();
            assert_eq!(key.unseal("record", 0, &frame).unwrap(), body);
        }
    };
    let failures = page_lock_failures();
    roundtrip();
    let locked = page_lock_failures() == failures;
    let before = page_lock_attempts();
    for _ in 0..ROUNDS {
        roundtrip();
    }
    let attempts = page_lock_attempts() - before;
    set_page_locking(false);
    check("metadata headers", attempts, locked);
}
