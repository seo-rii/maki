//! R4-002: plaintext and key material must be *born* inside guarded memory.
//!
//! `SecretBuffer` zeroizes on drop and, with `secure-buffers`, pins its pages
//! for its whole lifetime. That guarantee is void for bytes that first existed
//! in an ordinary `Vec` and were wrapped afterwards: the allocating AEAD API
//! decrypts into an unlocked vector, XTS copied through one, and key files
//! were read into one. The fix allocates the guarded buffer first and
//! encrypts, decrypts or reads *in place*. `unguarded_wraps()` counts every
//! `SecretBuffer::from_vec`; it must not move while these paths run.

// The process-global counter is measured under one lock for the whole test
// body; the local providers never yield inside their batch calls.
#![allow(clippy::await_holding_lock)]

use std::sync::{Mutex, MutexGuard, OnceLock};

use maki_crypto::{
    secret::{page_lock_failures, set_page_locking, unguarded_wraps},
    selftest::{provider_conformance, provider_self_test},
    CiphertextUnit, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit, SecretBuffer,
};
use maki_crypto_local::keysource::{EnvKeySource, FileKeySource, KeySource, MapKeySource};
use maki_crypto_local::{AesGcmSivProvider, AesXtsProvider};

const UNIT: u32 = 4096;
const UNITS: u64 = 8;

/// The counter is process-global; every test here measures a delta.
fn serial() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn ctx(compat: &str) -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x4242),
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

async fn round_trip_without_unguarded_wraps(
    provider: &dyn CryptoProvider,
    context: &CryptoContext,
) -> Vec<CiphertextUnit> {
    let items = plaintexts();
    let before = unguarded_wraps();
    let cts = provider.encrypt_batch(context, &items).await.unwrap();
    assert_eq!(
        unguarded_wraps(),
        before,
        "encryption must copy plaintext into guarded memory, never through a bare Vec"
    );
    let pts = provider.decrypt_batch(context, &cts).await.unwrap();
    assert_eq!(
        unguarded_wraps(),
        before,
        "decryption must produce plaintext inside a pre-allocated guarded buffer"
    );
    assert_eq!(pts.len(), items.len());
    for (decrypted, original) in pts.iter().zip(items.iter()) {
        assert_eq!(decrypted.unit_index, original.unit_index);
        assert_eq!(decrypted.data, original.data);
        assert_eq!(decrypted.data.len(), UNIT as usize);
    }
    cts
}

#[tokio::test]
async fn gcm_siv_encrypts_and_decrypts_inside_guarded_buffers() {
    let _serial = serial();
    let provider = AesGcmSivProvider::new(&keys(), "gcm", UNIT, "gcm-v1").unwrap();
    let context = ctx("gcm-v1");
    let cts = round_trip_without_unguarded_wraps(&provider, &context).await;

    // Authentication still fails closed on a tampered body, tag and nonce,
    // and the failure path creates no unguarded plaintext either.
    let before = unguarded_wraps();
    for position in [12usize, cts[0].data.len() - 1, 0] {
        let mut tampered = cts[0].data.clone();
        tampered[position] ^= 0x01;
        let result = provider
            .decrypt_batch(
                &context,
                &[CiphertextUnit {
                    unit_index: 0,
                    data: tampered,
                }],
            )
            .await;
        assert!(
            matches!(result, Err(CryptoError::Integrity(_))),
            "{result:?}"
        );
    }
    assert_eq!(unguarded_wraps(), before);

    // A ciphertext that is too short to hold a tag is refused before any
    // buffer is allocated.
    let short = CiphertextUnit {
        unit_index: 0,
        data: vec![0; 20],
    };
    assert!(matches!(
        provider.decrypt_batch(&context, &[short]).await,
        Err(CryptoError::Integrity(_))
    ));
}

#[tokio::test]
async fn xts_encrypts_and_decrypts_inside_guarded_buffers() {
    let _serial = serial();
    let provider = AesXtsProvider::new(&keys(), "xts", UNIT, "xts-v1").unwrap();
    let context = ctx("xts-v1");
    let cts = round_trip_without_unguarded_wraps(&provider, &context).await;
    assert_eq!(cts[0].data.len(), UNIT as usize, "XTS is length-preserving");
}

#[test]
fn file_key_source_loads_raw_and_hex_keys_into_guarded_memory() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let raw: Vec<u8> = (100..132u8).collect();
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    for (name, contents) in [
        ("raw", raw.clone()),
        ("hex", format!("{hex}\n").into_bytes()),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let source = FileKeySource::new(dir.path());
    let before = unguarded_wraps();
    let loaded_raw = source.load("raw").unwrap();
    let loaded_hex = source.load("hex").unwrap();
    assert_eq!(
        unguarded_wraps(),
        before,
        "key files must be read and hex-decoded into guarded buffers"
    );
    assert_eq!(loaded_raw.expose(), &raw[..]);
    assert_eq!(loaded_hex.expose(), &raw[..]);
}

/// Marks the copy of this test binary that runs [`ENV_KEY_CHILD`] with
/// the key variable set.
const ENV_KEY: &str = "MAKI_REVIEW_R4_ENV_KEY_CHILD";
const ENV_KEY_CHILD: &str = "child_loads_the_environment_key_into_guarded_memory";

fn env_key() -> Vec<u8> {
    (7..39u8).collect()
}

/// Runs only in the copy of this binary that the test below starts, whose
/// environment holds the key from its start: setting it here would change
/// the environment of a process whose other tests run meanwhile.
#[test]
fn child_loads_the_environment_key_into_guarded_memory() {
    if std::env::var_os(ENV_KEY).is_none() {
        return;
    }
    let _serial = serial();
    let before = unguarded_wraps();
    let loaded = EnvKeySource.load("r4-guarded").unwrap();
    assert_eq!(unguarded_wraps(), before);
    assert_eq!(loaded.expose(), &env_key()[..]);
}

#[test]
fn env_key_source_copies_the_variable_into_guarded_memory() {
    let hex: String = env_key().iter().map(|b| format!("{b:02X}")).collect();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", ENV_KEY_CHILD, "--test-threads=1"])
        .env(ENV_KEY, "1")
        .env("MAKI_CREDENTIAL_R4_GUARDED", &hex)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(&format!("test {ENV_KEY_CHILD} ... ok")),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn key_schedules_are_page_locked_under_secure_buffers() {
    // R4-002 residual: the expanded AES key schedule is key material too.
    // With `secure-buffers` on, each provider keeps its cipher object in
    // guarded memory for its whole lifetime (or counts the lock failure,
    // e.g. under an exhausted RLIMIT_MEMLOCK or on a non-Unix host).
    let _serial = serial();
    let keys = keys();
    set_page_locking(true);
    let failures = page_lock_failures();
    let gcm = AesGcmSivProvider::new(&keys, "gcm", UNIT, "gcm-v1").unwrap();
    let after_gcm = page_lock_failures();
    let xts = AesXtsProvider::new(&keys, "xts", UNIT, "xts-v1").unwrap();
    let after_xts = page_lock_failures();
    set_page_locking(false);
    assert!(gcm.key_schedule_locked() || after_gcm > failures);
    assert!(xts.key_schedule_locked() || after_xts > after_gcm);
    #[cfg(target_os = "linux")]
    if after_xts == failures {
        assert!(gcm.key_schedule_locked() && xts.key_schedule_locked());
    }

    // Off by default, like every other SecretBuffer.
    let plain = AesGcmSivProvider::new(&keys, "gcm", UNIT, "gcm-v1").unwrap();
    assert!(!plain.key_schedule_locked());
    assert!(!AesXtsProvider::new(&keys, "xts", UNIT, "xts-v1")
        .unwrap()
        .key_schedule_locked());
}

#[tokio::test]
async fn locked_key_schedules_still_encrypt_and_decrypt() {
    let _serial = serial();
    set_page_locking(true);
    let gcm = AesGcmSivProvider::new(&keys(), "gcm", UNIT, "gcm-v1").unwrap();
    let xts = AesXtsProvider::new(&keys(), "xts", UNIT, "xts-v1").unwrap();
    set_page_locking(false);
    round_trip_without_unguarded_wraps(&gcm, &ctx("gcm-v1")).await;
    round_trip_without_unguarded_wraps(&xts, &ctx("xts-v1")).await;
}

/// The attach self-test and the conformance suite build their probe units
/// in guarded memory too: over a local provider they leave the counter
/// where it was, so a window that spans an attach does not report wraps
/// that are no plaintext leaving guarded memory.
#[tokio::test]
async fn the_self_test_and_conformance_wrap_no_unguarded_buffer() {
    let _serial = serial();
    let gcm: Box<dyn CryptoProvider> =
        Box::new(AesGcmSivProvider::new(&keys(), "gcm", UNIT, "gcm-v1").unwrap());
    let xts: Box<dyn CryptoProvider> =
        Box::new(AesXtsProvider::new(&keys(), "xts", UNIT, "xts-v1").unwrap());
    for (provider, profile) in [(gcm, "gcm-v1"), (xts, "xts-v1")] {
        let context = ctx(profile);
        let before = unguarded_wraps();
        provider_self_test(provider.as_ref(), &context, UNIT as usize, profile)
            .await
            .unwrap();
        assert_eq!(unguarded_wraps(), before, "{profile}: provider_self_test");
        provider_conformance(provider.as_ref(), &context, UNIT as usize, profile)
            .await
            .unwrap();
        assert_eq!(unguarded_wraps(), before, "{profile}: provider_conformance");
    }
}
