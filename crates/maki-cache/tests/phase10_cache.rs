//! Phase 10 — versioned plaintext LRU cache (SPEC §29, §52).

use std::sync::Arc;
use std::time::Duration;

use maki_cache::{CacheConfig, CacheStats, VersionedLruCache};
use maki_crypto::SecretBuffer;
use maki_test_support::ManualClock;

fn cache(max_bytes: u64, ttl: Duration) -> (VersionedLruCache, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    let cache = VersionedLruCache::new(
        CacheConfig {
            max_bytes,
            ttl,
            zeroize_on_evict: true,
        },
        clock.clone(),
    );
    (cache, clock)
}

fn buf(fill: u8, len: usize) -> SecretBuffer {
    SecretBuffer::from_vec(vec![fill; len])
}

// ---------- versioned behavior / stale-read prevention ----------

#[test]
fn hit_requires_matching_write_sequence() {
    let (cache, _clock) = cache(1 << 20, Duration::from_secs(60));
    cache.put_read_unit(7, 3, buf(0xAA, 512));
    // Same unit + same sequence: hit.
    assert_eq!(cache.get(7, 3).unwrap().expose(), &vec![0xAA; 512][..]);
    // Same unit, NEWER sequence (concurrent overwrite happened): miss —
    // stale plaintext must never be returned (SPEC §29).
    assert!(cache.get(7, 4).is_none());
    // The stale entry is dropped on the mismatch.
    assert_eq!(cache.stats().entries, 0);
}

#[test]
fn overwrite_replaces_cached_version() {
    let (cache, _clock) = cache(1 << 20, Duration::from_secs(60));
    cache.put_read_unit(1, 1, buf(0x01, 256));
    cache.put_read_unit(1, 2, buf(0x02, 256));
    assert!(cache.get(1, 1).is_none(), "old version unreachable");
    // put(1,2) evicted (1,1); the get(1,1) miss dropped nothing extra.
    cache.put_read_unit(1, 2, buf(0x02, 256));
    assert_eq!(cache.get(1, 2).unwrap().expose(), &vec![0x02; 256][..]);
    let stats = cache.stats();
    assert_eq!(stats.entries, 1);
    assert_eq!(stats.bytes, 256);
}

#[test]
fn invalidate_removes_unit() {
    let (cache, _clock) = cache(1 << 20, Duration::from_secs(60));
    cache.put_read_unit(5, 1, buf(0x05, 128));
    cache.invalidate(5);
    assert!(cache.get(5, 1).is_none());
    assert_eq!(cache.stats().entries, 0);
}

// ---------- TTL ----------

#[test]
fn entries_expire_after_ttl() {
    let (cache, clock) = cache(1 << 20, Duration::from_secs(30));
    cache.put_read_unit(1, 1, buf(0x11, 100));
    clock.advance(Duration::from_secs(29));
    assert!(cache.get(1, 1).is_some(), "within TTL");
    clock.advance(Duration::from_secs(2));
    assert!(cache.get(1, 1).is_none(), "expired");
    assert_eq!(cache.stats().entries, 0, "expired entry evicted");
}

// ---------- LRU eviction & byte bound ----------

#[test]
fn lru_evicts_least_recently_used_within_byte_budget() {
    let (cache, _clock) = cache(1024, Duration::from_secs(600));
    cache.put_read_unit(1, 1, buf(1, 400));
    cache.put_read_unit(2, 1, buf(2, 400));
    // Touch unit 1 so unit 2 is LRU.
    assert!(cache.get(1, 1).is_some());
    // Inserting 400 more exceeds 1024: unit 2 must go, not unit 1.
    cache.put_read_unit(3, 1, buf(3, 400));
    assert!(cache.get(1, 1).is_some(), "recently used survives");
    assert!(cache.get(2, 1).is_none(), "LRU evicted");
    assert!(cache.get(3, 1).is_some());
    assert!(cache.stats().bytes <= 1024, "byte bound violated");
}

#[test]
fn retained_capacity_is_charged_on_insert_replacement_and_eviction() {
    let (cache, _) = cache(1024, Duration::from_secs(60));
    let padded = |fill, capacity| {
        let mut data = SecretBuffer::with_capacity(capacity).unwrap();
        data.try_extend_from_slice(&[fill; 256]).unwrap();
        data
    };

    // Padding is kept while enough of the four 256-byte units are vacant.
    cache.put_read_unit(1, 1, padded(1, 512));
    assert_eq!(cache.stats().bytes, 512);
    cache.put_read_unit(2, 1, padded(2, 384));
    assert_eq!(cache.stats().bytes, 896);
    cache.put_read_unit(1, 2, buf(1, 256));
    assert_eq!(cache.stats().bytes, 640, "replacement releases the padding");
    cache.reconfigure(256, None);
    assert!(cache.get(2, 1).is_none());
    assert_eq!(cache.stats().bytes, 256, "eviction releases the padding");
    assert_eq!(cache.get(1, 2).unwrap().expose(), &[1; 256]);
    cache.put_read_unit(1, 3, padded(3, 1024));
    assert_eq!(
        cache.stats().bytes,
        256,
        "the padding beyond the limit is dropped"
    );
    assert_eq!(cache.get(1, 3).unwrap().capacity(), 256);
    cache.put_read_unit(2, 2, SecretBuffer::with_capacity(256).unwrap());
    assert_eq!(cache.stats().entries, 1);
}

#[test]
fn prefixed_units_recover_the_logical_working_set_after_a_resize() {
    let (cache, _) = cache(288, Duration::from_secs(60));
    let padded = |byte| {
        let mut data = SecretBuffer::with_capacity(72).unwrap();
        data.try_extend_from_slice(&[byte; 64]).unwrap();
        data
    };
    for unit in 0..4 {
        cache.put_read_unit(unit, 1, padded(unit as u8));
    }
    let held = cache.get(0, 1).unwrap();
    assert_eq!(held.capacity(), 72);
    assert_eq!(cache.stats().bytes, 288);

    cache.reconfigure(256, None);
    for _ in 0..3 {
        for unit in 0..4 {
            if cache.get(unit, 1).is_none() {
                cache.put_read_unit(unit, 1, padded(unit as u8));
            }
            assert!(cache.stats().bytes <= 256);
        }
    }
    assert_eq!(cache.stats().entries, 4);
    assert_eq!(cache.stats().bytes, 256);
    for unit in 0..4 {
        assert_eq!(cache.get(unit, 1).unwrap().expose(), &[unit as u8; 64]);
    }
    assert_eq!(held.expose(), &[0; 64]);
}

#[test]
fn fixed_units_with_large_provider_allocations_stay_within_the_active_limit() {
    let (cache, _) = cache(270, Duration::from_secs(60));
    for (unit, capacity) in [65, 91, 4096, 73].into_iter().enumerate() {
        let mut data = SecretBuffer::with_capacity(capacity).unwrap();
        data.try_extend_from_slice(&[unit as u8; 64]).unwrap();
        cache.put_read_unit(unit as u64, 1, data);
        assert!(cache.stats().bytes <= 270);
    }
    for unit in 0..4 {
        assert_eq!(cache.get(unit, 1).unwrap().expose(), &[unit as u8; 64]);
    }
    assert_eq!(cache.get(2, 1).unwrap().capacity(), 64);

    cache.reconfigure(63, None);
    cache.put_read_unit(0, 2, buf(5, 64));
    assert_eq!(cache.stats().entries, 0);
}

#[test]
fn oversized_entry_is_not_cached() {
    let (cache, _clock) = cache(512, Duration::from_secs(60));
    cache.put_read_unit(1, 1, buf(1, 4096));
    assert!(cache.get(1, 1).is_none());
    assert_eq!(cache.stats().bytes, 0);
}

// ---------- runtime resize ----------

#[test]
fn runtime_resize_shrinks_and_grows() {
    let (cache, _clock) = cache(4096, Duration::from_secs(600));
    for unit in 0..8u64 {
        cache.put_read_unit(unit, 1, buf(unit as u8, 512));
    }
    assert_eq!(cache.stats().entries, 8);
    // Shrink: immediate eviction down to the new budget.
    cache.reconfigure(1024, None);
    let stats = cache.stats();
    assert!(
        stats.bytes <= 1024,
        "resize must evict: {} bytes",
        stats.bytes
    );
    assert!(stats.entries <= 2);
    // Grow: capacity available again.
    cache.reconfigure(4096, None);
    for unit in 10..16u64 {
        cache.put_read_unit(unit, 1, buf(unit as u8, 512));
    }
    assert!(cache.stats().entries >= 6);
}

/// mode = off ⇒ resize to zero disables caching entirely.
#[test]
fn zero_budget_disables_cache() {
    let (cache, _clock) = cache(4096, Duration::from_secs(60));
    cache.put_read_unit(1, 1, buf(1, 100));
    cache.reconfigure(0, None);
    assert_eq!(cache.stats().entries, 0);
    cache.put_read_unit(2, 1, buf(2, 100));
    assert!(cache.get(2, 1).is_none());
}

// ---------- metrics ----------

#[test]
fn hit_and_miss_counters() {
    let (cache, _clock) = cache(1 << 20, Duration::from_secs(60));
    cache.put_read_unit(1, 1, buf(1, 64));
    let _ = cache.get(1, 1); // hit
    let _ = cache.get(1, 1); // hit
    let _ = cache.get(2, 1); // miss
    let _ = cache.get(1, 9); // version mismatch = miss
    let stats: CacheStats = cache.stats();
    assert_eq!(stats.hits, 2);
    assert_eq!(stats.misses, 2);
}

// ---------- zeroization ----------

/// Evicted plaintext is dropped through SecretBuffer (zeroize-on-drop);
/// the cache no longer returns or retains that entry after eviction.
/// Previously returned Arc owners may retain it until their own drop.
#[test]
fn eviction_drops_buffers() {
    let (cache, clock) = cache(1024, Duration::from_secs(5));
    cache.put_read_unit(1, 1, buf(0xEE, 800));
    cache.put_read_unit(2, 1, buf(0xDD, 800)); // evicts unit 1 (byte budget)
    assert!(cache.get(1, 1).is_none());
    clock.advance(Duration::from_secs(6));
    assert!(cache.get(2, 1).is_none(), "TTL eviction");
    let stats = cache.stats();
    assert_eq!(stats.entries, 0);
    assert_eq!(
        stats.bytes, 0,
        "all buffers released (and zeroized on drop)"
    );
}

/// Follow-up audit: eviction used to scan every entry; a full cache must
/// keep evicting in strict LRU order under many inserts and touches.
#[test]
fn eviction_order_survives_many_entries_and_touches() {
    let (cache, _clock) = cache(64 * 100, Duration::from_secs(3600));
    for unit in 0..100u64 {
        cache.put_read_unit(unit, 1, buf(unit as u8, 100));
    }
    assert_eq!(cache.stats().entries, 64);
    // Units 0..36 were evicted (oldest); touch unit 40 so it survives.
    assert!(cache.get(40, 1).is_some());
    for unit in 100..163u64 {
        cache.put_read_unit(unit, 1, buf(0, 100));
    }
    assert_eq!(cache.stats().entries, 64);
    assert!(
        cache.get(40, 1).is_some(),
        "touched entry outlives untouched ones"
    );
    assert!(cache.get(41, 1).is_none(), "untouched sibling was evicted");
    assert_eq!(cache.stats().bytes, 64 * 100);
}

#[test]
fn empty_entries_cannot_grow_metadata_without_payload() {
    let (cache, _) = cache(1, Duration::from_secs(1));
    for unit in 0..10_000 {
        cache.put_read_unit(unit, 1, buf(0, 0));
    }
    assert_eq!(cache.stats().entries, 0);
    assert_eq!(cache.stats().bytes, 0);
    cache.put_read_unit(7, 3, buf(7, 1));
    cache.put_read_unit(7, 2, buf(0, 0));
    assert!(
        cache.get(7, 3).is_some(),
        "older empty insert preserves current version"
    );
    cache.put_read_unit(7, 4, buf(0, 0));
    assert_eq!(
        cache.stats().entries,
        0,
        "new empty version invalidates old plaintext"
    );
}

#[test]
fn ttl_and_eviction_release_only_the_cache_owner() {
    let (cache, clock) = cache(16, Duration::from_secs(1));
    cache.put_read_unit(1, 1, buf(0x42, 16));
    let retained = cache.get(1, 1).unwrap();
    let weak = Arc::downgrade(&retained);
    clock.advance(Duration::from_secs(2));
    assert_eq!(
        cache.stats().entries,
        1,
        "TTL does not run an eager deletion timer"
    );
    assert!(cache.get(1, 1).is_none());
    assert_eq!(cache.stats().entries, 0);
    assert_eq!(retained.expose(), &[0x42; 16]);
    assert!(weak.upgrade().is_some(), "caller still owns the buffer");
    drop(retained);
    assert!(
        weak.upgrade().is_none(),
        "final owner drop releases SecretBuffer"
    );
}
