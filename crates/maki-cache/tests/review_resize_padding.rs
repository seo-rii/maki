use maki_cache::{CacheConfig, VersionedLruCache};
use maki_crypto::SecretBuffer;
use maki_test_support::ManualClock;
use std::{sync::Arc, time::Duration};

#[test]
fn shrinking_keeps_the_newest_logical_units_that_fit() {
    let cache = VersionedLruCache::new(
        CacheConfig {
            max_bytes: 32768,
            ttl: Duration::from_secs(60),
            zeroize_on_evict: true,
        },
        Arc::new(ManualClock::new()),
    );
    for unit in 0..3 {
        let mut data = Vec::with_capacity(6000);
        data.resize(4096, unit as u8);
        cache.put_read_unit(unit, 1, SecretBuffer::from_vec(data));
    }
    let held = cache.get(1, 1).unwrap();
    cache.reconfigure(8192, None);
    assert_eq!(cache.stats().entries, 2);
    assert_eq!(cache.stats().bytes, 8192);
    assert!(cache.get(0, 1).is_none());
    assert_eq!(cache.get(1, 1).unwrap().expose(), held.expose());
    assert!(cache.get(2, 1).is_some());
}

/// Padding kept while a larger limit left vacant units costs a logical unit
/// once a shrink leaves fewer vacant units than padded entries: one insert
/// compacts at most one padded entry, so the cache had to evict while it
/// held fewer units than its limit fits. A shrink compacts the excess.
#[test]
fn a_shrink_leaves_no_more_padded_units_than_vacant_ones() {
    let cache = VersionedLruCache::new(
        CacheConfig {
            max_bytes: 1024,
            ttl: Duration::from_secs(60),
            zeroize_on_evict: true,
        },
        Arc::new(ManualClock::new()),
    );
    let padded = |unit: u64| {
        let mut data = Vec::with_capacity(72);
        data.resize(64, unit as u8);
        SecretBuffer::from_vec(data)
    };
    for unit in 0..3 {
        cache.put_read_unit(unit, 1, padded(unit));
    }
    assert_eq!(
        cache.stats().bytes,
        3 * 72,
        "padding fits while units are vacant"
    );

    // Four units fit: the three cached ones and one more.
    cache.reconfigure(256, None);
    assert_eq!(cache.stats().entries, 3);
    cache.put_read_unit(3, 1, SecretBuffer::from_vec(vec![3; 64]));
    assert_eq!(cache.stats().entries, 4, "a logical unit was evicted");
    assert_eq!(cache.stats().bytes, 256);
    for unit in 0..4 {
        assert_eq!(cache.get(unit, 1).unwrap().expose(), &[unit as u8; 64]);
    }
}

/// Padding of up to one more share of the limit is kept when there is room,
/// and a shrink makes the share smaller: padding left at more than one
/// share also cost a logical unit before the cache was full.
#[test]
fn a_shrink_compacts_padding_of_more_than_one_new_share() {
    let cache = VersionedLruCache::new(
        CacheConfig {
            // Fifteen 64-byte units with a 66-byte share each.
            max_bytes: 1000,
            ttl: Duration::from_secs(60),
            zeroize_on_evict: true,
        },
        Arc::new(ManualClock::new()),
    );
    let mut data = Vec::with_capacity(132);
    data.resize(64, 0);
    cache.put_read_unit(0, 1, SecretBuffer::from_vec(data));
    assert_eq!(cache.stats().bytes, 132, "padding of one share is kept");

    // Ten units with a 64-byte share each.
    cache.reconfigure(640, None);
    for unit in 1..10 {
        cache.put_read_unit(unit, 1, SecretBuffer::from_vec(vec![unit as u8; 64]));
    }
    assert_eq!(cache.stats().entries, 10, "a logical unit was evicted");
    assert_eq!(cache.stats().bytes, 640);
    for unit in 0..10 {
        assert_eq!(cache.get(unit, 1).unwrap().expose(), &[unit as u8; 64]);
    }
}
