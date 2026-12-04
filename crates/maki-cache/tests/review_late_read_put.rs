//! A reader takes an invalidation mark with its sequence snapshot and
//! caches its decryption later. A unit invalidated in between has no entry
//! left for the late insertion to defer to, and its dead plaintext stayed
//! cached, unreachable by any lookup, until LRU pressure removed it. The
//! cache now refuses it, and remembers a bounded number of invalidations:
//! a reader older than all of them is refused too.

use std::sync::Arc;
use std::time::Duration;

use maki_cache::{CacheConfig, VersionedLruCache};
use maki_crypto::SecretBuffer;
use maki_test_support::ManualClock;

fn cache() -> VersionedLruCache {
    VersionedLruCache::new(
        CacheConfig {
            max_bytes: 1 << 20,
            ttl: Duration::from_secs(60),
            zeroize_on_evict: true,
        },
        Arc::new(ManualClock::new()),
    )
}

fn buf(fill: u8) -> SecretBuffer {
    SecretBuffer::from_vec(vec![fill; 512])
}

#[test]
fn a_read_of_a_unit_invalidated_since_its_mark_is_not_cached() {
    let cache = cache();
    let mark = cache.invalidation_mark();
    cache.invalidate(7);
    cache.put_read_unit_since(7, 1, buf(1), mark);
    assert_eq!(cache.stats().entries, 0);
    assert_eq!(cache.stats().bytes, 0);
    assert!(cache.get(7, 1).is_none());
}

#[test]
fn invalidating_another_unit_or_an_earlier_one_does_not_refuse_it() {
    let cache = cache();
    cache.invalidate(7);
    let mark = cache.invalidation_mark();
    cache.invalidate(8);
    cache.put_read_unit_since(7, 2, buf(2), mark);
    assert_eq!(cache.get(7, 2).unwrap().expose(), &[2; 512][..]);
}

#[test]
fn a_reader_older_than_the_remembered_invalidations_is_refused() {
    let cache = cache();
    let old = cache.invalidation_mark();
    for unit in 100..100 + 4096 {
        cache.invalidate(unit);
    }
    let recent = cache.invalidation_mark();
    cache.put_read_unit_since(7, 1, buf(1), old);
    assert_eq!(cache.stats().entries, 1, "the log still covers every one");
    cache.invalidate(100);
    cache.put_read_unit_since(8, 1, buf(1), old);
    assert!(cache.get(8, 1).is_none(), "an invalidation was forgotten");
    cache.put_read_unit_since(9, 1, buf(1), recent);
    assert!(cache.get(9, 1).is_some());
    // A unit forgotten by the log but invalidated again is still refused.
    let mark = cache.invalidation_mark();
    cache.invalidate(101);
    cache.put_read_unit_since(101, 2, buf(2), mark);
    assert!(cache.get(101, 2).is_none());
}

#[test]
fn clearing_or_disabling_the_cache_keeps_the_invalidations() {
    let cache = cache();
    let mark = cache.invalidation_mark();
    cache.invalidate(7);
    cache.reconfigure(0, None);
    cache.reconfigure(1 << 20, None);
    cache.put_read_unit_since(7, 1, buf(1), mark);
    assert_eq!(cache.stats().entries, 0);
}

#[test]
fn disabling_rejects_pending_reads_of_units_without_individual_invalidations() {
    let cache = cache();
    let before = cache.invalidation_mark();
    cache.reconfigure(0, None);
    cache.reconfigure(1 << 20, None);
    cache.put_read_unit_since(9, 1, buf(1), before);
    assert!(cache.get(9, 1).is_none());
    let after = cache.invalidation_mark();
    cache.put_read_unit_since(9, 1, buf(1), after);
    assert!(cache.get(9, 1).is_some());
}
