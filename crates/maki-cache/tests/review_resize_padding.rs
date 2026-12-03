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
        cache.put_read_unit(
            unit,
            1,
            SecretBuffer::from_vec(data),
            cache.invalidation_mark(),
        );
    }
    let held = cache.get(1, 1).unwrap();
    cache.set_max_bytes(8192);
    assert_eq!(cache.stats().entries, 2);
    assert_eq!(cache.stats().bytes, 8192);
    assert!(cache.get(0, 1).is_none());
    assert_eq!(cache.get(1, 1).unwrap().expose(), held.expose());
    assert!(cache.get(2, 1).is_some());
}
