//! TTL cache for entity metadata: container/Pod identity is looked
//! up from cgroup/runtime sources and must not outlive the entity — a
//! restarted container or a recreated Pod with a reused name must never
//! inherit the previous metadata. Entries expire after a TTL and can be
//! invalidated explicitly.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// One cached value with its absolute expiry.
struct Entry<V> {
    value: V,
    expires_at: Instant,
}

/// A small TTL cache with explicit invalidation. Bounded in practice by the
/// caller (entity count is low); no LRU eviction yet.
pub struct TtlCache<K, V> {
    ttl: Duration,
    entries: HashMap<K, Entry<V>>,
}

impl<K, V> TtlCache<K, V>
where
    K: Eq + std::hash::Hash + Clone,
    V: Clone,
{
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
        }
    }

    /// Number of entries (including not-yet-expired ones).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up a live entry; expired entries are removed on access.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        let now = Instant::now();
        let expired = self
            .entries
            .get(key)
            .map(|entry| entry.expires_at <= now)
            .unwrap_or(false);
        if expired {
            self.entries.remove(key);
            return None;
        }
        self.entries.get(key).map(|entry| &entry.value)
    }

    /// Insert (or refresh) an entry with a fresh TTL.
    pub fn insert(&mut self, key: K, value: V) {
        self.entries.insert(
            key,
            Entry {
                value,
                expires_at: Instant::now() + self.ttl,
            },
        );
    }

    /// Drop an entry (e.g. the entity was observed to change).
    pub fn invalidate(&mut self, key: &K) -> Option<V> {
        self.entries.remove(key).map(|e| e.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_expires_after_ttl() {
        let mut cache = TtlCache::new(Duration::from_millis(50));
        cache.insert("pod-a", "metadata-a");
        assert_eq!(cache.get(&"pod-a"), Some(&"metadata-a"));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(cache.get(&"pod-a"), None, "expired entry is evicted");
        assert!(cache.is_empty());
    }

    #[test]
    fn insert_refreshes_ttl() {
        let mut cache = TtlCache::new(Duration::from_millis(50));
        cache.insert("k", "v1");
        std::thread::sleep(Duration::from_millis(30));
        cache.insert("k", "v2");
        std::thread::sleep(Duration::from_millis(30));
        // 60ms since first insert, but only 30ms since the refresh (TTL 50ms).
        assert_eq!(cache.get(&"k"), Some(&"v2"));
    }

    #[test]
    fn explicit_invalidate_removes_live_entry() {
        let mut cache = TtlCache::new(Duration::from_secs(60));
        cache.insert("container-1", "old");
        assert_eq!(cache.invalidate(&"container-1"), Some("old"));
        assert_eq!(cache.get(&"container-1"), None);
    }
}
