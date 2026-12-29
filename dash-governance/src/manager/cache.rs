//! Core's bounded insertion caches.

use std::collections::BTreeMap;

/// Core's governance cache capacity (`governance/governance.h:179`).
pub const MAX_CACHE_SIZE: usize = 1_000_000;

/// A map retaining the most recently inserted distinct keys.
// Core: cachemap.h:45-153
#[derive(Clone, Debug)]
pub struct CacheMap<K: Ord + Clone, V: Clone> {
    max_size: usize,
    items: BTreeMap<u64, (K, V)>,
    index: BTreeMap<K, u64>,
    next_sequence: u64,
}

impl<K: Ord + Clone, V: Clone> Default for CacheMap<K, V> {
    fn default() -> Self {
        Self::new(MAX_CACHE_SIZE)
    }
}

impl<K: Ord + Clone, V: Clone> CacheMap<K, V> {
    pub fn new(max_size: usize) -> Self {
        Self {
            max_size,
            items: BTreeMap::new(),
            index: BTreeMap::new(),
            next_sequence: 0,
        }
    }
    pub fn max_size(&self) -> usize {
        self.max_size
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn clear(&mut self) {
        self.items.clear();
        self.index.clear();
    }
    // Core: cachemap.h:89-95 (v24.0.3)
    pub fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        while self.items.len() > self.max_size {
            self.prune_last();
        }
    }
    pub fn contains_key(&self, key: &K) -> bool {
        self.index.contains_key(key)
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        self.index.get(key).and_then(|sequence| self.items.get(sequence)).map(|(_, value)| value)
    }
    pub fn items(&self) -> impl Iterator<Item = (&K, &V)> {
        self.items.values().rev().map(|(key, value)| (key, value))
    }

    // Core: cachemap.h:105-119 (v24.0.3)
    pub fn insert(&mut self, key: K, value: V) -> bool {
        if self.max_size == 0 || self.index.contains_key(&key) {
            return false;
        }
        while self.items.len() >= self.max_size {
            self.prune_last();
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.checked_add(1).expect("2^64 inserts can't happen");
        self.items.insert(sequence, (key.clone(), value));
        self.index.insert(key, sequence);
        true
    }

    pub fn erase(&mut self, key: &K) {
        let Some(index) = self.index.remove(key) else {
            return;
        };
        self.items.remove(&index);
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&K, &V) -> bool) {
        self.items.retain(|_, (key, value)| {
            if keep(key, value) {
                return true;
            }
            self.index.remove(key);
            false
        });
    }

    // Core: cachemap.h:166-174 PruneLast (v24.0.3)
    fn prune_last(&mut self) {
        if let Some((_, (old, _))) = self.items.pop_first() {
            self.index.remove(&old);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CacheMap, CacheMultiMap};

    #[test]
    fn map_evicts_oldest_in_core_order() {
        let mut map = CacheMap::new(2);
        assert!(map.insert(1, "one"));
        assert!(map.insert(2, "two"));
        assert!(map.insert(3, "three"));
        assert!(!map.contains_key(&1));
        assert_eq!(map.items().map(|(k, _)| *k).collect::<Vec<_>>(), vec![3, 2]);
        assert!(!map.insert(2, "again"));
    }

    #[test]
    fn map_retain_preserves_lookup_and_eviction_order() {
        let mut map = CacheMap::new(4);
        for (key, value) in [(4, "keep"), (1, "drop"), (3, "keep"), (2, "drop")] {
            assert!(map.insert(key, value));
        }

        map.retain(|_, value| *value == "keep");
        assert_eq!(map.len(), 2);
        for key in [1, 2] {
            assert!(!map.contains_key(&key));
            assert_eq!(map.get(&key), None);
        }
        assert_eq!(map.get(&4), Some(&"keep"));
        assert_eq!(map.get(&3), Some(&"keep"));
        for key in [2, 1, 5] {
            assert!(map.insert(key, "new"));
        }
        assert!(!map.contains_key(&4));
        assert_eq!(map.items().map(|(key, _)| *key).collect::<Vec<_>>(), vec![5, 1, 2, 3]);
    }

    #[test]
    fn multimap_evicts_items_and_removes_empty_keys() {
        let mut map = CacheMultiMap::new(2);
        assert!(map.insert(1, 10));
        assert!(map.insert(1, 11));
        assert!(map.insert(2, 20));
        assert_eq!(map.get_all(&1).into_iter().copied().collect::<Vec<_>>(), vec![11]);
        assert!(map.contains_key(&2));
        assert!(map.contains_key(&1));
        map.erase_value(&1, &11);
        assert!(!map.contains_key(&1));
    }

    // Core: test/cachemap_tests.cpp:138-165 (v24.0.3)
    #[test]
    fn cachemap_capacity_limits() {
        let mut cache = CacheMap::new(0);
        assert!(!cache.insert(1, 1));
        assert_eq!(cache.len(), 0);
        assert!(!cache.contains_key(&1));

        cache.clear();
        cache.set_max_size(10);
        for i in 0..10 {
            assert!(cache.insert(i, i));
        }
        cache.set_max_size(5);
        assert_eq!(cache.len(), 5);
        for i in 0..10 {
            if i < 5 {
                assert_eq!(cache.get(&i), None);
            } else {
                assert_eq!(cache.get(&i), Some(&i));
            }
        }
        cache.set_max_size(0);
        assert_eq!(cache.len(), 0);
        assert!(!cache.contains_key(&9));
        assert!(!cache.insert(1, 1));
    }

    // Core: test/cachemultimap_tests.cpp:179-189 (v24.0.3)
    #[test]
    fn cachemultimap_same_key_eviction_at_capacity() {
        let mut cache = CacheMultiMap::new(1);
        assert!(cache.insert(42, 1));
        assert!(!cache.insert(42, 1));
        assert!(cache.insert(42, 2));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(&42), Some(&2));
    }

    // Core: test/cachemultimap_tests.cpp:191-220 (v24.0.3)
    #[test]
    fn cachemultimap_capacity_limits() {
        let mut cache = CacheMultiMap::new(0);
        assert!(!cache.insert(1, 1));
        assert_eq!(cache.len(), 0);
        assert!(!cache.contains_key(&1));

        cache.clear();
        cache.set_max_size(10);
        for i in 0..10 {
            assert!(cache.insert(i / 2, i));
        }
        cache.set_max_size(5);
        assert_eq!(cache.len(), 5);
        for i in 0..5 {
            let values = cache.get_all(&i).into_iter().copied().collect::<Vec<_>>();
            let expected = match i {
                0 | 1 => vec![],
                2 => vec![5],
                _ => vec![i * 2, i * 2 + 1],
            };
            assert_eq!(values, expected, "key {i}");
            assert_eq!(cache.contains_key(&i), i >= 2, "key {i}");
        }
        cache.set_max_size(0);
        assert_eq!(cache.len(), 0);
        assert!(!cache.contains_key(&4));
        assert!(!cache.insert(1, 1));
    }
}

/// A bounded multimap retaining insertion order while indexing values per key.
// Core: cachemultimap.h:37-190
#[derive(Clone, Debug)]
pub struct CacheMultiMap<K: Ord + Clone, V: Ord + Clone> {
    max_size: usize,
    items: BTreeMap<u64, (K, V)>,
    index: BTreeMap<K, BTreeMap<V, u64>>,
    next_sequence: u64,
}

impl<K: Ord + Clone, V: Ord + Clone> Default for CacheMultiMap<K, V> {
    fn default() -> Self {
        Self::new(MAX_CACHE_SIZE)
    }
}

impl<K: Ord + Clone, V: Ord + Clone> CacheMultiMap<K, V> {
    pub fn new(max_size: usize) -> Self {
        Self {
            max_size,
            items: BTreeMap::new(),
            index: BTreeMap::new(),
            next_sequence: 0,
        }
    }
    pub fn max_size(&self) -> usize {
        self.max_size
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn clear(&mut self) {
        self.items.clear();
        self.index.clear();
    }
    // Core: cachemultimap.h:74-80 (v24.0.3)
    pub fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        while self.items.len() > self.max_size {
            self.prune_last();
        }
    }
    pub fn contains_key(&self, key: &K) -> bool {
        self.index.contains_key(key)
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        self.index
            .get(key)
            .and_then(|m| m.values().next())
            .and_then(|sequence| self.items.get(sequence))
            .map(|(_, value)| value)
    }
    pub fn get_all(&self, key: &K) -> Vec<&V> {
        self.index
            .get(key)
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(|sequence| self.items.get(sequence).map(|(_, value)| value))
            .collect()
    }
    pub fn items(&self) -> impl Iterator<Item = (&K, &V)> {
        self.items.values().rev().map(|(key, value)| (key, value))
    }
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.index.keys()
    }

    /// Return the oldest inserted item, if any.
    pub fn oldest(&self) -> Option<(&K, &V)> {
        self.items.values().next().map(|(key, value)| (key, value))
    }

    // Core: cachemultimap.h:90-107 (v24.0.3)
    pub fn insert(&mut self, key: K, value: V) -> bool {
        if self.max_size == 0 || self.index.get(&key).is_some_and(|m| m.contains_key(&value)) {
            return false;
        }
        while self.items.len() >= self.max_size {
            self.prune_last();
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.checked_add(1).expect("2^64 inserts can't happen");
        self.items.insert(sequence, (key.clone(), value.clone()));
        self.index.entry(key).or_default().insert(value, sequence);
        true
    }

    pub fn erase(&mut self, key: &K) {
        let values = self.get_all(key).into_iter().cloned().collect::<Vec<_>>();
        for value in values {
            self.erase_value(key, &value);
        }
    }
    pub fn erase_value(&mut self, key: &K, value: &V) {
        let Some(index) = self.index.get_mut(key).and_then(|m| m.remove(value)) else {
            return;
        };
        self.items.remove(&index);
        if self.index.get(key).is_some_and(BTreeMap::is_empty) {
            self.index.remove(key);
        }
    }

    // Core: cachemultimap.h:206-229 PruneLast (v24.0.3)
    fn prune_last(&mut self) {
        let Some((_, (old_key, old_value))) = self.items.pop_first() else {
            return;
        };
        if let Some(values) = self.index.get_mut(&old_key) {
            values.remove(&old_value);
            if values.is_empty() {
                self.index.remove(&old_key);
            }
        }
    }
}
