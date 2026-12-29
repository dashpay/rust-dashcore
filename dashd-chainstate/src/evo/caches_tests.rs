use std::sync::Arc;

use dash_dml::creditpool::CreditPool;
use dash_dml::store::MemEvoStore;
use dash_dml::testkit::MemChain;

use super::*;
use crate::evo::testkit;

/// §3.7: below V20 the empty pool, uncached; above it the store's pool, kept, so a hit gives the
/// store's answer.
#[test]
fn a_pool_is_read_once_and_kept_above_v20() {
    let mut chain = MemChain::new();
    let b1 = chain.extend(chain.genesis(), 1);
    let pool = CreditPool {
        locked: 7,
        ..CreditPool::default()
    };
    let mut store = MemEvoStore::new();
    let mut delta = testkit::delta(&chain, b1);
    delta.credit_pool = Some(Arc::new(Ok(pool.clone())));
    store.apply(&delta).expect("applied");
    let view = store.view(&chain);
    let cache = CreditPoolCache::default();
    let h1 = chain.hash(b1);

    assert_eq!(cache.pool_after(&view, &h1, 1, false), Ok(Ok(CreditPool::default())));
    assert_eq!(cache.lru().len(), 0);
    assert_eq!(cache.pool_after(&view, &h1, 1, true), Ok(Ok(pool.clone())));
    assert_eq!(cache.lru().len(), 1);
    assert_eq!(cache.pool_after(&view, &h1, 1, true), Ok(Ok(pool)));
    assert_eq!(cache.lru().len(), 1);
}

/// BL-986: genesis (height 0) with no stored row resolves to Core's empty pool even above V20,
/// while height >= 1 with no stored row stays a store fault (uncached).
#[test]
fn genesis_pool_defaults_without_a_stored_row() {
    let mut chain = MemChain::new();
    let g = chain.genesis();
    let b1 = chain.extend(g, 1);
    let (hg, h1) = (chain.hash(g), chain.hash(b1));
    let store = MemEvoStore::new();
    let view = store.view(&chain);
    let cache = CreditPoolCache::default();

    assert_eq!(cache.pool_after(&view, &hg, 0, true), Ok(Ok(CreditPool::default())));
    assert_eq!(cache.lru().len(), 1);
    assert!(matches!(cache.pool_after(&view, &h1, 1, true), Err(StoreError::Inconsistent { .. })));
    assert_eq!(cache.lru().len(), 1);
}

/// EV addendum §4.3: an observer hits what the list cache has, and nothing it is offered, told to
/// drop or told of an initial snapshot reaches the cache.
#[test]
fn observed_lists_change_nothing() {
    let list = |n: u8| Arc::new(MnList::new(BlockHash::from([n; 32]), i32::from(n), 0));
    let cache = LruListCache::new();
    cache.offer(&list(1), CacheHint::Tip);
    cache.offer(&list(2), CacheHint::Tip);
    cache.add_initial_snapshot(BlockHash::from([3; 32]));
    let before = format!("{cache:?}");
    let observed = ObservedLists(&cache);
    assert_eq!(observed.get(list(1).block_hash()).map(|l| l.height()), Some(1));
    assert!(observed.get(list(4).block_hash()).is_none());
    assert!(observed.holds(list(1).block_hash()) && !observed.holds(list(4).block_hash()));
    assert!(observed.is_initial_snapshot(&BlockHash::from([3; 32])));
    observed.offer(&list(4), CacheHint::Tip);
    observed.discard(&[*list(1).block_hash()]);
    observed.add_initial_snapshot(BlockHash::from([4; 32]));
    assert_eq!(format!("{cache:?}"), before);
}
