//! The evo caches CH7a hosts (CH7 §3.7): process state Core keeps for cost. Each is keyed by block
//! hash over rows that are never rewritten with other content (D6, as DEC-1073 narrows it), so a
//! hit and a miss give the same answer whenever the reading view holds the rows the cached entry
//! was built from. They can differ only on the initial-snapshot fallback, a view that lacks a
//! DIP3 block's rows: there a hit returns the real list computed earlier and a miss the fallback,
//! as Core's `mnListsCache` lookup comes before any row (rc.5 `deterministicmns.cpp:843-848`).
//! The list cache never holds a fallback list nor one built over it, and no other shared cache a
//! result computed from one (OD-CP-46, OD-CP-51); it keeps the most recent initial-snapshot
//! blocks (Core keeps the last, `m_initial_snapshot_index`, in memory as Core's), which decide
//! extra snapshot rows, never a list (DEC-1064). `evodb repair` rewrites `mn_diff` rows with
//! rebuilt content, so its write clears the whole list cache in the same V turn (Core erases the
//! repaired blocks' entries, `deterministicmns.cpp:1518-1522` at v24.0.6).

use std::sync::{Arc, Mutex, MutexGuard};

use dash_dml::creditpool::{PoolState, pool_after};
use dash_dml::mnhf::MnhfManager;
use dash_dml::store::{CacheHint, ListCache, LruListCache};
use dash_dml::{EvoStore, MnList, SmlRootCache, StoreError};
use dash_params::ChainSetup;
use dash_primitives::BlockHash;

use crate::llmq::cache::Lru;
use crate::llmq::mined::LastScan;

/// `CreditPoolCacheSize` (`evo/creditpool.h:119` at v24.0.0).
pub const CREDIT_POOL_CACHE_SIZE: usize = 1000;

/// `creditPoolCache` (`cp:122-171` at v24.0.0): each block's pool after it, as read from the store.
#[derive(Debug)]
pub struct CreditPoolCache {
    lru: Mutex<Lru<BlockHash, PoolState>>,
}

impl Default for CreditPoolCache {
    fn default() -> Self {
        Self {
            lru: Mutex::new(Lru::new(CREDIT_POOL_CACHE_SIZE)),
        }
    }
}

impl CreditPoolCache {
    fn lru(&self) -> MutexGuard<'_, Lru<BlockHash, PoolState>> {
        // A panic while the lock was held cannot leave an entry half-written.
        self.lru.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// [`pool_after`] through the cache: below V20 the empty pool, uncached, as Core's
    /// `GetFromCache` answers before its lookup; otherwise a hit, or the store's answer, kept.
    ///
    /// # Errors
    ///
    /// The store's fault, which is not kept.
    pub fn pool_after(
        &self,
        store: &dyn EvoStore,
        block: &BlockHash,
        height: u32,
        v20_active_at: bool,
    ) -> Result<PoolState, StoreError> {
        if !v20_active_at {
            return pool_after(store, block, height, false);
        }
        if let Some(pool) = self.lru().get(block).cloned() {
            return Ok(pool);
        }
        let pool = pool_after(store, block, height, true)?;
        self.lru().insert(*block, pool.clone());
        Ok(pool)
    }
}

/// The caches of one chainstate (§3.7).
#[derive(Default)]
pub struct EvoCaches {
    /// `mnListsCache` and its mini-snapshots: `MAX_CACHED_LISTS` with Core's cleanup, but the
    /// work blocks' lists kept where Core keeps the cycle bases' and the diffs; and the
    /// initial-snapshot blocks (`m_initial_snapshot_index`), which the next process start
    /// re-derives.
    pub lists: LruListCache,
    /// The MN-list root's incremental SML (`sml:110-114`), one per chainstate.
    pub sml: SmlRootCache,
    /// `creditPoolCache`.
    pub pools: CreditPoolCache,
    /// `mnhfCache`, inside dash-dml's MNHF manager, which V's versionbits read too (DEC-1028).
    pub mnhf: Arc<MnhfManager>,
    /// The mempool's quorum scans.
    pub scans: LastScan,
}

impl EvoCaches {
    /// Empty caches; the list cache keeps the lists that `params`' rotated types read again.
    pub fn for_chain(params: &ChainSetup) -> Self {
        Self {
            lists: LruListCache::for_chain(params),
            ..Self::default()
        }
    }
}

/// The node's list cache as an observer reads it (EV addendum §4.3): what a production read would
/// hit, with no use recorded, no list offered and no initial-snapshot block added.
pub(crate) struct ObservedLists<'a>(pub(crate) &'a LruListCache);

impl ListCache for ObservedLists<'_> {
    fn get(&self, block: &BlockHash) -> Option<Arc<MnList>> {
        self.0.peek(block)
    }

    fn holds(&self, block: &BlockHash) -> bool {
        self.0.holds(block)
    }

    fn offer(&self, _: &Arc<MnList>, _: CacheHint) {}

    fn discard(&self, _: &[BlockHash]) {}

    fn is_initial_snapshot(&self, block: &BlockHash) -> bool {
        self.0.is_initial_snapshot(block)
    }

    fn add_initial_snapshot(&self, _: BlockHash) {}
}

#[cfg(test)]
#[path = "caches_tests.rs"]
mod tests;
