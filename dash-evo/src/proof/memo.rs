//! What Core keeps between quorum proof requests, with Core's sizes. Core has a process-wide
//! static per entry kind; here one [`ProofMemos`] holds them all, and the node shares it between
//! the commands that use them.
//!
//! A key names an exact block, an exact block history or the bytes that were checked, so no entry
//! goes stale: after a reorg the requests ask for other keys. Only `mined_in` is keyed by a quorum,
//! and its entries are checked against the branch at each use. Entries leave only when a table
//! outgrows its bound. Failures are never kept.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use dash_consensus::hash::HashWriter;
use dash_consensus::primitives::{BlockHash, P2pCommitment};
use dash_pkc::bls::BlsEagerSig;

use super::{CoinbasePayload, MasternodeLeaves, MiningPayload, ProofState, ProofTransaction};
use crate::cbtx::historical::CarrierEntry;

pub(crate) type MemoKey = [u8; 32];

/// The hash of `parts`, which have fixed lengths wherever two of them could be confused.
pub(crate) fn memo_key(parts: &[&[u8]]) -> MemoKey {
    let mut w = HashWriter::new();
    for part in parts {
        w.input(part);
    }
    w.finish()
}

/// Core's `ProofCache<T, Capacity>`: past `capacity + capacity / 8` entries, the `capacity` most
/// recently read or written ones stay.
// Core: v24.0.7 src/llmq/quorumproofs.cpp:34-61; src/unordered_lru_cache.h:42-125
pub(crate) struct Memo<V> {
    capacity: usize,
    entries: Mutex<Entries<V>>,
}

struct Entries<V> {
    map: BTreeMap<MemoKey, (V, u64)>,
    clock: u64,
    #[cfg(test)]
    inserts: usize,
}

impl<V: Clone> Memo<V> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::new(Entries {
                map: BTreeMap::new(),
                clock: 0,
                #[cfg(test)]
                inserts: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Entries<V>> {
        // The table is consistent at every step, so a panic elsewhere leaves it usable.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn get(&self, key: &MemoKey) -> Option<V> {
        let mut entries = self.lock();
        let now = entries.clock;
        let (value, used) = entries.map.get_mut(key)?;
        *used = now;
        let value = value.clone();
        entries.clock += 1;
        Some(value)
    }

    pub(crate) fn insert(&self, key: MemoKey, value: V) {
        let mut entries = self.lock();
        let now = entries.clock;
        entries.clock += 1;
        #[cfg(test)]
        {
            entries.inserts += 1;
        }
        entries.map.insert(key, (value, now));
        if entries.map.len() > self.capacity + self.capacity / 8 {
            let mut used: Vec<u64> = entries.map.values().map(|(_, used)| *used).collect();
            let (_, oldest_kept, _) =
                used.select_nth_unstable_by(self.capacity - 1, |a, b| b.cmp(a));
            let oldest_kept = *oldest_kept;
            entries.map.retain(|_, (_, used)| *used >= oldest_kept);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.lock().map.len()
    }

    #[cfg(test)]
    fn inserts(&self) -> usize {
        self.lock().inserts
    }
}

/// `pick`'s entry for `key`, or `compute`'s value, which is kept. The table is not locked while
/// `compute` runs, so two requests may compute the same value.
pub(crate) fn memoized<V: Clone, E>(
    memos: Option<&ProofMemos>,
    pick: fn(&ProofMemos) -> &Memo<V>,
    key: impl FnOnce() -> MemoKey,
    compute: impl FnOnce() -> Result<V, E>,
) -> Result<V, E> {
    let Some(memo) = memos.map(pick) else {
        return compute();
    };
    let key = key();
    if let Some(value) = memo.get(&key) {
        return Ok(value);
    }
    let value = compute()?;
    memo.insert(key, value.clone());
    Ok(value)
}

/// Everything kept between proof requests and historical ChainLock lookups.
pub struct ProofMemos {
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:142
    pub(super) commitments: Memo<P2pCommitment>,
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:189
    pub(super) mining_payloads: Memo<MiningPayload>,
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:225
    pub(super) coinbase_payloads: Memo<CoinbasePayload>,
    /// The ChainLock signatures that verified; one that did not is checked again.
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:316
    pub(super) verified: Memo<()>,
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:486
    pub(super) active_sets: Memo<Vec<P2pCommitment>>,
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:521
    pub(super) states: Memo<ProofState>,
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:552
    pub(super) leaves: Memo<MasternodeLeaves>,
    /// The signing commitment's hash per height, and each commitment once under its hash.
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:580-581
    pub(super) signers: Memo<[u8; 32]>,
    pub(super) signer_commitments: Memo<P2pCommitment>,
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:611
    pub(super) mined_in: Memo<BlockHash>,
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:636
    pub(super) mining_txs: Memo<ProofTransaction>,
    // Core: v24.0.7 src/chainlock/clsig.cpp:49
    carriers: Memo<CarrierEntry>,
    // Core: v24.0.7 src/chainlock/clsig.cpp:83
    pub(crate) signatures: Memo<BlsEagerSig>,
}

impl Default for ProofMemos {
    fn default() -> Self {
        Self {
            commitments: Memo::new(4096),
            mining_payloads: Memo::new(4096),
            coinbase_payloads: Memo::new(1024),
            verified: Memo::new(16384),
            active_sets: Memo::new(64),
            states: Memo::new(256),
            leaves: Memo::new(8),
            signers: Memo::new(131_072),
            signer_commitments: Memo::new(4096),
            mined_in: Memo::new(4096),
            mining_txs: Memo::new(2048),
            carriers: Memo::new(32768),
            signatures: Memo::new(8192),
        }
    }
}

impl std::fmt::Debug for ProofMemos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofMemos").finish_non_exhaustive()
    }
}

impl ProofMemos {
    /// What the coinbase of the block `hash` says, from `load` the first time.
    // Core: v24.0.7 src/chainlock/clsig.cpp:185-189
    pub fn carrier<E>(
        &self,
        hash: &BlockHash,
        load: impl FnOnce() -> Result<CarrierEntry, E>,
    ) -> Result<CarrierEntry, E> {
        memoized(Some(self), |m| &m.carriers, || *hash.as_bytes(), load)
    }

    /// How often each table was written, in the order of the fields.
    #[cfg(test)]
    pub(super) fn inserts(&self) -> [usize; 13] {
        [
            self.commitments.inserts(),
            self.mining_payloads.inserts(),
            self.coinbase_payloads.inserts(),
            self.verified.inserts(),
            self.active_sets.inserts(),
            self.states.inserts(),
            self.leaves.inserts(),
            self.signers.inserts(),
            self.signer_commitments.inserts(),
            self.mined_in.inserts(),
            self.mining_txs.inserts(),
            self.carriers.inserts(),
            self.signatures.inserts(),
        ]
    }
}
