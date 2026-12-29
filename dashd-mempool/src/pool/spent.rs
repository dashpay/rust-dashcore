//! The mempool spent index: `mapSpent` and `mapSpentInserted` (Core v24.0.2 `txmempool.cpp`).

use std::collections::BTreeMap;

use dash_consensus::script::{AddressType, address_bytes_from_script};
use dash_consensus::{Amount, Tx};
use dash_primitives::{OutPoint, TxHash};

use super::PoolState;
use crate::accept::view::InputView;

/// The key of a mempool spent row, Core's `CSpentIndexKey`: the spent output. [`OutPoint`]'s
/// order (txid bytes, then index) is `CSpentIndexKeyCompare`'s.
// Core: v24.0.2 src/index/spentindex_types.h:19-39
pub type MempoolSpentKey = OutPoint;

/// Core's `CSpentIndexValue` for a pool transaction: the input that spends an output, and the
/// spent output's amount and address.
// Core: v24.0.2 src/index/spentindex_types.h:41-79
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MempoolSpentValue {
    /// `m_tx_hash`: the spending transaction.
    pub txid: TxHash,
    /// `m_tx_index`: the input's index in the spending transaction.
    pub input_index: u32,
    /// `m_block_height`: always `-1` for a pool row.
    pub height: i32,
    /// `m_amount`: the spent output's value in duffs.
    pub amount: Amount,
    /// `m_address_type`: never `Unknown`, as unclassified inputs are skipped.
    pub address_type: AddressType,
    /// `m_address_bytes`.
    pub address_bytes: [u8; 20],
}

/// `mapSpent` and `mapSpentInserted`. Neither counts toward the pool's dynamic memory usage.
// Core: v24.0.2 src/txmempool.h:415-416
#[derive(Default)]
pub(crate) struct SpentIndex {
    spent: BTreeMap<MempoolSpentKey, MempoolSpentValue>,
    inserted: BTreeMap<TxHash, Vec<MempoolSpentKey>>,
}

impl SpentIndex {
    /// `addSpentIndex` without the flag: each input whose coin in `view` has an address gets a
    /// row unless its key already has one, and every such key joins `txid`'s inserted list
    /// whether or not its row went in. An existing list is kept. A second row for a key would
    /// need a conflicting spend in the pool, which admission refuses.
    // Core: v24.0.2 src/txmempool.cpp:554-584
    fn add(&mut self, txid: TxHash, tx: &Tx, view: &InputView) {
        let mut inserted = Vec::new();
        for (j, input) in tx.inputs().iter().enumerate() {
            let key = input.prevout();
            let Some(coin) = view.get(&key) else {
                continue;
            };
            let Some((address_type, address_bytes)) =
                address_bytes_from_script(coin.script_pubkey().as_slice())
            else {
                continue;
            };
            self.spent.entry(key).or_insert(MempoolSpentValue {
                txid,
                input_index: j as u32,
                height: -1,
                amount: coin.value(),
                address_type,
                address_bytes,
            });
            inserted.push(key);
        }
        self.inserted.entry(txid).or_insert(inserted);
    }

    /// `removeSpentIndex`: erases each key in `txid`'s inserted list, then the list.
    // Core: v24.0.2 src/txmempool.cpp:596-605
    fn remove(&mut self, txid: &TxHash) {
        if let Some(keys) = self.inserted.remove(txid) {
            for key in keys {
                self.spent.remove(&key);
            }
        }
    }
}

impl PoolState {
    /// `addSpentIndex(entry, view)`: a no-op unless the spent index is enabled.
    // Core: v24.0.2 src/txmempool.cpp:554-584
    pub fn add_spent_index(&mut self, tx: &Tx, view: &InputView) {
        if self.options.spent_index_enabled {
            self.spent.add(tx.txid(), tx, view);
        }
    }

    /// `getSpentIndex`: the pool transaction spending `outpoint`.
    // Core: v24.0.2 src/txmempool.cpp:586-594
    pub fn spent_info(&self, outpoint: &OutPoint) -> Option<MempoolSpentValue> {
        self.spent.spent.get(outpoint).copied()
    }

    pub(super) fn remove_spent_index(&mut self, txid: &TxHash) {
        self.spent.remove(txid);
    }

    #[cfg(test)]
    pub(crate) fn spent_inserted(&self, txid: &TxHash) -> Option<&[MempoolSpentKey]> {
        self.spent.inserted.get(txid).map(Vec::as_slice)
    }
}

#[cfg(test)]
#[path = "spent_tests.rs"]
pub(crate) mod tests;
