//! The mempool address index: `mapAddress` and `mapAddressInserted` (Core v24.0.2
//! `txmempool.cpp`).

use std::collections::BTreeMap;

use dash_consensus::script::{AddressType, address_bytes_from_script};
use dash_consensus::{Amount, Tx};
use dash_primitives::TxHash;

use super::PoolState;
use crate::accept::view::InputView;

/// Core's `CMempoolAddressDeltaKey`. The derived order is `CMempoolAddressDeltaKeyCompare`'s:
/// type, address bytes, txid bytes, index, then spent.
// Core: v24.0.2 src/index/addressindex_types.h:62-93
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MempoolAddressKey {
    /// `m_address_type`.
    pub address_type: AddressType,
    /// `m_address_bytes`.
    pub address_bytes: [u8; 20],
    /// `m_tx_hash`: the pool transaction.
    pub txid: TxHash,
    /// `m_tx_index`: the input's index when spent, else the output's.
    pub index: u32,
    /// `m_tx_spent`: true for an input.
    pub spent: bool,
}

/// Core's `CMempoolAddressDelta`. A receive has a zero `prev_txid` and `prev_out`.
// Core: v24.0.2 src/index/addressindex_types.h:40-60
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MempoolAddressDelta {
    /// `m_time`: the entry's time in seconds.
    pub time: i64,
    /// `m_amount`: negative for a spend.
    pub amount: Amount,
    /// `m_prev_hash`: the spent output's transaction.
    pub prev_txid: TxHash,
    /// `m_prev_out`: the spent output's index.
    pub prev_out: u32,
}

/// `mapAddress` and `mapAddressInserted`. Neither counts toward the pool's dynamic memory usage.
// Core: v24.0.2 src/txmempool.h:413-414
#[derive(Default)]
pub(crate) struct AddressIndex {
    deltas: BTreeMap<MempoolAddressKey, MempoolAddressDelta>,
    inserted: BTreeMap<TxHash, Vec<MempoolAddressKey>>,
}

impl AddressIndex {
    /// `addAddressIndex` without the flag: a row for each input whose coin in `view` has an
    /// address and for each output with one, unless its key already has a row. Every such key
    /// joins `txid`'s inserted list; an existing list is kept.
    // Core: v24.0.2 src/txmempool.cpp:484-527
    fn add(&mut self, txid: TxHash, tx: &Tx, time: i64, view: &InputView) {
        let mut inserted = Vec::new();
        let mut insert = |script: &[u8], index: usize, spent: bool, delta: MempoolAddressDelta| {
            let Some((address_type, address_bytes)) = address_bytes_from_script(script) else {
                return;
            };
            let key = MempoolAddressKey {
                address_type,
                address_bytes,
                txid,
                index: index as u32,
                spent,
            };
            self.deltas.entry(key).or_insert(delta);
            inserted.push(key);
        };
        for (j, input) in tx.inputs().iter().enumerate() {
            let prevout = input.prevout();
            let Some(coin) = view.get(&prevout) else {
                continue;
            };
            let delta = MempoolAddressDelta {
                time,
                amount: -coin.value(),
                prev_txid: prevout.txid(),
                prev_out: prevout.index(),
            };
            insert(coin.script_pubkey().as_slice(), j, true, delta);
        }
        for (k, output) in tx.outputs().iter().enumerate() {
            let delta = MempoolAddressDelta {
                time,
                amount: output.value(),
                prev_txid: TxHash::from([0; 32]),
                prev_out: 0,
            };
            insert(output.script_pubkey().as_bytes(), k, false, delta);
        }
        self.inserted.entry(txid).or_insert(inserted);
    }

    /// `removeAddressIndex`: erases each key in `txid`'s inserted list, then the list.
    // Core: v24.0.2 src/txmempool.cpp:543-552
    fn remove(&mut self, txid: &TxHash) {
        if let Some(keys) = self.inserted.remove(txid) {
            for key in keys {
                self.deltas.remove(&key);
            }
        }
    }
}

impl PoolState {
    /// `addAddressIndex(entry, view)` for `tx` entered at `time` seconds: a no-op unless the
    /// address index is enabled.
    // Core: v24.0.2 src/txmempool.cpp:484-527
    pub fn add_address_index(&mut self, tx: &Tx, time: i64, view: &InputView) {
        if self.options.address_index_enabled {
            self.address.add(tx.txid(), tx, time, view);
        }
    }

    /// `getAddressIndex`: for each of `addresses` in turn, its rows in key order, so a repeated
    /// address repeats its rows.
    // Core: v24.0.2 src/txmempool.cpp:529-541
    pub fn address_deltas(
        &self,
        addresses: &[(AddressType, [u8; 20])],
    ) -> Vec<(MempoolAddressKey, MempoolAddressDelta)> {
        let mut rows = Vec::new();
        for &(address_type, address_bytes) in addresses {
            let start = MempoolAddressKey {
                address_type,
                address_bytes,
                txid: TxHash::from([0; 32]),
                index: 0,
                spent: false,
            };
            rows.extend(
                self.address
                    .deltas
                    .range(start..)
                    .take_while(|(k, _)| {
                        k.address_type == address_type && k.address_bytes == address_bytes
                    })
                    .map(|(k, d)| (*k, *d)),
            );
        }
        rows
    }

    pub(super) fn remove_address_index(&mut self, txid: &TxHash) {
        self.address.remove(txid);
    }

    #[cfg(test)]
    pub(crate) fn address_inserted(&self, txid: &TxHash) -> Option<&[MempoolAddressKey]> {
        self.address.inserted.get(txid).map(Vec::as_slice)
    }
}

#[cfg(test)]
#[path = "address_tests.rs"]
mod tests;
