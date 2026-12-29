//! The wallet's transactions: Core's five states, who spends what, and the order they came in.
//!
//! - `mod`: the maps, all in memory, and the inverse of each change to them.
//! - `apply`: what an event, a payment of our own and an abandon do to them.
//! - `rows`: how they are stored.
//! - `import`: those of a wallet that is imported whole.

mod apply;
pub(crate) mod import;
mod rows;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use dash_consensus::primitives::{OutPoint, TxHash};
use dashd_wallet_api::{TxState, WalletTx};

pub(crate) use apply::{Broadcast, Seen};

/// The height of a stored confirmation or conflict until a load with a chain finds its block.
// Core: wallet/transaction.h:87
const NO_HEIGHT: i32 = -1;

/// Core's `CWalletTx`.
#[derive(Clone)]
pub(crate) struct Entry {
    pub tx: WalletTx,
    /// `fTimeReceivedIsTxTime`: nothing reads it, and Core stores it.
    pub time_is_tx_time: bool,
}

impl Entry {
    pub fn txid(&self) -> TxHash {
        self.tx.tx.txid()
    }
}

/// Changed only through [`WalletState`](crate::state::WalletState), which stores the change and can
/// take it back.
#[derive(Default)]
pub(crate) struct Ledger {
    /// `mapWallet`.
    txs: HashMap<TxHash, Entry>,
    /// `wtxOrdered`, by order position.
    // Core: wallet/wallet.h:591
    ordered: BTreeSet<(i64, TxHash)>,
    /// `mapTxSpends`: the wallet's transactions that spend an outpoint, whoever owns it.
    // Core: wallet/wallet.h:361
    spends: HashMap<OutPoint, Vec<TxHash>>,
    /// `setWalletUTXO`: the wallet's outputs that nothing has spent. In Core's order.
    // Core: wallet/wallet.h:365
    utxos: BTreeSet<OutPoint>,
    /// `nOrderPosNext`.
    next_position: i64,
}

/// The inverse of one change.
pub(crate) enum Undo {
    Entry(TxHash, Option<Box<Entry>>),
    /// The outpoint has one spender less, the last.
    Spend(OutPoint),
    Spenders(OutPoint, Vec<TxHash>),
    Utxo {
        outpoint: OutPoint,
        present: bool,
    },
    NextPosition(i64),
}

impl Ledger {
    pub fn get(&self, txid: &TxHash) -> Option<&Entry> {
        self.txs.get(txid)
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    /// `nOrderPosNext`.
    pub fn next_position(&self) -> i64 {
        self.next_position
    }

    pub fn unordered(&self) -> impl Iterator<Item = &Entry> {
        self.txs.values()
    }

    /// In their order, which can be reversed.
    pub fn ordered(&self) -> impl DoubleEndedIterator<Item = &Entry> {
        self.ordered.iter().filter_map(|(_, txid)| self.txs.get(txid))
    }

    pub fn spenders(&self, outpoint: &OutPoint) -> &[TxHash] {
        self.spends.get(outpoint).map_or(&[], Vec::as_slice)
    }

    pub fn utxos(&self) -> &BTreeSet<OutPoint> {
        &self.utxos
    }

    /// `GetConflicts` without the transaction itself.
    // Core: wallet/wallet.cpp:703
    pub fn conflicts(&self, txid: &TxHash) -> BTreeSet<TxHash> {
        let inputs = self.get(txid).into_iter().flat_map(|entry| entry.tx.tx.inputs());
        let spenders = inputs.flat_map(|input| self.spenders(&input.prevout()));
        spenders.copied().filter(|other| other != txid).collect()
    }

    /// Adds or replaces an entry. One that is replaced keeps its position.
    fn put(&mut self, entry: Entry) -> Undo {
        let txid = entry.txid();
        self.ordered.insert((entry.tx.order_pos, txid));
        Undo::Entry(txid, self.txs.insert(txid, entry).map(Box::new))
    }

    fn set_state(&mut self, txid: &TxHash, state: TxState) -> Option<Undo> {
        let entry = self.txs.get_mut(txid)?;
        let old = Box::new(entry.clone());
        entry.tx.state = state;
        Some(Undo::Entry(*txid, Some(old)))
    }

    fn remove(&mut self, txid: &TxHash) -> Option<Undo> {
        let entry = self.txs.remove(txid)?;
        self.ordered.remove(&(entry.tx.order_pos, *txid));
        Some(Undo::Entry(*txid, Some(Box::new(entry))))
    }

    /// Core erases the records of every transaction that spends the outpoint.
    fn forget_spenders(&mut self, outpoint: &OutPoint) -> Option<Undo> {
        let spenders = self.spends.remove(outpoint)?;
        Some(Undo::Spenders(*outpoint, spenders))
    }

    fn spend(&mut self, outpoint: OutPoint, txid: TxHash) -> Undo {
        self.spends.entry(outpoint).or_default().push(txid);
        Undo::Spend(outpoint)
    }

    /// `None` when it was already so.
    fn set_utxo(&mut self, outpoint: OutPoint, present: bool) -> Option<Undo> {
        let changed = match present {
            true => self.utxos.insert(outpoint),
            false => self.utxos.remove(&outpoint),
        };
        changed.then_some(Undo::Utxo {
            outpoint,
            present: !present,
        })
    }

    fn take_position(&mut self) -> Undo {
        let old = self.next_position;
        self.next_position += 1;
        Undo::NextPosition(old)
    }

    pub fn undo(&mut self, change: Undo) {
        match change {
            Undo::Entry(txid, Some(entry)) => {
                self.ordered.insert((entry.tx.order_pos, txid));
                self.txs.insert(txid, *entry);
            }
            Undo::Entry(txid, None) => {
                if let Some(entry) = self.txs.remove(&txid) {
                    self.ordered.remove(&(entry.tx.order_pos, txid));
                }
            }
            Undo::Spend(outpoint) => {
                if let Some(spenders) = self.spends.get_mut(&outpoint) {
                    spenders.pop();
                    if spenders.is_empty() {
                        self.spends.remove(&outpoint);
                    }
                }
            }
            Undo::Spenders(outpoint, spenders) => {
                self.spends.insert(outpoint, spenders);
            }
            Undo::Utxo {
                outpoint,
                present,
            } => {
                self.set_utxo(outpoint, present);
            }
            Undo::NextPosition(position) => self.next_position = position,
        }
    }
}

/// Core's `CWalletTx::isUnconfirmed`: it may be in the mempool or get there.
// Core: wallet/transaction.h:337
pub(crate) fn is_unconfirmed(state: &TxState) -> bool {
    matches!(
        state,
        TxState::InMempool
            | TxState::Inactive {
                abandoned: false
            }
    )
}

/// The values and order form of a transaction that the wallet sends.
pub(crate) struct Sent {
    pub values: BTreeMap<String, String>,
    pub order_form: Vec<(String, String)>,
}
