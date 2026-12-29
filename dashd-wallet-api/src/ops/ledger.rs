use std::collections::BTreeMap;

use dash_consensus::TxRef;
use dash_consensus::primitives::{BlockHash, TxHash};

use crate::chain::BlockKey;
use crate::error::WalletError;
use crate::ops::IsMine;
use crate::{Amount, Script};

pub trait LedgerOps {
    fn tx(&self, txid: &TxHash) -> Option<WalletTx>;

    /// `wtxOrdered`, ascending by order position, until `f` returns false.
    // Core: wallet/wallet.h:591
    fn txs_ordered(&self, f: &mut dyn FnMut(&WalletTx) -> bool);

    /// [`txs_ordered`](Self::txs_ordered) from the other end.
    fn txs_newest_first(&self, f: &mut dyn FnMut(&WalletTx) -> bool);

    /// Core's `mapWallet`, whose order changes from load to load, until `f` returns false.
    fn txs_unordered(&self, f: &mut dyn FnMut(&WalletTx) -> bool);

    fn tx_count(&self) -> usize;

    /// `GetTxDepthInMainChain`: negative when conflicted.
    // Core: wallet/wallet.cpp:4134
    fn depth(&self, tx: &WalletTx) -> i32;

    /// `GetTxBlocksToMaturity`.
    // Core: wallet/wallet.cpp:4171
    fn blocks_to_maturity(&self, tx: &WalletTx) -> i32;

    /// `GetTxConflicts`.
    // Core: wallet/wallet.cpp:2224
    fn conflicts(&self, txid: &TxHash) -> Vec<TxHash>;

    /// `CachedTxGetAmounts`.
    // Core: wallet/receive.cpp:195
    fn amounts(&self, tx: &WalletTx, filter: IsMine, include_change: bool) -> TxAmounts;

    /// `CachedTxIsTrusted`.
    // Core: wallet/receive.cpp:288
    fn is_trusted(&self, tx: &WalletTx) -> bool;

    /// `CachedTxGetCredit`.
    // Core: wallet/receive.cpp:110
    fn credit(&self, tx: &WalletTx, filter: IsMine) -> Amount;

    /// `CachedTxGetDebit`.
    // Core: wallet/receive.cpp:127
    fn debit(&self, tx: &WalletTx, filter: IsMine) -> Amount;

    /// `CachedTxIsFromMe`.
    // Core: wallet/receive.cpp:252
    fn is_from_me(&self, tx: &WalletTx, filter: IsMine) -> bool;

    /// `TransactionCanBeAbandoned`.
    // Core: wallet/wallet.cpp:1354
    fn can_abandon(&self, txid: &TxHash) -> bool;

    /// `AbandonTransaction`; Err where Core's returns false.
    // Core: wallet/wallet.cpp:1378
    fn abandon(&mut self, txid: &TxHash) -> Result<(), WalletError>;

    /// Writes one entry of the transaction's `mapValue`.
    fn set_tx_value(&mut self, txid: &TxHash, key: &str, value: &str) -> Result<(), WalletError>;

    /// `importprunedfunds`. The block must be the wallet's last one or before it on its chain; the
    /// height is the chain's, whatever `block` says.
    // Core: wallet/rpc/backup.cpp:323
    fn import_pruned_funds(
        &mut self,
        tx: TxRef,
        block: BlockKey,
        pos: u32,
    ) -> Result<(), WalletError>;

    /// `ZapSelectTx`: the transactions removed. Allowed while a rescan is reserved.
    // Core: wallet/wallet.cpp:2601
    fn remove_txs(&mut self, txids: &[TxHash]) -> Result<Vec<TxHash>, WalletError>;

    /// `ResubmitWalletTransactions`: queues the broadcasts as
    /// [`commit_transaction`](crate::SpendOps::commit_transaction) does, and says which.
    // Core: wallet/wallet.cpp:2278
    fn resubmit(&mut self, relay: bool, force: bool) -> Vec<TxHash>;
}

/// Core's `CWalletTx`.
// Core: wallet/transaction.h:172
#[derive(Clone)]
pub struct WalletTx {
    pub tx: TxRef,
    pub state: TxState,
    pub order_pos: i64,
    pub time_received: u32,
    pub time_smart: u32,
    pub from_me: bool,
    /// Core's `mapValue`: `comment`, `to`, `replaces_txid`, `DS`.
    pub values: BTreeMap<String, String>,
    /// Core's `vOrderForm`.
    pub order_form: Vec<(String, String)>,
}

/// Core's `TxState`. A height is -1 from the load until a chain finds the block.
// Core: wallet/transaction.h:27-74
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxState {
    Confirmed {
        block: BlockHash,
        height: i32,
        pos: u32,
    },
    InMempool,
    Conflicted {
        block: BlockHash,
        height: i32,
    },
    Inactive {
        abandoned: bool,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxAmounts {
    pub received: Vec<OutputEntry>,
    pub sent: Vec<OutputEntry>,
    pub fee: Amount,
}

/// Core's `COutputEntry`.
// Core: wallet/receive.h:36
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputEntry {
    pub script: Script,
    pub amount: Amount,
    pub vout: u32,
}
