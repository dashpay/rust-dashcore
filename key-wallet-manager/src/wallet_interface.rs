//! Wallet interface for SPV client integration
//!
//! This module defines the trait that SPV clients use to interact with wallets.

use crate::{WalletError, WalletEvent, WalletId};
use async_trait::async_trait;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::prelude::CoreBlockHeight;
use dashcore::{Address, Block, BlockHash, OutPoint, ScriptBuf, Transaction, Txid};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use tokio::sync::broadcast;

/// Result of processing a block through the wallet
#[derive(Debug, Default, Clone)]
pub struct BlockProcessingResult {
    /// Transaction IDs that were newly discovered
    pub new_txids: Vec<Txid>,
    /// Transaction IDs that were already in wallet history
    pub existing_txids: Vec<Txid>,
    /// Cached scriptPubKeys of addresses freshly generated per wallet during
    /// gap-limit maintenance.
    pub new_scripts: BTreeMap<WalletId, Vec<ScriptBuf>>,
    pub reapply_heights: BTreeMap<WalletId, BTreeSet<CoreBlockHeight>>,
}

/// Result of processing a mempool transaction through the wallet
#[derive(Debug, Default, Clone)]
pub struct MempoolTransactionResult {
    /// Whether the transaction was relevant to any wallet.
    pub is_relevant: bool,
    /// Net amount change for the wallet (received - sent) in satoshis.
    pub net_amount: i64,
    /// Whether this is an outgoing transaction (net_amount < 0).
    pub is_outgoing: bool,
    /// Addresses involved in this transaction.
    pub addresses: Vec<Address>,
    /// New addresses generated during gap limit maintenance.
    pub new_addresses: Vec<Address>,
}

impl BlockProcessingResult {
    /// Returns all relevant transaction IDs (new and existing)
    pub fn relevant_txids(&self) -> impl Iterator<Item = &Txid> {
        self.new_txids.iter().chain(self.existing_txids.iter())
    }

    /// Returns the count of all relevant transactions (new and existing)
    pub fn relevant_tx_count(&self) -> usize {
        self.new_txids.len() + self.existing_txids.len()
    }

    /// Iterate over every newly generated scriptPubKey regardless of wallet
    /// attribution.
    pub fn all_new_scripts(&self) -> impl Iterator<Item = &ScriptBuf> {
        self.new_scripts.values().flatten()
    }
}

/// Trait for wallet implementations to receive SPV events
#[async_trait]
pub trait WalletInterface: Send + Sync + 'static {
    /// Process a block, but only against the listed wallets. Implementations
    /// must update the per-wallet `last_processed_height` for each wallet in
    /// `wallets` once the block is applied to its state.
    ///
    /// Pass the result of `wallets_behind(height)` for the canonical "scan
    /// only the wallets that need this block" semantics.
    async fn process_block_for_wallets(
        &mut self,
        block: &Block,
        block_hash: BlockHash,
        height: CoreBlockHeight,
        wallets: &BTreeSet<WalletId>,
    ) -> BlockProcessingResult;

    /// Whether [`Self::process_block_for_wallets`] checks every transaction of
    /// the block against the addresses that call derives. The filter rescan then
    /// skips the block for them instead of applying it again.
    fn checks_derived_addresses(&self) -> bool {
        false
    }

    /// Called when a transaction is seen in the mempool.
    /// Returns whether the transaction was relevant and any new addresses generated.
    /// When `instant_lock` is `Some`, the transaction already has an IS lock.
    async fn process_mempool_transaction(
        &mut self,
        tx: &Transaction,
        instant_lock: Option<InstantLock>,
    ) -> MempoolTransactionResult;

    /// Get all addresses the wallet is monitoring for incoming transactions
    fn monitored_addresses(&self) -> Vec<Address>;

    /// Get cached scriptPubKeys for every address monitored by `wallet_id`.
    fn monitored_script_pubkeys_for(&self, wallet_id: &WalletId) -> Vec<ScriptBuf>;

    /// Get the scriptPubKeys `wallet_id` wants matched during a forward
    /// compact-filter scan.
    ///
    /// Defaults to [`Self::monitored_script_pubkeys_for`], and nothing narrows
    /// it today — see [`scan_script_pubkeys`]. Block processing always uses
    /// the full monitored set, so this only narrows which blocks get
    /// downloaded.
    ///
    /// [`scan_script_pubkeys`]: key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface::scan_script_pubkeys
    fn scan_script_pubkeys_for(&self, wallet_id: &WalletId) -> Vec<ScriptBuf> {
        self.monitored_script_pubkeys_for(wallet_id)
    }

    /// Get the bare `hash160` compact-filter elements monitored by `wallet_id`
    /// that are not covered by its scriptPubKeys.
    ///
    /// These are the provider owner/voting key hashes a Dash Core peer inserts
    /// into a block's BIP158 compact filter as bare 20-byte elements, so a
    /// masternode owner watching only those keys can match the block. The
    /// default returns an empty set for implementations that monitor scripts
    /// only.
    fn monitored_filter_elements_for(&self, _wallet_id: &WalletId) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// Get all outpoints the wallet is watching (unspent outputs).
    /// Used for bloom filter construction to detect spends of our UTXOs.
    fn watched_outpoints(&self) -> Vec<OutPoint>;

    /// Return the earliest block height that should be scanned for this wallet on the
    /// specified network. Implementations can use the wallet's birth height or other
    /// metadata to provide a more precise rescan starting point.
    ///
    /// The default implementation returns `None`, which signals that the caller should
    /// fall back to its existing behaviour.
    async fn earliest_required_height(&self) -> CoreBlockHeight {
        0
    }

    /// Return the last fully processed height of the wallet.
    fn last_processed_height(&self) -> CoreBlockHeight;

    /// Return the lowest committed sync checkpoint across all managed wallets.
    /// Filter scanning resumes from this height. A new wallet added behind this
    /// drags the value down and triggers a rescan.
    fn synced_height(&self) -> CoreBlockHeight;

    /// Return the wallet IDs whose `synced_height` is strictly less than `height`,
    /// i.e. the wallets that still need filter coverage at that height.
    fn wallets_behind(&self, height: CoreBlockHeight) -> BTreeSet<WalletId>;

    /// Return the wallet IDs that still need filter coverage at heights up to
    /// and including `height`. Equivalent to `wallets_behind(height + 1)` but
    /// expresses the inclusive intent at the call site, so callers don't have
    /// to compensate the strict-less-than semantics with `+ 1`.
    fn wallets_not_yet_at(&self, height: CoreBlockHeight) -> BTreeSet<WalletId> {
        self.wallets_behind(height.saturating_add(1))
    }

    /// Return the per-wallet committed sync checkpoint, or `0` if unknown.
    fn wallet_synced_height(&self, wallet_id: &WalletId) -> CoreBlockHeight;

    /// Return the generation of one wallet's account set — a counter bumped
    /// whenever an account is added to that wallet or its synced height moves
    /// down (`0` if unknown). Filter sync snapshots this per wallet when
    /// scanning a range and refuses to advance `wallet_synced_height` at commit
    /// time if it changed in between: the scan did not test the added
    /// account's scripts, or skipped the heights the rewind reopened, so it
    /// cannot certify coverage. The default (constant `0`) opts an
    /// implementation out of the check.
    fn wallet_account_generation(&self, _wallet_id: &WalletId) -> u64 {
        0
    }

    /// Advance one wallet's committed sync checkpoint. Implementations must
    /// only advance forward (a value below the current is silently ignored).
    fn update_wallet_synced_height(&mut self, wallet_id: &WalletId, height: CoreBlockHeight);

    /// Drop what every wallet recorded from blocks above `height`, including
    /// their sync heights, so blocks above it are processed again, and emit a
    /// [`WalletEvent::ChainTruncated`] per wallet that processed a block above
    /// it. A wallet that did not is left as it is. Called when a fork replaces
    /// the chain above `height`.
    ///
    /// Fails with [`WalletError::TruncateBelowChainLock`] and changes no wallet
    /// when `height` is below any wallet's applied ChainLock.
    fn truncate_above(&mut self, height: CoreBlockHeight) -> Result<(), WalletError>;

    /// Advance one wallet's last-processed height after a block has been applied
    /// to its state. Implementations must only advance forward.
    fn update_wallet_last_processed_height(
        &mut self,
        wallet_id: &WalletId,
        height: CoreBlockHeight,
    );

    /// Hash of the monitored addresses and watched outpoints. It changes when
    /// either set changes, so the mempool manager can tell when its bloom
    /// filter is stale.
    fn monitor_hash(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.monitored_addresses().hash(&mut hasher);
        self.watched_outpoints().hash(&mut hasher);
        hasher.finish()
    }

    /// Whether any wallet still holds a record of `txid`. The mempool manager replays only
    /// transactions a wallet still holds, so one a wallet swept or abandoned stays gone.
    /// The default (`true`) replays every held transaction.
    fn holds_transaction(&self, _txid: &Txid) -> bool {
        true
    }

    /// Whether a managed wallet dropped `txid` as dead (a conflict loser to a final transaction,
    /// or abandoned), or holds it back as an unlocked spend of one. The default opts out.
    fn is_dismissed(&self, _txid: &Txid) -> bool {
        false
    }

    /// Whether the mempool manager should fetch `txid` again when its verified lock arrives: a
    /// wallet dismissed it, or held it back as a spend of a dismissed transaction.
    fn refetch_on_lock(&self, txid: &Txid) -> bool {
        self.is_dismissed(txid)
    }

    /// Whether `tx` spends a transaction a wallet dismissed, or a spend it remembers with one,
    /// while that wallet has not recorded `tx`. The default opts out.
    fn spends_dismissed_elsewhere(&self, _tx: &Transaction) -> bool {
        false
    }

    /// Returns a revision of the set of wallets, which changes whenever a wallet is added or
    /// removed, so the mempool manager looks at the mempool again for it. The default
    /// (constant `0`) opts out.
    fn wallet_set_revision(&self) -> u64 {
        0
    }

    /// Reclaim expired receive-address reservations across every managed
    /// wallet, returning the total number reclaimed.
    ///
    /// `now` and `ttl` are caller-supplied (seconds); the wallet keeps no
    /// clock. A reservation is reclaimed when `now - reserved_at >= ttl`. The
    /// default returns `0` for wallet implementations that do not track
    /// reservations.
    fn sweep_expired_reservations(&mut self, _now: u64, _ttl: u64) -> usize {
        0
    }

    /// Subscribe to wallet events (e.g. transactions received, balance changes).
    fn subscribe_events(&self) -> broadcast::Receiver<WalletEvent>;

    /// Process an InstantSend lock for a transaction already in the wallet.
    /// Marks UTXOs as IS-locked, emits status change and balance update events.
    fn process_instant_send_lock(&mut self, _instant_lock: InstantLock) {}

    /// Process a lock for a transaction tracked by the mempool manager.
    /// Implementations can use the full transaction to backfill account history.
    /// The default delegates once to the existing lock-only hook, preserving
    /// notification behavior for custom wallet implementations.
    async fn process_mempool_instant_send_lock(
        &mut self,
        _tx: &Transaction,
        instant_lock: InstantLock,
    ) {
        self.process_instant_send_lock(instant_lock);
    }

    /// Apply a validated `chain_lock` to every wallet, promoting any
    /// `InBlock` records at height `<= chain_lock.block_height` to
    /// `InChainLockedBlock` and advancing each wallet's
    /// `last_applied_chain_lock`.
    ///
    /// Emits at most one [`WalletEvent::ChainLockProcessed`] per
    /// wallet, fired whenever the wallet's `last_applied_chain_lock`
    /// advanced (strictly forward by height, or `None` → `Some`). The
    /// event carries the full `ChainLock` plus any per-account net-new
    /// promotions in `locked_transactions` — empty when the chainlock
    /// advanced the metadata without promoting any record (durable
    /// consumers that persist the chainlock metadata must still listen
    /// for these empty-promotion events). Replays of the same chainlock
    /// (no metadata advance) are silent.
    ///
    /// Implementations must serialize calls relative to
    /// `process_block_for_wallets` to avoid interleaving promotions with
    /// in-flight block processing.
    fn apply_chain_lock(&mut self, chain_lock: ChainLock);

    fn note_chain_lock_height(&mut self, _height: CoreBlockHeight) {}

    /// Provide a human-readable description of the wallet implementation.
    ///
    /// Implementations are encouraged to include high-level state such as the
    /// number of managed wallets, networks, or tracked scripts.
    async fn describe(&self) -> String {
        "Wallet interface description unavailable".to_string()
    }
}
