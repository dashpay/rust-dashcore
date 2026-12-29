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

/// Why one wallet is rewound; see [`WalletInterface::rewind_wallet_above`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewindKind {
    /// The locator check at client start found the wallet's checkpoint off
    /// the best chain, or the range from the wallet's birth to an anchor it
    /// had synced past is scanned after all, which can come while the client
    /// runs. Below the wallet's open reset floor (its finality
    /// floor, or for a record written before the floor existed, the higher
    /// of that and the synced height it had then) it resets the wallet
    /// to its birth, dropping its mined transactions, ChainLock, locator and
    /// floor, and keeping its unmined transactions as a truncation does; see
    /// [`WalletEvent::ChainTruncated`].
    Open,
    /// A reorg seen while the client runs.
    Live,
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

    /// The monitored scriptPubKeys that have no address form, such as P2PK and bare multisig.
    /// The mempool's bloom filter gets their data pushes. A script without one is seen only once
    /// its transaction is in a block.
    fn monitored_extra_scripts(&self) -> Vec<ScriptBuf> {
        Vec::new()
    }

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

    /// Return one wallet's birth height, or `None` if unknown. A wallet with one
    /// is rewound to it when the anchor is lowered, and heights below it count as
    /// needing no scan. An implementation that overrides
    /// `earliest_required_height` should override this too.
    fn wallet_birth_height(&self, _wallet_id: &WalletId) -> Option<CoreBlockHeight> {
        None
    }

    /// Return the per-wallet committed sync checkpoint, or `0` if unknown.
    fn wallet_synced_height(&self, wallet_id: &WalletId) -> CoreBlockHeight;

    /// Return the block locator stored with one wallet's synced checkpoint, or
    /// `None` for an unknown wallet. Its first entry is the checkpoint block's
    /// hash, followed by hashes below it, as Core's `LocatorEntries` builds
    /// them. Empty until a checkpoint with a locator is written, and after a
    /// height-only advance.
    fn wallet_synced_locator(&self, _wallet_id: &WalletId) -> Option<Vec<BlockHash>> {
        None
    }

    /// Whether one wallet has applied a block, or holds a checkpoint, at or
    /// above its birth, or holds a transaction record or confirmed UTXO that
    /// a truncate would remove. `false` means a truncate of this wallet would
    /// remove no record or UTXO: only its seeded heights would move. Spends
    /// the wallet observed without a record of its own are not counted. The
    /// default `true` is the conservative answer: an implementation that
    /// can't tell must return `true`.
    fn wallet_applied_blocks(&self, _wallet_id: &WalletId) -> bool {
        true
    }

    /// One wallet's highest applied block: its last processed height or its checkpoint, if
    /// higher; `MAX` for an unknown wallet. The default `MAX` keeps the wallet owed: it is placed
    /// by its locator block itself, and with that block on the chain a frontier cut still owes it
    /// a fork not below that block. `WalletManager` overrides it with the wallet's real heights.
    fn wallet_applied_height(&self, _wallet_id: &WalletId) -> CoreBlockHeight {
        CoreBlockHeight::MAX
    }

    /// The (height, hash) of each block above one wallet's synced height that holds one of its
    /// records, and of its last applied ChainLock's. Empty by default: its locator alone places it.
    fn wallet_block_records(&self, _id: &WalletId) -> BTreeSet<(CoreBlockHeight, BlockHash)> {
        BTreeSet::new()
    }

    /// Return the generation of one wallet's account set — a counter bumped
    /// whenever a core account is added to that wallet or its synced height moves
    /// down (`0` if unknown). Filter sync snapshots this per wallet when
    /// scanning a range and refuses to advance `wallet_synced_height` at commit
    /// time if it changed in between: the scan did not test the added
    /// account's scripts, or skipped the heights the rewind reopened, so it
    /// cannot certify coverage. The default (constant `0`) opts an
    /// implementation out of the check.
    fn wallet_account_generation(&self, _wallet_id: &WalletId) -> u64 {
        0
    }

    /// How many times `wallet_id` was removed. A replacement of a wallet's state must go through
    /// `remove_wallet`, so the insert after it reads a higher count. The default `0` removes none.
    fn wallet_removals(&self, _wallet_id: &WalletId) -> u64 {
        0
    }

    /// Advance one wallet's committed sync checkpoint. Implementations must
    /// only advance forward (a value below the current is silently ignored).
    fn update_wallet_synced_height(&mut self, wallet_id: &WalletId, height: CoreBlockHeight);

    /// Advance one wallet's committed sync checkpoint to `height` and store
    /// `locator` with it, as one value. Like
    /// [`Self::update_wallet_synced_height`] it only moves forward: at or below
    /// the current checkpoint nothing changes.
    ///
    /// The caller advances the checkpoint only past blocks the wallet has
    /// applied. The locator's first entry is the checkpoint block's hash,
    /// followed by hashes below it, as Core's `LocatorEntries` builds them.
    /// The default ignores the locator and advances the height only.
    fn update_wallet_synced_checkpoint(
        &mut self,
        wallet_id: &WalletId,
        height: CoreBlockHeight,
        locator: Vec<BlockHash>,
    ) {
        let _ = locator;
        self.update_wallet_synced_height(wallet_id, height);
    }

    /// Drop what every wallet recorded from blocks above `height`, including
    /// their sync heights, so blocks above it are processed again, and emit a
    /// [`WalletEvent::ChainTruncated`] per wallet that processed a block, or
    /// holds its synced checkpoint, above it. A wallet with neither is left as
    /// it is, and never refuses. Called when a fork replaces the chain above
    /// `height`.
    ///
    /// Fails with [`WalletError::TruncateBelowChainLock`] and changes no wallet
    /// when `height` is below the refusal floor of any wallet not left as it
    /// is: its finality floor, at or above its applied ChainLock.
    /// A record written before the floor existed refuses only below its
    /// applied ChainLock.
    fn truncate_above(&mut self, height: CoreBlockHeight) -> Result<(), WalletError>;

    /// [`Self::truncate_above`] with a height per wallet: each wallet in
    /// `owed` above the lower of its own height and `all_above`, every other
    /// wallet above `all_above`, if given. A wallet with nothing above its
    /// height is left as it is; an `owed` wallet not managed here counts as
    /// paid. Fails with [`WalletError::TruncateBelowChainLock`] and changes no
    /// wallet when any wallet with something above its height has its refusal
    /// floor above it; else one [`WalletEvent::ChainTruncated`] per wallet
    /// changed. The default makes one [`Self::truncate_above`] at the lowest
    /// height given, which can rewind a wallet below its own height and refuse
    /// for a wallet not owed.
    fn rewind_wallets_above(
        &mut self,
        all_above: Option<CoreBlockHeight>,
        owed: &BTreeMap<WalletId, CoreBlockHeight>,
    ) -> Result<(), WalletError> {
        match owed.values().copied().chain(all_above).min() {
            Some(height) => self.truncate_above(height),
            None => Ok(()),
        }
    }

    /// Drop what one wallet recorded from blocks above `height`, so they are
    /// processed again, and emit one [`WalletEvent::ChainTruncated`] for it
    /// when anything changed. Only that wallet is read or changed. Nothing
    /// mined at or below `height` is dropped, except by the reset below. A
    /// wallet with neither a processed block nor its synced checkpoint above
    /// `height` is left as it is for either kind, whatever its floor: no
    /// reset, no refusal, no event.
    ///
    /// * [`RewindKind::Live`] fails with [`WalletError::TruncateBelowChainLock`]
    ///   and changes nothing when `height` is below the wallet's refusal
    ///   floor, as [`Self::truncate_above`] counts it: blocks up to it are
    ///   final, and a truncation could not undo them.
    /// * [`RewindKind::Open`] below the wallet's open reset floor, where a
    ///   truncation may no longer undo its blocks, resets the wallet to its
    ///   birth instead and drops its ChainLock. That floor is the refusal
    ///   floor, or for a record written before the floor existed, the higher
    ///   of it and the synced height the record had then. Only `Open` may drop it. The
    ///   reset keeps the wallet's unmined transactions, as a truncation does.
    ///
    /// The stored checkpoint locator is kept by a truncation: its entries
    /// above `height` are on the dropped branch, so the next check finds the
    /// fork again. Fails with [`WalletError::WalletNotFound`] for an unknown
    /// wallet. The default truncates every wallet for `Live` and refuses
    /// `Open` with [`WalletError::Unsupported`].
    fn rewind_wallet_above(
        &mut self,
        wallet_id: &WalletId,
        height: CoreBlockHeight,
        kind: RewindKind,
    ) -> Result<(), WalletError> {
        let _ = wallet_id;
        match kind {
            RewindKind::Live => self.truncate_above(height),
            RewindKind::Open => Err(WalletError::Unsupported("per-wallet rewind".into())),
        }
    }

    /// Advance one wallet's last-processed height after a block has been applied
    /// to its state. Implementations must only advance forward.
    fn update_wallet_last_processed_height(
        &mut self,
        wallet_id: &WalletId,
        height: CoreBlockHeight,
    );

    /// Hash of the monitored addresses, extra scripts and watched outpoints. It
    /// changes when any of the sets changes, so the mempool manager can tell when
    /// its bloom filter is stale.
    fn monitor_hash(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.monitored_addresses().hash(&mut hasher);
        self.monitored_extra_scripts().hash(&mut hasher);
        self.watched_outpoints().hash(&mut hasher);
        hasher.finish()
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
