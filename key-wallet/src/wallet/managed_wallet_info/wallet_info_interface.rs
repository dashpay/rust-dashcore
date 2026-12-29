//! Trait defining the interface for wallet info types
//!
//! This trait allows WalletManager to work with different wallet info implementations

use crate::ChildIndex;
use std::collections::{BTreeMap, BTreeSet};

use super::managed_account_operations::ManagedAccountOperations;
use crate::account::{AccountType, ManagedAccountTrait};
use crate::managed_account::managed_account_collection::ManagedAccountCollection;
use crate::managed_account::managed_account_ref::ManagedAccountRefMut;
use crate::managed_account::managed_account_type::ManagedAccountType;
use crate::managed_account::ManagedCoreFundsAccount;
use crate::transaction_checking::TransactionContext;
use crate::transaction_checking::WalletTransactionChecker;
use crate::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use crate::wallet::managed_wallet_info::TransactionRecord;
use crate::wallet::ManagedWalletInfo;
use crate::{Error, Network, Utxo, Wallet, WalletCoreBalance};
use dashcore::address::Payload;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::prelude::CoreBlockHeight;
use dashcore::BlockHash;
use dashcore::{Address as DashAddress, OutPoint, ScriptBuf, Transaction, Txid};

/// Outcome of [`WalletInfoInterface::apply_chain_lock`].
///
/// Captures both effects of applying a chainlock so the manager-level
/// emitter (in `key-wallet-manager`) can fire a single atomic
/// `WalletEvent::ChainLockProcessed` whenever the wallet's
/// `last_applied_chain_lock` metadata advanced — carrying any net-new
/// promotions in `locked_transactions` (empty when the metadata
/// advance promoted nothing).
#[derive(Debug, Clone, Default)]
pub struct ApplyChainLockOutcome {
    /// Per-account net-new finalized txids: records that flipped from
    /// `InBlock` to `InChainLockedBlock` in this promotion. Accounts
    /// with no net-new promotions are omitted. Empty when the chainlock
    /// landed on a wallet that has no `InBlock` records at heights
    /// `<= chain_lock.block_height`.
    pub locked_transactions: BTreeMap<AccountType, Vec<Txid>>,
    /// `true` iff the wallet's `last_applied_chain_lock` strictly
    /// advanced (or moved from `None` to `Some`) as a result of this
    /// call. `false` when the incoming chainlock's height did not
    /// exceed the already-stored chainlock's height.
    pub metadata_advanced: bool,
}

/// What [`WalletInfoInterface::truncate_above`] changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Truncation {
    /// Transactions removed: they were recorded in blocks above the height.
    pub txids: Vec<Txid>,
    /// InstantSend-locked transactions recorded in blocks above the height,
    /// kept as unconfirmed: the network mines them again, so the coins they
    /// spent stay spent.
    pub unconfirmed_txids: Vec<Txid>,
    /// Coins the removed transactions spent, unspent again.
    pub restored_outpoints: Vec<OutPoint>,
}

/// Trait that wallet info types must implement to work with WalletManager
pub trait WalletInfoInterface: Sized + WalletTransactionChecker + ManagedAccountOperations {
    /// Create a wallet info from an existing wallet, seeding the sync checkpoint at
    /// `birth_height`.
    ///
    /// Both `synced_height` and `last_processed_height` are seeded to
    /// `birth_height.saturating_sub(1)` so the next block to scan is `birth_height`.
    /// Taking `birth_height` at construction makes the sync checkpoint a required
    /// invariant of the type rather than something callers have to remember to set.
    fn from_wallet(wallet: &Wallet, birth_height: CoreBlockHeight) -> Self;

    /// Create a wallet info with a name, seeding the sync checkpoint at `birth_height`
    /// (see `from_wallet` for details).
    fn from_wallet_with_name(wallet: &Wallet, name: String, birth_height: CoreBlockHeight) -> Self;

    /// Get the wallet's network
    fn network(&self) -> Network;

    /// Get the wallet's unique ID
    fn wallet_id(&self) -> [u8; 32];

    /// Get the wallet's name
    fn name(&self) -> Option<&str>;

    /// Set the wallet's name
    fn set_name(&mut self, name: String);

    /// Get the wallet's description
    fn description(&self) -> Option<&str>;

    /// Set the wallet's description
    fn set_description(&mut self, description: Option<String>);

    /// Get the birth height of the wallet
    fn birth_height(&self) -> CoreBlockHeight;

    /// Update last synced timestamp
    fn update_last_synced(&mut self, timestamp: u64);

    /// Get all monitored addresses
    fn monitored_addresses(&self) -> Vec<DashAddress>;

    /// Get cached scriptPubKeys for every monitored address.
    fn monitored_script_pubkeys(&self) -> Vec<ScriptBuf>;

    /// Get the scriptPubKeys worth matching in a forward compact-filter scan.
    ///
    /// Returns the full monitored set, CoinJoin addresses included, however
    /// long ago they were emptied. They are single-use by protocol, but
    /// mainnet pays them again — 287 of one mixing-heavy wallet's were, some
    /// nearly 100 000 blocks later — so dropping them loses transactions and
    /// overstates the balance. Narrow this only with proof the dropped
    /// scripts cannot be paid.
    fn scan_script_pubkeys(&self) -> Vec<ScriptBuf> {
        self.monitored_script_pubkeys()
    }

    /// Get bare `hash160` filter elements that a compact filter carries in
    /// addition to scriptPubKeys.
    ///
    /// Dash Core inserts a `ProRegTx`'s owner (`keyIDOwner`) and voting
    /// (`keyIDVoting`) key hashes into the block's BIP158 compact filter as
    /// bare 20-byte `hash160` elements, not as P2PKH scripts (see Dash Core's
    /// `ExtractSpecialTxFilterElements`). A masternode owner watching only
    /// those keys therefore never matches on the scriptPubKey path, so the
    /// query must also carry the same bare hashes. This returns each provider
    /// owner/voting address's 20-byte `hash160`; every other account type is
    /// omitted because its scriptPubKeys already cover the query.
    fn monitored_filter_elements(&self) -> Vec<Vec<u8>>;

    /// Get all UTXOs for the wallet
    fn utxos(&self) -> BTreeSet<&Utxo>;

    /// Get spendable UTXOs: mature and not locked (see
    /// [`ManagedWalletInfo::locked_outpoints`]).
    fn get_spendable_utxos(&self) -> BTreeSet<&Utxo>;

    /// Get the wallet balance
    fn balance(&self) -> WalletCoreBalance;

    /// Update the wallet balance
    fn update_balance(&mut self);

    /// Per-account balances keyed by `AccountType`.
    ///
    /// Only funds-bearing accounts (Standard, CoinJoin, DashPay) carry a
    /// balance — keys-only accounts (identity, asset-lock, provider) are
    /// excluded from the result entirely rather than reported with a zero
    /// balance.
    fn account_balances(&self) -> BTreeMap<AccountType, WalletCoreBalance> {
        self.accounts()
            .all_funding_accounts()
            .iter()
            .map(|funds| (funds.managed_account_type().to_account_type(), funds.balance))
            .collect()
    }

    /// The funds-bearing account selected by `(preference, index)`, if it
    /// exists. `None` for a DashPay source naming a set of accounts rather than
    /// one — those are only reachable through transaction building.
    fn funds_account(
        &self,
        preference: AccountTypePreference,
        index: ChildIndex,
    ) -> Option<&ManagedCoreFundsAccount> {
        let account_type = preference.account_type(index)?;
        self.accounts().funds_account(&account_type)
    }

    /// Balance of the funds-bearing account selected by `(preference, index)`, if it exists.
    fn account_balance(
        &self,
        preference: AccountTypePreference,
        index: ChildIndex,
    ) -> Option<WalletCoreBalance> {
        self.funds_account(preference, index).map(|account| account.balance)
    }

    /// Reclaim expired receive-address reservations across every funding
    /// account, returning the total number reclaimed.
    ///
    /// `now` and `ttl` are caller-supplied (seconds); the wallet keeps no
    /// clock. Delegates to `ManagedCoreFundsAccount::sweep_expired_receive_reservations`
    /// for each funding account.
    fn sweep_expired_reservations(&mut self, now: u64, ttl: u64) -> usize {
        self.accounts_mut()
            .all_funding_accounts_mut()
            .into_iter()
            .map(|account| account.sweep_expired_receive_reservations(now, ttl))
            .sum()
    }

    /// Get transaction history
    fn transaction_history(&self) -> Vec<&TransactionRecord>;

    /// Get accounts (mutable)
    fn accounts_mut(&mut self) -> &mut ManagedAccountCollection;

    /// Get accounts (immutable)
    fn accounts(&self) -> &ManagedAccountCollection;

    /// Get immature transactions
    fn immature_transactions(&self) -> Vec<Transaction>;

    /// Return the last fully processed height of the wallet.
    fn last_processed_height(&self) -> CoreBlockHeight;

    /// Return the durable wallet sync checkpoint height.
    fn synced_height(&self) -> CoreBlockHeight;

    /// Return the block locator stored with the synced checkpoint: the
    /// checkpoint block's hash first, then hashes below it, as Core's
    /// `LocatorEntries` builds them. Empty until a checkpoint with a locator
    /// is written. The default stores none.
    fn synced_locator(&self) -> &[BlockHash] {
        &[]
    }

    /// Record that the synced checkpoint is now `height`, and store `locator`
    /// with it as one value.
    ///
    /// The caller advances the checkpoint only past blocks the wallet has
    /// applied. The locator's first entry is the checkpoint block's hash, as
    /// Core's `LocatorEntries` builds it. The default ignores the locator.
    fn update_synced_checkpoint(&mut self, height: CoreBlockHeight, locator: Vec<BlockHash>) {
        let _ = locator;
        self.update_synced_height(height);
    }

    /// Return the refusal floor: the highest height any finality step has
    /// made final in this wallet, a settled spend, an applied ChainLock, or
    /// an observed-spend prune. Below it the wallet no longer holds what
    /// [`Self::truncate_above`] needs to undo a block, so a reorg below it is
    /// refused. Every applied ChainLock is at or below it. A record written
    /// before the floor existed counts its applied ChainLock's height (0 with
    /// none). The default is `synced_height`.
    fn finality_floor(&self) -> CoreBlockHeight {
        self.synced_height()
    }

    /// Return the open reset floor: below it, a rewind at client start uses
    /// [`Self::rewind_to_birth`]. It is at or above [`Self::finality_floor`].
    /// A record written before the floor existed also counts the
    /// `synced_height` it had then, since what it pruned up to there was
    /// never recorded. The default is [`Self::finality_floor`].
    fn open_reset_floor(&self) -> CoreBlockHeight {
        self.finality_floor()
    }

    /// Return the current generation of the wallet's account set — a counter
    /// bumped on every core account addition and every rewind of `synced_height`.
    /// A Platform payment account does not bump it, because its addresses are
    /// not part of the core block scan.
    /// Filter-sync layers snapshot it at scan time and refuse to certify
    /// coverage at commit time when it has changed, since the scan did not
    /// include the added account's scripts or skipped the heights the rewind
    /// reopened. The default (constant `0`) opts an implementation out of the
    /// check.
    fn account_generation(&self) -> u64 {
        0
    }

    /// Return the highest chainlock that has been applied to this
    /// wallet, retaining the signing proof. Blocks at or below
    /// `chain_lock.block_height` are considered chainlock-finalized
    /// for this wallet. `None` until the first chainlock arrives.
    fn last_applied_chain_lock(&self) -> Option<&ChainLock> {
        None
    }

    /// Promote every `InBlock` transaction record across this wallet's
    /// accounts whose block height is `<= chain_lock.block_height` to
    /// `TransactionContext::InChainLockedBlock`, advance the wallet's
    /// `last_applied_chain_lock` to `chain_lock` (clamped forward by
    /// height), and return both effects in a single
    /// [`ApplyChainLockOutcome`].
    ///
    /// Field semantics:
    ///
    /// - `locked_transactions` is populated when records were promoted.
    ///   Accounts with no net-new promotions are omitted. Empty when no
    ///   record was `InBlock` at a height `<= chain_lock.block_height`.
    /// - `metadata_advanced` is `true` when the wallet's
    ///   `last_applied_chain_lock` strictly advanced (or moved from
    ///   `None` to `Some`) as a result of this call. The manager (in
    ///   `key-wallet-manager`) emits one
    ///   `WalletEvent::ChainLockProcessed` per wallet when this is
    ///   `true`, regardless of whether `locked_transactions` is empty —
    ///   a chainlock that lands above a wallet's currently recorded
    ///   history still establishes the finality boundary for future
    ///   blocks that arrive in that range via the late-block path in
    ///   block processing, and durable consumers must persist the new
    ///   `last_applied_chain_lock` to benefit from that boundary across
    ///   restarts.
    ///
    /// Under the default `keep-finalized-transactions=OFF` feature the
    /// promoted records are dropped and only their txids are retained —
    /// the txids are still surfaced in `locked_transactions` so the
    /// caller can emit the `ChainLockProcessed` event before the
    /// records disappear.
    fn apply_chain_lock(&mut self, _chain_lock: ChainLock) -> ApplyChainLockOutcome {
        ApplyChainLockOutcome::default()
    }

    fn note_chain_lock_height(&mut self, _height: CoreBlockHeight) {}

    /// Update chain state and process any matured transactions
    /// This should be called when the chain tip advances to a new height
    fn update_last_processed_height(&mut self, current_height: u32);

    /// Record that the durable wallet sync checkpoint has advanced to
    /// `current_height`. A stored locator is cleared: it names a lower block.
    fn update_synced_height(&mut self, current_height: u32);

    /// Drop what the wallet recorded from blocks above `height`, as if they were
    /// never processed: their transactions, the UTXOs they created, the spends
    /// observed in them, and the sync heights past `height`. The coins those
    /// transactions spent are unspent again. Used when a fork replaces the chain
    /// above `height`.
    ///
    /// Fails with [`Error::TruncateBelowChainLock`] and changes nothing when
    /// `height` is below [`Self::finality_floor`], the refusal floor, which is
    /// at or above the applied ChainLock: blocks up to it are final, and a
    /// truncation could not undo them.
    fn truncate_above(&mut self, height: CoreBlockHeight) -> Result<Truncation, Error>;

    /// Drop the wallet's mined state and scan again from birth. For a rewind
    /// at client start below [`Self::open_reset_floor`], which
    /// [`Self::truncate_above`] may not be able to undo.
    ///
    /// Every record with a height goes, with what it created, and so do the
    /// finalized txids, the observed spends, the applied ChainLock, the stored
    /// locator and the finality floor, and any output kept for a claim whose
    /// funding record is gone. Records with no height stay, as a truncation
    /// keeps them: their contexts, UTXOs, the spent marks on their inputs,
    /// their unsettled spends and claim state, and their InstantSend locks. An
    /// InstantSend-locked record from a block stays as unconfirmed.
    /// `synced_height` and `last_processed_height` go back to
    /// `birth_height - 1`. Accounts, keys, address pools and spent-output
    /// claims stay.
    ///
    /// The returned [`Truncation`] names every dropped txid, finalized ones
    /// included, the kept records moved back to the mempool, and the coins
    /// unspent again. The default refuses with [`Error::InvalidState`].
    fn rewind_to_birth(&mut self) -> Result<Truncation, Error> {
        Err(Error::InvalidState("rewind to birth is not supported".into()))
    }

    /// Records whose coinbase maturity threshold lies in
    /// `(old_height, new_height]`, i.e. coinbase records that just matured
    /// during the height advance from `old_height` to `new_height`.
    ///
    /// Returns clones of the matured records so the caller can include them
    /// in atomic events without mutating wallet state.
    fn matured_coinbase_records(
        &self,
        old_height: CoreBlockHeight,
        new_height: CoreBlockHeight,
    ) -> Vec<TransactionRecord>;

    /// Mark UTXOs for a transaction as InstantSend-locked across all accounts
    /// and update the corresponding transaction record context.
    /// Returns `true` if any UTXO was newly marked.
    /// Apply an InstantSend lock: mark the transaction's UTXOs, rewrite its
    /// record context, and drop any competing spend the lock now settles.
    ///
    /// Returns whether wallet state changed in any of those ways — callers
    /// use it to refresh balances and to decide whether to emit
    /// `TransactionInstantLocked`. An outgoing transaction can own no UTXOs
    /// of ours and still change state by rewriting its context or by the
    /// sweep removing a loser, so this is broader than "a UTXO was marked".
    fn mark_instant_send_utxos(&mut self, txid: &Txid, lock: &InstantLock) -> bool;

    fn unrecorded_spend_heights(&self, tx: &Transaction) -> BTreeSet<CoreBlockHeight>;
}

/// Default implementation for ManagedWalletInfo
impl WalletInfoInterface for ManagedWalletInfo {
    fn from_wallet(wallet: &Wallet, birth_height: CoreBlockHeight) -> Self {
        Self::from_wallet(wallet, birth_height)
    }

    fn from_wallet_with_name(wallet: &Wallet, name: String, birth_height: CoreBlockHeight) -> Self {
        Self::from_wallet_with_name(wallet, name, birth_height)
    }

    fn network(&self) -> Network {
        self.network
    }

    fn wallet_id(&self) -> [u8; 32] {
        self.wallet_id
    }

    fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    fn set_name(&mut self, name: String) {
        self.name = Some(name);
    }

    fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    fn set_description(&mut self, description: Option<String>) {
        self.description = description;
    }

    fn birth_height(&self) -> CoreBlockHeight {
        self.metadata.birth_height
    }

    fn last_processed_height(&self) -> CoreBlockHeight {
        self.metadata.last_processed_height
    }

    fn synced_height(&self) -> CoreBlockHeight {
        self.metadata.synced_height
    }

    fn synced_locator(&self) -> &[BlockHash] {
        &self.metadata.synced_locator
    }

    fn finality_floor(&self) -> CoreBlockHeight {
        self.metadata.finality_floor.unwrap_or_else(|| self.applied_chain_lock_height())
    }

    fn open_reset_floor(&self) -> CoreBlockHeight {
        match self.metadata.finality_floor {
            Some(floor) => floor.max(self.metadata.inherited_synced_height.unwrap_or(0)),
            None => self.metadata.synced_height.max(self.applied_chain_lock_height()),
        }
    }

    fn account_generation(&self) -> u64 {
        self.account_generation
    }

    fn last_applied_chain_lock(&self) -> Option<&ChainLock> {
        self.metadata.last_applied_chain_lock.as_ref()
    }

    fn apply_chain_lock(&mut self, chain_lock: ChainLock) -> ApplyChainLockOutcome {
        let cl_height = chain_lock.block_height;
        let mut locked_transactions: BTreeMap<AccountType, Vec<Txid>> = BTreeMap::new();

        // Promote across every account: funds-bearing (Standard,
        // CoinJoin, DashPay) and keys-only (identity, asset-lock,
        // provider, platform-payment). Keys-only accounts hold
        // transactions such as identity registrations and asset locks
        // that under the default `keep-finalized-transactions=false`
        // feature must be dropped to bound memory once chainlocked,
        // exactly like funds-account txs.
        for account in self.accounts.all_accounts_mut() {
            let (account_type, finalized_txids) = match account {
                ManagedAccountRefMut::Funds(funds) => (
                    funds.managed_account_type().to_account_type(),
                    funds.apply_chain_lock(cl_height),
                ),
                ManagedAccountRefMut::Keys(keys) => (
                    keys.managed_account_type().to_account_type(),
                    keys.apply_chain_lock(cl_height),
                ),
            };
            if !finalized_txids.is_empty() {
                locked_transactions.insert(account_type, finalized_txids);
            }
        }

        let advance = self
            .metadata
            .last_applied_chain_lock
            .as_ref()
            .is_none_or(|existing| cl_height > existing.block_height);
        if advance {
            self.metadata.last_applied_chain_lock = Some(chain_lock);
        }
        // The promotion above settled spends and dropped finalized records
        // up to the lock.
        self.raise_finality_floor(cl_height);

        // Evict observed-spent entries the promotion above just made final.
        // Must run after both the per-account promotion and the metadata
        // advance, so the finality boundary reflects this chainlock.
        self.prune_finalized_observed_spends();

        ApplyChainLockOutcome {
            locked_transactions,
            metadata_advanced: advance,
        }
    }

    fn note_chain_lock_height(&mut self, height: CoreBlockHeight) {
        if self.noted_chain_lock_height.is_none_or(|noted| height > noted) {
            self.noted_chain_lock_height = Some(height);
            self.prune_finalized_observed_spends();
        }
    }

    fn update_last_synced(&mut self, timestamp: u64) {
        self.metadata.last_synced = Some(timestamp);
    }

    fn monitored_addresses(&self) -> Vec<DashAddress> {
        let mut addresses = Vec::new();
        for account in self.accounts.all_accounts() {
            addresses.extend(account.all_addresses());
        }
        addresses
    }

    fn monitored_script_pubkeys(&self) -> Vec<ScriptBuf> {
        let mut scripts = Vec::new();
        for account in self.accounts.all_accounts() {
            scripts.extend(account.all_script_pubkeys());
        }
        scripts
    }

    fn monitored_filter_elements(&self) -> Vec<Vec<u8>> {
        let mut elements = Vec::new();
        for account in self.accounts.all_accounts() {
            if matches!(
                account.managed_account_type(),
                ManagedAccountType::ProviderOwnerKeys { .. }
                    | ManagedAccountType::ProviderVotingKeys { .. }
            ) {
                // Extract the bare 20-byte `hash160` a peer inserted into the
                // compact filter, matching the byte order the BIP37 bloom path
                // uses in `dash-spv`'s `address_payload_bytes`. Provider
                // owner/voting keys are P2PKH, so this is the pubkey hash.
                elements.extend(account.all_addresses().iter().filter_map(|a| match a.payload() {
                    Payload::PubkeyHash(hash) => Some(<[u8; 20]>::from(*hash).to_vec()),
                    Payload::ScriptHash(hash) => Some(<[u8; 20]>::from(*hash).to_vec()),
                    _ => None,
                }));
            }
        }
        // Dash Core inserts a `ProRegTx`'s `collateralOutpoint` into the block's
        // compact filter serialized the consensus way — 32-byte txid followed by
        // the 4-byte little-endian vout, 36 bytes total (see
        // `ExtractSpecialTxFilterElements`). A wallet that owns the collateral
        // output but not the masternode's owner/voting keys would otherwise never
        // match that `ProRegTx` on the scriptPubKey path, so watch each UTXO's
        // outpoint directly.
        //
        // This is gated on the wallet holding provider accounts because the
        // element is only ever useful to a masternode owner: it discovers a
        // `ProRegTx` that *references* one of the wallet's UTXOs as collateral.
        // The common paths are already covered without it — an owner-created
        // `ProRegTx` is matched by its fee input's script, and a key-holding
        // owner by the owner/voting hashes above — so the collateral element
        // only adds the narrow case where the wallet owns the collateral but
        // holds neither the keys nor the funding inputs. A funding-only wallet
        // can never hit that case, so it skips these elements rather than pay
        // the per-UTXO false-positive cost on every compact-filter query. Within
        // a provider wallet every UTXO is watched (not just collateral-sized
        // ones) to avoid hardcoding network-specific collateral amounts.
        if self.accounts.has_provider_accounts() {
            for utxo in self.utxos() {
                elements.push(dashcore::consensus::encode::serialize(&utxo.outpoint));
            }
        }
        elements
    }

    fn utxos(&self) -> BTreeSet<&Utxo> {
        let mut utxos = BTreeSet::new();
        for account in self.accounts.all_funding_accounts() {
            utxos.extend(account.utxos.values());
        }
        utxos
    }
    fn get_spendable_utxos(&self) -> BTreeSet<&Utxo> {
        self.utxos()
            .into_iter()
            .filter(|utxo| utxo.is_spendable(self.last_processed_height()))
            .collect()
    }

    fn balance(&self) -> WalletCoreBalance {
        self.balance
    }

    fn update_balance(&mut self) {
        // The locked bucket is read from each coin's lock flag, which follows
        // the wallet's lock set; bring every flag up to date first.
        self.refresh_all_lock_flags();

        // Only funds-bearing accounts contribute to the wallet balance.
        let mut balance = WalletCoreBalance::default();
        let last_processed_height = self.last_processed_height();
        for funds in self.accounts.all_funding_accounts_mut() {
            funds.update_balance(last_processed_height);
            balance += funds.balance;
        }
        self.balance = balance;
    }

    fn transaction_history(&self) -> Vec<&TransactionRecord> {
        let mut transactions = Vec::new();
        for account in self.accounts.all_accounts() {
            transactions.extend(account.transactions().values());
        }
        transactions
    }

    fn accounts_mut(&mut self) -> &mut ManagedAccountCollection {
        &mut self.accounts
    }

    fn accounts(&self) -> &ManagedAccountCollection {
        &self.accounts
    }

    fn immature_transactions(&self) -> Vec<Transaction> {
        // Coinbase UTXOs only live on funds-bearing accounts.
        let mut immature_txids: BTreeSet<Txid> = BTreeSet::new();
        for account in self.accounts.all_funding_accounts() {
            for utxo in account.utxos.values() {
                if utxo.is_coinbase && !utxo.is_mature(self.last_processed_height()) {
                    immature_txids.insert(utxo.outpoint.txid);
                }
            }
        }

        // Look up the matching transaction records on the same funds accounts.
        let mut transactions = Vec::new();
        for account in self.accounts.all_funding_accounts() {
            for (txid, record) in account.transactions() {
                if immature_txids.contains(txid) {
                    transactions.push(record.transaction.clone());
                }
            }
        }
        transactions
    }

    fn update_last_processed_height(&mut self, current_height: u32) {
        self.metadata.last_processed_height = current_height;
        // Update cached balance
        self.update_balance();
    }

    fn update_synced_height(&mut self, current_height: u32) {
        self.keep_unstored_finality_floor();
        if current_height < self.metadata.synced_height {
            self.account_generation += 1;
        }
        self.metadata.synced_height = current_height;
        self.metadata.synced_locator.clear();
        // A newly committed checkpoint can lift the finality boundary when the
        // chainlock was already ahead of the old synced_height.
        self.prune_finalized_observed_spends();
    }

    fn update_synced_checkpoint(&mut self, current_height: u32, locator: Vec<BlockHash>) {
        self.keep_unstored_finality_floor();
        if current_height < self.metadata.synced_height {
            self.account_generation += 1;
        }
        self.metadata.synced_height = current_height;
        self.metadata.synced_locator = locator;
        self.prune_finalized_observed_spends();
    }

    fn truncate_above(&mut self, height: CoreBlockHeight) -> Result<Truncation, Error> {
        let floor = self.finality_floor();
        if height < floor {
            return Err(Error::TruncateBelowChainLock {
                height,
                chain_locked: floor,
            });
        }
        Ok(self.truncate_records_above(height))
    }

    fn rewind_to_birth(&mut self) -> Result<Truncation, Error> {
        let initial_height = self.metadata.birth_height.saturating_sub(1);
        let mut truncation = self.truncate_records_above(initial_height);

        let mut txids: BTreeSet<Txid> = truncation.txids.drain(..).collect();
        for account in self.accounts.all_accounts_mut() {
            match account {
                ManagedAccountRefMut::Funds(funds) => txids.extend(funds.drop_finalized_state()),
                ManagedAccountRefMut::Keys(keys) => txids.extend(keys.clear_finalized()),
            }
        }
        let held: BTreeSet<Txid> = self
            .accounts
            .all_accounts()
            .into_iter()
            .flat_map(|account| account.transactions().keys().copied())
            .collect();
        self.instant_send_locks.retain(|txid| held.contains(txid));
        self.observed_spent_outpoints.clear();
        self.noted_chain_lock_height = None;

        self.metadata.synced_height = initial_height;
        self.metadata.last_processed_height = initial_height;
        self.metadata.last_applied_chain_lock = None;
        self.metadata.synced_locator.clear();
        self.metadata.finality_floor = Some(0);
        self.metadata.inherited_synced_height = None;
        self.update_balance();

        let funding_accounts = self.accounts.all_funding_accounts();
        truncation.restored_outpoints.retain(|outpoint| {
            funding_accounts.iter().any(|funds| funds.utxos.contains_key(outpoint))
        });
        truncation.txids = txids.into_iter().collect();
        Ok(truncation)
    }

    fn matured_coinbase_records(
        &self,
        old_height: CoreBlockHeight,
        new_height: CoreBlockHeight,
    ) -> Vec<TransactionRecord> {
        if new_height <= old_height {
            return Vec::new();
        }
        // Coinbase records only land on funds-bearing accounts.
        let mut matured = Vec::new();
        for account in self.accounts.all_funding_accounts() {
            for record in account.transactions().values() {
                if !record.transaction.is_coin_base() {
                    continue;
                }
                let Some(record_height) = record.height() else {
                    continue;
                };
                let maturity_height = record_height.saturating_add(100);
                if maturity_height > old_height && maturity_height <= new_height {
                    matured.push(record.clone());
                }
            }
        }
        matured
    }

    fn mark_instant_send_utxos(&mut self, txid: &Txid, lock: &InstantLock) -> bool {
        if !self.instant_send_locks.insert(*txid) {
            return false;
        }
        let mut any_changed = false;
        // Kept for the sweep below: it needs the locked transaction's inputs,
        // and this signature carries only its txid.
        let mut locked_transaction = None;
        for mut account in self.accounts.all_accounts_mut() {
            if account.mark_utxos_instant_send(txid) {
                any_changed = true;
            }
            if let Some(record) = account.transactions_mut().get_mut(txid) {
                if !record.is_confirmed() {
                    record.update_context(TransactionContext::InstantSend(lock.clone()));
                    any_changed = true;
                }
                if locked_transaction.is_none() {
                    locked_transaction = Some(record.transaction.clone());
                }
            }
        }
        // Lock-only callers still settle conflicts when full transaction checking
        // cannot attribute the transaction, including spends with no owned outputs.
        let swept = locked_transaction.is_some_and(|tx| {
            !self.sweep_conflicts(&tx, &TransactionContext::InstantSend(lock.clone())).is_empty()
        });
        if any_changed && !swept {
            // `sweep_conflicts` recomputes on its own when it removes
            // something, so this only covers the marking-only case.
            self.update_balance();
        }
        any_changed || swept
    }

    fn unrecorded_spend_heights(&self, tx: &Transaction) -> BTreeSet<CoreBlockHeight> {
        let txid = tx.txid();
        (0..tx.output.len() as u32)
            .map(|vout| OutPoint::new(txid, vout))
            .filter(|outpoint| {
                self.accounts
                    .all_accounts()
                    .into_iter()
                    .filter_map(|account| account.as_funds())
                    .any(|account| account.spent_before_funded.contains_key(outpoint))
            })
            .filter_map(|outpoint| self.observed_spent_outpoints.get(&outpoint).copied())
            .collect()
    }
}

impl ManagedWalletInfo {
    /// [`WalletInfoInterface::truncate_above`] without its finality floor check.
    fn truncate_records_above(&mut self, height: CoreBlockHeight) -> Truncation {
        let dropped_spends: BTreeSet<OutPoint> = self
            .observed_spent_outpoints
            .iter()
            .filter(|(_, spent_at)| **spent_at > height)
            .map(|(outpoint, _)| *outpoint)
            .collect();
        self.observed_spent_outpoints.retain(|outpoint, _| !dropped_spends.contains(outpoint));

        let mut txids = BTreeSet::new();
        let mut unconfirmed_txids = BTreeSet::new();
        let mut restored_outpoints = Vec::new();
        for account in self.accounts.all_accounts_mut() {
            match account {
                ManagedAccountRefMut::Funds(funds) => {
                    let truncation = funds.truncate_above(
                        height,
                        &dropped_spends,
                        &self.instant_send_locks,
                        &self.spent_claims,
                    );
                    txids.extend(truncation.txids);
                    unconfirmed_txids.extend(truncation.unconfirmed_txids);
                    restored_outpoints.extend(truncation.restored_outpoints);
                }
                ManagedAccountRefMut::Keys(keys) => {
                    keys.transactions_mut().retain(|txid, record| {
                        if record.height().is_none_or(|block| block <= height) {
                            return true;
                        }
                        if self.instant_send_locks.contains(txid) {
                            record.update_context(TransactionContext::Mempool);
                            unconfirmed_txids.insert(*txid);
                            return true;
                        }
                        txids.insert(*txid);
                        false
                    });
                }
            }
        }

        self.keep_unstored_finality_floor();
        if height < self.metadata.synced_height {
            self.account_generation += 1;
            self.metadata.synced_height = height;
        }
        self.metadata.last_processed_height = self.metadata.last_processed_height.min(height);
        self.update_balance();

        restored_outpoints.sort_unstable();
        restored_outpoints.dedup();
        Truncation {
            txids: txids.into_iter().collect(),
            unconfirmed_txids: unconfirmed_txids.into_iter().collect(),
            restored_outpoints,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::TestWalletContext;
    use crate::transaction_checking::BlockInfo;
    use crate::wallet::initialization::WalletAccountCreationOptions;
    use dashcore::BlockHash;

    /// An IS lock for a transaction the wallet already holds as mined must not
    /// overwrite its block context: `InstantSend` carries no `BlockInfo`, so
    /// the record would lose its height, and chainlock promotion — which only
    /// promotes `InBlock` records — would skip it forever (issue #1020).
    #[tokio::test]
    async fn late_instant_lock_leaves_a_mined_record_promotable() {
        let mut ctx = TestWalletContext::new_random();
        let tx = Transaction::dummy(&ctx.receive_address, 0..1, &[100_000]);
        let mined = TransactionContext::InBlock(BlockInfo::new(
            2_000,
            BlockHash::from_byte_array([0x20; 32]),
            1_700_000_000,
        ));
        assert!(ctx.check_transaction(&tx, mined).await.is_relevant);

        let txid = tx.txid();
        let lock = InstantLock {
            txid,
            ..InstantLock::default()
        };

        ctx.managed_wallet.mark_instant_send_utxos(&txid, &lock);

        let record = ctx.transaction(&txid);
        assert!(
            matches!(record.context, TransactionContext::InBlock(_)),
            "a mined record must keep its block context, got {}",
            record.context
        );
        assert_eq!(record.height(), Some(2_000), "the record must keep its height");
        assert!(
            ctx.first_utxo().is_instantlocked,
            "the lock must still flag the transaction's UTXOs"
        );

        let outcome = ctx.managed_wallet.apply_chain_lock(ChainLock::dummy(2_010));
        assert!(
            outcome.locked_transactions.values().any(|txids| txids.contains(&txid)),
            "a chainlock above the record's height must promote it"
        );
    }

    /// The guard must not swallow the case it does not cover: a lock for a
    /// transaction that is still unconfirmed has to apply as before.
    #[tokio::test]
    async fn instant_lock_still_applies_to_an_unconfirmed_record() {
        let (mut ctx, tx) = TestWalletContext::new_random().with_mempool_funding(100_000).await;
        let txid = tx.txid();
        let lock = InstantLock {
            txid,
            ..InstantLock::default()
        };

        assert!(ctx.managed_wallet.mark_instant_send_utxos(&txid, &lock));

        let record = ctx.transaction(&txid);
        assert!(
            matches!(record.context, TransactionContext::InstantSend(_)),
            "an unconfirmed record must take the lock, got {}",
            record.context
        );
    }

    /// A wallet that owns a UTXO must surface that UTXO's outpoint as a bare
    /// filter element, consensus-serialized to the 36-byte form Dash Core
    /// inserts for a `ProRegTx`'s `collateralOutpoint`, so a compact-filter
    /// scan matches a masternode registration against the wallet's collateral
    /// even when the wallet holds none of the masternode's keys.
    #[tokio::test]
    async fn test_watched_utxo_outpoint_is_filter_element() {
        let (ctx, _tx) = TestWalletContext::new_random().with_mempool_funding(200_000).await;
        let outpoint = ctx.first_utxo().outpoint;
        let serialized = dashcore::consensus::encode::serialize(&outpoint);
        assert_eq!(serialized.len(), 36, "outpoint serializes to txid ++ le-vout");

        let elements = ctx.managed_wallet.monitored_filter_elements();
        assert!(
            elements.contains(&serialized),
            "monitored_filter_elements must carry the watched UTXO's serialized outpoint"
        );
    }

    /// A funding-only wallet (no provider accounts) must not surface its UTXO
    /// outpoints as filter elements. The collateral outpoint only helps a
    /// masternode owner discover a `ProRegTx` referencing its collateral, so a
    /// plain payment wallet skips that per-UTXO cost entirely.
    #[tokio::test]
    async fn test_funding_only_wallet_omits_collateral_outpoints() {
        let (ctx, _tx) = TestWalletContext::new_random_with_options(
            WalletAccountCreationOptions::BIP44AccountsOnly([ChildIndex::ZERO].into()),
        )
        .with_mempool_funding(200_000)
        .await;

        // The wallet is funded, so it owns a UTXO...
        let serialized = dashcore::consensus::encode::serialize(&ctx.first_utxo().outpoint);
        assert_eq!(serialized.len(), 36);

        // ...but with no provider accounts it emits no filter elements at all,
        // in particular none of its UTXO outpoints.
        let elements = ctx.managed_wallet.monitored_filter_elements();
        assert!(
            elements.is_empty(),
            "funding-only wallet must not emit collateral outpoint elements"
        );
    }
}
