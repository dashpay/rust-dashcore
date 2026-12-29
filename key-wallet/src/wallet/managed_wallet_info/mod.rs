//! Managed wallet information
//!
//! This module contains the mutable metadata and information about a wallet
//! that is managed separately from the core wallet structure.

pub mod asset_lock_builder;
pub mod coin_selection;
pub mod fee;
pub mod helpers;
pub use helpers::AbandonOutcome;
pub(crate) mod locked_outpoints;
pub use locked_outpoints::masternode_collateral;
pub mod managed_account_operations;
pub mod managed_accounts;
pub mod transaction_builder;
pub mod transaction_building;
pub mod wallet_info_interface;

pub use managed_account_operations::ManagedAccountOperations;

use super::balance::WalletCoreBalance;
use super::metadata::WalletMetadata;
use crate::account::ManagedAccountCollection;
use crate::managed_account::managed_account_trait::ManagedAccountTrait;
use crate::transaction_checking::TransactionContext;
use crate::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use crate::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use crate::ChildIndex;
use crate::{Network, Wallet};
use dashcore::blockdata::transaction::OutPoint;
use dashcore::prelude::CoreBlockHeight;
use dashcore::{Address, Transaction, Txid};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Information about a managed wallet
///
/// This struct contains the mutable metadata and descriptive information
/// about a wallet, kept separate from the core wallet structure to maintain
/// immutability of the wallet itself.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManagedWalletInfo {
    /// Network this wallet info is associated with
    pub network: Network,
    /// Unique wallet ID (SHA256 hash of root public key) - should match the Wallet's wallet_id
    pub wallet_id: [u8; 32],
    /// Wallet name
    pub name: Option<String>,
    /// Wallet description
    pub description: Option<String>,
    /// Wallet metadata
    pub metadata: WalletMetadata,
    /// All managed accounts.
    ///
    /// Prefer the `add_managed_*` methods to add accounts to a live wallet:
    /// they rewind the sync checkpoint so the new account's coins get filter
    /// coverage. Inserting directly here without that rewind can reopen
    /// dashpay/rust-dashcore#649 for the added account.
    pub accounts: ManagedAccountCollection,
    /// Cached wallet core balance - should be updated when accounts change
    pub balance: WalletCoreBalance,
    /// Transactions that have received an InstantSend lock.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) instant_send_locks: HashSet<Txid>,
    /// Outpoints spent by InstantSend-locked transactions that are not mined yet, each
    /// with its spender. An unlocked transaction spending one of them cannot confirm unless
    /// a ChainLocked block overturns the lock.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) instant_locked_spends: BTreeMap<OutPoint, Txid>,
    /// Transactions refused or removed because an InstantSend-locked one beat them, each with
    /// that one. A child shares no input with it, so only the txid of its parent identifies the
    /// child. An entry stays while the lock stands, also after the locked transaction is mined.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) beaten_transactions: BTreeMap<Txid, Txid>,
    /// Outpoints observed spent by transactions seen in a processed block,
    /// mapped to the height of the block that spent them.
    ///
    /// This is the wallet-level, classification-independent record of "this
    /// coin was consumed on-chain" used to keep out-of-order rescan delivery
    /// from resurrecting a spent UTXO (dashpay/rust-dashcore#649). A spend can
    /// be delivered before the transaction that funded the coin it spends, and
    /// it may be routed away from — or fail to match — the account that owns
    /// the coin; recording every block-observed spend here, independent of the
    /// spending transaction's classification, lets the funding-side insert be
    /// reconciled away whichever order the two blocks arrive in.
    ///
    /// Membership is bounded-permanent: an entry is retained until its spend
    /// height is provably final, then evicted by
    /// [`Self::prune_finalized_observed_spends`], or dropped by `truncate_above`
    /// when a fork replaces the block that spent it: the wallet then scans the
    /// new branch from the fork and observes again any spend it still contains.
    /// Only spends seen in a block (`InBlock` / `InChainLockedBlock`) are
    /// recorded; mempool-context spends are never recorded, so an unconfirmed
    /// spend can never wrongly invalidate a coin.
    ///
    /// # Bounded permanence
    ///
    /// An entry `(outpoint, height)` is pruned as final only when `height` is at
    /// or below both `synced_height` and the highest chainlock applied or noted
    /// (`note_chain_lock_height`) — the finality boundary. At that boundary the
    /// spend is chain-locked (it can never be reorged out) and any funding
    /// transaction for the outpoint has been delivered (BIP158 filters have no
    /// false negatives below `synced_height`), so a redelivery finds the coin
    /// already spent, or held in `spent_before_funded`, before it could be
    /// re-inserted. No other removal path may be added without a deliberate
    /// decision.
    ///
    /// Eviction is event-driven (chainlock application, sync-checkpoint commit),
    /// never age- or recency-based: during an out-of-order rescan `synced_height`
    /// is low, so nothing is pruned in exactly the window where #649 ordering
    /// hazards live, and the set self-repopulates on any replay since
    /// `record_observed_spends` runs unconditionally per checked tx. A naive
    /// age/LRU eviction would instead evict the cold entries whose funding tx may
    /// still arrive out of order, reopening #649 for that coin. Steady-state size
    /// is the above-boundary window only — roughly one block's inputs on a
    /// healthy chain. A defensive cap on the deserialized entry count (see the
    /// serde adapter) guards against a corrupted or hostile wallet file forcing
    /// an unbounded allocation on load.
    ///
    /// # Persistence
    ///
    /// The field is serde-serializable so it is preserved wherever a
    /// `ManagedWalletInfo` is serialized. Its real value, though, is
    /// order-independent correctness *within a single continuous processing run*
    /// — which is what the observed #649 symptom needs, since a cold rescan is a
    /// full fresh replay in one process. `#[serde(default)]` keeps snapshots
    /// written before this field existed loadable, seeding an empty set (a
    /// pre-fix wallet gets no retroactive backfill; only spends observed after
    /// the field exists are protected). That default applies only to
    /// self-describing formats (e.g. JSON) that can detect the absent field;
    /// non-self-describing serde formats (bincode-serde, `platform_value::Value`)
    /// cannot default a missing field, so consumers using those need a versioned
    /// migration to load pre-field snapshots.
    #[cfg_attr(feature = "serde", serde(default, with = "observed_spent_outpoints_serde"))]
    pub(crate) observed_spent_outpoints: BTreeMap<OutPoint, CoreBlockHeight>,
    /// Spent outpoints claimed apart from any account's own records, each
    /// with the transaction named as its spender; `None` guards permanently.
    /// Set by [`Self::restore_spent_outpoints`] and consulted for every
    /// account that holds funds. Not serialized: the host restores it after
    /// each load.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) spent_claims: BTreeMap<OutPoint, Option<Txid>>,
    /// Generation counter for the wallet's account set, bumped every time a
    /// core account is added to a live wallet (see
    /// [`Self::rewind_sync_checkpoint_for_new_account`]) and every time
    /// `synced_height` moves down. A scan before a rewind skipped the heights
    /// the rewind reopened, so it must not certify them either. A Platform
    /// payment account does not bump it, because its addresses are not part of
    /// the core block scan.
    ///
    /// Filter-sync layers snapshot this when they scan a range for the wallet
    /// and compare at commit time: a batch scanned under an older generation
    /// must not certify coverage (`synced_height`) for the current account
    /// set, because the added account's scripts were not part of the scan
    /// (dashpay/rust-dashcore#649). A height-only contiguity check cannot
    /// detect this when the account-add rewind lands inside the batch's range
    /// — or moves nothing at all because the checkpoint already sat at the
    /// birth floor.
    ///
    /// In-memory only (`serde(skip)`): the snapshots comparing against it are
    /// in-flight scan state that does not survive a restart either, and a
    /// fresh process restarts both sides at 0.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) account_generation: u64,
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) noted_chain_lock_height: Option<CoreBlockHeight>,
    /// Outpoints the wallet will not spend; see [`Self::locked_outpoints`].
    /// `serde(default)` loads a snapshot written before the field existed
    /// with no locks, in self-describing formats only.
    #[cfg_attr(feature = "serde", serde(default))]
    pub(crate) locked_outpoints: BTreeSet<OutPoint>,
}

/// Serde adapter for [`ManagedWalletInfo::observed_spent_outpoints`] that
/// encodes the map as a sequence of `(OutPoint, height)` pairs rather than as a
/// map.
///
/// This is for format-agnosticism, not a JSON limitation: `OutPoint` serializes
/// to a string in human-readable formats (so it is a fine `serde_json` object
/// key) but to a struct `{ txid, vout }` in non-human-readable / strict-key
/// encoders (bincode's serde layer, `platform_value::Value`), where a struct
/// cannot be a map key. Encoding the map as a sequence of key/value pairs
/// round-trips identically across every serde format.
///
/// Deserialization applies a defensive cap ([`MAX_OBSERVED_SPENT_OUTPOINTS`]):
/// a corrupted or hostile wallet file declaring an absurd number of entries is
/// rejected rather than driving an unbounded allocation.
#[cfg(feature = "serde")]
mod observed_spent_outpoints_serde {
    use super::{BTreeMap, CoreBlockHeight, OutPoint, MAX_OBSERVED_SPENT_OUTPOINTS};
    use core::fmt;
    use serde::de::{Error as _, SeqAccess, Visitor};
    use serde::ser::SerializeSeq;
    use serde::{Deserializer, Serializer};

    pub(super) fn serialize<S>(
        map: &BTreeMap<OutPoint, CoreBlockHeight>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(map.len()))?;
        for entry in map {
            seq.serialize_element(&entry)?;
        }
        seq.end()
    }

    pub(super) fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<OutPoint, CoreBlockHeight>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PairsVisitor;

        impl<'de> Visitor<'de> for PairsVisitor {
            type Value = BTreeMap<OutPoint, CoreBlockHeight>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a sequence of (OutPoint, height) pairs")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                // Stream elements one at a time and cap the count so an
                // oversized declared length cannot force an unbounded
                // allocation before we notice.
                let mut map = BTreeMap::new();
                while let Some((outpoint, height)) =
                    seq.next_element::<(OutPoint, CoreBlockHeight)>()?
                {
                    if map.len() >= MAX_OBSERVED_SPENT_OUTPOINTS {
                        return Err(A::Error::custom(format!(
                            "observed_spent_outpoints exceeds the maximum of {MAX_OBSERVED_SPENT_OUTPOINTS} entries"
                        )));
                    }
                    map.insert(outpoint, height);
                }
                Ok(map)
            }
        }

        deserializer.deserialize_seq(PairsVisitor)
    }
}

/// Defensive upper bound on the number of [`ManagedWalletInfo::observed_spent_outpoints`]
/// entries accepted when deserializing a wallet.
///
/// Chosen far above any plausible legitimate size (matched-block spend activity
/// over a realistic rescan — a busy matched block contributes on the order of
/// 10⁴ inputs, and steady state holds only the above-finality-boundary window)
/// so it only ever rejects a corrupted or hostile wallet file, never a real
/// one. At ~40 bytes per entry this caps the load-time allocation for this
/// field at a few tens of MB.
#[cfg(feature = "serde")]
const MAX_OBSERVED_SPENT_OUTPOINTS: usize = 1_000_000;

/// Upper bound on the number of [`ManagedWalletInfo::instant_locked_spends`] entries, and of
/// [`ManagedWalletInfo::beaten_transactions`]. A wallet meets few conflicts, so only a flood
/// reaches it. Which entries are dropped then does not matter.
pub(crate) const MAX_INSTANT_LOCKED_SPENDS: usize = 100_000;

/// Drop entries of `map` beyond [`MAX_INSTANT_LOCKED_SPENDS`], naming them `what` in the log.
fn drop_excess<K: Ord>(map: &mut BTreeMap<K, Txid>, what: &str) {
    let excess = map.len().saturating_sub(MAX_INSTANT_LOCKED_SPENDS);
    if excess > 0 {
        tracing::warn!(excess, "Too many {what}, forgetting some");
        for _ in 0..excess {
            map.pop_first();
        }
    }
}

impl ManagedWalletInfo {
    /// Create new managed wallet info with network and wallet ID
    pub fn new(network: Network, wallet_id: [u8; 32]) -> Self {
        Self {
            network,
            wallet_id,
            name: None,
            description: None,
            metadata: WalletMetadata::default(),
            accounts: ManagedAccountCollection::new(),
            balance: WalletCoreBalance::default(),
            instant_send_locks: HashSet::new(),
            instant_locked_spends: BTreeMap::new(),
            beaten_transactions: BTreeMap::new(),
            observed_spent_outpoints: BTreeMap::new(),
            spent_claims: BTreeMap::new(),
            account_generation: 0,
            noted_chain_lock_height: None,
            locked_outpoints: BTreeSet::new(),
        }
    }

    /// Create managed wallet info with network, wallet ID and name
    pub fn with_name(network: Network, wallet_id: [u8; 32], name: String) -> Self {
        Self {
            network,
            wallet_id,
            name: Some(name),
            description: None,
            metadata: WalletMetadata::default(),
            accounts: ManagedAccountCollection::new(),
            balance: WalletCoreBalance::default(),
            instant_send_locks: HashSet::new(),
            instant_locked_spends: BTreeMap::new(),
            beaten_transactions: BTreeMap::new(),
            observed_spent_outpoints: BTreeMap::new(),
            spent_claims: BTreeMap::new(),
            account_generation: 0,
            noted_chain_lock_height: None,
            locked_outpoints: BTreeSet::new(),
        }
    }

    /// Create managed wallet info from a Wallet
    /// Create managed wallet info from a Wallet, seeding the sync checkpoint at `birth_height`.
    ///
    /// Sets `birth_height` and seeds both `synced_height` and `last_processed_height` to
    /// `birth_height.saturating_sub(1)` so that the next block to scan is `birth_height`.
    pub fn from_wallet(wallet: &super::super::Wallet, birth_height: CoreBlockHeight) -> Self {
        let initial_height = birth_height.saturating_sub(1);
        Self {
            network: wallet.network,
            wallet_id: wallet.wallet_id,
            name: None,
            description: None,
            metadata: WalletMetadata {
                birth_height,
                synced_height: initial_height,
                last_processed_height: initial_height,
                ..WalletMetadata::default()
            },
            accounts: ManagedAccountCollection::from_account_collection(&wallet.accounts),
            balance: WalletCoreBalance::default(),
            instant_send_locks: HashSet::new(),
            instant_locked_spends: BTreeMap::new(),
            beaten_transactions: BTreeMap::new(),
            observed_spent_outpoints: BTreeMap::new(),
            spent_claims: BTreeMap::new(),
            account_generation: 0,
            noted_chain_lock_height: None,
            locked_outpoints: BTreeSet::new(),
        }
    }

    /// Create managed wallet info from a Wallet with a name, seeding the sync checkpoint
    /// at `birth_height` (see `from_wallet` for details).
    pub fn from_wallet_with_name(
        wallet: &super::super::Wallet,
        name: String,
        birth_height: CoreBlockHeight,
    ) -> Self {
        let mut info = Self::from_wallet(wallet, birth_height);
        info.name = Some(name);
        info
    }

    /// Get the network for this wallet info
    pub fn network(&self) -> Network {
        self.network
    }

    /// Read-only access to the InstantSend lock txid set.
    ///
    /// Exposes `instant_send_locks` (a `pub(crate)` field marked
    /// `serde(skip)`) so external diagnostic surfaces (e.g. the iOS
    /// memory explorer) can list the txids that have received an
    /// IS-lock without bypassing the encapsulation that keeps mutation
    /// inside this crate.
    pub fn instant_send_locks(&self) -> &HashSet<Txid> {
        &self.instant_send_locks
    }

    /// Read-only access to the wallet-level observed-spent outpoint set
    /// (dashpay/rust-dashcore#649), mapping each on-chain-spent outpoint to the
    /// height of the block that spent it. See the field's doc comment for the
    /// invariants; exposed for diagnostics and tests.
    pub fn observed_spent_outpoints(&self) -> &BTreeMap<OutPoint, CoreBlockHeight> {
        &self.observed_spent_outpoints
    }

    /// Guard externally persisted spent outpoints against being credited.
    ///
    /// For a wallet loaded without the transactions that spent its coins.
    /// Each entry is a spent outpoint and, when known, the transaction that
    /// spent it (its claimant). A transaction processed later does not
    /// credit a restored outpoint to any account that holds funds — a
    /// contact's watch-only DashPay account and an account added after this
    /// call included — and the guard survives ChainLock pruning. Outpoints
    /// this wallet does not own are accepted.
    ///
    /// **When to call:** once after each load, since claims are not part of
    /// wallet snapshots — before any transaction funding a restored outpoint
    /// is delivered, or after the host has replayed the records it holds.
    /// The guard only stops a later credit: a restored outpoint already in
    /// `utxos` stays credited and spendable until it leaves `utxos`. Those
    /// outpoints are returned, sorted, and their count is logged at `warn`.
    /// A host that also restores UTXOs calls
    /// [`restore_utxos`](Self::restore_utxos) first, so this call reports any
    /// restored UTXO a claim names.
    ///
    /// **Claimants:** [`sweep_conflicts`](Self::sweep_conflicts) or
    /// [`abandon_transaction`](Self::abandon_transaction) removing the
    /// claimant releases the outpoint. A confirmed or InstantSend-locked
    /// transaction spending the outpoint turns its claim into `None`,
    /// whoever the claimant was, and `None` is never released. Restoring an
    /// outpoint again with a different claimant — `None` against a txid, or
    /// two txids — leaves `None`.
    ///
    /// **Limits:**
    ///
    /// * Only transactions processed by the wallet are guarded:
    ///   `ManagedAccountRefMut::record_transaction` and `confirm_transaction`
    ///   drive one account and credit a restored outpoint.
    /// * [`restore_utxos`](Self::restore_utxos) does not consult claims: it
    ///   credits a restored UTXO a claim names, called before or after this.
    /// * A claim restored once the funding is held as a txid only —
    ///   ChainLocked, without `keep-finalized-transactions` — leaves a later
    ///   spender recorded as if the coin were not the wallet's.
    /// * Later changes to a claim stay in memory: making it permanent is not
    ///   reported, and only a sweep reports a release, in
    ///   `released_outpoints`. Restoring the host's stale rows brings a
    ///   released claim back, or leaves `None` where the claimant differs.
    /// * A claimant the wallet holds no record of is released by
    ///   [`abandon_transaction`](Self::abandon_transaction) only, not by a
    ///   final transaction that beats it on another input.
    /// * A claim does not pass to another transaction: once its claimant is
    ///   removed the outpoint is released even while another live
    ///   transaction spends it, and no claim is made for a live spend that
    ///   only another account recorded. An account that never recorded that
    ///   spend then credits the funding (dashpay/rust-dashcore#1114).
    pub fn restore_spent_outpoints(
        &mut self,
        outpoints: &[(OutPoint, Option<Txid>)],
    ) -> Vec<OutPoint> {
        for (outpoint, claimant) in outpoints {
            let held = self.spent_claims.entry(*outpoint).or_insert(*claimant);
            if held != claimant {
                *held = None;
            }
        }
        let mut still_held = BTreeSet::new();
        for mut account in self.accounts.all_accounts_mut() {
            let Some(funds) = account.as_funds_mut() else {
                continue;
            };
            for (outpoint, _) in outpoints {
                if funds.utxos.contains_key(outpoint) {
                    still_held.insert(*outpoint);
                }
                funds.keep_recorded_output_for_claim(outpoint);
            }
        }
        if !still_held.is_empty() {
            tracing::warn!(
                count = still_held.len(),
                "Restored spent outpoints are still held as UTXOs and stay credited and spendable; \
                 a claim guards an outpoint only once it has left the UTXO set"
            );
        }
        still_held.into_iter().collect()
    }

    /// Restore `utxos` the host stored, each into the funds account whose
    /// address pools hold its script, and return the ones no account holds.
    ///
    /// Call it when restoring wallet state, before sync resumes: the pools
    /// may grow, and blocks already processed are not scanned again for the
    /// newly derived addresses. Mark the addresses the host stored as used
    /// first: only used addresses extend the reach. Call it before
    /// [`restore_spent_outpoints`](Self::restore_spent_outpoints), which then
    /// reports any restored UTXO a claim names.
    ///
    /// Addresses are found the way a rescan finds them: each pool is extended
    /// to its own `gap_limit` past its highest used address, the address of
    /// each UTXO is marked used in every account that holds it, and this
    /// repeats until no pool grows. Each UTXO then goes to the first account
    /// that holds its script, trying the wallet's own accounts before DashPay
    /// contact accounts, so for a script both hold the UTXO goes to the
    /// wallet's account. A UTXO beyond that reach comes back unmatched rather
    /// than placed in another account. Only processing its funding
    /// transaction credits it then, and sync resumes at `synced_height + 1`,
    /// so one at or below `synced_height` is credited only if the host
    /// rewinds `synced_height` below its height. Accounts without a public
    /// key source match only the addresses they already hold.
    ///
    /// A restored outpoint that another funds account already holds is taken
    /// out of that account. The owning account then takes the UTXO in the same
    /// way as when it processes the funding transaction, except that claims
    /// are not consulted. The restored UTXO
    /// keeps the InstantSend lock and trust of any copy it replaces or takes
    /// out. Its coin lock follows the wallet's lock set
    /// ([`locked_outpoints`](Self::locked_outpoints)), whatever flag it or
    /// those copies carry. A matched outpoint the
    /// wallet already saw spent is neither credited nor returned: one the
    /// owning account recorded spending is held under that spend, so a fork
    /// dropping the spend gives it back, and one spent in a processed block
    /// ([`observed_spent_outpoints`](Self::observed_spent_outpoints), or held
    /// as spent before it was funded) is held as spent before funded. A
    /// spent-output claim does not hold a restored UTXO back; a credited
    /// UTXO is no longer kept aside for one.
    ///
    /// Every pool is extended before any UTXO is inserted, so an `Err` from
    /// address derivation leaves the UTXO sets as they were; the addresses
    /// derived and marked used by then stay. The balance is not recomputed:
    /// the next [`update_balance`](WalletInfoInterface::update_balance) or
    /// processed transaction reflects the restored UTXOs.
    pub fn restore_utxos(
        &mut self,
        wallet: &Wallet,
        utxos: impl IntoIterator<Item = Utxo>,
    ) -> crate::error::Result<Vec<Utxo>> {
        let utxos: Vec<Utxo> = utxos.into_iter().collect();
        let network = self.network;
        let mut accounts = funds_accounts_wallet_first(&mut self.accounts);
        // Each UTXO's owner is the index in `accounts` of the first account
        // holding its script. Every pass matches all UTXOs again after the
        // pools grew, so an account tried earlier claims a UTXO once its pool
        // reaches it.
        let owners = loop {
            let owners: Vec<Option<usize>> = utxos
                .iter()
                .map(|utxo| {
                    let script = &utxo.txout.script_pubkey;
                    let address = Address::from_script(script, network).ok();
                    let mut owner = None;
                    for (index, account) in accounts.iter_mut().enumerate() {
                        if account.contains_script_pub_key(script) {
                            if let Some(address) = &address {
                                account.mark_address_used(address);
                            }
                            owner.get_or_insert(index);
                        }
                    }
                    owner
                })
                .collect();
            if !extend_pools(wallet, &mut accounts)? {
                break owners;
            }
        };
        let mut unmatched = Vec::new();
        let mut matched = Vec::new();
        for (utxo, owner) in utxos.into_iter().zip(owners) {
            let Some(owner) = owner else {
                unmatched.push(utxo);
                continue;
            };
            let outpoint = utxo.outpoint;
            matched.push(outpoint);
            let mut copies = Vec::new();
            for (index, account) in accounts.iter_mut().enumerate() {
                if index != owner {
                    if let Some(copy) = account.utxos.remove(&outpoint) {
                        copies.push(copy);
                    }
                }
            }
            let account = &mut accounts[owner];
            account.take_in_output(utxo, copies, &self.observed_spent_outpoints, None, |_| {});
        }
        self.refresh_lock_flags(matched);
        Ok(unmatched)
    }

    /// Record every outpoint `tx` spends into [`Self::observed_spent_outpoints`]
    /// at `height`. Insert-only bookkeeping — it never touches account UTXO sets,
    /// so it is safe to call before `record_transaction` builds a spend's
    /// `input_details` from the still-present funding UTXO.
    ///
    /// A coinbase spends nothing real (its single input is the null prevout), so
    /// it is skipped. Call this only for block-context transactions
    /// (`InBlock` / `InChainLockedBlock`); mempool spends must never be recorded
    /// (see the field doc — an unconfirmed spend may never be mined).
    pub(crate) fn record_observed_spends(&mut self, tx: &Transaction, height: CoreBlockHeight) {
        if tx.is_coin_base() {
            return;
        }
        for input in &tx.input {
            self.observed_spent_outpoints.insert(input.previous_output, height);
        }
    }

    /// Remember the inputs of `tx`, an InstantSend-locked transaction that is not mined.
    pub(crate) fn note_instant_locked_spends(&mut self, tx: &Transaction) {
        let txid = tx.txid();
        for input in &tx.input {
            self.instant_locked_spends.insert(input.previous_output, txid);
        }
        drop_excess(&mut self.instant_locked_spends, "InstantSend-locked spends");
    }

    /// Remember that the InstantSend-locked `winner` beat the transactions `txids`.
    pub(crate) fn note_beaten_transactions(&mut self, txids: &[Txid], winner: Txid) {
        self.beaten_transactions.extend(txids.iter().map(|txid| (*txid, winner)));
        drop_excess(&mut self.beaten_transactions, "beaten transactions");
    }

    /// Forget the locked spends that the final transaction `tx` settled: its own once it is
    /// mined, and those of a transaction that lost its lock. That one is in `swept`, a ChainLocked
    /// `tx` spends its input, or it beat `tx` before `tx` became final.
    pub(crate) fn settle_instant_locked_spends(
        &mut self,
        tx: &Transaction,
        context: &TransactionContext,
        swept: &[Txid],
    ) {
        if self.instant_locked_spends.is_empty() && self.beaten_transactions.is_empty() {
            return;
        }
        let mut lost: BTreeSet<Txid> = swept.iter().copied().collect();
        if context.confirmed() || context.is_instant_send() {
            let txid = tx.txid();
            lost.extend(self.beaten_transactions.get(&txid));
            for outpoint in tx.input.iter().map(|input| input.previous_output) {
                let Some(spender) = self.instant_locked_spends.get(&outpoint).copied() else {
                    continue;
                };
                if spender != txid && context.is_chain_locked() {
                    lost.insert(spender);
                } else if spender == txid && context.confirmed() {
                    self.instant_locked_spends.remove(&outpoint);
                }
            }
        }
        self.forget_instant_locked_spends(&lost);
    }

    /// Forget the locked spends of `spenders` and the transactions they beat.
    fn forget_instant_locked_spends(&mut self, spenders: &BTreeSet<Txid>) {
        if !spenders.is_empty() {
            self.instant_locked_spends.retain(|_, spender| !spenders.contains(spender));
            self.beaten_transactions.retain(|_, winner| !spenders.contains(winner));
        }
    }

    /// Returns the InstantSend-locked transaction, other than `tx` itself, that spends an
    /// input of `tx`, or beat `tx` or an ancestor of it before. The caller passes the `txid` of
    /// `tx`, because computing it hashes `tx`.
    pub(crate) fn instant_locked_conflict(&self, tx: &Transaction, txid: Txid) -> Option<Txid> {
        tx.input
            .iter()
            .filter_map(|input| self.instant_locked_spends.get(&input.previous_output))
            .find(|spender| **spender != txid)
            .or_else(|| self.beaten_transactions.get(&txid))
            .or_else(|| {
                tx.input
                    .iter()
                    .find_map(|input| self.beaten_transactions.get(&input.previous_output.txid))
            })
            .copied()
    }

    /// Evict [`Self::observed_spent_outpoints`] entries at or below the finality
    /// boundary: `synced_height`, capped by the highest chainlock applied or noted.
    /// Forgets the InstantSend-locked spends that a block up to that chainlock overturned.
    ///
    /// An entry `(outpoint, height)` with `height <= boundary` is safe to
    /// forget: the spend at that height is chain-locked (never reorged out) and
    /// any funding transaction for the outpoint has been delivered, so no
    /// redelivery path can re-insert the coin for good
    /// (dashpay/rust-dashcore#649). A finalized funding transaction can still
    /// be credited with an output paying an address derived since; the
    /// re-delivery of its finalized spender marks it spent again.
    /// No-op until a chainlock has been applied or noted — without a finality
    /// boundary nothing can be proven final.
    ///
    /// Called on chainlock application or noting and on sync-checkpoint commit;
    /// not age- or recency-based.
    pub(crate) fn prune_finalized_observed_spends(&mut self) {
        let applied = self.metadata.last_applied_chain_lock.as_ref().map(|cl| cl.block_height);
        let Some(final_height) = applied.max(self.noted_chain_lock_height) else {
            return;
        };
        // A mined transaction's own locked spends are gone, so one left on an outpoint spent
        // at a final height lost to the block that spent it.
        let overturned = self
            .instant_locked_spends
            .iter()
            .filter(|(outpoint, _)| {
                self.observed_spent_outpoints
                    .get(outpoint)
                    .is_some_and(|spent| *spent <= final_height)
            })
            .map(|(_, spender)| *spender)
            .collect();
        self.forget_instant_locked_spends(&overturned);
        let boundary = final_height.min(self.metadata.synced_height);
        self.observed_spent_outpoints.retain(|_, height| *height > boundary);
    }

    /// Invalidate the wallet's sync certificate when an account is added.
    ///
    /// `synced_height` certifies "every filter at or below this height was
    /// matched against the wallet's scripts" — but only for the account set that
    /// existed while those filters were scanned. A newly added account has had no
    /// filter coverage, so the certificate no longer holds for the current
    /// account set, and [`Self::prune_finalized_observed_spends`] must not
    /// consume it (dashpay/rust-dashcore#649). Rewinding `synced_height` to just
    /// below wallet birth collapses the prune boundary and makes the sync layer
    /// detect the wallet as behind and backfill from birth (the dash-spv filter
    /// tick). A wallet still in initial sync (`synced_height` already at or below
    /// the floor) is left untouched; `birth_height == 0` saturates safely.
    ///
    /// `last_processed_height` and `last_applied_chain_lock` are intentionally
    /// left as-is: they are chain facts, not coverage facts, and keeping the
    /// chainlock is what lets the backfilled history arrive born-chainlocked.
    fn rewind_sync_checkpoint_for_new_account(&mut self) {
        let floor = self.metadata.birth_height.saturating_sub(1);
        self.metadata.synced_height = self.metadata.synced_height.min(floor);
        // Bump unconditionally — even when the checkpoint was already at or
        // below the floor and did not move. An in-flight filter scan snapshot
        // taken before this add did not include the new account's scripts, and
        // the generation mismatch is the only signal a commit-time check has
        // when the rewind is height-invisible (dashpay/rust-dashcore#649).
        self.account_generation += 1;
    }

    /// Current generation of the wallet's account set; see the
    /// [`Self::account_generation`] field doc. Bumped on every core account add
    /// and every rewind of `synced_height`.
    pub fn account_generation(&self) -> u64 {
        self.account_generation
    }

    pub fn next_change_address(
        &mut self,
        wallet: &Wallet,
        account_index: ChildIndex,
        account_type_pref: AccountTypePreference,
        mark_as_used: bool,
    ) -> Option<Address> {
        let collection = self.accounts_mut();

        let address = match account_type_pref {
            AccountTypePreference::BIP44 => {
                let managed_account = collection.standard_bip44_accounts.get_mut(&account_index)?;
                let wallet_account = wallet.get_bip44_account(account_index)?;

                let address =
                    managed_account.next_change_address(Some(&wallet_account.account_xpub)).ok();

                if let (Some(address), true) = (&address, mark_as_used) {
                    managed_account.mark_address_used(address);
                }

                address
            }
            AccountTypePreference::BIP32 => {
                let managed_account = collection.standard_bip32_accounts.get_mut(&account_index)?;
                let wallet_account = wallet.get_bip32_account(account_index)?;

                let address =
                    managed_account.next_change_address(Some(&wallet_account.account_xpub)).ok();

                if let (Some(address), true) = (&address, mark_as_used) {
                    managed_account.mark_address_used(address);
                }

                address
            }
            AccountTypePreference::CoinJoin => {
                debug_assert!(false, "CoinJoin accounts are spend-only in our current use cases");
                None
            }
            // DIP-15 contact accounts have a single address pool and no
            // internal (change) branch, so they can never supply change.
            AccountTypePreference::DashpayFriendshipReceivingFunds {
                ..
            }
            | AccountTypePreference::DashpayIdentityReceivingFunds {
                ..
            }
            | AccountTypePreference::AllDashpayReceivingFunds => None,
        };

        address
    }

    pub fn next_receive_address(
        &mut self,
        wallet: &Wallet,
        account_index: ChildIndex,
        account_type_pref: AccountTypePreference,
        mark_as_used: bool,
    ) -> Option<Address> {
        let collection = self.accounts_mut();

        let address = match account_type_pref {
            AccountTypePreference::BIP44 => {
                let managed_account = collection.standard_bip44_accounts.get_mut(&account_index)?;
                let wallet_account = wallet.get_bip44_account(account_index)?;

                let address =
                    managed_account.next_receive_address(Some(&wallet_account.account_xpub)).ok();

                if let (Some(address), true) = (&address, mark_as_used) {
                    managed_account.mark_address_used(address);
                }

                address
            }
            AccountTypePreference::BIP32 => {
                let managed_account = collection.standard_bip32_accounts.get_mut(&account_index)?;
                let wallet_account = wallet.get_bip32_account(account_index)?;

                let address =
                    managed_account.next_receive_address(Some(&wallet_account.account_xpub)).ok();

                if let (Some(address), true) = (&address, mark_as_used) {
                    managed_account.mark_address_used(address);
                }

                address
            }
            AccountTypePreference::CoinJoin => {
                debug_assert!(false, "CoinJoin accounts are spend-only in our current use cases");
                None
            }
            // Addresses of a DIP-15 contact account are handed out through the
            // contact flow that knows the identity pair, not through this
            // index-addressed helper.
            AccountTypePreference::DashpayFriendshipReceivingFunds {
                ..
            }
            | AccountTypePreference::DashpayIdentityReceivingFunds {
                ..
            }
            | AccountTypePreference::AllDashpayReceivingFunds => None,
        };

        address
    }

    /// Derive both pools of every CoinJoin account up to and including `last_index`.
    ///
    /// Call it on fresh wallet state, before the first sync from birth: blocks
    /// already processed are not scanned again for the new addresses.
    pub fn extend_coinjoin_pools(
        &mut self,
        wallet: &Wallet,
        last_index: u32,
    ) -> crate::error::Result<()> {
        for (index, account) in self.accounts.coinjoin_accounts.iter_mut() {
            let key_source = wallet.key_source_for_account(crate::AccountType::CoinJoin {
                index: *index,
            });

            for pool in account.managed_account_type_mut().address_pools_mut() {
                pool.generate_up_to(last_index, &key_source)?;
            }
        }

        Ok(())
    }
}

/// Extend every pool of `accounts` that has a public key source to its gap
/// limit. Returns whether any pool grew.
fn extend_pools(
    wallet: &Wallet,
    accounts: &mut [&mut crate::managed_account::ManagedCoreFundsAccount],
) -> crate::error::Result<bool> {
    let mut any_grew = false;
    for account in accounts.iter_mut() {
        let key_source =
            wallet.key_source_for_account(account.managed_account_type().to_account_type());
        if matches!(key_source, crate::KeySource::NoKeySource) {
            continue;
        }
        for pool in account.managed_account_type_mut().address_pools_mut() {
            any_grew |= !pool.maintain_gap_limit(&key_source)?.is_empty();
        }
    }
    Ok(any_grew)
}

/// The wallet's own funds accounts, in [`ManagedAccountCollection::all_funding_accounts`]
/// order, then the DashPay contact accounts.
fn funds_accounts_wallet_first(
    accounts: &mut ManagedAccountCollection,
) -> Vec<&mut crate::managed_account::ManagedCoreFundsAccount> {
    let ManagedAccountCollection {
        standard_bip44_accounts,
        standard_bip32_accounts,
        coinjoin_accounts,
        dashpay_receival_accounts,
        dashpay_external_accounts,
        ..
    } = accounts;
    standard_bip44_accounts
        .values_mut()
        .chain(standard_bip32_accounts.values_mut())
        .chain(coinjoin_accounts.values_mut())
        .chain(dashpay_receival_accounts.values_mut())
        .chain(dashpay_external_accounts.values_mut())
        .collect()
}

/// Re-export types from account module for convenience
pub use crate::account::TransactionRecord;
pub use crate::utxo::Utxo;
