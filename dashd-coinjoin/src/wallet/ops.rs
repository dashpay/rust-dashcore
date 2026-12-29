//! [`MixingWallet`] over [`WalletOps`], for the length of one call under the wallet's lock.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use dash_coinjoin::denom::STANDARD_DENOMINATIONS;
use dash_coinjoin::funding::{DenominationTally, FundingFees, Tally};
use dash_coinjoin::manager::{BackupState, CreatedFunding, MixingBalances, MixingWallet};
use dash_coinjoin::pending::{PendingObservations, PendingRecord, PendingWallet, SavedRecord};
use dash_coinjoin::selection::{
    AddressCoin, DenominationCounts, GroupFilter, MixingCoins, WalletCoin, group_by_address,
};
use dash_consensus::primitives::{Tx, TxRef, core_hash_cmp, read_compact_size, write_compact_size};
use dash_dml::specialtx::trivial::{Destination, extract_destination};
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
use dashd_wallet_api::{
    AutoBackup, CoinControl, CoinFilter, CoinType, ExtTable, IsMine, KeyUse, LockState, Pool,
    Recipient, Reserved, Script, SigningData, TxState, WalletError, WalletOps, WalletTx, flags,
};

/// `SIGHASH_ALL`.
const SIGHASH_ALL: i32 = 0x01;
/// `SIGHASH_ALL | SIGHASH_ANYONECANPAY`.
const SIGHASH_ALL_ANYONECANPAY: i32 = 0x81;

const PENDING_TABLE: ExtTable = ExtTable("cj_pending_obs");
/// Core's record name, `DBKeys::COINJOIN_PENDING_OBS`.
const PENDING_KEY: &[u8] = b"cj_pending_obs";

/// Core's `SignTransaction` over the keys the wallet lends.
pub trait MixingSigner {
    /// Signs every input of `tx` that spends an output in `spent`; whether each of them is
    /// complete and verifies.
    fn sign(
        &self,
        tx: &mut Transaction,
        spent: &BTreeMap<OutPoint, TxOut>,
        keys: &SigningData,
        hash_type: i32,
    ) -> bool;
}

/// What a call needs besides the wallet.
#[derive(Clone, Copy)]
pub struct CallContext<'a> {
    pub signer: &'a dyn MixingSigner,
    /// `findCoins`, then `CTxMemPool::isSpent`: unspent in the chain and in the mempool.
    pub is_unspent_on_network: &'a dyn Fn(&OutPoint) -> bool,
}

/// The coins a client locked and the destinations it reserved, by the wallet's token. The client
/// forgets them when it is dropped; the host still releases them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Taken {
    pub(super) locks: BTreeSet<OutPoint>,
    pub(super) destinations: Destinations,
}

/// Script and public key by token.
pub(super) type Destinations = BTreeMap<u64, (Script, Vec<u8>)>;

impl Taken {
    pub fn is_empty(&self) -> bool {
        self.locks.is_empty() && self.destinations.is_empty()
    }
}

/// The wallet of one call. A write the client is not told about refuses the whole call:
/// [`OpsWallet::finish`] then returns the error for the closure of
/// [`Wallet::with`](dashd_wallet_api::Wallet::with).
pub struct OpsWallet<'a> {
    ops: &'a mut dyn WalletOps,
    cx: CallContext<'a>,
    taken: &'a mut Taken,
    refused: Option<WalletError>,
    /// What was taken when the last funding transaction was sent, which no later error undoes.
    committed: Option<Taken>,
    wants_backup: bool,
    /// The last backup gave no error.
    pub(super) has_backup: bool,
}

impl<'a> OpsWallet<'a> {
    pub fn new(ops: &'a mut dyn WalletOps, cx: CallContext<'a>, taken: &'a mut Taken) -> Self {
        Self {
            ops,
            cx,
            taken,
            refused: None,
            committed: None,
            wants_backup: false,
            has_backup: false,
        }
    }

    /// What an error of [`finish`](Self::finish) leaves taken, once the call sent something.
    pub(super) fn committed(&mut self) -> Option<Taken> {
        self.committed.take()
    }

    /// Whether to back the wallet up after the call, or the first write it refused.
    pub fn finish(self) -> Result<bool, WalletError> {
        // A lock that somebody else removed is no longer the client's.
        self.taken.locks.retain(|outpoint| self.ops.is_locked_coin(outpoint));
        self.refused.map_or(Ok(self.wants_backup), Err)
    }

    /// Release the coins [`Taken`] lists, except those of finished sessions: `pending` and the
    /// saved record's.
    pub(super) fn release_coins(&mut self, pending: &PendingObservations) {
        let saved = match self.read_pending() {
            SavedRecord::Found(saved) => saved,
            SavedRecord::Missing | SavedRecord::Unreadable => PendingRecord::new(),
        };
        let locks = self.taken.locks.clone();
        for outpoint in locks {
            if !pending.contains(&outpoint) && !saved.contains_key(&outpoint) {
                self.unlock(&outpoint, false);
            }
        }
    }

    fn require<T>(&mut self, result: Result<T, WalletError>) {
        if let Err(error) = result {
            self.refused.get_or_insert(error);
        }
    }

    fn unlock(&mut self, outpoint: &OutPoint, persist: bool) {
        self.taken.locks.remove(outpoint);
        let unlocked = self.ops.unlock_coin(outpoint, persist);
        self.require(unlocked);
    }

    fn take_destination(&mut self, token: u64) -> Option<Reserved> {
        let (script, pubkey) = self.taken.destinations.remove(&token)?;
        Some(Reserved::new(script, pubkey, token))
    }

    /// `IsFullyMixed` of every unspent coin in one query, which counts the rounds of their common
    /// history once.
    fn fully_mixed(&self) -> BTreeSet<OutPoint> {
        let filter = CoinFilter {
            coin_type: CoinType::OnlyFullyMixed,
            only_safe: false,
            only_spendable: false,
            include_immature_coinbase: true,
            include_locked: true,
            avoid_reuse: false,
            ..CoinFilter::default()
        };
        self.ops.available_coins(&filter).into_iter().map(|coin| coin.outpoint).collect()
    }

    /// `setWalletUTXO` in Core's order, with each transaction once.
    fn unspent(&self) -> Vec<(WalletTx, Vec<u32>)> {
        let mut coins: HashMap<TxHash, Vec<u32>> = HashMap::new();
        self.ops.unspent_outpoints(&mut |tx, vout| coins.entry(tx.txid()).or_default().push(vout));
        let mut coins: Vec<_> = coins
            .into_iter()
            .filter_map(|(txid, mut vouts)| {
                vouts.sort_unstable();
                Some((self.ops.tx(&txid)?, vouts))
            })
            .collect();
        coins.sort_by(|(a, _), (b, _)| {
            core_hash_cmp(a.tx.txid().as_bytes(), b.tx.txid().as_bytes())
        });
        coins
    }

    // Core: wallet/wallet.cpp:808 CWallet::IsWalletUTXOSpendable
    fn is_spendable(&self, tx: &WalletTx) -> bool {
        match self.ops.depth(tx) {
            0 => tx.state == TxState::InMempool,
            depth => depth > 0,
        }
    }

    fn is_available(&self, outpoint: &OutPoint) -> bool {
        !self.ops.is_spent(outpoint) && !self.ops.is_locked_coin(outpoint)
    }

    /// `GetRequiredFeeRate`: the least [`minimum_fee_rate`](dashd_wallet_api::SpendOps) allows.
    fn required_fee_rate(&self) -> i64 {
        let control = CoinControl {
            fee_rate: Some(0),
            ..CoinControl::default()
        };
        self.ops.minimum_fee_rate(&control).0
    }

    /// The wallet's outputs that the inputs of `tx` at `indices` spend, signed for.
    fn sign(
        &mut self,
        tx: &Transaction,
        indices: impl Iterator<Item = usize>,
        hash_type: i32,
    ) -> Option<Transaction> {
        let mut spent = BTreeMap::new();
        for index in indices {
            let outpoint = tx.inputs().get(index)?.prevout();
            spent.insert(outpoint, self.wallet_output(&outpoint)?);
        }
        let scripts: Vec<&[u8]> =
            spent.values().map(|out| out.script_pubkey().as_bytes()).collect();
        let mut signed = tx.clone();
        let mut complete = false;
        self.ops
            .with_signing_data(&scripts, KeyUse::CoinJoin, &mut |keys| {
                complete = self.cx.signer.sign(&mut signed, &spent, keys, hash_type);
            })
            .ok()?;
        complete.then_some(signed)
    }
}

/// The address `script` pays to, as its output script: a pay-to-pubkey output counts for its key's
/// pay-to-pubkey-hash address.
fn destination_script(script: &[u8]) -> Option<Script> {
    Some(match extract_destination(script)? {
        Destination::PubKeyHash(hash) => [&[0x76, 0xa9, 20][..], &hash, &[0x88, 0xac]].concat(),
        Destination::ScriptHash(hash) => [&[0xa9, 20][..], &hash, &[0x87]].concat(),
    })
}

/// `std::map<COutPoint, int64_t>` as Core serializes it.
fn encode_pending(record: &PendingRecord) -> Vec<u8> {
    let mut entries: Vec<_> = record.iter().collect();
    entries.sort_by(|(a, _), (b, _)| {
        core_hash_cmp(a.txid().as_bytes(), b.txid().as_bytes()).then(a.index().cmp(&b.index()))
    });
    let mut out = Vec::with_capacity(9 + entries.len() * PENDING_ENTRY);
    write_compact_size(entries.len() as u64, &mut out);
    for (outpoint, time) in entries {
        out.extend_from_slice(outpoint.txid().as_bytes());
        out.extend_from_slice(&outpoint.index().to_le_bytes());
        out.extend_from_slice(&time.to_le_bytes());
    }
    out
}

/// The size of one entry: a hash, an index and a time.
const PENDING_ENTRY: usize = 32 + 4 + 8;

fn decode_pending(mut bytes: &[u8]) -> Option<PendingRecord> {
    let count = read_compact_size(&mut bytes, true).ok()?;
    let (entries, rest) = bytes.as_chunks::<PENDING_ENTRY>();
    if !rest.is_empty() || u64::try_from(entries.len()).ok()? != count {
        return None;
    }
    entries
        .iter()
        .map(|entry| {
            let (txid, rest) = entry.split_first_chunk::<32>()?;
            let (vout, time) = rest.split_first_chunk::<4>()?;
            let outpoint = OutPoint::new(TxHash::from(*txid), u32::from_le_bytes(*vout));
            Some((outpoint, i64::from_le_bytes(time.try_into().ok()?)))
        })
        .collect()
}

impl PendingWallet for OpsWallet<'_> {
    fn is_locked_coin(&self, outpoint: &OutPoint) -> bool {
        self.ops.is_locked_coin(outpoint)
    }

    fn lock_coin(&mut self, outpoint: &OutPoint) {
        self.taken.locks.insert(*outpoint);
        let locked = self.ops.lock_coin(outpoint, false);
        self.require(locked);
    }

    fn unlock_saved_coin(&mut self, outpoint: &OutPoint) {
        self.unlock(outpoint, true);
    }

    fn is_spent(&self, outpoint: &OutPoint) -> bool {
        self.ops.is_spent(outpoint)
    }

    fn read_pending(&self) -> SavedRecord {
        match self.ops.ext_get(PENDING_TABLE, PENDING_KEY) {
            Ok(None) => SavedRecord::Missing,
            Ok(Some(bytes)) => {
                decode_pending(&bytes).map_or(SavedRecord::Unreadable, SavedRecord::Found)
            }
            Err(_) => SavedRecord::Unreadable,
        }
    }

    // Core: coinjoin/client.cpp:692 PersistPendingObservations
    /// The record without its locks must not be committed, so a lock that cannot be saved after
    /// it refuses the whole call.
    fn write_pending(&mut self, record: &PendingRecord) -> bool {
        if self.ops.ext_put(PENDING_TABLE, PENDING_KEY, &encode_pending(record)).is_err() {
            return false;
        }
        for outpoint in record.keys() {
            if self.ops.is_locked_coin(outpoint) {
                let locked = self.ops.lock_coin(outpoint, true);
                self.require(locked);
            }
        }
        true
    }

    fn is_unspent_on_network(&self, outpoint: &OutPoint) -> bool {
        (self.cx.is_unspent_on_network)(outpoint)
    }
}

impl MixingWallet for OpsWallet<'_> {
    /// The wallet's token of the reserved key.
    type Destination = u64;

    fn is_locked_for_mixing(&self) -> bool {
        self.ops.lock_state() == LockState::Locked
    }

    fn unlock_coin(&mut self, outpoint: &OutPoint) {
        self.unlock(outpoint, false);
    }

    fn balances(&self) -> MixingBalances {
        let balances = self.ops.balances(0, true, false);
        MixingBalances {
            anonymized: balances.coinjoin,
            denominated_trusted: balances.denominated_trusted,
            denominated_untrusted: balances.denominated_untrusted_pending,
        }
    }

    fn coins(&self, kind: MixingCoins, include_unsafe: bool) -> Vec<WalletCoin> {
        let filter = CoinFilter {
            coin_type: match kind {
                MixingCoins::ReadyToMix => CoinType::OnlyReadyToMix,
                MixingCoins::FullyMixed => CoinType::OnlyFullyMixed,
                MixingCoins::Collateral => CoinType::OnlyCoinJoinCollateral,
            },
            only_safe: !include_unsafe,
            ..CoinFilter::default()
        };
        self.ops
            .available_coins(&filter)
            .into_iter()
            .map(|coin| WalletCoin {
                outpoint: coin.outpoint,
                out: TxOut::from_duffs(coin.value, coin.script.into()),
            })
            .collect()
    }

    fn rounds(&self, outpoint: &OutPoint) -> i32 {
        self.ops.coinjoin_rounds(outpoint)
    }

    fn wallet_output(&self, outpoint: &OutPoint) -> Option<TxOut> {
        let tx = self.ops.tx(&outpoint.txid())?;
        tx.tx.raw().outputs().get(usize::try_from(outpoint.index()).ok()?).cloned()
    }

    // Core: wallet/coinjoin.cpp:124 CWallet::SelectCoinsGroupedByAddresses
    fn tallies(&self, filter: GroupFilter) -> Vec<Tally> {
        let mut coins = Vec::new();
        for (tx, _) in self.unspent() {
            if (tx.tx.is_coinbase() && self.ops.blocks_to_maturity(&tx) > 0)
                || !self.ops.is_trusted(&tx)
                || !self.is_spendable(&tx)
            {
                continue;
            }
            // Every output, as Core: a spent or locked one is left out below.
            for (vout, out) in (0u32..).zip(tx.tx.raw().outputs()) {
                let Some(destination) = destination_script(out.script_pubkey().as_bytes()) else {
                    continue;
                };
                let outpoint = OutPoint::new(tx.tx.txid(), vout);
                if self.ops.is_mine(&destination).contains(IsMine::SPENDABLE)
                    && self.is_available(&outpoint)
                {
                    coins.push(AddressCoin {
                        outpoint,
                        value: out.value(),
                        destination,
                    });
                }
            }
        }
        let mixed = OnceCell::new();
        group_by_address(coins, filter, |outpoint| {
            mixed.get_or_init(|| self.fully_mixed()).contains(outpoint)
        })
    }

    // Core: wallet/coinjoin.cpp:242 CWallet::CountInputsWithAmount
    fn denomination_tally(&self) -> DenominationTally {
        let mut tally = DenominationTally::default();
        for (tx, vouts) in self.unspent() {
            if !self.is_spendable(&tx) {
                continue;
            }
            for (_, out) in outputs_at(&tx.tx, &vouts) {
                if let Some(i) = STANDARD_DENOMINATIONS.iter().position(|d| *d == out.value()) {
                    tally[i] += 1;
                }
            }
        }
        tally
    }

    // Core: wallet/coinjoin.cpp:428 CWallet::GetDenominationCounts
    fn denomination_counts(&self) -> DenominationCounts {
        let mut counts = DenominationCounts::default();
        let mixed = OnceCell::new();
        for (tx, vouts) in self.unspent() {
            if self.ops.depth(&tx) < 1 {
                continue;
            }
            for (vout, out) in outputs_at(&tx.tx, &vouts) {
                let outpoint = OutPoint::new(tx.tx.txid(), vout);
                if self.is_available(&outpoint) {
                    counts.add(out.value(), || {
                        mixed.get_or_init(|| self.fully_mixed()).contains(&outpoint)
                    });
                }
            }
        }
        counts
    }

    fn signed_size(&self, outpoints: &[OutPoint]) -> Option<u32> {
        let inputs = outpoints.iter().map(|o| TxIn::new(*o, Vec::new().into(), u32::MAX)).collect();
        let tx = Transaction::new(2, TxType::Spend, inputs, Vec::new(), 0, Vec::new());
        self.ops.max_signed_size(&Arc::new(Tx::new(tx)))
    }

    // Core: coinjoin/util.cpp:120 CTransactionBuilder::CTransactionBuilder
    fn funding_fees(&self) -> FundingFees {
        let limits = self.ops.fee_limits();
        FundingFees {
            rate: self.required_fee_rate().max(self.ops.info().pay_tx_fee),
            discard_rate: limits.discard_rate,
            max_tx_fee: limits.max_tx_fee,
        }
    }

    fn reserve_destination(&mut self, change: bool) -> Option<(u64, Vec<u8>)> {
        let pool = if change {
            Pool::Internal
        } else {
            Pool::External
        };
        let reserved = self.ops.reserve_destination(pool).ok()?;
        let (token, script) = (reserved.token(), reserved.script.clone());
        self.taken.destinations.insert(token, (reserved.script, reserved.pubkey));
        Some((token, script))
    }

    fn keep_destination(&mut self, token: u64) {
        if let Some(reserved) = self.take_destination(token) {
            let kept = self.ops.keep_destination(reserved);
            self.require(kept);
        }
    }

    fn return_destination(&mut self, token: u64) {
        if let Some(reserved) = self.take_destination(token) {
            self.ops.return_destination(reserved);
        }
    }

    // Core: coinjoin/util.cpp:273 CTransactionBuilder::Commit
    fn create_funding(&mut self, tally: &Tally, outputs: &[TxOut]) -> Option<CreatedFunding> {
        let fees = self.funding_fees();
        let recipients: Vec<Recipient> = outputs
            .iter()
            .map(|out| Recipient {
                script: out.script_pubkey().as_bytes().to_vec(),
                amount: out.value(),
                subtract_fee: false,
                platform: false,
            })
            .collect();
        let avoid_reuse = self.ops.flags() & flags::AVOID_REUSE != 0;
        let control = CoinControl {
            change_script: (!avoid_reuse).then(|| tally.destination.clone()),
            allow_other_inputs: false,
            fee_rate: Some(fees.rate),
            discard_fee_rate: Some(fees.discard_rate),
            selected_inputs: tally.outpoints.iter().copied().collect(),
            ..CoinControl::default()
        };
        // Signing for `CoinJoin` works in a wallet that is unlocked for mixing only.
        let created =
            self.ops.create_transaction(&recipients, &control, Some(KeyUse::CoinJoin)).ok()?;
        Some(CreatedFunding {
            tx: created.tx.raw().clone(),
            fee: created.fee,
            has_change: created.change_pos.is_some(),
        })
    }

    /// The next session of the same pass looks for its outputs, so it is sent at once, unless the
    /// call will be undone.
    fn commit_funding(&mut self, tx: Transaction) -> bool {
        if self.refused.is_some() {
            return false;
        }
        let tx = Arc::new(Tx::new(tx));
        let sent = self
            .ops
            .commit_transaction(tx, BTreeMap::new(), Vec::new())
            .and_then(|_| self.ops.submit_now());
        if sent.is_ok() {
            self.committed = Some(self.taken.clone());
        }
        sent.is_ok()
    }

    fn sign_transaction(&mut self, tx: &Transaction) -> Option<Transaction> {
        self.sign(tx, 0..tx.inputs().len(), SIGHASH_ALL)
    }

    fn sign_inputs(&mut self, tx: &Transaction, indices: &[usize]) -> Option<Vec<TxIn>> {
        let signed = self.sign(tx, indices.iter().copied(), SIGHASH_ALL_ANYONECANPAY)?;
        indices.iter().map(|i| signed.inputs().get(*i).cloned()).collect()
    }

    fn backup_state(&self) -> BackupState {
        match self.ops.auto_backup_state() {
            AutoBackup::NotNeeded => BackupState::NotNeeded,
            AutoBackup::Off => BackupState::Disabled,
            AutoBackup::Failed => BackupState::Failed,
            AutoBackup::KeypoolNotFilled => BackupState::KeypoolNotFilled,
            AutoBackup::KeysLeft(left) => BackupState::KeysLeft(left),
        }
    }

    /// A backup takes the wallet's lock itself, so it is made after the call, for the next one.
    fn auto_backup(&mut self) -> bool {
        self.wants_backup = true;
        self.has_backup
    }

    fn clear_keys_left(&mut self) {
        let cleared = self.ops.clear_keys_left();
        self.require(cleared);
    }
}

fn outputs_at<'t>(tx: &'t TxRef, vouts: &'t [u32]) -> impl Iterator<Item = (u32, &'t TxOut)> {
    vouts.iter().filter_map(|vout| {
        let out = tx.raw().outputs().get(usize::try_from(*vout).ok()?)?;
        Some((*vout, out))
    })
}
