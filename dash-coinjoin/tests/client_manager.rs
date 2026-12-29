//! The mixing client's manager: whole sessions against the masternode's
//! [`ServerSession`](dash_coinjoin::server::ServerSession) with in-memory wallets, each way a
//! session ends early, and the funding transactions Dash Core v24.0.7's client made for the same
//! coins (`data/core_funding.json`, from `contrib/node/cj1-funding-vectors/capture.py`).

mod common;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use common::*;
use dash_coinjoin::collateral::MempoolAccept;
use dash_coinjoin::denom::{
    self, COIN, COLLATERAL_AMOUNT, MAX_COLLATERAL_AMOUNT, SMALLEST_DENOMINATION,
    STANDARD_DENOMINATIONS,
};
use dash_coinjoin::dstx;
use dash_coinjoin::funding::{DenominationTally, FundingFees, Tally};
use dash_coinjoin::inouts::{CoinView, ViewCoin};
use dash_coinjoin::manager::{
    BackupState, ClientEffect, ClientEnv, ClientManager, ClientMasternode, CreatedFunding, Mixing,
    MixingBalances, MixingWallet, SessionMessage,
};
use dash_coinjoin::options::ClientOptions;
use dash_coinjoin::pending::{PendingNotice, PendingRecord, PendingWallet, SavedRecord};
use dash_coinjoin::pool::{
    AcceptFlags, FLAG_DEMOTION, FLAG_PROMOTION, PoolMessage, PoolState, PoolStatusUpdate,
};
use dash_coinjoin::queue::{
    ClientQueueSessions, MixingCounters, MixingMasternode, QueueManager, TipMasternodes,
    client_process_dsq,
};
use dash_coinjoin::rounds::{RoundsCache, RoundsWallet};
use dash_coinjoin::selection::{
    AddressCoin, DenominationCounts, GroupFilter, MixingCoins, WalletCoin, group_by_address,
};
use dash_coinjoin::server::{ServerEffect, ServerEnv, ServerSession, SignedInputs};
use dash_num::Hash256;
use dash_p2p_core::{DsComplete, DsEntry, DsQueue, DsStatusUpdate, ProtocolVersion};
use dash_params::Network;
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut};
use secp256k1::SecretKey;
use serde_json::Value;

const V24: ProtocolVersion = ProtocolVersion::V24_0;
/// The masternode's address.
const MN: u8 = 100;
/// The smallest denomination's larger neighbour.
const LARGER: i64 = STANDARD_DENOMINATIONS[3];

type Manager = ClientManager<u8, u32>;

// ---------------------------------------------------------------------------------------------
// The wallet
// ---------------------------------------------------------------------------------------------

/// A wallet of P2PKH keys: its transactions, and what the client asked of it.
struct Wallet {
    seed: u8,
    keys: BTreeMap<Vec<u8>, SecretKey>,
    txs: BTreeMap<TxHash, Transaction>,
    unconfirmed: BTreeSet<TxHash>,
    locked: BTreeSet<OutPoint>,
    reserved: BTreeSet<u32>,
    kept: u32,
    keys_left: Option<u32>,
    committed: Vec<Transaction>,
    options: ClientOptions,
    rounds: RefCell<RoundsCache>,
    record: SavedRecord,
    is_locked: bool,
    can_sign: bool,
    /// Whether it refuses funding transactions and the pending record.
    refuses_writes: bool,
    /// The wallet pays this much more than asked for in a funding transaction.
    extra_fee: i64,
    backup: BackupState,
    backups_made: u32,
}

impl RoundsWallet for Wallet {
    fn wallet_tx(&self, txid: &TxHash) -> Option<&Transaction> {
        self.txs.get(txid)
    }

    fn input_is_mine(&self, txin: &TxIn) -> bool {
        self.output(&txin.prevout()).is_some_and(|o| self.is_mine(o))
    }

    fn debit_equals_credit(&self, txid: &TxHash) -> bool {
        let tx = &self.txs[txid];
        let debit: i64 = tx
            .inputs()
            .iter()
            .filter_map(|i| self.output(&i.prevout()))
            .filter(|o| self.is_mine(o))
            .map(TxOut::value)
            .sum();
        let credit: i64 = tx.outputs().iter().filter(|o| self.is_mine(o)).map(TxOut::value).sum();
        debit == credit
    }
}

impl Wallet {
    fn new(seed: u8, options: ClientOptions) -> Self {
        Self {
            seed,
            keys: BTreeMap::new(),
            txs: BTreeMap::new(),
            unconfirmed: BTreeSet::new(),
            locked: BTreeSet::new(),
            reserved: BTreeSet::new(),
            kept: 0,
            keys_left: None,
            committed: Vec::new(),
            options,
            rounds: RefCell::default(),
            record: SavedRecord::Missing,
            is_locked: false,
            can_sign: true,
            refuses_writes: false,
            extra_fee: 0,
            backup: BackupState::NotNeeded,
            backups_made: 0,
        }
    }

    fn output(&self, outpoint: &OutPoint) -> Option<&TxOut> {
        self.txs.get(&outpoint.txid())?.outputs().get(outpoint.index() as usize)
    }

    fn is_mine(&self, out: &TxOut) -> bool {
        self.keys.contains_key(out.script_pubkey().as_bytes())
    }

    fn new_key(&mut self) -> (u32, Vec<u8>) {
        let index = self.keys.len() as u32 + 1;
        let mut bytes = [self.seed; 32];
        bytes[..4].copy_from_slice(&index.to_le_bytes());
        let key = SecretKey::from_secret_bytes(bytes).expect("valid key");
        let script = key_script(&key);
        self.keys.insert(script.clone(), key);
        (index, script)
    }

    fn add_tx(&mut self, tx: Transaction) -> TxHash {
        let txid = dstx::txid(&tx);
        self.txs.insert(txid, tx);
        self.rounds.borrow_mut().clear();
        txid
    }

    /// Coins of these values at one new address, each from its own transaction.
    fn fund(&mut self, net: &mut Net, values: &[i64]) -> Vec<OutPoint> {
        let (_, script) = self.new_key();
        values
            .iter()
            .map(|value| {
                let foreign = net.chain.fund(*value);
                let tx = tx(vec![txin(foreign)], vec![txout(*value, script.clone())]);
                net.connect_tx(&tx);
                outpoint(self.add_tx(tx), 0)
            })
            .collect()
    }

    /// A coin of `value` mixed `rounds` times.
    fn fund_mixed(&mut self, net: &mut Net, value: i64, rounds: i32) -> OutPoint {
        let mut coin = self.fund(net, &[value])[0];
        for _ in 0..rounds {
            let (_, script) = self.new_key();
            let mix = tx(vec![txin(coin)], vec![txout(value, script)]);
            net.connect_tx(&mix);
            coin = outpoint(self.add_tx(mix), 0);
        }
        assert_eq!(MixingWallet::rounds(self, &coin), rounds);
        coin
    }

    fn unspent(&self) -> Vec<(OutPoint, TxOut)> {
        let spent: BTreeSet<_> =
            self.txs.values().flat_map(|t| t.inputs().iter().map(TxIn::prevout)).collect();
        self.txs
            .iter()
            .flat_map(|(txid, tx)| {
                tx.outputs().iter().enumerate().map(|(n, o)| (outpoint(*txid, n as u32), o.clone()))
            })
            .filter(|(o, out)| !spent.contains(o) && self.is_mine(out))
            .collect()
    }

    fn fully_mixed(&self, coin: &OutPoint) -> bool {
        self.rounds.borrow_mut().is_fully_mixed(self, self.options.rounds_options(), &[7; 32], coin)
    }

    fn sign(&self, tx: &Transaction, index: usize, hash_type: u8) -> Option<TxIn> {
        let input = &tx.inputs()[index];
        let script = self.output(&input.prevout())?.script_pubkey().as_bytes().to_vec();
        self.can_sign.then(|| sign_input(tx, input, &self.keys[&script], hash_type))
    }
}

impl PendingWallet for Wallet {
    fn is_locked_coin(&self, outpoint: &OutPoint) -> bool {
        self.locked.contains(outpoint)
    }

    fn lock_coin(&mut self, outpoint: &OutPoint) {
        self.locked.insert(*outpoint);
    }

    fn unlock_saved_coin(&mut self, outpoint: &OutPoint) {
        self.locked.remove(outpoint);
    }

    fn is_spent(&self, outpoint: &OutPoint) -> bool {
        self.txs.values().any(|t| t.inputs().iter().any(|i| i.prevout() == *outpoint))
    }

    fn read_pending(&self) -> SavedRecord {
        self.record.clone()
    }

    fn write_pending(&mut self, record: &PendingRecord) -> bool {
        if self.refuses_writes {
            return false;
        }
        self.record = SavedRecord::Found(record.clone());
        true
    }

    fn is_unspent_on_network(&self, _outpoint: &OutPoint) -> bool {
        true
    }
}

impl MixingWallet for Wallet {
    type Destination = u32;

    fn is_locked_for_mixing(&self) -> bool {
        self.is_locked
    }

    fn unlock_coin(&mut self, outpoint: &OutPoint) {
        self.locked.remove(outpoint);
    }

    fn balances(&self) -> MixingBalances {
        let mut balances = MixingBalances::default();
        for (coin, out) in self.unspent() {
            if !denom::is_denominated_amount(out.value()) {
                continue;
            }
            if self.unconfirmed.contains(&coin.txid()) {
                balances.denominated_untrusted += out.value();
            } else {
                balances.denominated_trusted += out.value();
            }
            if self.fully_mixed(&coin) {
                balances.anonymized += out.value();
            }
        }
        balances
    }

    fn coins(&self, kind: MixingCoins, include_unsafe: bool) -> Vec<WalletCoin> {
        self.unspent()
            .into_iter()
            .filter(|(o, out)| {
                !self.locked.contains(o)
                    && (include_unsafe || !self.unconfirmed.contains(&o.txid()))
                    && kind.contains(out.value(), || self.fully_mixed(o))
            })
            .map(|(outpoint, out)| WalletCoin {
                outpoint,
                out,
            })
            .collect()
    }

    fn rounds(&self, outpoint: &OutPoint) -> i32 {
        self.rounds.borrow_mut().real_rounds(self, self.options.rounds_options(), outpoint)
    }

    fn wallet_output(&self, outpoint: &OutPoint) -> Option<TxOut> {
        self.output(outpoint).cloned()
    }

    fn tallies(&self, filter: GroupFilter) -> Vec<Tally> {
        let coins = self
            .unspent()
            .into_iter()
            .filter(|(o, _)| !self.locked.contains(o) && !self.unconfirmed.contains(&o.txid()))
            .map(|(outpoint, out)| AddressCoin {
                outpoint,
                value: out.value(),
                destination: out.script_pubkey().as_bytes().to_vec(),
            });
        group_by_address(coins, filter, |o| self.fully_mixed(o))
    }

    fn denomination_tally(&self) -> DenominationTally {
        let coins = self.unspent();
        STANDARD_DENOMINATIONS
            .map(|d| coins.iter().filter(|(_, out)| out.value() == d).count() as i32)
    }

    fn denomination_counts(&self) -> DenominationCounts {
        let mut counts = DenominationCounts::default();
        for (coin, out) in self.unspent() {
            if !self.locked.contains(&coin) && !self.unconfirmed.contains(&coin.txid()) {
                counts.add(out.value(), || self.fully_mixed(&coin));
            }
        }
        counts
    }

    fn signed_size(&self, outpoints: &[OutPoint]) -> Option<u32> {
        // A compressed key and a signature of at most 71 bytes.
        self.can_sign.then_some(10 + 147 * outpoints.len() as u32)
    }

    fn funding_fees(&self) -> FundingFees {
        FundingFees {
            rate: 1_000,
            discard_rate: 10_000,
            max_tx_fee: COIN / 10,
        }
    }

    fn reserve_destination(&mut self, _change: bool) -> Option<(u32, Vec<u8>)> {
        if let Some(left) = &mut self.keys_left {
            *left = left.checked_sub(1)?;
        }
        let (index, script) = self.new_key();
        self.reserved.insert(index);
        Some((index, script))
    }

    fn keep_destination(&mut self, destination: u32) {
        assert!(self.reserved.remove(&destination));
        self.kept += 1;
    }

    fn return_destination(&mut self, destination: u32) {
        assert!(self.reserved.remove(&destination));
    }

    fn create_funding(&mut self, tally: &Tally, outputs: &[TxOut]) -> Option<CreatedFunding> {
        let paid: i64 = outputs.iter().map(TxOut::value).sum();
        let size = |outputs: usize| {
            let count = if outputs > 252 {
                2
            } else {
                0
            };
            10 + 147 * tally.outpoints.len() as i64 + 34 * outputs as i64 + count
        };
        let mut outputs = outputs.to_vec();
        let rest = tally.amount - paid - size(outputs.len());
        // Dust at 10 duffs a byte.
        let has_change = rest >= 1_820;
        let mut fee = size(outputs.len()) + rest;
        if has_change {
            fee = size(outputs.len() + 1);
            let change = tally.amount - paid - fee;
            outputs.push(txout(change, tally.destination.clone()));
        }
        Some(CreatedFunding {
            tx: tx(tally.outpoints.iter().copied().map(txin).collect(), outputs),
            fee: fee + self.extra_fee,
            has_change,
        })
    }

    fn commit_funding(&mut self, tx: Transaction) -> bool {
        if self.refuses_writes {
            return false;
        }
        self.committed.push(tx.clone());
        let txid = self.add_tx(tx);
        self.unconfirmed.insert(txid);
        true
    }

    fn sign_transaction(&mut self, tx: &Transaction) -> Option<Transaction> {
        let inputs =
            (0..tx.inputs().len()).map(|i| self.sign(tx, i, 1)).collect::<Option<Vec<_>>>()?;
        Some(common::tx(inputs, tx.outputs().clone()))
    }

    fn sign_inputs(&mut self, tx: &Transaction, indices: &[usize]) -> Option<Vec<TxIn>> {
        indices.iter().map(|i| self.sign(tx, *i, 0x81)).collect()
    }

    fn backup_state(&self) -> BackupState {
        self.backup
    }

    fn auto_backup(&mut self) -> bool {
        self.backups_made += 1;
        self.can_sign
    }

    fn clear_keys_left(&mut self) {
        self.backup = BackupState::KeysLeft(0);
    }
}

// ---------------------------------------------------------------------------------------------
// The network: the chain and one masternode
// ---------------------------------------------------------------------------------------------

struct Net {
    chain: Chain,
    now: i64,
    random: u64,
    network: Network,
    synced: bool,
    disk_space: bool,
    /// Active at the tip.
    v24: bool,
    /// Active from the next block.
    v24_next: bool,
    height: i32,
    masternodes: Vec<ClientMasternode<u8>>,
    used: VecDeque<TxHash>,
    threshold_exceeded: bool,
    /// The connected masternodes and their versions; `Connect` adds [`Net::version`].
    connected: BTreeMap<u8, ProtocolVersion>,
    version: Option<ProtocolVersion>,
    refused: BTreeSet<u8>,
    op: Operator,
    mixed: Vec<Transaction>,
}

fn masternode(address: u8) -> ClientMasternode<u8> {
    ClientMasternode {
        pro_tx_hash: u256(address),
        collateral: outpoint(u256(address), 1),
        last_paid_height: 1_000,
        address,
    }
}

impl Net {
    fn new() -> Self {
        let mut chain = Chain::default();
        chain.accept_fee = Some(COLLATERAL_AMOUNT);
        Self {
            chain,
            now: NOW,
            random: 0x9e37_79b9_7f4a_7c15,
            network: Network::Regtest,
            synced: true,
            disk_space: true,
            v24: false,
            v24_next: false,
            height: 1_000,
            masternodes: vec![masternode(MN)],
            used: VecDeque::new(),
            threshold_exceeded: false,
            connected: BTreeMap::new(),
            version: Some(V24),
            refused: BTreeSet::new(),
            op: Operator::new(5),
            mixed: Vec::new(),
        }
    }

    fn connect_tx(&mut self, tx: &Transaction) {
        for input in tx.inputs() {
            self.chain.coins.remove(&input.prevout());
        }
        let txid = dstx::txid(tx);
        for (n, out) in tx.outputs().iter().enumerate() {
            self.chain.add_coin(outpoint(txid, n as u32), out.clone(), false);
        }
    }

    fn random(&mut self, n: u32) -> u32 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        (self.random >> 32) as u32 % n
    }
}

impl CoinView for Net {
    fn coin(&self, outpoint: &OutPoint) -> Option<ViewCoin> {
        self.chain.coin(outpoint)
    }

    fn is_instantsend_locked(&self, _txid: &TxHash) -> bool {
        false
    }
}

impl MempoolAccept for Net {
    fn test_accept(&self, tx: &Transaction) -> Option<i64> {
        self.chain.test_accept(tx)
    }
}

impl ClientEnv for Net {
    type Address = u8;

    fn now(&self) -> i64 {
        self.now
    }

    fn adjusted_time(&self) -> i64 {
        self.now
    }

    fn rand_below(&mut self, n: u32) -> u32 {
        self.random(n)
    }

    fn network(&self) -> Network {
        self.network
    }

    fn is_synced(&self) -> bool {
        self.synced
    }

    fn has_disk_space(&self) -> bool {
        self.disk_space
    }

    fn v24_active_at_tip(&self) -> bool {
        self.v24
    }

    fn v24_active_after_tip(&self) -> bool {
        self.v24 || self.v24_next
    }

    fn list_height(&self) -> i32 {
        self.height
    }

    fn enabled_count(&self) -> i32 {
        self.masternodes.len() as i32
    }

    fn weighted_count(&self) -> i32 {
        self.masternodes.len() as i32
    }

    fn valid_masternodes(&self) -> Vec<ClientMasternode<u8>> {
        self.masternodes.clone()
    }

    fn valid_mn_by_collateral(&self, collateral: &OutPoint) -> Option<ClientMasternode<u8>> {
        self.masternodes.iter().find(|mn| mn.collateral == *collateral).cloned()
    }

    fn masternode_address(&self, pro_tx_hash: &TxHash) -> Option<u8> {
        self.masternodes.iter().find(|mn| mn.pro_tx_hash == *pro_tx_hash).map(|mn| mn.address)
    }

    fn used_count(&self) -> usize {
        self.used.len()
    }

    fn is_used(&self, pro_tx_hash: &TxHash) -> bool {
        self.used.contains(pro_tx_hash)
    }

    fn add_used(&mut self, pro_tx_hash: &TxHash) {
        if !self.used.contains(pro_tx_hash) {
            self.used.push_back(*pro_tx_hash);
        }
    }

    fn remove_used(&mut self, count: usize) {
        self.used.drain(..count);
    }

    fn is_mixing_threshold_exceeded(&self, _pro_tx_hash: &TxHash, _mn_count: i32) -> bool {
        self.threshold_exceeded
    }

    fn is_masternode_or_disconnect_requested(&self, address: &u8) -> bool {
        self.refused.contains(address)
    }

    fn peer_version(&self, address: &u8) -> Option<ProtocolVersion> {
        self.connected.get(address).copied()
    }
}

impl ServerEnv for Net {
    type Peer = u8;

    fn now(&self) -> i64 {
        self.now
    }

    fn adjusted_time(&self) -> i64 {
        self.now
    }

    fn rand_below(&mut self, n: u32) -> u32 {
        // Never charge a fee.
        n - 1
    }

    fn v24_active_at_tip(&self) -> bool {
        self.v24
    }

    fn valid_self(&self) -> Option<TxHash> {
        Some(u256(MN))
    }

    fn self_outpoint(&self) -> OutPoint {
        masternode(MN).collateral
    }

    fn self_pro_tx_hash(&self) -> TxHash {
        u256(MN)
    }

    fn enabled_count(&self) -> i32 {
        1
    }

    fn sign_basic(&mut self, hash: &Hash256) -> Vec<u8> {
        self.op.sign(hash)
    }

    fn is_connected(&self, _peer: &u8) -> bool {
        true
    }

    fn commit_to_mempool(&mut self, tx: &Transaction, _txid: &TxHash) -> Option<bool> {
        self.mixed.push(tx.clone());
        Some(true)
    }

    fn has_dstx(&self, _txid: &TxHash) -> bool {
        false
    }
}

/// The list with the one masternode, as queues are checked against it.
struct Tip(MixingMasternode);

impl TipMasternodes for Tip {
    fn valid_mn(&self, pro_tx_hash: &TxHash) -> Option<MixingMasternode> {
        (self.0.pro_tx_hash == *pro_tx_hash).then(|| self.0.clone())
    }

    fn enabled_count(&self) -> i32 {
        1
    }
}

// ---------------------------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------------------------

fn options() -> ClientOptions {
    ClientOptions {
        enabled: true,
        sessions: 1,
        rounds: 2,
        denoms_goal: 10,
        ..ClientOptions::default()
    }
}

struct Client {
    manager: Manager,
    wallet: Wallet,
    queues: QueueManager,
    counters: MixingCounters,
    /// The last reason not to begin a session.
    idle: Option<&'static str>,
}

/// The sessions of one client, as the received queue reaches them.
struct Sessions<'a> {
    manager: &'a mut Manager,
    wallet: &'a mut Wallet,
    net: &'a mut Net,
    effects: Vec<ClientEffect<u8>>,
}

impl ClientQueueSessions for Sessions<'_> {
    fn try_submit_denominate(&mut self, pro_tx_hash: &TxHash) -> bool {
        let options = self.wallet.options;
        let mut cx = Mixing {
            wallet: &mut *self.wallet,
            env: &mut *self.net,
            options: &options,
        };
        let Some(effects) = self.manager.try_submit_denominate(&mut cx, pro_tx_hash) else {
            return false;
        };
        self.effects.extend(effects);
        true
    }

    fn is_mixing_on(&self, collateral: &OutPoint) -> bool {
        self.manager.is_mixing_on(collateral)
    }
}

impl Client {
    fn new(seed: u8, options: ClientOptions) -> Self {
        let mut manager = Manager::default();
        assert!(manager.start_mixing());
        assert!(!manager.start_mixing());
        manager.updated_block_tip(1);
        Self {
            manager,
            wallet: Wallet::new(seed, options),
            queues: QueueManager::default(),
            counters: MixingCounters::default(),
            idle: None,
        }
    }

    /// A client with a collateral coin.
    fn with_collateral(net: &mut Net, seed: u8, options: ClientOptions) -> Self {
        let mut client = Self::new(seed, options);
        client.wallet.fund(net, &[MAX_COLLATERAL_AMOUNT]);
        client
    }

    /// A client with a collateral coin and `count` smallest coins.
    fn with_coins(net: &mut Net, seed: u8, count: usize) -> Self {
        let mut client = Self::with_collateral(net, seed, options());
        for _ in 0..count {
            client.wallet.fund(net, &[SMALLEST_DENOMINATION]);
        }
        client
    }

    fn run<R>(
        &mut self,
        net: &mut Net,
        f: impl FnOnce(&mut Manager, &mut Mixing<'_, Wallet, Net>, &mut QueueManager) -> R,
    ) -> R {
        let options = self.wallet.options;
        let mut cx = Mixing {
            wallet: &mut self.wallet,
            env: net,
            options: &options,
        };
        f(&mut self.manager, &mut cx, &mut self.queues)
    }

    /// One second; its reason for no session goes to `idle`.
    fn maintain(&mut self, net: &mut Net) -> Vec<ClientEffect<u8>> {
        net.now += 1;
        let mut fx = self.run(net, |m, cx, queues| m.maintain(cx, queues));
        fx.retain(|effect| match effect {
            ClientEffect::Idle(reason) => {
                self.idle = Some(reason);
                false
            }
            _ => true,
        });
        if fx.iter().any(|e| matches!(e, ClientEffect::Connect(_)))
            && let Some(version) = net.version
        {
            net.connected.insert(MN, version);
        }
        fx
    }

    /// Seconds until the client does something, at most the longest wait for a pass.
    fn until_effect(&mut self, net: &mut Net) -> Vec<ClientEffect<u8>> {
        (0..15).map(|_| self.maintain(net)).find(|fx| !fx.is_empty()).unwrap_or_default()
    }

    fn message(&mut self, net: &mut Net, message: SessionMessage) -> Vec<ClientEffect<u8>> {
        self.run(net, |m, cx, _| m.process_message(cx, &MN, &message))
    }

    fn receive_queue(&mut self, net: &mut Net, dsq: &DsQueue) -> Vec<ClientEffect<u8>> {
        self.run(net, |m, cx, _| m.check_disk_space(cx));
        let mn = masternode(MN);
        let tip = Tip(MixingMasternode {
            pro_tx_hash: mn.pro_tx_hash,
            collateral: mn.collateral,
            operator_key: net.op.public(),
        });
        let now = net.now;
        let mut sessions = Sessions {
            manager: &mut self.manager,
            wallet: &mut self.wallet,
            net,
            effects: Vec::new(),
        };
        client_process_dsq(
            &mut self.queues,
            &mut self.counters,
            &tip,
            &mut sessions,
            dsq.clone(),
            now,
        );
        sessions.effects
    }

    fn states(&self) -> Vec<PoolState> {
        self.manager.session_infos().map(|s| s.state).collect()
    }

    fn statuses(&mut self, net: &mut Net) -> Vec<String> {
        self.run(net, |m, cx, _| m.session_statuses(cx))
    }

    /// Nothing is locked or reserved, and no session is under way.
    fn assert_released(&self) {
        assert!(self.wallet.locked.is_empty(), "{:?}", self.wallet.locked);
        assert!(self.wallet.reserved.is_empty(), "{:?}", self.wallet.reserved);
        assert!(self.manager.masternodes().next().is_none());
    }

    /// Go to an accepted `dsa` of session 7.
    fn reach_queue(&mut self, net: &mut Net) {
        assert!(matches!(self.until_effect(net)[..], [ClientEffect::Connect(_)]));
        assert!(matches!(self.maintain(net)[..], [ClientEffect::Accept { .. }]));
        self.message(net, status(7, PoolState::Queue, true, PoolMessage::MsgNoErr));
        assert_eq!(self.states(), [PoolState::Queue]);
    }

    /// Go on to a sent entry; its inputs' and outputs' number.
    fn reach_entry(&mut self, net: &mut Net) -> DsEntry {
        self.reach_queue(net);
        let fx = self.submit(net);
        let [
            ClientEffect::Entry {
                peer: MN,
                entry,
            },
        ] = &fx[..]
        else {
            panic!("{fx:?}")
        };
        entry.clone()
    }

    /// Go on to the signed final transaction.
    fn reach_signing(&mut self, net: &mut Net) -> Transaction {
        let entry = self.reach_entry(net);
        let tx = final_tx(&entry, &mut net.chain);
        let message = SessionMessage::FinalTx {
            session_id: 7,
            tx: tx.clone(),
        };
        assert!(matches!(self.message(net, message)[..], [ClientEffect::SignedInputs { .. }]));
        assert_eq!(self.states(), [PoolState::Signing]);
        tx
    }

    /// Send the entry of the session on the masternode.
    fn submit(&mut self, net: &mut Net) -> Vec<ClientEffect<u8>> {
        self.run(net, |m, cx, _| m.try_submit_denominate(cx, &u256(MN))).expect("a session")
    }
}

fn status(session: i32, state: PoolState, accepted: bool, message: PoolMessage) -> SessionMessage {
    let status = if accepted {
        PoolStatusUpdate::Accepted
    } else {
        PoolStatusUpdate::Rejected
    };
    SessionMessage::Status(DsStatusUpdate::new(
        session,
        state as i32,
        status as i32,
        message as i32,
    ))
}

/// The entry's coins and outputs mixed with those of two others.
fn final_tx(entry: &DsEntry, chain: &mut Chain) -> Transaction {
    let mut inputs = entry.inputs().clone();
    let mut outputs = entry.outputs().clone();
    inputs.extend(chain.smallest_coins(2));
    outputs.extend((2..4).map(|i| txout(SMALLEST_DENOMINATION, key(i))));
    let mut tx = tx(inputs, outputs);
    dash_coinjoin::inouts::sort_bip69(&mut tx);
    tx
}

fn complete(session: i32, message: PoolMessage) -> SessionMessage {
    SessionMessage::Complete(DsComplete::new(session, message as i32))
}

/// The masternode's queue of the smallest denomination.
fn queue(net: &mut Net, ready: bool) -> DsQueue {
    let new = |sig| DsQueue::new(SMALLEST, u256(MN), net.now, ready, sig);
    let sig = net.op.sign(&new(Vec::new()).signature_hash());
    new(sig)
}

/// The clients and the masternode's session, passing each other's messages.
struct World {
    net: Net,
    clients: Vec<Client>,
    server: ServerSession<u8>,
    flags: Vec<u8>,
}

impl World {
    fn new(net: Net, clients: Vec<Client>) -> Self {
        let participants = clients.len() as i32;
        Self {
            net,
            clients,
            server: ServerSession::new(limits(participants, participants)),
            flags: Vec::new(),
        }
    }

    fn client_effects(&mut self, from: usize, effects: Vec<ClientEffect<u8>>) {
        let peer = from as u8;
        for effect in effects {
            let fx = match effect {
                ClientEffect::Connect(pro_tx_hash) => {
                    assert_eq!(pro_tx_hash, u256(MN));
                    continue;
                }
                ClientEffect::Accept {
                    peer: MN,
                    accept,
                } => {
                    self.flags.push(accept.flag_bits());
                    let counters = MixingCounters::default();
                    self.server.process_dsa(&mut self.net, &counters, &peer, V24, &accept)
                }
                ClientEffect::Entry {
                    peer: MN,
                    entry,
                } => self.server.process_dsi(&mut self.net, &peer, entry),
                ClientEffect::SignedInputs {
                    peer: MN,
                    inputs,
                } => self.server.process_dss(&mut self.net, &peer, SignedInputs::Inputs(inputs)),
                other => panic!("{other:?}"),
            };
            self.server_effects(fx);
        }
    }

    fn server_effects(&mut self, effects: Vec<ServerEffect<u8>>) {
        for effect in effects {
            let (peer, message) = match effect {
                ServerEffect::RelayQueue(dsq) => {
                    for i in 0..self.clients.len() {
                        let fx = self.clients[i].receive_queue(&mut self.net, &dsq);
                        self.client_effects(i, fx);
                    }
                    continue;
                }
                ServerEffect::Status {
                    peer,
                    update,
                } => {
                    assert_eq!(update.status_update(), 1, "{update:?}");
                    (peer, SessionMessage::Status(update))
                }
                ServerEffect::FinalTx {
                    peer,
                    session_id,
                    tx,
                } => (
                    peer,
                    SessionMessage::FinalTx {
                        session_id,
                        tx: Arc::unwrap_or_clone(tx),
                    },
                ),
                ServerEffect::Complete {
                    peer,
                    session_id,
                    message,
                } => (peer, SessionMessage::Complete(DsComplete::new(session_id, message as i32))),
                ServerEffect::AddDstx {
                    ..
                }
                | ServerEffect::RelayDstxInv(_)
                | ServerEffect::Log(_) => continue,
                ServerEffect::ConsumeCollateral(_) | ServerEffect::ConsumeReservedCollateral(_) => {
                    panic!("a collateral was charged")
                }
            };
            let fx = self.clients[usize::from(peer)].message(&mut self.net, message);
            self.client_effects(usize::from(peer), fx);
        }
    }

    /// Run until the masternode commits a mixing transaction.
    fn mix(&mut self) -> Transaction {
        for _ in 0..120 {
            self.net.now += 1;
            for i in 0..self.clients.len() {
                let options = self.clients[i].wallet.options;
                let client = &mut self.clients[i];
                let mut cx = Mixing {
                    wallet: &mut client.wallet,
                    env: &mut self.net,
                    options: &options,
                };
                let fx = client.manager.maintain(&mut cx, &mut client.queues);
                self.net.connected.insert(MN, V24);
                self.client_effects(i, fx);
            }
            let fx = self.server.tick(&mut self.net);
            self.server_effects(fx);
            if let Some(tx) = self.net.mixed.pop() {
                return tx;
            }
        }
        panic!("no mixing transaction");
    }
}

/// The client's part of a mixing transaction: its inputs, and its outputs' outpoints.
fn own_part(wallet: &Wallet, tx: &Transaction) -> (Vec<OutPoint>, Vec<OutPoint>) {
    let txid = dstx::txid(tx);
    let inputs = tx.inputs().iter().filter(|i| wallet.input_is_mine(i)).map(TxIn::prevout);
    let outputs = tx
        .outputs()
        .iter()
        .enumerate()
        .filter(|(_, o)| wallet.is_mine(o))
        .map(|(n, _)| outpoint(txid, n as u32));
    (inputs.collect(), outputs.collect())
}

/// After a success: the mixed coins stay locked until the wallet sees the transaction, nothing
/// else does, and the outputs' keys were kept.
fn assert_completed(client: &mut Client, net: &Net, tx: &Transaction) -> Vec<OutPoint> {
    let (inputs, outputs) = own_part(&client.wallet, tx);
    assert!(!inputs.is_empty());
    assert_eq!(client.wallet.locked, inputs.iter().copied().collect());
    assert_eq!(client.manager.pending().len(), inputs.len());
    assert!(client.wallet.reserved.is_empty());
    // The outputs, and the change of the collateral.
    assert_eq!(client.wallet.kept as usize, outputs.len() + 1);
    assert!(client.manager.masternodes().next().is_none());

    assert!(client.manager.check_pending(&mut client.wallet, true, net.now).is_empty());
    assert_eq!(client.manager.pending().len(), inputs.len());
    client.wallet.add_tx(tx.clone());
    assert!(client.manager.check_pending(&mut client.wallet, true, net.now).is_empty());
    assert!(client.manager.pending().is_empty());
    client.assert_released();
    outputs
}

/// Three clients mix the same denomination on one masternode, from their first `dsa` to the
/// committed transaction.
#[test]
fn standard_mixing() {
    let mut net = Net::new();
    let clients = (0..3).map(|i| Client::with_coins(&mut net, i + 1, 4)).collect();
    let mut world = World::new(net, clients);
    let tx = world.mix();
    assert_eq!(tx.inputs().len(), tx.outputs().len());
    assert!(tx.outputs().iter().all(|o| o.value() == SMALLEST_DENOMINATION));
    assert_eq!(world.flags, [0, 0, 0]);
    for client in &mut world.clients {
        let outputs = assert_completed(client, &world.net, &tx);
        for output in &outputs {
            assert_eq!(MixingWallet::rounds(&client.wallet, output), 1);
        }
        // One success a block.
        let before = client.wallet.kept;
        for _ in 0..30 {
            assert!(client.maintain(&mut world.net).is_empty());
        }
        assert_eq!(client.wallet.kept, before);
        client.manager.updated_block_tip(2);
        assert!(!client.until_effect(&mut world.net).is_empty());
    }
}

/// Post-V24, a client with ten fully mixed coins turns them into one while two others mix.
#[test]
fn promotion() {
    let mut net = Net::new();
    net.v24 = true;
    let mut promoting = Client::with_collateral(&mut net, 1, options());
    let coins: BTreeSet<_> =
        (0..12).map(|_| promoting.wallet.fund_mixed(&mut net, SMALLEST_DENOMINATION, 5)).collect();
    let mut clients = vec![promoting];
    clients.extend((1..3).map(|i| Client::with_coins(&mut net, i + 1, 4)));
    let mut world = World::new(net, clients);
    let tx = world.mix();
    let mut flags = world.flags.clone();
    flags.sort_unstable();
    assert_eq!(flags, [0, 0, FLAG_PROMOTION]);

    let (inputs, outputs) = own_part(&world.clients[0].wallet, &tx);
    assert_eq!((inputs.len(), outputs.len()), (10, 1));
    assert!(inputs.iter().all(|i| coins.contains(i)));
    let outputs = assert_completed(&mut world.clients[0], &world.net, &tx);
    assert_eq!(world.clients[0].wallet.output(&outputs[0]).unwrap().value(), LARGER);
    // It starts over.
    assert_eq!(MixingWallet::rounds(&world.clients[0].wallet, &outputs[0]), 0);
    for client in &mut world.clients[1..] {
        assert_completed(client, &world.net, &tx);
    }
}

/// Post-V24, a client with only large coins splits one while two others mix.
#[test]
fn demotion() {
    let mut net = Net::new();
    net.v24 = true;
    let mut demoting = Client::with_collateral(&mut net, 1, options());
    for _ in 0..6 {
        demoting.wallet.fund_mixed(&mut net, LARGER, 5);
    }
    let mut clients = vec![demoting];
    clients.extend((1..3).map(|i| Client::with_coins(&mut net, i + 1, 4)));
    let mut world = World::new(net, clients);
    let tx = world.mix();
    let mut flags = world.flags.clone();
    flags.sort_unstable();
    assert_eq!(flags, [0, 0, FLAG_DEMOTION]);
    let outputs = assert_completed(&mut world.clients[0], &world.net, &tx);
    assert_eq!(outputs.len(), 10);
    for output in &outputs {
        let out = world.clients[0].wallet.output(output).unwrap();
        assert_eq!(out.value(), SMALLEST_DENOMINATION);
        assert_eq!(MixingWallet::rounds(&world.clients[0].wallet, output), 0);
    }
}

/// `CPendingDsaRequest::TIMEOUT` and the other ends of a request that was never sent.
#[test]
fn request_without_a_connection() {
    let mut net = Net::new();
    net.version = None;
    let mut client = Client::with_coins(&mut net, 1, 2);
    assert!(matches!(client.until_effect(&mut net)[..], [ClientEffect::Connect(_)]));
    assert_eq!(client.wallet.locked.len(), 1, "the collateral");
    assert!(client.manager.is_mixing_on(&masternode(MN).collateral));
    assert_eq!(client.statuses(&mut net), ["Submitted to masternode, waiting in queue ."]);
    client.manager.stop_mixing();
    for _ in 0..15 {
        assert!(client.maintain(&mut net).is_empty());
        assert_eq!(client.states(), [PoolState::Queue]);
    }
    client.maintain(&mut net);
    client.assert_released();
    assert_eq!(client.statuses(&mut net), ["CoinJoin is idle."]);

    // The masternode left the list.
    client.manager.start_mixing();
    assert!(matches!(client.until_effect(&mut net)[..], [ClientEffect::Connect(_)]));
    net.masternodes.clear();
    client.maintain(&mut net);
    client.assert_released();
}

/// A masternode before the rebalance protocol gets no conversion request, and a standard request
/// without flags.
#[test]
fn request_to_an_old_masternode() {
    let old = ProtocolVersion::new(ProtocolVersion::COINJOIN_REBALANCE.get() - 1);
    let mut net = Net::new();
    net.v24 = true;
    net.version = Some(old);
    let mut client = Client::with_collateral(&mut net, 1, options());
    for _ in 0..10 {
        client.wallet.fund_mixed(&mut net, SMALLEST_DENOMINATION, 5);
    }
    client.wallet.options.amount = 0;
    assert!(matches!(client.until_effect(&mut net)[..], [ClientEffect::Connect(_)]));
    assert_eq!(client.wallet.locked.len(), 11);
    assert!(client.maintain(&mut net).is_empty());
    client.assert_released();

    let mut client = Client::with_coins(&mut net, 2, 1);
    client.until_effect(&mut net);
    let [
        ClientEffect::Accept {
            peer: MN,
            accept,
        },
    ] = &client.maintain(&mut net)[..]
    else {
        panic!()
    };
    assert_eq!((accept.denom(), accept.flags()), (SMALLEST, None));
}

/// A rejection, a timeout and a failed session give the coins and the keys back.
#[test]
fn sessions_that_end_early() {
    let mut net = Net::new();
    let mut client = Client::with_coins(&mut net, 1, 3);
    client.reach_queue(&mut net);
    client.message(&mut net, status(7, PoolState::Queue, false, PoolMessage::ErrQueueFull));
    assert_eq!(client.states(), [PoolState::Error]);
    assert!(client.wallet.locked.is_empty());
    assert_eq!(
        client.statuses(&mut net),
        ["CoinJoin request incomplete:Masternode queue is full. Will retry…"]
    );
    for _ in 0..10 {
        client.maintain(&mut net);
    }
    assert!(client.states().iter().all(|s| *s != PoolState::Error));

    // No entry was asked for in time.
    let mut client = Client::with_coins(&mut net, 2, 3);
    client.reach_queue(&mut net);
    client.wallet.is_locked = true;
    for _ in 0..39 {
        client.maintain(&mut net);
    }
    assert_eq!(client.states(), [PoolState::Queue]);
    client.maintain(&mut net);
    assert_eq!(client.states(), [PoolState::Error]);
    assert!(client.wallet.locked.is_empty());

    // The masternode ends the session after the entry.
    let mut client = Client::with_coins(&mut net, 3, 3);
    let entry = client.reach_entry(&mut net);
    assert!(entry.inputs().iter().all(|i| client.wallet.is_locked_coin(&i.prevout())));
    assert_eq!(client.wallet.reserved.len(), entry.outputs().len());
    // A second ready queue finds no session waiting.
    assert!(client.run(&mut net, |m, cx, _| m.try_submit_denominate(cx, &u256(MN))).is_none());
    assert_eq!(client.wallet.reserved.len(), entry.outputs().len());
    // An unknown status changes nothing but the text.
    let message = PoolMessage::MsgEntriesAdded as i32;
    let unknown = DsStatusUpdate::new(7, PoolState::AcceptingEntries as i32, 2, message);
    client.message(&mut net, SessionMessage::Status(unknown));
    assert_eq!(client.states(), [PoolState::AcceptingEntries]);
    let text = PoolMessage::MsgEntriesAdded.text();
    assert_eq!(client.statuses(&mut net), [format!("Masternode: {text}")]);
    let failed = |session| complete(session, PoolMessage::ErrInvalidInput);
    let kept = client.wallet.kept;
    client.message(&mut net, failed(8));
    assert_eq!(client.states(), [PoolState::AcceptingEntries]);
    client.message(&mut net, failed(7));
    client.assert_released();
    assert!(client.manager.pending().is_empty());
    assert_eq!(client.wallet.kept, kept);

    // Only the session's masternode is heard.
    client.reach_queue(&mut net);
    client.run(&mut net, |m, cx, _| m.process_message(cx, &(MN + 1), &failed(7)));
    assert_eq!(client.states(), [PoolState::Queue]);
    client.run(&mut net, |m, cx, _| m.reset_pool(cx));
    client.assert_released();
    assert_eq!(client.manager.session_denoms(), "N/A");
}

/// A client disabled after it joined a queue takes no part in it: nothing more is locked or
/// reserved, and the masternode's messages are ignored.
#[test]
fn disabled_while_queued() {
    let mut net = Net::new();
    let mut client = Client::with_coins(&mut net, 1, 3);
    client.reach_queue(&mut net);
    client.wallet.options.enabled = false;
    let ready = queue(&mut net, true);
    assert!(client.receive_queue(&mut net, &ready).is_empty());
    assert_eq!(client.states(), [PoolState::Queue]);
    assert_eq!(client.wallet.locked.len(), 1, "the collateral");
    assert!(client.wallet.reserved.is_empty());
    client.message(&mut net, status(7, PoolState::Queue, false, PoolMessage::ErrQueueFull));
    assert_eq!(client.states(), [PoolState::Queue]);

    client.wallet.options.enabled = true;
    assert!(matches!(client.submit(&mut net)[..], [ClientEffect::Entry { .. }]));
}

/// `flushWallet` with an entry sent.
#[test]
fn flush() {
    let mut net = Net::new();
    let mut client = Client::with_coins(&mut net, 1, 3);
    client.reach_queue(&mut net);
    client.submit(&mut net);
    assert!(!client.wallet.reserved.is_empty());
    client.run(&mut net, |m, cx, _| m.flush(cx));
    client.assert_released();
    assert!(!client.manager.is_mixing());
}

/// In the last block before V24, a client signs a final transaction with another's conversion but
/// asks for none itself.
#[test]
fn last_block_before_v24() {
    let mut net = Net::new();
    net.v24_next = true;
    let mut client = Client::with_coins(&mut net, 1, 3);
    let entry = client.reach_entry(&mut net);
    let mut inputs = entry.inputs().clone();
    let mut outputs = entry.outputs().clone();
    inputs.extend(net.chain.smallest_coins(12));
    outputs.extend((1..3).map(|i| txout(SMALLEST_DENOMINATION, key(i))));
    outputs.push(txout(LARGER, key(3)));
    let mut tx = tx(inputs, outputs);
    dash_coinjoin::inouts::sort_bip69(&mut tx);
    let message = SessionMessage::FinalTx {
        session_id: 7,
        tx,
    };
    let fx = client.message(&mut net, message);
    let [
        ClientEffect::SignedInputs {
            inputs,
            ..
        },
    ] = &fx[..]
    else {
        panic!("{fx:?}")
    };
    assert_eq!(inputs.len(), entry.inputs().len());

    let mut client = Client::with_collateral(&mut net, 2, options());
    for _ in 0..10 {
        client.wallet.fund_mixed(&mut net, SMALLEST_DENOMINATION, 5);
    }
    assert!(client.until_effect(&mut net).is_empty());
    net.v24 = true;
    assert!(!client.until_effect(&mut net).is_empty());
}

/// A rejection or a timeout after the entry gives its coins and keys back.
#[test]
fn sessions_that_end_after_the_entry() {
    let mut net = Net::new();
    let released = |client: &Client, kept: u32| {
        assert_eq!(client.states(), [PoolState::Error]);
        assert!(client.wallet.locked.is_empty());
        assert!(client.wallet.reserved.is_empty());
        assert_eq!(client.wallet.kept, kept);
    };
    let mut client = Client::with_coins(&mut net, 1, 3);
    client.reach_entry(&mut net);
    let kept = client.wallet.kept;
    client.message(
        &mut net,
        status(7, PoolState::AcceptingEntries, false, PoolMessage::ErrInvalidInput),
    );
    released(&client, kept);

    for (seed, signed, seconds) in [(2, false, 40), (3, true, 25)] {
        let mut client = Client::with_coins(&mut net, seed, 3);
        if signed {
            client.reach_signing(&mut net);
        } else {
            client.reach_entry(&mut net);
        }
        let kept = client.wallet.kept;
        for _ in 1..seconds {
            client.maintain(&mut net);
        }
        assert!(!client.wallet.reserved.is_empty());
        client.maintain(&mut net);
        released(&client, kept);
    }
}

/// Messages a masternode sends too early get no answer.
#[test]
fn messages_out_of_order() {
    // Ready before it accepted our `dsa`.
    let mut net = Net::new();
    let mut client = Client::with_coins(&mut net, 1, 3);
    assert!(matches!(client.until_effect(&mut net)[..], [ClientEffect::Connect(_)]));
    assert!(matches!(client.maintain(&mut net)[..], [ClientEffect::Accept { .. }]));
    assert!(client.submit(&mut net).is_empty());
    client.assert_released();

    // A final transaction before our entry.
    let mut client = Client::with_coins(&mut net, 2, 3);
    client.reach_queue(&mut net);
    let mut tx = tx(
        net.chain.smallest_coins(3),
        (1..4).map(|i| txout(SMALLEST_DENOMINATION, key(i))).collect(),
    );
    dash_coinjoin::inouts::sort_bip69(&mut tx);
    let message = SessionMessage::FinalTx {
        session_id: 7,
        tx,
    };
    assert!(client.message(&mut net, message).is_empty());
    client.assert_released();
}

/// The coins of a finished session stay locked through a restart, and a record that can't be
/// written is reported.
#[test]
fn pending_coins() {
    for refuses_writes in [false, true] {
        let mut net = Net::new();
        let mut client = Client::with_coins(&mut net, 1, 3);
        let tx = client.reach_signing(&mut net);
        let (inputs, _) = own_part(&client.wallet, &tx);
        client.wallet.refuses_writes = refuses_writes;
        let fx = client.message(&mut net, complete(7, PoolMessage::MsgSuccess));
        if refuses_writes {
            let notice = PendingNotice::WriteFailed(inputs.len());
            assert_eq!(fx, [ClientEffect::Pending(notice)]);
            continue;
        }
        assert!(fx.is_empty());
        client.manager = Manager::default();
        assert!(client.manager.check_pending(&mut client.wallet, true, net.now).is_empty());
        assert_eq!(client.manager.pending().len(), inputs.len());
        assert_eq!(client.wallet.locked, inputs.iter().copied().collect());
        client.wallet.add_tx(tx);
        client.manager.check_pending(&mut client.wallet, true, net.now);
        client.assert_released();
    }
}

/// The wallet undid the call that finished a session: its coins stay pending through the restart,
/// and the next check saves them beside the ones the saved record has.
#[test]
fn restart_after_an_undone_call() {
    let mut net = Net::new();
    let mut client = Client::with_coins(&mut net, 1, 3);
    let earlier = client.wallet.fund(&mut net, &[SMALLEST_DENOMINATION])[0];
    client.wallet.locked.insert(earlier);
    let tx = client.reach_signing(&mut net);
    let (inputs, _) = own_part(&client.wallet, &tx);
    let (locked, reserved) = (client.wallet.locked.clone(), client.wallet.reserved.clone());
    client.message(&mut net, complete(7, PoolMessage::MsgSuccess));
    client.wallet.locked = locked;
    client.wallet.reserved = reserved;
    client.wallet.record = SavedRecord::Found([(earlier, net.now)].into());

    client.manager.restart();
    assert!(client.states().is_empty());
    assert!(client.manager.is_mixing());
    assert_eq!(client.manager.pending().len(), inputs.len());
    assert!(client.manager.check_pending(&mut client.wallet, true, net.now).is_empty());
    let expected = inputs.iter().copied().chain([earlier]).map(|coin| (coin, net.now)).collect();
    assert_eq!(client.wallet.record, SavedRecord::Found(expected));
}

/// The client signs only a final transaction with its own coins and outputs in it, and never when
/// the wallet cannot.
#[test]
fn final_transaction_refusals() {
    for (seed, drop_output, can_sign) in [(1, false, true), (2, true, true), (3, false, false)] {
        let mut net = Net::new();
        let mut client = Client::with_coins(&mut net, seed, 3);
        let entry = client.reach_entry(&mut net);
        let mut outputs = entry.outputs().clone();
        if drop_output {
            outputs.pop();
            outputs.push(txout(SMALLEST_DENOMINATION, key(1)));
        }
        let mixed = DsEntry::new(entry.inputs().clone(), entry.collateral().clone(), outputs);
        let tx = final_tx(&mixed, &mut net.chain);
        client.wallet.can_sign = can_sign;
        let message = |session_id| SessionMessage::FinalTx {
            session_id,
            tx: tx.clone(),
        };
        assert!(client.message(&mut net, message(6)).is_empty());
        assert_eq!(client.states(), [PoolState::AcceptingEntries]);
        let fx = client.message(&mut net, message(7));
        if drop_output || !can_sign {
            assert!(fx.is_empty());
            client.assert_released();
            continue;
        }
        let [
            ClientEffect::SignedInputs {
                peer: MN,
                inputs,
            },
        ] = &fx[..]
        else {
            panic!()
        };
        assert_eq!(inputs.len(), entry.inputs().len());
        assert!(inputs.iter().all(|i| !i.script_sig().as_bytes().is_empty()));
        assert_eq!(client.states(), [PoolState::Signing]);
        assert_eq!(client.statuses(&mut net), ["Found enough users, signing…"]);
    }
}

/// An entry takes coins of one round count only, at most nine, and the most frequent count.
#[test]
fn entry_selection() {
    let mut net = Net::new();
    let mut client = Client::with_coins(&mut net, 1, 3);
    let mixed: BTreeSet<_> =
        (0..12).map(|_| client.wallet.fund_mixed(&mut net, SMALLEST_DENOMINATION, 1)).collect();
    client.reach_queue(&mut net);
    let fx = client.submit(&mut net);
    let ClientEffect::Entry {
        entry,
        ..
    } = &fx[0]
    else {
        panic!()
    };
    assert!((1..=9).contains(&entry.inputs().len()));
    assert_eq!(entry.inputs().len(), entry.outputs().len());
    assert!(entry.inputs().iter().all(|i| mixed.contains(&i.prevout())));
    let scripts: BTreeSet<_> =
        entry.outputs().iter().map(|o| o.script_pubkey().as_bytes().to_vec()).collect();
    assert_eq!(scripts.len(), entry.outputs().len());
    assert_eq!(client.manager.session_infos().next().unwrap().entries_count, 1);

    // The keypool runs out.
    for keys in [0, 2] {
        let mut client = Client::with_coins(&mut net, 2, 9);
        client.reach_queue(&mut net);
        client.wallet.keys_left = Some(keys);
        assert!(client.submit(&mut net).is_empty());
        assert_eq!(client.wallet.keys_left, Some(0));
        assert!(client.wallet.reserved.is_empty());
        assert_eq!(client.wallet.locked.len(), 1);
    }
}

/// A conversion whose coins were spent meanwhile is given up at once.
#[test]
fn conversion_with_a_spent_coin() {
    let mut net = Net::new();
    net.v24 = true;
    let mut client = Client::with_collateral(&mut net, 1, options());
    let coins: Vec<_> =
        (0..10).map(|_| client.wallet.fund_mixed(&mut net, SMALLEST_DENOMINATION, 5)).collect();
    client.reach_queue(&mut net);
    assert_eq!(client.wallet.locked.len(), 11);
    client.wallet.add_tx(tx(vec![txin(coins[3])], vec![txout(1, key(1))]));
    assert!(client.submit(&mut net).is_empty());
    client.assert_released();
}

/// Each session of several has its own masternode and collateral, and no block between them.
#[test]
fn several_sessions() {
    let mut net = Net::new();
    net.masternodes = (1..=5).map(masternode).collect();
    let options = ClientOptions {
        multi_session: true,
        sessions: 3,
        ..options()
    };
    let mut client = Client::new(1, options);
    for _ in 0..3 {
        client.wallet.fund(&mut net, &[MAX_COLLATERAL_AMOUNT]);
        client.wallet.fund(&mut net, &[SMALLEST_DENOMINATION]);
    }
    for sessions in 1..=3 {
        assert_eq!(client.until_effect(&mut net).len(), 1);
        let peer = client.manager.masternodes().last().unwrap().address;
        net.connected.insert(peer, V24);
        assert!(matches!(client.maintain(&mut net)[..], [ClientEffect::Accept { .. }]));
        let accepted = status(sessions as i32, PoolState::Queue, true, PoolMessage::MsgNoErr);
        client.run(&mut net, |m, cx, _| m.process_message(cx, &peer, &accepted));
        assert_eq!(client.states(), vec![PoolState::Queue; sessions]);
        assert_eq!(client.wallet.locked.len(), sessions);
        let masternodes: BTreeSet<_> = client.manager.masternodes().map(|mn| mn.address).collect();
        assert_eq!(masternodes.len(), sessions);
    }

    // The second session's masternode moves the second session only.
    let second = client.manager.masternodes().nth(1).unwrap().clone();
    let fx = client
        .run(&mut net, |m, cx, _| m.try_submit_denominate(cx, &second.pro_tx_hash))
        .expect("a session");
    let [
        ClientEffect::Entry {
            peer,
            entry,
        },
    ] = &fx[..]
    else {
        panic!("{fx:?}")
    };
    assert_eq!(*peer, second.address);
    let waiting = PoolState::Queue;
    assert_eq!(client.states(), [waiting, PoolState::AcceptingEntries, waiting]);
    let tx = final_tx(entry, &mut net.chain);
    let message = SessionMessage::FinalTx {
        session_id: 2,
        tx: tx.clone(),
    };
    let fx = client.run(&mut net, |m, cx, _| m.process_message(cx, &second.address, &message));
    assert!(
        matches!(&fx[..], [ClientEffect::SignedInputs { peer, .. }] if *peer == second.address)
    );
    assert_eq!(client.states(), [waiting, PoolState::Signing, waiting]);
    let message = complete(2, PoolMessage::MsgSuccess);
    client.run(&mut net, |m, cx, _| m.process_message(cx, &second.address, &message));
    assert_eq!(client.states(), [waiting; 2]);
    assert_eq!(client.manager.pending().len(), entry.inputs().len());
    let locked = client.manager.pending().len() + 2;
    assert_eq!(client.wallet.locked.len(), locked);
    client.wallet.add_tx(tx);
    client.manager.check_pending(&mut client.wallet, true, net.now);
    client.run(&mut net, |m, cx, _| m.reset_pool(cx));
    client.assert_released();
}

/// Without a masternode for it, a conversion's coins are free again at once.
#[test]
fn conversion_without_a_masternode() {
    let mut net = Net::new();
    net.v24 = true;
    net.refused.insert(MN);
    let mut client = Client::with_collateral(&mut net, 1, options());
    for _ in 0..10 {
        client.wallet.fund_mixed(&mut net, SMALLEST_DENOMINATION, 5);
    }
    assert!(client.until_effect(&mut net).is_empty());
    assert_eq!(client.wallet.locked.len(), 1, "the collateral");
}

/// A funding transaction that isn't the planned one is dropped with its destinations.
#[test]
fn funding_with_another_fee() {
    let mut net = Net::new();
    let mut client = Client::new(1, options());
    client.wallet.fund(&mut net, &[5 * COIN]);
    client.wallet.extra_fee = 1;
    client.until_effect(&mut net);
    assert_eq!((client.wallet.committed.len(), client.wallet.kept), (0, 0));
    client.assert_released();
    client.wallet.extra_fee = 0;
    // Nor is anything used up when the wallet refuses the planned one.
    client.wallet.refuses_writes = true;
    client.until_effect(&mut net);
    client.manager.updated_block_tip(2);
    client.until_effect(&mut net);
    assert_eq!(client.wallet.kept, 0);
    client.assert_released();
    client.wallet.refuses_writes = false;
    client.until_effect(&mut net);
    assert_eq!(client.wallet.committed.len(), 1);
    assert_eq!(client.wallet.kept as usize, client.wallet.committed[0].outputs().len() - 1);
}

/// The masternodes a new queue leaves alone.
#[test]
fn masternode_choice() {
    let mut net = Net::new();
    let mut client = Client::with_coins(&mut net, 1, 2);
    let attempt = |client: &mut Client, net: &mut Net| {
        let connected = !client.until_effect(net).is_empty();
        client.run(net, |m, cx, _| m.reset_pool(cx));
        client.assert_released();
        connected
    };
    assert!(attempt(&mut client, &mut net));

    // Paid in the next block; on the main network, in the next eight.
    net.height = 1_001;
    assert!(!attempt(&mut client, &mut net));
    net.height = 993;
    assert!(attempt(&mut client, &mut net));
    net.network = Network::Main;
    assert!(attempt(&mut client, &mut net));
    net.height = 994;
    assert!(!attempt(&mut client, &mut net));
    net.network = Network::Testnet3;
    assert!(!attempt(&mut client, &mut net));
    net.height = 900;

    net.threshold_exceeded = true;
    assert!(!attempt(&mut client, &mut net));
    net.threshold_exceeded = false;
    net.refused.insert(MN);
    assert!(!attempt(&mut client, &mut net));
    net.refused.clear();
    assert!(attempt(&mut client, &mut net));

    // Not one used before.
    net.masternodes = (1..=5).map(masternode).collect();
    net.used = [1, 2, 3, 5].map(u256).into();
    client.until_effect(&mut net);
    assert_eq!(client.manager.masternodes().next().unwrap().address, 4);
    client.run(&mut net, |m, cx, _| m.reset_pool(cx));

    // Without masternodes only regtest goes on, to split its funds.
    net.masternodes.clear();
    assert!(!attempt(&mut client, &mut net));
}

/// The oldest used masternodes are forgotten once 90% of the list is used.
#[test]
fn used_masternodes() {
    for (enabled, used, left) in [(100, 90, 90), (100, 91, 62), (189, 171, 118), (1, 1, 0)] {
        let mut net = Net::new();
        net.masternodes = (0..enabled).map(|_| masternode(MN)).collect();
        net.used = (0..used).map(u256).collect();
        // Not enough funds: the pass adds no masternode.
        let mut client = Client::new(1, options());
        assert!(client.until_effect(&mut net).is_empty());
        assert_eq!(net.used.len(), left, "{enabled} {used}");
        assert_eq!(net.used.back().copied(), (left > 0).then(|| u256(used - 1)));
    }
}

/// When the client does nothing.
#[test]
fn idle_client() {
    let mut net = Net::new();
    let idle = |net: &mut Net, change: &dyn Fn(&mut Client, &mut Net)| {
        let mut client = Client::with_coins(net, 1, 2);
        change(&mut client, net);
        assert!(client.until_effect(net).is_empty());
        client.assert_released();
        *net = Net::new();
        client.idle
    };
    idle(&mut net, &|c, _| c.manager.stop_mixing());
    idle(&mut net, &|c, _| c.wallet.is_locked = true);
    idle(&mut net, &|c, _| c.wallet.options.enabled = false);
    idle(&mut net, &|_, n| n.synced = false);
    let reason = idle(&mut net, &|_, n| {
        n.network = Network::Main;
        n.masternodes.clear();
    });
    assert_eq!(reason, Some("No Masternodes detected."));
    idle(&mut net, &|c, _| c.manager.updated_block_tip(0));

    // Everything asked for is mixed.
    let mut client = Client::with_collateral(&mut net, 1, options());
    client.wallet.options.amount = 2;
    client.wallet.fund_mixed(&mut net, STANDARD_DENOMINATIONS[0], 5);
    client.wallet.fund(&mut net, &[SMALLEST_DENOMINATION]);
    assert!(client.until_effect(&mut net).is_empty());
    client.assert_released();

    // Too little.
    let mut client = Client::with_collateral(&mut net, 2, options());
    assert!(client.until_effect(&mut net).is_empty());
    assert_eq!(client.idle, Some("Not enough funds to mix."));
    assert_eq!(client.statuses(&mut net), ["CoinJoin is idle."]);
    client.manager.updated_block_tip(0);
    assert_eq!(client.statuses(&mut net), ["Not enough funds to mix."]);

    // Unconfirmed denominations, unless several sessions may run.
    let mut client = Client::with_coins(&mut net, 3, 2);
    let coin = client.wallet.fund(&mut net, &[SMALLEST_DENOMINATION])[0];
    client.wallet.unconfirmed.insert(coin.txid());
    assert!(client.until_effect(&mut net).is_empty());
    let reason = "Found unconfirmed denominated outputs, will wait till they confirm to continue.";
    assert_eq!(client.idle, Some(reason));
    client.wallet.options.multi_session = true;
    assert!(!client.until_effect(&mut net).is_empty());
}

/// Without disk space a message, a queue too, ends all mixing.
#[test]
fn no_disk_space() {
    let mut net = Net::new();
    let mut client = Client::with_coins(&mut net, 1, 2);
    client.reach_queue(&mut net);
    net.disk_space = false;
    assert!(client.submit(&mut net).is_empty());
    client.assert_released();
    net.disk_space = true;
    client.reach_queue(&mut net);
    net.disk_space = false;
    client.message(&mut net, status(7, PoolState::Queue, true, PoolMessage::MsgNoErr));
    client.assert_released();
    assert!(!client.manager.is_mixing());

    for ready in [false, true] {
        let mut net = Net::new();
        let mut client = Client::with_coins(&mut net, 1, 2);
        client.reach_queue(&mut net);
        net.disk_space = false;
        let dsq = queue(&mut net, ready);
        assert!(client.receive_queue(&mut net, &dsq).is_empty());
        client.assert_released();
        assert!(!client.manager.is_mixing());
        assert!(client.until_effect(&mut net).is_empty());
    }
}

/// `CheckAutomaticBackup`.
#[test]
fn automatic_backups() {
    // The state, whether the client mixes, whether it is still on, and the backups it made.
    let cases = [
        (BackupState::NotNeeded, true, true, 0),
        (BackupState::Disabled, false, false, 0),
        (BackupState::Failed, false, true, 0),
        (BackupState::KeypoolNotFilled, false, true, 0),
        (BackupState::KeysLeft(49), false, false, 0),
        (BackupState::KeysLeft(50), true, true, 1),
        (BackupState::KeysLeft(99), true, true, 1),
        (BackupState::KeysLeft(100), true, true, 0),
    ];
    for (state, mixes, is_mixing, backups) in cases {
        let mut net = Net::new();
        let mut client = Client::with_coins(&mut net, 1, 2);
        client.wallet.backup = state;
        assert_eq!(!client.until_effect(&mut net).is_empty(), mixes, "{state:?}");
        assert_eq!(client.manager.is_mixing(), is_mixing, "{state:?}");
        assert_eq!(client.wallet.backups_made, backups, "{state:?}");
        if state == BackupState::Disabled {
            assert_eq!(client.wallet.backup, BackupState::KeysLeft(0));
        }
    }
    let mut net = Net::new();
    let mut client = Client::with_coins(&mut net, 1, 2);
    client.wallet.backup = BackupState::KeysLeft(99);
    client.manager.disable_auto_backups();
    assert!(client.until_effect(&mut net).is_empty());
    assert_eq!(client.wallet.backups_made, 0);
    assert!(client.manager.is_mixing());
}

/// A collateral is reused while it is valid. It pays exactly the collateral amount when there is
/// change, and everything to an OP_RETURN otherwise.
#[test]
fn collateral_transaction() {
    for (value, output) in [
        (MAX_COLLATERAL_AMOUNT, MAX_COLLATERAL_AMOUNT - COLLATERAL_AMOUNT),
        (2 * COLLATERAL_AMOUNT, COLLATERAL_AMOUNT),
        (2 * COLLATERAL_AMOUNT - 1, 0),
    ] {
        let mut net = Net::new();
        let mut client = Client::new(1, options());
        client.wallet.fund(&mut net, &[value]);
        client.wallet.fund(&mut net, &[SMALLEST_DENOMINATION]);
        let sent = |client: &mut Client, net: &mut Net| {
            let accept = (0..40)
                .flat_map(|_| client.maintain(net))
                .find_map(|effect| match effect {
                    ClientEffect::Accept {
                        accept,
                        ..
                    } => Some(accept),
                    _ => None,
                })
                .expect("a request");
            client.message(net, status(0, PoolState::Queue, false, PoolMessage::ErrRecent));
            accept.collateral().clone()
        };
        let first = sent(&mut client, &mut net);
        assert_eq!(first.outputs().len(), 1);
        assert_eq!(first.outputs()[0].value(), output);
        assert_eq!(first.outputs()[0].script_pubkey().as_bytes() == [0x6a], output == 0);
        assert_eq!(sent(&mut client, &mut net), first);
        assert_eq!(client.wallet.kept, u32::from(output > 0));

        // Spent meanwhile.
        client.wallet.add_tx(first.clone());
        net.connect_tx(&first);
        client.wallet.fund(&mut net, &[value]);
        assert_ne!(sent(&mut client, &mut net), first);
    }
}

// ---------------------------------------------------------------------------------------------
// Core's funding transactions
// ---------------------------------------------------------------------------------------------

fn int(v: &Value) -> i64 {
    v.as_i64().unwrap_or_else(|| panic!("{v} is not an integer"))
}

/// `[[value, count], ..]`, repeated.
fn repeated(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().expect("rows").iter().flat_map(|row| {
        std::iter::repeat_n(&row[0], usize::try_from(int(&row[1])).expect("a count"))
    })
}

fn sorted(values: impl Iterator<Item = i64>) -> Vec<i64> {
    let mut values: Vec<_> = values.collect();
    values.sort_unstable();
    values
}

/// Each pass of Core's client over a wallet with nobody to mix with: from the same coins, the same
/// inputs, outputs and fee, or no transaction.
#[test]
fn funding_matches_core() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/core_funding.json");
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("JSON");
    let mut made_any = 0;
    for case in vectors["cases"].as_array().expect("cases") {
        let options = ClientOptions {
            enabled: true,
            amount: int(&case["amount"]) as i32,
            denoms_goal: int(&case["denoms_goal"]) as i32,
            denoms_hard_cap: int(&case["denoms_hard_cap"]) as i32,
            ..ClientOptions::default()
        };
        for (i, step) in case["steps"].as_array().expect("steps").iter().enumerate() {
            let name = format!("{} step {i}", case["name"]);
            let mut net = Net::new();
            net.masternodes.clear();
            let mut client = Client::new(1, options);
            for address in repeated(&step["coins"]) {
                let coins: Vec<_> = address.as_array().expect("coins").iter().map(int).collect();
                client.wallet.fund(&mut net, &coins);
            }
            assert!((0..5).all(|_| client.maintain(&mut net).is_empty()));
            let made = std::mem::take(&mut client.wallet.committed);
            assert!(client.wallet.reserved.is_empty());
            let expected = &step["made"];
            if expected.is_null() {
                assert_eq!(made, [], "{name}");
                continue;
            }
            made_any += 1;
            assert_eq!(made.len(), 1, "{name}");
            let inputs = made[0]
                .inputs()
                .iter()
                .map(|i| client.wallet.output(&i.prevout()).expect("a wallet coin").value());
            let expected_inputs = sorted(repeated(&expected["inputs"]).map(int));
            assert_eq!(sorted(inputs), expected_inputs, "{name}");
            let outputs = made[0].outputs().iter().map(TxOut::value);
            assert_eq!(sorted(outputs), sorted(repeated(&expected["outputs"]).map(int)), "{name}");
        }
    }
    assert!(made_any >= 15, "{made_any}");
}
