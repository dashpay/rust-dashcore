use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use bitcoin_hashes::{hash160, sha256};
use dash_consensus::TxRef;
use dash_consensus::primitives::{BlockHash, OutPoint, TxHash};
use dashd_lockedpool::Secure;

use super::chain::FakeChain;
use super::ops::{Ops, not_modelled};
use super::{Listeners, Mark, WITHIN, lock, may_wait};
use crate::chain::*;
use crate::error::WalletError;
use crate::events::{ChangeType, Subscription, TxNotice, WalletListener};
use crate::keys::*;
use crate::ops::*;
use crate::wallet::*;
use crate::{Amount, KeyId, Script};

/// Core's `TIMESTAMP_WINDOW`: how much older a block of a key's time may be.
const TIMESTAMP_WINDOW: i64 = 2 * 60 * 60;

pub(super) type Result<T> = std::result::Result<T, WalletError>;

/// Called with the wallet's name.
pub(super) type Notice = Arc<dyn Fn(&str, &dyn WalletListener) + Send + Sync>;

/// What a test sets in a [`FakeWallet`], and what the wallet answers from.
#[derive(Clone)]
pub struct FakeData {
    /// The [`flags`].
    pub flags: u64,
    pub version: i32,
    pub birth_time: Option<i64>,
    pub scan_owed: Option<i64>,
    /// The stored locator. Closing the wallet writes it.
    pub best_block: Vec<BlockHash>,
    pub pay_tx_fee: Amount,
    pub balances: Balances,
    /// In listing order.
    pub coins: Vec<FakeCoin>,
    pub txs: BTreeMap<TxHash, FakeTx>,
    /// The scripts the wallet owns, watches or solves for; its own keys' are in it. One it only
    /// solves for is not [`mine`](FakeScript::mine).
    /// Origins of keys that the wallet only meets in a script.
    pub origins: BTreeMap<KeyId, KeyOrigin>,
    pub scripts: BTreeMap<Script, FakeScript>,
    pub address_groupings: Vec<Vec<Script>>,
    pub address_balances: Vec<(Script, Amount)>,
    pub descriptors: Vec<DescriptorInfo>,
    pub hd: Option<HdInfo>,
    pub hd_seed: Vec<u8>,
    /// The mnemonic and its passphrase; every descriptor counts as made from them.
    pub mnemonic: Option<(String, String)>,
    /// `-keypool`.
    pub key_pool: u32,
    pub keys_left_since_backup: i64,
    /// The state of the automatic backups, when not that of the wallet's kind with none made.
    pub auto_backup: Option<AutoBackup>,
    /// How often it was asked for a backup.
    pub auto_backups: u32,
    /// Refuse each one.
    pub auto_backup_error: Option<WalletError>,
    pub fully_mixed: BTreeSet<OutPoint>,
    pub anonymizable_balance: Amount,
    pub minimum_fee_rate: (Amount, FeeReason),
    pub max_signed_size: Option<u32>,
    pub fee_limits: FeeLimits,
    /// The coin control of each transaction it was asked to make.
    pub controls: Vec<CoinControl>,
    /// The template of each `fund_transaction`. Check that its inputs name the coins the caller
    /// chose: a wallet returns them and the inputs it adds, and drops a coin that
    /// [`CoinControl::selected_inputs`] has and the template lacks.
    // Core: wallet/spend.cpp:1287-1292
    pub templates: Vec<TxRef>,
}

#[derive(Clone, Debug)]
pub struct FakeCoin {
    pub coin: Coin,
    pub spent: bool,
    /// The types it is besides [`CoinType::All`].
    pub types: Vec<CoinType>,
}

/// A transaction with what the ledger says of it.
#[derive(Clone)]
pub struct FakeTx {
    pub tx: WalletTx,
    pub conflicts: Vec<TxHash>,
    pub amounts: TxAmounts,
    pub trusted: bool,
    pub credit: Amount,
    pub debit: Amount,
}

impl From<WalletTx> for FakeTx {
    fn from(tx: WalletTx) -> Self {
        FakeTx {
            tx,
            conflicts: Vec::new(),
            amounts: TxAmounts::default(),
            trusted: false,
            credit: 0,
            debit: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FakeScript {
    pub mine: IsMine,
    /// `None` when the wallet cannot solve for it.
    pub solving: Option<SolvingData>,
    pub parent_descriptor: Option<String>,
    /// Of its key or, for a P2SH script, of its redeem script.
    pub timestamp: Option<i64>,
}

#[derive(Clone)]
pub(super) struct FakeKey {
    secret: [u8; 32],
    compressed: bool,
    pub public: PubKeyInfo,
}

impl FakeKey {
    pub fn load(&self) -> WalletKey {
        WalletKey::new(Secure::from_slice(&self.secret), self.compressed).expect("it was a key")
    }
}

/// A wallet's "file". `with` works on a copy and puts it back when it commits.
#[derive(Clone)]
pub(super) struct State {
    pub data: FakeData,
    /// `None` in an unencrypted wallet.
    pub passphrase: Option<Vec<u8>>,
    pub lock: LockState,
    /// Core's `nRelockTime`.
    pub relock_time: i64,
    pub keys: BTreeMap<KeyId, FakeKey>,
    /// By [`Pool`].
    pub pools: [VecDeque<KeyId>; 3],
    pub reserved: BTreeMap<u64, (Pool, KeyId)>,
    pub next_token: u64,
    pub address_book: BTreeMap<Script, AddressBookEntry>,
    pub dest_data: BTreeMap<(Script, String), Vec<u8>>,
    pub locked_coins: BTreeSet<OutPoint>,
    /// The locks that are back after a restart.
    pub stored_coin_locks: BTreeSet<OutPoint>,
    pub ext: BTreeMap<&'static str, BTreeMap<Vec<u8>, Vec<u8>>>,
    pub coinjoin_salt: [u8; 32],
    pub next_order_pos: i64,
    /// How many keys [`State::new_key`] made.
    made_keys: u64,
    generation: u64,
    import_generation: u64,
    pub notices: Vec<Notice>,
    pub broadcasts: Vec<TxRef>,
    /// What an error of the closure leaves, once it submitted something.
    submitted: Option<Box<State>>,
}

impl State {
    pub fn new(flags: u64) -> State {
        State {
            data: FakeData {
                flags,
                version: 120_200,
                birth_time: None,
                scan_owed: None,
                best_block: Vec::new(),
                pay_tx_fee: 0,
                balances: Balances::default(),
                coins: Vec::new(),
                txs: BTreeMap::new(),
                origins: BTreeMap::new(),
                scripts: BTreeMap::new(),
                address_groupings: Vec::new(),
                address_balances: Vec::new(),
                descriptors: Vec::new(),
                hd: None,
                hd_seed: Vec::new(),
                mnemonic: None,
                key_pool: 3,
                keys_left_since_backup: 0,
                auto_backup: None,
                auto_backups: 0,
                auto_backup_error: None,
                fully_mixed: BTreeSet::new(),
                anonymizable_balance: 0,
                minimum_fee_rate: (1000, FeeReason::Fallback),
                max_signed_size: None,
                fee_limits: FeeLimits {
                    wallet_min_fee: 1000,
                    max_tx_fee: 10_000_000,
                    fallback_allowed: true,
                    discard_rate: 10_000,
                },
                controls: Vec::new(),
                templates: Vec::new(),
            },
            passphrase: None,
            lock: LockState::Unencrypted,
            relock_time: 0,
            keys: BTreeMap::new(),
            pools: Default::default(),
            reserved: BTreeMap::new(),
            next_token: 0,
            address_book: BTreeMap::new(),
            dest_data: BTreeMap::new(),
            locked_coins: BTreeSet::new(),
            stored_coin_locks: BTreeSet::new(),
            ext: BTreeMap::new(),
            coinjoin_salt: [0; 32],
            next_order_pos: 0,
            made_keys: 0,
            generation: 0,
            import_generation: 0,
            notices: Vec::new(),
            broadcasts: Vec::new(),
            submitted: None,
        }
    }

    pub fn kind(&self) -> WalletKind {
        match self.data.flags & flags::DESCRIPTORS {
            0 => WalletKind::Legacy,
            _ => WalletKind::Descriptor,
        }
    }

    pub fn notify(&mut self, notice: impl Fn(&str, &dyn WalletListener) + Send + Sync + 'static) {
        self.notices.push(Arc::new(notice));
    }

    /// What was written so far stays. With `accepted` the queued transactions are in the mempool
    /// from here on, though the chain gets them only after the scope.
    pub fn submit(&mut self, accepted: bool) {
        if accepted {
            for tx in &self.broadcasts {
                if let Some(tx) = self.data.txs.get_mut(&tx.txid()) {
                    tx.tx.state = TxState::InMempool;
                }
            }
        }
        self.submitted = None;
        self.submitted = Some(Box::new(self.clone()));
    }

    pub fn set_lock(&mut self, state: LockState) {
        self.lock = state;
        self.notify(move |wallet, l| l.lock_state_changed(wallet, state));
    }

    pub fn tx_changed(&mut self, txid: TxHash, change: ChangeType, state: TxState) {
        let notice = TxNotice {
            txid,
            change,
            state,
        };
        self.notify(move |wallet, l| l.transaction_changed(wallet, &notice));
    }

    /// `AddToWallet`'s two notices.
    pub fn tx_added(&mut self, txid: TxHash, change: ChangeType, state: TxState) {
        self.tx_changed(txid, change, state);
        let block = match state {
            TxState::Confirmed {
                block,
                height,
                ..
            } => Some(BlockKey {
                hash: block,
                height,
            }),
            _ => None,
        };
        self.notify(move |wallet, l| l.transaction_added(wallet, &txid, block.as_ref()));
    }

    pub fn put_tx(&mut self, tx: FakeTx) {
        let (txid, state) = (tx.tx.tx.txid(), tx.tx.state);
        self.next_order_pos = self.next_order_pos.max(tx.tx.order_pos + 1);
        let change = match self.data.txs.insert(txid, tx) {
            Some(_) => ChangeType::Updated,
            None => ChangeType::New,
        };
        self.tx_added(txid, change, state);
    }

    /// Adds a key and its P2PKH script, which is the wallet's from now on.
    pub fn put_key(&mut self, key: &WalletKey, origin: Option<KeyOrigin>, time: i64) -> Script {
        let public = PubKeyInfo {
            pubkey: key.pubkey().to_vec(),
            origin,
        };
        let script = p2pkh(&key.key_id());
        self.data.scripts.insert(
            script.clone(),
            FakeScript {
                mine: IsMine::SPENDABLE,
                solving: Some(SolvingData {
                    redeem_scripts: Vec::new(),
                    pubkeys: vec![public.clone()],
                }),
                parent_descriptor: None,
                timestamp: Some(time),
            },
        );
        self.keys.insert(
            key.key_id(),
            FakeKey {
                secret: **key.secret(),
                compressed: key.compressed(),
                public,
            },
        );
        script
    }

    /// A key no other wallet has.
    pub fn new_key(&mut self, wallet: &str, time: i64) -> KeyId {
        self.made_keys += 1;
        let secret = sha256::Hash::hash(format!("{wallet}/{}", self.made_keys).as_bytes());
        let key = WalletKey::new(Secure::from_slice(&secret.to_byte_array()), true);
        let key = key.expect("a hash is a valid key");
        self.put_key(&key, None, time);
        key.key_id()
    }

    /// The scripts it owns or watches.
    fn watched(&self) -> impl Iterator<Item = &Script> {
        let scripts = self.data.scripts.iter().filter(|(_, known)| !known.mine.is_empty());
        scripts.map(|(script, _)| script)
    }

    pub fn makes_keys(&self) -> bool {
        self.data.flags & (flags::DISABLE_PRIVATE_KEYS | flags::BLANK_WALLET) == 0
    }

    pub fn require(&self, use_: KeyUse) -> Result<()> {
        let mixing = matches!(use_, KeyUse::CoinJoin | KeyUse::KeyPoolTopUp);
        match self.lock {
            LockState::Unencrypted | LockState::Unlocked => Ok(()),
            LockState::UnlockedMixingOnly if mixing => Ok(()),
            _ if use_ == KeyUse::KeyPoolTopUp => Err(pool_ran_out()),
            _ => Err(WalletError::UnlockNeeded(
                "Error: Please enter the wallet passphrase with walletpassphrase first.".into(),
            )),
        }
    }

    /// `TopUp`: does nothing when the wallet makes no keys or its lock state does not allow it. A
    /// descriptor wallet needs no secret key for it.
    pub fn fill_pools(&mut self, wallet: &str, size: Option<u32>, time: i64) {
        let allowed =
            self.kind() == WalletKind::Descriptor || self.require(KeyUse::KeyPoolTopUp).is_ok();
        if !self.makes_keys() || !allowed {
            return;
        }
        let size = size.unwrap_or(self.data.key_pool).max(1) as usize;
        let made = self.made_keys;
        for pool in 0..self.pools.len() {
            while self.pools[pool].len() < size {
                let key = self.new_key(wallet, time);
                self.pools[pool].push_back(key);
            }
        }
        if self.made_keys > made {
            self.notify(|wallet, l| l.can_get_addresses_changed(wallet));
        }
    }

    pub fn encrypt(&mut self, passphrase: &SecretBytes) {
        self.passphrase = Some(passphrase.as_bytes().to_vec());
        self.set_lock(LockState::Locked);
    }

    /// What closing the file leaves in it.
    pub fn close(&mut self) {
        if self.passphrase.is_some() {
            self.lock = LockState::Locked;
        }
        self.relock_time = 0;
        for (pool, key) in std::mem::take(&mut self.reserved).into_values().rev() {
            self.pools[pool as usize].push_front(key);
        }
        self.locked_coins = self.stored_coin_locks.clone();
    }
}

pub(super) fn pool_ran_out() -> WalletError {
    WalletError::KeypoolRanOut("Error: Keypool ran out, please call keypoolrefill first".into())
}

pub(super) fn hash160(bytes: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(bytes).to_byte_array()
}

/// The script that pays to a key.
pub(super) fn p2pkh(id: &KeyId) -> Script {
    [&[0x76, 0xa9, 20][..], id, &[0x88, 0xac]].concat()
}

/// The one that pays to a key by its bytes, `pubkey`.
pub(super) fn p2pk(pubkey: &[u8]) -> Script {
    let len = u8::try_from(pubkey.len()).expect("a public key has at most 65 bytes");
    [&[len][..], pubkey, &[0xac]].concat()
}

/// The one that pays to a redeem script.
pub(super) fn p2sh(redeem_script: &[u8]) -> Script {
    [&[0xa9, 20][..], &hash160(redeem_script), &[0x87]].concat()
}

/// The script of the address that `script` pays to.
// Core: script/standard.cpp:161 ExtractDestination
pub(super) fn destination(script: &[u8]) -> Option<Script> {
    match script {
        [0x76, 0xa9, 20, id @ .., 0x88, 0xac] if id.len() == 20 => Some(script.to_vec()),
        [0xa9, 20, id @ .., 0x87] if id.len() == 20 => Some(script.to_vec()),
        [33, pubkey @ .., 0xac] if pubkey.len() == 33 && matches!(pubkey[0], 2 | 3) => {
            Some(p2pkh(&hash160(pubkey)))
        }
        [65, pubkey @ .., 0xac] if pubkey.len() == 65 && matches!(pubkey[0], 4 | 6 | 7) => {
            Some(p2pkh(&hash160(pubkey)))
        }
        _ => None,
    }
}

/// A wallet in memory: see [`fake`](crate::fake).
pub struct FakeWallet {
    me: Weak<FakeWallet>,
    name: String,
    kind: WalletKind,
    pub(super) chain: Arc<FakeChain>,
    file: Arc<Mutex<State>>,
    /// Core's `m_unlock_mutex`.
    unlocking: Mutex<()>,
    /// Core's `m_relock_mutex`.
    relocking: Mutex<()>,
    scan: Mutex<Option<Scan>>,
    last_block: Mutex<Option<BlockKey>>,
    fail_next_write: Mutex<Option<WalletError>>,
    created: Mutex<VecDeque<Result<Created>>>,
    listeners: Listeners<dyn WalletListener>,
    handler: Mutex<Option<Box<dyn Handler>>>,
    /// Disconnected once the last handle is gone and the file is closed.
    pub(super) closed: Mutex<Option<Receiver<()>>>,
    _open: Sender<()>,
}

#[derive(Default)]
struct Scan {
    with_passphrase: bool,
    aborting: bool,
    /// The relock time of a timer that came due during a scan made with a passphrase.
    relock_due: Option<i64>,
}

struct Reservation(Weak<FakeWallet>);

impl RescanReservation for Reservation {}

impl Drop for Reservation {
    fn drop(&mut self) {
        let Some(wallet) = self.0.upgrade() else {
            return;
        };
        let scan = lock(&wallet.scan).take();
        if let Some(relock_time) = scan.and_then(|scan| scan.relock_due) {
            wallet.relock(relock_time);
        }
    }
}

struct Sink(Weak<FakeWallet>);

impl Sink {
    /// Moves the last block to `key` when `moves` allows it from the height it has.
    fn move_last_block(&self, key: BlockKey, moves: impl FnOnce(i32) -> bool) {
        if let Some(wallet) = self.0.upgrade() {
            let mut last = lock(&wallet.last_block);
            if last.is_none_or(|last| moves(last.height)) {
                *last = Some(key);
            }
        }
    }
}

impl ChainNotifications for Sink {
    fn transaction_added_to_mempool(&self, _tx: &TxRef, _accept_time: i64, _sequence: u64) {}
    fn transaction_removed_from_mempool(
        &self,
        _tx: &TxRef,
        _reason: MempoolRemovalReason,
        _sequence: u64,
    ) {
    }
    fn block_connected(&self, block: &BlockInfo) {
        self.advanced(&block.key);
    }
    fn block_disconnected(&self, block: &BlockInfo) {
        self.rewound(&BlockKey {
            hash: block.prev,
            height: block.key.height - 1,
        });
    }
    fn updated_block_tip(&self) {}
    /// Stored where the chain scans for its wallets.
    fn chain_state_flushed(&self, locator: &[BlockHash]) {
        if let Some(wallet) = self.0.upgrade().filter(|wallet| wallet.chain.scans_for_wallets()) {
            lock(&wallet.file).data.best_block = locator.to_vec();
        }
    }
    fn notify_chain_lock(&self, block: &BlockKey) {
        if let Some(wallet) = self.0.upgrade() {
            wallet.listeners.each(|l| l.chain_lock_received(&wallet.name, block.height));
        }
    }
    fn notify_transaction_lock(&self, tx: &TxRef) {
        let Some(wallet) = self.0.upgrade() else {
            return;
        };
        let txid = tx.txid();
        let known = lock(&wallet.file).data.txs.contains_key(&txid);
        if known {
            wallet.listeners.each(|l| l.instant_lock_received(&wallet.name, &txid));
        }
    }
    fn advanced(&self, to: &BlockKey) {
        self.move_last_block(*to, |last| last < to.height);
    }
    fn rewound(&self, to: &BlockKey) {
        self.move_last_block(*to, |last| last > to.height);
    }
}

impl FakeWallet {
    pub(super) fn open(
        name: &str,
        file: Arc<Mutex<State>>,
        chain: Arc<FakeChain>,
    ) -> Arc<FakeWallet> {
        let (open, closed) = mpsc::channel();
        let kind = lock(&file).kind();
        let locator = lock(&file).data.best_block.clone();
        let last_block = if chain.scans_for_wallets() && !locator.is_empty() {
            chain.find_locator_fork(&locator).and_then(|height| {
                let hash = chain.block_hash(height)?;
                Some(BlockKey {
                    hash,
                    height,
                })
            })
        } else {
            chain.tip()
        };
        let wallet = Arc::new_cyclic(|me| FakeWallet {
            me: me.clone(),
            name: name.to_owned(),
            kind,
            last_block: Mutex::new(last_block),
            chain,
            file,
            unlocking: Mutex::default(),
            relocking: Mutex::default(),
            scan: Mutex::default(),
            fail_next_write: Mutex::default(),
            created: Mutex::default(),
            listeners: Listeners::new(),
            handler: Mutex::default(),
            closed: Mutex::new(Some(closed)),
            _open: open,
        });
        let handler = wallet.chain.handle_notifications(wallet.sink());
        *lock(&wallet.handler) = Some(handler);
        wallet
    }

    pub(super) fn sink(&self) -> Arc<dyn ChainNotifications> {
        Arc::new(Sink(self.me.clone()))
    }

    /// Changes the wallet's data at once. The listeners hear only of new scripts.
    pub fn edit<T>(&self, f: impl FnOnce(&mut FakeData) -> T) -> T {
        self.change(|state| f(&mut state.data))
    }

    /// Adds or replaces a transaction, and tells the listeners.
    pub fn put_tx(&self, tx: FakeTx) {
        self.change(|state| state.put_tx(tx));
    }

    /// Adds a key the wallet can sign with, and returns its P2PKH script.
    pub fn put_key(&self, key: &WalletKey, origin: Option<KeyOrigin>) -> Script {
        let time = self.chain.now();
        self.change(|state| state.put_key(key, origin, time))
    }

    fn change<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        let (out, notices) = self.commit(|state| Ok(f(state))).expect("f cannot fail");
        self.tell(notices);
        out
    }

    /// Makes the next write inside a [`with`](Wallet::with) fail with `error` after its work is
    /// done, so that it has something to leave behind.
    pub fn fail_next_write(&self, error: WalletError) {
        *lock(&self.fail_next_write) = Some(error);
    }

    pub(super) fn take_failure(&self) -> Result<()> {
        lock(&self.fail_next_write).take().map_or(Ok(()), Err)
    }

    /// Like a wallet that was loaded while the chain had no tip.
    pub fn forget_last_block(&self) {
        *lock(&self.last_block) = None;
    }

    /// Queues what one call of `create_transaction` or `fund_transaction` returns.
    pub fn push_created(&self, created: Result<Created>) {
        lock(&self.created).push_back(created);
    }

    pub(super) fn next_created(&self) -> Option<Result<Created>> {
        lock(&self.created).pop_front()
    }

    pub(super) fn disconnect(&self) {
        let handler = lock(&self.handler).take();
        drop(handler);
    }

    pub(super) fn last_block(&self) -> Option<BlockKey> {
        *lock(&self.last_block)
    }

    fn relocking_after_scan(&self) -> MutexGuard<'_, ()> {
        loop {
            let relocking = lock(&self.relocking);
            if !lock(&self.scan).as_ref().is_some_and(|scan| scan.with_passphrase) {
                return relocking;
            }
            drop(relocking);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A scope, with the notices to give once every lock is released.
    fn silently(
        &self,
        f: &mut dyn FnMut(&mut dyn WalletOps) -> Result<()>,
    ) -> (Vec<Notice>, Result<()>) {
        let mut done = Ok(());
        let committed = self.commit(|state| {
            let _within = Mark::new(&WITHIN);
            let out = f(&mut Ops {
                wallet: self,
                state,
            });
            let submitted = state.submitted.take();
            if let Err(e) = out {
                *state = *submitted.ok_or_else(|| e.clone())?;
                done = Err(e);
            }
            Ok((std::mem::take(&mut state.broadcasts), state.data.fee_limits.max_tx_fee))
        });
        let ((broadcasts, max_fee), mut notices) = match committed {
            Ok(committed) => committed,
            Err(e) => return (Vec::new(), Err(e)),
        };
        // The state lock is released, unlike in the real wallet: the chain's sinks run on this
        // thread and may take it.
        for tx in broadcasts {
            if self.chain.broadcast_transaction(&tx, max_fee, true).is_err() {
                continue;
            }
            let txid = tx.txid();
            let accepted = self.commit(|state| {
                if let Some(tx) = state.data.txs.get_mut(&txid) {
                    tx.tx.state = TxState::InMempool;
                    state.tx_added(txid, ChangeType::Updated, TxState::InMempool);
                }
                Ok(())
            });
            notices.extend(accepted.expect("it cannot fail").1);
        }
        (notices, done)
    }

    /// Runs `f` on a copy of the state that replaces it when `f` returns Ok, and returns the
    /// notices to give once every lock is released.
    fn commit<T>(&self, f: impl FnOnce(&mut State) -> Result<T>) -> Result<(T, Vec<Notice>)> {
        let mut state = lock(&self.file);
        let mut next = state.clone();
        let out = f(&mut next)?;
        let before: BTreeSet<&Script> = state.watched().collect();
        let scripts: Vec<Script> =
            next.watched().filter(|script| !before.contains(script)).cloned().collect();
        if scripts.len() as u64 > next.made_keys - state.made_keys {
            next.import_generation += 1;
        }
        if !scripts.is_empty() {
            next.generation += 1;
            let generation = next.generation;
            next.notify(move |wallet, l| l.scripts_added(wallet, &scripts, generation));
        }
        let notices = std::mem::take(&mut next.notices);
        *state = next;
        Ok((out, notices))
    }

    pub(super) fn take_notices(&self) -> Vec<Notice> {
        std::mem::take(&mut lock(&self.file).notices)
    }

    pub(super) fn tell(&self, notices: Vec<Notice>) {
        for notice in notices {
            self.listeners.each(|listener| notice(&self.name, listener));
        }
    }

    /// Core's texts name what the scan is in the way of.
    fn refuse_during_scan(&self, before: &str) -> Result<()> {
        match &*lock(&self.scan) {
            Some(scan) if scan.with_passphrase => Err(WalletError::Wallet(format!(
                "Error: the wallet is currently being used to rescan the blockchain for related \
                 transactions. Please call `abortrescan` before {before}."
            ))),
            _ => Ok(()),
        }
    }

    /// The relock timer's callback: locks if no later call changed the relock time.
    // Core: wallet/rpc/encrypt.cpp:111
    fn relock(&self, relock_time: i64) {
        let notices = {
            let _relocking = lock(&self.relocking);
            if let Some(scan) = lock(&self.scan).as_mut().filter(|scan| scan.with_passphrase) {
                scan.relock_due = Some(relock_time);
                return;
            }
            let locked = self.commit(|state| {
                if state.relock_time == relock_time && state.lock != LockState::Locked {
                    state.set_lock(LockState::Locked);
                    state.relock_time = 0;
                }
                Ok(())
            });
            locked.expect("it cannot fail").1
        };
        self.tell(notices);
    }

    fn check_reservation(&self, reservation: &dyn RescanReservation) -> Result<()> {
        let any: &dyn Any = reservation;
        match any.downcast_ref::<Reservation>() {
            Some(Reservation(wallet)) if wallet.ptr_eq(&self.me) => Ok(()),
            _ => Err(WalletError::Misc("the reservation is not this wallet's".into())),
        }
    }
}

impl Drop for FakeWallet {
    fn drop(&mut self) {
        self.disconnect();
        let locator = self.last_block().map(|key| self.chain.active_chain_locator(&key.hash));
        let mut file = lock(&self.file);
        file.data.best_block = locator.unwrap_or_default();
        file.close();
    }
}

fn not_empty(passphrase: &SecretBytes) -> Result<()> {
    match passphrase.as_bytes() {
        [] => Err(WalletError::InvalidParameter("passphrase cannot be empty".into())),
        _ => Ok(()),
    }
}

/// Core's text for a wrong passphrase; `text` is the one for a passphrase with a null character.
pub(super) const WRONG_WITH_NULL: &str = "Error: The wallet passphrase entered is incorrect. It contains a null character (ie - a zero \
     byte). If the passphrase was set with a version of this software prior to 23.0, please try \
     again with only the characters up to — but not including — the first null character. If this \
     is successful, please set a new passphrase to avoid this issue in the future.";

pub(super) fn wrong_passphrase(passphrase: &SecretBytes, text: &str) -> WalletError {
    WalletError::PassphraseIncorrect(if passphrase.as_bytes().contains(&0) {
        text.to_owned()
    } else {
        "Error: The wallet passphrase entered was incorrect.".to_owned()
    })
}

pub(super) fn unencrypted(command: &str) -> WalletError {
    WalletError::WrongEncState(format!(
        "Error: running with an unencrypted wallet, but {command} was called."
    ))
}

impl Wallet for FakeWallet {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> WalletKind {
        self.kind
    }

    fn sync_with_chain(&self) -> Result<()> {
        may_wait()?;
        Ok(self.chain.sync_notifications()?)
    }

    fn with(&self, f: &mut dyn FnMut(&mut dyn WalletOps) -> Result<()>) -> Result<()> {
        let (notices, done) = self.silently(f);
        self.tell(notices);
        done
    }

    fn with_no_unlocked_scan(
        &self,
        f: &mut dyn FnMut(&mut dyn WalletOps) -> Result<()>,
    ) -> Result<()> {
        may_wait()?;
        let relocking = self.relocking_after_scan();
        let (notices, done) = self.silently(f);
        drop(relocking);
        self.tell(notices);
        done
    }

    fn encrypt(&self, passphrase: &SecretBytes) -> Result<()> {
        may_wait()?;
        let relocking = self.relocking_after_scan();
        let ((), notices) = self.commit(|state| {
            if state.data.flags & flags::DISABLE_PRIVATE_KEYS != 0 {
                return Err(WalletError::EncryptionFailed(
                    "Error: wallet does not contain private keys, nothing to encrypt.".into(),
                ));
            }
            if state.passphrase.is_some() {
                return Err(WalletError::WrongEncState(
                    "Error: running with an encrypted wallet, but encryptwallet was called.".into(),
                ));
            }
            not_empty(passphrase)?;
            state.encrypt(passphrase);
            Ok(())
        })?;
        drop(relocking);
        self.tell(notices);
        Ok(())
    }

    fn unlock(&self, passphrase: &SecretBytes, timeout_secs: i64, mixing_only: bool) -> Result<()> {
        // Core: wallet/rpc/encrypt.cpp:62
        const MAX_SLEEP_TIME: i64 = 100_000_000;
        let timeout = timeout_secs.min(MAX_SLEEP_TIME);
        let unlocking = lock(&self.unlocking);
        let (relock_time, notices) = self.commit(|state| {
            let Some(right) = &state.passphrase else {
                return Err(unencrypted("walletpassphrase"));
            };
            if timeout < 0 {
                return Err(WalletError::InvalidParameter("Timeout cannot be negative.".into()));
            }
            if mixing_only && state.lock == LockState::Unlocked {
                return Err(WalletError::AlreadyUnlocked(
                    "Error: Wallet is already fully unlocked.".into(),
                ));
            }
            not_empty(passphrase)?;
            if passphrase.as_bytes() != right {
                return Err(wrong_passphrase(passphrase, WRONG_WITH_NULL));
            }
            if state.lock != LockState::Unlocked {
                state.set_lock(match mixing_only {
                    true => LockState::UnlockedMixingOnly,
                    false => LockState::Unlocked,
                });
            }
            state.relock_time = self.chain.now() + timeout;
            let relock_time = state.relock_time;
            state.fill_pools(&self.name, None, self.chain.now());
            Ok(relock_time)
        })?;
        let me = self.me.clone();
        let relock = move || {
            if let Some(wallet) = me.upgrade() {
                wallet.relock(relock_time);
            }
        };
        self.chain.run_later(&format!("lockwallet({})", self.name), timeout, Box::new(relock));
        drop(unlocking);
        self.tell(notices);
        Ok(())
    }

    fn lock(&self) -> Result<()> {
        let relocking = lock(&self.relocking);
        let ((), notices) = self.commit(|state| {
            if state.passphrase.is_none() {
                return Err(unencrypted("walletlock"));
            }
            self.refuse_during_scan("locking the wallet")?;
            state.set_lock(LockState::Locked);
            state.relock_time = 0;
            Ok(())
        })?;
        drop(relocking);
        self.tell(notices);
        Ok(())
    }

    fn change_passphrase(&self, old: &SecretBytes, new: &SecretBytes) -> Result<()> {
        let relocking = lock(&self.relocking);
        let (changed, notices) = self.commit(|state| {
            let Some(right) = &state.passphrase else {
                return Err(unencrypted("walletpassphrasechange"));
            };
            self.refuse_during_scan("changing the passphrase")?;
            not_empty(old)?;
            not_empty(new)?;
            if old.as_bytes() == right {
                state.passphrase = Some(new.as_bytes().to_vec());
                return Ok(true);
            }
            // Core locks before it tries the passphrase and stays locked when it is wrong.
            state.set_lock(LockState::Locked);
            Ok(false)
        })?;
        drop(relocking);
        self.tell(notices);
        changed.then_some(()).ok_or_else(|| {
            wrong_passphrase(
                old,
                "Error: The old wallet passphrase entered is incorrect. It contains a null \
                 character (ie - a zero byte). If the old passphrase was set with a version of \
                 this software prior to 23.0, please try again with only the characters up to — \
                 but not including — the first null character.",
            )
        })
    }

    fn reserve_rescan(&self, with_passphrase: bool) -> Option<Box<dyn RescanReservation>> {
        let _relocking = with_passphrase.then(|| lock(&self.relocking));
        let mut scan = lock(&self.scan);
        if scan.is_some() {
            return None;
        }
        *scan = Some(Scan {
            with_passphrase,
            ..Scan::default()
        });
        Some(Box::new(Reservation(self.me.clone())))
    }

    /// Succeeds without looking at a block.
    fn rescan(
        &self,
        reservation: &dyn RescanReservation,
        request: RescanRequest,
    ) -> Result<RescanResult> {
        may_wait()?;
        self.check_reservation(reservation)?;
        Ok(RescanResult {
            status: ScanStatus::Success,
            start_height: request.start_height,
            stop_height: request.stop_height.or_else(|| Some(self.last_block()?.height)),
        })
    }

    fn rescan_from_time(
        &self,
        reservation: &dyn RescanReservation,
        time: i64,
        _update: bool,
    ) -> Result<i64> {
        may_wait()?;
        self.check_reservation(reservation)?;
        if self.chain.scans_for_wallets() {
            let time = time.saturating_sub(TIMESTAMP_WINDOW);
            if let Some(first) = self.chain.find_first_block_with_time_and_height(time, 0) {
                self.chain.request_scan(&self.name, first.height.max(1));
            }
        }
        Ok(time)
    }

    fn abort_rescan(&self) -> bool {
        match &mut *lock(&self.scan) {
            Some(scan) => !std::mem::replace(&mut scan.aborting, true),
            None => false,
        }
    }

    fn scanning(&self) -> Option<ScanProgress> {
        lock(&self.scan).as_ref().map(|scan| ScanProgress {
            duration_secs: 0,
            progress: 0.0,
            aborting: scan.aborting,
            with_passphrase: scan.with_passphrase,
        })
    }

    fn backup(&self, _dest: &Path) -> Result<()> {
        may_wait()?;
        not_modelled("backup")
    }

    /// Makes none.
    fn auto_backup(&self) -> Result<()> {
        self.edit(|data| {
            data.auto_backups += 1;
            data.auto_backup_error.clone().map_or(Ok(()), Err)
        })
    }

    fn subscribe(&self, listener: Arc<dyn WalletListener>) -> Subscription {
        self.listeners.add(listener)
    }

    fn monitor_set(&self) -> MonitorSet {
        let state = lock(&self.file);
        let unspent = state.data.coins.iter().filter(|coin| !coin.spent);
        MonitorSet {
            scripts: state.watched().cloned().collect(),
            outpoints: unspent.map(|coin| coin.coin.outpoint).collect(),
            generation: state.generation,
            import_generation: state.import_generation,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::TryLockError;

    use super::*;
    use crate::fake::FakeLoader;
    use crate::loader::{CreateOptions, WalletLoader as _};

    /// Says, when it is dropped, whether an unlock of the wallet is under way.
    struct Probe(Arc<FakeWallet>, mpsc::Sender<bool>);

    impl Drop for Probe {
        fn drop(&mut self) {
            let unlocking = self.0.unlocking.try_lock();
            self.1.send(matches!(unlocking, Err(TryLockError::WouldBlock))).unwrap();
        }
    }

    /// Otherwise the timer of an earlier unlock can replace the one of a later unlock.
    #[test]
    fn an_unlock_ends_after_it_has_armed_its_timer() {
        let chain = FakeChain::new();
        let loader = FakeLoader::new(chain.clone());
        let passphrase = || SecretBytes::new(b"right".to_vec());
        let opts = CreateOptions {
            passphrase: Some(passphrase()),
            ..CreateOptions::default()
        };
        loader.create("w", opts).unwrap();
        let wallet = loader.fake("w").unwrap();
        let (sender, armed) = mpsc::channel();
        let probe = Probe(wallet.clone(), sender);
        // The timer that the unlock replaces.
        chain.run_later("lockwallet(w)", 1, Box::new(move || drop(probe)));
        wallet.unlock(&passphrase(), 1, false).unwrap();
        assert!(armed.recv().unwrap());
    }
}
