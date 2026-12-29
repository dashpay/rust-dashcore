//! The wallets' side of the light client over fakes: headers from the wallet API's fake chain, and
//! its wallets with what they are told.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use dash_args::ArgsManager;
use dash_clock::MockClock;
use dash_consensus::primitives::{BlockHash, OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
use dash_consensus::{Tx, TxRef};
use dash_spv::chain::CheckpointManager;
use dash_spv::{HeaderInfo, StorageError};
use dashcore::Network;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashd_node::logging::Logger;
use dashd_node::shutdown::ShutdownState;
use dashd_node::ui::Ui;
use dashd_node::wallet::WalletHost;
use dashd_node::warnings::Warnings;
use dashd_wallet_api::fake::{FakeChain, FakeLoader, FakeScript, FakeTx, FakeWallet};
use dashd_wallet_api::{
    BlockInfo, BlockKey, ChainNotifications, CreateOptions, IsMine, MEMPOOL_EXPIRY,
    MempoolRemovalReason, TxState, WalletChain as _, WalletLoader as _, WalletTx,
};
use key_wallet_manager::{RewindKind, WalletError, WalletId, WalletInterface as _};

use super::chain::{Client, Headers, Relay, SpvChain};
use super::owned::{InputCoin, OwnedCoin, collect_owned_inputs};
use super::wallets::{SpvWallets, birth_height, core_hash, id_of, to_dashcore};

/// The fake chain's first block has this time, and each later one is an hour younger.
const START: i64 = 1_700_000_000;
const HOUR: i64 = 60 * 60;

/// A chain without a client.
pub fn bare_chain(genesis: BlockHash) -> SpvChain {
    chain_with(genesis, Arc::new(MockClock::new()))
}

fn chain_with(genesis: BlockHash, clock: Arc<MockClock>) -> SpvChain {
    let ui = Arc::new(Ui::with_stderr(Arc::new(Logger::new()), Box::new(|_| {})));
    let host = WalletHost::new(
        Arc::new(ArgsManager::new()),
        (ui, Arc::new(Warnings::new())),
        clock,
        Arc::new(ShutdownState::new()),
    );
    SpvChain::new(host, genesis)
}

/// The headers of a fake chain from `start` on.
struct FakeHeaders {
    chain: Arc<FakeChain>,
    start: u32,
}

impl Headers for FakeHeaders {
    fn tip(&self) -> Result<Option<(u32, BlockHash)>, StorageError> {
        let tip = self.chain.tip().map(|tip| (u32::try_from(tip.height).unwrap(), tip.hash));
        Ok(tip.filter(|(height, _)| *height >= self.start))
    }

    fn start(&self) -> Result<Option<u32>, StorageError> {
        Ok(self.tip()?.map(|_| self.start))
    }

    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, StorageError> {
        let hash = self.chain.block_hash(i32::try_from(height).unwrap());
        Ok(hash.filter(|_| height >= self.start))
    }

    fn find(&self, hash: &BlockHash) -> Result<Option<HeaderInfo>, StorageError> {
        let meta = self.chain.find_block(hash);
        let meta = meta.filter(|meta| u32::try_from(meta.key.height).unwrap() >= self.start);
        Ok(meta.map(|meta| HeaderInfo {
            hash: *hash,
            header: *self.chain.read_block(hash).unwrap().unwrap().header().raw(),
            height: u32::try_from(meta.key.height).unwrap(),
            confirmations: 0,
            median_time_past: meta.mtp,
            chain_work: String::new(),
            next: meta.next,
            chainlock: false,
            is_active: meta.in_active_chain,
        }))
    }
}

#[derive(Default)]
struct FakeRelay(Mutex<Vec<TxHash>>);

impl Relay for FakeRelay {
    fn relay(&self, tx: &TxRef) {
        self.0.lock().unwrap().push(tx.txid());
    }

    fn has_peers(&self) -> bool {
        true
    }
}

fn grow(blocks: &FakeChain, to: i32) {
    while blocks.tip().unwrap().height < to {
        blocks.set_time(START + i64::from(blocks.tip().unwrap().height + 1) * HOUR);
        blocks.mine(Vec::new());
    }
}

/// What a sink heard.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Heard {
    Tip,
    Flushed(i32),
    Advanced(i32),
    Rewound(i32),
    Added(TxHash),
    Expired(TxHash),
    Locked(TxHash),
    ChainLock(i32),
}

struct Ear {
    blocks: Arc<FakeChain>,
    heard: Mutex<Vec<Heard>>,
}

impl Ear {
    fn hear(&self, what: Heard) {
        self.heard.lock().unwrap().push(what);
    }

    fn take(&self) -> Vec<Heard> {
        std::mem::take(&mut self.heard.lock().unwrap())
    }
}

impl ChainNotifications for Ear {
    fn transaction_added_to_mempool(&self, tx: &TxRef, _: i64, _: u64) {
        self.hear(Heard::Added(tx.txid()));
    }
    fn transaction_removed_from_mempool(&self, tx: &TxRef, why: MempoolRemovalReason, _: u64) {
        assert_eq!(why, MempoolRemovalReason::Expiry);
        self.hear(Heard::Expired(tx.txid()));
    }
    fn block_connected(&self, _: &BlockInfo) {
        unreachable!("no test brings a block")
    }
    fn block_disconnected(&self, _: &BlockInfo) {
        unreachable!("the light client rewinds")
    }
    fn updated_block_tip(&self) {
        self.hear(Heard::Tip);
    }
    fn chain_state_flushed(&self, locator: &[BlockHash]) {
        self.hear(Heard::Flushed(self.blocks.find_block(&locator[0]).unwrap().key.height));
    }
    fn notify_chain_lock(&self, block: &BlockKey) {
        self.hear(Heard::ChainLock(block.height));
    }
    fn notify_transaction_lock(&self, tx: &TxRef) {
        self.hear(Heard::Locked(tx.txid()));
    }
    fn advanced(&self, to: &BlockKey) {
        self.hear(Heard::Advanced(to.height));
    }
    fn rewound(&self, to: &BlockKey) {
        self.hear(Heard::Rewound(to.height));
    }
}

struct Rig {
    blocks: Arc<FakeChain>,
    chain: Arc<SpvChain>,
    relay: Arc<FakeRelay>,
    loader: Arc<FakeLoader>,
    wallets: SpvWallets,
}

impl Rig {
    /// A client with the headers from `start` to `tip`.
    fn new(start: u32, tip: i32) -> Rig {
        let blocks = FakeChain::from_time(START);
        blocks.set_scans_for_wallets(true);
        grow(&blocks, tip);
        let chain = Arc::new(bare_chain(blocks.block_hash(0).unwrap()));
        let relay = Arc::new(FakeRelay::default());
        chain.attach(Client {
            headers: Arc::new(FakeHeaders {
                chain: Arc::clone(&blocks),
                start,
            }),
            relay: Arc::clone(&relay) as _,
        });
        let loader = FakeLoader::new(Arc::clone(&blocks));
        let wallets =
            SpvWallets::new(Some(Arc::clone(&loader) as _), Arc::clone(&chain), Network::Regtest);
        Rig {
            blocks,
            chain,
            relay,
            loader,
            wallets,
        }
    }

    /// Loads a wallet with keys from `birth` that has looked at every block up to `best`.
    fn load(&self, name: &str, birth: Option<i64>, best: Option<i32>) -> Arc<FakeWallet> {
        let options = CreateOptions {
            blank: true,
            descriptors: true,
            ..CreateOptions::default()
        };
        let made = self.loader.create(name, options).unwrap();
        self.loader.unload(made.wallet, None).unwrap();
        self.loader.edit_file(name, |data| {
            data.birth_time = birth;
            let best = best.and_then(|best| self.blocks.block_hash(best));
            data.best_block =
                best.map_or_else(Vec::new, |best| self.blocks.active_chain_locator(&best));
        });
        self.loader.load(name, None).unwrap();
        self.loader.fake(name).unwrap()
    }

    fn id(&self, height: u32) -> WalletId {
        *self.wallets.wallets_behind(height).first().expect("a wallet below")
    }

    /// Hears what the chain tells every wallet.
    fn listen(&self) -> (Arc<Ear>, Box<dyn dashd_wallet_api::Handler>) {
        let ear = Arc::new(Ear {
            blocks: Arc::clone(&self.blocks),
            heard: Mutex::default(),
        });
        let handler = self.chain.handle_notifications(Arc::clone(&ear) as _);
        (ear, handler)
    }
}

fn payment(from: Option<OutPoint>, value: i64, script: &[u8]) -> TxRef {
    let from = from.unwrap_or(OutPoint::new(TxHash::from([7; 32]), 0));
    let input = TxIn::new(from, Vec::new().into(), u32::MAX);
    let output = TxOut::from_duffs(value, script.to_vec().into());
    let tx = Transaction::new(2, TxType::Spend, vec![input], vec![output], 0, Vec::new());
    Arc::new(Tx::new(tx))
}

fn in_wallet(tx: &TxRef, state: TxState) -> FakeTx {
    FakeTx::from(WalletTx {
        tx: Arc::clone(tx),
        state,
        order_pos: 0,
        time_received: 0,
        time_smart: 0,
        from_me: false,
        values: BTreeMap::new(),
        order_form: Vec::new(),
    })
}

/// 100 blocks are looked at, one at 110 is applied, and the chain goes back to 105: the position
/// stays at 100.
#[test]
fn a_rewind_only_lowers_the_position() {
    let mut rig = Rig::new(0, 120);
    rig.load("w", Some(START), Some(100));
    let id = rig.id(120);
    assert_eq!(rig.wallets.wallet_synced_height(&id), 100);
    rig.wallets.update_wallet_last_processed_height(&id, 110);
    assert_eq!(rig.wallets.wallet_applied_height(&id), 110);

    rig.wallets.rewind_wallet_above(&id, 105, RewindKind::Live).unwrap();
    assert_eq!(rig.wallets.wallet_synced_height(&id), 100);
    assert_eq!(rig.wallets.wallet_applied_height(&id), 105);
    rig.wallets.truncate_above(90).unwrap();
    assert_eq!(rig.wallets.wallet_synced_height(&id), 90);
    assert_eq!(rig.wallets.wallet_applied_height(&id), 90);
    rig.wallets.truncate_above(95).unwrap();
    assert_eq!(rig.wallets.wallet_synced_height(&id), 90, "nothing goes forward");
}

#[test]
fn a_rewind_stops_at_a_chain_lock() {
    let mut rig = Rig::new(0, 20);
    rig.load("w", Some(START + 3 * HOUR), Some(20));
    let id = rig.id(21);
    rig.wallets.note_chain_lock_height(15);
    let refused = rig.wallets.rewind_wallet_above(&id, 14, RewindKind::Live);
    assert!(
        matches!(
            refused,
            Err(WalletError::TruncateBelowChainLock {
                height: 14,
                chain_locked: 15,
                ..
            })
        ),
        "{refused:?}"
    );
    assert!(rig.wallets.truncate_above(14).is_err());
    assert_eq!(rig.wallets.wallet_synced_height(&id), 20);
    rig.wallets.rewind_wallet_above(&id, 15, RewindKind::Live).unwrap();
    assert_eq!(rig.wallets.wallet_synced_height(&id), 15);
    rig.wallets.rewind_wallet_above(&id, 14, RewindKind::Open).unwrap();
    assert_eq!(
        rig.wallets.wallet_synced_height(&id) + 1,
        rig.wallets.wallet_birth_height(&id).unwrap(),
        "another chain than the locked one: every block of it is looked at"
    );
}

/// A wallet asks for a scan: its position goes back, that of another one doesn't.
#[test]
fn a_request_lowers_one_wallet() {
    let rig = Rig::new(0, 20);
    rig.load("a", Some(START + 15 * HOUR), Some(20));
    let a = rig.id(21);
    rig.load("b", Some(START), Some(20));
    let b = rig.wallets.wallets_behind(21).into_iter().find(|id| *id != a).unwrap();
    assert!(rig.wallets.wallet_birth_height(&a).unwrap() > 5);
    rig.chain.request_scan("a", 5);
    assert_eq!(rig.wallets.wallet_synced_height(&a), 4);
    assert_eq!(rig.wallets.wallet_birth_height(&a), Some(5));
    let locator = rig.wallets.wallet_synced_locator(&a).unwrap();
    assert_eq!(locator.len(), 5);
    assert_eq!(rig.wallets.wallet_synced_height(&b), 20);
    rig.chain.request_scan("a", 10);
    assert_eq!(rig.wallets.wallet_synced_height(&a), 4, "a later request adds nothing");
    rig.chain.request_scan("gone", 1);
}

/// dash-spv commits 101 to 200 as the wallet asks for 50 on: the wallet hears of 49 last.
#[test]
fn a_request_drops_the_commit_on_its_way() {
    let mut rig = Rig::new(0, 200);
    let wallet = rig.load("w", Some(START), Some(100));
    let id = rig.id(200);
    let commit = |rig: &mut Rig, height: u32| {
        let hash = rig.blocks.block_hash(i32::try_from(height).unwrap()).unwrap();
        let locator = rig.chain.active_chain_locator(&hash);
        let locator = locator.iter().map(core_hash).collect();
        rig.wallets.update_wallet_synced_checkpoint(&id, height, locator);
        rig.wallets.update_wallet_last_processed_height(&id, height);
    };
    let place = |rig: &Rig| {
        let stored = wallet.edit(|data| data.best_block.clone());
        (rig.wallets.wallet_synced_height(&id), rig.chain.find_locator_fork(&stored))
    };
    let scanned = rig.wallets.wallet_account_generation(&id);
    assert_eq!(rig.wallets.wallet_account_generation(&id), scanned);
    rig.chain.request_scan("w", 50);
    assert_eq!(rig.wallets.wallet_synced_height(&id), 49);
    commit(&mut rig, 200);
    assert_eq!(place(&rig), (49, Some(49)));
    assert_eq!(rig.wallets.wallet_applied_height(&id), 100);

    // Another range that was looked at before the request has another generation.
    let rescanned = rig.wallets.wallet_account_generation(&id);
    assert_ne!(rescanned, scanned);
    commit(&mut rig, 100);
    assert_eq!(place(&rig), (100, Some(100)));

    // Of two requests in a row the lower one counts, in either order.
    for froms in [[30, 20], [20, 30]] {
        froms.into_iter().for_each(|from| rig.chain.request_scan("w", from));
        commit(&mut rig, 200);
        assert_eq!(place(&rig), (19, Some(19)), "{froms:?}");
        rig.wallets.wallet_account_generation(&id);
        commit(&mut rig, 200);
        assert_eq!(place(&rig), (200, Some(200)));
    }

    rig.chain.request_scan("w", 0);
    assert_eq!(place(&rig), (0, Some(0)), "the genesis block's locator is not empty");
    assert_eq!(wallet.edit(|data| data.best_block.len()), 1);
    // One from after the wallet's place drops nothing.
    rig.wallets.wallet_account_generation(&id);
    rig.chain.request_scan("w", 50);
    commit(&mut rig, 100);
    assert_eq!(place(&rig), (100, Some(100)));
}

/// A ChainLock above a wallet covers only what the wallet has.
#[test]
fn a_chain_lock_ahead_of_a_wallet() {
    let mut rig = Rig::new(0, 20);
    rig.load("w", Some(START + 3 * HOUR), Some(10));
    let id = rig.id(21);
    rig.wallets.note_chain_lock_height(15);
    rig.wallets.update_wallet_synced_height(&id, 20);
    rig.wallets.rewind_wallet_above(&id, 12, RewindKind::Live).unwrap();
    assert_eq!(rig.wallets.wallet_synced_height(&id), 12);
    assert!(rig.wallets.rewind_wallet_above(&id, 9, RewindKind::Live).is_err());
}

/// What dash-spv commits is stored with the genesis block at the end, which a full node looks for.
#[test]
fn a_commit_of_a_later_store_names_the_genesis_block() {
    let mut rig = Rig::new(10, 20);
    let wallet = rig.load("w", Some(START + 15 * HOUR), None);
    let id = rig.id(21);
    let hash = |height: i32| rig.blocks.block_hash(height).unwrap();
    let committed = [18, 14, 10].map(|height| core_hash(&hash(height)));
    let expected = [18, 14, 10, 0].map(hash);
    rig.wallets.update_wallet_synced_checkpoint(&id, 18, committed.to_vec());
    assert_eq!(wallet.edit(|data| data.best_block.clone()), expected);
}

/// The peers may send a transaction again that is in a block. The wallets don't hear of it, but of
/// its lock.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_does_not_take_a_transaction_out_of_its_block() {
    let mut rig = Rig::new(0, 5);
    let wallet = rig.load("w", Some(START), Some(5));
    let (ear, _handler) = rig.listen();
    let (block, height) = (rig.blocks.block_hash(2).unwrap(), 2);
    let confirmed = TxState::Confirmed {
        block,
        height,
        pos: 1,
    };
    let conflicted = TxState::Conflicted {
        block,
        height,
    };
    let inactive = TxState::Inactive {
        abandoned: false,
    };
    let lock = InstantLock::default;
    for (value, state, is_told) in
        [(1, confirmed, false), (2, conflicted, false), (3, inactive, true)]
    {
        let tx = payment(None, value, &[0x51]);
        let (txid, sent) = (tx.txid(), to_dashcore(&tx).unwrap());
        wallet.put_tx(in_wallet(&tx, state));
        let result = rig.wallets.process_mempool_transaction(&sent, None).await;
        assert_eq!((result.is_relevant, rig.chain.is_in_mempool(&txid)), (is_told, is_told));
        assert_eq!(
            ear.take(),
            if is_told {
                vec![Heard::Added(txid)]
            } else {
                Vec::new()
            }
        );
        rig.wallets.process_mempool_transaction(&sent, Some(lock())).await;
        rig.wallets.process_mempool_transaction(&sent, Some(lock())).await;
        assert_eq!(ear.take(), [Heard::Locked(txid)], "once");
    }

    let known = payment(None, 4, &[0x51]);
    wallet.put_tx(in_wallet(&known, TxState::InMempool));
    let of = |tx: &TxRef| InstantLock {
        txid: to_dashcore(tx).unwrap().txid(),
        ..InstantLock::default()
    };
    rig.wallets.process_instant_send_lock(of(&known));
    let foreign = payment(None, 5, &[0x52]);
    rig.wallets.process_instant_send_lock(of(&foreign));
    assert_eq!(ear.take(), [Heard::Locked(known.txid())]);
    let result =
        rig.wallets.process_mempool_transaction(&to_dashcore(&foreign).unwrap(), None).await;
    assert!(!result.is_relevant && !rig.chain.is_in_mempool(&foreign.txid()));
}

/// The store starts at block 10. A wallet that has looked at the blocks up to there fits, as does
/// one with younger keys or none. One with older keys has a birth before the start, for which
/// dash-spv lowers the start, and then the birth of the others counts too.
#[tokio::test]
async fn a_wallet_older_than_the_chain_lowers_its_start() {
    let mut rig = Rig::new(10, 20);
    rig.load("young", Some(START + 15 * HOUR), None);
    rig.load("empty", None, None);
    rig.load("done", Some(START), Some(12));
    assert_eq!(rig.wallets.earliest_required_height().await, 10);
    rig.load("old", Some(START + 5 * HOUR), None);
    let old = rig.id(9);
    assert_eq!(rig.wallets.wallets_behind(9).len(), 1);
    assert_eq!(rig.wallets.wallet_birth_height(&old), Some(1));
    assert_eq!(rig.wallets.wallet_synced_height(&old), 0);
    assert_eq!(rig.wallets.wallet_synced_locator(&old), Some(Vec::new()));
    assert_eq!(rig.wallets.earliest_required_height().await, 1);
    rig.chain.request_scan("old", 15);
    assert_eq!(rig.wallets.wallet_synced_height(&old), 0, "it stays before the start");
    rig.wallets.truncate_above(15).unwrap();
    assert_eq!(rig.wallets.wallet_synced_height(&old), 0);

    let whole = Rig::new(0, 20);
    whole.load("old", Some(1), None);
    assert_eq!(whole.wallets.earliest_required_height().await, 1);
}

/// An import, or a load that finds an owed one, asks for blocks before the start. The commit on its
/// way doesn't count as the answer.
#[tokio::test]
async fn an_older_scan_lowers_one_wallet_below_the_start() {
    let mut rig = Rig::new(10, 20);
    rig.load("w", Some(START + 15 * HOUR), Some(18));
    let id = rig.id(19);
    let generation = rig.wallets.wallet_account_generation(&id);
    let place = |rig: &Rig| {
        (rig.wallets.wallet_birth_height(&id).unwrap(), rig.wallets.wallet_synced_height(&id))
    };
    assert_eq!(place(&rig), (13, 18));
    rig.chain.request_older_scan("w", START + 5 * HOUR);
    assert_eq!(place(&rig), (1, 0));
    rig.wallets.update_wallet_synced_height(&id, 20);
    assert_eq!(place(&rig), (1, 0));
    assert_ne!(rig.wallets.wallet_account_generation(&id), generation);

    rig.loader.unload(rig.loader.fake("w").unwrap() as _, None).unwrap();
    rig.loader.edit_file("w", |data| {
        data.scan_owed = Some(START + 5 * HOUR);
        data.birth_time = data.scan_owed;
    });
    rig.loader.load("w", None).unwrap();
    assert_eq!(place(&rig), (1, 0));

    // The chain went back after the wallet had looked at its start.
    rig.chain.request_older_scan("w", START + 16 * HOUR);
    assert_eq!(place(&rig), (1, 0));
    rig.load("late", Some(START + 19 * HOUR), Some(20));
    let late = rig.wallets.wallets_behind(21).into_iter().find(|one| *one != id).unwrap();
    rig.chain.request_older_scan("late", START + 16 * HOUR);
    assert_eq!(rig.wallets.wallet_synced_height(&late), 13);
}

/// The chain goes back to block 3, and has nothing after it yet. The wallets begin there, but one
/// with keys that are older still asks for more.
#[tokio::test]
async fn the_wallets_take_their_place_when_the_chain_starts_again() {
    let rig = Rig::new(10, 20);
    rig.load("w", Some(START + 12 * HOUR), Some(18));
    let done = rig.load("done", Some(START), Some(20));
    // A real locator has few blocks, and here none that the chain has afterwards.
    rig.loader.unload(done as _, None).unwrap();
    rig.loader.edit_file("done", |data| data.best_block.truncate(1));
    rig.loader.load("done", None).unwrap();
    assert_eq!(rig.wallets.wallet_synced_height(&id_of("done")), 20);
    rig.chain.request_older_scan("w", START + 6 * HOUR);
    let short = FakeChain::from_time(START);
    grow(&short, 3);
    assert_eq!(
        short.tip(),
        rig.blocks.block_hash(3).map(|hash| BlockKey {
            hash,
            height: 3
        })
    );
    rig.chain.attach(Client {
        headers: Arc::new(FakeHeaders {
            chain: short,
            start: 3,
        }),
        relay: Arc::clone(&rig.relay) as _,
    });
    let wallets = rig.wallets;
    let generation = wallets.wallet_account_generation(&id_of("w"));
    wallets.tracker().chain_starts_again();
    assert_ne!(wallets.wallet_account_generation(&id_of("w")), generation);
    assert_eq!(wallets.wallet_synced_height(&id_of("w")), 3);
    assert_eq!(wallets.wallet_birth_height(&id_of("w")), Some(4));
    assert_eq!(wallets.wallet_synced_locator(&id_of("w")).unwrap().len(), 2);
    assert_eq!(wallets.wallet_synced_height(&id_of("done")), 0);
    assert_eq!(wallets.wallet_birth_height(&id_of("done")), Some(1));
    assert_eq!(wallets.earliest_required_height().await, 1);
}

/// The store is empty until the client runs again. Then each wallet hears of its place: at the
/// store's first block, or before the scan that it owes when more headers are back by then.
#[test]
fn the_wallets_have_their_place_once_the_chain_has_a_block() {
    for (tip, place) in [(0, 0_i32), (20, 3)] {
        let rig = Rig::new(10, 20);
        let wallet = rig.load("w", Some(START + 12 * HOUR), Some(18));
        let done = rig.load("done", Some(START + 12 * HOUR), Some(18));
        // The scan is owed for keys that are younger than the wallet's first.
        wallet.edit(|data| {
            (data.scan_owed, data.birth_time) = (Some(START + 6 * HOUR), Some(START + 5 * HOUR));
        });
        rig.chain.request_older_scan("w", START + 6 * HOUR);
        let later = FakeChain::from_time(START);
        grow(&later, tip);
        let starts_again = |start: u32| {
            rig.chain.attach(Client {
                headers: Arc::new(FakeHeaders {
                    chain: Arc::clone(&later),
                    start,
                }),
                relay: Arc::clone(&rig.relay) as _,
            });
            rig.wallets.tracker().chain_starts_again();
            [(&wallet, "w"), (&done, "done")].map(|(wallet, name)| {
                let told = wallet.edit(|data| data.best_block[0]);
                let told = rig.blocks.find_block(&told).unwrap().key.height;
                (told, rig.wallets.wallet_synced_height(&id_of(name)))
            })
        };
        assert_eq!(starts_again(21), [(18, 0); 2]);
        let done = if tip == 0 {
            (0, 0)
        } else {
            (18, 18)
        };
        assert_eq!(starts_again(0), [(place, place.unsigned_abs()), done]);
    }
}

/// A request that comes while the wallet is read counts.
#[test]
fn a_request_while_the_chain_starts_again_is_kept() {
    let rig = Rig::new(0, 20);
    rig.load("w", Some(START), Some(18));
    let (chain, asked) = (Arc::clone(&rig.chain), AtomicBool::new(false));
    rig.blocks.on_read(move |_| {
        // The request reads a block too.
        if !asked.swap(true, Ordering::SeqCst) {
            chain.request_scan("w", 6);
        }
    });
    rig.wallets.tracker().chain_starts_again();
    assert_eq!(rig.wallets.wallet_synced_height(&id_of("w")), 5);
}

/// A wallet's scan goes on from its place, also when its keys are younger or there are none.
#[test]
fn a_scan_goes_on_from_the_wallets_place() {
    let born = |birth: Option<i64>, best: i32| {
        let mut rig = Rig::new(0, 20);
        rig.load("w", birth, Some(best));
        let id = rig.id(21);
        let heights = |rig: &Rig| {
            let birth = rig.wallets.wallet_birth_height(&id).unwrap();
            (birth, rig.wallets.wallet_synced_height(&id))
        };
        let loaded = heights(&rig);
        rig.wallets.truncate_above(4).unwrap();
        (loaded, heights(&rig))
    };
    for birth in [None, Some(START + 40 * HOUR), Some(START + 15 * HOUR)] {
        assert_eq!(born(birth, 7), ((8, 7), (5, 4)), "{birth:?}");
    }
    assert_eq!(born(None, 20), ((21, 20), (5, 4)));
    assert_eq!(born(Some(START), 7), ((1, 7), (1, 4)));
}

/// A birth names the block after a checkpoint that is surely older, and is never 0.
#[test]
fn a_birth_is_after_an_older_checkpoint() {
    let manager = CheckpointManager::for_network(Network::Testnet);
    let mut points: Vec<(i64, u32)> = manager
        .checkpoints()
        .map(|point| (point.header().header().time.into(), point.height()))
        .collect();
    points.sort_unstable();
    let (time, height) = points[points.len() - 1];
    assert_eq!(birth_height(Network::Testnet, time + 2 * HOUR + 1), height + 1);
    let before = birth_height(Network::Testnet, time + 2 * HOUR);
    assert_eq!(before, points[points.len() - 2].1 + 1);
    for time in [0, 1, points[0].0] {
        assert_eq!(birth_height(Network::Testnet, time), 1);
    }
}

#[test]
fn the_chain_begins_at_its_first_header() {
    let rig = Rig::new(10, 20);
    let chain = &rig.chain;
    let hash = |height: i32| rig.blocks.block_hash(height).unwrap();
    assert_eq!(chain.tip().map(|tip| tip.height), Some(20));
    assert_eq!((chain.block_hash(9), chain.block_hash(10)), (None, Some(hash(10))));
    assert_eq!((chain.have_pruned(), Rig::new(0, 3).chain.have_pruned()), (true, false));
    assert!(!chain.have_block_on_disk(10) && chain.have_block_on_disk(11));
    assert!(!chain.have_block_on_disk(21) && !chain.have_block_on_disk(-1));
    assert!(chain.has_blocks(&hash(20), 11, None) && !chain.has_blocks(&hash(20), 10, None));

    let locator = chain.active_chain_locator(&hash(20));
    assert_eq!(
        (locator[0], locator[locator.len() - 2..].to_vec()),
        (hash(20), vec![hash(10), hash(0)])
    );
    assert_eq!(chain.active_chain_locator(&hash(10)), [hash(10), hash(0)]);
    assert_eq!(chain.block_hash(0), Some(hash(0)), "every chain has its genesis block");
    assert_eq!(chain.find_locator_fork(&locator), Some(20));
    assert_eq!(chain.find_locator_fork(&[hash(9), hash(0)]), None);

    let first = |time: i64, from: i32| {
        chain.find_first_block_with_time_and_height(time, from).map(|key| key.height)
    };
    assert_eq!(first(0, 0), Some(10));
    assert_eq!(first(START + 13 * HOUR, 0), Some(13));
    assert_eq!(first(START + 13 * HOUR - 1, 0), Some(13));
    assert_eq!(first(START + 13 * HOUR, 17), Some(17));
    assert_eq!(first(START + 20 * HOUR + 1, 0), None);

    chain.detach();
    assert_eq!((chain.tip(), chain.block_hash(12)), (None, None));
}

#[test]
fn the_chain_knows_a_branch() {
    let rig = Rig::new(0, 10);
    let old = rig.blocks.tip().unwrap();
    rig.blocks.reorg(3, vec![Vec::new(); 5]);
    let new = rig.blocks.tip().unwrap();
    let chain = &rig.chain;
    assert_eq!((old.height, new.height), (10, 12));
    let fork = rig.blocks.block_hash(7).unwrap();
    assert_eq!(chain.find_common_ancestor(&old.hash, &new.hash).map(|key| key.hash), Some(fork));
    assert!(chain.is_ancestor(&old.hash, &fork) && chain.is_ancestor(&new.hash, &fork));
    assert!(!chain.is_ancestor(&new.hash, &old.hash));
    let locator = chain.active_chain_locator(&old.hash);
    assert_eq!((locator[0], chain.find_locator_fork(&locator)), (old.hash, Some(7)));
    assert!(!chain.find_block(&old.hash).unwrap().in_active_chain);
}

/// The wallets hear once of each transaction and lock, and a ChainLock covers the blocks below.
#[test]
fn the_mempool_is_the_wallets_own() {
    let rig = Rig::new(0, 5);
    let (ear, _handler) = rig.listen();
    let tx = payment(None, 5, &[0x51]);
    let txid = tx.txid();
    rig.chain.broadcast_transaction(&tx, 0, true).unwrap();
    rig.chain.broadcast_transaction(&tx, 0, false).unwrap();
    assert_eq!(*rig.relay.0.lock().unwrap(), [txid]);
    assert!(rig.chain.is_in_mempool(&txid) && !rig.chain.is_instant_send_locked(&txid));
    rig.chain.instant_lock(&tx);
    rig.chain.instant_lock(&tx);
    assert!(rig.chain.is_instant_send_locked(&txid));
    assert_eq!(ear.take(), [Heard::Added(txid), Heard::Locked(txid)]);
    rig.chain.forget(&txid);
    assert!(!rig.chain.is_in_mempool(&txid));

    let key = |height: i32| BlockKey {
        hash: rig.blocks.block_hash(height).unwrap(),
        height,
    };
    rig.chain.set_chain_lock(key(3));
    rig.chain.set_chain_lock(key(2));
    assert_eq!(ear.take(), [Heard::ChainLock(3)]);
    let is_locked = |at: i32| rig.chain.has_chain_lock(at, &key(at).hash);
    assert!(is_locked(3) && is_locked(1) && !is_locked(4));
}

/// A transaction expires by the time it first came, however often it comes again, and the wallets
/// hear of it (BL-1440).
#[test]
fn a_transaction_keeps_its_first_time() {
    let blocks = FakeChain::from_time(START);
    let clock = Arc::new(MockClock::at(START));
    let chain = chain_with(blocks.block_hash(0).unwrap(), Arc::clone(&clock));
    let ear = Arc::new(Ear {
        blocks,
        heard: Mutex::default(),
    });
    let _handler = chain.handle_notifications(Arc::clone(&ear) as _);
    let [old, new] = [1, 2].map(|value| payment(None, value, &[0x51]));
    chain.add_to_mempool(&old);
    chain.instant_lock(&old);
    clock.set_mocktime(START + MEMPOOL_EXPIRY);
    chain.broadcast_transaction(&old, 0, false).unwrap();
    assert_eq!(ear.take(), [Heard::Added(old.txid()), Heard::Locked(old.txid())]);
    clock.set_mocktime(START + MEMPOOL_EXPIRY + 1);
    chain.add_to_mempool(&new);
    assert_eq!(ear.take(), [Heard::Expired(old.txid()), Heard::Added(new.txid())]);
    assert!(!chain.is_in_mempool(&old.txid()) && !chain.is_instant_send_locked(&old.txid()));
    assert!(chain.is_in_mempool(&new.txid()));
}

/// The state of an input goes from unspent over spent in the mempool and locked to spent in a
/// block; a coin of nobody's stays unknown.
#[test]
fn an_input_is_what_the_wallets_know_of_it() {
    let rig = Rig::new(0, 5);
    let wallet = rig.load("w", Some(START), Some(5));
    let mine = [0x51];
    let script = || FakeScript {
        mine: IsMine::SPENDABLE,
        solving: None,
        parent_descriptor: None,
        timestamp: None,
    };
    wallet.edit(|data| data.scripts.insert(mine.to_vec(), script()));
    let confirmed = TxState::Confirmed {
        block: rig.blocks.block_hash(2).unwrap(),
        height: 2,
        pos: 1,
    };
    let paid = payment(None, 50, &mine);
    let coin = OwnedCoin {
        value: 50,
        script_pubkey: mine.to_vec(),
        coinbase_depth: None,
    };
    let spend = payment(Some(OutPoint::new(paid.txid(), 0)), 40, &[0x52]);
    let other = payment(Some(OutPoint::new(paid.txid(), 0)), 30, &[0x53]);
    let scan = |tx: &TxRef| collect_owned_inputs(&*rig.loader, &*rig.chain, tx).unwrap();
    assert_eq!(scan(&spend).inputs, [None]);
    wallet.put_tx(in_wallet(&paid, confirmed));
    let found = scan(&spend);
    assert_eq!(found.inputs, [Some(InputCoin::Unspent(coin.clone()))]);
    assert!(!found.known_txid && !found.known_in_block);

    wallet.put_tx(in_wallet(&other, TxState::InMempool));
    assert_eq!(scan(&spend).inputs, [Some(InputCoin::SpentInMempool(coin.clone()))]);
    let own = scan(&other);
    assert_eq!(
        own.inputs,
        [Some(InputCoin::Unspent(coin.clone()))],
        "it does not conflict with itself"
    );
    assert!(own.known_txid && !own.known_in_block);
    rig.chain.add_to_mempool(&other);
    rig.chain.instant_lock(&other);
    assert_eq!(scan(&spend).inputs, [Some(InputCoin::SpentByInstantSend)]);
    wallet.put_tx(in_wallet(&other, confirmed));
    assert_eq!(scan(&spend).inputs, [Some(InputCoin::SpentInBlock)]);
    assert!(scan(&other).known_in_block);
    wallet.put_tx(in_wallet(
        &other,
        TxState::Inactive {
            abandoned: true,
        },
    ));
    assert!(matches!(scan(&spend).inputs[..], [Some(InputCoin::Unspent(_))]));

    // A spend in block 6 finds a coinbase of block 2 four deep.
    let mined = payment(Some(OutPoint::new(TxHash::from([0; 32]), u32::MAX)), 50, &mine);
    wallet.put_tx(in_wallet(&mined, confirmed));
    let found = scan(&payment(Some(OutPoint::new(mined.txid(), 0)), 40, &[0x52]));
    let mined_coin = OwnedCoin {
        coinbase_depth: Some(4),
        ..coin.clone()
    };
    assert_eq!(found.inputs, [Some(InputCoin::Unspent(mined_coin))]);

    // Another wallet, which is asked first, has only the spender.
    let rig = Rig::new(0, 5);
    rig.load("spender", Some(START), Some(5)).put_tx(in_wallet(&other, TxState::InMempool));
    let owner = rig.load("owner", Some(START), Some(5));
    owner.edit(|data| data.scripts.insert(mine.to_vec(), script()));
    owner.put_tx(in_wallet(&paid, confirmed));
    let found = collect_owned_inputs(&*rig.loader, &*rig.chain, &spend).unwrap();
    assert_eq!(found.inputs, [Some(InputCoin::SpentInMempool(coin))]);
}
