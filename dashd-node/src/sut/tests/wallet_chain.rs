//! The node's `WalletChain` on a running node: its chain and mempool reads, the wallet's way into
//! the pool, and the events it hears.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use dash_consensus::{Block, CoreSerialize as _, TxRef};
use dashd_wallet::{HdDefaults, Options, ServiceConfig, WalletService};
use dashd_wallet_api::fake::{FakeChain, FakeLoader};
use dashd_wallet_api::{
    Ancestry, BlockInfo, BlockKey, ChainCoin, ChainError, ChainNotifications, CreateOptions,
    MempoolRemovalReason, WalletChain, WalletLoader as _, with_ops,
};

use super::mp1a9::{FEE, PAID, spend_to};
use super::*;
use crate::node::Node;
use crate::rpc::wallet::{Backlog, NodeWalletChain};

/// A node on `0..=101`, its blocks, and the chain its wallets would have.
struct Rig {
    params: Arc<dash_params::ChainSetup>,
    blocks: Vec<Arc<Block>>,
    chain: Arc<NodeWalletChain>,
    node: Node,
    _dir: tempfile::TempDir,
}

impl Rig {
    fn new(argv: &[&str]) -> Rig {
        let params = crate::p2p::amb::regtest();
        let genesis = dashd_chainstate::chain::genesis_block(&params);
        let t0 = genesis.header().time();
        let mut blocks = vec![genesis];
        for h in 1..=101 {
            let prev = blocks.last().unwrap().header();
            blocks.push(mine(&params, prev, h, t0 + h, &[(PAID, &[0x51])], vec![]));
        }
        let mocktime = format!("-mocktime={}", t0 + 200);
        let own = ["-blocksonly=0", "-acceptnonstdtxn=1", "-connect=0", &*mocktime];
        let dir = tempfile::tempdir().unwrap();
        let mut node = crate::p2p::amb::node(dir.path(), &[&own[..], argv].concat());
        assert!(node.join_import(), "loadblk ends");
        let rig = Rig {
            params,
            chain: Arc::new(node.wallet_chain()),
            node,
            blocks,
            _dir: dir,
        };
        rig.blocks[1..].iter().for_each(|block| rig.process(block));
        rig
    }

    fn process(&self, block: &Arc<Block>) {
        process(self.validation(), block);
    }

    fn validation(&self) -> &ChainHandle {
        self.node.chain().expect("V runs").handle()
    }

    /// The next `count` blocks of the chain.
    fn branch(&self, count: u32) -> Vec<Arc<Block>> {
        let time = self.blocks[0].header().time() + 101;
        let mut branch = vec![Arc::clone(&self.blocks[101])];
        for n in 1..=count {
            let prev = branch.last().unwrap().header();
            branch.push(mine(&self.params, prev, 101 + n, time + n, &[(PAID, &[0x51])], vec![]));
        }
        branch.split_off(1)
    }

    fn key(&self, height: usize) -> BlockKey {
        key(&self.blocks[height], height as i32)
    }

    /// A block on `prev`, `later` seconds after its place on the chain.
    fn block(&self, prev: usize, later: u32, txs: Vec<TxRef>) -> Arc<Block> {
        let (prev, height) = (self.blocks[prev].header(), prev as u32 + 1);
        let time = self.blocks[0].header().time() + height + later;
        mine(&self.params, prev, height, time, &[(PAID, &[0x51])], txs)
    }
}

fn process(v: &ChainHandle, block: &Arc<Block>) {
    let r = v.process_block(Arc::clone(block), true, None, true).recv();
    assert!(r.expect("V replied").state.is_valid());
}

fn key(block: &Block, height: i32) -> BlockKey {
    BlockKey {
        hash: block.hash(),
        height,
    }
}

/// A script of `len` bytes that anyone can spend and that leaves a clean stack.
fn open(len: usize) -> Vec<u8> {
    let mut script = vec![0x61; len];
    script[len - 1] = 0x51;
    script
}

/// Spends the first output of `parent` to [`open`] of `len`.
fn child(parent: &TxRef, len: usize) -> TxRef {
    let input = TxIn::new(OutPoint::new(parent.txid(), 0), Vec::new().into(), u32::MAX);
    let paid = parent.outputs()[0].value() - FEE;
    tx(vec![input], &[(paid, &open(len))])
}

/// The block reads on a chain with a stale branch of one block off height 50.
// Core: v24.0.7 src/node/interfaces.cpp:1378-1540
#[test]
fn the_chain_reads_answer_as_cores_do() {
    let rig = Rig::new(&["-blockfilterindex=basic"]);
    let (chain, blocks) = (&rig.chain, &rig.blocks);
    let t0 = i64::from(blocks[0].header().time());
    let stale = rig.block(50, 7, vec![]);
    rig.process(&stale);
    let (stale_key, unknown) = (key(&stale, 51), BlockHash::from([7; 32]));

    assert_eq!(chain.tip(), Some(rig.key(101)));
    assert_eq!(chain.block_hash(5), Some(rig.key(5).hash));
    assert_eq!((chain.block_hash(-1), chain.block_hash(102)), (None, None));

    let found = chain.find_block(&rig.key(5).hash).expect("indexed");
    assert_eq!((found.key, found.time, found.max_time), (rig.key(5), t0 + 5, t0 + 5));
    // The median of 0..=5's times.
    assert_eq!(found.mtp, t0 + 3);
    assert!(found.in_active_chain && found.has_data);
    assert_eq!(found.next, Some(rig.key(6).hash));
    assert_eq!(chain.find_block(&rig.key(101).hash).expect("indexed").next, None);
    let found = chain.find_block(&stale_key.hash).expect("indexed");
    assert_eq!((found.key, found.in_active_chain, found.next), (stale_key, false, None));
    assert!(chain.find_block(&unknown).is_none());

    let read = chain.read_block(&stale_key.hash).expect("the files read").expect("stored");
    assert_eq!(read.core_serialize(), stale.core_serialize());
    assert!(chain.read_block(&unknown).expect("nothing to read").is_none());
    assert!(chain.have_block_on_disk(101) && !chain.have_block_on_disk(102));
    assert!(chain.has_blocks(&rig.key(101).hash, 0, None));
    assert!(chain.has_blocks(&stale_key.hash, 10, Some(20)));
    assert!(!chain.has_blocks(&unknown, 0, None));
    assert!(!chain.have_pruned());

    let locator = chain.tip_locator();
    assert_eq!(locator.first(), Some(&rig.key(101).hash));
    assert_eq!(locator.last(), Some(&rig.key(0).hash));
    assert_eq!(chain.active_chain_locator(&stale_key.hash)[0], stale_key.hash);
    assert!(chain.active_chain_locator(&unknown).is_empty());
    assert_eq!(chain.find_locator_fork(&[stale_key.hash, rig.key(50).hash]), Some(50));
    assert_eq!(chain.find_locator_fork(&[unknown]), Some(0));

    let first = |time, height| chain.find_first_block_with_time_and_height(time, height);
    assert_eq!(first(t0 + 30, 0), Some(rig.key(30)));
    assert_eq!(first(t0 + 30, 40), Some(rig.key(40)));
    assert_eq!((first(t0 + 102, 0), first(0, 102)), (None, None));

    let tip = rig.key(101).hash;
    assert_eq!(chain.find_ancestor_by_height(&tip, 40), Some(rig.key(40)));
    assert_eq!(chain.find_ancestor_by_height(&stale_key.hash, 52), None);
    assert!(chain.is_ancestor(&tip, &rig.key(51).hash) && chain.is_ancestor(&tip, &tip));
    assert!(!chain.is_ancestor(&tip, &stale_key.hash));
    assert_eq!(chain.find_common_ancestor(&tip, &stale_key.hash), Some(rig.key(50)));
    assert_eq!(chain.find_common_ancestor(&tip, &unknown), None);
    // Regtest expects no more transactions than there are.
    assert_eq!(chain.guess_verification_progress(&tip), 1.0);
    assert_eq!(chain.guess_verification_progress(&unknown), 0.0);
    assert!(!chain.is_initial_block_download() && chain.is_ready_to_broadcast());
    assert!(!chain.has_chain_lock(5, &rig.key(5).hash));
    assert_eq!(chain.now(), t0 + 200);

    assert!(chain.has_block_filter_index());
    let end = Instant::now() + Duration::from_secs(60);
    while chain.block_filter_matches_any(&tip, &[vec![0x51]]).is_none() {
        assert!(Instant::now() < end, "the filter index did not reach the tip");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(chain.block_filter_matches_any(&tip, &[vec![0x51]]), Some(true));
    assert_eq!(chain.block_filter_matches_any(&tip, &[vec![0x52; 9]]), Some(false));
    assert_eq!(chain.block_filter_matches_any(&unknown, &[vec![0x51]]), None);
}

/// A wallet's transaction reaches the pool with and without `relay`, only the first as
/// unbroadcast, and the pool's reads see it.
// Core: v24.0.7 src/node/interfaces.cpp:1541-1640; src/node/transaction.cpp:33-125
#[test]
fn a_wallets_transactions_reach_the_pool() {
    let rig = Rig::new(&["-limitancestorcount=2"]);
    let chain = &rig.chain;
    let pool = Arc::clone(rig.node.mempool().expect("step 7 built it").pool());
    let parent = spend_to(&rig.blocks[1], &open(40));
    let kids = child(&parent, 40);

    assert_eq!(chain.broadcast_transaction(&parent, FEE - 1, true), Err(String::new()));
    assert!(!chain.is_in_mempool(&parent.txid()), "over the wallet's fee limit");
    assert_eq!(chain.broadcast_transaction(&parent, FEE, false), Ok(()));
    assert!(!pool.read().is_unbroadcast_tx(&parent.txid()));
    assert_eq!(chain.broadcast_transaction(&kids, 0, true), Ok(()));
    assert!(pool.read().is_unbroadcast_tx(&kids.txid()));

    assert!(chain.is_in_mempool(&parent.txid()));
    assert!(chain.has_descendants_in_mempool(&parent.txid()));
    assert!(!chain.has_descendants_in_mempool(&kids.txid()));
    let ancestry = chain.transaction_ancestry(&kids.txid());
    assert_eq!((ancestry.ancestors, ancestry.descendants), (2, 2));
    assert_eq!(ancestry.ancestor_fees, 2 * FEE);
    let unknown = TxHash::from([7; 32]);
    assert_eq!(chain.transaction_ancestry(&unknown), Ancestry::default());
    assert_eq!(chain.package_limits(), (2, 25));
    assert_eq!(chain.check_chain_limits(&child(&parent, 41)), Ok(()));
    assert_eq!(
        chain.check_chain_limits(&child(&kids, 40)),
        Err("too many unconfirmed ancestors [limit: 2]".to_owned())
    );
    assert_eq!(chain.is_non_standard_special_tx(&parent), None);

    let coinbase = OutPoint::new(rig.blocks[3].txs()[0].txid(), 0);
    let unconfirmed = OutPoint::new(kids.txid(), 0);
    let missing = OutPoint::new(unknown, 0);
    let mut coins = BTreeMap::from([(coinbase, None), (unconfirmed, None), (missing, None)]);
    chain.find_coins(&mut coins);
    let coin = |value, script: &[u8], height, coinbase| {
        Some(ChainCoin {
            value,
            script: script.to_vec(),
            height,
            coinbase,
        })
    };
    assert_eq!(coins[&coinbase], coin(PAID, &[0x51], 3, true));
    assert_eq!(coins[&unconfirmed], coin(PAID - 2 * FEE, &open(40), 0x7fff_ffff, false));
    assert_eq!(coins[&missing], None);

    // While the node starts, V serves the wallets' reads even if it holds other commands.
    let held = || {
        let sent = rig.validation().commands_sent();
        chain.find_coins(&mut BTreeMap::from([(missing, None)]));
        assert_eq!(chain.list_mn_collaterals(&[]), Ok(Vec::new()));
        rig.validation().commands_sent() - sent
    };
    // The rest of the node may send one in between.
    let least = || (0..20).map(|_| held()).min();
    assert_eq!(least(), Some(0));
    chain.started();
    assert_eq!(least(), Some(2));

    rig.process(&rig.block(101, 0, vec![Arc::clone(&parent)]));
    assert_eq!(chain.broadcast_transaction(&parent, 0, true), Err(String::new()));
}

#[derive(Debug, PartialEq, Eq)]
enum Heard {
    Added(TxHash),
    Removed(TxHash, MempoolRemovalReason),
    Connected(BlockKey, BlockHash),
    Disconnected(BlockKey),
    Tip,
}

#[derive(Default)]
struct Ear(Mutex<Vec<Heard>>);

impl Ear {
    fn hear(&self, heard: Heard) {
        self.0.lock().unwrap().push(heard);
    }

    fn heard(&self) -> Vec<Heard> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

impl ChainNotifications for Ear {
    fn transaction_added_to_mempool(&self, tx: &TxRef, _: i64, _: u64) {
        self.hear(Heard::Added(tx.txid()));
    }
    fn transaction_removed_from_mempool(&self, tx: &TxRef, reason: MempoolRemovalReason, _: u64) {
        self.hear(Heard::Removed(tx.txid(), reason));
    }
    fn block_connected(&self, block: &BlockInfo) {
        assert_eq!(block.data.hash(), block.key.hash);
        assert_eq!(block.time, i64::from(block.data.header().time()));
        self.hear(Heard::Connected(block.key, block.prev));
    }
    fn block_disconnected(&self, block: &BlockInfo) {
        self.hear(Heard::Disconnected(block.key));
    }
    fn updated_block_tip(&self) {
        self.hear(Heard::Tip);
    }
    fn chain_state_flushed(&self, _: &[BlockHash]) {}
    fn notify_chain_lock(&self, _: &BlockKey) {}
    fn notify_transaction_lock(&self, _: &TxRef) {}
    fn advanced(&self, _: &BlockKey) {}
    fn rewound(&self, _: &BlockKey) {}
}

/// A sink hears the pool's and the chain's events in the node's order until its handler goes, and
/// the pool's transactions when it asks for them.
// Core: v24.0.7 src/node/interfaces.cpp:1278-1314, :1699-1708
#[test]
fn a_wallet_hears_the_nodes_events_until_it_disconnects() {
    let rig = Rig::new(&[]);
    let (chain, ear) = (&rig.chain, Arc::new(Ear::default()));
    chain.sync_notifications().expect("the signals run");
    let handler = chain.handle_notifications(Arc::clone(&ear) as _);
    let (mined, other) = (spend_to(&rig.blocks[1], &open(40)), spend_to(&rig.blocks[1], &open(41)));
    chain.broadcast_transaction(&mined, 0, false).expect("admitted");
    chain.sync_notifications().expect("the signals run");
    assert_eq!(ear.heard(), [Heard::Added(mined.txid())]);

    let block = rig.block(101, 0, vec![Arc::clone(&mined)]);
    rig.process(&block);
    chain.sync_notifications().expect("the signals run");
    let connected = Heard::Connected(key(&block, 102), rig.key(101).hash);
    assert_eq!(ear.heard(), [connected, Heard::Tip]);

    // Two blocks off height 101 replace it; the first spends the same coin.
    let conflict = rig.block(101, 1, vec![other]);
    let t0 = rig.blocks[0].header().time();
    let last = mine(&rig.params, conflict.header(), 103, t0 + 105, &[(PAID, &[0x51])], vec![]);
    rig.process(&conflict);
    rig.process(&last);
    chain.sync_notifications().expect("the signals run");
    assert_eq!(
        ear.heard(),
        [
            Heard::Disconnected(key(&block, 102)),
            Heard::Connected(key(&conflict, 102), rig.key(101).hash),
            Heard::Connected(key(&last, 103), key(&conflict, 102).hash),
            Heard::Tip,
        ]
    );

    let waiting = spend_to(&rig.blocks[2], &open(40));
    chain.broadcast_transaction(&waiting, 0, false).expect("admitted");
    chain.sync_notifications().expect("the signals run");
    ear.heard();
    chain.request_mempool_transactions(&*ear);
    assert_eq!(ear.heard(), [Heard::Added(waiting.txid())]);

    drop(handler);
    let mut line = vec![waiting];
    for _ in 0..8 {
        let next = child(&line[line.len() - 1], 40);
        chain.broadcast_transaction(&next, 0, false).expect("admitted");
        line.push(next);
    }
    chain.sync_notifications().expect("the signals run");
    assert_eq!(ear.heard(), []);
    chain.request_mempool_transactions(&*ear);
    let parents_first: Vec<_> = line.iter().map(|tx| Heard::Added(tx.txid())).collect();
    assert_eq!(ear.heard(), parents_first);
}

/// The settings the wallets keep in the node's settings file, and the answers once shutdown has
/// taken the chain.
// Core: v24.0.7 src/node/interfaces.cpp:1660-1698
#[test]
fn settings_are_kept_and_a_stopped_node_has_no_chain() {
    let mut rig = Rig::new(&[]);
    assert_eq!(rig.chain.rw_setting("wallet"), None);
    assert!(rig.chain.update_rw_setting("wallet", Some(r#"["one","two"]"#.to_owned()), true));
    assert_eq!(rig.chain.rw_setting("wallet").as_deref(), Some(r#"["one","two"]"#));
    assert_eq!(rig.chain.settings_list("wallet"), ["one", "two"]);
    assert!(!rig.chain.update_rw_setting("wallet", Some("[".to_owned()), true));
    assert!(rig.chain.update_rw_setting("wallet", None, true));
    assert_eq!(rig.chain.rw_setting("wallet"), None);

    rig.node.shutdown();
    let tip = rig.key(101).hash;
    assert_eq!(rig.chain.tip(), None);
    assert!(matches!(rig.chain.read_block(&tip), Err(ChainError::Stopped)));
    assert_eq!(rig.chain.sync_notifications(), Err(ChainError::Stopped));
    assert!(rig.chain.find_block(&tip).is_none() && !rig.chain.is_ready_to_broadcast());
}

/// Takes a block in only once the test lets it.
struct Busy {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl ChainNotifications for Busy {
    fn transaction_added_to_mempool(&self, _: &TxRef, _: i64, _: u64) {}
    fn transaction_removed_from_mempool(&self, _: &TxRef, _: MempoolRemovalReason, _: u64) {}
    fn block_connected(&self, _: &BlockInfo) {
        self.entered.send(()).expect("the test waits");
        self.release.lock().unwrap().recv().expect("the test lets go");
    }
    fn block_disconnected(&self, _: &BlockInfo) {}
    fn updated_block_tip(&self) {}
    fn chain_state_flushed(&self, _: &[BlockHash]) {}
    fn notify_chain_lock(&self, _: &BlockKey) {}
    fn notify_transaction_lock(&self, _: &TxRef) {}
    fn advanced(&self, _: &BlockKey) {}
    fn rewound(&self, _: &BlockKey) {}
}

/// Each command that waits for Core's validation queue does not answer while a wallet is still
/// taking an event in.
#[test]
fn the_waits_for_the_validation_queue_wait_for_the_wallets_too() {
    let rig = Rig::new(&[]);
    let (events, slot) = (FakeChain::new(), rig.node.rpc_chain());
    slot.attach_wallets(FakeLoader::new(Arc::clone(&events)));
    let table = crate::rpc::command_table(
        &rig.params,
        &Arc::new(Logger::new()),
        &Arc::default(),
        &rig.node.clock,
        (true, &crate::scheduler::Scheduler::new()),
        &slot,
        &rig.node.rpc_net(),
        &Arc::default(),
        &Arc::default(),
        Default::default(),
        std::env::temp_dir(),
    );
    table.start();
    table.set_warmup_finished();
    let spend = spend_to(&rig.blocks[1], &open(40)).core_serialize();
    let spend: String = spend.iter().map(|byte| format!("{byte:02x}")).collect();
    let (entered, enters) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let busy = Arc::new(Busy {
        entered,
        release: std::sync::Mutex::new(released),
    });
    let _events = events.handle_notifications(busy);
    for (method, params) in [
        ("syncwithvalidationinterfacequeue", "[]".to_owned()),
        ("mockscheduler", "[1]".to_owned()),
        ("sendrawtransaction", format!(r#"["{spend}"]"#)),
    ] {
        std::thread::scope(|scope| {
            scope.spawn(|| events.mine(vec![]));
            enters.recv().expect("the wallet takes the block in");
            let answer = scope.spawn(|| crate::chain::tests::rpc(&table, method, &params));
            std::thread::sleep(Duration::from_millis(500));
            let early = answer.is_finished();
            release.send(()).expect("the wallet waits");
            let answer = answer.join().expect("the command answers");
            assert!(answer.is_ok(), "{method}: {answer:?}");
            assert!(!early, "{method} did not wait");
        });
    }
    table.interrupt();
}

/// Wallets that take no block in until the test does it for them.
#[derive(Default)]
struct Behind {
    blocks: AtomicUsize,
    waiting: Mutex<Vec<Waiting>>,
    /// Takes in every block after the next look at the backlog.
    slips: AtomicBool,
}

/// What to run at a backlog.
type Waiting = (usize, Box<dyn FnOnce() + Send>);

impl Behind {
    fn wait_until_queued(&self, blocks: usize) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.blocks.load(Ordering::SeqCst) < blocks {
            assert!(Instant::now() < deadline, "{blocks} blocks never came");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn take_in(&self, blocks: usize) {
        let left = self.blocks.fetch_sub(blocks, Ordering::SeqCst) - blocks;
        let mut waiting = self.waiting.lock().unwrap();
        for (_, f) in waiting.extract_if(.., |(n, _)| left <= *n) {
            f();
        }
    }
}

impl Backlog for Behind {
    fn backlog(&self) -> usize {
        let blocks = self.blocks.load(Ordering::SeqCst);
        if blocks >= 32 && self.slips.swap(false, Ordering::SeqCst) {
            self.blocks.store(0, Ordering::SeqCst);
        }
        blocks
    }

    fn on_backlog_below(&self, n: usize, f: Box<dyn FnOnce() + Send>) {
        let mut waiting = self.waiting.lock().unwrap();
        match self.blocks.load(Ordering::SeqCst) <= n {
            true => f(),
            false => waiting.push((n, f)),
        }
    }
}

impl ChainNotifications for Behind {
    fn transaction_added_to_mempool(&self, _: &TxRef, _: i64, _: u64) {}
    fn transaction_removed_from_mempool(&self, _: &TxRef, _: MempoolRemovalReason, _: u64) {}
    fn block_connected(&self, _: &BlockInfo) {
        self.blocks.fetch_add(1, Ordering::SeqCst);
    }
    fn block_disconnected(&self, _: &BlockInfo) {}
    fn updated_block_tip(&self) {}
    fn chain_state_flushed(&self, _: &[BlockHash]) {}
    fn notify_chain_lock(&self, _: &BlockKey) {}
    fn notify_transaction_lock(&self, _: &TxRef) {}
    fn advanced(&self, _: &BlockKey) {}
    fn rewound(&self, _: &BlockKey) {}
}

/// The node's notifications stop at a wallet 32 blocks behind, and with them validation once more
/// than ten wait, until the wallet is down to 16. Wallets that are gone hold nothing.
// Core: v24.0.7 src/validation.cpp:3747-3752
#[test]
fn hold_engages_and_releases() {
    let rig = Rig::new(&[]);
    let behind = Arc::new(Behind::default());
    rig.chain.sync_notifications().expect("the signals run");
    rig.chain.wait_for(Arc::downgrade(&(Arc::clone(&behind) as Arc<dyn Backlog>)));
    let handler = rig.chain.handle_notifications(Arc::clone(&behind) as _);

    let (v, branch) = (rig.validation(), rig.branch(112));
    // The first time, the backlog is gone again before the node waits for it.
    behind.slips.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let mining = scope.spawn(|| branch.iter().for_each(|block| process(v, block)));
        while behind.slips.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        behind.wait_until_queued(32);
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(behind.backlog(), 32);
        // The first 32 blocks, these, and what validation does before it waits too.
        assert!(rig.chain.tip().expect("a tip").height < 101 + 32 + 32 + 32);

        behind.take_in(15);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(behind.backlog(), 17, "not yet down to 16");
        behind.take_in(1);
        behind.wait_until_queued(32);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(behind.backlog(), 32, "the hold engages again");

        // What waits is dropped, not run, as when the wallets go.
        behind.blocks.store(0, Ordering::SeqCst);
        drop(std::mem::take(&mut *behind.waiting.lock().unwrap()));
        behind.wait_until_queued(32);
        drop(handler);
        behind.take_in(32);
        mining.join().expect("the rest of the blocks");
    });
    rig.chain.sync_notifications().expect("the signals run");
    assert_eq!(rig.chain.tip(), Some(key(&branch[111], 213)));
}

/// How the hold of a wallet that is stuck ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    CatchesUp,
    Panics,
    Unloads,
    ShutsDown,
}

/// The hold over the real wallets, one of which takes no block in while its lock is taken.
#[test]
fn a_stuck_wallet_holds_the_node_until_it_is_gone() {
    let rig = Rig::new(&[]);
    let dir = tempfile::tempdir().unwrap();
    let config = ServiceConfig {
        params: Arc::clone(&rig.params),
        datadir: dir.path().to_owned(),
        wallet_dir: Some(dir.path().to_owned()),
        wallet_arg_set: true,
        unsafe_sync: false,
        options: Arc::new(|_| Ok(Options::default())),
        backups: Arc::default(),
        cross_chain: false,
        keypool: 1,
        hd: HdDefaults::default(),
        hd_later: None,
        signer: String::new(),
        coinjoin_enabled: true,
        coinjoin_rounds: Arc::default(),
    };
    let service = WalletService::new(config, Arc::clone(&rig.chain) as _);
    let backlog: Weak<WalletService> = Arc::downgrade(&service);
    rig.chain.wait_for(backlog);
    let create = |name: &str| {
        let options = CreateOptions {
            blank: true,
            ..CreateOptions::default()
        };
        service.create(name, options).expect("creates").wallet
    };
    let other = create("other");
    let ends = [End::CatchesUp, End::Panics, End::Unloads, End::ShutsDown];
    let (v, branch) = (rig.validation(), rig.branch(80 * ends.len() as u32));
    for (end, blocks) in ends.into_iter().zip(branch.chunks(80)) {
        let start = rig.chain.tip().expect("a tip").height;
        let stuck = create(&format!("{end:?}"));
        let (taken, is_taken) = channel();
        let (let_go, go) = channel::<()>();
        std::thread::scope(|scope| {
            let handle = Arc::clone(&stuck);
            let holder = scope.spawn(move || {
                let work = AssertUnwindSafe(|| {
                    with_ops(&*handle, |_| {
                        taken.send(()).expect("the test waits");
                        go.recv().expect("the test lets go");
                        assert_ne!(end, End::Panics);
                        Ok(())
                    })
                });
                catch_unwind(work).is_err()
            });
            is_taken.recv().expect("it takes the lock");
            let mining = scope.spawn(|| blocks.iter().for_each(|block| process(v, block)));
            let deadline = Instant::now() + Duration::from_secs(60);
            while service.backlog() < 32 {
                assert!(Instant::now() < deadline, "{end:?}: no hold");
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(service.backlog(), 32, "{end:?}");
            assert!(rig.chain.tip().expect("a tip").height < start + 80, "{end:?}");
            let ending = scope.spawn(|| match end {
                End::Unloads => service.unload(stuck, None).map(drop),
                End::ShutsDown => service.shutdown(),
                _ => Ok(()),
            });
            std::thread::sleep(Duration::from_millis(100));
            let_go.send(()).expect("it waits");
            assert_eq!(holder.join().expect("caught"), end == End::Panics);
            ending.join().expect("no panic").expect("ends");
            mining.join().expect("the rest of the blocks");
        });
        assert_eq!(service.backlog() / 32, 0, "{end:?}");
        if end != End::ShutsDown {
            other.sync_with_chain().expect("syncs");
            let last = with_ops(&*other, |ops| Ok(ops.last_block())).expect("reads");
            assert_eq!(last, rig.chain.tip(), "{end:?}");
        }
    }
    rig.chain.sync_notifications().expect("the signals run");
    assert_eq!(rig.chain.tip().expect("a tip").height, 101 + branch.len() as i32);
}
