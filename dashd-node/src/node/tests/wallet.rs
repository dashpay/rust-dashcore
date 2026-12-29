//! The node's wallets and its lifetime.

use super::*;

/// The commands own the wallets' chain, that the `Ui`, and its warmup hook knows the commands: a
/// stopped node still leaves none of them behind.
#[test]
fn a_stopped_node_leaves_no_wallet_commands_behind() {
    let dir = tempfile::tempdir().unwrap();
    let port = format!("-rpcport={}", node_test_ports::free_port());
    let (mut node, _, stderr) = start(dir.path(), &["-server=1", &port]);
    assert!(node.app_init_early() && node.app_init_main(), "{:?}", stderr.lock().unwrap());
    let chain = node.wallets.as_ref().expect("on by default on regtest").chain_owners();
    assert!(chain.strong_count() > 0);
    node.shutdown();
    drop(node);
    assert_eq!(chain.strong_count(), 0);
}

/// Gives the datadir a wallet `w` that later starts load.
fn with_wallet(dir: &Path) {
    use dashd_wallet_api::{CreateOptions, WalletLoader as _};

    let (mut node, _, stderr) = start(dir, &[]);
    assert!(node.app_init_early() && node.app_init_main(), "{:?}", stderr.lock().unwrap());
    let options = CreateOptions {
        blank: true,
        load_on_startup: Some(true),
        ..CreateOptions::default()
    };
    let service = node.wallets.as_ref().expect("on by default on regtest").service();
    service.create("w", options).expect("creates");
    node.shutdown();
}

/// A start that fails while its wallets load ends what the wallets already had: the thread of
/// their timers, and all that knows the chain.
#[test]
fn a_start_that_fails_at_a_wallet_leaves_nothing_of_the_wallets_behind() {
    let dir = tempfile::tempdir().unwrap();
    with_wallet(dir.path());
    let (mut node, _, stderr) = start(dir.path(), &["-mintxfee=x"]);
    assert!(node.app_init_early() && !node.app_init_main());
    let stderr = stderr.lock().unwrap().concat();
    assert!(stderr.contains("Invalid amount for -mintxfee=<amount>: 'x'"), "{stderr}");
    let owners = node.wallets.as_ref().expect("constructed").chain_owners();
    let chain = owners.upgrade().expect("the node has it");
    assert!(chain.host().has_timers(), "the start failed at the load");
    node.shutdown();
    assert!(!chain.host().has_timers());
    drop((node, chain));
    assert_eq!(owners.strong_count(), 0);
}

/// A reindex loads the wallets while the node has no block at all.
// Core: v24.0.7 src/node/interfaces.cpp:1378-1540
#[test]
fn a_reindex_has_no_chain_for_its_wallets_at_first() {
    use dashd_wallet_api::{WalletChain as _, WalletLoader as _};

    let dir = tempfile::tempdir().unwrap();
    with_wallet(dir.path());
    let (mut node, _, stderr) = start(dir.path(), &["-reindex"]);
    let chain = node.wallet_chain();
    let (sent, looked) = std::sync::mpsc::channel();
    node.steps.before_import = Some(Box::new(move |_, _, _| {
        let genesis = chain.block_hash(0);
        assert_eq!((chain.tip(), genesis), (None, None));
        assert!(chain.tip_locator().is_empty() && !chain.have_block_on_disk(0));
        assert_eq!(chain.find_locator_fork(&[]), None);
        assert_eq!(chain.find_first_block_with_time_and_height(0, 0), None);
        assert!(!chain.have_pruned() && !chain.is_v24_active());
        assert!(chain.is_initial_block_download() && !chain.is_ready_to_broadcast());
        assert_eq!(chain.list_mn_collaterals(&[]), Ok(Vec::new()));
        sent.send(chain).expect("the test waits");
    }));
    assert!(node.app_init_early() && node.app_init_main(), "{:?}", stderr.lock().unwrap());
    let chain = looked.recv().expect("step 11 ran");
    assert!(node.join_import(), "loadblk ends");
    assert_eq!(chain.tip().map(|tip| tip.height), Some(0));
    let service = node.wallets.as_ref().expect("on by default on regtest").service();
    assert_eq!(service.wallets().len(), 1);
    node.shutdown();
}

/// A wallet far behind that reads the chain waits for V. While V holds commands for startup's ABC
/// it answers after that ABC, which must not wait for the wallet then.
#[cfg(feature = "test-support")]
#[test]
fn a_wallet_far_behind_does_not_stop_startups_abc() {
    use dash_consensus::TxRef;
    use dash_primitives::BlockHash;
    use dashd_wallet_api::{
        BlockInfo, BlockKey, ChainNotifications, MempoolRemovalReason, WalletChain as _,
    };

    use crate::rpc::wallet::Backlog;

    type Release = Box<dyn FnOnce() + Send>;

    /// Keeps every release until [`Self::let_go`], and none after it.
    struct Stuck(Mutex<Option<Vec<Release>>>);

    impl Stuck {
        fn let_go(&self) {
            let kept = self.0.lock().unwrap().take();
            drop(kept);
        }
    }

    impl Backlog for Stuck {
        fn backlog(&self) -> usize {
            usize::MAX
        }

        fn on_backlog_below(&self, _: usize, f: Release) {
            if let Some(kept) = self.0.lock().unwrap().as_mut() {
                kept.push(f);
            }
        }
    }

    impl ChainNotifications for Stuck {
        fn transaction_added_to_mempool(&self, _: &TxRef, _: i64, _: u64) {}
        fn transaction_removed_from_mempool(&self, _: &TxRef, _: MempoolRemovalReason, _: u64) {}
        fn block_connected(&self, _: &BlockInfo) {}
        fn block_disconnected(&self, _: &BlockInfo) {}
        fn updated_block_tip(&self) {}
        fn chain_state_flushed(&self, _: &[BlockHash]) {}
        fn notify_chain_lock(&self, _: &BlockKey) {}
        fn notify_transaction_lock(&self, _: &TxRef) {}
        fn advanced(&self, _: &BlockKey) {}
        fn rewound(&self, _: &BlockKey) {}
    }

    const BLOCKS: u32 = 60;
    let dir = tempfile::tempdir().unwrap();
    let (mut node, _, _) = start(dir.path(), &[]);
    assert!(node.app_init_early() && node.app_init_main());
    generate(&node, dir.path(), BLOCKS);
    node.shutdown();
    drop(node);

    let (mut node, _, _) = start(dir.path(), &["-reindex-chainstate"]);
    let (stuck, wallets) = (Arc::new(Stuck(Mutex::new(Some(Vec::new())))), node.wallet_chain());
    let behind: Arc<dyn Backlog> = Arc::clone(&stuck) as _;
    wallets.wait_for(Arc::downgrade(&behind));
    let (listens, listening) = std::sync::mpsc::channel();
    let sink = Arc::clone(&stuck);
    node.hold_startup_abc(Box::new(move |chain, _| {
        assert!(chain.handle().holds_for_startup_abc());
        let _ = listens.send(wallets.handle_notifications(sink));
    }));
    assert!(node.app_init_early() && node.app_init_main());
    let _listener = listening.recv().expect("step 11 ran");
    let chain = node.chain().expect("V runs").handle().clone();
    let deadline = Instant::now() + Duration::from_secs(120);
    while chain.holds_for_startup_abc() {
        if Instant::now() > deadline {
            stuck.let_go();
            panic!("startup's ABC waits for the wallet");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    stuck.let_go();
    assert_eq!(chain.view().snap.tip.tip_height, BLOCKS);
    node.shutdown();
}
