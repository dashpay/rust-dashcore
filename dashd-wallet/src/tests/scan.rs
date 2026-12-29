//! The scans: what a load missed, the rescans a user asks for, and the mark of a scan that an
//! import still waits for.

mod light;

use std::cell::RefCell;
use std::fmt::{self, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, Once};
use std::thread;
use std::time::Duration;

use dash_consensus::primitives::{BlockHash, Transaction, TxHash, TxOut, TxType};
use dash_consensus::{Tx, TxRef};
use dash_signing::key_io::Destination;
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    Birth, BlockInfo, BlockKey, ChainNotifications, LoaderListener, MempoolRemovalReason, Pool,
    PubKeyInfo, RescanRequest, RescanReservation, RescanResult, ScanStatus, Subscription, TxState,
    Wallet, WalletChain as _, WalletError, WalletListener, WalletLoader as _, WalletOps, with_ops,
};
use rusqlite::{Connection, OptionalExtension as _};
use serde_json::json;
use tempfile::TempDir;
use tracing::field::{Field, Visit};
use tracing::span;

use super::ledger::{OURS, pay, spend};
use super::{KEYPOOL, ahead, create_keyed, create_legacy, legacy, load, open_on};
use crate::ledger::Seen;
use crate::scan::{FAILED, test_clock};
use crate::wallet::LoadedWallet;
use crate::{ServiceConfig, WalletService, lock};

/// A transaction that pays the wallets of these tests, or nobody. `id` tells it from the others.
pub(super) fn pays(script: &[u8], id: u32) -> TxRef {
    let outputs = vec![TxOut::from_duffs(1, script.to_vec().into())];
    Arc::new(Tx::new(Transaction::new(2, TxType::Spend, vec![], outputs, id, vec![])))
}

pub(super) fn ours(id: u32) -> TxRef {
    pays(OURS, id)
}

pub(super) fn others(id: u32) -> TxRef {
    pays(b"other", id)
}

pub(super) struct Rig {
    pub chain: Arc<FakeChain>,
    pub service: Arc<WalletService>,
    dir: TempDir,
}

/// What a wallet has that a scan changes.
#[derive(Clone, Debug, PartialEq)]
struct Found {
    last: Option<BlockKey>,
    locator: Vec<BlockHash>,
    owed: Option<i64>,
    txs: Vec<(TxHash, String)>,
}

fn found(wallet: &LoadedWallet) -> Found {
    wallet
        .locked(|ops| {
            let txs = ops.state.ledger().ordered();
            Ok(Found {
                last: ops.state.last_block(),
                locator: ops.state.locator().to_vec(),
                owed: ops.state.scan_owed(),
                txs: txs.map(|entry| (entry.txid(), brief(&entry.tx.state))).collect(),
            })
        })
        .expect("reads")
}

fn brief(state: &TxState) -> String {
    match state {
        TxState::Confirmed {
            height,
            pos,
            ..
        } => format!("{height} {pos}"),
        TxState::InMempool => "mempool".into(),
        TxState::Conflicted {
            height,
            ..
        } => format!("conflicted {height}"),
        TxState::Inactive {
            ..
        } => "inactive".into(),
    }
}

/// The state of `tx`; empty when the wallet does not have it.
pub(super) fn seen(wallet: &LoadedWallet, tx: &TxRef) -> String {
    wallet
        .locked(|ops| Ok(ops.state.ledger().get(&tx.txid()).map(|entry| brief(&entry.tx.state))))
        .expect("reads")
        .unwrap_or_default()
}

/// An import with a reservation, of a key made at `time`.
fn owe(wallet: &LoadedWallet, time: i64) {
    wallet.locked(|ops| ops.owe_scan(time)).expect("writes");
}

/// What is on the disk after a power loss is for the crash tests.
fn config(dir: &Path) -> ServiceConfig {
    ServiceConfig {
        unsafe_sync: true,
        ..super::config(dir)
    }
}

fn service_at(dir: &Path, chain: Arc<FakeChain>) -> Arc<WalletService> {
    WalletService::new(config(dir), chain)
}

const START: i64 = 1_700_000_000;
const HOUR: i64 = 3600;

impl Rig {
    /// The wallet `w`, on a chain whose block 1 comes an hour after the genesis block, and so on.
    pub fn new() -> Rig {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let chain = FakeChain::new();
        let service = service_at(dir.path(), chain.clone());
        create_keyed(&service, "w");
        Rig {
            chain,
            service,
            dir,
        }
    }

    fn mine(&self, txs: Vec<TxRef>) -> BlockKey {
        self.chain.set_time(self.chain.now() + HOUR);
        self.chain.mine(txs)
    }

    /// Blocks of one transaction each, which has the block's height as its id.
    pub fn mine_ours(&self, count: u32) {
        for _ in 0..count {
            let height = self.chain.tip().expect("a tip").height + 1;
            self.mine(vec![others(height.unsigned_abs()), ours(height.unsigned_abs())]);
        }
    }

    pub fn unload(&self) {
        let wallet = self.service.get("w").expect("is loaded");
        self.service.unload(wallet, None).expect("unloads");
    }

    pub fn load(&self) -> Arc<LoadedWallet> {
        load(&self.service, "w");
        self.service.loaded("w")
    }

    fn load_error(&self) -> String {
        self.service.load("w", None).map(|_| ()).expect_err("fails").to_string()
    }

    fn wallet(&self) -> Arc<LoadedWallet> {
        self.service.drain().expect("drains");
        self.service.loaded("w")
    }

    /// A wallet that never missed an event has the same transactions, last block and locator.
    pub fn check(&self, wallet: &LoadedWallet) {
        self.service.drain().expect("drains");
        self.chain.on_read(|_| {});
        let tip = self.chain.tip();
        let mut now = found(wallet);
        assert_eq!(now.last, tip);
        // An InMempool state may be older than the mempool only between two events.
        let mut expected = Vec::new();
        for height in 0..=tip.expect("a tip").height {
            let hash = self.chain.block_hash(height).expect("is active");
            let block = self.chain.read_block(&hash).expect("reads").expect("has data");
            for (pos, tx) in block.txs().iter().enumerate() {
                if now.txs.iter().any(|(txid, _)| *txid == tx.txid()) {
                    expected.push((tx.txid(), format!("{height} {pos}")));
                } else {
                    assert_ne!(tx.outputs()[0].script_pubkey().as_bytes(), OURS, "block {height}");
                }
            }
        }
        now.txs.retain(|(_, state)| state.starts_with(|first: char| first.is_ascii_digit()));
        now.txs.sort();
        expected.sort();
        assert_eq!(now.txs, expected);
    }
}

pub(super) fn rescan(
    wallet: &LoadedWallet,
    start: i32,
    stop: Option<i32>,
) -> Result<RescanResult, WalletError> {
    let reservation = wallet.reserve_rescan(false).expect("is free");
    wallet.rescan(&*reservation, request(start, stop))
}

fn request(start_height: i32, stop_height: Option<i32>) -> RescanRequest {
    RescanRequest {
        start_height,
        stop_height,
        update: true,
    }
}

pub(super) fn result(
    status: ScanStatus,
    start_height: i32,
    stop_height: Option<i32>,
) -> RescanResult {
    RescanResult {
        status,
        start_height,
        stop_height,
    }
}

type OnLine = Box<dyn Fn(&str)>;

thread_local! {
    /// The lines that this thread logs at info and above, while somebody wants them.
    static LINES: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
    /// Called with each of them.
    static ON_LINE: RefCell<Option<OnLine>> = const { RefCell::new(None) };
}

/// The subscriber of the whole process. One per thread would miss lines: whether a line has a
/// subscriber is decided once for all threads.
struct Lines;

struct Text(String);

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            write!(self.0, "{value:?}").expect("writes to a string");
        }
    }
}

impl tracing::Subscriber for Lines {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut text = Text(String::new());
        event.record(&mut text);
        ON_LINE.with_borrow(|on_line| {
            if let Some(on_line) = on_line {
                on_line(&text.0);
            }
        });
        LINES.with_borrow_mut(|lines| {
            if let Some(lines) = lines {
                lines.push(text.0);
            }
        });
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

fn subscribe_to_lines() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| tracing::subscriber::set_global_default(Lines).expect("is the first"));
}

/// Calls `on_line` with each line that `f` logs.
fn on_line<T>(on_line: impl Fn(&str) + 'static, f: impl FnOnce() -> T) -> T {
    subscribe_to_lines();
    ON_LINE.set(Some(Box::new(on_line)));
    let out = f();
    ON_LINE.set(None);
    out
}

/// What `f` logs of the scans, which start their lines with the wallet in brackets.
pub(super) fn logged(f: impl FnOnce()) -> Vec<String> {
    subscribe_to_lines();
    LINES.set(Some(Vec::new()));
    f();
    let lines = LINES.take().expect("was set");
    let others = ["AddToWallet", "Automatic wallet backups"];
    let of_scan = |line: &String| line.starts_with('[') && !others.iter().any(|o| line.contains(o));
    lines.into_iter().filter(of_scan).collect()
}

/// Core: wallet/test/wallet_tests.cpp:159 scan_for_wallet_transactions, whose blocks 100 and 101
/// are 3 and 4 here.
#[test]
fn a_rescan_reads_what_has_data() {
    let rig = Rig::new();
    rig.mine_ours(4);
    let wallet = rig.wallet();
    let fresh = |name: &str| {
        // Created at the tip, so that its load has read nothing.
        create_keyed(&rig.service, name);
        rig.service.loaded(name)
    };
    let error = rescan(&wallet, 5, None).expect_err("there is no such block");
    assert_eq!(error.to_string(), "There is no block 5.");

    let both = fresh("both");
    assert_eq!(rescan(&both, 3, None), Ok(result(ScanStatus::Success, 3, Some(4))));
    assert_eq!([1, 2, 3, 4].map(|id| seen(&both, &ours(id))), ["", "", "3 1", "4 1"]);
    assert_eq!(rescan(&both, 1, Some(1)), Ok(result(ScanStatus::Success, 1, Some(1))));
    assert_eq!([1, 2].map(|id| seen(&both, &ours(id))), ["1 1", ""]);

    rig.chain.prune(3..=3);
    let one = fresh("one");
    assert_eq!(rescan(&one, 3, None), Ok(result(ScanStatus::Failure, 3, Some(4))));
    assert_eq!([3, 4].map(|id| seen(&one, &ours(id))), ["", "4 1"]);

    rig.chain.prune(4..=4);
    let none = fresh("none");
    assert_eq!(rescan(&none, 3, None), Ok(result(ScanStatus::Failure, 3, None)));
    assert_eq!([3, 4].map(|id| seen(&none, &ours(id))), ["", ""]);
}

/// A block without a transaction of the wallet costs no write: the import's mark, which the scan
/// removes, and the locator are all that is written.
#[test]
fn a_rescan_of_blocks_of_others_writes_nothing() {
    let rig = Rig::new();
    let wallet = rig.wallet();
    for id in 0..20 {
        rig.chain.mine(vec![others(id)]);
    }
    wallet.sync_with_chain().expect("syncs");
    let changes = || {
        let count = |conn: &Connection| {
            conn.query_row("SELECT total_changes()", (), |row| row.get::<_, i64>(0))
        };
        wallet.locked(|ops| ops.state.sql(count)).expect("reads")
    };
    let before = changes();
    assert_eq!(rescan(&wallet, 1, None), Ok(result(ScanStatus::Success, 1, Some(20))));
    assert_eq!(changes(), before);
}

/// Core: wallet/wallet.cpp:1997. The window of two hours is two blocks here.
#[test]
fn a_rescan_from_a_time_says_from_when_it_is_complete() {
    let rig = Rig::new();
    rig.mine_ours(6);
    let wallet = rig.wallet();
    let from = |time: i64| {
        let reservation = wallet.reserve_rescan(false).expect("is free");
        wallet.rescan_from_time(&*reservation, time, true).expect("scans")
    };
    let mut lines = Vec::new();
    lines.extend(logged(|| assert_eq!(from(START + 5 * HOUR), START + 5 * HOUR)));
    let block = rig.chain.block_hash(3).expect("is active");
    assert_eq!(lines[0], "[w] RescanFromTime: Rescanning last 4 blocks");
    assert_eq!(
        lines[1],
        format!("[w] Rescan started from block {block}... (slow variant inspecting all blocks)")
    );

    let late = START + 9 * HOUR;
    let lines = logged(|| assert_eq!(from(late), late));
    assert_eq!(lines, ["[w] RescanFromTime: Rescanning last 0 blocks"]);

    rig.chain.prune(1..=4);
    assert_eq!(from(START), START + 4 * HOUR + 2 * HOUR + 1);
}

/// Core: wallet/wallet.cpp:2080, :2129, :2167-2179, :3674.
#[test]
fn the_log_has_cores_lines() {
    let rig = Rig::new();
    rig.unload();
    rig.mine_ours(4);
    let hash = |height| rig.chain.block_hash(height).expect("is active");
    test_clock::set(Some(Duration::from_secs(10)));
    let lines = logged(|| {
        rig.load();
    });
    test_clock::set(None);
    let expected = [
        "[w] Rescanning last 4 blocks (from block 0)...",
        &format!(
            "[w] Rescan started from block {}... (slow variant inspecting all blocks)",
            hash(0)
        ),
        "[w] Still rescanning. At block 3. Progress=0.750000",
        "[w] Saving scan progress 3.",
        "[w] Scanning current mempool transactions.",
        "[w] Rescan completed in          140000ms",
    ];
    assert_eq!(lines, expected);

    let wallet = rig.wallet();
    let weak = Arc::downgrade(&wallet);
    rig.chain.on_read(move |block| {
        if block.height == 2 {
            weak.upgrade().expect("lives").abort_rescan();
        }
    });
    let lines = logged(|| {
        assert_eq!(rescan(&wallet, 1, None), Ok(result(ScanStatus::UserAbort, 1, Some(2))));
    });
    assert_eq!(lines[1], "[w] Scanning current mempool transactions.");
    assert_eq!(lines[2], "[w] Rescan aborted at block 3. Progress=0.750000");
    rig.chain.request_shutdown(true);
    let lines = logged(|| {
        assert_eq!(rescan(&wallet, 1, None), Ok(result(ScanStatus::UserAbort, 1, None)));
    });
    assert_eq!(
        lines[2],
        "[w] Rescan interrupted by shutdown request at block 1. Progress=0.250000"
    );
    rig.chain.request_shutdown(false);
    rig.chain.on_read(|_| {});
    let lines = logged(|| {
        assert_eq!(rescan(&wallet, 1, Some(2)), Ok(result(ScanStatus::Success, 1, Some(2))));
    });
    assert_eq!(lines.len(), 2, "a range has nothing to do with the mempool: {lines:?}");
    assert!(lines[1].starts_with("[w] Rescan completed in "), "{}", lines[1]);
}

/// Progress, and one scan at a time. An abort is asked for once.
#[test]
fn a_scan_tells_its_progress_and_ends_when_asked() {
    #[derive(Default)]
    struct Progress(Mutex<Vec<f64>>);
    impl WalletListener for Progress {
        fn rescan_progress(&self, _: &str, progress: f64) {
            lock(&self.0).push(progress);
        }
    }
    let rig = Rig::new();
    rig.mine_ours(4);
    let wallet = rig.wallet();
    let told = Arc::new(Progress::default());
    let _subscription = wallet.subscribe(told.clone());
    assert_eq!((wallet.scanning(), wallet.abort_rescan()), (None, false));
    let weak = Arc::downgrade(&wallet);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    rig.chain.on_read(move |block| {
        let wallet = weak.upgrade().expect("lives");
        assert!(wallet.reserve_rescan(false).is_none());
        let scan = wallet.scanning().expect("scans");
        lock(&log).push((block.height, scan.progress, scan.aborting, scan.with_passphrase));
        if block.height == 3 {
            assert_eq!((wallet.abort_rescan(), wallet.abort_rescan()), (true, false));
        }
    });
    let reservation = wallet.reserve_rescan(true).expect("is free");
    let done = wallet.rescan(&*reservation, request(0, None));
    assert_eq!(done, Ok(result(ScanStatus::UserAbort, 0, Some(3))));
    assert!(wallet.scanning().expect("is reserved").aborting);
    drop(reservation);
    assert_eq!(wallet.scanning(), None);
    let quarters = [0.0, 0.25, 0.5, 0.75];
    let expected: Vec<_> =
        (0..).zip(quarters).map(|(height, at)| (height, at, false, true)).collect();
    assert_eq!(*lock(&seen), expected);
    assert_eq!(*lock(&told.0), [0.0, 0.01, 1.0]);
}

/// A write between two blocks of a scan makes those before it durable, and the scan goes on.
#[test]
fn others_write_between_the_blocks() {
    let rig = Rig::new();
    rig.mine_ours(5);
    create_keyed(&rig.service, "x");
    let wallet = rig.service.loaded("x");
    let weak = Arc::downgrade(&wallet);
    let chain = rig.chain.clone();
    let told = Arc::new(Added::default());
    let _subscription = wallet.subscribe(told.clone());
    let added = told.clone();
    rig.chain.on_read(move |block| {
        let wallet = weak.upgrade().expect("lives");
        if block.height == 3 {
            assert_eq!(added.take(), [0_u32; 0], "blocks 1 and 2 wait for a commit");
            let failed = with_ops(&*wallet, |ops| {
                ops.set_address_book(b"a", "never", None)?;
                Err::<(), _>(WalletError::Misc("the closure's own".into()))
            });
            assert!(failed.is_err());
            assert_eq!(added.take(), [1, 2], "the notices come with the commit");
            super::set_label(&*wallet, b"a", "x").expect("writes");
            chain.add_to_mempool(ours(100));
        }
    });
    test_clock::set(Some(Duration::ZERO));
    let done = rescan(&wallet, 1, None);
    test_clock::set(None);
    assert_eq!(done, Ok(result(ScanStatus::Success, 1, Some(5))));
    assert_eq!(super::label(&*wallet, b"a").as_deref(), Some("x"));
    rig.check(&wallet);
    assert_eq!(seen(&wallet, &ours(100)), "mempool");
}

/// A scan commits after 1000 blocks at the latest, or after a second.
#[test]
fn a_group_of_blocks_ends() {
    let rig = Rig::new();
    let wallet = rig.wallet();
    let told = Arc::new(Added::default());
    let _subscription = wallet.subscribe(told.clone());
    let step = || {
        wallet
            .grouped(|ops| ops.state.write(|state| state.sync(&ours(1), Seen::Nowhere, true)))
            .expect("writes")
    };
    test_clock::set(Some(Duration::ZERO));
    (1..1000).for_each(|_| assert!(step()));
    assert_eq!(told.take(), [0_u32; 0]);
    step();
    assert_eq!(told.take().len(), 1000);
    step();
    test_clock::set(Some(Duration::from_secs(1)));
    assert_eq!(told.take(), [0_u32; 0]);
    step();
    assert_eq!(told.take().len(), 2);
    test_clock::set(None);
}

/// The transactions that a wallet tells of, by their ids.
#[derive(Default)]
struct Added(Mutex<Vec<TxHash>>);

impl Added {
    fn take(&self) -> Vec<u32> {
        let known: Vec<_> = (0..200).map(|id| (ours(id).txid(), id)).collect();
        let id = |txid: TxHash| known.iter().find(|(other, _)| *other == txid).expect("ours").1;
        std::mem::take(&mut *lock(&self.0)).into_iter().map(id).collect()
    }
}

impl WalletListener for Added {
    fn transaction_added(&self, _: &str, txid: &TxHash, _: Option<&BlockKey>) {
        lock(&self.0).push(*txid);
    }
}

/// Listens to each wallet from the moment it hears of it.
struct AtLoad {
    added: Arc<Added>,
    subscription: Mutex<Option<Subscription>>,
}

impl LoaderListener for AtLoad {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        *lock(&self.subscription) = Some(wallet.subscribe(self.added.clone()));
        assert_eq!(self.added.take(), [0_u32; 0]);
    }
}

/// The chain goes on, and back, while a load reads it: the wallet ends as if it had heard of
/// everything, and the notices of the load come in their order.
#[test]
fn load_while_tip_moves() {
    let rig = Rig::new();
    rig.mine_ours(2);
    rig.unload();
    rig.mine_ours(4);
    rig.chain.add_to_mempool(ours(50));
    let chain = rig.chain.clone();
    rig.chain.on_read(move |block| match block.height {
        3 => {
            chain.mine(vec![ours(50)]);
        }
        5 => {
            chain.reorg(1, vec![vec![ours(60)], vec![ours(50)]]);
            chain.add_to_mempool(ours(51));
        }
        _ => {}
    });
    let added = Arc::new(Added::default());
    let _subscription = rig.service.subscribe(Arc::new(AtLoad {
        added: added.clone(),
        subscription: Mutex::default(),
    }));
    let wallet = rig.load();
    let told = added.take();
    assert_eq!(told[..8], [2, 3, 4, 5, 6, 60, 50, 51], "{told:?}");
    rig.check(&wallet);
    assert_eq!(seen(&wallet, &ours(51)), "mempool");
    assert_eq!(rig.chain.tip().map(|tip| tip.height), Some(8));
}

/// Core fails the load. The scan here goes on from the fork, up to three times.
#[test]
fn reorg_during_catchup() {
    for reorgs in [1, 3, 4] {
        let rig = Rig::new();
        let wallet = rig.wallet();
        let reservation = reserve(&wallet);
        owe(&wallet, START);
        drop((reservation, wallet));
        rig.unload();
        rig.mine_ours(5);
        let left = AtomicU32::new(reorgs);
        let chain = rig.chain.clone();
        rig.chain.on_read(move |block| {
            if block.height == 4 && left.load(Ordering::SeqCst) > 0 {
                let id = 100 + left.fetch_sub(1, Ordering::SeqCst);
                // Blocks 3 to 5 go, and with 3 one that the scan has read.
                chain.reorg(3, vec![vec![ours(id)], vec![], vec![ours(3)]]);
            }
        });
        if reorgs == 4 {
            assert_eq!(
                rig.load_error(),
                "Wallet loading failed. Failed to rescan the wallet during initialization"
            );
        }
        let wallet = rig.load();
        rig.check(&wallet);
        assert_eq!(found(&wallet).locator, rig.chain.tip_locator());
        assert_eq!(found(&wallet).owed, None, "every block was read");
        assert_eq!([4, 5].map(|id| seen(&wallet, &ours(id))), ["mempool", "mempool"]);
        assert_eq!(seen(&wallet, &ours(3)), "5 0");
    }
}

/// Core: wallet/wallet.cpp:3614-3619, :3107-3113. The last block is the tip before the scan starts,
/// or a block in it could not conflict with a payment of the wallet.
#[test]
fn a_load_finds_conflicts() {
    let rig = Rig::new();
    let first = pay(1, &[(OURS, 100)]);
    let sent = spend(&[(&first, 0)], &[(OURS, 90)]);
    let double = spend(&[(&first, 0)], &[(b"theirs", 80)]);
    rig.mine(vec![first]);
    rig.chain.add_to_mempool(sent.clone());
    rig.wallet();
    rig.unload();
    rig.mine_ours(1);
    rig.mine(vec![double.clone()]);
    rig.mine_ours(1);
    let wallet = rig.load();
    assert_eq!(seen(&wallet, &sent), "conflicted 3");
    assert_eq!(seen(&wallet, &double), "3 0");
    let time = wallet
        .locked(|ops| Ok(ops.state.ledger().get(&ours(2).txid()).map(|entry| entry.tx.time_smart)))
        .expect("reads");
    assert_eq!(time.map(i64::from), Some(START + 2 * HOUR), "the time of its block");
    drop(wallet);
    rig.unload();

    // The block that conflicts leaves the chain while the load reads the one after it.
    rig.mine_ours(1);
    let once = AtomicU32::new(0);
    let (chain, back) = (rig.chain.clone(), sent.clone());
    rig.chain.on_read(move |block| {
        if block.height == 4 && once.fetch_add(1, Ordering::SeqCst) == 0 {
            chain.reorg(3, vec![vec![], vec![back.clone()], vec![], vec![]]);
        }
    });
    let wallet = rig.load();
    rig.check(&wallet);
    assert_eq!([&sent, &double].map(|tx| seen(&wallet, tx)), ["4 0", "conflicted 4"]);
}

/// More than 64 MiB come while a load scans. A reorg and the end of a transaction in the mempool
/// are among what is dropped.
#[test]
fn load_with_overflowed_buffer() {
    let rig = Rig::new();
    rig.mine_ours(3);
    rig.chain.add_to_mempool(ours(50));
    rig.chain.add_to_mempool(ours(51));
    rig.wallet();
    rig.unload();
    rig.mine_ours(2);
    let chain = rig.chain.clone();
    let done = AtomicU32::new(0);
    rig.chain.on_read(move |block| {
        if block.height == 5 && done.fetch_add(1, Ordering::SeqCst) == 0 {
            chain.mine(vec![ours(6)]);
            chain.remove_from_mempool(&ours(50).txid(), MempoolRemovalReason::Expiry);
            let large = vec![0; 65 << 20];
            chain.add_to_mempool(pays(&large, 0));
            chain.reorg(2, vec![vec![ours(7)], vec![ours(8)], vec![ours(51)]]);
        }
    });
    // The load offers the mempool what is not there.
    rig.chain.refuse_broadcasts(Some("expired"));
    let wallet = rig.load();
    rig.check(&wallet);
    assert_eq!(seen(&wallet, &ours(50)), "inactive");
    assert_eq!(seen(&wallet, &ours(51)), "7 0");
    let gone = [5, 6].map(|id| seen(&wallet, &ours(id)));
    assert_eq!(gone, ["mempool", "mempool"], "they are back in the mempool");
}

/// What an overflow drops can be about a block that the load has read already.
#[test]
fn an_overflow_after_the_block_was_read() {
    // Conflicts in blocks that come during the first scan and during the one after the overflow:
    // only the events of the blocks can mark them.
    let rig = Rig::new();
    let first = pay(1, &[(OURS, 100), (OURS, 50)]);
    let sent = [0, 1].map(|n| spend(&[(&first, n)], &[(OURS, 40)]));
    let double = [0, 1].map(|n| spend(&[(&first, n)], &[(b"theirs", 30)]));
    rig.mine(vec![first]);
    sent.iter().for_each(|tx| rig.chain.add_to_mempool(tx.clone()));
    rig.wallet();
    rig.unload();
    rig.mine_ours(2);
    let (chain, twice) = (rig.chain.clone(), double.clone());
    let (first, second) = (AtomicU32::new(0), AtomicU32::new(0));
    rig.chain.on_read(move |block| {
        if block.height == 2 && first.fetch_add(1, Ordering::SeqCst) == 0 {
            chain.mine(vec![twice[0].clone()]);
            overflow(&chain);
        }
        // Both scans read block 4.
        if block.height == 4 && second.fetch_add(1, Ordering::SeqCst) == 1 {
            chain.mine(vec![twice[1].clone()]);
        }
    });
    rig.chain.refuse_broadcasts(Some("conflict"));
    let wallet = rig.load();
    rig.check(&wallet);
    assert_eq!(sent.map(|tx| seen(&wallet, &tx)), ["conflicted 4", "conflicted 5"]);
}

fn overflow(chain: &FakeChain) {
    chain.add_to_mempool(pays(&vec![0; 65 << 20], 0));
}

/// The first event that a load applies takes back what its scan has read, and the overflow drops
/// the one that would repair it.
#[test]
fn an_overflow_between_the_events() {
    #[derive(Clone, Copy, PartialEq)]
    enum Late {
        No,
        AtLoad,
        AtOverflow,
    }
    for late_events in [Late::No, Late::AtLoad, Late::AtOverflow] {
        let rig = Rig::new();
        rig.mine_ours(2);
        rig.wallet();
        rig.unload();
        rig.mine_ours(2);
        let late = ours(70);
        let mined = {
            let (chain, late) = (rig.chain.clone(), late.clone());
            move || {
                chain.add_to_mempool(late.clone());
                chain.mine(vec![late.clone()]);
                chain.mine(vec![]);
            }
        };
        let (ready, is_ready) = channel();
        let (go_on, may_go_on) = channel();
        let mut handlers = Vec::new();
        if late_events != Late::No {
            // The blocks are there before the load, or the scan after an overflow, starts, and it
            // comes before their events.
            let held = HoldsEvents(Mutex::new(Some((Box::new(mined), ready, may_go_on))));
            handlers.push(rig.chain.handle_notifications(Arc::new(held)));
            let (chain, is_ready) = (rig.chain.clone(), Mutex::new(is_ready));
            let hold = move || {
                let (telling, release) = (chain.clone(), go_on.clone());
                let telling = thread::spawn(move || telling.add_to_mempool(others(99)));
                lock(&is_ready).recv().expect("is held");
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(500));
                    let _ = release.send(());
                });
                (telling, go_on.clone())
            };
            let holding = Mutex::new((late_events == Late::AtLoad).then(&hold));
            let (chain, scans) = (rig.chain.clone(), AtomicU32::new(0));
            rig.chain.on_read(move |block| {
                let scan = match block.height {
                    3 => scans.fetch_add(1, Ordering::SeqCst),
                    _ => return,
                };
                if late_events == Late::AtOverflow && scan == 0 {
                    overflow(&chain);
                    *lock(&holding) = Some(hold());
                } else if let Some((telling, release)) = lock(&holding).take() {
                    let _ = release.send(());
                    telling.join().expect("no panic");
                }
            });
        } else {
            let once = AtomicU32::new(0);
            rig.chain.on_read(move |block| {
                if block.height == 3 && once.fetch_add(1, Ordering::SeqCst) == 0 {
                    mined();
                }
            });
        }
        let chain = rig.chain.clone();
        let replayed = format!("AddToWallet {}", late.txid());
        let fired = Arc::new(AtomicU32::new(0));
        let count = fired.clone();
        let wallet = on_line(
            move |line| {
                let first = line.contains(&replayed) && line.contains("InMempool");
                if first && count.fetch_add(1, Ordering::SeqCst) == 0 {
                    overflow(&chain);
                }
            },
            || rig.load(),
        );
        rig.check(&wallet);
        assert_eq!(found(&wallet).owed, None);
        assert_eq!(seen(&wallet, &late), "5 0");
        assert_eq!(fired.load(Ordering::SeqCst), u32::from(late_events == Late::No));
    }
}

type Held = (Box<dyn FnOnce() + Send>, Sender<()>, Receiver<()>);

/// Changes the chain when it is told of `others(99)`, and waits before what changed is told.
struct HoldsEvents(Mutex<Option<Held>>);

impl ChainNotifications for HoldsEvents {
    fn transaction_added_to_mempool(&self, tx: &TxRef, _: i64, _: u64) {
        if tx.txid() != others(99).txid() {
            return;
        }
        let held = lock(&self.0).take();
        if let Some((change, ready, go_on)) = held {
            change();
            ready.send(()).expect("somebody waits");
            go_on.recv().expect("somebody lets it go on");
        }
    }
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

/// Blocks leave the chain after the file was read and before the wallet gets events: no event tells
/// the wallet of it.
#[test]
fn a_reorg_before_the_first_event() {
    let rig = Rig::new();
    rig.mine_ours(4);
    rig.wallet();
    rig.unload();
    let known = rig.chain.tip();
    let wallet = open_on(rig.dir.path(), "w", KEYPOOL, rig.chain.clone());
    rig.chain.reorg(2, vec![vec![ours(4)], vec![], vec![]]);
    rig.chain.remove_from_mempool(&ours(3).txid(), MempoolRemovalReason::Expiry);
    assert_eq!(wallet.catch_up(known), Ok(vec![]));
    assert_eq!([2, 3, 4].map(|id| seen(&wallet, &ours(id))), ["2 1", "inactive", "3 0"]);
}

/// The chain is on another branch while a load reads the file, and back on the wallet's when the
/// wallet gets events.
#[test]
fn a_branch_that_comes_back() {
    let states = |wallet: &LoadedWallet| [1, 2, 3, 4, 5].map(|id| seen(wallet, &ours(id)));
    // The file is read before or after the chain comes back.
    for read_first in [false, true] {
        let rig = Rig::new();
        rig.mine_ours(4);
        rig.wallet();
        rig.unload();
        let tip = rig.chain.tip().expect("a tip");
        rig.chain.reorg(3, vec![vec![]; 4]);
        let known = rig.chain.tip();
        let open = || open_on(rig.dir.path(), "w", KEYPOOL, rig.chain.clone());
        let early = read_first.then(open);
        rig.chain.return_to(&tip.hash);
        rig.mine_ours(1);
        let wallet = early.unwrap_or_else(open);

        // Stopped at first: the next load has to read the same blocks.
        let chain = rig.chain.clone();
        rig.chain.on_read(move |_| chain.request_shutdown(true));
        assert_eq!(wallet.catch_up(known), Err(FAILED.to_owned()));
        rig.chain.request_shutdown(false);
        rig.chain.on_read(|_| {});
        assert_eq!(found(&wallet).locator[0], rig.chain.block_hash(1).expect("is active"));
        assert_eq!(wallet.catch_up(known), Ok(vec![]));
        assert_eq!(states(&wallet), ["1 1", "2 1", "3 1", "4 1", "5 1"]);
        drop(wallet);
        assert_eq!(states(&open()), ["1 1", "2 1", "3 1", "4 1", "5 1"]);
    }
}

/// The chain is behind the wallet when a load starts, and has its blocks again before the file is
/// read. The wallet was made long after them, and has them from a rescan.
#[test]
fn a_chain_that_catches_up() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    let service = service_at(dir.path(), chain.clone());
    let rig = Rig {
        chain,
        service,
        dir,
    };
    rig.mine_ours(4);
    rig.chain.set_time(rig.chain.now() + 100 * HOUR);
    create_keyed(&rig.service, "w");
    rescan(&rig.wallet(), 0, None).expect("rescans");
    rig.unload();
    let tip = rig.chain.tip().expect("a tip");
    rig.chain.reorg(2, vec![]);
    let known = rig.chain.tip();
    let open = || open_on(rig.dir.path(), "w", KEYPOOL, rig.chain.clone());
    let check = |wallet: &LoadedWallet, known| {
        assert_eq!(wallet.catch_up(known), Ok(vec![]));
        let states = [1, 2, 3, 4].map(|id| seen(wallet, &ours(id)));
        assert_eq!(states, ["1 1", "2 1", "3 1", "4 1"]);
        assert_eq!(found(wallet).owed, None);
    };

    rig.chain.return_to(&tip.hash);
    check(&open(), known);

    // Stopped at first: the next load has to read the same blocks.
    let chain = rig.chain.clone();
    rig.chain.on_read(move |_| chain.request_shutdown(true));
    assert_eq!(open().catch_up(known), Err(FAILED.to_owned()));
    rig.chain.request_shutdown(false);
    rig.chain.on_read(|_| {});
    check(&open(), Some(tip));

    // An import's mark that is from before the blocks which a stopped load goes back to.
    let wallet = open();
    let reservation = reserve(&wallet);
    owe(&wallet, START);
    drop((reservation, wallet));
    rig.chain.request_shutdown(true);
    assert_eq!(open().catch_up(known), Err(FAILED.to_owned()));
    assert_eq!(found(&open()).owed, Some(START));
    rig.chain.request_shutdown(false);
    check(&open(), Some(tip));

    // The chain takes another branch while the wallet loads, whose blocks are as old.
    let wallet = open();
    rig.chain.set_time(rig.chain.now() - 100 * HOUR);
    let blocks = [3, 4].map(|id| vec![others(id), ours(id)]);
    rig.chain.reorg(2, blocks.into_iter().chain([vec![]]).collect());
    check(&wallet, Some(tip));
}

/// The chain is on the wallet's branch only while a load reads the file.
#[test]
fn a_branch_that_leaves_again() {
    let rig = Rig::new();
    rig.mine_ours(4);
    rig.wallet();
    rig.unload();
    let tip = rig.chain.tip().expect("a tip");
    rig.chain.reorg(3, vec![vec![]; 4]);
    let known = rig.chain.tip().expect("a tip");
    rig.chain.return_to(&tip.hash);
    let wallet = open_on(rig.dir.path(), "w", KEYPOOL, rig.chain.clone());
    rig.chain.return_to(&known.hash);
    for id in 2..=4 {
        rig.chain.remove_from_mempool(&ours(id).txid(), MempoolRemovalReason::Expiry);
    }
    assert_eq!(wallet.catch_up(Some(known)), Ok(vec![]));
    let states = [1, 2, 3, 4].map(|id| seen(&wallet, &ours(id)));
    assert_eq!(states, ["1 1", "inactive", "inactive", "inactive"]);
}

/// The scan that makes up for an overflow is stopped, and the next load reads its blocks.
#[test]
fn a_stopped_scan_after_an_overflow() {
    let rig = Rig::new();
    rig.mine_ours(2);
    rig.wallet();
    rig.unload();
    rig.mine_ours(2);
    let late = ours(70);
    let (chain, mined) = (rig.chain.clone(), late.clone());
    let (once, overflowed) = (AtomicU32::new(0), Arc::new(AtomicU32::new(0)));
    let stops = overflowed.clone();
    rig.chain.on_read(move |block| {
        if block.height == 3 && once.fetch_add(1, Ordering::SeqCst) == 0 {
            chain.add_to_mempool(mined.clone());
            chain.mine(vec![mined.clone(), ours(5)]);
            chain.mine(vec![]);
        }
        if stops.load(Ordering::SeqCst) > 0 {
            chain.request_shutdown(true);
        }
    });
    let (chain, replayed) = (rig.chain.clone(), format!("AddToWallet {}", late.txid()));
    let count = overflowed.clone();
    let error = on_line(
        move |line| {
            let first = line.contains(&replayed) && line.contains("InMempool");
            if first && count.fetch_add(1, Ordering::SeqCst) == 0 {
                overflow(&chain);
            }
        },
        || rig.load_error(),
    );
    assert_eq!(error, format!("Wallet loading failed. {FAILED}"));
    assert_eq!(overflowed.load(Ordering::SeqCst), 1);
    rig.chain.request_shutdown(false);
    rig.chain.on_read(|_| {});
    let owed = found(&open_on(rig.dir.path(), "w", KEYPOOL, rig.chain.clone())).owed;
    assert!(owed.is_some(), "whatever the birth time is");
    let wallet = rig.load();
    rig.check(&wallet);
    assert_eq!([&late, &ours(5)].map(|tx| seen(&wallet, tx)), ["5 0", "5 1"]);
    drop(wallet);
    assert_eq!(found(&rig.service.loaded("w")).owed, None);
}

/// Core: wallet/wallet.cpp:3621-3642. Blocks from before the wallet's keys are not read, but the tip
/// always is.
#[test]
fn a_load_starts_at_the_age_of_the_keys() {
    let rig = Rig::new();
    rig.mine_ours(3);
    // The clock was ahead by ten hours when the wallet was made.
    rig.chain.set_time(START + 13 * HOUR);
    create_keyed(&rig.service, "young");
    let unload = || {
        let wallet = rig.service.get("young").expect("is loaded");
        rig.service.unload(wallet, None).expect("unloads");
    };
    unload();
    rig.chain.set_time(START + 3 * HOUR);
    rig.mine_ours(2);
    let lines = logged(|| drop(load(&rig.service, "young")));
    assert_eq!(lines[0], "[young] Rescanning last 0 blocks (from block 5)...");
    let wallet = rig.wallet_of("young");
    assert_eq!([4, 5].map(|id| seen(&wallet, &ours(id))), ["", "5 1"]);
    drop(wallet);
    unload();

    rig.mine_ours(1);
    rig.chain.set_time(START + 12 * HOUR);
    rig.mine_ours(2);
    let lines = logged(|| drop(load(&rig.service, "young")));
    assert_eq!(lines[0], "[young] Rescanning last 1 blocks (from block 7)...");
    let wallet = rig.wallet_of("young");
    assert_eq!([6, 7, 8].map(|id| seen(&wallet, &ours(id))), ["", "7 1", "8 1"]);
}

/// Core: wallet/wallet.cpp:3633-3647, :3654-3657.
#[test]
fn a_load_needs_the_blocks_it_missed() {
    let rig = Rig::new();
    rig.mine_ours(3);
    rig.wallet();
    rig.unload();
    rig.mine_ours(3);
    rig.chain.prune(1..=3);
    assert_eq!(
        rig.load_error(),
        "Wallet loading failed. Prune: last wallet synchronisation goes beyond pruned data. You \
         need to -reindex (download the whole blockchain again in case of pruned node)"
    );
    // Of those it has, only the last is read again.
    let other = Rig::new();
    other.mine_ours(3);
    other.wallet();
    other.unload();
    other.mine_ours(3);
    other.chain.prune(1..=2);
    let wallet = other.load();
    assert_eq!([3, 4, 5, 6].map(|id| seen(&wallet, &ours(id))), ["3 1", "4 1", "5 1", "6 1"]);
    assert_eq!(found(&wallet).last, other.chain.tip());
}

#[test]
fn a_wallet_of_another_chain_is_refused() {
    let rig = Rig::new();
    let copy = rig.dir.path().join("wallet.bak");
    rig.wallet().backup(&copy).expect("backs up");
    rig.unload();
    let foreign = FakeChain::from_time(START + 1);
    let service = service_at(rig.dir.path(), foreign.clone());
    let refused = "Wallet loading failed. Wallet files should not be reused across chains. Restart \
                   dashd with -walletcrosschain to override.";
    let error = service.load("w", None).map(|_| ()).expect_err("fails");
    assert_eq!(error.to_string(), refused);
    // A restore leaves nothing of it, and the name is free again.
    for _ in 0..2 {
        let error = service.restore(&copy, "new", None).map(|_| ()).expect_err("fails");
        assert_eq!(error.to_string(), refused);
        assert!(!rig.dir.path().join("new").exists());
    }
    let mut config = config(rig.dir.path());
    config.cross_chain = true;
    let service = WalletService::new(config, foreign.clone());
    load(&service, "w");
    assert_eq!(found(&service.loaded("w")).last, foreign.tip());
}

fn reserve(wallet: &LoadedWallet) -> Box<dyn RescanReservation> {
    wallet.reserve_rescan(false).expect("is free")
}

/// WL2 design §15.6. Block `n` comes `n` hours after [`START`], and a scan for a key made then
/// starts two blocks before it.
#[test]
fn owed_mark_rules() {
    let rig = Rig::new();
    rig.mine_ours(9);
    let wallet = rig.wallet();
    let owed = || found(&wallet).owed;
    let time = |block: i64| START + block * HOUR;

    owe(&wallet, time(5));
    assert_eq!(owed(), None, "an import without a reservation owes nothing");

    let reservation = reserve(&wallet);
    owe(&wallet, time(7));
    owe(&wallet, time(6));
    owe(&wallet, time(8));
    assert_eq!(owed(), Some(time(6)), "the earliest");
    let scan = |start, stop| wallet.rescan(&*reservation, request(start, stop)).expect("scans");
    scan(5, None);
    assert_eq!(owed(), Some(time(6)), "a narrower scan leaves it");
    scan(0, Some(8));
    assert_eq!(owed(), Some(time(6)), "and one that ends before the tip");
    rig.chain.prune(8..=8);
    scan(4, None);
    assert_eq!(owed(), Some(time(6)), "and one that failed");
    drop(reservation);

    // An abort puts back the mark that was there before its reservation.
    let reservation = reserve(&wallet);
    owe(&wallet, time(3));
    assert!(wallet.abort_rescan());
    assert_eq!(owed(), Some(time(3)));
    wallet.rescan_from_time(&*reservation, time(3), true).expect("is aborted");
    assert_eq!(owed(), Some(time(6)));
    drop(reservation);

    // At block 0 Core tells it as a success, so the scan is still owed.
    let reservation = reserve(&wallet);
    owe(&wallet, time(5));
    assert!(wallet.abort_rescan());
    let done = wallet.rescan(&*reservation, request(0, None));
    assert_eq!(done, Ok(result(ScanStatus::Success, 0, None)));
    assert_eq!(owed(), Some(time(5)));
    drop(reservation);

    let reservation = reserve(&wallet);
    owe(&wallet, time(4));
    rig.chain.request_shutdown(true);
    wallet.rescan_from_time(&*reservation, time(4), true).expect("is interrupted");
    assert_eq!(owed(), Some(time(4)), "a shutdown leaves it");
    rig.chain.request_shutdown(false);
    drop(reservation);
    let rig = {
        let fresh = Rig::new();
        fresh.mine_ours(9);
        fresh
    };

    // A key that comes while a scan runs is not in the blocks it has read.
    let wallet = rig.wallet();
    let owed = || found(&wallet).owed;
    let weak = Arc::downgrade(&wallet);
    let once = AtomicU32::new(0);
    rig.chain.on_read(move |block| {
        if block.height == 5 && once.fetch_add(1, Ordering::SeqCst) == 0 {
            owe(&weak.upgrade().expect("lives"), START + 4 * HOUR);
        }
    });
    let reservation = reserve(&wallet);
    owe(&wallet, time(4));
    let from = |time| wallet.rescan_from_time(&*reservation, time, true).expect("scans");
    from(time(4));
    assert_eq!(owed(), Some(time(4)));
    from(time(4));
    assert_eq!(owed(), None, "the scan has read all it stands for");
    owe(&wallet, time(20));
    assert_eq!(owed(), Some(time(20)));
    from(time(20));
    assert_eq!(owed(), None, "no block is as late");
}

/// What a legacy wallet imports waits for its scan as a descriptor does.
#[test]
fn the_imports_of_a_legacy_wallet_owe_a_scan() {
    type Import = fn(&mut dyn WalletOps, i64) -> Result<(), WalletError>;
    let key = legacy::key(7);
    let script = Destination::PkHash(key.key_id()).script();
    let raw = [&[33], key.pubkey(), &[0xac]].concat();
    let imports: [(&str, Import, usize); 6] = [
        ("key", |ops, time| ops.import_key(&legacy::key(7), Birth::Time(time)).map(drop), 2),
        ("public key", |ops, time| ops.import_pubkeys(&[public_key(7)], false, false, time), 1),
        (
            "script",
            |ops, time| {
                let script = Destination::PkHash(legacy::key(7).key_id()).script();
                ops.import_script_pubkeys(None, &[&script], false, time)
            },
            1,
        ),
        ("redeem script", |ops, time| ops.import_scripts(&[&[0x51]], time), 0),
        ("no public key", |ops, time| ops.import_pubkeys(&[], false, false, time), 0),
        ("no script", |ops, time| ops.import_script_pubkeys(None, &[], false, time), 0),
    ];
    // How many of the two payments are the import's, which are found if it owes a scan.
    for (name, import, finds) in imports {
        let owes = finds > 0;
        let rig = Rig::new();
        rig.mine(vec![pays(&script, 1), pays(&raw, 1)]);
        for id in 2..=6 {
            rig.mine(vec![others(id)]);
        }
        create_legacy(&rig.service, name);
        let wallet = rig.wallet_of(name);
        let at = |time| wallet.locked(|ops| import(ops, time)).expect("imports");
        at(START + 5 * HOUR);
        assert_eq!(found(&wallet).owed, None, "{name}: nobody has reserved a scan");
        let reservation = reserve(&wallet);
        for (block, earliest) in [(4, 4), (2, 2), (3, 2)] {
            at(START + block * HOUR);
            let time = START + earliest * HOUR;
            assert_eq!(found(&wallet).owed, owes.then_some(time), "{name}");
        }
        // Nobody knows when.
        at(0);
        assert_eq!(found(&wallet).owed, owes.then_some(1), "{name}");

        // The scan never comes.
        drop(reservation);
        assert!(found(&wallet).txs.is_empty(), "{name}");
        rig.service.unload(wallet, None).expect("unloads");
        load(&rig.service, name);
        let wallet = rig.wallet_of(name);
        let [txs, owed] = [found(&wallet).txs.len(), found(&wallet).owed.into_iter().count()];
        assert_eq!([txs, owed], [finds, 0], "{name}");
    }
}

fn public_key(byte: u8) -> PubKeyInfo {
    PubKeyInfo {
        pubkey: legacy::key(byte).pubkey().to_vec(),
        origin: None,
    }
}

/// A load makes up for the scan of an import that had not ended.
#[test]
fn a_load_makes_up_for_an_import() {
    let rig = Rig::new();
    rig.mine_ours(6);
    // Its keys have payments that it has not read, like imported ones.
    create_keyed(&rig.service, "x");
    let import = |time: i64| {
        let wallet = rig.wallet_of("x");
        let _reservation = reserve(&wallet);
        owe(&wallet, time);
    };
    let reload = || {
        let wallet = rig.service.get("x").expect("is loaded");
        rig.service.unload(wallet, None).expect("unloads");
        rig.service.load("x", None).map(|loaded| loaded.warnings)
    };
    import(START + 5 * HOUR);
    assert_eq!(reload(), Ok(vec![]));
    let wallet = rig.wallet_of("x");
    assert_eq!([2, 3, 6].map(|id| seen(&wallet, &ours(id))), ["", "3 1", "6 1"]);
    assert_eq!((found(&wallet).owed, found(&wallet).last), (None, rig.chain.tip()));
    drop(wallet);

    // Later than any block: there is nothing to read.
    import(START + 30 * HOUR);
    assert_eq!(logged(|| assert_eq!(reload(), Ok(vec![]))), Vec::<String>::new());
    assert_eq!(found(&rig.wallet_of("x")).owed, None);

    import(START + 3 * HOUR);
    rig.chain.prune(1..=2);
    let warning = "Wallet \"x\" was closed before the rescan for an import had ended, and the node \
                   has pruned blocks from block 1 on, where that rescan has to start. Transactions \
                   of the imported keys may be missing.";
    assert_eq!(reload(), Ok(vec![warning.to_owned()]));
    assert_eq!(found(&rig.wallet_of("x")).owed, None);
    assert_eq!(reload(), Ok(vec![]));
}

/// A load that fails leaves the mark, for the next one.
#[test]
fn a_failed_load_leaves_the_mark() {
    let rig = Rig::new();
    let owe_and_unload = || {
        let wallet = rig.wallet();
        let reservation = reserve(&wallet);
        owe(&wallet, START + 3 * HOUR);
        drop((reservation, wallet));
        rig.unload();
    };
    let owed = || {
        let conn = Connection::open(rig.dir.path().join("w/wallet.dat")).expect("opens");
        let mark = "SELECT value FROM meta WHERE key = 'scan_owed_time'";
        let mark = conn.query_row(mark, (), |row| row.get(0)).optional().expect("reads");
        mark.map(i64::from_le_bytes)
    };
    rig.mine_ours(6);
    owe_and_unload();
    // The block is gone by the time that the scan gets there, and a reorg ends that scan.
    let once = AtomicU32::new(0);
    let chain = rig.chain.clone();
    rig.chain.on_read(move |block| match block.height {
        1 => chain.prune(3..=3),
        5 if once.fetch_add(1, Ordering::SeqCst) == 0 => {
            chain.reorg(2, vec![vec![ours(105)], vec![ours(106)], vec![]]);
        }
        _ => {}
    });
    assert_eq!(
        rig.load_error(),
        "Wallet loading failed. Failed to rescan the wallet during initialization"
    );
    rig.chain.on_read(|_| {});
    assert_eq!(owed(), Some(START + 3 * HOUR));

    rig.mine_ours(1);
    rig.chain.prune(7..=7);
    assert!(rig.load_error().starts_with("Wallet loading failed. Prune: "));
    assert_eq!(owed(), Some(START + 3 * HOUR));
}

/// The wallet hears of a reorg while a rescan reads one of the blocks that leave.
#[test]
fn a_rescan_leaves_a_block_that_was_disconnected() {
    let rig = Rig::new();
    let first = pay(1, &[(OURS, 100)]);
    let sent = spend(&[(&first, 0)], &[(OURS, 90)]);
    let double = spend(&[(&first, 0)], &[(b"theirs", 80)]);
    rig.mine(vec![first]);
    rig.mine_ours(2);
    rig.mine(vec![sent.clone()]);
    rig.mine_ours(1);
    let wallet = rig.wallet();
    let (chain, service, twice) = (rig.chain.clone(), rig.service.clone(), double.clone());
    let once = AtomicU32::new(0);
    rig.chain.on_read(move |block| {
        if block.height == 4 && once.fetch_add(1, Ordering::SeqCst) == 0 {
            chain.reorg(2, vec![vec![twice.clone()], vec![], vec![]]);
            service.drain().expect("drains");
        }
    });
    assert_eq!(rescan(&wallet, 2, None), Ok(result(ScanStatus::Failure, 2, Some(3))));
    rig.check(&wallet);
    assert_eq!([&sent, &double].map(|tx| seen(&wallet, tx)), ["conflicted 4", "4 0"]);
}

impl Rig {
    fn wallet_of(&self, name: &str) -> Arc<LoadedWallet> {
        self.service.drain().expect("drains");
        self.service.loaded(name)
    }
}

/// A shutdown ends the scan of a loaded wallet, and of one that is loading, at the next block. The
/// mark of the scan stays.
#[test]
fn shutdown_during_rescan() {
    for loading in [true, false] {
        let rig = Rig::new();
        rig.mine_ours(5);
        let wallet = rig.wallet();
        let reservation = reserve(&wallet);
        owe(&wallet, START);
        let scanning = if loading {
            drop(reservation);
            rig.service.unload(wallet, None).expect("unloads");
            None
        } else {
            Some((wallet, reservation))
        };
        let (service, shutdown) = (rig.service.clone(), Arc::new(Mutex::new(None)));
        let started = shutdown.clone();
        rig.chain.on_read(move |block| {
            assert!(block.height < 3, "the scan goes on");
            if block.height == 2 {
                let stopping = service.clone();
                *lock(&started) = Some(thread::spawn(move || stopping.shutdown()));
                while !service.is_stopping() {
                    thread::yield_now();
                }
            }
        });
        if let Some((wallet, reservation)) = scanning {
            let done = wallet.rescan(&*reservation, request(0, None));
            assert_eq!(done, Ok(result(ScanStatus::UserAbort, 0, Some(2))));
        } else {
            assert_eq!(
                rig.load_error(),
                "Wallet loading failed. Failed to rescan the wallet during initialization"
            );
        }
        let shutdown = lock(&shutdown).take().expect("it got there");
        shutdown.join().expect("no panic").expect("shuts down");

        // What the scans have not read is read by the next load, since the mark is still there.
        rig.chain.on_read(|_| {});
        let service = service_at(rig.dir.path(), rig.chain.clone());
        let lines = logged(|| drop(load(&service, "w")));
        assert_eq!(lines[0], "[w] Rescanning last 5 blocks (from block 0)...");
        assert_eq!(found(&service.loaded("w")).owed, None);
    }
}

/// With the node's filters a scan reads the blocks that pay the wallet or spend from it, and those
/// without a filter. It finds the same payments as a scan of every block. Block 7 pays an address
/// that the pool has only since block 6.
// Core: test/functional/wallet_fast_rescan.py
#[test]
fn a_fast_scan_reads_what_the_filters_match() {
    let rig = Rig::new();
    let pool = ahead(&*rig.wallet(), Pool::External, 7);
    assert_eq!(pool[0], OURS);
    let first = pay(1, &[(OURS, 100)]);
    rig.mine(vec![others(1)]);
    rig.mine(vec![others(2), first.clone()]);
    rig.mine(vec![others(3)]);
    rig.mine(vec![spend(&[(&first, 0)], &[(b"theirs", 90)])]);
    rig.mine(vec![others(5)]);
    rig.mine(vec![pays(&pool[3], 6)]);
    rig.mine(vec![pays(&pool[6], 7)]);
    rig.mine(vec![others(8)]);
    let read = Arc::new(Mutex::new(Vec::new()));
    let log = read.clone();
    rig.chain.on_read(move |block| lock(&log).push(block.height));
    let scan = |name: &str| {
        // Created at the tip, so that its load has read nothing.
        create_keyed(&rig.service, name);
        let wallet = rig.service.loaded(name);
        lock(&read).clear();
        let mut lines = logged(|| {
            assert_eq!(rescan(&wallet, 0, None), Ok(result(ScanStatus::Success, 0, Some(8))));
        });
        let variant = lines.swap_remove(0).split_once('(').expect("names it").1.to_owned();
        (variant, std::mem::take(&mut *lock(&read)), found(&wallet).txs)
    };
    let (variant, blocks, txs) = scan("slow");
    assert_eq!((&*variant, blocks), ("slow variant inspecting all blocks)", (0..=8).collect()));
    assert_eq!(txs.len(), 4);

    rig.chain.index_filters(&[5]);
    let fast = scan("fast");
    assert_eq!(fast, ("fast variant using block filters)".into(), vec![2, 4, 5, 6, 7], txs));
}

/// The tip leaves the chain while the block before it is read, or while its own filter is asked. The
/// filter matches nothing, but the scan does not end as if there were no blocks in its place.
#[test]
fn a_fast_scan_does_not_pass_over_a_block_that_left() {
    for in_filter in [false, true] {
        let rig = Rig::new();
        rig.chain.index_filters(&[]);
        rig.mine_ours(1);
        rig.mine(vec![others(2)]);
        let wallet = rig.wallet();
        let (chain, once) = (rig.chain.clone(), AtomicU32::new(0));
        let reorg = move |height: i32, at: i32| {
            if height == at && once.fetch_add(1, Ordering::SeqCst) == 0 {
                chain.reorg(1, vec![vec![others(3)], vec![ours(4)]]);
            }
        };
        if in_filter {
            rig.chain.on_filter(move |block| reorg(block.height, 2));
        } else {
            rig.chain.on_read(move |block| reorg(block.height, 1));
        }
        assert_eq!(rescan(&wallet, 1, None), Ok(result(ScanStatus::Failure, 1, Some(1))));
        rig.check(&wallet);
    }
}

/// The script of a descriptor that comes while the scan reads block 1 is asked for in block 2. No
/// pool grows, since block 1 pays nobody of the wallet.
#[test]
fn a_fast_scan_asks_for_a_new_descriptor() {
    let rig = Rig::new();
    rig.mine(vec![pays(b"nobody", 1)]);
    rig.mine(vec![others(2)]);
    rig.mine(vec![pays(b"nobody", 3)]);
    rig.chain.index_filters(&[1]);
    create_keyed(&rig.service, "fresh");
    let wallet = rig.service.loaded("fresh");
    let read = Arc::new(Mutex::new(Vec::new()));
    let (log, importer) = (read.clone(), wallet.clone());
    rig.chain.on_read(move |block| {
        lock(&log).push(block.height);
        if block.height == 1 {
            let import = json!({"desc": "raw(6f74686572)", "timestamp": 0});
            let import = super::imports::request(&import);
            with_ops(&*importer, |ops| ops.import_descriptor(&import)).expect("imports");
        }
    });
    assert_eq!(rescan(&wallet, 1, None), Ok(result(ScanStatus::Success, 1, Some(3))));
    assert_eq!(*lock(&read), [1, 2]);
}

/// A pruned block is in the way only when its filter matches.
#[test]
fn a_fast_scan_passes_over_pruned_blocks() {
    let rig = Rig::new();
    rig.chain.index_filters(&[]);
    rig.mine_ours(1);
    rig.mine(vec![others(2)]);
    rig.mine_ours(1);
    let wallet = rig.wallet();
    rig.chain.prune(2..=2);
    assert_eq!(rescan(&wallet, 1, None), Ok(result(ScanStatus::Success, 1, Some(3))));
    rig.chain.prune(3..=3);
    assert_eq!(rescan(&wallet, 1, None), Ok(result(ScanStatus::Failure, 1, Some(2))));
}

/// A scan does not end well on a database that has failed, also when it reads no block.
#[test]
fn a_fast_scan_stops_at_a_failed_database() {
    let rig = Rig::new();
    rig.chain.index_filters(&[]);
    rig.mine(vec![others(1)]);
    let wallet = rig.wallet();
    let broken = wallet.locked(|ops| ops.state.sql(|conn| conn.execute_batch("nonsense")));
    assert!(matches!(broken, Err(WalletError::Database(_))));
    assert!(matches!(rescan(&wallet, 1, None), Err(WalletError::Database(_))));
}

/// A load that reads no block saves its progress all the same, and ends when asked. The next one
/// goes on from there.
#[test]
fn a_fast_load_saves_its_progress() {
    let rig = Rig::new();
    rig.chain.index_filters(&[]);
    rig.unload();
    for id in 1..=9 {
        rig.mine(vec![others(id)]);
    }
    rig.chain.on_read(|block| panic!("block {} is read", block.height));
    let chain = rig.chain.clone();
    test_clock::set(Some(Duration::from_secs(20)));
    let stop = move |line: &str| {
        if line == "[w] Saving scan progress 2." {
            chain.request_shutdown(true);
        }
    };
    let error = on_line(stop, || rig.load_error());
    test_clock::set(None);
    assert_eq!(error, format!("Wallet loading failed. {FAILED}"));
    rig.chain.request_shutdown(false);
    let lines = logged(|| drop(rig.load()));
    assert_eq!(lines[0], "[w] Rescanning last 7 blocks (from block 2)...");
}

/// One thread serves all of the wallets.
#[test]
fn eight_wallets_follow_a_chain_that_reorganizes() {
    let rig = Rig::new();
    let names: Vec<_> = (0..8).map(|n| format!("w{n}")).collect();
    for name in &names {
        create_keyed(&rig.service, name);
    }
    rig.mine_ours(6);
    let mut id = 100;
    for depth in (1..=5).cycle().take(40) {
        let new = (0..=depth).map(|_| {
            id += 1;
            vec![others(id), ours(id)]
        });
        rig.chain.reorg(depth, new.collect());
    }
    rig.service.drain().expect("drains");
    assert_eq!(rig.chain.tip().map(|tip| tip.height), Some(46));
    let first = found(&rig.service.loaded("w0"));
    assert!(first.txs.iter().filter(|(_, state)| state.ends_with(" 1")).count() >= 46);
    for name in &names {
        let wallet = rig.service.loaded(name);
        assert_eq!(found(&wallet).txs, first.txs, "{name}");
        rig.check(&wallet);
    }
}
