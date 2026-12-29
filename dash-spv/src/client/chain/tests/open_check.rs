//! The wallets' open check: each wallet's locator placed on the restored active chain, and
//! one open rewind for a wallet whose checkpoint left it (rule 5), on a real chain.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use dash_chain::test_util::{SpvRig, RIG_ANCHOR};
use dash_chain::{FeedConfig, ReadKind};
use dash_consensus::Header;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::prelude::CoreBlockHeight;
use dashcore::{Address, Block, OutPoint, ScriptBuf, Transaction, Txid};
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::ManagedWalletInfo;
use key_wallet_manager::{
    BlockProcessingResult, MempoolTransactionResult, RewindKind, WalletError, WalletEvent,
    WalletId, WalletInterface, WalletManager,
};
use tokio::sync::{broadcast, RwLock};

use super::super::open_check::WalletOpenCheck;
use super::host::core_hash;
use super::*;
use crate::bridge::headers::header_from_base;

pub(super) const MNEMONICS: [&str; 2] = [
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
];

/// Real wallets, with every open rewind, chainlock and noted chainlock height they are handed
/// recorded.
pub(super) struct Recorder {
    pub(super) inner: WalletManager<ManagedWalletInfo>,
    pub(super) rewinds: Vec<(WalletId, CoreBlockHeight, RewindKind)>,
    pub(super) applied: Vec<ChainLock>,
    pub(super) noted: Vec<CoreBlockHeight>,
}

#[async_trait]
impl WalletInterface for Recorder {
    async fn process_block_for_wallets(
        &mut self,
        block: &Block,
        block_hash: dashcore::BlockHash,
        height: CoreBlockHeight,
        wallets: &BTreeSet<WalletId>,
    ) -> BlockProcessingResult {
        self.inner.process_block_for_wallets(block, block_hash, height, wallets).await
    }
    async fn process_mempool_transaction(
        &mut self,
        tx: &Transaction,
        instant_lock: Option<InstantLock>,
    ) -> MempoolTransactionResult {
        self.inner.process_mempool_transaction(tx, instant_lock).await
    }
    fn monitored_addresses(&self) -> Vec<Address> {
        self.inner.monitored_addresses()
    }
    fn monitored_script_pubkeys_for(&self, wallet_id: &WalletId) -> Vec<ScriptBuf> {
        self.inner.monitored_script_pubkeys_for(wallet_id)
    }
    fn watched_outpoints(&self) -> Vec<OutPoint> {
        self.inner.watched_outpoints()
    }
    fn last_processed_height(&self) -> CoreBlockHeight {
        self.inner.last_processed_height()
    }
    fn synced_height(&self) -> CoreBlockHeight {
        self.inner.synced_height()
    }
    fn wallets_behind(&self, height: CoreBlockHeight) -> BTreeSet<WalletId> {
        self.inner.wallets_behind(height)
    }
    fn wallet_synced_height(&self, wallet_id: &WalletId) -> CoreBlockHeight {
        self.inner.wallet_synced_height(wallet_id)
    }
    fn wallet_synced_locator(&self, wallet_id: &WalletId) -> Option<Vec<dashcore::BlockHash>> {
        self.inner.wallet_synced_locator(wallet_id)
    }
    fn wallet_removals(&self, wallet_id: &WalletId) -> u64 {
        self.inner.wallet_removals(wallet_id)
    }
    fn update_wallet_synced_height(&mut self, wallet_id: &WalletId, height: CoreBlockHeight) {
        self.inner.update_wallet_synced_height(wallet_id, height)
    }
    fn truncate_above(&mut self, height: CoreBlockHeight) -> Result<(), WalletError> {
        self.inner.truncate_above(height)
    }
    fn rewind_wallet_above(
        &mut self,
        wallet_id: &WalletId,
        height: CoreBlockHeight,
        kind: RewindKind,
    ) -> Result<(), WalletError> {
        self.rewinds.push((*wallet_id, height, kind));
        self.inner.rewind_wallet_above(wallet_id, height, kind)
    }
    fn update_wallet_last_processed_height(
        &mut self,
        wallet_id: &WalletId,
        height: CoreBlockHeight,
    ) {
        self.inner.update_wallet_last_processed_height(wallet_id, height)
    }
    fn subscribe_events(&self) -> broadcast::Receiver<WalletEvent> {
        self.inner.subscribe_events()
    }
    fn apply_chain_lock(&mut self, chain_lock: ChainLock) {
        self.applied.push(chain_lock.clone());
        self.inner.apply_chain_lock(chain_lock)
    }
    fn note_chain_lock_height(&mut self, height: CoreBlockHeight) {
        self.noted.push(height);
        self.inner.note_chain_lock_height(height)
    }
}

impl Recorder {
    /// One wallet per mnemonic of `count`, sorted by id.
    pub(super) fn new(count: usize) -> (Recorder, Vec<WalletId>) {
        let mut inner = WalletManager::new(dashcore::Network::Testnet);
        let mut ids: Vec<WalletId> = MNEMONICS[..count]
            .iter()
            .map(|mnemonic| {
                inner
                    .create_wallet_from_mnemonic(mnemonic, 0, WalletAccountCreationOptions::Default)
                    .expect("wallet")
            })
            .collect();
        ids.sort();
        let recorder = Recorder {
            inner,
            rewinds: Vec::new(),
            applied: Vec::new(),
            noted: Vec::new(),
        };
        (recorder, ids)
    }

    /// The wallet's checkpoint at `tip`, mined at `height` on `rig`'s store: its locator is the
    /// chain's own.
    pub(super) fn synced_to(&mut self, id: &WalletId, rig: &SpvRig, tip: &Header, height: u32) {
        self.inner.update_wallet_last_processed_height(id, height);
        let locator = locator_of(rig, tip);
        self.inner.update_wallet_synced_checkpoint(id, height, locator);
    }

    /// `header`'s block at `height`, paying the wallet's first address `value`.
    pub(super) async fn pay(
        &mut self,
        id: &WalletId,
        header: &Header,
        height: u32,
        value: u64,
    ) -> Txid {
        let addr = self.inner.get_wallet_info(id).unwrap().monitored_addresses()[0].clone();
        let tx = Transaction::dummy(&addr, 0..0, &[value]);
        let block = Block {
            header: header_from_base(header.raw()),
            txdata: vec![tx.clone()],
        };
        let hash = dashcore::BlockHash::from_byte_array(*header.hash().as_bytes());
        self.inner.process_block_for_wallets(&block, hash, height, &BTreeSet::from([*id])).await;
        tx.txid()
    }

    pub(super) fn txids(&self, id: &WalletId) -> BTreeSet<Txid> {
        let info = self.inner.get_wallet_info(id).unwrap();
        info.transaction_history().iter().map(|record| record.txid).collect()
    }

    pub(super) fn balance(&self, id: &WalletId) -> u64 {
        self.inner.get_wallet_info(id).unwrap().balance().total()
    }
}

/// The locator `rig`'s chain builds for `tip`, as the wallet stores it.
pub(super) fn locator_of(rig: &SpvRig, tip: &Header) -> Vec<dashcore::BlockHash> {
    let reader = rig.chain.reader();
    let id = reader.try_lookup(&tip.hash()).unwrap().expect("a stored block");
    let locator = reader.try_locator(Some(id)).unwrap();
    locator.iter().map(|hash| dashcore::BlockHash::from_byte_array(*hash.as_bytes())).collect()
}

/// A regtest rig with a resident window of `w`.
pub(super) fn rig(w: u32) -> SpvRig {
    SpvRig::new(w, FeedConfig::spv(), 1, false)
}

/// `n` headers on `base`'s header at `keep` above the anchor, timed apart from its own child.
pub(super) fn fork(rig: &SpvRig, base: &[Header], keep: usize, n: u32) -> Vec<Header> {
    rig.mine(base[keep - 1].hash(), base[keep - 1].time() + 157, n)
}

/// `rig`'s published chain, pinned.
pub(super) fn pin(rig: &SpvRig) -> PinnedChain {
    PinnedChain::new(&rig.chain.reader(), ChainGen(1), Arc::default())
}

/// The height `i` headers above the anchor.
pub(super) fn at(i: u32) -> u32 {
    RIG_ANCHOR + i
}

pub(super) async fn check(rig: &SpvRig, wallets: &RwLock<Recorder>) -> Result<(), SpvError> {
    let fail = SpvFailStop::default();
    let out = WalletOpenCheck::default().rewind_wallets_to_chain(&pin(rig), wallets, &fail).await;
    assert_eq!(fail.is_tripped(), out.is_err(), "{out:?}");
    out
}

/// A wallet whose locator's first entry is on the active chain is not rewound.
#[tokio::test]
async fn wallet_locator_on_active_chain_does_nothing() {
    let mut rig = rig(64);
    let a = rig.mine_on_anchor(0, 100);
    rig.extend(&a);
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, &a[99], at(100));
    let wallets = RwLock::new(wallets);

    check(&rig, &wallets).await.unwrap();

    assert!(wallets.read().await.rewinds.is_empty());
}

/// A wallet whose locator holds no block the restored chain knows: one open rewind takes it
/// to the chain's anchor.
#[tokio::test]
async fn wallet_locator_all_unknown_rewinds_to_the_anchor() {
    let mut rig = rig(64);
    let a = rig.mine_on_anchor(0, 20);
    rig.extend(&a);
    let (mut wallets, ids) = Recorder::new(1);
    wallets.inner.update_wallet_last_processed_height(&ids[0], at(20));
    let unknown = (1..=3).map(|i| dashcore::BlockHash::from_byte_array([i; 32])).collect();
    wallets.inner.update_wallet_synced_checkpoint(&ids[0], at(20), unknown);
    let wallets = RwLock::new(wallets);

    check(&rig, &wallets).await.unwrap();

    assert_eq!(wallets.read().await.rewinds, [(ids[0], RIG_ANCHOR, RewindKind::Open)]);
}

/// A wallet at B85, on a stored branch that left the active chain at 80: the first of its
/// dense entries on the chain is A80, and one open rewind takes it there.
#[tokio::test]
async fn wallet_locator_on_stale_branch_rewinds_once() {
    let mut rig = rig(64);
    let a = rig.mine_on_anchor(0, 100);
    rig.extend(&a);
    let b = fork(&rig, &a, 80, 5);
    rig.extend(&b);
    assert_eq!(rig.chain.snapshot().tip.tip_hash, a[99].hash(), "B is a stale branch");
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, &b[4], at(85));
    let locator = locator_of(&rig, &b[4]);
    let dense: Vec<_> = b.iter().rev().chain(a[74..80].iter().rev()).map(core_hash).collect();
    assert_eq!(locator[..11], dense[..]);
    let wallets = RwLock::new(wallets);

    check(&rig, &wallets).await.unwrap();

    assert_eq!(wallets.read().await.rewinds, [(ids[0], at(80), RewindKind::Open)]);
}

/// Counts the open check's warnings.
struct Warnings(Arc<AtomicUsize>);

impl tracing::Subscriber for Warnings {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let meta = event.metadata();
        if *meta.level() == tracing::Level::WARN
            && meta.module_path() == Some("dash_spv::client::chain::open_check")
        {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Two wallets without a locator, checked twice by one client: one log line, no rewind. A
/// second client logs again.
#[tokio::test]
async fn wallet_without_locator_logs_once() {
    let _second = tracing::Dispatch::new(Warnings(Arc::default()));
    let warnings = Arc::new(AtomicUsize::new(0));
    let _counting = tracing::subscriber::set_default(Warnings(Arc::clone(&warnings)));
    tracing::callsite::rebuild_interest_cache();
    let mut rig = rig(64);
    rig.extend(&rig.mine_on_anchor(0, 20));
    let (mut wallets, ids) = Recorder::new(2);
    for id in &ids {
        wallets.inner.update_wallet_last_processed_height(id, at(10));
        wallets.inner.update_wallet_synced_height(id, at(10));
        assert_eq!(wallets.wallet_synced_locator(id), Some(Vec::new()));
    }
    let wallets = RwLock::new(wallets);
    let (client, fail) = (WalletOpenCheck::default(), SpvFailStop::default());

    for _ in 0..2 {
        client.rewind_wallets_to_chain(&pin(&rig), &wallets, &fail).await.unwrap();
    }
    assert_eq!(warnings.load(Ordering::Relaxed), 1, "one line per client");
    WalletOpenCheck::default().rewind_wallets_to_chain(&pin(&rig), &wallets, &fail).await.unwrap();
    assert_eq!(warnings.load(Ordering::Relaxed), 2, "and one for the next client");

    assert!(wallets.read().await.rewinds.is_empty());
    assert!(!fail.is_tripped());
}

/// A resident window of 2048, and a wallet on a branch that left the chain 3000 below its tip:
/// its first common entry lies below the window and is read through the store, so the rewind
/// is at that entry's height, not at the anchor.
#[tokio::test]
async fn wallet_locator_common_entry_below_window() {
    let mut rig = rig(2048);
    let a = rig.mine_on_anchor(0, 100);
    rig.extend(&a);
    let b = fork(&rig, &a, 100, 5);
    rig.extend(&b);
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, &b[4], at(105));
    let more = rig.mine(a[99].hash(), a[99].time() + 150, 3000);
    rig.extend(&more);
    let p = pin(&rig);
    assert_eq!(p.tip().height, at(3100));
    assert!(p.snap.active.base() > at(100), "A100 is below the window");
    let wallets = RwLock::new(wallets);

    check(&rig, &wallets).await.unwrap();

    assert_eq!(wallets.read().await.rewinds, [(ids[0], at(100), RewindKind::Open)]);
}

/// A failed store read during the check returns the error and trips the latch, and no wallet
/// is rewound, the one placed before the failure included.
#[tokio::test]
async fn wallet_locator_read_failure_fails_stop() {
    let mut rig = rig(64);
    let a = rig.mine_on_anchor(0, 200);
    rig.extend(&a);
    let b = fork(&rig, &a, 180, 5);
    rig.extend(&b);
    let (mut wallets, ids) = Recorder::new(2);
    wallets.synced_to(&ids[0], &rig, &b[4], at(185));
    wallets.synced_to(&ids[1], &rig, &a[29], at(30));
    let p = pin(&rig);
    assert!(p.snap.active.base() > at(30), "A30 is cold");
    let wallets = RwLock::new(wallets);
    let fail = SpvFailStop::default();
    rig.store.faults(|f| f.fail_read(ReadKind::ByHash, 1));

    let out = WalletOpenCheck::default().rewind_wallets_to_chain(&p, &wallets, &fail).await;

    assert!(out.is_err(), "{out:?}");
    assert!(fail.is_tripped());
    assert!(wallets.read().await.rewinds.is_empty());
}

/// Witness 69: A1…A100, a reorg at 80 to B81…B110, the wallet synced to B110; then B is lost.
/// Its locator, `B110…B100, B99, B97, B93, B85, A69, A37, anchor`, first meets the restored
/// chain at A69: one open rewind there, never at the restored tip, nor one above A69.
#[tokio::test]
async fn witness_69_rewinds_to_the_locators_first_entry_on_the_restored_chain() {
    let mut synced = rig(64);
    let a = synced.mine_on_anchor(0, 100);
    synced.extend(&a);
    let b = fork(&synced, &a, 80, 30);
    synced.extend(&b);
    assert_eq!(synced.chain.snapshot().tip.tip_hash, b[29].hash());
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &synced, &b[29], at(110));
    let mut want: Vec<_> = b[19..].iter().rev().collect();
    want.extend([&b[18], &b[16], &b[12], &b[4], &a[68], &a[36], &synced.anchor]);
    let want: Vec<_> = want.into_iter().map(core_hash).collect();
    assert_eq!(wallets.wallet_synced_locator(&ids[0]), Some(want));
    let mut restored = rig(64);
    restored.extend(&a);
    let wallets = RwLock::new(wallets);

    check(&restored, &wallets).await.unwrap();

    assert_eq!(wallets.read().await.rewinds, [(ids[0], at(69), RewindKind::Open)]);
}

/// Witness 37: a fork at 50 to B51…B110, the wallet at B110 and paid in B60; the restored chain
/// lacks B. The locator's first entry on it is A37: one open rewind there, and B60's payment
/// goes while A30's stays.
#[tokio::test]
async fn witness_37_rewinds_below_the_fork_and_drops_the_branch() {
    let mut synced = rig(64);
    let a = synced.mine_on_anchor(0, 100);
    synced.extend(&a);
    let b = fork(&synced, &a, 50, 60);
    synced.extend(&b);
    let (mut wallets, ids) = Recorder::new(1);
    let kept = wallets.pay(&ids[0], &a[29], at(30), 30_000).await;
    let dropped = wallets.pay(&ids[0], &b[9], at(60), 60_000).await;
    wallets.synced_to(&ids[0], &synced, &b[59], at(110));
    let locator = wallets.wallet_synced_locator(&ids[0]).unwrap();
    assert_eq!(locator[16..], [&a[36], &synced.anchor].map(core_hash));
    assert_eq!(wallets.txids(&ids[0]), BTreeSet::from([kept, dropped]));
    let mut restored = rig(64);
    restored.extend(&a);
    let wallets = RwLock::new(wallets);

    check(&restored, &wallets).await.unwrap();

    let wallets = wallets.read().await;
    assert_eq!(wallets.rewinds, [(ids[0], at(37), RewindKind::Open)]);
    assert_eq!(wallets.txids(&ids[0]), BTreeSet::from([kept]));
    assert_eq!(wallets.balance(&ids[0]), 30_000);
}

/// The straight control: the wallet at A110, A101…A110 lost. One open rewind at A100, and
/// after the restored chain's own 101…105 the wallet equals one synced straight along it.
#[tokio::test]
async fn straight_control_rewinds_to_the_restored_tip_and_matches_a_straight_sync() {
    let mut synced = rig(64);
    let a = synced.mine_on_anchor(0, 110);
    synced.extend(&a);
    let (mut wallets, ids) = Recorder::new(1);
    wallets.pay(&ids[0], &a[94], at(95), 95_000).await;
    wallets.pay(&ids[0], &a[104], at(105), 105_000).await;
    wallets.synced_to(&ids[0], &synced, &a[109], at(110));
    let mut restored = rig(64);
    restored.extend(&a[..100]);
    let c = fork(&restored, &a, 100, 5);
    let wallets = RwLock::new(wallets);

    check(&restored, &wallets).await.unwrap();

    let mut rewound = wallets.into_inner();
    assert_eq!(rewound.rewinds, [(ids[0], at(100), RewindKind::Open)]);
    let (mut straight, _) = Recorder::new(1);
    straight.pay(&ids[0], &a[94], at(95), 95_000).await;
    for wallets in [&mut rewound, &mut straight] {
        wallets.pay(&ids[0], &c[2], at(103), 103_000).await;
        wallets.inner.update_wallet_last_processed_height(&ids[0], at(105));
        wallets.inner.update_wallet_synced_height(&ids[0], at(105));
    }
    assert_eq!(rewound.txids(&ids[0]), straight.txids(&ids[0]));
    assert_eq!(rewound.balance(&ids[0]), straight.balance(&ids[0]));
    assert_eq!(rewound.balance(&ids[0]), 95_000 + 103_000);
}
