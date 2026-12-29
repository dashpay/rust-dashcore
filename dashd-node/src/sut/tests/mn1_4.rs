//! MN1-4: `CreateNewBlock` with mempool transactions on a real node, through the node's template
//! source with a fake pool behind `MiningMempool`: V's `TestBlockValidity` passes, the
//! template's fields and counters, and `FillBlockPayments`' superblock half through a fake
//! `TemplateGovernance` on the node's slot.
// Core: v24.0.2 src/node/miner.cpp:176-363, src/masternode/payments.cpp:131-170, :444-474

use std::sync::mpsc::Receiver;
use std::time::Duration;

use dash_consensus::primitives::{Block, TxRef, decode_block};
use dash_dml::MnList;
use dash_governance::object::{mutable_tx_to_string, txout_to_string};
use dash_primitives::SpecialPayload;
use dashd_chainstate::chain::mempool_turn::{LockOrderGuard, LockRank};
use dashd_chainstate::chain::{BlockResult, WaitError};
use dashd_chainstate::connect::{SuperblockTemplate, TemplateGovernance};
use dashd_mining::testkit::{FakeEntry, FakePool};
use dashd_mining::{
    BlockTemplate, BlockTemplateSource as _, ChainTemplateSource, EntryId, Grind, InstantSendHooks,
    LastBlockStats, MiningMempool, MiningSafety, PackageView, TemplateError, TemplateTxs, grind,
};

use super::*;
use crate::test_log::{Lines, capture_this_thread};

const OP_TRUE: [u8; 1] = [0x51];
/// DIP0003 from block 2, V20 and MN_RR from 100 (the platform share), and superblocks from 100
/// every 20 blocks.
const ARGS: [&str; 4] = [
    "-dip3params=2:2",
    "-testactivationheight=v20@100",
    "-testactivationheight=mn_rr@100",
    "-budgetparams=240:100:100",
];
const SUPERBLOCK: u32 = 120;

/// The pool takes the lock-order checker's mempool rank around its read guard, as the node's
/// pool does: a coins guard held into it panics V.
struct CheckedPool(FakePool);

impl MiningMempool for CheckedPool {
    fn with_read(&self, f: &mut dyn FnMut(&dyn PackageView)) {
        let _rank = LockOrderGuard::enter(LockRank::Mempool);
        f(&self.0);
    }

    fn transactions_updated(&self) -> u32 {
        self.0.transactions_updated()
    }
}

/// InstantSend enabled, nothing locked, every transaction safe; each hook takes the checker's
/// InstantSend rank, so a hook asked under a coins guard panics V.
#[derive(Default)]
struct CheckedHooks {
    asked: AtomicU32,
}

impl InstantSendHooks for CheckedHooks {
    fn is_enabled(&self) -> bool {
        let _rank = LockOrderGuard::enter(LockRank::InstantSend);
        true
    }

    fn is_locked(&self, _: &TxHash) -> Result<bool, String> {
        let _rank = LockOrderGuard::enter(LockRank::InstantSend);
        Ok(false)
    }
}

impl MiningSafety for CheckedHooks {
    fn is_tx_safe_for_mining(&self, _: &TxHash) -> bool {
        let _rank = LockOrderGuard::enter(LockRank::InstantSend);
        self.asked.fetch_add(1, Ordering::SeqCst);
        true
    }
}

/// Triggers a superblock paying `outs` at [`SUPERBLOCK`], none elsewhere; records the heights.
struct FakeGovernance {
    outs: Vec<TxOut>,
    heights: Mutex<Vec<u32>>,
}

impl TemplateGovernance for FakeGovernance {
    fn superblock_for_template(&self, h: u32, _: &MnList) -> Result<SuperblockTemplate, Fatal> {
        self.heights.lock().unwrap().push(h);
        Ok(if h == SUPERBLOCK {
            SuperblockTemplate::Triggered(self.outs.clone())
        } else {
            SuperblockTemplate::NotTriggered
        })
    }
}

fn node_source(sut: &NodeSut) -> ChainTemplateSource {
    let chain = sut.chain().expect("V runs").clone();
    let clock: Arc<dyn Clock> = sut.clock().clone();
    ChainTemplateSource::new(chain, Arc::new(sut.params().clone()), clock, None)
}

/// `template` ground and connected.
fn connect(sut: &NodeSut, source: &ChainTemplateSource, template: BlockTemplate) -> Arc<Block> {
    let mut block = template.block;
    let mut tries = u64::MAX;
    let pow = source.pow().expect("regtest's PoW");
    assert_eq!(grind(&mut block, pow, &mut tries, &|| false), Grind::Found);
    let block = Arc::new(block);
    submit(sut, &block);
    block
}

/// A fresh node with empty-mempool templates connected up to `tip`.
fn mined(dir: &Path, tip: u32) -> (NodeSut, Vec<Arc<Block>>) {
    let sut = sut(dir, &ARGS);
    loaded(&sut);
    let source = node_source(&sut);
    let mut blocks = Vec::new();
    while blocks.len() < tip as usize {
        let template = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("a template");
        blocks.push(connect(&sut, &source, template));
    }
    (sut, blocks)
}

/// Output 0 of `prev` to one `OP_TRUE` output, paying `fee`.
fn spend(prev: &Tx, fee: i64) -> TxRef {
    let input = TxIn::new(OutPoint::new(prev.txid(), 0), Vec::new().into(), u32::MAX);
    tx(vec![input], &[(prev.outputs()[0].value() - fee, &OP_TRUE)])
}

fn entry(tx: &TxRef, fee: i64) -> FakeEntry {
    FakeEntry::new(Arc::clone(tx), fee, u64::from(tx.size()), tx.legacy_sigop_count())
}

/// `tx`, a child of `parent`, with Core's cached ancestor fields.
fn child_entry(pool: &FakePool, parent: EntryId, tx: &TxRef, fee: i64) -> FakeEntry {
    let p = &pool.entries[parent.0 as usize];
    let mut e = entry(tx, fee);
    e.parents = vec![parent];
    e.size_with_ancestors += p.size_with_ancestors;
    e.mod_fees_with_ancestors += p.mod_fees_with_ancestors;
    e.sigops_with_ancestors += p.sigops_with_ancestors;
    e.count_with_ancestors += p.count_with_ancestors;
    e
}

/// The lines this thread and V's log from now on.
fn captured(sut: &NodeSut) -> Arc<Lines> {
    let lines = Arc::new(Lines::default());
    capture_this_thread(&lines);
    let v = Arc::clone(&lines);
    sut.chain().unwrap().query(move |_| capture_this_thread(&v)).recv().expect("V answers");
    lines
}

/// What `f` returns, and the lines this thread logs meanwhile: the template's own lines, which
/// `create_new_block` logs once the build counts.
fn logged_here<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    let (out, lines) = crate::test_log::logged(f);
    (out, lines.into_iter().map(|(_, m)| m).collect())
}

/// The index of the first of `lines` containing `needle`.
fn at(lines: &[String], needle: &str) -> usize {
    lines.iter().position(|l| l.contains(needle)).unwrap_or_else(|| panic!("no {needle:?}"))
}

/// The index of the line `line` in `lines`.
fn exactly(lines: &[String], line: &str) -> usize {
    lines.iter().position(|l| l == line).unwrap_or_else(|| panic!("no {line:?}: {lines:#?}"))
}

/// `FillBlockPayments`' closing `MNPAYMENTS` line for `template`, its masternode outputs printed
/// as `masternode`: the block reward is the miner's output plus the masternode outputs.
// Core: v24.0.2 src/masternode/payments.cpp:463-473
fn closing_line(template: &BlockTemplate, masternode: &str) -> String {
    let coinbase = &template.block.txs()[0];
    let paid: i64 = template.masternode_payments.iter().map(TxOut::value).sum();
    format!(
        "CMNPaymentsProcessor::FillBlockPayments -- nBlockHeight {} blockReward {} \
         voutMasternodePaymentsRet \"{masternode}\" txNew {}",
        template.height,
        coinbase.outputs()[0].value() + paid,
        mutable_tx_to_string(coinbase)
    )
}

/// Below DIP0003 `FillBlockPayments` still closes with its `MNPAYMENTS` line: no masternode
/// outputs, after `GetBlockTxOuts`' no-masternode line, and the coinbase as
/// `CMutableTransaction::ToString` prints it.
// Core: v24.0.2 src/node/miner.cpp:337-338, src/masternode/payments.cpp:152-155, :463-473
#[test]
fn below_dip3_the_payments_close_with_the_coinbase() {
    let dir = tempfile::tempdir().unwrap();
    let (sut, _) = mined(dir.path(), 0);
    let source = node_source(&sut);
    let (template, log) = logged_here(|| source.create_new_block(&OP_TRUE, TemplateTxs::None));
    let template = template.expect("a template");
    assert_eq!(template.height, 1);
    assert!(template.block.txs()[0].payload().is_none(), "no CbTx below DIP0003");
    assert!(template.masternode_payments.is_empty());
    let order = [
        at(&log, "no masternode registered to receive a payment"),
        exactly(&log, &closing_line(&template, "")),
        at(&log, "CreateNewBlock() packages:"),
    ];
    assert!(order.is_sorted(), "{order:?}: {log:#?}");
    assert_eq!(sut.down(), None);
}

/// A version 1 asset lock of `locked` from output 0 of `prev`: one P2PKH credit output, the
/// locked amount on an `OP_RETURN` output with an empty push, the change to `OP_TRUE` less `fee`.
// Core: v24.0.2 src/evo/assetlocktx.cpp:28-85
fn asset_lock(prev: &Tx, locked: i64, fee: i64) -> TxRef {
    let p2pkh = [&[0x76, 0xa9, 0x14][..], &[7; 20], &[0x88, 0xac]].concat();
    let mut payload = vec![1, 1];
    payload.extend(locked.to_le_bytes());
    payload.push(p2pkh.len() as u8);
    payload.extend(&p2pkh);
    let input = TxIn::new(OutPoint::new(prev.txid(), 0), Vec::new().into(), u32::MAX);
    let change = prev.outputs()[0].value() - locked - fee;
    Arc::new(Tx::new(Transaction::new(
        3,
        TxType::AssetLock,
        vec![input],
        vec![
            TxOut::from_duffs(change, OP_TRUE.to_vec().into()),
            TxOut::from_duffs(locked, vec![0x6a, 0x00].into()),
        ],
        0,
        payload,
    )))
}

/// The CbTx's `creditPoolBalance`.
fn credit_pool_balance(template: &BlockTemplate) -> i64 {
    let coinbase = &template.block.txs()[0];
    match coinbase.payload().expect("a payload").expect("decodes").payload() {
        SpecialPayload::CoinbaseCommitment(cbtx) => cbtx.credit_pool_balance().expect("V20's CbTx"),
        other => panic!("{other:?}"),
    }
}

fn coinbase_total(template: &BlockTemplate) -> i64 {
    template.block.txs()[0].outputs().iter().map(TxOut::value).sum()
}

/// A parent-child package and a lone transaction from the pool: the template passes V's
/// `TestBlockValidity` and connects. The coinbase claims the subsidy plus the fees
/// (`blockReward`), the miner's output less the masternode payments; `vTxFees[0]` is `-nFees`,
/// `vTxSigOps[0]` the coinbase's legacy count; the counters count the selected transactions.
/// With InstantSend enabled `IsTxSafeForMining` is asked for each, under no coins guard (the
/// checker's ranks), and the pool's lock is taken in V's turn without a coins guard.
#[test]
fn a_template_with_mempool_transactions_passes_tbv_and_connects() {
    let dir = tempfile::tempdir().unwrap();
    let (sut, blocks) = mined(dir.path(), 110);
    let parent = spend(&blocks[0].txs()[0], 1000);
    let child = spend(&parent, 2000);
    let lone = spend(&blocks[1].txs()[0], 500);
    let fees = 3500;
    let mut pool = FakePool::new();
    let p = pool.push(entry(&parent, 1000));
    let c = child_entry(&pool, p, &child, 2000);
    pool.push(c);
    pool.push(entry(&lone, 500));
    let hooks = Arc::new(CheckedHooks::default());
    let source = node_source(&sut)
        .with_mempool(Arc::new(CheckedPool(pool)))
        .with_instant_send(hooks.clone(), hooks.clone());

    let empty = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("no transactions");
    let template = source.create_new_block(&OP_TRUE, TemplateTxs::Mempool).expect("TBV passes");
    assert_eq!(template.height, 111);
    let txs = template.block.txs();
    let qcs = txs.iter().take_while(|tx| tx.txid() != parent.txid()).skip(1);
    assert!(qcs.clone().all(|tx| tx.tx_type() == TxType::QuorumCommitment));
    let qcs = qcs.count();
    let selected: Vec<_> = txs[1 + qcs..].iter().map(|tx| tx.txid()).collect();
    assert_eq!(selected, [parent.txid(), child.txid(), lone.txid()], "by ancestor score");
    let mut tx_fees = vec![-fees];
    tx_fees.extend(std::iter::repeat_n(0, qcs));
    tx_fees.extend([1000, 2000, 500]);
    assert_eq!(template.tx_fees, tx_fees);
    assert_eq!(template.tx_sigops[0], i64::from(txs[0].legacy_sigop_count()));
    let sigops: Vec<_> = txs.iter().map(|tx| i64::from(tx.legacy_sigop_count())).collect();
    assert_eq!(template.tx_sigops[1 + qcs..], sigops[1 + qcs..]);
    assert!(template.tx_sigops[1..=qcs].iter().all(|n| *n == 0));
    assert_eq!(coinbase_total(&template), coinbase_total(&empty) + fees, "subsidy + nFees");
    let paid: i64 = template.masternode_payments.iter().map(TxOut::value).sum();
    assert!(paid > 0, "the platform share past MN_RR");
    assert_eq!(txs[0].outputs()[0].value(), coinbase_total(&template) - paid);
    assert_eq!(&txs[0].outputs()[1..], template.masternode_payments.as_slice());
    let size: u64 = txs[1..].iter().map(|tx| u64::from(tx.size())).sum();
    assert_eq!(
        source.last_block_stats(),
        Some(LastBlockStats {
            num_txs: (qcs + 3) as u64,
            size: 1000 + size,
        })
    );
    assert_eq!(hooks.asked.load(Ordering::SeqCst), 3, "IsTxSafeForMining for each");
    connect(&sut, &source, template);
    assert_eq!(sut.down(), None, "no turn stopped V");
}

/// An asset lock from the pool: the template selects it and passes V's `TestBlockValidity`, and
/// the CbTx over the block with it carries the empty template's `creditPoolBalance` plus the
/// locked amount. `FillBlockPayments`' closing line counts the lock's fee in `blockReward`.
// Core: v24.0.2 src/node/miner.cpp:319-324, src/masternode/payments.cpp:463-473
#[test]
fn a_selected_asset_lock_moves_the_cbtx_credit_pool_balance() {
    let dir = tempfile::tempdir().unwrap();
    let (sut, blocks) = mined(dir.path(), 110);
    let locked = 12_345_678;
    let lock = asset_lock(&blocks[2].txs()[0], locked, 1000);
    let mut pool = FakePool::new();
    pool.push(entry(&lock, 1000));
    let source = node_source(&sut).with_mempool(Arc::new(CheckedPool(pool)));

    let empty = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("no transactions");
    let (template, log) = logged_here(|| source.create_new_block(&OP_TRUE, TemplateTxs::Mempool));
    let template = template.expect("TBV passes");
    let selected = template.block.txs().last().map(|tx| tx.txid());
    assert_eq!(selected, Some(lock.txid()), "the asset lock is selected");
    let mn = &template.masternode_payments;
    assert_eq!(mn.len(), 1, "the platform share alone");
    exactly(&log, &closing_line(&template, &txout_to_string(&mn[0])));
    assert_eq!(credit_pool_balance(&template), credit_pool_balance(&empty) + locked);
    connect(&sut, &source, template);
    assert_eq!(sut.down(), None);
}

/// `FillBlockPayments`' superblock half through a fake back end on the node's slot: at a
/// triggered height its outputs follow the masternode outputs, in order, and the block connects;
/// elsewhere there are none. Its `GOBJECT` line comes after the CbTx line and before the
/// `MNPAYMENTS` lines (an empty list: `GetBlockTxOuts`' platform share and no-masternode lines,
/// then `GetMasternodeTxOuts`' payment line for the share, whose `OP_RETURN` has no
/// destination), and the `BENCHMARK` line ends the build.
#[test]
fn a_triggered_superblock_pays_after_the_masternodes() {
    let dir = tempfile::tempdir().unwrap();
    let (sut, _) = mined(dir.path(), SUPERBLOCK - 1);
    let outs =
        vec![TxOut::from_duffs(11, vec![0x52].into()), TxOut::from_duffs(22, vec![0x53].into())];
    let fake = Arc::new(FakeGovernance {
        outs: outs.clone(),
        heights: Mutex::new(Vec::new()),
    });
    let slot = sut.steps.chainstate().template_governance_slot();
    assert!(slot.register(fake.clone()).is_ok());
    let source = node_source(&sut);

    let (template, log) = logged_here(|| source.create_new_block(&OP_TRUE, TemplateTxs::None));
    let template = template.expect("a superblock");
    assert_eq!(template.height, SUPERBLOCK);
    assert_eq!(template.superblock_payments, outs);
    let coinbase = template.block.txs()[0].outputs().to_vec();
    let mn = &template.masternode_payments;
    assert_eq!(mn.len(), 1, "the platform share alone");
    let mut expected = vec![coinbase[0].clone()];
    expected.extend(mn.iter().cloned());
    expected.extend(outs.iter().cloned());
    assert_eq!(coinbase, expected, "the miner, the masternode outputs, then the superblock's");
    let payment = format!(
        "CMNPaymentsProcessor::GetMasternodeTxOuts -- Masternode payment {} to ",
        mn[0].value()
    );
    assert!(log.contains(&payment), "no destination: {log:#?}");
    let closing = closing_line(&template, &txout_to_string(&mn[0]));
    let order = [
        at(&log, "CreateNewBlock(): total size"),
        at(&log, "CbTx"),
        at(&log, "Triggered superblock creation at height 120"),
        at(&log, "reallocated to credit pool"),
        at(&log, "no masternode registered to receive a payment"),
        at(&log, &payment),
        exactly(&log, &closing),
        at(&log, "CreateNewBlock() packages:"),
    ];
    assert!(order.is_sorted(), "{order:?}: {log:#?}");
    connect(&sut, &source, template);

    let template = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("a template");
    assert_eq!(template.height, SUPERBLOCK + 1);
    assert!(template.superblock_payments.is_empty());
    let coinbase = template.block.txs()[0].outputs();
    assert_eq!(coinbase.len(), 1 + template.masternode_payments.len());
    assert_eq!(*fake.heights.lock().unwrap(), [SUPERBLOCK, SUPERBLOCK + 1]);
    assert_eq!(sut.down(), None);
}

/// [`block_sent_from`]'s block's answer.
pub(super) type Accepted = Arc<Mutex<Receiver<Result<BlockResult, WaitError>>>>;

/// Sets `source`'s hook to send `pending`'s block to `chain` from another thread, then give it a
/// second to connect: off V (two turns) it would, on V it waits for the turn. The block's answer
/// comes on the returned receiver.
pub(super) fn block_sent_from(
    source: &ChainTemplateSource,
    chain: ChainHandle,
    pending: Mutex<Option<Arc<Block>>>,
) -> Accepted {
    let (sent, accepted) = std::sync::mpsc::channel();
    let accepted = Arc::new(Mutex::new(accepted));
    let early = Arc::clone(&accepted);
    source.set_before_test(move |_| {
        if let Some(block) = pending.lock().unwrap().take() {
            let (chain, sent) = (chain.clone(), sent.clone());
            std::thread::spawn(move || {
                sent.send(chain.process_block(block, true, None, true).recv())
            });
            let connected = early.lock().unwrap().recv_timeout(Duration::from_secs(1));
            assert!(connected.is_err(), "the block connected between the build and its test");
        }
    });
    accepted
}

/// A block sent to V while it builds the superblock template waits for the turn, as a block
/// waits for Core's `cs_main` across the build and `TestBlockValidity`: the template is the
/// superblock on the old tip, its `CreateNewBlock`, `GOBJECT` and `MNPAYMENTS` lines come once,
/// and the block connects after.
// Core: v24.0.2 src/node/miner.cpp:194, :261, :352-354
#[test]
fn a_block_sent_during_the_build_waits_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let (sut, _) = mined(dir.path(), SUPERBLOCK - 1);
    let fake = Arc::new(FakeGovernance {
        outs: vec![TxOut::from_duffs(11, vec![0x52].into())],
        heights: Mutex::new(Vec::new()),
    });
    let slot = sut.steps.chainstate().template_governance_slot();
    assert!(slot.register(fake.clone()).is_ok());
    let source = node_source(&sut);
    let mut block = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("a template").block;
    let mut tries = u64::MAX;
    assert_eq!(grind(&mut block, source.pow().unwrap(), &mut tries, &|| false), Grind::Found);
    let pending = Mutex::new(Some(Arc::new(block)));
    let chain = sut.chain().expect("V runs").clone();
    let accepted = block_sent_from(&source, chain, pending);

    let lines = captured(&sut);
    let template = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("a template");
    assert_eq!(template.height, SUPERBLOCK);
    assert_eq!(template.superblock_payments, fake.outs);
    assert_eq!(*fake.heights.lock().unwrap(), [SUPERBLOCK, SUPERBLOCK]);
    let log = lines.messages();
    let count = |needle: &str| log.iter().filter(|l| l.contains(needle)).count();
    assert_eq!(count("CreateNewBlock(): total size"), 1, "{log:#?}");
    assert_eq!(count("CreateNewBlock() h["), 1, "{log:#?}");
    assert_eq!(count("GetMasternodeTxOuts -- Masternode payment"), 1, "{log:#?}");
    assert_eq!(count("CMNPaymentsProcessor::FillBlockPayments -- nBlockHeight"), 1, "{log:#?}");
    assert_eq!(count("Triggered superblock creation"), 1, "{log:#?}");
    let r = accepted.lock().unwrap().recv().unwrap();
    assert!(r.expect("V").accepted, "V refused the superblock");
    assert_eq!(sut.down(), None);
}

/// `setmocktime` stepping the clock back more than two hours while V builds the template waits
/// for the turn, as it waits for Core's `cs_main`: `TestBlockValidity` reads the build's clock,
/// so the template is no `time-too-new`, and the clock steps back after.
// Core: v24.0.2 src/rpc/node.cpp:272-280, src/node/miner.cpp:346-354, src/validation.cpp:4523-4525
#[test]
fn setmocktime_during_the_build_waits_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let (sut, _) = mined(dir.path(), 2);
    let clock = sut.clock().clone();
    let now = clock.node_now().secs();
    let back = now - 3 * 60 * 60;
    let chain = sut.chain().expect("V runs").clone();
    let source = node_source(&sut);
    let (sent, set) = std::sync::mpsc::channel();
    source.set_before_test(move |_| {
        let clock = Arc::clone(&clock);
        // `setmocktime`'s order with V (`Control::set_mocktime`), sent from inside the turn.
        sent.send(chain.query(move |_| clock.set_mocktime(back))).unwrap();
    });
    let template = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("a template");
    assert!(
        i64::from(template.block.header().time()) >= now,
        "built at the clock before it stepped"
    );
    set.recv().unwrap().recv().expect("V");
    assert_eq!(sut.clock().node_now().secs(), back);
    assert_eq!(sut.down(), None);
}

/// setup-dashd's masternode network, recorded by dashd v23.1.0 (blocks 1 to 406), with
/// superblocks from 300: masternodes are registered by then.
const QC_CHAIN: &str = include_str!("../../../../dashd-chainstate/tests/data/mn0-qc/blocks.txt");
const QC_ARGS: [&str; 6] = [
    "-regtest",
    "-printtoconsole=0",
    "-dip3params=2:2",
    "-testactivationheight=v20@100",
    "-testactivationheight=mn_rr@100",
    "-budgetparams=240:300:300",
];

fn qc_blocks() -> Vec<Arc<Block>> {
    let bytes = |l: &str| -> Vec<u8> {
        (0..l.len()).step_by(2).map(|i| u8::from_str_radix(&l[i..i + 2], 16).unwrap()).collect()
    };
    let lines = QC_CHAIN.lines().filter(|l| !l.starts_with('#'));
    lines.map(|l| Arc::new(decode_block(&mut bytes(l).as_slice()).unwrap().into_value())).collect()
}

/// With no governance back end (an empty slot) a template is refused only where the block may
/// trigger a superblock: a superblock height on a chain with masternodes. The height after it
/// assembles, and so does a superblock height on a chain that never had a masternode.
#[test]
fn an_unavailable_governance_refuses_only_where_a_superblock_may_trigger() {
    let blocks = qc_blocks();
    let last = blocks.iter().map(|b| i64::from(b.header().time())).max().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let sut = NodeSut::with_harness(dir.path(), &QC_ARGS, last, ui(), Harness::default()).unwrap();
    for block in &blocks[..299] {
        submit(&sut, block);
    }
    let source = node_source(&sut);
    assert_eq!(
        source.create_new_block(&OP_TRUE, TemplateTxs::None).err(),
        Some(TemplateError::NotReady {
            height: 300,
            rule: "superblock",
            owner: "a governance back end is registered",
        })
    );
    submit(&sut, &blocks[299]);
    let template = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("not a superblock");
    assert_eq!(template.height, 301);
    assert!(template.superblock_payments.is_empty());
    assert_eq!(sut.down(), None);

    let dir = tempfile::tempdir().unwrap();
    let (sut, _) = mined(dir.path(), 99);
    let template =
        node_source(&sut).create_new_block(&OP_TRUE, TemplateTxs::None).expect("assembled");
    assert_eq!(template.height, 100);
    assert!(template.superblock_payments.is_empty());
    assert_eq!(sut.down(), None);
}

/// A back end that logs its read and answers with `answer`.
struct LoggingGovernance(fn() -> Result<SuperblockTemplate, Fatal>);

impl TemplateGovernance for LoggingGovernance {
    fn superblock_for_template(&self, h: u32, _: &MnList) -> Result<SuperblockTemplate, Fatal> {
        tracing::info!("fake governance read at {h}");
        (self.0)()
    }
}

/// `FillBlockPayments` reads governance after the CbTx, with the coins cell and the LLMQ view
/// released: the back end's log lines and its error come after the CbTx line. An unavailable
/// answer where a superblock may trigger is the same refusal, and a back-end fault stops V as
/// before.
// Core: v24.0.2 src/node/miner.cpp:285-338, src/masternode/payments.cpp:449-453
#[test]
fn the_governance_read_follows_the_cbtx() {
    let blocks = qc_blocks();
    let last = blocks.iter().map(|b| i64::from(b.header().time())).max().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let sut = NodeSut::with_harness(dir.path(), &QC_ARGS, last, ui(), Harness::default()).unwrap();
    for block in &blocks[..299] {
        submit(&sut, block);
    }
    let unavailable = LoggingGovernance(|| {
        Ok(SuperblockTemplate::Unavailable {
            owner: "a governance back end is registered",
        })
    });
    let slot = sut.steps.chainstate().template_governance_slot();
    assert!(slot.register(Arc::new(unavailable)).is_ok());
    let source = node_source(&sut);
    assert_eq!(source.last_block_stats(), None);
    let (answer, log) = logged_here(|| source.create_new_block(&OP_TRUE, TemplateTxs::None));
    let stats = source.last_block_stats().expect("a refused template sets them too");
    let line = format!("total size {} txs: {} fees: 0 sigops 100", stats.size, stats.num_txs);
    exactly(&log, &format!("CreateNewBlock(): {line}"));
    assert_eq!(
        answer.err(),
        Some(TemplateError::NotReady {
            height: 300,
            rule: "superblock",
            owner: "a governance back end is registered",
        })
    );
    let order = [
        at(&log, "CreateNewBlock(): total size"),
        at(&log, "CbTx"),
        at(&log, "fake governance read at 300"),
    ];
    assert!(order.is_sorted(), "{order:?}: {log:#?}");
    assert_eq!(sut.down(), None);

    let dir = tempfile::tempdir().unwrap();
    let (sut, _) = mined(dir.path(), SUPERBLOCK - 1);
    let failing = LoggingGovernance(|| Err(Fatal::new("fake back-end failure")));
    let slot = sut.steps.chainstate().template_governance_slot();
    assert!(slot.register(Arc::new(failing)).is_ok());
    let (answer, log) =
        logged_here(|| node_source(&sut).create_new_block(&OP_TRUE, TemplateTxs::None));
    assert_eq!(
        answer.err(),
        Some(TemplateError::Failed(
            "CreateNewBlock: the template's governance read: fake back-end failure".into()
        ))
    );
    let order = [
        at(&log, "CreateNewBlock(): total size"),
        at(&log, "CbTx"),
        at(&log, "fake governance read at 120"),
    ];
    assert!(order.is_sorted(), "{order:?}: {log:#?}");
    let chain = sut.chain().expect("V ran");
    assert!(chain.view_handle().query(|_| ()).recv().is_err(), "the fault stops V");
}

/// Testnet's min-difficulty rule through the template source, on its genesis tip, after
/// `UpdateTime`: a block time `2 * nPowTargetSpacing` after the tip keeps the last real bits,
/// one second later takes powLimit (`GetNextWorkRequiredBTC`'s strict `>`).
// Core: v24.0.2 src/pow.cpp:139-153, src/node/miner.cpp:48-60
#[test]
fn testnet_templates_take_min_difficulty_after_twice_the_spacing() {
    let dir = tempfile::tempdir().unwrap();
    let sut =
        NodeSut::new(dir.path(), &["-testnet", "-printtoconsole=0"], 1, ui()).expect("the SUT");
    loaded(&sut);
    let source = node_source(&sut);
    let pow = source.pow().expect("testnet's PoW");
    let genesis = dash_consensus::params::genesis_block(sut.params());
    let edge = i64::from(genesis.header().time()) + 2 * pow.config().target_spacing;
    let bits = |time: i64| {
        sut.clock().set_mocktime(time);
        let template = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("a template");
        assert_eq!(i64::from(template.block.header().time()), time);
        template.block.header().bits()
    };
    let limit = dash_types::Numeric::to_base(&pow.pow_limit_bits());
    assert_ne!(genesis.header().bits(), limit);
    assert_eq!(bits(edge), genesis.header().bits(), "the last real bits");
    assert_eq!(bits(edge + 1), limit, "powLimit");
    assert_eq!(sut.down(), None);
}
