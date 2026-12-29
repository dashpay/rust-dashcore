//! The V rig: regtest blocks mined on the fly, a signal recorder, and V on a fresh genesis.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, unbounded};

use dash_chain::{
    ChainConfig, FailStop, FlatFilePos, HeaderBatch, HeaderChain, Services, StaticSporks, Status,
    Work,
};
use dash_clock::MockClock;
use dash_consensus::header::HeaderParams;
use dash_consensus::pow::check_proof_of_work;
use dash_consensus::primitives::{Header, Tx};
use dash_consensus::{Block, BlockId};
use dash_num::CompactTarget;
use dash_params::{ChainParamsBuilder, ChainSetup, Network, Release};
use dash_primitives::{BlockHash, BlockHeader, Transaction};
use dash_types::codec::BaseCodec as _;

use crate::chain::actor::V;
use crate::chain::check::check_block_index;
use crate::chain::load::LoadPrune;
use crate::chain::reply::{WaitError, reply};
use crate::chain::{
    AbortSink, BlockConnector, BlockFiles, BlockResult, BlockSource, BlockState, Blocking, CandKey,
    ChainCommand, ChainHandle, ChainView, CoreChecks, Fatal, FlushSite, GuardScope, IsConflicts,
    LoadedIndex, LocalShutdown, MemBlockFiles, MempoolCompletion, MempoolSink, NewBlock, NoFlush,
    NoInstantSend, NoUi, NodeBlockIndex, NodeJoinHandle, NullConnector, NullMempool, Queued,
    ReadAheadSetup, RecordingAbort, ServiceWait, ShutdownFlag, SignalsThread, StartError,
    UiNotifications, VExit, VParts, ValidationInterface, ValidationSignals, genesis_block,
    load_chain_tip, open_block_index, start,
};
use crate::llmq::facade::MembersFacade;

pub(crate) const REGTEST_BITS: u32 = 0x207f_ffff;
/// Block spacing in the mined chains.
pub(crate) const SPACING: u32 = 150;

pub(crate) fn regtest() -> Arc<ChainSetup> {
    Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().expect("regtest"))
}

/// Regtest's prune retention, Core's `MinBlocksToKeep()` (288).
pub(crate) fn regtest_keep() -> u32 {
    dash_chain::ChainPolicy::new(Network::Regtest, false).min_blocks_to_keep
}

/// A mined block and its height.
#[derive(Clone)]
pub(crate) struct Mined {
    pub block: Arc<Block>,
    pub height: u32,
}

impl Mined {
    /// `p`'s genesis block, at height 0.
    pub fn genesis(p: &ChainSetup) -> Mined {
        Mined {
            block: genesis_block(p),
            height: 0,
        }
    }

    pub fn hash(&self) -> BlockHash {
        self.block.hash()
    }

    pub fn header(&self) -> Header {
        *self.block.header()
    }

    pub fn time(&self) -> u32 {
        self.block.header().raw().time()
    }
}

/// Core `CScript() << n` for a coinbase height (`script.h` `push_int64`): `OP_1`…`OP_16`, else
/// the minimal `CScriptNum` push.
pub(crate) fn height_push(n: u32) -> Vec<u8> {
    match n {
        0 => vec![0x00],
        1..=16 => vec![0x50 + n as u8],
        _ => {
            let mut num = n.to_le_bytes().to_vec();
            while num.last() == Some(&0) {
                num.pop();
            }
            if num.last().is_some_and(|b| b & 0x80 != 0) {
                num.push(0);
            }
            let mut out = vec![num.len() as u8];
            out.extend(num);
            out
        }
    }
}

/// A version-1 coinbase with `script_sig`, paying 0 to `OP_TRUE`.
pub(crate) fn coinbase(script_sig: &[u8]) -> Arc<Tx> {
    let mut raw = 1i32.to_le_bytes().to_vec();
    raw.push(1);
    raw.extend([0u8; 32]);
    raw.extend(u32::MAX.to_le_bytes());
    raw.push(script_sig.len() as u8);
    raw.extend(script_sig);
    raw.extend(u32::MAX.to_le_bytes());
    raw.push(1);
    raw.extend(0i64.to_le_bytes());
    raw.extend([1, 0x51]);
    raw.extend(0u32.to_le_bytes());
    let tx = Transaction::decode(&mut raw.as_slice()).expect("a coinbase");
    Arc::new(Tx::new(tx))
}

/// The coinbase scriptSig Core's BIP34 rule expects at `height`, with `salt` pushed after it so
/// sibling blocks differ.
pub(crate) fn cb_script(height: u32, salt: u32) -> Vec<u8> {
    let mut s = height_push(height);
    s.push(4);
    s.extend(salt.to_le_bytes());
    s
}

/// Mines `txs` on `prev` at `time`: the merkle root, then a nonce under regtest's limit.
pub(crate) fn mine(p: &ChainSetup, prev: BlockHash, time: u32, txs: Vec<Arc<Tx>>) -> Arc<Block> {
    mine_version(p, prev, time, txs, 0x2000_0000)
}

/// [`mine`] with `version`.
pub(crate) fn mine_version(
    p: &ChainSetup,
    prev: BlockHash,
    time: u32,
    txs: Vec<Arc<Tx>>,
    version: i32,
) -> Arc<Block> {
    let pow = *HeaderParams::from_chain_params(p).expect("regtest").pow();
    let mut raw = {
        let base = BlockHeader::default();
        BlockHeader::new(version, prev, base.merkle_root(), time, REGTEST_BITS, base.nonce())
    };
    raw.set_merkle_root(Block::new(Header::new(raw), txs.clone()).merkle().0);
    let header = (0..)
        .map(|nonce| {
            Header::new(BlockHeader::new(
                raw.version(),
                raw.prev_hash(),
                raw.merkle_root(),
                raw.time(),
                raw.bits(),
                nonce,
            ))
        })
        .find(|h| check_proof_of_work(h.hash().as_bytes(), CompactTarget::new(REGTEST_BITS), &pow))
        .expect("a nonce");
    Arc::new(Block::new(header, txs))
}

/// A valid child of `parent`.
pub(crate) fn child(p: &ChainSetup, parent: &Mined, salt: u32) -> Mined {
    let height = parent.height + 1;
    let cb = coinbase(&cb_script(height, salt));
    Mined {
        block: mine(p, parent.hash(), parent.time() + SPACING, vec![cb]),
        height,
    }
}

/// `n` valid blocks on `parent`.
pub(crate) fn branch(p: &ChainSetup, parent: &Mined, n: u32, salt: u32) -> Vec<Mined> {
    let mut out: Vec<Mined> = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let next = child(p, out.last().unwrap_or(parent), salt);
        out.push(next);
    }
    out
}

/// An exact reference for the tables `CheckBlockIndex` only bounds (Sol cp1 #5), computed from
/// the entries alone. An entry with data has had its transactions processed (`nTx > 0`), and
/// until a prune (`have_pruned`) the converse holds too (`validation.cpp:5696-5708`).
/// - `nChainTx`: an entry's `nTx` plus its parent's total, 0 at and above any entry without
///   data (`validation.cpp:4278-4298`);
/// - each key in `setBlockIndexCandidates` is its member's live key: the entry's work, its
///   current `nSequenceId` and its id (`blockstorage.cpp:34-51` at v24.0.0);
/// - `m_blocks_unlinked` holds each pair (prev, e) at most once, only where `e` has data and
///   `prev` has no transactions linked, and every such pair with no `BLOCK_FAILED_VALID` at or
///   below `e`. One under an entry that failed after `e` arrived may stay
///   (`validation.cpp:5797-5802` at v24.0.0).
pub(crate) fn exact_tables(
    chain: &HeaderChain,
    ix: &NodeBlockIndex,
    have_pruned: bool,
) -> Result<(), String> {
    let r = chain.reader();
    let mut entries: Vec<_> = chain.ids().map(|id| r.entry(id).expect("indexed")).collect();
    entries.sort_by_key(|e| (e.height, e.id));
    let mut chain_tx = HashMap::new();
    let mut failed = HashMap::new();
    let (mut required, mut allowed) = (Vec::new(), Vec::new());
    for e in &entries {
        let data = e.status.has(Status::HAVE_DATA);
        if (data && e.n_tx == 0) || (!have_pruned && !data && e.n_tx > 0) {
            return Err(format!("{}: HAVE_DATA without nTx, or nTx without it", e.id.0));
        }
        let below = e.prev.map(|p| (p, chain_tx[&p]));
        let total = match below {
            None => e.n_tx,
            Some((_, t)) if t > 0 && e.n_tx > 0 => t + e.n_tx,
            Some(_) => 0,
        };
        chain_tx.insert(e.id, total);
        if ix.n_chain_tx(e.id) != total {
            return Err(format!("nChainTx of {}: {} not {total}", e.id.0, ix.n_chain_tx(e.id)));
        }
        let fails = e.status.has(Status::FAILED_VALID) || e.prev.is_some_and(|p| failed[&p]);
        failed.insert(e.id, fails);
        if let Some((p, 0)) = below
            && e.status.has(Status::HAVE_DATA)
        {
            let pairs = if fails {
                &mut allowed
            } else {
                &mut required
            };
            pairs.push((p, e.id));
        }
    }
    for key in ix.candidate_keys() {
        let e = r.entry(key.id()).expect("indexed");
        let live = CandKey {
            work: e.chain_work,
            seq: Reverse(ix.sequence_id(e.id)),
            id: Reverse(e.id),
        };
        if key != live {
            return Err(format!("candidate {}: key {key:?}, live {live:?}", e.id.0));
        }
    }
    let held = sorted(ix.unlinked());
    let mut kept = held.clone();
    kept.retain(|pair| !required.contains(pair));
    if held.windows(2).any(|w| w[0] == w[1])
        || held.len() - kept.len() != required.len()
        || kept.iter().any(|pair| !allowed.contains(pair))
    {
        return Err(format!(
            "m_blocks_unlinked {held:?}: needs {required:?}, may keep {allowed:?}"
        ));
    }
    Ok(())
}

/// Captures `accept.rs`'s, `seams.rs`'s (the recording sink's `***` lines), `load.rs`'s,
/// `abc.rs`'s, `failure.rs`'s, `store/blocks.rs`'s, ST2's `blockstorage`, `connect::connector`'s,
/// `connect::disconnect`'s and `evo::node`'s log lines, `connect::serial`'s errors and INFO lines
/// (its `LogPrintf("ERROR: …")` ports, CH3a D65), the BLS queue's `llmq` lines for failed checks
/// (BL-843), and the `validation`, `chainlocks` and `all` lines, from every thread (V logs on its
/// own) with a global subscriber, set once; nothing else in this crate's tests sets one, and the
/// install fails loudly if something does. Others run beside a test, so it counts only lines naming its own blocks
/// ([`accept_levels`], [`lines_with`]), lines its own threads logged ([`levels_here`],
/// [`levels_on`]) or lines it alone logs; a line every caller logs, only for its presence.
pub(crate) fn install_accept_log() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(Capture).expect("the only global subscriber");
    });
    // Another test's thread that reached a callsite before the install cached `never` for it.
    tracing::callsite::rebuild_interest_cache();
}

/// The levels `line` was logged at since [`install_accept_log`], in order.
pub(crate) fn accept_levels(line: &str) -> Vec<tracing::Level> {
    let log = CAPTURED.lock().expect("log");
    log.iter().filter(|(_, _, l)| l == line).map(|(_, level, _)| *level).collect()
}

/// [`accept_levels`] for the lines this thread logged: for a line every caller logs, from code
/// the test runs on its own thread (`open_block_index`).
pub(crate) fn levels_here(line: &str) -> Vec<tracing::Level> {
    levels_on(std::thread::current().id(), line)
}

/// [`accept_levels`] for the lines `thread` logged: for a line every caller logs, from one rig's
/// V ([`Rig::v_thread`]).
pub(crate) fn levels_on(thread: std::thread::ThreadId, line: &str) -> Vec<tracing::Level> {
    let log = CAPTURED.lock().expect("log");
    log.iter().filter(|(t, _, l)| *t == thread && l == line).map(|(_, level, _)| *level).collect()
}

/// The lines logged since [`install_accept_log`] that contain `needle`, in order.
pub(crate) fn lines_with(needle: &str) -> Vec<String> {
    lines_where(|l| l.contains(needle))
}

/// The lines logged since [`install_accept_log`] that `keep` accepts, in order.
pub(crate) fn lines_where(keep: impl Fn(&str) -> bool) -> Vec<String> {
    let log = CAPTURED.lock().expect("log");
    log.iter().filter(|(_, _, l)| keep(l)).map(|(_, _, l)| l.clone()).collect()
}

/// [`lines_with`] among the `llmq` lines only, for a test that searches once per case: the whole
/// log has every test's lines, and a search of it holds up each test that logs meanwhile.
pub(crate) fn llmq_lines_with(needle: &str) -> Vec<String> {
    let log = LLMQ_LINES.lock().expect("log");
    log.iter().filter(|l| l.contains(needle)).cloned().collect()
}

/// BL-843 §2.2's rule for the `-debug=llmq` lines a BLS queue logged (`lines`) when the checks of
/// `failing`'s lines fail, with at most `most` lines (one per thread, the caller one): at least
/// one line, each the line of a failing check not already counted, and every one when one fails.
pub(crate) fn assert_line_rule(case: &str, lines: &[String], failing: &[String], most: usize) {
    assert!(!lines.is_empty() && lines.len() <= failing.len().min(most), "{case}: {lines:#?}");
    let mut left = failing.to_vec();
    for line in lines {
        let at = left.iter().position(|l| l == line);
        left.remove(at.unwrap_or_else(|| panic!("{case}: {line} did not fail: {lines:#?}")));
    }
    if failing.len() == 1 {
        assert_eq!(lines, failing, "{case}");
    }
}

/// The lines `thread` logged since [`install_accept_log`], in order: one rig's V's
/// ([`Rig::v_thread`]), for the order of its lines.
pub(crate) fn lines_on(thread: std::thread::ThreadId) -> Vec<String> {
    lines_of(&[thread])
}

/// The lines `threads` logged since [`install_accept_log`], in order: W's and V's, for the order
/// of W's report and V's lines (BL-554).
pub(crate) fn lines_of(threads: &[std::thread::ThreadId]) -> Vec<String> {
    let log = CAPTURED.lock().expect("log");
    log.iter().filter(|(t, _, _)| threads.contains(t)).map(|(_, _, l)| l.clone()).collect()
}

/// `lines` ([`lines_on`]) log `first` before `then`, the first time each is logged.
pub(crate) fn assert_logged_before(lines: &[String], first: &str, then: &str) {
    let at = |line: &str| {
        lines
            .iter()
            .position(|l| l == line)
            .unwrap_or_else(|| panic!("{line:?} not logged: {lines:#?}"))
    };
    assert!(at(first) < at(then), "{lines:#?}");
}

/// The targets of the DEBUG lines that `thread` logged since [`install_accept_log`] and that start
/// with `start`, in order: the category that each has in `debug.log`.
pub(crate) fn debug_targets_on(thread: std::thread::ThreadId, start: &str) -> Vec<&'static str> {
    let log = DEBUG_TARGETS.lock().expect("log");
    let on = |l: &&(_, &str, String)| l.0 == thread && l.1 != "bench" && l.2.starts_with(start);
    log.iter().filter(on).map(|l| l.1).collect()
}

/// The `-debug=bench` lines that `thread` logged since [`install_accept_log`], in order. No other
/// function here returns them.
pub(crate) fn bench_lines_on(thread: std::thread::ThreadId) -> Vec<String> {
    let log = DEBUG_TARGETS.lock().expect("log");
    log.iter().filter(|(t, at, _)| *t == thread && *at == "bench").map(|l| l.2.clone()).collect()
}

static CAPTURED: Mutex<Vec<(std::thread::ThreadId, tracing::Level, String)>> =
    Mutex::new(Vec::new());

static DEBUG_TARGETS: Mutex<Vec<(std::thread::ThreadId, &str, String)>> = Mutex::new(Vec::new());

/// [`CAPTURED`]'s `llmq` lines once more, for [`llmq_lines_with`].
static LLMQ_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// [`install_accept_log`]'s subscriber.
struct Capture;

impl tracing::Subscriber for Capture {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        matches!(
            m.target(),
            "dashd_chainstate::chain::accept"
                | "dashd_chainstate::chain::seams"
                | "dashd_chainstate::chain::load"
                | "dashd_chainstate::chain::abc"
                | "dashd_chainstate::chain::failure"
                | "dashd_chainstate::chain::verify"
                | "dashd_chainstate::store::blocks"
                | "blockstorage"
                | "dashd_chainstate::connect::connector"
                | "dashd_chainstate::evo::node"
        ) || (m.target() == "dashd_chainstate::connect::serial"
            && *m.level() <= tracing::Level::INFO)
            || m.target() == "dashd_chainstate::connect::disconnect"
            // `ChainlockHandler`'s and `EnforceBlock`'s `LogPrintf`s (BL-546).
            || (m.target() == "dashd_chainstate::chain::locks"
                && *m.level() <= tracing::Level::INFO)
            // The ChainLock divergence tripwire's lines (O15-3).
            || m.target() == "dashd_chainstate::chain::tripwire"
            // V's `HandleError` lines for a write of its own that fails (BL-546).
            || m.target() == "dashd_chainstate::flush::machine"
            // The connector rig's hooks' line for a scheme guard's exit (CH3a D191).
            || m.target() == "dashd_chainstate::chain::tests::connector"
            // The BLS queue's `LogPrint(BCLog::LLMQ, …)` lines for failed checks (BL-843), and V's
            // of these categories (BL-1361).
            || matches!(m.target(), "llmq" | "validation" | "chainlocks" | "all" | "bench")
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                if f.name() == "message" {
                    self.0 = format!("{v:?}");
                }
            }
        }
        let mut m = Message(String::new());
        event.record(&mut m);
        let (thread, level) = (std::thread::current().id(), *event.metadata().level());
        if level == tracing::Level::DEBUG {
            let line = (thread, event.metadata().target(), m.0.clone());
            DEBUG_TARGETS.lock().expect("log").push(line);
        }
        if event.metadata().target() == "bench" {
            return;
        }
        if event.metadata().target() == "llmq" {
            LLMQ_LINES.lock().expect("log").push(m.0.clone());
        }
        let at = (thread, level, m.0);
        CAPTURED.lock().expect("log").push(at);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// `it` collected and sorted.
pub(crate) fn sorted<T: Ord>(it: impl Iterator<Item = T>) -> Vec<T> {
    let mut v: Vec<T> = it.collect();
    v.sort();
    v
}

pub(crate) fn batch(blocks: &[Mined]) -> HeaderBatch {
    HeaderBatch {
        hashes: blocks.iter().map(Mined::hash).collect(),
        headers: blocks.iter().map(Mined::header).collect(),
    }
}

/// A latch that fails the test.
pub(crate) struct Panics;

/// Services for a chain built outside a rig: a clock a day past `p`'s genesis, `p`'s sporks,
/// and [`Panics`].
pub(crate) fn services(p: &ChainSetup) -> Services {
    let now = i64::from(genesis_block(p).header().time()) + 86_400;
    Services {
        clock: Arc::new(MockClock::at(now)),
        sporks: Arc::new(StaticSporks::for_network(p, None)),
        fail: Arc::new(Panics),
    }
}

impl FailStop for Panics {
    fn read_failed(&self, what: &str) {
        panic!("the latch tripped: {what}");
    }

    fn is_tripped(&self) -> bool {
        false
    }
}

/// A signal, as a [`Recorder`] saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ev {
    Checked(BlockHash, BlockState),
    PowValid(BlockId),
    Header(BlockId),
    HeaderTip(BlockId, bool),
}

/// Records every synchronous signal.
#[derive(Default)]
pub(crate) struct Recorder(Mutex<Vec<Ev>>);

impl Recorder {
    pub fn take(&self) -> Vec<Ev> {
        std::mem::take(&mut *self.0.lock().expect("recorder"))
    }

    fn push(&self, e: Ev) {
        self.0.lock().expect("recorder").push(e);
    }
}

impl ValidationInterface for Recorder {
    fn block_checked(&self, block: &Block, state: &BlockState, _ibd: bool) {
        self.push(Ev::Checked(block.hash(), state.clone()));
    }

    fn new_pow_valid_block(&self, nb: &NewBlock<'_>) {
        self.push(Ev::PowValid(nb.id));
    }

    fn accepted_block_header(&self, id: BlockId) {
        self.push(Ev::Header(id));
    }

    fn notify_header_tip(&self, id: BlockId, ibd: bool) {
        self.push(Ev::HeaderTip(id, ibd));
    }
}

/// One `BlockChecked`, as [`CheckedAt`] saw it: what had happened by then.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CheckedCall {
    pub hash: BlockHash,
    pub state: BlockState,
    /// The sink's reports by then.
    pub reports: Vec<String>,
    /// How many lines the signalling thread (V) had logged by then ([`lines_on`]).
    pub lines: usize,
}

/// Each `BlockChecked` V signals inline, with the reports and V's lines that came before it: the
/// report → callback → line order (BL-750).
pub(crate) struct CheckedAt {
    sink: Arc<RecordingAbort>,
    calls: Mutex<Vec<CheckedCall>>,
}

impl CheckedAt {
    /// A [`CheckedAt`] over `sink`'s reports, registered with `signals`.
    pub fn on(signals: &ValidationSignals, sink: Arc<RecordingAbort>) -> Arc<CheckedAt> {
        let at = Arc::new(CheckedAt {
            sink,
            calls: Mutex::new(Vec::new()),
        });
        signals.register(at.clone());
        at
    }

    /// The calls for `hash` so far.
    pub fn calls_for(&self, hash: BlockHash) -> Vec<CheckedCall> {
        let calls = self.calls.lock().expect("checked");
        calls.iter().filter(|c| c.hash == hash).cloned().collect()
    }
}

impl ValidationInterface for CheckedAt {
    fn block_checked(&self, block: &Block, state: &BlockState, _ibd: bool) {
        let call = CheckedCall {
            hash: block.hash(),
            state: state.clone(),
            reports: self.sink.messages(),
            lines: lines_on(std::thread::current().id()).len(),
        };
        self.calls.lock().expect("checked").push(call);
    }
}

/// What a test changes before V starts.
#[derive(Default)]
pub(crate) struct RigConfig {
    /// The chain parameters; default regtest.
    pub params: Option<Arc<ChainSetup>>,
    /// The clock's start, in seconds after genesis; default a day (IBD, as the tip is genesis).
    pub after_genesis: Option<i64>,
    /// `-minimumchainwork`.
    pub min_chain_work: Option<Work>,
    /// Turns `-checkblockindex` off, V's and the chain's header subset of it; it is on by default.
    pub no_check_block_index: bool,
    pub files: Option<Box<dyn BlockFiles>>,
    /// `ConnectTip`'s read-ahead (CH4-4); default off.
    pub read_ahead: ReadAheadSetup,
    /// Default [`NullConnector`].
    pub connector: Option<Box<dyn BlockConnector>>,
    /// Route B's facade; default none (D77).
    pub facade: Option<Arc<MembersFacade>>,
    /// Default [`NullMempool`].
    pub mempool: Option<Box<dyn MempoolSink>>,
    /// Default [`NoUi`].
    pub ui: Option<Arc<dyn UiNotifications>>,
    /// Default [`NoInstantSend`].
    pub is: Option<Box<dyn IsConflicts>>,
    /// Default [`NoFlush`].
    pub flush: Option<Box<dyn FlushSite>>,
    /// SPORK_19's live state at start (off by default, as on regtest).
    pub chainlocks: bool,
    /// The feeds' queue capacity Q (SB5); default SB4's.
    pub feed_capacity: Option<u32>,
    /// `-stopatheight`.
    pub stop_at_height: i64,
    /// The node's shutdown flag; default a fresh [`LocalShutdown`].
    pub shutdown: Option<Arc<LocalShutdown>>,
    /// V's own handle on the node's flag, in place of [`Self::shutdown`], which the rig's abort
    /// sink still sets: a test's wrapper that sees V's stop set it (OD-CP-31's barrier).
    pub node_shutdown: Option<Arc<dyn ShutdownFlag>>,
    /// The `AbortNode` sink of V and the signals thread; default the rig's [`RecordingAbort`].
    /// The rig follows it with the node's `StartShutdown`, as ND1's `NodeAbort` does.
    pub abort: Option<Arc<dyn AbortSink>>,
    /// Sends commands to V after it starts, before init's ABC.
    pub before_init: Option<BeforeInit>,
    /// V stops before init's ABC on a failure whose stop drops its reply (an assert, a panic, an
    /// SB4 contract failure: CH3b D241), or in it, whose reply is then `Err` with the state
    /// (BL-472).
    pub aborts_before_init: bool,
    /// V has stopped, before or at init's ABC, once that ABC has answered: `Ok` after an
    /// `AbortNode`-class stop before a step (CH3b D240, D241), unless
    /// [`aborts_before_init`](Self::aborts_before_init).
    pub stops_at_init: bool,
    /// The readiness guard's scope; default the network's ([`GuardScope::of`]).
    pub guard: Option<GuardScope>,
    /// The header chain's fail-stop; default [`Panics`].
    pub fail: Option<Arc<dyn FailStop>>,
    /// A listener registered with the rig's [`Recorder`], before V starts (DEC-230).
    pub listener: Option<Arc<dyn ValidationInterface>>,
    /// Core's `fReindex`: an empty index stays empty for the block import, and V starts with
    /// it set ([`VParts::reindex`]).
    pub reindex: bool,
    /// The quorum hook the node-config builders install on the facade they build
    /// (`MembersFacade::with_quorum_hook`); default none.
    pub quorum_hook: Option<crate::llmq::quorum::SharedQuorumHook>,
}

/// [`RigConfig::before_init`].
pub(crate) type BeforeInit = Box<dyn FnOnce(&ChainHandle)>;

/// ND1's `NodeAbort` in the rig: the sink, then the node's `StartShutdown()`, as Core's
/// `AbortNode` ends (`shutdown.cpp:36`). If the sink panics, the flag is left to V's stop and
/// the signals thread, which set it after the sink either way (D52).
pub(super) struct AbortThenShutdown {
    pub(super) sink: Arc<dyn AbortSink>,
    pub(super) shutdown: Arc<LocalShutdown>,
}

impl AbortSink for AbortThenShutdown {
    fn abort_node(&self, msg: &str, user: Option<&str>) {
        self.sink.abort_node(msg, user);
        self.shutdown.start_shutdown();
    }

    fn read_failed(&self, what: &str) {
        self.sink.read_failed(what);
    }
}

/// Block files that outlive a V, for [`Rig::restart`].
#[derive(Clone, Default)]
pub(super) struct SharedFiles(Arc<Mutex<MemBlockFiles>>);

impl SharedFiles {
    /// The blocks written.
    pub fn stored(&self) -> usize {
        self.0.lock().expect("files").stored()
    }
}

impl BlockFiles for SharedFiles {
    fn save_block(
        &mut self,
        block: &Arc<Block>,
        height: u32,
        known: Option<FlatFilePos>,
    ) -> Result<Option<FlatFilePos>, String> {
        self.0.lock().expect("files").save_block(block, height, known)
    }

    fn read_block(&self, pos: FlatFilePos, hash: &BlockHash) -> Result<Arc<Block>, String> {
        self.0.lock().expect("files").read_block(pos, hash)
    }

    fn open_block_file(&self, file: i32) -> bool {
        self.0.lock().expect("files").open_block_file(file)
    }

    fn current_usage(&self) -> u64 {
        self.0.lock().expect("files").current_usage()
    }

    fn scan_already_pruned_files(&mut self, have_pruned: bool) -> Result<(), String> {
        self.0.lock().expect("files").scan_already_pruned_files(have_pruned)
    }

    fn read_ahead(&self) -> Option<Arc<dyn BlockSource>> {
        Some(Arc::new(self.clone()))
    }
}

impl BlockSource for SharedFiles {
    fn read_block(&self, pos: FlatFilePos, hash: &BlockHash) -> Result<Arc<Block>, String> {
        self.0.lock().expect("files").read_block(pos, hash)
    }
}

/// V on a fresh regtest genesis after Core's init (`LoadGenesisBlock`, then the first
/// `ActivateBestChain`, which connects genesis), with `-checkblockindex` on, and the signals
/// thread running.
pub(crate) struct Rig {
    pub p: Arc<ChainSetup>,
    pub v: ChainHandle,
    pub join: Option<NodeJoinHandle<VExit>>,
    pub signals: ValidationSignals,
    signals_thread: Option<SignalsThread>,
    pub rec: Arc<Recorder>,
    pub abort: Arc<RecordingAbort>,
    /// The node's shutdown flag (D52).
    pub shutdown: Arc<LocalShutdown>,
    pub genesis: Mined,
    /// SPORK_19's live state; `None` after [`Rig::restart`], whose chain keeps its own.
    pub sporks: Option<Arc<StaticSporks>>,
    /// Init's ABC reply: `Err` with the state when V stopped in it (BL-472).
    pub init: Result<Result<(), String>, WaitError>,
    /// V's clock.
    pub clock: Arc<MockClock>,
}

impl Rig {
    pub fn new() -> Rig {
        Rig::with(RigConfig::default())
    }

    pub fn with(cfg: RigConfig) -> Rig {
        Rig::try_with(cfg).expect("V starts")
    }

    /// [`Rig::with`], or [`start`]'s error.
    pub fn try_with(mut cfg: RigConfig) -> Result<Rig, StartError> {
        let (p, genesis, clock) = Rig::start(cfg.params.clone(), cfg.after_genesis);
        let sporks = Arc::new(StaticSporks::for_network(&p, Some(cfg.chainlocks)));
        let svc = Services {
            clock: clock.clone(),
            sporks: sporks.clone(),
            fail: cfg.fail.take().unwrap_or_else(|| Arc::new(Panics)),
        };
        let mut ccfg = ChainConfig::node(&p);
        // V's `-checkblockindex` and the chain's header subset of it are one option (BL-525).
        ccfg.consistency_checks = !cfg.no_check_block_index;
        ccfg.min_chain_work = cfg.min_chain_work;
        if let Some(q) = cfg.feed_capacity {
            ccfg.feeds.capacity = q;
        }
        let mut files: Box<dyn BlockFiles> =
            cfg.files.take().unwrap_or_else(|| Box::new(MemBlockFiles::default()));
        let fresh = LoadedIndex::Empty {
            cfg: ccfg,
            svc,
        };
        let (chain, idx) = open_block_index(
            p.clone(),
            fresh,
            files.as_mut(),
            &LocalShutdown::default(),
            false,
            cfg.reindex,
        )
        .expect("genesis");
        let mut rig = Rig::launch(p, genesis, clock, chain, idx, files, cfg)?;
        rig.sporks = Some(sporks);
        Ok(rig)
    }

    /// `params` (default regtest), its genesis, and a clock `after_genesis` seconds past it
    /// (default a day).
    fn start(
        params: Option<Arc<ChainSetup>>,
        after_genesis: Option<i64>,
    ) -> (Arc<ChainSetup>, Mined, Arc<MockClock>) {
        let p = params.unwrap_or_else(regtest);
        let genesis = Mined::genesis(&p);
        let now = i64::from(genesis.time()) + after_genesis.unwrap_or(86_400);
        (p, genesis, Arc::new(MockClock::at(now)))
    }

    /// V restarted on `exit`'s index after an unclean stop that left the coins at `coins_tip`
    /// (§7.3): the node half of Core's load rules ([`NodeBlockIndex::load`]), `LoadChainTip`,
    /// then init's ABC, reading `files`. `Err` is V's refusal to start.
    ///
    /// It reuses the stopped V's `HeaderChain` rather than SB4's reload from a store, so it keeps
    /// what Core does not persist (the runtime best header, `m_failed_blocks`, the dirty set) and
    /// skips SB4's load-time spread of `FAILED_CHILD` to descendants. Its tests therefore mark
    /// every block they need failed themselves (an `invalidateblock` marks each disconnected
    /// block `FAILED_VALID`).
    pub fn restart(
        exit: VExit,
        files: Box<dyn BlockFiles>,
        coins_tip: BlockId,
    ) -> Result<Rig, Fatal> {
        Rig::restart_with(exit, files, coins_tip, RigConfig::default())
    }

    /// [`Rig::restart`] with `cfg`'s seams (its files are `files`).
    pub fn restart_with(
        exit: VExit,
        files: Box<dyn BlockFiles>,
        coins_tip: BlockId,
        cfg: RigConfig,
    ) -> Result<Rig, Fatal> {
        let idx = NodeBlockIndex::load(&exit.chain);
        Rig::reopen(exit.chain, idx, files, coins_tip, cfg)
    }

    /// [`Rig::restart_with`] on an opened index (`open_block_index`'s).
    pub fn reopen(
        mut chain: HeaderChain,
        mut idx: NodeBlockIndex,
        files: Box<dyn BlockFiles>,
        coins_tip: BlockId,
        cfg: RigConfig,
    ) -> Result<Rig, Fatal> {
        // BL-240: production loads a tip-less chain, so `load_chain_tip` always sets the tip and
        // prunes the candidates. A rig chain that kept the stopped V's tip takes Core's early
        // return (`validation.cpp:5010-5012` at v24.0.0) and skips the prune, so the rig runs
        // production's, then checks the tables once init's ABC is done: it runs no CheckBlockIndex
        // when it connects nothing, which hid the skipped prune. A V that stops at init takes no
        // step and serves no check after it, so the tables are checked as loaded instead.
        let kept = chain.private_tip().is_some_and(|(t, _)| t.id == coins_tip);
        load_chain_tip(&mut chain, &mut idx, coins_tip)?;
        if kept {
            let reader = chain.reader();
            LoadPrune::decide(&reader, &idx, coins_tip)?.run(&mut idx, &reader, coins_tip);
        }
        let (p, genesis, clock) = Rig::start(cfg.params.clone(), cfg.after_genesis);
        let checked = kept && !cfg.aborts_before_init && !cfg.stops_at_init;
        if kept && cfg.stops_at_init && !cfg.no_check_block_index {
            let loaded = check_block_index(&chain, &idx, false).map_err(|e| e.what);
            assert_eq!(loaded, Ok(()), "CheckBlockIndex on the loaded tables");
        }
        let rig = Rig::launch(p, genesis, clock, chain, idx, files, cfg).expect("V starts");
        if checked {
            rig.assert_check_block_index();
        }
        Ok(rig)
    }

    /// Core's `CheckBlockIndex` on V's tables now, as V runs it (none under
    /// [`RigConfig::no_check_block_index`]).
    pub fn assert_check_block_index(&self) {
        let (send, checked) = std::sync::mpsc::channel();
        let check = ChainCommand::TestUnderV(Box::new(move |v| {
            send.send(v.check_block_index().map_err(|e| e.0)).expect("the rig waits");
            Ok(())
        }));
        self.v.send(check).expect("V runs");
        assert_eq!(checked.recv().expect("V ran it"), Ok(()));
    }

    /// Starts V on the loaded parts with the signals thread, then runs init's ABC.
    fn launch(
        p: Arc<ChainSetup>,
        genesis: Mined,
        clock: Arc<MockClock>,
        chain: HeaderChain,
        idx: NodeBlockIndex,
        files: Box<dyn BlockFiles>,
        cfg: RigConfig,
    ) -> Result<Rig, StartError> {
        let rec = Arc::new(Recorder::default());
        let signals = ValidationSignals::default();
        signals.register(rec.clone());
        if let Some(l) = cfg.listener {
            signals.register(l);
        }
        let abort = Arc::new(RecordingAbort::default());
        let shutdown = cfg.shutdown.unwrap_or_default();
        let sink: Arc<dyn AbortSink> = Arc::new(AbortThenShutdown {
            sink: cfg.abort.unwrap_or_else(|| abort.clone()),
            shutdown: shutdown.clone(),
        });
        let signals_thread = signals.start(sink.clone()).expect("start the signals thread");
        let (v, join) = start(VParts {
            params: p.clone(),
            chain,
            idx,
            checks: Box::new(CoreChecks::new(p.clone()).expect("checks")),
            files,
            read_ahead: cfg.read_ahead,
            connector: cfg.connector.unwrap_or_else(|| Box::new(NullConnector)),
            facade: cfg.facade,
            mempool: cfg.mempool.unwrap_or_else(|| Box::new(NullMempool)),
            flush: cfg.flush.unwrap_or_else(|| Box::new(NoFlush)),
            is: cfg.is.unwrap_or_else(|| Box::new(NoInstantSend)),
            ui: cfg.ui.unwrap_or_else(|| Arc::new(NoUi)),
            abort: sink,
            shutdown: cfg.node_shutdown.unwrap_or_else(|| shutdown.clone()),
            signals: signals.clone(),
            clock: clock.clone(),
            check_block_index: !cfg.no_check_block_index,
            have_pruned: false,
            stop_at_height: cfg.stop_at_height,
            reindex: cfg.reindex,
            guard: cfg.guard.unwrap_or_else(|| GuardScope::of(&p)),
        })?;
        if let Some(send) = cfg.before_init {
            send(&v);
        }
        let init = v.activate_best_chain().recv();
        assert_eq!(init != Ok(Ok(())), cfg.aborts_before_init, "init's ABC: {init:?}");
        if cfg.stops_at_init {
            assert!(v.query(|_| ()).recv().is_err(), "V stopped at init: {init:?}");
        }
        // Init's signals (genesis's `BlockChecked`) are not the tests'.
        rec.take();
        Ok(Rig {
            clock: clock.clone(),
            p,
            v,
            join: Some(join),
            signals,
            signals_thread: Some(signals_thread),
            rec,
            abort,
            shutdown,
            genesis,
            sporks: None,
            init,
        })
    }

    /// The id of `m` (it must be indexed).
    pub fn id(&self, m: &Mined) -> BlockId {
        self.v.reader().lookup(&m.hash()).expect("indexed")
    }

    pub fn ids<'a>(&self, blocks: impl IntoIterator<Item = &'a Mined>) -> Vec<BlockId> {
        blocks.into_iter().map(|m| self.id(m)).collect()
    }

    /// [`Rig::ids`] of exactly `N` blocks.
    pub fn ids_n<const N: usize>(&self, blocks: &[Mined]) -> [BlockId; N] {
        self.ids(blocks).try_into().expect("N blocks")
    }

    pub fn status(&self, m: &Mined) -> Status {
        self.v.reader().entry(self.id(m)).expect("indexed").status
    }

    /// `ProcessNewBlockHeaders`, which must take the whole batch.
    pub fn headers(&self, blocks: &[Mined]) {
        let r = self.v.process_headers(batch(blocks), None).recv().expect("V replies");
        assert!(r.stop.is_none(), "{:?}", r.stop);
        self.assert_tables();
    }

    /// No `AbortNode` so far.
    pub fn assert_no_abort(&self) {
        let messages = self.abort.messages();
        assert!(messages.is_empty(), "{messages:?}");
    }

    /// [`exact_tables`] on V's live tables.
    pub fn assert_tables(&self) {
        let exact =
            self.v.query(|q| exact_tables(q.chain, q.idx, q.have_pruned)).recv().expect("V serves");
        exact.expect("the tables match the reference");
    }

    /// `ProcessNewBlock(force_processing)`, waiting for Core's return.
    pub fn submit(&self, m: &Mined) -> BlockResult {
        self.process(m, true)
    }

    /// `ProcessNewBlock(force_processing)` of a block whose connect stops V with an `AbortNode`:
    /// V never replies, so the wait ends disconnected. `label` joins the failure message.
    pub fn submit_stopping(&self, m: &Mined, label: &str) {
        let r = self.v.process_block(m.block.clone(), true, None, true).recv();
        assert_eq!(r.map(|_| ()), Err(WaitError::Disconnected), "{label}");
    }

    /// An unrequested block (`force_processing = false`).
    pub fn submit_unrequested(&self, m: &Mined) -> BlockResult {
        self.process(m, false)
    }

    fn process(&self, m: &Mined, force: bool) -> BlockResult {
        let r = self.v.process_block(m.block.clone(), force, None, true).recv().expect("V replies");
        self.assert_tables();
        r
    }

    /// [`Rig::submit`], which must accept the block.
    pub fn accept(&self, m: &Mined) -> BlockResult {
        let r = self.submit(m);
        assert!(r.accepted && r.state.is_valid(), "{r:?}");
        r
    }

    /// `nChainTx`, `nSequenceId` of `ids`, and the candidates worst first.
    pub fn tables(&self, ids: &[BlockId]) -> (Vec<u32>, Vec<i32>, Vec<BlockId>) {
        let ids = ids.to_vec();
        self.idx(move |ix| {
            (
                ids.iter().map(|&i| ix.n_chain_tx(i)).collect(),
                ids.iter().map(|&i| ix.sequence_id(i)).collect(),
                ix.candidates().collect(),
            )
        })
    }

    /// A read of V's tables, on V.
    pub fn idx<T: Send + 'static>(
        &self,
        f: impl FnOnce(&NodeBlockIndex) -> T + Send + 'static,
    ) -> T {
        self.v.query(move |q| f(q.idx)).recv().expect("V serves the query")
    }

    /// Runs `f` on V as a class C operation and waits for it.
    pub fn on_v(&self, f: impl FnOnce(&mut V) -> Result<(), Fatal> + Send + 'static) {
        let (done, wait) = reply();
        let cmd = ChainCommand::TestUnderV(Box::new(move |v| {
            let r = f(v);
            done.send(());
            r
        }));
        self.v.send(cmd).expect("V runs");
        wait.recv().expect("V ran it");
    }

    /// Waits until the signals thread has run every queued signal.
    pub fn sync(&self) {
        self.signals.sync(&mut Blocking).expect("the signals thread runs");
    }

    /// V's thread, whose lines [`levels_on`] reads.
    pub fn v_thread(&self) -> std::thread::ThreadId {
        self.join.as_ref().expect("running").thread_id()
    }

    /// Stops V and returns its state.
    pub fn stop(&mut self) -> VExit {
        self.v.shutdown();
        let join = self.join.take().expect("running").join().expect("an unmarked joiner");
        let exit = join.expect("V does not panic");
        if exit.fatal.is_none() {
            exact_tables(&exit.chain, &exit.idx, exit.have_pruned)
                .expect("the tables match the reference");
        }
        exit
    }

    /// Stops a V whose thread panicked (CH3b BL-586 m-1): its joiner, on a thread of its own,
    /// must end within ten seconds with the panic. The panic's message.
    pub fn join_panicked(&mut self) -> String {
        self.v.shutdown();
        let join = self.join.take().expect("running");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || _ = tx.send(join.join().expect("an unmarked joiner").err()));
        let payload = (rx.recv_timeout(std::time::Duration::from_secs(10)))
            .expect("V's thread ends")
            .expect("V's thread panicked");
        crate::chain::reply::panic_message(&*payload)
    }

    /// [`Self::stop`] for a V that stopped on the failure `msg`, which the sink heard once.
    pub fn stop_on(&mut self, msg: &str) {
        assert_eq!(self.stop().fatal.map(|f| f.0).as_deref(), Some(msg));
        assert_eq!(self.abort.messages(), [msg], "one report");
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        if let Some(j) = self.join.take() {
            self.v.shutdown();
            let _ = j.join();
        }
        if let Some(t) = self.signals_thread.take() {
            let _ = t.stop();
        }
    }
}

/// `f` over V's context and a tip-path connect context of V's own chain and deployments, as V's
/// `with_connector` builds it, for tests that open an evo attempt directly.
pub(crate) fn with_tip_cx<R>(
    v: &mut V,
    f: impl FnOnce(&mut crate::chain::VContext, &crate::chain::ConnectCx<'_>) -> R,
) -> R {
    let deployments = v.deployments.view();
    let chain = std::cell::RefCell::new(&mut v.chain);
    let best_header = chain.borrow().best_header();
    let chainlocks = crate::chain::seams::HeldChainLocks::new(&chain, None);
    let cx = crate::chain::ConnectCx {
        params: &v.params,
        reader: &v.reader,
        deployments: &deployments,
        best_header,
        min_chain_work: v.reader.min_chain_work(),
        is_ibd: false,
        chainlocks: &chainlocks,
        guard: GuardScope::Live,
        origin: crate::chain::AttemptOrigin::Tip,
    };
    f(&mut v.vcx, &cx)
}

/// The first tip [`Backlog`] holds the signals thread on.
const HOLD_TIP: u32 = 900_000;

/// Holds the signals thread on [`HOLD_TIP`] until the test releases it, and records
/// `callbacks_pending()` at each C5 hook call V makes while `watch` is set.
pub(super) struct Backlog {
    signals: ValidationSignals,
    go: Mutex<Receiver<()>>,
    inside: AtomicBool,
    pub(super) watch: AtomicBool,
    pub(super) pending: Mutex<Vec<usize>>,
}

impl Backlog {
    /// Registers one on `rig`. Each send releases one hold; dropping the sender releases all.
    pub(super) fn register(rig: &Rig) -> (Arc<Backlog>, Sender<()>) {
        let (go, gate) = unbounded();
        let b = Arc::new(Backlog {
            signals: rig.signals.clone(),
            go: Mutex::new(gate),
            inside: AtomicBool::new(false),
            watch: AtomicBool::new(false),
            pending: Mutex::default(),
        });
        rig.signals.register(b.clone());
        (b, go)
    }

    /// Holds the signals thread with eleven entries pending behind it: over Core's limit of 10.
    pub(super) fn hold(&self, rig: &Rig) {
        self.inside.store(false, Ordering::SeqCst);
        for i in 0..12 {
            rig.signals.enqueue(Queued::UpdatedBlockTip {
                new: BlockId(HOLD_TIP + i),
                fork: None,
                ibd: false,
            });
        }
    }

    /// Until V has queued its barrier behind the held thread: V waits in `limit_queue`.
    pub(super) fn until_v_waits(&self) {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !(self.inside.load(Ordering::SeqCst) && self.signals.callbacks_pending() > 11) {
            assert!(Instant::now() < deadline, "V never reached the queue limit");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub(super) fn unregister(self: Arc<Self>, rig: &Rig) {
        rig.signals.unregister(&(self as Arc<dyn ValidationInterface>));
    }
}

impl ValidationInterface for Backlog {
    fn updated_block_tip(&self, new: BlockId, _: Option<BlockId>, _: bool) {
        if new.0 == HOLD_TIP {
            self.inside.store(true, Ordering::SeqCst);
            let _ = self.go.lock().expect("go").recv();
        }
    }

    fn release_point(&self, _: &mut dyn ServiceWait) -> Result<(), WaitError> {
        if self.watch.load(Ordering::SeqCst) {
            self.pending.lock().expect("pending").push(self.signals.callbacks_pending());
        }
        Ok(())
    }
}

/// [`NullConnector`], whose connect of a block named in [`Self::fail`] answers that outcome: an
/// ABC that reaches it fails.
#[derive(Clone, Default)]
pub(crate) struct FailingConnect(Arc<Mutex<HashMap<BlockHash, crate::chain::ConnectOutcome>>>);

impl FailingConnect {
    /// `block`'s connect answers `outcome` from now on.
    pub(crate) fn fail(&self, block: &Mined, outcome: crate::chain::ConnectOutcome) {
        self.0.lock().expect("fails").insert(block.hash(), outcome);
    }
}

impl BlockConnector for FailingConnect {
    fn connect_block(
        &mut self,
        cx: &crate::chain::ConnectCx<'_>,
        v: &mut crate::chain::VContext,
        target: crate::chain::ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut crate::chain::BlockStatusWriter<'_>,
    ) -> Result<crate::chain::ConnectOutcome, Fatal> {
        if let Some(outcome) = self.0.lock().expect("fails").get(&block.hash()) {
            return Ok(outcome.clone());
        }
        NullConnector.connect_block(cx, v, target, block, checked, id, st)
    }

    fn disconnect_block(
        &mut self,
        cx: &crate::chain::ConnectCx<'_>,
        v: &mut crate::chain::VContext,
        target: crate::chain::ViewTarget<'_>,
        block: &Block,
        id: BlockId,
    ) -> Result<crate::chain::DisconnectResult, Fatal> {
        NullConnector.disconnect_block(cx, v, target, block, id)
    }

    fn test_block_validity(
        &mut self,
        cx: &crate::chain::ConnectCx<'_>,
        v: &mut crate::chain::VContext,
        checks: &dyn crate::chain::ProposalChecks,
        block: &Block,
        prev: BlockId,
        pow: bool,
        merkle: bool,
    ) -> Result<crate::chain::ConnectOutcome, Fatal> {
        NullConnector.test_block_validity(cx, v, checks, block, prev, pow, merkle)
    }
}

/// The published view as an admission that wrote nothing finds it on its reply.
pub(crate) fn view_after_admission(v: &ChainHandle) -> Arc<ChainView> {
    let view = v.view_handle();
    let (done, result) = reply();
    v.send(ChainCommand::Mempool(Box::new(move |_| {
        Ok(MempoolCompletion {
            uncache: vec![],
            reply: Box::new(move || done.send(view.view())),
        })
    })))
    .expect("command");
    result.recv().expect("admission completed")
}
