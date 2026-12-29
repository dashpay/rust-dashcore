//! LK1b acceptance C (DEC-3066): dashd v24.0.6's InstantSend recordings
//! (`tests/fixtures/lk1b-dashd-v24.0.6`, its `PROVENANCE.md`) replayed on this crate's process.
//! `NodeSut` runs V, the IS store, manager and listener, the live mempool, the sporks, the txindex
//! and a mnsync per open; the network is `dashd_p2p::sim` with the node's handlers registered as
//! the node registers them: NetInstantSend and its `isman` worker, the spork handler, the
//! ChainLock handler, the transaction pool and intake, and the IS lookups. Each row compares the
//! node's messages to the peer, every `check is`, every `check rpc` and every `submitblock`
//! answer with dashd's; [`Counts`] counts what is compared and what is not run.
//!
//! Records the rig rewrites before the replay: `submitblock` becomes `vsubmitblock`, through the
//! node's `submitblock` command; `ibd` becomes `vibd`, a check of V's `initialblockdownload`
//! that then sets the sim chain's flag from V's. `bootstrap N` submits the bootstrap's first N
//! blocks through the same command. A `restart` is a clean `NodeSut` restart at the recording's
//! start time, with the next process's network built as the first's was.
//!
//! Counted in place of what dashd ran:
//! - `ibd_by_max_tip_age`: dashd reached IBD with `-minimumchainwork=` and 64 `f`s; rdashd refuses
//!   that argument, and the rig opens V with `-maxtipage` [`TIP_AGE`] instead (IS3's first open,
//!   IS3b's restart). V answers `initialblockdownload` true from that open on, as dashd did.
//!
//! `islocks_by_store` stays 0 on every row: `check is` calls `getislocks` through the command
//! table, as dashd's recording did.
//!
//! Not run, counted: the `log` records (`logs`); the block-only `getdata` dashd sent after a
//! `headers` (`block_getdata_dropped`), dropped from dashd's side as P2a's replays drop it; at IS3b's
//! `restart` checkpoint, `txs`, `mempool`, `blocks` and `bestchainlock`
//! (`restart_fields_uncompared`, as `PROVENANCE.md` says); and the `# args` options the rig does
//! not pass (`args_not_applied`: listener, logging, RPC server, wallet and thread options).

use std::collections::{HashMap, VecDeque};
use std::io::Read as _;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use dash_chain::{HeaderBatch, SporkView as _};
use dash_consensus::BlockId;
use dash_consensus::primitives::{Block, Header, decode_block};
use dash_p2p::CommandString;
use dash_p2p::policy::Throw;
use dash_p2p_core::Inventory;
use dash_primitives::BlockHeader;
use dash_types::codec::BaseCodec as _;
use dashd_chainstate::chain::{ChainViewHandle, LoadingFlags};
use dashd_locks::chainlock::ChainLockHandler;
use dashd_masternode::netfulfilled::NetFulfilledRequestManager;
use dashd_masternode::sporks::SporkHandler;
use dashd_masternode::sync::{MasternodeSync, NodeSyncNotifier};
use dashd_masternode::sync_manager::FullSyncNotifier;
use dashd_masternode::sync_net::CoreSyncNet;
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
use dashd_p2p::processing::registry::{CoreHandler, HandlerCx, NetHandler};
use dashd_p2p::processing::seams::OverlayState;
use dashd_p2p::sim::transcript::{Hooks, only_inv_type, replay, unhex};
use dashd_p2p::sim::{SIM_START, Sim};
use dashd_p2p::{ProcessorOptions, Registry, Seams};
use dashd_rpc::server::RpcServer;
use serde_json::{Value, json};

use super::*;
use crate::instantsend::{NodeChainLocks, node_faults};
use crate::locks::signers::NodeTxSource;
use crate::locks::{NodeClChain, NodeClVerify, SharedHandler};
use crate::mnsync::SyncListener;
use crate::p2p::net_instantsend::{IsNetParts, IsPeerReads, IsWorker, NetIsHandler};
use crate::p2p::txpool::{NodeTxIntake, NodeTxPool};
use crate::rpc::{ChainSlot, SyncSlot, command_table};

const DIR: &str = "tests/fixtures/lk1b-dashd-v24.0.6";

/// V's `-maxtipage` where dashd ran with `-minimumchainwork=` and 64 `f`s: every tip up to an hour
/// ahead of the clock is older than it.
// Core: validation.cpp v24.0.6:2012-2017
const TIP_AGE: i64 = -3600;

/// The `# args` the rig passes as dashd had them, besides the bootstrap's chain arguments.
const APPLIED: [&str; 3] = ["-regtest", "-printtoconsole=0", "-txindex=1"];

/// How long a delivered `isdlock` may take to be stored or parked: the recorder's wait.
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// `bootstrap.json.gz`: the source's blocks 1-239 and the rows' transactions and hashes.
struct Bootstrap {
    blocks: Vec<String>,
    rows: Value,
    args: Vec<String>,
}

fn bootstrap() -> Bootstrap {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(DIR).join("bootstrap.json.gz");
    let mut text = String::new();
    let file = std::fs::File::open(path).expect("the bootstrap");
    flate2::read::GzDecoder::new(file).read_to_string(&mut text).expect("gzip");
    let raw: Value = serde_json::from_str(&text).expect("the bootstrap's JSON");
    let strings = |v: &Value| -> Vec<String> {
        v.as_array().expect("an array").iter().map(|s| s.as_str().unwrap().to_owned()).collect()
    };
    Bootstrap {
        blocks: strings(&raw["blocks"]),
        args: strings(&raw["source"]["args"]),
        rows: raw["rows"].clone(),
    }
}

fn block(hex: &str) -> Arc<Block> {
    Arc::new(decode_block(&mut &unhex(hex)[..]).expect("a block").into_value())
}

/// What each row compared and what it did not run.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    /// `submitblock` answers: the bootstrap's blocks (each `null`) and the row's block.
    verdicts: usize,
    /// `check rpc` of `getblock`.
    lookups: usize,
    /// `check rpc` of `spork show` and of `mnsync next`.
    rpc: usize,
    /// `ibd` records.
    ibd: usize,
    check_is: usize,
    /// dashd's messages to the peer, compared with the node's.
    outbound: usize,
    logs: usize,
    block_getdata_dropped: usize,
    restart_fields_uncompared: usize,
    ibd_by_max_tip_age: usize,
    islocks_by_store: usize,
    args_not_applied: usize,
}

/// The open's mnsync's `NodeSyncNotifierImpl`, over the network the rig builds after the load.
struct Notifier {
    net: Arc<OnceLock<Arc<CoreSyncNet>>>,
    fulfilled: Arc<NetFulfilledRequestManager>,
}

impl NodeSyncNotifier for Notifier {
    fn sync_reset(&self) {}

    fn sync_finished(&self) {
        let net = Arc::clone(self.net.get().expect("the open's network"));
        let fulfilled = Arc::clone(&self.fulfilled);
        FullSyncNotifier {
            net,
            netfulfilled: fulfilled,
        }
        .sync_finished();
    }
}

type Made = Arc<Mutex<Option<(Arc<MasternodeSync>, Arc<OnceLock<Arc<CoreSyncNet>>>)>>>;

/// NetInstantSend's handler, registered before the sim's processor exists and bound after.
#[derive(Clone, Default)]
struct LateIs(Arc<Mutex<Option<NetIsHandler>>>);

impl LateIs {
    fn bound(&self) -> std::sync::MutexGuard<'_, Option<NetIsHandler>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl NetHandler for LateIs {
    fn commands(&self) -> &'static [CommandString] {
        &[CommandString::ISDLOCK]
    }

    fn core_handler(&self) -> Option<CoreHandler> {
        Some(CoreHandler::NetInstantSend)
    }

    fn process_message(
        &mut self,
        cx: &mut HandlerCx<'_>,
        cmd: &CommandString,
        payload: &[u8],
    ) -> Result<(), Throw> {
        self.bound().as_mut().expect("bound").process_message(cx, cmd, payload)
    }

    fn try_already_have(&self, inv: &Inventory) -> Result<bool, Throw> {
        self.bound().as_ref().expect("bound").try_already_have(inv)
    }
}

/// `AlreadyHave`'s manager state as rdashd's `NodeOverlay` answers it, with no governance: no
/// governance object is announced in these rows.
struct Overlay {
    sporks: Arc<SporkManager>,
    loading: Arc<LoadingFlags>,
}

impl OverlayState for Overlay {
    fn governance_ready(&self) -> bool {
        false
    }

    fn instantsend_enabled(&self) -> bool {
        !self.loading.any() && self.sporks.instantsend_enabled()
    }
}

/// V's tip signals since the last announce, registered last on V's signals.
#[derive(Default)]
struct Seen(Mutex<Vec<(BlockId, Option<BlockId>, bool)>>);

impl Seen {
    fn take(&self) -> Vec<(BlockId, Option<BlockId>, bool)> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl ValidationInterface for Seen {
    fn updated_block_tip(&self, new: BlockId, fork: Option<BlockId>, ibd: bool) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push((new, fork, ibd));
    }
}

/// The open process's parts the replay reaches.
struct Process {
    table: Arc<RpcServer>,
    slots: (Arc<ChainSlot>, Arc<SyncSlot>),
    seen: Arc<Seen>,
    view: ChainViewHandle,
    worker: IsWorker,
}

impl Process {
    fn stop(self) {
        self.table.interrupt();
        self.slots.0.detach();
        self.slots.1.detach();
        drop(self.worker);
    }
}

/// The row's transactions and blocks, from the bootstrap's row.
struct Row {
    txids: [String; 2],
    blocks: [String; 2],
}

struct Replayer {
    name: &'static str,
    sut: NodeSut,
    made: Made,
    process: Option<Process>,
    row: Row,
    boot: Bootstrap,
    /// Every block given to V, by hash.
    blocks: HashMap<BlockHash, Arc<Block>>,
    /// Each segment's input, in order: [`Hooks::settled`] takes them in turn.
    segments: VecDeque<String>,
    /// The last `mnsync next` or `vsubmitblock` call, its method, params and answer, for its
    /// `check rpc`.
    answered: Option<(String, Value, Result<Value, Value>)>,
    /// The IS manager's stored and parked locks at the last quiet wait.
    locks: usize,
    counts: Counts,
}

impl Replayer {
    fn process(&self) -> &Process {
        self.process.as_ref().expect("a process")
    }

    /// One command through the open process's command table: its result, or its error object.
    fn call(&self, method: &str, params: Value) -> Result<Value, Value> {
        let request = dashd_rpc::request::JsonRpcRequest {
            method: method.into(),
            params: dashd_rpc::UniValue::read(params.to_string().as_bytes()).expect("JSON"),
            ..Default::default()
        };
        let parse = |s: String| serde_json::from_str(&s).expect("the command's JSON");
        (self.process().table.execute(&request))
            .map(|v| parse(v.write()))
            .map_err(|e| parse(e.to_object().write()))
    }

    /// The open process's indexes, network, listeners and commands, as the node's init builds
    /// them after the load; the sim's chain holds V's active chain.
    fn attach(&mut self) -> Sim {
        let sut = &mut self.sut;
        assert!(sut.down().is_none(), "{}: {:?}", self.name, sut.down());
        let (_, sizes) = crate::init::caches::cache_sizes(&sut.args, &sut.interaction.net)
            .expect("the cache sizes");
        let driver = crate::indexes::driver_config(&MemoryTuning);
        let txindex =
            (sut.steps.register_indexes(&sut.args, &sizes, false, driver, Default::default()))
                .expect("the indexes register")
                .txindex;
        sut.steps.start_indexes().expect("the indexes start");
        let (sync, net_cell) = self.made.lock().unwrap().take().expect("made at the load");
        let sut = &self.sut;
        let chain = sut.steps.chain().expect("V runs");
        let v = chain.handle().clone();
        let sporks = Arc::clone(sut.steps.sporks().expect("loaded"));
        let is = sut.steps.instantsend().expect("attached").clone();
        let mempool = Arc::clone(sut.steps.mempool().expect("the live pool"));
        let params = Arc::new(sut.params.chain.clone());
        let latch = sut.steps.latch().expect("loaded");
        let abort = Arc::clone(sut.steps.abort());
        let net = IsNetParts {
            is: is.clone(),
            params: Arc::clone(&params),
            chain: v.clone(),
            chainlocks: Arc::new(NodeChainLocks {
                view: v.view_handle(),
                sporks: Arc::clone(&sporks),
            }),
            txs: Arc::new(NodeTxSource {
                mempool: Some(mempool.handle()),
                txindex: txindex.clone(),
            }),
            mempool: Some(Arc::clone(mempool.pool()) as _),
            masternode: false,
            reads: IsPeerReads::new(
                node_faults(latch.clone(), Arc::clone(&abort) as _),
                is.kept.clone(),
            ),
            signals: chain.signals().clone(),
        };
        let enabled = Arc::clone(&sporks);
        let chainlocks = SharedHandler::new(ChainLockHandler::new(
            NodeClChain::new(v.clone(), Arc::clone(chain.abort())),
            NodeClVerify::new(Arc::clone(&params), v.clone()),
            Arc::clone(sut.clock()) as _,
            move || enabled.chainlocks_enabled(),
        ));
        let late = LateIs::default();
        let mut registry = Registry::new();
        registry.register(Box::new(SporkHandler::new(Arc::clone(&sporks))));
        registry.register(Box::new(late.clone()));
        let seams = Seams {
            chainlocks: Box::new(chainlocks),
            overlay: Arc::new(Overlay {
                sporks: Arc::clone(&sporks),
                loading: Arc::clone(v.loading()),
            }),
            islocks: Arc::new(net.peer_lookup()),
            txpool: Arc::new(NodeTxPool::new(mempool.handle())),
            tx_intake: Box::new(NodeTxIntake(mempool.handle(), Some(net.tx_removal()))),
            ..Seams::default()
        };
        let id = local_identity(&params, &IdentityOptions::new()).expect("an identity");
        let opts = ProcessorOptions::default();
        let sim = Sim::with(Arc::clone(&params), id, opts, registry, seams, |_| {});
        let (handler, mut worker) = net.build(&sim.shared);
        assert_eq!(handler.commands(), late.commands());
        *late.bound() = Some(handler);
        worker.start(latch, abort as _).expect("isman starts");
        let core_net = Arc::new(CoreSyncNet::new(Arc::clone(&sim.core), false));
        assert!(net_cell.set(core_net).is_ok(), "one network per open");
        let seen = Arc::new(Seen::default());
        chain.signals().register(Arc::new(SyncListener::new(Arc::clone(&sync), v.view_handle())));
        chain.signals().register(Arc::clone(&seen) as _);
        let slot = Arc::new(ChainSlot::default());
        slot.set_prune(sut.interaction.flags.prune);
        slot.attach(&v, chain.signals(), sut.steps.block_files().cloned(), None, None);
        slot.attach_instantsend(Arc::clone(&is.manager));
        slot.attach_mempool(Arc::clone(&mempool));
        slot.attach_indexes(txindex, None, sut.steps.indexes().cloned());
        let sync_slot = Arc::new(SyncSlot::default());
        sync_slot.attach(&sync);
        sync_slot.attach_sporks(&sporks);
        let table = command_table(
            &params,
            &Arc::new(crate::logging::Logger::new()),
            &sut.shutdown,
            sut.clock(),
            (true, &crate::scheduler::Scheduler::new()),
            &slot,
            &Arc::default(),
            &sync_slot,
            &Arc::default(),
            Default::default(),
            sut.net_dir().expect("the network datadir"),
        );
        table.start();
        table.set_warmup_finished();
        self.process = Some(Process {
            table,
            slots: (slot, sync_slot),
            seen,
            view: v.view_handle(),
            worker,
        });
        let best = self.call("getbestblockhash", json!([])).expect("the tip");
        let best: BlockHash = best.as_str().unwrap().parse().expect("a hash");
        if sim.chain.by_hash(&best).is_none() {
            let tip = self.sim_store(&sim, best);
            sim.chain.set_tip(tip);
        }
        sim
    }

    /// The sim's entry for V's block `hash`, storing it and the ancestors the sim lacks.
    fn sim_store(&self, sim: &Sim, hash: BlockHash) -> BlockId {
        let mut path = Vec::new();
        let mut at = hash;
        while path.is_empty() || sim.chain.by_hash(&at).is_none() {
            let b = &self.blocks[&at];
            path.push(Arc::clone(b));
            at = b.header().prev_hash();
        }
        path.reverse();
        sim.chain.store_blocks(&path);
        sim.chain.by_hash(&hash).expect("stored").id
    }

    /// Each tip signal V sent since the last call, through the sim's `UpdatedBlockTip`.
    fn announce(&self, sim: &mut Sim) {
        let p = self.process();
        for (new, fork, ibd) in p.seen.take() {
            let hash = |id: BlockId| p.view.entry(id).expect("an entry").hash;
            let new = self.sim_store(sim, hash(new));
            let fork = fork.map(|f| sim.chain.by_hash(&hash(f)).expect("the fork").id);
            sim.chain.set_tip(new);
            let hashes = sim.chain.new_blocks(new, fork);
            sim.shared.updated_block_tip(&sim.core, &hashes, ibd);
            assert!((0..50).any(|_| !sim.pass()), "{}: the loop settles", self.name);
        }
    }

    fn stored_and_parked(&self) -> usize {
        let is = self.sut.steps.instantsend().expect("attached");
        let counts = is.manager.counts().expect("the IS store reads");
        counts.verified + counts.awaiting_tx
    }

    /// Waits until a delivered lock is stored or parked and no lock waits for verification; a
    /// lock neither stored nor parked within [`LOCK_WAIT`] fails the row. Then waits for the end
    /// of the worker's tick, which resolves the lock's conflicts after it has stored or parked it.
    fn lock_settled(&mut self) {
        let is = self.sut.steps.instantsend().expect("attached");
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            let counts = is.manager.counts().expect("the IS store reads");
            if counts.unverified == 0 && counts.verified + counts.awaiting_tx > self.locks {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{}: the isdlock was neither stored nor parked: {counts:?}, {} before",
                self.name,
                self.locks
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let latch = self.sut.steps.latch().expect("loaded");
        let abort = Arc::clone(self.sut.steps.abort());
        let worker = &mut self.process.as_mut().expect("a process").worker;
        worker.stop();
        worker.start(latch, abort as _).expect("isman starts");
    }

    /// A delivered `headers` reaches V as it reaches dashd's chainstate.
    // Core: net_processing.cpp v24.0.6:5340-5352
    fn v_headers(&self, payload: &[u8]) {
        let mut r = payload;
        let n = dash_consensus::primitives::read_compact_size(&mut r, true).expect("a count");
        let headers: Vec<Header> = (0..n)
            .map(|_| {
                let h = BlockHeader::decode(&mut r).expect("a header");
                let _txs = dash_consensus::primitives::read_compact_size(&mut r, true);
                Header::new(h)
            })
            .collect();
        let batch = HeaderBatch {
            hashes: headers.iter().map(Header::hash).collect(),
            headers,
        };
        let v = self.sut.chain().expect("V runs");
        let done = v.process_headers(batch, None).recv().expect("V");
        assert!(done.stop.is_none(), "{}: {:?}", self.name, done.stop);
    }

    fn bootstrap(&mut self, sim: &Sim, n: usize) {
        for raw in &self.boot.blocks[..n] {
            let b = block(raw);
            self.blocks.insert(b.hash(), b);
            let answer = self.call("submitblock", json!([raw]));
            assert_eq!(answer, Ok(Value::Null), "{}: bootstrap block {raw:.160}", self.name);
            self.counts.verdicts += 1;
        }
        assert!(self.sut.settle().is_some(), "{}: V settles", self.name);
        self.process().seen.take();
        let tip = block(&self.boot.blocks[n - 1]).hash();
        let tip = self.sim_store(sim, tip);
        sim.chain.set_tip(tip);
    }

    /// `restart -minimumchainwork=` and 64 `f`s: a clean stop, then V opened at the recording's
    /// start time with [`TIP_AGE`], and the next process's network.
    fn restart(&mut self, sim: &mut Sim, f: &[&str]) {
        assert!(unreachable_work(f[1]), "{}: restart {}", self.name, f[1]);
        assert!(f[2..].iter().all(|a| a.is_empty()), "{}: one argument", self.name);
        self.counts.ibd_by_max_tip_age += 1;
        self.process.take().expect("a process").stop();
        self.sut.teardown(Teardown::Clean);
        self.sut.clock().set_mocktime(SIM_START);
        self.sut.signed_max_tip_age = Some(TIP_AGE);
        self.sut.open();
        *sim = self.attach();
    }

    /// Calls `method` for an input whose answer the next `check rpc` compares.
    fn answer(&mut self, method: &str, params: Value) {
        assert!(self.answered.is_none(), "{}: {method}: an answer left unchecked", self.name);
        let result = self.call(method, params.clone());
        self.answered = Some((method.to_owned(), params, result));
    }

    /// The `check is` observation, field by field as `PROVENANCE.md` defines it.
    fn checkpoint(&self) -> Value {
        let or_error = |r: Result<Value, Value>, f: &dyn Fn(Value) -> Value| match r {
            Ok(v) => f(v),
            Err(e) => json!({ "error": e }),
        };
        let mut txs = serde_json::Map::new();
        for txid in &self.row.txids {
            let r = self.call("getrawtransaction", json!([txid, true]));
            let fields = |v: Value| json!({"instantlock": v["instantlock"], "instantlock_internal": v["instantlock_internal"]});
            txs.insert(txid.clone(), or_error(r, &fields));
        }
        let mut blocks = serde_json::Map::new();
        for hash in &self.row.blocks {
            let r = self.call("getblock", json!([hash, 1]));
            blocks.insert(hash.clone(), or_error(r, &|v| json!({"chainlock": v["chainlock"]})));
        }
        let info = self.call("getblockchaininfo", json!([])).expect("getblockchaininfo");
        let mut mempool = self.call("getrawmempool", json!([])).expect("getrawmempool");
        mempool.as_array_mut().expect("txids").sort_by_key(|t| t.as_str().unwrap().to_owned());
        json!({
            "txs": txs,
            "islocks": self.call("getislocks", json!([self.row.txids])).expect("getislocks"),
            "blocks": blocks,
            "best": {"hash": info["bestblockhash"], "height": info["blocks"]},
            "ibd": info["initialblockdownload"],
            "tips": self.call("getchaintips", json!([])).expect("getchaintips"),
            "mempool": mempool,
            "bestchainlock": or_error(self.call("getbestchainlock", json!([])), &|v| v),
        })
    }

    fn check_is(&mut self, want: &Value) {
        let label = want["label"].as_str().expect("a label");
        let keys: Vec<&String> = want.as_object().expect("an object").keys().collect();
        let all = [
            "best",
            "bestchainlock",
            "blocks",
            "ibd",
            "islocks",
            "label",
            "mempool",
            "tips",
            "txs",
        ];
        assert_eq!(keys, all, "{}: check is {label}: the recorded keys", self.name);
        let compared: &[&str] = if label == "restart" {
            self.counts.restart_fields_uncompared += 4;
            &["ibd", "islocks", "best", "tips"]
        } else {
            &all[..]
        };
        let got = self.checkpoint();
        for key in compared.iter().filter(|k| **k != "label") {
            assert!(
                got[key] == want[key],
                "{}: check is {label}: {key}\ndashd:  {}\nrdashd: {}",
                self.name,
                want[key],
                got[key]
            );
        }
        self.counts.check_is += 1;
    }

    fn check_rpc(&mut self, want: &Value) {
        let method = want["method"].as_str().expect("a method");
        let (method, params, got) = match method {
            "spork" | "getblock" => {
                let counted = if method == "spork" {
                    &mut self.counts.rpc
                } else {
                    &mut self.counts.lookups
                };
                *counted += 1;
                let params = want["params"].clone();
                (method.to_owned(), params.clone(), self.call(method, params))
            }
            "mnsync" | "submitblock" => {
                let counted = if method == "mnsync" {
                    &mut self.counts.rpc
                } else {
                    &mut self.counts.verdicts
                };
                *counted += 1;
                self.answered.take().expect("answered at its input")
            }
            other => panic!("{}: check rpc {other}", self.name),
        };
        let got = match got {
            Ok(result) => json!({"method": method, "params": params, "result": result}),
            Err(error) => json!({"method": method, "params": params, "error": error}),
        };
        assert!(&got == want, "{}: check rpc {method}\ndashd:  {want}\nrdashd: {got}", self.name);
    }
}

/// Whether `arg` is `-minimumchainwork=` followed by 64 `f`s, the work dashd's IBD rows name.
fn unreachable_work(arg: &str) -> bool {
    let work = arg.strip_prefix("-minimumchainwork=");
    work.is_some_and(|w| w.len() == 64 && w.bytes().all(|b| b == b'f'))
}

impl Hooks for Replayer {
    fn input(&mut self, sim: &mut Sim, f: &[&str]) -> bool {
        match f[0] {
            "bootstrap" => self.bootstrap(sim, f[1].parse().expect("a count")),
            "vsubmitblock" => {
                let b = block(f[1]);
                self.blocks.insert(b.hash(), b);
                self.answer("submitblock", json!([f[1]]));
            }
            "mnsync" => {
                assert!(self.sut.sync_signals(), "{}: V's signals", self.name);
                self.answer("mnsync", json!([f[1]]));
            }
            "restart" => self.restart(sim, f),
            _ => return false,
        }
        true
    }

    fn check(&mut self, sim: &Sim, f: &[&str]) -> bool {
        match f[0] {
            "log" => self.counts.logs += 1,
            "vibd" => {
                let info = self.call("getblockchaininfo", json!([])).expect("getblockchaininfo");
                let ibd = info["initialblockdownload"].as_bool().expect("a flag");
                assert!(matches!(f[1], "0" | "1"), "{}: ibd {}", self.name, f[1]);
                assert_eq!(ibd, f[1] == "1", "{}: ibd {}: initialblockdownload", self.name, f[1]);
                sim.chain.set_ibd(ibd);
                self.counts.ibd += 1;
            }
            "check" => {
                let want: Value = serde_json::from_str(&f[2..].join(" ")).expect("a JSON check");
                match f[1] {
                    "is" => self.check_is(&want),
                    "rpc" => self.check_rpc(&want),
                    other => panic!("{}: check {other}", self.name),
                }
            }
            _ => return false,
        }
        true
    }

    /// The quiet wait: the node's clock at the sim's, a delivered `headers` given to V and a
    /// delivered lock stored or parked, V quiet with its signals run, then V's tip signals sent
    /// to the sim's peers.
    fn settled(&mut self, sim: &mut Sim) {
        let input = self.segments.pop_front().expect("a segment per input");
        let f: Vec<&str> = input.split(' ').collect();
        self.sut.clock().set_mocktime(sim.clock.node_now().secs());
        if f[0] == ">" && f[2] == "headers" {
            self.v_headers(&unhex(f[3]));
        }
        if f[0] == ">" && f[2] == "isdlock" {
            self.lock_settled();
        }
        assert!(self.sut.settle().is_some(), "{}: V settles", self.name);
        self.announce(sim);
        self.locks = self.stored_and_parked();
        assert!(self.sut.latched().is_none(), "{}: {:?}", self.name, self.sut.latched());
    }
}

/// The fixture with the rig's records, and each segment's input in order.
fn script(text: &str) -> (String, VecDeque<String>) {
    let mut out = String::new();
    let mut segments = VecDeque::new();
    for line in text.lines() {
        let line = match line.split_once(' ') {
            Some(("submitblock", hex)) => format!("vsubmitblock {hex}"),
            Some(("ibd", flag)) => format!("vibd {flag}"),
            _ => line.to_owned(),
        };
        let first = line.split(' ').next().unwrap_or_default();
        let opens =
            !matches!(first, "" | "#" | "mocktime" | "chain" | "<" | "check" | "log" | "vibd");
        if opens {
            segments.push_back(line.clone());
        }
        out.push_str(&line);
        out.push('\n');
    }
    (out, segments)
}

/// Replays row `name` on bootstrap row `row` and returns what it counted.
fn run(name: &'static str, row: &str) -> Counts {
    let counts = replayed(name, row, &fixture(name));
    println!("{name}: {counts:?}");
    counts
}

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(DIR).join(format!("{name}.txt"));
    std::fs::read_to_string(path).expect("the fixture")
}

/// Replays `text`, row `name` or a control's copy of it, on bootstrap row `row`.
fn replayed(name: &'static str, row: &str, text: &str) -> Counts {
    let boot = bootstrap();
    let fields = &boot.rows[row];
    let s = |k: &str| fields[k].as_str().expect("a row field").to_owned();
    let row = Row {
        txids: [s("locked_txid"), s("rival_txid")],
        blocks: [s("parent_hash"), s("block_hash")],
    };
    let mut argv: Vec<String> = APPLIED.map(str::to_owned).to_vec();
    argv.extend(boot.args.iter().cloned());
    let header = text.lines().find_map(|l| l.strip_prefix("# args: ")).expect("the arguments");
    let recorded: Vec<&str> = header.split(' ').collect();
    for arg in &argv {
        assert!(recorded.contains(&arg.as_str()), "{name}: dashd ran without {arg}");
    }
    let mut counts = Counts::default();
    for arg in recorded {
        let substituted = ["-mocktime=", "-minimumchainwork="].iter().any(|p| arg.starts_with(p));
        if !argv.iter().any(|a| a == arg) && !substituted {
            counts.args_not_applied += 1;
        }
    }
    for record in text.lines().filter_map(|l| l.strip_prefix("< ")) {
        let f: Vec<&str> = record.split(' ').collect();
        assert!(!matches!(f[1], "mempool" | "govsync"), "{name}: dashd sent {}", f[1]);
        if f[1] == "getdata" && only_inv_type(&unhex(f[2]), 2) {
            counts.block_getdata_dropped += 1;
        } else {
            counts.outbound += 1;
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let coins = Arc::new(MemoryEngine::new(&CHAINSTATE_SCHEMA));
    let mut sut = NodeSut::unopened(dir.path(), &argv, SIM_START, ui(), coins).expect("arguments");
    sut.harness.live_mempool = true;
    let made = Made::default();
    let (clock, slot) = (Arc::clone(sut.clock()), Arc::clone(&made));
    sut.sync_rig = Some(Arc::new(move |fulfilled| {
        let net = Arc::default();
        let notifier = Notifier {
            net: Arc::clone(&net),
            fulfilled: Arc::clone(fulfilled),
        };
        let sync = Arc::new(MasternodeSync::new(Arc::clone(&clock) as _, Box::new(notifier)));
        *slot.lock().unwrap() = Some((Arc::clone(&sync), net));
        sync
    }));
    let work: Vec<&str> =
        header.split(' ').filter(|a| a.starts_with("-minimumchainwork=")).collect();
    assert!(work.iter().all(|a| unreachable_work(a)), "{name}: {work:?}");
    if !work.is_empty() {
        sut.signed_max_tip_age = Some(TIP_AGE);
        counts.ibd_by_max_tip_age += 1;
    }
    sut.open();
    let (script, segments) = script(text);
    let mut r = Replayer {
        name,
        sut,
        made,
        process: None,
        row,
        boot,
        blocks: HashMap::new(),
        segments,
        answered: None,
        locks: 0,
        counts,
    };
    let sim = r.attach();
    replay(name, &script, sim, &mut r);
    assert!(r.segments.is_empty(), "{name}: every segment settled");
    assert!(r.answered.is_none(), "{name}: every answer checked");
    r.process.take().expect("a process").stop();
    r.sut.teardown(Teardown::Clean);
    assert!(r.sut.down().is_none(), "{name}: {:?}", r.sut.down());
    drop(dir);
    r.counts
}

/// The counts every row shares: the bootstrap's 237 blocks, the row block's verdict and lookup,
/// `spork show` and two `mnsync next`, one `ibd`, and the 17 `# args` options not passed.
fn counts(check_is: usize, outbound: usize, logs: usize) -> Counts {
    Counts {
        verdicts: 238,
        lookups: 1,
        rpc: 3,
        ibd: 1,
        check_is,
        outbound,
        logs,
        args_not_applied: 17,
        ..Counts::default()
    }
}

/// IS1: dashd answered `conflict-tx-lock` for the block with the rival of a stored lock, kept the
/// lock and the old tip; rdashd answers the same.
#[test]
fn is1_conflict_refused() {
    assert_eq!(run("IS1", "conflict"), counts(4, 12, 5));
}

/// IS2: dashd connected the ChainLocked conflicting block and removed the lock; rdashd answers the
/// same.
#[test]
fn is2_chainlocked_block_removes_the_lock() {
    let want = Counts {
        block_getdata_dropped: 1,
        ..counts(6, 13, 6)
    };
    assert_eq!(run("IS2", "conflict"), want);
}

/// IS3: dashd in IBD dropped the relayed transaction, did not request the lock, stored no lock and
/// connected the block; rdashd answers the same.
#[test]
fn is3_in_ibd_no_lock_is_stored_and_the_block_connects() {
    let want = Counts {
        ibd_by_max_tip_age: 1,
        ..counts(4, 11, 2)
    };
    assert_eq!(run("IS3", "conflict"), want);
}

/// IS3b: dashd, restarted into IBD with a stored lock, connected the conflicting block and kept
/// the lock; rdashd answers the same.
#[test]
fn is3b_in_ibd_the_conflicting_block_connects_and_the_lock_stays() {
    let want = Counts {
        rpc: 4,
        ibd: 2,
        restart_fields_uncompared: 4,
        ibd_by_max_tip_age: 1,
        ..counts(5, 12, 2)
    };
    assert_eq!(run("IS3b", "conflict"), want);
}

/// IS4: dashd removed the lock for the ChainLocked conflicting block, then answered
/// `bad-cb-payee`; rdashd answers the same.
#[test]
fn is4_lock_removed_before_payee() {
    let want = Counts {
        verdicts: 240,
        block_getdata_dropped: 1,
        ..counts(6, 13, 9)
    };
    assert_eq!(run("IS4", "payee"), want);
}

/// Replays `name` with dashd's first `from` changed to `to`, which the replay must refuse.
fn control(name: &'static str, row: &str, from: &str, to: &str) {
    let text = fixture(name);
    assert!(text.contains(from), "{name}: {from}");
    replayed(name, row, &text.replacen(from, to, 1));
}

/// A control: IS1 with one byte of dashd's first spork `inv` changed fails at the outbound
/// comparison.
#[test]
#[should_panic(expected = "assertion `left == right` failed: IS1:19 `> 1 spork \
                2027000000000000000000001cf15365000000004120ce687b`: peer 1")]
fn control_a_changed_message_fails() {
    control("IS1", "conflict", "< 1 inv 0106000000c1", "< 1 inv 0106000000c2");
}

/// A control: IS1 with dashd's `submitblock` answer changed to `null` fails at its `check rpc`.
#[test]
#[should_panic(expected = "IS1: check rpc submitblock")]
fn control_a_changed_verdict_fails() {
    let from = r#""result":"conflict-tx-lock""#;
    control("IS1", "conflict", from, r#""result":null"#);
}

/// A control: IS2 with dashd's first `instantlock_internal: true` changed to false fails at a
/// `check is`.
#[test]
#[should_panic(expected = "IS2: check is isdlock: txs")]
fn control_a_changed_lock_flag_fails() {
    let from = r#""instantlock_internal":true"#;
    control("IS2", "conflict", from, r#""instantlock_internal":false"#);
}

/// A control: IS1 with one byte of dashd's first `getislocks` `hex` changed fails at a `check is`.
#[test]
#[should_panic(expected = "IS1: check is isdlock: islocks")]
fn control_a_changed_lock_encoding_fails() {
    control("IS1", "conflict", r#""hex":"0101fd74c626"#, r#""hex":"0102fd74c626"#);
}
