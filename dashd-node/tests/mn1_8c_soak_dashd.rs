//! A peered regtest differential: rdashd and dashd take turns mining, and answer alike at every
//! block. The first 42 recorded blocks fund the signed ProTx stream.
//!
//! `long_soak` is the long run (M5 exit 4), read from the environment: `MN1_8C_BLOCKS` is how many
//! blocks to mine in all, and with `MN1_8C_RUN_DIR` a run goes on from the chain that a stopped
//! one left there. Build it with `--release` and `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true`,
//! without which the test features don't compile. The proof is the closing line that says COMPLETE:
//! a run that `MN1_8C_WALL_SECONDS` stopped passes too, and says STOPPED.
mod v24;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use dash_args::ArgsManager;
use dash_consensus::header::HeaderParams;
use dash_consensus::params::Superblocks;
use dash_consensus::payments::PaymentParams;
use dash_consensus::pow::PowParams;
use dash_consensus::primitives::{
    Block, BlockHeader, Header, OutPoint, Transaction, Tx, TxHash, TxIn, TxOut, TxRef, TxType,
    core_serialize, decode_tx_exact,
};
use dash_p2p::rng::FastRandom;
use dash_types::Numeric as _;
use dashd_mining::{Grind, grind};
use dashd_node::Node;
use dashd_node::init::{init_config, setup_server_args};
use dashd_node::logging::{CoreSubscriber, Logger};
use dashd_node::ui::Ui;
use serde_json::{Value, json};
use v24::{Dashd, T0, hex, rpc_reply, unhex};

const RECORDING: &str = include_str!("../../dashd-chainstate/tests/data/ch7a5/blocks.txt");
const BOOT: u32 = 200;
/// The fixture's spend of masternode 49154940…'s collateral, at its height 201.
const COLLATERAL_SPEND: &str = "1db54975bdbdd72f6a1eaf86d1cda4b8ef7262a036307c0ae107e14b84b8accf";
const SPENT_MASTERNODE: &str = "49154940e1901ad4bb0e5e0d3161875755be90b099037717e0c941c5431b323b";
/// The round that mines [`COLLATERAL_SPEND`].
const SPENT_ROUND: u32 = 6;
/// The signature script of [`spend`]: the push of a redeem script that is `OP_TRUE`.
const OP_TRUE: &str = "0151";
const COMMON: &[&str] = &[
    "-dip3params=48:48",
    "-testactivationheight=dip0024@1000",
    "-testactivationheight=v20@100",
    "-testactivationheight=mn_rr@100",
    "-budgetparams=240:200:220",
    "-whitelist=127.0.0.1",
    "-txindex=1",
    "-coinstatsindex=1",
    "-persistmempool=0",
];

struct Pair {
    node: Node,
    core: Dashd,
    port: u16,
    pow: PowParams,
    wait: Duration,
    superblocks: Superblocks,
    /// The mock time of the round being mined, for a run that goes on from here.
    clock: PathBuf,
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.node.interrupt();
        self.node.shutdown();
        logger().disconnect_test_logger();
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Side {
    Rust,
    Core,
}

impl Side {
    fn other(self) -> Side {
        match self {
            Side::Rust => Side::Core,
            Side::Core => Side::Rust,
        }
    }
}

impl Pair {
    /// The pair in `dir` and the height it is at: a new pair at [`BOOT`], or the one an earlier
    /// run left, however it stopped.
    fn start(binary: &Path, dir: &Path, fixture: &[Arc<Block>], wait: Duration) -> (Self, u32) {
        let data = dir.join("rdashd");
        let clock = dir.join("clock");
        let fresh = !dir.join("dashd").exists();
        let time = if fresh {
            T0
        } else {
            end_left_over(&dir.join("dashd"));
            std::fs::read_to_string(&clock)
                .unwrap_or_else(|e| {
                    panic!("{}: stopped before its first round: {e}", dir.display())
                })
                .parse()
                .unwrap()
        };
        let mut core_args = COMMON.to_vec();
        core_args.push("-disablewallet");
        let core = Dashd::start_listening(binary, &dir.join("dashd"), time, &core_args);
        if fresh {
            for b in &fixture[..42] {
                assert_eq!(
                    core.call("submitblock", json!([hex(&core_serialize(&**b))])),
                    Value::Null
                );
            }
            let address = core.call("decodescript", json!(["51"]))["p2sh"].clone();
            core.call("generatetoaddress", json!([BOOT - 42, address]));
            std::fs::create_dir(&data).unwrap();
        }
        let port = node_test_ports::free_port();
        let mut argv = vec![
            "rdashd".into(),
            "-regtest".into(),
            format!("-datadir={}", data.display()),
            "-printtoconsole=0".into(),
            "-server=1".into(),
            format!("-rpcport={port}"),
            "-rpcuser=mn0".into(),
            "-rpcpassword=mn0".into(),
            "-listen=0".into(),
            format!("-connect=127.0.0.1:{}", core.p2p_port()),
            format!("-mocktime={time}"),
            format!("-statedigestlog={}", dir.join("state.jsonl").display()),
            "-storageprofile=production".into(),
        ];
        argv.extend(COMMON.iter().map(|s| s.to_string()));
        if fresh {
            let blocks = core.net_dir().join("blocks/blk00000.dat");
            argv.push(format!("-loadblock={}", blocks.display()));
        }
        let args = ArgsManager::new();
        setup_server_args(&args);
        args.parse_parameters(&argv).unwrap();
        let params = init_config(&args).unwrap();
        let pow = *HeaderParams::from_chain_params(&params.chain).unwrap().pow();
        let superblocks =
            PaymentParams::from_chain_params(&params.chain).unwrap().config().superblocks;
        let mut node = Node::new(Arc::new(args), Arc::new(Ui::new(logger())), params);
        assert!(
            node.app_init_early() && node.app_init_main(),
            "rdashd startup in {}",
            data.display()
        );
        let pair = Self {
            node,
            core,
            port,
            pow,
            wait,
            superblocks,
            clock,
        };
        let height = pair.joined();
        let deadline = Instant::now() + wait;
        while !pair
            .call(Side::Rust, "getpeerinfo", json!([]))
            .as_array()
            .unwrap()
            .iter()
            .any(|peer| peer["version"].as_i64().is_some_and(|v| v > 0))
        {
            assert!(Instant::now() < deadline, "rdashd handshake with dashd");
            std::thread::sleep(Duration::from_millis(10));
        }
        for side in [Side::Rust, Side::Core] {
            let active = pair.call(side, "spork", json!(["active"]));
            assert_eq!(active["SPORK_2_INSTANTSEND_ENABLED"], false, "{side:?} InstantSend");
        }
        (pair, height)
    }

    /// The height at which both nodes have one tip after a start, with their coin statistics at
    /// it: the one behind loads or fetches the other's blocks. The tip must hold for a second.
    fn joined(&self) -> u32 {
        let deadline = Instant::now() + Duration::from_secs(600);
        let settled = |side| {
            let height = self.call(side, "getblockcount", json!([]));
            let index = self.call(side, "getindexinfo", json!(["coinstatsindex"]));
            let index = &index["coinstatsindex"];
            let synced = index["synced"] == true && index["best_block_height"] == height;
            (self.call(side, "getbestblockhash", json!([])), height, synced)
        };
        let mut last = None;
        loop {
            let [r, c] = [Side::Rust, Side::Core].map(settled);
            if r == c && r.2 {
                if last.as_ref() == Some(&r) {
                    let height = u32::try_from(r.1.as_u64().unwrap()).unwrap();
                    assert!(height >= BOOT, "stopped at height {height}, before its first round");
                    return height;
                }
                last = Some(r);
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            assert!(Instant::now() < deadline, "after the start: rdashd at {r:?}, dashd at {c:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn block_at(&self, height: u32) -> Value {
        let hash = self.call(Side::Core, "getblockhash", json!([height]));
        self.call(Side::Core, "getblock", json!([hash, 2]))
    }

    /// The newest transaction of the spend chain at `height`. Its spends push [`OP_TRUE`], and a
    /// block has them in order; the first spends the coinbase of the first block mined at boot.
    fn coin(&self, height: u32) -> TxRef {
        let tx = (BOOT + 1..=height)
            .rev()
            .find_map(|h| {
                let block = self.block_at(h);
                let txs = block["tx"].as_array().unwrap();
                txs.iter().rev().find(|t| t["vin"][0]["scriptSig"]["hex"] == OP_TRUE).cloned()
            })
            .unwrap_or_else(|| self.block_at(43)["tx"][0].clone());
        Arc::new(decode_tx_exact(&unhex(tx["hex"].as_str().unwrap())).unwrap().into_value())
    }

    fn reply(&self, side: Side, method: &str, params: Value) -> Value {
        match side {
            Side::Rust => rpc_reply(self.port, method, params),
            Side::Core => self.core.reply(method, params),
        }
        .unwrap_or_else(|| panic!("{side:?} {method} transport failed"))
    }

    fn call(&self, side: Side, method: &str, params: Value) -> Value {
        let r = self.reply(side, method, params.clone());
        assert!(r["error"].is_null(), "{side:?} {method} {params} answered {r}");
        r["result"].clone()
    }

    fn time(&self, time: i64) {
        for side in [Side::Rust, Side::Core] {
            self.call(side, "setmocktime", json!([time]));
        }
    }

    fn wait_tip(&self, height: u32, side: Side, tip: &Value) -> Value {
        let deadline = Instant::now() + self.wait;
        loop {
            let got = self.call(side, "getbestblockhash", json!([]));
            if got == *tip {
                return got;
            }
            assert!(
                Instant::now() < deadline,
                "height {height} getbestblockhash {side:?}={got}, builder={tip}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Whether both pools took `tx`, sent to `side` at mock time `time`. The clock moves on while
    /// the peer lacks it, to `time + 95` at most: fast at first, then a second per second, as an
    /// announcement queued just after the trickle timer fired waits until the clock moves again.
    fn submit_tx(&self, height: u32, side: Side, tx: &Tx, time: i64) -> bool {
        let params = json!([hex(&core_serialize(tx))]);
        let r = self.reply(side, "sendrawtransaction", params.clone());
        if !r["error"].is_null() {
            let other = self.reply(side.other(), "sendrawtransaction", params.clone());
            assert_eq!(
                r["error"], other["error"],
                "height {height} sendrawtransaction {side:?}={r}, peer={other}"
            );
            eprintln!("height {height} both refused {}: {}", tx.txid(), r["error"]);
            return false;
        }
        let id = json!(tx.txid().to_string());
        assert_eq!(r["result"], id);
        let start = Instant::now();
        let mut tick = 0;
        loop {
            let other = self.call(side.other(), "getrawmempool", json!([]));
            if other.as_array().unwrap().contains(&id) {
                let local = self.call(side, "getrawmempool", json!([]));
                assert!(
                    local.as_array().unwrap().contains(&id),
                    "height {height} getrawmempool {side:?}={local}, peer={other}, tx={id}"
                );
                return true;
            }
            if start.elapsed() >= self.wait {
                let direct = self.reply(side.other(), "sendrawtransaction", params);
                panic!(
                    "height {height} getrawmempool {side:?}={}, peer={other}, tx={id}, peer's own sendrawtransaction={direct}",
                    self.call(side, "getrawmempool", json!([]))
                );
            }
            tick += 1;
            let slow = i64::try_from(start.elapsed().as_secs()).unwrap().min(45);
            self.time(time + (tick * 5).min(50) + slow);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn replies(&self, h: u32, method: &str, params: &Value) -> (Value, Value) {
        let r = self.reply(Side::Rust, method, params.clone());
        let c = self.reply(Side::Core, method, params.clone());
        assert!(
            r["error"].is_null() && c["error"].is_null(),
            "height {h} {method} {params} rdashd={r}, dashd={c}"
        );
        (r, c)
    }

    fn compare(
        &self,
        h: u32,
        method: &str,
        params: Value,
        view: impl Fn(&Value) -> Value,
    ) -> Value {
        let (r, c) = self.replies(h, method, &params);
        let (a, b) = (view(&r["result"]), view(&c["result"]));
        assert_eq!(a, b, "height {h} {method} {params} rdashd={r}, dashd={c}");
        a
    }

    /// The coin statistics index's whole answer for the tip, and its hash of the UTXO set.
    fn indexed(&self, height: u32, tip: &Value) -> Value {
        let stats = self.compare(height, "gettxoutsetinfo", json!(["muhash"]), Value::clone);
        assert!(
            stats["bestblock"] == *tip && stats["block_info"].is_object(),
            "height {height} gettxoutsetinfo from the index {stats}"
        );
        stats["muhash"].clone()
    }

    /// The same hash from a scan of the UTXO set.
    fn scanned(&self, height: u32, tip: &Value) -> Value {
        let state = self.compare(height, "gettxoutsetinfo", json!(["muhash", null, false]), |v| {
            json!([v["bestblock"], v["txouts"], v["total_amount"], v["muhash"]])
        });
        assert!(
            state[0] == *tip
                && state[1].is_u64()
                && state[2].is_number()
                && state[3].as_str().is_some_and(|s| s.len() == 64),
            "height {height} gettxoutsetinfo {state}"
        );
        state[3].clone()
    }

    /// The entries carrying `collateralAddress`, compared with the rest.
    fn protx(&self, h: u32) -> usize {
        let params = json!(["list", "registered", true]);
        let (rust, core) = self.replies(h, "protx", &params);
        let entries = |r: &Value| {
            let mut entries = r["result"].as_array().unwrap().clone();
            entries.sort_by_key(|e| e["proTxHash"].as_str().unwrap().to_owned());
            entries
        };
        let ours = entries(&rust);
        let theirs = entries(&core);
        assert_eq!(ours, theirs, "height {h} protx {params} rdashd={rust}, dashd={core}");
        theirs.iter().filter(|e| e["collateralAddress"].is_string()).count()
    }

    /// `protx info` at the last block listing the masternode whose collateral [`SPENT_ROUND`] spends:
    /// with the txindex, both count confirmations from the block that mined the collateral.
    fn spent_info(&self, h: u32) {
        let listed = self.call(Side::Core, "getblockhash", json!([BOOT + SPENT_ROUND - 1]));
        let at_tip = json!(["info", SPENT_MASTERNODE]);
        let (r, c) = (
            self.reply(Side::Rust, "protx", at_tip.clone()),
            self.reply(Side::Core, "protx", at_tip),
        );
        assert!(
            !c["error"].is_null() && r["error"] == c["error"],
            "height {h} protx info at the tip rdashd={r}, dashd={c}"
        );
        let info =
            self.compare(h, "protx", json!(["info", SPENT_MASTERNODE, listed]), Value::clone);
        assert!(
            info["confirmations"].as_i64().is_some_and(|c| c > 0),
            "height {h} protx info {info}"
        );
    }

    fn state(&self, height: u32, tip: &Value) -> usize {
        assert_eq!(self.compare(height, "getbestblockhash", json!([]), Value::clone), *tip);
        let addresses = self.protx(height);
        let quorums = self.compare(height, "quorum", json!(["list"]), Value::clone);
        assert!(
            quorums.as_object().unwrap().values().all(|q| q.as_array().unwrap().is_empty()),
            "height {height} quorum list {quorums}"
        );
        let cb = self.compare(height, "getblock", json!([tip, 2]), |v| {
            let cb = &v["cbTx"];
            json!([cb["merkleRootMNList"], cb["merkleRootQuorums"], cb["creditPoolBalance"]])
        });
        assert!(
            cb[0].is_string() && cb[1].is_string() && cb[2].is_number(),
            "height {height} CbTx {cb}"
        );
        addresses
    }
}

/// Ends the dashd that a killed run left on `datadir`, which holds the directory's lock.
fn end_left_over(datadir: &Path) {
    let Ok(pid) = std::fs::read_to_string(datadir.join("regtest/dashd.pid")) else {
        return;
    };
    let pid = pid.trim();
    let flag = format!("-datadir={}", datadir.display());
    let runs = || {
        std::fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|args| args.split(|b| *b == 0).any(|arg| arg == flag.as_bytes()))
    };
    if !runs() {
        return;
    }
    eprintln!("MN1-8c ends dashd {pid}, left by a killed run");
    assert!(std::process::Command::new("kill").arg(pid).status().unwrap().success());
    let deadline = Instant::now() + Duration::from_secs(120);
    while runs() {
        assert!(Instant::now() < deadline, "dashd {pid} still runs on {}", datadir.display());
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn template_block(t: &Value, pow: &PowParams) -> Block {
    let mut miner = t["coinbasevalue"].as_i64().unwrap();
    let mut outputs = Vec::new();
    for p in t["masternode"].as_array().unwrap().iter().chain(t["superblock"].as_array().unwrap()) {
        let amount = p["amount"].as_i64().unwrap();
        miner -= amount;
        outputs.push(TxOut::from_duffs(amount, unhex(p["script"].as_str().unwrap()).into()));
    }
    outputs.insert(0, TxOut::from_duffs(miner, vec![0x51].into()));
    let input =
        TxIn::new(OutPoint::new(TxHash::from([0; 32]), u32::MAX), vec![0x6a].into(), u32::MAX);
    let coinbase = Transaction::new(
        3,
        TxType::CoinbaseCommitment,
        vec![input],
        outputs,
        0,
        unhex(t["coinbase_payload"].as_str().unwrap()),
    );
    let mut txs = vec![Arc::new(Tx::new(coinbase))];
    for entry in t["transactions"].as_array().unwrap() {
        txs.push(Arc::new(
            decode_tx_exact(&unhex(entry["data"].as_str().unwrap())).unwrap().into_value(),
        ));
    }
    let header = BlockHeader::new(
        t["version"].as_i64().unwrap().try_into().unwrap(),
        t["previousblockhash"].as_str().unwrap().parse().unwrap(),
        BlockHeader::default().merkle_root(),
        t["curtime"].as_u64().unwrap().try_into().unwrap(),
        u32::from_str_radix(t["bits"].as_str().unwrap(), 16).unwrap(),
        0,
    );
    let mut block = Block::new(Header::new(header), txs);
    assert_eq!(grind(&mut block, pow, &mut 1_000_000, &|| false), Grind::Found);
    block
}

fn spend(prev: &Tx, locked: i64) -> TxRef {
    let from = &prev.outputs()[0];
    let mut outputs =
        vec![TxOut::from_duffs(from.value() - 2000 - locked, from.script_pubkey().clone())];
    let mut payload = Vec::new();
    let (version, kind) = if locked > 0 {
        outputs.push(TxOut::from_duffs(locked, vec![0x6a, 0].into()));
        payload.extend([1, 1]);
        payload.extend(locked.to_le_bytes());
        payload.extend([25, 0x76, 0xa9, 0x14]);
        payload.extend([7; 20]);
        payload.extend([0x88, 0xac]);
        (3, TxType::AssetLock)
    } else {
        (2, TxType::new(0))
    };
    let input = TxIn::new(OutPoint::new(prev.txid(), 0), unhex(OP_TRUE).into(), u32::MAX);
    Arc::new(Tx::new(Transaction::new(version, kind, vec![input], outputs, 0, payload)))
}

static SERIAL: Mutex<()> = Mutex::new(());

fn logger() -> Arc<Logger> {
    static LOGGER: OnceLock<Arc<Logger>> = OnceLock::new();
    Arc::clone(LOGGER.get_or_init(|| {
        let logger = Arc::new(Logger::new());
        tracing::subscriber::set_global_default(CoreSubscriber::new(Arc::clone(&logger)))
            .expect("the only global subscriber");
        logger
    }))
}

fn env(name: &str) -> Option<String> {
    match std::env::var(format!("MN1_8C_{name}")) {
        Ok(s) => Some(s),
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => panic!("MN1_8C_{name}: {e}"),
    }
}

fn number(name: &str, default: u64) -> u64 {
    env(name).map_or(default, |s| s.parse().unwrap_or_else(|e| panic!("MN1_8C_{name}={s}: {e}")))
}

/// What a soak does, and what it has done over all its starts.
#[derive(Default)]
struct Soak {
    fixture: Vec<Arc<Block>>,
    seed: u64,
    /// How often the UTXO sets are compared, in blocks: through the index, and by a scan. Both
    /// are also compared at each start and at the end.
    index_every: u32,
    scan_every: u32,
    counts: BTreeMap<&'static str, u32>,
    superblocks: Vec<u32>,
    refused: u32,
    collateral_addresses: usize,
    spent_infos: u32,
    indexed: u32,
    scans: u32,
}

impl Soak {
    /// Compares the nodes at `h`; `edge` is a start or the end.
    fn check(&mut self, pair: &Pair, h: u32, tip: &Value, edge: bool) {
        self.collateral_addresses += pair.state(h, tip);
        if h >= BOOT + SPENT_ROUND {
            pair.spent_info(h);
            self.spent_infos += 1;
        }
        let scan = edge || h.is_multiple_of(self.scan_every);
        if scan || h.is_multiple_of(self.index_every) {
            let indexed = pair.indexed(h, tip);
            self.indexed += 1;
            if scan {
                assert_eq!(pair.scanned(h, tip), indexed, "height {h}: the scan and the index");
                self.scans += 1;
            }
        }
    }

    /// Fills both mempools from `coin` through one node, has the node whose turn it is build the
    /// block at `h` on `tip`, and returns the new tip once the other has it.
    fn round(&mut self, pair: &Pair, h: u32, coin: &mut TxRef, tip: &Value) -> Value {
        let round = h - BOOT;
        let time = T0 + 600 * i64::from(round);
        let next_clock = pair.clock.with_extension("new");
        let mut file = std::fs::File::create(&next_clock).unwrap();
        file.write_all(time.to_string().as_bytes()).unwrap();
        file.sync_all().unwrap();
        std::fs::rename(&next_clock, &pair.clock).unwrap();
        let mut key = [0; 32];
        key[..8].copy_from_slice(&self.seed.to_le_bytes());
        key[8..12].copy_from_slice(&round.to_le_bytes());
        let mut rng = FastRandom::with_seed(key);
        let side = if rng.randbits(1) == 0 {
            Side::Rust
        } else {
            Side::Core
        };
        let mut stream = Vec::new();
        let event = match round {
            1 => Some((116, "ProRegTx", 1)),
            2 => Some((117, "ProRegTx", 1)),
            3 => Some((141, "ProUpServTx", 2)),
            4 => Some((161, "ProUpRegTx", 3)),
            5 => Some((181, "ProUpRevTx", 4)),
            SPENT_ROUND => Some((201, "collateral_spend", 0)),
            _ => None,
        };
        if let Some((at, kind, ty)) = event {
            let special = self.fixture[at - 1]
                .txs()
                .iter()
                .find(|t| {
                    t.tx_type().to_base() == ty
                        && (ty != 0 || t.txid().to_string() == COLLATERAL_SPEND)
                })
                .unwrap();
            stream.push((kind, special.clone()));
        }
        let locked = if round == 1 || rng.randrange(4) == 0 {
            1000 + rng.randrange(10000) as i64
        } else {
            0
        };
        let parent = spend(coin, locked);
        stream.push((
            if locked == 0 {
                "ordinary"
            } else {
                "asset_lock"
            },
            parent.clone(),
        ));
        if round == 2 || rng.randrange(3) == 0 {
            stream.push(("child", spend(&parent, 0)));
        }
        let mut accepted = Vec::new();
        for (i, (kind, tx)) in stream.into_iter().enumerate() {
            let send_time = time + 100 * i as i64;
            pair.time(send_time);
            if pair.submit_tx(h, side, &tx, send_time) {
                if matches!(kind, "ordinary" | "asset_lock" | "child") {
                    *coin = tx.clone();
                }
                *self.counts.entry(kind).or_default() += 1;
                accepted.push((kind, tx));
            } else {
                self.refused += 1;
            }
        }
        assert!(!accepted.is_empty(), "height {h}: both pools refused the whole stream");
        pair.time(time + 500);
        let sb = pair.superblocks.is_superblock_height(h.try_into().unwrap());
        let next = pair.call(Side::Core, "getgovernanceinfo", json!([]))["nextsuperblock"].clone();
        assert_eq!(
            sb,
            next == h,
            "height {h}: rdashd superblock={sb}, dashd nextsuperblock={next}"
        );
        let builder = if h.is_multiple_of(2) {
            Side::Core
        } else {
            Side::Rust
        };
        if sb {
            self.superblocks.push(h);
        }
        let view = |t: &Value| {
            json!([t["coinbase_payload"], t["coinbasevalue"], t["masternode"], t["superblock"]])
        };
        let (r, c) = pair.replies(h, "getblocktemplate", &json!([]));
        let (r, c) = (r["result"].clone(), c["result"].clone());
        assert_eq!(view(&r), view(&c), "height {h} getblocktemplate rdashd={r}, dashd={c}");
        for t in [&r, &c] {
            assert_eq!(t["height"], h);
            assert_eq!(t["previousblockhash"], *tip);
        }
        let gbt = if builder == Side::Rust {
            r
        } else {
            c
        };
        let block = template_block(&gbt, &pair.pow);
        for (kind, tx) in &accepted {
            assert!(
                block.txs().iter().any(|t| t.txid() == tx.txid()),
                "height {h} {builder:?} getblocktemplate missing {kind} {}",
                tx.txid()
            );
        }
        let mined = json!(block.hash().to_string());
        assert_eq!(
            pair.call(builder, "submitblock", json!([hex(&core_serialize(&block))])),
            Value::Null,
            "height {h} {builder:?} submitblock"
        );
        pair.wait_tip(h, builder.other(), &mined)
    }
}

/// This process's memory, rdashd's included, as Linux gives it.
fn resident() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|l| l.starts_with("VmRSS")).unwrap_or("VmRSS: unknown");
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn soak(short: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some(binary) = v24::dashd_binary() else {
        return;
    };
    let named = env("RUN_DIR").filter(|_| !short);
    let temporary = named.is_none();
    let dir = named.map_or_else(
        || tempfile::Builder::new().prefix("mn1-8c-").tempdir().unwrap().keep(),
        PathBuf::from,
    );
    std::fs::create_dir_all(&dir).unwrap();
    let dir = dir.canonicalize().unwrap();
    // The kernel drops the lock of a killed run.
    let lock = std::fs::File::create(dir.join("lock")).unwrap();
    lock.try_lock().unwrap_or_else(|e| panic!("another run is on {}: {e}", dir.display()));
    eprintln!("MN1-8c run directory {}", dir.display());
    let long = |name, default| {
        if short {
            default
        } else {
            number(name, default)
        }
    };
    let wait = Duration::from_secs(long("WAIT_SECONDS", 12));
    let cap = Duration::from_secs(long("WALL_SECONDS", 21600));
    let blocks = if short {
        60
    } else {
        number("BLOCKS", 1000)
    };
    let end = BOOT + u32::try_from(blocks).unwrap();
    // The short soak stops both nodes halfway and goes on from their datadirs.
    let stops = if short {
        vec![BOOT + 30, end]
    } else {
        vec![end]
    };
    let mut soak = Soak {
        fixture: v24::blocks(RECORDING),
        seed: long("SEED", 8),
        index_every: 100,
        scan_every: 10_000,
        ..Soak::default()
    };
    if short {
        (soak.index_every, soak.scan_every) = (1, 10);
    }
    let start = Instant::now();
    let mut mined = 0;
    for stop in stops {
        let (pair, from) = Pair::start(&binary, &dir, &soak.fixture, wait);
        let mut coin = pair.coin(from);
        let mut tip = pair.call(Side::Core, "getbestblockhash", json!([]));
        soak.check(&pair, from, &tip, true);
        eprintln!("MN1-8c goes on from height {from}");
        let mut h = from;
        while h < stop && start.elapsed() < cap {
            h += 1;
            tip = soak.round(&pair, h, &mut coin, &tip);
            soak.check(&pair, h, &tip, h == stop);
            mined += 1;
            if h.is_multiple_of(1000) {
                let secs = start.elapsed().as_secs();
                eprintln!(
                    "MN1-8c height {h} equal, {mined} blocks in {secs} s, {}, tip {tip}",
                    resident()
                );
            }
        }
        if h < stop {
            soak.check(&pair, h, &tip, true);
        }
        let secs = start.elapsed().as_secs_f64();
        let count = |path: &Path, sst: bool| {
            std::fs::read_dir(path).map_or(0, |entries| {
                entries
                    .flatten()
                    .filter(|e| !sst || e.path().extension().is_some_and(|x| x == "sst"))
                    .count()
            })
        };
        let ssts = count(&dir.join("rdashd/regtest/chainstate"), true);
        let fds = count(Path::new("/proc/self/fd"), false);
        eprintln!(
            "MN1-8c {} at height {h} of {end}: compared heights {from} to {h}, tip {tip}; mined={mined} wall_seconds={secs:.3} blocks_per_minute={:.2} index_compared={} scans={} storage=production chainstate_sst={ssts} fds={fds} stream={:?} superblocks={} tx_refusals={} collateral_addresses_compared={} spent_collateral_infos={}",
            if h >= end {
                "COMPLETE"
            } else {
                "STOPPED"
            },
            60.0 * f64::from(mined) / secs,
            soak.indexed,
            soak.scans,
            soak.counts,
            soak.superblocks.len(),
            soak.refused,
            soak.collateral_addresses,
            soak.spent_infos,
        );
    }
    if short {
        assert_eq!(mined, 60);
        assert_eq!(soak.superblocks, [220, 240, 260]);
        assert_eq!(soak.counts.len(), 8);
        assert_eq!(soak.refused, 0);
        assert!(soak.collateral_addresses > 0, "no protx entry carried collateralAddress");
    }
    drop(lock);
    if temporary {
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn short_soak() {
    soak(true)
}

#[test]
#[ignore = "long regtest soak"]
fn long_soak() {
    soak(false)
}
