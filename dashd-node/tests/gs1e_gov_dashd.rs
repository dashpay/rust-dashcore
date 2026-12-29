//! Governance triggers on setup-dashd's masternode network, as Core's feature_governance.py
//! drives them: dashd v24 for the controller and the masternodes, then rdashd in this process
//! with masternode 0's operator key once that dashd has stopped. Two sets of proposals are
//! funded one at a time, each when the masternode that should create its superblock's trigger is
//! the payee the governance signer looks at. A dashd masternode creates the first trigger and
//! rdashd votes YES on it; rdashd creates the second, every dashd masternode votes YES on it
//! (their own builds carry the same data), and a dashd masternode mines the superblock that pays
//! it, which rdashd accepts. The second set is submitted through rdashd, and at each step from
//! there to the payment rdashd and the controller tell the same of every proposal (US-GOV-09).
//!
//! Needs setup-dashd's environment (`DASHD_MN_DATADIR`) and dashd v24.0.6 or the tree's
//! `CORE_VERSION`: `DASHD_V24_PATH`, else setup-dashd's cache. `SKIP_DASHD_TESTS` skips.

use std::fmt::Debug;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use dash_args::ArgsManager;
use dash_spv::test_utils::{MasternodeTestContext, NodeImpl, retain_test_dir};
use dashd_masternode::sync::{MASTERNODE_SYNC_TICK_SECONDS, MASTERNODE_SYNC_TIMEOUT_SECONDS};
use dashd_node::Node;
use dashd_node::init::{init_config, setup_server_args};
use dashd_node::logging::{CoreSubscriber, Logger};
use dashd_node::ui::Ui;
use serde_json::{Value, json};

const DEADLINE: Duration = Duration::from_secs(180);
/// `Net::wait_until` bumps mocktime by `POLL_BUMP` seconds every `POLL`.
const POLL: Duration = Duration::from_millis(500);
const POLL_BUMP: u64 = 1;
/// `Net::move_blocks` bumps mocktime by this many seconds before it mines.
const MOVE_BUMP: u64 = 1;
const V24_0_6: &str = "v24.0.6";
const BATCH: u64 = 50;
const SUPERBLOCK_CYCLE: u64 = 20;
const MATURITY_WINDOW: u64 = 10;
/// The governance signer's `NO_VOTE_DEADLINE_BLOCKS`.
const NO_VOTE_DEADLINE: u64 = 3;
/// The governance signer's `GOVERNANCE_FUDGE_WINDOW`.
const FUDGE: i64 = 2 * 3600;
/// The governance signer's block time estimate, in seconds per block.
const BLOCK_SECONDS: f64 = 2.62 * 60.0;
const S1: u64 = 1540;
const S2: u64 = 1560;
/// A spork's value when it is off: the year 2099.
const SPORK_OFF: i64 = 4070908800;
const YES: &str = "VoteGovernanceTriggers -- Voting YES-FUNDING for new trigger:";
/// The seconds `bump_mocktime` moves per block in Core's feature_governance_cl.py.
const CL_BLOCK_SECONDS: u64 = 156;

/// dashd v24.0.6 or the tree's `CORE_VERSION`, which `MasternodeTestContext` then starts,
/// resolved once for the binary.
fn dashd_v24() -> Option<String> {
    static RESOLVED: OnceLock<Option<String>> = OnceLock::new();
    RESOLVED.get_or_init(resolve_dashd_v24).clone()
}

fn resolve_dashd_v24() -> Option<String> {
    if std::env::var_os("SKIP_DASHD_TESTS").is_some() {
        return None;
    }
    assert_eq!(
        NodeImpl::from_env(),
        NodeImpl::Dashd,
        "this test needs dashd masternodes beside rdashd: unset DASHD_IMPL or set it to dashd"
    );
    let pinned = include_str!("v24/mod.rs")
        .lines()
        .find_map(|l| l.strip_prefix("pub const CORE_VERSION: &str = \"")?.strip_suffix("\";"))
        .expect("tests/v24's CORE_VERSION");
    let bare = pinned.strip_prefix('v').expect("CORE_VERSION starts with v");
    let path = std::env::var_os("DASHD_V24_PATH")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").expect("HOME"))
                .join(format!(".rust-dashcore-test/dashcore-{bare}/bin/dashd"))
        });
    let out = std::process::Command::new(&path)
        .arg("-version")
        .output()
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or_default().to_owned();
    let version = line.strip_prefix("Dash Core version ");
    assert!(
        out.status.success() && version.is_some_and(|v| v == V24_0_6 || v == pinned),
        "{} is not dashd {V24_0_6} or {pinned}: {} {line:?}",
        path.display(),
        out.status
    );
    // SAFETY: this is the binary's only environment write, and it runs once, inside
    // `dashd_v24`'s `get_or_init`, which every test calls first, before it starts a runtime, a
    // thread, a tempdir or a node; a second caller waits in `get_or_init` until it returns.
    unsafe { std::env::set_var("DASHD_PATH", &path) };
    Some(line)
}

fn logger() -> Arc<Logger> {
    static LOGGER: OnceLock<Arc<Logger>> = OnceLock::new();
    Arc::clone(LOGGER.get_or_init(|| {
        let logger = Arc::new(Logger::new());
        tracing::subscriber::set_global_default(CoreSubscriber::new(Arc::clone(&logger)))
            .expect("the only global subscriber");
        logger
    }))
}

fn base64(text: &str) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    text.as_bytes()
        .chunks(3)
        .flat_map(|c| {
            let n = c.iter().enumerate().fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
            (0..4).map(move |i| {
                if i <= c.len() {
                    char::from(DIGITS[(n >> (18 - 6 * i) & 63) as usize])
                } else {
                    '='
                }
            })
        })
        .collect()
}

/// One JSON-RPC request to `127.0.0.1:port` as `user:password`, read with a 300 s timeout and
/// never resent; the whole reply object, or what failed.
fn rpc_reply(port: u16, auth: &str, method: &str, params: &Value) -> Result<Value, String> {
    let body = json!({"method": method, "params": params, "id": 1}).to_string();
    let request = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        base64(auth),
        body.len()
    );
    let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(300))).map_err(|e| e.to_string())?;
    stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).map_err(|e| e.to_string())?;
    let (_, body) = reply.split_once("\r\n\r\n").ok_or_else(|| format!("no body: {reply:?}"))?;
    serde_json::from_str(body).map_err(|e| format!("{e}: {reply:?}"))
}

fn tail(log: &str, lines: usize) -> String {
    let all: Vec<&str> = log.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

struct Rdashd {
    node: Option<Node>,
    datadir: PathBuf,
    rpc_port: u16,
    p2p_port: u16,
}

impl Rdashd {
    fn start(datadir: &Path, p2p_port: u16, ctx: &MasternodeTestContext, extra: &[String]) -> Self {
        let rpc_port = node_test_ports::free_port();
        let mut argv: Vec<String> = [
            "rdashd".to_owned(),
            "-regtest".to_owned(),
            format!("-datadir={}", datadir.display()),
            "-printtoconsole=0".to_owned(),
            "-server=1".to_owned(),
            format!("-rpcport={rpc_port}"),
            "-rpcuser=gov".to_owned(),
            "-rpcpassword=gov".to_owned(),
            "-listen=1".to_owned(),
            format!("-bind=127.0.0.1:{p2p_port}"),
            format!("-port={p2p_port}"),
            format!("-connect=127.0.0.1:{}", ctx.controller.p2p_port()),
            format!("-mocktime={}", ctx.mocktime()),
            "-whitelist=127.0.0.1".to_owned(),
            "-debug=net".to_owned(),
            "-debug=llmq".to_owned(),
            "-debug=gobject".to_owned(),
        ]
        .into();
        argv.extend(ctx.metadata.dashd_extra_args.iter().cloned());
        argv.extend(extra.iter().cloned());
        std::fs::create_dir_all(datadir).unwrap();
        let args = ArgsManager::new();
        setup_server_args(&args);
        args.parse_parameters(&argv).expect("rdashd's arguments");
        let params = init_config(&args).expect("rdashd's config");
        let mut node = Node::new(Arc::new(args), Arc::new(Ui::new(logger())), params);
        assert!(node.app_init_early() && node.app_init_main(), "rdashd starts");
        let rdashd = Rdashd {
            node: Some(node),
            datadir: datadir.to_owned(),
            rpc_port,
            p2p_port,
        };
        let deadline = Instant::now() + DEADLINE;
        while rdashd.try_call("getblockcount", json!([])).is_none() {
            assert!(Instant::now() < deadline, "rdashd's RPC never came up");
            std::thread::sleep(Duration::from_millis(200));
        }
        rdashd.wait_for_tip(&ctx.controller.get_best_block_hash().to_string());
        rdashd.relay_sporks(ctx);
        rdashd.finish_mnsync();
        rdashd.call("setmocktime", json!([ctx.mocktime()]));
        rdashd
    }

    fn relay_sporks(&self, ctx: &MasternodeTestContext) {
        let sporks = ctx.controller.try_rpc_call("spork", &["show".into()]).expect("spork show");
        let sporks = sporks.as_object().expect("the sporks").clone();
        for (name, value) in &sporks {
            ctx.controller
                .try_rpc_call("sporkupdate", &[name.clone().into(), value.clone()])
                .unwrap_or_else(|| panic!("sporkupdate {name}"));
        }
        let deadline = Instant::now() + DEADLINE;
        loop {
            let ours = self.call("spork", json!(["show"]));
            let missing: Vec<&String> = sporks
                .iter()
                .filter(|(name, value)| ours[name.as_str()] != **value)
                .map(|(n, _)| n)
                .collect();
            if missing.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "rdashd never had the controller's {missing:?}: {ours}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn reply(&self, method: &str, params: Value) -> Option<Value> {
        rpc_reply(self.rpc_port, "gov:gov", method, &params).ok()
    }

    fn try_call(&self, method: &str, params: Value) -> Option<Value> {
        self.reply(method, params).and_then(|r| r["error"].is_null().then(|| r["result"].clone()))
    }

    fn call(&self, method: &str, params: Value) -> Value {
        let reply = self.reply(method, params.clone()).expect("a reply");
        assert!(reply["error"].is_null(), "rdashd {method} {params}: {}", reply["error"]);
        reply["result"].clone()
    }

    fn wait_for_tip(&self, tip: &str) {
        let deadline = Instant::now() + Duration::from_secs(600);
        while self.try_call("getbestblockhash", json!([])).as_ref().and_then(Value::as_str)
            != Some(tip)
        {
            assert!(
                Instant::now() < deadline,
                "rdashd never reached {tip}: at {:?} height {:?}",
                self.try_call("getbestblockhash", json!([])),
                self.try_call("getblockcount", json!([]))
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn finish_mnsync(&self) {
        let mut time =
            self.call("getblock", json!([self.call("getbestblockhash", json!([]))]))["time"]
                .as_i64()
                .expect("a block time");
        let deadline = Instant::now() + DEADLINE;
        while !self.debug_log().contains("CMasternodeSync::SwitchToNextAsset -- Sync has finished")
        {
            assert!(Instant::now() < deadline, "rdashd's masternode sync never finished");
            time += MASTERNODE_SYNC_TIMEOUT_SECONDS + 1;
            self.call("setmocktime", json!([time]));
            std::thread::sleep(Duration::from_secs(MASTERNODE_SYNC_TICK_SECONDS as u64));
        }
    }

    fn debug_log(&self) -> String {
        read_log(&self.datadir.join("regtest/debug.log"))
    }

    fn wait_for_line(&self, mark: usize, line: &str) -> String {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let log = self.debug_log().get(mark..).unwrap_or_default().to_owned();
            if log.contains(line) {
                return log;
            }
            assert!(Instant::now() < deadline, "rdashd never logged {line:?}");
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

impl Drop for Rdashd {
    fn drop(&mut self) {
        let status = self.node.take().map(|mut node| {
            node.interrupt();
            node.shutdown();
            logger().disconnect_test_logger();
            node.exit_status()
        });
        retain_test_dir(&self.datadir, "rdashd");
        if !std::thread::panicking() {
            assert_eq!(status.unwrap_or(0), 0, "rdashd's exit status");
        }
    }
}

/// A registered masternode as the controller's `protx info` gives it.
struct Mn {
    pro_tx: String,
    payout: String,
    collateral: (String, u64),
}

impl Mn {
    fn outpoint(&self) -> String {
        format!("{}-{}", self.collateral.0, self.collateral.1)
    }
}

/// Proposals funded together, and the window their payments fit in.
struct Set {
    name: &'static str,
    hashes: Vec<String>,
    start: i64,
    end: i64,
}

impl Set {
    fn holds(&self, time: i64) -> bool {
        self.start - FUDGE <= time && time <= self.end + FUDGE
    }
}

struct Net {
    ctx: MasternodeTestContext,
    rdashd: Rdashd,
    mns: Vec<Mn>,
    _one_network: MutexGuard<'static, ()>,
}

impl Net {
    fn bump(&mut self, seconds: u64) {
        self.ctx.bump_mocktime(seconds);
        self.rdashd.call("setmocktime", json!([self.ctx.mocktime()]));
        self.rdashd.call("mockscheduler", json!([seconds]));
    }

    fn now(&self) -> i64 {
        self.ctx.mocktime() as i64
    }

    fn controller(&self, method: &str, params: Value) -> Value {
        self.ctx.controller.rpc_call(method, params.as_array().expect("params"))
    }

    fn height(&self) -> u64 {
        self.controller("getblockcount", json!([])).as_u64().unwrap()
    }

    /// The reply of the controller, each dashd masternode, then rdashd.
    fn everywhere(&self, method: &str, params: Value) -> Vec<Option<Value>> {
        let list = params.as_array().expect("params").clone();
        let mut out = vec![self.ctx.controller.try_rpc_call(method, &list)];
        out.extend(self.ctx.masternodes.iter().map(|mn| mn.try_rpc_call(method, &list)));
        out.push(self.rdashd.try_call(method, params));
        out
    }

    fn wait_until<T: Debug>(&mut self, what: &str, mut probe: impl FnMut(&Self) -> (bool, T)) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let (done, state) = probe(self);
            if done {
                return;
            }
            assert!(Instant::now() < deadline, "never {what}: {state:?}");
            self.bump(POLL_BUMP);
            std::thread::sleep(POLL);
        }
    }

    fn move_blocks(&mut self, n: u64) {
        self.bump(MOVE_BUMP);
        let addr = self.ctx.controller.get_new_address();
        self.ctx.controller.generate_blocks(n, &addr);
        self.sync_tip(&self.ctx.controller.get_best_block_hash().to_string());
    }

    /// dashd masternode `i` of `ctx.masternodes` mines one block to an address of the
    /// controller's wallet; returns its hash once every node has it as the tip.
    fn mine_on_masternode(&mut self, i: usize) -> String {
        self.bump(MOVE_BUMP);
        let addr = self.ctx.controller.get_new_address().to_string();
        let node = &self.ctx.masternodes[i];
        let cookie = std::fs::read_to_string(node.datadir().join("regtest/.cookie"))
            .unwrap_or_else(|e| panic!("masternode {i}'s RPC cookie: {e}"));
        let reply =
            rpc_reply(node.rpc_port(), cookie.trim(), "generatetoaddress", &json!([1, addr]))
                .unwrap_or_else(|e| panic!("masternode {i} generatetoaddress 1 {addr}: {e}"));
        assert!(
            reply["error"].is_null(),
            "masternode {i} generatetoaddress 1 {addr}: {}",
            reply["error"]
        );
        let tip = reply["result"][0].as_str().expect("a block hash").to_owned();
        self.sync_tip(&tip);
        tip
    }

    /// Every node, rdashd included, has `tip` as its best block.
    fn sync_tip(&self, tip: &str) {
        let deadline = Instant::now() + Duration::from_secs(600);
        let dashd = std::iter::once(&self.ctx.controller).chain(&self.ctx.masternodes);
        for (i, mn) in dashd.enumerate() {
            while mn.try_rpc_call("getbestblockhash", &[]).as_ref().and_then(Value::as_str)
                != Some(tip)
            {
                assert!(Instant::now() < deadline, "dashd node {i} never reached {tip}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        self.rdashd.wait_for_tip(tip);
        assert_eq!(self.rdashd.call("getbestblockhash", json!([])), json!(tip), "rdashd's tip");
    }

    fn mine_to(&mut self, height: u64) {
        while self.height() < height {
            self.move_blocks(1);
        }
    }

    /// `masternode winners` on the controller, once rdashd names the same payee for `height`.
    fn winners(&self, height: u64) -> Value {
        let theirs = self.controller("masternode", json!(["winners"]));
        let ours = self.rdashd.call("masternode", json!(["winners"]));
        let key = height.to_string();
        assert_eq!(
            theirs[&key],
            ours[&key],
            "masternode winners for {height} at {}",
            self.height()
        );
        theirs
    }

    /// The masternode `masternode winners` names as `height`'s payee.
    fn payee(&self, winners: &Value, height: u64) -> usize {
        let text = winners[height.to_string()].as_str().expect("a payee");
        let address = text.split(", ").next().unwrap_or_default();
        self.mns
            .iter()
            .position(|mn| mn.payout == address)
            .unwrap_or_else(|| panic!("payee of {height}: {text}"))
    }

    /// The controller's valid triggers for superblock `height`, by hash.
    fn triggers(list: &Value, height: u64) -> Vec<(String, Value)> {
        list.as_object()
            .expect("the triggers")
            .iter()
            .filter(|(_, t)| {
                let data: Value =
                    serde_json::from_str(t["DataString"].as_str().expect("DataString")).unwrap();
                data["event_block_height"] == json!(height)
            })
            .map(|(h, t)| (h.clone(), t.clone()))
            .collect()
    }

    fn masternode_log(&self, i: usize) -> String {
        let path = self.ctx.masternodes[i].datadir().join("regtest/debug.log");
        std::fs::read_to_string(path).unwrap_or_default()
    }
}

/// The pids whose command line runs dashd on `datadir`.
fn pids_on(datadir: &Path) -> Vec<u32> {
    let arg = format!("-datadir={}", datadir.display());
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            std::fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == arg.as_bytes()))
        })
        .collect()
}

/// `/proc/<pid>/stat`'s state letter, or `None` once the pid is gone.
fn proc_state(pid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

fn answers(port: u16) -> bool {
    TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(1)).is_ok()
}

/// Stops dashd masternode `index` of `ctx.masternodes` and returns once its process has exited
/// and its RPC and p2p ports refuse connections.
fn stop_masternode(ctx: &mut MasternodeTestContext, index: usize) {
    let node = ctx.masternodes.remove(index);
    let (datadir, rpc, p2p) = (node.datadir().to_owned(), node.rpc_port(), node.p2p_port());
    let pids = pids_on(&datadir);
    assert_eq!(pids.len(), 1, "dashd processes on {}: {pids:?}", datadir.display());
    assert!(node.try_rpc_call("getblockcount", &[]).is_some(), "masternode {index} answers");
    drop(node);
    let deadline = Instant::now() + Duration::from_secs(60);
    let state = loop {
        let state = (proc_state(pids[0]), answers(rpc), answers(p2p));
        if matches!(state, (None | Some('Z' | 'X'), false, false)) {
            break state;
        }
        assert!(Instant::now() < deadline, "masternode {index} still runs: {state:?}");
        std::thread::sleep(Duration::from_millis(200));
    };
    eprintln!(
        "gov: masternode {index} exited: pid {} state {:?}, rpc port {rpc} and p2p port {p2p} \
         refuse connections",
        pids[0], state.0
    );
    retain_test_dir(&datadir, &format!("masternode-{index}-stopped"));
}

fn masternode_net(runtime: &tokio::runtime::Runtime, dir: &Path) -> Option<Net> {
    static ONE_NETWORK: Mutex<()> = Mutex::new(());
    let one_network = ONE_NETWORK.lock().unwrap_or_else(|e| e.into_inner());
    let mut ctx = runtime.block_on(MasternodeTestContext::new_for_governance())?;
    let index = 0;
    stop_masternode(&mut ctx, index);
    // The tests need no quorum newer than the datadir's. They mine faster than a busy machine
    // passes a DKG phase, and a masternode whose contributions come late gets banned.
    ctx.set_spork("SPORK_17_QUORUM_DKG_ENABLED", SPORK_OFF);
    let me = ctx.metadata.masternodes[index].pro_tx_hash.clone();
    let extra = [
        format!("-masternodeblsprivkey={}", ctx.metadata.masternodes[index].bls_private_key),
        "-txindex=1".to_owned(),
    ];
    let rdashd = Rdashd::start(&dir.join("rdashd"), node_test_ports::free_port(), &ctx, &extra);
    let port = rdashd.p2p_port;
    let mark = rdashd.debug_log().len();
    ctx.move_service(index, port);
    let mut net = Net {
        ctx,
        rdashd,
        mns: Vec::new(),
        _one_network: one_network,
    };
    net.move_blocks(1);
    let log = net.rdashd.wait_for_line(
        mark,
        &format!(
            "CActiveMasternodeManager::Init -- Checking inbound connection to '127.0.0.1:{port}'"
        ),
    );
    assert!(log.contains(&format!("CActiveMasternodeManager::Init -- proTxHash={me}")), "{log}");
    for _ in 0..10 {
        if net.controller("mnsync", json!(["status"]))["IsSynced"] == json!(true) {
            break;
        }
        net.controller("mnsync", json!(["next"]));
    }
    let synced = net.controller("mnsync", json!(["status"]));
    assert_eq!(synced["IsSynced"], json!(true), "the controller's mnsync: {synced}");
    net.mns = net
        .ctx
        .metadata
        .masternodes
        .iter()
        .map(|m| {
            let info = net.controller("protx", json!(["info", m.pro_tx_hash]));
            Mn {
                pro_tx: m.pro_tx_hash.clone(),
                payout: info["state"]["payoutAddress"].as_str().expect("payoutAddress").to_owned(),
                collateral: (
                    info["collateralHash"].as_str().expect("collateralHash").to_owned(),
                    info["collateralIndex"].as_u64().expect("collateralIndex"),
                ),
            }
        })
        .collect();
    Some(net)
}

/// rdashd and the controller give the same `getblockhash` at every height from the datadir's
/// start to the tip, and the same `getbestblockhash`.
fn match_block_hashes(net: &Net) {
    let from = u64::from(net.ctx.metadata.chain_height);
    let tip = net.height();
    let differ: Vec<(u64, Value, Value)> = (from..=tip)
        .map(|h| {
            (
                h,
                net.controller("getblockhash", json!([h])),
                net.rdashd.call("getblockhash", json!([h])),
            )
        })
        .filter(|(_, theirs, ours)| theirs != ours)
        .collect();
    let best = (
        net.controller("getbestblockhash", json!([])),
        net.rdashd.call("getbestblockhash", json!([])),
    );
    assert!(
        differ.is_empty() && best.0 == best.1,
        "block hashes differ: {differ:?}; best {best:?}"
    );
    eprintln!("gov: block hashes at heights {from}..={tip} and the best block match: {}", best.0);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn budget(net: &Net, height: u64) -> u64 {
    let theirs = net.controller("getsuperblockbudget", json!([height]));
    assert_eq!(theirs, net.rdashd.call("getsuperblockbudget", json!([height])), "budget {height}");
    (theirs.as_f64().expect("a budget") * 1e8).round() as u64
}

/// `gobject prepare` for two proposals sharing `budget` at `start..end`, as `prepare_object`
/// does: the objects' data and their collateral transactions.
fn prepare(
    net: &Net,
    name: &str,
    time: i64,
    budget: u64,
    start: i64,
    end: i64,
) -> Vec<(String, Value)> {
    [4, 2]
        .into_iter()
        .enumerate()
        .map(|(i, share)| {
            let amount = budget / share / 10_000 * 10_000;
            let data = json!({
                "type": 1,
                "name": format!("{name}-{i}"),
                "start_epoch": start,
                "end_epoch": end,
                "payment_amount": amount as f64 / 1e8,
                "payment_address": net.ctx.controller.get_new_address().to_string(),
                "url": "https://dash.org",
            });
            let data = hex(data.to_string().as_bytes());
            let collateral =
                net.controller("gobject", json!(["prepare", "0", 1, time, data.clone()]));
            (data, collateral)
        })
        .collect()
}

/// The governance signer's estimated time of the block `blocks` past the tip, at `now`.
fn estimate(now: i64, blocks: u64) -> i64 {
    (now as f64 + blocks as f64 * BLOCK_SECONDS) as i64
}

/// Funds `set` with one YES vote, from `voter`'s key in the controller's wallet, once the
/// payee the governance signer reads at the next tip is a masternode `wanted` accepts; returns
/// that tip. Every node, rdashd included, counts the vote before the block is mined.
fn fund_on_demand(
    net: &mut Net,
    superblock: u64,
    set: &Set,
    other: &Set,
    voter: usize,
    wanted: impl Fn(usize) -> bool,
) -> (u64, usize) {
    let mut payees = Vec::new();
    loop {
        let tip = net.height();
        let next = tip + 1;
        let winners = net.winners(next + 1);
        assert!(
            next + NO_VOTE_DEADLINE < superblock,
            "no wanted payee in the window of {superblock}; payees by height: {payees:?}"
        );
        if next + MATURITY_WINDOW >= superblock {
            let creator = net.payee(&winners, next + 1);
            payees.push((next + 1, creator));
            if wanted(creator) {
                let drift =
                    (DEADLINE.as_millis() / POLL.as_millis()) as u64 * POLL_BUMP + MOVE_BUMP;
                let first = estimate(net.now(), 1);
                let last = estimate(net.now() + drift as i64, superblock - next);
                assert!(
                    set.holds(first) && set.holds(last),
                    "{} {}..{} misses {first}..{last}",
                    set.name,
                    set.start,
                    set.end
                );
                assert!(
                    other.end + FUDGE < first || last < other.start - FUDGE,
                    "{} {}..{} meets {first}..{last}",
                    other.name,
                    other.start,
                    other.end
                );
                for hash in &set.hashes {
                    let voted = net.controller(
                        "gobject",
                        json!(["vote-alias", hash, "funding", "yes", net.mns[voter].pro_tx]),
                    );
                    assert!(
                        voted["overall"].as_str().is_some_and(
                            |o| o.starts_with("Voted successfully 1 time(s) and failed 0")
                        ),
                        "vote-alias {hash}: {voted}"
                    );
                }
                let hashes = set.hashes.clone();
                net.wait_until("every node counts the funding votes", |net| {
                    let counts: Vec<Vec<Option<Value>>> = hashes
                        .iter()
                        .map(|h| {
                            net.everywhere("gobject", json!(["get", h]))
                                .into_iter()
                                .map(|o| o.map(|o| o["FundingResult"]["YesCount"].clone()))
                                .collect()
                        })
                        .collect();
                    let done = counts.iter().flatten().all(|c| *c == Some(json!(1)));
                    (done, counts)
                });
                net.move_blocks(1);
                assert_eq!(
                    net.payee(&net.winners(next + 1), next + 1),
                    creator,
                    "payee of {}",
                    next + 1
                );
                eprintln!(
                    "gov: {} funded at tip {tip}; masternode {creator} pays block {} and creates \
                     the trigger for {superblock} at tip {next}",
                    set.name,
                    next + 1
                );
                return (next, creator);
            }
        }
        net.move_blocks(1);
    }
}

/// Waits for the trigger for `superblock` on every node and returns its hash and its proposal
/// hashes: the controller lists one, signed by masternode `creator`, and every other node lists
/// the same. `set` fits the superblock's budget, and the trigger pays all of `set` and none of
/// `other`.
fn trigger(
    net: &mut Net,
    superblock: u64,
    creator: usize,
    set: &Set,
    other: &Set,
) -> (String, Vec<String>) {
    net.wait_until("the controller lists a trigger", |net| {
        let list = net.controller("gobject", json!(["list", "valid", "triggers"]));
        (Net::triggers(&list, superblock).len() == 1, list)
    });
    let list = net.controller("gobject", json!(["list", "valid", "triggers"]));
    let (hash, entry) = Net::triggers(&list, superblock).remove(0);
    assert_eq!(entry["SigningMasternode"], json!(net.mns[creator].outpoint()), "{entry}");
    net.wait_until("every node lists the trigger", |net| {
        let lists = net.everywhere("gobject", json!(["list", "valid", "triggers"]));
        let done = lists.iter().all(|l| {
            l.as_ref().is_some_and(|l| {
                Net::triggers(l, superblock).iter().map(|(h, _)| h.as_str()).eq([hash.as_str()])
            })
        });
        (done, lists)
    });
    let data: Value =
        serde_json::from_str(entry["DataString"].as_str().expect("DataString")).unwrap();
    let mut paid: Vec<String> = data["proposal_hashes"]
        .as_str()
        .expect("proposal_hashes")
        .split('|')
        .map(str::to_owned)
        .collect();
    paid.sort();
    let mut wanted = set.hashes.clone();
    wanted.sort();
    let total: i64 = set.hashes.iter().map(|h| proposal_payment(net, h).1).sum();
    assert!(total <= budget(net, superblock) as i64, "{} exceeds {superblock}'s budget", set.name);
    assert_eq!(paid, wanted, "{superblock}'s trigger pays {}", set.name);
    assert!(
        paid.iter().all(|h| !other.hashes.contains(h)),
        "{superblock}'s trigger pays {paid:?}, some of {} {:?}",
        other.name,
        other.hashes
    );
    eprintln!(
        "gov: trigger {hash} for {superblock} pays {} {paid:?}: {}",
        set.name, entry["DataString"]
    );
    (hash, paid)
}

/// What a proposal's owner can ask, `gobject get`, `list` and `count` and the superblocks'
/// budgets, gets the same replies from rdashd as from the controller at `step`.
fn owners_see_the_same(net: &mut Net, step: &str, proposals: &[String]) {
    let mut asked: Vec<(&str, Value)> =
        proposals.iter().map(|hash| ("gobject", json!(["get", hash]))).collect();
    asked.push(("gobject", json!(["list", "all", "proposals"])));
    asked.push(("gobject", json!(["count"])));
    asked.extend([S1, S2].map(|height| ("getsuperblockbudget", json!([height]))));
    net.wait_until(&format!("the same on rdashd and the controller {step}"), |net| {
        let differ = asked.iter().find_map(|(method, params)| {
            let theirs = net.controller(method, params.clone());
            let ours = net.rdashd.call(method, params.clone());
            (theirs != ours).then(|| (*method, params.clone(), theirs, ours))
        });
        (differ.is_none(), differ)
    });
}

/// The proposal `hash`'s payment as (script, satoshis), read from the controller.
fn proposal_payment(net: &Net, hash: &str) -> (String, i64) {
    let object = net.controller("gobject", json!(["get", hash]));
    let data: Value =
        serde_json::from_str(object["DataString"].as_str().expect("DataString")).unwrap();
    let address = data["payment_address"].as_str().expect("payment_address");
    let info = net.controller("validateaddress", json!([address]));
    let script = info["scriptPubKey"].as_str().expect("scriptPubKey").to_owned();
    (script, satoshis(data["payment_amount"].as_f64().expect("payment_amount")))
}

fn yes_count(net: &Net, hash: &str) -> Value {
    net.controller("gobject", json!(["list", "valid", "triggers"]))[hash]["YesCount"].clone()
}

/// rdashd's votes on `hash` as the controller holds them.
fn rdashd_votes(net: &Net, hash: &str) -> Vec<String> {
    let (txid, n) = &net.mns[0].collateral;
    let votes = net.controller("gobject", json!(["getcurrentvotes", hash, txid, n.to_string()]));
    votes.as_object().expect("votes").values().map(|v| v.as_str().unwrap().to_owned()).collect()
}

fn is_yes_funding(vote: &str, outpoint: &str) -> bool {
    let parts: Vec<&str> = vote.split(':').collect();
    parts.len() >= 4 && parts[0] == outpoint && parts[2] == "yes" && parts[3] == "funding"
}

fn satoshis(coins: f64) -> i64 {
    (coins * 1e8).round() as i64
}

/// The trigger's payments as (script, satoshis), read from the controller.
fn trigger_payments(net: &Net, hash: &str) -> Vec<(String, i64)> {
    let list = net.controller("gobject", json!(["list", "valid", "triggers"]));
    let data: Value =
        serde_json::from_str(list[hash]["DataString"].as_str().expect("DataString")).unwrap();
    let addresses = data["payment_addresses"].as_str().expect("payment_addresses").split('|');
    let amounts = data["payment_amounts"].as_str().expect("payment_amounts").split('|');
    addresses
        .zip(amounts)
        .map(|(address, amount)| {
            let info = net.controller("validateaddress", json!([address]));
            let script = info["scriptPubKey"].as_str().expect("scriptPubKey").to_owned();
            (script, satoshis(amount.parse().expect("an amount")))
        })
        .collect()
}

/// The coinbase outputs of a `getblock <hash> 2` reply as (script, satoshis).
fn coinbase_outputs(block: &Value) -> Vec<(String, i64)> {
    let outs = block["tx"][0]["vout"].as_array().expect("the coinbase outputs");
    outs.iter()
        .map(|o| {
            let script = o["scriptPubKey"]["hex"].as_str().expect("a script").to_owned();
            let value = o["valueSat"].as_i64().or_else(|| o["value"].as_f64().map(satoshis));
            (script, value.expect("a value"))
        })
        .collect()
}

#[test]
fn rdashd_and_dashd_masternodes_vote_yes_on_each_others_triggers_and_pay_the_superblock() {
    let started = Instant::now();
    let Some(version) = dashd_v24() else {
        return;
    };
    eprintln!("gov: {version}");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let Some(mut net) = masternode_net(&runtime, dir.path()) else {
        return;
    };
    let count = net.mns.len();
    for (who, reply) in ["dashd", "rdashd"].iter().zip([
        net.controller("masternode", json!(["count"])),
        net.rdashd.call("masternode", json!(["count"])),
    ]) {
        assert_eq!(reply["enabled"], json!(count), "{who} masternode count: {reply}");
    }
    eprintln!("gov: setup {:.1}s at height {}", started.elapsed().as_secs_f64(), net.height());

    let prepare_at = S1 - SUPERBLOCK_CYCLE + 1;
    while net.height() < prepare_at {
        let n = BATCH.min(prepare_at - net.height());
        net.move_blocks(n);
    }
    eprintln!("gov: mined to {} at {:.1}s", net.height(), started.elapsed().as_secs_f64());

    let t = net.now();
    let (mut first, mut second) = (
        Set {
            name: "set 1",
            hashes: Vec::new(),
            start: t,
            end: t + 3600,
        },
        Set {
            name: "set 2",
            hashes: Vec::new(),
            start: t + 5 * 3600,
            end: t + 29 * 3600,
        },
    );
    let prepared = [
        prepare(&net, "first", t, budget(&net, S1), first.start, first.end),
        prepare(&net, "second", t, budget(&net, S2), second.start, second.end),
    ];
    net.bump(601);
    net.move_blocks(6);
    for (_, collateral) in prepared.iter().flatten() {
        let tx = net.controller("gettransaction", json!([collateral]));
        assert!(tx["confirmations"].as_u64().is_some_and(|c| c >= 6), "collateral {tx}");
    }
    for (data, collateral) in &prepared[0] {
        let hash = net.controller("gobject", json!(["submit", "0", 1, t, data, collateral]));
        first.hashes.push(hash.as_str().expect("an object hash").to_owned());
    }
    for (data, collateral) in &prepared[1] {
        let hash = net.rdashd.call("gobject", json!(["submit", "0", 1, t, data, collateral]));
        second.hashes.push(hash.as_str().expect("an object hash").to_owned());
    }
    let hashes: Vec<String> = first.hashes.iter().chain(&second.hashes).cloned().collect();
    net.wait_until("every node holds the proposals", |net| {
        let present: Vec<Vec<bool>> = hashes
            .iter()
            .map(|h| {
                net.everywhere("gobject", json!(["get", h])).iter().map(Option::is_some).collect()
            })
            .collect();
        (present.iter().flatten().all(|h| *h), present)
    });
    eprintln!("gov: proposals {:?} and {:?} at {}", first.hashes, second.hashes, net.height());
    owners_see_the_same(&mut net, "once submitted", &hashes);

    match_block_hashes(&net);
    let voter = 1;
    let (tip, creator) = fund_on_demand(&mut net, S1, &first, &second, voter, |mn| mn != 0);
    let (hash, paid) = trigger(&mut net, S1, creator, &first, &second);
    net.move_blocks(1);
    let line = format!("{YES}{hash} success");
    net.wait_until("rdashd votes YES on the dashd masternode's trigger", |net| {
        (net.rdashd.debug_log().contains(&line), tail(&net.rdashd.debug_log(), 20))
    });
    let (outpoint, creator_outpoint) = (net.mns[0].outpoint(), net.mns[creator].outpoint());
    net.wait_until("every dashd node counts the YES votes, rdashd's and the creator's", |net| {
        let ours = rdashd_votes(net, &hash);
        let all = net.controller("gobject", json!(["getcurrentvotes", hash]));
        let votes: Vec<&str> =
            all.as_object().expect("votes").values().map(|v| v.as_str().unwrap()).collect();
        let yes = votes
            .iter()
            .filter(|v| net.mns.iter().any(|mn| is_yes_funding(v, &mn.outpoint())))
            .count();
        let counted = yes_count(net, &hash);
        let dashd: Vec<Option<Value>> = std::iter::once(&net.ctx.controller)
            .chain(&net.ctx.masternodes)
            .map(|n| {
                n.try_rpc_call("gobject", &[json!("get"), json!(hash)])
                    .map(|o| o["FundingResult"]["YesCount"].clone())
            })
            .collect();
        let done = ours.iter().filter(|v| is_yes_funding(v, &outpoint)).count() == 1
            && votes.iter().any(|v| is_yes_funding(v, &creator_outpoint))
            && counted == json!(yes)
            && dashd.iter().all(|c| c.as_ref() == Some(&counted));
        (done, (counted, dashd, all))
    });
    eprintln!(
        "gov: case A at {S1}: masternode {creator} created {hash} at tip {tip}, rdashd voted YES; \
         YesCount {} on every dashd node; pays {paid:?}",
        yes_count(&net, &hash)
    );
    net.mine_to(S1);
    net.move_blocks(3);
    owners_see_the_same(&mut net, "after the first superblock", &hashes);

    while net.height() < S2 - MATURITY_WINDOW - 2 {
        for _ in 0..3 {
            net.bump(900);
            std::thread::sleep(Duration::from_secs(1));
        }
        net.move_blocks(1);
    }
    eprintln!(
        "gov: at {} by {:.1}h past the proposals",
        net.height(),
        (net.now() - t) as f64 / 3600.0
    );

    let (tip, creator) = fund_on_demand(&mut net, S2, &second, &first, voter, |mn| mn == 0);
    // The first set has expired, and every node forgets it in its own time.
    owners_see_the_same(&mut net, "once funded", &second.hashes);
    let (hash, paid) = trigger(&mut net, S2, creator, &second, &first);
    let line = format!("{YES}{hash} success");
    net.wait_until("rdashd votes YES on its trigger", |net| {
        (net.rdashd.debug_log().contains(&line), tail(&net.rdashd.debug_log(), 20))
    });
    net.move_blocks(1);
    net.wait_until("every dashd masternode votes YES on rdashd's trigger", |net| {
        let voted: Vec<bool> =
            (0..net.ctx.masternodes.len()).map(|i| net.masternode_log(i).contains(&line)).collect();
        (voted.iter().all(|v| *v), voted)
    });
    net.wait_until("the controller counts every masternode's vote", |net| {
        let yes = yes_count(net, &hash);
        (yes == json!(count), yes)
    });
    eprintln!("gov: case B at {S2}: rdashd created {hash} at tip {tip}; YesCount {count}");

    let mut payments = trigger_payments(&net, &hash);
    let mut owed: Vec<(String, i64)> = paid.iter().map(|h| proposal_payment(&net, h)).collect();
    payments.sort();
    owed.sort();
    assert!(!payments.is_empty(), "the trigger's payments");
    assert_eq!(payments, owed, "the trigger's payments and {}'s proposals {paid:?}", second.name);
    net.mine_to(S2 - 1);
    let mark = net.rdashd.debug_log().len();
    let miner = 1;
    let tip = net.mine_on_masternode(miner - 1);
    assert_eq!(net.height(), S2);
    let valid = format!("Valid superblock at height {S2}:");
    let log = net.rdashd.wait_for_line(mark, &valid);
    eprintln!("gov: rdashd: {}", log.lines().find(|l| l.contains(&valid)).unwrap_or_default());
    let theirs = coinbase_outputs(&net.controller("getblock", json!([tip, 2])));
    let ours = coinbase_outputs(&net.rdashd.call("getblock", json!([tip, 2])));
    assert_eq!(theirs, ours, "the {S2} coinbase outputs");
    for payment in &payments {
        assert!(theirs.contains(payment), "{S2}'s coinbase {theirs:?} misses {payment:?}");
    }
    eprintln!("gov: masternode {miner} mined {S2} {tip}, its coinbase pays {payments:?}");
    match_block_hashes(&net);
    owners_see_the_same(&mut net, "once paid", &second.hashes);
    net.move_blocks(3);
    eprintln!("gov: tip {} at {:.1}s", net.height(), started.elapsed().as_secs_f64());
}

/// At the tip before a funded superblock, rdashd's `getblocktemplate` and a dashd masternode's
/// carry the same `superblock` array, which pays the trigger, and the same masternode payments
/// and coinbase value. rdashd then mines the superblock, every dashd node takes it as its best
/// block, rdashd validates it, and its coinbase pays the trigger.
// Core: src/masternode/payments.cpp:445-475; src/rpc/mining.cpp:950-980
#[test]
fn rdashd_templates_and_mines_a_funded_superblock_as_a_dashd_masternode_does() {
    let started = Instant::now();
    let Some(version) = dashd_v24() else {
        return;
    };
    eprintln!("mix: {version}");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let Some(mut net) = masternode_net(&runtime, dir.path()) else {
        return;
    };
    let count = net.mns.len();
    let prepare_at = S1 - SUPERBLOCK_CYCLE + 1;
    while net.height() < prepare_at {
        let n = BATCH.min(prepare_at - net.height());
        net.move_blocks(n);
    }
    let t = net.now();
    let first = Set {
        name: "set 1",
        hashes: Vec::new(),
        start: t,
        end: t + 3600,
    };
    let mut second = Set {
        name: "set 2",
        hashes: Vec::new(),
        start: t + 5 * 3600,
        end: t + 29 * 3600,
    };
    let prepared = prepare(&net, "second", t, budget(&net, S2), second.start, second.end);
    net.bump(601);
    net.move_blocks(6);
    for (data, collateral) in &prepared {
        let hash = net.controller("gobject", json!(["submit", "0", 1, t, data, collateral]));
        second.hashes.push(hash.as_str().expect("an object hash").to_owned());
    }
    let hashes = second.hashes.clone();
    net.wait_until("every node holds the proposals", |net| {
        let present: Vec<Vec<bool>> = hashes
            .iter()
            .map(|h| {
                net.everywhere("gobject", json!(["get", h])).iter().map(Option::is_some).collect()
            })
            .collect();
        (present.iter().flatten().all(|h| *h), present)
    });
    net.mine_to(S1);
    net.move_blocks(3);
    while net.height() < S2 - MATURITY_WINDOW - 2 {
        for _ in 0..3 {
            net.bump(900);
            std::thread::sleep(Duration::from_secs(1));
        }
        net.move_blocks(1);
    }

    let (tip, creator) = fund_on_demand(&mut net, S2, &second, &first, 1, |_| true);
    let (hash, paid) = trigger(&mut net, S2, creator, &second, &first);
    net.move_blocks(1);
    net.wait_until("every node counts every masternode's YES vote", |net| {
        let counts: Vec<Option<Value>> = net
            .everywhere("gobject", json!(["get", hash]))
            .into_iter()
            .map(|o| o.map(|o| o["FundingResult"]["YesCount"].clone()))
            .collect();
        (counts.iter().all(|c| *c == Some(json!(count))), counts)
    });
    let payments = trigger_payments(&net, &hash);
    assert!(!payments.is_empty(), "the trigger's payments");
    eprintln!("mix: masternode {creator} created {hash} for {S2} at tip {tip}, paying {paid:?}");

    net.mine_to(S2 - 1);
    let tip = net.controller("getbestblockhash", json!([]));
    let ours = net.rdashd.call("getblocktemplate", json!([]));
    let theirs = net.ctx.masternodes[0].rpc_call("getblocktemplate", &[]);
    for (who, gbt) in [("rdashd", &ours), ("dashd", &theirs)] {
        assert_eq!(gbt["previousblockhash"], tip, "{who}'s template parent");
        assert_eq!(gbt["height"], json!(S2), "{who}'s template height");
    }
    let view = |t: &Value| {
        let fields = ["superblock", "superblocks_started", "superblocks_enabled", "masternode"];
        json!([fields.map(|f| &t[f]), t["coinbasevalue"]])
    };
    assert_eq!(
        view(&ours),
        view(&theirs),
        "the templates at {}: rdashd {ours}, dashd {theirs}",
        S2 - 1
    );
    let superblock: Vec<(String, i64)> = ours["superblock"]
        .as_array()
        .expect("the superblock array")
        .iter()
        .map(|p| {
            let script = p["script"].as_str().expect("a script").to_owned();
            (script, p["amount"].as_i64().expect("an amount"))
        })
        .collect();
    assert_eq!(superblock, payments, "the template's superblock array and the trigger");

    let mark = net.rdashd.debug_log().len();
    net.bump(MOVE_BUMP);
    let addr = net.ctx.controller.get_new_address().to_string();
    let mined = net.rdashd.call("generatetoaddress", json!([1, addr]));
    let block = mined[0].as_str().expect("a block hash").to_owned();
    net.sync_tip(&block);
    assert_eq!(net.height(), S2);
    let valid = format!("Valid superblock at height {S2}:");
    let log = net.rdashd.wait_for_line(mark, &valid);
    eprintln!("mix: rdashd: {}", log.lines().find(|l| l.contains(&valid)).unwrap_or_default());
    let theirs = coinbase_outputs(&net.controller("getblock", json!([block, 2])));
    let ours = coinbase_outputs(&net.rdashd.call("getblock", json!([block, 2])));
    assert_eq!(theirs, ours, "the {S2} coinbase outputs");
    assert!(theirs.ends_with(&payments), "{S2}'s coinbase {theirs:?} ends with {payments:?}");
    eprintln!("mix: rdashd mined {S2} {block}, its coinbase pays {payments:?}");
    match_block_hashes(&net);
    eprintln!("mix: tip {} at {:.1}s", net.height(), started.elapsed().as_secs_f64());
}

/// Sets every node's mocktime to `time`; the caller moves the schedulers.
fn set_time(net: &Net, time: u64) {
    for node in std::iter::once(&net.ctx.controller).chain(&net.ctx.masternodes) {
        node.try_rpc_call("setmocktime", &[json!(time)]).expect("setmocktime");
    }
    net.rdashd.call("setmocktime", json!([time]));
}

/// The controller mines `n` blocks with no mocktime bump, and every node syncs to its tip.
fn generate(net: &Net, n: u64) {
    let addr = net.ctx.controller.get_new_address();
    net.ctx.controller.generate_blocks(n, &addr);
    net.sync_tip(&net.ctx.controller.get_best_block_hash().to_string());
}

/// Core's `have_trigger_for_height`: every node lists a valid trigger for `height` with
/// `AbsoluteYesCount` above 0.
fn have_trigger_for_height(net: &Net, height: u64) -> (bool, Vec<Option<Value>>) {
    let lists = net.everywhere("gobject", json!(["list", "valid", "triggers"]));
    let done = lists.iter().all(|l| {
        l.as_ref().is_some_and(|l| {
            Net::triggers(l, height)
                .iter()
                .any(|(_, t)| t["AbsoluteYesCount"].as_i64().is_some_and(|y| y > 0))
        })
    });
    (done, lists)
}

/// The debug logs of the controller, each dashd masternode, then rdashd.
fn logs(net: &Net) -> Vec<(String, String)> {
    let dashd = std::iter::once(&net.ctx.controller).chain(&net.ctx.masternodes);
    let mut out: Vec<(String, String)> = dashd
        .enumerate()
        .map(|(i, node)| {
            (format!("dashd node {i}"), read_log(&node.datadir().join("regtest/debug.log")))
        })
        .collect();
    out.push(("rdashd".to_owned(), net.rdashd.debug_log()));
    out
}

/// A debug log, with any bytes that are not UTF-8 replaced.
fn read_log(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Each node's log length, for `wait_for_line_everywhere`.
fn log_marks(net: &Net) -> Vec<usize> {
    logs(net).iter().map(|(_, log)| log.len()).collect()
}

/// Waits until every node's log past its `marks` holds `line`; panics with the tails of those
/// that do not.
fn wait_for_line_everywhere(net: &Net, marks: &[usize], line: &str) {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let missing: Vec<(String, String)> = logs(net)
            .into_iter()
            .zip(marks)
            .filter(|((_, log), mark)| !log.get(**mark..).unwrap_or_default().contains(line))
            .map(|((who, log), mark)| (who, tail(log.get(*mark..).unwrap_or_default(), 20)))
            .collect();
        if missing.is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "never logged {line:?}: {missing:#?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Core's feature_governance_cl.py with rdashd as one of the masternodes: (superblock cycle + 1)
/// blocks past the superblock every node logs governance's tip at the chain's height; 5 minutes
/// on, the scheduled clean drops the expired trigger, and 10 minutes after that it has erased
/// every object. Core's isolated node 5 and its reconnect are left out.
// Core: test/functional/feature_governance_cl.py:60-171
#[test]
fn rdashd_logs_the_governance_tip_and_clean_lines_as_dashd_masternodes_do() {
    let Some(version) = dashd_v24() else {
        return;
    };
    eprintln!("gov-clean: {version}");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let Some(mut net) = masternode_net(&runtime, dir.path()) else {
        return;
    };
    for (i, mn) in net.ctx.masternodes.iter().enumerate() {
        for _ in 0..10 {
            if mn.try_rpc_call("mnsync", &[json!("status")]).expect("mnsync")["IsSynced"]
                == json!(true)
            {
                break;
            }
            mn.try_rpc_call("mnsync", &[json!("next")]);
        }
        let synced = mn.try_rpc_call("mnsync", &[json!("status")]).expect("mnsync");
        assert_eq!(synced["IsSynced"], json!(true), "masternode {i}'s mnsync: {synced}");
    }
    // Regtest's superblocks start at 1500: the cycle Core's steps start from is the one before S1.
    while net.height() < S1 - SUPERBLOCK_CYCLE - 1 {
        let n = BATCH.min(S1 - SUPERBLOCK_CYCLE - 1 - net.height());
        net.move_blocks(n);
    }

    // Core :60-64
    let n = SUPERBLOCK_CYCLE - net.height() % SUPERBLOCK_CYCLE;
    net.bump(CL_BLOCK_SECONDS * n);
    generate(&net, n);

    // Core :66-88
    let t = net.now();
    let end = t + 20 * CL_BLOCK_SECONDS as i64;
    let next = net.height() + SUPERBLOCK_CYCLE;
    let prepared = prepare(&net, "clean", t, budget(&net, next), t, end);
    net.bump(60 * 10 + 1);
    generate(&net, 6);
    assert_eq!(net.controller("gobject", json!(["list"])), json!({}), "objects before submit");
    let hashes: Vec<String> = prepared
        .iter()
        .map(|(data, collateral)| {
            let hash = net.controller("gobject", json!(["submit", "0", 1, t, data, collateral]));
            hash.as_str().expect("an object hash").to_owned()
        })
        .collect();
    let listed = net.controller("gobject", json!(["list"]));
    assert_eq!(listed.as_object().map(|l| l.len()), Some(2), "objects after submit: {listed}");

    // Core :94-101
    let count = json!(net.mns.len());
    for hash in &hashes {
        net.controller("gobject", json!(["vote-many", hash, "funding", "yes"]));
    }
    net.wait_until("every node counts every masternode's funding vote", |net| {
        let counts: Vec<Option<Value>> = hashes
            .iter()
            .flat_map(|h| net.everywhere("gobject", json!(["get", h])))
            .map(|o| o.map(|o| o["FundingResult"]["YesCount"].clone()))
            .collect();
        (counts.iter().all(|c| c.as_ref() == Some(&count)), counts)
    });
    let none = net.controller("gobject", json!(["list", "valid", "triggers"]));
    assert_eq!(none, json!({}), "the controller's triggers");
    eprintln!("gov-clean: proposals {hashes:?} to {end} funded at {}", net.height());

    // Core :103-120
    let immaturity = SUPERBLOCK_CYCLE - MATURITY_WINDOW;
    let n = immaturity.checked_sub(net.height() % SUPERBLOCK_CYCLE).expect("n >= 0");
    net.bump(CL_BLOCK_SECONDS * n);
    generate(&net, n);
    let superblock = net.height() / SUPERBLOCK_CYCLE * SUPERBLOCK_CYCLE + SUPERBLOCK_CYCLE;
    assert_eq!(superblock, next, "the superblock the proposals were sized for");
    net.wait_until("every node has a trigger for the superblock", |net| {
        have_trigger_for_height(net, superblock)
    });

    // Core :122-130
    let n = SUPERBLOCK_CYCLE - net.height() % SUPERBLOCK_CYCLE;
    assert!(n > 1, "{n}");
    net.bump(CL_BLOCK_SECONDS * (n - 1));
    generate(&net, n - 1);
    net.wait_until("every node still has the trigger", |net| {
        have_trigger_for_height(net, superblock)
    });

    // Core :132-135
    net.bump(CL_BLOCK_SECONDS);
    generate(&net, 1);
    assert_eq!(net.height(), superblock);
    eprintln!("gov-clean: superblock {superblock} mined");

    // Core :137-145
    for _ in 0..SUPERBLOCK_CYCLE {
        net.bump(CL_BLOCK_SECONDS);
        generate(&net, 1);
    }
    let left = net.controller("gobject", json!(["list", "valid", "triggers"]));
    assert!(left.as_object().is_some_and(|l| !l.is_empty()), "the controller's triggers: {left}");
    let (all, lists) = have_trigger_for_height(&net, superblock + SUPERBLOCK_CYCLE);
    assert!(!all, "every node has a trigger for {}: {lists:?}", superblock + SUPERBLOCK_CYCLE);
    // A node's own 5-minute clean may drop the expired trigger before the bump below.
    let mut before_tip = Some(log_marks(&net));
    net.bump(CL_BLOCK_SECONDS);
    generate(&net, 1);

    // Core :147-159
    let tip = net.height();
    let marks = vec![0; net.ctx.masternodes.len() + 2];
    let line = format!("CGovernanceManager::UpdatedBlockTip -- nCachedBlockHeight: {tip}\n");
    wait_for_line_everywhere(&net, &marks, &line);
    eprintln!("gov-clean: every node logged {:?}", line.trim_end());

    // Core :161-171
    let mut time = net.now() as u64;
    for (delta, expected) in [
        (5 * 60, "SuperblockManager::Clean -- Removing trigger object"),
        (10 * 60, "UpdateCachesAndClean -- Governance Objects: 0"),
    ] {
        time += delta;
        let marks = before_tip.take().unwrap_or_else(|| log_marks(&net));
        set_time(&net, time);
        for node in std::iter::once(&net.ctx.controller).chain(&net.ctx.masternodes) {
            node.try_rpc_call("mockscheduler", &[json!(delta)]).expect("mockscheduler");
        }
        net.rdashd.call("mockscheduler", json!([delta]));
        wait_for_line_everywhere(&net, &marks, expected);
        if delta == 5 * 60 {
            let ours = net.rdashd.debug_log();
            let from = marks[marks.len() - 1];
            let at = |text: &str| ours[from..].find(text).map(|i| from + i);
            let (tip_at, removed_at) =
                (at(&line).expect("rdashd's tip line"), at(expected).unwrap());
            assert!(tip_at < removed_at, "rdashd removed the trigger before the {tip} tip");
            let removed = ours[removed_at..].lines().next().unwrap();
            let data = removed.split_once(&format!("{expected} ")).expect("the trigger's data").1;
            let data: Value = serde_json::from_str(data).expect("the trigger's data is JSON");
            assert_eq!(
                data["event_block_height"],
                json!(superblock),
                "rdashd's removal line: {removed}"
            );
        }
        eprintln!("gov-clean: every node logged {expected:?} {delta} s on");
    }
    for (i, list) in
        net.everywhere("gobject", json!(["list", "valid", "triggers"])).iter().enumerate()
    {
        assert_eq!(list, &Some(json!({})), "node {i}'s triggers");
    }
}
