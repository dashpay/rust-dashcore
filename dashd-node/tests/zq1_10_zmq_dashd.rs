//! ZQ1-10: the Dash ZMQ topics on setup-dashd's masternode network (a controller and four
//! masternodes, dashd at `DASHD_PATH`) with a live DKG cycle. rdashd runs in this process as a
//! `-watchquorums` observer that syncs from the controller and publishes every Dash topic to one
//! SUB peer; each body is checked against the Core nodes' own bytes for the same object.
//!
//! 1. A block the network ChainLocks: `hashchainlock`, `rawchainlock` (the controller's
//!    `getblock <hash> 0`) and `rawchainlocksig` (that block, then `getbestchainlock`'s `hex`).
//! 2. A transaction the network InstantSend-locks: `hashtxlock`, `rawtxlock` (the controller's
//!    `getrawtransaction`) and `rawtxlocksig` (that transaction, then `getislocks`' `hex`).
//! 3. A conflicting spend of the locked transaction's input to rdashd's `sendrawtransaction`:
//!    `tx-txlock-conflict`, then `hashinstantsenddoublespend` and `rawinstantsenddoublespend`, each
//!    the new transaction then the locked one.
//! 4. `quorum sign` on the Core masternodes: `hashrecoveredsig` (the message hash) and
//!    `rawrecoveredsig`, the `qsigrec` a raw peer subscribed on a quorum member receives.
//! 5. A Core proposal and a funding vote: the governance hash topics match Core's RPC hex in
//!    display order, and the raw topics match the controller's `govobj` and `govobjvote` replies.
//!    Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:286-304, :457-473
//!
//! Needs setup-dashd's environment (`DASHD_PATH`, `DASHD_MN_DATADIR`); `SKIP_DASHD_TESTS` skips.

mod zmtp;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use dash_args::ArgsManager;
use dash_consensus::hash::sha256d;
use dash_spv::test_utils::{MasternodeTestContext, retain_test_dir};
use dashd_masternode::sync::{MASTERNODE_SYNC_TICK_SECONDS, MASTERNODE_SYNC_TIMEOUT_SECONDS};
use dashd_node::Node;
use dashd_node::init::{init_config, setup_server_args};
use dashd_node::logging::{CoreSubscriber, Logger};
use dashd_node::ui::Ui;
use serde_json::{Value, json};
use zmtp::{Message, Sub};

/// `Consensus::LLMQType::LLMQ_TEST`.
const LLMQ_TEST: u8 = 100;
// Core: v24.0.3 src/protocol.h:508-509
const MSG_GOVERNANCE_OBJECT: u32 = 17;
const MSG_GOVERNANCE_OBJECT_VOTE: u32 = 18;
/// `MSG_QUORUM_RECOVERED_SIG` (`protocol.h`).
const MSG_QUORUM_RECOVERED_SIG: u32 = 28;
/// Regtest's message start (`chainparams.cpp`, CRegTestParams `pchMessageStart`).
const MAGIC: [u8; 4] = [0xfc, 0xc1, 0xb7, 0xdc];
/// dashd 23.1's `PROTOCOL_VERSION` (`version.h`).
const VERSION: i32 = 70240;
/// `CRecoveredSig`'s serialization: type, quorum hash, id, message hash, then the signature.
const SIG_AT: usize = 1 + 32 * 3;
const DEADLINE: Duration = Duration::from_secs(180);
/// The conflicting spends' fees, in duffs.
const FEES: [i64; 2] = [100_000, 200_000];
/// The topics rdashd publishes here: `hashblock`, for the subscription's sync, and every Dash one.
const TOPICS: [&str; 15] = [
    "hashblock",
    "hashchainlock",
    "hashgovernanceobject",
    "hashgovernancevote",
    "hashinstantsenddoublespend",
    "hashrecoveredsig",
    "hashtxlock",
    "rawchainlock",
    "rawchainlocksig",
    "rawgovernanceobject",
    "rawgovernancevote",
    "rawinstantsenddoublespend",
    "rawrecoveredsig",
    "rawtxlock",
    "rawtxlocksig",
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// `uint256::GetHex`: the bytes reversed.
fn display(bytes: &[u8]) -> String {
    bytes.iter().rev().map(|b| format!("{b:02x}")).collect()
}

fn rand_nonce() -> u64 {
    use std::hash::{BuildHasher as _, RandomState};
    RandomState::new().hash_one(Instant::now())
}

/// A raw v1 P2P peer.
struct Peer {
    stream: TcpStream,
    name: &'static str,
}

impl Peer {
    /// Connects to `port` and completes the version handshake at mocktime `time`, then a
    /// `ping`/`pong` round, so the node has processed our `verack`.
    fn connect(name: &'static str, port: u16, time: i64) -> Peer {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("the node listens");
        stream.set_read_timeout(Some(DEADLINE)).unwrap();
        let mut peer = Peer {
            stream,
            name,
        };
        let mut version = Vec::new();
        version.extend(VERSION.to_le_bytes());
        version.extend(0u64.to_le_bytes());
        version.extend(time.to_le_bytes());
        for _ in 0..2 {
            version.extend(0u64.to_le_bytes());
            version.extend([0u8; 10]);
            version.extend([0xff, 0xff, 127, 0, 0, 1]);
            version.extend(0u16.to_be_bytes());
        }
        version.extend(rand_nonce().to_le_bytes());
        version.push(0);
        version.extend((-1i32).to_le_bytes());
        version.push(1);
        version.extend([0u8; 32]);
        version.push(0);
        peer.send("version", &version);
        let (mut version_seen, mut verack_seen) = (false, false);
        while !(version_seen && verack_seen) {
            let (command, _) = peer.recv();
            match command.as_str() {
                "version" => {
                    version_seen = true;
                    peer.send("verack", &[]);
                }
                "verack" => verack_seen = true,
                _ => {}
            }
        }
        peer.barrier();
        peer
    }

    fn send(&mut self, command: &str, payload: &[u8]) {
        let mut name = [0u8; 12];
        name[..command.len()].copy_from_slice(command.as_bytes());
        let mut message = MAGIC.to_vec();
        message.extend(name);
        message.extend(u32::try_from(payload.len()).unwrap().to_le_bytes());
        message.extend(&sha256d(payload)[..4]);
        message.extend(payload);
        self.stream.write_all(&message).unwrap_or_else(|e| panic!("{}: send: {e}", self.name));
    }

    /// The next message, with a `ping` answered on the way.
    fn recv(&mut self) -> (String, Vec<u8>) {
        loop {
            let mut header = [0u8; 24];
            self.stream
                .read_exact(&mut header)
                .unwrap_or_else(|e| panic!("{}: read: {e}", self.name));
            assert_eq!(header[..4], MAGIC, "{}: a v1 message", self.name);
            let command =
                String::from_utf8(header[4..16].iter().copied().take_while(|b| *b != 0).collect())
                    .expect("an ASCII command");
            let len = u32::from_le_bytes(header[16..20].try_into().unwrap());
            let mut payload = vec![0u8; len as usize];
            self.stream.read_exact(&mut payload).expect("the payload");
            if command == "ping" {
                self.send("pong", &payload);
                continue;
            }
            return (command, payload);
        }
    }

    /// A `ping` and its `pong`; the messages received on the way.
    fn barrier(&mut self) -> Vec<(String, Vec<u8>)> {
        let nonce = rand_nonce().to_le_bytes();
        self.send("ping", &nonce);
        let mut seen = Vec::new();
        let started = Instant::now();
        loop {
            assert!(started.elapsed() < DEADLINE, "{}: no pong", self.name);
            let (command, payload) = self.recv();
            if command == "pong" && payload == nonce {
                return seen;
            }
            seen.push((command, payload));
        }
    }

    /// Fetches the Core payload for one inventory entry identified by its RPC display hash.
    // Core: v24.0.3 src/governance/net_governance.cpp:284-300
    fn get_governance(&mut self, kind: u32, hash: &str, command: &str) -> Vec<u8> {
        let mut inventory = vec![1];
        inventory.extend(kind.to_le_bytes());
        inventory.extend(unhex(hash).into_iter().rev());
        self.send("getdata", &inventory);
        let deadline = Instant::now() + DEADLINE;
        loop {
            assert!(Instant::now() < deadline, "Core did not serve {command} {hash}");
            let (received, payload) = self.recv();
            if received == command {
                return payload;
            }
            assert_ne!((received.as_str(), &payload), ("notfound", &inventory), "{command} {hash}");
        }
    }

    /// The recovered signature of (`id`, `msg`) as a Core masternode relays it to a peer that
    /// sent `qsendrecsigs`: announced by INV and fetched, or pushed as `qsigrec`.
    fn recsig_for(&mut self, id: &[u8; 32], msg: &[u8; 32]) -> Vec<u8> {
        let request = [&id[..], &msg[..]].concat();
        let started = Instant::now();
        loop {
            assert!(started.elapsed() < DEADLINE, "{}: no recovered signature", self.name);
            let (command, payload) = self.recv();
            match command.as_str() {
                "qsigrec" if payload.get(33..SIG_AT) == Some(&request[..]) => return payload,
                "inv" => {
                    let kind = MSG_QUORUM_RECOVERED_SIG.to_le_bytes();
                    for item in payload[1..].chunks(36).filter(|i| i[..4] == kind) {
                        self.send("getdata", &[&[1u8][..], item].concat());
                    }
                }
                _ => {}
            }
        }
    }
}

/// rdashd's notifications, read on their own thread so that no read times out mid-frame.
struct Feed {
    rx: Receiver<Message>,
    seen: Vec<Message>,
}

impl Feed {
    fn connect(socket: SocketAddr) -> Feed {
        let mut sub = Sub::connect(socket, &TOPICS, DEADLINE);
        sub.set_timeout(Duration::from_secs(3600));
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            while let Ok(message) = sub.recv() {
                if tx.send(message).is_err() {
                    break;
                }
            }
        });
        Feed {
            rx,
            seen: Vec::new(),
        }
    }

    /// The body of the first unclaimed `topic` message `want` accepts, claimed, within the
    /// deadline.
    fn find(&mut self, topic: &str, what: &str, want: impl Fn(&[u8]) -> bool) -> Vec<u8> {
        let deadline = Instant::now() + DEADLINE;
        let mut at = 0;
        loop {
            while at < self.seen.len() {
                if self.seen[at].0 == topic && want(&self.seen[at].1) {
                    return self.seen.remove(at).1;
                }
                at += 1;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(left) {
                Ok(message) => self.seen.push(message),
                Err(_) => panic!("no {topic} {what}; unclaimed: {:?}", self.topics()),
            }
        }
    }

    /// Every `topic` message so far, once there are `count`, claimed, in order.
    fn all(&mut self, topic: &str, count: usize) -> Vec<Vec<u8>> {
        let deadline = Instant::now() + DEADLINE;
        while self.seen.iter().filter(|m| m.0 == topic).count() < count {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(left) {
                Ok(message) => self.seen.push(message),
                Err(_) => panic!("fewer than {count} {topic}; unclaimed: {:?}", self.topics()),
            }
        }
        let (taken, kept) = std::mem::take(&mut self.seen).into_iter().partition(|m| m.0 == topic);
        self.seen = kept;
        taken.into_iter().map(|m: Message| m.1).collect()
    }

    fn topics(&self) -> Vec<&str> {
        self.seen.iter().map(|m| m.0.as_str()).collect()
    }
}

/// The process's one logger, behind the global subscriber; rdashd starts it in its init.
fn logger() -> Arc<Logger> {
    static LOGGER: OnceLock<Arc<Logger>> = OnceLock::new();
    Arc::clone(LOGGER.get_or_init(|| {
        let logger = Arc::new(Logger::new());
        tracing::subscriber::set_global_default(CoreSubscriber::new(Arc::clone(&logger)))
            .expect("the only global subscriber");
        logger
    }))
}

/// rdashd in this process, with RPC and a P2P listener on loopback, and the controller as an added
/// node: `-connect` would stop the masternode connections a watcher makes to quorum members
/// (Core's `ThreadOpenMasternodeConnections`).
// Core: v24.0.3 src/net.cpp:3418-3420
struct Rdashd {
    node: Option<Node>,
    datadir: PathBuf,
    rpc_port: u16,
    p2p_port: u16,
}

impl Rdashd {
    fn start(datadir: &Path, controller: u16, mocktime: i64, extra: &[String]) -> Rdashd {
        let rpc_port = node_test_ports::free_port();
        let p2p_port = node_test_ports::free_port();
        let mut argv: Vec<String> = [
            "rdashd".to_owned(),
            "-regtest".to_owned(),
            format!("-datadir={}", datadir.display()),
            "-printtoconsole=0".to_owned(),
            "-server=1".to_owned(),
            format!("-rpcport={rpc_port}"),
            "-rpcuser=zq1".to_owned(),
            "-rpcpassword=zq1".to_owned(),
            "-listen=1".to_owned(),
            format!("-bind=127.0.0.1:{p2p_port}"),
            format!("-port={p2p_port}"),
            format!("-addnode=127.0.0.1:{controller}"),
            format!("-mocktime={mocktime}"),
            "-whitelist=127.0.0.1".to_owned(),
            "-watchquorums=1".to_owned(),
            "-debug=zmq".to_owned(),
            "-debug=llmq".to_owned(),
            "-debug=instantsend".to_owned(),
            "-debug=chainlocks".to_owned(),
        ]
        .into();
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
        rdashd
    }

    fn reply(&self, method: &str, params: Value) -> Option<Value> {
        let body = json!({"method": method, "params": params, "id": 1}).to_string();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic enExOnpxMQ==\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(("127.0.0.1", self.rpc_port)).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(300))).ok()?;
        stream.write_all(request.as_bytes()).ok()?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply).ok()?;
        let (_, body) = reply.split_once("\r\n\r\n")?;
        serde_json::from_str(body).ok()
    }

    fn try_call(&self, method: &str, params: Value) -> Option<Value> {
        self.reply(method, params).and_then(|r| r["error"].is_null().then(|| r["result"].clone()))
    }

    fn call(&self, method: &str, params: Value) -> Value {
        let reply = self.reply(method, params.clone()).expect("a reply");
        assert!(reply["error"].is_null(), "rdashd {method} {params}: {}", reply["error"]);
        reply["result"].clone()
    }

    /// Sets rdashd's mocktime to the controller's tip time and waits until it has that tip.
    fn follow(&self, ctx: &MasternodeTestContext) {
        self.call("setmocktime", json!([tip_time(ctx)]));
        let tip = ctx.controller.get_best_block_hash().to_string();
        let deadline = Instant::now() + Duration::from_secs(600);
        while self.try_call("getbestblockhash", json!([])).as_ref().and_then(Value::as_str)
            != Some(tip.as_str())
        {
            assert!(Instant::now() < deadline, "rdashd never reached {tip}");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// The controller's sporks, fetched with `getsporks` and sent to rdashd, until rdashd has the
    /// controller's InstantSend and ChainLocks sporks. dashd 23.1 sends sporks only when asked.
    fn take_sporks(&self, ctx: &MasternodeTestContext) {
        let time = tip_time(ctx);
        let mut controller = Peer::connect("sporks", ctx.controller.p2p_port(), time);
        controller.send("getsporks", &[]);
        let sporks: Vec<Vec<u8>> = controller
            .barrier()
            .into_iter()
            .filter(|(command, _)| command == "spork")
            .map(|(_, payload)| payload)
            .collect();
        assert!(!sporks.is_empty(), "the controller has sporks");
        let mut relay = Peer::connect("relay", self.p2p_port, time);
        for spork in &sporks {
            relay.send("spork", spork);
        }
        relay.barrier();
        let core = core(ctx, "spork", &["active".into()]);
        let active = self.call("spork", json!(["active"]));
        for spork in ["SPORK_2_INSTANTSEND_ENABLED", "SPORK_19_CHAINLOCKS_ENABLED"] {
            assert_eq!(core[spork], json!(true), "{core}");
            assert_eq!(active[spork], json!(true), "{active}");
        }
    }

    /// Core's `force_finish_mnsync` without `mnsync next`: each asset times out once mocktime
    /// passes `MASTERNODE_SYNC_TIMEOUT_SECONDS`, and quorum connections are checked only after.
    // Core: v24.0.3 src/node/sync_manager.cpp:138-317; src/llmq/net_quorum.cpp:395
    fn finish_mnsync(&self, mut time: i64) {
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
        std::fs::read_to_string(self.datadir.join("regtest/debug.log")).unwrap_or_default()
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

fn core(ctx: &MasternodeTestContext, method: &str, params: &[Value]) -> Value {
    ctx.controller
        .try_rpc_call(method, params)
        .unwrap_or_else(|| panic!("controller {method} {params:?}"))
}

/// The controller's tip block time: the network's mocktime follows it.
fn tip_time(ctx: &MasternodeTestContext) -> i64 {
    let tip = ctx.controller.get_best_block_hash().to_string();
    core(ctx, "getblock", &[tip.into()])["time"].as_i64().expect("a block time")
}

/// The network's spork address, of the key setup-dashd's Core nodes sign sporks with.
fn spork_address(ctx: &MasternodeTestContext) -> String {
    let key = format!("pkh({})", ctx.metadata.spork_private_key);
    let descriptor = core(ctx, "getdescriptorinfo", &[key.into()])["descriptor"].clone();
    core(ctx, "deriveaddresses", &[descriptor])[0].as_str().unwrap().to_owned()
}

/// Polls `done` every 200 ms until it holds or the deadline passes; whether it held.
fn eventually(mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + DEADLINE;
    while !done() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    true
}

/// A duff amount as an RPC amount string.
fn amount(duffs: i64) -> String {
    format!("{}.{:08}", duffs / 100_000_000, duffs % 100_000_000)
}

/// Two spends of one confirmed controller output, each to a new address paying its [`FEES`]
/// entry, signed by the controller's wallet: their hex.
fn conflicting_spends(ctx: &MasternodeTestContext) -> [String; 2] {
    let unspent = core(ctx, "listunspent", &[2.into()]);
    let coin = unspent
        .as_array()
        .unwrap()
        .iter()
        .find(|u| {
            let value = u["amount"].as_f64().unwrap();
            u["spendable"] == json!(true) && value > 1.0 && value < 1000.0
        })
        .unwrap_or_else(|| panic!("a spendable controller output: {unspent}"))
        .clone();
    let value = (coin["amount"].as_f64().unwrap() * 1e8).round() as i64;
    FEES.map(|fee| {
        let to = core(ctx, "getnewaddress", &[]);
        let raw = core(
            ctx,
            "createrawtransaction",
            &[
                json!([{"txid": coin["txid"], "vout": coin["vout"]}]),
                json!({to.as_str().unwrap(): amount(value - fee)}),
            ],
        );
        let signed = core(ctx, "signrawtransactionwithwallet", &[raw]);
        assert_eq!(signed["complete"], json!(true), "{signed}");
        signed["hex"].as_str().unwrap().to_owned()
    })
}

#[test]
fn rdashd_publishes_the_dash_topics_with_core_bytes() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let Some(mut ctx) = runtime.block_on(MasternodeTestContext::new_for_governance()) else {
        return;
    };
    let zmq_port = node_test_ports::free_port();
    let address = format!("tcp://127.0.0.1:{zmq_port}");
    let mut extra: Vec<String> = ctx.metadata.dashd_extra_args.clone();
    extra.push("-txindex=1".into());
    extra.push(format!("-sporkaddr={}", spork_address(&ctx)));
    extra.extend(TOPICS.iter().map(|topic| format!("-zmqpub{topic}={address}")));
    let dir = tempfile::tempdir().unwrap();
    let rdashd = Rdashd::start(
        &dir.path().join("rdashd"),
        ctx.controller.p2p_port(),
        tip_time(&ctx),
        &extra,
    );
    rdashd.follow(&ctx);
    rdashd.take_sporks(&ctx);
    rdashd.finish_mnsync(tip_time(&ctx));
    rdashd.follow(&ctx);

    // Core: v24.0.3 src/zmq/zmqnotificationinterface.cpp:43-80; src/zmq/zmqrpc.cpp:21-57
    let listed: Vec<Value> = TOPICS
        .iter()
        .map(|topic| json!({"type": format!("pub{topic}"), "address": address, "hwm": 1000}))
        .collect();
    assert_eq!(rdashd.call("getzmqnotifications", json!([])), Value::Array(listed));

    let mut feed = Feed::connect(SocketAddr::from(([127, 0, 0, 1], zmq_port)));
    let deadline = Instant::now() + DEADLINE;
    loop {
        ctx.move_blocks(1);
        rdashd.follow(&ctx);
        let tip = ctx.controller.get_best_block_hash().to_string();
        let mut wait = Duration::from_secs(5);
        let arrived = std::iter::from_fn(|| {
            let message = feed.rx.recv_timeout(wait).ok()?;
            wait = Duration::from_millis(500);
            Some(message)
        })
        .any(|(topic, body, _)| topic == "hashblock" && hex(&body) == tip);
        if arrived {
            break;
        }
        assert!(Instant::now() < deadline, "the subscriptions never arrived");
    }

    let quorum = ctx
        .mine_dkg_cycle_with_hook(|controller, _| {
            let tip = controller.get_best_block_hash().to_string();
            let time =
                controller.try_rpc_call("getblock", &[tip.into()]).expect("getblock")["time"]
                    .as_i64()
                    .expect("a block time");
            rdashd.call("setmocktime", json!([time]));
        })
        .expect("a DKG cycle")
        .to_string();
    rdashd.follow(&ctx);

    // 1. A ChainLocked block.
    // Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:255-263, :345-386
    let height = ctx.mine_blocks_and_wait_for_chainlock(1, 120).expect("a ChainLock");
    rdashd.follow(&ctx);
    let tip = ctx.controller.get_best_block_hash().to_string();
    let best = core(&ctx, "getbestchainlock", &[]);
    assert_eq!(best["blockhash"].as_str(), Some(tip.as_str()), "{best}");
    assert_eq!(best["height"].as_u64(), Some(u64::from(height)), "{best}");
    let block = unhex(core(&ctx, "getblock", &[tip.clone().into(), 0.into()]).as_str().unwrap());
    feed.find("hashchainlock", &tip, |body| hex(body) == tip);
    assert_eq!(feed.find("rawchainlock", &tip, |body| body.starts_with(&block)), block);
    let sig = feed.find("rawchainlocksig", &tip, |body| body.starts_with(&block));
    assert_eq!(hex(&sig[block.len()..]), best["hex"].as_str().unwrap(), "the clsig of {tip}");

    // 2. An InstantSend-locked transaction.
    // Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:276-284, :438-455
    let [locked, conflict] = conflicting_spends(&ctx);
    let locked_txid = core(&ctx, "sendrawtransaction", &[locked.clone().into()]);
    let locked_txid = locked_txid.as_str().unwrap().to_owned();
    let core_locked = || {
        ctx.controller
            .try_rpc_call("getrawtransaction", &[locked_txid.clone().into(), true.into()])
            .is_some_and(|tx| tx["instantlock"] == json!(true))
    };
    assert!(eventually(core_locked), "Core locks {locked_txid}");
    assert!(
        eventually(|| {
            rdashd
                .try_call("getrawtransaction", json!([locked_txid, true]))
                .is_some_and(|tx| tx["instantlock"] == json!(true))
        }),
        "rdashd has the lock of {locked_txid}"
    );
    let tx = unhex(&locked);
    let islocks = core(&ctx, "getislocks", &[json!([locked_txid])]);
    let islock = islocks[0]["hex"].as_str().unwrap_or_else(|| panic!("{islocks}")).to_owned();
    feed.find("hashtxlock", &locked_txid, |body| hex(body) == locked_txid);
    assert_eq!(feed.find("rawtxlock", &locked_txid, |body| body.starts_with(&tx)), tx);
    let lock = feed.find("rawtxlocksig", &locked_txid, |body| body.starts_with(&tx));
    assert_eq!(hex(&lock[tx.len()..]), islock, "the islock of {locked_txid}");

    // 3. A spend that conflicts with the lock.
    // Core: v24.0.3 src/validation.cpp:900-910; src/zmq/zmqpublishnotifier.cpp:306-317, :475-483
    let refused = rdashd.reply("sendrawtransaction", json!([conflict])).expect("a reply");
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("tx-txlock-conflict"), "{refused}");
    let conflict_txid = core(&ctx, "decoderawtransaction", &[conflict.clone().into()])["txid"]
        .as_str()
        .unwrap()
        .to_owned();
    let hashes: Vec<String> =
        feed.all("hashinstantsenddoublespend", 2).iter().map(|b| hex(b)).collect();
    assert_eq!(hashes, [conflict_txid, locked_txid.clone()]);
    assert_eq!(feed.all("rawinstantsenddoublespend", 2), [unhex(&conflict), tx]);

    // 4. A recovered signature, as a Core quorum member relays it.
    // Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:319-326, :485-491
    let info = core(&ctx, "quorum", &["info".into(), LLMQ_TEST.into(), quorum.clone().into()]);
    let member = info["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["valid"].as_bool() == Some(true))
        .and_then(|m| m["proTxHash"].as_str())
        .expect("a valid member")
        .to_owned();
    let at = ctx
        .metadata
        .masternodes
        .iter()
        .position(|mn| mn.pro_tx_hash == member)
        .expect("a member of setup-dashd's network");
    let mut member = Peer::connect("member", ctx.masternodes[at].p2p_port(), tip_time(&ctx));
    member.send("qsendrecsigs", &[1]);
    member.barrier();
    let (id, msg) = (sha256d(b"zq1-10 id"), sha256d(b"zq1-10 msg"));
    for mn in &ctx.masternodes {
        mn.try_rpc_call(
            "quorum",
            &[
                "sign".into(),
                LLMQ_TEST.into(),
                display(&id).into(),
                display(&msg).into(),
                quorum.clone().into(),
            ],
        );
    }
    let recovered = member.recsig_for(&id, &msg);
    let request = [&id[..], &msg[..]].concat();
    let rdashd_sig =
        feed.find("rawrecoveredsig", "of zq1-10", |body| body.get(33..SIG_AT) == Some(&request));
    assert_eq!(hex(&rdashd_sig), hex(&recovered));
    feed.find("hashrecoveredsig", "of zq1-10", |body| hex(body) == display(&msg));
    drop(member);
    check_governance(&mut ctx, &rdashd, &mut feed);
    drop(rdashd);
}

/// Matches the relayed proposal and one of its signed votes to Core's RPC hashes and P2P bytes.
// Core: v24.0.3 test/functional/interface_zmq_dash.py:370-389, :414-418
// Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:286-304, :457-473
fn check_governance(ctx: &mut MasternodeTestContext, rdashd: &Rdashd, feed: &mut Feed) {
    let time = ctx.mocktime();
    let proposal = json!({
        "type": 1,
        "name": "Test",
        "start_epoch": time,
        "end_epoch": time + 60,
        "payment_amount": 5,
        "payment_address": ctx.controller.get_new_address().to_string(),
        "url": "https://dash.org",
    });
    let mut params = vec![
        json!("prepare"),
        json!("0"),
        json!(1),
        json!(time),
        json!(hex(proposal.to_string().as_bytes())),
    ];
    let collateral = ctx.controller.rpc_call("gobject", &params);
    assert!(
        eventually(|| ctx.controller.rpc_call("gettransaction", std::slice::from_ref(&collateral))
            ["instantlock"]
            == true),
        "Core never locked proposal collateral {collateral}"
    );
    ctx.move_blocks(6);
    rdashd.follow(ctx);
    let height = ctx.controller.get_block_count();
    assert!(
        eventually(
            || rdashd.call("getindexinfo", json!(["txindex"]))["txindex"]["best_block_height"]
                == height
        ),
        "rdashd did not index the collateral by height {height}"
    );
    params[0] = json!("submit");
    params.push(collateral);
    let object = ctx.controller.rpc_call("gobject", &params);
    let hash = object.as_str().expect("proposal hash");
    let mut peer = Peer::connect("governance", ctx.controller.p2p_port(), tip_time(ctx));
    let raw = peer.get_governance(MSG_GOVERNANCE_OBJECT, hash, "govobj");
    feed.find("hashgovernanceobject", hash, |body| hex(body) == hash);
    feed.find("rawgovernanceobject", hash, |body| body == raw);

    let voted = ctx
        .controller
        .rpc_call("gobject", &[json!("vote-many"), object.clone(), json!("funding"), json!("yes")]);
    let votes = ctx.controller.rpc_call("gobject", &[json!("getcurrentvotes"), object]);
    let hash = votes
        .as_object()
        .and_then(|votes| votes.keys().next())
        .unwrap_or_else(|| panic!("Core returned no votes: {voted}; {votes}"));
    let raw = peer.get_governance(MSG_GOVERNANCE_OBJECT_VOTE, hash, "govobjvote");
    feed.find("hashgovernancevote", hash, |body| hex(body) == *hash);
    feed.find("rawgovernancevote", hash, |body| body == raw);
}
