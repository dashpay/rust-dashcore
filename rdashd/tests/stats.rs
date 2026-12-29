//! `-statshost` against dashd v24.0.7 (US-NODE-15): both nodes send the same metrics, of the same
//! types and with the same values, for the same blocks and transactions. It cannot be skipped:
//! with `SKIP_DASHD_TESTS` set it fails (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::mine::*;
use common::net::scaled;
use common::node::*;
use common::peer::Peer;
use common::recorded::recorded_run;
use common::*;

/// Gauges of memory and disk use, which the two nodes measure in their own ways.
const OWN_MEASURE: [&str; 3] =
    ["utxoset.dbSizeBytes", "transactions.txCacheSize", "transactions.mempool.memoryUsageBytes"];

/// Core's functional-test spork signer.
const SPORK_KEY: &str = "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK";

/// The last metric a periodic run sends.
const LAST: &str = "transactions.mempool.lockedTransactions";

/// A statsd server that keeps every message.
struct Server {
    port: u16,
    flag: String,
    messages: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start() -> Server {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        // A default buffer loses datagrams after some 220, and a peer's end alone sends 160. Linux
        // gives twice the limit it caps this at, so at least twice the default.
        socket2::SockRef::from(&socket).set_recv_buffer_size(4 << 20).unwrap();
        let port = socket.local_addr().unwrap().port();
        let flag = format!("-statshost=udp://127.0.0.1:{port}");
        let messages = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&messages);
        std::thread::spawn(move || {
            let mut buf = [0; 65536];
            while let Ok(n) = socket.recv(&mut buf) {
                let text = std::str::from_utf8(&buf[..n]).unwrap();
                sink.lock().unwrap().extend(text.lines().map(str::to_owned));
            }
        });
        Server {
            port,
            flag,
            messages,
        }
    }

    /// Empties the server, then waits for a whole periodic run of `node`: its messages and any
    /// sent beside them.
    fn periodic(&self, node: &Node) -> Metrics {
        self.take();
        node.call("mockscheduler", "[3600]");
        metrics(&self.take_until(|m| m.starts_with(LAST)))
    }

    /// The messages up to now. What a node sent before it answered a call is among them: without
    /// a queue it is in the server's socket ahead of the end marker, which waits a moment because
    /// a busy kernel may still be delivering the node's last datagrams.
    fn take(&self) -> Vec<String> {
        std::thread::sleep(Duration::from_millis(10));
        UdpSocket::bind(("127.0.0.1", 0))
            .unwrap()
            .send_to(b"end", ("127.0.0.1", self.port))
            .unwrap();
        self.take_until(|m| m == "end").into_iter().filter(|m| m != "end").collect()
    }

    /// The messages from the last take to one that is `last`, and those that came with it.
    fn take_until(&self, last: impl Fn(&str) -> bool) -> Vec<String> {
        let deadline = Instant::now() + scaled(60);
        loop {
            let mut messages = self.messages.lock().unwrap();
            if messages.iter().any(|m| last(m)) {
                return std::mem::take(&mut messages);
            }
            assert!(Instant::now() < deadline, "the last message is missing: {messages:?}");
            drop(messages);
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The values sent under each `key|type`, in order.
type Metrics = BTreeMap<String, Vec<String>>;

fn metrics(messages: &[String]) -> Metrics {
    let mut all = Metrics::new();
    for message in messages {
        let (key, rest) = message.split_once(':').unwrap();
        let (value, kind) = rest.split_once('|').unwrap();
        all.entry(format!("{key}|{kind}")).or_default().push(value.to_owned());
    }
    all
}

/// `metrics` without what a clock or an own measure decides.
fn fixed(metrics: &Metrics) -> Metrics {
    let own =
        |key: &str| key.ends_with("|ms") || OWN_MEASURE.iter().any(|own| key == format!("{own}|g"));
    metrics.iter().filter(|(key, _)| !own(key)).map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn keys(metrics: &Metrics) -> Vec<&str> {
    metrics.keys().map(String::as_str).collect()
}

/// How often each timing was sent.
fn timings(metrics: &Metrics) -> BTreeMap<&str, usize> {
    let timings = metrics.iter().filter(|(key, _)| key.ends_with("|ms"));
    timings.map(|(key, values)| (key.as_str(), values.len())).collect()
}

/// Each start's log lines on the statsd client, with the options `feature_stats.py` gives it.
// Core: test/functional/feature_stats.py:115-131; stats/client.cpp:132-233, rawsender.cpp:43-69
#[test]
fn both_nodes_log_the_same_stats_lines() {
    let dashd = require_dashd();
    let home = RetainedHome::new("rdashd-stats-log-");
    let starts: [(&[&str], &[&str]); 3] = [
        (&[], &["Transmitting stats are disabled, will not init Statsd client"]),
        (
            &["-statshost=udp://127.0.0.1:8126", "-statsport=8125"],
            &[
                "Supplied URL with port, ignoring -statsport",
                "Started threaded RawSender sending messages to 127.0.0.1:8126",
                "StatsdClient initialized to transmit stats to 127.0.0.1:8126",
            ],
        ),
        (
            &["-statshost=udp://127.0.0.1", "-statsduration=0"],
            &[
                "Send interval is zero, not starting RawSender queueing thread",
                "Started RawSender sending messages to 127.0.0.1:8125",
                "StatsdClient initialized to transmit stats to 127.0.0.1:8125",
            ],
        ),
    ];
    for (i, (flags, expected)) in starts.into_iter().enumerate() {
        let logged = [Some(Storage::Live), None].map(|storage| {
            let dir = home.path().join(i.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            let mut node = match storage {
                Some(storage) => Node::rdashd(&dir, flags, storage),
                None => Node::new("dashd", &dashd, &dir, flags),
            };
            node.start(0);
            let log = node.new_log();
            node.stop();
            let lines = log.lines().filter_map(|line| line.split_once(' ')).map(|(_, line)| line);
            let about = ["Statsd", "RawSender", "-statsport"];
            lines
                .filter(|line| about.iter().any(|a| line.contains(a)))
                .filter(|line| !line.contains("arg: "))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        });
        assert_eq!(logged[0], logged[1], "{flags:?}: rdashd's lines and dashd's");
        assert_eq!(logged[0].len(), expected.len(), "{flags:?}: {logged:?}");
        for (line, text) in logged[0].iter().zip(expected) {
            assert!(line.contains(text), "{line:?} has no {text:?}");
        }
    }
}

#[test]
fn both_nodes_send_the_same_metrics() {
    let dashd = require_dashd();
    let home = RetainedHome::new("rdashd-stats-");
    let servers = [Server::start(), Server::start()];
    let [ours, cores] = [&servers[0], &servers[1]].map(|server| {
        [
            server.flag.as_str(),
            "-statsbatchsize=0",
            "-statsduration=0",
            "-statsperiod=3600",
            "-acceptnonstdtxn=1",
        ]
    });
    let mut nodes = [
        Node::rdashd(home.path(), &ours, Storage::Live),
        Node::new("dashd", &dashd, home.path(), &cores),
    ];
    for node in &mut nodes {
        node.start(0);
    }

    // Blocks to a mature coinbase, a reorg of two blocks, a transaction and a refused block.
    let genesis = genesis(&nodes[0]);
    let mut chain: Vec<Mined> = Vec::new();
    for height in 1..=101 {
        let prev = chain.last().map_or(&genesis, |b| &b.hash);
        chain.push(next(prev, height, 100_000_000));
    }
    let mut fork = vec![block(&chain[98].hash, 100, b"fork", 3, None)];
    for height in 101..=102 {
        let prev = fork.last().unwrap().hash;
        fork.push(block(&prev, height, b"fork", 3, None));
    }
    let tx = spend(&[(txid(&coinbase(1, 100_000_000)), 0)], &[40_000_000, 59_000_000]);
    let refused = next(&fork[2].hash, 103, 100_000 * 100_000_000);
    let sent: Vec<Metrics> = nodes
        .iter()
        .zip(&servers)
        .map(|(node, server)| {
            server.periodic(node);
            let mut messages = server.take();
            for b in chain.iter().chain(&fork) {
                let reply = node.submit(b);
                assert!(["null", "\"inconclusive\""].contains(&reply.as_str()), "{reply}");
                messages.extend(server.take());
            }
            // `transactions.fees` counts this and `transactions.inputValue` doesn't.
            node.call("prioritisetransaction", &format!(r#"["{}",5000]"#, rpc_hex(&txid(&tx))));
            node.call("sendrawtransaction", &format!(r#"["{}",0]"#, hex(&tx)));
            node.call("testmempoolaccept", &format!(r#"[["{}"]]"#, hex(&tx)));
            assert_eq!(node.submit(&refused), "\"bad-cb-amount\"", "{}", node.name);
            messages.extend(server.take());
            metrics(&messages)
        })
        .collect();
    assert_eq!(keys(&sent[0]), keys(&sent[1]), "the metrics of blocks and transactions");
    assert_eq!(fixed(&sent[0]), fixed(&sent[1]));
    assert_eq!(timings(&sent[0]), timings(&sent[1]));
    assert_eq!(sent[0]["transactions.fees|c"], ["1005000"]);
    // The cases reached the metrics they are for.
    for key in [
        "transactions.duplicate|c",
        "transactions.inputValue|c",
        "warnings.InvalidBlockFound|c",
        "DisconnectBlock_ms|ms",
        "CheckBlock_us|ms",
        "blocks.tip.SigOps|g",
    ] {
        assert!(sent[0].contains_key(key), "{key}");
    }

    let periodic = |nodes: &[Node; 2]| {
        let sent = [0, 1].map(|n| servers[n].periodic(&nodes[n]));
        assert_eq!(keys(&sent[0]), keys(&sent[1]), "the periodic metrics");
        assert_eq!(fixed(&sent[0]), fixed(&sent[1]));
        assert_eq!(sent[0]["utxoset.blockHeight|g"], ["102"]);
        assert_eq!(sent[0]["transactions.mempool.totalTransactions|g"], ["1"]);
    };
    periodic(&nodes);

    // A start that reads the last blocks from disk, disconnects them and connects them again, and
    // the periodic run with the coins' statistics from their index.
    let sent = [0, 1].map(|n| {
        nodes[n].stop();
        servers[n].take();
        nodes[n]
            .flags
            .extend(["-checklevel=4", "-checkblocks=5", "-coinstatsindex=1"].map(str::to_owned));
        nodes[n].start(0);
        let done = |method, params, text| nodes[n].call(method, params).contains(text);
        wait_until("the saved transaction", || done("getmempoolinfo", "[]", "\"size\":1"));
        wait_until("the index", || done("getindexinfo", "[\"coinstatsindex\"]", "\"synced\":true"));
        metrics(&servers[n].take())
    });
    assert_eq!(timings(&sent[0]), timings(&sent[1]), "the start");
    periodic(&nodes);

    for node in &mut nodes {
        node.stop();
        let log = node.new_log();
        assert!(log.contains("Stopped RawSender instance sending messages to"), "{}", node.name);
    }
}

/// A peer's connection, messages, orphan transaction, misbehaviour and end give both nodes the
/// same counts and leave the same gauges.
#[test]
fn both_nodes_send_the_same_peer_metrics() {
    let dashd = require_dashd();
    let home = RetainedHome::new("rdashd-stats-peer-");
    let orphan = spend(&[([7; 32], 0)], &[1_000; 6]);
    let sent = [Some(Storage::Live), None].map(|storage| {
        let server = Server::start();
        // The chain is old, and a node in its initial download ignores a `tx`.
        let flags = [
            server.flag.as_str(),
            "-statsbatchsize=0",
            "-statsduration=0",
            "-maxtipage=2000000000",
            "-blocksonly=0",
            "-acceptnonstdtxn=1",
        ];
        let mut node = match storage {
            Some(storage) => Node::rdashd(home.path(), &flags, storage),
            None => Node::new("dashd", &dashd, home.path(), &flags),
        };
        let port = node.start_listening(&["-listenonion=0"], |_| {}, |_| {});
        assert_eq!(node.submit(&next(&genesis(&node), 1, 100_000_000)), "null");
        server.take();

        let mut peer = Peer::dial(port);
        peer.send("tx", orphan.clone());
        peer.send("inv", [&[1, 1, 0, 0, 0][..], &txid(&orphan)].concat());
        // Over `MAX_ADDR_TO_SEND`.
        peer.send("addr", [&[0xfd, 0xe9, 0x03][..], &[0; 1001 * 30]].concat());
        peer.sync_with_ping();
        peer.answer_until("the request of the orphan's parent", 60, |p| !p.requests.is_empty());
        // A second peer: the gauges then count the first one's messages.
        let mut messages: Vec<String> = Vec::new();
        // Until each of `gauges` came since the last wait.
        let mut wait = |gauges: &[&str]| {
            let (seen, deadline) = (messages.len(), Instant::now() + scaled(60));
            while !gauges.iter().all(|g| messages[seen..].iter().any(|m| m == g)) {
                assert!(Instant::now() < deadline, "{}: no {gauges:?}: {messages:?}", node.name);
                std::thread::sleep(Duration::from_millis(100));
                messages.extend(server.take());
            }
        };
        let second = Peer::dial(port);
        wait(&[
            "peers.totalConnections:2|g",
            "bandwidth.message.tx.totalBytesReceived:135|g",
            "bandwidth.message.addr.totalBytesReceived:30057|g",
            "bandwidth.message.getdata.totalBytesSent:61|g",
        ]);
        // One after the other, so that the server has read the first one's messages.
        drop(peer);
        wait(&["peers.totalConnections:1|g", "transactions.orphans:0|g"]);
        drop(second);
        wait(&["peers.totalConnections:0|g"]);
        node.stop();
        totals(&metrics(&messages))
    });
    let differ: Vec<_> = sent[0]
        .keys()
        .chain(sent[1].keys())
        .filter(|key| sent[0].get(*key) != sent[1].get(*key))
        .map(|key| (key, sent[0].get(key), sent[1].get(key)))
        .collect();
    assert!(differ.is_empty(), "rdashd's and dashd's: {differ:?}");
    for (key, value) in [
        ("message.received.version|c", 2),
        ("message.received.inv_tx|c", 1),
        ("message.sent.getdata|c", 1),
        ("misbehavior.amount|c", 20),
        ("transactions.orphans.add|c", 1),
        ("transactions.orphans.remove|c", 1),
        ("peers.disconnect|c", 2),
        ("peers.totalConnections|g", 0),
    ] {
        assert_eq!(sent[0].get(key), Some(&value), "{key}");
    }
}

/// The masternode list's gauges at each block of a recorded chain with masternodes, and the
/// ChainLock's height.
#[test]
fn both_nodes_send_the_same_masternode_and_chainlock_metrics() {
    let dashd = require_dashd();
    let home = RetainedHome::new("rdashd-stats-evo-");
    let run = recorded_run("feature_llmq_chainlocks");
    let sent = [Some(Storage::Live), None].map(|storage| {
        let server = Server::start();
        let flags = [
            &run.args()[..],
            &[&server.flag, "-statsbatchsize=0", "-statsduration=0", "-statsperiod=3600"],
            &[SPORK_KEY],
        ]
        .concat();
        let mut node = match storage {
            Some(storage) => Node::rdashd(home.path(), &flags, storage),
            None => Node::new("dashd", &dashd, home.path(), &flags),
        };
        node.start(0);
        for block in &run.blocks {
            assert_eq!(node.call("submitblock", &format!(r#"["{block}"]"#)), "null");
        }
        node.call("sporkupdate", r#"["SPORK_19_CHAINLOCKS_ENABLED",0]"#);
        let lock = node.call("getchainlockbyheight", "[351]");
        let lock: serde_json::Value = serde_json::from_str(&lock).unwrap();
        node.call("submitchainlock", &format!("[{},{},351]", lock["blockhash"], lock["signature"]));
        let deadline = Instant::now() + scaled(60);
        let mut messages: Vec<String> = Vec::new();
        while !messages.iter().any(|m| m == "chainlocks.blockHeight:351|g") {
            assert!(Instant::now() < deadline, "{} sent no ChainLock height", node.name);
            std::thread::sleep(Duration::from_millis(100));
            messages.extend(server.take());
        }
        node.stop();
        fixed(&metrics(&messages))
    });
    assert_eq!(keys(&sent[0]), keys(&sent[1]));
    for (key, values) in &sent[0] {
        assert_eq!(values, &sent[1][key], "{key}");
    }
    for key in ["masternodes.count|g", "masternodes.mn.enabled|g"] {
        let counts = &sent[0][key];
        assert!(counts.iter().any(|n| n != "0"), "{key}: {counts:?}");
    }
}

/// Each counter's sum and each gauge's last value, without the metrics that are only sampled and
/// the size of `version`, whose user agent is the node's own.
fn totals(metrics: &Metrics) -> BTreeMap<String, i64> {
    let other = ["bandwidth.bytes", "bandwidth.total", "bandwidth.message.version.bytesSent"];
    fixed(metrics)
        .into_iter()
        .filter(|(key, _)| !other.iter().any(|s| key.starts_with(s)))
        .map(|(key, values)| {
            let mut values = values.iter().map(|v| v.parse::<i64>().unwrap());
            let total = if key.ends_with("|c") {
                values.sum()
            } else {
                values.next_back().unwrap()
            };
            (key, total)
        })
        .collect()
}
