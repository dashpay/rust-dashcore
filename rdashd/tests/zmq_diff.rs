//! US-PLAT-02: the ZMQ topics Bitcoin Core has (`hashblock`, `hashtx`, `rawblock`, `rawtx` and
//! `sequence`) as dashd v24.0.7 publishes them. Both nodes take the same transactions, blocks,
//! invalidations and a reorganisation, and a subscriber of every topic on one address must read
//! the same messages from each: topics, bodies and sequence numbers, in one order.
//! `zq1_10_zmq_dashd` in dashd-node has the Dash topics.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;
#[path = "../../dashd-node/tests/zmtp/mod.rs"]
mod zmtp;

use std::path::Path;
use std::time::{Duration, Instant};

use common::mine::{hex, parse_hex, spend, txid};
use common::pair::field;
use common::peer::{hash_hex, unhex_hash};
use common::{RDASHD, RpcNode, free_port, require_dashd};
use dash_args::univalue::SettingsValue as UniValue;
use zmtp::{Message, Sub};

const TOPICS: [&str; 5] = ["hashblock", "hashtx", "rawblock", "rawtx", "sequence"];
/// More than any transaction here needs.
const FEE: i64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(60);
/// A feed this long without a message has none left.
const QUIET: Duration = Duration::from_secs(3);

struct Side {
    node: RpcNode,
    sub: Sub,
}

impl Side {
    fn start(binary: &Path, home: &Path, name: &str) -> Side {
        let datadir = home.join(name);
        std::fs::create_dir(&datadir).unwrap();
        let port = free_port();
        let mut args = vec!["-disablewallet".to_owned(), "-acceptnonstdtxn=1".to_owned()];
        args.extend(TOPICS.map(|topic| format!("-zmqpub{topic}=tcp://127.0.0.1:{port}")));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let node = RpcNode::start_on(binary, home, &datadir, &args);
        Side {
            node,
            sub: Sub::connect(([127, 0, 0, 1], port).into(), &TOPICS, PATIENCE),
        }
    }

    fn call(&self, method: &str, params: &str) -> UniValue {
        let reply = self.node.call(method, params);
        UniValue::read(reply.result().as_bytes()).unwrap()
    }

    /// The messages up to `last`'s `hashblock`, and those that follow until the feed is quiet.
    fn read(&mut self, last: &str) -> Vec<Message> {
        let last = parse_hex(last);
        let mut seen = Vec::new();
        self.sub.set_timeout(PATIENCE);
        loop {
            match self.sub.recv() {
                Ok(message) => {
                    if message.0 == "hashblock" && message.1 == last {
                        self.sub.set_timeout(QUIET);
                    }
                    seen.push(message);
                }
                Err(_) => return seen,
            }
        }
    }
}

struct Sides([Side; 2]);

impl Sides {
    /// One call to both, whose results must be the same.
    fn both(&self, method: &str, params: &str) -> UniValue {
        let [theirs, ours] = self.0.each_ref().map(|side| side.call(method, params));
        assert_eq!(ours, theirs, "{method} {params}: rdashd's, then dashd's");
        ours
    }

    /// dashd mines `count` blocks of its pool, and rdashd takes them; their hashes.
    fn mine(&self, count: usize) -> Vec<String> {
        let [core, ours] = &self.0;
        let hashes = core.call("generatetodescriptor", &format!(r#"[{count}, "raw(51)"]"#));
        let hashes: Vec<String> =
            hashes.get_values().unwrap().iter().map(|h| h.get_str().unwrap().to_owned()).collect();
        for hash in &hashes {
            let block = core.call("getblock", &format!(r#"["{hash}", 0]"#));
            let refused = ours.call("submitblock", &format!("[{}]", block.write()));
            assert_eq!(refused, UniValue::Null, "submitblock {hash}");
        }
        hashes
    }

    fn send(&self, tx: &[u8]) {
        let sent = self.both("sendrawtransaction", &format!(r#"["{}"]"#, hex(tx)));
        assert_eq!(sent.get_str().unwrap(), hash_hex(&txid(tx)));
    }

    /// The coinbase of `block`: its hash and first output's value.
    fn coinbase(&self, block: &str) -> ([u8; 32], i64) {
        let block = self.both("getblock", &format!(r#"["{block}", 2]"#));
        let tx = field(&block, "tx").get_values().unwrap()[0].clone();
        let id = unhex_hash(field(&tx, "txid").get_str().unwrap());
        let out = field(&tx, "vout").get_values().unwrap()[0].clone();
        (id, field(&out, "valueSat").get_int64().unwrap())
    }

    /// Mines until both feeds deliver, and empties them.
    fn subscribe(&mut self) {
        let started = Instant::now();
        loop {
            self.mine(1);
            let live = self.0.each_mut().map(|side| {
                side.sub.set_timeout(QUIET);
                std::iter::from_fn(|| side.sub.recv().ok()).count() > 0
            });
            if live == [true; 2] {
                return;
            }
            assert!(started.elapsed() < PATIENCE, "no message from dashd, rdashd: {live:?}");
        }
    }
}

/// A spend of one output, with enough outputs of its own for the smallest size a pool takes.
fn pay(id: [u8; 32], value: i64) -> Vec<u8> {
    spend(&[(id, 0)], &[value - FEE - 50_000, 10_000, 10_000, 10_000, 10_000, 10_000])
}

fn show((topic, body, sequence): &Message) -> String {
    format!("{topic} {sequence} {} bytes {}", body.len(), hex(&body[..body.len().min(40)]))
}

#[test]
fn block_and_transaction_topics_match_dashd() {
    let home = tempfile::tempdir().unwrap();
    let mut sides = Sides([
        Side::start(&require_dashd(), home.path(), "core"),
        Side::start(Path::new(RDASHD), home.path(), "ours"),
    ]);
    let old = sides.mine(110);
    sides.subscribe();

    let coins: Vec<_> = old[..8].iter().map(|hash| sides.coinbase(hash)).collect();
    // A parent with a child, then transactions from a hundred bytes to more than 64 KiB.
    let (id, value) = coins[0];
    let parent = pay(id, value);
    sides.send(&parent);
    sides.send(&pay(txid(&parent), value - FEE - 50_000));
    for ((id, value), outputs) in coins[1..5].iter().zip([10, 30, 300, 7_000]) {
        let each = (value - FEE) / outputs;
        sides.send(&spend(&[(*id, 0)], &vec![each; outputs as usize]));
    }
    let first = sides.mine(2);

    let (id, value) = coins[5];
    sides.send(&pay(id, value));
    // Both blocks leave, and their transactions return to the pool and go into the other branch.
    sides.both("invalidateblock", &format!(r#"["{}"]"#, first[0]));
    let (id, value) = coins[6];
    sides.send(&pay(id, value));
    let second = sides.mine(3);
    // Back to the shorter branch, and from there a reorganisation of two blocks for three.
    sides.both("reconsiderblock", &format!(r#"["{}"]"#, first[0]));
    sides.both("invalidateblock", &format!(r#"["{}"]"#, second[0]));
    assert_eq!(sides.both("getbestblockhash", "[]").get_str().unwrap(), first[1]);
    sides.both("reconsiderblock", &format!(r#"["{}"]"#, second[0]));
    assert_eq!(sides.both("getbestblockhash", "[]").get_str().unwrap(), second[2]);
    let (id, value) = coins[7];
    sides.send(&pay(id, value));
    let last = sides.mine(1).remove(0);

    let [theirs, ours] = sides.0.each_mut().map(|side| side.read(&last));
    for (at, (theirs, ours)) in theirs.iter().zip(&ours).enumerate() {
        assert!(ours == theirs, "message {at}\n  dashd  {}\n  rdashd {}", show(theirs), show(ours));
    }
    assert_eq!(ours.len(), theirs.len(), "rdashd's messages, then dashd's");

    let count = |topic: &str| theirs.iter().filter(|m| m.0 == topic).count();
    eprintln!("{} messages: {:?}", theirs.len(), TOPICS.map(|topic| (topic, count(topic))));
    let block = sides.both("getblock", &format!(r#"["{last}", 0]"#));
    let raw = theirs.iter().rfind(|m| m.0 == "rawblock").unwrap();
    assert_eq!(hex(&raw.1), block.get_str().unwrap(), "the last rawblock is the last block");
    assert!(theirs.iter().any(|m| m.0 == "rawtx" && m.1.len() > 65_535));
    assert_eq!(count("hashtx"), count("rawtx"));
}
