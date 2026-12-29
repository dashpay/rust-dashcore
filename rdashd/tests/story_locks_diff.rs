//! What a deposit watcher and a light client see of InstantSend locks and ChainLocks, on rdashd and
//! on dashd v24 (US-INT-04, US-LCS-05), and on the way the commands an operator hooks on events
//! (US-NODE-11) and the chain tips, a ChainLock's losing branch included (US-NODE-17). Both nodes
//! take one recorded chain with its real locks
//! (`contrib/node/lk1b-captures`): a lock that is mined and ChainLocked, a block that conflicts with
//! a lock, a ChainLock that makes such a block win and undoes the lock and its child's, a second
//! lock on a locked input (v24.0.0, which made the recording, stored it; v24.0.7 refuses it), and
//! a ChainLock that moves the chain to another branch. The nodes run throughout, so the locked
//! transactions stay in their mempools; the recorder restarted instead. A wallet that watches the
//! deposits' addresses tells the same of them on both (US-WAL-04), and runs the same commands
//! (US-WAL-12). A peer that sends a block, a header or a transaction that conflicts with a lock gets
//! the same score from both.
#![cfg(unix)]

mod common;
#[path = "../../dashd-node/tests/zmtp/mod.rs"]
mod zmtp;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::mine::{hex, parse_hex};
use common::net::{
    Binary, Json, Node, as_array, as_i64, as_str, field, scaled, try_field, wait_for,
};
use common::peer::{Peer, hash_hex, unhex_hash};
use common::{RetainedHome, free_port};
use dash_consensus::hash::sha256d;
use zmtp::Sub;

/// The notifications a deposit watcher takes, and the ones a lock can cause.
const TOPICS: [&str; 10] = [
    "hashtx",
    "hashblock",
    "hashtxlock",
    "rawtxlock",
    "rawtxlocksig",
    "hashchainlock",
    "rawchainlock",
    "rawchainlocksig",
    "hashinstantsenddoublespend",
    "sequence",
];

const CHAINLOCK_TOPICS: [&str; 3] = ["hashchainlock", "rawchainlock", "rawchainlocksig"];

struct Side {
    node: Node,
    zmq: Sub,
    /// The genesis block and its coinbase, until another notification comes. A node announces them
    /// at start, from a queue, so a subscriber may be there in time or not: they are left out.
    genesis: Vec<String>,
    /// The notifications taken, as topic and body.
    events: Vec<(String, String)>,
    /// The next sequence number of each topic.
    sequences: BTreeMap<String, u32>,
    /// Connected throughout: what the node announces to it.
    listener: Peer,
    announced: Vec<String>,
    /// Where the node's notify commands write a line each.
    hooks: PathBuf,
    /// How many of those lines have been compared.
    hooks_taken: usize,
}

/// The inventory of every `inv` that has arrived at `peer`, as `type:hash`, once the node has
/// answered two pings: it has then sent what it had for this peer when the first arrived.
fn announcements(peer: &mut Peer, first: Option<&str>) -> Vec<String> {
    let mut seen = Vec::new();
    if let Some(command) = first {
        peer.send(command, Vec::new());
    }
    for nonce in [0x5752_u64, 0x5753] {
        peer.send("ping", nonce.to_le_bytes().to_vec());
        let deadline = Instant::now() + scaled(60);
        let mut answered = false;
        while !answered {
            assert!(Instant::now() < deadline, "no pong");
            peer.wire().pump().expect("the node disconnected the peer");
            while let Some(message) = peer.wire().inbox.pop_front() {
                match message.command.as_str() {
                    "ping" => peer.send("pong", message.payload.clone()),
                    "pong" => answered |= message.payload[..] == nonce.to_le_bytes(),
                    "inv" => seen.extend(inventory(&message.payload)),
                    _ => {}
                }
            }
        }
    }
    seen
}

/// Announces a lock and sends it when the node asks: dashd drops one that it did not ask for.
fn offer(peer: &mut Peer, command: &str, kind: u32, payload: &[u8]) {
    let mut entry = kind.to_le_bytes().to_vec();
    entry.extend(sha256d(payload));
    let wanted = inventory(&[&[1], &entry[..]].concat());
    peer.send("inv", [&[1], &entry[..]].concat());
    while inventory(&peer.expect("getdata").payload) != wanted {}
    peer.send(command, payload.to_vec());
    peer.sync_with_ping();
}

/// The score that `node` gives a new peer for one message, and what its log says of it, once the
/// log has `reject`, where `peer=N` is that peer. The message must leave the chain as it is.
fn scored(node: &Node, command: &str, payload: &[u8], reject: &str) -> (i64, Vec<String>) {
    let (before, tip) = (node.log_len(), node.best_hash());
    let mut peer = Peer::connect(node);
    let reject = reject.replace("peer=N", &format!("peer={}", peer.id));
    peer.send(command, payload.to_vec());
    peer.sync_with_ping();
    wait_for(&format!("{reject} on node {}", node.index), 60, || {
        node.log_since(before).contains(&reject)
    });
    peer.sync_with_ping();
    assert_eq!(node.best_hash(), tip, "{reject} on node {}", node.index);
    let score = node
        .peers()
        .iter()
        .find(|p| as_i64(field(p, "id")) == peer.id)
        .map(|p| as_i64(field(p, "banscore")))
        .expect("the peer is connected");
    let scored = format!("Misbehaving: peer={} ", peer.id);
    let log = node.log_since(before);
    let lines = log.lines().filter_map(|line| line.split_once(&scored));
    (score, lines.map(|(_, what)| what.to_owned()).collect())
}

fn inventory(payload: &[u8]) -> Vec<String> {
    assert!(payload[0] < 0xfd, "an inv of over 252 entries");
    payload[1..]
        .as_chunks::<36>()
        .0
        .iter()
        .map(|entry| {
            let kind = u32::from_le_bytes(entry[..4].try_into().unwrap());
            format!("{kind}:{}", hash_hex(entry[4..].try_into().unwrap()))
        })
        .collect()
}

impl Side {
    fn start(
        home: &RetainedHome,
        index: usize,
        binary: &Binary,
        clock: u64,
        args: &[&str],
    ) -> Side {
        let port = free_port();
        let publish: Vec<String> =
            TOPICS.iter().map(|topic| format!("-zmqpub{topic}=tcp://127.0.0.1:{port}")).collect();
        let hooks = home.path().join(format!("hooks{index}"));
        let hook = |name: &str| format!("-{name}=echo {name} %s >> {}", hooks.display());
        let hook_args =
            ["blocknotify", "chainlocknotify", "startupnotify", "shutdownnotify"].map(hook);
        // The script tells how many words the shell makes of the line, and which.
        let script = home.path().join(format!("hook{index}.sh"));
        let line = format!("IFS='|'\necho \"$1 $#|$*\" >> {}\n", hooks.display());
        std::fs::write(&script, line).unwrap();
        let wallet_hook =
            |name: &str| format!("-{name}=sh {} {name} %s %w %b %h", script.display());
        let wallet_args = ["walletnotify", "instantsendnotify"].map(wallet_hook);
        let args: Vec<&str> = args
            .iter()
            .copied()
            .chain(publish.iter().chain(&hook_args).chain(&wallet_args).map(String::as_str))
            .chain(["-disablewallet=0"])
            .collect();
        let mut node = Node::new(binary, home, index, &args);
        node.blocksonly = false;
        node.start_with(Some(clock), &[]);
        let zmq =
            Sub::connect(SocketAddr::from(([127, 0, 0, 1], port)), &TOPICS, Duration::from_secs(5));
        node.finish_mnsync();
        let listener = Peer::connect(&node);
        let genesis = as_str(&node.call("getblockhash", "[0]")).to_owned();
        let block = node.call("getblock", &format!(r#"["{genesis}"]"#));
        let coinbase = as_str(&as_array(field(&block, "tx"))[0]).to_owned();
        Side {
            node,
            zmq,
            genesis: vec![genesis, coinbase],
            events: Vec::new(),
            sequences: BTreeMap::new(),
            listener,
            announced: Vec::new(),
            hooks,
            hooks_taken: 0,
        }
    }

    /// Takes the notifications that have arrived, until none does for `quiet`.
    fn drain(&mut self, quiet: Duration) {
        self.node.call("syncwithvalidationinterfacequeue", "[]");
        self.zmq.set_timeout(quiet);
        loop {
            let (topic, body, sequence) = match self.zmq.recv() {
                Ok(message) => message,
                Err(e) if [ErrorKind::WouldBlock, ErrorKind::TimedOut].contains(&e.kind()) => break,
                Err(e) => panic!("node {}: {e}", self.node.index),
            };
            let next = self.sequences.entry(topic.clone()).or_insert(sequence);
            assert_eq!(sequence, *next, "{topic}: a notification was lost");
            *next += 1;
            let body = hex(&body);
            if !self.genesis.iter().any(|hash| body.starts_with(hash)) {
                self.genesis.clear();
                self.events.push((topic, body));
            }
        }
    }

    /// The block that the ChainLock in the tip's coinbase locks.
    fn coinbase_chainlock(&self) -> Option<String> {
        let block = self.node.call("getblock", &format!(r#"["{}",1]"#, self.node.best_hash()));
        let number = |json: &Json, key: &str| field(json, key).write().parse::<u64>().unwrap();
        let cb_tx = try_field(&block, "cbTx")?;
        let signature = try_field(cb_tx, "bestCLSignature").map_or("", as_str);
        if signature.bytes().all(|b| b == b'0') {
            return None;
        }
        let height = number(&block, "height") - number(cb_tx, "bestCLHeightDiff") - 1;
        Some(as_str(&self.node.call("getblockhash", &format!("[{height}]"))).to_owned())
    }

    /// The log's lines about locks with their categories, sorted and each once: threads of their
    /// own write them, and a ChainLock is enforced again at later tips. Peers, times and the batches that locks are
    /// checked in are left out, and so is `retryChildrenCount`: a parent and its child leave
    /// together, and a hash map decides which goes first.
    // Core: instantsend/instantsend.cpp:236-268, :562-577
    fn lock_lines(&self) -> BTreeSet<String> {
        let log = self.node.log_since(0);
        let what =
            ["ChainlockHandler::", "Chainlocks::", "CInstantSendManager::", "NetInstantSend"];
        log.lines()
            .filter(|line| what.iter().any(|w| line.contains(w)))
            .map(common::verifydb::unstamped)
            .filter(|line| !line.contains("-- verified locks. count="))
            .map(|line| {
                let line = line.split(", peer=").next().unwrap();
                let line = line.split(", retryChildrenCount=").next().unwrap();
                line.split("islock took ").next().unwrap().to_owned()
            })
            .collect()
    }

    /// What a watcher that looks a deposit up is told of it.
    fn deposit(&self, txid: &str) -> String {
        match self.node.try_call("getrawtransaction", &format!(r#"["{txid}",true]"#)) {
            Ok(tx) => {
                ["blockhash", "confirmations", "instantlock", "instantlock_internal", "chainlock"]
                    .map(|key| {
                        format!("{key}={}", try_field(&tx, key).map_or("-".into(), Json::write))
                    })
                    .join(" ")
            }
            Err(e) => format!("{} {}", e.code, e.message),
        }
    }

    fn lock_of(&self, txid: &str) -> String {
        self.node.call("getislocks", &format!(r#"[["{txid}"]]"#)).write()
    }

    /// The chain tips, sorted: Core orders equal heights by address.
    fn tips(&self) -> Vec<String> {
        let mut tips: Vec<_> = self.node.chain_tips().iter().map(Json::write).collect();
        tips.sort();
        tips
    }

    /// The lines the notify commands wrote since the last ones compared, sorted: Core runs each
    /// command in a detached thread, so those of one step come in any order.
    // Core: init.cpp:2430-2443
    fn new_hooks(&self) -> Vec<String> {
        let log = std::fs::read_to_string(&self.hooks).unwrap_or_default();
        let mut lines: Vec<_> = log.lines().skip(self.hooks_taken).map(str::to_owned).collect();
        lines.sort();
        lines
    }

    /// Makes the wallet, which has no keys: it watches what `txs` pay to.
    fn watch(&self, txs: &[&str]) {
        self.node.call("createwallet", r#"["a wallet",true,true,"",false,true,false]"#);
        for tx in txs {
            let tx = self.node.call("decoderawtransaction", &format!(r#"["{tx}"]"#));
            for output in as_array(field(&tx, "vout")) {
                let address = as_str(field(field(output, "scriptPubKey"), "address"));
                let info = self.node.call("getdescriptorinfo", &format!(r#"["addr({address})"]"#));
                let descriptor = as_str(field(&info, "descriptor"));
                let request = format!(r#"[[{{"desc":"{descriptor}","timestamp":"now"}}]]"#);
                let reply = self.node.call("importdescriptors", &request).write();
                assert!(reply.contains(r#""success":true"#), "{reply}");
            }
        }
    }

    /// What the wallet tells of its money and of each deposit, and the deposits of which an entry is
    /// left out.
    ///
    /// dashd's wallet remembers the lock of a deposit (AD-WL2-4): with `remembers`, the entries are
    /// left out that say a deposit was received whose lock and place in a block were undone.
    // Core: wallet/wallet.cpp:4146-4155, wallet/rpc/transactions.cpp:366
    fn wallet(&self, deposits: &[String], remembers: bool) -> (Vec<String>, BTreeSet<String>) {
        let left_out = RefCell::new(BTreeSet::new());
        // `of` tells of the transaction that `entry` is a part of.
        let kept = |entry: &Json, of: &Json| {
            let undone = as_i64(field(of, "confirmations")) < 0
                && !field(of, "instantlock_internal").is_true()
                && as_str(field(entry, "category")) == "receive";
            if remembers && undone {
                left_out.borrow_mut().insert(as_str(field(of, "txid")).to_owned());
            }
            !(remembers && undone)
        };
        let entries = |list: &Json| -> Vec<String> {
            let kept = |entry: &&Json| try_field(entry, "category").is_none() || kept(entry, entry);
            as_array(list).iter().filter(kept).map(Json::write).collect()
        };
        // Core lists coins and transactions in a hash map's order.
        let sorted = |list: &Json| {
            let mut entries = entries(list);
            entries.sort();
            entries.join("\n")
        };
        let mut told: Vec<_> = [
            ("getbalances", "[]"),
            ("getunconfirmedbalance", "[]"),
            ("getbalance", r#"["*",1]"#),
            ("getbalance", r#"["*",1,true]"#),
        ]
        .map(|(method, params)| self.node.call(method, params).write())
        .into();
        told.push(entries(&self.node.call("listtransactions", r#"["*",1000]"#)).join("\n"));
        told.push(sorted(&self.node.call("listunspent", "[0]")));
        let since = self.node.call("listsinceblock", "[]");
        told.extend(["transactions", "removed"].map(|key| sorted(field(&since, key))));
        for txid in deposits {
            told.push(match self.node.try_call("gettransaction", &format!(r#"["{txid}"]"#)) {
                Ok(tx @ Json::Obj(_)) => {
                    let mut left = tx.clone();
                    if let Json::Obj(fields) = &mut left {
                        for (key, value) in fields {
                            if let ("details", Json::Arr(details)) = (key.as_str(), value) {
                                details.retain(|detail| kept(detail, &tx));
                            }
                        }
                    }
                    left.write()
                }
                Ok(other) => panic!("not an object: {}", other.write()),
                Err(e) => format!("{} {}", e.code, e.message),
            });
        }
        (told, left_out.into_inner())
    }

    fn best_chainlock(&self) -> Option<String> {
        let best = self.node.try_call("getbestchainlock", "[]").ok()?;
        Some(as_str(field(&best, "blockhash")).to_owned())
    }
}

/// The recorder's chain arguments, its spork key and the framework's `dash.conf` lines.
fn chain_args(fixture: &serde_json::Value) -> Vec<String> {
    let recorder = fixture["provenance"]["recorder_args"].as_array().unwrap();
    let chain =
        recorder.iter().map(|a| a.as_str().unwrap()).filter(|a| a.starts_with("-llmqtest")).chain(
            [
                "-dip3params=2:2",
                "-testactivationheight=v20@100",
                "-testactivationheight=mn_rr@100",
                "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK",
                "-txindex=1",
                "-deprecatedrpc=banscore",
                // Announcements to these peers don't wait for the relay timer.
                "-whitelist=noban,mempool@127.0.0.1",
            ],
        );
    chain.map(str::to_owned).collect()
}

#[test]
fn deposits_and_lock_announcements_are_dashds() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../dashd-node/tests/data/lk1b-is/main.json");
    let fixture: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let args = chain_args(&fixture);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let steps = fixture["steps"].as_array().unwrap();
    let mut clock = steps[0]["mocktime"].as_u64().unwrap();
    let home = RetainedHome::new("story-locks-");
    let mut sides = [(0, Binary::dashd()), (1, Binary::rdashd())]
        .map(|(index, binary)| Side::start(&home, index, &binary, clock, &args));
    let paid: Vec<_> = steps.iter().filter_map(|step| step["op"]["core_tx"].as_str()).collect();
    sides.iter().for_each(|side| side.watch(&paid));
    let mut feeders = sides.each_ref().map(|side| Peer::connect(&side.node));

    let mut deposits: Vec<String> = Vec::new();
    let mut story = Vec::new();
    let mut wallet_story = Vec::new();
    let mut undone = BTreeSet::new();
    let mut mempool_replies = 0;
    let mut locks_announced = 0;
    let mut hooks = Vec::new();
    let mut conflicting_tips = 0;
    let mut refusals = 0;
    let mut coinbase_chainlocks = 0;
    let mut last_chainlock = String::new();
    let mut scores = Vec::new();
    let mut score_both = |what: &str, sides: &[Side; 2], message: (&str, &[u8]), reject: &str| {
        let given = sides.each_ref().map(|side| scored(&side.node, message.0, message.1, reject));
        scores.push((what.to_owned(), given));
    };
    let mut losing_block = Vec::new();
    same_hooks("start", &mut sides, &mut hooks);
    for step in steps {
        let (scenario, label) =
            (step["scenario"].as_str().unwrap(), step["label"].as_str().unwrap());
        // From (d) on the recorder's restarts matter: they end the retries of an invalid block.
        if scenario == "d" {
            break;
        }
        let op = &step["op"];
        let text = |key: &str| op[key].as_str().unwrap().to_owned();
        let name = format!("({scenario}) {label}");
        let mut now = step["mocktime"].as_u64().unwrap();
        if op["op"] == "BLOCK" {
            let header = parse_hex(&text("bytes")[..160]);
            now = now.max(u64::from(u32::from_le_bytes(header[68..72].try_into().unwrap())));
        }
        if now > clock {
            clock = now;
            for side in &sides {
                side.node.call("setmocktime", &format!("[{clock}]"));
            }
        }
        if name == "(setup) tip ChainLock" {
            assert!(coinbase_chainlocks > 3, "{coinbase_chainlocks} ChainLocks in the setup");
            same_hooks("setup", &mut sides, &mut hooks);
        }
        match op["op"].as_str().unwrap() {
            "SPORK" => {
                let params = format!(r#"["{}",{}]"#, text("name"), op["value"]);
                for side in &sides {
                    assert_eq!(
                        as_str(&side.node.call("sporkupdate", &params)),
                        "success",
                        "{name}"
                    );
                }
            }
            // From a peer, and its last transaction from another.
            "BLOCK" if name == "(b) conflicting block" => {
                let block = parse_hex(&text("bytes"));
                let reject = op["core_reply"].as_str().unwrap();
                score_both("a block and a lock", &sides, ("block", &block), reject);
                let request = format!(r#"["{}",2]"#, text("hash"));
                let block = sides[0].node.call("getblock", &request);
                let tx = as_array(field(&block, "tx")).last().unwrap();
                let tx = parse_hex(as_str(field(tx, "hex")));
                let reject = "from peer=N was not accepted: tx-txlock-conflict";
                score_both("a transaction and a lock", &sides, ("tx", &tx), reject);
            }
            "BLOCK" => {
                if name == "(c') B's block (no IS check)" {
                    losing_block = parse_hex(&text("bytes"));
                }
                let replies = sides.each_ref().map(|side| side.node.submit(&text("bytes")).write());
                assert_eq!(replies[1], replies[0], "{name}: rdashd's reply, then dashd's");
                assert_eq!(op["core_reply"].as_str().map_or("null".into(), json), replies[0]);
            }
            "ISLOCK" => {
                let txid = text("txid");
                if let Some(tx) = op["core_tx"].as_str() {
                    for side in &sides {
                        // The child of a transaction that a lock's conflict removed has no inputs.
                        side.node.call("sendrawtransaction", &format!(r#"["{tx}"]"#));
                    }
                }
                deposits.push(txid.clone());
                for (side, feeder) in sides.iter().zip(&mut feeders) {
                    let before = side.node.log_len();
                    offer(feeder, "isdlock", 31, &parse_hex(&text("bytes")));
                    let refusal =
                        format!("islock={}: conflicting outpoint in islock", text("inv_hash"));
                    let mut refused = false;
                    wait_for(&format!("{name} on node {}", side.node.index), 60, || {
                        refused = side.node.log_since(before).contains(&refusal);
                        refused || !side.lock_of(&txid).contains("None")
                    });
                    refusals += usize::from(refused);
                }
            }
            "CL_RECORD" => {
                let hash = text("hash");
                let height = i32::try_from(op["height"].as_i64().unwrap()).unwrap();
                let mut clsig = height.to_le_bytes().to_vec();
                clsig.extend(unhex_hash(&hash));
                clsig.extend(parse_hex(&text("sig")));
                for (side, feeder) in sides.iter().zip(&mut feeders) {
                    offer(feeder, "clsig", 29, &clsig);
                    wait_for(&format!("{name} on node {}", side.node.index), 60, || {
                        side.best_chainlock().as_deref() == Some(&hash)
                            && side.node.best_hash() == hash
                    });
                }
            }
            "RESTART" => continue,
            other => panic!("{other}"),
        }
        // One step at a time, so the steps' order is compared too.
        if scenario != "setup" || op["op"] != "BLOCK" {
            same_hooks(&name, &mut sides, &mut hooks);
        }
        if scenario == "setup" && op["op"] == "BLOCK" {
            let lock = sides[0].coinbase_chainlock().filter(|hash| *hash != last_chainlock);
            same_block(&mut sides, lock.as_deref());
            if let Some(hash) = lock {
                last_chainlock = hash;
                coinbase_chainlocks += 1;
            }
            continue;
        }
        let seen = sides.each_ref().map(|side| {
            let states: Vec<_> = deposits.iter().map(|txid| side.deposit(txid)).collect();
            let locks: Vec<_> = deposits.iter().map(|txid| side.lock_of(txid)).collect();
            (states, locks, side.tips())
        });
        assert_eq!(seen[1], seen[0], "{name}: rdashd's deposits and tips, then dashd's");
        let [(theirs, remembered), (ours, _)] =
            [(0, true), (1, false)].map(|(i, remembers)| sides[i].wallet(&deposits, remembers));
        undone.extend(remembered);
        // With InstantSend off no payment is locked. Core still counts one that it saw locked
        // (AD-WL2-4).
        if name == "(c') IS off for B's block" {
            let money = |trusted: &str, waiting: &str| {
                [
                    format!(r#"{{"trusted":{trusted},"untrusted_pending":{waiting},"immature":"#),
                    waiting.to_owned(),
                    trusted.to_owned(),
                ]
            };
            for (told, money) in [
                (&theirs, money("1999.99970000", "0.00000000")),
                (&ours, money("999.99980000", "999.99990000")),
            ] {
                assert!(told[0].contains(&money[0]), "{name}: {}", told[0]);
                assert_eq!([&told[1], &told[3]], [&money[1], &money[2]], "{name}");
            }
            for i in [2].into_iter().chain(4..theirs.len()) {
                let off = theirs[i]
                    .replace(r#""trusted":true"#, r#""trusted":false"#)
                    .lines()
                    .map(|entry| {
                        if entry.contains(r#""confirmations":0,"#) {
                            entry.replace(r#""safe":true"#, r#""safe":false"#)
                        } else {
                            entry.to_owned()
                        }
                    })
                    .collect::<Vec<_>>();
                assert_eq!(ours[i], off.join("\n"), "{name}: answer {i} of rdashd, then dashd's");
            }
        } else {
            assert_eq!(ours.len(), theirs.len());
            for (ours, theirs) in ours.iter().zip(&theirs) {
                assert_eq!(ours, theirs, "{name}: what rdashd's wallet tells, then dashd's");
            }
        }
        if name == "(b) lock" {
            // The first deposit is final and the second only locked. rdashd counts both, dashd the
            // second: it has forgotten the lock of the first since it told of its ChainLock.
            let first = as_array(&sides[0].node.call("listunspent", "[1]"))
                .iter()
                .find(|coin| as_str(field(coin, "txid")) == deposits[0])
                .map(|coin| as_str(field(coin, "address")).to_owned())
                .expect("the first deposit");
            let locked = sides.each_ref().map(|side| {
                let received = format!(r#"["{first}",6,true]"#);
                [("getbalance", r#"["*",6,true]"#), ("getreceivedbyaddress", received.as_str())]
                    .map(|(method, params)| side.node.call(method, params).write())
            });
            assert_eq!(locked[0], ["499.99990000", "0.00000000"], "dashd's");
            assert_eq!(locked[1], ["999.99980000", "499.99990000"], "rdashd's");
        }
        wallet_story.extend(theirs.iter().skip(8).cloned());
        conflicting_tips +=
            seen[0].2.iter().filter(|tip| tip.contains(r#""status":"conflicting""#)).count();
        story.extend(seen[0].0.last().cloned());

        // A client that connects now and asks for the mempool, and one connected throughout.
        let replies = sides
            .each_ref()
            .map(|side| announcements(&mut Peer::connect(&side.node), Some("mempool")));
        assert_eq!(replies[1], replies[0], "{name}: rdashd's reply to `mempool`, then dashd's");
        mempool_replies += usize::from(
            replies[0].iter().any(|i| i.starts_with("1:"))
                && replies[0].iter().any(|i| i.starts_with("31:"))
                && replies[0].iter().any(|i| i.starts_with("29:")),
        );
        for side in &mut sides {
            let new = announcements(&mut side.listener, None);
            side.announced.extend(new.into_iter().filter(|i| ["29:", "31:"].contains(&&i[..3])));
        }
        locks_announced = sides[0].announced.len();
        assert_eq!(sides[1].announced, sides[0].announced, "{name}: locks announced");
    }
    let reject = "is marked conflicting";
    let header = [&[1], &losing_block[..80], &[0]].concat();
    score_both("a block and a ChainLock", &sides, ("block", &losing_block), reject);
    score_both("a header and a ChainLock", &sides, ("headers", &header), reject);
    let ten = |text: &str| (10, vec![format!("(0 -> 10){text}")]);
    let want = [
        ("a block and a lock", ten("")),
        ("a transaction and a lock", (0, Vec::new())),
        ("a block and a ChainLock", ten("")),
        ("a header and a ChainLock", ten(": invalid header received")),
    ]
    .map(|(what, score)| (what.to_owned(), [score.clone(), score]));
    assert_eq!(scores, want, "the peer's score on dashd, then on rdashd");
    for side in &mut sides {
        side.drain(Duration::from_secs(2));
    }
    let [theirs, ours] = sides.each_ref().map(|side| &side.events);
    assert_same_events(ours, theirs);

    // The recording had what a watcher has to cope with.
    let locked = |s: &&String| s.contains("confirmations=-") && s.contains("instantlock=true");
    assert!(story.iter().any(|s| locked(&s)), "a deposit locked before it is mined: {story:?}");
    assert!(story.iter().any(|s| s.contains("chainlock=true")), "a final deposit: {story:?}");
    assert!(story.iter().any(|s| s.starts_with("-5 ")), "a deposit undone: {story:?}");
    // The one of (c), whose block lost to a ChainLock, with its child; and lock A of (c').
    let undone: Vec<_> = undone.iter().map(|txid| &txid[..8]).collect();
    assert_eq!(undone, ["19cc79eb", "8e09524d", "c487a21c"], "the deposits whose lock was undone");
    for state in [
        r#""confirmations":0,"instantlock":true"#,
        r#""chainlock":true"#,
        r#""confirmations":-"#,
        r#""trusted":true"#,
    ] {
        assert!(
            wallet_story.iter().any(|entry| entry.contains(state)),
            "{state}: {wallet_story:?}"
        );
    }
    for topic in TOPICS.iter().filter(|topic| topic.contains("lock")) {
        assert!(theirs.iter().any(|(t, _)| t == topic), "no {topic}");
    }
    let double_spends = theirs.iter().filter(|(t, _)| t == "hashinstantsenddoublespend").count();
    assert!(double_spends > 0, "no notification of the transaction that conflicts with a lock");
    assert!(mempool_replies > 0 && locks_announced > 0, "{mempool_replies}, {locks_announced}");
    assert!(conflicting_tips > 0, "no branch lost to a ChainLock");
    assert_eq!(refusals, 2, "a second lock on a locked input, on each node");
    for side in &mut sides {
        side.node.stop();
    }
    same_hooks("stop", &mut sides, &mut hooks);
    let [theirs, ours] = sides.each_ref().map(Side::lock_lines);
    let only = |a: &BTreeSet<String>, b| a.difference(b).cloned().collect::<Vec<_>>().join("\n");
    assert_eq!(
        ours,
        theirs,
        "only rdashd's:\n{}\nonly dashd's:\n{}",
        only(&ours, &theirs),
        only(&theirs, &ours)
    );
    for what in [
        "notify about lock",
        "Removing ISLOCK",
        "RemoveNonLockedTx",
        "[chainlocks] ChainlockHandler::ProcessNewChainLock -- processed new CLSIG",
        "[chainlocks] ChainlockHandler::EnforceBestChainLock -- enforcing block",
    ] {
        assert!(theirs.iter().any(|line| line.contains(what)), "no line with {what:?}");
    }
    for hook in [
        "startupnotify",
        "blocknotify",
        "chainlocknotify",
        "shutdownnotify",
        "walletnotify",
        "instantsendnotify",
    ] {
        assert!(hooks.iter().any(|line| line.starts_with(hook)), "{hook} never ran");
    }
}

/// Compares the notifications of one block of the setup, and apart from them those of `lock`, the
/// ChainLock that its coinbase brought, if any: Core enforces it in its scheduler's thread, so
/// their place among the block's own varies. This waits for them, since a lock that the next one
/// overtakes is never announced.
// Core: chainlock/handler.cpp:172-181, :271-322
fn same_block(sides: &mut [Side; 2], lock: Option<&str>) {
    let deadline = Instant::now() + scaled(60);
    loop {
        let [theirs, ours] = sides.each_mut().map(|side| {
            side.drain(Duration::from_millis(20));
            let of_locks = |(topic, _): &(String, String)| topic.contains("chainlock");
            side.events.iter().cloned().partition::<Vec<_>, _>(of_locks)
        });
        let connected = theirs.1.iter().any(|(topic, _)| topic == "sequence");
        let locked = match lock {
            Some(hash) => {
                theirs.0.iter().any(|(topic, body)| topic == "hashchainlock" && body == hash)
                    && CHAINLOCK_TOPICS.iter().all(|t| theirs.0.iter().any(|(topic, _)| topic == t))
            }
            None => true,
        };
        if connected && locked && ours == theirs {
            sides.iter_mut().for_each(|side| side.events.clear());
            return;
        }
        assert!(
            Instant::now() < deadline,
            "ChainLock {lock:?} and others: rdashd's {ours:?}, dashd's {theirs:?}"
        );
    }
}

fn assert_same_events(ours: &[(String, String)], theirs: &[(String, String)]) {
    for (i, event) in theirs.iter().enumerate() {
        assert_eq!(ours.get(i), Some(event), "notification {i} of {}", theirs.len());
    }
    assert_eq!(ours.len(), theirs.len());
}

/// Waits until the notify commands of one step have written the same lines on both nodes, and
/// adds them to `story`.
fn same_hooks(name: &str, sides: &mut [Side; 2], story: &mut Vec<String>) {
    let deadline = Instant::now() + scaled(30);
    loop {
        let [theirs, ours] = sides.each_ref().map(|side| side.new_hooks());
        if ours == theirs {
            // A command that only one node runs would still come.
            std::thread::sleep(Duration::from_millis(200));
            let settled = sides.each_ref().map(|side| side.new_hooks());
            if settled.iter().all(|lines| *lines == theirs) {
                sides.iter_mut().for_each(|side| side.hooks_taken += theirs.len());
                story.extend(theirs);
                return;
            }
        }
        assert!(Instant::now() < deadline, "{name}: rdashd's {ours:?}, dashd's {theirs:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn json(text: &str) -> String {
    common::net::json_str(text)
}
