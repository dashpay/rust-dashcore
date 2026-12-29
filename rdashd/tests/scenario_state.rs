//! NFR-CEQ-08's InstantSend scenarios and superblocks, live: the inputs dashd was recorded with
//! (LK1b's IS1 to IS4 and GV1b's R6 to R10) go to the pinned dashd and to rdashd, two processes
//! told the same at the same mock time, and after every recorded observation the consensus state of
//! the two is the same: the coins' `hash_serialized_2` and `muhash`, the masternode list with every
//! field, the mined quorum commitments, the deployments, the chain tips and their status, and of
//! each block of the scenario its standing and ChainLock. The locks, the governance objects and
//! the mempool are compared with them.
//!
//! What the recordings hold must be so on both nodes too, so two nodes that miss a scenario in the
//! same way fail: the verdicts, the chain, the locks, the governance objects and their votes, the
//! peer's score and the answers to the queries. Two answers are left out: that of `mnsync next`,
//! which each node's own timer can change, and the list of blocks `generatetodescriptor` mined.
//! `keep_the_loaded_trigger` has the one difference between the recorded dashd and the pinned one.
//!
//! `generate` is not run: a block one node mines is not the other's. The recording submits each
//! mined block again afterwards, so both nodes are given those blocks where dashd mined them.
#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::RetainedHome;
use common::mine::parse_hex;
use common::net::{Binary, Node, scaled, wait_for};
use common::peer::Peer;
use serde_json::{Value, json};

const LOCKS: &str = "../dashd-node/tests/fixtures/lk1b-dashd-v24.0.6";
const SUPERBLOCKS: &str = "../dashd-governance/tests/fixtures/dashd-v24.0.0";

/// The recorder's options that shape a node's chain or its answers; the rest are its ports, logs
/// and connections.
const KEPT: [&str; 7] = [
    "-dip3params",
    "-testactivationheight",
    "-budgetparams",
    "-llmqtest",
    "-txindex",
    "-minimum",
    "-deprecatedrpc=banscore",
];

fn fixture(dir: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(dir).join(file)
}

fn bootstrap(dir: &str, name: &str) -> Vec<String> {
    let mut text = String::new();
    let file = std::fs::File::open(fixture(dir, "bootstrap.json.gz")).unwrap();
    flate2::read::GzDecoder::new(file).read_to_string(&mut text).unwrap();
    let json: Value = serde_json::from_str(&text).unwrap();
    let chain = if name.starts_with("R7-") {
        &json["chainlock"]
    } else {
        &json
    };
    serde_json::from_value(chain["blocks"].clone()).unwrap()
}

/// `method`'s result, or its error as an object.
fn ask(node: &Node, method: &str, params: &Value) -> Value {
    match node.try_call(method, &params.to_string()) {
        Ok(result) => serde_json::from_str(&result.write()).unwrap(),
        Err(e) => json!({"error": {"code": e.code, "message": e.message}}),
    }
}

/// `list` in an order of its own: Core gives these in the order of a hash map or of pointers.
fn sorted(mut list: Value) -> Value {
    if let Some(items) = list.as_array_mut() {
        let hash = |v: &Value| v.get("hash").or(v.get("proTxHash")).unwrap_or(v).to_string();
        items.sort_by_key(hash);
    }
    list
}

fn without(mut object: Value, keys: &[&str]) -> Value {
    for key in keys {
        object.as_object_mut().unwrap().remove(*key).unwrap_or_else(|| panic!("no {key}"));
    }
    object
}

/// What `check gobject` recorded of `getblockchaininfo`, without the node's disk use, its estimate
/// of the progress and its warnings.
const CHAIN: [&str; 10] = [
    "/chain",
    "/blocks",
    "/headers",
    "/bestblockhash",
    "/difficulty",
    "/time",
    "/mediantime",
    "/initialblockdownload",
    "/chainwork",
    "/pruned",
];

/// What rdashd alone warns of in IS4, where both nodes refuse a ChainLocked block: it comes with the
/// next enforcement of the ChainLock, up to 5 s after the block.
const REFUSED: &str = "Warning: This node disagrees with the ChainLocked chain at height 240 \
                       (stage: Connect, bad-cb-payee).";

fn warns_of_the_refused_block(chain: &Value) -> bool {
    chain["warnings"].as_str().unwrap().starts_with(REFUSED)
}

type State = BTreeMap<&'static str, Value>;

struct Pair {
    name: String,
    /// dashd, then rdashd.
    nodes: [Node; 2],
    peers: Vec<Peer>,
    /// The blocks the scenario asked for, and the transactions whose locks it follows.
    blocks: Vec<String>,
    txids: Value,
    comparisons: usize,
}

impl Pair {
    fn start(name: &str, home: &RetainedHome, args: &[&str], mocktime: u64) -> Pair {
        let nodes = [Binary::dashd(), Binary::rdashd()];
        let mut index = 0;
        let nodes = nodes.map(|binary| {
            let mut node = Node::new(&binary, home, index, args);
            index += 1;
            node.blocksonly = false;
            node.start_with(Some(mocktime), &[]);
            node
        });
        Pair {
            name: name.to_owned(),
            nodes,
            peers: Vec::new(),
            blocks: Vec::new(),
            txids: json!([]),
            comparisons: 0,
        }
    }

    /// `method` on both nodes, which must answer the same.
    fn both(&self, method: &str, params: &Value) -> Value {
        let [theirs, ours] = [0, 1].map(|i| ask(&self.nodes[i], method, params));
        assert_eq!(theirs, ours, "{}: {method}: dashd, rdashd", self.name);
        theirs
    }

    /// Waits until both nodes answer the query `method` as `recorded`.
    fn query(&self, method: &str, params: &Value, recorded: &Value) {
        let deadline = Instant::now() + scaled(60);
        loop {
            let [theirs, ours] = [0, 1].map(|i| ask(&self.nodes[i], method, params));
            if theirs == ours && *recorded == theirs {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{}: {method}:\n  dashd  {theirs}\n  rdashd {ours}\n  recorded {recorded}",
                self.name
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn state(&self, node: &Node) -> State {
        let get = |method: &str, params: Value| ask(node, method, &params);
        let mut chain = get("getblockchaininfo", json!([]));
        if self.name == "IS4" && warns_of_the_refused_block(&chain) {
            chain["warnings"] = json!("");
        }
        let best = chain["bestblockhash"].clone();
        let governance = get("getgovernanceinfo", json!([]));
        let budget = get("getsuperblockbudget", json!([governance["nextsuperblock"]]));
        let objects = get("gobject", json!(["list", "all"]));
        let votes_of = |hash: &String| get("gobject", json!(["getcurrentvotes", hash]));
        let votes = objects.as_object().unwrap().keys().map(|h| (h.clone(), votes_of(h))).collect();
        // The part of `getrawtransaction` the recorder kept.
        let locked = |txid: &Value| {
            let tx = get("getrawtransaction", json!([txid, true]));
            let flags =
                ["instantlock", "instantlock_internal"].map(|k| (k.to_owned(), tx[k].clone()));
            let kept = if tx["error"].is_null() {
                Value::Object(flags.into_iter().collect())
            } else {
                tx
            };
            (txid.as_str().unwrap().to_owned(), kept)
        };
        let txs = self.txids.as_array().unwrap().iter().map(locked).collect();
        let blocks: serde_json::Map<String, Value> =
            self.blocks.iter().map(|b| (b.clone(), get("getblock", json!([b, 1])))).collect();
        // The part of `getblock` the lock recorder kept.
        let standing = |block: &Value| match &block["error"] {
            Value::Null => json!({"chainlock": block["chainlock"]}),
            error => json!({"error": error}),
        };
        let chainlocked = blocks.iter().map(|(b, block)| (b.clone(), standing(block))).collect();
        let peers = get("getpeerinfo", json!([]));
        let scores = peers.as_array().unwrap().iter().map(|p| p["banscore"].clone()).collect();
        BTreeMap::from([
            ("chain", without(chain, &["size_on_disk", "verificationprogress"])),
            ("tips", sorted(get("getchaintips", json!([])))),
            (
                "coins",
                without(get("gettxoutsetinfo", json!(["hash_serialized_2"])), &["disk_size"]),
            ),
            ("muhash", without(get("gettxoutsetinfo", json!(["muhash"])), &["disk_size"])),
            ("masternodes", sorted(get("protx", json!(["list", "registered", true])))),
            ("quorums", get("quorum", json!(["listextended"]))),
            ("tip", get("getblock", json!([best, 2]))),
            ("blocks", Value::Object(blocks)),
            ("chainlocked", Value::Object(chainlocked)),
            ("scores", Value::Array(scores)),
            ("bestchainlock", get("getbestchainlock", json!([]))),
            ("islocks", get("getislocks", json!([self.txids]))),
            ("mempool", sorted(get("getrawmempool", json!([])))),
            ("sync", get("mnsync", json!(["status"]))),
            ("txs", Value::Object(txs)),
            ("governance", governance),
            ("budget", budget),
            ("objects", objects),
            ("votes", Value::Object(votes)),
        ])
    }

    /// The parts of the state the nodes differ in, and of what was recorded those a node lacks.
    fn differences(&self, recorded: &[(&'static str, &'static str, Value)]) -> Vec<String> {
        let [theirs, ours] = [0, 1].map(|i| self.state(&self.nodes[i]));
        let mut out: Vec<String> = theirs
            .iter()
            .filter(|(part, value)| ours[*part] != **value)
            .map(|(part, value)| format!("{part}:\n  dashd  {value}\n  rdashd {}", ours[part]))
            .collect();
        for (part, pointer, want) in recorded {
            for (who, state) in [("dashd", &theirs), ("rdashd", &ours)] {
                let got = state[part].pointer(pointer).unwrap_or(&Value::Null);
                if got != want {
                    out.push(format!("{part}{pointer}: {who} {got}\n  recorded {want}"));
                }
            }
        }
        out
    }

    /// Waits for both nodes to be in one state that has what was `recorded`: locks, votes and
    /// scheduled work arrive after the call that brings them.
    fn compare(&mut self, at: &str, recorded: &[(&'static str, &'static str, Value)]) {
        let deadline = Instant::now() + scaled(60);
        loop {
            let differences = self.differences(recorded);
            if differences.is_empty() {
                self.comparisons += 1;
                return;
            }
            assert!(Instant::now() < deadline, "{} {at}:\n{}", self.name, differences.join("\n"));
            for peer in &mut self.peers {
                peer.answer();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Connects the recorder's peer to each node.
    fn connect(&mut self, recording: &Recording) {
        let version = parse_hex(recording.all("> 1 version ")[0]);
        let peer = |n: &Node| Peer::dial_version(n.p2p_port, false, version.clone());
        self.peers = self.nodes.iter().map(peer).collect();
    }

    /// Brings each node's masternode sync to its end. Their own timers move it on too, so `next`
    /// can find either of them a step further than the other.
    fn finish_sync(&self) {
        for node in &self.nodes {
            let done = "sync updated to MASTERNODE_SYNC_FINISHED";
            let next = || ask(node, "mnsync", &json!(["next"])) == done;
            assert!((0..3).any(|_| next()), "{}: the sync does not end", self.name);
        }
    }

    fn bootstrap(&self, blocks: &[String]) {
        for block in blocks {
            assert_eq!(self.both("submitblock", &json!([block])), Value::Null);
        }
    }

    /// Sends the message to both nodes; an `inv` the recorded dashd `answered` with `getdata` is
    /// waited for until each node has asked for all of it, and an `isdlock` until each has processed
    /// it. A lock is verified on another thread, and one that is processed after the next block
    /// takes that back.
    fn send(&mut self, command: &str, payload: &[u8], answered: bool) {
        let logs = [0, 1].map(|i| self.nodes[i].log_len());
        for peer in &mut self.peers {
            let from = peer.requests.len();
            peer.send(command, payload.to_vec());
            peer.sync_with_ping();
            if command == "inv" && answered {
                assert_eq!(payload.len(), 1 + 36 * usize::from(payload[0]), "an inv");
                let wanted: Vec<&[u8]> = payload[1..].chunks(36).map(|i| &i[4..]).collect();
                peer.answer_until("the getdata", 60, |p| {
                    wanted.iter().all(|w| p.requests[from..].iter().any(|r| r.hash[..] == **w))
                });
            }
        }
        if command == "isdlock" {
            // What both log next after they processed a valid lock.
            let done = "passing reconstructed recSig to signing mgr";
            for (who, i) in [("dashd", 0), ("rdashd", 1)] {
                let what = format!("{}: {who} to process the lock", self.name);
                wait_for(&what, 60, || self.nodes[i].log_since(logs[i]).contains(done));
            }
        }
    }

    fn stop(mut self) -> usize {
        self.peers.clear();
        for node in &mut self.nodes {
            node.stop();
        }
        self.comparisons
    }
}

/// What `check is` recorded that both nodes must have. After a restart the mempool and the
/// transactions in it are dashd's reload, which IS3b does not test (`PROVENANCE.md`).
fn locks_recorded(check: &Value) -> Vec<(&'static str, &'static str, Value)> {
    let mut out = vec![
        ("chain", "/bestblockhash", check["best"]["hash"].clone()),
        ("chain", "/initialblockdownload", check["ibd"].clone()),
        ("tips", "", sorted(check["tips"].clone())),
        ("islocks", "", check["islocks"].clone()),
        ("bestchainlock", "", check["bestchainlock"].clone()),
        ("chainlocked", "", check["blocks"].clone()),
    ];
    if check["label"] != "restart" {
        out.push(("mempool", "", sorted(check["mempool"].clone())));
        out.push(("txs", "", check["txs"].clone()));
    }
    out
}

/// What `check gobject` recorded that both nodes must have.
fn governance_recorded(check: &Value) -> Vec<(&'static str, &'static str, Value)> {
    let mut out = vec![
        ("governance", "/nextsuperblock", check["budget"]["height"].clone()),
        ("budget", "", check["budget"]["amount"].clone()),
        ("sync", "", check["sync"].clone()),
        ("objects", "", check["objects"].clone()),
        ("votes", "", check["votes"].clone()),
    ];
    out.extend(CHAIN.map(|key| ("chain", key, check["chain"].pointer(key).unwrap().clone())));
    out
}

/// One recording: its lines without the logs, and the blocks its chain starts with.
struct Recording {
    lines: Vec<String>,
    blocks: Vec<String>,
}

impl Recording {
    fn open(dir: &str, name: &str) -> Recording {
        let text = std::fs::read_to_string(fixture(dir, &format!("{name}.txt"))).unwrap();
        Recording {
            lines: text.lines().filter(|l| !l.starts_with("log ")).map(str::to_owned).collect(),
            blocks: bootstrap(dir, name),
        }
    }

    /// What follows `prefix` on each line that starts with it.
    fn all(&self, prefix: &str) -> Vec<&str> {
        self.lines.iter().filter_map(|l| l.strip_prefix(prefix)).collect()
    }

    fn args(&self) -> Vec<&str> {
        let kept = |a: &&str| KEPT.iter().any(|k| a.starts_with(k));
        self.all("# args: ")[0].split(' ').filter(kept).collect()
    }

    fn checks(&self) -> Vec<Value> {
        self.all("check is ").into_iter().map(|c| serde_json::from_str(c).unwrap()).collect()
    }

    /// The transactions `getislocks` was asked for: the locked one, then its rival.
    fn txids(&self) -> Value {
        let checks = self.checks();
        let locked = checks.iter().find_map(|c| c["islocks"][0]["txid"].as_str());
        let Some(check) = checks.first() else {
            return json!([]);
        };
        let mut txids: Vec<&String> = check["txs"].as_object().unwrap().keys().collect();
        txids.sort_by_key(|t| Some(t.as_str()) != locked);
        json!(txids)
    }

    /// The blocks each `check is` looked at.
    fn blocks_followed(&self) -> Vec<String> {
        let checks = self.checks();
        let blocks = checks.first().and_then(|c| c["blocks"].as_object());
        blocks.map_or(Vec::new(), |b| b.keys().cloned().collect())
    }
}

/// What `check score` recorded. No peer of these recordings is dropped for its score.
fn scores_recorded(check: &Value) -> Vec<(&'static str, &'static str, Value)> {
    let peers = check["peers"].as_object().unwrap();
    assert!(peers.values().all(|p| p["connected"] == true), "a disconnected peer: {check}");
    vec![("scores", "", peers.values().map(|p| p["score"].clone()).collect())]
}

/// Changes the observation `check`, recorded after a restart, to what a node with dashpay/dash#8097
/// has: v24.0.0 marked the one trigger it had loaded for deletion and later deleted it, and since
/// then the load keeps it. `before` is the observation before it.
fn keep_the_loaded_trigger(trigger: &mut Option<String>, before: &Value, check: &mut Value) {
    let hash = trigger.get_or_insert_with(|| {
        let marked = |objects: &Value, h: &str| objects[h]["fCachedDelete"] == true;
        let objects = check["objects"].as_object().unwrap();
        let newly = |h: &&String| marked(&check["objects"], h) && !marked(&before["objects"], h);
        let newly: Vec<&String> = objects.keys().filter(newly).collect();
        assert_eq!(newly.len(), 1, "the restart marked one object");
        assert_eq!(objects[newly[0]]["ObjectType"], 2, "a trigger");
        newly[0].clone()
    });
    if check["objects"][&*hash].is_null() {
        for part in ["objects", "votes"] {
            check[part][&*hash] = before[part][&*hash].clone();
        }
    } else {
        assert_eq!(check["objects"][&*hash]["fCachedDelete"], true, "still marked");
        check["objects"][&*hash]["fCachedDelete"] = false.into();
    }
}

/// Tells both nodes what the recording `name` tells dashd and compares them at each of its
/// observations; returns how often.
fn replay(dir: &str, name: &str) -> usize {
    let recording = Recording::open(dir, name);
    let (lines, blocks) = (&recording.lines, &recording.blocks);
    let home = RetainedHome::new("scenario-state");
    let field = |line: &str, i: usize| line.split(' ').nth(i).unwrap().to_owned();
    let mocktime: u64 = recording.all("mocktime ")[0].parse().unwrap();
    let mut pair = Pair::start(name, &home, &recording.args(), mocktime);
    if dir == SUPERBLOCKS {
        pair.bootstrap(blocks);
    }
    pair.txids = recording.txids();
    pair.blocks = recording.blocks_followed();
    let mut answer = Value::Null;
    let mut syncing = false;
    let mut restarted = false;
    let mut trigger = None;
    let mut before = Value::Null;
    for (i, line) in lines.iter().enumerate() {
        if syncing && !line.starts_with("mnsync next") && !line.contains(r#""method":"mnsync""#) {
            pair.finish_sync();
            syncing = false;
        }
        let rest = line.split_once(' ').map_or("", |(_, rest)| rest);
        match line.split(' ').next().unwrap() {
            "#" | "" | "<" | "mocktime" | "rand" => {}
            "bootstrap" => pair.bootstrap(&blocks[..rest.parse().unwrap()]),
            "ibd" => {
                for node in &pair.nodes {
                    let info = ask(node, "getblockchaininfo", &json!([]));
                    assert_eq!(info["initialblockdownload"], rest == "1", "{name}: {line}");
                }
            }
            "time" => {
                pair.both("setmocktime", &json!([rest.parse::<u64>().unwrap()]));
            }
            "mockscheduler" => {
                pair.both("mockscheduler", &json!([rest.parse::<u64>().unwrap()]));
                pair.peers.iter_mut().for_each(Peer::sync_with_ping);
            }
            "accept" => {
                assert_eq!(rest, "1", "{name}: one peer");
                pair.connect(&recording);
            }
            ">" => {
                let command = field(line, 2);
                if !["version", "verack", "pong"].contains(&command.as_str()) {
                    let mut replies = lines[i + 1..].iter().take_while(|l| l.starts_with("< "));
                    let answered = replies.any(|l| l.starts_with("< 1 getdata "));
                    pair.send(&command, &parse_hex(&field(line, 3)), answered);
                }
            }
            "mnsync" if rest == "next" => syncing = true,
            "mnsync" => answer = pair.both("mnsync", &json!([rest])),
            "invalidateblock" => answer = pair.both("invalidateblock", &json!([rest])),
            "reconsiderblock" => answer = pair.both("reconsiderblock", &json!([rest])),
            "generate" => {
                let count = field(line, 1).parse().unwrap();
                let submitted = lines[i..].iter().filter_map(|l| l.strip_prefix("submitblock "));
                let mined: Vec<String> = submitted.take(count).map(str::to_owned).collect();
                assert_eq!(mined.len(), count, "{name}: {line}");
                pair.bootstrap(&mined);
            }
            "submitblock" => answer = pair.both("submitblock", &json!([rest])),
            "restart" => {
                restarted = true;
                pair.peers.clear();
                let extra: Vec<String> = rest.split_whitespace().map(str::to_owned).collect();
                for node in &mut pair.nodes {
                    node.stop();
                    node.start_with(Some(mocktime), &extra);
                    wait_for("the mempool to load", 60, || {
                        ask(node, "getmempoolinfo", &json!([]))["loaded"] == true
                    });
                }
            }
            "check" => {
                let (kind, check) = rest.split_once(' ').unwrap();
                let mut check: Value = serde_json::from_str(check).unwrap();
                let label = check["label"].as_str().unwrap_or_default().to_owned();
                match kind {
                    "score" => pair.compare(&label, &scores_recorded(&check)),
                    "is" => pair.compare(&label, &locks_recorded(&check)),
                    "gobject" => {
                        if restarted {
                            keep_the_loaded_trigger(&mut trigger, &before, &mut check);
                        }
                        pair.compare(&label, &governance_recorded(&check));
                        before = check;
                    }
                    "rpc" => match check["method"].as_str().unwrap().to_owned().as_str() {
                        "mnsync" if syncing => {}
                        "mnsync" | "submitblock" | "invalidateblock" | "reconsiderblock" => {
                            assert_eq!(answer, check["result"], "{name}: {}", check["method"]);
                        }
                        "getblock" => {
                            let hash = check["params"][0].as_str().unwrap();
                            if !pair.blocks.iter().any(|b| b == hash) {
                                pair.blocks.push(hash.to_owned());
                            }
                            let got = pair.both("getblock", &json!([hash, 1]));
                            assert_eq!(got, check["result"], "{name}: {hash}");
                            pair.compare(hash, &[]);
                        }
                        // Its blocks were submitted at `generate`.
                        "generatetodescriptor" => {}
                        method => {
                            let mut result = check["result"].take();
                            if let ("gobject", Some(hash)) = (method, &trigger) {
                                let object = match result.get(hash) {
                                    Some(_) => &mut result[hash],
                                    None => &mut result,
                                };
                                assert_eq!(object["Hash"], **hash, "the loaded trigger");
                                object["fCachedDelete"] = false.into();
                            }
                            pair.query(method, &check["params"], &result);
                        }
                    },
                    kind => panic!("{name}: check {kind}"),
                }
            }
            record => panic!("{name}: {record}"),
        }
    }
    if name == "IS4" {
        wait_for("rdashd's warning of the refused block", 60, || {
            warns_of_the_refused_block(&ask(&pair.nodes[1], "getblockchaininfo", &json!([])))
        });
        pair.compare("the warning", &[]);
    }
    pair.stop()
}

macro_rules! scenarios {
    ($($test:ident: $dir:ident $name:literal, $comparisons:literal;)*) => {$(
        #[test]
        fn $test() {
            assert_eq!(replay($dir, $name), $comparisons, "{}: comparisons", $name);
        }
    )*};
}

scenarios! {
    is1_a_block_against_a_lock_is_refused: LOCKS "IS1", 5;
    is2_a_chainlocked_block_removes_the_lock: LOCKS "IS2", 7;
    is3_in_initial_sync_no_lock_is_taken: LOCKS "IS3", 5;
    is3b_in_initial_sync_a_stored_lock_stops_no_block: LOCKS "IS3b", 6;
    is4_the_lock_is_gone_though_the_payee_fails: LOCKS "IS4", 8;
    r6_a_superblock_pays_its_trigger: SUPERBLOCKS "R6", 13;
    r6_the_trigger_with_more_votes_is_paid: SUPERBLOCKS "R6-rank", 6;
    r6_a_tie_goes_to_the_lower_hash: SUPERBLOCKS "R6-tie", 6;
    r7_unsynced_only_the_bounds_hold: SUPERBLOCKS "R7", 15;
    r7_a_chainlocked_block_skips_the_check: SUPERBLOCKS "R7-chainlocked", 7;
    r7_without_the_chainlock_it_is_refused: SUPERBLOCKS "R7-control", 5;
    r8_reorgs_across_a_superblock: SUPERBLOCKS "R8", 40;
    r8_a_reorg_below_the_trigger: SUPERBLOCKS "R8-future", 10;
    r9_a_restart_keeps_the_trigger: SUPERBLOCKS "R9", 11;
    r10_changed_keys_drop_their_votes: SUPERBLOCKS "R10", 33;
}

/// The `parts` of what `recording` has at its observation `label`.
fn recorded(
    recording: &Recording,
    label: &str,
    parts: &[&str],
) -> Vec<(&'static str, &'static str, Value)> {
    let checks = recording.checks();
    let mut out = locks_recorded(checks.iter().find(|c| c["label"] == label).unwrap());
    out.retain(|(part, ..)| parts.contains(part));
    out
}

fn sent<'a>(recording: &'a Recording, command: &str) -> Vec<&'a str> {
    recording.all(&format!("> 1 {command} "))
}

/// Two nodes at the start of `recording` that have mined the rival before the lock comes.
fn with_the_rival_mined(name: &str, home: &RetainedHome, recording: &Recording) -> Pair {
    let time: u64 = recording.all("time ")[0].parse().unwrap();
    let mut pair = Pair::start(name, home, &recording.args(), time);
    pair.txids = recording.txids();
    pair.bootstrap(&recording.blocks[..recording.all("bootstrap ")[0].parse().unwrap()]);
    pair.connect(recording);
    for spork in sent(recording, "spork") {
        pair.send("spork", &parse_hex(spork), false);
    }
    pair.finish_sync();
    let rival = recording.all("submitblock ")[0];
    assert_eq!(pair.both("submitblock", &json!([rival])), Value::Null);
    let chain = recorded(recording, "block", &["chain"]);
    pair.blocks.push(chain[0].2.as_str().unwrap().to_owned());
    pair.compare("the rival is mined", &chain);
    // A lock takes back only a block whose transactions the node has seen mined.
    pair.both("syncwithvalidationinterfacequeue", &json!([]));
    pair
}

/// IS2's inputs in another order, as Core's `feature_llmq_is_cl_conflicts` has them: the rival is
/// mined before the lock comes. The lock takes the block back though its transaction is unknown,
/// is stored once the transaction comes, and gives way to a ChainLock on that block.
// Core: instantsend/net_instantsend.cpp:600-642
#[test]
fn a_late_lock_takes_a_block_back_until_it_is_chainlocked() {
    let recording = Recording::open(LOCKS, "IS2");
    let recorded = |label: &str, parts: &[&str]| recorded(&recording, label, parts);
    let sent = |command: &str| sent(&recording, command);
    let home = RetainedHome::new("scenario-state-late-lock");
    let mut pair = with_the_rival_mined("late lock", &home, &recording);

    let offer = |pair: &mut Pair, i: usize, command: &str| {
        pair.send("inv", &parse_hex(sent("inv")[i]), true);
        pair.send(command, &parse_hex(sent(command)[0]), false);
    };
    offer(&mut pair, 0, "isdlock");
    pair.compare("the lock comes", &recorded("isdlock", &["chain"]));
    pair.send("tx", &parse_hex(sent("tx")[0]), false);
    pair.compare("its transaction comes", &recorded("isdlock", &["chain", "islocks", "mempool"]));
    offer(&mut pair, 1, "clsig");
    pair.compare(
        "the block is ChainLocked",
        &recorded("block", &["chain", "islocks", "bestchainlock"]),
    );
    assert_eq!(pair.stop(), 4);
}

/// IS3's inputs in that order: in initial sync too a lock that comes after the block takes it back.
#[test]
fn in_initial_sync_a_late_lock_takes_a_block_back() {
    let recording = Recording::open(LOCKS, "IS3");
    let home = RetainedHome::new("scenario-state-late-lock-sync");
    let mut pair = with_the_rival_mined("late lock in initial sync", &home, &recording);
    pair.send("isdlock", &parse_hex(sent(&recording, "isdlock")[0]), false);
    pair.compare("the lock comes", &recorded(&recording, "isdlock", &["chain", "islocks"]));
    assert_eq!(pair.stop(), 2);
}

/// A control: a block only dashd was given shows in each part of the state it changes.
#[test]
fn a_block_one_node_lacks_shows_in_the_comparison() {
    let blocks = bootstrap(SUPERBLOCKS, "R6");
    let home = RetainedHome::new("scenario-state-control");
    let args = [
        "-dip3params=2:2",
        "-testactivationheight=v20@100",
        "-testactivationheight=mn_rr@100",
        "-budgetparams=10:10:10",
    ];
    let mut pair = Pair::start("control", &home, &args, 1_700_002_490);
    let (last, shared) = blocks.split_last().unwrap();
    pair.bootstrap(shared);
    pair.compare("shared", &[]);
    assert_eq!(ask(&pair.nodes[0], "submitblock", &json!([last])), Value::Null);
    let differences = pair.differences(&[]).join("\n");
    for part in ["chain", "tips", "coins", "muhash", "masternodes", "tip"] {
        assert!(differences.contains(&format!("{part}:\n")), "{part} is alike:\n{differences}");
    }
    pair.stop();
}
