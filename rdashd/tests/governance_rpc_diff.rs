//! DIFF-RPC for the `gobject` reads (RP2b G-1) against dashd v24.0.7: both nodes replay GV1b's
//! frozen bootstrap with its recorder's chain arguments, start at the bootstrap's clock, move to
//! FINISHED with `mnsync next`, then take every distinct `govobj` and `govobjvote` the R1, R3
//! and R5 recordings send, each announced by `inv` from a fresh scripted peer and sent when the
//! node asks for it. Both nodes must ask for the same messages and reach the same counts after
//! each; the replies to `gobject list`, `diff`, `count`, `get`, `getcurrentvotes`, the bare
//! command and `help` are compared byte for byte. Also `gobject check` and `gobject deserialize`
//! (RP2b G-3) on crafted data, `gobject submit` of the recorded proposals, and the wallet's
//! commands (WL5).
//!
//! The start clock avoids both nodes' unforced mnsync reset on a peer-count change when their last
//! tip update is `MASTERNODE_SYNC_RESET_SECONDS` (900 s) or more old, which sends them back to
//! BLOCKCHAIN and stops their governance requests.
// Core: v24.0.2 src/net.cpp:2224-2232; src/masternode/sync.cpp:27-44
// Core: v24.0.2 src/rpc/governance.cpp:41-70, :625-859; src/governance/governance.cpp:568-626,
// :1058-1120; src/governance/object.cpp:603-687, :96-299, :999-1040
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::Path;

use common::net::{Binary, Json, Node, as_array, as_i64, as_str, field, scaled, wait_for};
use common::pair::{empty_warnings, exchange, post_with};
use common::peer::{Peer, hash_hex};
use common::{RetainedHome, base64, cookie};
use dash_p2p_core::{Inv, InvType};
use dash_primitives::{GovObject, GovVote};
use dash_types::codec::BaseCodec as _;
use dash_types::{Hashable as _, Numeric as _};

/// The recorder's startup clock (`source.start_mocktime`).
const START: u64 = 1_700_000_000;
/// The recorder's chain arguments, without its logging and thread counts.
const CHAIN_ARGS: [&str; 5] = [
    "-dip3params=2:2",
    "-testactivationheight=v20@100",
    "-testactivationheight=mn_rr@100",
    "-budgetparams=10:10:10",
    "-txindex=1",
];
/// `MSG_GOVERNANCE_OBJECT` and `MSG_GOVERNANCE_OBJECT_VOTE`.
const MSG_GOVERNANCE_OBJECT: u32 = 17;
const MSG_GOVERNANCE_OBJECT_VOTE: u32 = 18;

fn fixtures() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../dashd-governance/tests/fixtures/dashd-v24.0.0"
    ))
}

fn bootstrap_json() -> serde_json::Value {
    let file = std::fs::File::open(fixtures().join("bootstrap.json.gz")).unwrap();
    let mut text = String::new();
    flate2::read::GzDecoder::new(file).read_to_string(&mut text).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn block_list(blocks: &serde_json::Value) -> Vec<String> {
    blocks.as_array().unwrap().iter().map(|b| b.as_str().unwrap().to_owned()).collect()
}

/// The bootstrap's blocks (submitblock hex, height order) and its clock after them.
fn bootstrap() -> (Vec<String>, u64) {
    let json = bootstrap_json();
    (block_list(&json["blocks"]), json["time"].as_u64().unwrap())
}

/// The superblock after the bootstrap's blocks, and the blocks after it that confirm the
/// unconfirmed proposal's collateral.
fn collateral_blocks() -> (String, Vec<String>) {
    let json = bootstrap_json();
    let superblock = json["superblock"]["hex"].as_str().unwrap().to_owned();
    (superblock, block_list(&json["collateral_blocks"]))
}

/// Every distinct payload of `command` the recordings send to the node, in order.
fn sent(command: &str) -> Vec<Vec<u8>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for name in ["R1.txt", "R3.txt", "R5.txt"] {
        let text = std::fs::read_to_string(fixtures().join(name)).unwrap();
        for line in text.lines() {
            let f: Vec<&str> = line.split(' ').collect();
            if f.len() == 4 && f[0] == ">" && f[2] == command && seen.insert(f[3].to_owned()) {
                out.push(common::mine::parse_hex(f[3]));
            }
        }
    }
    out
}

/// dashd v24.0.7 and rdashd, each listening, on its own datadir with the recorder's chain.
struct Nodes {
    nodes: Vec<Node>,
    failures: Vec<String>,
    count: usize,
}

impl Nodes {
    fn start(home: &RetainedHome, args: &[&str], clock: u64) -> Nodes {
        let nodes = [Binary::dashd(), Binary::rdashd()]
            .iter()
            .enumerate()
            .map(|(i, binary)| {
                let mut node = Node::new(binary, home, i, args);
                node.blocksonly = false;
                node.start_with(Some(clock), &[]);
                node
            })
            .collect();
        Nodes {
            nodes,
            failures: Vec::new(),
            count: 0,
        }
    }

    /// `method(params)` on every node; an error fails the test.
    fn on_both(&self, method: &str, params: &str) -> Vec<Json> {
        self.nodes.iter().map(|n| n.call(method, params)).collect()
    }

    /// One call to both nodes, the replies compared byte for byte with warnings emptied; dashd's
    /// reply.
    fn both(&mut self, method: &str, params: &str) -> Vec<u8> {
        self.compare(method, params, false)
    }

    /// One call to both nodes for a reply whose body Core returns as bytes that are not UTF-8
    /// (DEC-2381 Q7): the status line and every header but `Content-Length` byte for byte, and
    /// rdashd's body exactly `String::from_utf8_lossy` of dashd's.
    fn both_lossy(&mut self, method: &str, params: &str) {
        self.compare(method, params, true);
    }

    fn compare(&mut self, method: &str, params: &str, lossy: bool) -> Vec<u8> {
        self.count += 1;
        let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
        let [theirs, mine] = [0, 1].map(|i| {
            let node = &self.nodes[i];
            let auth =
                format!("Authorization: Basic {}\r\n", base64(cookie(&node.datadir).as_bytes()));
            empty_warnings(&exchange(
                node.rpc_port,
                &post_with("/", "HTTP/1.1", &auth, body.as_bytes()),
            ))
        });
        assert!(theirs.starts_with(b"HTTP/"), "{method} {params}: dashd answered {theirs:?}");
        let differ = if lossy {
            let split = |reply: &[u8]| {
                let at = reply.windows(4).position(|w| w == b"\r\n\r\n").map_or(0, |i| i + 4);
                let head: Vec<Vec<u8>> = reply[..at]
                    .split(|&b| b == b'\n')
                    .filter(|line| !line.to_ascii_lowercase().starts_with(b"content-length:"))
                    .map(<[u8]>::to_vec)
                    .collect();
                (head, reply[at..].to_vec())
            };
            let ((their_head, their_body), (my_head, my_body)) = (split(&theirs), split(&mine));
            assert!(
                std::str::from_utf8(&their_body).is_err(),
                "{method} {params}: dashd's is UTF-8"
            );
            their_head != my_head || String::from_utf8_lossy(&their_body).as_bytes() != my_body
        } else {
            theirs != mine
        };
        if differ {
            self.failures.push(format!(
                "{method} {params}:\n  dashd  {}\n  rdashd {}",
                theirs.escape_ascii(),
                mine.escape_ascii()
            ));
        }
        theirs
    }

    fn gobject(&mut self, params: &str) {
        self.both("gobject", params);
    }

    /// Announces `payload` (hash `hash`) to each node from a fresh peer and sends it when asked;
    /// both nodes must ask alike and agree on `gobject count` after it.
    fn deliver(&mut self, command: &str, inv_type: u32, hash: [u8; 32], payload: &[u8]) {
        let asked: Vec<bool> = self
            .nodes
            .iter()
            .map(|node| {
                let mut peer = Peer::dial(node.p2p_port);
                let mut inv = vec![1];
                inv.extend(inv_type.to_le_bytes());
                inv.extend(hash);
                peer.send("inv", inv);
                peer.sync_with_ping();
                let asked = peer.requests.iter().any(|r| r.hash == hash);
                if asked {
                    peer.send(command, payload.to_vec());
                    settle(&mut peer);
                }
                asked
            })
            .collect();
        let what = format!("{command} {}", hash_hex(&hash));
        assert_eq!(asked[0], asked[1], "GV1b difference: {what} requested by dashd {}", asked[0]);
        let counts =
            || self.on_both("gobject", r#"["count"]"#).iter().map(Json::write).collect::<Vec<_>>();
        let mut last = counts();
        let agreed = std::time::Instant::now() + scaled(20);
        while last[0] != last[1] && std::time::Instant::now() < agreed {
            std::thread::sleep(std::time::Duration::from_millis(100));
            last = counts();
        }
        assert_eq!(last[0], last[1], "GV1b difference after {what}");
    }
}

/// A ping barrier that a disconnect ends too: a message the node punishes may close the peer.
fn settle(peer: &mut Peer) {
    let nonce = 0x5e771e_u64.to_le_bytes().to_vec();
    let wire = peer.wire();
    if wire.send("ping", nonce.clone(), scaled(60)).is_err() {
        return;
    }
    let deadline = std::time::Instant::now() + scaled(60);
    loop {
        while let Some(m) = wire.inbox.pop_front() {
            match m.command.as_str() {
                "pong" if m.payload == nonce => return,
                "ping" if wire.send("pong", m.payload, scaled(60)).is_err() => return,
                _ => {}
            }
        }
        if wire.pump().is_err() {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "no pong from the node");
    }
}

#[test]
fn gobject_reads_match_dashd() {
    let started = std::time::Instant::now();
    let (blocks, time) = bootstrap();
    let home = RetainedHome::new("gobject-diff");
    let mut n = Nodes::start(&home, &CHAIN_ARGS, time);
    for (i, block) in blocks.iter().enumerate() {
        let replies = n.on_both("submitblock", &format!(r#"["{block}"]"#));
        assert!(replies.iter().all(Json::is_null), "block {}: {replies:?}", i + 1);
    }
    wait_for("both tips at the bootstrap's", 60, || {
        n.on_both("getblockcount", "[]").iter().all(|c| c.write() == blocks.len().to_string())
    });
    n.both("setmocktime", &format!("[{time}]"));
    n.both("mnsync", r#"["next"]"#);
    n.both("mnsync", r#"["next"]"#);
    let synced = n.on_both("mnsync", r#"["status"]"#);
    assert!(synced.iter().all(|s| as_str(field(s, "AssetName")) == "MASTERNODE_SYNC_FINISHED"));
    // Before any object: the empty answers.
    n.gobject(r#"["count","all"]"#);
    n.gobject(r#"["list"]"#);

    // A payload that does not decode (R3's one-byte vote) has no hash to announce.
    for payload in sent("govobj") {
        if let Ok(object) = GovObject::decode(&mut payload.as_slice()) {
            n.deliver("govobj", MSG_GOVERNANCE_OBJECT, *object.hash().as_bytes(), &payload);
        }
    }
    for payload in sent("govobjvote") {
        if let Ok(vote) = GovVote::decode(&mut payload.as_slice()) {
            n.deliver("govobjvote", MSG_GOVERNANCE_OBJECT_VOTE, *vote.hash().as_bytes(), &payload);
        }
    }

    // `list`: every signal and type, the defaults, a bad signal and a bad type.
    n.gobject(r#"["list"]"#);
    for signal in ["valid", "funding", "delete", "endorsed", "all"] {
        for ty in ["proposals", "triggers", "all"] {
            n.gobject(&format!(r#"["list","{signal}","{ty}"]"#));
        }
    }
    n.gobject(r#"["list","Valid"]"#);
    n.gobject(r#"["list","all","proposal"]"#);
    n.gobject(r#"["diff","bogus","x"]"#);

    // `diff` after `list`, again at the same time, then with the clock moved back between, so
    // the last-diff time each call sets decides what the next one lists.
    n.gobject(r#"["diff","all"]"#);
    n.gobject(r#"["diff","all"]"#);
    n.both("setmocktime", &format!("[{}]", time - 600));
    n.gobject(r#"["diff","all"]"#);
    n.gobject(r#"["diff","all"]"#);
    n.gobject(r#"["diff","valid","proposals"]"#);
    n.both("setmocktime", &format!("[{time}]"));

    // `count`.
    n.gobject(r#"["count"]"#);
    n.gobject(r#"["count","json"]"#);
    n.gobject(r#"["count","all"]"#);
    n.gobject(r#"["count","bad"]"#);

    // `masternode winners` and `payments` over the triggers (RP2b M-2): a triggered superblock's
    // payees after its height's payee, and the trigger flags the check updates, which the
    // listings after it show.
    let [winners, _] =
        <[Json; 2]>::try_from(n.on_both("masternode", r#"["winners",100]"#)).unwrap();
    let [triggers, _] =
        <[Json; 2]>::try_from(n.on_both("gobject", r#"["list","funding","triggers"]"#)).unwrap();
    let Json::Obj(triggers) = &triggers else {
        panic!("{}", triggers.write())
    };
    let triggered = triggers.iter().any(|(_, trigger)| {
        let data = Json::read(as_str(field(trigger, "DataString")).as_bytes()).unwrap();
        let height = field(&data, "event_block_height").write();
        let payees = as_str(field(&data, "payment_addresses")).replace('|', ", ");
        let Json::Obj(entries) = &winners else {
            return false;
        };
        entries
            .iter()
            .any(|(h, text)| *h == height && as_str(text).ends_with(&format!(", {payees}")))
    });
    assert!(triggered, "no superblock payees in dashd's winners: {}", winners.write());
    for params in ["[]", "[0]", "[100]", r#"[100,"zz-no"]"#] {
        n.both("masternode winners", params);
    }
    n.both("masternode payments", "[]");
    n.both("masternode payments", &format!("[null,-{}]", blocks.len()));
    n.gobject(r#"["list","all","triggers"]"#);
    n.gobject(r#"["list","funding","triggers"]"#);
    n.both("help", r#"["masternode","winners"]"#);

    // `get` and `getcurrentvotes` of every object dashd holds, with and without filters.
    let all = n.nodes[0].call("gobject", r#"["list","all"]"#);
    let Json::Obj(objects) = &all else {
        panic!("{}", all.write())
    };
    assert!(!objects.is_empty(), "dashd took no object");
    let hashes: Vec<String> = objects.iter().map(|(k, _)| k.clone()).collect();
    for hash in &hashes {
        n.gobject(&format!(r#"["get","{hash}"]"#));
        n.gobject(&format!(r#"["getcurrentvotes","{hash}"]"#));
    }
    let voted = hashes
        .iter()
        .find(|h| {
            let votes = n.nodes[0].call("gobject", &format!(r#"["getcurrentvotes","{h}"]"#));
            matches!(votes, Json::Obj(v) if !v.is_empty())
        })
        .expect("an object with votes")
        .clone();
    let voter = {
        let votes = n.nodes[0].call("gobject", &format!(r#"["getcurrentvotes","{voted}"]"#));
        let Json::Obj(v) = votes else {
            unreachable!()
        };
        let text = as_str(&v[0].1).to_owned();
        let (outpoint, _) = text.split_once(':').unwrap();
        let (txid, n) = outpoint.split_once('-').unwrap();
        (txid.to_owned(), n.to_owned())
    };
    let (txid, vout) = &voter;
    let zero = "00".repeat(32);
    for filter in [
        format!(r#""{txid}","{vout}""#),
        format!(r#""{txid}"," {vout}abc""#),
        format!(r#""{txid}","99999999999""#),
        format!(r#""{txid}","""#),
        format!(r#""{}","0""#, "ab".repeat(32)),
        format!(r#""{txid}""#),
        format!(r#""{zero}","4294967295""#),
        format!(r#""{txid}","{vout}",1"#),
    ] {
        n.gobject(&format!(r#"["getcurrentvotes","{voted}",{filter}]"#));
    }
    n.gobject(r#"["getcurrentvotes","zz"]"#);
    n.gobject(&format!(r#"["getcurrentvotes","{}"]"#, "ab".repeat(32)));
    n.gobject(&format!(r#"["getcurrentvotes","{voted}","x","1"]"#));
    n.gobject(&format!(r#"["get","{}"]"#, "ab".repeat(32)));
    n.gobject(r#"["get","1234"]"#);
    n.gobject(&format!(r#"["get","{}"]"#, "g".repeat(64)));
    n.gobject(r#"["get"]"#);

    // The bare command, an unknown subcommand, and the help.
    n.gobject("[]");
    n.gobject(r#"["foo"]"#);
    n.both("help", r#"["gobject"]"#);
    for sub in ["count", "list", "diff", "get", "getcurrentvotes"] {
        n.both("help", &format!(r#"["gobject","{sub}"]"#));
    }

    let (count, failures) = (n.count, std::mem::take(&mut n.failures));
    for node in &mut n.nodes {
        node.stop();
    }
    eprintln!("{count} cases, {} objects, wall {:?}", hashes.len(), started.elapsed());
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.join("\n"));
}

/// With governance off Core still constructs `govman` but never loads it, so every read answers
/// from the empty manager, and `masternode winners` and `payments` find no trigger. The bootstrap's
/// blocks give both RPCs payees, so the trigger check runs; Core takes the superblocks on their
/// maximum value alone.
// Core: v24.0.2 src/init.cpp:1733, :2148-2149, :2260-2267; masternode/payments.cpp:348-358
#[test]
fn gobject_reads_with_governance_off_match_dashd() {
    let (blocks, time) = bootstrap();
    let home = RetainedHome::new("gobject-off");
    let mut args = CHAIN_ARGS[..4].to_vec();
    args.extend(["-disablegovernance", "-txindex=0"]);
    let mut n = Nodes::start(&home, &args, time);
    for (i, block) in blocks.iter().enumerate() {
        let replies = n.on_both("submitblock", &format!(r#"["{block}"]"#));
        assert!(replies.iter().all(Json::is_null), "block {}: {replies:?}", i + 1);
    }
    wait_for("both tips at the bootstrap's", 60, || {
        n.on_both("getblockcount", "[]").iter().all(|c| c.write() == blocks.len().to_string())
    });
    let hash = "ab".repeat(32);
    for params in [
        r#"["count"]"#.to_owned(),
        r#"["count","all"]"#.to_owned(),
        r#"["list","all"]"#.to_owned(),
        r#"["diff"]"#.to_owned(),
        format!(r#"["get","{hash}"]"#),
        format!(r#"["getcurrentvotes","{hash}","{hash}","0"]"#),
        format!(r#"["submit","0",1,1,"zz","{hash}"]"#),
        "[]".to_owned(),
    ] {
        n.gobject(&params);
    }
    for params in ["[]", "[100]"] {
        n.both("masternode winners", params);
    }
    n.both("masternode payments", "[]");
    n.both("masternode payments", &format!("[null,-{}]", blocks.len()));
    let first = n.on_both("getblockhash", "[1]").swap_remove(0);
    n.both("masternode payments", &format!("[{},{}]", first.write(), blocks.len()));
    n.both("voteraw", &voteraw_params(&hash, 0, &hash, "funding", "yes", time as i64, "AAAA"));
    let (count, failures) = (n.count, std::mem::take(&mut n.failures));
    for node in &mut n.nodes {
        node.stop();
    }
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.join("\n"));
}

/// The data's bytes as hex.
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Fields to set (`Some`) or remove (`None`).
type Edit<'a> = &'a [(&'a str, Option<&'a str>)];

/// GV1b's Proposal_1 (R1), valid from `START` until `END`, with `edit` applied to its fields.
fn proposal(edit: Edit) -> String {
    let mut fields: Vec<(String, String)> = [
        ("type", "1"),
        ("name", r#""Proposal_1""#),
        ("start_epoch", "1700002474"),
        ("end_epoch", "1700088874"),
        ("payment_amount", "3.3"),
        ("payment_address", r#""yiF8EwYp3arP3Dpnr4pNnZyUuH4p4Rb66B""#),
        ("url", r#""https://dash.org""#),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    for (key, value) in edit {
        let at = fields.iter().position(|(k, _)| k == key);
        match (at, value) {
            (Some(i), Some(v)) => fields[i].1 = (*v).to_owned(),
            (Some(i), None) => {
                fields.remove(i);
            }
            (None, Some(v)) => fields.push(((*key).to_owned(), (*v).to_owned())),
            (None, None) => {}
        }
    }
    let body: Vec<String> = fields.iter().map(|(k, v)| format!(r#""{k}":{v}"#)).collect();
    format!("{{{}}}", body.join(","))
}

/// Proposal_1's `end_epoch`.
const END: u64 = 1_700_088_874;

/// `gobject deserialize` and `gobject check` on crafted data: every escape, partial reads, a key
/// without a value, the legacy form, lenient hex, each `ValidateProposal` failure the RPC
/// reaches, expiry under `setmocktime`, and the types `LoadData` doesn't make a proposal.
// Core: v24.0.2 src/rpc/governance.cpp:72-140; src/univalue/lib/univalue_write.cpp:12-113
#[test]
fn gobject_check_and_deserialize_match_dashd() {
    let started = std::time::Instant::now();
    let home = RetainedHome::new("gobject-check");
    let mut n = Nodes::start(&home, &[], START);
    let data: Vec<Vec<u8>> = [
        &br#"{"a":{"b":[1,2,{"c":[]}],"d":{}},"e":[[],{}]}"#[..],
        b"{\"s\":\"q\\\" b\\\\ s/ \\b\\f\\n\\r\\t \\u0001\\u001f\\u007f \\u0080 \xc3\xa9 \x7f\"}",
        br#"{"k\n\"\u0000":"\/"}"#,
        br#" [ 1 , "a" ] "#,
        br#"{"n":[0,-0,1.50,1e5,-2E-3,123456789012345678901234567890]}"#,
        br#"{"t":true,"f":false,"z":null}"#,
        br#"{"a":"#,
        br#"{"a""#,
        br#"{"a":1,"b":"#,
        br#"{"a":{"b":"#,
        b"{\"s\":\"\xe9\"}",
        br#"{"a":[1,2"#,
        b"[1,2",
        br#"[["proposal",{"type":1,"name":"x"}]]"#,
        br#""str""#,
        b"5",
        b"xyz",
        b"{\"a\":\"\xc0\x80\"}",
        br#"{"a":"\uD834\uDD1E"}"#,
        br#"{"a":"\uD834"}"#,
        b"{\"a\":\"\xf4\x8f\xbf\xbf\"}",
        b"{\"a\":\"\xed\xa0\x80\xed\xb0\x80\"}",
        b"{\"a\":\"\xed\xa0\x80\\uDC00\"}",
        b"{\"a\":\"\xed\xa0\x80\"}",
        b"{\"a\":\"\xe0\x80\x80\"}",
        b"{\"a\":\"\xf0\x80\x80\x80\"}",
        proposal(&[]).as_bytes(),
    ]
    .iter()
    .map(|d| d.to_vec())
    .collect();
    for d in &data {
        n.gobject(&format!(r#"["deserialize","{}"]"#, hex(d)));
    }
    for arg in
        [r#""""#, r#""7b7d0""#, r#""7b 7d""#, r#"" 7b7d ""#, r#""7 b7d""#, r#""7b7g""#, "123"]
    {
        n.gobject(&format!(r#"["deserialize",{arg}]"#));
    }
    n.gobject(r#"["deserialize"]"#);
    n.gobject(r#"["deserialize","7b7d","x"]"#);
    // Code points above U+10FFFF: Core returns their bytes raw (DEC-2381 Q7).
    for d in [&b"{\"a\":\"\xf4\x90\x80\x80\"}"[..], b"{\"\xf7\xbf\xbf\xbf\":1}"] {
        n.both_lossy("gobject", &format!(r#"["deserialize","{}"]"#, hex(d)));
    }

    let x500 = format!(r#""https://{}""#, "x".repeat(500));
    let edits: [Edit; 22] = [
        &[],
        &[("name", Some(r#""a b""#))],
        &[("name", Some(r#""""#))],
        &[("name", Some(r#""xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx""#))],
        &[("name", None)],
        &[("name", Some("5"))],
        &[("start_epoch", None)],
        &[("end_epoch", Some(r#""x""#))],
        &[("end_epoch", Some("1700002474"))],
        &[("start_epoch", Some("1")), ("end_epoch", Some("1699999999"))],
        &[("payment_amount", Some("0"))],
        &[("payment_amount", Some("-1"))],
        &[("payment_amount", Some(r#""1""#))],
        &[("payment_address", Some(r#""yiF8EwYp3arP3Dpnr4pNnZyUuH4p4Rb66C""#))],
        &[("payment_address", Some(r#""a b""#))],
        &[("payment_address", Some(r#""8kTogU8U3EsC7fabfwSRNi7Xc1XYUfm5Tx""#))],
        &[("payment_address", None)],
        &[("url", Some(r#""ab""#))],
        &[("url", Some(r#""http://[x""#))],
        &[("url", Some(r#""a b c""#))],
        &[("url", None)],
        &[("url", Some(&x500))],
    ];
    let mut checks: Vec<String> = edits.iter().map(|e| proposal(e)).collect();
    checks.push(format!(r#"[["proposal",{}]]"#, proposal(&[])));
    for other in [
        r#"{"type":2}"#,
        r#"{"type":0}"#,
        r#"{"type":7}"#,
        r#"{"name":"x"}"#,
        r#"{"type":"1"}"#,
        r#"{"type":1.5}"#,
        r#"{"type":1e0}"#,
        "xyz",
        r#"{"type":1,"name":"#,
        r#"{"type":1,"name":"a""#,
        r#"[["trigger",{"type":2}]]"#,
        "{}",
        "",
    ] {
        checks.push(other.to_owned());
    }
    for d in &checks {
        n.gobject(&format!(r#"["check","{}"]"#, hex(d.as_bytes())));
    }
    for arg in [r#""7b7d0""#, r#""zz""#, "1"] {
        n.gobject(&format!(r#"["check",{arg}]"#));
    }
    n.gobject(r#"["check"]"#);
    let valid = format!(r#"["check","{}"]"#, hex(proposal(&[]).as_bytes()));
    n.both("setmocktime", &format!("[{}]", END - 1));
    n.gobject(&valid);
    n.both("setmocktime", &format!("[{END}]"));
    n.gobject(&valid);
    n.both("setmocktime", &format!("[{START}]"));
    n.gobject(&valid);

    n.both("help", r#"["gobject","check"]"#);
    n.both("help", r#"["gobject","deserialize"]"#);

    let (count, failures) = (n.count, std::mem::take(&mut n.failures));
    for node in &mut n.nodes {
        node.stop();
    }
    eprintln!("{count} cases, wall {:?}", started.elapsed());
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.join("\n"));
}

/// The bootstrap's probe vote called `name`.
fn probe_vote(name: &str) -> GovVote {
    let file = std::fs::File::open(fixtures().join("bootstrap.json.gz")).unwrap();
    let mut text = String::new();
    flate2::read::GzDecoder::new(file).read_to_string(&mut text).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let probes = json["probes"].as_array().unwrap();
    let probe = probes.iter().find(|p| p["name"] == name).expect("a probe of that name");
    let bytes = common::mine::parse_hex(probe["vote"].as_str().unwrap());
    GovVote::decode(&mut bytes.as_slice()).unwrap()
}

fn vote_signal_str(signal: u32) -> &'static str {
    match signal {
        1 => "funding",
        2 => "valid",
        3 => "delete",
        4 => "endorsed",
        other => panic!("unexpected vote signal {other}"),
    }
}

fn vote_outcome_str(outcome: u32) -> &'static str {
    match outcome {
        1 => "yes",
        2 => "no",
        3 => "abstain",
        other => panic!("unexpected vote outcome {other}"),
    }
}

fn voteraw_params(
    mn_tx: &str,
    mn_index: i64,
    parent: &str,
    signal: &str,
    outcome: &str,
    time: i64,
    sig_b64: &str,
) -> String {
    format!(r#"["{mn_tx}",{mn_index},"{parent}","{signal}","{outcome}",{time},"{sig_b64}"]"#)
}

fn vote_to_params(vote: &GovVote) -> String {
    let op = vote.masternode_outpoint();
    voteraw_params(
        &hash_hex(&op.txid().to_lendian()),
        i64::from(op.index()),
        &hash_hex(&vote.parent_hash().to_lendian()),
        vote_signal_str(vote.signal().to_base()),
        vote_outcome_str(vote.outcome().to_base()),
        vote.time(),
        &base64(vote.sig()),
    )
}

/// Pumps `peer` until the node announces `hash` as an `inv_type`.
fn wait_for_inv(peer: &mut Peer, inv_type: InvType, hash: [u8; 32], label: &str) {
    let wire = peer.wire();
    let deadline = std::time::Instant::now() + scaled(20);
    loop {
        while let Some(m) = wire.inbox.pop_front() {
            match m.command.as_str() {
                "ping" => {
                    wire.send("pong", m.payload, scaled(60)).expect("pong failed");
                }
                "inv" => {
                    let inv = Inv::decode(&mut m.payload.as_slice()).expect("valid inv");
                    if inv.inventory().iter().any(|item| {
                        item.inv_type() == inv_type && *item.inv_hash().as_bytes() == hash
                    }) {
                        return;
                    }
                }
                _ => {}
            }
        }
        wire.pump().expect("peer disconnected while waiting for an inv");
        assert!(
            std::time::Instant::now() < deadline,
            "{label}: no inv {} from node",
            hash_hex(&hash)
        );
    }
}

/// `voteraw` over reserved votes from the GV1b recordings (proposal FUNDING voting-key vote,
/// proposal VALID operator-key vote, and trigger FUNDING operator-key vote), their relay invs,
/// `gobject getcurrentvotes` after each, and Core's refusal paths.
// Core: v24.0.6 src/rpc/governance.cpp:861-942; src/governance/governance.cpp:818-828
#[test]
fn voteraw_matches_dashd() {
    let started = std::time::Instant::now();
    let (blocks, time) = bootstrap();
    let home = RetainedHome::new("voteraw-diff");
    let mut n = Nodes::start(&home, &CHAIN_ARGS, time);
    for (i, block) in blocks.iter().enumerate() {
        let replies = n.on_both("submitblock", &format!(r#"["{block}"]"#));
        assert!(replies.iter().all(Json::is_null), "block {}: {replies:?}", i + 1);
    }
    wait_for("both tips at the bootstrap's", 60, || {
        n.on_both("getblockcount", "[]").iter().all(|c| c.write() == blocks.len().to_string())
    });
    n.both("setmocktime", &format!("[{time}]"));
    n.both("mnsync", r#"["next"]"#);
    n.both("mnsync", r#"["next"]"#);
    let synced = n.on_both("mnsync", r#"["status"]"#);
    assert!(synced.iter().all(|s| as_str(field(s, "AssetName")) == "MASTERNODE_SYNC_FINISHED"));

    let mut obj_types = std::collections::BTreeMap::new();
    for payload in sent("govobj") {
        if let Ok(object) = GovObject::decode(&mut payload.as_slice()) {
            let hash = *object.hash().as_bytes();
            obj_types.insert(hash, object.object_type().to_base());
            n.deliver("govobj", MSG_GOVERNANCE_OBJECT, hash, &payload);
        }
    }

    let decoded_votes: Vec<(Vec<u8>, GovVote)> = sent("govobjvote")
        .into_iter()
        .filter_map(|p| GovVote::decode(&mut p.as_slice()).ok().map(|v| (p, v)))
        .collect();
    // Reserve: a proposal FUNDING vote (voting-key, 65B, outcome yes), a proposal VALID vote
    // (operator-key, 96B), and a trigger FUNDING vote (operator-key, 96B).
    let proposal_funding = decoded_votes
        .iter()
        .find(|(_, v)| {
            obj_types.get(&v.parent_hash().to_lendian()) == Some(&1)
                && v.signal().to_base() == 1
                && v.outcome().to_base() == 1
                && v.sig().len() == 65
                && v.parent_hash().to_lendian()
                    != common::peer::unhex_hash(
                        "1fac6091b94276eb06d8433918cb69b091e36fab37e83a3c7f88b8bb01cf9b34",
                    )
        })
        .expect("a valid proposal funding vote")
        .1
        .clone();
    let proposal_valid = decoded_votes
        .iter()
        .find(|(_, v)| {
            obj_types.get(&v.parent_hash().to_lendian()) == Some(&1)
                && v.signal().to_base() == 2
                && v.sig().len() == 96
        })
        .expect("a valid proposal valid vote")
        .1
        .clone();
    let trigger_funding = decoded_votes
        .iter()
        .find(|(_, v)| {
            obj_types.get(&v.parent_hash().to_lendian()) == Some(&2)
                && v.signal().to_base() == 1
                && v.sig().len() == 96
        })
        .expect("a valid trigger funding vote")
        .1
        .clone();
    let reserved = [proposal_funding.clone(), proposal_valid.clone(), trigger_funding.clone()];
    let reserved_hashes: BTreeSet<[u8; 32]> =
        reserved.iter().map(|v| *v.hash().as_bytes()).collect();

    for (payload, vote) in &decoded_votes {
        let hash = *vote.hash().as_bytes();
        if !reserved_hashes.contains(&hash) {
            n.deliver("govobjvote", MSG_GOVERNANCE_OBJECT_VOTE, hash, payload);
        }
    }

    let mut peers: Vec<Peer> = n.nodes.iter().map(|node| Peer::dial(node.p2p_port)).collect();

    for (label, vote) in [
        ("proposal_funding", &proposal_funding),
        ("proposal_valid", &proposal_valid),
        ("trigger_funding", &trigger_funding),
    ] {
        let before = n.failures.len();
        n.both("voteraw", &vote_to_params(vote));
        let parent_hex = hash_hex(&vote.parent_hash().to_lendian());
        n.gobject(&format!(r#"["getcurrentvotes","{parent_hex}"]"#));
        if n.failures.len() == before {
            let vote_hash = *vote.hash().as_bytes();
            let dashd_votes =
                n.nodes[0].call("gobject", &format!(r#"["getcurrentvotes","{parent_hex}"]"#));
            assert!(
                matches!(&dashd_votes, Json::Obj(entries) if entries.iter().any(|(k, _)| *k == hash_hex(&vote_hash))),
                "{label}: vote not present in getcurrentvotes"
            );
            for (peer, node) in peers.iter_mut().zip(["dashd", "rdashd"]) {
                let label = format!("{node} {label}");
                wait_for_inv(peer, InvType::GovernanceObjectVote, vote_hash, &label);
            }
        }
    }

    // Error cases, in Core's order.
    let op = proposal_funding.masternode_outpoint();
    let mn_tx = hash_hex(&op.txid().to_lendian());
    let mn_idx = i64::from(op.index());
    let parent = hash_hex(&proposal_funding.parent_hash().to_lendian());
    let vtime = proposal_funding.time();
    let sig_b64 = base64(proposal_funding.sig());
    let mut flipped_sig = proposal_funding.sig().to_vec();
    *flipped_sig.last_mut().unwrap() ^= 1;

    let error_cases = [
        // Unknown signal.
        voteraw_params(&mn_tx, mn_idx, &parent, "bogus", "yes", vtime, &sig_b64),
        // Outcome "none".
        voteraw_params(&mn_tx, mn_idx, &parent, "funding", "none", vtime, &sig_b64),
        // Unknown object hash.
        voteraw_params(&mn_tx, mn_idx, &"ab".repeat(32), "funding", "yes", vtime, &sig_b64),
        // Malformed base64.
        voteraw_params(&mn_tx, mn_idx, &parent, "funding", "yes", vtime, "not-valid-base64!"),
        // Outpoint not in the tip masternode list.
        voteraw_params(&"cc".repeat(32), 0, &parent, "funding", "yes", vtime, &sig_b64),
        // Bad signature: valid vote's signature with a byte flipped.
        voteraw_params(&mn_tx, mn_idx, &parent, "funding", "yes", vtime, &base64(&flipped_sig)),
        // Bad signature: another vote's signature (operator-key sig on proposal funding).
        voteraw_params(
            &mn_tx,
            mn_idx,
            &parent,
            "funding",
            "yes",
            vtime,
            &base64(proposal_valid.sig()),
        ),
        // Same accepted vote again ("Error voting : ").
        vote_to_params(&proposal_funding),
    ];
    for params in &error_cases {
        n.both("voteraw", params);
    }
    n.both("help", r#"["voteraw"]"#);

    // One masternode's ENDORSED votes on one proposal, from the bootstrap's probes: the first is
    // stored, a newer one inside GOVERNANCE_UPDATE_MIN meets the rate check and an older one is
    // obsolete; the stored vote stays the first.
    // Core: v24.0.6 src/governance/object.cpp:421-455
    let probes =
        ["endorsed on a proposal", "the same signal again", "an obsolete vote"].map(probe_vote);
    let parent_hex = hash_hex(&probes[0].parent_hash().to_lendian());
    let replies: Vec<String> = probes
        .iter()
        .map(|vote| {
            let reply = n.both("voteraw", &vote_to_params(vote));
            n.gobject(&format!(r#"["getcurrentvotes","{parent_hex}"]"#));
            String::from_utf8_lossy(&reply).into_owned()
        })
        .collect();
    assert!(replies[0].contains(r#""result":"Voted successfully""#), "{}", replies[0]);
    assert!(replies[1].contains("Error voting : GOVERNANCE_EXCEPTION_TEMPORARY_ERROR:CGovernanceObject::ProcessVote -- Masternode voting too often"), "{}", replies[1]);
    assert!(replies[2].contains("Error voting : GOVERNANCE_EXCEPTION_NONE:CGovernanceObject::ProcessVote -- Obsolete vote"), "{}", replies[2]);
    let current = n.nodes[0].call("gobject", &format!(r#"["getcurrentvotes","{parent_hex}"]"#));
    let Json::Obj(entries) = &current else {
        panic!("getcurrentvotes: {current:?}")
    };
    let probe_hashes: Vec<String> = probes.iter().map(|v| hash_hex(v.hash().as_bytes())).collect();
    let current: Vec<&String> =
        probe_hashes.iter().filter(|h| entries.iter().any(|(k, _)| k == *h)).collect();
    assert_eq!(current, [&probe_hashes[0]], "the stored vote stays the first probe's");

    let (count, failures) = (n.count, std::mem::take(&mut n.failures));
    for node in &mut n.nodes {
        node.stop();
    }
    eprintln!("{count} cases, wall {:?}", started.elapsed());
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.join("\n"));
}

/// `text` with its descriptor checksum.
fn descriptor(node: &Node, text: &str) -> String {
    let info = node.call("getdescriptorinfo", &format!(r#"["{text}"]"#));
    format!("{text}#{}", as_str(field(&info, "checksum")))
}

/// Each wallet command as its owner would call it, with arguments that no node accepts.
const BAD_WALLET_CALLS: [&str; 4] = [
    r#"["list-prepared",-1]"#,
    r#"["prepare","0",1,1,"zz"]"#,
    r#"["vote-many","x","x","x"]"#,
    r#"["vote-alias","x","x","x","x"]"#,
];

/// An entry of `list-prepared` without the members that `except` names.
fn entry_without(entry: &Json, except: &[&str]) -> Vec<(String, String)> {
    let Json::Obj(members) = entry else {
        panic!("not an object: {}", entry.write())
    };
    let kept = members.iter().filter(|(key, _)| !except.contains(&key.as_str()));
    kept.map(|(key, value)| (key.clone(), value.write())).collect()
}

/// `list-prepared <count>` gives the same objects in the same order on both nodes. Each wallet
/// paid with a transaction of its own, so the `collateralHash`es are not compared.
fn same_prepared(n: &Nodes, count: usize) {
    let lists = n.on_both("gobject", &format!(r#"["list-prepared",{count}]"#));
    let [theirs, mine] = [0, 1].map(|i| {
        let entries = as_array(&lists[i]).iter();
        entries.map(|e| entry_without(e, &["collateralHash"])).collect::<Vec<_>>()
    });
    assert_eq!(theirs.len(), count);
    assert_eq!(mine, theirs);
}

/// Without wallets neither node has the wallet commands.
#[test]
fn gobject_wallet_commands_go_with_the_wallet() {
    let home = RetainedHome::new("gobject-no-wallet-diff");
    let mut args = CHAIN_ARGS.to_vec();
    args.push("-disablewallet");
    let mut n = Nodes::start(&home, &args, START);
    for params in BAD_WALLET_CALLS {
        n.gobject(params);
    }
    let failures = std::mem::take(&mut n.failures);
    for node in &mut n.nodes {
        node.stop();
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The proposal's owner pays its fee from either node's wallet, submits it once the fee has its
/// confirmations, and votes with a voting key a wallet imported: the masternode is another
/// wallet's. Both nodes give the same replies, but for the hashes of what each wallet paid with,
/// and count the same votes.
// Core: v24.0.7 src/rpc/governance.cpp:144-306, gobject_vote_many, gobject_vote_alias
#[test]
fn gobject_wallet_commands_match_dashd() {
    // Core's test vectors (src/test/descriptor_tests.cpp).
    const FUNDS: &str = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
    const VOTING: &str = "cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW";
    let home = RetainedHome::new("gobject-wallet-diff");
    let mut args = CHAIN_ARGS.to_vec();
    args.push("-disablewallet=0");
    let mut n = Nodes::start(&home, &args, START);
    let first = |v: &Json| match v {
        Json::Arr(items) => as_str(&items[0]).to_owned(),
        other => panic!("{}", other.write()),
    };
    let dashd = &n.nodes[0];
    let [receive, change] = [0, 1].map(|i| descriptor(dashd, &format!("pkh({FUNDS}/{i}/*)")));
    let voting = descriptor(dashd, &format!("pkh({VOTING})"));
    let funds = first(&dashd.call("deriveaddresses", &format!(r#"["{receive}",[0,0]]"#)));
    let voter = first(&dashd.call("deriveaddresses", &format!(r#"["{voting}"]"#)));

    // The masternode's owner has a wallet of their own.
    dashd.call("createwallet", r#"["owner"]"#);
    let address = || as_str(&dashd.call("getnewaddress", "[]")).to_owned();
    let coins = address();
    dashd.call("generatetoaddress", &format!(r#"[6,"{coins}"]"#));
    dashd.call("generatetoaddress", &format!(r#"[120,"{funds}"]"#));
    let operator = dashd.call("bls", r#"["generate"]"#);
    let register = format!(
        r#"["register_fund","{}","127.0.0.1:20001","{}","{}","{voter}",0,"{}","{coins}"]"#,
        address(),
        address(),
        as_str(field(&operator, "public")),
        address()
    );
    let pro_tx = as_str(&dashd.call("protx", &register)).to_owned();
    dashd.call("generatetoaddress", &format!(r#"[1,"{funds}"]"#));
    dashd.call("unloadwallet", r#"["owner"]"#);
    let follow = |n: &Nodes| {
        for height in n.nodes[1].block_count() + 1..=n.nodes[0].block_count() {
            let hash = n.nodes[0].block_hash(height);
            let block = n.nodes[0].call("getblock", &format!(r#"["{hash}",0]"#));
            let reply = n.nodes[1].call("submitblock", &format!(r#"["{}"]"#, as_str(&block)));
            assert!(reply.is_null(), "block {height}: {}", reply.write());
        }
    };
    follow(&n);

    for params in BAD_WALLET_CALLS {
        n.gobject(params);
    }
    n.both("createwallet", r#"["w",false,true,"",false,true,false]"#);
    n.gobject(r#"["list-prepared"]"#);
    let import = |desc: &str, active: bool, internal: bool| {
        format!(r#"{{"desc":"{desc}","timestamp":0,"active":{active},"internal":{internal}}}"#)
    };
    let imports = [import(&receive, true, false), import(&change, true, true)];
    n.both("importdescriptors", &format!("[[{}]]", imports.join(",")));
    let (data, now) = (hex(proposal(&[]).as_bytes()), START + 1000);
    n.both("setmocktime", &format!("[{now}]"));

    // Each wallet pays for one proposal with a coin of its own.
    let coins = n.nodes[0].call("listunspent", "[100]");
    let coins = as_array(&coins);
    let mut submits = Vec::new();
    let mut entries = Vec::new();
    for (payer, coin) in coins[..2].iter().enumerate() {
        let time = now + payer as u64;
        let prepared = format!(r#""0",1,{time},"{data}""#);
        let coin = (as_str(field(coin, "txid")), as_i64(field(coin, "vout")));
        let input = format!(r#""{}",{}"#, coin.0, coin.1);
        let [payer, other] = [&n.nodes[payer], &n.nodes[1 - payer]];
        let fee = payer.call("gobject", &format!(r#"["prepare",{prepared},false,{input}]"#));
        let fee = as_str(&fee).to_owned();
        let raw = payer.call("getrawtransaction", &format!(r#"["{fee}"]"#));
        other.call("sendrawtransaction", &format!(r#"["{}"]"#, as_str(&raw)));
        let listed = payer.call("gobject", r#"["list-prepared"]"#);
        let [listed] = as_array(&listed) else {
            panic!("one object")
        };
        assert_eq!(as_str(field(listed, "collateralHash")), fee);
        assert_eq!(as_i64(field(listed, "createdAt")), i64::try_from(time).unwrap());
        let object = as_str(field(listed, "objectHash")).to_owned();
        entries.push(entry_without(listed, &["objectHash", "collateralHash", "createdAt"]));

        // The fee spends the chosen coin alone and names the object.
        let paid = n.nodes[0].call("decoderawtransaction", &format!(r#"["{}"]"#, as_str(&raw)));
        let [spent] = as_array(field(&paid, "vin")) else {
            panic!("one input")
        };
        assert_eq!((as_str(field(spent, "txid")), as_i64(field(spent, "vout"))), coin);
        let mut hash = common::mine::parse_hex(&object);
        hash.reverse();
        let script = format!("6a20{}", hex(&hash));
        let names = |out: &&Json| as_str(field(field(out, "scriptPubKey"), "hex")) == script;
        let named: Vec<&Json> = as_array(field(&paid, "vout")).iter().filter(names).collect();
        assert_eq!(named.len(), 1);
        assert_eq!(field(named[0], "value").write(), "1.00000000");
        submits.push((format!(r#"["submit",{prepared},"{fee}"]"#), object));
    }
    assert_eq!(entries[1], entries[0]);
    for params in [
        // An output neither wallet has.
        format!(r#"["prepare","0",2,{now},"{data}",false,"{}",0]"#, "ab".repeat(32)),
        format!(r#"["prepare","0",1,{now},"{data}",false,"{}",-1]"#, "ab".repeat(32)),
        format!(r#"["prepare","0",1,{now},"{}"]"#, hex(br#"{"type":2}"#)),
        format!(r#"["prepare","0",1,{now},"{}"]"#, hex(br#"{"type":1}"#)),
        format!(r#"["prepare","0",1,{now},"{}"]"#, hex(br#"{"type":3}"#)),
        r#"["list-prepared",0]"#.to_owned(),
        r#"["list-prepared",-1]"#.to_owned(),
    ] {
        n.gobject(&params);
    }

    let small = n.nodes[0].call("sendtoaddress", &format!(r#"["{funds}",0.5]"#));
    n.nodes[0].call("generatetoaddress", &format!(r#"[6,"{funds}"]"#));
    follow(&n);
    // Core takes no other input beside a chosen one.
    let sent = n.nodes[0].call("gettransaction", &format!(r#"["{}",true,true]"#, as_str(&small)));
    let is_small = |out: &&Json| field(out, "value").write() == "0.50000000";
    let vout = as_array(field(field(&sent, "decoded"), "vout")).iter().find(is_small).unwrap();
    let (txid, vout) = (as_str(&small), as_i64(field(vout, "n")));
    n.gobject(&format!(r#"["prepare","0",3,{now},"{data}",false,"{txid}",{vout}]"#));
    n.both("mnsync", r#"["next"]"#);
    n.both("mnsync", r#"["next"]"#);
    for (params, object) in &submits {
        n.gobject(params);
        let hashes = n.on_both("gobject", params);
        assert!(hashes.iter().all(|hash| as_str(hash) == object), "{object}");
    }

    let object = submits[1].1.clone();
    let alias = |signal: &str, outcome: &str, pro_tx: &str| {
        format!(r#"["vote-alias","{object}","{signal}","{outcome}","{pro_tx}"]"#)
    };
    let many = format!(r#"["vote-many","{object}","funding","yes"]"#);
    n.gobject(&many);
    n.gobject(&alias("funding", "yes", &pro_tx));
    n.both("importdescriptors", &format!("[[{}]]", import(&voting, false, false)));
    n.gobject(&many);
    for node in &n.nodes {
        let object = node.call("gobject", &format!(r#"["get","{object}"]"#));
        assert_eq!(as_i64(field(field(&object, "FundingResult"), "YesCount")), 1);
    }
    for params in [
        // The same vote again: no time has passed.
        many.clone(),
        alias("delete", "no", &pro_tx),
        alias("valid", "abstain", &pro_tx),
        alias("valid", "abstain", &"ab".repeat(32)),
        alias("valid", "maybe", &pro_tx),
        alias("x", "yes", &pro_tx),
        format!(r#"["vote-many","{object}","x","yes"]"#),
        format!(r#"["vote-many","{object}","funding","maybe"]"#),
        format!(r#"["vote-many","{}","funding","yes"]"#, "ab".repeat(32)),
        format!(r#"["getcurrentvotes","{object}"]"#),
        format!(r#"["get","{object}"]"#),
        r#"["list","all","all"]"#.to_owned(),
        r#"["count"]"#.to_owned(),
    ] {
        n.gobject(&params);
    }
    n.both("setmocktime", &format!("[{}]", now + 1));
    // Too soon after the last vote.
    n.gobject(&format!(r#"["vote-many","{object}","funding","no"]"#));

    // The order of the list: by time, then by data.
    let other = hex(proposal(&[("name", Some(r#""Proposal_0""#))]).as_bytes());
    let mut again = String::new();
    for (time, data) in [(now + 11, &data), (now + 11, &other), (now + 10, &data)] {
        again = format!(r#"["prepare","0",1,{time},"{data}"]"#);
        n.on_both("gobject", &again);
    }
    for count in 0..=3 {
        same_prepared(&n, count);
    }
    // Each pays again, but the wallet keeps the first object.
    let before = n.on_both("gobject", r#"["list-prepared"]"#);
    n.gobject(&again);
    for method in ["unloadwallet", "loadwallet"] {
        n.both(method, r#"["w"]"#);
    }
    let after = n.on_both("gobject", r#"["list-prepared"]"#);
    for (before, after) in before.iter().zip(&after) {
        assert_eq!(after.write(), before.write());
    }

    n.on_both("encryptwallet", r#"["pass"]"#);
    for params in BAD_WALLET_CALLS {
        n.gobject(params);
    }
    n.gobject(&many);
    n.gobject(&alias("funding", "yes", "x"));

    let (count, failures) = (n.count, std::mem::take(&mut n.failures));
    for node in &mut n.nodes {
        node.stop();
    }
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.join("\n"));
}

/// `gobject submit`'s parameters for `object` with `data` and `collateral` in place of its own.
fn submit_params(object: &GovObject, data: &str, collateral: &str) -> String {
    let (revision, time) = (object.revision(), object.time());
    format!(r#"["submit","0",{revision},{time},"{data}","{collateral}"]"#)
}

/// `gobject submit` of GV1b's recorded proposals, whose collaterals the bootstrap mined: refused
/// before the chain is synced, kept while governance syncs, and kept and announced after it; one whose collateral is not mined yet is refused, and with one confirmation it
/// is announced and joins once the others are mined. Core's refusals too.
// Core: v24.0.7 src/rpc/governance.cpp:312-423
#[test]
fn gobject_submit_matches_dashd() {
    let started = std::time::Instant::now();
    let (blocks, time) = bootstrap();
    let home = RetainedHome::new("gobject-submit-diff");
    let mut n = Nodes::start(&home, &CHAIN_ARGS, time);
    let connect = |n: &Nodes, blocks: &[String]| {
        for (i, block) in blocks.iter().enumerate() {
            let replies = n.on_both("submitblock", &format!(r#"["{block}"]"#));
            assert!(replies.iter().all(Json::is_null), "block {}: {replies:?}", i + 1);
        }
    };
    connect(&n, &blocks);
    n.both("setmocktime", &format!("[{time}]"));
    // Both take the superblock without its trigger only while governance syncs.
    let (superblock, confirming) = collateral_blocks();
    connect(&n, &[superblock]);

    let proposals: Vec<GovObject> = sent("govobj")
        .iter()
        .filter_map(|p| GovObject::decode(&mut p.as_slice()).ok())
        .filter(|o| o.object_type().to_base() == 1)
        .collect();
    let (waiting, funded): (Vec<_>, Vec<_>) = proposals
        .iter()
        .partition(|o| String::from_utf8_lossy(o.data()).contains("GV1b_unconfirmed"));
    let [waiting] = waiting[..] else {
        panic!("one unconfirmed proposal")
    };
    let own = |o: &GovObject| {
        submit_params(o, &hex(o.data()), &hash_hex(&o.collateral_hash().to_lendian()))
    };
    let known = |n: &Nodes, o: &GovObject| {
        let hash = hash_hex(o.hash().as_bytes());
        n.on_both("gobject", r#"["list","all","all"]"#).iter().all(
            |list| matches!(list, Json::Obj(entries) if entries.iter().any(|(k, _)| *k == hash)),
        )
    };

    n.gobject(&own(funded[0]));
    n.gobject(r#"["submit","00",1.5,1.5,"zz","ab"]"#);
    assert!(!known(&n, funded[0]), "a node still syncing its chain takes no object");
    n.both("mnsync", r#"["next"]"#);
    n.gobject(&own(funded[0]));
    assert!(known(&n, funded[0]));
    n.both("mnsync", r#"["next"]"#);
    let synced = n.on_both("mnsync", r#"["status"]"#);
    assert!(synced.iter().all(|s| as_str(field(s, "AssetName")) == "MASTERNODE_SYNC_FINISHED"));

    n.gobject(&own(waiting));
    connect(&n, &confirming[..1]);
    let mut peers: Vec<Peer> = n.nodes.iter().map(|node| Peer::dial(node.p2p_port)).collect();
    for object in funded[1..].iter().copied().chain([waiting]) {
        n.gobject(&own(object));
        let hash = *object.hash().as_bytes();
        for (peer, node) in peers.iter_mut().zip(["dashd", "rdashd"]) {
            wait_for_inv(peer, InvType::GovernanceObject, hash, node);
        }
        assert_eq!(known(&n, object), object.hash() != waiting.hash());
        n.gobject(&format!(r#"["get","{}"]"#, hash_hex(&hash)));
        n.gobject(r#"["count"]"#);
    }

    let object = funded[1];
    let (data, fee) = (hex(object.data()), hash_hex(&object.collateral_hash().to_lendian()));
    let other_fee = hash_hex(&funded[2].collateral_hash().to_lendian());
    let (revision, created) = (object.revision(), object.time());
    let old = proposal(&[("start_epoch", Some("1")), ("end_epoch", Some("1699999999"))]);
    let parent = format!("12{}", "ab".repeat(31));
    let replies = [
        // The nodes have it.
        own(object),
        // The error's hash is of this parent and revision.
        format!(r#"["submit","{parent}",2,{created},"{data}","{other_fee}"]"#),
        submit_params(object, &hex(old.as_bytes()), &fee),
        format!(r#"["submit","00",1.5,1.5,"{data}","ab"]"#),
        submit_params(object, &data, &other_fee),
        submit_params(object, &data, &"ab".repeat(32)),
        submit_params(object, &data, "ab"),
        submit_params(object, &hex(br#"{"type":2}"#), &fee),
        submit_params(object, &hex(br#"{"type":1}"#), &fee),
        submit_params(object, &hex(br#"{"type":3}"#), &fee),
        submit_params(object, &hex(b"{"), &fee),
        submit_params(object, "zz", &fee),
        submit_params(object, "", &fee),
        submit_params(object, &hex(proposal(&[("end_epoch", Some("1"))]).as_bytes()), &fee),
        format!(r#"["submit","00",{revision},{created},"{data}","{fee}"]"#),
        format!(r#"["submit","{}",{revision},{created},"{data}","{fee}"]"#, "00".repeat(32)),
        format!(r#"["submit","0",1.5,{created},"{data}","{fee}"]"#),
        format!(r#"["submit","0",{revision},1.5,"{data}","{fee}"]"#),
        format!(r#"["submit","0",{revision},{created},"{data}"]"#),
        r#"["submit"]"#.to_owned(),
    ];
    for params in &replies {
        n.gobject(params);
    }
    n.gobject(r#"["count"]"#);

    connect(&n, &confirming[1..]);
    wait_for("the postponed proposal", 60, || known(&n, waiting));
    n.gobject(r#"["list","all","all"]"#);
    n.gobject(r#"["count","all"]"#);

    let (count, failures) = (n.count, std::mem::take(&mut n.failures));
    for node in &mut n.nodes {
        node.stop();
    }
    eprintln!("{count} cases, wall {:?}", started.elapsed());
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.join("\n"));
}
