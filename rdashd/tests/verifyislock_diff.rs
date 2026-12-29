//! DIFF-RPC for `verifyislock` (RP3b-0) against dashd v24: both nodes replay the LK1b frozen
//! bootstrap with its recorder's chain arguments and `-txindex=1`, then compare `verifyislock`
//! byte for byte across real InstantSend locks decoded from the `IS1.txt` and `IS4.txt`
//! recordings, mutated/swapped signatures, `maxHeight` bounds, mined vs unmined txindex paths,
//! signature/argument errors, and `help verifyislock`; and `getislocks` before, with and after
//! mining a lock relayed from `IS1.txt`.
// Core: rpc/quorums.cpp:1267-1343, :658-668; llmq/quorumsman.cpp:803-947
#![cfg(unix)]

mod common;

use std::io::Read as _;
use std::path::Path;

use common::mine::{hex, parse_hex};
use common::net::{Binary, Json, Node, field, wait_for};
use common::pair::{empty_warnings, exchange, post_with};
use common::peer::{Peer, hash_hex};
use common::{RetainedHome, base64, cookie};
use dash_evo::locks::{IsdLock, islock_request_id};
use dash_types::codec::BaseCodec as _;

const METHOD: &str = "verifyislock";

fn fixtures() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../dashd-node/tests/fixtures/lk1b-dashd-v24.0.6"
    ))
}

struct Bootstrap {
    blocks: Vec<String>,
    time: u64,
    args: Vec<String>,
}

fn bootstrap() -> Bootstrap {
    let file = std::fs::File::open(fixtures().join("bootstrap.json.gz")).unwrap();
    let mut text = String::new();
    flate2::read::GzDecoder::new(file).read_to_string(&mut text).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let blocks =
        json["blocks"].as_array().unwrap().iter().map(|b| b.as_str().unwrap().to_owned()).collect();
    let mut args: Vec<String> = json["source"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_owned())
        .collect();
    // `source.args` omits `-txindex=1`; the `IS*.txt` observers pass `-txindex=1`.
    if !args.iter().any(|a| a.starts_with("-txindex")) {
        args.push("-txindex=1".to_owned());
    }
    Bootstrap {
        blocks,
        time: json["time"].as_u64().unwrap(),
        args,
    }
}

struct RecordedLock {
    bootstrap_height: usize,
    id: String,
    txid: String,
    sig: String,
}

/// Reads the `bootstrap N` height and the first `> 1 isdlock` payload from `name`.
fn recorded_lock(name: &str) -> RecordedLock {
    let text = std::fs::read_to_string(fixtures().join(name)).unwrap();
    let mut bootstrap_height = None;
    let mut payload = None;
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() == 2 && f[0] == "bootstrap" {
            bootstrap_height = Some(f[1].parse::<usize>().unwrap());
        } else if f.len() == 4 && f[0] == ">" && f[1] == "1" && f[2] == "isdlock" {
            payload = Some(parse_hex(f[3]));
            break;
        }
    }
    let bytes = payload.unwrap_or_else(|| panic!("{name}: no `> 1 isdlock` row"));
    let lock = IsdLock::decode(&mut bytes.as_slice()).expect("valid isdlock payload");
    RecordedLock {
        bootstrap_height: bootstrap_height.unwrap_or_else(|| panic!("{name}: no `bootstrap` row")),
        id: hash_hex(&islock_request_id(lock.inputs())),
        txid: lock.txid().to_string(),
        sig: hex(lock.sig().as_ref()),
    }
}

fn flip_first_bit(sig_hex: &str) -> String {
    let mut bytes = parse_hex(sig_hex);
    bytes[0] ^= 0x01;
    hex(&bytes)
}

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

    fn on_both(&self, method: &str, params: &str) -> Vec<Json> {
        self.nodes.iter().map(|n| n.call(method, params)).collect()
    }

    fn both(&mut self, method: &str, params: &str) -> Vec<u8> {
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
        if theirs != mine {
            self.failures.push(format!(
                "{method} {params}:\n  dashd  {}\n  rdashd {}",
                theirs.escape_ascii(),
                mine.escape_ascii()
            ));
        }
        theirs
    }

    fn submit_blocks(&self, blocks: &[String], target_height: usize) {
        for (i, block) in blocks.iter().enumerate() {
            let replies = self.on_both("submitblock", &format!(r#"["{block}"]"#));
            assert!(replies.iter().all(Json::is_null), "block {}: {replies:?}", i + 1);
        }
        wait_for("both tips at target height", 60, || {
            self.on_both("getblockcount", "[]")
                .iter()
                .all(|c| c.write() == target_height.to_string())
        });
    }
}

fn reply_body_str(reply: &[u8]) -> &str {
    let at = reply.windows(4).position(|w| w == b"\r\n\r\n").map_or(0, |i| i + 4);
    std::str::from_utf8(&reply[at..]).expect("utf-8 json body")
}

#[test]
fn verifyislock_matches_dashd_v24() {
    let started = std::time::Instant::now();
    let boot = bootstrap();
    let is1 = recorded_lock("IS1.txt");
    let is4 = recorded_lock("IS4.txt");
    assert_eq!(is1.bootstrap_height, 237);
    assert_eq!(is4.bootstrap_height, 239);
    assert_ne!(is1.sig, is4.sig);

    let arg_refs: Vec<&str> = boot.args.iter().map(String::as_str).collect();
    let home = RetainedHome::new("verifyislock-diff");
    let mut n = Nodes::start(&home, &arg_refs, boot.time);

    // Help matches byte for byte before and after blocks.
    n.both("help", &format!(r#"["{METHOD}"]"#));

    // Replay to IS1's bootstrap height (237), where IS1's lock is unmined and its quorums live.
    n.submit_blocks(&boot.blocks[..is1.bootstrap_height], is1.bootstrap_height);
    n.both("help", &format!(r#"["{METHOD}"]"#));
    let tip = is1.bootstrap_height as i64;
    let unknown_txid = "11".repeat(32);

    // Real lock: both nodes must answer true.
    let valid_reply = n.both(METHOD, &format!(r#"["{}","{}","{}"]"#, is1.id, is1.txid, is1.sig));
    assert!(
        reply_body_str(&valid_reply).contains(r#""result":true"#),
        "expected true for IS1 lock at tip {tip}: {}",
        reply_body_str(&valid_reply)
    );

    // Mutated signature (one bit flipped) and another row's signature.
    let flipped = flip_first_bit(&is1.sig);
    n.both(METHOD, &format!(r#"["{}","{}","{flipped}"]"#, is1.id, is1.txid));
    let other_sig_reply =
        n.both(METHOD, &format!(r#"["{}","{}","{}"]"#, is1.id, is1.txid, is4.sig));
    assert!(
        reply_body_str(&other_sig_reply).contains(r#""result":false"#),
        "expected false for swapped sig: {}",
        reply_body_str(&other_sig_reply)
    );

    // maxHeight values on the real lock (unmined at tip 237).
    for mh in [-1, 0, tip, tip + 1, -5, 2_147_483_647] {
        n.both(METHOD, &format!(r#"["{}","{}","{}",{mh}]"#, is1.id, is1.txid, is1.sig));
    }

    // A txid the txindex lacks, without and with maxHeight.
    n.both(METHOD, &format!(r#"["{}","{unknown_txid}","{}"]"#, is1.id, is1.sig));
    for mh in [-1, 0, tip, tip + 1] {
        n.both(METHOD, &format!(r#"["{}","{unknown_txid}","{}",{mh}]"#, is1.id, is1.sig));
    }

    // Signature errors: odd-length hex, non-hex, 95 bytes, 96 zero bytes.
    let odd_hex = "abc";
    let non_hex = "z".repeat(192);
    let bytes_95 = "aa".repeat(95);
    let zeros_96 = "00".repeat(96);
    for bad in [odd_hex, &non_hex, &bytes_95, &zeros_96] {
        n.both(METHOD, &format!(r#"["{}","{}","{bad}"]"#, is1.id, is1.txid));
    }

    // Argument errors (arity, type, ParseHashV) and named arguments.
    let non_hex_64 = "z".repeat(64);
    for params in [
        "[]".to_owned(),
        format!(r#"["{}","{}"]"#, is1.id, is1.txid),
        format!(r#"["{}","{}","{}",-1,1]"#, is1.id, is1.txid, is1.sig),
        format!(r#"["{}","{}",123]"#, is1.id, is1.txid),
        format!(r#"["{}","{}","{}","1"]"#, is1.id, is1.txid, is1.sig),
        format!(r#"["bad-id","{}","{}"]"#, is1.txid, is1.sig),
        format!(r#"["{}","{non_hex_64}","{}"]"#, is1.id, is1.sig),
        format!(r#"["{non_hex_64}","{}","{}"]"#, is1.txid, is1.sig),
        format!(r#"{{"id":"{}","txid":"{}","signature":"{}"}}"#, is1.id, is1.txid, is1.sig),
        format!(
            r#"{{"id":"{}","txid":"{}","signature":"{}","maxHeight":{tip}}}"#,
            is1.id, is1.txid, is1.sig
        ),
    ] {
        n.both(METHOD, &params);
    }

    // Advance to IS4's bootstrap height (239): IS4's lock is unmined at tip 239, while IS1's
    // locked tx is now mined in block 238 (in `-txindex=1`), exercising the mined-height clamp.
    n.submit_blocks(&boot.blocks[is1.bootstrap_height..is4.bootstrap_height], is4.bootstrap_height);
    let tip4 = is4.bootstrap_height as i64;

    let is4_reply = n.both(METHOD, &format!(r#"["{}","{}","{}"]"#, is4.id, is4.txid, is4.sig));
    assert!(
        reply_body_str(&is4_reply).contains(r#""result":true"#),
        "expected true for IS4 lock at tip {tip4}: {}",
        reply_body_str(&is4_reply)
    );
    let flipped4 = flip_first_bit(&is4.sig);
    n.both(METHOD, &format!(r#"["{}","{}","{flipped4}"]"#, is4.id, is4.txid));
    n.both(METHOD, &format!(r#"["{}","{}","{}"]"#, is4.id, is4.txid, is1.sig));
    for mh in [-1, 0, tip4, tip4 + 1, -5, 2_147_483_647] {
        n.both(METHOD, &format!(r#"["{}","{}","{}",{mh}]"#, is4.id, is4.txid, is4.sig));
    }

    // IS1's tx is mined at 238: verify it is in the txindex at height 238 on both nodes, and
    // assert that maxHeight = tip4 + 1 clamps to 238 and returns true (never -8).
    let raw_txs = n.on_both("getrawtransaction", &format!(r#"["{}",true]"#, is1.txid));
    assert!(
        raw_txs.iter().all(|tx| field(tx, "height").write() == "238"),
        "expected IS1 tx mined at height 238 on both nodes: {raw_txs:?}"
    );
    let mined_reply = n.both(METHOD, &format!(r#"["{}","{}","{}"]"#, is1.id, is1.txid, is1.sig));
    assert!(
        reply_body_str(&mined_reply).contains(r#""result":true"#),
        "expected true for mined IS1 lock at tip {tip4}: {}",
        reply_body_str(&mined_reply)
    );
    for mh in [-1, 0, 237, 238, tip4, tip4 + 1, -5, 2_147_483_647] {
        let reply = n.both(METHOD, &format!(r#"["{}","{}","{}",{mh}]"#, is1.id, is1.txid, is1.sig));
        if mh == tip4 + 1 {
            assert!(
                reply_body_str(&reply).contains(r#""result":true"#),
                "expected mined clamp true for IS1 at maxHeight={mh}: {}",
                reply_body_str(&reply)
            );
        }
    }

    let (count, failures) = (n.count, std::mem::take(&mut n.failures));
    for node in &mut n.nodes {
        node.stop();
    }
    eprintln!("{count} cases, wall {:?}", started.elapsed());
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.join("\n"));
}

/// The payloads of the recording's `> 1 <command>` rows, in order.
fn recorded_payloads(name: &str, command: &str) -> Vec<Vec<u8>> {
    let text = std::fs::read_to_string(fixtures().join(name)).unwrap();
    let prefix = format!("> 1 {command} ");
    let payloads: Vec<_> =
        text.lines().filter_map(|l| l.strip_prefix(&prefix)).map(parse_hex).collect();
    assert!(!payloads.is_empty(), "{name}: no `{prefix}` row");
    payloads
}

/// `getislocks` for the lock `IS1.txt` recorded, relayed to both nodes as a peer sent it there,
/// before it, while its transaction waits in the mempool and once a block has mined it, with the
/// refusals.
// Core: rpc/rawtransaction.cpp:613-693
#[test]
fn getislocks_matches_dashd_v24() {
    const METHOD: &str = "getislocks";
    let boot = bootstrap();
    let is1 = recorded_lock("IS1.txt");
    let arg_refs: Vec<&str> = boot.args.iter().map(String::as_str).collect();
    let home = RetainedHome::new("getislocks-diff");
    let mut n = Nodes::start(&home, &arg_refs, boot.time);
    n.submit_blocks(&boot.blocks[..is1.bootstrap_height], is1.bootstrap_height);

    let unknown = "11".repeat(32);
    let one = format!(r#"[["{}"]]"#, is1.txid);
    let mixed = format!(r#"[["{unknown}","{0}","{0}"]]"#, is1.txid);
    let none = n.both(METHOD, &one);
    assert!(reply_body_str(&none).contains(r#""result":["None"]"#), "{}", reply_body_str(&none));

    let mut peers: Vec<Peer> = n.nodes.iter().map(|node| Peer::dial(node.p2p_port)).collect();
    for peer in &mut peers {
        for spork in recorded_payloads("IS1.txt", "spork") {
            peer.send("spork", spork);
        }
        peer.sync_with_ping();
    }
    for _ in 0..2 {
        n.both("mnsync", r#"["next"]"#);
    }
    n.both("spork", r#"["show"]"#);
    for peer in &mut peers {
        peer.send("tx", recorded_payloads("IS1.txt", "tx").remove(0));
        peer.sync_with_ping();
        peer.send("inv", recorded_payloads("IS1.txt", "inv").remove(0));
        peer.expect("getdata");
        peer.send("isdlock", recorded_payloads("IS1.txt", "isdlock").remove(0));
        peer.sync_with_ping();
    }
    let locked = |n: &Nodes| {
        n.on_both(METHOD, &one).iter().all(|r| matches!(r, Json::Arr(l) if !l[0].is_str()))
    };
    wait_for("both nodes to hold the lock", 60, || locked(&n));

    for step in ["in the mempool", "mined"] {
        let reply = n.both(METHOD, &one);
        let body = reply_body_str(&reply);
        assert!(body.contains(&is1.txid) && body.contains(&is1.sig), "{step}: {body}");
        n.both(METHOD, &mixed);
        n.both("getrawtransaction", &format!(r#"["{}",true]"#, is1.txid));
        if step == "in the mempool" {
            let mined = is1.bootstrap_height + 1;
            n.submit_blocks(&boot.blocks[is1.bootstrap_height..mined], mined);
        }
    }

    let many = |count: usize| format!("[[{}]]", vec![format!(r#""{unknown}""#); count].join(","));
    for params in [
        "[[]]".to_owned(),
        many(100),
        many(101),
        format!(r#"{{"txids":["{}"]}}"#, is1.txid),
        "[]".to_owned(),
        "[null]".to_owned(),
        format!(r#"["{unknown}"]"#),
        "[[1]]".to_owned(),
        r#"[["11"]]"#.to_owned(),
        format!(r#"[["{unknown}","{}"]]"#, "z".repeat(64)),
        "[[],1]".to_owned(),
        r#"{"txid":[]}"#.to_owned(),
    ] {
        n.both(METHOD, &params);
    }
    n.both("help", &format!(r#"["{METHOD}"]"#));

    drop(peers);
    let (count, failures) = (n.count, std::mem::take(&mut n.failures));
    for node in &mut n.nodes {
        node.stop();
    }
    assert!(failures.is_empty(), "{} of {count} differ:\n{}", failures.len(), failures.join("\n"));
}
