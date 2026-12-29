//! The debug-log lines Core's functional tests look for when a node refuses a transaction or a
//! block (`asserted_log_lines.txt`, US-NODE-12): one scripted peer sends the same bad
//! transactions and blocks to a dashd v24 and to an rdashd, and both must log the same lines.
//! The same for the chain's events, which `-debug=validation` shows (BL-1385).
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;

use bitcoin_hashes::hash160;
use common::RetainedHome;
use common::mine::{compact_size, height_push, merkle_root, txid};
use common::net::*;
use common::peer::{Block, Expect, Peer, hash_hex, header_hash, unhex_hash};

const COIN: i64 = 100_000_000;
const MAX_MONEY: i64 = 21_000_000 * COIN;
const REGTEST_BITS: u32 = 0x207f_ffff;
const FINAL: u32 = u32::MAX;
/// The height of every bad block, on 102 good ones.
const HEIGHT: u16 = 103;

const OP_TRUE: u8 = 0x51;
const OP_1NEGATE: u8 = 0x4f;
const OP_10: u8 = 0x5a;
const OP_NOTIF: u8 = 0x64;
const OP_DROP: u8 = 0x75;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
const OP_RETURN: u8 = 0x6a;

#[derive(Clone)]
struct In {
    out: ([u8; 32], u32),
    script: Vec<u8>,
    sequence: u32,
}

fn spend(out: ([u8; 32], u32)) -> In {
    In {
        out,
        script: Vec::new(),
        sequence: FINAL,
    }
}

fn tx(inputs: &[In], outputs: &[(i64, Vec<u8>)], lock_time: u32) -> Vec<u8> {
    let mut tx = 2i32.to_le_bytes().to_vec();
    compact_size(&mut tx, inputs.len());
    for i in inputs {
        tx.extend(i.out.0);
        tx.extend(i.out.1.to_le_bytes());
        compact_size(&mut tx, i.script.len());
        tx.extend(&i.script);
        tx.extend(i.sequence.to_le_bytes());
    }
    compact_size(&mut tx, outputs.len());
    for (value, script) in outputs {
        tx.extend(value.to_le_bytes());
        compact_size(&mut tx, script.len());
        tx.extend(script);
    }
    tx.extend(lock_time.to_le_bytes());
    tx
}

fn coinbase(script: Vec<u8>, outputs: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let input = In {
        script,
        ..spend(([0; 32], u32::MAX))
    };
    tx(&[input], outputs, 0)
}

/// The coinbase of a block at `HEIGHT`, told apart by `tag`.
fn coinbase_at_height(tag: u8) -> Vec<u8> {
    coinbase([height_push(HEIGHT), vec![1, tag]].concat(), &[(COIN, vec![OP_TRUE])])
}

struct Header {
    version: i32,
    prev: [u8; 32],
    merkle: [u8; 32],
    time: u32,
    bits: u32,
    /// Whether the hash meets regtest's target.
    meets: bool,
}

impl Header {
    fn solve(&self, body: &[u8]) -> Block {
        for nonce in 0u32.. {
            let mut h = self.version.to_le_bytes().to_vec();
            h.extend(self.prev);
            h.extend(self.merkle);
            h.extend(self.time.to_le_bytes());
            h.extend(self.bits.to_le_bytes());
            h.extend(nonce.to_le_bytes());
            let top = header_hash(&h)[31];
            // The target is 0x7fffff << 232.
            if (self.meets && top < 0x7f) || (!self.meets && top > 0x7f) {
                h.extend(body);
                return Block::from_bytes(h);
            }
        }
        unreachable!("a nonce fits")
    }
}

fn body(txs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    compact_size(&mut out, txs.len());
    out.extend(txs.concat());
    out
}

/// The good chain both tests build on.
struct Chain {
    tip: [u8; 32],
    time: u32,
    /// The coinbase of block 1, whose script is a height push for `HEIGHT`.
    first: Vec<u8>,
    /// The coinbase of block 2, whose outputs the tests spend.
    second: [u8; 32],
    /// The coinbase of block 50.
    immature: [u8; 32],
}

/// The outputs of block 2's coinbase.
const PLAIN: u32 = 0;
const CSV_NEGATIVE: u32 = 1;
const CSV_ALONE: u32 = 2;
const CSV_TEN: u32 = 3;
const SIGOPS: u32 = 4;
/// The outputs from `SIGOPS`, each worth 520 signature operations when it is spent.
const SIGOPS_OUTPUTS: u32 = 39;

fn sigops_script() -> Vec<u8> {
    vec![OP_CHECKSIG; 520]
}

fn build(node: &Node, peer: &mut Peer) -> Chain {
    let first = coinbase(height_push(HEIGHT), &[(COIN, vec![OP_TRUE])]);
    let hash = hash160::Hash::hash(&sigops_script()).to_byte_array();
    let p2sh = [&[0xa9, 20][..], &hash, &[0x87]].concat();
    let mut outputs = vec![
        (10 * COIN, vec![OP_TRUE]),
        (COIN, vec![OP_1NEGATE, OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_TRUE]),
        (COIN, vec![OP_CHECKSEQUENCEVERIFY]),
        (COIN, vec![OP_10, OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_TRUE]),
    ];
    outputs.extend((0..SIGOPS_OUTPUTS).map(|_| (COIN, p2sh.clone())));
    let second = coinbase(vec![0x52, OP_TRUE], &outputs);
    let genesis = unhex_hash(&node.best_hash());
    let start = u32::try_from(TIME_GENESIS_BLOCK).unwrap();
    let good = |prev, height: u32, cb: &Vec<u8>| {
        let header = Header {
            version: 4,
            prev,
            merkle: txid(cb),
            time: start + height,
            bits: REGTEST_BITS,
            meets: true,
        };
        header.solve(&body(std::slice::from_ref(cb)))
    };
    let block1 = good(genesis, 1, &first);
    let block2 = good(block1.hash, 2, &second);
    peer.send_blocks_and_test(node, &[&block1, &block2], Expect::default());
    let hashes = node.generate_to(100, NODE_ADDRESSES[0]);
    peer.answer();
    let immature = Block::from_bytes(common::mine::parse_hex(&node.raw_block(&hashes[47])));
    let tip = node.call("getblock", &format!("[{}]", json_str(hashes.last().unwrap())));
    assert_eq!(as_i64(field(&tip, "height")), i64::from(HEIGHT) - 1);
    Chain {
        tip: unhex_hash(hashes.last().unwrap()),
        time: u32::try_from(as_i64(field(&tip, "time"))).unwrap(),
        first,
        second: txid(&second),
        // The block's only transaction, after the header and the count.
        immature: txid(&immature.bytes[81..]),
    }
}

/// The transactions `CheckTransaction` refuses, with their reasons.
fn malformed(chain: &Chain) -> Vec<(&'static str, Vec<u8>)> {
    let coin = spend((chain.second, PLAIN));
    let to = |values: &[i64]| -> Vec<(i64, Vec<u8>)> {
        values.iter().map(|v| (*v, vec![OP_TRUE])).collect()
    };
    let null = spend(([0; 32], u32::MAX));
    let one = std::slice::from_ref(&coin);
    vec![
        ("bad-txns-vout-empty", tx(one, &[], 0)),
        ("bad-txns-vin-empty", tx(&[], &[], 0)),
        ("bad-txns-inputs-duplicate", tx(&[coin.clone(), coin.clone()], &to(&[COIN]), 0)),
        ("bad-txns-prevout-null", tx(&[coin.clone(), null], &to(&[COIN]), 0)),
        ("bad-txns-vout-negative", tx(one, &to(&[-1]), 0)),
        ("bad-txns-vout-toolarge", tx(one, &to(&[MAX_MONEY + 1]), 0)),
        ("bad-txns-txouttotal-toolarge", tx(one, &to(&[MAX_MONEY, MAX_MONEY]), 0)),
    ]
}

/// `log`'s refusal lines, without their time.
fn refusals(log: &str) -> Vec<String> {
    const MARKS: [&str; 6] = [
        "AcceptBlock FAILED",
        "ConnectTip: ConnectBlock ",
        "Block mutated",
        "caught",
        "was not accepted",
        "forcerelay peer",
    ];
    let lines = log.lines().filter(|l| MARKS.iter().any(|m| l.contains(m)));
    lines.map(|l| l.split_once(' ').expect("a timed line").1.to_owned()).collect()
}

/// `log`'s lines with `mark`, without their time.
fn untimed(log: &str, mark: &str) -> String {
    let lines = log.lines().filter(|l| l.contains(mark));
    lines.map(|l| l.split_once(' ').expect("a timed line").1).collect::<Vec<_>>().join("\n")
}

/// A node that relays transactions, with feature_block.py's activation heights and `extra`.
fn started(binary: &Binary, home: &RetainedHome, extra: &str) -> (Node, Peer) {
    let flags = [
        extra,
        // One script thread, for the exact reason of a script's failure.
        "-par=1",
        "-acceptnonstdtxn=1",
        "-testactivationheight=bip34@2",
        "-dip3params=2000:2000",
        "-testactivationheight=dip0001@2000",
        "-testactivationheight=v20@2000",
        "-testactivationheight=mn_rr@2000",
    ];
    let mut node = Node::new(binary, home, 0, &flags);
    node.blocksonly = false;
    node.start_with(Some(TIME_GENESIS_BLOCK), &[]);
    let peer = Peer::connect(&node);
    (node, peer)
}

/// feature_block.py's and feature_csv_activation.py's refused blocks, one for each reason they
/// look for in the log, and p2p_mutated_blocks.py's.
// Core: test/functional/feature_block.py; test/functional/feature_csv_activation.py:355-436;
// test/functional/p2p_mutated_blocks.py:79
#[test]
fn a_refused_block_is_logged_as_dashd_does() {
    run_on_both("block lines", |binary| {
        let home = RetainedHome::new("block-lines-");
        let (mut node, mut peer) = started(binary, &home, "-whitelist=noban@127.0.0.1");
        let chain = build(&node, &mut peer);
        let mut record = Record::default();

        let coin = spend((chain.second, PLAIN));
        let pay = |value| vec![(value, vec![OP_TRUE])];
        let header = |merkle| Header {
            version: 4,
            prev: chain.tip,
            merkle,
            time: chain.time + 1,
            bits: REGTEST_BITS,
            meets: true,
        };
        let of = |txs: &[Vec<u8>]| header(merkle_root(txs)).solve(&body(txs));
        let mut tag = 0;
        let mut cb = || {
            tag += 1;
            coinbase_at_height(tag)
        };
        let csv = |output, sequence| {
            let input = In {
                sequence,
                ..spend((chain.second, output))
            };
            tx(&[input], &pay(1000), 0)
        };
        let child = |parent: &Vec<u8>| tx(&[spend((txid(parent), 0))], &pay(1000), 0);

        // Blocks whose header is good: the node asks for each, and then refuses it.
        let mut blocks: Vec<(&str, Block)> =
            malformed(&chain).into_iter().map(|(why, bad)| (why, of(&[cb(), bad]))).collect();
        let many = vec![OP_CHECKSIG; 20_001];
        blocks.push((
            "bad-blk-sigops, out-of-bounds SigOpCount",
            of(&[cb(), tx(std::slice::from_ref(&coin), &[(1, many)], 0)]),
        ));
        let push = [&[0x4d][..], &520u16.to_le_bytes(), &sigops_script()].concat();
        let inputs: Vec<In> = (SIGOPS..SIGOPS + SIGOPS_OUTPUTS)
            .map(|n| In {
                script: push.clone(),
                ..spend((chain.second, n))
            })
            .collect();
        blocks.push(("bad-blk-sigops", of(&[cb(), tx(&inputs, &pay(1000), 0)])));
        let large = |value| tx(std::slice::from_ref(&coin), &[(value, vec![0; 700_000])], 0);
        blocks.push(("bad-blk-length", of(&[cb(), large(1), large(2), large(3)])));
        let short = coinbase(vec![0], &pay(COIN));
        blocks.push(("bad-cb-length", of(&[short])));
        blocks.push(("bad-cb-missing", of(&[tx(std::slice::from_ref(&coin), &pay(COIN), 0)])));
        blocks.push(("bad-cb-multiple", of(&[cb(), cb()])));
        blocks.push(("bad-cb-height", of(&[coinbase(vec![1, 102, 0], &pay(COIN))])));
        blocks.push(("bad-txnmrklroot", header([7; 32]).solve(&body(&[cb()]))));
        let parent = tx(std::slice::from_ref(&coin), &pay(COIN), 0);
        let txs = [cb(), parent.clone(), child(&parent)];
        let twice = body(&[&txs[..], &txs[2..]].concat());
        blocks.push(("bad-txns-duplicate", header(merkle_root(&txs)).solve(&twice)));
        let open = In {
            sequence: 0,
            ..coin.clone()
        };
        let late = tx(std::slice::from_ref(&open), &pay(COIN), u32::MAX);
        blocks.push(("bad-txns-nonfinal", of(&[cb(), late])));
        // The sequence locks (BIP68), which ConnectBlock checks.
        blocks.push(("bad-txns-nonfinal", of(&[cb(), csv(PLAIN, 1000)])));
        blocks.push(("bad-txns-BIP30", of(std::slice::from_ref(&chain.first))));
        blocks.push(("bad-cb-amount", of(&[coinbase(height_push(HEIGHT), &pay(1000 * COIN))])));
        blocks.push((
            "bad-txns-in-belowout",
            of(&[cb(), tx(std::slice::from_ref(&coin), &pay(11 * COIN), 0)]),
        ));
        blocks.push((
            "bad-txns-inputs-missingorspent",
            of(&[cb(), tx(&[spend(([9; 32], 0))], &pay(1), 0)]),
        ));
        blocks.push((
            "bad-txns-premature-spend-of-coinbase",
            of(&[cb(), tx(&[spend((chain.immature, 0))], &pay(1), 0)]),
        ));
        for (why, output) in [
            ("mandatory-script-verify-flag-failed (Negative locktime)", CSV_NEGATIVE),
            (
                "mandatory-script-verify-flag-failed (Operation not valid with the current stack size)",
                CSV_ALONE,
            ),
            ("mandatory-script-verify-flag-failed (Locktime requirement not satisfied)", CSV_TEN),
        ] {
            blocks.push((why, of(&[cb(), csv(output, FINAL)])));
        }
        // A node asks again for a block it refused, so a line can come more than once, and as late
        // as in the next block's log: each line counts once.
        let mut seen = BTreeSet::new();
        let mut first = |log: &str| {
            let mut lines = refusals(log);
            lines.retain(|line| seen.insert(line.clone()));
            lines.join("\n")
        };
        for (why, block) in &blocks {
            let log = peer.send_blocks_and_test(&node, &[block], Expect::rejected(&[*why]));
            record.push(why, first(&log));
        }
        assert!(
            node.log_since(0).contains("Block mutated: bad-txnmrklroot, hashMerkleRoot mismatch")
        );

        // Blocks whose header is refused, sent unasked.
        let root = |txs: &[Vec<u8>]| (merkle_root(txs), body(txs));
        let mut unasked = |why, change: &dyn Fn(&mut Header)| {
            let (merkle, body) = root(&[cb()]);
            let mut h = header(merkle);
            change(&mut h);
            (why, h.solve(&body))
        };
        let future = u32::try_from(TIME_GENESIS_BLOCK).unwrap() + 3 * 3600;
        let headers = [
            unasked("high-hash", &|h| h.meets = false),
            unasked("time-too-new", &|h| h.time = future),
            unasked("time-too-old", &|h| h.time = chain.time - 20),
            unasked("bad-diffbits", &|h| h.bits -= 1),
            unasked("bad-version(0x00000001)", &|h| h.version = 1),
        ];
        for (why, block) in &headers {
            let whys = [*why];
            let expect = Expect {
                force_send: true,
                ..Expect::rejected(&whys)
            };
            let log = peer.send_blocks_and_test(&node, &[block], expect);
            record.push(why, first(&log));
        }

        // A count of one transaction in nine bytes.
        let (merkle, mut good) = root(&[cb()]);
        good.splice(..1, [&[0xff][..], &1u64.to_le_bytes()].concat());
        let bloated = header(merkle).solve(&good);
        let why = "non-canonical ReadCompactSize()";
        let log = peer.send_blocks_and_test(&node, &[&bloated], Expect::rejected(&[why]));
        record.push(why, first(&log));

        assert_eq!(node.best_hash(), hash_hex(&chain.tip));
        drop(peer);
        node.stop();
        record
    });
}

/// Sends `bad`, then waits for `line` in the log it adds.
fn refused_tx(node: &Node, peer: &mut Peer, bad: &[u8], line: &str) -> String {
    let from = node.log_len();
    peer.send("tx", bad.to_vec());
    peer.sync_with_ping();
    wait_for(line, 60, || node.log_since(from).contains(line));
    refusals(&node.log_since(from)).join("\n")
}

/// p2p_invalid_tx.py's refused transactions and p2p_permissions.py's peer with `forcerelay`.
// Core: test/functional/data/invalid_txs.py; test/functional/p2p_permissions.py:107-156
#[test]
fn a_refused_transaction_is_logged_as_dashd_does() {
    run_on_both("transaction lines", |binary| {
        let home = RetainedHome::new("tx-lines-");
        let (mut node, mut peer) = started(binary, &home, "-whitelist=noban,forcerelay@127.0.0.1");
        let chain = build(&node, &mut peer);
        let mut record = Record::default();

        // A longer script than one OP_TRUE, for a transaction smaller than 65 bytes is refused.
        let anyone = || vec![OP_TRUE; 30];
        let coin = spend((chain.second, PLAIN));
        let one = std::slice::from_ref(&coin);
        let mut txs = malformed(&chain);
        // A script of one OP_RETURN and three zeros makes 64 bytes.
        let small = tx(one, &[(0, vec![OP_RETURN, 0, 0, 0])], 0);
        assert_eq!(small.len(), 64);
        txs.push(("tx-size-small", small));
        txs.push(("bad-txns-in-belowout", tx(one, &[(11 * COIN, anyone())], 0)));
        let unbalanced = In {
            script: vec![OP_NOTIF; 35],
            ..coin.clone()
        };
        txs.push((
            "mandatory-script-verify-flag-failed (Invalid OP_IF construction)",
            tx(&[unbalanced], &[(COIN, anyone())], 0),
        ));
        let many = vec![OP_CHECKSIG; 40_000];
        txs.push(("bad-txns-too-many-sigops", tx(one, &[(1, many)], 0)));
        for (why, bad) in &txs {
            let line = format!("{} from peer=0 was not accepted: {why}", hash_hex(&txid(bad)));
            record.push(why, refused_tx(&node, &mut peer, bad, &line));
        }

        let good = tx(one, &[(9 * COIN, anyone())], 0);
        let known = hash_hex(&txid(&good));
        peer.send("tx", good.clone());
        peer.sync_with_ping();
        wait_for("the good transaction", 60, || {
            as_array(&node.call("getrawmempool", "[]")).iter().any(|t| as_str(t) == known)
        });
        let from = node.log_len();
        peer.send("tx", good);
        let line = format!("Force relaying tx {known} from peer=0");
        wait_for(&line, 60, || node.log_since(from).contains(&line));
        record.push(&line, untimed(&node.log_since(from), "Force relaying"));

        let other = tx(one, &[(8 * COIN, anyone())], 0);
        let conflict = hash_hex(&txid(&other));
        for line in [
            format!("{conflict} from peer=0 was not accepted: txn-mempool-conflict"),
            format!("Not relaying non-mempool transaction {conflict} from forcerelay peer=0"),
        ] {
            record.push(&line, refused_tx(&node, &mut peer, &other, &line));
        }
        assert!(node.log_since(from).contains("received: tx ("));

        // mempool_unbroadcast.py: a transaction of the node's own that a block takes before any
        // peer has asked for it.
        drop(peer);
        wait_for("the peer's end", 60, || node.peers().is_empty());
        let own = tx(&[spend((txid(&chain.first), 0))], &[(COIN / 2, anyone())], 0);
        let params = format!("[{}, 0]", json_str(&common::mine::hex(&own)));
        let own = as_str(&node.call("sendrawtransaction", &params)).to_owned();
        let from = node.log_len();
        node.generate_to(1, NODE_ADDRESSES[0]);
        let line = format!(
            "Removed {own} from set of unbroadcast txns before confirmation that txn was sent out"
        );
        wait_for(&line, 60, || node.log_since(from).contains(&line));
        record.push(&line, untimed(&node.log_since(from), "from set of unbroadcast"));
        node.stop();
        record
    });
}

/// The lines of the chain's events in `log`: those logged where the event comes up, then those
/// logged as the queue delivers it, which another thread does.
// Core: validationinterface.cpp:193-329
fn events(log: &str) -> String {
    const QUEUED: [&str; 6] = [
        "UpdatedBlockTip: ",
        "TransactionAddedToMempool: ",
        "TransactionRemovedFromMempool: ",
        "BlockConnected: ",
        "BlockDisconnected: ",
        "ChainStateFlushed: ",
    ];
    const AT_ONCE: [&str; 6] = [
        "Enqueuing ",
        "BlockChecked: ",
        "NewPoWValidBlock: ",
        "AcceptedBlockHeader: ",
        "NotifyHeaderTip: ",
        "NotifyMasternodeListChanged: ",
    ];
    let of = |names: &[&str]| -> Vec<String> {
        let texts = log.lines().filter_map(|l| l.split_once("[validation] ")).map(|(_, l)| l);
        texts.filter(|l| names.iter().any(|n| l.starts_with(n))).map(str::to_owned).collect()
    };
    let (at_once, delivered) = (of(&AT_ONCE), of(&QUEUED));
    let enqueued: Vec<_> = at_once.iter().filter_map(|l| l.strip_prefix("Enqueuing ")).collect();
    assert_eq!(enqueued, delivered);
    [at_once, delivered].concat().join("\n")
}

/// What `-debug=validation` shows of a payment, a second spend of its coin, blocks, a refused
/// block, a lone header, a reorganization and a flush.
#[test]
fn the_chains_events_are_logged_as_dashd_does() {
    run_on_both("event lines", |binary| {
        let home = RetainedHome::new("event-lines-");
        let (mut node, mut peer) = started(binary, &home, "-whitelist=noban@127.0.0.1");
        let chain = build(&node, &mut peer);
        drop(peer);
        let mut record = Record::default();
        let mut step = |what: &str, marks: &[&str], act: &dyn Fn()| {
            node.call("syncwithvalidationinterfacequeue", "[]");
            let from = node.log_len();
            act();
            node.call("syncwithvalidationinterfacequeue", "[]");
            let lines = events(&node.log_since(from));
            for mark in marks {
                assert!(lines.contains(mark), "{what}: no {mark} in\n{lines}");
            }
            record.push(what, lines);
        };
        let coin = spend((chain.second, PLAIN));
        let pay = |value| {
            let to = [(value, vec![OP_TRUE; 30])];
            common::mine::hex(&tx(std::slice::from_ref(&coin), &to, 0))
        };
        let send =
            |tx: &str| node.try_call("sendrawtransaction", &format!("[{}, 0]", json_str(tx)));
        step("a payment", &["TransactionAddedToMempool"], &|| {
            send(&pay(9 * COIN)).unwrap();
        });
        step("another spend", &[], &|| {
            send(&pay(8 * COIN)).unwrap_err();
        });
        step(
            "a block",
            &["BlockConnected", "(in IBD=false)", "NewPoWValidBlock", "NotifyHeaderTip"],
            &|| {
                node.generate_to(1, NODE_ADDRESSES[0]);
            },
        );
        let best = format!("[{}]", json_str(&node.best_hash()));
        step(
            "a lost block",
            &["BlockDisconnected", "TransactionAddedToMempool", "UpdatedBlockTip"],
            &|| {
                node.call("invalidateblock", &best);
            },
        );
        let block = |txs: &[Vec<u8>]| {
            let header = Header {
                version: 4,
                prev: chain.tip,
                merkle: merkle_root(txs),
                time: chain.time + 1,
                bits: REGTEST_BITS,
                meets: true,
            };
            header.solve(&body(txs))
        };
        let rival = block(&[
            coinbase_at_height(1),
            tx(std::slice::from_ref(&coin), &[(COIN, vec![OP_TRUE])], 0),
        ]);
        step("a rival", &["TransactionRemovedFromMempool"], &|| {
            node.submit(&common::mine::hex(&rival.bytes));
        });
        step("the block is back", &[], &|| {
            node.call("reconsiderblock", &best);
        });
        let bad =
            coinbase([height_push(HEIGHT), vec![1, 3]].concat(), &[(1000 * COIN, vec![OP_TRUE])]);
        let bad = block(&[bad]);
        step("a bad block", &[], &|| {
            node.submit(&common::mine::hex(&bad.bytes));
        });
        let lone = block(&[coinbase_at_height(2)]);
        step("a header", &["AcceptedBlockHeader"], &|| {
            let header = common::mine::hex(&lone.bytes[..80]);
            node.call("submitheader", &format!("[{}]", json_str(&header)));
        });
        step("a flush", &["ChainStateFlushed"], &|| {
            node.call("gettxoutsetinfo", r#"["none"]"#);
        });
        node.stop();
        record
    });
}
