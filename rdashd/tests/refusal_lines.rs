//! The lines dashd logs when it refuses a header or a block's script (BL-1305): Core's
//! `AcceptBlockHeader` names the rule, and `ConnectBlock` the transaction. Each test sends the
//! same bytes to dashd v24 and rdashd, and both must answer and log alike.
#![cfg(unix)]

mod common;

use common::mine::*;
use common::node::*;
use common::*;
use dash_consensus::merkle::compute_merkle_root;

/// Each call's answer, `result` or `error`, and the refusal lines of `log`, without their times.
#[derive(Debug, PartialEq)]
struct Refusals {
    answers: Vec<String>,
    lines: Vec<String>,
}

impl Refusals {
    fn new(answers: Vec<String>, log: &str) -> Refusals {
        let refusal = |l: &&str| {
            [
                "AcceptBlockHeader: ",
                "ContextualCheckBlockHeader: forked chain",
                " has prev block ",
                "CheckInputScripts on ",
            ]
            .iter()
            .any(|text| l.contains(text))
        };
        let lines = log
            .lines()
            .filter(refusal)
            .map(|l| l.split_once(' ').map_or(l, |(_, text)| text).to_owned())
            .collect();
        Refusals {
            answers,
            lines,
        }
    }
}

fn header_of(block: &Mined) -> String {
    block.hex[..160].to_owned()
}

/// `method` on regtest `node` with `hex`: the reply's body.
fn send(node: &Node, method: &str, hex: &str) -> String {
    node.try_call(method, &format!(r#"["{hex}"]"#)).expect("a reply").body
}

/// Runs `scenario` on dashd v24 and on rdashd, a fresh regtest node each with `flags`: what both
/// answered and logged.
fn on_both(flags: &[&str], scenario: impl Fn(&Node) -> Vec<String>) -> Refusals {
    let home = RetainedHome::new("refusal-lines-");
    let nodes = [
        Node::new("dashd", &require_dashd(), home.path(), flags),
        Node::rdashd(home.path(), flags, Storage::Live),
    ];
    let [core, ours] = nodes.map(|mut node| {
        node.start(0);
        let answers = scenario(&node);
        node.stop();
        Refusals::new(answers, &node.new_log())
    });
    assert_eq!(ours, core);
    core
}

/// Every header rule regtest reaches without a ChainLock: `CheckBlockHeader`, the versions of
/// BIP66 and BIP65, both time rules, a header on, or of, an invalid block, and an unknown parent.
#[test]
fn a_refused_header_logs_dashd_s_line() {
    // `time-too-new` names the node's time.
    let mocktime = format!("-mocktime={}", GENESIS_TIME + 24 * 60 * 60);
    let flags = [
        "-debug=validation",
        "-testactivationheight=dersig@2",
        "-testactivationheight=cltv@3",
        &mocktime,
    ];
    let hashes = std::cell::RefCell::new(Vec::new());
    let both = on_both(&flags, |node| {
        let at = |prev: &[u8; 32], height: u8, time: u32, version: i32, meets: bool| {
            mine_version(prev, time, &[coinbase(height, 0)], None, meets, version)
        };
        let minute = |height: u8| GENESIS_TIME + 60 * u32::from(height);
        let one = at(&genesis(node), 1, minute(1), 2, true);
        assert_eq!(node.submit(&one), "null", "{}: block 1", node.name);
        let version_2 = at(&one.hash, 2, minute(2), 2, true);
        let two = at(&one.hash, 2, minute(2), 3, true);
        let version_3 = at(&two.hash, 3, minute(3), 3, true);
        let unmet = at(&two.hash, 3, minute(3), 4, false);
        let old = at(&two.hash, 3, GENESIS_TIME, 4, true);
        let new = at(&two.hash, 3, u32::MAX, 4, true);

        let mut answers = vec![send(node, "submitheader", &header_of(&version_2))];
        assert_eq!(node.submit(&two), "null", "{}: block 2", node.name);
        for header in [&version_3, &unmet, &old, &new] {
            answers.push(send(node, "submitheader", &header_of(header)));
        }
        node.call("invalidateblock", &format!("[{}]", shown(&two.hash)));
        let child = at(&two.hash, 3, minute(3), 4, true);
        for header in [&child, &two] {
            answers.push(send(node, "submitheader", &header_of(header)));
        }
        // `submitheader` looks for the parent itself; `submitblock` leaves it to the chain.
        let orphan = at(&unmet.hash, 4, minute(4), 4, true);
        answers.push(send(node, "submitblock", &orphan.hex));
        *hashes.borrow_mut() = [&version_2, &version_3, &unmet, &old, &new, &child, &two, &orphan]
            .map(|b| rpc_hex(&b.hash))
            .into();
        answers
    });

    let hashes = hashes.into_inner();
    let rule = "AcceptBlockHeader: Consensus::ContextualCheckBlockHeader";
    let want = [
        format!("{rule}: {}, bad-version(0x00000002)", hashes[0]),
        format!("{rule}: {}, bad-version(0x00000003)", hashes[1]),
        format!("AcceptBlockHeader: Consensus::CheckBlockHeader: {}, high-hash", hashes[2]),
        format!("{rule}: {}, time-too-old", hashes[3]),
        format!("{rule}: {}, time-too-new", hashes[4]),
        format!("header {} has prev block invalid: {}", hashes[5], hashes[6]),
        format!("AcceptBlockHeader: block {} is marked invalid", hashes[6]),
        format!("header {} has prev block not found: {}", hashes[7], hashes[2]),
    ];
    assert_eq!(both.lines.len(), want.len(), "{both:#?}");
    for (line, want) in both.lines.iter().zip(&want) {
        assert!(line.contains(want), "{line}: no {want}");
    }
}

/// `p2p_dos_header_tree.py`: testnet's headers up to its first checkpoint, then one that forks
/// off genesis, which a restart with `-nocheckpoints` accepts. The headers are the test's own
/// (`data/blockheader_testnet3.hex`).
#[test]
fn a_fork_below_a_checkpoint_logs_dashd_s_line() {
    let headers = include_bytes!("data/headers/testnet3-to-first-checkpoint.bin");
    let (headers, _) = headers.as_chunks::<80>();
    let (fork, chain) = headers.split_last().unwrap();
    let home = RetainedHome::new("refusal-lines-testnet-");
    let run = |name: &str, binary: &std::path::Path| {
        let datadir = home.path().join(name);
        private_dir(&datadir);
        let port = free_port();
        let (datadir_flag, rpcport) = (datadir_arg(&datadir), format!("-rpcport={port}"));
        let flags = [
            &datadir_flag,
            "-testnet",
            "-listen=0",
            "-connect=0",
            "-dnsseed=0",
            "-disablewallet",
            "-printtoconsole=0",
            "-debug=validation",
            "-rpcuser=u",
            "-rpcpassword=p",
            &rpcport,
        ];
        let log = datadir.join("testnet3/debug.log");
        let start = |more: &[&str]| {
            let flags = [&flags[..], more].concat();
            spawn_until_loaded(command(binary, home.path(), &flags), log.clone())
        };
        let node = start(&[]);
        let submit = |header: &[u8; 80]| {
            rpc(port, CREDENTIALS, "submitheader", &format!(r#"["{}"]"#, hex(header)))
        };
        for (i, header) in chain.iter().enumerate() {
            assert_eq!(submit(header).result(), "null", "{name}: header {}", i + 1);
        }
        let answer = submit(fork).body;
        node.stop_ok(libc::SIGTERM);
        let node = start(&["-nocheckpoints"]);
        assert_eq!(submit(fork).result(), "null", "{name}: the fork without checkpoints");
        node.stop_ok(libc::SIGTERM);
        Refusals::new(vec![answer], &read(&log))
    };
    let core = run("dashd", &require_dashd());
    let ours = run("rdashd", std::path::Path::new(RDASHD));
    assert_eq!(ours, core);
    let [fork, line] = &core.lines[..] else {
        panic!("{core:#?}");
    };
    assert_eq!(
        fork,
        "ERROR: ContextualCheckBlockHeader: forked chain older than last checkpoint (height 1)"
    );
    assert!(line.contains("AcceptBlockHeader: Consensus::ContextualCheckBlockHeader: "), "{line}");
    assert!(line.contains(", bad-fork-prior-to-checkpoint"), "{line}");
}

/// `feature_cltv.py`'s negative lock time and `feature_dersig.py`'s signature that is not DER,
/// each in a block of its own, on one script thread as in both tests.
#[test]
fn a_failed_script_logs_dashd_s_line() {
    // OP_1NEGATE OP_CHECKLOCKTIMEVERIFY OP_DROP
    let negative_locktime: &[u8] = &[0x4f, 0xb1, 0x75];
    // A one-byte signature, a one-byte key, OP_CHECKSIG
    let not_der: &[u8] = &[1, 0xff, 1, 2, 0xac];
    let spend = |script: &[u8]| {
        let mut tx = 1i32.to_le_bytes().to_vec();
        tx.push(1);
        tx.extend(txid(&coinbase(1, 0)));
        tx.extend(0u32.to_le_bytes());
        tx.push(script.len() as u8);
        tx.extend(script);
        tx.extend(u32::MAX.to_le_bytes());
        tx.push(1);
        tx.extend(0i64.to_le_bytes());
        tx.extend([1, 0x51]);
        tx.extend(0u32.to_le_bytes());
        tx
    };
    let both = on_both(&["-par=1"], |node| {
        let mut prev = genesis(node);
        for height in 1..=101 {
            let block = next(&prev, height, 0);
            assert_eq!(node.submit(&block), "null", "{}: block {height}", node.name);
            prev = block.hash;
        }
        [negative_locktime, not_der]
            .iter()
            .map(|script| {
                let txs = [coinbase(102, 0), spend(script)];
                let (merkle, _) = compute_merkle_root(txs.iter().map(|tx| txid(tx)).collect());
                let block = mine(&prev, GENESIS_TIME + 60 * 102, &txs, Some(merkle), true);
                node.submit(&block)
            })
            .collect()
    });
    let [negative_locktime, not_der] =
        [negative_locktime, not_der].map(|script| rpc_hex(&txid(&spend(script))));
    let want = [
        format!(
            "[error] ConnectBlock(): CheckInputScripts on {negative_locktime} failed with \
             mandatory-script-verify-flag-failed (Negative locktime)"
        ),
        format!(
            "[error] ConnectBlock(): CheckInputScripts on {not_der} failed with \
             mandatory-script-verify-flag-failed (Non-canonical DER signature)"
        ),
    ];
    assert_eq!(both.lines, want);
}
