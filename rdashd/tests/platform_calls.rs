//! Platform's production calls to Core (PRD 5.3, P-1), frozen: dashd v24.0.7's replies on two
//! recorded chains, run under dashmate's own `dash.conf` and asked as dashmate's RPC users,
//! replayed against rdashd. `contrib/node/platform-p1/record.py` makes the calls and compares;
//! the recordings are `test-vectors/platform-p1/<chain>.jsonl.zst`. A reply that differs is a
//! breaking change for Platform.
//!
//! Recording again, which only a new pinned dashd is a reason for:
//!
//! ```text
//! cargo test -p rdashd --test platform_calls -- --ignored --exact record
//! ```
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use bitcoin_hashes::hmac::{Hmac, HmacEngine};
use bitcoin_hashes::{HashEngine as _, sha256};
use common::mine::{hex, parse_hex};
use common::recorded::{RecordedRun, recorded_run};
use common::{RDASHD, RetainedHome, RpcNode, find_dashd, free_port, private_dir, require_dashd};
use dash_primitives::SpecialPayload;

/// The password of every RPC user here.
const PASSWORD: &str = "platform";

/// A recorded chain, the height the calls are about, and how many blocks before it they cover.
struct Chain {
    name: &'static str,
    run: &'static str,
    height: usize,
    window: usize,
}

const CHAINS: [Chain; 2] = [
    // The coinbase at 346 carries a ChainLock; 347 has a payment.
    Chain {
        name: "chainlocks",
        run: "feature_llmq_chainlocks",
        height: 346,
        window: 60,
    },
    // Asset locks and unlocks from 812 to 976, and a last lock at 978.
    Chain {
        name: "asset-locks",
        run: "feature_asset_locks",
        height: 977,
        window: 170,
    },
];

fn vector(chain: &Chain) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/platform-p1")
        .join(format!("{}.jsonl.zst", chain.name))
}

/// [`PASSWORD`] as an `rpcauth` value.
fn rpcauth(salt: &str) -> String {
    let mut engine = HmacEngine::<sha256::HashEngine>::new(salt.as_bytes());
    engine.input(PASSWORD.as_bytes());
    let mac: Hmac<sha256::Hash> = engine.finalize();
    format!("{salt}${mac}")
}

/// dashmate's `dash.conf` for a local masternode, with its markers filled in. What it says about
/// the chain is the recorded run's to say, every address it binds is a free loopback one, and
/// `debug.log` is on, which the harness reads.
fn dashmate_conf() -> String {
    let mut conf = include_str!("../../dashd-node/tests/fixtures/dashmate/local.conf").to_owned();
    let [p2p, onion, control, zmq] = [(); 4].map(|()| free_port());
    for (from, to) in [
        ("@RPCAUTH@", rpcauth("salt")),
        ("@OPERATOR_KEY@", "01".repeat(32)),
        ("@TOR_CONTROL@", "control".to_owned()),
        ("nodebuglogfile=1\n", String::new()),
        ("testactivationheight=mn_rr@1000\n", String::new()),
        ("llmqtestinstantsenddip0024=llmq_test_instantsend\n", String::new()),
        ("rpcport=20002\n", String::new()),
        ("\nport=20001\nbind=0.0.0.0\n", format!("\nport={p2p}\nbind=127.0.0.1:{p2p}\n")),
        ("bind=127.0.0.1=onion", format!("bind=127.0.0.1:{onion}=onion")),
        ("torcontrol=127.0.0.1:9051", format!("torcontrol=127.0.0.1:{control}")),
        ("rpcbind=0.0.0.0", "rpcbind=127.0.0.1".to_owned()),
        ("tcp://0.0.0.0:49998", format!("tcp://127.0.0.1:{zmq}")),
    ] {
        assert!(conf.contains(from), "dashmate's dash.conf has no {from:?}");
        conf = conf.replace(from, &to);
    }
    conf
}

/// The first transaction of the block after `height` that a user could have sent.
fn next_transaction(run: &RecordedRun, height: usize) -> String {
    let bytes = parse_hex(&run.blocks[height]);
    let block = dash_consensus::primitives::decode_block(&mut bytes.as_slice()).unwrap();
    let block = block.into_value();
    let sent = block.txs()[1..].iter().find(|tx| {
        !matches!(tx.payload(), Some(Ok(p)) if matches!(p.payload(), SpecialPayload::QuorumCommitment(_)))
    });
    hex(&dash_consensus::CoreSerialize::core_serialize(sent.expect("a transaction").raw()))
}

/// Runs `record.py` with `mode` on `binary` at `chain`'s height.
fn platform_calls(binary: &Path, chain: &Chain, mode: &str, file: &Path) {
    let home = RetainedHome::new("platform-calls");
    let datadir = home.path().join("node");
    private_dir(&datadir);
    std::fs::write(datadir.join("dash.conf"), dashmate_conf()).unwrap();
    let run = recorded_run(chain.run);
    let args = [&run.args()[..], &["-disablewallet", "-listen=1"]].concat();
    let node = RpcNode::start_on(binary, home.path(), &datadir, &args);
    for block in &run.blocks[..chain.height] {
        let reply = node.call("submitblock", &format!(r#"["{block}"]"#));
        assert_eq!(reply.result(), "null");
    }
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../contrib/node/platform-p1/record.py");
    let out = Command::new("python3")
        .arg("-I")
        .arg(script)
        .args(["--rpc", &format!("127.0.0.1:{}", node.port), "--users", PASSWORD])
        .args(["--height", &chain.height.to_string(), "--window", &chain.window.to_string()])
        // llmq_test and llmq_test_platform.
        .args(["--llmq", "100", "106", "--local", &next_transaction(&run, chain.height)])
        .arg(mode)
        .arg(file)
        .output()
        .unwrap();
    let said = common::stdout(&out) + &common::stderr(&out);
    assert_eq!(node.call("stop", "[]").status, 200);
    let stopped = node.node.wait();
    assert_eq!(stopped.status.code(), Some(0), "{}", common::stderr(&stopped));
    assert!(out.status.success(), "{}: {said}", chain.name);
    eprintln!("{}: {said}", chain.name);
}

fn check(binary: &Path) {
    let dir = tempfile::tempdir().unwrap();
    std::thread::scope(|scope| {
        for chain in &CHAINS {
            let file = dir.path().join(chain.name);
            let packed = std::fs::File::open(vector(chain)).unwrap();
            std::fs::write(&file, zstd::decode_all(packed).unwrap()).unwrap();
            scope.spawn(move || platform_calls(binary, chain, "--check", &file));
        }
    });
}

#[test]
fn rdashd_replies_to_platform_as_recorded() {
    check(Path::new(RDASHD));
}

/// The recordings are still what the pinned dashd says.
#[test]
fn dashd_v24_replies_to_platform_as_recorded() {
    if let Some(dashd) = find_dashd() {
        check(&dashd);
    }
}

#[test]
#[ignore = "records the replies of the pinned dashd (see the module docs)"]
fn record() {
    let dashd = require_dashd();
    let dir = tempfile::tempdir().unwrap();
    std::thread::scope(|scope| {
        for chain in &CHAINS {
            let (dashd, file) = (&dashd, dir.path().join(chain.name));
            scope.spawn(move || {
                platform_calls(dashd, chain, "--out", &file);
                let packed = zstd::encode_all(std::fs::File::open(&file).unwrap(), 19).unwrap();
                std::fs::write(vector(chain), packed).unwrap();
            });
        }
    });
}
