//! DIFF-RPC for `getgovernanceinfo` and `getsuperblockbudget` (RP2b G-2) against dashd v24.0.7:
//! the replies of both nodes, compared byte for byte with warnings emptied.
//!
//! - regtest at several tips, by default and under `-budgetparams` with V20 at a superblock
//!   height or one block after it, the tips mined by dashd and submitted to rdashd;
//! - testnet and mainnet parameters with no chain, at genesis;
//! - governance off;
//! - every argument error, extreme heights and the help.
//!
//! Two kinds of height are never sent to dashd:
//! - a superblock at height 0 under `-budgetparams=…:0`: dashd aborts (Core's `assert(isDevnet)`),
//!   and rdashd answers -32603 (DEC-2381 Q9);
//! - testnet's superblocks above 2147483584 ([`TESTNET_HANGS`]): Core's `int` halving loop wraps
//!   past `INT_MAX` and dashd spins forever; rdashd answers the declined value.
// Core: v24.0.2 src/rpc/governance.cpp:944-1018; src/governance/superblock.cpp:119-163;
// src/validation.cpp:1820-1887
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::net::{Binary, Node, wait_for};
use common::pair::{AUTH, empty_warnings, exchange, post_with};
use common::{RetainedHome, Running, base64, command, cookie, datadir_arg, free_port};

/// Testnet superblock heights where dashd v24.0.7 never answers: the loop counter steps by
/// 210240 (a multiple of 64 only) and no multiple of 64 lies between the height and `INT_MAX`.
// Core: v24.0.2 src/validation.cpp:1865
const TESTNET_HANGS: [i64; 3] = [2_147_483_592, 2_147_483_616, 2_147_483_640];

/// The two nodes' RPC endpoints, and the differences found.
struct Diff {
    endpoints: [(u16, String); 2],
    failures: Vec<String>,
    count: usize,
}

impl Diff {
    fn new(endpoints: [(u16, String); 2]) -> Diff {
        Diff {
            endpoints,
            failures: Vec::new(),
            count: 0,
        }
    }

    fn both(&mut self, method: &str, params: &str) {
        self.count += 1;
        let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
        let [theirs, mine] = [0, 1].map(|i| {
            let (port, auth) = &self.endpoints[i];
            empty_warnings(&exchange(*port, &post_with("/", "HTTP/1.1", auth, body.as_bytes())))
        });
        assert!(theirs.starts_with(b"HTTP/"), "{method} {params}: dashd answered {theirs:?}");
        if theirs != mine {
            self.failures.push(format!(
                "{method} {params}:\n  dashd  {}\n  rdashd {}",
                theirs.escape_ascii(),
                mine.escape_ascii()
            ));
        }
    }

    fn info(&mut self) {
        self.both("getgovernanceinfo", "[]");
    }

    fn budgets(&mut self, heights: impl IntoIterator<Item = i64>) {
        for h in heights {
            self.both("getsuperblockbudget", &format!("[{h}]"));
        }
    }

    fn finish(self, what: &str) -> usize {
        let (count, failures) = (self.count, self.failures);
        assert!(
            failures.is_empty(),
            "{what}: {} of {count} differ:\n{}",
            failures.len(),
            failures.join("\n")
        );
        count
    }
}

fn cookie_auth(datadir: &Path) -> String {
    format!("Authorization: Basic {}\r\n", base64(cookie(datadir).as_bytes()))
}

/// Superblock heights around the first superblock at or after `start`, around `v20`, and at the
/// top of `int`, with heights off the cycle beside them; none of `skip`.
fn heights(start: i64, cycle: i64, v20: i64, skip: &[i64]) -> Vec<i64> {
    let first = (start + cycle - 1) / cycle * cycle;
    let below_v20 = (v20 - 1) / cycle * cycle;
    let top = i64::from(i32::MAX) / cycle * cycle;
    let mut out = vec![0, 1, cycle, start - 1, start, start + 1];
    out.extend([first - cycle, first - 1, first, first + 1, first + cycle]);
    out.extend([below_v20, below_v20 + cycle, below_v20 + 2 * cycle, v20 - 1, v20, v20 + 1]);
    out.extend([top - cycle, top - 1, top, top + 1, i64::from(i32::MAX)]);
    out.retain(|h| *h >= 0 && !skip.contains(h));
    out
}

/// The argument errors and the help, which take no chain.
fn arguments(d: &mut Diff) {
    for params in [
        "[-1]",
        "[-2147483648]",
        "[-2147483649]",
        "[2147483648]",
        "[9223372036854775808]",
        "[1.0]",
        "[1e3]",
        "[-0]",
        r#"["5"]"#,
        "[true]",
        "[null]",
        "[{}]",
        "[]",
        "[1,2]",
        r#"{"index":1500}"#,
        r#"{"height":1500}"#,
    ] {
        d.both("getsuperblockbudget", params);
    }
    d.both("getgovernanceinfo", "[1]");
    d.both("getgovernanceinfo", "{}");
    d.both("help", r#"["getgovernanceinfo"]"#);
    d.both("help", r#"["getsuperblockbudget"]"#);
}

/// dashd and rdashd on regtest with `args`.
fn regtest_pair(home: &RetainedHome, args: &[&str]) -> Vec<Node> {
    [Binary::dashd(), Binary::rdashd()]
        .iter()
        .enumerate()
        .map(|(i, binary)| {
            let mut node = Node::new(binary, home, i, args);
            node.start_with(None, &[]);
            node
        })
        .collect()
}

fn regtest_diff(nodes: &[Node]) -> Diff {
    Diff::new([0, 1].map(|i| (nodes[i].rpc_port, cookie_auth(&nodes[i].datadir))))
}

/// dashd mines `n` blocks; rdashd takes each by `submitblock`.
fn mine(nodes: &[Node], n: u32) {
    for hash in nodes[0].generate(n) {
        let reply = nodes[1].submit(&nodes[0].raw_block(&hash));
        assert!(reply.is_null(), "{hash}: {}", reply.write());
    }
    let height = nodes[0].block_count();
    wait_for("rdashd at dashd's tip", 60, || nodes[1].block_count() == height);
}

/// Mines to `height` and compares `getgovernanceinfo` there.
fn info_at(nodes: &[Node], d: &mut Diff, height: i64) {
    let have = nodes[0].block_count();
    mine(nodes, u32::try_from(height - have).unwrap());
    d.info();
}

fn stop(nodes: Vec<Node>) {
    for mut node in nodes {
        node.stop();
    }
}

#[test]
fn governance_info_on_regtest_matches_dashd() {
    let started = std::time::Instant::now();
    let mut count = 0;

    // Core's regtest: superblocks from 1500 every 20, V20 at 432.
    let home = RetainedHome::new("govinfo-regtest");
    let nodes = regtest_pair(&home, &[]);
    let mut d = regtest_diff(&nodes);
    d.info();
    arguments(&mut d);
    d.budgets(heights(1500, 20, 432, &[]));
    d.budgets([1480, 1500, 1501, 1510, 1520, 1540, 2_147_483_630, 2_147_483_646]);
    info_at(&nodes, &mut d, 25);
    count += d.finish("regtest");
    stop(nodes);

    // `-budgetparams=10:10:40`, V20 at 440 (a superblock height) and at 441, and governance off.
    for (name, v20, off) in [("v20-440", 440, false), ("v20-441", 441, false), ("off", 440, true)] {
        let home = RetainedHome::new(&format!("govinfo-{name}"));
        let v20_arg = format!("-testactivationheight=v20@{v20}");
        let mn_rr_arg = format!("-testactivationheight=mn_rr@{v20}");
        let mut args = vec!["-budgetparams=10:10:40", v20_arg.as_str(), mn_rr_arg.as_str()];
        if off {
            args.push("-disablegovernance");
        }
        let nodes = regtest_pair(&home, &args);
        let mut d = regtest_diff(&nodes);
        d.info();
        d.budgets(heights(40, 20, v20, &[]));
        d.budgets([20, 40, 60, 420, 440, 460]);
        if off {
            arguments(&mut d);
        }
        for tip in [30, 39, 40, 45, 60] {
            info_at(&nodes, &mut d, tip);
        }
        count += d.finish(name);
        stop(nodes);
    }
    eprintln!("{count} cases, wall {:?}", started.elapsed());
}

/// A node of `binary` with `chain` arguments and no peers, on a free RPC port, user `u`, password `p`.
fn net_node(
    binary: &Binary,
    home: &Path,
    datadir: &Path,
    log: PathBuf,
    chain: &[&str],
) -> (Running, u16) {
    common::private_dir(datadir);
    let port = free_port();
    let rpcport = format!("-rpcport={port}");
    let mut args = vec![
        datadir_arg(datadir),
        "-printtoconsole=0".into(),
        "-listen=0".into(),
        "-connect=0".into(),
        "-dnsseed=0".into(),
        "-fixedseeds=0".into(),
        "-discover=0".into(),
        "-upnp=0".into(),
        "-natpmp=0".into(),
        "-listenonion=0".into(),
        "-disablewallet".into(),
        "-rpcuser=u".into(),
        "-rpcpassword=p".into(),
        rpcport,
    ];
    args.extend(chain.iter().map(|a| (*a).to_owned()));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let running = common::spawn_until_loaded(command(&binary.path, home, &args), log);
    (running, port)
}

/// Testnet's and mainnet's parameters with no chain: both RPCs at genesis, budgets across the
/// network's first superblock, V20 and the top of `int`, and governance off.
#[test]
fn governance_info_on_testnet_and_mainnet_params_matches_dashd() {
    let started = std::time::Instant::now();
    let mut count = 0;
    // Core: v24.0.2 src/chainparams.cpp:171-194, :383-406
    let networks: [(&str, &[&str]); 4] = [
        ("testnet", &["-testnet"]),
        ("mainnet", &[]),
        ("testnet-off", &["-testnet", "-disablegovernance"]),
        ("mainnet-off", &["-disablegovernance"]),
    ];
    for (name, chain) in networks {
        let testnet = chain.contains(&"-testnet");
        let (subdir, start, cycle, v20, skip): (_, _, _, _, &[i64]) = if testnet {
            ("testnet3", 4200, 24, 905_100, &TESTNET_HANGS)
        } else {
            ("", 614_820, 16616, 1_987_776, &[])
        };
        let home = RetainedHome::new(&format!("govinfo-{name}"));
        let nodes: Vec<(Running, u16)> = [Binary::dashd(), Binary::rdashd()]
            .iter()
            .enumerate()
            .map(|(i, binary)| {
                let datadir = home.path().join(format!("node{i}"));
                let log = datadir.join(subdir).join("debug.log");
                net_node(binary, home.path(), &datadir, log, chain)
            })
            .collect();
        let mut d = Diff::new([0, 1].map(|i| (nodes[i].1, AUTH.to_owned())));
        d.info();
        d.both("getblockcount", "[]");
        d.budgets(heights(start, cycle, v20, skip));
        d.budgets([2_147_483_544, 2_147_483_568, 2_147_451_840, 2_147_468_456]);
        arguments(&mut d);
        count += d.finish(name);
        for (_, port) in &nodes {
            let reply = exchange(
                *port,
                &post_with("/", "HTTP/1.1", AUTH, br#"{"method":"stop","params":[],"id":1}"#),
            );
            assert!(reply.starts_with(b"HTTP/1.1 200"), "{name}: {}", reply.escape_ascii());
        }
        for (mut running, _) in nodes {
            wait_for(&format!("{name} node to exit"), 60, || running.exited());
            let out = running.wait();
            assert_eq!(out.status.code(), Some(0), "{name}");
        }
    }
    eprintln!("{count} cases, wall {:?}", started.elapsed());
}
