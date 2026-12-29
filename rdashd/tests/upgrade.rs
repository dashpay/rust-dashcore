//! US-NODE-20: a data directory across releases. One binary runs as two: with
//! `RDASHD_TEST_SCHEMA_AHEAD=2` it is a release whose every database is two schema versions
//! newer, and its upgrade passes each stored value through a form the node cannot read
//! (`dashd_node::upgrade`'s hooks). So a pass over the rows that starts again, or skips some,
//! breaks the node. How often each row is rewritten is dash-kv's and dashd-store's to test.
#![cfg(unix)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::*;

const INDEXES: [&str; 7] = [
    "-txindex=1",
    "-addressindex=1",
    "-timestampindex=1",
    "-spentindex=1",
    "-blockfilterindex=1",
    "-coinstatsindex=1",
    // An observer: the node also opens dkgdb.
    "-watchquorums=1",
];

/// Every database of a node run with [`INDEXES`].
const DATABASES: [&str; 11] = [
    "chainstate",
    "indexes/addressindex",
    "indexes/blockfilter/basic/db",
    "indexes/coinstats/db",
    "indexes/spentindex",
    "indexes/timestampindex",
    "indexes/txindex",
    "llmq/dkgdb",
    "llmq/isdb",
    "llmq/quorumdb",
    "llmq/recsigdb",
];

/// The coinbases' address.
const MINER: &str = "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6";

const REPLIES: [(&str, &str); 9] = [
    ("getblockchaininfo", "[]"),
    ("getbestblockhash", "[]"),
    ("gettxoutsetinfo", r#"["muhash"]"#),
    ("getindexinfo", "[]"),
    ("getblockstats", "[100]"),
    ("getblockfilter", ""),
    ("getrawtransaction", ""),
    ("getblockhashes", "[2000000000, 0]"),
    ("getaddressbalance", ""),
];

/// The node as this release (`ahead` 0) or a later one, with the [`INDEXES`].
fn node(home: &Path, datadir: &Path, port: u16, ahead: u32) -> Command {
    let rpcport = format!("-rpcport={port}");
    let mut args = vec!["-printtoconsole=0", rpcport.as_str()];
    args.extend(INDEXES);
    let mut cmd = regtest(home, datadir, &args);
    cmd.env("RDASHD_TEST_SCHEMA_AHEAD", ahead.to_string());
    cmd
}

fn start(home: &Path, datadir: &Path, ahead: u32) -> RpcNode {
    let (node, port) =
        start_on_free_port(datadir, free_port, |port| node(home, datadir, port, ahead));
    RpcNode {
        node,
        port,
        datadir: datadir.to_owned(),
    }
}

/// What the node answers from its databases, once its indexes are at the tip.
fn replies(node: &RpcNode) -> BTreeMap<&'static str, String> {
    let deadline = std::time::Instant::now() + PATIENCE;
    while node.call("getindexinfo", "[]").result().contains(r#""synced":false"#) {
        assert!(std::time::Instant::now() < deadline, "the indexes did not reach the tip");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let hash = node.call("getblockhash", "[50]").result().to_owned();
    let coinbase = node.call("getblock", &format!("[{hash}]"));
    let coinbase = coinbase.result().split_once(r#""tx":["#).unwrap().1;
    let coinbase = coinbase.split([',', ']']).next().unwrap().to_owned();
    REPLIES
        .iter()
        .map(|&(method, params)| {
            let params = match method {
                "getblockfilter" => format!("[{hash}]"),
                "getrawtransaction" => format!("[{coinbase}, 1]"),
                "getaddressbalance" => format!(r#"["{MINER}"]"#),
                _ => params.to_owned(),
            };
            (method, node.call(method, &params).result().to_owned())
        })
        .collect()
}

/// A stopped node's data directory with 110 blocks, and its replies.
fn old_datadir() -> (tempfile::TempDir, PathBuf, BTreeMap<&'static str, String>) {
    let (home, datadir) = home_and_datadir();
    let node = start(home.path(), &datadir, 0);
    node.call("generatetoaddress", &format!(r#"[110, "{MINER}"]"#)).result();
    let before = replies(&node);
    node.stop();
    (home, datadir, before)
}

/// The databases under `net`, by their `CURRENT` file.
fn databases(net: &Path) -> BTreeSet<String> {
    let current = |p: PathBuf| p.file_name().is_some_and(|n| n == "CURRENT").then_some(p);
    tree(net)
        .into_keys()
        .filter_map(current)
        .map(|p| p.parent().unwrap().strip_prefix(net).unwrap().to_str().unwrap().to_owned())
        .collect()
}

/// Every file under `net` but the ones a refused start writes: the log, the lock, the pid file (a
/// killed node leaves one) and the settings Core rewrites at each start.
fn contents(net: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let written = ["debug.log", ".lock", "dashd.pid", "settings.json"];
    tree(net)
        .into_iter()
        .filter(|(path, (len, _))| {
            len.is_some() && !written.iter().any(|name| path.ends_with(name))
        })
        .map(|(path, _)| (path.clone(), std::fs::read(path).unwrap()))
        .collect()
}

/// A start as the release `ahead` is refused with `text`, and changes no file.
fn refused(home: &Path, datadir: &Path, ahead: u32, text: &str) {
    let net = datadir.join("regtest");
    let files = contents(&net);
    let out = output(node(home, datadir, free_port(), ahead));
    assert_eq!(out.status.code(), Some(1));
    let refusal = stderr(&out);
    assert!(refusal.starts_with("Error: The database "), "{refusal}");
    assert!(refusal.contains(text), "{refusal}");
    assert!(contents(&net) == files, "a refused start changed a file");
}

const NEWER: &str = "a newer release used this data directory";

fn copy(from: &Path, to: &Path) {
    let status = Command::new("cp").arg("-a").arg(from).arg(to).status().unwrap();
    assert!(status.success());
}

/// A later release upgrades a data directory two versions in place, database by database, and
/// answers as before; then this release refuses it and changes nothing.
#[test]
fn an_upgrade_in_place_then_a_refused_downgrade() {
    let (home, datadir, before) = old_datadir();
    let net = datadir.join("regtest");
    assert_eq!(databases(&net), DATABASES.map(str::to_owned).into());

    let newer = start(home.path(), &datadir, 2);
    assert_eq!(replies(&newer), before);
    newer.call("generatetodescriptor", r#"[1, "raw(51)"]"#).result();
    let after = replies(&newer);
    newer.stop();
    let log = std::fs::read_to_string(net.join("debug.log")).unwrap();
    let upgraded = log.matches(" database from format version 1 to 3 in ").count();
    assert_eq!(upgraded, DATABASES.len(), "one line a database");

    refused(home.path(), &datadir, 0, "has format version 3");
    refused(home.path(), &datadir, 0, NEWER);

    let newer = start(home.path(), &datadir, 2);
    assert_eq!(replies(&newer), after);
    newer.stop();
    let log = std::fs::read_to_string(net.join("debug.log")).unwrap();
    assert_eq!(log.matches("Upgrading the ").count(), DATABASES.len(), "nothing upgraded twice");
}

/// A release that no longer upgrades a version refuses it and changes nothing. As its error says,
/// the node starts without the other databases, and `-reindex` rebuilds the chainstate too.
#[test]
fn a_release_too_new_for_the_directory_refuses_it() {
    let (home, datadir, before) = old_datadir();
    let net = datadir.join("regtest");
    refused(home.path(), &datadir, 3, "upgrades from version 2 on");
    let same = start(home.path(), &datadir, 0);
    assert_eq!(replies(&same), before);
    same.stop();

    for db in DATABASES.iter().filter(|db| **db != "chainstate") {
        std::fs::remove_dir_all(net.join(db)).unwrap();
    }
    let without = start(home.path(), &datadir, 0);
    assert_eq!(replies(&without), before);
    without.stop();

    for db in DATABASES {
        std::fs::remove_dir_all(net.join(db)).unwrap();
    }
    let (node, port) = start_on_free_port(&datadir, free_port, |port| {
        let mut cmd = node(home.path(), &datadir, port, 3);
        cmd.arg("-reindex");
        cmd
    });
    let rebuilt = RpcNode {
        node,
        port,
        datadir: datadir.clone(),
    };
    let deadline = std::time::Instant::now() + PATIENCE;
    while rebuilt.call("getblockcount", "[]").result() != "110" {
        assert!(std::time::Instant::now() < deadline, "the reindex did not reach the tip");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(replies(&rebuilt), before);
    rebuilt.stop();
}

/// An upgrade killed before any of its commits is refused by the old release and finished by the
/// new one's next start.
#[test]
fn a_killed_upgrade_continues() {
    let (home, datadir, before) = old_datadir();
    let mut kills = 0;
    for commit in (1..).step_by(17) {
        let case = home.path().join(format!("killed{commit}"));
        copy(&datadir, &case);
        let mut cmd = node(home.path(), &case, free_port(), 2);
        cmd.env("RDASHD_TEST_UPGRADE_KILL", commit.to_string());
        let mut child = cmd.stdout(std::process::Stdio::null()).spawn().unwrap();
        let log = case.join("regtest").join("debug.log");
        let deadline = std::time::Instant::now() + PATIENCE;
        let killed = loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert_eq!(status.signal(), Some(libc::SIGKILL), "{status}");
                break true;
            }
            let done = std::fs::read_to_string(&log).unwrap_or_default();
            if done.matches(" database from format version 1 to 3 in ").count() == DATABASES.len() {
                child.kill().unwrap();
                child.wait().unwrap();
                break false;
            }
            assert!(std::time::Instant::now() < deadline, "commit {commit}: no end");
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        if !killed {
            break;
        }
        kills += 1;
        refused(home.path(), &case, 0, NEWER);
        let newer = start(home.path(), &case, 2);
        assert_eq!(replies(&newer), before, "commit {commit}");
        newer.stop();
        std::fs::remove_dir_all(&case).unwrap();
    }
    assert!(kills >= 5, "{kills} kills: the upgrade has fewer commits than expected");
}
