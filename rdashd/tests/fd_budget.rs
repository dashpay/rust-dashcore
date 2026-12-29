//! The descriptor budget under a low `RLIMIT_NOFILE`: Core's `-maxconnections` sizing with the
//! databases' floors, and the live-copy profile's forced flushes, which add level-0 table files
//! that no compaction merges.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use common::*;

/// `cmd` with its soft and hard `RLIMIT_NOFILE` at `limit`.
fn with_nofile(mut cmd: Command, limit: libc::rlim_t) -> Command {
    // SAFETY: the closure runs in the forked child before exec and calls only setrlimit, which is
    // async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            let lim = libc::rlimit {
                rlim_cur: limit,
                rlim_max: limit,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd
}

/// rdashd on regtest in `datadir` under `limit`, with `extra`, started and serving RPC.
fn start_limited(home: &Path, datadir: &Path, limit: libc::rlim_t, extra: &[&str]) -> RpcNode {
    let (node, port) = start_on_free_port(datadir, free_port, |port| {
        let rpcport = format!("-rpcport={port}");
        let args = [&["-printtoconsole=0", rpcport.as_str()], extra].concat();
        with_nofile(regtest(home, datadir, &args), limit)
    });
    RpcNode {
        node,
        port,
        datadir: datadir.to_owned(),
    }
}

/// The values of the "RocksDB using max_open_files=" lines in `log`.
fn max_open_files(log: &str) -> Vec<u32> {
    log.lines()
        .filter_map(|l| l.split("RocksDB using max_open_files=").nth(1))
        .map(|rest| rest.split(' ').next().unwrap().parse().unwrap())
        .collect()
}

/// At a limit of 300 a plain node (the chainstate, isdb, quorumdb, recsigdb and txindex) keeps
/// 79 descriptors for its databases' floors: 300 - 1 - 159 - 79 = 61 connections, with Core's
/// warning; each database opens with RocksDB's floor of 20.
#[test]
fn a_low_limit_gives_connections_to_the_database_floors() {
    let (home, datadir) = home_and_datadir();
    let node = start_limited(home.path(), &datadir, 300, &["-debug=leveldb"]);
    let log = read(&debug_log(&datadir));
    assert!(
        log.contains("Using at most 61 automatic connections (300 file descriptors available)"),
        "{log}"
    );
    assert!(
        log.contains("Reducing -maxconnections from 125 to 61, because of system limitations."),
        "{log}"
    );
    assert_eq!(max_open_files(&log), [20; 5], "{log}");
    node.stop();
}

/// Under Core's minimum plus the floors (229 for a plain node), init fails with Core's text.
#[test]
fn under_the_database_floors_init_fails() {
    let (home, datadir) = home_and_datadir();
    let out = output(with_nofile(regtest(home.path(), &datadir, &["-printtoconsole=0"]), 228));
    assert_ne!(out.status.code(), Some(0));
    assert!(stderr(&out).contains("Not enough file descriptors available."), "{}", stderr(&out));
}

/// Each `gettxoutsetinfo` is a forced flush, and on the live-copy profile each adds level-0
/// table files that stay, and its scan opens them: without a bound, 4 more descriptors a round.
/// At a limit of 512 the chainstate keeps at most its share open (152 table files: 158 rounded
/// down to its 8 shards), so the node outlives far more table files than the limit allows open.
#[test]
fn forced_flushes_under_a_low_limit_stay_within_it() {
    const LIMIT: usize = 512;
    let (home, datadir) = home_and_datadir();
    let node = start_limited(home.path(), &datadir, LIMIT as libc::rlim_t, &["-debug=leveldb"]);
    let fd_dir = format!("/proc/{}/fd", node.node.id());
    let chainstate = net(&datadir).join("chainstate").canonicalize().unwrap();
    let mut most = 0;
    for round in 0..150 {
        let mined = node.call("generatetodescriptor", r#"[1, "raw(51)"]"#);
        assert_eq!(mined.status, 200, "round {round}: {}", mined.body);
        let stats = node.call("gettxoutsetinfo", "[]");
        assert_eq!(stats.status, 200, "round {round}: {}", stats.body);
        let tables = std::fs::read_dir(&fd_dir)
            .unwrap()
            .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
            .filter(|t| t.starts_with(&chainstate) && t.extension().is_some_and(|x| x == "sst"))
            .count();
        most = most.max(tables);
    }
    assert!((1..=152).contains(&most), "{most} chainstate table files open between RPCs");
    let tables = std::fs::read_dir(net(&datadir).join("chainstate"))
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".sst"))
        .count();
    let log = read(&debug_log(&datadir));
    assert_eq!(max_open_files(&log)[0], 162, "{log}");
    assert!(tables > 162, "{tables} table files");
    node.stop();
}
