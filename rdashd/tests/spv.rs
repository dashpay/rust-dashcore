//! `rdashd -spv` against the pinned dashd (SB18 S2b): sync, a reorg, no peers, the data directory
//! and the threads; and its refusals of options, `-connect` names and wallets.
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use common::spv::*;
use common::*;
use dash_spv::Network;
use dash_spv::chain::CheckpointManager;
use serde_json::json;

/// The names in the network's data directory.
fn names(datadir: &Path) -> BTreeSet<String> {
    let entries = std::fs::read_dir(net(datadir)).unwrap();
    entries.map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
}

/// The client syncs from `-connect`, stores its chain in `spv/` alone, starts again from it, and
/// follows a reorg its peer makes.
#[test]
fn syncs_restarts_and_follows_a_reorg() {
    let home = RetainedHome::new("spv-sync-");
    let datadir = home.path().join("spv");
    private_dir(&datadir);
    let mut server = filter_server(&home, 120);
    let connect = connect(&server);
    let log = debug_log(&datadir);

    let node = spawn_until_loaded(spv(home.path(), &datadir, &[&connect]), log.clone());
    wait_synced(&log, 0, 120);
    let peers = server.peers();
    assert_eq!(peers.len(), 1, "one connection");
    let agent = peers[0].write();
    assert!(agent.contains("/rdashd:"), "{agent}");
    assert!(!net(&datadir).join("blocks").exists());
    node.stop_ok(libc::SIGTERM);

    let text = read(&log);
    let line = format!(
        "SPV mode: store {}, wallets 0, peers 1 from -connect\n",
        net(&datadir).join("spv").display()
    );
    assert!(text.contains(&line), "{text}");
    assert!(!text.contains("SPV client stopped"), "{text}");
    assert!(text.trim_end().ends_with("Shutdown: done"), "{text}");
    // `wallets` comes with every new data directory, as Core's.
    let left = [".lock", "debug.log", "settings.json", "spv", "wallets"].map(str::to_owned);
    assert_eq!(names(&datadir), BTreeSet::from(left));
    assert_eq!(std::fs::read_dir(net(&datadir).join("wallets")).unwrap().count(), 0);

    // The second run starts at the stored tip and follows the peer's chain above a fork at 117.
    let from = end(&log);
    let node = spawn_until_loaded(spv(home.path(), &datadir, &[&connect]), log.clone());
    wait_synced(&log, from, 120);
    reorg(&server, 118);
    let followed = "ChainReorganized(fork=117, disconnected=3, connected=";
    wait_until(followed, || read(&log)[from..].contains(followed));
    wait_synced(&log, from, 122);
    node.stop_ok(libc::SIGTERM);
    let text = read(&log)[from..].to_owned();
    assert!(!text.contains("SPV client stopped"), "{text}");
    server.stop();
}

/// `-connect=0` and `-maxconnections=0` leave the client up with no peer, over a store that stays
/// at genesis.
#[test]
fn no_peers_leaves_the_client_idle() {
    for none in ["-connect=0", "-maxconnections=0"] {
        let (home, datadir) = home_and_datadir();
        let log = debug_log(&datadir);
        let node = spawn_until_loaded(spv(home.path(), &datadir, &[none]), log.clone());
        // Long enough for two liveness ticks and a dial round.
        std::thread::sleep(std::time::Duration::from_secs(5));
        node.stop_ok(libc::SIGTERM);
        let text = read(&log);
        assert!(text.contains(", wallets 0, peers none\n"), "{none}: {text}");
        for event in ["PeerConnected", "SPV client stopped", "BlockHeadersStored(tip=1"] {
            assert!(!text.contains(event), "{none}: {event}: {text}");
        }
    }
}

/// Every thread of a syncing node: the fixed ones, two SPV workers and at most two blocking
/// threads. `RDASHD_PROD_BIN` names a production binary to run by hand instead of the
/// test build's, whose features differ.
#[cfg(target_os = "linux")]
#[test]
fn threads_stay_within_the_bound() {
    const FIXED: [&str; 7] = [
        "d-scheduler",
        "d-wallet-timer",
        "http",
        "httpworker.0",
        "httpworker.1",
        "rdashd",
        "signals",
    ];
    let home = RetainedHome::new("spv-threads-");
    let datadir = home.path().join("spv");
    private_dir(&datadir);
    let mut server = filter_server(&home, 120);
    let log = debug_log(&datadir);
    let connect = connect(&server);
    let flags = ["-spv", "-debug=net", "-printtoconsole=0", "-rpcthreads=2", &connect];
    let binary = std::env::var("RDASHD_PROD_BIN").unwrap_or_else(|_| RDASHD.to_owned());
    let cmd = regtest_on(Path::new(&binary), home.path(), &datadir, &flags);
    let node = spawn_until_loaded(cmd, log.clone());

    let tasks = format!("/proc/{}/task", node.id());
    let (mut reorged, mut most) = (false, Vec::new());
    wait_until("the reorg's sync", || {
        let mut threads: Vec<String> = std::fs::read_dir(&tasks)
            .unwrap()
            .filter_map(|t| std::fs::read_to_string(t.unwrap().path().join("comm")).ok())
            .map(|name| name.trim_end().to_owned())
            .collect();
        if threads.len() > most.len() {
            threads.sort();
            most = threads;
        }
        let text = read(&log);
        if !reorged && text.contains("FiltersSyncComplete(tip=120)") {
            reorg(&server, 118);
            reorged = true;
        }
        text.contains("FiltersSyncComplete(tip=122)")
    });
    let (spv, fixed): (Vec<&str>, Vec<&str>) =
        most.iter().map(String::as_str).partition(|name| *name == "spv");
    assert!((3..=4).contains(&spv.len()), "{most:?}");
    assert_eq!(fixed, FIXED, "{most:?}");
    node.stop_ok(libc::SIGTERM);
    server.stop();
}

/// A run `-spv` refuses, and its error.
fn refusal(home: &Path, datadir: &Path, extra: &[&str]) -> String {
    let out = output(spv(home, datadir, extra));
    let text = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{extra:?}: {text}");
    text
}

/// A refused option ends the process with one line, before anything of either mode is in the data
/// directory. The first two show that the refusal comes before Core's own check of an option.
#[test]
fn refused_options_leave_nothing_behind() {
    let (home, datadir) = home_and_datadir();
    let no_undo = "an SPV node keeps no blocks or undo data.";
    let no_blocks = "an SPV node keeps no blocks or chainstate.";
    let not_yet = "the SPV client does not honour it yet.";
    let cases: [(&[&str], &str, &str); 7] = [
        (&["-txindex=1", "-peertimeout=0"], "-txindex", no_undo),
        (&["-prune=1", "-peertimeout=0"], "-prune", no_blocks),
        (&["-txindex=1"], "-txindex", no_undo),
        (&["-prune=1"], "-prune", no_blocks),
        (&["-listen=1"], "-listen", "an SPV node takes no inbound connections."),
        (&["-proxy=127.0.0.1:9050"], "-proxy", not_yet),
        (&["-reindex"], "-reindex", no_blocks),
    ];
    for (extra, option, why) in cases {
        let text = refusal(home.path(), &datadir, extra);
        assert_eq!(text, format!("Error: {option} cannot be used with -spv: {why}\n"));
    }
    let masternode = "-masternodeblsprivkey cannot be used with -spv: a masternode must run a full \
        node.";
    let governance = "-disablegovernance=0 cannot be used with -spv: governance needs a full node.";
    for (extra, line) in
        [("-masternodeblsprivkey=00", masternode), ("-disablegovernance=0", governance)]
    {
        let out = output(idle_testnet(home.path(), &datadir, &[extra]));
        assert_eq!(stderr(&out), format!("Error: {line}\n"));
        assert_eq!(out.status.code(), Some(1), "{extra}");
    }
    // Without `-connect`, so not through `idle_testnet`.
    let args = ["-testnet", &datadir_arg(&datadir), "-spv", "-dnsseed=0"];
    let seeds = "without -connect the SPV client always uses the built-in and DNS seeds.";
    let out = run(home.path(), &args);
    assert_eq!(stderr(&out), format!("Error: -dnsseed=0 cannot be used with -spv: {seeds}\n"));
    assert_eq!(out.status.code(), Some(1));

    let left: Vec<_> = tree(&datadir).into_keys().collect();
    let made = |name: &str| left.iter().any(|path| path.ends_with(name));
    assert!(!["spv", "spv.lock", "blocks", "chainstate"].into_iter().any(made), "{left:?}");
}

#[test]
fn refuses_a_connect_name_it_cannot_reach() {
    let (home, datadir) = home_and_datadir();
    for name in [
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion",
        "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p:0",
    ] {
        for dns in ["-dns=1", "-dns=0"] {
            let text = refusal(home.path(), &datadir, &[dns, &format!("-connect={name}")]);
            let why = "the SPV client has no proxy for .onion and I2P names";
            let expected = format!("Error: Cannot connect to -connect address: {name} ({why})\n");
            assert_eq!(text, expected, "{dns}");
        }
    }
    let text = refusal(home.path(), &datadir, &["-connect=nope.invalid"]);
    assert_eq!(text, "Error: Cannot resolve -connect address: nope.invalid\n");
    assert!(read(&debug_log(&datadir)).trim_end().ends_with("Shutdown: done"));
    assert!(!net(&datadir).join("blocks").exists());
}

/// A testnet store starts at the newest checkpoint when there is no wallet. An older wallet is taken
/// from then on, wherever it comes from. Without a peer the store keeps its start and the wallet
/// waits; a store that is made with the old wallet there starts early enough for it.
#[test]
fn a_wallet_older_than_the_store_is_taken() {
    let (home, datadir) = home_and_datadir();
    let (dir, args) = (datadir.join("testnet3"), ["-wallet=old"]);
    let file = old_wallet(home.path(), &datadir);
    let start = |node: &Testnet| {
        let info = node.ok("getblockchaininfo", "[]");
        u32::try_from(info["blocks"].as_u64().unwrap()).unwrap()
    };
    let node = Testnet::start(idle_testnet, home.path(), &datadir, &args);
    let early = start(&node);
    node.stop();
    std::fs::remove_dir_all(dir.join("spv")).unwrap();
    let node = Testnet::start(idle_testnet, home.path(), &datadir, &[]);
    let late = start(&node);
    node.stop();
    let mut checkpoints = CheckpointManager::for_network(Network::Testnet).checkpoints();
    assert!(checkpoints.any(|c| c.height() == late) && early < late, "{early} {late}");

    let waits = |node: &Testnet| {
        let info = node.ok("getwalletinfo", "[]");
        assert!(info["scanning"].is_object(), "{info}");
        assert_eq!(start(node), late);
    };
    let node = Testnet::start(idle_testnet, home.path(), &datadir, &args);
    assert_eq!(node.ok("listwallets", "[]"), json!(["old"]));
    waits(&node);
    node.stop();

    let backup = home.path().join("backup.dat");
    std::fs::rename(&file, &backup).unwrap();
    let node = Testnet::start(idle_testnet, home.path(), &datadir, &[]);
    let restored = node.ok("restorewallet", &format!(r#"["old", "{}"]"#, backup.display()));
    assert_eq!(restored, json!({"name": "old"}));
    waits(&node);
    node.ok("unloadwallet", r#"["old"]"#);
    node.ok("loadwallet", r#"["old"]"#);
    waits(&node);
    node.ok("unloadwallet", r#"["old"]"#);

    node.ok("createwallet", r#"["new", true, true, "", false, true, true]"#);
    assert_eq!(node.ok("getwalletinfo", "[]")["scanning"], json!(false));
    let import =
        |time: &str| node.ok("importdescriptors", &format!("[[{}]]", watched(&node, time)));
    let new = import("2000000000");
    assert_eq!(new[0]["success"], json!(true), "{new}");
    let old = import("1");
    assert_eq!(old[0]["success"], json!(true), "{old}");
    waits(&node);
    let pruned = "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your \
        pruned height.";
    assert_eq!(node.err("rescanblockchain", "[1]"), (-1, pruned.to_owned()));
    node.stop();

    let node = Testnet::start(idle_testnet, home.path(), &datadir, &[]);
    assert_eq!(node.ok("listwallets", "[]"), json!(["new"]));
    waits(&node);
    node.stop();
    let node = Testnet::start(full_testnet, home.path(), &datadir, &[]);
    assert_eq!(node.ok("listwallets", "[]"), json!(["new"]), "a full node takes it too");
    node.stop();
}

#[test]
fn help_lists_spv() {
    let home = tempfile::tempdir().unwrap();
    let help = stdout(&run(home.path(), &["-help"]));
    assert!(help.contains("\n  -spv\n"), "{help}");
}
