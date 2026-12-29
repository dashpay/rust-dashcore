//! CH6b's `-importmode=fast` stopped in the transcoding of the source's databases
//! (`RDASHD_TEST_HOOK=datadir-import`) or refused by it, from sources the pinned dashd stopped:
//! each start after it begins the transcoding again and ends as one that was not stopped.
#![cfg(target_os = "linux")]

mod common;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use common::datadir_import::*;
use common::*;
use dashd_chainstate::chain::RecordingAbort;
use dashd_chainstate::import::compare::exact;
use dashd_chainstate::store::{CHAINSTATE_SCHEMA, GlobalFailStop, GuardedEngine, Meta};
use dashd_store::{RocksConfig, RocksEngine};
use serde_json::{Value, json};

const PLACED: Option<u8> = Some(3);

fn open(datadir: &Path) -> GuardedEngine<RocksEngine> {
    let path = net(datadir).join("chainstate");
    let (engine, _) =
        RocksEngine::open(&path, &CHAINSTATE_SCHEMA, &RocksConfig::default()).unwrap();
    GuardedEngine::new(engine, GlobalFailStop::default(), Arc::new(RecordingAbort::default()))
}

/// A start of the fast import of `source` into `dest` at the hook `point`, until it exits, or
/// until it logs `until` and gets SIGTERM: its exit status and its stderr.
fn started(
    source: &ReportedSource,
    fx: &Fixture,
    dest: &Path,
    file: &Path,
    point: Option<&str>,
    until: Option<&str>,
) -> (Option<i32>, String) {
    let mut args = vec!["-printtoconsole=0".to_owned()];
    args.extend(fx.our_args());
    args.push(format!("-importcoredatadir={}", source.base.display()));
    args.extend(ReportedSource::options(file));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut cmd = regtest_on(Path::new(RDASHD), source.home.path(), dest, &args);
    if let Some(point) = point {
        cmd.env("RDASHD_TEST_HOOK", "datadir-import").env("RDASHD_TEST_HOOK_POINT", point);
    }
    let log = debug_log(dest);
    let mut running = Running::spawn(cmd, log.clone());
    wait_until_within("the start exits or logs its line", IMPORT_PATIENCE, || {
        running.exited() || until.is_some_and(|until| read(&log).contains(until))
    });
    let out = match running.exited() {
        true => running.wait(),
        false => running.stop(libc::SIGTERM),
    };
    (out.status.code(), stderr(&out))
}

fn destination(source: &ReportedSource, name: &str) -> PathBuf {
    let dest = source.home.path().join(name);
    private_dir(&dest);
    dest
}

/// The whole store of a completed import is that of `whole`, one that was not stopped.
fn assert_whole(dest: &Path, whole: &Path, case: &str) {
    let (ours, want) = (open(dest), open(whole));
    assert_eq!(Meta::read(&ours).unwrap(), Meta::read(&want).unwrap(), "{case}");
    let names: Vec<_> =
        CHAINSTATE_SCHEMA.cfs.iter().map(|cf| cf.name).filter(|name| *name != "meta").collect();
    let diff = exact(&ours, &want, &names).unwrap();
    assert!(diff.is_equal() && diff.compared > 0, "{case}: {diff:#?}");
}

/// A kill in each part of the transcoding, one after another on one destination, and one between
/// the chainstate's commit and the journal's record of it. The source is gone after the first.
/// The last start also moves the state files that a cut right after `Placed` left staged, before
/// the network reads them.
#[test]
fn a_killed_transcoding_begins_again() {
    let fx = mnehf();
    let source = reported_source(fx, "kills");
    let whole = source.fast(fx);
    let dest = destination(&source, "killed");
    // The source has 257 blocks. A row further on is each time of a later part: the block index,
    // the evo rows, and those a killed start left are more than the next one has written.
    for point in ["kill-in-transcode:900", "kill-in-transcode:200", "kill-in-transcode:1"] {
        let (status, err) = started(&source, fx, &dest, &source.file, Some(point), None);
        assert_eq!(status, Some(3), "{point}: {err}");
        assert_eq!(journal_phase(&dest), PLACED, "{point}");
        let meta = Meta::read(&open(&dest)).unwrap();
        assert!(meta.tip.is_none() && meta.wiping_tree, "{point}: {meta:?}");
        if source.base.exists() {
            std::fs::rename(&source.base, source.home.path().join("away")).unwrap();
        }
    }
    let (status, err) = started(&source, fx, &dest, &source.file, Some("kill-before-armed"), None);
    assert_eq!(status, Some(3), "{err}");
    assert_eq!(journal_phase(&dest), PLACED);
    let tip = Meta::read(&open(&dest)).unwrap().tip;
    assert_eq!(tip.map(|tip| tip.to_string()).as_deref(), Some(&*fx.tip), "the commit is whole");
    let transcoded = || read(&debug_log(&dest)).matches("transcoded the chainstate").count();
    assert_eq!(transcoded(), 1);

    let staged = net(&dest).join("import-staging/state-files");
    private_dir(&staged);
    let bans = json!({"banned_nets": [{
        "version": 1, "ban_created": 0, "banned_until": 4_102_444_800_u64, "address": "198.51.100.7/32",
    }]});
    std::fs::write(staged.join("banlist.json"), serde_json::to_vec(&bans).unwrap()).unwrap();

    let options = ReportedSource::options(&source.file);
    let options: Vec<&str> = options.iter().map(String::as_str).collect();
    let node = import(source.home.path(), &dest, &source.base, fx, &options, &[]);
    assert_eq!(call(&node, "listbanned", "[]")[0]["address"], "198.51.100.7/32");
    assert!(!staged.exists());
    stop(node);
    assert_eq!(transcoded(), 1, "a whole chainstate is not made again");
    assert_whole(&dest, &whole, "after the kills");
}

/// A shutdown in the transcoding ends the start as one during Core's own loading does, with no
/// error and no question, only the notice of what an import takes over; the import is still to be
/// done, so a start without its options is refused.
// Core: init.cpp:2137-2140 at v24.0.7
#[test]
fn a_shutdown_in_the_transcoding_leaves_it_to_the_next_start() {
    let fx = mnehf();
    let source = reported_source(fx, "shutdown");
    let whole = source.fast(fx);
    let dest = destination(&source, "stopped");
    let line = "test-hooks: datadir import waits at a row";
    let (status, err) =
        started(&source, fx, &dest, &source.file, Some("hold-in-transcode:300"), Some(line));
    assert_eq!(status, Some(1), "{err}");
    let notice = "Import only a directory of your own.\n";
    assert!(err.lines().count() == 1 && err.ends_with(notice), "{err}");
    assert!(read(&debug_log(&dest)).contains("Shutdown requested. Exiting."));
    assert_eq!(journal_phase(&dest), PLACED);

    let args: Vec<_> = fx.our_args();
    let args: Vec<&str> =
        ["-printtoconsole=0"].into_iter().chain(args.iter().map(String::as_str)).collect();
    let flagless = regtest_on(Path::new(RDASHD), source.home.path(), &dest, &args);
    let flagless = Running::spawn(flagless, debug_log(&dest)).wait();
    assert_eq!(flagless.status.code(), Some(1));
    assert!(stderr(&flagless).contains("-importcoredatadir="), "{}", stderr(&flagless));

    let options = ReportedSource::options(&source.file);
    let options: Vec<&str> = options.iter().map(String::as_str).collect();
    stop(import(source.home.path(), &dest, &source.base, fx, &options, &[]));
    assert_whole(&dest, &whole, "after the shutdown");
}

/// A report of another block refuses before anything is staged. One whose totals the coins do not
/// have refuses each start after the transcoding, with the way out: the block files' reindex.
#[test]
fn a_refused_transcoding_names_the_reindex_that_replaces_it() {
    let fx = stale_forks();
    let source = reported_source(fx, "refused");
    let good: Value = serde_json::from_slice(&source.report).unwrap();
    let write = |name: &str, report: &Value| {
        let file = source.home.path().join(name);
        std::fs::write(&file, serde_json::to_vec(report).unwrap()).unwrap();
        file
    };
    let dest = destination(&source, "dest");
    // Neither waits for a writer or is read whole.
    let (fifo, long) = (source.home.path().join("fifo"), source.home.path().join("long"));
    assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    File::create(&long).unwrap().set_len((64 << 20) + 1).unwrap();
    for (file, needle) in
        [(&fifo, "not a regular file"), (&long, "exceeds the 67108864-byte limit")]
    {
        let (status, err) = started(&source, fx, &dest, file, None, None);
        assert_eq!(status, Some(1), "{err}");
        assert!(err.contains(&file.display().to_string()) && err.contains(needle), "{err}");
    }
    let mut early = good.clone();
    early["gettxoutsetinfo"]["bestblock"] = json!(fx.hash_at(5));
    early["getblockchaininfo"]["bestblockhash"] = json!(fx.hash_at(5));
    let (status, err) = started(&source, fx, &dest, &write("early.json", &early), None, None);
    assert_eq!(status, Some(1), "{err}");
    assert!(err.contains("collect the report again"), "{err}");
    assert!(!net(&dest).join("import-staging/blocks").exists());
    assert!(!net(&dest).join("blocks/blk00000.dat").exists());

    let mut coins = good.clone();
    let bogosize = &mut coins["gettxoutsetinfo"]["bogosize"];
    *bogosize = json!(bogosize.as_u64().unwrap() + 1);
    let coins = write("coins.json", &coins);
    for start in ["first", "second"] {
        let (status, err) = started(&source, fx, &dest, &coins, None, None);
        assert_eq!(status, Some(1), "{start}: {err}");
        assert!(err.contains("differ from the source report in bogosize"), "{start}: {err}");
        assert!(err.contains("start once with -reindex"), "{start}: {err}");
        assert_eq!(journal_phase(&dest), PLACED, "{start}");
    }

    std::fs::remove_dir_all(net(&dest).join("import-staging")).unwrap();
    let reindex = ["-reindex", "-checkblockindex=0"].map(str::to_owned);
    let args = [fx.our_args(), reindex.to_vec()].concat();
    let node = launch(Path::new(RDASHD), source.home.path(), &dest, &args, &[]);
    wait_until_within("the reindex reaches the source's tip", IMPORT_PATIENCE, || {
        best(&node) == fx.tip
    });
    let differs = json_diff(&tip_state(&node), &fx.state);
    assert!(differs.is_empty(), "{differs:#?}");
    stop(node);
}
