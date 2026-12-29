//! `-importcoredatadir` against the pinned dashd v24 (CH6a-4): rdashd imports a stopped dashd
//! regtest source and reaches its tip state; the source's manifest holds through the import, the
//! destination's later writes and the source's own restarts; dashd's `-reindex` of a copy gives
//! the same branch history; refusals, kills and a held connect end to end. The sources are built
//! once per test process from the pinned dashd (`common::datadir_import`), and the evo source is
//! the checked-in `data/ch6a4-mnehf`.
//!
//! rdashd gets each source's consensus arguments but neither `-fastprune` nor `-tinyblk`, which
//! size block files and their preallocation, nor `-persistmempool` (the capture's
//! dashd-only setting): none changes consensus.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::datadir_import::*;
use common::net::NODE_ADDRESSES;
use common::*;
use serde_json::{Value, json};

const HELD: &str = "test-hooks: datadir import held at block";
const INCOMPLETE: &str = "Core datadir import: incomplete (shutdown requested)";
const NO_REFLINK: (&str, &str) = ("RDASHD_TEST_NO_REFLINK", "1");
const HARDLINK: &str = "-importplacement=hardlink";
const XFS_MAGIC: i64 = 0x5846_5342;

/// A test's home with an empty destination in it.
fn home(case: &str) -> (RetainedHome, PathBuf) {
    let home = RetainedHome::new(&format!("ch6a4-{case}-"));
    let dest = home.path().join("dest");
    private_dir(&dest);
    (home, dest)
}

fn on_xfs(dir: &Path) -> bool {
    let path = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: statfs into a zeroed struct for a NUL-terminated path.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::statfs(path.as_ptr(), &mut fs) }, 0);
    fs.f_type as i64 == XFS_MAGIC
}

/// The placement a reflink-default import must report here: `reflink` where FICLONE works (XFS
/// must), else `copy`.
fn default_method(home: &Path) -> &'static str {
    let reflinks = reflinks(home);
    assert!(reflinks || !on_xfs(home), "FICLONE on XFS");
    if reflinks {
        "reflink"
    } else {
        "copy"
    }
}

/// The import's tip state, report and per-file methods (steps 2 and 3).
fn assert_imported(node: &RpcNode, dest: &Path, fx: &Fixture, relation: &str) -> Value {
    let state = tip_state(node);
    assert!(
        json_diff(&state, &fx.state).is_empty(),
        "fixture tip state: {:?}",
        json_diff(&state, &fx.state)
    );
    let report = report(dest);
    assert_eq!(report["status"], "complete", "import report");
    assert_eq!(report["relation"], relation, "import report relation");
    let b = &fx.best_block;
    let internal: String = (0..b.len() / 2).rev().map(|i| &b[2 * i..2 * i + 2]).collect();
    assert_eq!(report["source_best_block"], json!(internal), "import report best block");
    report
}

/// Every file `method`, per file and in `by_method`.
fn assert_all(report: &Value, method: &str) {
    let methods = methods(report);
    assert!(!methods.is_empty(), "import report files");
    assert!(methods.values().all(|m| m == method), "import methods {methods:?}");
    let by = report["by_method"].as_object().unwrap();
    assert_eq!(by.keys().collect::<Vec<_>>(), [method], "import by_method {by:?}");
    assert_eq!(by[method]["files"], json!(methods.len()), "import by_method {by:?}");
}

/// Hardlink placement with FICLONE off: files below `'l'` linked, the rest copied, and at least
/// one of each.
fn assert_linked_below_last(report: &Value) -> u32 {
    let last = report["source_last_file"].as_u64().expect("source_last_file") as u32;
    let methods = methods(report);
    for (n, method) in &methods {
        let want = if *n < last {
            "hardlink"
        } else {
            "copy"
        };
        assert_eq!(method, want, "import method of file {n} ('l' {last})");
    }
    let by = report["by_method"].as_object().unwrap();
    assert!(by["hardlink"]["files"].as_u64().unwrap() >= 1, "import by_method {by:?}");
    assert!(by["copy"]["files"].as_u64().unwrap() >= 1, "import by_method {by:?}");
    last
}

/// The tips sorted, so equal sets compare equal.
fn sorted(tips: &Value) -> Vec<Value> {
    let mut tips = tips.as_array().unwrap().clone();
    tips.sort_by_key(|t| (t["height"].as_u64(), t["hash"].as_str().map(str::to_owned)));
    tips
}

/// A process run to its exit, failing after [`PATIENCE`].
fn exit_of(cmd: std::process::Command, log: PathBuf) -> std::process::Output {
    let mut running = Running::spawn(cmd, log);
    let end = Instant::now() + PATIENCE;
    while !running.exited() {
        assert!(Instant::now() < end, "the process exits");
        std::thread::sleep(Duration::from_millis(20));
    }
    running.wait()
}

/// `args` after `-printtoconsole=0`.
fn quiet(args: &[String]) -> Vec<&str> {
    ["-printtoconsole=0"].into_iter().chain(args.iter().map(String::as_str)).collect()
}

/// A start with the import that refuses: its stderr. The destination holds no import.
fn refused(home: &Path, dest: &Path, args: &[String]) -> String {
    let args = quiet(args);
    let out = exit_of(regtest_on(Path::new(RDASHD), home, dest, &args), debug_log(dest));
    assert_eq!(out.status.code(), Some(1), "refusal exit: {}", stderr(&out));
    assert_no_import(dest);
    stderr(&out)
}

fn assert_no_import(dest: &Path) {
    let net = net(dest);
    for dir in ["blocks", "import-staging", "chainstate", "store"] {
        let entries = std::fs::read_dir(net.join(dir)).map_or(0, |d| d.count());
        assert_eq!(entries, 0, "destination untouched: {dir}");
    }
    assert!(!net.join("import-report.json").exists(), "destination untouched: report");
}

fn import_args(fx: &Fixture, base: &Path, extra: &[&str]) -> Vec<String> {
    let mut args = fx.our_args();
    args.push(format!("-importcoredatadir={}", base.display()));
    args.extend(extra.iter().map(|a| (*a).to_owned()));
    args
}

/// A start with the import and `env` until it exits or logs `until`, then SIGTERM: its exit
/// status and log.
fn hooked(
    home: &Path,
    dest: &Path,
    base: &Path,
    fx: &Fixture,
    extra: &[&str],
    env: &[(&str, &str)],
    until: Option<&str>,
) -> (Option<i32>, String) {
    let args = import_args(fx, base, extra);
    let args = quiet(&args);
    let mut cmd = regtest_on(Path::new(RDASHD), home, dest, &args);
    cmd.envs(env.iter().copied());
    let log = debug_log(dest);
    let mut running = Running::spawn(cmd, log.clone());
    let end = Instant::now() + PATIENCE;
    loop {
        if running.exited() {
            return (running.wait().status.code(), read(&log));
        }
        if until.is_some_and(|until| read(&log).contains(until)) {
            return (running.stop(libc::SIGTERM).status.code(), read(&log));
        }
        assert!(Instant::now() < end, "the hooked start ends: {}", read(&log));
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The SHA-256 of each destination block file.
fn dest_hashes(dest: &Path) -> Vec<(u32, String)> {
    blk_files(&net(dest)).into_iter().map(|(n, p)| (n, sha256_hex(&p))).collect()
}

/// Every recorded block reads back as recorded, or its read fails: never a wrong block. The
/// count of failed reads.
fn assert_reads(node: &RpcNode, fx: &Fixture) -> usize {
    let mut failed = 0;
    for (hash, raw) in &fx.blocks {
        match try_call(node, "getblock", &format!("[\"{hash}\",0]")) {
            Ok(got) => assert_eq!(got.as_str(), Some(raw.as_str()), "destination block {hash}"),
            Err(_) => failed += 1,
        }
    }
    failed
}

/// Restarts dashd on the source (with `-reindex` if asked), mines 2 and stops it (step 5).
fn source_run(home: &Path, base: &Path, fx: &Fixture, reindex: bool) {
    let mut args = fx.core_args();
    if reindex {
        args.push("-reindex".to_owned());
    }
    let core = core(home, base, &args);
    wait_until("the source reaches its tip", || best(&core) == fx.tip);
    generate(&core, 2, NODE_ADDRESSES[0]);
    stop(core);
}

/// Step 1-3 on (i), reflink by default.
#[test]
fn a_stale_fork_source_imports_to_its_tip_state() {
    let fx = stale_forks();
    let (home, dest) = home("i-reflink");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let node = import(home.path(), &dest, &src, fx, &[], &[]);
    let report = assert_imported(&node, &dest, fx, "equal");
    assert_all(&report, default_method(home.path()));
    assert_m0(&net(&src), &m0, &[&dest]);
    stop(node);
    assert_m0(&net(&src), &m0, &[&dest]);
}

/// US-IMP-07: the source's bans, addresses, sporks and onion key are the destination's from
/// its first start, and a corrupt file is reported and left behind.
#[test]
fn a_source_s_bans_peers_sporks_and_onion_key_carry_over() {
    let fx = stale_forks();
    let (home, dest) = home("i-state");
    let src = source_copy(fx, home.path());
    let source = core(home.path(), &src, &[fx.core_args(), vec![SPORK_KEY.to_owned()]].concat());
    let want = add_carried_state(&source);
    stop(source);
    let key = [b"ED25519-V3:", &[b'A'; 86][..], b"=="].concat();
    std::fs::write(net(&src).join("onion_v3_private_key"), &key).unwrap();
    std::fs::write(net(&src).join("fee_estimates.dat"), b"damaged").unwrap();
    let m0 = manifest(&net(&src));
    let files = |dir: &Path| {
        CORE_FLAT_FILES
            .iter()
            .chain(&["onion_v3_private_key"])
            .filter_map(|name| Some((*name, std::fs::read(net(dir).join(name)).ok()?)))
            .collect::<Vec<_>>()
    };
    let before = files(&src);

    let node = import(home.path(), &dest, &src, fx, &[], &[]);
    assert_eq!(carried_state(&node), want);
    let report = assert_imported(&node, &dest, fx, "equal");
    let row = |name: &str| {
        let rows = report["state_files"].as_array().unwrap();
        rows.iter().find(|r| r["file"] == name).unwrap_or_else(|| panic!("{name}: {rows:?}"))
    };
    assert_eq!(row("peers.dat")["addresses"], 8);
    assert_eq!(row("banlist.json")["bans"], 2);
    assert_eq!(row("sporks.dat")["sporks"], 2);
    assert_eq!(row("onion_v3_private_key")["status"], "carried");
    assert_eq!(row("fee_estimates.dat")["status"], "failed");
    let own = net(&dest).join("onion_v3_private_key");
    assert_eq!(std::fs::read(&own).unwrap(), key);
    assert_eq!(std::fs::metadata(&own).unwrap().permissions().mode() & 0o777, 0o600);
    stop(node);
    assert_eq!(files(&src), before, "the source's files");
    assert_m0(&net(&src), &m0, &[&dest]);
}

/// (iii): `'l'` below the last file and the best block below the tip; the reference is dashd's
/// `-reindex` of a copy.
#[test]
fn an_unclean_source_imports_past_its_best_block() {
    let fx = unclean_stop();
    let (home, dest) = home("iii-reflink");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let node = import(home.path(), &dest, &src, fx, &[], &[]);
    let report = assert_imported(&node, &dest, fx, "descendant");
    assert_all(&report, default_method(home.path()));
    let last = report["source_last_file"].as_u64().unwrap() as u32;
    assert!(last < *methods(&report).keys().last().unwrap(), "fixture (iii) 'l'");
    stop(node);
    assert_m0(&net(&src), &m0, &[&dest]);
}

#[test]
fn without_reflink_every_block_file_is_copied() {
    let fx = stale_forks();
    let (home, dest) = home("i-copy");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let node = import(home.path(), &dest, &src, fx, &[], &[NO_REFLINK]);
    let report = assert_imported(&node, &dest, fx, "equal");
    assert_all(&report, "copy");
    stop(node);
    assert_m0(&net(&src), &m0, &[&dest]);
}

fn hardlinked(fx: &Fixture, case: &str, relation: &str) -> u32 {
    let (home, dest) = home(case);
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let node = import(home.path(), &dest, &src, fx, &[HARDLINK], &[NO_REFLINK]);
    let report = assert_imported(&node, &dest, fx, relation);
    let last = assert_linked_below_last(&report);
    assert_m0(&net(&src), &m0, &[&dest]);
    stop(node);
    assert_m0(&net(&src), &m0, &[&dest]);
    assert!(assert_linked_unchanged(&net(&src), &m0, &report) >= 1, "linked source files");
    last
}

#[test]
fn hardlink_placement_links_below_the_last_file() {
    let i = stale_forks();
    let last = hardlinked(i, "i-hardlink", "equal");
    assert_eq!(last, *blk_files(&net(&i.base)).keys().last().unwrap(), "fixture (i) 'l'");
    let iii = unclean_stop();
    let last = hardlinked(iii, "iii-hardlink", "descendant");
    assert!(last < *blk_files(&net(&iii.base)).keys().last().unwrap(), "fixture (iii) 'l'");
}

/// Step 4: mine 3 on the destination, then a competing branch from a sibling dashd on a fresh
/// copy of the stopped source takes over 2 of them. Every submitblock follows the import's
/// report (DEC-1642). A clean stop once the competing branch is active and longer (DEC-1620),
/// then one restart.
fn mine_reorg_restart(home: &Path, dest: &Path, fx: &Fixture, node: RpcNode) -> RpcNode {
    let h = height(&node);
    let mined = generate(&node, 3, NODE_ADDRESSES[2]);
    let sibling_home = home.join("sibling");
    private_dir(&sibling_home);
    let sibling_base = source_copy(fx, &sibling_home);
    let sibling = core(&sibling_home, &sibling_base, &fx.core_args());
    submit(&sibling, &raw_block(&node, &mined[0]));
    assert_eq!(best(&sibling), mined[0], "sibling tip");
    let branch = generate(&sibling, 3, NODE_ADDRESSES[3]);
    for hash in &branch {
        submit(&node, &raw_block(&sibling, hash));
    }
    stop(sibling);
    assert_eq!(best(&node), branch[2], "destination tip state");
    assert_eq!(height(&node), h + 4, "destination tip state");
    let tips = chain_tips(&node);
    assert_eq!(
        tips.as_array().unwrap().iter().filter(|t| t["status"] == "active").count(),
        1,
        "destination branch history {tips:?}"
    );
    stop(node);
    let node = launch(Path::new(RDASHD), home, dest, &fx.our_args(), &[]);
    assert_eq!(best(&node), branch[2], "destination tip state after the restart");
    node
}

#[test]
fn a_reflinked_destination_mines_reorgs_and_restarts() {
    let fx = stale_forks();
    let (home, dest) = home("i-step4-reflink");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let node = import(home.path(), &dest, &src, fx, &[], &[]);
    assert_all(&assert_imported(&node, &dest, fx, "equal"), default_method(home.path()));
    let node = mine_reorg_restart(home.path(), &dest, fx, node);
    stop(node);
    assert_m0(&net(&src), &m0, &[&dest]);
}

/// Step 4 on hardlink placement: the source keeps its manifest under the live rule, every file
/// linked at import keeps its (st_dev, st_ino) and bytes, and each linked file's records at M0
/// are byte-equal in the destination.
#[test]
fn a_hardlinked_destination_mines_reorgs_and_restarts() {
    let fx = stale_forks();
    let (home, dest) = home("i-step4-hardlink");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let before = block_bytes(&net(&src));
    let node = import(home.path(), &dest, &src, fx, &[HARDLINK], &[NO_REFLINK]);
    let report = assert_imported(&node, &dest, fx, "equal");
    assert_linked_below_last(&report);
    let node = mine_reorg_restart(home.path(), &dest, fx, node);
    stop(node);
    assert_m0(&net(&src), &m0, &[&dest]);
    let linked = assert_linked_unchanged(&net(&src), &m0, &report);
    assert!(linked >= 1, "linked source files");
    let mut private = 0;
    for (n, method) in methods(&report) {
        if method != "hardlink" {
            continue;
        }
        let rel = PathBuf::from(format!("blocks/blk{n:05}.dat"));
        let at = net(&dest).join(&rel);
        let now = std::fs::read(&at).unwrap();
        let old = &before[&rel];
        for r in records(old, false) {
            assert!(now.get(r.clone()) == Some(&old[r.clone()]), "destination record ranges {n}");
        }
        let was = &m0[&rel];
        if std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&at).unwrap()) != was.ino {
            private += 1;
        }
    }
    eprintln!("linked {linked}, made private by the destination {private}");
}

/// Step 5 on (i): a source restart and 2 mined blocks leave a reflinked or copied import's files
/// as they were.
#[test]
fn a_source_restart_leaves_reflinked_and_copied_imports_intact() {
    let fx = stale_forks();
    for (case, env) in [("i-step5-reflink", &[][..]), ("i-step5-copy", &[NO_REFLINK][..])] {
        let (home, dest) = home(case);
        let src = source_copy(fx, home.path());
        let m0 = manifest(&net(&src));
        let before = block_bytes(&net(&src));
        let outside = outside_trees(&net(&src));
        let node = import(home.path(), &dest, &src, fx, &[], env);
        let method = if env.is_empty() {
            default_method(home.path())
        } else {
            "copy"
        };
        assert_all(&assert_imported(&node, &dest, fx, "equal"), method);
        stop(node);
        let staged = dest_hashes(&dest);
        source_run(home.path(), &src, fx, false);
        assert_confined(&net(&src), &m0, &before, &outside);
        assert_eq!(dest_hashes(&dest), staged, "{case}: destination staged files");
    }
}

/// Step 5 on (i) with hardlink placement: the source's restart leaves every recorded block
/// readable as recorded.
#[test]
fn a_source_restart_leaves_a_hardlinked_import_readable() {
    let fx = stale_forks();
    let (home, dest) = home("i-step5-hardlink");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let before = block_bytes(&net(&src));
    let outside = outside_trees(&net(&src));
    let node = import(home.path(), &dest, &src, fx, &[HARDLINK], &[NO_REFLINK]);
    assert_linked_below_last(&assert_imported(&node, &dest, fx, "equal"));
    stop(node);
    source_run(home.path(), &src, fx, false);
    assert_confined(&net(&src), &m0, &before, &outside);
    let node = launch(Path::new(RDASHD), home.path(), &dest, &fx.our_args(), &[]);
    assert_eq!(assert_reads(&node, fx), 0, "destination reads");
    stop(node);
}

/// Step 5 on (iii): a source `-reindex` and 2 mined blocks stay in the source's tail, databases
/// and Core's own files, with every block and undo record at M0 byte-equal. On reflink placement
/// the destination's files are as at import; on hardlink placement every recorded block reads
/// back as recorded.
#[test]
fn a_source_reindex_stays_confined() {
    let fx = unclean_stop();
    for (case, extra, env) in [
        ("iii-step5-reflink", &[][..], &[][..]),
        ("iii-step5-hardlink", &[HARDLINK][..], &[NO_REFLINK][..]),
    ] {
        let (home, dest) = home(case);
        let src = source_copy(fx, home.path());
        let m0 = manifest(&net(&src));
        let before = block_bytes(&net(&src));
        let outside = outside_trees(&net(&src));
        let node = import(home.path(), &dest, &src, fx, extra, env);
        let report = assert_imported(&node, &dest, fx, "descendant");
        if extra.is_empty() {
            assert_all(&report, default_method(home.path()));
        } else {
            assert_linked_below_last(&report);
        }
        stop(node);
        let staged = dest_hashes(&dest);
        source_run(home.path(), &src, fx, true);
        assert_confined(&net(&src), &m0, &before, &outside);
        if extra.is_empty() {
            assert_eq!(dest_hashes(&dest), staged, "{case}: destination staged files");
        } else {
            let node = launch(Path::new(RDASHD), home.path(), &dest, &fx.our_args(), &[]);
            assert_eq!(assert_reads(&node, fx), 0, "{case}: destination reads");
            stop(node);
        }
    }
}

/// Step 6: dashd's `-reindex` of a copy shows each source `valid-fork` as `valid-headers`, and
/// the import's branch history and tip state equal it.
fn core_reindex_matches(fx: &Fixture, case: &str, relation: &str) {
    let (home, dest) = home(case);
    let src = source_copy(fx, home.path());
    let node = import(home.path(), &dest, &src, fx, &[], &[]);
    assert_imported(&node, &dest, fx, relation);
    let (tips, state) = (chain_tips(&node), tip_state(&node));
    stop(node);
    let reference_home = home.path().join("reference");
    private_dir(&reference_home);
    let reference = source_copy(fx, &reference_home);
    let mut args = fx.core_args();
    args.push("-reindex".to_owned());
    let core = core(&reference_home, &reference, &args);
    wait_until("the reindexed copy reaches the source's tip", || best(&core) == fx.tip);
    let (core_tips, core_state) = (chain_tips(&core), tip_state(&core));
    stop(core);
    assert_eq!(sorted(&core_tips), sorted(&as_reindexed(&fx.tips)), "source branch history");
    assert_eq!(sorted(&tips), sorted(&core_tips), "branch history");
    assert!(
        json_diff(&state, &core_state).is_empty(),
        "tip state: {:?}",
        json_diff(&state, &core_state)
    );
}

#[test]
fn core_reindex_matches_the_import_on_stale_forks() {
    core_reindex_matches(stale_forks(), "i-step6", "equal");
}

/// (iii)'s source tips are its reindexed copy's already.
#[test]
fn core_reindex_matches_the_import_on_an_unclean_stop() {
    core_reindex_matches(unclean_stop(), "iii-step6", "descendant");
}

#[test]
fn core_reindex_matches_the_import_on_an_evo_chain() {
    core_reindex_matches(mnehf(), "ii-step6", "equal");
}

#[test]
fn an_evo_source_imports_to_its_tip_state() {
    let fx = mnehf();
    let (home, dest) = home("ii-reflink");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let node = import(home.path(), &dest, &src, fx, &[], &[]);
    let report = assert_imported(&node, &dest, fx, "equal");
    assert_all(&report, default_method(home.path()));
    stop(node);
    assert_m0(&net(&src), &m0, &[&dest]);
}

/// Step 7: a running source is refused with Core's lock text.
#[test]
fn a_running_source_is_refused_with_cores_lock_text() {
    let fx = stale_forks();
    let (home, dest) = home("i-running");
    let src = source_copy(fx, home.path());
    let core = core(home.path(), &src, &fx.core_args());
    let err = refused(home.path(), &dest, &import_args(fx, &src, &[]));
    stop(core);
    assert!(
        err.contains("Error: Core datadir import: Cannot obtain a lock on data directory"),
        "{err}"
    );
    assert!(err.contains("Dash Core is probably already running."), "{err}");
}

/// Step 7, the P0–P2 source-lock case (DEC-1620): hardlink placement holds the source's lock
/// until the import reports, so a dashd started on the source while the import is held fails to
/// lock and exits. The import then resumes.
#[test]
fn the_p0_p2_source_lock_case() {
    let fx = stale_forks();
    let (home, dest) = home("i-lock");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let before = block_bytes(&net(&src));
    let outside = outside_trees(&net(&src));
    let point = format!("hold-at-block:{}", fx.hash_at(fx.blocks.len() / 2));
    let env = [
        ("RDASHD_TEST_HOOK", "datadir-import"),
        ("RDASHD_TEST_HOOK_POINT", point.as_str()),
        NO_REFLINK,
    ];
    let args = import_args(fx, &src, &[HARDLINK]);
    let args = quiet(&args);
    let mut cmd = regtest_on(Path::new(RDASHD), home.path(), &dest, &args);
    cmd.envs(env);
    let held = spawn_until(cmd, debug_log(&dest), || read(&debug_log(&dest)).contains(HELD));
    assert_m0(&net(&src), &m0, &[&dest]);
    let core_args = fx.core_args();
    let core_args = quiet(&core_args);
    let out = exit_of(regtest_on(&pinned(), home.path(), &src, &core_args), debug_log(&src));
    assert_ne!(out.status.code(), Some(0), "the source dashd exits");
    let err = stderr(&out);
    assert!(err.contains("Cannot obtain a lock on data directory"), "source lock: {err}");
    let out = held.stop(libc::SIGTERM);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(read(&debug_log(&dest)).contains(INCOMPLETE), "held import outcome");
    assert_eq!(journal_phase(&dest), Some(REINDEX_ARMED), "import journal phase");
    assert_confined(&net(&src), &m0, &before, &outside);
    let node = resumed(home.path(), &dest, fx);
    assert_linked_below_last(&assert_imported(&node, &dest, fx, "equal"));
    stop(node);
}

#[test]
fn a_pruned_source_is_refused() {
    let fx = stale_forks();
    let (home, dest) = home("pruned");
    let base = home.path().join("src");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../dash-coreimport/tests/data/leveldb/f-pruned");
    for part in ["blocks", "chainstate"] {
        common::core_cache::copy_tree(&fixture.join(part), &net(&base).join(part));
    }
    std::fs::write(net(&base).join(".lock"), b"").unwrap();
    let m0 = manifest(&net(&base));
    // Either import, whichever blocks the source still has (BL-431).
    let block = "11".repeat(32);
    let file = home.path().join("source-report.json");
    let report = json!({
        "format": "dash-core-source-report",
        "version": 2,
        "getnetworkinfo": { "subversion": "/Dash Core:24.0.7/" },
        "getblockchaininfo": { "chain": "regtest", "bestblockhash": block },
        "gettxoutsetinfo": {
            "height": 1, "bestblock": block, "txouts": 1, "bogosize": 1, "total_amount": 1.0,
            "muhash": block,
        },
        "protx list": [],
    });
    std::fs::write(&file, report.to_string()).unwrap();
    let fast = ReportedSource::options(&file);
    for extra in [&[][..], &[&*fast[0], &*fast[1]]] {
        let err = refused(home.path(), &dest, &import_args(fx, &base, extra));
        assert!(err.contains("Core datadir import: the source is pruned"), "{extra:?}: {err}");
    }
    assert_m0(&net(&base), &m0, &[]);
}

#[test]
fn a_network_subdir_is_refused_with_the_hint() {
    let fx = stale_forks();
    let (home, dest) = home("subdir");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let err = refused(home.path(), &dest, &import_args(fx, &net(&src), &[]));
    let hint = format!(
        "Core datadir import: {} is a network subdir; pass the base -datadir",
        net(&src).display()
    );
    assert!(err.contains(&hint), "{err}");
    assert_m0(&net(&src), &m0, &[]);
}

/// Without `-datadir`, a `datadir` line in the source's `dash.conf`, or in a file that includes,
/// would run the node elsewhere: the start is refused and copies nothing. The notice of what an
/// import takes over comes first.
#[test]
fn a_source_config_that_moves_the_node_is_refused() {
    let (home, _) = home("datadir-line");
    let src = home.path().join("src");
    private_dir(&src);
    let more = home.path().join("more.conf");
    std::fs::write(&more, format!("datadir={}\n", src.display())).unwrap();
    std::fs::write(src.join("dash.conf"), format!("includeconf={}\n", more.display())).unwrap();
    let import = format!("-importcoredatadir={}", src.display());
    let args = ["-regtest", "-printtoconsole=0", import.as_str()];
    let out = command(Path::new(RDASHD), home.path(), &args).output().unwrap();
    let err = stderr(&out);
    let at = |text: &str| err.find(text).unwrap_or_else(|| panic!("no {text:?}: {err}"));
    assert!(!out.status.success());
    assert!(at("Import only a directory of your own.") < at("dash.conf sets datadir"));
    for entry in std::fs::read_dir(home.path()).unwrap() {
        let path = entry.unwrap().path();
        assert!(path == src || !path.join("dash.conf").exists(), "{}", path.display());
    }
}

/// A base data directory dashd made on testnet only, imported on regtest: it has no regtest
/// network directory. The same testnet files as a regtest network directory: their records do
/// not carry regtest's magic.
#[test]
fn another_networks_source_is_refused() {
    let fx = stale_forks();
    let (home, dest) = home("testnet");
    let base = home.path().join("src");
    private_dir(&base);
    let testnet = base.join("testnet3");
    let rpcport = format!("-rpcport={}", free_port());
    let datadir = datadir_arg(&base);
    let mut args =
        vec![datadir.as_str(), "-testnet", "-listen=0", "-printtoconsole=0", rpcport.as_str()];
    args.extend(OFFLINE);
    let cmd = command(&pinned(), home.path(), &args);
    spawn_until_loaded(cmd, testnet.join("debug.log")).stop_ok(libc::SIGTERM);
    assert!(testnet.join("blocks/blk00000.dat").exists(), "testnet source");
    let m0 = manifest(&testnet);
    let err = refused(home.path(), &dest, &import_args(fx, &base, &[]));
    let canonical = std::fs::canonicalize(&base).unwrap();
    let want = format!(
        "Error: Core datadir import: the source network dir {0}/regtest does not exist: \
         -importcoredatadir={0} needs blocks/ in its regtest/ subdir; network dirs found there: \
         testnet3/",
        canonical.display()
    );
    assert_eq!(err.lines().last(), Some(&*want));
    assert_m0(&testnet, &m0, &[]);

    let moved = home.path().join("moved");
    for part in ["blocks", "chainstate"] {
        common::core_cache::copy_tree(&testnet.join(part), &net(&moved).join(part));
    }
    std::fs::write(net(&moved).join(".lock"), b"").unwrap();
    let m0 = manifest(&net(&moved));
    let err = refused(home.path(), &dest, &import_args(fx, &moved, &[]));
    let blk = net(&moved).join("blocks/blk00000.dat");
    let want = format!(
        "Core datadir import: the source's block file {} is corrupt at offset 0",
        blk.display()
    );
    assert!(err.contains(&want), "{err}");
    assert_m0(&net(&moved), &m0, &[]);
}

#[test]
fn fast_mode_without_a_source_report_is_refused() {
    let fx = stale_forks();
    let (home, dest) = home("fast");
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let err = refused(home.path(), &dest, &import_args(fx, &src, &["-importmode=fast"]));
    let want = "-importmode=fast and -importsourcereport=<file> require each other.";
    assert!(err.contains(want), "{err}");
    assert_m0(&net(&src), &m0, &[]);
}

/// Step 8: a hooked start on (i) stops as `point` says; the start after it, without the flag,
/// reaches step 2's tip state and reports `equal`.
fn stopped_then_resumed(case: &str, point: &str, until: Option<&str>) {
    let fx = stale_forks();
    let (home, dest) = home(case);
    let src = source_copy(fx, home.path());
    let m0 = manifest(&net(&src));
    let env = [("RDASHD_TEST_HOOK", "datadir-import"), ("RDASHD_TEST_HOOK_POINT", point)];
    let (status, log) = hooked(home.path(), &dest, &src, fx, &[], &env, until);
    assert_eq!(
        status,
        Some(if until.is_some() {
            0
        } else {
            3
        }),
        "{case}: hooked exit"
    );
    assert!(!log.contains(REPORTED), "{case}: hooked outcome");
    assert_eq!(journal_phase(&dest), Some(REINDEX_ARMED), "{case}: import journal phase");
    match until {
        Some(_) => assert!(log.contains(INCOMPLETE), "{case}: hooked outcome"),
        None if point == "kill-before-reported" => {
            assert!(net(&dest).join("import-report.json").exists(), "{case}: durable report")
        }
        None => {}
    }
    let node = resumed(home.path(), &dest, fx);
    assert_all(&assert_imported(&node, &dest, fx, "equal"), default_method(home.path()));
    stop(node);
    assert_eq!(journal_phase(&dest), Some(REPORTED_PHASE), "{case}: resumed journal phase");
    assert_m0(&net(&src), &m0, &[&dest]);
}

#[test]
fn a_kill_in_the_scan_resumes() {
    let fx = stale_forks();
    // after the last fork (DEC-1620)
    let n = last_fork_file(fx, &net(&fx.base)) + 1;
    assert!(blk_files(&net(&fx.base)).contains_key(&n), "fixture (i) block files");
    stopped_then_resumed("i-kill-scan", &format!("kill-in-scan:{n}"), None);
}

#[test]
fn a_kill_inside_p5_resumes() {
    stopped_then_resumed("i-kill-p5", "kill-before-reported", None);
}

#[test]
fn a_sigterm_in_the_startup_connect_resumes() {
    let fx = stale_forks();
    let point = format!("hold-at-block:{}", fx.hash_at(fx.blocks.len() / 2));
    stopped_then_resumed("i-sigterm", &point, Some(HELD));
}
