//! CH6a-4's O8 leg: the StateDigest rdashd logs while it imports a stopped dashd regtest source
//! (`-statedigestlog`) against the golden `dash-conformance digest extract` writes from a dashd on
//! a copy of that source (`-coinstatsindex=1`): every patch key is checked against the copy and
//! its rev files, and every golden key is the copy's. The copy is reflinked, and for the O8 dashd
//! it must be; for the pin, it is a plain copy where FICLONE does not work. The conformance
//! binary is beside rdashd or `STATEDIGEST_CONFORMANCE`. The evo source's copy runs the O8 dashd
//! `DASHD_V24_PATH` names, checked against the `SHA256SUMS` beside it, since extract checks each
//! masternode list with its `getcanonicalmnlist`; every other dashd here is the pin. Without
//! either binary the test fails.
#![cfg(target_os = "linux")]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use common::datadir_import::*;
use common::*;
use serde_json::Value;

const SHARED: [&str; 16] = [
    "prev", "ver", "mrkl", "time", "bits", "nonce", "work", "ntx", "undo", "mnl", "qc", "cp",
    "ehf", "bls", "bur", "dep",
];
const GOLDEN: [&str; 6] = ["muhash", "txouts", "amount", "unspendable", "bi", "stats"];

/// The import's connect logs every block's digest, several times slower than without.
const IMPORT_PATIENCE: Duration = Duration::from_secs(900);

/// `digest`'s records without the golden keys in each `C` record's `s`: rdashd logs them, and
/// `digest extract` takes them from the dashd copy instead.
fn without_golden_keys(digest: &str) -> String {
    let mut out = String::new();
    for line in digest.lines() {
        let mut rec: Value = serde_json::from_str(line).unwrap();
        if rec["k"] == "C"
            && let Some(s) = rec.get_mut("s").and_then(Value::as_object_mut)
        {
            for key in GOLDEN {
                s.remove(key);
            }
        }
        out += &serde_json::to_string(&rec).unwrap();
        out.push('\n');
    }
    out
}

fn conformance() -> PathBuf {
    let path = std::env::var_os("STATEDIGEST_CONFORMANCE")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(RDASHD).parent().unwrap().join("dash-conformance"));
    assert!(path.is_file(), "dash-conformance at {} (STATEDIGEST_CONFORMANCE)", path.display());
    path
}

/// The O8 dashd: `DASHD_V24_PATH`, whose sha256 is the `dashd` line of the `SHA256SUMS` beside
/// it.
fn oracle() -> PathBuf {
    let path =
        PathBuf::from(std::env::var_os("DASHD_V24_PATH").expect("DASHD_V24_PATH (O8 dashd)"));
    let sums = read(&path.parent().unwrap().join("SHA256SUMS"));
    let want = sums
        .lines()
        .find_map(|l| l.split_once("  ").filter(|(_, name)| *name == "dashd").map(|(sha, _)| sha))
        .expect("a dashd line in SHA256SUMS");
    assert_eq!(sha256_hex(&path), want, "O8 dashd sha256");
    path
}

/// `from`'s files reflinked into `to` (FICLONE, which must work).
fn reflink_tree(from: &Path, to: &Path) {
    private_dir(to);
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        if entry.file_type().unwrap().is_dir() {
            reflink_tree(&src, &dst);
        } else {
            let (a, b) = (std::fs::File::open(&src).unwrap(), std::fs::File::create(&dst).unwrap());
            assert!(ficlone(&a, &b), "FICLONE {}", src.display());
        }
    }
}

fn run(cmd: Command, what: &str) -> String {
    let out = output(cmd);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{what}: {text}\n{}", stderr(&out));
    text
}

/// `reflink`: the copy must be reflinked (CP Q13), else it is where FICLONE works.
fn digest_matches_core(fx: &Fixture, case: &str, dashd: &Path, reflink: bool) {
    let conformance = conformance();
    let home = RetainedHome::new(&format!("ch6a4-o8-{case}-"));
    let dest = home.path().join("dest");
    private_dir(&dest);
    let src = source_copy(fx, home.path());
    let log = ["-statedigestlog=digest.jsonl"];
    let node = import_within(home.path(), &dest, &src, fx, &log, &[], IMPORT_PATIENCE);
    let tip = height(&node);
    stop(node);
    let digest = net(&dest).join("digest.jsonl");
    let input = home.path().join("without-golden-keys.jsonl");
    std::fs::write(&input, without_golden_keys(&read(&digest))).unwrap();

    let copy_home = home.path().join("copy");
    private_dir(&copy_home);
    let copy = copy_home.join("src");
    if reflink || reflinks(&copy_home) {
        reflink_tree(&fx.base, &copy);
    } else {
        common::core_cache::copy_tree(&fx.base, &copy);
    }
    let (m0, before) = (manifest(&net(&copy)), block_bytes(&net(&copy)));
    let outside = outside_trees(&net(&copy));
    let mut args = fx.core_args();
    args.extend(["-coinstatsindex=1", "-rpcdoccheck=0"].map(str::to_owned));
    let mark = std::fs::metadata(debug_log(&copy)).ok().map(|m| m.len());
    let core = launch(dashd, &copy_home, &copy, &args, &[]);
    if read(&digest).contains("\"mnl\":\"") {
        let help = call(&core, "help", "[\"getcanonicalmnlist\"]");
        assert!(
            !help.as_str().unwrap_or_default().starts_with("help: unknown command"),
            "digest extract checks each masternode list with getcanonicalmnlist, which {} lacks",
            dashd.display()
        );
    }
    let golden = home.path().join("golden.jsonl");
    let mut cmd = Command::new(&conformance);
    cmd.args([
        "digest",
        "extract",
        "--dense",
        "--rpc-url",
        &format!("http://127.0.0.1:{}", core.port),
    ])
    .arg("--cookie")
    .arg(net(&copy).join(".cookie"))
    .arg("--digest")
    .arg(&input)
    .arg("--out")
    .arg(&golden)
    .arg("--blocks-dir")
    .arg(net(&copy).join("blocks"))
    .arg("--summary")
    .arg(golden.with_extension("summary.json"));
    run(cmd, "digest extract");
    stop(core);
    let version: Vec<String> = read_since(&debug_log(&copy), mark)
        .lines()
        .filter(|l| {
            let l = l.to_lowercase();
            l.contains("downgrad") || l.contains("upgrad")
        })
        .map(str::to_owned)
        .collect();
    assert!(version.is_empty(), "{case}: the copy's dashd on the datadir's version: {version:?}");
    assert_confined(&net(&copy), &m0, &before, &outside);

    let fields: Vec<&str> = SHARED.iter().chain(&GOLDEN).copied().collect();
    let mut cmd = Command::new(&conformance);
    cmd.args(["digest", "compare"]).arg(&golden).arg(&digest).args([
        "--mode",
        "linear",
        "--from",
        "0",
        "--to",
        &tip.to_string(),
        "--require",
        &fields.join(","),
        "--no-dump",
    ]);
    let text = run(cmd, "digest compare");
    std::fs::write(home.path().join("compare.txt"), &text).unwrap();
    assert!(text.contains(&format!("{} pairs, heights 0..={tip}:", tip + 1)), "{text}");
    for key in &fields {
        let name = format!("C.s.{key}");
        let row = text.lines().find(|l| l.split_whitespace().next() == Some(&name)).unwrap();
        assert_eq!(
            row.split_whitespace().skip(1).collect::<Vec<_>>().join(" "),
            format!("{} / 0 / 0, 0, 0", tip + 1),
            "{case}: {row}"
        );
    }
    eprintln!("{case}: {} pairs, {} keys equal at every height", tip + 1, fields.len());
}

#[test]
fn the_state_digest_of_an_import_matches_core_on_stale_forks() {
    digest_matches_core(stale_forks(), "i", &pinned(), false);
}

#[test]
fn the_state_digest_of_an_import_matches_core_on_an_evo_chain() {
    let oracle = oracle();
    digest_matches_core(mnehf(), "ii", &oracle, true);
}
