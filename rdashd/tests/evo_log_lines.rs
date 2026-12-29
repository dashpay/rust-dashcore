//! BL-829: the lines `CDeterministicMNManager` and `CMNHFManager` log as blocks connect and
//! disconnect, on rdashd and dashd v24 side by side over the O8 recorder's runs
//! (`test-vectors/statedigest/regtest-v24`) and BL-648's chain across V19. Both nodes take a run's blocks with
//! `-debug=mnpayments` and `-debug=ehf`, then disconnect a stretch from the tip and connect it
//! again. Every entry of those functions must be equal, in order, with the lines a payload's
//! `ToString()` spreads over and the empty line Core's own newline leaves. Two of dashd's lines are
//! left out, whose place depends on its caches (AD-CH5-2): the initial snapshot
//! ([`INITIAL_SNAPSHOT`]) and an expired signal ([`EXPIRED`]). It cannot be skipped: with
//! `SKIP_DASHD_TESTS` set it fails (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::recorded::{RecordedRun, chain_txt_run, recorded_run};
use common::verifydb::*;
use common::*;

/// The functions whose entries are compared, as Core's lines name them.
// Core: evo/deterministicmns.cpp:304, :722-814; evo/specialtxman.cpp:398-797;
// evo/mnhftx.cpp:42-64, :224-279; masternode/payments.cpp:25-430; governance/superblock.cpp:148-275 (v24.0.7)
const FUNCTIONS: [&str; 12] = [
    "ApplyTxToList -- ",
    "FinishListForBlock -- ",
    "operator() -- ",
    "CDeterministicMNList::",
    "CDeterministicMNManager::ProcessBlock",
    "CDeterministicMNManager::UndoBlock",
    "CMNHFManager::",
    "UndoBlock: ",
    "IsValidMNActivation: ",
    "CMNPaymentsProcessor::",
    "CSuperblock::",
    "block.vtx[0]->",
];

/// Written each time a versionbits state that is not cached is computed.
// Core: evo/mnhftx.cpp:83 (v24.0.7)
const EXPIRED: &str = "CMNHFManager::GetSignalsStage: mnhf signal bit=";

/// A debug log's entries, their times cut: each stamped line with the unstamped ones after it.
fn entries(log: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in log.lines() {
        let stamped = line.split(' ').next().is_some_and(|t| t.len() >= 20 && t.ends_with('Z'));
        match out.last_mut() {
            Some(entry) if !stamped => {
                entry.push('\n');
                entry.push_str(line);
            }
            _ => out.push(unstamped(line).to_owned()),
        }
    }
    out
}

/// What `binary` logs over `run`: its blocks, then the last `undone` of them disconnected and
/// connected again.
fn logged(binary: &Path, more: &[&str], run: &RecordedRun, undone: usize) -> Vec<String> {
    let (home, datadir) = home_and_datadir();
    let fixed =
        ["-dnsseed=0", "-fixedseeds=0", "-debug=mnpayments", "-debug=ehf", "-debug=gobject"];
    let node =
        RpcNode::start_on(binary, home.path(), &datadir, &[&run.args()[..], &fixed, more].concat());
    for (h, block) in (1..).zip(&run.blocks) {
        let reply = node.call("submitblock", &format!(r#"["{block}"]"#));
        assert_eq!(reply.result(), "null", "{}: block {h}", binary.display());
    }
    let first = format!(r#"["{}"]"#, run.hash(run.tip() - undone + 1));
    let best = format!(r#""{}""#, run.hash(run.tip()));
    assert_eq!(node.call("getbestblockhash", "[]").result(), best, "{}", binary.display());
    for method in ["invalidateblock", "reconsiderblock"] {
        assert_eq!(node.call(method, &first).result(), "null", "{}: {method}", binary.display());
    }
    assert_eq!(node.call("getbestblockhash", "[]").result(), best, "{}", binary.display());
    assert!(node.call("stop", "[]").result().contains("stopping"));
    assert_eq!(node.node.wait().status.code(), Some(0), "{}", binary.display());
    let compared = |entry: &String| {
        let text =
            ["[mnpayments] ", "[ehf] ", "[gobject] "].iter().find_map(|c| entry.strip_prefix(c));
        let text = text.unwrap_or(entry);
        FUNCTIONS.iter().any(|f| text.starts_with(f)) && !text.starts_with(EXPIRED)
    };
    entries(&read(&debug_log(&datadir))).into_iter().filter(compared).collect()
}

/// Both nodes' entries over `run` are equal, and hold each of `seen`.
fn compare(run: &RecordedRun, undone: usize, seen: &[&str]) {
    let dashd = require_dashd();
    let (ours, core) = std::thread::scope(|s| {
        let core = s.spawn(|| logged(&dashd, &["-disablewallet"], run, undone));
        let ours = logged(&PathBuf::from(RDASHD), &[], run, undone);
        (ours, core.join().unwrap())
    });
    for (i, (ours, core)) in ours.iter().zip(&core).enumerate() {
        assert_eq!(ours, core, "entry {i} of rdashd and dashd");
    }
    let more = ours.len().min(core.len());
    assert_eq!(ours[more..], core[more..], "the entries after the shorter log's end");
    for text in seen {
        assert!(core.iter().any(|e| e.contains(text)), "nothing logged {text:?}");
    }
}

#[test]
fn list_changes_of_provider_transactions() {
    let seen = [" added at height ", " updated at height ", "DIP3 is enforced now"];
    compare(&recorded_run("feature_dip3_deterministicmns"), 40, &seen);
}

#[test]
fn punished_and_revived_masternodes() {
    let seen = ["CDeterministicMNList::PoSePunish -- punished MN ", " revived at height "];
    compare(&recorded_run("feature_llmq_simplepose"), 100, &seen);
}

#[test]
fn share_transactions_and_snapshots() {
    let seen = [
        " updated share at height ",
        " updated shared registrar at height ",
        " removed from list because collateral was spent",
        "Wrote snapshot. nHeight=576",
    ];
    compare(&recorded_run("feature_masternode_shares"), 60, &seen);
}

#[test]
fn payment_streaks_of_evo_nodes() {
    let seen = ["[mnpayments] FinishListForBlock -- MN ", "[mnpayments] operator() -- MN "];
    compare(&recorded_run("feature_llmq_evo"), 60, &seen);
}

#[test]
fn payment_checks() {
    let seen = [
        "[mnpayments] block.vtx[0]->GetValueOut() ",
        "[gobject] block.vtx[0]->GetValueOut() ",
        "[gobject] CSuperblock::GetPaymentsLimit -- Valid superblock height ",
        "[gobject] CMNPaymentsProcessor::IsBlockPayeeValid -- WARNING! Client synced but old budget",
        "[mnpayments] CMNPaymentsProcessor::GetBlockTxOuts -- no masternode registered ",
        "[mnpayments] CMNPaymentsProcessor::GetBlockTxOuts -- MN reward ",
        "[mnpayments] CMNPaymentsProcessor::IsBlockPayeeValid -- Valid masternode payment at height ",
    ];
    compare(&recorded_run("feature_governance"), 60, &seen);
}

#[test]
fn hard_fork_signals() {
    let seen =
        ["add mnhf bit=", "exclude mnhf bit=", "[ehf] CMNHFManager::ProcessBlock: no new signals"];
    compare(&recorded_run("feature_mnehf"), 200, &seen);
}

#[test]
fn payloads_across_v19() {
    let seen = [
        ": CProRegTx(nVersion=1, ",
        ": CProUpServTx(nVersion=1, ",
        ": CProUpRegTx(nVersion=2, ",
        " revoked operator key at height ",
    ];
    compare(&chain_txt_run("v19-window/r1", "v19-window/r1/chain.txt"), 60, &seen);
}

#[test]
fn payloads_of_the_extended_version() {
    let seen = [": CProRegTx(nVersion=3, ", ": CProUpRegTx(nVersion=3, "];
    compare(&recorded_run("feature_evo_shares_activation"), 40, &seen);
}
