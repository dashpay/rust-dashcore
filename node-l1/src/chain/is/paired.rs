//! The InstantSend family's paired tests (§1.6, plan §4.1): ISLOCK steps and the blocks they
//! interact with, on Core's session and the node on the S3is cut, judged the same step by step.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use dash_oracle_sys::{ChainOp, IsLockTx, Pin, RestartKind};

use super::ops::{CONFLICT_OCCURRENCE, IS_OPS, IsCx, IsOp, VALID};
use super::sign::lock_sig;
use super::*;
use crate::chain::census::Census;
use crate::chain::core::{SPORK_2, SPORK_OFF, Schedule};
use crate::chain::evo_image::{LoadError, load_cut};
use crate::chain::intent::{Encoding, Program};
use crate::chain::quorum::paired::Pair;
use crate::chain::run::{End, Mode, Runner};

fn step(name: &str) -> &'static IsOp {
    VALID.iter().chain(IS_OPS).find(|op| op.name == name).expect("a step")
}

/// `op`'s lock built on the pair's world with `pick`.
fn build(pair: &Pair, op: &IsOp, pick: u8) -> Sent {
    let cx = IsCx {
        w: &pair.world,
        pick,
        sign: lock_sig,
    };
    (op.build)(&cx).unwrap_or_else(|e| panic!("{}: {e:?}", op.name))
}

/// `sent` sent to both sides and judged the same: Core's class and conflicts.
fn send(pair: &mut Pair, sent: Sent) -> (String, Value) {
    let op = ChainOp::IsLock {
        lock: sent.bytes.clone(),
        tx: sent.tx.clone(),
    };
    if sent.tx != IsLockTx::None {
        reserve(&mut pair.world, &sent.lock.inputs);
    }
    pair.world.is.sent.insert(sha256d(&sent.bytes), sent);
    let c = pair.same(&op);
    pair.world.is.observe(&op, &c);
    let reply = c.reply.outcome.expect("an ISLOCK reply");
    (reply["class"].as_str().expect("a class").to_owned(), reply["conflicts"].clone())
}

/// [`send`] of `name`'s lock built with `pick`: Core's class.
fn islock(pair: &mut Pair, name: &str, pick: u8) -> String {
    let sent = build(pair, step(name), pick);
    send(pair, sent).0
}

fn open() -> Option<Pair> {
    Pair::open_on(Schedule::S3is)
}

/// A valid lock reaches `written` on a transaction found unmined, `pending` on one not found,
/// and `known` when sent again, on both sides, with equal `is_locks`.
#[test]
fn valid_locks_are_written_pending_and_known_alike() {
    let Some(mut pair) = open() else {
        return;
    };
    assert_eq!(pair.post.is_locks.as_deref(), Some([].as_slice()), "no lock in the image");
    assert_eq!(islock(&mut pair, "is_lock_unmined", 0), "written");
    assert_eq!(pair.post.is_locks.as_ref().map(Vec::len), Some(1), "the written lock");
    assert_eq!(islock(&mut pair, "is_lock_no_tx", 1), "pending");
    assert_eq!(islock(&mut pair, "is_lock_known", 0), "known");
    assert_eq!(islock(&mut pair, "is_lock_known", 1), "known");
    assert_eq!(pair.post.is_locks.as_ref().map(Vec::len), Some(1));
    let sent = build(&pair, step("is_lock_known"), 0);
    let (c, n) = pair.both(&ChainOp::IsLock {
        lock: sent.bytes,
        tx: sent.tx,
    });
    assert!(n.step.post.is_locks.is_some(), "the node reads its IS rows on S3is");
    assert_eq!(n.step.post.is_locks, c.post.is_locks);
}

/// `text` run as `diff_chain_evo_is` runs an input, Core and the node judged the same at every
/// step: its census, once it ends `Done`.
fn run(name: &str, text: &str) -> Census {
    let program = Program::parse(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    let mut runner = Runner::with_mode(Pin::V24_0, Schedule::S3is, Mode::Diff).expect("a runner");
    runner.encoding = Encoding::Is1;
    let run = runner.run(&program).expect("no shim fault");
    assert!(matches!(run.end, End::Done), "{name}: {:?}", run.end);
    run.census
}

fn image() -> bool {
    match load_cut("S3is") {
        Ok(_) => true,
        Err(LoadError::MissingDefault(_)) => false,
        Err(e) => panic!("S3is: {e}"),
    }
}

/// The ISLOCK classes a census counted, beside the reply class `ok` of every ISLOCK step.
fn classes(c: &Census) -> BTreeSet<&'static str> {
    let keys = c.ops.keys().filter(|(k, class)| *k == "islock" && *class != "ok");
    keys.map(|(_, class)| *class).collect()
}

/// A signed spend of the first free coin with no fee, which Core's template can mine as it is,
/// and its lock on the tip's cycle.
fn mineable(pair: &Pair) -> (build::TxPlan, Lock) {
    let w = &pair.world;
    let coin = coins(w)[0];
    let mut tx = spend(&coin, 0);
    evo::signer(w)(&mut tx, std::slice::from_ref(&coin));
    let lock = Lock {
        inputs: vec![coin.outpoint],
        txid: tx.txid(),
        cycle: w.blocks[cycle_base(w, w.tip).expect("a cycle base")].hash,
    };
    (tx, lock)
}

/// Each `diff_chain_evo_is` seed, Core and the node judged the same at every step, ends `Done`
/// and credits its row, an `evo.reject.*` seed its occurrence once. Together the seeds meet the
/// floor: every row it requires, the occurrence and each ISLOCK class.
#[test]
fn the_seeds_reach_their_rows_alike() {
    if !image() {
        return;
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/chain_seeds/diff_chain_evo_is");
    let mut seeds: Vec<(String, String)> = std::fs::read_dir(&dir)
        .expect("the seed directory")
        .map(|e| e.expect("an entry").path())
        .map(|p| {
            let row = p.file_stem().expect("a stem").to_string_lossy().into_owned();
            (row, std::fs::read_to_string(&p).expect("a program"))
        })
        .collect();
    seeds.sort();
    assert_eq!(seeds.len(), 17);
    let censuses: Vec<(String, Census)> = seeds
        .chunks(6)
        .flat_map(|lane| {
            std::thread::scope(|s| {
                let runs: Vec<_> = lane
                    .iter()
                    .map(|(row, text)| s.spawn(move || (row.clone(), run(row, text))))
                    .collect();
                runs.into_iter().map(|h| h.join().expect("a seed run")).collect::<Vec<_>>()
            })
        })
        .collect();
    let (mut rows, mut ops) = (BTreeSet::new(), BTreeSet::new());
    for (row, c) in &censuses {
        if row.starts_with("evo.reject.") {
            assert_eq!(c.inventory.get(CONFLICT_OCCURRENCE), Some(&1), "{row}: {:?}", c.inventory);
            assert_eq!(c.rejects.get(REJECT), Some(&1), "{row}: {:?}", c.rejects);
        } else {
            assert!(c.rows.get(row.as_str()).is_some_and(|&n| n > 0), "{row}: {:?}", c.rows);
        }
        assert_eq!(c.rows.get("evo.is.conflict_cl_remove"), None, "{row}");
        rows.extend(c.rows.keys().copied());
        ops.extend(c.ops.keys().map(|(k, class)| format!("{k}:{class}")));
    }
    let floor: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("census/diff_chain_evo_is.floor.json"),
        )
        .expect("the floor"),
    )
    .expect("JSON");
    let required = |k: &str| -> Vec<String> {
        let keys = floor["require"][k].as_array().expect("a list");
        keys.iter().map(|v| v.as_str().expect("a key").to_owned()).collect()
    };
    for row in required("rows") {
        assert!(rows.contains(row.as_str()), "{row}: {rows:?}");
    }
    for op in required("ops") {
        assert!(ops.contains(&op), "{op}: {ops:?}");
    }
    assert_eq!(required("inventory"), [CONFLICT_OCCURRENCE]);
}

/// Every class an ISLOCK op reaches but `disabled`, in one session (a known lock both written
/// and pending; a bad signature both from a quorum neither pass selects and over another
/// message), Core and the node alike with equal `is_locks` at every step (CARRIES 10: written,
/// pending, same-txid, inputs-mismatch and cl-dropped verify).
#[test]
fn every_class_is_reached_alike_in_one_session() {
    if !image() {
        return;
    }
    let text = "islock is_lock_unmined 0\nislock is_lock_no_tx 1\nislock is_lock_known 0\n\
                islock is_lock_known 1\nislock is_lock_oversized 0\nislock is_lock_malformed 0\n\
                islock is_lock_unknown_cycle 0\nislock is_lock_cycle_not_base 0\n\
                islock is_lock_bad_sig 0\nislock is_lock_bad_sig 2\nislock is_lock_same_txid 0\n\
                islock is_lock_conflicting_input 0\nislock is_lock_inputs_mismatch 0\n\
                extend main 1 tx=spends\nislock is_lock_mined 0\ncl main@-0\n\
                islock is_lock_cl_dropped 0\n";
    let c = run("every class", text);
    let all: BTreeSet<&str> = VALID.iter().chain(IS_OPS).map(|op| op.class).collect();
    assert_eq!(classes(&c), all);
    assert_eq!(c.ops.get(&("islock", "known")), Some(&2));
    assert_eq!(c.ops.get(&("islock", "bad-sig")), Some(&2));
    for op in IS_OPS {
        assert!(c.rows.get(op.row).is_some_and(|&n| n > 0), "{}: {:?}", op.name, c.rows);
    }
}

/// `evo.is.spork2_off` (CARRIES 11): with SPORK_2 off, an ISLOCK is `disabled` and a block
/// mining a written lock's transaction leaves the lock unmined, while the tip moves; with
/// SPORK_2 on again, a lock on the moved tip's cycle is written. Core and the node alike at every
/// step, with equal `is_locks`.
#[test]
fn spork2_off_disables_locks_and_moves_the_tip_alike() {
    let Some(mut pair) = open() else {
        return;
    };
    let (tx, lock) = mineable(&pair);
    let sig = lock_sig(&pair.world, &lock, LockSig::Valid).expect("a signature");
    let sent = Sent {
        bytes: lock.bytes(&sig),
        lock: lock.clone(),
        tx: IsLockTx::Unmined(tx_bytes(&tx)),
        op: None,
    };
    assert_eq!(send(&mut pair, sent).0, "written");
    let spork = |value| ChainOp::Spork {
        id: SPORK_2,
        value,
    };
    pair.same(&spork(SPORK_OFF));
    assert_eq!(islock(&mut pair, "is_lock_unmined", 1), "disabled");
    let tip = pair.tip().0;
    pair.extend_with(|plan| plan.txs.push(tx.clone()));
    pair.extend();
    assert_eq!(pair.tip().0, tip + 2, "the tip moved");
    let rows = pair.post.is_locks.clone().expect("is_locks");
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].1.0, rows[0].2), (lock.txid, None), "not stored as mined");
    pair.same(&spork(0));
    assert_eq!(islock(&mut pair, "is_lock_unmined", 2), "written");
}

/// Written locks, one stored as mined, are equal on both sides after a CLEAN restart and after
/// a KILL.
#[test]
fn is_locks_are_equal_after_a_clean_restart_and_a_kill() {
    let Some(mut pair) = open() else {
        return;
    };
    assert_eq!(islock(&mut pair, "is_lock_unmined", 0), "written");
    assert_eq!(islock(&mut pair, "is_lock_no_tx", 1), "pending");
    let (tx, lock) = mineable(&pair);
    pair.extend_with(|plan| plan.txs.push(tx.clone()));
    let sig = lock_sig(&pair.world, &lock, LockSig::Valid).expect("a signature");
    let at = pair.world.tip;
    let sent = Sent {
        bytes: lock.bytes(&sig),
        lock,
        tx: IsLockTx::Mined {
            block: pair.world.blocks[at].hash,
            tx: tx_bytes(&tx),
        },
        op: None,
    };
    assert_eq!(send(&mut pair, sent).0, "written");
    let stored: BTreeMap<_, _> =
        pair.post.is_locks.clone().expect("is_locks").into_iter().map(|r| (r.0.0, r.2)).collect();
    assert_eq!(stored.len(), 2);
    assert_eq!(stored.values().filter(|h| h.is_some()).count(), 1, "one mined");
    for kind in [RestartKind::Clean, RestartKind::Kill] {
        pair.same(&ChainOp::Restart(kind));
        let now: BTreeMap<_, _> = pair
            .post
            .is_locks
            .clone()
            .expect("is_locks")
            .into_iter()
            .map(|r| (r.0.0, r.2))
            .collect();
        assert_eq!(now, stored, "{kind:?}");
    }
}

/// n4: a lock on an unmined transaction sent with no transaction is pending on both sides and
/// stays parked when a block mines that transaction (neither side is synced), so the next ISLOCK
/// step is verified alone: both answer `written`, with no `?`, and equal `is_locks`.
#[test]
fn a_parked_lock_is_not_verified_with_the_next_lock() {
    let Some(mut pair) = open() else {
        return;
    };
    let (tx, lock) = mineable(&pair);
    let sig = lock_sig(&pair.world, &lock, LockSig::Valid).expect("a signature");
    let sent = Sent {
        bytes: lock.bytes(&sig),
        lock,
        tx: IsLockTx::None,
        op: None,
    };
    assert_eq!(send(&mut pair, sent).0, "pending");
    pair.extend_with(|plan| plan.txs.push(tx.clone()));
    assert_eq!(islock(&mut pair, "is_lock_unmined", 1), "written");
    assert_eq!(pair.post.is_locks.as_ref().map(Vec::len), Some(1), "the parked lock is not stored");
}
