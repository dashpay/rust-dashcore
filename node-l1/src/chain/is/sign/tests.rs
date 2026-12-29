//! [OPUS-ONLY] The signing call site against Core's real-signature ISLOCK and CL_RECORD on the
//! S3is cut, the node judged the same at every step (CARRIES 4, 10 and 17).

use dash_oracle_sys::{ChainOp, IsLockTx};
use serde_json::Value;

use super::*;
use crate::chain::cbcl;
use crate::chain::core::Schedule;
use crate::chain::is::{coins, fresh, tx_bytes};
use crate::chain::quorum::paired::Pair;
use crate::chain::world::Hash;

fn open() -> Option<Pair> {
    Pair::open_on(Schedule::S3is)
}

/// The fresh transaction of coin `n` and its lock on the tip's cycle.
fn lock_of(pair: &Pair, n: usize) -> (Vec<u8>, Lock) {
    let (tx, lock) = fresh(&pair.world, &coins(&pair.world)[n]).expect("a cycle base");
    (tx_bytes(&tx), lock)
}

/// `lock` with `sig`, its transaction found unmined, on both sides: Core's class.
fn send(pair: &mut Pair, lock: &Lock, sig: &BlsSigBytes, tx: Vec<u8>) -> String {
    let op = ChainOp::IsLock {
        lock: lock.bytes(sig),
        tx: IsLockTx::Unmined(tx),
    };
    let reply = pair.same(&op).reply.outcome.expect("an ISLOCK reply");
    reply["class"].as_str().expect("a class").to_owned()
}

/// Row `row`'s signature over `msg` for `lock`'s request id.
fn signed(pair: &Pair, row: usize, lock: &Lock, msg: &Hash) -> BlsSigBytes {
    pair.world.quorums.sign(row, &lock.request_id(), msg).expect("an sk")
}

/// The first coin whose lock the two passes select different rows for, with the two rows.
fn split_passes(pair: &Pair) -> (usize, usize, usize) {
    (0..coins(&pair.world).len())
        .find_map(|n| match passes(&pair.world, &lock_of(pair, n).1) {
            Some((Some(f), Some(r))) if f != r => Some((n, f, r)),
            _ => None,
        })
        .expect("a lock whose passes differ")
}

/// Core's `nSignHeight` on the S3is cut (tip 1396, interval 24): the cycles at 1344 and 1368
/// sign at their last block, the cycle at 1392 at the tip.
#[test]
fn the_sign_height_is_the_cycles_last_block_or_the_tip() {
    let Some(pair) = open() else {
        return;
    };
    let w = &pair.world;
    assert_eq!(w.blocks[w.tip].height, 1396);
    assert_eq!([1344, 1368, 1392].map(|h| sign_height(w, h)), [1367, 1391, -1]);
}

/// CARRIES 17: the helper's first-pass row signs a lock Core's ISLOCK writes, and so does the
/// node.
#[test]
fn the_first_pass_quorum_signs_a_lock_core_writes() {
    let Some(mut pair) = open() else {
        return;
    };
    let (tx, lock) = lock_of(&pair, 0);
    let sig = lock_sig(&pair.world, &lock, LockSig::Valid).expect("a first-pass row");
    assert_eq!(send(&mut pair, &lock, &sig, tx), "written");
}

/// CARRIES 4 and 10: the retry's row (sign offset dkgInterval) is a quorum of the cycle before
/// the first pass's; a lock it signs is written by the retry.
#[test]
fn the_retry_pass_quorum_signs_a_lock_core_writes() {
    let Some(mut pair) = open() else {
        return;
    };
    let (n, first, retry) = split_passes(&pair);
    let rows = &pair.world.quorums.rows;
    assert_eq!(rows[retry].base_height + 24, rows[first].base_height, "the cycle before");
    let (tx, lock) = lock_of(&pair, n);
    let sig = signed(&pair, retry, &lock, &lock.txid);
    assert_eq!(send(&mut pair, &lock, &sig, tx), "written");
}

/// CARRIES 10: no quorum at the sign height (a cycle before the rotated quorums), a row neither
/// pass selects, and the first pass's row over another message: Core gives each `bad-sig`, and
/// so does the node.
#[test]
fn no_quorum_wrong_quorum_and_failed_verify_are_bad_sigs() {
    let Some(mut pair) = open() else {
        return;
    };
    let (tx, lock) = lock_of(&pair, 0);
    let w = &pair.world;
    let first = passes(w, &lock).and_then(|p| p.0).expect("a first-pass row");
    let mut old = lock.clone();
    old.cycle = w.blocks[w.ancestor(w.tip, 48).expect("block 48")].hash;
    assert_eq!(passes(w, &old), Some((None, None)), "no quorum");
    assert_eq!(lock_sig(w, &old, LockSig::Valid), None);
    let sig = signed(&pair, first, &old, &old.txid);
    assert_eq!(send(&mut pair, &old, &sig, tx), "bad-sig", "no quorum");

    let (tx, lock) = lock_of(&pair, 1);
    let w = &pair.world;
    let (first, retry) = passes(w, &lock).expect("a known cycle");
    let wrong = lock_sig(w, &lock, LockSig::Bad(0)).expect("another row");
    let by: Vec<usize> = (0..w.quorums.rows.len())
        .filter(|&r| w.quorums.sign(r, &lock.request_id(), &lock.txid).as_ref() == Some(&wrong))
        .collect();
    assert_eq!(by.len(), 1);
    assert!(Some(by[0]) != first && Some(by[0]) != retry, "neither pass's row");
    assert_eq!(send(&mut pair, &lock, &wrong, tx), "bad-sig", "wrong quorum");

    let (tx, lock) = lock_of(&pair, 2);
    let first = passes(&pair.world, &lock).and_then(|p| p.0).expect("a first-pass row");
    let mut msg = lock.txid;
    msg[0] ^= 1;
    let failing = lock_sig(&pair.world, &lock, LockSig::Bad(1)).expect("the first row");
    assert_eq!(failing, signed(&pair, first, &lock, &msg));
    assert_eq!(send(&mut pair, &lock, &failing, tx), "bad-sig", "a failed verify");
}

/// CARRIES 10: a CL_RECORD on the tip carrying the real signature of a ChainLock on its parent
/// is refused by Core and alike by the node; the tip's own signature is not.
#[test]
fn a_chainlock_signed_for_another_block_is_refused_alike() {
    let Some(mut pair) = open() else {
        return;
    };
    let w = &pair.world;
    let (tip, parent) = (w.tip, w.blocks[w.tip].parent.expect("a parent"));
    let (height, hash) = (w.blocks[tip].height, w.blocks[tip].hash);
    let other = cbcl::sign_at(w, tip, height, &w.blocks[parent].hash).expect("a CL quorum");
    let own = cbcl::sign_at(w, tip, height, &hash).expect("a CL quorum");
    let mut record = |sig| {
        let op = ChainOp::ClRecord {
            height: height as i32,
            hash,
            sig,
        };
        pair.same(&op).reply.outcome.expect("a CL_RECORD reply")
    };
    let invalid = Value::String("invalid-sig".to_owned());
    assert_eq!(record(other), invalid);
    assert_ne!(record(own), invalid);
}

/// Core's `nSignHeight` at the boundary: a cycle whose next base is the tip (1372 + 24 = 1396)
/// signs at the tip, and one a block earlier at its last block.
#[test]
fn the_sign_height_is_the_tip_when_the_next_cycle_starts_at_the_tip() {
    let Some(pair) = open() else {
        return;
    };
    let w = &pair.world;
    assert_eq!(w.blocks[w.tip].height, 1396);
    assert_eq!([1372, 1371].map(|h| sign_height(w, h)), [-1, 1394]);
}

/// A lock on the older keyed cycle (1344) whose first pass selects the lowest-index keyed row of
/// the type: `Bad(0)` signs with another row, and both sides answer `bad-sig`; `Valid` is
/// written alike.
#[test]
fn a_lock_on_the_older_keyed_cycle_is_bad_sig_by_another_row_and_written_by_its_own() {
    let Some(mut pair) = open() else {
        return;
    };
    let (t, _) = is_llmq();
    let w = &pair.world;
    let lowest = w
        .quorums
        .rows
        .iter()
        .position(|r| r.llmq_type == t && r.sk.is_some())
        .expect("a keyed row");
    let cycle = w.blocks[w.ancestor(w.tip, 1344).expect("block 1344")].hash;
    let (n, first) = (0..coins(w).len())
        .find_map(|n| {
            let mut lock = lock_of(&pair, n).1;
            lock.cycle = cycle;
            match passes(&pair.world, &lock) {
                Some((Some(f), _)) if f == lowest => Some((n, f)),
                _ => None,
            }
        })
        .expect("a lock whose first pass is the lowest keyed row");
    let (tx, mut lock) = lock_of(&pair, n);
    lock.cycle = cycle;
    assert_eq!(sign_height(&pair.world, 1344), 1367);
    let bad = lock_sig(&pair.world, &lock, LockSig::Bad(0)).expect("another row");
    assert_ne!(bad, signed(&pair, first, &lock, &lock.txid));
    assert_eq!(send(&mut pair, &lock, &bad, tx.clone()), "bad-sig");
    let valid = lock_sig(&pair.world, &lock, LockSig::Valid).expect("the first row");
    assert_eq!(send(&mut pair, &lock, &valid, tx), "written");
}
