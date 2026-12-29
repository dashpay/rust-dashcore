//! The InstantSend signer's lock fee gate, stop, mined exception and retry.

use std::sync::Arc;

use dash_consensus::primitives::canonical::ASSET_UNLOCK_PAYLOAD_SIZE;
use dash_consensus::primitives::{Transaction, TxType};
use dash_consensus::{Tx, TxRef};
use dashd_mempool::api::MempoolHandle;
use dashd_mempool::testkit::FakeIsMempool;

use super::{MempoolLockFee, fee_rate_per_k};
use crate::is::chain::test_log;
use crate::is::signer::tests::{Rig, TIP, child, txid, vote};

const MB: u64 = 1_000_000;

/// A rig whose gate reads `pool`, with a lockable child of a mined parent.
fn gated(pool: &Arc<FakeIsMempool>) -> (Rig, TxRef) {
    let rig = Rig::regtest();
    rig.pool.set(MempoolLockFee(Some(Arc::clone(pool) as Arc<dyn MempoolHandle>)));
    rig.mine(txid(1), TIP - 10);
    (rig, Arc::new(child(&[txid(1)])))
}

/// The least fee at which `tx` pays `per_k` duffs per kB.
fn fee_for(tx: &Tx, per_k: i64) -> i64 {
    (per_k * i64::from(tx.size()) + 999) / 1000
}

/// Puts `tx` in `pool` with `fee`.
fn admit(pool: &FakeIsMempool, tx: &TxRef, fee: i64) -> TxRef {
    pool.insert_entry(Arc::clone(tx), 0, fee);
    Arc::clone(tx)
}

fn signed(rig: &Rig, tx: &Tx, retroactive: bool) -> bool {
    rig.requests().contains(&vote(rig, tx, retroactive))
}

fn lines_for(lines: &[String], tx: &Tx) -> Vec<String> {
    let needle = format!("txid={}", tx.txid());
    lines.iter().filter(|l| l.contains(&needle)).cloned().collect()
}

/// The floor is the minimum relay feerate, doubled once the pinned usage reaches 24 MB and again
/// every 24 MB after; at exactly half of the 500 MB mempool it is still asked, and one byte more
/// stops locking.
// Core: v24.0.5 src/instantsend/signing.cpp:360-370; src/policy/policy.cpp:207-212
#[test]
fn the_floor_doubles_with_the_pinned_usage_and_stops_past_half_the_mempool() {
    let pool = Arc::new(FakeIsMempool::default());
    let gate = MempoolLockFee(Some(Arc::clone(&pool) as Arc<dyn MempoolHandle>));
    for (pinned, floor) in [
        (0, Some(1_000)),
        (24 * MB, Some(2_000)),
        (240 * MB, Some(1_024_000)),
        (250 * MB, Some(1_024_000)),
        (250 * MB + 1, None),
    ] {
        pool.set_pinned_usage(pinned);
        assert_eq!(super::IsSignerPool::lock_fee_floor(&gate), floor, "pinned {pinned}");
    }
}

/// `CFeeRate{fee, size}` is whole duffs per kB, rounded towards zero, and 0 for no bytes.
// Core: v24.0.5 src/policy/feerate.cpp:12-21
#[test]
fn the_feerate_is_integer_duffs_per_kb() {
    assert_eq!(fee_rate_per_k(250, 250), 1_000);
    assert_eq!(fee_rate_per_k(249, 250), 996);
    assert_eq!(fee_rate_per_k(1, 3), 333);
    assert_eq!(fee_rate_per_k(100, 0), 0);
}

/// A mempool transaction is signed when its feerate, with its prioritisation, reaches the floor
/// at 0, 24 MB and 240 MB pinned. Below the floor it is not, the line names the floor, and its
/// pending retry goes.
// Core: v24.0.5 src/instantsend/signing.cpp:372-386, :463-481
#[test]
fn a_mempool_transaction_is_signed_only_at_or_above_the_floor() {
    for (pinned, floor) in [(0, 1_000), (24 * MB, 2_000), (240 * MB, 1_024_000)] {
        let pool = Arc::new(FakeIsMempool::default());
        pool.set_pinned_usage(pinned);
        let (rig, tx) = gated(&pool);
        admit(&pool, &tx, fee_for(&tx, floor) - 1);
        let ((), lines) = test_log::capture(|| rig.signer.process_tx(&tx, false));
        assert!(!signed(&rig, &tx, false), "pinned {pinned}");
        let shown = dashd_mempool::pool::fee_rate_to_string(floor);
        let want =
            format!("DEBUG ProcessTx -- txid={}: not signing, pays less than {shown}", tx.txid());
        assert_eq!(lines_for(&lines, &tx), [want], "pinned {pinned}");
        assert_eq!(*rig.tracked.retries_removed.lock(), [tx.txid()]);

        pool.prioritise(&tx.txid(), 1);
        rig.signer.process_tx(&tx, false);
        assert!(signed(&rig, &tx, false), "pinned {pinned}");
    }
}

/// Past half the mempool nothing in it is signed, with the half-the-mempool line and the
/// pending retry dropped, however much it pays.
// Core: v24.0.5 src/instantsend/signing.cpp:463-473
#[test]
fn past_half_the_mempool_nothing_in_it_is_signed() {
    let pool = Arc::new(FakeIsMempool::default());
    pool.set_pinned_usage(250 * MB + 1);
    let (rig, tx) = gated(&pool);
    admit(&pool, &tx, fee_for(&tx, 1_000_000_000));
    let ((), lines) = test_log::capture(|| rig.signer.process_tx(&tx, false));
    assert!(!signed(&rig, &tx, false));
    let want = format!(
        "DEBUG ProcessTx -- txid={}: not signing, locked transactions take up half of the mempool",
        tx.txid()
    );
    assert_eq!(lines_for(&lines, &tx), [want]);
    assert_eq!(*rig.tracked.retries_removed.lock(), [tx.txid()]);
}

/// The gate is skipped for a retroactive call, and for a mined transaction not in the mempool:
/// a mined child whose lock waited for its parent's is retried without `fRetroactive` and signs.
// Core: v24.0.5 src/instantsend/signing.cpp:460-463
#[test]
fn a_retroactive_call_and_a_mined_transaction_skip_the_gate() {
    let pool = Arc::new(FakeIsMempool::default());
    pool.set_pinned_usage(250 * MB + 1);
    let (rig, tx) = gated(&pool);
    rig.signer.process_tx(&tx, true);
    assert!(signed(&rig, &tx, true));

    let (rig, tx) = gated(&pool);
    rig.tracked.mined.lock().insert(tx.txid());
    rig.signer.process_tx(&tx, false);
    assert!(signed(&rig, &tx, false));
    assert!(rig.tracked.retries_removed.lock().is_empty());
}

/// A transaction that left the mempool unmined is not signed, so it is not locked back into it.
// Core: v24.0.5 src/instantsend/signing.cpp:379-386
#[test]
fn a_transaction_that_left_the_mempool_unmined_is_not_signed() {
    let pool = Arc::new(FakeIsMempool::default());
    let (rig, tx) = gated(&pool);
    rig.signer.process_tx(&tx, false);
    assert!(!signed(&rig, &tx, false));
    assert_eq!(*rig.tracked.retries_removed.lock(), [tx.txid()]);
}

/// Transactions skipped at 240 MB pinned are offered again once a block has lowered the pinned
/// usage, and so the floor: the one that pays the new floor is signed, and the one that does not
/// stays out with the new floor recorded, so a further fall offers it again.
// Core: v24.0.5 src/instantsend/signing.cpp:395-429; src/instantsend/net_instantsend.cpp:575-578
#[test]
fn skipped_transactions_are_retried_once_the_floor_falls() {
    let pool = Arc::new(FakeIsMempool::default());
    pool.set_pinned_usage(240 * MB);
    let (rig, tx) = gated(&pool);
    rig.mine(txid(2), TIP - 10);
    let cheap_tx: TxRef = Arc::new(child(&[txid(2)]));
    let paying = admit(&pool, &tx, fee_for(&tx, 3_000));
    let cheap = admit(&pool, &cheap_tx, fee_for(&cheap_tx, 1_500));
    rig.signer.process_tx(&tx, false);
    rig.signer.process_tx(&cheap_tx, false);
    *rig.tracked.unmined.lock() = vec![paying, cheap];

    rig.signer.retry_if_lock_fee_floor_fell();
    assert!(!signed(&rig, &tx, false), "the floor has not fallen");

    pool.set_pinned_usage(24 * MB);
    rig.signer.retry_if_lock_fee_floor_fell();
    assert!(signed(&rig, &tx, false));
    assert!(!signed(&rig, &cheap_tx, false));

    pool.set_pinned_usage(0);
    assert!(rig.signer.lock_fee_floor_fell(), "2000 was recorded for the one left out");
}

/// `LockFeeFloorFell` takes the skipped floor: when the floor has not fallen below it, it is put
/// back for the next block; when it has, it is gone.
// Core: v24.0.5 src/instantsend/signing.cpp:388-402
#[test]
fn the_skipped_floor_is_taken_and_put_back_until_the_floor_falls() {
    let pool = Arc::new(FakeIsMempool::default());
    pool.set_pinned_usage(24 * MB);
    let (rig, tx) = gated(&pool);
    assert!(!rig.signer.lock_fee_floor_fell(), "nothing skipped");
    admit(&pool, &tx, fee_for(&tx, 1_000));
    rig.signer.process_tx(&tx, false);
    assert!(!rig.signer.lock_fee_floor_fell());
    assert!(!rig.signer.lock_fee_floor_fell(), "put back");
    pool.set_pinned_usage(0);
    assert!(rig.signer.lock_fee_floor_fell());
    assert!(!rig.signer.lock_fee_floor_fell(), "taken");
}

/// With nothing skipped the floor has not fallen, so a block offers nothing again, not even a
/// paying transaction that was never offered.
// Core: v24.0.5 src/instantsend/net_instantsend.cpp:575-578; src/instantsend/signing.cpp:395-402
#[test]
fn with_nothing_skipped_a_block_offers_nothing_again() {
    let pool = Arc::new(FakeIsMempool::default());
    pool.set_pinned_usage(24 * MB);
    let (rig, tx) = gated(&pool);
    let paying = admit(&pool, &tx, fee_for(&tx, 3_000));
    *rig.tracked.unmined.lock() = vec![paying];
    rig.signer.retry_if_lock_fee_floor_fell();
    assert!(!signed(&rig, &tx, false));
}

/// A transaction skipped past half the mempool records `MAX_MONEY`, which a stop does not count as
/// a fall, so it is offered again only once the pinned usage is back under half; then it signs.
// Core: v24.0.5 src/instantsend/signing.cpp:395-402, :463-473; src/instantsend/net_instantsend.cpp:575-578
#[test]
fn a_transaction_skipped_in_the_stop_is_offered_again_once_it_lifts() {
    let pool = Arc::new(FakeIsMempool::default());
    pool.set_pinned_usage(250 * MB + 1);
    let (rig, tx) = gated(&pool);
    let paying = admit(&pool, &tx, fee_for(&tx, 3_000));
    rig.signer.process_tx(&tx, false);
    *rig.tracked.unmined.lock() = vec![paying];
    assert!(!rig.signer.lock_fee_floor_fell(), "the stop holds");
    rig.signer.retry_if_lock_fee_floor_fell();
    assert!(!signed(&rig, &tx, false), "the stop holds");

    pool.set_pinned_usage(24 * MB);
    rig.signer.retry_if_lock_fee_floor_fell();
    assert!(signed(&rig, &tx, false));
}

/// A retry that finds the stop in force records `MAX_MONEY`, so the floor counts as fallen once
/// it lifts.
// Core: v24.0.5 src/instantsend/signing.cpp:395-410
#[test]
fn a_retry_in_the_stop_records_it() {
    let pool = Arc::new(FakeIsMempool::default());
    pool.set_pinned_usage(250 * MB + 1);
    let (rig, tx) = gated(&pool);
    let paying = admit(&pool, &tx, fee_for(&tx, 3_000));
    rig.signer.retry_txs_paying_lock_fee(&[paying]);
    assert!(!signed(&rig, &tx, false));
    pool.set_pinned_usage(250 * MB);
    assert!(rig.signer.lock_fee_floor_fell());
}

/// An asset unlock counts as paying in the retry whatever its fee: it is offered to the signer,
/// and it does not record the floor for a later block.
// Core: v24.0.5 src/instantsend/signing.cpp:372-377, :404-429
#[test]
fn an_asset_unlock_below_the_floor_is_not_left_out_of_the_retry() {
    let pool = Arc::new(FakeIsMempool::default());
    pool.set_pinned_usage(48 * MB);
    let (rig, tx) = gated(&pool);
    let paying = admit(&pool, &tx, fee_for(&tx, 3_000));
    rig.signer.process_tx(&tx, false);
    let mut payload = vec![0; ASSET_UNLOCK_PAYLOAD_SIZE];
    payload[1..9].copy_from_slice(&7u64.to_le_bytes());
    let unlock: TxRef =
        Arc::new(Tx::new(Transaction::new(3, TxType::new(9), vec![], vec![], 0, payload)));
    let unlock = admit(&pool, &unlock, 0);
    *rig.tracked.unmined.lock() = vec![paying, Arc::clone(&unlock)];

    pool.set_pinned_usage(24 * MB);
    rig.signer.retry_if_lock_fee_floor_fell();
    assert!(signed(&rig, &tx, false));
    assert!(signed(&rig, &unlock, false));
    pool.set_pinned_usage(0);
    assert!(!rig.signer.lock_fee_floor_fell(), "nothing was left out");
}
