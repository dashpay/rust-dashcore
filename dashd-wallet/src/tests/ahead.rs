//! The scans that are long enough for the read-ahead (`scan/ahead.rs`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use dashd_wallet_api::{BlockKey, ScanStatus, Wallet as _, WalletChain as _};

use super::create_keyed;
use super::scan::{Rig, others, ours, rescan, result, seen};
use crate::lock;
use crate::wallet::LoadedWallet;

const TIP: u32 = 60;

/// How often each block was read, and by which thread the last time.
#[derive(Clone, Default)]
struct Reads(Arc<Mutex<BTreeMap<i32, (u32, bool)>>>);

impl Reads {
    fn add(&self, block: &BlockKey) {
        let ahead = thread::current().name() == Some("walletscan");
        let mut reads = lock(&self.0);
        let read = reads.entry(block.height).or_default();
        *read = (read.0 + 1, ahead);
    }

    fn of(rig: &Rig) -> Reads {
        let reads = Reads::default();
        let log = reads.clone();
        rig.chain.on_read(move |block| log.add(&block));
        reads
    }
}

/// A wallet that has read nothing, on a chain of [`TIP`] blocks which pay it.
fn fresh() -> (Rig, Arc<LoadedWallet>) {
    let rig = Rig::new();
    rig.mine_ours(TIP);
    create_keyed(&rig.service, "fresh");
    let wallet = rig.service.loaded("fresh");
    (rig, wallet)
}

fn ids(range: std::ops::RangeInclusive<u32>, wallet: &LoadedWallet) -> Vec<u32> {
    range.filter(|id| !seen(wallet, &ours(*id)).is_empty()).collect()
}

#[test]
fn a_long_scan_reads_each_block_once_ahead() {
    let (rig, wallet) = fresh();
    let reads = Reads::of(&rig);
    let done = rescan(&wallet, 3, None);
    assert_eq!(done, Ok(result(ScanStatus::Success, 3, Some(60))));
    assert_eq!(*lock(&reads.0), (3..=60).map(|height| (height, (1, true))).collect());
    assert_eq!(ids(1..=TIP, &wallet), (3..=TIP).collect::<Vec<_>>());
    assert!((3..=TIP).all(|id| seen(&wallet, &ours(id)) == format!("{id} 1")));
}

/// The readers go no further than the scan.
#[test]
fn a_long_scan_with_an_end_reads_nothing_after_it() {
    let (rig, wallet) = fresh();
    let reads = Reads::of(&rig);
    let done = rescan(&wallet, 1, Some(40));
    assert_eq!(done, Ok(result(ScanStatus::Success, 1, Some(40))));
    assert_eq!(*lock(&reads.0), (1..=40).map(|height| (height, (1, true))).collect());
    assert_eq!(ids(1..=TIP, &wallet), (1..=40).collect::<Vec<_>>());
}

#[test]
fn a_short_scan_reads_its_blocks_itself() {
    let (rig, wallet) = fresh();
    let reads = Reads::of(&rig);
    let done = rescan(&wallet, 30, None);
    assert_eq!(done, Ok(result(ScanStatus::Success, 30, Some(60))));
    assert_eq!(*lock(&reads.0), (30..=60).map(|height| (height, (1, false))).collect());
}

/// As a scan without readers does, a long one goes on after a block without data.
#[test]
fn a_long_scan_goes_on_after_a_block_without_data() {
    let (rig, wallet) = fresh();
    rig.chain.prune(20..=21);
    let reads = Reads::of(&rig);
    let done = rescan(&wallet, 1, None);
    let itself: Vec<_> =
        lock(&reads.0).iter().filter(|(_, read)| !read.1).map(|(h, _)| *h).collect();
    assert_eq!(itself, [20, 21], "the scan asks for them again");
    assert_eq!(done, Ok(result(ScanStatus::Failure, 1, Some(60))));
    let expected: Vec<_> = (1..=19).chain(22..=TIP).collect();
    assert_eq!(ids(1..=TIP, &wallet), expected);
}

/// The data arrives when a reader has just found none.
#[test]
fn a_long_scan_takes_data_that_came_after_a_reader() {
    let (rig, wallet) = fresh();
    rig.chain.prune(20..=20);
    let reads = Reads::default();
    let (log, chain) = (reads.clone(), rig.chain.clone());
    rig.chain.on_read(move |block| {
        log.add(&block);
        if block.height == 20 {
            chain.unprune();
        }
    });
    let done = rescan(&wallet, 1, None);
    assert_eq!(done, Ok(result(ScanStatus::Success, 1, Some(60))));
    assert_eq!(lock(&reads.0)[&20], (2, false));
    assert_eq!(ids(1..=TIP, &wallet), (1..=TIP).collect::<Vec<_>>());
}

/// The scan then reads the block itself, and the readers go on after it.
#[test]
fn a_reader_that_panics_costs_nothing() {
    let (rig, wallet) = fresh();
    let reads = Reads::default();
    let log = reads.clone();
    rig.chain.on_read(move |block| {
        log.add(&block);
        let ahead = thread::current().name() == Some("walletscan");
        assert!(!ahead || block.height % 10 != 0, "a test's panic");
    });
    let done = rescan(&wallet, 1, None);
    assert_eq!(done, Ok(result(ScanStatus::Success, 1, Some(60))));
    let expected = (1..=60).map(|h| {
        (
            h,
            if h % 10 == 0 {
                (2, false)
            } else {
                (1, true)
            },
        )
    });
    assert_eq!(*lock(&reads.0), expected.collect());
    assert_eq!(ids(1..=TIP, &wallet), (1..=TIP).collect::<Vec<_>>());
}

/// Blocks that come during a scan are read too, and the blocks that go do not stay.
#[test]
fn the_chain_moves_during_a_long_load() {
    for at in [20, 45, 58, 60] {
        let rig = Rig::new();
        rig.unload();
        rig.mine_ours(TIP);
        let chain = rig.chain.clone();
        let moved = AtomicBool::new(false);
        rig.chain.on_read(move |block| {
            if block.height == at && !moved.swap(true, Ordering::SeqCst) {
                // The new chain is longer by 10 blocks.
                let new = |n: u32| vec![others(200 + n), ours(200 + n)];
                chain.reorg(20, (0..30).map(new).collect());
            }
        });
        let wallet = rig.load();
        rig.check(&wallet);
        assert_eq!(seen(&wallet, &ours(229)), "70 1", "the reorg at {at}");
        assert_eq!(seen(&wallet, &ours(40)), "40 1");
    }
}

/// An abort ends the readers with the scan.
#[test]
fn a_long_scan_ends_when_asked() {
    let (rig, wallet) = fresh();
    let reads = Reads::default();
    let log = reads.clone();
    let weak = Arc::downgrade(&wallet);
    rig.chain.on_read(move |block| {
        log.add(&block);
        if block.height == 20 {
            weak.upgrade().expect("lives").abort_rescan();
        }
    });
    let done = rescan(&wallet, 1, None).expect("scans");
    assert_eq!(done.status, ScanStatus::UserAbort);
    let last = done.stop_height.expect("read some");
    assert!(last <= 20, "{last}");
    assert_eq!(lock(&reads.0).keys().copied().max().filter(|height| *height > last + 9), None);
    let read = lock(&reads.0).len();
    assert_eq!(rig.chain.tip().map(|tip| tip.height), Some(60));
    assert_eq!(lock(&reads.0).len(), read, "nobody reads on");
}
