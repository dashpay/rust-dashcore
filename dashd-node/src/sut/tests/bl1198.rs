//! BL-1198: a failed InstantSend read thrown to the node's other admission callers: the mempool
//! load and the CoinJoin server catch it, "recsigs" and the scheduler do not.

use std::sync::atomic::{AtomicUsize, Ordering};

use dash_consensus::CoreSerialize as _;
use dash_consensus::TxRef;
use dash_coreimport::netstate::mempool;
use dashd_chainstate::flush::{Kept, kept};
use dashd_chainstate::store::sites::UNCAUGHT_SITE;
use dashd_coinjoin::env::{AsyncMempool, Mempool as _, Unavailable};
use dashd_mempool::testkit::FakeIsHooks;
use dashd_quorums::signing::{EhfMempool as _, SigningFault};

use super::coinjoin::wait;
use super::mp1a9::{live, mature, pool, spend_to};
use super::*;
use crate::signing::NodeEhfMempool;

const WHAT: &str = "Fatal LevelDB error: injected read";

/// A live node with mature coinbases, whose pool's conflict read of `failing`'s spend throws;
/// the spend, a second one, and the count of reported reads.
fn failing(dir: &Path) -> (NodeSut, Lines, TxRef, TxRef, Arc<AtomicUsize>) {
    let (mut sut, lines) = live(dir, &[]);
    imported(&mut sut);
    let blocks = mature(&sut, 102);
    let (failing, after) = (spend_to(&blocks[0], &[0x51; 40]), spend_to(&blocks[1], &[0x51; 40]));
    let reported = Arc::new(AtomicUsize::new(0));
    pool(&sut).set_is_hooks(Arc::new(FakeIsHooks {
        enabled: true,
        failing_conflict: [(failing.txid(), WHAT.to_owned())].into(),
        reported: Arc::clone(&reported),
        ..FakeIsHooks::default()
    }));
    (sut, lines, failing, after, reported)
}

type Lines = Arc<Mutex<Vec<String>>>;

/// G1: the load's catch takes the throw: its deserialize line, the rest of the load skipped,
/// nothing reported and the node running on.
// Core: v24.0.6 src/kernel/mempool_persist.cpp:58, :126-129
#[test]
fn a_thrown_read_ends_the_mempool_load_as_its_catch() {
    let dir = tempfile::tempdir().unwrap();
    let (sut, lines, failing, after, reported) = failing(dir.path());
    let time = MOCKTIME;
    let records = [(failing.core_serialize(), time, 0), (after.core_serialize(), time, 0)];
    let mut bytes = Vec::new();
    mempool::write_records(&mut bytes, records.into_iter(), std::iter::empty()).unwrap();
    mempool::write_unbroadcast(&mut bytes, std::iter::empty()).unwrap();
    let path = dir.path().join("mempool-bl1198.dat");
    std::fs::write(&path, bytes).unwrap();
    sut.steps.mempool().unwrap().load(&path, &sut.shutdown, sut.ui.logger());
    let lines = lines.lock().unwrap();
    let line = format!("Failed to deserialize mempool data on disk: {WHAT}. Continuing anyway.\n");
    assert!(lines.iter().any(|l| l.ends_with(&line)), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains("Imported mempool transactions from disk")));
    assert_eq!(pool(&sut).size(), 0);
    assert_eq!(reported.load(Ordering::SeqCst), 0);
    assert_eq!(sut.latched(), None);
}

/// G2: "recsigs" catches nothing: the EHF admission's throw is its storage fault, which ends the
/// node at the uncaught site; nothing is reported to the IS store's site.
// Core: v24.0.6 src/llmq/ehf_signals.cpp:134-135
#[test]
fn the_ehf_admission_takes_a_thrown_read_as_its_storage_fault() {
    let dir = tempfile::tempdir().unwrap();
    let (sut, _, failing, _, reported) = failing(dir.path());
    let ehf = NodeEhfMempool::over(sut.steps.mempool(), None);
    let fault = SigningFault::Storage(format!("ProcessTransaction: {WHAT}"));
    assert_eq!(ehf.process_transaction(failing), Err(fault));
    assert_eq!(pool(&sut).size(), 0);
    assert_eq!(reported.load(Ordering::SeqCst), 0);
}

/// G3 and G4: the CoinJoin server's mempool takes the throw as a thrown answer, awaited or
/// blocking; its uncaught report ends the node once at the uncaught site.
// Core: v24.0.6 src/coinjoin/coinjoin.cpp:502; src/coinjoin/server.cpp:1366-1368;
// src/util/thread.cpp:16-25
#[test]
fn the_coinjoin_mempool_answers_a_thrown_read_and_reports_it_uncaught() {
    let dir = tempfile::tempdir().unwrap();
    let (sut, _, failing, _, reported) = failing(dir.path());
    let mempool = sut.coinjoin_mempool().expect("loaded");
    let tx = failing.raw().clone();
    let thrown = Unavailable::new(WHAT, true);
    assert_eq!(mempool.checked_test_accept(&tx), Err(thrown.clone()));
    assert_eq!(wait(AsyncMempool::test_accept(&mempool, tx)), Some(Err(thrown.clone())));
    assert_eq!(pool(&sut).size(), 0);
    assert_eq!(reported.load(Ordering::SeqCst), 0);
    assert_eq!(sut.latched(), None);

    mempool.uncaught(&thrown);
    let tripped = sut.latched().expect("the uncaught throw latched the node");
    assert_eq!((tripped.kind, tripped.site), (dash_kv::ErrorKind::Other, UNCAUGHT_SITE));
    assert_eq!(tripped.message, WHAT);
    assert_eq!(kept(&tripped), Kept::Assert);
}
