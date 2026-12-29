//! BL-1206: `sendrawtransaction`'s test accept, fee check and accept are one admission, as Core
//! runs them under one `cs_main` scope (`v24.0.6 src/node/transaction.cpp:46-83`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, Weak};

use dash_consensus::{Block, CoreSerialize as _, TxRef};
use dashd_chainstate::chain::ActorReply;
use dashd_mempool::Mempool;
use dashd_mempool::api::MempoolHandle as _;
use dashd_mempool::is::{IsAcceptHooks, IsReadFault};
use dashd_mempool::types::{IsConflict, MempoolAcceptResult, MempoolAcceptResultType};

use super::mp1a9::{PAID, spend_to};
use super::*;

type Answer = Result<String, (i32, String)>;

/// The pool's InstantSend reads: the first queues `rival` on the pool's admission worker; every
/// later one throws `what`, when set.
#[derive(Default)]
struct Probe {
    pool: Weak<Mempool>,
    rival: Option<TxRef>,
    queued: Mutex<Option<ActorReply<MempoolAcceptResult>>>,
    what: Option<String>,
    reads: AtomicUsize,
}

impl IsAcceptHooks for Probe {
    fn is_enabled(&self) -> bool {
        true
    }
    fn conflicting_lock(&self, _: &Tx, fault: IsReadFault) -> Result<Option<IsConflict>, String> {
        if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            if let (Some(rival), Some(pool)) = (&self.rival, self.pool.upgrade()) {
                *self.queued.lock().unwrap() = Some(pool.accept_async(Arc::clone(rival), None));
            }
        } else if let Some(what) = &self.what {
            assert_eq!(fault, IsReadFault::Throw, "the RPC's admissions throw");
            return Err(what.clone());
        }
        Ok(None)
    }
    fn is_waiting_for_tx(&self, _: &TxHash) -> bool {
        false
    }
    fn is_locked(&self, _: &TxHash, _: IsReadFault) -> Result<bool, String> {
        Ok(false)
    }
    fn has_instant_send_evidence(&self, _: &Tx, _: IsReadFault) -> Result<bool, String> {
        Ok(false)
    }
}

/// RP3a-1's rig at height 101, an outbound peer and the RPC table: `scenario` gets the blocks, the
/// pool and `sendrawtransaction` with the given parameters. Returns its value and the node's
/// abort reports.
fn on_rig<T>(
    scenario: impl FnOnce(&[Arc<Block>], &Arc<Mempool>, &dyn Fn(&str) -> Answer) -> T,
) -> (T, usize) {
    let p = crate::p2p::amb::regtest();
    let genesis = dashd_chainstate::chain::genesis_block(&p);
    let t0 = genesis.header().time();
    let mut blocks: Vec<Arc<Block>> = vec![genesis];
    for h in 1..=101 {
        let prev = blocks.last().unwrap().header();
        blocks.push(mine(&p, prev, h, t0 + h, &[(PAID, &[0x51])], vec![]));
    }
    let now = i64::from(t0) + 200;
    let dir = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let connect = format!("-connect={}", listener.local_addr().unwrap());
    let mocktime = format!("-mocktime={now}");
    let argv =
        ["-blocksonly=0", "-acceptnonstdtxn=1", "-dnsseed=0", "-fixedseeds=0", "-v2transport=0"];
    let node = crate::p2p::amb::node(dir.path(), &[&argv[..], &[&*connect, &*mocktime]].concat());
    let _peer = crate::p2p::amb::Peer::dialled(&listener, &p, 0, now);
    let v = node.chain().expect("V runs").handle().clone();
    for block in &blocks[1..] {
        let r = v.process_block(Arc::clone(block), true, None, true).recv();
        assert!(r.expect("V replied").state.is_valid());
    }
    let pool = Arc::clone(node.mempool().expect("step 7 built it").pool());
    let table = crate::rpc::command_table(
        &p,
        &Arc::new(Logger::new()),
        &Arc::default(),
        &node.clock,
        (true, &crate::scheduler::Scheduler::new()),
        &node.rpc_chain(),
        &node.rpc_net(),
        &Arc::default(),
        &Arc::default(),
        Default::default(),
        std::env::temp_dir(),
    );
    table.start();
    table.set_warmup_finished();
    let send = |params: &str| crate::chain::tests::rpc(&table, "sendrawtransaction", params);
    let out = scenario(&blocks, &pool, &send);
    table.interrupt();
    (out, node.abort.reports())
}

fn hex(tx: &Tx) -> String {
    tx.core_serialize().iter().map(|b| format!("{b:02x}")).collect()
}

/// A double spend queued on the pool's admission worker while the test accept runs waits until
/// the accept has run too: the transaction is admitted and the rival refused. With the two as
/// separate admissions, the rival ran between them and the accept was refused as its conflict.
// Core: v24.0.6 src/node/transaction.cpp:46-83
#[test]
fn nothing_runs_between_the_test_accept_and_the_accept() {
    let ((answer, rival), reports) = on_rig(|blocks, pool, send| {
        let tx = spend_to(&blocks[1], &[0x51; 40]);
        let probe = Arc::new(Probe {
            pool: Arc::downgrade(pool),
            rival: Some(spend_to(&blocks[1], &[0x52; 40])),
            ..Probe::default()
        });
        pool.set_is_hooks(Arc::clone(&probe) as _);
        let answer = send(&format!(r#"["{}"]"#, hex(&tx)));
        let queued = probe.queued.lock().unwrap().take().expect("the test accept queued the rival");
        let rival = queued.recv().expect("the worker answered the rival");
        assert_eq!(
            probe.reads.load(Ordering::SeqCst),
            3,
            "the test accept's, the accept's, the rival's"
        );
        assert!(pool.read().exists(&tx.txid()), "{answer:?}");
        (answer.map(|_| tx.txid()), rival)
    });
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(rival.result_type, MempoolAcceptResultType::Invalid);
    assert_eq!(rival.reason, "txn-mempool-conflict");
    assert_eq!(reports, 0);
}

/// BL-1026's condition: a failed InstantSend read in the accept after a passed test accept is
/// thrown to the RPC, which answers `RPC_MISC_ERROR` with its `what`; nothing is admitted,
/// reported or aborted.
// Core: v24.0.6 src/rpc/server.cpp:540-541
#[test]
fn a_failed_read_in_the_accept_is_the_rpc_error() {
    let what = "Fatal LevelDB error: injected read";
    let ((answer, reads, pooled), reports) = on_rig(|blocks, pool, send| {
        let tx = spend_to(&blocks[1], &[0x51; 40]);
        let probe = Arc::new(Probe {
            what: Some(what.to_owned()),
            ..Probe::default()
        });
        pool.set_is_hooks(Arc::clone(&probe) as _);
        let answer = send(&format!(r#"["{}"]"#, hex(&tx)));
        (answer, probe.reads.load(Ordering::SeqCst), pool.read().exists(&tx.txid()))
    });
    assert_eq!(answer, Err((-1, format!(r#"{{"code":-1,"message":"{what}"}}"#))));
    assert_eq!(reads, 2, "the test accept's read passed and the accept's threw");
    assert!(!pooled);
    assert_eq!(reports, 0);
}
