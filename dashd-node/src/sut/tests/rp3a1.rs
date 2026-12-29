//! RP3a-1: `sendrawtransaction` through the node's command table on a running node, with an
//! outbound peer.

use std::sync::{Mutex, mpsc};
use std::time::Duration;

use dash_consensus::TxRef;
use dashd_chainstate::chain::ValidationInterface;

use super::mp1a9::{FEE, PAID, spend_to};
use super::mp1a11::pump_until;
use super::*;

/// Reports each `TransactionAddedToMempool` as it starts, then holds the signals thread until
/// the test drops the gate's sender.
struct GatedAdded {
    entered: Mutex<mpsc::Sender<TxHash>>,
    gate: Mutex<mpsc::Receiver<()>>,
}

impl ValidationInterface for GatedAdded {
    fn transaction_added_to_mempool(&self, tx: &TxRef, _: i64, _: u64) {
        let _ = self.entered.lock().unwrap().send(tx.txid());
        let _ = self.gate.lock().unwrap().recv();
    }
}

/// The reply comes after the admission's `TransactionAddedToMempool` has run, the pool holds the
/// transaction as unbroadcast, and the peer is sent its `inv`. A resend answers the txid with no
/// second admission; once a block holds it, the answer is -27.
// Core: v24.0.2 src/node/transaction.cpp:33-125; src/rpc/mempool.cpp:38-90
#[test]
fn sendrawtransaction_admits_waits_for_the_queue_and_relays() {
    use dash_consensus::CoreSerialize as _;
    use dash_num::Hash256;
    use dash_p2p_core::{Inv, InvType, Inventory};
    use dash_types::Numeric as _;
    use dash_types::codec::BaseCodec as _;

    let p = crate::p2p::amb::regtest();
    let genesis = dashd_chainstate::chain::genesis_block(&p);
    let t0 = genesis.header().time();
    let mut blocks: Vec<Arc<dash_consensus::Block>> = vec![genesis];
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
    let mut peer = crate::p2p::amb::Peer::dialled(&listener, &p, 0, now);
    let chain = node.chain().expect("V runs");
    let v = chain.handle().clone();
    for block in &blocks[1..] {
        let r = v.process_block(Arc::clone(block), true, None, true).recv();
        assert!(r.expect("V replied").state.is_valid());
    }
    let (entered_tx, entered) = mpsc::channel();
    let (open, gate) = mpsc::channel::<()>();
    let added = Arc::new(GatedAdded {
        entered: Mutex::new(entered_tx),
        gate: Mutex::new(gate),
    });
    let watcher: Arc<dyn ValidationInterface> = Arc::clone(&added) as _;
    chain.signals().register(Arc::clone(&watcher));

    let mempool = Arc::clone(node.mempool().expect("step 7 built it"));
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
    let tx = spend_to(&blocks[1], &[0x51; 40]);
    let txid = tx.txid();
    let hex: String = tx.core_serialize().iter().map(|b| format!("{b:02x}")).collect();
    let params = format!(r#"["{hex}"]"#);
    let send = || crate::chain::tests::rpc(&table, "sendrawtransaction", &params);

    let minute = Duration::from_secs(60);
    std::thread::scope(|s| {
        let (replied_tx, replied) = mpsc::channel();
        s.spawn(move || replied_tx.send(send()));
        assert_eq!(entered.recv_timeout(minute), Ok(txid), "the admission's event is delivered");
        let early = replied.recv_timeout(Duration::from_secs(2));
        assert!(early.is_err(), "the reply waited for the queue: {early:?}");
        drop(open);
        assert_eq!(replied.recv_timeout(minute), Ok(Ok(format!(r#""{txid}""#))));
    });
    let pool = Arc::clone(mempool.pool());
    assert!(pool.read().exists(&txid) && pool.read().is_unbroadcast_tx(&txid));
    let inv = Inventory::new(InvType::Tx, Hash256::from_lendian(txid.to_lendian()));
    let announced = |cmd: &str, payload: &[u8]| {
        cmd == "inv" && Inv::decode(&mut &payload[..]).expect("an inv").inventory().contains(&inv)
    };
    assert!(pump_until(&node, &mut peer, "the tx was never announced", announced, || false));

    assert_eq!(send(), Ok(format!(r#""{txid}""#)));
    assert!(entered.try_recv().is_err(), "no second admission");

    let tip = blocks.last().unwrap();
    let block = mine(&p, tip.header(), 102, t0 + 102, &[(PAID, &[0x51])], vec![tx.clone()]);
    let r = v.process_block(Arc::clone(&block), true, None, true).recv();
    assert!(r.expect("V replied").state.is_valid());
    let in_chain = r#"{"code":-27,"message":"Transaction already in block chain"}"#;
    assert_eq!(send(), Err((-27, in_chain.to_owned())));
    assert!(!pool.read().exists(&txid), "the block removed it");
    chain.signals().unregister(&watcher);
    table.interrupt();
}

/// BL-1026 F4: the RPC's and P2P's admissions take a failed InstantSend read's throw. The RPC
/// answers `RPC_MISC_ERROR` with its `what`, for one transaction and for a package alike, the `tx` message's throw is caught, and nothing is
/// reported, admitted or aborted.
// Core: v24.0.6 src/rpc/server.cpp:540-541; src/net_processing.cpp:4959, :5958
#[test]
fn a_failed_instant_send_read_is_the_rpc_error_and_the_tx_messages_caught_throw() {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use dash_consensus::CoreSerialize as _;
    use dashd_mempool::testkit::FakeIsHooks;

    let what = "Fatal LevelDB error: injected read";
    let p = crate::p2p::amb::regtest();
    let genesis = dashd_chainstate::chain::genesis_block(&p);
    let t0 = genesis.header().time();
    let mut blocks: Vec<Arc<dash_consensus::Block>> = vec![genesis];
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
    let mut peer = crate::p2p::amb::Peer::dialled(&listener, &p, 0, now);
    let v = node.chain().expect("V runs").handle().clone();
    for block in &blocks[1..] {
        let r = v.process_block(Arc::clone(block), true, None, true).recv();
        assert!(r.expect("V replied").state.is_valid());
    }
    let tx = spend_to(&blocks[1], &[0x51; 40]);
    let pool = Arc::clone(node.mempool().expect("step 7 built it").pool());
    let reported = Arc::new(AtomicUsize::new(0));
    pool.set_is_hooks(Arc::new(FakeIsHooks {
        enabled: true,
        failing_conflict: [(tx.txid(), what.to_owned())].into(),
        reported: Arc::clone(&reported),
        ..FakeIsHooks::default()
    }));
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
    let to_hex =
        |t: &Tx| -> String { t.core_serialize().iter().map(|b| format!("{b:02x}")).collect() };
    let hex = to_hex(&tx);
    let params = format!(r#"["{hex}"]"#);
    let error = format!(r#"{{"code":-1,"message":"{what}"}}"#);
    for method in ["sendrawtransaction", "testmempoolaccept"] {
        let params = if method == "sendrawtransaction" {
            params.clone()
        } else {
            format!("[{params}]")
        };
        assert_eq!(crate::chain::tests::rpc(&table, method, &params), Err((-1, error.clone())));
    }
    let input = TxIn::new(OutPoint::new(tx.txid(), 0), Vec::new().into(), u32::MAX);
    let kid = super::tx(vec![input], &[(PAID - 2 * FEE, &[0x51; 40])]);
    let package = format!(r#"[["{hex}", "{}"]]"#, to_hex(&kid));
    for method in ["testmempoolaccept", "submitpackage"] {
        assert_eq!(crate::chain::tests::rpc(&table, method, &package), Err((-1, error.clone())));
    }

    peer.send("tx", &tx.core_serialize());
    peer.send("ping", &42u64.to_le_bytes());
    let got_pong = Cell::new(false);
    let pong = |cmd: &str, _: &[u8]| {
        got_pong.set(got_pong.get() || cmd == "pong");
        false
    };
    pump_until(&node, &mut peer, "peer never answered pong", pong, || got_pong.get());
    assert!(!pool.read().exists(&tx.txid()) && !pool.read().exists(&kid.txid()));
    assert_eq!(reported.load(Ordering::SeqCst), 0, "every read threw to its caller");
    assert_eq!(node.abort.reports(), 0);
    table.interrupt();
}
