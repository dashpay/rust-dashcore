//! The message thread's look at a peer's next transaction while the last one is admitted: when it
//! looks, when it stops, and which admission gets what it verified.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dash_consensus::primitives::CoreSerialize;
use dash_consensus::{Tx, TxRef, TxValidationResult};
use dash_num::Hash256;
use dash_p2p::{ConnectionType, Permissions};
use dash_p2p_core::{DsTx, Inv, InvType, Inventory};
use dash_params::{ChainParamsBuilder, Network, Release};
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
use dash_types::{Numeric, codec::BaseCodec};
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
use dashd_p2p::processing::seams::{AcceptResult, AcceptResultType, TxPool};
use dashd_p2p::sim::chain::SimRead;
use dashd_p2p::sim::txpool::{Did, LookAheadPool, SimTxPool};
use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim, SimPeer};
use dashd_p2p::{ProcessorOptions, Registry, Seams};

struct Pool {
    pool: SimTxPool,
    ahead: LookAheadPool,
}

impl Pool {
    fn did(&self) -> Vec<Did> {
        self.ahead.take_did()
    }
}

/// A node whose looks find `sigs` signatures.
fn node(sigs: usize) -> (Sim, Pool) {
    let params =
        Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap());
    let id = local_identity(&params, &IdentityOptions::new()).unwrap();
    let pool = SimTxPool::default();
    let ahead = LookAheadPool::new(Arc::new(pool.clone()), Some(sigs));
    let seams = Seams {
        txpool: Arc::new(ahead.clone()),
        ..Seams::default()
    };
    let sim = Sim::with(params, id, ProcessorOptions::default(), Registry::new(), seams, |_| {});
    sim.chain.set_ibd(false);
    ahead.bind(&sim.shared);
    (
        sim,
        Pool {
            pool,
            ahead,
        },
    )
}

fn peer(sim: &mut Sim, n: u8) -> SimPeer {
    let p = sim.connect(n, ConnectionType::OutboundFullRelay, Permissions::NONE);
    sim.handshake(&p, PeerVersionMsg::v24(SIM_START));
    p
}

/// A transaction told apart by its lock time, with one output of `script` bytes.
fn tx_sized(tag: u32, script: usize) -> TxRef {
    let input = TxIn::new(OutPoint::new(TxHash::from([7; 32]), tag), vec![].into(), 0);
    let output = TxOut::new(Default::default(), vec![0x51; script].into());
    Arc::new(Tx::new(Transaction::new(1, TxType::Spend, vec![input], vec![output], tag, vec![])))
}

fn tx(tag: u32) -> TxRef {
    tx_sized(tag, 1)
}

/// Announces `txs` from `p` and has the node ask for them.
fn request(sim: &mut Sim, p: &SimPeer, txs: &[TxRef]) {
    let inventory =
        |t: &TxRef| Inventory::new(InvType::Tx, Hash256::from_lendian(t.txid().to_lendian()));
    let mut raw = vec![];
    Inv::new(txs.iter().map(inventory).collect()).encode(&mut raw);
    sim.admitted(p, "inv", raw).unwrap();
    sim.clock.advance(Duration::from_secs(3));
    sim.pass();
    assert!(sim.sent(p).iter().any(|(cmd, _)| cmd.as_str() == "getdata"));
}

fn deliver(sim: &Sim, p: &SimPeer, txs: &[TxRef]) {
    let frames: Vec<_> = txs.iter().map(|t| ("tx", t.raw().core_serialize())).collect();
    sim.deliver(p, &frames);
}

fn run(sim: &mut Sim) {
    assert!((0..100).any(|_| !sim.pass()), "the loop settles");
}

fn rejected(validation_result: TxValidationResult) -> AcceptResult {
    AcceptResult {
        result_type: AcceptResultType::Invalid,
        validation_result,
        reason: "reason".into(),
        debug_message: String::new(),
        vsize: None,
        base_fee: None,
    }
}

/// In a burst every transaction after the second is looked at during the admission before its
/// own, and its admission gets what was verified. The admissions keep the queue's order.
#[test]
fn a_burst_is_looked_at_one_transaction_ahead() {
    use Did::*;
    let (mut sim, pool) = node(2);
    let p = peer(&mut sim, 1);
    let txs: Vec<_> = (1..=4).map(tx).collect();
    request(&mut sim, &p, &txs);
    deliver(&sim, &p, &txs);
    run(&mut sim);
    let want = [
        Accept(1),
        Accept(2),
        Look(3),
        Step(3),
        Step(3),
        AcceptAhead(3, 2),
        Look(4),
        Step(4),
        Step(4),
        AcceptAhead(4, 2),
    ];
    assert_eq!(pool.did(), want);
    let order: Vec<_> = pool.pool.submissions().iter().map(|(t, _)| t.lock_time()).collect();
    assert_eq!(order, [1, 2, 3, 4]);
    assert!(txs.iter().all(|t| pool.pool.exists(&t.txid())));
}

/// The answer ends the look before the next signature, and what was verified until then goes with
/// the next admission.
#[test]
fn an_answer_stops_the_look_between_two_signatures() {
    use Did::*;
    let (mut sim, pool) = node(5);
    pool.ahead.on_step(Box::new(|n| n == 2));
    let p = peer(&mut sim, 1);
    let txs: Vec<_> = (1..=3).map(tx).collect();
    request(&mut sim, &p, &txs);
    deliver(&sim, &p, &txs);
    run(&mut sim);
    assert_eq!(pool.did(), [Accept(1), Accept(2), Look(3), Step(3), Step(3), AcceptAhead(3, 2)]);
}

/// A signal that comes during a look is drained before its next step, and the look goes on.
#[test]
fn signals_are_drained_between_two_signatures() {
    let (mut sim, pool) = node(3);
    let p = peer(&mut sim, 1);
    let (drains, at_step) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::new())));
    let counted = Arc::clone(&drains);
    sim.chain.set_read_hook(Some(Arc::new(move |read| {
        if read == SimRead::DrainSnapshot {
            counted.fetch_add(1, Ordering::SeqCst);
        }
    })));
    let (shared, seen) = (Arc::clone(&sim.shared), Arc::clone(&at_step));
    pool.ahead.on_step(Box::new(move |n| {
        if n == 1 {
            shared.block_disconnected();
        }
        seen.lock().unwrap().push(drains.load(Ordering::SeqCst));
        false
    }));
    let txs: Vec<_> = (1..=3).map(tx).collect();
    request(&mut sim, &p, &txs);
    deliver(&sim, &p, &txs);
    run(&mut sim);
    let drains = at_step.lock().unwrap();
    assert_eq!([drains[1] - drains[0], drains[2] - drains[1]], [1, 0]);
    assert_eq!(pool.did().last(), Some(&Did::AcceptAhead(3, 3)));
    assert_eq!(sim.shared.signals().queue.held(), (0, 0));
}

/// No look at a transaction nobody asked for, at one this node knows, at a large one, at one
/// behind another message, or after a rejection. Each is still admitted as before.
#[test]
fn what_is_not_looked_at() {
    use Did::*;
    type Prepare = fn(&mut Sim, &TxRef);
    let known: [(&str, Prepare); 3] = [
        ("confirmed", |sim, t| {
            sim.lp.logic_mut().recent_confirmed.insert(&t.txid().to_lendian());
        }),
        ("rejected", |sim, t| {
            sim.lp.logic_mut().recent_rejects.insert(&t.txid().to_lendian());
        }),
        ("orphan", |sim, t| {
            sim.lp.logic_mut().tx_orphans.add_tx(Arc::clone(t), 9, SIM_START);
        }),
    ];
    for (what, prepare) in known {
        let (mut sim, pool) = node(1);
        let p = peer(&mut sim, 1);
        let txs: Vec<_> = (1..=3).map(tx).collect();
        request(&mut sim, &p, &txs);
        deliver(&sim, &p, &txs[..1]);
        run(&mut sim);
        deliver(&sim, &p, &txs[1..]);
        prepare(&mut sim, &txs[2]);
        run(&mut sim);
        assert_eq!(pool.did(), [Accept(1), Accept(2)], "{what}");
    }

    let (mut sim, pool) = node(1);
    let p = peer(&mut sim, 1);
    let txs: Vec<_> = (1..=3).map(tx).collect();
    request(&mut sim, &p, &txs[..2]);
    deliver(&sim, &p, &txs);
    run(&mut sim);
    assert_eq!(pool.did(), [Accept(1), Accept(2), Accept(3)], "not requested");

    let (mut sim, pool) = node(1);
    let p = peer(&mut sim, 1);
    let rest = tx_sized(3, 1_000).size() as usize - 1_000;
    let txs = [tx(1), tx(2), tx_sized(3, 4_096 - rest), tx_sized(4, 4_097 - rest)];
    assert_eq!(txs[3].size(), 4_097);
    request(&mut sim, &p, &txs);
    deliver(&sim, &p, &txs);
    run(&mut sim);
    let want = [Accept(1), Accept(2), Look(3), Step(3), AcceptAhead(3, 1), Accept(4)];
    assert_eq!(pool.did(), want, "large");

    let (mut sim, pool) = node(1);
    let (p, other) = (peer(&mut sim, 1), peer(&mut sim, 2));
    let txs: Vec<_> = (1..=3).map(tx).collect();
    request(&mut sim, &p, &txs[..2]);
    request(&mut sim, &other, &txs[2..]);
    deliver(&sim, &p, &txs);
    run(&mut sim);
    assert_eq!(pool.did(), [Accept(1), Accept(2), Accept(3)], "requested from another peer");

    let (mut sim, pool) = node(1);
    let p = peer(&mut sim, 1);
    let txs: Vec<_> = (1..=3).map(tx).collect();
    request(&mut sim, &p, &txs);
    let mut dstx = vec![];
    DsTx::new(txs[2].raw().clone(), TxHash::from([1; 32]), vec![], SIM_START).encode(&mut dstx);
    let plain = |t: &TxRef| ("tx", t.raw().core_serialize());
    sim.deliver(&p, &[plain(&txs[0]), plain(&txs[1]), ("dstx", dstx)]);
    run(&mut sim);
    assert_eq!(pool.did(), [Accept(1), Accept(2)], "a mixing transaction");

    let (mut sim, pool) = node(1);
    let p = peer(&mut sim, 1);
    let txs: Vec<_> = (1..=3).map(tx).collect();
    request(&mut sim, &p, &txs);
    let frame = |t: &TxRef| ("tx", t.raw().core_serialize());
    let ping = ("ping", 5_u64.to_le_bytes().to_vec());
    sim.deliver(&p, &[frame(&txs[0]), frame(&txs[1]), ping, frame(&txs[2])]);
    run(&mut sim);
    assert_eq!(pool.did(), [Accept(1), Accept(2), Accept(3)], "behind another message");

    let (mut sim, pool) = node(1);
    let p = peer(&mut sim, 1);
    let txs: Vec<_> = (1..=4).map(tx).collect();
    request(&mut sim, &p, &txs);
    pool.pool.push_result(rejected(TxValidationResult::NotStandard));
    deliver(&sim, &p, &txs);
    run(&mut sim);
    let want = [Accept(1), Accept(2), Accept(3), Look(4), Step(4), AcceptAhead(4, 1)];
    assert_eq!(pool.did(), want, "after a rejection");
}

/// What was verified lives until the peer's next message: another message drops it, another
/// peer's transactions do not, and the peer's removal takes it along.
#[test]
fn the_peers_next_message_takes_it_or_drops_it() {
    use Did::*;
    let (mut sim, pool) = node(1);
    let (a, b) = (peer(&mut sim, 1), peer(&mut sim, 2));
    let mine: Vec<_> = (1..=3).map(tx).collect();
    let theirs: Vec<_> = (11..=13).map(tx).collect();
    request(&mut sim, &a, &mine);
    request(&mut sim, &b, &theirs);
    let kept = |sim: &Sim, p: &SimPeer| {
        sim.shared.with_state(p.handle.id(), |s| format!("{s:?}").contains("QueuedTx")).unwrap()
    };
    deliver(&sim, &a, &mine[..1]);
    run(&mut sim);
    deliver(&sim, &a, &mine[1..]);
    sim.lp.logic_mut().process_messages(&a.handle);
    assert!(kept(&sim, &a));
    deliver(&sim, &b, &theirs[..1]);
    sim.lp.logic_mut().process_messages(&b.handle);
    assert!(kept(&sim, &a) && !kept(&sim, &b));
    sim.lp.logic_mut().process_messages(&a.handle);
    assert!(!kept(&sim, &a));
    let want = [Accept(1), Accept(2), Look(3), Step(3), Accept(11), AcceptAhead(3, 1)];
    assert_eq!(pool.did(), want);

    deliver(&sim, &b, &theirs[1..]);
    sim.lp.logic_mut().process_messages(&b.handle);
    assert!(kept(&sim, &b));
    sim.admitted(&b, "ping", 5_u64.to_le_bytes().to_vec()).unwrap();
    assert!(!kept(&sim, &b));
    sim.lp.logic_mut().process_messages(&b.handle);
    assert_eq!(pool.did(), [Accept(12), Look(13), Step(13), Accept(13)]);

    let two: Vec<_> = (14..=15).map(tx).collect();
    request(&mut sim, &b, &two);
    deliver(&sim, &b, &two);
    sim.lp.logic_mut().process_messages(&b.handle);
    assert!(kept(&sim, &b));
    sim.admitted(&b, "tx", tx(16).raw().core_serialize()).unwrap();
    let look = [Look(15), Step(15)];
    assert_eq!(pool.did(), [&[Accept(14)], &look[..], &[Accept(16)], &look].concat());
    run(&mut sim);
    pool.did();

    let more: Vec<_> = (21..=22).map(tx).collect();
    request(&mut sim, &b, &more);
    let (core, id) = (Arc::clone(&sim.core), b.handle.id());
    pool.ahead.on_step(Box::new(move |_| {
        core.disconnect_by_id(id);
        false
    }));
    deliver(&sim, &b, &more);
    run(&mut sim);
    sim.remove_disconnected();
    run(&mut sim);
    assert_eq!(pool.did(), [Accept(21), Look(22), Step(22)]);
    assert!(sim.shared.with_state(b.handle.id(), |_| ()).is_none());
}
