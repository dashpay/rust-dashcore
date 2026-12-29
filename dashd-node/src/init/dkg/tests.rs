use std::sync::atomic::{AtomicUsize, Ordering};

use dash_clock::{Clock, MockClock};
use dash_dml::blockprocessor::pool::null_commitment;
use dash_p2p::{ConnectionType, Permissions};
use dash_params::{ChainParamsBuilder, Network, Release};
use dash_types::Numeric as _;
use dashd_chainstate::chain::{
    MemBlockFiles, NoFlush, NullConnector, RecordingAbort, genesis_block,
};
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
use dashd_p2p::sim::Sim;

use super::*;
use crate::chain::Chain;
use crate::chain::tests::{branch, fresh, imported, regtest, startup_over};
use crate::rpc::evo::{ConnBase, ConnRead};

fn v() -> (Arc<ChainSetup>, Chain) {
    let params = regtest();
    let genesis = i64::from(genesis_block(&params).header().raw().time());
    let clock: Arc<dyn Clock> = Arc::new(MockClock::at(genesis + 86_400));
    let abort = Arc::new(RecordingAbort::default());
    let mut v =
        Chain::start(fresh(&params, &clock, &abort, Box::new(MemBlockFiles::default()))).unwrap();
    startup_over(&mut v, Box::new(NullConnector), Box::new(NoFlush));
    imported(&mut v);
    (params, v)
}

#[derive(Default)]
struct CountedRead {
    calls: AtomicUsize,
    answer: Option<Result<(), String>>,
}

impl MembersRead for CountedRead {
    fn members(
        &self,
        _: LlmqType,
        _: &BlockHash,
    ) -> Result<Option<QuorumMembers<Arc<Dmn>>>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match &self.answer {
            None => Ok(None),
            Some(Ok(())) => Ok(Some(Arc::from([]))),
            Some(Err(e)) => Err(e.clone()),
        }
    }
}

fn base() -> TipRef {
    TipRef {
        height: 24,
        hash: BlockHash::from([3; 32]),
    }
}

/// Access #1 is one facade read per `all_members` call: the members as read, none once V has
/// stopped, and a failed read is the phase thread's fault.
// Core: v24.0.0 src/llmq/dkgsession.cpp:92 CDKGSession::Init
#[test]
fn facade_members_make_one_read_per_call() {
    let members = FacadeMembers(CountedRead {
        answer: Some(Ok(())),
        ..CountedRead::default()
    });
    assert!(members.all_members(LlmqType::LlmqTest, &base()).is_empty());
    assert_eq!(members.0.calls.load(Ordering::SeqCst), 1);
    assert!(members.all_members(LlmqType::LlmqTest, &base()).is_empty());
    assert_eq!(members.0.calls.load(Ordering::SeqCst), 2);
    let stopped = FacadeMembers(CountedRead::default());
    assert!(stopped.all_members(LlmqType::LlmqTest, &base()).is_empty());
    let failed = FacadeMembers(CountedRead {
        answer: Some(Err("read failed".into())),
        ..CountedRead::default()
    });
    let fault = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        failed.all_members(LlmqType::LlmqTest, &base())
    }));
    assert!(fault.is_err());
    assert_eq!(failed.0.calls.load(Ordering::SeqCst), 1);
}

/// Route B's members on a V without the members facade (a node without evo state): V drops the
/// read unrun, which the phase threads see as V stopped.
#[test]
fn route_b_members_read_none_without_a_facade() {
    let (params, mut v) = v();
    let genesis = genesis_block(&params).hash();
    let read = MembersRead::members(v.handle(), LlmqType::LlmqTest, &genesis);
    assert!(matches!(read, Ok(None)), "{read:?}");
    v.stop().unwrap();
}

/// `ancestor_hash` walks back from the tip's own entry, found by its hash: a tip on a branch the
/// active chain left gets its branch's ancestors, never the active chain's at that height.
// Core: v24.0.0 src/chain.cpp:85-107 CBlockIndex::GetAncestor
#[test]
fn route_b_chain_walks_back_from_the_tip_hash() {
    let (params, mut v) = v();
    let genesis = genesis_block(&params);
    let main = branch(&params, &genesis, 0, 3, 0);
    let side = branch(&params, &genesis, 0, 2, 1);
    for block in main.iter().chain(&side) {
        let r = v.handle().process_block(Arc::clone(block), true, None, true).recv();
        assert!(r.is_ok_and(|r| r.accepted));
    }
    let chain = RouteBChain {
        chain: v.handle().clone(),
        params: Arc::clone(&params),
    };
    let tip = chain.current_tip().expect("a tip");
    assert_eq!((tip.height, tip.hash), (3, main[2].hash()));
    let side_tip = chain.lookup(&QuorumHash::from(*side[1].hash().as_bytes())).expect("indexed");
    assert_eq!((side_tip.height, side_tip.hash), (2, side[1].hash()));
    assert_eq!(chain.ancestor_hash(&side_tip, 1), side[0].hash());
    assert_ne!(side[0].hash(), main[0].hash());
    assert_eq!(chain.ancestor_hash(&side_tip, 0), genesis.hash());
    assert_eq!(chain.ancestor_hash(&side_tip, 2), side[1].hash());
    assert_eq!(chain.ancestor_hash(&tip, 1), main[0].hash());
    assert!(chain.lookup(&QuorumHash::from([9; 32])).is_none());
    v.stop().unwrap();
}

/// The pure reads: DIP3, V19 and rotation from the chain parameters.
// Core: v24.0.0 src/deploymentstatus.h:14-18, :65-68; src/llmq/options.cpp:50-62
#[test]
fn route_b_chain_reads_deployments_from_the_parameters() {
    let (params, mut v) = v();
    let chain = RouteBChain {
        chain: v.handle().clone(),
        params: Arc::clone(&params),
    };
    let dip3 = params.consensus.dip0003_enforcement.0.to_u32() as i32;
    assert!(!chain.dip3_enforced(dip3 - 1) && chain.dip3_enforced(dip3));
    let v19 = params.consensus.deployment_height(BuriedDeployment::V19).to_u32() as i32;
    let at = |height| TipRef {
        height,
        hash: BlockHash::from([0; 32]),
    };
    assert!(!chain.v19_after(&at(v19 - 2)) && chain.v19_after(&at(v19 - 1)));
    let dip24 = params.consensus.deployment_height(BuriedDeployment::Dip0024).to_u32();
    let rotated = params
        .consensus
        .llmq_params()
        .map(|(_, p)| *p)
        .find(|p| p.use_rotation)
        .expect("regtest has a rotated type");
    let interval = u32::from(rotated.dkg_interval);
    let first = dip24.div_ceil(interval).max(1) * interval;
    assert!(chain.rotation_enabled(&rotated, &at(first as i32)));
    assert!(!chain.rotation_enabled(&rotated, &at(first as i32 - 1)));
    let plain = LlmqParams {
        use_rotation: false,
        ..rotated
    };
    assert!(!chain.rotation_enabled(&plain, &at(first as i32)));
    assert!(!chain.snapshot_unvalidated());
    v.stop().unwrap();
}

fn sim() -> Sim {
    let params =
        Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap());
    let identity = local_identity(&params, &IdentityOptions::new()).unwrap();
    Sim::new(params, identity)
}

/// `ForEachNode`'s peers: only the fully connected ones (`fSuccessfullyConnected` and not
/// `fDisconnect`), in the table's order.
// Core: v24.0.0 src/net.h:1353-1359 CConnman::FullyConnectedOnly
#[test]
fn conn_facts_take_only_fully_connected_peers_in_table_order() {
    let sim = sim();
    let peers: Vec<_> = (1..=5)
        .map(|n| {
            let peer = sim.connect(n, ConnectionType::Inbound, Permissions::NONE);
            assert!(sim.core.try_mark_verified(peer.handle.id(), [n; 32], [n; 32]));
            peer
        })
        .collect();
    for n in [4, 1, 2, 5] {
        peers[n - 1].handle.set_successfully_connected_for_tests();
    }
    sim.core.disconnect(peers[1].handle.id(), dash_p2p::Why::Discouraged);
    let seen: Vec<[u8; 32]> = PeerTable::fully_connected(&*sim.core)
        .iter()
        .map(|f| *f.verified_pro_tx.as_bytes())
        .collect();
    assert_eq!(seen, [[1; 32], [4; 32], [5; 32]]);
    let addr = |n: usize| peers[n - 1].handle.addr().service.to_string();
    assert_eq!(
        PeerTable::verified_addrs(&*sim.core),
        [([1; 32], addr(1)), ([4; 32], addr(4)), ([5; 32], addr(5))]
    );
}

struct CountedPeers(AtomicUsize);

impl PeerTable for CountedPeers {
    fn fully_connected(&self) -> Vec<ConnFacts> {
        self.0.fetch_add(1, Ordering::SeqCst);
        vec![ConnFacts {
            verified_pro_tx: ProTxHash::from([1; 32]),
            version: 0,
            masternode_connection: false,
            relay_txs: false,
            services: 0,
        }]
    }

    fn verified_addrs(&self) -> Vec<([u8; 32], String)> {
        unreachable!("only `quorum dkgstatus` reads the addresses")
    }
}

struct NoMeta;

impl MetaFacts for NoMeta {
    fn outbound_failed_too_many(&self, pro_tx: &ProTxHash) -> bool {
        pro_tx.as_bytes()[0] == 1
    }

    fn platform_banned(&self, pro_tx: &ProTxHash) -> bool {
        pro_tx.as_bytes()[0] == 2
    }
}

/// With PoSe off for the type (spork 23 at its default), the snapshot reads nothing else.
// Core: v24.0.0 src/active/dkgsession.cpp:259-261
#[test]
fn conn_facts_read_nothing_with_pose_off() {
    let params = regtest();
    let clock: Arc<dyn Clock> = Arc::new(MockClock::at(1_296_688_662));
    let sporks = crate::sporks::spork_manager(&dash_args::ArgsManager::new(), &params, clock)
        .expect("sporkman");
    let peers = Arc::new(CountedPeers(AtomicUsize::new(0)));
    let facts = PeerConnFacts {
        peers: Arc::clone(&peers) as _,
        sporks,
        meta: Arc::new(NoMeta),
    };
    let members = [ProTxHash::from([1; 32]), ProTxHash::from([2; 32])];
    assert_eq!(facts.snapshot(LlmqType::LlmqTest, &members), ConnSnapshot::default());
    assert_eq!(peers.0.load(Ordering::SeqCst), 0);
}

#[derive(Default)]
struct Relayed(Mutex<Vec<Inventory>>);

impl InvRelay for Relayed {
    fn relay_inv(&self, inv: &Inventory) {
        self.0.lock().unwrap().push(*inv);
    }
}

#[derive(Default)]
struct Pool(Mutex<Vec<[u8; 32]>>);

impl MineableAdd for Pool {
    fn add(&self, qc: &P2pCommitment) -> Option<[u8; 32]> {
        let hash = *qc.quorum_hash().as_bytes();
        let mut held = self.0.lock().unwrap();
        (!held.contains(&hash)).then(|| {
            held.push(hash);
            hash
        })
    }
}

/// The round's `AddMineableCommitment` then `PeerRelayInv`: added once, a duplicate is `None`,
/// and the inv, `MSG_QUORUM_FINAL_COMMITMENT`, goes out only for the added one. The pool's own
/// once-only answer is dashd-chainstate's `a_mineable_commitment_is_added_once`.
// Core: v24.0.3 src/llmq/blockprocessor.cpp:852-879, src/llmq/net_dkg.cpp:869-873
#[test]
fn a_mineable_commitment_is_added_once_and_relayed_once() {
    let params = regtest();
    let t = LlmqType::LlmqTest;
    let qc = null_commitment(t, params.consensus.llmq(t).unwrap(), QuorumHash::from([5; 32]), 1, 0);
    let relay = Arc::new(Relayed::default());
    let sink = NodeMineable {
        pool: Arc::new(Pool::default()),
        relay: Arc::clone(&relay) as _,
    };
    let mut added = Vec::new();
    for _ in 0..2 {
        let got = sink.add(&qc);
        if let Some(hash) = got {
            sink.relay_inv(&hash);
        }
        added.push(got);
    }
    let hash = added[0].expect("the pool took it");
    assert_eq!(added[1], None, "the duplicate");
    let relayed = relay.0.lock().unwrap().clone();
    assert_eq!(relayed, [Inventory::new(InvType::QuorumFinalCommitment, hash.into())]);
}

/// The wired pool on a V without the members facade takes nothing, so nothing is relayed.
#[test]
fn the_wired_pool_takes_nothing_without_a_facade() {
    let (params, mut v) = v();
    let t = LlmqType::LlmqTest;
    let qc = null_commitment(t, params.consensus.llmq(t).unwrap(), QuorumHash::from([5; 32]), 1, 0);
    assert_eq!(MineableAdd::add(v.handle(), &qc), None);
    v.stop().unwrap();
}

struct NoPeers;

impl PeerTable for NoPeers {
    fn fully_connected(&self) -> Vec<ConnFacts> {
        Vec::new()
    }

    fn verified_addrs(&self) -> Vec<([u8; 32], String)> {
        Vec::new()
    }
}

/// A masternode's view over [`NodeDkgStatus`]'s sessions: its proTxHash and the verified peers.
struct ActiveAt {
    inner: NodeDkgStatus,
    me: [u8; 32],
    connected: Vec<([u8; 32], String)>,
}

impl DkgStatusSource for ActiveAt {
    fn debug_json(&self, detail: i32) -> UniValue {
        self.inner.debug_json(detail)
    }

    fn active_pro_tx(&self) -> Option<[u8; 32]> {
        Some(self.me)
    }

    fn connected_pro_txs(&self) -> Vec<([u8; 32], String)> {
        self.connected.clone()
    }

    fn all_members_connected(&self, t: LlmqType) -> bool {
        self.inner.all_members_connected(t)
    }

    fn session_count(&self) -> usize {
        self.inner.session_count()
    }
}

/// `quorum dkgstatus` at one active session, against Core's writer: `CDKGDebugManager::ToJson`;
/// then per entry the type and index, the base and the tip, and each of `GetQuorumConnections`'
/// members in its set's order, a connected one with its first node's address; then each mineable
/// commitment as `CFinalCommitment::ToJson`.
// Core: v24.0.0 src/rpc/quorums.cpp:336-454, src/llmq/debug.cpp:19-152, src/llmq/core_write.cpp:15-31
#[test]
fn dkgstatus_has_cores_shape_at_one_active_session() {
    let params = regtest();
    let t = LlmqType::LlmqTest;
    let llmqs: Vec<_> = params.consensus.llmq_params().map(|(t, p)| (t, *p)).collect();
    let debug = Arc::new(DebugManager::new(llmqs, || 1_700_000_000));
    let hash = QuorumHash::from([7; 32]);
    debug.init(t, 0, &hash, 24);
    debug.mark_phase_advanced(t, 0, dashd_quorums::dkg::QuorumPhase::Contribute);
    debug.update_session(t, 0, |s| {
        s.sent_contributions = true;
        true
    });
    debug.update_member(t, 0, 1, |m| {
        m.received_contribution = true;
        true
    });
    let clock: Arc<dyn Clock> = Arc::new(MockClock::at(1_700_000_000));
    let members: Vec<[u8; 32]> = (1..=3).map(|i| [i; 32]).collect();
    let status = ActiveAt {
        inner: NodeDkgStatus {
            debug,
            src: NodeDebugSource {
                params: Arc::clone(&params),
                members: Arc::new(CountedRead::default()),
            },
            active: None,
            peers: Arc::new(NoPeers),
            sporks: crate::sporks::spork_manager(&dash_args::ArgsManager::new(), &params, clock)
                .unwrap(),
        },
        me: members[0],
        connected: vec![(members[1], "10.0.0.2:19899".into()), (members[1], "10.0.0.3:5".into())],
    };
    let llmq = *params.consensus.llmq(t).unwrap();
    let base = BlockHash::from([7; 32]);
    let reads = vec![ConnRead {
        llmq_type: t,
        params: llmq,
        quorum_index: 0,
        base: Some(ConnBase {
            height: 24,
            hash: base,
            tip_height: 30,
            members: members.clone(),
        }),
    }];
    let mineable = vec![null_commitment(t, &llmq, hash, 4, 0)];
    let ret = crate::rpc::evo::write_dkg_status(Some(&status), 0, (reads, mineable));

    use dashd_masternode::mnconn::{LlmqTopology, QuorumTopology as _};
    let all = LlmqTopology.quorum_connections(&llmq, &members, members[0], false, false);
    let outbound = LlmqTopology.quorum_connections(&llmq, &members, members[0], true, false);
    let mut all: Vec<_> = all.into_iter().collect();
    all.sort_unstable();
    assert!(!all.is_empty(), "a member connects to the others");
    let conns: Vec<String> = all
        .iter()
        .map(|m| {
            format!(
                r#"{{"proTxHash":"{}",{},"outbound":{}}}"#,
                ProTxHash::from(*m),
                if *m == members[1] {
                    r#""connected":true,"address":"10.0.0.2:19899""#
                } else {
                    r#""connected":false"#
                },
                outbound.contains(m)
            )
        })
        .collect();
    let expected = format!(
        concat!(
            r#"{{"time":1700000000,"timeStr":"2023-11-14T22:13:20Z","#,
            r#""session":[{{"llmqType":"llmq_test","quorumIndex":0,"status":{{"llmqType":{t},"#,
            r#""quorumHash":"{hash}","quorumHeight":24,"phase":2,"sentContributions":true,"#,
            r#""sentComplaint":false,"sentJustification":false,"sentPrematureCommitment":false,"#,
            r#""aborted":false,"badMembers":0,"weComplain":0,"receivedContributions":1,"#,
            r#""receivedComplaints":0,"receivedJustifications":0,"receivedPrematureCommitments":0}}}}],"#,
            r#""quorumConnections":[{{"llmqType":"llmq_test","quorumIndex":0,"#,
            r#""pQuorumBaseBlockIndex":24,"quorumHash":"{base}","pindexTip":30,"quorumConnections":[{conns}]}}],"#,
            r#""minableCommitments":[{{"version":4,"llmqType":{t},"quorumHash":"{hash}","#,
            r#""quorumIndex":0,"signersCount":0,"signers":"00","validMembersCount":0,"#,
            r#""validMembers":"00","quorumPublicKey":"{zero:096}","quorumVvecHash":"{zero:064}","#,
            r#""quorumSig":"{zero:0192}","membersSig":"{zero:0192}"}}]}}"#
        ),
        hash = hash,
        base = base,
        conns = conns.join(","),
        t = t.to_base(),
        zero = 0,
    );
    assert_eq!(ret.write(), expected);
}

/// `quorum dkginfo`'s `active_dkgs`: the debug manager's sessions, one per type and index.
// Core: v24.0.2 src/rpc/quorums.cpp:1046-1049, src/llmq/debug.cpp:121-124
#[test]
fn dkginfo_active_dkgs_counts_the_debug_managers_sessions() {
    let params = regtest();
    let llmqs: Vec<_> = params.consensus.llmq_params().map(|(t, p)| (t, *p)).collect();
    let debug = Arc::new(DebugManager::new(llmqs, || 1_700_000_000));
    let clock: Arc<dyn Clock> = Arc::new(MockClock::at(1_700_000_000));
    let status = NodeDkgStatus {
        debug: Arc::clone(&debug),
        src: NodeDebugSource {
            params: Arc::clone(&params),
            members: Arc::new(CountedRead::default()),
        },
        active: None,
        peers: Arc::new(NoPeers),
        sporks: crate::sporks::spork_manager(&dash_args::ArgsManager::new(), &params, clock)
            .unwrap(),
    };
    assert_eq!(status.session_count(), 0);
    let hash = QuorumHash::from([7; 32]);
    debug.init(LlmqType::LlmqTest, 0, &hash, 24);
    assert_eq!(status.session_count(), 1);
    debug.init(LlmqType::LlmqTestDip0024, 1, &hash, 25);
    debug.init(LlmqType::LlmqTest, 0, &hash, 48);
    assert_eq!(status.session_count(), 2);
    debug.reset(LlmqType::LlmqTest, 0);
    assert_eq!(status.session_count(), 1);
}

/// A plain node has no session source: no `session` key, and the entries carry only the type.
// Core: v24.0.0 src/rpc/quorums.cpp:363-367, :386
#[test]
fn dkgstatus_off_a_masternode_has_no_sessions_or_connections() {
    let params = regtest();
    let t = LlmqType::LlmqTest;
    let reads = vec![ConnRead {
        llmq_type: t,
        params: *params.consensus.llmq(t).unwrap(),
        quorum_index: 0,
        base: None,
    }];
    let ret = crate::rpc::evo::write_dkg_status(None, 0, (reads, Vec::new()));
    assert_eq!(
        ret.write(),
        r#"{"quorumConnections":[{"llmqType":"llmq_test","quorumIndex":0}],"minableCommitments":[]}"#
    );
}

/// `d-q-tip` with the check of the tip at `parked` waiting, tips 143 to `last` posted, and the
/// DKG taking tip 144: the order in which the checks and the DKG ran. `wait` is how long the DKG
/// gets before the parked check goes on.
fn quorum_checks_and_dkg_tip(parked: i32, last: u32, wait: Duration) -> Vec<String> {
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc::Receiver;

    use dashd_quorums::tip::{
        NetQuorumTip, QuorumConnectionsCheck, Tip, TipFault, TipSteps, TipWorker,
    };
    use dashd_quorums::{Role, TipRef};

    type Log = Arc<Mutex<Vec<String>>>;

    /// The check of the tip at `parked` waits on `gate`, as CH5's did on its V reads.
    struct GatedCheck {
        parked: i32,
        gate: Mutex<Receiver<()>>,
        log: Log,
    }

    impl QuorumConnectionsCheck for GatedCheck {
        fn check(&self, _: LlmqType, _: &LlmqParams, tip: &TipRef, _: &Role) {
            if tip.height == self.parked {
                let _ = self.gate.lock().unwrap().recv();
            }
            self.log.lock().unwrap().push(format!("check {}", tip.height));
        }
    }

    struct NoSteps;

    impl TipSteps for NoSteps {
        fn cleanup_expired_data_requests(&self) {}
        fn trigger_recovery(&self, _: Role, _: &Tip) -> Result<(), TipFault> {
            Ok(())
        }
        fn start_cleanup_old_quorum_data(&self, _: &Tip) {}
    }

    struct Sessions(Log);

    impl ActiveDuties for Sessions {
        fn updated_block_tip(&self, new: BlockId, _: bool) {
            self.0.lock().unwrap().push(format!("dkg {}", new.0));
        }
    }

    let log = Log::default();
    let (release, gate) = channel();
    let p = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    let llmqs = vec![(LlmqType::LlmqTest, *p.consensus.llmq(LlmqType::LlmqTest).unwrap())];
    let role = Role::Masternode {
        pro_tx: None,
        watching: false,
    };
    let tip = NetQuorumTip::new(Arc::new(move || role), Arc::new(|| true), llmqs, NoSteps)
        .with_connections_check(Arc::new(GatedCheck {
            parked,
            gate: Mutex::new(gate),
            log: Arc::clone(&log),
        }));
    let resolve = Box::new(|id: BlockId| {
        Some(Tip {
            id,
            at: TipRef {
                height: id.0 as i32,
                hash: BlockHash::from([id.0 as u8; 32]),
            },
        })
    });
    let (worker, handle) =
        TipWorker::spawn(tip, resolve, Arc::new(AtomicBool::new(true)), Box::new(|_| {})).unwrap();
    let dkg = AfterQuorumTip {
        barrier: worker.barrier(),
        duties: Arc::new(Sessions(Arc::clone(&log))),
    };
    for tip in 143..=last {
        worker.updated_block_tip(BlockId(tip), None, false);
    }
    let (done, taken) = channel();
    let dkg = std::thread::spawn(move || {
        dkg.updated_block_tip(BlockId(144), false);
        let _ = done.send(());
    });
    let _ = taken.recv_timeout(wait);
    release.send(()).unwrap();
    dkg.join().unwrap();
    worker.close();
    handle.join().unwrap();
    std::mem::take(&mut *log.lock().unwrap())
}

/// BL-945, CH5's q-1 interleaving: `d-q-tip` is still in tip 143's `CheckQuorumConnections` when
/// the DKG's worker takes tip 144. The DKG waits until the check for every tip up to its own has
/// finished, as Core's one validation-interface queue orders them, so the stale check runs before
/// the new session's `EnsureQuorumConnections` and cannot remove its connections.
// Core: v24.0.0 src/init.cpp:2167, :2210; src/llmq/net_quorum.cpp:390-405, :438-497
#[test]
fn a_dkg_tip_waits_for_the_quorum_checks_posted_before_it() {
    let order = quorum_checks_and_dkg_tip(143, 144, Duration::from_secs(1));
    assert_eq!(order, ["check 143", "check 144", "dkg 144"]);
}

/// BL-1400: `d-q-tip` is behind, with tip 145 posted as well. The DKG takes tip 144 without
/// waiting for the later tip's check.
#[test]
fn a_dkg_tip_does_not_wait_for_the_checks_of_later_tips() {
    let order = quorum_checks_and_dkg_tip(145, 145, Duration::from_secs(20));
    assert_eq!(order, ["check 143", "check 144", "dkg 144", "check 145"]);
}

/// The observer's duties: each tip waits for its gate, and the tip at `panics` panics.
struct GatedDuties {
    gate: Mutex<std::sync::mpsc::Receiver<()>>,
    panics: Option<BlockId>,
    taken: Mutex<Vec<BlockId>>,
}

impl ActiveDuties for GatedDuties {
    fn updated_block_tip(&self, new: BlockId, _: bool) {
        let _ = self.gate.lock().unwrap().recv();
        self.taken.lock().unwrap().push(new);
        assert_ne!(self.panics, Some(new), "planted");
    }
}

/// BL-1400: V passes a release point while the observer's `dkg-tip` has five tips open and waits
/// for all of them with a sixth. Tips the listener doesn't send are not counted. After a panic
/// the worker does nothing more, but finishes what it is sent, so V goes on.
// Core: v24.0.0 src/validation.cpp:3727-3733 LimitValidationInterfaceQueue
#[test]
fn v_waits_for_an_observer_that_is_too_far_behind() {
    use dashd_chainstate::chain::signals::Blocking;

    for panics in [None, Some(BlockId(2))] {
        let (tx, rx) = channel();
        let (open, gate) = channel();
        let backlog = Arc::new(TipBacklog::default());
        let run = backlog.run();
        let duties = Arc::new(GatedDuties {
            gate: Mutex::new(gate),
            panics,
            taken: Mutex::default(),
        });
        let abort = Arc::new(RecordingAbort::default());
        let worker = {
            let (duties, abort) = (Arc::clone(&duties), Arc::clone(&abort));
            std::thread::spawn(move || observer_worker(rx, &run, &*duties, &*abort))
        };
        let listener = Arc::new(ObserverListener {
            tx: Mutex::new(tx),
            backlog,
        });
        for id in 1..=5 {
            listener.updated_block_tip(BlockId(id), None, false);
            listener.updated_block_tip(BlockId(id), Some(BlockId(id)), false);
            listener.updated_block_tip(BlockId(id), None, true);
        }
        let passes = || {
            let (done, passed) = channel();
            let listener = Arc::clone(&listener);
            std::thread::spawn(move || done.send(listener.release_point(&mut Blocking)));
            passed
        };
        assert_eq!(
            passes().recv_timeout(Duration::from_secs(20)),
            Ok(Ok(())),
            "V passes with five tips open"
        );
        listener.updated_block_tip(BlockId(6), None, false);
        let sixth = passes();
        assert!(sixth.recv_timeout(Duration::from_millis(200)).is_err(), "V waits with six");
        for _ in 0..6 {
            open.send(()).unwrap();
        }
        assert_eq!(sixth.recv_timeout(Duration::from_secs(20)), Ok(Ok(())), "V goes on");
        drop(listener);
        worker.join().unwrap();
        let taken = duties.taken.lock().unwrap().len();
        assert_eq!(
            taken,
            if panics.is_some() {
                2
            } else {
                6
            }
        );
        assert_eq!(abort.messages().len(), usize::from(panics.is_some()));
    }
}
