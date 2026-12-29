//! The network side: received queues (`dsq`) on a masternode and a client, received DSTXes
//! (`ValidateDSTX`), and the relay rules of Dash Core v24.0.0's `net_processing.cpp` that the
//! peer manager (P6a) applies.

mod common;

use std::collections::BTreeMap;

use common::*;
use dash_coinjoin::denom::SMALLEST_DENOMINATION;
use dash_coinjoin::dstx::{
    self, DSTX_PRIORITY_DELTA, DSTX_TIMEOUT, DstxChain, DstxManager, DstxScore, DstxValidation,
    can_announce_dstx_to, validate_dstx,
};
use dash_coinjoin::queue::{
    ClientQueueSessions, DsqOutcome, MAX_MIXING_TXES, MasternodeMixing, MixingCounters,
    MixingMasternode, QueueManager, TipMasternodes, client_process_dsq,
};
use dash_coinjoin::relay::{
    DsqRelay, TxInvKind, WantsDsq, announce_inv_kind, dsq_relay, dstx_for_getdata, relay_inv_kind,
    wants_dsq_after_senddsq,
};
use dash_coinjoin::server::ServerSession;
use dash_p2p_core::{DsQueue, DsTx, ProtocolVersion};
use dash_primitives::{OutPoint, TxHash};
use dash_types::Hashable;

/// A masternode and its operator key.
struct Mn {
    op: Operator,
    info: MixingMasternode,
}

impl Mn {
    fn new(seed: u8) -> Self {
        let op = Operator::new(seed);
        let info = MixingMasternode {
            pro_tx_hash: u256(seed),
            collateral: outpoint(u256(0x80 | seed), 1),
            operator_key: op.public(),
        };
        Self {
            op,
            info,
        }
    }

    fn queue(&self, denom: i32, time: i64, ready: bool) -> DsQueue {
        let mut dsq = DsQueue::new(denom, self.info.pro_tx_hash, time, ready, Vec::new());
        dsq = dash_p2p_core::DsQueue::new(
            dsq.denom(),
            dsq.pro_tx_hash(),
            dsq.time(),
            dsq.ready(),
            self.op.sign(&dsq.signature_hash()),
        );
        dsq
    }

    fn dstx(&self, ins: usize, outs: usize) -> DsTx {
        self.dstx_at(ins, outs, NOW)
    }

    fn dstx_at(&self, ins: usize, outs: usize, sig_time: i64) -> DsTx {
        let inputs = (0..ins).map(|i| txin(outpoint(u256(2), i as u32))).collect();
        let outputs = (0..outs).map(|i| txout(SMALLEST_DENOMINATION, p2pkh(i as u8))).collect();
        let mut d = DsTx::new(tx(inputs, outputs), self.info.pro_tx_hash, Vec::new(), sig_time);
        d = dash_p2p_core::DsTx::new(
            d.tx().clone(),
            d.pro_tx_hash(),
            self.op.sign(&dstx::dstx_signature_hash(&d)),
            d.sig_time(),
        );
        d
    }
}

/// The tip's masternode list.
struct List {
    mns: Vec<MixingMasternode>,
    enabled: i32,
}

impl TipMasternodes for List {
    fn valid_mn(&self, pro_tx_hash: &TxHash) -> Option<MixingMasternode> {
        self.mns.iter().find(|m| m.pro_tx_hash == *pro_tx_hash).cloned()
    }

    fn enabled_count(&self) -> i32 {
        self.enabled
    }
}

fn list(mns: &[&Mn]) -> List {
    List {
        mns: mns.iter().map(|m| m.info.clone()).collect(),
        enabled: 10,
    }
}

// ---------------------------------------------------------------------------------------------
// CCoinJoinServer::ProcessDSQUEUE (server.cpp:128)
// ---------------------------------------------------------------------------------------------

/// A masternode's session, which keeps the queues it receives (`m_queueman`).
fn server() -> ServerSession<u8> {
    ServerSession::new(mainnet_limits())
}

#[test]
fn server_dsq_accepts_relays_and_counts() {
    let mn = Mn::new(1);
    let mns = list(&[&mn]);
    let mut session = server();
    let mut counters = MixingCounters::default();

    let dsq = mn.queue(SMALLEST, NOW, false);
    let hash = dsq.hash();
    assert_eq!(session.process_dsq(&mut counters, &mns, dsq.clone(), NOW), DsqOutcome::Relay(hash));
    assert_eq!(session.queues().len(), 1);
    assert_eq!(session.queues().queues()[0].masternode_outpoint, mn.info.collateral);
    assert_eq!(counters.dsq_count, 1);
    assert_eq!(
        counters.masternodes[&mn.info.pro_tx_hash],
        MasternodeMixing {
            last_dsq: 1,
            mixing_tx_count: 0
        }
    );

    // A `getdata` for `MSG_DSQ` is answered from the queue manager (`CCoinJoinServer::
    // ProcessGetData`, server.cpp:1450-1460, through net_processing.cpp:3075-3078).
    assert_eq!(session.queues().queue_from_hash(&hash).map(|q| &q.dsq), Some(&dsq));

    // The same masternode and readiness again: a duplicate, not kept and not served.
    let later = mn.queue(SMALLEST, NOW + 1, false);
    let later_hash = later.hash();
    assert_eq!(
        session.process_dsq(&mut counters, &mns, later, NOW),
        DsqOutcome::Duplicate(mn.info.collateral)
    );
    assert_eq!(session.queues().len(), 1);
    assert!(session.queues().queue_from_hash(&later_hash).is_none());
}

#[test]
fn server_dsq_rejections() {
    let mn = Mn::new(1);
    let stranger = Mn::new(2);
    let mns = list(&[&mn]);
    let run = |dsq: DsQueue| server().process_dsq(&mut MixingCounters::default(), &mns, dsq, NOW);

    assert_eq!(run(mn.queue(3, NOW, false)), DsqOutcome::Misbehaving(10));
    let mut no_mn = mn.queue(SMALLEST, NOW, false);
    no_mn = dash_p2p_core::DsQueue::new(
        no_mn.denom(),
        TxHash::from_lendian([0; 32]),
        no_mn.time(),
        no_mn.ready(),
        no_mn.sig().clone(),
    );
    assert_eq!(run(no_mn), DsqOutcome::Misbehaving(100));
    assert_eq!(run(stranger.queue(SMALLEST, NOW, false)), DsqOutcome::Misbehaving(10));
    assert_eq!(run(mn.queue(SMALLEST, NOW - 31, false)), DsqOutcome::Ignored);
    let mut forged = mn.queue(SMALLEST, NOW, false);
    forged = dash_p2p_core::DsQueue::new(
        forged.denom(),
        forged.pro_tx_hash(),
        forged.time(),
        forged.ready(),
        stranger.queue(SMALLEST, NOW, false).sig().clone(),
    );
    assert_eq!(run(forged), DsqOutcome::Misbehaving(10));
    // A masternode only relays the queues that open sessions.
    assert_eq!(run(mn.queue(SMALLEST, NOW, true)), DsqOutcome::Ignored);
}

/// `IsMixingThresholdExceeded` (meta.cpp:93): a masternode's next queue waits for a fifth of the
/// enabled masternodes' queues. Each queue goes to a fresh session so that only the counters
/// carry over.
#[test]
fn server_dsq_mixing_threshold() {
    let a = Mn::new(1);
    let b = Mn::new(2);
    let mns = List {
        mns: vec![a.info.clone(), b.info.clone()],
        enabled: 10,
    };
    let mut counters = MixingCounters::default();
    let mut run =
        |m: &Mn| server().process_dsq(&mut counters, &mns, m.queue(SMALLEST, NOW, false), NOW);

    assert!(matches!(run(&a), DsqOutcome::Relay(_)));
    // last_dsq 1 + 10 / 5 > 1: too soon.
    assert_eq!(run(&a), DsqOutcome::TooMany(a.info.pro_tx_hash));
    assert!(matches!(run(&b), DsqOutcome::Relay(_)));
    // 1 + 2 > 2: still too soon; one more queue elsewhere and it is a's turn.
    assert_eq!(run(&a), DsqOutcome::TooMany(a.info.pro_tx_hash));
    counters.dsq_count += 1;
    let mut run =
        |m: &Mn| server().process_dsq(&mut counters, &mns, m.queue(SMALLEST, NOW, false), NOW);
    assert!(matches!(run(&a), DsqOutcome::Relay(_)));

    assert!(!counters.is_mixing_threshold_exceeded(&u256(9), 10));
}

// ---------------------------------------------------------------------------------------------
// CJWalletManagerImpl::ProcessDSQueue (walletman.cpp:243)
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Sessions {
    waiting_on: Option<TxHash>,
    mixing_on: Option<OutPoint>,
    submitted: Vec<TxHash>,
}

impl ClientQueueSessions for Sessions {
    fn try_submit_denominate(&mut self, pro_tx_hash: &TxHash) -> bool {
        if self.waiting_on == Some(*pro_tx_hash) {
            self.submitted.push(*pro_tx_hash);
            return true;
        }
        false
    }

    fn is_mixing_on(&self, collateral: &OutPoint) -> bool {
        self.mixing_on == Some(*collateral)
    }
}

#[test]
fn client_dsq() {
    let mn = Mn::new(1);
    let mns = list(&[&mn]);
    let mut queues = QueueManager::default();
    let mut counters = MixingCounters::default();
    let mut sessions = Sessions::default();

    // A new queue is added, untried.
    let dsq = mn.queue(SMALLEST, NOW, false);
    assert_eq!(
        client_process_dsq(&mut queues, &mut counters, &mns, &mut sessions, dsq.clone(), NOW),
        DsqOutcome::Added
    );
    assert!(!queues.queues()[0].tried);
    // Again, or another with the same readiness: ignored.
    assert_eq!(
        client_process_dsq(&mut queues, &mut counters, &mns, &mut sessions, dsq, NOW),
        DsqOutcome::Ignored
    );
    let other = mn.queue(SMALLEST, NOW + 1, false);
    assert_eq!(
        client_process_dsq(&mut queues, &mut counters, &mns, &mut sessions, other, NOW),
        DsqOutcome::Ignored
    );

    // The ready queue of the masternode a session waits on: the session submits.
    sessions.waiting_on = Some(mn.info.pro_tx_hash);
    let ready = mn.queue(SMALLEST, NOW, true);
    assert_eq!(
        client_process_dsq(&mut queues, &mut counters, &mns, &mut sessions, ready, NOW),
        DsqOutcome::Submitted
    );
    assert_eq!(sessions.submitted, vec![mn.info.pro_tx_hash]);
    assert_eq!(queues.len(), 1);
}

#[test]
fn client_dsq_marks_a_joined_queue_tried() {
    let mn = Mn::new(1);
    let mns = list(&[&mn]);
    let mut queues = QueueManager::default();
    let mut counters = MixingCounters::default();
    let mut sessions = Sessions {
        mixing_on: Some(mn.info.collateral),
        ..Sessions::default()
    };
    let dsq = mn.queue(SMALLEST, NOW, false);
    assert_eq!(
        client_process_dsq(&mut queues, &mut counters, &mns, &mut sessions, dsq, NOW),
        DsqOutcome::Added
    );
    assert!(queues.queues()[0].tried);
}

/// Core dashpay/dash#7955, "fix: reject invalid-denomination DSQUEUEs on mixing clients by
/// sharing the server validation": v24.0.3 src/test/coinjoin_queue_tests.cpp:350-393
/// `client_rejects_invalid_queues`, through src/coinjoin/coinjoin.cpp:772-810 and
/// src/coinjoin/walletman.cpp:266-282.
#[test]
fn client_dsq_rejections() {
    let mn = Mn::new(1);
    let stranger = Mn::new(2);
    let mns = list(&[&mn]);
    let mut queues = QueueManager::default();
    let mut run = |dsq: DsQueue| {
        let hash = dsq.hash();
        let outcome = client_process_dsq(
            &mut queues,
            &mut MixingCounters::default(),
            &mns,
            &mut Sessions::default(),
            dsq,
            NOW,
        );
        (outcome, queues.has_queue(&hash))
    };

    assert_eq!(run(mn.queue(999, NOW, false)), (DsqOutcome::Misbehaving(10), false));
    assert_eq!(run(mn.queue(999, NOW, true)), (DsqOutcome::Misbehaving(10), false));
    let bad_denom_no_mn = mn.queue(999, NOW, false);
    let bad_denom_no_mn = dash_p2p_core::DsQueue::new(
        bad_denom_no_mn.denom(),
        TxHash::from_lendian([0; 32]),
        bad_denom_no_mn.time(),
        bad_denom_no_mn.ready(),
        bad_denom_no_mn.sig().clone(),
    );
    assert_eq!(run(bad_denom_no_mn), (DsqOutcome::Misbehaving(10), false));
    assert_eq!(run(mn.queue(999, NOW + 31, false)), (DsqOutcome::Misbehaving(10), false));
    let no_mn = mn.queue(SMALLEST, NOW, false);
    let no_mn = dash_p2p_core::DsQueue::new(
        no_mn.denom(),
        TxHash::from_lendian([0; 32]),
        no_mn.time(),
        no_mn.ready(),
        no_mn.sig().clone(),
    );
    assert_eq!(run(no_mn), (DsqOutcome::Misbehaving(100), false));
    assert_eq!(run(stranger.queue(SMALLEST, NOW, false)), (DsqOutcome::Misbehaving(10), false));
    assert_eq!(run(mn.queue(SMALLEST, NOW + 31, false)), (DsqOutcome::Ignored, false));
    let forged = mn.queue(SMALLEST, NOW, false);
    let forged = dash_p2p_core::DsQueue::new(
        forged.denom(),
        forged.pro_tx_hash(),
        forged.time(),
        forged.ready(),
        stranger.queue(SMALLEST, NOW, false).sig().clone(),
    );
    assert_eq!(run(forged), (DsqOutcome::Misbehaving(10), false));
    // A valid queue from the same masternode is accepted.
    assert_eq!(run(mn.queue(SMALLEST, NOW, false)), (DsqOutcome::Added, true));
}

// ---------------------------------------------------------------------------------------------
// ValidateDSTX (net_processing.cpp:3642)
// ---------------------------------------------------------------------------------------------

/// The chain: tip height, V24 activation, and which masternodes each block below the tip lists.
struct Chain24 {
    tip: Option<i32>,
    v24: bool,
    v24_next: bool,
    /// Masternodes listed at each depth below the tip.
    lists: BTreeMap<i32, Vec<MixingMasternode>>,
}

impl Chain24 {
    fn with(mn: &Mn, depths: impl IntoIterator<Item = i32>) -> Self {
        Self {
            tip: Some(1_000),
            v24: false,
            v24_next: false,
            lists: depths.into_iter().map(|d| (d, vec![mn.info.clone()])).collect(),
        }
    }
}

impl DstxChain for Chain24 {
    fn tip_height(&self) -> Option<i32> {
        self.tip
    }

    fn v24_active_at_tip(&self) -> bool {
        self.v24
    }

    fn v24_active_after_tip(&self) -> bool {
        self.v24_next
    }

    fn mn_at_depth(&self, depth: i32, pro_tx_hash: &TxHash) -> Option<MixingMasternode> {
        self.lists.get(&depth)?.iter().find(|m| m.pro_tx_hash == *pro_tx_hash).cloned()
    }
}

#[test]
fn validate_dstx_accepts_and_counts() {
    let mn = Mn::new(1);
    let chain = Chain24::with(&mn, [0]);
    let d = mn.dstx(3, 3);
    let txid = dstx::txid(d.tx());
    let mut counters = MixingCounters::default();
    let v = validate_dstx(
        &DstxManager::default(),
        &mut counters,
        &chain,
        mainnet_limits(),
        &d,
        &txid,
        NOW,
    );
    assert_eq!(
        v,
        DstxValidation::Continue {
            priority_delta: DSTX_PRIORITY_DELTA,
            masternode: mn.info.pro_tx_hash
        }
    );
    assert_eq!(DSTX_PRIORITY_DELTA, 10_000_000);
    assert_eq!(counters.masternodes[&mn.info.pro_tx_hash].mixing_tx_count, 1);

    // Known already: stop, no penalty.
    let mut kept = DstxManager::default();
    kept.add(d.clone());
    assert_eq!(
        validate_dstx(&kept, &mut counters, &chain, mainnet_limits(), &d, &txid, NOW),
        DstxValidation::Stop(DstxScore::None)
    );
}

/// Core v24.0.0: net_processing.cpp:3647-3650 checks known hashes before structure (INTG-01).
#[test]
fn validate_dstx_known_hash_skips_invalid_wrapper_without_score() {
    let mn = Mn::new(1);
    let chain = Chain24::with(&mn, [0]);
    let valid = mn.dstx(3, 3);
    let txid = dstx::txid(valid.tx());
    let invalid = DsTx::new(valid.tx().clone(), u256(0), Vec::new(), valid.sig_time());
    // Core v24.0.0: coinjoin/coinjoin.cpp:106-108 rejects a wrapper naming no masternode.
    assert!(!dstx::is_valid_structure(&invalid, mainnet_limits(), false).valid);
    let mut kept = DstxManager::default();
    kept.add(valid);
    let mut counters = MixingCounters::default();
    let verdict =
        validate_dstx(&kept, &mut counters, &chain, mainnet_limits(), &invalid, &txid, NOW);
    assert_eq!(verdict, DstxValidation::Stop(DstxScore::None));
    // Core v24.0.0: net_processing.cpp:4933-4937 returns without Misbehaving for NONE.
    assert_eq!(DstxScore::None.score(), 0);
    assert!(counters.masternodes.is_empty());
    // Core v24.0.0: net_processing.cpp:3660-3671 rejects the same wrapper when unknown.
    assert_eq!(
        validate_dstx(
            &DstxManager::default(),
            &mut counters,
            &chain,
            mainnet_limits(),
            &invalid,
            &txid,
            NOW,
        ),
        DstxValidation::Stop(DstxScore::Invalid)
    );
}

#[test]
fn validate_dstx_finds_the_masternode_up_to_24_blocks_back() {
    let mn = Mn::new(1);
    let d = mn.dstx(3, 3);
    let txid = dstx::txid(d.tx());
    let run = |chain: &Chain24| {
        validate_dstx(
            &DstxManager::default(),
            &mut MixingCounters::default(),
            chain,
            mainnet_limits(),
            &d,
            &txid,
            NOW,
        )
    };
    assert!(matches!(run(&Chain24::with(&mn, [23])), DstxValidation::Continue { .. }));
    assert_eq!(run(&Chain24::with(&mn, [24])), DstxValidation::Stop(DstxScore::UnknownMasternode));
    // A short chain: only the blocks there are.
    let mut short = Chain24::with(&mn, [3]);
    short.tip = Some(2);
    assert_eq!(run(&short), DstxValidation::Stop(DstxScore::UnknownMasternode));
    short.tip = Some(3);
    assert!(matches!(run(&short), DstxValidation::Continue { .. }));
    let mut none = Chain24::with(&mn, [0]);
    none.tip = None;
    assert_eq!(run(&none), DstxValidation::Stop(DstxScore::UnknownMasternode));
    assert_eq!(DstxScore::UnknownMasternode.score(), 1);
}

#[test]
fn validate_dstx_rejections() {
    let mn = Mn::new(1);
    let chain = Chain24::with(&mn, [0]);
    let run = |d: &DsTx, counters: &mut MixingCounters, chain: &Chain24| {
        validate_dstx(
            &DstxManager::default(),
            counters,
            chain,
            mainnet_limits(),
            d,
            &dstx::txid(d.tx()),
            NOW,
        )
    };

    // Malformed: invalid, 10.
    let unbalanced = mn.dstx(3, 2);
    assert_eq!(
        run(&unbalanced, &mut MixingCounters::default(), &chain),
        DstxValidation::Stop(DstxScore::Invalid)
    );
    assert_eq!(DstxScore::Invalid.score(), 10);
    // A post-V24 shape a block before V24 here: premature, 1.
    let promo = mn.dstx(19, 10);
    let mut eve = Chain24::with(&mn, [0]);
    eve.v24_next = true;
    assert_eq!(
        run(&promo, &mut MixingCounters::default(), &eve),
        DstxValidation::Stop(DstxScore::Premature)
    );
    assert_eq!(
        run(&promo, &mut MixingCounters::default(), &chain),
        DstxValidation::Stop(DstxScore::Invalid)
    );
    eve.v24 = true;
    assert!(matches!(
        run(&promo, &mut MixingCounters::default(), &eve),
        DstxValidation::Continue { .. }
    ));

    // Too many transactions since the masternode's last queue: stop, no penalty.
    let d = mn.dstx(3, 3);
    let mut busy = MixingCounters::default();
    busy.masternodes.insert(
        mn.info.pro_tx_hash,
        MasternodeMixing {
            last_dsq: 1,
            mixing_tx_count: MAX_MIXING_TXES + 1,
        },
    );
    assert_eq!(run(&d, &mut busy, &chain), DstxValidation::Stop(DstxScore::None));
    busy.masternodes.get_mut(&mn.info.pro_tx_hash).unwrap().mixing_tx_count = MAX_MIXING_TXES;
    assert!(matches!(run(&d, &mut busy, &chain), DstxValidation::Continue { .. }));

    // Signed by another key: invalid.
    let mut forged = d.clone();
    forged = dash_p2p_core::DsTx::new(
        forged.tx().clone(),
        forged.pro_tx_hash(),
        Mn::new(2).dstx(3, 3).sig().clone(),
        forged.sig_time(),
    );
    let mut counters = MixingCounters::default();
    assert_eq!(run(&forged, &mut counters, &chain), DstxValidation::Stop(DstxScore::Invalid));
    // Nothing was counted.
    assert!(counters.masternodes.is_empty());
}

/// Core v24.0.7: net_processing.cpp:3680-3683 (V7-10).
#[test]
fn validate_dstx_time_bounds_stop_before_walk_and_counters() {
    struct CountingChain<'a> {
        inner: &'a Chain24,
        walks: std::cell::Cell<usize>,
    }
    impl DstxChain for CountingChain<'_> {
        fn tip_height(&self) -> Option<i32> {
            self.inner.tip_height()
        }
        fn v24_active_at_tip(&self) -> bool {
            self.inner.v24_active_at_tip()
        }
        fn v24_active_after_tip(&self) -> bool {
            self.inner.v24_active_after_tip()
        }
        fn mn_at_depth(&self, depth: i32, pro_tx_hash: &TxHash) -> Option<MixingMasternode> {
            self.walks.set(self.walks.get() + 1);
            self.inner.mn_at_depth(depth, pro_tx_hash)
        }
    }

    let mn = Mn::new(1);
    let base = Chain24::with(&mn, [0]);
    for sig_time in [NOW - DSTX_TIMEOUT - 1, NOW + DSTX_TIMEOUT + 1] {
        let d = mn.dstx_at(3, 3, sig_time);
        let chain = CountingChain {
            inner: &base,
            walks: std::cell::Cell::new(0),
        };
        let mut counters = MixingCounters::default();
        assert_eq!(
            validate_dstx(
                &DstxManager::default(),
                &mut counters,
                &chain,
                mainnet_limits(),
                &d,
                &dstx::txid(d.tx()),
                NOW,
            ),
            DstxValidation::Stop(DstxScore::None)
        );
        assert_eq!(chain.walks.get(), 0, "out-of-bounds DSTX must not walk masternodes");
        assert!(counters.masternodes.is_empty(), "out-of-bounds DSTX must not touch counters");

        // Structure still runs before the time-bounds check.
        let malformed = mn.dstx_at(3, 2, sig_time);
        assert_eq!(
            validate_dstx(
                &DstxManager::default(),
                &mut counters,
                &chain,
                mainnet_limits(),
                &malformed,
                &dstx::txid(malformed.tx()),
                NOW,
            ),
            DstxValidation::Stop(DstxScore::Invalid)
        );
        assert_eq!(chain.walks.get(), 0);
    }

    // Exact boundaries NOW ± DSTX_TIMEOUT proceed to the masternode walk.
    for sig_time in [NOW - DSTX_TIMEOUT, NOW + DSTX_TIMEOUT] {
        let d = mn.dstx_at(3, 3, sig_time);
        let chain = CountingChain {
            inner: &base,
            walks: std::cell::Cell::new(0),
        };
        let mut counters = MixingCounters::default();
        assert!(matches!(
            validate_dstx(
                &DstxManager::default(),
                &mut counters,
                &chain,
                mainnet_limits(),
                &d,
                &dstx::txid(d.tx()),
                NOW,
            ),
            DstxValidation::Continue { .. }
        ));
        assert_eq!(chain.walks.get(), 1);
        assert_eq!(counters.masternodes[&mn.info.pro_tx_hash].mixing_tx_count, 1);
    }
}

/// Core v24.0.7: net_processing.cpp:3609,3648-3656 (V7-08).
#[test]
fn validate_dstx_known_mined_below_tip_scores_ten() {
    let mn = Mn::new(1);
    let d = mn.dstx(3, 3);
    let id = dstx::txid(d.tx());
    assert_eq!(DstxScore::Mined.score(), 10);

    for (confirmed, tip, expected) in [
        (None, Some(100), DstxScore::None),
        (Some(100), Some(100), DstxScore::None),
        (Some(100), Some(101), DstxScore::Mined),
        (Some(101), Some(100), DstxScore::None),
        (Some(100), None, DstxScore::None),
    ] {
        let mut kept = DstxManager::default();
        kept.add(d.clone());
        kept.update_confirmed_height(&id, confirmed);
        let mut chain = Chain24::with(&mn, [0]);
        chain.tip = tip;
        let mut counters = MixingCounters::default();
        assert_eq!(
            validate_dstx(&kept, &mut counters, &chain, mainnet_limits(), &d, &id, NOW),
            DstxValidation::Stop(expected),
            "confirmed={confirmed:?} tip={tip:?}"
        );
        assert!(counters.masternodes.is_empty());
    }
}

#[test]
fn dstx_signature() {
    let mn = Mn::new(1);
    let d = mn.dstx(3, 3);
    assert_eq!(
        dstx::check_dstx_signature(&d, &mn.info.operator_key),
        dash_pkc::bls::core::BlsVerdict::Valid
    );
    let mut later = d.clone();
    later = dash_p2p_core::DsTx::new(
        later.tx().clone(),
        later.pro_tx_hash(),
        later.sig().clone(),
        later.sig_time() + 1,
    );
    assert_eq!(
        dstx::check_dstx_signature(&later, &mn.info.operator_key),
        dash_pkc::bls::core::BlsVerdict::Invalid
    );
}

// ---------------------------------------------------------------------------------------------
// The relay rules (P6a applies them)
// ---------------------------------------------------------------------------------------------

/// `SENDDSQUEUE` (net_processing.cpp:4503-4513) and `RelayDSQ` (:2560-2585).
#[test]
fn senddsq_and_dsq_relay() {
    let below = ProtocolVersion::new(ProtocolVersion::DSQ_INV.get() - 1);
    assert_eq!(wants_dsq_after_senddsq(false, ProtocolVersion::V24_0), WantsDsq::None);
    assert_eq!(wants_dsq_after_senddsq(true, below), WantsDsq::All);
    assert_eq!(wants_dsq_after_senddsq(true, ProtocolVersion::DSQ_INV), WantsDsq::Inv);
    assert_eq!(WantsDsq::default(), WantsDsq::None);

    assert_eq!(dsq_relay(WantsDsq::None), DsqRelay::Skip);
    assert_eq!(dsq_relay(WantsDsq::Inv), DsqRelay::Inv);
    assert_eq!(dsq_relay(WantsDsq::All), DsqRelay::Message);
}

/// `CanAnnounceDstxTo` (net_processing.cpp:3617), `_RelayTransaction` (:2655), the announcement
/// in `SendMessages` (:6653-6655, :6720-6722) and `ProcessGetData` (:2981-2994).
#[test]
fn dstx_announcement() {
    let mn = Mn::new(1);
    let limits = mainnet_limits();
    let legacy = ProtocolVersion::new(ProtocolVersion::COINJOIN_REBALANCE.get() - 1);
    let rebalance = ProtocolVersion::COINJOIN_REBALANCE;

    let balanced = mn.dstx(3, 3);
    let promo = mn.dstx(19, 10);
    let oversized = mn.dstx(181, 181);
    assert!(can_announce_dstx_to(balanced.tx(), limits, legacy));
    assert!(!can_announce_dstx_to(promo.tx(), limits, legacy));
    assert!(!can_announce_dstx_to(oversized.tx(), limits, legacy));
    assert!(can_announce_dstx_to(promo.tx(), limits, rebalance));
    assert!(can_announce_dstx_to(oversized.tx(), limits, rebalance));
    assert!(can_announce_dstx_to(mn.dstx(180, 180).tx(), limits, legacy));

    let mut kept = DstxManager::default();
    for d in [&balanced, &promo] {
        kept.add((*d).clone());
    }
    let plain = u256(0x33);
    assert_eq!(relay_inv_kind(&kept, &dstx::txid(balanced.tx())), TxInvKind::Dstx);
    assert_eq!(relay_inv_kind(&kept, &plain), TxInvKind::Tx);
    assert_eq!(announce_inv_kind(&kept, &dstx::txid(promo.tx()), limits, legacy), TxInvKind::Tx);
    assert_eq!(
        announce_inv_kind(&kept, &dstx::txid(promo.tx()), limits, rebalance),
        TxInvKind::Dstx
    );
    assert_eq!(
        announce_inv_kind(&kept, &dstx::txid(balanced.tx()), limits, legacy),
        TxInvKind::Dstx
    );
    assert_eq!(announce_inv_kind(&kept, &plain, limits, rebalance), TxInvKind::Tx);

    assert_eq!(
        dstx_for_getdata(&kept, TxInvKind::Dstx, &dstx::txid(balanced.tx())),
        Some(&balanced)
    );
    assert_eq!(dstx_for_getdata(&kept, TxInvKind::Tx, &dstx::txid(balanced.tx())), None);
    assert_eq!(dstx_for_getdata(&kept, TxInvKind::Dstx, &plain), None);
}
