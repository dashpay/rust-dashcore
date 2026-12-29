//! BL-1255: the engine's step-5 `getmnlistd`s over Core's testnet replies, from the two null-base
//! coverage lists dash-spv asks for first (tip − 8 and tip − H_keep). Each request the capture can
//! serve is answered, one at a time, with Core's reply from its base to its target, composed from
//! Core's step diffs ([`Composer`]); every base is null or a block of the capture's chain below
//! the target. A request below the capture's diff from genesis stays out, as do `getqrinfo`s; the
//! testnet capture's `qrinfo`s are applied before the walk or after it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use dash_chain::{AncestryError, AnchoredAncestry, BlockRef};
use dash_consensus::BlockId;
use dash_consensus::ctx::HeaderCtx;
use dash_evo::llmq::{SIGN_HEIGHT_OFFSET, WORK_DIFF_DEPTH};
use dash_p2p_core::QrInfo;
use dash_params::LlmqType;
use dash_primitives::{BlockHash, MerkleRoot, QuorumHash};
use dash_types::Numeric;
use dash_types::codec::BaseCodec;
use serde_json::Value;

use super::persist::reloaded;
use super::read_diff;
use super::testnet::{Composer, TestnetChain, config, testnet};
use super::{Capture, asked_heights, decode, load, read_qrinfo};
use crate::{MasternodeListEngine, MnChain, MnRequest, Mode, QuorumState, RequestKey};

/// Core's replies from a public testnet peer (`tests/data/bl1255-testnet-steps.captures.json.gz`,
/// its `PROVENANCE.md`): the headers from 5,500 blocks below the peer's tip, a diff from genesis
/// 3,500 blocks below it and every step diff after, to one below the tip.
pub(super) fn deep() -> Capture {
    static FIXTURE: OnceLock<Value> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        load(include_bytes!("../../tests/data/bl1255-testnet-steps.captures.json.gz"))
    })
}

/// When the testnet capture's `qrinfo`s, Core's replies for the last three rotated cycles, are
/// applied: not at all, before the walk, or once no `getmnlistd` is left (then the walk goes on).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum QrInfos {
    None,
    First,
    Last,
}

/// The order the replies come in: the pump's key order, or by target height.
#[derive(Clone, Copy, Debug)]
pub(super) enum Order {
    Key,
    LowestFirst,
    HighestFirst,
}

pub(super) const ORDERS: [Order; 3] = [Order::Key, Order::LowestFirst, Order::HighestFirst];

/// One reply the walk applied.
#[derive(Debug)]
pub(super) struct Reply {
    pub base: Option<u32>,
    pub target: u32,
    /// Its wire size: the payload and the 24-byte message header.
    pub bytes: usize,
    /// The `getmnlistd` targets outstanding right after it that were not outstanding before it.
    pub new_requests: Vec<u32>,
    /// Whether the engine had a set at its block before it: then it carries no mark.
    pub listed: bool,
}

/// What a walk asked and how the engine ended.
pub(super) struct Walk {
    pub engine: MasternodeListEngine,
    pub replies: Vec<Reply>,
    /// Targets outstanding again after their reply applied, with how often that happened.
    pub again: BTreeMap<u32, usize>,
    /// The commitments any applied list carried, by type and quorum hash.
    pub seen: BTreeSet<(u8, [u8; 32])>,
}

impl Walk {
    /// Outstanding `getmnlistd` targets that no commitment in memory is `Pending` on.
    pub(super) fn unwaited(&self) -> Vec<u32> {
        let waited: BTreeSet<RequestKey> = self
            .seen
            .iter()
            .filter_map(|(t, h)| {
                match self.engine.quorum(LlmqType::from_base(*t), &QuorumHash::from(*h)) {
                    Some((_, QuorumState::Pending(k))) => Some(k),
                    _ => None,
                }
            })
            .collect();
        let mut out: Vec<u32> = self
            .engine
            .requests()
            .iter()
            .filter_map(|r| match r {
                MnRequest::MnListDiff {
                    target_height,
                    ..
                } if !waited.contains(&r.key()) => Some(*target_height),
                _ => None,
            })
            .collect();
        out.sort_unstable();
        out
    }

    /// The distinct targets the replies answered.
    pub(super) fn targets(&self) -> BTreeSet<u32> {
        self.replies.iter().map(|r| r.target).collect()
    }
}

fn wire_len(d: &dash_p2p_core::MnListDiff) -> usize {
    let mut v = Vec::new();
    d.encode(&mut v);
    v.len() + 24
}

fn carried(d: &dash_p2p_core::MnListDiff) -> impl Iterator<Item = (u8, [u8; 32])> + '_ {
    d.new_quorums().iter().map(|q| (q.llmq_type().to_base(), *q.quorum_hash().as_bytes()))
}

/// The next outstanding `getmnlistd` the capture serves, in `order`: base height and target.
fn next(
    engine: &MasternodeListEngine,
    composer: &Composer,
    chain: &TestnetChain,
    order: Order,
) -> Option<(Option<u32>, u32)> {
    let mut asked: Vec<(Option<u32>, u32)> = engine
        .requests()
        .into_iter()
        .filter_map(|r| match r {
            MnRequest::MnListDiff {
                base,
                target_height,
                ..
            } => {
                let base = base.map(|b| chain.lookup(&b).expect("ok").expect("a header").0);
                Some((base, target_height))
            }
            MnRequest::QrInfo {
                ..
            } => None,
        })
        .collect();
    match order {
        Order::Key => {}
        Order::LowestFirst => asked.sort_by_key(|(_, t)| *t),
        Order::HighestFirst => asked.sort_by_key(|(_, t)| std::cmp::Reverse(*t)),
    }
    asked.into_iter().find(|(base, target)| {
        // Core's base rules: found on the active chain, at or below the target.
        assert!(base.is_none_or(|b| b < *target), "{base:?} to {target}");
        composer.diff(*base, *target).is_some()
    })
}

/// `f`'s `qrinfo`s one at a time; after each, a target already `answered` that is outstanding
/// again counts in `again` (r1 M2: one the walk served first would leave no trace after its
/// reply).
fn apply_qrinfos_checked(
    engine: &mut MasternodeListEngine,
    f: Capture,
    chain: &TestnetChain,
    answered: &BTreeSet<u32>,
    again: &mut BTreeMap<u32, usize>,
) {
    for q in f["qrinfos"].as_array().expect("qrinfos") {
        let reply: QrInfo = decode(&q["payload"]);
        engine
            .apply_qrinfo(&read_qrinfo(&reply), chain, &config())
            .unwrap_or_else(|e| panic!("{}: {e}", q["request_height"]));
        for t in asked_heights(engine).into_iter().filter(|t| answered.contains(t)) {
            *again.entry(t).or_default() += 1;
        }
    }
}

/// From dash-spv's two coverage lists of `f`, every `getmnlistd` the capture serves answered one
/// at a time in `order`, until none is left, with the `qrinfo`s applied as `qrinfos` says. It
/// fails with no reply, with `cap` replies, or with fewer distinct targets than replies.
pub(super) fn walk(f: Capture, order: Order, cap: usize, qrinfos: QrInfos) -> Walk {
    let composer = Composer::new(f);
    let chain = TestnetChain::new(f);
    let cfg = config();
    let tip = chain.active_tip().expect("ok").height;
    let mut engine = MasternodeListEngine::new(Mode::Client);
    let mut seen = BTreeSet::new();
    for t in [tip - SIGN_HEIGHT_OFFSET, tip - cfg.h_keep()] {
        let d = composer.diff(None, t).expect("in the capture");
        engine.apply_diff(&read_diff(&d), &chain, &cfg).expect("Core's list");
        seen.extend(carried(&d));
    }
    let mut replies: Vec<Reply> = Vec::new();
    let mut again: BTreeMap<u32, usize> = BTreeMap::new();
    let mut answered = BTreeSet::new();
    if qrinfos == QrInfos::First {
        apply_qrinfos_checked(&mut engine, f, &chain, &answered, &mut again);
    }
    let mut last = qrinfos == QrInfos::Last;
    while replies.len() < cap {
        let Some((base, target)) = next(&engine, &composer, &chain, order) else {
            if std::mem::take(&mut last) {
                apply_qrinfos_checked(&mut engine, f, &chain, &answered, &mut again);
                continue;
            }
            break;
        };
        // A target asked again is caught here, before its second reply is served.
        if !answered.insert(target) {
            *again.entry(target).or_default() += 1;
        }
        let before: BTreeSet<u32> = asked_heights(&engine).into_iter().collect();
        let listed = engine.has_authenticated_set(
            chain.lookup(&chain.hash(target)).expect("ok").expect("on the chain"),
        );
        let d = composer.diff(base, target).expect("served");
        engine
            .apply_diff(&read_diff(&d), &chain, &cfg)
            .unwrap_or_else(|e| panic!("{base:?} to {target}: {e}"));
        seen.extend(carried(&d));
        let after = asked_heights(&engine);
        // Every target answered so far, this one too: none may be outstanding again.
        for t in after.iter().filter(|t| answered.contains(t)) {
            *again.entry(*t).or_default() += 1;
        }
        replies.push(Reply {
            base,
            target,
            bytes: wire_len(&d),
            new_requests: after.into_iter().filter(|t| !before.contains(t)).collect(),
            listed,
        });
    }
    assert!(!replies.is_empty(), "{order:?}: no reply");
    assert!(replies.len() < cap, "{order:?}: {cap} replies, not done");
    assert_eq!(replies.len(), answered.len(), "{order:?}: a target answered twice");
    Walk {
        engine,
        replies,
        again,
        seen,
    }
}

fn summary(order: Order, w: &Walk) -> String {
    let null: Vec<&Reply> = w.replies.iter().filter(|r| r.base.is_none()).collect();
    format!(
        "{order:?}: {} replies to {} targets, {} null base ({} B), {} B in all; outstanding {:?}",
        w.replies.len(),
        w.targets().len(),
        null.len(),
        null.iter().map(|r| r.bytes).sum::<usize>(),
        w.replies.iter().map(|r| r.bytes).sum::<usize>(),
        asked_heights(&w.engine),
    )
}

/// The fail-first, over the testnet capture: once every servable reply is in, each outstanding
/// `getmnlistd` has a commitment in memory `Pending` on it, whatever order the replies came in.
/// A reply's list brings the older commitments active at its block, and step 5 asks for their own
/// work blocks; the engine asks those only for commitments it keeps, so none is left out with
/// nothing waiting on it, and no target is asked twice.
#[test]
fn every_outstanding_work_block_request_has_a_waiting_commitment() {
    for order in ORDERS {
        let w = walk(testnet(), order, 2_000, QrInfos::None);
        eprintln!("BL-1255 rewant {}", summary(order, &w));
        assert_eq!(w.unwaited(), [] as [u32; 0], "{order:?}: requests with no commitment waiting");
        assert!(w.again.is_empty(), "{order:?}: targets asked after their reply: {:?}", w.again);
    }
}

/// Condition (a)'s one-level bound, over the testnet capture: the work blocks the coverage lists'
/// commitments ask for are answered with Core's diffs. Each reply's list carries the step-5 input
/// mark, so the older commitments it alone brings run no step 5: no request follows any reply.
/// Every answered list stays whole while the commitment that read it is kept.
#[test]
fn a_work_block_reply_carries_the_input_mark_and_asks_nothing_more() {
    for order in ORDERS {
        let w = walk(testnet(), order, 2_000, QrInfos::None);
        assert!(!w.replies.is_empty(), "{order:?}");
        let marked = w.engine.input_lists();
        let whole = w.engine.whole_lists();
        for r in &w.replies {
            assert_eq!(
                r.new_requests,
                [] as [u32; 0],
                "{order:?}: after the reply to {}",
                r.target
            );
            assert!(!r.listed, "{order:?}: {} had a set before its reply", r.target);
            assert!(marked.contains(&r.target), "{order:?}: {} has no input mark", r.target);
            assert!(whole.contains(&r.target), "{order:?}: {} not kept whole", r.target);
        }
    }
}

/// A's mark is stored in the list row: after a reload step 5 asks for the same targets as before,
/// none for the older commitments only the marked lists carry, and the same lists stay whole and
/// carry the mark.
#[test]
fn the_input_mark_survives_a_reload() {
    let f = testnet();
    let chain = TestnetChain::new(f);
    let cfg = config();
    let mut w = walk(f, Order::Key, 2_000, QrInfos::None);
    let marked = w.engine.input_lists();
    assert!(!marked.is_empty());
    let asked = asked_heights(&w.engine);
    let whole = w.engine.whole_lists();
    let mut engine = reloaded(&mut w.engine, &chain);
    engine.tip_changed(&chain, &cfg).expect("step 5");
    assert_eq!(asked_heights(&engine), asked, "the requests after the reload");
    assert_eq!(engine.whole_lists(), whole, "the whole lists after the reload");
    assert_eq!(engine.input_lists(), marked, "the marks after the reload");
}

/// The same walk over a public testnet peer's replies, 3,500 blocks deep, where the older
/// commitments a reply brings have work blocks the capture serves: no target is asked again after
/// its reply applied, every outstanding request has a commitment waiting on it, and no request
/// follows a reply.
#[test]
fn no_work_block_is_asked_again_over_a_deeper_capture() {
    let walks: Vec<(Order, Walk)> =
        ORDERS.map(|o| (o, walk(deep(), o, 2_000, QrInfos::None))).into();
    for (order, w) in &walks {
        eprintln!("BL-1255 deep {} again {:?}", summary(*order, w), w.again);
    }
    for (order, w) in &walks {
        assert!(w.again.is_empty(), "{order:?}: targets asked after their reply: {:?}", w.again);
    }
    for (order, w) in &walks {
        assert_eq!(w.unwaited(), [] as [u32; 0], "{order:?}: requests with no commitment waiting");
        let (marked, whole) = (w.engine.input_lists(), w.engine.whole_lists());
        for r in &w.replies {
            assert_eq!(
                r.new_requests,
                [] as [u32; 0],
                "{order:?}: after the reply to {}",
                r.target
            );
            assert!(marked.contains(&r.target), "{order:?}: {} has no input mark", r.target);
            assert!(whole.contains(&r.target), "{order:?}: {} not kept whole", r.target);
        }
    }
}

/// r1 M2, r2 M2: the rotated type's cycle work blocks (height + 8 a multiple of 288) are step 5's
/// own requests for the other types' commitments based at the cycle, and blocks each cycle's
/// `qrinfo` carries. Whichever comes first, the `qrinfo` or the reply to step 5's request, the
/// list there ends whole and without the mark, and no target is asked again. Every other reply
/// asks for nothing, and one the engine still has carries the mark unless its block had a set
/// before it. The `qrinfo`s' older lists bring commitments replaced below tip − R, whose step 5
/// asks for their work blocks once; those lists go once decided, as no row in scope reads them.
#[cfg(feature = "testnet-replay")]
#[test]
fn a_cycles_qrinfo_and_step_5s_reply_for_its_work_block_end_unmarked_in_either_order() {
    let cycles = [1_573_624, 1_573_912, 1_574_200, 1_574_488];
    for qrinfos in [QrInfos::First, QrInfos::Last] {
        for order in ORDERS {
            let w = walk(testnet(), order, 2_000, qrinfos);
            let at = format!("{qrinfos:?} {order:?}");
            eprintln!("BL-1255 qrinfo {at}: {}", summary(order, &w));
            assert!(w.again.is_empty(), "{at}: targets asked after their reply: {:?}", w.again);
            let (marked, whole) = (w.engine.input_lists(), w.engine.whole_lists());
            for c in cycles {
                assert!(!marked.contains(&c), "{at}: {c} carries the mark");
                assert!(whole.contains(&c), "{at}: {c} not kept whole");
                assert_eq!(w.targets().contains(&c), qrinfos == QrInfos::Last, "{at}: {c}");
            }
            for r in &w.replies {
                assert_eq!(r.new_requests, [] as [u32; 0], "{at}: after the reply to {}", r.target);
                let id = dash_consensus::BlockId(r.target);
                if !cycles.contains(&r.target) && w.engine.has_authenticated_set(id) {
                    let mark = marked.contains(&r.target);
                    assert_eq!(mark, !r.listed, "{at}: {} mark, listed {}", r.target, r.listed);
                }
            }
        }
    }
}

/// Core's replies to dash-spv's own masternode requests from one testnet peer over one initial
/// sync, each with the request it answers and the time it came
/// (`tests/data/bl1255-testnet-qrinfo.captures.json.gz`, its `PROVENANCE.md`): the two coverage
/// lists, the replies to step 5's `getmnlistd`s, and the reply to step 5's `getqrinfo` for cycle
/// 1,614,528, whose H diff ends at the cycle's work block 1,614,520.
pub(super) fn answered_qrinfo() -> Capture {
    static FIXTURE: OnceLock<Value> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        load(include_bytes!("../../tests/data/bl1255-testnet-qrinfo.captures.json.gz"))
    })
}

/// The cycle of the captured step-5 `getqrinfo`.
const CYCLE: u32 = 1_614_528;

/// A reply of [`answered_qrinfo`]: its arrival order, the pump's class for its request, and the
/// entry.
struct Arrival {
    seq: u64,
    class: &'static str,
    entry: &'static Value,
}

/// [`answered_qrinfo`]'s replies in the order they came.
fn arrivals(f: Capture) -> Vec<Arrival> {
    let diffs = ["from_genesis", "based"]
        .into_iter()
        .flat_map(|k| f["diffs"][k].as_array().expect("diffs"));
    let mut out: Vec<Arrival> = diffs
        .chain(f["qrinfos"].as_array().expect("qrinfos"))
        .map(|entry| Arrival {
            seq: entry["seq"].as_u64().expect("seq"),
            class: entry["request"]["note"]
                .as_str()
                .and_then(|n| n.split_whitespace().next())
                .and_then(|c| c.strip_prefix("class="))
                .expect("the request's class"),
            entry,
        })
        .collect();
    out.sort_by_key(|a| a.seq);
    out
}

/// The captured `qrinfo`'s diffs: each target's height, the diff to Core's tip first.
fn qrinfo_targets(f: Capture) -> Vec<u32> {
    let q = &f["qrinfos"][0];
    assert_eq!(super::u32_of(&q["request_height"]), CYCLE);
    q["diff_heights"]
        .as_array()
        .expect("diff_heights")
        .iter()
        .map(|d| super::u32_of(&d[1]))
        .collect()
}

/// The engine as dash-spv's coverage engine hands it over: deferred, the two coverage lists
/// applied in the order they came, then its deferral ended at the captured tip.
#[cfg(feature = "testnet-replay")]
fn handed_over(f: Capture, chain: &TestnetChain) -> MasternodeListEngine {
    let cfg = config();
    let mut engine = MasternodeListEngine::new(Mode::Client).with_deferred_verification();
    for a in arrivals(f).iter().filter(|a| a.class == "Coverage") {
        let d: dash_p2p_core::MnListDiff = decode(&a.entry["payload"]);
        engine.apply_diff(&read_diff(&d), chain, &cfg).expect("Core's list");
    }
    engine.end_deferral(chain, &cfg).expect("step 5");
    engine
}

fn diff_key(chain: &TestnetChain, height: u32) -> RequestKey {
    RequestKey::MnListDiff(chain.hash(height))
}

fn qrinfo_key(chain: &TestnetChain, height: u32) -> RequestKey {
    RequestKey::QrInfo(chain.hash(height))
}

/// The captured reply from the null base to `height`.
fn null_base_diff(f: Capture, height: u32) -> dash_p2p_core::MnListDiff {
    let e = f["diffs"]["from_genesis"]
        .as_array()
        .expect("diffs")
        .iter()
        .find(|e| super::u32_of(&e["height"]) == height)
        .unwrap_or_else(|| panic!("a reply to {height}"));
    decode(&e["payload"])
}

/// The engine P2 starts from: the null-base reply to H − C (1,614,232) on the deferred engine, a
/// host's list from before step 5 ran, then the two coverage lists and the deferral ended. The
/// `qrinfo`'s lists from H − C down, and `pinned` too, are kept whole, so retention hides no mark.
fn before_the_qrinfo(f: Capture, chain: &dyn MnChain, pinned: &[u32]) -> MasternodeListEngine {
    let cfg = config();
    let targets = qrinfo_targets(f);
    let mut engine = MasternodeListEngine::new(Mode::Client).with_deferred_verification();
    for at in targets[1..].iter().chain(pinned) {
        engine.pin_list(BlockId(*at));
    }
    engine
        .apply_diff(&read_diff(&null_base_diff(f, targets[2])), chain, &cfg)
        .expect("Core's list");
    for a in arrivals(f).iter().filter(|a| a.class == "Coverage") {
        let d: dash_p2p_core::MnListDiff = decode(&a.entry["payload"]);
        engine.apply_diff(&read_diff(&d), chain, &cfg).expect("Core's list");
    }
    engine.end_deferral(chain, &cfg).expect("step 5");
    engine
}

fn outstanding(engine: &MasternodeListEngine) -> BTreeSet<RequestKey> {
    engine.requests().iter().map(MnRequest::key).collect()
}

/// P2: step 5's `getmnlistd` reply for the H work block 1,614,520 carries the mark, and the reply
/// to step 5's `getqrinfo` for cycle 1,614,528 commits that block again: it keeps the mark. The
/// list at H − C (1,614,232), a host's list from before step 5 ran, keeps none, and the lists
/// that reply adds below its H diff get it.
#[test]
fn a_getqrinfo_reply_keeps_the_mark_on_a_marked_work_block() {
    let f = answered_qrinfo();
    let chain = TestnetChain::new(f);
    let cfg = config();
    let targets = qrinfo_targets(f);
    let (tip_diff, h, h_c, added) = (targets[0], targets[1], targets[2], &targets[3..]);
    assert_eq!((tip_diff, h, h_c), (1_614_750, 1_614_520, 1_614_232));
    let mut engine = before_the_qrinfo(f, &chain, &[]);
    let asked = outstanding(&engine);
    assert!(asked.contains(&diff_key(&chain, h)), "step 5 asks for {h}");
    assert!(asked.contains(&qrinfo_key(&chain, CYCLE)), "step 5 asks for cycle {CYCLE}");
    assert!(!asked.contains(&diff_key(&chain, h_c)), "{h_c} is in the engine");
    engine.apply_diff(&read_diff(&null_base_diff(f, h)), &chain, &cfg).expect("Core's diff");
    assert!(engine.input_lists().contains(&h), "{h} after its getmnlistd reply");
    let q: QrInfo = decode(&f["qrinfos"][0]["payload"]);
    engine.apply_qrinfo(&read_qrinfo(&q), &chain, &cfg).expect("Core's qrinfo");
    let marked = engine.input_lists();
    assert!(!asked_heights(&engine).contains(&h));
    assert!(marked.contains(&h), "{h} after the getqrinfo reply: {marked:?}");
    assert!(!marked.contains(&h_c), "{h_c}, a host's list: {marked:?}");
    assert!(!marked.contains(&tip_diff), "the tip's list: {marked:?}");
    for at in added {
        assert!(marked.contains(at), "{at}, added by the getqrinfo reply: {marked:?}");
    }
}

/// DEC-3503 (1): step 5 asks for H − 3C (1,613,656), and a lock scan then asks for that block
/// too, so its `getmnlistd` is outstanding and no longer only step 5's input when the reply to
/// step 5's `getqrinfo` commits the block first: the list there stays unmarked, as a reply to
/// that `getmnlistd` leaves it. Step 5's own `getmnlistd` for H (1,614,520), outstanding too,
/// does not stop the mark there; that reply, when it comes after, clears it.
#[test]
fn a_getqrinfo_reply_leaves_a_block_another_getmnlistd_is_out_for_unmarked() {
    let f = answered_qrinfo();
    let chain = TestnetChain::new(f);
    let cfg = config();
    let targets = qrinfo_targets(f);
    let (h, h_3c) = (targets[1], targets[4]);
    assert_eq!(h_3c, 1_613_656);
    let mut engine = before_the_qrinfo(f, &chain, &[]);
    let request = engine
        .requests()
        .into_iter()
        .find(|r| r.key() == diff_key(&chain, h_3c))
        .unwrap_or_else(|| panic!("step 5 asks for {h_3c}"));
    engine.ask_as_a_lock_scan(request);
    let asked = outstanding(&engine);
    assert!(asked.contains(&diff_key(&chain, h_3c)), "{h_3c} still asked for");
    assert!(asked.contains(&diff_key(&chain, h)), "step 5 asks for {h}");
    assert!(asked.contains(&qrinfo_key(&chain, CYCLE)), "step 5 asks for cycle {CYCLE}");
    let q: QrInfo = decode(&f["qrinfos"][0]["payload"]);
    engine.apply_qrinfo(&read_qrinfo(&q), &chain, &cfg).expect("Core's qrinfo");
    let asked = asked_heights(&engine);
    assert!(!asked.contains(&h) && !asked.contains(&h_3c), "both answered: {asked:?}");
    let marked = engine.input_lists();
    assert!(!marked.contains(&h_3c), "{h_3c}, a lock scan's getmnlistd out: {marked:?}");
    assert!(marked.contains(&h), "{h}, step 5's own getmnlistd out: {marked:?}");
    for at in [targets[3], targets[5]] {
        assert!(marked.contains(&at), "{at}: {marked:?}");
    }
    engine.apply_diff(&read_diff(&null_base_diff(f, h)), &chain, &cfg).expect("Core's diff");
    let marked = engine.input_lists();
    assert!(!marked.contains(&h), "{h} after step 5's getmnlistd reply that follows: {marked:?}");
}

/// DEC-3503 (2), `!answered.is_empty()`: step 5's `getqrinfo` for cycle 1,614,528 failed before
/// its reply came. The reply answers no request: it marks none of its lists, and the H work block
/// (1,614,520), marked by step 5's `getmnlistd` reply, loses the mark.
#[test]
fn a_reply_to_a_failed_getqrinfo_marks_no_list() {
    let f = answered_qrinfo();
    let chain = TestnetChain::new(f);
    let cfg = config();
    let targets = qrinfo_targets(f);
    let h = targets[1];
    let mut engine = before_the_qrinfo(f, &chain, &[]);
    engine.apply_diff(&read_diff(&null_base_diff(f, h)), &chain, &cfg).expect("Core's diff");
    assert!(engine.input_lists().contains(&h), "{h} after its getmnlistd reply");
    engine.request_failed(qrinfo_key(&chain, CYCLE));
    assert!(!outstanding(&engine).contains(&qrinfo_key(&chain, CYCLE)));
    let q: QrInfo = decode(&f["qrinfos"][0]["payload"]);
    engine.apply_qrinfo(&read_qrinfo(&q), &chain, &cfg).expect("Core's qrinfo");
    let marked = engine.input_lists();
    for at in &targets {
        assert!(!marked.contains(at), "{at} after a failed getqrinfo's reply: {marked:?}");
    }
}

/// [`answered_qrinfo`]'s chain with headers that carry only their height, as `regtest.rs`'s
/// `Taller` does. `ahead`: one header above Core's tip 1,614,750, the client's tip, a block
/// ahead of the peer. `branch`: a branch off H's work block 1,614,520 to cycle 1,614,528's
/// height, behind the active tip, so a second cycle block whose work block is H's.
struct Grown<'a> {
    chain: &'a TestnetChain,
    ahead: bool,
    branch: bool,
}

/// The branch's ids: its height above this.
const BRANCH: u32 = 1 << 30;

impl Grown<'_> {
    fn top(&self) -> u32 {
        self.chain.active_tip().expect("the tip").height
    }

    /// The height of a header only this chain has.
    fn grown(&self, id: BlockId) -> Option<u32> {
        let h_work = CYCLE - WORK_DIFF_DEPTH;
        match id.0.checked_sub(BRANCH) {
            Some(h) if self.branch && (h_work + 1..=CYCLE).contains(&h) => Some(h),
            _ if self.ahead && id.0 == self.top() + 1 => Some(id.0),
            _ => None,
        }
    }

    fn hash_of(id: BlockId) -> BlockHash {
        let mut bytes = [0x5a; 32];
        bytes[..4].copy_from_slice(&id.0.to_le_bytes());
        BlockHash::from(bytes)
    }

    fn branch_id(height: u32) -> BlockId {
        BlockId(BRANCH + height)
    }
}

impl AnchoredAncestry for Grown<'_> {
    fn floor(&self) -> u32 {
        self.chain.floor()
    }

    fn header(&self, id: BlockId) -> Result<HeaderCtx, AncestryError> {
        let Some(height) = self.grown(id) else {
            return self.chain.header(id);
        };
        let mut header = self.chain.header(BlockId(self.top()))?;
        header.height = height;
        header.hash = Self::hash_of(id);
        Ok(header)
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Result<Option<BlockId>, AncestryError> {
        let Some(top) = self.grown(id) else {
            return self.chain.ancestor(id, height);
        };
        let on_branch = id.0 > BRANCH;
        let root = if on_branch {
            CYCLE - WORK_DIFF_DEPTH
        } else {
            self.top()
        };
        if height > top {
            Ok(None)
        } else if height <= root {
            self.chain.ancestor(BlockId(root), height)
        } else if on_branch {
            Ok(Some(Self::branch_id(height)))
        } else {
            Ok(Some(id))
        }
    }

    fn prev(&self, id: BlockId) -> Result<Option<BlockId>, AncestryError> {
        match self.grown(id) {
            Some(height) => self.ancestor(id, height - 1),
            None => self.chain.prev(id),
        }
    }
}

impl MnChain for Grown<'_> {
    fn ancestry(&self) -> &dyn AnchoredAncestry {
        self
    }

    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, AncestryError> {
        let grown = (CYCLE - WORK_DIFF_DEPTH + 1..=CYCLE)
            .map(Self::branch_id)
            .chain([BlockId(self.top() + 1)])
            .find(|id| self.grown(*id).is_some() && Self::hash_of(*id) == *hash);
        match grown {
            Some(id) => Ok(Some(id)),
            None => self.chain.lookup(hash),
        }
    }

    fn active_tip(&self) -> Result<BlockRef, AncestryError> {
        if !self.ahead {
            return self.chain.active_tip();
        }
        let id = BlockId(self.top() + 1);
        Ok(BlockRef {
            id,
            hash: Self::hash_of(id),
            height: id.0,
        })
    }

    fn merkle_root(&self, id: BlockId) -> Result<Option<MerkleRoot>, AncestryError> {
        match self.grown(id) {
            Some(_) => Ok(None),
            None => self.chain.merkle_root(id),
        }
    }
}

/// DEC-3503 (2), `all` against `any`: a second `getqrinfo`, for the branch's cycle block, is
/// outstanding beside step 5's for cycle 1,614,528. The test registers it with `ask`, as no lock
/// scan does: a lock scan asks for a `getmnlistd`. The reply answers both, so it is not step 5's
/// alone: it marks none of its lists, and H's work block loses the mark its `getmnlistd` reply
/// gave it.
#[test]
fn a_getqrinfo_reply_that_also_answers_another_request_marks_no_list() {
    let f = answered_qrinfo();
    let testnet = TestnetChain::new(f);
    let chain = Grown {
        chain: &testnet,
        ahead: false,
        branch: true,
    };
    let cfg = config();
    let targets = qrinfo_targets(f);
    let h = targets[1];
    let mut engine = before_the_qrinfo(f, &chain, &[]);
    engine.apply_diff(&read_diff(&null_base_diff(f, h)), &chain, &cfg).expect("Core's diff");
    assert!(engine.input_lists().contains(&h), "{h} after its getmnlistd reply");
    let other = Grown::hash_of(Grown::branch_id(CYCLE));
    engine.ask(MnRequest::QrInfo {
        request: other,
        request_height: CYCLE,
        bases: Vec::new(),
    });
    let asked = outstanding(&engine);
    assert!(asked.contains(&qrinfo_key(&testnet, CYCLE)), "step 5 asks for cycle {CYCLE}");
    assert!(asked.contains(&RequestKey::QrInfo(other)), "the branch's getqrinfo");
    let q: QrInfo = decode(&f["qrinfos"][0]["payload"]);
    engine.apply_qrinfo(&read_qrinfo(&q), &chain, &cfg).expect("Core's qrinfo");
    let asked = outstanding(&engine);
    assert!(!asked.contains(&qrinfo_key(&testnet, CYCLE)), "step 5's getqrinfo answered");
    assert!(!asked.contains(&RequestKey::QrInfo(other)), "the branch's getqrinfo answered");
    let marked = engine.input_lists();
    for at in &targets {
        assert!(!marked.contains(at), "{at} after a reply to two getqrinfos: {marked:?}");
    }
}

/// DEC-3503 (2), `i < parts.len()`: the client's tip is a block above Core's tip, so the reply's
/// diff to Core's tip (1,614,750) is not to the client's tip. That list stays unmarked, and the
/// lists below it get the mark.
#[test]
fn a_getqrinfo_reply_to_a_client_ahead_of_cores_tip_leaves_its_tip_diff_unmarked() {
    let f = answered_qrinfo();
    let testnet = TestnetChain::new(f);
    let chain = Grown {
        chain: &testnet,
        ahead: true,
        branch: false,
    };
    let cfg = config();
    let targets = qrinfo_targets(f);
    let tip_diff = targets[0];
    assert_eq!(chain.active_tip().expect("the tip").height, tip_diff + 1);
    let mut engine = before_the_qrinfo(f, &chain, &[tip_diff]);
    let asked = outstanding(&engine);
    assert!(asked.contains(&qrinfo_key(&testnet, CYCLE)), "step 5 asks for cycle {CYCLE}");
    let q: QrInfo = decode(&f["qrinfos"][0]["payload"]);
    engine.apply_qrinfo(&read_qrinfo(&q), &chain, &cfg).expect("Core's qrinfo");
    assert!(engine.whole_lists().contains(&tip_diff), "the tip diff's list is kept whole");
    let marked = engine.input_lists();
    assert!(!marked.contains(&tip_diff), "{tip_diff}, the diff to Core's tip: {marked:?}");
    for at in [targets[1], targets[3], targets[4], targets[5]] {
        assert!(marked.contains(&at), "{at}: {marked:?}");
    }
}

/// [`answered_qrinfo`]'s chain with its active tip lowered to `tip`, while its `lookup` still
/// finds every captured header above it, as dash-spv's pinned chain does when its store is newer
/// than the pin (`dash-spv/src/client/chain/pinned.rs`).
struct Lowered<'a> {
    chain: &'a TestnetChain,
    tip: u32,
}

impl MnChain for Lowered<'_> {
    fn ancestry(&self) -> &dyn AnchoredAncestry {
        self.chain.ancestry()
    }

    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, AncestryError> {
        self.chain.lookup(hash)
    }

    fn active_tip(&self) -> Result<BlockRef, AncestryError> {
        Ok(BlockRef {
            id: BlockId(self.tip),
            hash: self.chain.hash(self.tip),
            height: self.tip,
        })
    }

    fn merkle_root(&self, id: BlockId) -> Result<Option<MerkleRoot>, AncestryError> {
        self.chain.merkle_root(id)
    }
}

/// DEC-3507 (1), `s.target != tip`: the engine is set up at the captured tip, and the reply to
/// step 5's `getqrinfo` for cycle 1,614,528 comes once the client's tip is H's work block
/// 1,614,520, below the cycle block its `lookup` still finds. The reply's H diff then targets the
/// client's tip block: that list stays unmarked, and the lists the reply adds below it get the
/// mark.
#[test]
fn a_getqrinfo_reply_leaves_the_clients_tip_block_unmarked() {
    let f = answered_qrinfo();
    let testnet = TestnetChain::new(f);
    let cfg = config();
    let targets = qrinfo_targets(f);
    let h = targets[1];
    let chain = Lowered {
        chain: &testnet,
        tip: h,
    };
    let mut engine = before_the_qrinfo(f, &testnet, &[]);
    let asked = outstanding(&engine);
    assert!(asked.contains(&diff_key(&testnet, h)), "step 5 asks for {h}");
    assert!(asked.contains(&qrinfo_key(&testnet, CYCLE)), "step 5 asks for cycle {CYCLE}");
    assert_eq!(chain.active_tip().expect("the tip").id, BlockId(h));
    assert_eq!(chain.lookup(&testnet.hash(CYCLE)).expect("ok"), Some(BlockId(CYCLE)));
    let q: QrInfo = decode(&f["qrinfos"][0]["payload"]);
    engine.apply_qrinfo(&read_qrinfo(&q), &chain, &cfg).expect("Core's qrinfo");
    let asked = asked_heights(&engine);
    assert!(!asked.contains(&h), "step 5's getmnlistd for {h} answered: {asked:?}");
    assert!(engine.whole_lists().contains(&h), "{h} is kept whole");
    let marked = engine.input_lists();
    assert!(!marked.contains(&h), "{h}, the client's tip block: {marked:?}");
    for at in &targets[3..] {
        assert!(marked.contains(at), "{at}, added by the getqrinfo reply: {marked:?}");
    }
}

/// The captured order, from the handover up to and including the reply to step 5's `getqrinfo`
/// for cycle 1,614,528, at the captured tip 1,614,750; each `getmnlistd` reply answers an
/// outstanding request of the engine's. It also returns the requests outstanding, the engine's
/// sets and the lists with the mark right before that reply.
#[cfg(feature = "testnet-replay")]
fn replay_to_the_qrinfo(
    f: Capture,
    chain: &TestnetChain,
) -> (MasternodeListEngine, BTreeSet<RequestKey>, BTreeSet<u32>, BTreeSet<u32>) {
    let cfg = config();
    let mut engine = handed_over(f, chain);
    for a in arrivals(f).iter().filter(|a| a.class == "Engine") {
        let before: BTreeSet<RequestKey> = engine.requests().iter().map(MnRequest::key).collect();
        let sets: BTreeSet<u32> = engine.held_heights().into_iter().collect();
        if a.entry.get("request_height").is_some() {
            let key = qrinfo_key(chain, super::u32_of(&a.entry["request_height"]));
            assert!(before.contains(&key), "the getqrinfo is outstanding");
            let marked: BTreeSet<u32> = engine.input_lists().into_iter().collect();
            let q: QrInfo = decode(&a.entry["payload"]);
            engine.apply_qrinfo(&read_qrinfo(&q), chain, &cfg).expect("Core's qrinfo");
            return (engine, before, sets, marked);
        }
        let height = super::u32_of(&a.entry["height"]);
        assert!(before.contains(&diff_key(chain, height)), "{} answers no request", a.seq);
        let d: dash_p2p_core::MnListDiff = decode(&a.entry["payload"]);
        engine.apply_diff(&read_diff(&d), chain, &cfg).unwrap_or_else(|e| panic!("{height}: {e}"));
    }
    panic!("no qrinfo in the capture");
}

/// Each request outstanding now that was not in `before`, by kind and height, with the carriers
/// of each commitment `Pending` on it.
#[cfg(feature = "testnet-replay")]
fn new_requests(
    engine: &MasternodeListEngine,
    chain: &TestnetChain,
    before: &BTreeSet<RequestKey>,
) -> BTreeMap<(&'static str, u32), Vec<Vec<u32>>> {
    let named = |k: &RequestKey| match k {
        RequestKey::MnListDiff(h) => ("getmnlistd", *h),
        RequestKey::QrInfo(h) => ("getqrinfo", *h),
    };
    let at = |k: &RequestKey| {
        let (kind, hash) = named(k);
        (kind, chain.lookup(&hash).expect("ok").expect("a header").0)
    };
    let mut out: BTreeMap<(&'static str, u32), Vec<Vec<u32>>> = engine
        .requests()
        .iter()
        .map(MnRequest::key)
        .filter(|k| !before.contains(k))
        .map(|k| (at(&k), Vec::new()))
        .collect();
    for ((t, hash), .., carriers) in engine.scope_rows(chain, &config()) {
        if let Some((_, QuorumState::Pending(k))) =
            engine.quorum(LlmqType::from_base(t), &QuorumHash::from(hash))
            && let Some(askers) = out.get_mut(&at(&k))
        {
            askers.push(carriers);
        }
    }
    out
}

/// DEC-3498 (4), DEC-3499 (3)–(4): dash-spv's own initial sync over a testnet peer's replies, in
/// the order they came. The reply to step 5's `getqrinfo` for cycle 1,614,528 commits its work
/// blocks with the mark, and that call registers no request (the capture run, before this,
/// registered 45 there): none for a commitment that only the lists it added below its diff to
/// Core's tip carry, or only step 5's inputs carry. Those are read from the engine before the
/// call: the lists with the mark then, and the reply's lists below that diff less any the engine
/// already had without the mark. Nor is a list that reply only
/// carries (H − 3C 1,613,656 and H − 4C 1,613,368; it has no extra cycle) asked for by a
/// `getmnlistd` or a new `getqrinfo`, there or at the next call at the same tip, which registers
/// no request either. No request outstanding before the reply is asked again: each the reply
/// answered (the cycle's own `getqrinfo` among them) is not outstanding after it or at the next
/// call, and the next call asks for none that left the outstanding set in the reply's call.
#[cfg(feature = "testnet-replay")]
#[test]
fn a_step_5_getqrinfo_reply_brings_no_second_level_of_requests() {
    let f = answered_qrinfo();
    let chain = TestnetChain::new(f);
    let cfg = config();
    let targets = qrinfo_targets(f);
    let (h_4c, interval) = (*targets.last().expect("H − 4C"), targets[1] - targets[2]);
    assert_eq!((h_4c, interval), (1_613_368, 288));
    let (mut engine, before, sets, marked) = replay_to_the_qrinfo(f, &chain);
    let added: BTreeSet<u32> = targets[1..].iter().copied().filter(|t| !sets.contains(t)).collect();
    assert_eq!(added, BTreeSet::from([1_613_368, 1_613_656]));
    let inputs: BTreeSet<u32> = targets[1..]
        .iter()
        .copied()
        .filter(|t| !sets.contains(t) || marked.contains(t))
        .chain(marked.iter().copied())
        .collect();
    let marked_after: BTreeSet<u32> = engine.input_lists().into_iter().collect();
    let after = new_requests(&engine, &chain, &before);
    let only = |a: &Vec<Vec<u32>>, set: &BTreeSet<u32>| {
        a.iter().any(|c| c.iter().all(|h| set.contains(h)))
    };
    let only_added = |a: &Vec<Vec<u32>>| only(a, &added);
    eprintln!(
        "BL-1255 qrinfo replay: added {added:?}; {} new requests ({} getqrinfo), {} with an asker \
         only the added lists carry, {} with one only step 5's inputs carry, {} with one only \
         lists with the mark after the call carry, {} naming {h_4c}: {:?}; step 5's inputs {} \
         lists, with the mark after the call {} lists, equal {}; marked {:?}; whole {:?}",
        after.len(),
        after.keys().filter(|(kind, _)| *kind == "getqrinfo").count(),
        after.values().filter(|a| only_added(a)).count(),
        after.values().filter(|a| only(a, &inputs)).count(),
        after.values().filter(|a| only(a, &marked_after)).count(),
        after.values().filter(|a| a.iter().any(|c| c.contains(&h_4c))).count(),
        after.keys().map(|(_, h)| h).collect::<Vec<_>>(),
        inputs.len(),
        marked_after.len(),
        inputs == marked_after,
        engine.input_lists(),
        engine.whole_lists(),
    );
    for ((kind, height), askers) in &after {
        assert!(!askers.is_empty(), "{kind} {height}: no commitment waits on it");
        assert!(
            !only(askers, &inputs),
            "{kind} {height}: an asker carried only by step 5's inputs, {askers:?}"
        );
        assert!(
            !only_added(askers),
            "{kind} {height}: an asker carried only by the lists the reply added, {askers:?}"
        );
    }
    assert_eq!(after.len(), 0, "new requests after the reply: {:?}", after.keys());
    // A `getmnlistd` to a list the reply only carries, or a new `getqrinfo` whose reply would
    // carry it again (its H to H − 4C work blocks).
    let asked_again = |engine: &MasternodeListEngine| -> Vec<(&'static str, u32)> {
        let carries =
            |cycle: u32| (0..=4).any(|k| added.contains(&(cycle - WORK_DIFF_DEPTH - k * interval)));
        engine
            .requests()
            .into_iter()
            .filter_map(|r| match r {
                MnRequest::MnListDiff {
                    target_height,
                    ..
                } => added.contains(&target_height).then_some(("getmnlistd", target_height)),
                MnRequest::QrInfo {
                    request,
                    request_height,
                    ..
                } => (!before.contains(&RequestKey::QrInfo(request)) && carries(request_height))
                    .then_some(("getqrinfo", request_height)),
            })
            .collect()
    };
    assert_eq!(asked_again(&engine), [], "after the reply");
    // A request still outstanding is the registration from before the reply: only a reply, a
    // failure or a branch drop takes one out, and `need` and `dispute` put back only a key that
    // is not outstanding. So one from before is asked again only once it has left the set.
    let answered: BTreeSet<RequestKey> = targets
        .iter()
        .map(|t| diff_key(&chain, *t))
        .chain([qrinfo_key(&chain, CYCLE)])
        .filter(|k| before.contains(k))
        .collect();
    assert!(answered.contains(&qrinfo_key(&chain, CYCLE)), "the cycle's getqrinfo was out");
    let left: BTreeSet<RequestKey> = before.difference(&outstanding(&engine)).copied().collect();
    assert!(answered.is_subset(&left), "a request the reply answered is out after it");
    engine.tip_changed(&chain, &cfg).expect("step 5");
    assert_eq!(asked_again(&engine), [], "at the next call");
    let next = new_requests(&engine, &chain, &before);
    let again: BTreeSet<RequestKey> = left.intersection(&outstanding(&engine)).copied().collect();
    eprintln!(
        "BL-1255 qrinfo replay, next call: {} new requests, {} outstanding, {} from before the \
         reply that its call answered or took out, {} of them the reply answered, {} of them \
         asked again, whole {:?}, marked {:?}",
        next.len(),
        engine.requests().len(),
        left.len(),
        answered.len(),
        again.len(),
        engine.whole_lists(),
        engine.input_lists()
    );
    assert_eq!(next.len(), 0, "new requests at the next call: {:?}", next.keys());
    assert!(again.is_empty(), "asked again at the next call: {again:?}");
}
