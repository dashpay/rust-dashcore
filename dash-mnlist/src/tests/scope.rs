//! BL-1255 with the header tip moving: a commitment step 5 ran for stays eligible through its
//! retention window, the step-5 input mark goes on a second use of its list, and the lists B
//! keeps go once the rows that read them leave their window. Core's testnet replies, composed
//! from its step diffs ([`Composer`]).

use dash_chain::{AncestryError, AnchoredAncestry, BlockRef};
use dash_consensus::BlockId;
use dash_consensus::ctx::HeaderCtx;
use dash_evo::llmq::{SIGN_HEIGHT_OFFSET, WORK_DIFF_DEPTH};
use dash_p2p_core::ClSig;
use dash_primitives::{BlockHash, MerkleRoot, QuorumHash};
use dash_types::codec::BaseCodec;

use super::persist::reloaded;
use super::read_diff;
use super::testnet::{Composer, TestnetChain, config, testnet};
use super::{asked_heights, hex};
use crate::{Lookup, MasternodeListEngine, MnChain, MnRequest, Mode, QuorumState, RequestKey};

/// `chain` with its header tip at `tip`: the headers above it are not yet synced.
pub(super) struct Following<'a> {
    pub chain: &'a TestnetChain,
    pub tip: u32,
}

impl AnchoredAncestry for Following<'_> {
    fn floor(&self) -> u32 {
        self.chain.floor()
    }

    fn header(&self, id: BlockId) -> Result<HeaderCtx, AncestryError> {
        self.chain.header(id)
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Result<Option<BlockId>, AncestryError> {
        self.chain.ancestor(id, height)
    }

    fn prev(&self, id: BlockId) -> Result<Option<BlockId>, AncestryError> {
        self.chain.prev(id)
    }
}

impl MnChain for Following<'_> {
    fn ancestry(&self) -> &dyn AnchoredAncestry {
        self
    }

    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, AncestryError> {
        Ok(self.chain.lookup(hash)?.filter(|id| id.0 <= self.tip))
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

/// The outstanding `getmnlistd` to `target`: its base height (`None` the null base).
fn asked_base(
    engine: &MasternodeListEngine,
    chain: &Following,
    target: u32,
) -> Option<Option<u32>> {
    engine.requests().into_iter().find_map(|r| match r {
        MnRequest::MnListDiff {
            base,
            target_height,
            ..
        } if target_height == target => {
            Some(base.map(|b| chain.lookup(&b).expect("ok").expect("on the chain").0))
        }
        _ => None,
    })
}

/// Core's reply to the outstanding `getmnlistd` to `target`.
fn answer(engine: &mut MasternodeListEngine, chain: &Following, composer: &Composer, target: u32) {
    let base = asked_base(engine, chain, target).unwrap_or_else(|| panic!("{target} not asked"));
    let d = composer.diff(base, target).expect("in the capture");
    engine.apply_diff(&read_diff(&d), chain, &config()).expect("Core's diff");
}

/// The two null-base lists dash-spv asks for first, at tip − 8 and tip − H_keep.
fn cover(engine: &mut MasternodeListEngine, chain: &Following, composer: &Composer) {
    let tip = chain.tip;
    for t in [tip - SIGN_HEIGHT_OFFSET, tip - config().h_keep()] {
        let d = composer.diff(None, t).expect("in the capture");
        engine.apply_diff(&read_diff(&d), chain, &config()).expect("Core's list");
    }
}

fn key(chain: &TestnetChain, height: u32) -> RequestKey {
    RequestKey::MnListDiff(chain.hash(height))
}

/// The commitments `target`'s list carries that step 5 has not run for.
fn not_run(engine: &MasternodeListEngine, composer: &Composer, target: u32) -> Vec<QuorumHash> {
    let d = composer.diff(None, target).expect("in the capture");
    d.new_quorums()
        .iter()
        .filter(|q| engine.ran(q.llmq_type(), &q.quorum_hash()) == Some(false))
        .map(|q| q.quorum_hash())
        .collect()
}

/// The outstanding `getmnlistd` targets that are step-5 inputs Core can serve from the capture,
/// lowest first.
fn servable(engine: &MasternodeListEngine, chain: &Following, composer: &Composer) -> Vec<u32> {
    asked_heights(engine)
        .into_iter()
        .filter(|t| composer.diff(asked_base(engine, chain, *t).expect("asked"), *t).is_some())
        .collect()
}

/// r1 H1: the type 6 quorum based at 1,573,656 (mined at 1,573,667, replaced at 1,574,243) is in
/// the coverage list at tip − H_keep, so step 5 runs for it and asks for its work block. The
/// reply to 1,574,224, a later commitment's work block, carries it too and comes first; the next
/// tip moves the coverage list below the horizon, so only that marked list carries it. It stays
/// in scope, replaced within R, so step 5 still runs for it when its own work block comes, after
/// a reload too: it is decided from that one reply, its work block stays whole, and nothing asks
/// for that block again.
#[test]
fn a_row_in_scope_stays_eligible_while_the_tip_moves() {
    const QUORUM: u32 = 1_573_656;
    const WORK: u32 = QUORUM - WORK_DIFF_DEPTH;
    const MARKED: u32 = 1_574_224;
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let cfg = config();
    let platform = cfg.params().consensus.llmq_type_platform;
    let hash = QuorumHash::from(*full.hash(QUORUM).as_bytes());
    for reload in [false, true] {
        let chain = Following {
            chain: &full,
            tip: 1_574_532,
        };
        let mut engine = MasternodeListEngine::new(Mode::Client);
        cover(&mut engine, &chain, &composer);
        let state = engine.quorum(platform, &hash).expect("in the coverage list").1;
        assert_eq!(state, QuorumState::Pending(key(&full, WORK)), "{reload}");
        answer(&mut engine, &chain, &composer, MARKED);
        assert!(engine.input_lists().contains(&MARKED), "{reload}");
        let chain = Following {
            chain: &full,
            tip: 1_574_533,
        };
        let tip_diff = composer.diff(engine.host_base(), chain.tip).expect("in the capture");
        engine.apply_diff(&read_diff(&tip_diff), &chain, &cfg).expect("the host's tip diff");
        assert!(!engine.has_authenticated_set(BlockId(chain.tip - cfg.h_keep() - 1)), "{reload}");
        if reload {
            engine = reloaded(&mut engine, &chain);
            engine.tip_changed(&chain, &cfg).expect("step 5");
        }
        assert_eq!(asked_heights(&engine).iter().filter(|t| **t == WORK).count(), 1, "{reload}");
        answer(&mut engine, &chain, &composer, WORK);
        let state = engine.quorum(platform, &hash).expect("in memory").1;
        assert!(matches!(state, QuorumState::Verified(_)), "{reload}: {state:?}");
        assert!(engine.whole_lists().contains(&WORK), "{reload}");
        match engine.lookup_quorum(platform, &hash, MARKED, &chain, &cfg).expect("no fault") {
            Lookup::Found(_) => {}
            other => panic!("{reload}: {other:?}"),
        }
        engine.tip_changed(&chain, &cfg).expect("step 5");
        assert!(!asked_heights(&engine).contains(&WORK), "{reload}: asked again");
        assert!(engine.whole_lists().contains(&WORK), "{reload}");
    }
}

/// r1's H1 re-check: the type 6 quorum based at 1,573,656 waits on its work block. The reply to
/// 1,574,200, another commitment's work block, carries it and comes first; at the next tip the
/// lower coverage list is below the horizon and goes, so that marked list alone carries it. A
/// lookup for another quorum (based at 1,574,232, at 1,574,200) waits on its lower target with
/// 1,574,200 its upper one, below the horizon. The quorum is in scope, replaced within R, so the
/// reply to its own work block decides it at once, with that lookup still waiting.
#[test]
fn a_row_in_scope_runs_step_5_while_an_unrelated_lookup_waits() {
    const QUORUM: u32 = 1_573_656;
    const WORK: u32 = QUORUM - WORK_DIFF_DEPTH;
    const MARKED: u32 = 1_574_200;
    const OTHER: u32 = 1_574_232;
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let cfg = config();
    let platform = cfg.params().consensus.llmq_type_platform;
    let hash = QuorumHash::from(*full.hash(QUORUM).as_bytes());
    let chain = Following {
        chain: &full,
        tip: 1_574_500,
    };
    let mut engine = MasternodeListEngine::new(Mode::Client);
    cover(&mut engine, &chain, &composer);
    let state = engine.quorum(platform, &hash).expect("in the coverage list").1;
    assert_eq!(state, QuorumState::Pending(key(&full, WORK)));
    answer(&mut engine, &chain, &composer, MARKED);
    assert!(engine.input_lists().contains(&MARKED));
    let chain = Following {
        chain: &full,
        tip: 1_574_521,
    };
    let tip_diff = composer.diff(engine.host_base(), chain.tip).expect("in the capture");
    engine.apply_diff(&read_diff(&tip_diff), &chain, &cfg).expect("the host's tip diff");
    assert!(MARKED < chain.tip - cfg.h_keep());
    assert!(!engine.has_authenticated_set(BlockId(1_574_180)));
    let other = QuorumHash::from(*full.hash(OTHER).as_bytes());
    engine.fetch_lookup(platform, &other, MARKED, &chain, &cfg).expect("not busy");
    assert_eq!(engine.lookup_waits(), 1);
    answer(&mut engine, &chain, &composer, WORK);
    assert_eq!(engine.lookup_waits(), 1, "the other lookup still waits");
    let state = engine.quorum(platform, &hash).expect("in memory").1;
    assert!(matches!(state, QuorumState::Verified(_)), "{state:?}");
    assert!(!asked_heights(&engine).contains(&WORK));
}

/// r1 M1, the first path, and the probe's case of a block the host applies: a second diff to a
/// block whose list carries the input mark, with the same coinbase, is no reply to step 5's
/// request. The mark goes, and step 5 runs for the older commitments that list carries.
#[test]
fn a_second_diff_to_a_marked_block_clears_its_mark() {
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let chain = Following {
        chain: &full,
        tip: 1_574_532,
    };
    let mut engine = MasternodeListEngine::new(Mode::Client);
    cover(&mut engine, &chain, &composer);
    let target = servable(&engine, &chain, &composer)[0];
    answer(&mut engine, &chain, &composer, target);
    assert!(engine.input_lists().contains(&target));
    let older = not_run(&engine, &composer, target);
    assert!(!older.is_empty(), "{target} carries commitments step 5 has not run for");
    let again = composer.diff(None, target).expect("in the capture");
    engine.apply_diff(&read_diff(&again), &chain, &config()).expect("the same list");
    assert!(!engine.input_lists().contains(&target));
    assert_eq!(not_run(&engine, &composer, target), [] as [QuorumHash; 0]);
}

/// r1 M1, the second path: step 5's request fails, and a reply to it then arrives. The engine
/// applies it as a fetch, and it is still step 5's input: it carries the mark, and step 5 asks
/// for nothing more.
#[test]
fn a_late_reply_after_a_failure_keeps_the_mark() {
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let chain = Following {
        chain: &full,
        tip: 1_574_532,
    };
    let mut engine = MasternodeListEngine::new(Mode::Client);
    cover(&mut engine, &chain, &composer);
    let target = servable(&engine, &chain, &composer)[0];
    let base = asked_base(&engine, &chain, target).expect("asked");
    engine.request_failed(key(&full, target));
    assert!(asked_base(&engine, &chain, target).is_none());
    let before = asked_heights(&engine);
    let late = composer.diff(base, target).expect("in the capture");
    engine.apply_diff(&read_diff(&late), &chain, &config()).expect("Core's diff");
    assert!(engine.input_lists().contains(&target));
    assert!(asked_heights(&engine).iter().all(|t| before.contains(t)), "{:?}", engine.requests());
}

/// r2 M1: a reply to step 5's request for the active tip's block is the host's list, so it
/// carries no mark.
#[test]
fn a_reply_at_the_tip_carries_no_mark() {
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let chain = Following {
        chain: &full,
        tip: 1_574_532,
    };
    let mut engine = MasternodeListEngine::new(Mode::Client);
    cover(&mut engine, &chain, &composer);
    let target = servable(&engine, &chain, &composer)[0];
    let base = asked_base(&engine, &chain, target).expect("asked");
    let at = Following {
        chain: &full,
        tip: target,
    };
    let d = composer.diff(base, target).expect("in the capture");
    engine.apply_diff(&read_diff(&d), &at, &config()).expect("Core's diff");
    assert!(!engine.input_lists().contains(&target));
}

/// r2 M1: step 5 asks for a block whose set the engine has without its list (the coverage list
/// at tip − H_keep, a work block, released). The reply carries no mark: other lists' commitments
/// were read there.
#[test]
fn a_reply_to_a_block_with_an_unmarked_set_carries_no_mark() {
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let cfg = config();
    let chain = Following {
        chain: &full,
        tip: 1_574_520,
    };
    let low = chain.tip - cfg.h_keep();
    assert!((low + WORK_DIFF_DEPTH).is_multiple_of(24), "a work block");
    // The lower list first, so it answers no request.
    let mut engine = MasternodeListEngine::new(Mode::Client);
    for t in [low, chain.tip - SIGN_HEIGHT_OFFSET] {
        let d = composer.diff(None, t).expect("in the capture");
        engine.apply_diff(&read_diff(&d), &chain, &cfg).expect("Core's list");
    }
    assert!(!engine.input_lists().contains(&low));
    let platform = cfg.params().consensus.llmq_type_platform;
    let hash = QuorumHash::from(*full.hash(low + WORK_DIFF_DEPTH).as_bytes());
    let (qc, _) = engine.quorum(platform, &hash).expect("in the tip's list");
    engine.release_list(BlockId(low));
    engine.reset_state(&qc);
    engine.tip_changed(&chain, &cfg).expect("step 5");
    assert!(asked_heights(&engine).contains(&low), "step 5 asks for the list");
    answer(&mut engine, &chain, &composer, low);
    assert!(!engine.input_lists().contains(&low));
}

/// r2 M1: coverage at a later tip asks for a block that step 5 asked for: the request is no
/// longer step 5's alone, so its reply carries no mark.
#[test]
fn a_coverage_request_for_a_step_5_input_carries_no_mark() {
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let cfg = config();
    let first = Following {
        chain: &full,
        tip: 1_574_000,
    };
    let mut engine = MasternodeListEngine::new(Mode::Client);
    cover(&mut engine, &first, &composer);
    let target = servable(&engine, &first, &composer)
        .into_iter()
        .find(|t| *t + cfg.h_keep() > first.tip && *t + cfg.h_keep() <= 1_574_533)
        .expect("a step-5 input within H_keep of the tip");
    let chain = Following {
        chain: &full,
        tip: target + cfg.h_keep(),
    };
    engine.coverage(&chain, &cfg).expect("no fault");
    answer(&mut engine, &chain, &composer, target);
    assert!(!engine.input_lists().contains(&target));
}

/// r2 M1: a lookup asks for a block that step 5 asked for: the request is no longer step 5's
/// alone, so its reply carries no mark.
#[test]
fn a_lookup_target_carries_no_mark() {
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let cfg = config();
    let chain = Following {
        chain: &full,
        tip: 1_574_532,
    };
    let platform = cfg.params().consensus.llmq_type_platform;
    let mut engine = MasternodeListEngine::new(Mode::Client);
    cover(&mut engine, &chain, &composer);
    let first = servable(&engine, &chain, &composer)[0];
    answer(&mut engine, &chain, &composer, first);
    let hash = QuorumHash::from(*full.hash(first + WORK_DIFF_DEPTH).as_bytes());
    assert!(matches!(
        engine.quorum(platform, &hash).expect("in memory").1,
        QuorumState::Verified(_)
    ));
    let target = *servable(&engine, &chain, &composer)
        .iter()
        .find(|t| **t > first + WORK_DIFF_DEPTH)
        .expect("a later step-5 input");
    engine.fetch_lookup(platform, &hash, target, &chain, &cfg).expect("not busy");
    assert_eq!(engine.lookup_waits(), 1);
    answer(&mut engine, &chain, &composer, target);
    assert!(!engine.input_lists().contains(&target));
}

/// The probe's case: a commitment only a marked list carries runs step 5 once a lookup names it.
#[test]
fn a_lookup_named_commitment_in_a_marked_list_runs_step_5() {
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let cfg = config();
    let chain = Following {
        chain: &full,
        tip: 1_574_532,
    };
    let platform = cfg.params().consensus.llmq_type_platform;
    let mut engine = MasternodeListEngine::new(Mode::Client);
    cover(&mut engine, &chain, &composer);
    let mut named = None;
    while named.is_none() {
        let target = *servable(&engine, &chain, &composer).first().expect("one left");
        answer(&mut engine, &chain, &composer, target);
        let d = composer.diff(None, target).expect("in the capture");
        named = d
            .new_quorums()
            .iter()
            .filter(|q| q.llmq_type() == platform)
            .map(|q| q.quorum_hash())
            .find(|h| engine.ran(platform, h) == Some(false))
            .map(|h| (h, target));
    }
    let (hash, at) = named.expect("found");
    assert!(engine.input_lists().contains(&at));
    engine.fetch_lookup(platform, &hash, at, &chain, &cfg).expect("not busy");
    engine.tip_changed(&chain, &cfg).expect("step 5");
    assert_eq!(engine.ran(platform, &hash), Some(true), "step 5 ran for the named commitment");
}

/// r1's note on the lock scan, r2 L1: a lock scan whose start block's only list carries the
/// input mark reads that list, and the mark goes, so step 5 runs at the next call for the
/// commitments only marked lists carry. At 1,574,258 those are the rotated type's 32 of cycle
/// 1,573,920: mined after tip − H_keep and replaced before tip − 8, so in neither coverage list.
#[test]
fn a_lock_scan_that_reads_a_marked_list_clears_its_mark() {
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let cfg = config();
    let chain = Following {
        chain: &full,
        tip: 1_574_258,
    };
    let mut engine = MasternodeListEngine::new(Mode::Client);
    cover(&mut engine, &chain, &composer);
    let horizon = chain.tip - cfg.h_keep();
    let inside: Vec<u32> =
        servable(&engine, &chain, &composer).into_iter().filter(|t| *t > horizon).collect();
    for t in &inside {
        answer(&mut engine, &chain, &composer, *t);
    }
    let marked = *inside.last().expect("a work block within the horizon");
    assert!(engine.input_lists().contains(&marked));
    assert_eq!(not_run(&engine, &composer, marked).len(), 32);
    let c = &f["chainlocks"][0];
    let height = marked + SIGN_HEIGHT_OFFSET;
    let mut bytes = i32::try_from(height).expect("small").to_le_bytes().to_vec();
    bytes.extend(full.hash(height).as_bytes());
    bytes.extend(hex(c["signature"].as_str().expect("a signature")));
    let cl = ClSig::decode(&mut &bytes[..]).expect("a clsig");
    // Another lock's signature: rejected, after the scan read the set at its start.
    assert!(engine.verify_chainlock(&cl, &chain, &cfg).is_err());
    assert!(!engine.input_lists().contains(&marked));
    engine.tip_changed(&chain, &cfg).expect("step 5");
    assert_eq!(not_run(&engine, &composer, marked), [] as [QuorumHash; 0]);
}

/// The DEC-3481 (2) figures at one checkpoint: the rows out of scope and past their R window, and
/// those a list only B keeps carries.
#[cfg(feature = "testnet-replay")]
struct Carried {
    tip: u32,
    carried: usize,
    by_b: usize,
}

/// Every 24 blocks of a following replay, the checks of DEC-3481 (2): a row past its R window and
/// out of scope is carried by a list the engine keeps.
#[cfg(feature = "testnet-replay")]
fn check_rows(engine: &MasternodeListEngine, chain: &Following) -> Carried {
    use super::paired::{Rule, rules};
    let tip = chain.tip;
    let rules = rules(engine, chain);
    let rule = |h: u32| rules.iter().find(|(x, _)| *x == h).and_then(|(_, r)| *r);
    let (mut carried, mut by_b) = (0, 0);
    for (_, in_scope, open, over, carriers) in engine.scope_rows(chain, &config()) {
        if in_scope || open || !over {
            continue;
        }
        carried += 1;
        assert!(!carriers.is_empty(), "{tip}: a row past its window with no list carrying it");
        by_b += usize::from(carriers.iter().any(|h| rule(*h) == Some(Rule::B)));
    }
    Carried {
        tip,
        carried,
        by_b,
    }
}

/// r1 H2, r2 H1, r2 M-A, r1 M3, DEC-3489 (2), DEC-3492 (2): over 2,400 blocks of the deeper
/// capture with the tip moving, 7.5 R windows, each request ended as dash-spv's pump ends it for
/// an established client (`request_failed` after two spent rounds, [`Hosts::Failing`]), with no
/// list forgotten by hand. Every whole list has a rule of `kept_lists` keeping it. From block
/// 1,000 on, at this test's 59 checkpoints: no rotated request is outstanding, so no list is whole
/// only as a request's base; the whole lists but the open rule's stay at most 41 (measured 39)
/// and B's alone at most 36 (measured 33 to 34), the lowest of them within 1,000 blocks of the tip
/// (R, a platform commitment's lifetime of about 587 blocks, and its work block 8 below its base);
/// the rows out of scope and past their R window that the open rule keeps no list for and B's lists
/// carry stay at most 170 (measured 132 to 168); and the open rule keeps at most 3
/// (measured 1 to 3, where it kept one more each 288 blocks, 1 to 6, before BL-1257): an
/// authenticated commitment past its scope keeps none of its own once its own request has ended.
///
/// `request_failed` applies in class `Engine`, once the client is established
/// (`dash-spv/src/client/chain/pump.rs:91-93`, `mn_owner.rs:447`). In class `Coverage`, where the
/// pump starts (`driver.rs:326`), a spent round is only counted (`client/anchor.rs:457-468`), and
/// a request's bases stay until its reply or a drop. About 2,400 diffs unoptimised, so it runs in
/// the gate's feature step.
#[cfg(feature = "testnet-replay")]
#[test]
fn kept_lists_go_with_their_rows_while_the_tip_moves() {
    use super::paired::{Hosts, paired_replay};
    let mut rows = Vec::new();
    let (points, _, _, _) =
        paired_replay(super::rewant::deep(), Some(2_400), Hosts::Failing, |e, c| {
            rows.push(check_rows(e, c));
        });
    let first = points[0].tip;
    for (p, r) in points.iter().zip(&rows) {
        assert_eq!(p.tip, r.tip);
        eprintln!(
            "BL-1255 following: tip {} whole {} rows {}: D29 {} open {} request bases {} (B's \
             too {}) B alone {} lowest {:?} (tip − {:?}) none {}; out of scope {} carried, {} by \
             B's",
            p.tip,
            p.whole,
            p.rows,
            p.d29,
            p.open,
            p.bases,
            p.bases_b,
            p.b_only,
            p.lowest_b_only,
            p.lowest_b_only.map(|l| p.tip - l),
            p.rest,
            r.carried,
            r.by_b,
        );
    }
    for p in &points {
        assert_eq!(p.rest, 0, "{}: a whole list no rule keeps", p.tip);
    }
    let mut checked = 0;
    for (p, r) in points.iter().zip(&rows).filter(|(p, _)| p.tip >= first + 1_000) {
        let at = p.tip;
        checked += 1;
        // Each rotated request is first out 2 blocks past a checkpoint and ends 310 s later, before
        // the next one: this measures that no rotated request is outstanding at a checkpoint. That
        // its bases then go is shown by no list without a rule (above) and the bound of 41 (below).
        assert_eq!(p.bases, 0, "{at}: lists whole only as a request's base");
        assert!(
            p.whole - p.open <= 41,
            "{at}: {} whole lists but the open rule's",
            p.whole - p.open
        );
        assert!(p.b_only <= 36, "{at}: {} lists only B keeps", p.b_only);
        assert!(p.open <= 3, "{at}: {} lists the open rule keeps", p.open);
        let lowest = p.lowest_b_only.expect("a list B keeps");
        assert!(at - lowest <= 1_000, "{at}: B keeps {lowest}");
        assert!(r.by_b <= 170, "{at}: {} rows carried", r.by_b);
    }
    assert_eq!(checked, 59, "the checkpoints from block 1,000");
}

/// DEC-3478 (2), r1 M2: a client following the tip from dash-spv's two coverage lists, 400 blocks
/// below the capture's tip, applies each host's tip diff, an ordinary list, and after each block
/// answers every request the capture serves. The tip diffs' commitments ask for older work
/// blocks too (one request over the 400 blocks, 38 replies in all). No target is asked again,
/// each reply asks for nothing more and stays whole, and it carries the mark unless its block had
/// a set before it.
#[cfg(feature = "testnet-replay")]
#[test]
fn ordinary_step_lists_ask_each_older_work_block_once() {
    const FROM: u32 = 1_574_133;
    let f = testnet();
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let cfg = config();
    let mut engine = MasternodeListEngine::new(Mode::Client);
    cover(
        &mut engine,
        &Following {
            chain: &full,
            tip: FROM,
        },
        &composer,
    );
    let mut answered = std::collections::BTreeSet::new();
    let (mut replies, mut from_steps) = (0, 0);
    for tip in FROM..=composer.last() {
        let chain = Following {
            chain: &full,
            tip,
        };
        if tip > FROM {
            let before = asked_heights(&engine);
            let d = composer.diff(engine.host_base(), tip).expect("in the capture");
            engine.apply_diff(&read_diff(&d), &chain, &cfg).expect("the host's tip diff");
            from_steps += asked_heights(&engine).iter().filter(|t| !before.contains(t)).count();
        }
        while let Some(target) = servable(&engine, &chain, &composer).first().copied() {
            let before = asked_heights(&engine);
            let listed = engine.has_authenticated_set(BlockId(target));
            answer(&mut engine, &chain, &composer, target);
            replies += 1;
            assert!(answered.insert(target), "{tip}: {target} asked again");
            let after = asked_heights(&engine);
            assert!(after.iter().all(|t| !answered.contains(t)), "{tip}: {after:?} after {target}");
            assert!(after.iter().all(|t| before.contains(t)), "{tip}: after the reply to {target}");
            assert!(engine.whole_lists().contains(&target), "{tip}: {target} not kept whole");
            assert_eq!(engine.input_lists().contains(&target), !listed, "{tip}: {target}");
        }
    }
    eprintln!("BL-1255 following walk: {replies} replies, {from_steps} requests after step lists");
    assert!(from_steps > 0, "the step lists' older commitments ask for their work blocks");
}

/// The outstanding `getqrinfo`s: key, request height, and the heights of their bases.
#[cfg(feature = "testnet-replay")]
fn qrinfos(engine: &MasternodeListEngine, chain: &Following) -> Vec<(RequestKey, u32, Vec<u32>)> {
    let height = |h: &BlockHash| chain.lookup(h).expect("ok").expect("on the chain").0;
    engine
        .requests()
        .into_iter()
        .filter_map(|r| match &r {
            MnRequest::QrInfo {
                request_height,
                bases,
                ..
            } => Some((r.key(), *request_height, bases.iter().map(height).collect())),
            MnRequest::MnListDiff {
                ..
            } => None,
        })
        .collect()
}

/// The whole lists `key`'s request alone keeps: no rule of `kept_lists` keeps them, and no other
/// request bases on them.
#[cfg(feature = "testnet-replay")]
fn kept_for(engine: &MasternodeListEngine, chain: &Following, key: RequestKey) -> Vec<u32> {
    let [d29, open, b] = engine.kept_by_rule(chain, &config());
    let whole = engine.whole_lists();
    let mut others = std::collections::BTreeSet::new();
    let mut own = Vec::new();
    for (k, _, bases) in qrinfos(engine, chain) {
        if k == key {
            own = bases;
        } else {
            others.extend(bases);
        }
    }
    own.into_iter()
        .filter(|h| whole.contains(h))
        .filter(|h| ![&d29, &open, &b, &others].iter().any(|s| s.contains(h)))
        .collect()
}

/// DEC-3487 (1), DEC-3492 (1), r1 H3, r2 M-A: a client follows the testnet capture's tip from its
/// diff from genesis, and no request is answered. Each rotated `getqrinfo` names the four newest
/// whole lists at or below its cycle as bases, and while it is out they stay whole, past the scope
/// of the commitments B kept them for. At the capture's tip cycle 1,573,632's request is the only
/// reason three of its bases (1,573,552, 1,573,576 and 1,573,600) are whole. On one replay it ends
/// at `request_failed`, on a second through `answer_request`, which ends it as applying its reply
/// does but without the retention that reply's call runs (`apply_qrinfo` returns through `finish`),
/// so in the client a reply releases the bases in its own call. After either ending here the three
/// lists are whole until the next call that runs retention, and gone after it. Then Core's
/// `qrinfo` for cycle 1,573,920 ends that cycle's request, which has no base kept for it alone at
/// the capture's tip: its B bases are still in scope. After each ending every whole list is D29's,
/// the open rule's, B's or an outstanding request's base.
#[cfg(feature = "testnet-replay")]
#[test]
fn a_qrinfos_bases_go_back_to_bs_bound_at_its_failure_and_on_its_reply() {
    use super::paired::{Hosts, paired_replay, rules};
    const ENDED: u32 = 1_573_632;
    const ENDED_ALONE: [u32; 3] = [1_573_552, 1_573_576, 1_573_600];
    const ANSWERED: u32 = 1_573_920;
    let f = testnet();
    let full = TestnetChain::new(f);
    let cfg = config();
    let chain = Following {
        chain: &full,
        tip: Composer::new(f).last(),
    };
    let bound = |engine: &MasternodeListEngine, at: &str| {
        for (h, r) in rules(engine, &chain) {
            assert!(r.is_some(), "{at}: {h} whole with no rule keeping it");
        }
    };
    let request = |engine: &MasternodeListEngine, at: u32, how: &str| {
        let (key, _, bases) =
            qrinfos(engine, &chain).into_iter().find(|(_, h, _)| *h == at).expect("asked");
        let alone = kept_for(engine, &chain, key);
        eprintln!("BL-1255 {how}: cycle {at} bases {bases:?}, kept for it alone {alone:?}");
        (key, alone)
    };
    let ends = |engine: &mut MasternodeListEngine, how: &str| {
        let whole = engine.whole_lists();
        assert!(ENDED_ALONE.iter().all(|h| whole.contains(h)), "{how}: before retention {whole:?}");
        engine.tip_changed(&chain, &cfg).expect("step 5");
        let whole = engine.whole_lists();
        assert!(ENDED_ALONE.iter().all(|h| !whole.contains(h)), "{how}: {whole:?}");
        bound(engine, how);
    };

    let (_, cycles, _, mut engine) = paired_replay(f, None, Hosts::Silent, |_, _| {});
    for c in &cycles {
        eprintln!("BL-1255 bases: {c:?}");
    }
    let (key, alone) = request(&engine, ENDED, "failed");
    assert_eq!(alone, ENDED_ALONE, "{ENDED}");
    engine.request_failed(key);
    ends(&mut engine, "after request_failed");

    let (_, _, _, mut engine) = paired_replay(f, None, Hosts::Silent, |_, _| {});
    let (key, alone) = request(&engine, ENDED, "answered");
    assert_eq!(alone, ENDED_ALONE, "{ENDED}");
    engine.answer_request(key);
    ends(&mut engine, "after the reply");
    assert!(qrinfos(&engine, &chain).iter().all(|(k, ..)| *k != key), "{ENDED} answered");

    let (key, alone) = request(&engine, ANSWERED, "Core's reply");
    assert!(alone.is_empty(), "{ANSWERED}: {alone:?} kept for it alone");
    for q in f["qrinfos"].as_array().expect("qrinfos") {
        if super::u32_of(&q["request_height"]) == ANSWERED && q["extra_share"] == false {
            let reply: dash_p2p_core::QrInfo = super::decode(&q["payload"]);
            engine.apply_qrinfo(&super::read_qrinfo(&reply), &chain, &cfg).expect("Core's reply");
        }
    }
    assert!(qrinfos(&engine, &chain).iter().all(|(k, ..)| *k != key), "{ANSWERED} answered");
    bound(&engine, "after Core's reply");
}

/// BL-1257: over the whole deeper capture with each request ended as dash-spv's pump ends it for
/// an established client (`Hosts::Failing`), the open rule keeps no list for an authenticated
/// commitment past its scope once its own request has ended, so from block 1,000 on the whole
/// lists stop growing: the open rule's (none D29's) stay at most 3, the whole lists at most 42,
/// the lowest within 1,600 blocks of the tip (measured 1,512), and the rows at most 500. Each
/// rotated cycle's `getqrinfo` is asked once: 13 `getqrinfo` and 24 `getmnlistd` in all.
#[cfg(feature = "testnet-replay")]
#[test]
fn open_commitments_past_their_scope_keep_no_lists_once_their_requests_end() {
    use super::paired::{Hosts, paired_replay};
    let mut lowest = Vec::new();
    let (points, cycles, diffs, _) =
        paired_replay(super::rewant::deep(), None, Hosts::Failing, |e, c| {
            lowest.push(c.tip - e.whole_lists()[0]);
        });
    let first = points[0].tip;
    for (p, low) in points.iter().zip(&lowest) {
        eprintln!(
            "BL-1257 bound: tip {} whole {} open {} rows {} lowest tip − {low}",
            p.tip, p.whole, p.open, p.rows
        );
    }
    for (p, low) in points.iter().zip(&lowest).filter(|(p, _)| p.tip >= first + 1_000) {
        assert!(p.open <= 3, "{}: {} lists the open rule keeps", p.tip, p.open);
        assert!(p.whole <= 42, "{}: {} whole lists", p.tip, p.whole);
        assert!(*low <= 1_600, "{}: a whole list {low} below the tip", p.tip);
        assert!(p.rows <= 500, "{}: {} rows", p.tip, p.rows);
    }
    let asked: std::collections::BTreeSet<u32> = cycles.iter().map(|c| c.request).collect();
    assert_eq!(asked.len(), cycles.len(), "a rotated cycle asked twice");
    assert_eq!((cycles.len(), diffs), (13, 24), "getqrinfo and getmnlistd asked");
}
