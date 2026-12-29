//! Diff mode (O2b §4, O2b-3b): each planned op runs on `NodeSut` as well as on Core, and the two
//! steps go through [`compare`](super::compare::compare), which leaves the golden keys out of the
//! record plane (D16). The first difference ends the input as a [`Divergence`]; an op the node does
//! not serve ends it out of domain ([`Unsupported`]), counted in the census under its reason, never
//! a divergence.
//!
//! One refusal is decided after the op, on both steps ([`judge`]): a **queue drain**, where both
//! sides queued the same number of signals, more than Core's queue holds before it may drain
//! mid-op, and the steps are otherwise the same (where Core's drain fell is not the node's to
//! say). Anything else is compared, so a queue count on one side only is reported as the
//! divergence it is.
//!
//! One tie is the harness's own (site `h1`, [`super::ties::LOAD_BEST_INVALID`], OD-L3-97): a load that
//! leaves two or more failed entries at the most failed work, where Core's `best_invalid` is
//! its block map's order. With every other plane the same, the step is tie-discarded as a Core
//! POST `tie` is (D30), whatever `best_invalid` each side holds.
//!
//! V connects and disconnects through ND1's `CoreConnector` and flushes through `NodeFlush`
//! ([`super::node`]), so a reorg is compared plane by plane as any other op, and its undo bits
//! are in the `index` digest; its `utxo` is read from V's coins cache as the shim reads Core's.
//! Its connector records each attempt as Core's patch does (CH3a a10-3), so every plane is
//! compared for S0/S1's op domain (leg A, non-evo; `FLUSH INDEX_ONLY` out of domain, `ISLOCK`,
//! `TEMPLATE` and `QFCOMMIT` M4's) and the first that differs names the divergence.
//!
//! A library mode with its tests only: no fuzz target runs it (DEC-286). The restore step is
//! judged as any op's: [`Diff::begin`] returns the node's (BL-283, Q9).

use std::borrow::Cow;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use dash_oracle_sys::{ChainOp, Pin};
use dash_statedigest::compare::FieldId;
use dash_statedigest::{Kind, Origin, Record};

use super::compare::{Skipped, differences};
use super::core::Schedule;
use super::node::{NodeSide, NodeStep};
use super::run::{ChainPlant, Refused, Unsupported};
use super::step::Step;
use super::ties::{LOAD_BEST_INVALID, TieSite};
use crate::Divergence;

/// `LimitValidationInterfaceQueue`'s bound: with more callbacks pending at an
/// `ActivateBestChain` iteration's start, Core drains its queue there. An extend connects one
/// block per iteration and queues two signals for it, so Core first drains at the seventh
/// block's iteration; a count above ten is therefore one block conservative for extends.
// Core: validation.cpp:3826-3831, :3870 (the drain), :3909, :3932 (the two signals)
pub const QUEUE_LIMIT: usize = 10;

/// The signals Core's validation interface queues (the rest run at their call sites).
// Core: validationinterface.cpp:215-227, :254-278, :309-316 at the pin
pub const QUEUED: [&str; 5] = [
    "UpdatedBlockTip",
    "BlockConnected",
    "BlockDisconnected",
    "ChainStateFlushed",
    "NotifyChainLock",
];

/// What the after-the-op refusal reads of Core's step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The queued signals the op delivered.
    pub queued: usize,
}

/// What the after-the-op refusal reads of the node's step, and where its teardown ends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeFacts {
    /// The queued signals the op delivered.
    pub queued: usize,
    /// The events an earlier V's teardown delivered (a `RESTART`'s or a restore's), heard
    /// before the new V started, which the step lists first as Core's does; 0 for any other op.
    pub teardown: usize,
    /// The events an earlier V's listener heard after the new V started, which Core never logs:
    /// the step diverges in its events ([`judge`]).
    pub late: usize,
    /// The records V's tap wrote after the last op's step was read and before this op began,
    /// which no step of Core's holds: the step diverges in its records ([`judge`]).
    pub late_records: usize,
    /// Whether V's index after the op holds two or more failed entries at the most work a
    /// failed entry has: on a load, a tie ([`LOAD_BEST_INVALID`]).
    pub failed_tie: bool,
    /// Leg B (O2b-4 §2.3): the queued signals Core's op step delivered before
    /// [`super::legb::reduce`] took its flush signals out, Core's physical queue, which alone
    /// says whether Core drained it mid-op ([`as_judged`]). The refusal ([`refused`]) never
    /// reads it: it compares the reduced steps' counts, one basis on both sides. `None` off leg
    /// B, where Core's step is unreduced.
    pub core_queued_unreduced: Option<usize>,
    /// A load since which post `mineable` is masked ([`mineable_masked_after`]; D30, DEC-1586,
    /// until BL-869): [`judge`] takes Core's and counts the step
    /// ([`Skipped::mineable_masked`]).
    pub mineable_masked: bool,
}

/// Whether post `mineable` is masked after a step (DESIGN-O2b-5 §1.2, D30, DEC-1586): from a load
/// whose startup replay rolled blocks back (a `D` of `org=replay` among its records: Core's
/// `UndoBlock` re-adds the old branch's commitments to the pool, rdashd's coins-only replay does
/// not, BL-869), until a load that rolled none back. Any other step keeps `masked`.
pub fn mineable_masked_after(masked: bool, load: bool, records: &[Record]) -> bool {
    if !load {
        return masked;
    }
    records.iter().any(|r| {
        matches!(r, Record::Outcome(o) if o.kind() == Kind::Disconnect && o.id.org == Origin::Replay)
    })
}

impl Facts {
    /// Core's: its events.
    pub fn core(step: &Step) -> Facts {
        Facts {
            queued: step.events.iter().filter(|e| QUEUED.contains(&e.name.as_str())).count(),
        }
    }
}

/// The after-the-op refusal both sides' facts show: both queued the same count above
/// [`QUEUE_LIMIT`]. [`judge`] then checks the steps are otherwise the same; with no refusal
/// here, the steps are compared.
pub fn refused(node: &NodeFacts, core: &Facts) -> Option<Refused> {
    (node.queued > QUEUE_LIMIT && node.queued == core.queued).then_some(Refused::QueueDrain)
}

/// What the Diff runner makes of one op run on both sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Judgement {
    /// The steps are the same; what the record plane left out.
    Same(Skipped),
    /// Out of domain: both sides show the refusal, and they agree on what it leaves comparable;
    /// what the record plane left out of the steps it compared, which the census still counts.
    Refused(Refused, Skipped),
    /// A load whose `best_invalid` a tie decided ([`LOAD_BEST_INVALID`]), every other plane the
    /// same: discarded, uncompared, as a Core POST `tie` is (D30).
    Tied(TieSite),
    Diverged(Divergence),
}

/// One op's steps, Core's and the node's, judged. Where Core queued more than
/// [`QUEUE_LIMIT`] signals, the events after the teardown's are taken in the order a drain at
/// the op's end gives ([`as_judged`]): a drain inside the op only interleaves the two kinds. A
/// queue drain both sides' facts show ([`refused`]) stands only if the steps are otherwise the
/// same. Else the steps are compared, and a difference is named by the first plane that differs.
/// A node step with an earlier V's signal heard late ([`NodeFacts::late`]) diverges in its
/// events outright, and one that began on records written since the last step
/// ([`NodeFacts::late_records`]) in its records. A load (a step with `persisted`) whose other
/// planes are all the same, Core's `index` digest included, is a tie when the node's index holds
/// two or more failed entries at the greatest failed height ([`NodeFacts::failed_tie`]). That
/// rests on (a) the digest covering each entry's hash, height and failure bits
/// ([`super::node::index_digest`], [`super::node::INDEX_STATUS_MASK`]), so those entries and
/// heights are Core's too, and (b) regtest's constant bits ([`super::ties`]), so equal height is
/// equal work: the work itself is in no compared plane. `exclude`: as [`differences`]'.
// Core: src/test/oracle/oracle_chain.cpp:906-910, :1000-1003 at the pin
pub fn judge(core: &Step, node: &NodeStep, exclude: &[FieldId]) -> Judgement {
    if node.facts.late > 0 {
        return Judgement::Diverged(Divergence {
            field: "events",
        });
    }
    if node.facts.late_records > 0 {
        return Judgement::Diverged(Divergence {
            field: "records",
        });
    }
    let core_facts = Facts::core(core);
    let (mut core, mut node_step) = as_judged(core, node);
    let mut template_commitments = 0;
    if node.template
        && let Ok(serde_json::Value::Object(result)) = &mut core.to_mut().reply.outcome
        && result.remove("commitments").is_some()
    {
        template_commitments = 1;
    }
    if node_step.post.mnl != core.post.mnl
        && let (Some(Some(want)), Some(Some(_)), Some(bytes)) =
            (core.post.mnl, node_step.post.mnl, node.reopened_list.as_deref())
        && counter_matches(bytes, want)
    {
        node_step.to_mut().post.mnl = core.post.mnl;
    }
    if node.facts.mineable_masked {
        node_step.to_mut().post.mineable.clone_from(&core.post.mineable);
    }
    let (mut skipped, differ) = differences(&core, &node_step, exclude);
    skipped.template_commitments = template_commitments;
    skipped.mineable_masked += u64::from(node.facts.mineable_masked);
    if core.post.persisted.is_some()
        && node.facts.failed_tie
        && differ.iter().all(|&field| field == "post.best_invalid")
    {
        return Judgement::Tied(LOAD_BEST_INVALID);
    }
    let compared = match differ.first() {
        None => Judgement::Same(skipped),
        Some(&field) => Judgement::Diverged(Divergence {
            field,
        }),
    };
    match (refused(&node.facts, &core_facts), compared) {
        (Some(why), Judgement::Same(skipped)) => Judgement::Refused(why, skipped),
        (_, compared) => compared,
    }
}

/// O8 §13.5 after a reopen: Core's list hash `want` is the node's list `list` (canonical
/// encoding) with its registration counter less k, for exactly one k in 1..=16. Core's list diffs
/// don't carry `nTotalRegisteredCount`, so a list Core rebuilds from its last snapshot misses the
/// registrations counted since; the node's records keep each list's counter.
// Core: src/evo/deterministicmns.h:626-658 at the pin
fn counter_matches(list: &[u8], want: dash_oracle_sys::ChainHash) -> bool {
    // The canonical header starts with a 32-byte block hash, i32 height, then the u32 counter.
    const COUNTER: usize = 36;
    let Some(raw) = list.get(COUNTER..COUNTER + 4).and_then(|s| s.try_into().ok()) else {
        return false;
    };
    let mut bytes = list.to_vec();
    unique_counter_match(u32::from_le_bytes(raw), |counter| {
        bytes[COUNTER..COUNTER + 4].copy_from_slice(&counter.to_le_bytes());
        dash_consensus::hash::sha256d(&bytes) == want.0
    })
}

fn unique_counter_match(counter: u32, mut matches: impl FnMut(u32) -> bool) -> bool {
    (1..=16).filter_map(|k| counter.checked_sub(k)).filter(|&c| matches(c)).count() == 1
}

/// Core's step and the node's as [`judge`] compares them. Past [`QUEUE_LIMIT`] queued signals
/// in Core's step (on leg B, its op step's before the reduction:
/// [`NodeFacts::core_queued_unreduced`]), each step's events after the node's teardown ([`NodeFacts::teardown`]) in the
/// order a drain at the op's end gives ([`drained_at_end`]), the teardown's first as heard: Core
/// drains the old session's queue before the reopen, so they are exact on both sides. The prefix
/// covers what the node heard before its new V started; a teardown signal heard after that is
/// [`NodeFacts::late`], which [`judge`] holds diverged. Else both as their logs have them.
// Core: src/test/oracle/oracle_chain.cpp:899-910 (Teardown) at the pin
pub fn as_judged<'a>(core: &'a Step, node: &'a NodeStep) -> (Cow<'a, Step>, Cow<'a, Step>) {
    if node.facts.core_queued_unreduced.unwrap_or_else(|| Facts::core(core).queued) > QUEUE_LIMIT {
        let kept = node.facts.teardown;
        (Cow::Owned(drained_at_end(core, kept)), Cow::Owned(drained_at_end(&node.step, kept)))
    } else {
        (Cow::Borrowed(core), Cow::Borrowed(&node.step))
    }
}

/// `step` with its events after the first `kept` as a drain at the op's end lists them: the
/// synchronous ones, then the queued ones, each subsequence in its own order. A step whose queue
/// drained only at the op's end is unchanged: its signals already come in that order.
pub fn drained_at_end(step: &Step, kept: usize) -> Step {
    let (head, rest) = step.events.split_at(kept.min(step.events.len()));
    let (queued, sync): (Vec<_>, Vec<_>) =
        rest.iter().cloned().partition(|e| QUEUED.contains(&e.name.as_str()));
    Step {
        events: [head.to_vec(), sync, queued].concat(),
        ..step.clone()
    }
}

/// A private directory under the temporary directory, removed with everything in it on drop.
struct SessionDir(PathBuf);

impl SessionDir {
    fn new() -> Result<SessionDir, String> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("diff_chain-node.{}.{n}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(SessionDir(path))
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The node's half of a Diff-mode runner.
pub struct Diff {
    side: NodeSide,
    /// The node holds the image as a reset left it, at [`T_RECENT`]: that restore's step.
    ready: Option<NodeStep>,
    /// Declared last: removed after the node is gone.
    _dir: SessionDir,
}

impl Diff {
    /// The node's side on `schedule`: start it before Core's session (D8's check needs the
    /// oracle free on this thread). A `plant` is armed once the image is built, so the image is
    /// an unplanted node's and every later open (each restore, each `RESTART`) arms it
    /// (O2b-4 4b).
    pub fn start(pin: Pin, schedule: Schedule, plant: ChainPlant) -> Result<Diff, String> {
        let dir = SessionDir::new()?;
        #[cfg_attr(not(feature = "planted"), allow(unused_mut))]
        let (mut side, _) = NodeSide::start(pin, schedule, &dir.0)?;
        match plant {
            ChainPlant::None => {}
            #[cfg(feature = "planted")]
            bug => side.with_plant(bug.planted().expect("a plant")),
            #[cfg(not(feature = "planted"))]
            bug => unreachable!("{bug:?} needs `planted`: its target is not built without it"),
        }
        Ok(Diff {
            side,
            ready: None,
            _dir: dir,
        })
    }

    /// The image at the schedule's default clock (`T_RECENT` on S0–S2/S0p; `tip.time + 3600` on
    /// S3/S3is), as Core's reset leaves it; its step is kept for the next input at that clock.
    /// Leg B's node restores at the input's start instead, since its coins salt comes from the
    /// input ([`Diff::set_leg_b_input`]).
    pub fn reset(&mut self) -> Result<(), String> {
        self.ready = None;
        if !self.side.leg_b() {
            let clock = self.side.default_clock();
            self.ready = Some(self.side.restore(clock)?);
        }
        Ok(())
    }

    /// An input's start at `mocktime` (step 0): the reset's image and its restore's step if it is
    /// at that clock, else the image restored there, as Core's runner restores its own. The step
    /// is judged as any op's (BL-283, Q9). The node's disconnect-pool log
    /// ([`NodeSide::pools`]) starts the input empty: no judgement reads it, and kept it would grow
    /// with every input (BL-223).
    pub fn begin(&mut self, mocktime: i64) -> Result<NodeStep, String> {
        self.side.pools().take_calls();
        let default_clock = self.side.default_clock();
        match self.ready.take() {
            Some(ready) if mocktime == default_clock => Ok(ready),
            _ => self.side.restore(mocktime),
        }
    }

    pub fn step(&mut self, op: &ChainOp) -> Result<NodeStep, Unsupported> {
        self.side.step(op)
    }

    /// Leg B's settings for the next input ([`NodeSide::set_leg_b_input`]), before [`begin`]
    /// restores under them.
    ///
    /// [`begin`]: Self::begin
    pub fn set_leg_b_input(&mut self, schedule: dashd_chainstate::flush::WSchedule, salt: u64) {
        self.side.set_leg_b_input(schedule, salt);
    }

    /// The node's side: a test arms its flush seams and reads its tally (leg B's witnesses).
    #[doc(hidden)]
    pub fn side(&self) -> &NodeSide {
        &self.side
    }

    /// Leg B's reconcile on the node ([`NodeSide::reconcile`]).
    pub fn reconcile(&mut self) -> Result<NodeStep, String> {
        self.side.reconcile()
    }

    /// MuHash3072 of the node's coins, internal byte order (`gettxoutsetinfo muhash` prints it
    /// reversed).
    #[cfg(feature = "l3")]
    pub fn muhash(&self) -> Result<[u8; 32], String> {
        let coins = self
            .side
            .tip_coins()
            .ok_or("the node serves no coins")?
            .map_err(|e| format!("the node's coins: {e:?}"))?;
        Ok(crate::l3::ledger::muhash_refs(coins.iter().map(|(k, c)| (k.outpoint(), c.as_ref()))))
    }

    /// Core's step against the node's ([`judge`]).
    pub fn judge(&self, core: &Step, node: &NodeStep) -> Judgement {
        judge(core, node, &[])
    }

    /// The node's disconnect-pool log, for the tests that check [`Diff::begin`] drains it.
    #[cfg(test)]
    pub(crate) fn pools(&self) -> &dashd_chainstate::reorg::PoolsOnly {
        self.side.pools()
    }
}

#[cfg(test)]
mod tests {
    use dash_oracle_sys::{Event, FlushCounts, Post, Reply};
    use serde_json::Value;

    use super::*;

    fn event(name: &str, block: u32) -> Event {
        Event {
            name: name.to_owned(),
            args: vec![Value::from(block)],
        }
    }

    /// A `RESTART`'s step with these events, the rest the same on both sides.
    fn restart(events: Vec<Event>) -> Step {
        Step {
            reply: Reply {
                checked: Vec::new(),
                outcome: Ok(Value::Null),
            },
            records: Vec::new(),
            events,
            post: Post {
                down: true,
                flush_delta: FlushCounts::default(),
                tie: Vec::new(),
                persisted: None,
                tip: None,
                best_header: None,
                best_invalid: None,
                candidates: None,
                utxo: None,
                index: None,
                flushes: None,
                ibd: None,
                best_cl: None,
                sporks: None,
                tips: None,
                deployments: None,
                mnl: None,
                mn_meta: None,
                credit_pool: None,
                ehf: None,
                is_locks: None,
                llmq_s: None,
                mineable: None,
                llmq_due: None,
            },
        }
    }

    const BLOCKS: u32 = 6;

    /// Each reconnect's synchronous `BlockChecked`.
    fn checked() -> impl Iterator<Item = Event> {
        (1..=BLOCKS).map(|b| event("BlockChecked", b))
    }

    /// Each reconnect's two queued signals.
    fn connected() -> impl Iterator<Item = Event> {
        (1..=BLOCKS).flat_map(|b| [event("BlockConnected", b), event("UpdatedBlockTip", b)])
    }

    /// Core's clean `RESTART` of [`BLOCKS`] reconnects (M-1's program): the teardown's
    /// `ChainStateFlushed`, drained before the reopen, then the load's signals as a drain at each
    /// `ActivateBestChain` iteration interleaves them, 13 queued in all.
    // Core: src/test/oracle/oracle_chain.cpp:899-910, validation.cpp:3826-3831 at the pin
    fn core_restart() -> Step {
        let flushed = event("ChainStateFlushed", 0);
        let load = (1..=BLOCKS).flat_map(|b| {
            [event("BlockChecked", b), event("BlockConnected", b), event("UpdatedBlockTip", b)]
        });
        let step = restart([flushed].into_iter().chain(load).collect());
        assert!(Facts::core(&step).queued > QUEUE_LIMIT);
        step
    }

    /// The node's restart step with `events`, `teardown` of them heard before the new V and
    /// `late` after it from the old V's listener.
    fn node(events: Vec<Event>, teardown: usize, late: usize) -> NodeStep {
        let queued = events.iter().filter(|e| QUEUED.contains(&e.name.as_str())).count();
        NodeStep {
            template: false,
            reopened_list: None,
            step: restart(events),
            facts: NodeFacts {
                queued,
                teardown,
                late,
                late_records: 0,
                failed_tie: false,
                core_queued_unreduced: None,
                mineable_masked: false,
            },
            proposal_class: None,
            legb: None,
        }
    }

    /// O8 §13.5 after a reopen (L3's fix F1 on O2b-5b r1): Core's counter is the node's less
    /// exactly one k in 1..=16; anything else, or no reopen, needs the exact hash.
    #[test]
    fn registration_counter_is_the_only_reopen_exception() {
        let hash = |bytes: &[u8]| dash_oracle_sys::ChainHash(dash_consensus::hash::sha256d(bytes));
        let list = |counter: u32, first: u8| {
            let mut bytes = vec![0; 41];
            bytes[0] = first;
            bytes[36..40].copy_from_slice(&counter.to_le_bytes());
            bytes
        };
        let mut n = node(Vec::new(), 0, 0);
        n.step.post.mnl = Some(Some(hash(&list(20, 0))));
        n.reopened_list = Some(list(20, 0));
        let judged = |core_list: &[u8], n: &NodeStep| {
            let mut core = n.step.clone();
            core.post.mnl = Some(Some(hash(core_list)));
            judge(&core, n, &[])
        };
        let same = |j: &Judgement| matches!(j, Judgement::Same(_));
        let mnl = Judgement::Diverged(Divergence {
            field: "post.mnl",
        });
        assert!(same(&judged(&list(20, 0), &n)), "equal");
        assert!(same(&judged(&list(19, 0), &n)), "node - 1");
        assert!(same(&judged(&list(4, 0), &n)), "node - 16");
        assert_eq!(judged(&list(3, 0), &n), mnl, "node - 17");
        assert_eq!(judged(&list(21, 0), &n), mnl, "node + 1");
        assert_eq!(judged(&list(19, 1), &n), mnl, "another field");
        assert!(unique_counter_match(20, |count| count == 19));
        assert!(!unique_counter_match(20, |count| count == 19 || count == 18), "two k's");
        assert!(!unique_counter_match(5, |count| count == 0 || count == 1), "two k's to 0");
        n.reopened_list = None;
        assert!(same(&judged(&list(20, 0), &n)), "no reopen, equal");
        assert_eq!(judged(&list(19, 0), &n), mnl, "no reopen");
    }

    /// The records of two loads' level-3 walks are compared to their ends: one that ends a block
    /// earlier, on either side, is a difference.
    #[test]
    fn a_walk_one_block_shorter_on_either_side_is_a_difference() {
        const FULL: [i64; 6] = [264, 263, 262, 261, 260, 259];
        let walk = |heights: &[i64]| Step {
            reply: Reply {
                checked: Vec::new(),
                outcome: Ok(serde_json::json!({"status": "success", "message": ""})),
            },
            records: heights
                .iter()
                .map(|&h| {
                    let id = dash_statedigest::Ident {
                        h,
                        b: dash_statedigest::Hash256::from_wire_bytes(
                            [u8::try_from(h % 256).expect("a byte"); 32],
                        ),
                        org: Origin::Verifydb,
                    };
                    Record::Outcome(dash_statedigest::emit::disconnect(id, "ok", 1).expect("a D"))
                })
                .collect(),
            ..restart(Vec::new())
        };
        let judged = |core: &[i64], ours: &[i64]| {
            let mut n = node(Vec::new(), 0, 0);
            n.step = walk(ours);
            judge(&walk(core), &n, &[])
        };
        let differs = Judgement::Diverged(Divergence {
            field: "records",
        });
        assert!(matches!(judged(&FULL, &FULL), Judgement::Same(_)));
        assert_eq!(judged(&FULL, &FULL[..5]), differs, "the node's walk is shorter");
        assert_eq!(judged(&FULL[..5], &FULL), differs, "Core's walk is shorter");
    }

    /// D30 (DEC-1586; L3's ruling Q5 on HANDBACK-5q-p2): post `mineable` is masked from a load
    /// whose replay rolled a block back until a load that rolled none back. Under the mask a
    /// `mineable` difference is the same and the step counted; without it, a difference.
    #[test]
    fn mineable_is_masked_after_a_rollback_restart() {
        use dash_oracle_sys::{ChainHash, Mineable};
        use dash_statedigest::{Hash256, Ident, emit};
        let replay = |org| {
            let id = Ident {
                h: 5,
                b: Hash256::from_wire_bytes([5; 32]),
                org,
            };
            vec![Record::Outcome(emit::disconnect(id, "ok", 1).expect("a D"))]
        };
        let rolled = replay(Origin::Replay);
        assert!(mineable_masked_after(false, true, &rolled), "a rollback load masks");
        assert!(mineable_masked_after(true, false, &[]), "a later step keeps it");
        assert!(mineable_masked_after(true, false, &replay(Origin::Tip)), "a tip D too");
        assert!(!mineable_masked_after(true, true, &replay(Origin::Tip)), "a clean load ends it");
        assert!(!mineable_masked_after(false, false, &rolled), "not a load");
        let pool = |n: u8| Mineable {
            by_quorum: Vec::new(),
            commitments: vec![ChainHash([n; 32])],
        };
        let mut core = restart(Vec::new());
        core.post.mineable = Some(pool(1));
        let mut n = node(Vec::new(), 0, 0);
        n.step.post.mineable = Some(pool(2));
        let diverged = Judgement::Diverged(Divergence {
            field: "post.mineable",
        });
        assert_eq!(judge(&core, &n, &[]), diverged, "unmasked");
        n.facts.mineable_masked = true;
        let masked = Skipped {
            mineable_masked: 1,
            ..Skipped::default()
        };
        assert_eq!(judge(&core, &n, &[]), Judgement::Same(masked), "masked and counted");
    }

    /// M-1: past the queue bound the teardown's `ChainStateFlushed` stays first on both sides,
    /// and only the load's events take a drain's order. The node's (teardown, then its load's
    /// synchronous and queued signals) is Core's: the steps are the same, so the queue drain
    /// both sides show stands.
    #[test]
    fn an_over_limit_restart_keeps_the_teardown_first() {
        let flushed = event("ChainStateFlushed", 0);
        let node = node([flushed].into_iter().chain(checked()).chain(connected()).collect(), 1, 0);
        let core = core_restart();
        let (c, n) = as_judged(&core, &node);
        assert_eq!(differences(&c, &n, &[]).1, Vec::<&str>::new());
        let refused = Judgement::Refused(Refused::QueueDrain, Skipped::default());
        assert_eq!(judge(&core, &node, &[]), refused);
    }

    /// M-1's prefix mechanism (Opus r2 n-1): the teardown's count of events stays first, raw, on
    /// both sides, so a counted teardown `ChainStateFlushed` listed after the load's synchronous
    /// signals diverges where a drain's order over the whole step would hide it. The node never
    /// lists a counted teardown event late (its step opens with them); the realistic form is
    /// [`a_teardown_signal_heard_late_diverges`].
    #[test]
    fn a_teardown_signal_after_the_load_s_diverges() {
        let flushed = event("ChainStateFlushed", 0);
        let node = node(checked().chain([flushed]).chain(connected()).collect(), 1, 0);
        let judged = judge(&core_restart(), &node, &[]);
        assert_eq!(
            judged,
            Judgement::Diverged(Divergence {
                field: "events"
            })
        );
    }

    /// Opus r2 m-1: the old V's teardown `ChainStateFlushed` heard after the new V started, so
    /// counted late and not in the teardown, first among the queued signals. A drain's order
    /// over both steps would make them the same; Core never logs an old-session signal after the
    /// reopen, so the step diverges in its events.
    // Core: src/test/oracle/oracle_chain.cpp:906-910, :1000-1003 at the pin
    #[test]
    fn a_teardown_signal_heard_late_diverges() {
        let flushed = event("ChainStateFlushed", 0);
        let node = node(checked().chain([flushed]).chain(connected()).collect(), 0, 1);
        let judged = judge(&core_restart(), &node, &[]);
        assert_eq!(
            judged,
            Judgement::Diverged(Divergence {
                field: "events"
            })
        );
    }

    /// Opus r1 m-2: a node step that began on records written since the last step diverges in
    /// its records, even where the steps are otherwise the same and a queue drain would stand.
    #[test]
    fn records_written_before_a_step_are_a_records_divergence() {
        let flushed = event("ChainStateFlushed", 0);
        let mut node =
            node([flushed].into_iter().chain(checked()).chain(connected()).collect(), 1, 0);
        node.facts.late_records = 1;
        let judged = judge(&core_restart(), &node, &[]);
        assert_eq!(
            judged,
            Judgement::Diverged(Divergence {
                field: "records"
            })
        );
    }

    /// The queue refusal needs both sides above the bound with the same count.
    #[test]
    fn a_queue_drain_needs_the_same_count_on_both_sides() {
        let over = QUEUE_LIMIT + 2;
        let both = |n, c| {
            refused(
                &NodeFacts {
                    queued: n,
                    teardown: 0,
                    late: 0,
                    late_records: 0,
                    failed_tie: false,
                    core_queued_unreduced: None,
                    mineable_masked: false,
                },
                &Facts {
                    queued: c,
                },
            )
        };
        assert_eq!(both(over, over), Some(Refused::QueueDrain));
        assert_eq!(both(QUEUE_LIMIT, QUEUE_LIMIT), None);
        assert_eq!(both(over, QUEUE_LIMIT), None, "node only");
        assert_eq!(both(QUEUE_LIMIT, over), None, "Core only");
        assert_eq!(both(over, over + 2), None, "different counts");
    }
}
