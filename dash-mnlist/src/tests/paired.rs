//! BL-1255, DEC-3487 (1): a client following a capture's tip from its diff from genesis, one step
//! diff per block, with no network. The engine's requests get no reply; with [`Hosts::Failing`]
//! each ends at `request_failed` once dash-spv's pump has spent its rounds on it, as for an
//! established client (class `Engine`; see [`Hosts::Failing`]). Every 24 blocks the whole lists
//! are split by the rule of `kept_lists` that keeps them, and each new rotated `getqrinfo`'s bases
//! are logged with the rule that kept each when it was asked.

use std::collections::{BTreeSet, HashMap, HashSet};

use dash_consensus::BlockId;

use super::read_diff;
use super::scope::Following;
use super::testnet::{Composer, TestnetChain, config};
use crate::{MasternodeListEngine, MnChain, MnRequest, Mode, RequestKey};

/// What the host does with a request nothing answers.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Hosts {
    /// Nothing: no request is answered or failed.
    Silent,
    /// dash-spv's pump (`client/chain/pump.rs`): a round is three peers' attempts, each ended at
    /// its deadline (a `getqrinfo`'s 10, 30 and 60 s by attempt count, 60 s past the third; a
    /// `getmnlistd`'s 60 s); a spent round waits `COOLDOWN` (30 s); the second spent round
    /// (`ENGINE_ROUNDS`) ends the key with `request_failed`. With three peers or more, a
    /// `getqrinfo` ends 310 s and a `getmnlistd` 390 s after it is first outstanding, on the
    /// header times of the blocks as they come. This is the pump for an established client:
    /// `request_failed` applies in class `Engine` (`pump.rs:91-93`), which the pump moves to once
    /// the client is established (`chain/mn_owner.rs:447`). In class `Coverage`, where it starts
    /// (`chain/driver.rs:326`), a spent round is only counted (`client/anchor.rs:457-468`), and a
    /// request's bases stay until its reply or a drop.
    Failing,
}

/// A `getqrinfo` ends this long after the engine first asks it, with no reply.
const QRINFO_ENDS: u32 = (10 + 30 + 60) + 30 + 3 * 60;
/// A `getmnlistd` ends this long after the engine first asks it, with no reply.
const DIFF_ENDS: u32 = 3 * 60 + 30 + 3 * 60;

/// The rule that keeps a whole list, the first that applies in this order.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Rule {
    /// The newest whole list, the host's last diff's target, or D29's window.
    D29,
    /// A commitment the open rule keeps reads it: no state, its own request out, or waiting or
    /// disputed and unauthenticated or in scope.
    Open,
    /// B: an authenticated commitment in scope reads it.
    B,
    /// Only as an outstanding request's base (in a [`Cycle`]: another's, or this one's alone).
    Request,
}

/// The whole lists every 24 blocks, split by the rule that keeps them.
#[derive(Debug)]
pub(super) struct Point {
    pub tip: u32,
    pub whole: usize,
    pub rows: usize,
    pub d29: usize,
    /// The open rule's, none D29's.
    pub open: usize,
    /// An outstanding request's base, none D29's or the open rule's; of them, B's too.
    pub bases: usize,
    pub bases_b: usize,
    /// B's alone: none of the above, and no request's base.
    pub b_only: usize,
    pub lowest_b_only: Option<u32>,
    /// None of the rules (expected none).
    pub rest: usize,
}

/// A rotated `getqrinfo` the first time it is outstanding.
#[derive(Debug)]
pub(super) struct Cycle {
    pub tip: u32,
    pub request: u32,
    pub bases: Vec<(u32, Rule)>,
}

/// The heights of the bases of the outstanding requests.
fn request_bases(engine: &MasternodeListEngine, chain: &Following) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for r in engine.requests() {
        let hashes = match r {
            MnRequest::MnListDiff {
                base,
                ..
            } => base.into_iter().collect::<Vec<_>>(),
            MnRequest::QrInfo {
                bases,
                ..
            } => bases,
        };
        out.extend(hashes.iter().filter_map(|h| chain.lookup(h).expect("ok")).map(|id| id.0));
    }
    out
}

/// The rule that keeps each whole list now.
pub(super) fn rules(engine: &MasternodeListEngine, chain: &Following) -> Vec<(u32, Option<Rule>)> {
    let [d29, open, b] = engine.kept_by_rule(chain, &config());
    let bases = request_bases(engine, chain);
    let rule = |h: u32| {
        if d29.contains(&h) {
            Some(Rule::D29)
        } else if open.contains(&h) {
            Some(Rule::Open)
        } else if bases.contains(&h) {
            Some(Rule::Request)
        } else if b.contains(&h) {
            Some(Rule::B)
        } else {
            None
        }
    };
    engine.whole_lists().into_iter().map(|h| (h, rule(h))).collect()
}

fn point(engine: &MasternodeListEngine, chain: &Following) -> Point {
    let [.., b] = engine.kept_by_rule(chain, &config());
    let rules = rules(engine, chain);
    let count = |r: Option<Rule>| rules.iter().filter(|(_, x)| *x == r).count();
    let b_only: Vec<u32> =
        rules.iter().filter(|(_, x)| *x == Some(Rule::B)).map(|(h, _)| *h).collect();
    Point {
        tip: chain.tip,
        whole: rules.len(),
        rows: engine.row_count(),
        d29: count(Some(Rule::D29)),
        open: count(Some(Rule::Open)),
        bases: count(Some(Rule::Request)),
        bases_b: rules.iter().filter(|(h, x)| *x == Some(Rule::Request) && b.contains(h)).count(),
        b_only: b_only.len(),
        lowest_b_only: b_only.first().copied(),
        rest: count(None),
    }
}

/// The replay over `blocks` blocks of `f` (`None`: to its last step diff), `each` called every
/// 24 blocks after the checkpoint is taken; with each `getqrinfo` as it is first outstanding, the
/// number of `getmnlistd` first outstanding, and the engine at the end.
pub(super) fn paired_replay(
    f: super::Capture,
    blocks: Option<u32>,
    hosts: Hosts,
    mut each: impl FnMut(&mut MasternodeListEngine, &Following),
) -> (Vec<Point>, Vec<Cycle>, usize, MasternodeListEngine) {
    let composer = Composer::new(f);
    let full = TestnetChain::new(f);
    let cfg = config();
    let first = super::u32_of(&f["diffs"]["from_genesis"][0]["height"]);
    let last = blocks.map_or(composer.last(), |b| composer.last().min(first + b));
    let mut engine = MasternodeListEngine::new(Mode::Client);
    let (mut points, mut cycles, mut diffs) = (Vec::new(), Vec::new(), 0);
    let mut since: HashMap<RequestKey, u32> = HashMap::new();
    let mut now = 0;
    for tip in first..=last {
        let chain = Following {
            chain: &full,
            tip,
        };
        now = now.max(chain.ancestry().header(BlockId(tip)).expect("a header").time);
        if hosts == Hosts::Failing {
            for (key, at) in &since {
                let ends = match key {
                    RequestKey::QrInfo(_) => QRINFO_ENDS,
                    RequestKey::MnListDiff(_) => DIFF_ENDS,
                };
                if at + ends <= now {
                    engine.request_failed(*key);
                }
            }
        }
        let base = (tip > first).then_some(tip - 1);
        let d = composer.diff(base, tip).expect("in the capture");
        engine.apply_diff(&read_diff(&d), &chain, &cfg).unwrap_or_else(|e| panic!("{tip}: {e}"));
        let outstanding: Vec<MnRequest> = engine.requests();
        let keys: HashSet<RequestKey> = outstanding.iter().map(MnRequest::key).collect();
        since.retain(|k, _| keys.contains(k));
        for r in &outstanding {
            if since.contains_key(&r.key()) {
                continue;
            }
            since.insert(r.key(), now);
            if let MnRequest::QrInfo {
                request_height,
                bases,
                ..
            } = r
            {
                // The rule that keeps each base apart from this request.
                let [d29, open, b] = engine.kept_by_rule(&chain, &cfg);
                let rule = |h: u32| match h {
                    _ if d29.contains(&h) => Rule::D29,
                    _ if open.contains(&h) => Rule::Open,
                    _ if b.contains(&h) => Rule::B,
                    _ => Rule::Request,
                };
                cycles.push(Cycle {
                    tip,
                    request: *request_height,
                    bases: bases
                        .iter()
                        .filter_map(|h| chain.lookup(h).expect("ok"))
                        .map(|id| (id.0, rule(id.0)))
                        .collect(),
                });
            } else {
                diffs += 1;
            }
        }
        if (tip - first).is_multiple_of(24) {
            points.push(point(&engine, &chain));
            each(&mut engine, &chain);
        }
    }
    (points, cycles, diffs, engine)
}

/// The figures the READY gives for a run: whole lists and rows at the first, middle and last
/// checkpoints, the most whole lists, and the four bases of each new rotated cycle.
pub(super) fn print(label: &str, points: &[Point], cycles: &[Cycle]) {
    for p in points {
        eprintln!("BL-1255 paired {label}: {p:?}");
    }
    for c in cycles {
        eprintln!("BL-1255 paired {label} cycle {} at tip {}: {:?}", c.request, c.tip, c.bases);
    }
    let at = |p: &Point| format!("tip {} whole {} rows {}", p.tip, p.whole, p.rows);
    let most = points.iter().max_by_key(|p| p.whole).expect("a checkpoint");
    eprintln!(
        "BL-1255 paired {label} summary: first {}; middle {}; last {}; most whole {} at {}; B's \
         alone among each cycle's bases {:?}",
        at(&points[0]),
        at(&points[points.len() / 2]),
        at(points.last().expect("a checkpoint")),
        most.whole,
        most.tip,
        cycles
            .iter()
            .map(|c| (c.request, c.bases.iter().filter(|(_, r)| *r == Rule::B).count()))
            .collect::<Vec<_>>(),
    );
}

fn figures(hosts: Hosts) {
    let (points, cycles, _, _) = paired_replay(super::rewant::deep(), None, hosts, |_, _| {});
    print(&format!("{hosts:?}"), &points, &cycles);
}

/// DEC-3487 (1)'s paired replay over the whole deeper capture with no request answered or
/// failed. Not a check: it prints the figures the READY gives for the fold and the base.
#[test]
#[ignore = "the paired replay's figures; about 3,500 diffs"]
fn paired_replay_silent() {
    figures(Hosts::Silent);
}

/// DEC-3487 (1)'s paired replay over the whole deeper capture with each request failed as the
/// pump fails it. Not a check: it prints the figures the READY gives for the fold and the base.
#[test]
#[ignore = "the paired replay's figures; about 3,500 diffs"]
fn paired_replay_failing() {
    figures(Hosts::Failing);
}
