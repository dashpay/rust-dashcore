//! O12b-2's judge (PLAN-O12b-2a, PLAN-O12b-2c): reads one observation log and reports Stage-A
//! criteria C1 to C6 for a gate. C3, C4 and C5 judge O12b-5's driver records.
//!
//! The judged heights are `(h0, hN]`, from the first and last `Watermark`. A `Reorg` retracts the
//! height-keyed records above its fork height written before it, and the surviving `Block`s are
//! the reference chain. C1 and C2 judge the driver's pacing pairs: each `DkgPacing` record and
//! the `DkgPacingStop` record that closes it, or `hN` (DEC-2179, DEC-2185), from the height at
//! which every Rust masternode slot is bound (DEC-2171 A), from the `Binding`, `DkgPacing` and
//! `DkgPacingStop` records alone. C1 scores only the LLMQ types a pair names (DEC-2183). Core cites are to the v24.0.2 tag.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use serde::Serialize;

use super::contract::{
    Binding, Block, Chaos, Commitment, DigestCompare, DigestResult, DkgCase, DkgPacing,
    DkgPacingStop, Envelope, Hex32, Impl, LlmqParams, MnDiff, ProbeRecovery, ProbeSkip, Proposal,
    ProposalSkip, Record, RolePlan, Run, RunKind, SlotId, Superblock, check_log,
};

mod driven;
mod metrics;

pub use metrics::{
    CjCount, ClMetrics, DkgRate, IsMetrics, Latency, Metrics, Owner, OwnerCount, OwnerRate, Page,
    PageKind, Ratio, metrics,
};

pub const REHEARSAL_BANNER: &str = "REHEARSAL — not Stage-A evidence";

/// C4's verdict while [`Config::c4_cases`] is off (DEC-2163 B).
pub const C4_NOT_RUN: &str = "C4 cases not run in this slice";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Gate {
    /// Passes iff the run is a Stage-A or soak run its plan admits and all six criteria pass.
    StageA,
    /// Passes iff the log is one well-formed run whose judged range is complete and linked.
    Rehearsal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "detail", rename_all = "kebab-case")]
pub enum Verdict {
    Pass,
    /// The first witness in height order.
    Fail(String),
    Vacuous(String),
    NotRun(String),
    /// The first missing piece of evidence.
    Incomplete(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Criterion {
    C1,
    C2,
    C3,
    C4,
    C5,
    C6,
}

impl Criterion {
    pub const ALL: [Criterion; 6] =
        [Criterion::C1, Criterion::C2, Criterion::C3, Criterion::C4, Criterion::C5, Criterion::C6];
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CriterionReport {
    pub criterion: Criterion,
    pub verdict: Verdict,
    pub n_applicable: usize,
    /// Applicable instances judged: C1's (opportunity, Rust member) pairs and null-only
    /// opportunities, C2's proTxs and C6's nodes. Exempt C1 pairs and C2 rows are listed in
    /// `exemptions`.
    pub n_checked: usize,
    /// The DKG opportunities C1 scored. C1 has this and the floor unless it is incomplete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_dkgs: Option<usize>,
    /// The fewest Rust members full quorums can draw in those opportunities: the type's size less
    /// the plan's masternodes on dashd, for each. `n_checked` depends on the draw, this does not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_checked_floor: Option<usize>,
    pub exemptions: Vec<String>,
    /// C1's LLMQ types with opportunities it did not score (DEC-2171 B).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedType>,
    /// C1's LLMQ types with opportunities outside its range (DEC-2179).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outside: Vec<OutsideType>,
    /// C2's Rust-bound proTxs with penalty rises outside every pacing pair (DEC-2187).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outside_rises: Vec<OutsideRises>,
}

/// An LLMQ type whose in-range opportunities C1 did not score because fewer masternodes were
/// eligible at their base blocks than the type's `min_size` (DEC-2171 B).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SkippedType {
    #[serde(rename = "type")]
    pub llmq_type: u8,
    pub min_size: u16,
    /// The most eligible masternodes at a skipped opportunity's base block.
    pub eligible: usize,
    pub opportunities: usize,
}

/// An LLMQ type with opportunities in `(h0, hN]` that C1 did not score because no pacing pair
/// that names the type holds them (DEC-2179, DEC-2183, DEC-2185). `hS` is the first pair's start
/// and `hE` the last pair's end.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OutsideType {
    #[serde(rename = "type")]
    pub llmq_type: u8,
    /// Opportunities whose base is at or below `hS`.
    pub before: usize,
    /// Opportunities above `hS` whose mining window ends above `hE`.
    pub after: usize,
    /// The other opportunities inside `(hS, hE]`: between pairs, across a pair's end, or in a pair
    /// that does not name the type.
    pub unpaced: usize,
}

/// A Rust-bound proTx whose PoSe penalty rose outside every pacing pair, where C2 does not score
/// it (DEC-2187). A rise names no LLMQ type, so it is placed by height against `(hS, hE]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OutsideRises {
    pub pro_tx: Hex32,
    /// Rises at or below `hS`.
    pub before: usize,
    /// Rises above `hE`, up to `hN`.
    pub after: usize,
    /// Rises inside `(hS, hE]` between pairs.
    pub unpaced: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub gate: Gate,
    pub passed: bool,
    pub banner: Option<&'static str>,
    /// C1 to C6, in order.
    pub criteria: Vec<CriterionReport>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Heights a chaos window stays exempt after it ends. `None` is one `dkg_interval` of the
    /// instance's type, and for C2 the largest enabled one.
    pub chaos_allow: Option<u32>,
    /// Heights below the last watermark a node's digest compare may stop (C6).
    pub catchup: u32,
    /// Whether C4 judges the driver's case records; off, C4 is [`C4_NOT_RUN`] (DEC-2163 B).
    pub c4_cases: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            chaos_allow: None,
            catchup: 6,
            c4_cases: false,
        }
    }
}

/// Judges `log` for `gate`. A log that fails [`check_log`] is `Incomplete` everywhere.
pub fn judge(log: &[Envelope], gate: Gate, config: &Config) -> Report {
    let view = check_log(log).map_err(|e| e.to_string()).and_then(|()| View::new(log));
    let (criteria, passed) = match &view {
        Err(why) => (everywhere(&Verdict::Incomplete(why.clone())), false),
        Ok(view) => {
            let criteria = view.criteria(config);
            let kind = view.run.run_kind;
            let passed = match gate {
                Gate::Rehearsal => view.range.is_ok(),
                Gate::StageA => {
                    matches!(kind, RunKind::StageA | RunKind::Soak)
                        && view.plan.admits(kind)
                        && criteria.iter().all(|c| c.verdict == Verdict::Pass)
                }
            };
            (criteria, passed)
        }
    };
    Report {
        gate,
        passed,
        banner: (gate == Gate::Rehearsal).then_some(REHEARSAL_BANNER),
        criteria,
    }
}

fn bare(criterion: Criterion, verdict: Verdict) -> CriterionReport {
    let nothing_to_score = criterion == Criterion::C1 && matches!(verdict, Verdict::Vacuous(_));
    let count = nothing_to_score.then_some(0);
    CriterionReport {
        criterion,
        verdict,
        n_applicable: 0,
        n_checked: 0,
        n_dkgs: count,
        n_checked_floor: count,
        exemptions: Vec::new(),
        skipped: Vec::new(),
        outside: Vec::new(),
        outside_rises: Vec::new(),
    }
}

fn everywhere(verdict: &Verdict) -> Vec<CriterionReport> {
    Criterion::ALL.into_iter().map(|c| bare(c, verdict.clone())).collect()
}

#[derive(Default)]
struct Tally {
    applicable: usize,
    checked: usize,
    fail: Option<(u32, String)>,
    incomplete: Option<String>,
    not_run: Option<String>,
    exemptions: Vec<String>,
}

impl Tally {
    fn fail(&mut self, height: u32, witness: String) {
        if self.fail.as_ref().is_none_or(|(first, _)| height < *first) {
            self.fail = Some((height, witness));
        }
    }

    fn incomplete(&mut self, missing: String) {
        self.incomplete.get_or_insert(missing);
    }

    fn report(self, criterion: Criterion) -> CriterionReport {
        let verdict = if let Some((_, witness)) = self.fail {
            Verdict::Fail(witness)
        } else if let Some(missing) = self.incomplete {
            Verdict::Incomplete(missing)
        } else if let Some(reason) = self.not_run {
            Verdict::NotRun(reason)
        } else if self.applicable == 0 {
            Verdict::Vacuous("no applicable instance".into())
        } else if self.checked == 0 {
            Verdict::Vacuous("every applicable instance is exempt".into())
        } else {
            Verdict::Pass
        };
        CriterionReport {
            criterion,
            verdict,
            n_applicable: self.applicable,
            n_checked: self.checked,
            n_dkgs: None,
            n_checked_floor: None,
            exemptions: self.exemptions,
            skipped: Vec::new(),
            outside: Vec::new(),
            outside_rises: Vec::new(),
        }
    }
}

/// A chaos record with the heights at its start and end seqs.
type ChaosWindow<'a> = (&'a Chaos, u32, u32);

/// The surviving records of a log that passed [`check_log`].
struct View<'a> {
    run: &'a Run,
    plan: RolePlan,
    range: Result<(u32, u32), String>,
    /// The surviving block at each height.
    chain: BTreeMap<u32, &'a Block>,
    bindings: Vec<&'a Binding>,
    /// The `DkgPacing` and `DkgPacingStop` records, in log order.
    pacing: Vec<Pacing<'a>>,
    params: Result<Vec<&'a LlmqParams>, String>,
    commitments: Vec<&'a Commitment>,
    diffs: Vec<&'a MnDiff>,
    digests: Vec<&'a DigestCompare>,
    /// The driver's C3, C4 and C5 records up to the last `Watermark`.
    probes: Vec<&'a ProbeRecovery>,
    skips: Vec<&'a ProbeSkip>,
    dkg_cases: Vec<&'a DkgCase>,
    proposals: Vec<&'a Proposal>,
    proposal_skips: Vec<&'a ProposalSkip>,
    /// The height and miner of every recorded block, retracted or not.
    miners: BTreeMap<&'a Hex32, (u32, Option<SlotId>)>,
    /// The seq and height of every surviving `Block` record, in log order.
    recorded: Vec<(u64, u32)>,
    superblocks: Vec<&'a Superblock>,
    /// The chaos windows, or why one is unusable.
    chaos: Result<Vec<ChaosWindow<'a>>, String>,
}

impl<'a> View<'a> {
    fn new(log: &'a [Envelope]) -> Result<Self, String> {
        let Some(Record::Run(run)) = log.first().map(|e| &e.record) else {
            return Err("record 0 is not a Run".into());
        };
        let plan =
            RolePlan::new(run.preset, run.caps.clone(), run.context).map_err(|e| e.to_string())?;
        let reorgs: Vec<(u64, u32)> = log
            .iter()
            .filter_map(|e| match &e.record {
                Record::Reorg(r) => Some((e.seq, r.fork_height)),
                _ => None,
            })
            .collect();
        let survives = |seq: u64, height: u32| {
            !reorgs.iter().any(|&(reorg, fork)| seq < reorg && height > fork)
        };
        let mut chain: BTreeMap<u32, &Block> = BTreeMap::new();
        let mut forked = BTreeSet::new();
        let mut watermarks = Vec::new();
        let mut blocks = Vec::new();
        let mut chaos = Vec::new();
        let mut bindings = Vec::new();
        let mut pacing = Vec::new();
        let mut params = Ok(Vec::new());
        let mut commitments = Vec::new();
        let mut diffs = Vec::new();
        let mut digests = Vec::new();
        let mut miners = BTreeMap::new();
        let evidence_end = log
            .iter()
            .rev()
            .find(|e| matches!(e.record, Record::Watermark(_)))
            .map_or(0, |e| e.seq);
        let (mut probes, mut skips, mut dkg_cases, mut proposals, mut proposal_skips) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut superblocks = Vec::new();
        for e in log {
            if let Record::Block(b) = &e.record {
                miners.insert(&b.hash, (b.height, b.miner.map(|m| m.slot)));
            }
            let evidence = e.seq <= evidence_end;
            match &e.record {
                Record::Block(b) if survives(e.seq, b.height) => {
                    blocks.push((e.seq, b.height));
                    if let Some(old) = chain.insert(b.height, b)
                        && old.hash != b.hash
                    {
                        forked.insert(b.height);
                    }
                }
                Record::Commitment(c) if survives(e.seq, c.mined_height) => commitments.push(c),
                Record::MnDiff(d) if survives(e.seq, d.height) => diffs.push(d),
                Record::Superblock(b) if survives(e.seq, b.height) => superblocks.push(b),
                Record::Watermark(w) => watermarks.push(w.height),
                Record::Binding(b) => bindings.push(b),
                Record::DkgPacing(p) => pacing.push(Pacing::Start(p)),
                Record::DkgPacingStop(p) => pacing.push(Pacing::Stop(p)),
                Record::LlmqParams(p) => params = add_params(params, p, &watermarks),
                Record::DigestCompare(d) => digests.push(d),
                Record::Chaos(c) => chaos.push(c),
                Record::ProbeRecovery(p) if evidence => probes.push(p),
                Record::ProbeSkip(p) if evidence => skips.push(p),
                Record::DkgCase(d) if evidence => dkg_cases.push(d),
                Record::Proposal(p) if evidence => proposals.push(p),
                Record::ProposalSkip(p) if evidence => proposal_skips.push(p),
                _ => {}
            }
        }
        let last_seq = log.last().map_or(0, |e| e.seq);
        let height_at = |seq: u64| {
            blocks.iter().filter(|&&(s, _)| s <= seq).map(|&(_, h)| h).max().unwrap_or(0)
        };
        let chaos = chaos
            .into_iter()
            .map(|c| {
                if c.start_seq <= c.end_seq && c.end_seq <= last_seq {
                    Ok((c, height_at(c.start_seq), height_at(c.end_seq)))
                } else {
                    Err(format!("chaos {} is not a window of the log", c.id))
                }
            })
            .collect();
        Ok(View {
            run,
            plan,
            range: reference_range(&watermarks, &chain, &forked),
            chain,
            bindings,
            pacing,
            params: params.and_then(|p| {
                if p.is_empty() {
                    Err("no LlmqParams record".into())
                } else {
                    Ok(p)
                }
            }),
            commitments,
            diffs,
            digests,
            probes,
            skips,
            dkg_cases,
            proposals,
            proposal_skips,
            miners,
            chaos,
            recorded: blocks,
            superblocks,
        })
    }

    fn criteria(&self, config: &Config) -> Vec<CriterionReport> {
        if self.run.run_kind.is_rehearsal() || self.plan.run_kinds.iter().all(|k| k.is_rehearsal())
        {
            return everywhere(&Verdict::Vacuous("rehearsal".into()));
        }
        let (h0, hn) = match &self.range {
            Ok(range) => *range,
            Err(why) => return everywhere(&Verdict::Incomplete(why.clone())),
        };
        let twin = self.plan.slots.iter().any(|s| s.twin);
        let bound = self.bound_from(h0);
        let binding_error = self.binding_error(bound, hn);
        let scored = self.paced(bound, hn);
        let judged = |criterion, judge: &dyn Fn(&[ChaosWindow]) -> CriterionReport| {
            let twin_vacuous = matches!(criterion, Criterion::C1 | Criterion::C2 | Criterion::C4);
            match (&binding_error, &self.chaos) {
                _ if twin && twin_vacuous => bare(criterion, Verdict::Vacuous("CoreTwin".into())),
                (Some(why), _) | (None, Err(why)) => {
                    bare(criterion, Verdict::Incomplete(why.clone()))
                }
                (None, Ok(chaos)) => judge(chaos),
            }
        };
        let c4 = match (config.c4_cases, twin) {
            (true, _) => judged(Criterion::C4, &|_| self.c4()),
            (false, true) => bare(Criterion::C4, Verdict::Vacuous("CoreTwin".into())),
            (false, false) => bare(Criterion::C4, Verdict::NotRun(C4_NOT_RUN.into())),
        };
        vec![
            judged(Criterion::C1, &|chaos| match &scored {
                Ok(paced) => self.c1((h0, hn), paced, chaos, config),
                Err(why) => bare(Criterion::C1, Verdict::Incomplete(why.clone())),
            }),
            judged(Criterion::C2, &|chaos| match &scored {
                Ok(paced) => self.c2((h0, hn), paced, chaos, config),
                Err(why) => bare(Criterion::C2, Verdict::Incomplete(why.clone())),
            }),
            judged(Criterion::C3, &|_| self.c3()),
            c4,
            judged(Criterion::C5, &|chaos| self.c5(chaos, config)),
            self.c6((h0, hn), config),
        ]
    }

    /// The height below the first one at which every Rust masternode slot is bound, or `h0` if
    /// that is higher. A slot with no binding is [`Self::binding_error`]'s.
    fn bound_from(&self, h0: u32) -> u32 {
        self.plan
            .slots
            .iter()
            .filter(|s| s.runs == Impl::Rust && s.slot.is_masternode())
            .filter_map(|s| {
                self.bindings.iter().filter(|b| b.slot == s.slot).map(|b| b.from_height).min()
            })
            .fold(h0, |start, from| start.max(from.saturating_sub(1)))
    }

    /// The pacing pairs C1 and C2 judge: each `DkgPacing` record and the `DkgPacingStop` record
    /// that closes it, or `hN` for the last one if none does, from `bound + 1` at the earliest.
    /// Pairs must not overlap, and each names at least one LLMQ type.
    fn paced(&self, bound: u32, hn: u32) -> Result<Paced, String> {
        let mut pairs = Vec::new();
        let mut open: Option<(u32, BTreeSet<u8>)> = None;
        for record in &self.pacing {
            match (record, open.take()) {
                (Pacing::Start(p), None) => {
                    let types = type_set(&p.llmq_types);
                    if types.is_empty() {
                        return Err(format!(
                            "the DkgPacing record from {} names no LLMQ type",
                            p.from_height
                        ));
                    }
                    open = Some((p.from_height, types));
                }
                (Pacing::Start(p), Some((from, _))) => {
                    return Err(format!(
                        "the DkgPacing record from {} overlaps the open one from {from}",
                        p.from_height
                    ));
                }
                (Pacing::Stop(s), None) => {
                    return Err(format!(
                        "the DkgPacingStop record to {} closes no DkgPacing record",
                        s.to_height
                    ));
                }
                (Pacing::Stop(s), Some((from, types))) => {
                    if type_set(&s.llmq_types) != types {
                        return Err(format!(
                            "the DkgPacingStop record to {} names LLMQ types {:?}, its DkgPacing \
                             record {types:?}",
                            s.to_height,
                            type_set(&s.llmq_types)
                        ));
                    }
                    pairs.push((from, s.to_height, types));
                }
            }
        }
        pairs.extend(open.map(|(from, types)| (from, hn, types)));
        if pairs.is_empty() {
            return Err("no DkgPacing record".into());
        }
        pairs.sort_by_key(|&(from, _, _)| from);
        if let Some((from, to, _)) = pairs.iter().find(|(from, to, _)| to < from) {
            return Err(format!("the DkgPacing pair [{from}, {to}] is empty"));
        }
        if let Some(w) = pairs.windows(2).find(|w| w[1].0 <= w[0].1) {
            return Err(format!(
                "the DkgPacing pairs [{}, {}] and [{}, {}] overlap",
                w[0].0, w[0].1, w[1].0, w[1].1
            ));
        }
        let pairs: Vec<Pair> = pairs
            .into_iter()
            .map(|(from, to, types)| Pair {
                range: (bound.max(from.saturating_sub(1)), to.min(hn)),
                types,
            })
            .filter(|p| p.range.0 < p.range.1)
            .collect();
        if pairs.is_empty() {
            return Err(format!("every DkgPacing pair ends by {}", bound.min(hn)));
        }
        Ok(Paced {
            pairs,
        })
    }

    /// Each binding is its slot's plan role, run by the run's executable for that role, and each
    /// Rust masternode slot is bound from `start + 1`, inside the judged range.
    /// Every judged criterion uses this bound start because a devnet's h0 precedes every ProTx (DEC-2171 A).
    fn binding_error(&self, start: u32, hn: u32) -> Option<String> {
        let wrong = self.bindings.iter().find_map(|b| {
            let (exe, name) = match b.runs {
                Impl::Rust => (self.run.binaries.rdashd.as_ref(), "rdashd"),
                Impl::Dashd => (Some(&self.run.binaries.dashd), "dashd"),
            };
            if !self.plan.slot(b.slot).is_some_and(|s| s.label == b.label && s.runs == b.runs) {
                Some(format!("binding {} for {} is not the plan's role", b.pro_tx, b.slot))
            } else if exe.is_none_or(|exe| exe.sha256 != b.exe_sha256) {
                Some(format!("binding exe is not the run's {name}"))
            } else {
                None
            }
        });
        wrong
            .or_else(|| {
                self.plan
                    .slots
                    .iter()
                    .filter(|s| s.runs == Impl::Rust && s.slot.is_masternode())
                    .find(|s| {
                        !self
                            .bindings
                            .iter()
                            .any(|b| b.slot == s.slot && b.from_height <= start + 1)
                    })
                    .map(|s| format!("no binding for {} at {}", s.slot, start + 1))
            })
            .or_else(|| {
                (start >= hn).then(|| {
                    format!(
                        "every Rust masternode slot is bound only from {}, after {hn}",
                        start + 1
                    )
                })
            })
    }

    /// Each slot's binding at `height`: its latest one from at or below it.
    fn bindings_at(&self, height: u32) -> BTreeMap<SlotId, &'a Binding> {
        let mut current: BTreeMap<SlotId, &Binding> = BTreeMap::new();
        for b in self.bindings.iter().copied().filter(|b| b.from_height <= height) {
            let key = |b: &Binding| (b.from_height, b.from_seq);
            if current.get(&b.slot).is_none_or(|c| key(b) >= key(c)) {
                current.insert(b.slot, b);
            }
        }
        current
    }

    /// The slot whose binding at `height` is `pro_tx`, run by rdashd.
    fn rust_slot(&self, pro_tx: &Hex32, height: u32) -> Option<SlotId> {
        self.bindings_at(height)
            .into_values()
            .find(|b| b.pro_tx == *pro_tx && b.runs == Impl::Rust)
            .map(|b| b.slot)
    }

    /// Whether a plan masternode slot runs rdashd (an evo slot, if `evo_only`).
    fn rust_masternode(&self, evo_only: bool) -> bool {
        self.plan.slots.iter().any(|s| {
            s.runs == Impl::Rust
                && s.slot.is_masternode()
                && (!evo_only || matches!(s.slot, SlotId::Evo(_)))
        })
    }

    /// The chaos allowance for criteria keyed by block height: the configured one, else the
    /// largest enabled `dkg_interval`.
    fn height_allow(&self, chaos: &[ChaosWindow], config: &Config) -> Result<u32, String> {
        match (config.chaos_allow, &self.params) {
            (Some(allow), _) => Ok(allow),
            (None, Ok(params)) => Ok(params.iter().map(|p| p.dkg_interval).max().unwrap_or(0)),
            (None, Err(_)) if chaos.is_empty() => Ok(0),
            (None, Err(why)) => Err(why.clone()),
        }
    }

    /// The masternode slots eligible for `p`'s quorums at `height`: bound there to a proTx with
    /// no PoSe ban at its last recorded ban height at or below it, and evonodes for an evo-only
    /// type.
    fn eligible(&self, p: &LlmqParams, height: u32) -> usize {
        self.bindings_at(height)
            .into_values()
            .filter(|b| b.slot.is_masternode() && (!p.evo_only || matches!(b.slot, SlotId::Evo(_))))
            .filter(|b| !self.banned(&b.pro_tx, height))
            .count()
    }

    fn banned(&self, pro_tx: &Hex32, height: u32) -> bool {
        self.diffs
            .iter()
            .filter(|d| d.pro_tx == *pro_tx && d.height <= height)
            .filter_map(|d| d.pose_ban_height.map(|ban| (d.height, ban)))
            .max_by_key(|&(h, _)| h)
            .is_some_and(|(_, ban)| ban >= 0)
    }

    /// C1's opportunities in a pacing pair that names their type, of the types with a Rust
    /// masternode: those whose base block has at least the type's `min_size` eligible
    /// masternodes, the types skipped at the others (DEC-2171 B), and the types with
    /// opportunities in `(h0, hN]` that no such pair holds (DEC-2179, DEC-2183, DEC-2185). A named
    /// type eligible at a pair's start needs a pair that holds one whole DKG cycle of it, its base
    /// and its mining window (DEC-2171 A, DEC-2185).
    fn scoring<'p>(
        &self,
        params: &[&'p LlmqParams],
        judged: (u32, u32),
        paced: &Paced,
    ) -> Result<Scoring<'p>, String> {
        let (hs, he) = paced.span();
        let types = paced.types();
        if let Some(t) = types.iter().find(|&&t| params.iter().all(|p| p.llmq_type != t)) {
            return Err(format!("the paced LLMQ type {t} has no LlmqParams"));
        }
        let mut scoring = Scoring::default();
        // A type no Rust slot can join is inapplicable and appears in neither skipped nor outside.
        for &p in params.iter().filter(|p| self.rust_masternode(p.evo_only)) {
            let named = types.contains(&p.llmq_type);
            let fits = |height| self.eligible(p, height) >= usize::from(p.min_size);
            let (mut fit, mut under, mut outside) = (Vec::new(), Vec::new(), (0, 0, 0));
            for o in opportunities(p, judged) {
                if o.base <= hs {
                    outside.0 += 1;
                } else if *o.window.end() > he {
                    outside.1 += 1;
                } else if !paced.holds(&o) {
                    outside.2 += 1;
                } else if fits(o.base) {
                    fit.push(o);
                } else {
                    under.push(o);
                }
            }
            let eligible = paced.naming(p.llmq_type).any(|pair| fits(pair.range.0 + 1));
            if named && fit.is_empty() && under.is_empty() && eligible {
                return Err(format!(
                    "no DkgPacing pair holds a full {}-block DKG cycle of type {}",
                    p.dkg_interval, p.llmq_type
                ));
            }
            if outside != (0, 0, 0) {
                scoring.outside.push(OutsideType {
                    llmq_type: p.llmq_type,
                    before: outside.0,
                    after: outside.1,
                    unpaced: outside.2,
                });
            }
            if let Some(eligible) = under.iter().map(|o| self.eligible(p, o.base)).max() {
                scoring.skipped.push(SkippedType {
                    llmq_type: p.llmq_type,
                    min_size: p.min_size,
                    eligible,
                    opportunities: under.len(),
                });
            }
            scoring.scored.extend(fit);
        }
        Ok(scoring)
    }

    /// C1: every DKG opportunity C1 scores mines a final commitment on the reference chain
    /// (blockprocessor.cpp:159, :311-324), and its Rust-bound members are valid.
    fn c1(
        &self,
        judged: (u32, u32),
        paced: &Paced,
        chaos: &[ChaosWindow],
        config: &Config,
    ) -> CriterionReport {
        let mut t = Tally::default();
        if !self.rust_masternode(false) {
            return CriterionReport {
                n_dkgs: Some(0),
                n_checked_floor: Some(0),
                ..t.report(Criterion::C1)
            };
        }
        let params = match &self.params {
            Ok(params) => params,
            Err(why) => return bare(Criterion::C1, Verdict::Incomplete(why.clone())),
        };
        let scoring = match self.scoring(params, judged, paced) {
            Ok(scoring) => scoring,
            Err(why) => return bare(Criterion::C1, Verdict::Incomplete(why)),
        };
        for o in &scoring.scored {
            let allow = config.chaos_allow.unwrap_or(o.p.dkg_interval);
            self.c1_opportunity(&mut t, o, chaos, allow);
        }
        CriterionReport {
            n_dkgs: Some(scoring.scored.len()),
            n_checked_floor: Some(scoring.scored.iter().map(|o| self.fewest_rust_members(o)).sum()),
            skipped: scoring.skipped,
            outside: scoring.outside,
            ..t.report(Criterion::C1)
        }
    }

    fn fewest_rust_members(&self, o: &Opportunity) -> usize {
        let slots = self.plan.slots.iter();
        let others = slots.filter(|s| {
            s.runs != Impl::Rust
                && s.slot.is_masternode()
                && (!o.p.evo_only || matches!(s.slot, SlotId::Evo(_)))
        });
        usize::from(o.p.size).saturating_sub(others.count())
    }

    /// The commitments mined for `o` on the reference chain, inside its mining window.
    fn mined(&self, o: &Opportunity) -> Vec<&'a Commitment> {
        let quorum_hash = self.chain.get(&o.base).map(|b| &b.hash);
        self.commitments
            .iter()
            .copied()
            .filter(|c| {
                c.llmq_type == o.p.llmq_type
                    && u32::from(c.index) == o.index
                    && c.base_height == o.base
                    && quorum_hash == Some(&c.quorum_hash)
                    && o.window.contains(&c.mined_height)
            })
            .collect()
    }

    fn c1_opportunity(&self, t: &mut Tally, o: &Opportunity, chaos: &[ChaosWindow], allow: u32) {
        let at = format!("type {} base {}", o.p.llmq_type, o.base);
        let mined = self.mined(o);
        let Some(final_commitment) = final_of(&mined) else {
            t.applicable += 1;
            let down = self.stopped_slots(o, chaos, allow);
            if mined.is_empty() {
                t.incomplete(format!("{at}: no commitment"));
            } else if down.len() > usize::from(o.p.size - o.p.min_size) {
                let slots: Vec<String> = down.iter().map(SlotId::to_string).collect();
                t.exemptions.push(format!("{at}: null: chaos on {}", slots.join(", ")));
            } else {
                t.checked += 1;
                t.fail(o.base, format!("{at}: null"));
            }
            return;
        };
        for member in &final_commitment.members {
            let Some(slot) = self.rust_slot(&member.pro_tx, o.base) else {
                continue;
            };
            t.applicable += 1;
            let who = format!("{at}: {} (slot {slot})", member.pro_tx);
            if let Some(c) = chaos_hit(chaos, slot, o.base, *o.window.end(), allow) {
                t.exemptions.push(format!("{who}: chaos {}", c.id));
                continue;
            }
            t.checked += 1;
            if !member.valid {
                t.fail(o.base, format!("{who} invalid"));
            }
        }
    }

    /// The masternode slots eligible for the opportunity's type that a chaos window covering it
    /// targets. More than `size - min_size` of them can leave too few valid members for a final
    /// commitment, so Core mines a null one.
    fn stopped_slots(&self, o: &Opportunity, chaos: &[ChaosWindow], allow: u32) -> Vec<SlotId> {
        self.plan
            .slots
            .iter()
            .map(|s| s.slot)
            .filter(|&s| s.is_masternode() && (!o.p.evo_only || matches!(s, SlotId::Evo(_))))
            .filter(|&s| chaos_hit(chaos, s, o.base, *o.window.end(), allow).is_some())
            .collect()
    }

    /// C2: no PoSe penalty rise on a Rust-bound proTx inside a pacing pair; the rises outside every
    /// pair are listed per proTx (DEC-2187). Core only lowers a penalty
    /// by one a block (deterministicmns.cpp:317-332), so a row above the last known value is a
    /// rise, and a PoSe ban raises the penalty in the same block (:281-298). Bans without one (a
    /// revoke or an operator key change, specialtxman.cpp:560, :609, :669) are not PoSe. Its
    /// instances are the proTxs; exempt rows are listed.
    fn c2(
        &self,
        judged: (u32, u32),
        paced: &Paced,
        chaos: &[ChaosWindow],
        config: &Config,
    ) -> CriterionReport {
        let mut t = Tally::default();
        let mut outside_rises = Vec::new();
        let (hs, he) = paced.span();
        if let Ok(params) = &self.params
            && let Err(why) = self.scoring(params, judged, paced)
        {
            return bare(Criterion::C2, Verdict::Incomplete(why));
        }
        let allow = match self.height_allow(chaos, config) {
            Ok(allow) => allow,
            Err(why) => return bare(Criterion::C2, Verdict::Incomplete(why)),
        };
        let pro_txs: BTreeSet<&Hex32> = self.bindings.iter().map(|b| &b.pro_tx).collect();
        for pro_tx in pro_txs {
            let first = std::iter::once(hs + 1)
                .chain(
                    self.bindings
                        .iter()
                        .filter(|b| {
                            b.pro_tx == *pro_tx && b.from_height > hs && b.from_height <= he
                        })
                        .map(|b| b.from_height),
                )
                .filter(|&h| self.rust_slot(pro_tx, h).is_some())
                .min();
            let mut rows: Vec<&MnDiff> = self
                .diffs
                .iter()
                .copied()
                .filter(|d| d.pro_tx == *pro_tx && d.height <= judged.1)
                .collect();
            rows.sort_by_key(|d| d.height);
            let baseline = rows.first().copied();
            let score = first.is_some_and(|first| {
                t.applicable += 1;
                if baseline.is_some_and(|d| {
                    (d.height < first || (d.height == first && first > hs + 1))
                        && d.pose_ban_height.is_some()
                        && d.pose_revived_height.is_some()
                        && d.pose_penalty.is_some()
                }) {
                    t.checked += 1;
                    true
                } else {
                    t.incomplete(format!("no PoSe baseline for {pro_tx}"));
                    false
                }
            });
            let mut penalty = baseline.and_then(|d| d.pose_penalty);
            let mut outside = OutsideRises {
                pro_tx: pro_tx.clone(),
                before: 0,
                after: 0,
                unpaced: 0,
            };
            for d in rows.iter().skip(1) {
                let rose = d.pose_penalty.filter(|&p| penalty.is_some_and(|previous| p > previous));
                penalty = d.pose_penalty.or(penalty);
                let Some(p) = rose else {
                    continue;
                };
                let Some(slot) = self.rust_slot(pro_tx, d.height) else {
                    continue;
                };
                if !paced.inside(d.height) {
                    *match d.height {
                        h if h <= hs => &mut outside.before,
                        h if h > he => &mut outside.after,
                        _ => &mut outside.unpaced,
                    } += 1;
                    continue;
                }
                if !score {
                    continue;
                }
                let who = format!("{pro_tx} (slot {slot}) at {}", d.height);
                if let Some(c) = chaos_hit(chaos, slot, d.height, d.height, allow) {
                    t.exemptions.push(format!("{who}: chaos {}", c.id));
                } else {
                    t.fail(d.height, format!("{who}: penalty rose to {p}"));
                }
            }
            if outside.before + outside.after + outside.unpaced > 0 {
                outside_rises.push(outside);
            }
        }
        CriterionReport {
            outside_rises,
            ..t.report(Criterion::C2)
        }
    }

    /// C6: every node's state digests equal node0's over `[h0 + 1, hN - catchup]`. Chaos never
    /// exempts it, and any mismatch a node's records report fails it.
    fn c6(&self, (h0, hn): (u32, u32), config: &Config) -> CriterionReport {
        let mut t = Tally::default();
        let (from, to) = (h0 + 1, hn.saturating_sub(config.catchup));
        for slot in self.plan.slots.iter().map(|s| s.slot).filter(|&s| s != SlotId::CONTROLLER) {
            t.applicable += 1;
            let found: Vec<&DigestCompare> =
                self.digests.iter().copied().filter(|d| d.node == slot).collect();
            let mismatch = found
                .iter()
                .filter_map(|d| match d.result {
                    DigestResult::Mismatch {
                        height,
                    } => Some(height),
                    _ => None,
                })
                .min();
            if let Some(height) = mismatch {
                t.checked += 1;
                t.fail(height, format!("{slot} differs from node0 at {height}"));
                continue;
            }
            let [d] = found[..] else {
                t.incomplete(match found.len() {
                    0 => format!("no digest compare for {slot}"),
                    n => format!("{slot} has {n} digest compares"),
                });
                continue;
            };
            match &d.result {
                _ if to < from => t.incomplete(format!(
                    "the judged range ends within the {} catch-up",
                    config.catchup
                )),
                _ if d.from_height > from || d.to_height < to => t.incomplete(format!(
                    "{slot} digest covers [{}, {}], not [{from}, {to}]",
                    d.from_height, d.to_height
                )),
                DigestResult::Equal
                | DigestResult::Mismatch {
                    ..
                } => t.checked += 1,
                DigestResult::NotRun {
                    reason,
                } => {
                    t.not_run.get_or_insert(format!("{slot}: {reason}"));
                }
                DigestResult::Incomplete {
                    reason,
                } => t.incomplete(format!("{slot}: {reason}")),
            }
        }
        t.report(Criterion::C6)
    }
}

enum Pacing<'a> {
    Start(&'a DkgPacing),
    Stop(&'a DkgPacingStop),
}

/// A pacing pair's heights `(start, end]` and the LLMQ types it names.
struct Pair {
    range: (u32, u32),
    types: BTreeSet<u8>,
}

/// The pacing pairs, sorted, disjoint and not empty.
struct Paced {
    pairs: Vec<Pair>,
}

impl Paced {
    /// `(hS, hE]`, from the first pair's start to the last pair's end.
    fn span(&self) -> (u32, u32) {
        (self.pairs[0].range.0, self.pairs[self.pairs.len() - 1].range.1)
    }

    fn types(&self) -> BTreeSet<u8> {
        self.pairs.iter().flat_map(|p| p.types.iter().copied()).collect()
    }

    fn naming(&self, llmq_type: u8) -> impl Iterator<Item = &Pair> {
        self.pairs.iter().filter(move |p| p.types.contains(&llmq_type))
    }

    /// Whether a pair that names `o`'s type holds its base and its whole mining window.
    fn holds(&self, o: &Opportunity) -> bool {
        self.naming(o.p.llmq_type).any(|p| o.base > p.range.0 && *o.window.end() <= p.range.1)
    }

    fn inside(&self, height: u32) -> bool {
        self.pairs.iter().any(|p| height > p.range.0 && height <= p.range.1)
    }
}

fn type_set(types: &[u8]) -> BTreeSet<u8> {
    types.iter().copied().collect()
}

#[derive(Default)]
struct Scoring<'p> {
    scored: Vec<Opportunity<'p>>,
    skipped: Vec<SkippedType>,
    outside: Vec<OutsideType>,
}

struct Opportunity<'p> {
    p: &'p LlmqParams,
    index: u32,
    base: u32,
    window: RangeInclusive<u32>,
}

/// The in-range DKG opportunities of `p` over `(h0, hN]`: each cycle whose mining window ends by
/// `hN`, and each rotation index whose base is above `h0` (blockprocessor.cpp:159, :311-324).
fn opportunities(p: &LlmqParams, (h0, hn): (u32, u32)) -> Vec<Opportunity<'_>> {
    let indexes = if p.rotation {
        u32::from(p.signing_active_quorum_count)
    } else {
        1
    };
    let mut found = Vec::new();
    let mut cycle = h0 - h0 % p.dkg_interval;
    while let Some(window_end) = cycle.checked_add(p.mining_window_end).filter(|&end| end <= hn) {
        let window = cycle + p.mining_window_start..=window_end;
        found.extend((0..indexes).filter(|&i| cycle + i > h0).map(|index| Opportunity {
            p,
            index,
            base: cycle + index,
            window: window.clone(),
        }));
        let Some(next) = cycle.checked_add(p.dkg_interval) else {
            break;
        };
        cycle = next;
    }
    found
}

/// The earliest-mined final commitment among `mined`.
fn final_of<'a>(mined: &[&'a Commitment]) -> Option<&'a Commitment> {
    mined.iter().copied().filter(|c| !c.null).min_by_key(|c| c.mined_height)
}

/// The chaos window that targets `slot` and whose cover, from the highest surviving block height
/// at its start seq to that at its end seq plus `allow`, overlaps `[lo, hi]`.
fn chaos_hit<'a>(
    chaos: &[ChaosWindow<'a>],
    slot: SlotId,
    lo: u32,
    hi: u32,
    allow: u32,
) -> Option<&'a Chaos> {
    chaos
        .iter()
        .find(|(c, start, end)| {
            c.targets.contains(&slot) && *start <= hi && lo <= end.saturating_add(allow)
        })
        .map(|(c, _, _)| *c)
}

/// `LlmqParams` come before any `Watermark`, once per type, with a DKG schedule Core could run:
/// the mining window inside the interval, after every rotation index's base height.
fn add_params<'a>(
    params: Result<Vec<&'a LlmqParams>, String>,
    p: &'a LlmqParams,
    watermarks: &[u32],
) -> Result<Vec<&'a LlmqParams>, String> {
    let mut params = params?;
    let t = p.llmq_type;
    let indexes = if p.rotation {
        u32::from(p.signing_active_quorum_count)
    } else {
        1
    };
    if !watermarks.is_empty() {
        Err(format!("LlmqParams type {t} after a Watermark"))
    } else if params.iter().any(|q| q.llmq_type == t) {
        Err(format!("LlmqParams type {t} twice"))
    } else if indexes == 0
        || indexes > p.mining_window_start
        || p.mining_window_start > p.mining_window_end
        || p.mining_window_end >= p.dkg_interval
    {
        Err(format!("LlmqParams type {t} has no DKG window"))
    } else if p.min_size == 0 || p.min_size > p.size || p.threshold == 0 || p.threshold > p.size {
        Err(format!("LlmqParams type {t} has no quorum size"))
    } else {
        params.push(p);
        Ok(params)
    }
}

/// `(h0, hN)` if at least two watermarks bound a range whose every height has one surviving block
/// linked to the one below it.
fn reference_range(
    watermarks: &[u32],
    chain: &BTreeMap<u32, &Block>,
    forked: &BTreeSet<u32>,
) -> Result<(u32, u32), String> {
    let (h0, hn) = match watermarks {
        [first, .., last] if last > first => (*first, *last),
        _ => return Err("no judged range".into()),
    };
    for h in h0 + 1..=hn {
        let Some(block) = chain.get(&h) else {
            return Err(format!("height {h} missing"));
        };
        if forked.contains(&h) {
            return Err(format!("height {h} has two blocks"));
        }
        if h - 1 > h0 && chain.get(&(h - 1)).is_some_and(|below| block.prev != below.hash) {
            return Err(format!("height {h} does not link to height {}", h - 1));
        }
    }
    Ok((h0, hn))
}
