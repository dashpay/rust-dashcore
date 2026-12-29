//! The planes of one op (O2b §4) compare its reply, C/R/D records in O9a stream mode, A records
//! in sequence, events in emission order and each post-state field. The record comparison skips
//! headers and the `fx` of `org=verifydb` records.
//!
//! O2b-3a runs Core alone, so this is exercised Core against Core (`l1_chain`'s replays) and by
//! injected differences; O2b-3b compares Core with `NodeSut` through it.
//!
//! The events plane is strict (the design counts events only Core emits, which needs the node's
//! event set first). So is the records plane (CH3a a10 M-1, M-6): every key it compares is
//! required ([`required`]), so a key missing on either side is a difference, as is any record
//! O9a's comparison does not find clean; only an op with no records on either side is equal.
//!
//! `fx` is left out of that comparison and checked on its own, name by name ([`unwritten_held`],
//! OD-L3-74, [`UNWRITTEN`]): the names whose node-side mapping has not landed ([`MASKED_FX`]) are
//! masked on both sides and counted, every other name is compared. Outside VerifyDB, Core
//! against Core compares it as any other key ([`records_planes`], [`Unwritten::Compared`]). The evo keys `mnl`, `qc`, `cp` and `ehf` are
//! compared and required since V writes them (CH7a-5b's H11, OD-L3-77); the census counts the
//! paired `C`s that carried them and any value of Core's outside its era's `null` ([`Skipped`]).

use std::convert::Infallible;

use dash_statedigest::compare::{
    FieldId, Mode, Options, Verdict, compare_attempts, compare_stream,
};
use dash_statedigest::{
    Attempt, Class, FIELDS, FieldSource, Kind, Origin, Outcome, Record, Sparse, Value,
};

use super::step::Step;
use crate::Divergence;

/// What a comparison left out, for the census.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Skipped {
    /// `org=verifydb` outcome records, both sides (D17).
    pub verifydb: u64,
    /// The record pairs [`unwritten_held`] checked (OD-L3-74).
    pub unwritten_checked: u64,
    /// The `fx` entries of each [`MASKED_FX`] name those pairs carried, both sides'.
    pub masked_fx: [u64; MASKED_FX.len()],
    /// The steps whose post `mineable` was masked after a restart whose replay rolled blocks
    /// back ([`MINEABLE_MASK_ROW`]).
    pub mineable_masked: u64,
    /// TEMPLATE replies whose commitments the node does not yet expose.
    pub template_commitments: u64,
    /// The paired `C`s the records plane checked.
    pub c_paired: u64,
    /// Of those, the `C`s whose evo keys ([`EVO_KEYS`]) both sides wrote (OD-L3-77).
    pub evo_compared: u64,
    /// Core's evo values other than `null` on paired `C`s: none in S0/S1's domain, which ends
    /// before DIP0003 (OD-L3-74 (3)).
    pub evo_non_null: u64,
}

/// The keys V's `DigestLog` does not write whole (CH3a D135, D144; `digest_log.rs` in
/// dashd-chainstate): `fx`, whose names land slice by slice (DESIGN-O2b-5 §3 item 3). The records
/// plane leaves it out of its comparison and checks it on its own ([`unwritten_held`], OD-L3-74).
pub const UNWRITTEN: [(Class, &str); 1] = [(Class::Observation, "fx")];

/// The `fx` names whose node-side mapping has not landed, each with its census row naming its
/// owning slice (L3's ruling Q1 on HANDBACK-5q-p2): masked on both sides, and counted
/// ([`Skipped::masked_fx`]). Each slice removes its own names; every other name is compared.
pub const MASKED_FX: [(&str, &str); 0] = [];

/// The census row of [`Skipped::mineable_masked`] (D30, DEC-1586, until BL-869; DESIGN-O2b-5
/// §1.2).
pub const MINEABLE_MASK_ROW: &str = "evo.mask.mineable_after_rollback";

/// A `C`'s evo keys, which V writes from H11 when its connector's evo hooks are complete
/// (CH7a-5b): compared as every other key (OD-L3-77).
pub const EVO_KEYS: [&str; 4] = ["mnl", "qc", "cp", "ehf"];

/// How the records plane holds [`UNWRITTEN`]'s keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwritten {
    /// Against the node, which does not write them yet: left out of the comparison and checked
    /// on their own ([`unwritten_held`], OD-L3-74).
    Held,
    /// Core against Core (the X-check's session and hooked dashd): compared as every other key.
    Compared,
}

/// The golden keys (O2b §4.2, D16): written by the golden extractor and a digest log from
/// genesis, never by Core's patch or by the node's records tap, so left out of the record plane.
pub fn golden_keys() -> Vec<FieldId> {
    outcome_keys().filter(|f| f.spec().source == FieldSource::Golden).collect()
}

fn outcome_keys() -> impl Iterator<Item = FieldId> {
    FIELDS
        .iter()
        .filter(|f| matches!(f.kind, Kind::Connect | Kind::Reject | Kind::Disconnect))
        .filter_map(|f| FieldId::find(f.kind, f.class, f.key))
}

/// The keys the records plane leaves out: the golden keys, [`UNWRITTEN`]'s when held apart, and
/// `extra`.
fn excluded(extra: &[FieldId], unwritten: Unwritten) -> Vec<FieldId> {
    let unwritten = outcome_keys().filter(|f| {
        let spec = f.spec();
        unwritten == Unwritten::Held && UNWRITTEN.contains(&(spec.class, spec.key))
    });
    let mut keys: Vec<FieldId> = golden_keys().into_iter().chain(unwritten).collect();
    keys.extend_from_slice(extra);
    keys.sort();
    keys.dedup();
    keys
}

/// The keys the records plane requires (CH3a a10 M-1, M-6): of the record kinds in `kinds`, every
/// key Core's patch writes ([`FieldSource::Patch`]) of a class stream mode compares, less
/// `excluded`. The schedule keys (`x.seq`, `x.dbg`) are never compared, so never required.
pub fn required(kinds: &[Kind], excluded: &[FieldId]) -> Vec<FieldId> {
    outcome_keys()
        .filter(|f| {
            let spec = f.spec();
            kinds.contains(&spec.kind)
                && spec.source == FieldSource::Patch
                && Mode::Stream.classes().contains(&spec.class)
                && !excluded.contains(f)
        })
        .collect()
}

/// [`UNWRITTEN`]'s keys on one pair, Core's record first (OD-L3-74), each less its
/// [`MASKED_FX`] entries, which are counted into `masked`: Core's is a list, and the node's is
/// Core's, or absent (unwritten) where Core's is `[]`.
pub fn unwritten_held(core: &Outcome, node: &Outcome, masked: &mut [u64; MASKED_FX.len()]) -> bool {
    UNWRITTEN.iter().all(|&(class, key)| {
        if FieldId::find(core.kind(), class, key).is_none() {
            return true;
        }
        let Some(c) = unmasked(core.o().get(key), masked) else {
            return false;
        };
        match node.o().get(key) {
            None => c.is_empty(),
            n => unmasked(n, masked).is_some_and(|n| n == c),
        }
    })
}

/// An `fx` list less its [`MASKED_FX`] entries, each counted into `masked`; `None` unless a list.
fn unmasked(fx: Option<&Value>, masked: &mut [u64; MASKED_FX.len()]) -> Option<Vec<Value>> {
    let Some(Value::Arr(fx)) = fx else {
        return None;
    };
    let mut kept = Vec::with_capacity(fx.len());
    for entry in fx {
        let name = match entry {
            Value::Arr(e) => match e.first() {
                Some(Value::Str(name)) => Some(name.as_slice()),
                _ => None,
            },
            _ => None,
        };
        match MASKED_FX.iter().position(|(n, _)| Some(n.as_bytes()) == name) {
            Some(i) => masked[i] += 1,
            None => kept.push(entry.clone()),
        }
    }
    Some(kept)
}

/// One pair's `C` counts ([`Skipped::c_paired`], [`Skipped::evo_compared`],
/// [`Skipped::evo_non_null`]).
fn count_evo(core: &Outcome, node: &Outcome, skipped: &mut Skipped) {
    if core.kind() != Kind::Connect {
        return;
    }
    skipped.c_paired += 1;
    let written = |o: &Outcome| EVO_KEYS.iter().all(|k| o.s().get(k).is_some());
    if written(core) && written(node) {
        skipped.evo_compared += 1;
    }
    let non_null = EVO_KEYS.iter().filter(|k| core.s().get(k).is_some_and(|v| *v != Value::Null));
    skipped.evo_non_null += non_null.count() as u64;
}

/// The records a side contributes, by plane.
struct Planes {
    /// Its outcome records (C/R/D) of compared origins, numbered in stream order.
    outcomes: Vec<(usize, Record)>,
    attempts: Vec<Attempt>,
    sparse: Vec<Sparse>,
}

fn split(records: &[Record], skipped: &mut Skipped) -> Planes {
    let mut planes = Planes {
        outcomes: Vec::new(),
        attempts: Vec::new(),
        sparse: Vec::new(),
    };
    for (at, r) in records.iter().enumerate() {
        match r {
            Record::Header(_) => {}
            Record::Outcome(o) => {
                let mut outcome = o.clone();
                if o.id.org == Origin::Verifydb {
                    skipped.verifydb += 1;
                    outcome.o_mut().set("fx", Value::Arr(Vec::new())).expect("outcome fx schema");
                }
                planes.outcomes.push((at, Record::Outcome(outcome)));
            }
            Record::Attempt(a) => planes.attempts.push(a.clone()),
            Record::Sparse(s) => planes.sparse.push(s.clone()),
        }
    }
    planes
}

/// The records plane (CH3a a10 M-1, M-6; OD-L3-74): equal when neither side has a record, or
/// when O9a's stream comparison of the two, every compared key required, is clean and, with
/// [`Unwritten::Held`], every pair holds [`unwritten_held`].
fn records_equal(
    core: &[(usize, Record)],
    node: &[(usize, Record)],
    exclude: &[FieldId],
    unwritten: Unwritten,
    skipped: &mut Skipped,
) -> bool {
    if core.is_empty() && node.is_empty() {
        return true;
    }
    let outcome = |(_, r): &(usize, Record)| match r {
        Record::Outcome(o) => Some(o.clone()),
        _ => None,
    };
    if core.len() == node.len() {
        for (c, n) in core.iter().filter_map(outcome).zip(node.iter().filter_map(outcome)) {
            count_evo(&c, &n, skipped);
            if unwritten == Unwritten::Held && c.id.org != Origin::Verifydb {
                skipped.unwritten_checked += 1;
                if !unwritten_held(&c, &n, &mut skipped.masked_fx) {
                    return false;
                }
            }
        }
    }
    let mut kinds: Vec<Kind> =
        core.iter().chain(node).filter_map(outcome).map(|o| o.kind()).collect();
    kinds.sort_by_key(|k| k.letter());
    kinds.dedup();
    let mut opts = Options::new(Mode::Stream);
    opts.exclude = excluded(exclude, unwritten);
    opts.require = required(&kinds, &opts.exclude);
    let report = compare_stream::<Infallible>(
        core.iter().cloned().map(Ok),
        node.iter().cloned().map(Ok),
        opts,
    );
    report.is_ok_and(|r| r.verdict == Verdict::Clean)
}

/// The records planes of [`differences`] alone (outcome records, attempts, sparse records), for
/// two Core record streams of one op: the session's and a hooked dashd's. Both are Core's patch,
/// so [`UNWRITTEN`]'s keys are compared as every other key ([`Unwritten::Compared`]).
pub fn records_planes(
    left: &[Record],
    right: &[Record],
    skipped: &mut Skipped,
) -> Vec<&'static str> {
    let lp = split(left, skipped);
    let rp = split(right, skipped);
    let mut differ = Vec::new();
    if !records_equal(&lp.outcomes, &rp.outcomes, &[], Unwritten::Compared, skipped) {
        differ.push("records");
    }
    if compare_attempts(&lp.attempts, &rp.attempts).is_some() {
        differ.push("attempts");
    }
    if lp.sparse != rp.sparse {
        differ.push("sparse records");
    }
    differ
}

/// How two record streams' attempts differ, if they do ([`records_planes`]' `attempts`).
pub fn attempts_diff(
    left: &[Record],
    right: &[Record],
) -> Option<dash_statedigest::compare::AttemptDiff> {
    let attempts = |rs: &[Record]| -> Vec<_> {
        rs.iter()
            .filter_map(|r| match r {
                Record::Attempt(a) => Some(a.clone()),
                _ => None,
            })
            .collect()
    };
    compare_attempts(&attempts(left), &attempts(right))
}

/// Compare one op's steps: the first plane of [`differences`], if any.
pub fn compare(left: &Step, right: &Step, exclude: &[FieldId]) -> Result<Skipped, Divergence> {
    let (skipped, differ) = differences(left, right, exclude);
    match differ.first() {
        None => Ok(skipped),
        Some(&field) => Err(Divergence {
            field,
        }),
    }
}

/// Every plane in which one op's steps differ, in the order they are read; `left` is Core's.
/// `exclude`: keys left out of the record plane beside the golden keys (D16) and
/// [`UNWRITTEN`]'s, which it always leaves out.
pub fn differences(left: &Step, right: &Step, exclude: &[FieldId]) -> (Skipped, Vec<&'static str>) {
    let mut skipped = Skipped::default();
    let mut differ = Vec::new();
    let mut plane = |equal: bool, field: &'static str| {
        if !equal {
            differ.push(field);
        }
    };
    plane(left.reply == right.reply, "reply");

    let lp = split(&left.records, &mut skipped);
    let rp = split(&right.records, &mut skipped);
    plane(
        records_equal(&lp.outcomes, &rp.outcomes, exclude, Unwritten::Held, &mut skipped),
        "records",
    );
    plane(compare_attempts(&lp.attempts, &rp.attempts).is_none(), "attempts");
    plane(lp.sparse == rp.sparse, "sparse records");

    plane(left.events == right.events, "events");

    let (l, r) = (&left.post, &right.post);
    plane(l.down == r.down, "post.down");
    plane(l.flush_delta == r.flush_delta, "post.flush_delta");
    plane(l.persisted == r.persisted, "post.persisted");
    plane(l.tip == r.tip, "post.tip");
    plane(l.best_header == r.best_header, "post.best_header");
    plane(l.best_invalid == r.best_invalid, "post.best_invalid");
    plane(l.candidates == r.candidates, "post.candidates");
    plane(l.utxo == r.utxo, "post.utxo");
    plane(l.index == r.index, "post.index");
    plane(l.flushes == r.flushes, "post.flushes");
    plane(l.ibd == r.ibd, "post.ibd");
    plane(l.best_cl == r.best_cl, "post.best_cl");
    plane(l.sporks == r.sporks, "post.sporks");
    plane(l.tips == r.tips, "post.tips");
    plane(l.deployments == r.deployments, "post.deployments");
    plane(l.mnl == r.mnl, "post.mnl");
    plane(l.mn_meta == r.mn_meta, "post.mn_meta");
    plane(l.credit_pool == r.credit_pool, "post.credit_pool");
    plane(l.ehf == r.ehf, "post.ehf");
    // The node reads `is_locks` on S3is alone, the InstantSend family's schedule.
    plane(r.is_locks.is_none() || l.is_locks == r.is_locks, "post.is_locks");
    plane(l.llmq_s == r.llmq_s, "post.llmq_s");
    plane(l.mineable == r.mineable, "post.mineable");
    (skipped, differ)
}

#[cfg(test)]
mod tests {
    use dash_oracle_sys::{FlushCounts, Post, Reply};
    use dash_statedigest::emit::{self, DepRow, DerivedFields, HeaderFields, RejectResult};
    use dash_statedigest::{Hash256, Ident};

    use super::*;

    fn id(kind: u8) -> Ident {
        Ident {
            h: 3,
            b: Hash256::from_wire_bytes([kind; 32]),
            org: Origin::Tip,
        }
    }

    /// A `C` as the node's records tap writes it: every patch key but [`UNWRITTEN`]'s, the evo
    /// keys `null` as before DIP0003.
    fn node_c() -> Outcome {
        let header = HeaderFields {
            prev: Some(Hash256::from_wire_bytes([1; 32])),
            ver: 0x2000_0000,
            mrkl: Hash256::from_wire_bytes([2; 32]),
            time: 1_700_000_000,
            bits: 0x207f_ffff,
            nonce: 4,
            work: Hash256::from_wire_bytes([5; 32]),
            ntx: 1,
        };
        let mut c = emit::connect(id(b'C'), &header, 7).expect("a record of the spec's shape");
        let dep = [DepRow {
            name: "testdummy",
            state: "defined",
            since: 0,
        }];
        let derived = DerivedFields {
            undo: Some(Hash256::from_wire_bytes([6; 32])),
            bls: true,
            bur: 0x3f,
            dep: Some(&dep),
        };
        emit::with_derived(&mut c, &derived).expect("a record of the spec's shape");
        for key in EVO_KEYS {
            c.s_mut().set(key, Value::Null).expect("a value of the key's shape");
        }
        c
    }

    fn node_r() -> Outcome {
        let invalid = RejectResult::Invalid {
            cls: "consensus",
            why: "bad-cb-amount",
        };
        emit::reject(id(b'R'), invalid, Some("debug"), 8).expect("a record of the spec's shape")
    }

    fn node_d() -> Outcome {
        emit::disconnect(id(b'D'), "ok", 9).expect("a record of the spec's shape")
    }

    /// `o` as Core's patch writes it: with `fx` `[]`.
    fn core(mut o: Outcome) -> Outcome {
        o.o_mut().set("fx", Value::Arr(Vec::new())).expect("a value of the key's shape");
        o
    }

    fn step(records: Vec<Outcome>) -> Step {
        Step {
            reply: Reply {
                checked: Vec::new(),
                outcome: Ok(serde_json::Value::Null),
            },
            records: records.into_iter().map(Record::Outcome).collect(),
            events: Vec::new(),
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

    /// Whether the records plane holds Core's `core` and the node's `node` the same.
    fn same(core: Vec<Outcome>, node: Vec<Outcome>) -> bool {
        !differences(&step(core), &step(node), &[]).1.contains(&"records")
    }

    fn all() -> [Outcome; 3] {
        [node_c(), node_r(), node_d()]
    }

    /// M-6's positive witnesses: a complete `C`, `R` and `D` of Core's equal to itself and to the
    /// node's, [`UNWRITTEN`]'s keys checked apart, each pair counted; the same with differing
    /// schedule keys (`x.seq`, `x.dbg`).
    #[test]
    fn complete_records_are_equal() {
        for o in all() {
            assert!(same(vec![core(o.clone())], vec![core(o.clone())]), "{o:?} Core's itself");
            assert!(same(vec![core(o.clone())], vec![o.clone()]), "{o:?} Core's and the node's");
            let mut later = o.clone();
            later.x_mut().set("seq", Value::Int(70)).expect("a value of the key's shape");
            if o.kind() == Kind::Reject {
                later
                    .x_mut()
                    .set("dbg", Value::string("other"))
                    .expect("a value of the key's shape");
            }
            assert!(same(vec![core(o.clone())], vec![later]), "{o:?}: schedule keys differ");
        }
        let (skipped, _) = differences(&step(all().map(core).into()), &step(all().into()), &[]);
        assert_eq!(skipped.unwritten_checked, 3);
        let evo = (skipped.c_paired, skipped.evo_compared, skipped.evo_non_null);
        assert_eq!(evo, (1, 1, 0), "the C's evo keys");
    }

    /// An op with no record on either side is equal (O9a reports zero pairs as `Incomplete`).
    #[test]
    fn no_records_are_equal() {
        assert!(same(Vec::new(), Vec::new()));
        assert!(!same(vec![core(node_d())], Vec::new()), "one side only");
        assert!(!same(Vec::new(), vec![node_d()]), "the node's only");
    }

    /// M-1: a required key missing on either side or both is a difference, `Incomplete` included.
    #[test]
    fn a_missing_required_key_is_a_difference() {
        let without = |mut o: Outcome, key: &str| {
            o.s_mut().remove(key).expect("the key is present");
            o
        };
        let c = node_c();
        let no_undo = without(c.clone(), "undo");
        assert!(!same(vec![core(c.clone())], vec![no_undo.clone()]), "the node's C");
        assert!(!same(vec![core(no_undo.clone())], vec![c]), "Core's C");
        assert!(!same(vec![core(no_undo.clone())], vec![no_undo]), "both");
        for (o, key) in [(node_r(), "res"), (node_r(), "cls"), (node_d(), "res")] {
            let missing = without(o.clone(), key);
            assert!(!same(vec![core(o.clone())], vec![missing.clone()]), "{key}: the node's");
            assert!(!same(vec![core(missing.clone())], vec![missing]), "{key}: both");
        }
    }

    /// An `fx` entry named `name`, its hashes `[n; 32]`.
    fn entry(name: &str, n: u8) -> Value {
        use dash_statedigest::Effect;
        let hash = Hash256::from_wire_bytes([n; 32]);
        let effect = match name {
            "mn_changed" => Effect::MnChanged {
                undo: n.is_multiple_of(2),
            },
            "ban_reset" => Effect::BanReset {
                pro_tx_hash: hash,
                height: i64::from(n),
                ok: true,
            },
            "is_rm" => Effect::IsRm {
                islock: hash,
                txid: hash,
            },
            "qc_unmine" => Effect::QcUnmine {
                quorum_type: 100,
                quorum_hash: hash,
            },
            "snap" => Effect::Snap {
                quorum_type: 103,
                cycle_base: hash,
                snapshot: hash,
            },
            _ => panic!("no entry {name}"),
        };
        effect.to_value()
    }

    /// OD-L3-74: Core's `fx` other than `[]` against an unwritten one, Core's missing, and a node
    /// `fx` other than Core's, are each a difference; a node `fx` equal to Core's is not.
    #[test]
    fn the_unwritten_fx_is_held_apart() {
        let fx = Value::Arr(vec![entry("qc_unmine", 9)]);
        for o in all() {
            let mut busy = core(o.clone());
            busy.o_mut().set("fx", fx.clone()).expect("a value of the key's shape");
            assert!(!same(vec![busy], vec![o.clone()]), "{:?}: Core's fx", o.kind());
            let mut stray = o.clone();
            stray.o_mut().set("fx", fx.clone()).expect("a value of the key's shape");
            assert!(!same(vec![core(o.clone())], vec![stray]), "{:?}: a stray fx", o.kind());
            let mut written = o.clone();
            written.o_mut().set("fx", Value::Arr(Vec::new())).expect("a value of the key's shape");
            assert!(same(vec![core(o.clone())], vec![written]), "{:?}: fx written", o.kind());
            assert!(!same(vec![o.clone()], vec![o.clone()]), "{:?}: Core without fx", o.kind());
            let mut mined = o.clone();
            mined.o_mut().set("fx", fx.clone()).expect("a value of the key's shape");
            let mut busy = core(o.clone());
            busy.o_mut().set("fx", fx.clone()).expect("a value of the key's shape");
            assert!(same(vec![busy], vec![mined]), "{:?}: fx equal", o.kind());
        }
    }

    /// L3's ruling Q1 (HANDBACK-5q-p2): fx is compared name by name, in order. `is_rm` is compared
    /// as every other name, and nothing is masked.
    #[test]
    fn fx_is_compared_per_name_and_is_rm_is_compared() {
        let with = |o: &Outcome, fx: Vec<Value>| {
            let mut o = o.clone();
            o.o_mut().set("fx", Value::Arr(fx)).expect("a value of the key's shape");
            o
        };
        let counted = |c: Outcome, n: Outcome| {
            let (skipped, differ) = differences(&step(vec![c]), &step(vec![n]), &[]);
            (!differ.contains(&"records"), skipped.masked_fx)
        };
        let (mn, ban, is) = (entry("mn_changed", 1), entry("ban_reset", 2), entry("is_rm", 3));
        let (unmine, snap) = (entry("qc_unmine", 4), entry("snap", 5));
        for o in all() {
            let k = o.kind();
            let removed = with(&o, vec![is.clone(), is.clone()]);
            assert!(!counted(removed.clone(), o.clone()).0, "{k:?}: is_rm unwritten");
            assert!(!counted(removed.clone(), with(&o, vec![is.clone()])).0, "{k:?}: is_rm count");
            assert_eq!(counted(removed.clone(), removed), (true, []), "{k:?}: is_rm equal");
            let core = with(&o, vec![mn.clone(), unmine.clone(), snap.clone()]);
            let node = with(&o, vec![mn.clone(), unmine.clone(), snap.clone()]);
            assert_eq!(counted(core.clone(), node), (true, []), "{k:?}: landed equal");
            let swapped = with(&o, vec![mn.clone(), snap.clone(), unmine.clone()]);
            assert!(!counted(with(&o, vec![ban.clone()]), o.clone()).0);
            assert!(!counted(core.clone(), swapped).0, "{k:?}: landed order");
            assert!(!counted(core.clone(), o.clone()).0, "{k:?}: landed unwritten");
            let other = with(&o, vec![entry("qc_unmine", 6), snap.clone()]);
            assert!(!counted(core, other).0, "{k:?}: landed unequal");
        }
    }

    /// OD-L3-77: a `C`'s evo keys are compared as every other key: one missing on the node's
    /// side, on Core's or on both, or unequal, is a difference. Equal values outside the `null`
    /// era are equal, and counted.
    #[test]
    fn the_evo_keys_are_compared() {
        let hash = Value::hash(&Hash256::from_wire_bytes([9; 32]));
        let cp = Value::Arr(vec![Value::Int(1), Value::Int(2), Value::Int(3), hash.clone()]);
        for (key, value) in [
            ("mnl", hash),
            ("qc", Value::Arr(Vec::new())),
            ("cp", cp),
            ("ehf", Value::Arr(Vec::new())),
        ] {
            let mut missing = node_c();
            missing.s_mut().remove(key).expect("the key is present");
            assert!(!same(vec![core(node_c())], vec![missing.clone()]), "the node's {key} missing");
            assert!(!same(vec![core(missing.clone())], vec![node_c()]), "Core's {key} missing");
            assert!(!same(vec![core(missing.clone())], vec![missing]), "both sides' {key} missing");
            let mut era = node_c();
            era.s_mut().set(key, value).expect("a value of the key's shape");
            assert!(!same(vec![core(era.clone())], vec![node_c()]), "{key} unequal");
            let (skipped, differ) =
                differences(&step(vec![core(era.clone())]), &step(vec![era]), &[]);
            assert!(!differ.contains(&"records"), "{key}: equal values");
            assert_eq!(skipped.evo_non_null, 1, "{key}: counted");
        }
    }

    /// OD-L3-77: a `C`'s evo keys are required and its `fx` is not. O9a reports a compared key
    /// absent on either side as uncovered even unrequired, so the plane alone cannot tell the
    /// list apart; it is pinned here.
    #[test]
    fn the_evo_keys_are_required_and_fx_is_not() {
        let required = required(&[Kind::Connect], &excluded(&[], Unwritten::Held));
        for key in EVO_KEYS {
            let id = FieldId::find(Kind::Connect, Class::Semantic, key).expect("a C key");
            assert!(required.contains(&id), "{key} required");
        }
        let fx = FieldId::find(Kind::Connect, Class::Observation, "fx").expect("a C key");
        assert!(!required.contains(&fx), "fx left out");
    }

    /// OD-L3-125 F10: Core against Core ([`records_planes`]) compares `fx` as any other key: a
    /// hooked record without `fx`, or with another `fx`, differs, and an equal `fx` other than
    /// `[]` does not. The node's leniency ([`differences`]) is unchanged.
    #[test]
    fn core_against_core_compares_fx_strictly() {
        let hash = Value::hash(&Hash256::from_wire_bytes([9; 32]));
        let fx = Value::Arr(vec![Value::Arr(vec![Value::string("is_rm"), hash.clone(), hash])]);
        let differ = |session: Outcome, hooked: Outcome| {
            records_planes(
                &[Record::Outcome(session)],
                &[Record::Outcome(hooked)],
                &mut Skipped::default(),
            )
            .contains(&"records")
        };
        for o in all() {
            assert!(!differ(core(o.clone()), core(o.clone())), "{:?}: equal", o.kind());
            assert!(differ(core(o.clone()), o.clone()), "{:?}: the hooked fx missing", o.kind());
            assert!(same(vec![core(o.clone())], vec![o.clone()]), "{:?}: the node's", o.kind());
            let mut busy = core(o.clone());
            busy.o_mut().set("fx", fx.clone()).expect("a value of the key's shape");
            assert!(!differ(busy.clone(), busy.clone()), "{:?}: an equal fx", o.kind());
            assert!(differ(busy.clone(), core(o.clone())), "{:?}: another fx", o.kind());
            let mut verify = o.clone();
            verify.id.org = Origin::Verifydb;
            busy.id.org = Origin::Verifydb;
            assert!(!differ(busy, verify), "{:?}: verifydb fx", o.kind());
        }
    }
}
