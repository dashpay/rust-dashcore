//! The node's side of one mnxcheck comparison (EV addendum §4.3) through route B's tip binding on
//! a real V loop. Its read boundary is `routes.rs`'s: §2.6 case 6 with mnxcheck as the external
//! call.

use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex};

use dash_consensus::{BlockId, BlsCtx};
use dash_dml::testkit::dmn_with;
use dash_dml::{Dmn, MnList, MnType, StoreError};
use dash_evo::cbtx::CoinbaseFacts;
use dash_evo::llmq::{CompleteChain, LlmqCtx, LlmqSource, members_uncached};
use dash_evo::sml::SmlEntry;
use dash_params::LlmqType;
use dash_pkc::bls::{BlsLazyPk, BlsSchemeKind, BlsSchemeSource};
use dash_primitives::BlockHash;

use super::llmq_members::{Fixture, MapRows, ROTATED, TEST, World, world};
use super::on_v_binding::{BASE, CYCLE, Lists, Setup, TIP};
use super::support::{Rig, RigConfig};
use crate::chain::{Fatal, OnVMembersError};
use crate::evo::codec::encode_quorum_snapshot;
use crate::evo::node::Ancestry;
use crate::llmq::members::members;
use crate::llmq::shadow::{MembersObservation, NotComparable, RosterFound, observe_members};

/// The rotated cycle after [`CYCLE`], whose rotation reads [`CYCLE`]'s row.
const NEXT_CYCLE: u32 = 48;

/// Enabled only once TESTDUMMY is active, which it never is here.
const INACTIVE: LlmqType = LlmqType::LlmqTestV17;

/// The slice's call as dashd-node makes it.
fn observe(s: &Setup, t: LlmqType, height: u32) -> Result<MembersObservation, OnVMembersError> {
    let base = s.at(height);
    s.rig.v.on_v(move |on_v, q| q.bind(on_v).observe_members(t, base)).recv().expect("served")
}

/// The facade's members call through the same binding.
fn production(s: &Setup, t: LlmqType, height: u32) {
    let base = s.at(height);
    let got = s.rig.v.on_v(move |on_v, q| q.bind(on_v).members(t, base, false).map(drop));
    got.recv().expect("served").expect("no fault");
}

fn comparable(found: RosterFound, roster: Vec<SmlEntry>) -> MembersObservation {
    MembersObservation::Comparable {
        found,
        roster,
    }
}

const PRUNED: MembersObservation =
    MembersObservation::NotComparable(NotComparable::PrunedWorkBlock);

/// [`Lists`] with no block's data.
struct NoData<'a>(Lists<'a>);

impl LlmqSource<MnList> for NoData<'_> {
    type Error = StoreError;

    fn mn_list(&self, at: BlockId) -> Result<Option<Arc<MnList>>, StoreError> {
        self.0.mn_list(at)
    }

    fn coinbase_facts(&self, _: BlockId) -> Result<Option<CoinbaseFacts>, StoreError> {
        Ok(Some(CoinbaseFacts::BlockDataUnavailable))
    }
}

/// `members_uncached` for each of `calls` in order, on lists, blocks and rows of its own: SPV's
/// answers, or with `pruned` a fresh computation's in a node with no block data.
fn fresh(s: &Setup, calls: &[(LlmqType, u32)], pruned: bool) -> Vec<Vec<SmlEntry>> {
    let calls: Vec<_> = calls.iter().map(|&(t, h)| (t, s.at(h))).collect();
    let p = s.rig.p.clone();
    let out = Arc::new(Mutex::new(Vec::new()));
    let put = out.clone();
    s.rig.on_v(move |v| {
        let chain = Ancestry(&v.reader);
        let complete = CompleteChain::<StoreError>::new(&chain);
        let deployments = v.deployments.view();
        let ctx = LlmqCtx::new(&p, &complete, &deployments, BlsCtx::BASIC).expect("in domain");
        let lists = || Lists {
            reader: &v.reader,
        };
        let (full, bare) = (lists(), NoData(lists()));
        let src: &dyn LlmqSource<MnList, Error = StoreError> = if pruned {
            &bare
        } else {
            &full
        };
        let mut rows = MapRows::default();
        for (t, base) in calls {
            let roster = members_uncached(&ctx, src, &mut rows, t, base).expect("a roster");
            put.lock().expect("out").push(roster.iter().map(|m| m.to_sml_entry()).collect());
        }
        Ok(())
    });
    std::mem::take(&mut *out.lock().expect("out"))
}

/// SPV's roster of one quorum.
fn spv(s: &Setup, t: LlmqType, height: u32) -> Vec<SmlEntry> {
    fresh(s, &[(ROTATED, CYCLE), (t, height)], false).pop().expect("two calls")
}

/// §4.3 test 1: the node cached a roster while its work block carried a non-null ChainLock; once
/// the block is pruned the observation is still that roster, which SPV's equals. Discrimination:
/// a fresh computation now gives another roster.
#[test]
fn a_cached_roster_is_compared_after_its_work_block_is_pruned() {
    let s = Setup::new();
    production(&s, TEST, BASE);
    s.pruned.store(true, SeqCst);
    let want = spv(&s, TEST, BASE);
    assert_eq!(want.len(), 3, "a full roster");
    let got = observe(&s, TEST, BASE).expect("no fault");
    assert_eq!(got, comparable(RosterFound::Cached, want.clone()), "Equal");
    let recomputed = fresh(&s, &[(TEST, BASE)], true).remove(0);
    assert_eq!(recomputed.len(), 3);
    assert_ne!(recomputed, want, "discrimination: a fresh computation differs");
}

/// §4.3 test 2: with a cold cache the same quorum, and a rotated one, are not comparable once
/// their work blocks are pruned; the roster the node would compute differs from SPV's, so a
/// comparison would report a mismatch. With the data back the miss answers SPV's roster.
#[test]
fn a_miss_over_a_pruned_work_block_is_not_comparable() {
    let s = Setup::new();
    s.pruned.store(true, SeqCst);
    let calls = [(ROTATED, CYCLE), (TEST, BASE)];
    let (node, want) = (fresh(&s, &calls, true), fresh(&s, &calls, false));
    for (i, (t, base)) in calls.into_iter().enumerate() {
        assert_ne!(node[i], want[i], "{t:?}: a comparison would report a mismatch");
        assert_eq!(observe(&s, t, base).expect("no fault"), PRUNED, "{t:?}");
    }
    s.pruned.store(false, SeqCst);
    for (i, (t, base)) in calls.into_iter().enumerate() {
        let got = observe(&s, t, base).expect("no fault");
        assert_eq!(got, comparable(RosterFound::Computed, want[i].clone()), "{t:?}");
    }
}

/// A list or a rotation row that cannot be read is an error on a miss, a list with the block data
/// present or pruned, and no observation. It leaves [`State`] as it was. A cached roster reads
/// neither.
#[test]
fn a_store_fault_is_an_error_not_an_observation() {
    let s = Setup::new();
    production(&s, TEST, CYCLE);
    let before = state(&s);
    s.w.store.fail_reads.store(true, SeqCst);
    let got = observe(&s, ROTATED, NEXT_CYCLE);
    assert!(matches!(got, Err(OnVMembersError::Members(_))), "{got:?}");
    s.w.store.fail_reads.store(false, SeqCst);
    s.withheld.store(true, SeqCst);
    for pruned in [false, true] {
        s.pruned.store(pruned, SeqCst);
        for (t, base) in [(TEST, BASE), (ROTATED, CYCLE)] {
            let got = observe(&s, t, base);
            assert!(matches!(got, Err(OnVMembersError::Members(_))), "{t:?}: {got:?}");
        }
    }
    s.w.store.fail_reads.store(true, SeqCst);
    let want = spv(&s, TEST, CYCLE);
    let got = observe(&s, TEST, CYCLE).expect("no fault");
    assert_eq!(got, comparable(RosterFound::Cached, want));
    assert_eq!(state(&s), before);
}

/// What an observation must leave as it was: the members caches and the snapshot cache with
/// their stamps and counters, the `llmq_S` bytes and the writes that made them, and the list
/// cache with its clock and initial-snapshot blocks. (The runtime keeps no sorted-list memo.)
#[derive(Debug, PartialEq, Eq)]
struct State {
    members: String,
    snapshots: String,
    rows: Vec<((u8, BlockHash), Vec<u8>)>,
    writes: usize,
    lists: String,
}

fn state(s: &Setup) -> State {
    let lists = Arc::new(Mutex::new(String::new()));
    let put = lists.clone();
    s.rig.on_v(move |v| {
        let cache = v.connector.cached_lists().ok_or_else(|| Fatal::new("no list cache"))?;
        *put.lock().expect("lists") = format!("{cache:?}");
        Ok(())
    });
    let lists = std::mem::take(&mut *lists.lock().expect("lists"));
    let rows = s.w.store.rows.lock();
    State {
        members: s.w.facade.members_caches_state(),
        snapshots: s.w.rows.cache_state(),
        rows: rows.iter().map(|(k, row)| (*k, encode_quorum_snapshot(row))).collect(),
        writes: s.w.store.writes.load(SeqCst),
        lists,
    }
}

/// §4.3 test 3: however the roster is found, an observation leaves [`State`] as it was, and a
/// second one answers the same. Control: the facade's own call for the same quorum changes the
/// members caches when it hits, and on a miss every part it uses.
#[test]
fn an_observation_leaves_production_state_as_it_was() {
    use RosterFound::{Cached, Computed, Gate};
    let warm = || {
        let s = Setup::new();
        production(&s, TEST, CYCLE);
        production(&s, ROTATED, CYCLE);
        s
    };
    let s = warm();
    let unwritten = s.w.store.writes.load(SeqCst);
    assert_eq!(unwritten, 1, "the warm cycle's row");
    for (t, base, found) in [
        (INACTIVE, CYCLE, Gate),
        (ROTATED, CYCLE + 2, Gate),
        (TEST, CYCLE, Cached),
        (ROTATED, CYCLE, Cached),
        (ROTATED, CYCLE + 1, Cached),
        (TEST, BASE, Computed),
        (TEST, BASE + 1, Computed),
        (ROTATED, NEXT_CYCLE, Computed),
        (ROTATED, NEXT_CYCLE + 1, Computed),
    ] {
        let what = format!("{t:?} at {base}");
        let want = comparable(found, spv(&s, t, base));
        let before = state(&s);
        for _ in 0..2 {
            assert_eq!(observe(&s, t, base).expect("no fault"), want, "{what}");
            assert_eq!(state(&s), before, "{what}");
        }
        if found == Computed {
            s.pruned.store(true, SeqCst);
            let got = observe(&s, t, base).expect("no fault");
            // A base off its cycle gives `{}` before any block is read.
            let reads_block = t == ROTATED || base == BASE;
            assert_eq!(got == PRUNED, reads_block, "{what}: {got:?}");
            assert_eq!(state(&s), before, "{what}, pruned");
            s.pruned.store(false, SeqCst);
        }

        let control = warm();
        assert_eq!(state(&control), before, "{what}: the same start");
        production(&control, t, base);
        let after = state(&control);
        assert_eq!(after.members != before.members, found != Gate, "{what}");
        assert_eq!(after.lists != before.lists, found == Computed, "{what}");
        let rotates = found == Computed && t == ROTATED;
        assert_eq!(after.snapshots != before.snapshots, rotates, "{what}");
        assert_eq!(after.rows != before.rows, rotates, "{what}");
    }
}

/// A miss reads the previous cycle's row from disk past the snapshot cache, which stays empty.
#[test]
fn a_miss_reads_the_stored_row_past_the_snapshot_cache() {
    let s = Setup::new();
    let (_, rows) = s.model(vec![(ROTATED, s.at(CYCLE))]);
    let without = observe(&s, ROTATED, NEXT_CYCLE).expect("no fault");
    *s.w.store.rows.lock() = rows.0;
    let before = s.w.rows.cache_state();
    let with = observe(&s, ROTATED, NEXT_CYCLE).expect("no fault");
    assert_eq!(with, comparable(RosterFound::Computed, spv(&s, ROTATED, NEXT_CYCLE)));
    assert_ne!(with, without, "the row decides the roster");
    assert_eq!(s.w.rows.cache_state(), before);
    assert!(s.w.rows.hooks.read_keys.lock().is_empty(), "a read through the cache");
}

/// A parentless base stops at the gate; one off its type's cycle passes it and has no members, as
/// Core caches it.
#[test]
fn a_parentless_and_an_off_cycle_base_have_empty_rosters() {
    let s = Setup::new();
    let genesis = s.rig.id(&s.rig.genesis);
    let got = s.rig.v.on_v(move |on_v, q| q.bind(on_v).observe_members(TEST, genesis));
    let got = got.recv().expect("served").expect("no fault");
    assert_eq!(got, comparable(RosterFound::Gate, Vec::new()), "a parentless base");
    let got = observe(&s, TEST, TIP).expect("no fault");
    assert_eq!(got, comparable(RosterFound::Computed, Vec::new()), "off its cycle");
}

/// Operator key bytes of masternode `n` that decode under neither scheme.
fn undecodable(n: u8) -> [u8; 48] {
    let mut bytes = [0xff; 48];
    bytes[47] = n;
    bytes
}

fn raw_key(n: u8) -> BlsLazyPk {
    BlsLazyPk::from_bytes(&undecodable(n), BlsSchemeSource::Version(BlsSchemeKind::Basic))
}

/// Nine confirmed masternodes whose operator keys do not decode, still as read.
fn broken_masternodes() -> Vec<Arc<Dmn>> {
    (1..=9)
        .map(|n| {
            dmn_with(n, MnType::Regular, |_, cold| {
                cold.version = 2;
                cold.confirmed_hash = [n; 32].into();
                cold.confirmed_hash_with_pro_tx = [n; 32].into();
                cold.pub_key_operator = raw_key(n);
            })
        })
        .collect()
}

/// One list, whose entries are the production entries, at every block.
struct Broken(Arc<MnList>);

impl LlmqSource<MnList> for Broken {
    type Error = StoreError;

    fn mn_list(&self, _: BlockId) -> Result<Option<Arc<MnList>>, StoreError> {
        Ok(Some(self.0.clone()))
    }

    fn coinbase_facts(&self, _: BlockId) -> Result<Option<CoinbaseFacts>, StoreError> {
        Ok(Some(CoinbaseFacts::NoTransactions))
    }
}

/// What Core reads of the production entries afterwards: each key's serialization, `core_eq`
/// with a masternode whose key is valid, and the serialization that comparison leaves.
type CoreReads = Vec<([u8; 48], bool, [u8; 48])>;

/// The facade caches the roster of [`TEST`]'s quorum at 48; `observer` runs on V with the
/// production entries; then Core's reads.
fn core_reads_after(
    observer: impl FnOnce(&crate::chain::OnV<'_>, &LlmqCtx<'_, StoreError>, &Broken, &Fixture)
    + Send
    + 'static,
) -> CoreReads {
    let fx = Fixture::new(super::llmq_members::NEVER, 2);
    let w: World = world(&fx.params);
    let rig = Rig::with(RigConfig {
        facade: Some(w.facade.clone()),
        ..RigConfig::default()
    });
    let entries = broken_masternodes();
    let mut list = MnList::new(fx.hash(48), 48, 0);
    for dmn in &entries {
        list.try_add(dmn.clone(), true).expect("distinct masternodes");
    }
    let src = Broken(Arc::new(list));
    let run = rig.v.on_v(move |o, _| {
        let fx = Fixture::new(super::llmq_members::NEVER, 2);
        fx.ctx(|ctx| {
            let cached = members(o, ctx, &src, &mut Vec::new(), TEST, fx.at(48), false);
            assert_eq!(cached.expect("a roster").len(), 3, "a full roster");
            observer(o, ctx, &src, &fx);
        });
    });
    run.recv().expect("V ran it");
    let valid = dmn_with(10, MnType::Regular, |_, cold| {
        cold.version = 2;
        cold.pub_key_operator = dash_dml::testkit::operator_key(10, BlsSchemeKind::Basic);
    });
    entries
        .iter()
        .map(|dmn| {
            let key = &dmn.cold.pub_key_operator;
            let before = key.clone().to_bytes();
            let equal = dmn.cold.core_eq(&valid.cold);
            (before, equal, key.clone().to_bytes())
        })
        .collect()
}

/// §4.3 test 4: over a list whose operator keys do not decode, an observation, hit or miss,
/// leaves Core's later serialization and comparison of the production entries as they are
/// without it. Control: an observer that compares clones of the `Dmn`s, which share their lazy
/// keys, changes them; one that clones each key does not.
#[test]
fn an_observation_never_decodes_a_production_key() {
    let without = core_reads_after(|_, _, _, _| ());
    for (n, (before, equal, after)) in (1..).zip(&without) {
        assert_eq!((*before, *equal), (undecodable(n), false), "as read");
        assert_eq!(*after, [0; 48], "Core's comparison decodes the key");
    }

    let observed = core_reads_after(|o, ctx, src, fx| {
        for (t, base, want, len) in [
            (TEST, 48, RosterFound::Cached, 3),
            (TEST, 72, RosterFound::Computed, 3),
            (ROTATED, 48, RosterFound::Computed, 1),
        ] {
            let got = observe_members(o, ctx, src, t, fx.at(base)).expect("no fault");
            let MembersObservation::Comparable {
                found,
                roster,
            } = &got
            else {
                panic!("{got:?}");
            };
            assert_eq!((*found, roster.len()), (want, len));
            assert!(roster.iter().all(|m| m.operator_key[..47] == [0xff; 47]), "as stored");
            assert_eq!(got, got.clone(), "a comparison of observations");
        }
    });
    assert_eq!(observed, without);

    let compare = |clone_key: bool| {
        core_reads_after(move |_, _, src, _| {
            let valid = dash_dml::testkit::operator_key(10, BlsSchemeKind::Basic);
            for dmn in src.0.iter() {
                let shallow = Dmn::clone(dmn);
                let key = &shallow.cold.pub_key_operator;
                let equal = if clone_key {
                    key.clone() == valid
                } else {
                    *key == valid
                };
                assert!(!equal);
            }
        })
    };
    assert_ne!(compare(false), without, "control: a shallow clone shares the key");
    assert_eq!(compare(true), without);
}
