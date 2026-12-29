//! Manager transitions over Core's captured objects and signed votes.
//!
//! Core cites are read at the oracle pin (dash-oracle-sys/pins.txt).
#[path = "../../tests/common/mod.rs"]
mod common;

use std::sync::Arc;

use common::{Collaterals, Fixture, fixture, params};
use dash_consensus::core_serialize;
use dash_dml::{KeyId, MnList, MnType, testkit};
use dash_governance::exception::ExceptionType;
use dash_governance::manager::{
    CollateralLookup, Effects, GovClock, Inventory, LocalAdd, Manager, MetaOp, Notification,
    ORPHAN_EXPIRATION, StoreState,
};
use dash_governance::object::{self, FoundCollateral, PROPOSAL, TRIGGER};
use dash_governance::strings::Destination;
use dash_governance::strings::hash_hex;
use dash_governance::tally::{ObjectState, VoteInstance, outpoint_key};
use dash_governance::trigger::{Status, Superblock, nearest_superblock_heights};
use dash_governance::vote;
use dash_params::Network;
use dash_pkc::bls::{BlsScIetf, BlsSchemeKind, BlsSecretKey, BlsSigId};
use dash_primitives::{GovObject, GovVote, TxHash, VoteOutcome, VoteSignal};
use dash_types::Numeric;
use serde_json::Value;

fn checked_time(base: i64, offset: i64) -> i64 {
    base.checked_add(offset).expect("fixture time arithmetic")
}

fn now(fx: &Fixture) -> i64 {
    checked_time(fx.json["mocktime_at_tip"].as_i64().expect("time"), 7200)
}

fn checked_height(base: i32, offset: i32) -> i32 {
    base.checked_add(offset).expect("fixture height arithmetic")
}

fn voted_proposal(fx: &Fixture) -> (&GovObject, &[GovVote]) {
    fx.objects
        .iter()
        .find(|(o, v)| object::object_type(o) == PROPOSAL && v.len() > 1)
        .map(|(o, v)| (o, v.as_slice()))
        .expect("a voted proposal")
}

#[test]
fn held_postponed_and_invalid_objects() {
    let fx = fixture();
    let p = params();
    let (obj, _) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let mut lookup = Collaterals::new(&fx, 1);
    let mut m = Manager::new();
    let out = m.process_object(obj, &fx.list, now(&fx), true, &p, &lookup);
    assert!(out.ok && !out.held && out.postponed);
    // Seen postponed objects bypass even a lookup that would now reject them.
    lookup.confirmations = Some(0);
    assert_eq!(m.process_object(obj, &fx.list, now(&fx), true, &p, &lookup), out);
    lookup.confirmations = Some(5);
    assert!(m.check_postponed_objects(&fx.list, now(&fx), true, &p, &lookup).is_empty());
    lookup.confirmations = Some(6);
    assert!(m.check_postponed_objects(&fx.list, now(&fx), false, &p, &lookup).is_empty());
    assert!(m.postponed().contains_key(&hash));
    let added = m.check_postponed_objects(&fx.list, now(&fx), true, &p, &lookup);
    assert_eq!(added.len(), 1);
    assert!(added[0].ok && added[0].held && !added[0].postponed);
    assert!(m.postponed().is_empty());
    let state = m.object(&hash).expect("held");
    assert!(!state.dirty && !state.cached_funding && state.cached_valid);
    lookup.txs.clear();
    assert!(m.process_object(obj, &fx.list, now(&fx), true, &p, &lookup).held);
    let invalid = Manager::new().process_object(obj, &fx.list, now(&fx), true, &p, &lookup);
    assert!(!invalid.ok && !invalid.held && !invalid.postponed);
}

#[test]
fn postponed_invalid_collateral_is_removed() {
    let fx = fixture();
    let p = params();
    let (obj, _) = voted_proposal(&fx);
    let mut lookup = Collaterals::new(&fx, 1);
    let mut m = Manager::new();
    assert!(m.process_object(obj, &fx.list, now(&fx), true, &p, &lookup).postponed);
    lookup.confirmations = Some(0);
    let out = m.check_postponed_objects(&fx.list, now(&fx), true, &p, &lookup);
    assert_eq!(out.len(), 1);
    assert!(!out[0].ok && !out[0].held);
    assert!(m.postponed().is_empty() && m.objects().is_empty());
}

// Core: governance/governance.cpp:388-424, 967-969
#[test]
fn orphan_votes_expiry_and_replay() {
    assert_eq!(ORPHAN_EXPIRATION, 600);
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let now = now(&fx);
    let mut m = Manager::new();
    let out = m.process_vote(&votes[0], &fx.list, now, &p);
    let e = out.result.expect_err("orphan");
    assert_eq!((e.kind(), e.penalty()), (ExceptionType::Warning, 0));
    assert_eq!(out.to_request, Some(hash));
    assert_eq!(
        e.message(),
        format!(
            "GOVERNANCE_EXCEPTION_WARNING:CGovernanceManager::ProcessVote -- Unknown parent object {}, MN outpoint = {}",
            hash_hex(&hash),
            object::outpoint_short(&votes[0].masternode_outpoint())
        )
    );
    let second = m.process_vote(&votes[1], &fx.list, checked_time(now, 1), &p);
    assert!(second.result.is_err() && second.to_request == Some(hash));
    let stored = m.orphans(&hash);
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().any(|(v, expiry)| {
        (vote::hash(v), *expiry) == (vote::hash(&votes[0]), checked_time(now, 600))
    }));
    assert!(stored.iter().any(|(v, expiry)| {
        (vote::hash(v), *expiry) == (vote::hash(&votes[1]), checked_time(now, 601))
    }));
    assert!(m.cleanup_orphans(checked_time(now, 600)).is_empty());
    assert!(m.process_object(obj, &fx.list, checked_time(now, 600), true, &p, &lookup).held);
    assert!(m.orphans(&hash).is_empty());
    assert!(m.object(&hash).expect("held").file.has(&vote::hash(&votes[0])));
    assert!(m.object(&hash).expect("stored").file.has(&vote::hash(&votes[1])));
    // Replayed orphans bypass the hourly rate check and are indexed as accepted votes.
    // Core: governance/governance.cpp:414-416 (dashpay/dash#8112), :764, :946-950,
    // :231-237
    for v in &votes[..2] {
        assert!(m.accepted_vote(&vote::hash(v)));
        assert!(m.have_vote(&vote::hash(v)));
        assert!(!m.confirm_inventory_request(Inventory::Vote(vote::hash(v))));
    }
    let again = m.process_vote(&votes[0], &fx.list, checked_time(now, 600), &p);
    assert_eq!(again.result, Ok(false));
    let mut expired = Manager::new();
    expired.process_vote(&votes[0], &fx.list, now, &p);
    assert_eq!(expired.cleanup_orphans(checked_time(now, 601)), vec![hash]);
    expired.process_vote(&votes[0], &fx.list, now, &p);
    expired.process_object(obj, &fx.list, checked_time(now, 601), true, &p, &lookup);
    assert!(expired.orphans(&hash).is_empty());
    assert!(expired.object(&hash).expect("held").file.is_empty());
}

#[test]
fn orphan_expiry_saturates_at_max_time() {
    let fx = fixture();
    let p = params();
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    for now in [
        i64::MAX.checked_sub(600).expect("time arithmetic"),
        i64::MAX.checked_sub(599).expect("time arithmetic"),
    ] {
        let mut m = Manager::new();
        let out = m.process_vote(&votes[0], &fx.list, now, &p);
        assert_eq!(out.to_request, Some(hash));
        assert_eq!(out.result.expect_err("orphan").kind(), ExceptionType::Warning);
        assert_eq!(m.orphans(&hash)[0].1, i64::MAX);
    }
}

#[test]
fn orphan_for_refused_network_trigger_stays_pending() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let list = trigger_list(&fx, base);
    let invalid = signed_trigger(base, b"{}".to_vec(), base.time());
    let hash = object::hash(&invalid);
    let unsigned = GovVote::new(
        base.masternode_outpoint(),
        TxHash::from_lendian(hash),
        VoteOutcome::new(vote::OUTCOME_YES as u32),
        VoteSignal::new(vote::SIGNAL_FUNDING as u32),
        base.time(),
        Vec::new(),
    );
    let key = BlsSecretKey::<BlsScIetf>::from_ikm(&[42; 32]).expect("fixed key");
    let pending = GovVote::new(
        unsigned.masternode_outpoint(),
        unsigned.parent_hash(),
        unsigned.outcome(),
        unsigned.signal(),
        unsigned.time(),
        key.sign_with(&vote::signature_hash(&unsigned), BlsSigId::Basic).to_bytes().to_vec(),
    );
    let mut m = Manager::new();
    let out = m.process_vote(&pending, &list, base.time(), &p);
    assert_eq!(out.to_request, Some(hash));
    assert_eq!(out.result.expect_err("orphan").kind(), ExceptionType::Warning);
    // Core: governance/governance.cpp:280-286
    let added = m.process_object(&invalid, &list, base.time(), true, &p, &lookup);
    assert!(!added.ok && !added.held && !added.postponed);
    assert_eq!(m.orphans(&hash).len(), 1);
    assert!(m.object(&hash).is_none());
}

// Core: governance/governance.h:176-192, cachemultimap.h:86-88, 141-146
#[test]
fn orphan_parents_are_ordered_and_unbounded() {
    let fx = fixture();
    let p = params();
    let now = now(&fx);
    let mut m = Manager::new();
    let mut expected = Vec::new();
    let mut item_count = 0;
    for (obj, votes) in fx.objects.iter().filter(|(_, votes)| !votes.is_empty()) {
        let hash = object::hash(obj);
        for v in votes.iter().take(2) {
            let out = m.process_vote(v, &fx.list, now, &p);
            assert_eq!(out.to_request, Some(hash));
            assert_eq!(out.result.expect_err("orphan").kind(), ExceptionType::Warning);
            item_count += 1;
        }
        expected.push(hash);
    }
    expected.sort();
    assert!(item_count > expected.len());
    assert_eq!(m.orphan_count(), item_count);
    assert_eq!(m.orphan_parents().copied().collect::<Vec<_>>(), expected);
}

#[test]
fn orphan_replay_failure_keeps_entry() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let mut m = Manager::new();
    m.process_vote(&votes[0], &fx.list, now(&fx), &p);
    let empty = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    m.process_object(obj, &empty, now(&fx), true, &p, &lookup);
    assert_eq!(m.orphans(&hash).len(), 1);
    assert!(m.object(&hash).expect("held").file.is_empty());
    assert!(m.take_meta().is_empty());
    assert!(m.take_relay_queue().votes.is_empty());
}

#[test]
fn vote_index_evicts_oldest_but_keeps_vote_in_object_file() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = fx
        .objects
        .iter()
        .find(|(obj, votes)| object::object_type(obj) == PROPOSAL && votes.len() >= 3)
        .expect("proposal with three votes");
    let mut m = Manager::new();
    assert_eq!(m.accepted_votes.max_size(), super::MAX_CACHE_SIZE);
    m.accepted_votes.set_max_size(2);
    let at = now(&fx);
    assert!(m.process_object(obj, &fx.list, at, true, &p, &lookup).held);
    for vote in &votes[..3] {
        assert_eq!(m.process_vote(vote, &fx.list, at, &p).result, Ok(true));
    }

    let oldest = vote::hash(&votes[0]);
    assert_eq!(m.vote_index_len(), 2);
    assert!(!m.accepted_vote(&oldest));
    assert!(!m.have_vote(&oldest));
    assert!(m.confirm_inventory_request(Inventory::Vote(oldest)));
    assert!(m.object(&object::hash(obj)).expect("held").file.has(&oldest));
    for vote in &votes[1..3] {
        let hash = vote::hash(vote);
        assert!(m.accepted_vote(&hash));
        assert!(m.have_vote(&hash));
        assert!(!m.confirm_inventory_request(Inventory::Vote(hash)));
    }
}

#[test]
fn refused_vote_leaves_vote_index_unchanged() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let at = now(&fx);
    let mut m = Manager::new();
    m.accepted_votes.set_max_size(1);
    assert!(m.process_object(obj, &fx.list, at, true, &p, &lookup).held);
    assert_eq!(m.process_vote(&votes[0], &fx.list, at, &p).result, Ok(true));
    let before = m.vote_index_len();

    let empty = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    assert!(m.process_vote(&votes[1], &empty, at, &p).result.is_err());
    assert_eq!(m.vote_index_len(), before);
    assert!(!m.accepted_vote(&vote::hash(&votes[1])));
    assert!(m.have_vote(&vote::hash(&votes[0])));
}

#[test]
fn known_vote_and_invalid_unknown_vote() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let mut m = Manager::new();
    m.process_object(obj, &fx.list, now(&fx), true, &p, &lookup);
    assert_eq!(m.process_vote(&votes[0], &fx.list, now(&fx), &p).result, Ok(true));
    assert!(m.accepted_vote(&vote::hash(&votes[0])));
    assert_eq!(m.process_vote(&votes[0], &fx.list, now(&fx), &p).result, Ok(false));
    let bad = GovVote::new(
        votes[0].masternode_outpoint(),
        votes[0].parent_hash(),
        votes[0].outcome(),
        votes[0].signal(),
        votes[0].time(),
        vec![],
    );
    let out = Manager::new().process_vote(&bad, &fx.list, now(&fx), &p);
    let e = out.result.expect_err("signature");
    assert_eq!((e.kind(), e.penalty()), (ExceptionType::PermanentError, 20));
    assert!(e.message().contains("Invalid vote for unknown parent object"));
    assert!(out.to_request.is_none());
    assert!(m.process_vote_message(&[], &fx.list, now(&fx), &p).is_none());
    assert_eq!(m.process_object_message(&[], &fx.list, now(&fx), true, &p, &lookup), None);
}

fn signed_trigger(base: &GovObject, data: Vec<u8>, time: i64) -> GovObject {
    let make = |sig| {
        GovObject::new(
            base.hash_parent(),
            base.revision(),
            time,
            base.collateral_hash(),
            data.clone(),
            base.object_type(),
            base.masternode_outpoint(),
            sig,
        )
    };
    let obj = make(Vec::new());
    let key = BlsSecretKey::<BlsScIetf>::from_ikm(&[42; 32]).expect("fixed key");
    make(key.sign_with(&object::signature_hash(&obj), BlsSigId::Basic).to_bytes().to_vec())
}

fn trigger_list(fx: &Fixture, obj: &GovObject) -> MnList {
    let mut list = fx.list.clone();
    let mn = list.get_by_collateral(&obj.masternode_outpoint()).expect("signer").clone();
    let mut cold = (*mn.cold).clone();
    cold.pub_key_operator = testkit::operator_key(42, BlsSchemeKind::Basic);
    list.update(&mn.pro_tx_hash, mn.hot, Arc::new(testkit::fresh(cold))).expect("rekey");
    list
}

#[test]
fn trigger_rate_bypass_refusal_and_failed_add_order() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let list = trigger_list(&fx, base);
    let now = base.time();
    let key = outpoint_key(&base.masternode_outpoint());
    let mut m = Manager::new();
    // Unreadable triggers are refused before the rate check and leave the rate ring empty.
    // Core: governance/governance.cpp:280-292
    for i in 0..4 {
        let obj = signed_trigger(base, b"{}".to_vec(), checked_time(now, i));
        let out = m.process_object(&obj, &list, now, true, &p, &lookup);
        assert!(!out.ok && !out.held && !out.postponed);
        assert!(m.take_log().is_empty(), "no schedule was read");
        assert!(m.object(&out.hash).is_none());
        assert!(m.superblocks().get(&out.hash).is_none());
        assert!(m.last_object_record(&key).is_none());
    }
    // Live signed triggers fill the rate ring.
    for i in 0..4 {
        let obj = signed_trigger(base, base.data().clone(), checked_time(now, i));
        let out = m.process_object(&obj, &list, now, true, &p, &lookup);
        assert!(out.ok && out.held);
        let state = m.object(&out.hash).expect("stored");
        assert!(!state.cached_delete);
        assert!(m.superblocks().get(&out.hash).is_some());
        let record = m.last_object_record(&key).expect("attempt counted");
        assert_eq!(record.buffer.count(), (i + 1) as usize);
        assert!(record.status_ok);
    }
    let valid = signed_trigger(base, base.data().clone(), checked_time(now, 4));
    let bad_sig = GovObject::new(
        valid.hash_parent(),
        valid.revision(),
        valid.time(),
        valid.collateral_hash(),
        valid.data().clone(),
        valid.object_type(),
        valid.masternode_outpoint(),
        Vec::new(),
    );
    let invalid = m.process_object(&bad_sig, &list, now, true, &p, &lookup);
    assert!(!invalid.ok && !invalid.held);
    assert_eq!(m.take_log(), [object::BAD_SIGNATURE_LOG]);
    assert!(m.last_object_record(&key).expect("record").status_ok);
    // status_ok bypasses the first rate calculation; after signature verification the forced
    // check refuses the fifth close timestamp and records failed status.
    let refused = m.process_object(&valid, &list, now, true, &p, &lookup);
    assert!(refused.ok && !refused.held && !refused.postponed);
    let record = m.last_object_record(&key).expect("record");
    assert_eq!(record.buffer.count(), 4);
    assert!(!record.status_ok);
    assert_eq!(m.process_object(&valid, &list, now, true, &p, &lookup), refused);
    // Core: governance/governance.cpp:871-881
    assert_eq!(m.process_object(&valid, &list, now, false, &p, &lookup), refused);
    assert!(!m.last_object_record(&key).expect("record").status_ok);
    let future = signed_trigger(base, base.data().clone(), checked_time(now, 3601));
    let mut fresh = Manager::new();
    for synced in [true, false] {
        assert!(!fresh.process_object(&future, &list, now, synced, &p, &lookup).held);
    }
    assert!(fresh.last_object_record(&key).is_none());
}

/// The trigger rate check also runs while masternode sync is unfinished: after four triggers
/// from one masternode, a fifth inside the window is refused without a score and not kept,
/// synced or not, and so is a trigger past the future time limit.
// Core: governance/governance.cpp:303-323, 871-881
#[test]
fn trigger_rate_check_runs_before_masternode_sync_finishes() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let list = trigger_list(&fx, base);
    let now = base.time();
    let key = outpoint_key(&base.masternode_outpoint());
    for synced in [false, true] {
        let mut m = Manager::new();
        for i in 0..4 {
            let obj = signed_trigger(base, base.data().clone(), checked_time(now, i));
            assert!(m.process_object(&obj, &list, now, synced, &p, &lookup).held, "{synced}");
        }
        m.take_relay_queue();
        let fifth = signed_trigger(base, base.data().clone(), checked_time(now, 4));
        let out = m.process_object(&fifth, &list, now, synced, &p, &lookup);
        assert!(out.ok && !out.held && !out.postponed, "{synced}");
        assert!(
            m.object(&out.hash).is_none() && m.superblocks().get(&out.hash).is_none(),
            "{synced}"
        );
        assert!(m.take_relay_queue().objects.is_empty(), "{synced}");
        let record = m.last_object_record(&key).expect("record");
        assert!(record.buffer.count() == 4 && !record.status_ok, "{synced}");
        let future = signed_trigger(base, base.data().clone(), checked_time(now, 3601));
        let mut fresh = Manager::new();
        let out = fresh.process_object(&future, &list, now, synced, &p, &lookup);
        assert!(out.ok && !out.held && !out.postponed, "{synced}");
        assert!(fresh.last_object_record(&key).is_none(), "{synced}");
    }
}

#[test]
fn trigger_expiry_and_far_future_heights() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::from_fixture(&fx);
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let sb = Superblock::parse(base, &p).expect("trigger");
    let past_expiry = fx
        .list
        .clone()
        .with_height(checked_height(checked_height(sb.height, p.superblock_cycle()), 1));
    let mut expired = Manager::new();
    // Core: governance/governance.cpp:280-292
    let out = expired.process_object(base, &past_expiry, base.time(), true, &p, &lookup);
    assert!(out.ok && !out.held && !out.postponed);
    assert!(expired.object(&out.hash).is_none());
    // Core: governance/superblock.cpp:496-502
    assert!(expired.superblocks().get(&out.hash).is_none());

    let top = i32::MAX - i32::MAX % p.superblock_cycle();
    for height in [i32::MAX, top] {
        let mut data: serde_json::Value = serde_json::from_slice(base.data()).expect("JSON");
        data["event_block_height"] = height.into();
        let far = signed_trigger(base, serde_json::to_vec(&data).expect("JSON"), base.time());
        let list = trigger_list(&fx, base);
        let mut m = Manager::new();
        let out = m.process_object(&far, &list, base.time(), true, &p, &lookup);
        assert!(out.ok && !out.held && !out.postponed, "{height}");
        assert!(m.object(&out.hash).is_none(), "{height}");
        assert!(m.superblocks().get(&out.hash).is_none(), "{height}");
        assert!(m.last_object_record(&outpoint_key(&base.masternode_outpoint())).is_none());
    }
}

#[test]
fn expired_and_deleted_parents_ignore_votes() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::from_fixture(&fx);
    let (obj, votes) = fx
        .objects
        .iter()
        .find(|(o, votes)| object::object_type(o) == TRIGGER && !votes.is_empty())
        .expect("a voted trigger");
    let hash = object::hash(obj);
    let sb = Superblock::parse(obj, &p).expect("trigger");
    let height = checked_height(checked_height(sb.height, p.superblock_cycle()), 1);
    for expired in [false, true] {
        let mut m = Manager::new();
        if expired {
            assert!(m.process_object(obj, &fx.list, obj.time(), true, &p, &lookup).held);
            let mut set = m.superblocks().clone();
            assert_eq!(set.clean([height; 2], &mut m, obj.time(), &p), vec![hash]);
        } else {
            let clock = GovClock::new(obj.time(), obj.time());
            m.updated_block_tip(height, &fx.list, &clock, true, &p, &lookup);
            assert_eq!(
                m.add_local_object_at(obj, &fx.list, &clock, true, &p, &lookup).0,
                LocalAdd::Refused
            );
        }
        let state = m.object(&hash).expect("stored");
        assert_eq!(state.expired, expired);
        assert!(state.cached_delete);
        let out = m.process_vote(&votes[0], &fx.list, now(&fx), &p);
        assert_eq!(out.result, Ok(false));
        assert!(out.to_request.is_none());
        assert!(m.object(&hash).expect("held").file.is_empty());
        assert!(!m.accepted_vote(&vote::hash(&votes[0])));
        assert!(m.orphans(&hash).is_empty());
    }
}

#[test]
fn expired_parent_without_delete_ignores_votes() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::from_fixture(&fx);
    let (obj, votes) = fx
        .objects
        .iter()
        .find(|(o, votes)| object::object_type(o) == TRIGGER && !votes.is_empty())
        .expect("a voted trigger");
    let hash = object::hash(obj);
    let mut m = Manager::new();
    assert!(m.process_object(obj, &fx.list, obj.time(), true, &p, &lookup).held);
    let state = m.objects.get_mut(&hash).expect("held");
    state.expired = true;
    state.cached_delete = false;
    assert!(state.expired && !state.cached_delete);
    let out = m.process_vote(&votes[0], &fx.list, now(&fx), &p);
    assert_eq!(out.result, Ok(false));
    assert!(out.to_request.is_none());
    assert!(m.object(&hash).expect("held").file.is_empty());
    assert!(!m.accepted_vote(&vote::hash(&votes[0])));
}

#[test]
fn sync_queries_and_inventory_confirmation_follow_core_branches() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::from_fixture(&fx);
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let mut m = Manager::new();
    assert!(m.process_object(obj, &fx.list, now(&fx), true, &p, &lookup).held);
    assert!(m.have_object_for_hash(&hash));
    assert!(m.have_syncable_object_for_hash(&hash));
    assert!(m.confirm_inventory_request(Inventory::Vote(vote::hash(&votes[0]))));
    assert_eq!(m.process_vote(&votes[0], &fx.list, now(&fx), &p).result, Ok(true));
    assert!(m.have_vote(&vote::hash(&votes[0])));
    assert!(!m.confirm_inventory_request(Inventory::Object(hash)));
    assert!(!m.confirm_inventory_request(Inventory::Vote(vote::hash(&votes[0]))));
    assert_eq!(m.syncable_object_invs(), vec![hash]);
    assert_eq!(m.syncable_vote_invs(&hash), vec![vote::hash(&votes[0])]);
    assert_eq!(m.get_current_votes(&hash, None, &fx.list).len(), 1);
}

#[test]
fn erased_proposals_are_forever_and_trigger_window_is_inclusive() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::from_fixture(&fx);
    let (proposal, _) = voted_proposal(&fx);
    let proposal_hash = object::hash(proposal);
    let trigger = fx
        .objects
        .iter()
        .find(|(o, _)| object::object_type(o) == TRIGGER)
        .map(|(o, _)| o)
        .expect("trigger");
    let trigger_hash = object::hash(trigger);
    let mut m = Manager::new();
    assert!(m.process_object(proposal, &fx.list, now(&fx), true, &p, &lookup).held);
    assert!(m.process_object(trigger, &fx.list, trigger.time(), true, &p, &lookup).held);
    assert!(m.superblocks().get(&trigger_hash).is_some());
    m.erase_object(proposal_hash, now(&fx), &p);
    assert_eq!(m.erased_expiry(&proposal_hash), Some(i64::MAX));
    assert!(m.superblocks().get(&trigger_hash).is_some());
    m.cleanup_erased(i64::MAX);
    assert!(m.is_erased(&proposal_hash));

    let mut trigger_manager = Manager::new();
    assert!(
        trigger_manager.process_object(trigger, &fx.list, trigger.time(), true, &p, &lookup).held
    );
    trigger_manager.erase_object(trigger_hash, trigger.time(), &p);
    assert!(trigger_manager.superblocks().get(&trigger_hash).is_none());
    let expiry = trigger_manager.erased_expiry(&trigger_hash).expect("expiry");
    trigger_manager.cleanup_erased(expiry);
    assert!(trigger_manager.is_erased(&trigger_hash));
    trigger_manager.cleanup_erased(expiry.checked_add(1).expect("time"));
    assert!(!trigger_manager.is_erased(&trigger_hash));
}

// Core: governance/governance.cpp:388-424, 967-969
#[test]
fn orphan_cache_keeps_all_votes_and_replays_them() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let parent = object::hash(obj);
    let mut m = Manager::new();
    assert_eq!(m.process_vote(&votes[0], &fx.list, now(&fx), &p).to_request, Some(parent));
    assert_eq!(m.process_vote(&votes[1], &fx.list, now(&fx), &p).to_request, Some(parent));
    let kept: Vec<_> = m.orphans(&parent).into_iter().map(|(v, _)| vote::hash(v)).collect();
    assert_eq!(kept.len(), 2);
    assert!(kept.contains(&vote::hash(&votes[0])));
    assert!(kept.contains(&vote::hash(&votes[1])));
    m.process_object(obj, &fx.list, now(&fx), true, &p, &lookup);
    let state = m.object(&parent).expect("state");
    for v in &votes[..2] {
        assert!(state.file.has(&vote::hash(v)));
        // Core: governance/governance.cpp:414-416 (dashpay/dash#8112), :231-237
        assert!(m.accepted_vote(&vote::hash(v)));
        assert!(m.have_vote(&vote::hash(v)));
    }
    assert!(m.orphans(&parent).is_empty());
    let effects = m.updated_block_tip(
        fx.list.height(),
        &fx.list,
        &dash_governance::manager::GovClock::new(now(&fx), now(&fx)),
        true,
        &p,
        &lookup,
    );
    assert_eq!(effects.relay_objects, vec![parent]);
    assert_eq!(effects.relay_votes, kept);
}

// Core: cachemultimap.h:90-107, 206-229
#[test]
fn orphan_cache_evicts_oldest_item_at_capacity() {
    let fx = fixture();
    let p = params();
    let mut m = Manager::new();
    m.set_orphan_capacity_for_test(2);
    let votes: Vec<_> = fx.objects.iter().filter_map(|(_, votes)| votes.first()).take(3).collect();
    assert_eq!(votes.len(), 3);
    let parents: Vec<_> =
        votes.iter().map(|vote| object::txid_bytes(&vote.parent_hash())).collect();
    for vote in &votes {
        assert!(m.process_vote(vote, &fx.list, now(&fx), &p).result.is_err());
    }
    assert_eq!(m.orphan_count(), 2);
    assert!(m.orphans(&parents[0]).is_empty());
    assert_eq!(m.orphans(&parents[1]).len(), 1);
    assert_eq!(m.orphans(&parents[2]).len(), 1);
    assert_eq!(m.process_vote(votes[0], &fx.list, now(&fx), &p).to_request, Some(parents[0]));
}

/// A cache that refuses the insert (`max_size == 0`) stores the orphan nowhere and requests no
/// parent. Core keeps orphan votes in the cache itself, so a refused insert leaves the store
/// empty, and it sets `hashToRequest` only when the insert succeeds.
// Core: cachemultimap.h:90-93; governance/governance.cpp:967-969
#[test]
fn a_refused_orphan_cache_insert_stores_no_vote() {
    let fx = fixture();
    let p = params();
    let (_, votes) = voted_proposal(&fx);
    let parent = object::txid_bytes(&votes[0].parent_hash());
    let mut m = Manager::new();
    m.set_orphan_capacity_for_test(0);
    let out = m.process_vote(&votes[0], &fx.list, now(&fx), &p);
    assert_eq!(out.to_request, None);
    assert!(m.orphans(&parent).is_empty());
    assert_eq!(m.orphan_count(), 0);
    assert!(m.orphan_parents().next().is_none());
}

// Core: governance/governance.cpp:406, :412
#[test]
fn orphan_replay_expires_on_the_local_clock_not_the_adjusted_one() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let base = votes[0].time();
    let expiry = checked_time(base, ORPHAN_EXPIRATION);
    for (now, adjusted, replayed) in
        [(expiry, checked_time(expiry, 1), true), (checked_time(expiry, 1), expiry, false)]
    {
        let mut m = Manager::new();
        let arrival = dash_governance::manager::GovClock::new(base, base);
        m.process_vote_at(&votes[0], &fx.list, &arrival, &p);
        assert_eq!(m.orphans(&object::hash(obj))[0].1, expiry);
        let clock = dash_governance::manager::GovClock::new(now, adjusted);
        assert!(m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup).ok);
        assert_eq!(m.orphan_count(), 0);
        let file = &m.object(&object::hash(obj)).expect("state").file;
        assert_eq!(file.has(&vote::hash(&votes[0])), replayed, "now {now}, adjusted {adjusted}");
    }
}

#[test]
fn m7_clock_domains_cover_arrival_cleanup_rate_validity_and_deletion() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let base = votes[0].time();
    let mut m = Manager::new();
    let clock = dash_governance::manager::GovClock::new(base, base);
    m.process_vote_at(&votes[0], &fx.list, &clock, &p);
    assert_eq!(m.orphans(&object::hash(obj))[0].1, checked_time(base, 600));
    let arrival = dash_governance::manager::GovClock::new(base, checked_time(base, 700));
    m.process_object_at(obj, &fx.list, &arrival, true, &p, &lookup);
    assert!(m.object(&object::hash(obj)).expect("state").file.has(&vote::hash(&votes[0])));

    let mut kept = Manager::new();
    kept.process_vote_at(&votes[0], &fx.list, &clock, &p);
    assert!(kept.cleanup_orphans_at(&arrival).is_empty());
    let apply = dash_governance::manager::GovClock::new(checked_time(base, 700), base);
    kept.process_object_at(obj, &fx.list, &apply, true, &p, &lookup);
    assert!(kept.object(&object::hash(obj)).expect("state").file.is_empty());

    let mut validity = Manager::new();
    let invalid_clock = dash_governance::manager::GovClock::new(base, base - 3_601);
    assert!(validity.process_vote_at(&votes[0], &fx.list, &invalid_clock, &p).result.is_err());

    let trigger = fx
        .objects
        .iter()
        .find(|(o, _)| object::object_type(o) == TRIGGER)
        .expect("trigger")
        .0
        .clone();
    let sb = Superblock::parse(&trigger, &p).expect("superblock");
    let mut rate = Manager::new();
    let rate_clock = dash_governance::manager::GovClock::new(
        checked_time(trigger.time(), 7_200),
        trigger.time(),
    );
    rate.updated_block_tip(sb.height, &fx.list, &rate_clock, true, &p, &lookup);
    let rate_out = rate.process_object_at(&trigger, &fx.list, &rate_clock, true, &p, &lookup);
    assert!(!rate.object(&rate_out.hash).expect("rate state").cached_delete);
    let mut deleted = Manager::new();
    deleted.updated_block_tip(
        checked_height(checked_height(sb.height, p.superblock_cycle()), 1),
        &fx.list,
        &clock,
        true,
        &p,
        &lookup,
    );
    assert_eq!(
        deleted.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup).0,
        LocalAdd::Refused
    );
    let state = deleted.object(&object::hash(&trigger)).expect("stored");
    assert!(state.cached_delete && !state.expired && state.deletion_time == clock.now);
    let before =
        dash_governance::manager::GovClock::new(checked_time(clock.now, 599), clock.adjusted);
    assert!(deleted.check_and_remove(&fx.list, &before, true, &p).forget_requests.is_empty());
    let after =
        dash_governance::manager::GovClock::new(checked_time(clock.now, 600), clock.adjusted);
    assert_eq!(deleted.check_and_remove(&fx.list, &after, true, &p).forget_requests.len(), 1);
}

#[test]
fn cached_height_is_loaded_zero_and_tip_owned() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let trigger = fx
        .objects
        .iter()
        .find(|(o, _)| object::object_type(o) == TRIGGER)
        .expect("trigger")
        .0
        .clone();
    let sb = Superblock::parse(&trigger, &p).expect("superblock");
    let mut m = Manager::new();
    m.process_object_at(
        &trigger,
        &fx.list,
        &dash_governance::manager::GovClock::new(trigger.time(), trigger.time()),
        true,
        &p,
        &lookup,
    );
    let state = m.export_state();
    m.import_state(state);
    m.init_on_load(&dash_governance::manager::GovClock::default(), &p);
    assert_eq!(m.cached_height(), 0);
    let tip_height = sb.height;
    m.updated_block_tip(
        tip_height,
        &fx.list,
        &dash_governance::manager::GovClock::default(),
        true,
        &p,
        &lookup,
    );
    assert_eq!(m.cached_height(), tip_height);
    let list = fx.list.clone().with_height(tip_height);
    let mut fresh = Manager::new();
    let out = fresh.process_object(&trigger, &list, trigger.time(), true, &p, &lookup);
    assert!(out.held);
    assert!(!fresh.object(&out.hash).expect("state").cached_delete);
    assert_eq!(fresh.cached_height(), 0);
}

#[test]
fn clean_effects_cover_sentinels_expiry_and_deletion() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let trigger = fx
        .objects
        .iter()
        .find(|(o, _)| object::object_type(o) == TRIGGER)
        .expect("trigger")
        .0
        .clone();
    let sb = Superblock::parse(&trigger, &p).expect("superblock");
    let mut m = Manager::new();
    m.updated_block_tip(
        checked_height(checked_height(sb.height, p.superblock_cycle()), 1),
        &fx.list,
        &dash_governance::manager::GovClock::default(),
        true,
        &p,
        &lookup,
    );
    let hash = object::hash(&trigger);
    let clock = GovClock::new(trigger.time(), trigger.time());
    assert_eq!(
        m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup).0,
        LocalAdd::Refused
    );
    let state = m.object(&hash).expect("state");
    assert!(state.cached_delete && !state.expired && state.deletion_time == trigger.time());
    let effects = m.check_and_remove(
        &fx.list,
        &dash_governance::manager::GovClock::new(trigger.time() + 599, trigger.time()),
        true,
        &p,
    );
    assert!(effects.relay_objects.is_empty() && effects.relay_votes.is_empty());
    assert!(effects.forget_requests.is_empty());
    assert!(effects.sync_bumps.is_empty());
    let effects = m.check_and_remove(
        &fx.list,
        &dash_governance::manager::GovClock::new(trigger.time() + 600, trigger.time()),
        true,
        &p,
    );
    assert_eq!(effects.forget_requests, vec![hash]);
    assert_eq!(effects.meta, vec![MetaOp::RemoveObject(hash)]);
    assert!(m.is_erased(&hash));
    assert!(!m.have_object_for_fetch(&hash));
    assert!(!m.process_object(&trigger, &fx.list, trigger.time(), true, &p, &lookup).held);
}

fn proposal_data_with_payment(base: &GovObject, address: String, end_epoch: i64) -> Vec<u8> {
    let mut data: Value = serde_json::from_slice(base.data()).expect("proposal JSON");
    data["payment_address"] = Value::String(address);
    data["end_epoch"] = Value::Number(end_epoch.into());
    serde_json::to_vec(&data).expect("proposal JSON")
}

#[test]
fn proposal_expiry_allows_p2sh_and_marks_expired_payments() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, _) = voted_proposal(&fx);
    let clock = dash_governance::manager::GovClock::new(now(&fx), now(&fx));
    let p2pkh = Destination::PubKeyHash([7; 20]).encode(p.chain());
    let p2sh = Destination::ScriptHash([8; 20]).encode(p.chain());
    let check = |address: String, end_epoch: i64| {
        let data = proposal_data_with_payment(base, address, end_epoch);
        let mut manager = Manager::new();
        manager.process_object(base, &fx.list, clock.adjusted, true, &p, &lookup);
        let hash = object::hash(base);
        let replacement = GovObject::new(
            base.hash_parent(),
            base.revision(),
            base.time(),
            base.collateral_hash(),
            data,
            base.object_type(),
            base.masternode_outpoint(),
            Vec::new(),
        );
        manager.object_data.insert(hash, replacement);
        let _out = manager.check_and_remove(&fx.list, &clock, true, &p);
        let state = manager.object(&hash).expect("object");
        state.cached_delete
    };
    assert!(!check(p2sh.clone(), checked_time(clock.adjusted, 3_600)));
    assert!(check(p2sh, checked_time(clock.adjusted, -1)));
    assert!(!check(p2pkh.clone(), checked_time(clock.adjusted, 3_600)));
    assert!(check(p2pkh, checked_time(clock.adjusted, -1)));
}

#[test]
fn check_and_remove_refreshes_local_validity_for_dirty_objects() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, _) = voted_proposal(&fx);
    let mut manager = Manager::new();
    manager.process_object(base, &fx.list, now(&fx), true, &p, &lookup);
    let hash = object::hash(base);
    let clock = GovClock::new(now(&fx), now(&fx));
    // Core starts `fCachedLocalValidity` false (governance/object.h:154).
    assert!(!manager.object(&hash).expect("object").cached_local_validity());
    manager.objects.get_mut(&hash).expect("state").dirty = true;
    manager.check_and_remove(&fx.list, &clock, true, &p);
    assert!(manager.object(&hash).expect("object").cached_local_validity());
    manager.object_data.insert(
        hash,
        GovObject::new(
            base.hash_parent(),
            base.revision(),
            base.time(),
            base.collateral_hash(),
            b"not-json".to_vec(),
            Numeric::from_base(PROPOSAL),
            base.masternode_outpoint(),
            Vec::new(),
        ),
    );
    manager.objects.get_mut(&hash).expect("state").dirty = true;
    manager.check_and_remove(&fx.list, &clock, true, &p);
    assert!(!manager.object(&hash).expect("object").cached_local_validity());
}

#[test]
fn mainnet_executed_lifetime_uses_cycle_and_valid_uses_capped_cycle() {
    let main = common::params_of(Network::Main);
    let (_, height) = nearest_superblock_heights(main.superblock_start(), &main);
    let data = format!(
        "{{\"event_block_height\": {height}, \"payment_addresses\": \"XwyHjrAVXFSs2uHKw5BB2U31m8D41izE24\", \"payment_amounts\": \"1\", \"proposal_hashes\": \"{}\", \"type\":2}}",
        "11".repeat(32)
    );
    let trigger = GovObject::new(
        TxHash::from_lendian([0; 32]),
        1,
        0,
        TxHash::from_lendian([0; 32]),
        data.into_bytes(),
        Numeric::from_base(TRIGGER),
        dash_primitives::OutPoint::new(TxHash::from_lendian([0; 32]), u32::MAX),
        vec![],
    );
    let parsed = Superblock::parse(&trigger, &main).expect("superblock");
    let cycle = main.superblock_cycle();
    let mut executed = parsed.clone();
    executed.status = Status::Executed;
    assert!(!executed.is_expired(checked_height(parsed.height, cycle), &main));
    let mut valid = parsed;
    valid.status = Status::Valid;
    let capped = cycle.min(576);
    assert!(!valid.is_expired(checked_height(valid.height, capped), &main));
    assert!(valid.is_expired(checked_height(checked_height(valid.height, capped), 1), &main));
}

#[test]
fn r10_key_changes_and_removal_invalidate_votes() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (proposal, proposal_votes) = fx
        .objects
        .iter()
        .find_map(|(obj, votes)| {
            let mut probe = Manager::new();
            probe.process_object(obj, &fx.list, now(&fx), true, &p, &lookup);
            votes
                .iter()
                .rev()
                .find(|v| {
                    v.signal().to_base() == vote::SIGNAL_FUNDING as u32
                        && probe.process_vote(v, &fx.list, now(&fx), &p).result == Ok(true)
                })
                .map(|v| (obj, std::slice::from_ref(v)))
        })
        .expect("accepted voting vote");
    let voting_vote = &proposal_votes[0];
    let voting_target =
        fx.list.get_by_collateral(&voting_vote.masternode_outpoint()).expect("voting mn");
    let mut voting_list = fx.list.clone();
    let mut cold = (*voting_target.cold).clone();
    cold.key_id_voting = KeyId::from([0xfe; 20]);
    voting_list
        .update(&voting_target.pro_tx_hash, voting_target.hot, Arc::new(testkit::fresh(cold)))
        .expect("voting update");

    let trigger_base = fx
        .objects
        .iter()
        .find(|(obj, _)| object::object_type(obj) == TRIGGER)
        .map(|(obj, _)| obj)
        .expect("trigger");
    let trigger_list = trigger_list(&fx, trigger_base);
    let trigger = signed_trigger(trigger_base, trigger_base.data().clone(), trigger_base.time());
    let operator_vote_unsigned = GovVote::new(
        trigger.masternode_outpoint(),
        TxHash::from_lendian(object::hash(&trigger)),
        VoteOutcome::new(vote::OUTCOME_YES as u32),
        VoteSignal::new(vote::SIGNAL_VALID as u32),
        trigger.time(),
        Vec::new(),
    );
    let operator_key = BlsSecretKey::<BlsScIetf>::from_ikm(&[42; 32]).expect("fixed key");
    let operator_vote = GovVote::new(
        operator_vote_unsigned.masternode_outpoint(),
        operator_vote_unsigned.parent_hash(),
        operator_vote_unsigned.outcome(),
        operator_vote_unsigned.signal(),
        operator_vote_unsigned.time(),
        operator_key
            .sign_with(&vote::signature_hash(&operator_vote_unsigned), BlsSigId::Basic)
            .to_bytes()
            .to_vec(),
    );
    let operator_target =
        trigger_list.get_by_collateral(&operator_vote.masternode_outpoint()).expect("operator mn");
    let mut operator_list = trigger_list.clone();
    let mut cold = (*operator_target.cold).clone();
    cold.pub_key_operator = testkit::operator_key(91, dash_pkc::bls::BlsSchemeKind::Basic);
    operator_list
        .update(&operator_target.pro_tx_hash, operator_target.hot, Arc::new(testkit::fresh(cold)))
        .expect("operator update");
    let mut removed_list = trigger_list.clone();
    removed_list.remove(&operator_target.pro_tx_hash).expect("remove");

    let check =
        |name: &str, obj: &GovObject, selected: &GovVote, old: &MnList, list: &MnList, at: i64| {
            let mut m = Manager::new();
            let added = m.process_object(obj, old, at, true, &p, &lookup);
            assert!(added.held, "{name}: {added:?}");
            assert_eq!(m.process_vote(selected, old, at, &p).result, Ok(true), "{name} accepted");
            m.remove_invalid_votes(old, &dash_governance::manager::GovClock::new(at, at), &p, true);
            let effects = m.updated_block_tip(
                list.height(),
                list,
                &dash_governance::manager::GovClock::new(at, at),
                true,
                &p,
                &lookup,
            );
            assert!(effects.forget_requests.contains(&vote::hash(selected)), "{name}");
            assert!(
                !m.object(&object::hash(obj)).expect("state").file.has(&vote::hash(selected)),
                "{name}"
            );
        };
    check("voting", proposal, voting_vote, &fx.list, &voting_list, now(&fx));
    check("operator", &trigger, &operator_vote, &trigger_list, &operator_list, trigger.time());
    check("removal", &trigger, &operator_vote, &trigger_list, &removed_list, trigger.time());
}

#[test]
fn operator_key_change_keeps_funding_vote_at_supplied_clock() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (proposal, vote) = fx
        .objects
        .iter()
        .find_map(|(obj, votes)| {
            let selected =
                votes.iter().find(|v| v.signal().to_base() == vote::SIGNAL_FUNDING as u32)?;
            Some((obj, selected))
        })
        .expect("funding vote");
    let target = fx.list.get_by_collateral(&vote.masternode_outpoint()).expect("masternode");
    let mut changed = fx.list.clone();
    let mut cold = (*target.cold).clone();
    cold.pub_key_operator = testkit::operator_key(123, BlsSchemeKind::Basic);
    changed
        .update(&target.pro_tx_hash, target.hot, Arc::new(testkit::fresh(cold)))
        .expect("operator update");
    let at = now(&fx);
    let mut manager = Manager::new();
    manager.process_object(proposal, &fx.list, at, true, &p, &lookup);
    assert_eq!(manager.process_vote(vote, &fx.list, at, &p).result, Ok(true));
    manager.remove_invalid_votes(
        &fx.list,
        &dash_governance::manager::GovClock::new(at, at),
        &p,
        true,
    );
    let effects = manager.remove_invalid_votes(
        &changed,
        &dash_governance::manager::GovClock::new(at, at),
        &p,
        true,
    );
    assert!(effects.forget_requests.is_empty());
    assert!(manager.accepted_vote(&vote::hash(vote)));
}

/// A masternode whose voting key changed is matched across the two lists by its registration,
/// whatever its internal id in the new list.
// Core: governance/governance.cpp:1289-1339, :1302-1320 (dashpay/dash#8100)
#[test]
fn remove_invalid_votes_matches_masternodes_across_internal_ids() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (proposal, vote) = fx
        .objects
        .iter()
        .find_map(|(obj, votes)| {
            let mut probe = Manager::new();
            probe.process_object(obj, &fx.list, now(&fx), true, &p, &lookup);
            votes
                .iter()
                .find(|v| {
                    v.signal().to_base() == vote::SIGNAL_FUNDING as u32
                        && probe.process_vote(v, &fx.list, now(&fx), &p).result == Ok(true)
                })
                .map(|v| (obj, v))
        })
        .expect("accepted funding vote");
    let target = fx.list.get_by_collateral(&vote.masternode_outpoint()).expect("masternode");
    let unused_id = fx.list.iter().map(|dmn| dmn.internal_id).max().expect("masternodes") + 1;
    let mut cold = (*target.cold).clone();
    cold.key_id_voting = KeyId::from([0xfd; 20]);
    let mut moved = (**target).clone();
    moved.internal_id = unused_id;
    moved.cold = Arc::new(testkit::fresh(cold));
    let mut changed = fx.list.clone();
    changed.remove(&target.pro_tx_hash).expect("remove");
    changed.try_add(Arc::new(moved), false).expect("add");
    assert!(changed.get_by_internal_id(target.internal_id).is_none());

    let at = GovClock::new(now(&fx), now(&fx));
    let mut m = Manager::new();
    m.process_object(proposal, &fx.list, at.now, true, &p, &lookup);
    assert_eq!(m.process_vote(vote, &fx.list, at.now, &p).result, Ok(true));
    m.remove_invalid_votes(&fx.list, &at, &p, true);
    assert!(m.take_log().is_empty());
    let effects = m.remove_invalid_votes(&changed, &at, &p, true);
    assert_eq!(effects.forget_requests, vec![vote::hash(vote)]);
    let masternode = vote.masternode_outpoint();
    // Core: governance/object.cpp:529-533 v24.0.7
    assert_eq!(
        m.take_log(),
        [format!(
            "CGovernanceObject::RemoveInvalidVotes -- Removed 1 invalid votes for {} from MN COutPoint({}, {}):\n  {}",
            hash_hex(&object::hash(proposal)),
            hash_hex(&object::txid_bytes(&masternode.txid())),
            masternode.index(),
            hash_hex(&vote::hash(vote))
        )]
    );
    assert!(!m.accepted_vote(&vote::hash(vote)));
}

/// The votes of masternodes that left the list are removed, and logged, by internal id.
// Core: governance/governance.cpp:1316-1335; evo/deterministicmns.h:649 v24.0.7
#[test]
fn votes_of_removed_masternodes_go_in_the_order_of_their_internal_ids() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (proposal, votes) = voted_proposal(&fx);
    let mut by_hash = fx.list.clone();
    let first_id = fx.list.iter().map(|dmn| dmn.internal_id).max().expect("masternodes") + 1;
    let mut want = Vec::new();
    for (id, dmn) in (first_id..first_id + fx.list.iter().count() as u64).rev().zip(fx.list.iter())
    {
        let mut moved = (**dmn).clone();
        moved.internal_id = id;
        by_hash.remove(&dmn.pro_tx_hash).expect("remove");
        by_hash.try_add(Arc::new(moved), false).expect("add");
        want.insert(0, dmn.collateral);
    }

    let at = GovClock::new(now(&fx), now(&fx));
    let mut m = Manager::new();
    m.process_object(proposal, &by_hash, at.now, true, &p, &lookup);
    let mut voters = Vec::new();
    for vote in votes {
        if m.process_vote(vote, &by_hash, at.now, &p).result == Ok(true) {
            voters.push(vote.masternode_outpoint());
        }
    }
    want.retain(|op| voters.contains(op));
    assert!(want.len() > 1, "{} voters", want.len());
    m.remove_invalid_votes(&by_hash, &at, &p, true);
    assert!(m.take_log().is_empty());
    let none = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    m.remove_invalid_votes(&none, &at, &p, true);
    let lines = m.take_log();
    assert_eq!(lines.len(), want.len());
    for (line, op) in lines.iter().zip(&want) {
        let masternode =
            format!("MN COutPoint({}, {}):", hash_hex(&object::txid_bytes(&op.txid())), op.index());
        assert!(line.contains(&masternode), "{line}");
    }
}

#[test]
fn dip0003_enforcement_gates_tip_vote_cleanup() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (proposal, proposal_votes) = fx
        .objects
        .iter()
        .find_map(|(obj, votes)| {
            let mut probe = Manager::new();
            probe.process_object(obj, &fx.list, now(&fx), true, &p, &lookup);
            votes
                .iter()
                .find(|v| {
                    v.signal().to_base() == vote::SIGNAL_FUNDING as u32
                        && probe.process_vote(v, &fx.list, now(&fx), &p).result == Ok(true)
                })
                .map(|v| (obj, v))
        })
        .expect("accepted voting vote");
    let voting_target =
        fx.list.get_by_collateral(&proposal_votes.masternode_outpoint()).expect("voting mn");
    let old_voting_key = voting_target.cold.key_id_voting;
    let mut changed_list = fx.list.clone();
    let mut cold = (*voting_target.cold).clone();
    cold.key_id_voting = KeyId::from([0xfd; 20]);
    changed_list
        .update(&voting_target.pro_tx_hash, voting_target.hot, Arc::new(testkit::fresh(cold)))
        .expect("voting update");

    let mut m = Manager::new();
    let hash = object::hash(proposal);
    m.process_object(proposal, &fx.list, now(&fx), true, &p, &lookup);
    assert_eq!(m.process_vote(proposal_votes, &fx.list, now(&fx), &p).result, Ok(true));
    m.remove_invalid_votes(
        &fx.list,
        &dash_governance::manager::GovClock::new(now(&fx), now(&fx)),
        &p,
        true,
    );
    let enforcement = i32::try_from(p.chain().consensus.dip0003_enforcement.0.to_u32())
        .expect("fixture enforcement height");
    let below = enforcement.checked_sub(1).expect("positive enforcement height");
    assert!(!p.dip0003_enforced(-1));
    assert!(!p.dip0003_enforced(below));
    assert!(p.dip0003_enforced(enforcement));

    m.updated_block_tip(
        below,
        &changed_list,
        &dash_governance::manager::GovClock::new(now(&fx), now(&fx)),
        true,
        &p,
        &lookup,
    );
    assert!(m.object(&hash).expect("object").file.has(&vote::hash(proposal_votes)));
    assert_eq!(
        m.last_mn_list
            .as_ref()
            .and_then(|list| list.get_by_collateral(&proposal_votes.masternode_outpoint()))
            .expect("last list entry")
            .cold
            .key_id_voting,
        old_voting_key
    );

    let effects = m.updated_block_tip(
        enforcement,
        &changed_list,
        &dash_governance::manager::GovClock::new(now(&fx), now(&fx)),
        true,
        &p,
        &lookup,
    );
    assert_eq!(effects.forget_requests, vec![vote::hash(proposal_votes)]);
    assert!(!m.object(&hash).expect("object").file.has(&vote::hash(proposal_votes)));
}

// Core: cachemultimap.h:199-203
#[test]
fn state_round_trip_rebuilds_triggers_and_orphans() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let (trigger, trigger_votes) = fx
        .objects
        .iter()
        .find(|(object, votes)| object::object_type(object) == TRIGGER && !votes.is_empty())
        .expect("trigger");
    let mut m = Manager::new();
    m.process_vote(&votes[0], &fx.list, now(&fx), &p);
    m.process_vote(&votes[1], &fx.list, now(&fx), &p);
    m.process_object(trigger, &fx.list, trigger.time(), true, &p, &lookup);
    assert_eq!(m.process_vote(&trigger_votes[0], &fx.list, trigger.time(), &p).result, Ok(true));
    let accepted = vote::hash(&trigger_votes[0]);
    let state = m.export_state();
    let mut restored = Manager::new();
    restored.import_state(state.clone());
    assert_eq!(restored.orphan_count(), 2);
    assert_eq!(restored.orphans(&object::hash(obj)).len(), 2);
    assert!(restored.object(&object::hash(trigger)).is_some());
    assert!(!restored.accepted_vote(&accepted));
    let before = m.superblocks().iter().count();
    assert_eq!(restored.superblocks().iter().count(), 0);
    let tip = Superblock::parse(trigger, &p).expect("trigger").height;
    restored.load_cache(state, tip, &fx.list, &GovClock::default(), false, &p);
    assert_eq!(restored.orphan_count(), 2);
    assert!(restored.accepted_vote(&accepted));
    assert_eq!(restored.superblocks().iter().count(), before);
}

#[test]
fn out_of_range_clocks_and_heights_do_not_panic() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let mut m = Manager::new();
    let clock = dash_governance::manager::GovClock::new(i64::MAX, i64::MIN);
    assert!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).result.is_err());
    assert!(m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup).held);
    m.updated_block_tip(i32::MAX, &fx.list, &clock, true, &p, &lookup);
    m.updated_block_tip(i32::MIN, &fx.list, &clock, true, &p, &lookup);
}

#[test]
fn object_state_starts_without_local_validity() {
    let state = dash_governance::tally::ObjectState::new(PROPOSAL, [7; 32]);
    assert!(!state.cached_local_validity());
}

fn parent_of(i: u32) -> [u8; 32] {
    let mut parent = [0; 32];
    parent[..4].copy_from_slice(&i.to_be_bytes());
    parent
}

#[test]
fn orphan_cache_scales_to_200k_parents() {
    const COUNT: u32 = 200_000;
    let fx = fixture();
    let (_, votes) = voted_proposal(&fx);
    let started = std::time::Instant::now();
    let mut m = Manager::new();
    for i in 0..COUNT {
        let expiry = if i % 2 == 0 {
            0
        } else {
            i64::MAX
        };
        m.orphans.insert(parent_of(i), votes[0].clone(), expiry);
    }
    assert_eq!(m.orphan_count(), COUNT as usize);
    assert_eq!(m.cleanup_orphans(1).len(), (COUNT / 2) as usize);
    for i in (1..COUNT).step_by(2) {
        m.remove_orphan_parent(&parent_of(i));
    }
    assert_eq!(m.orphan_count(), 0);
    assert!(m.orphan_parents().next().is_none());
    eprintln!("orphan_cache_scales_to_200k_parents: {:?}", started.elapsed());
}

// Core: cachemultimap.h:199-203, 206-229
#[test]
fn restored_orphans_keep_insertion_order_for_eviction() {
    let fx = fixture();
    let (_, votes) = voted_proposal(&fx);
    let mut m = Manager::new();
    m.set_orphan_capacity_for_test(3);
    // Insertion order differs from hash order: the oldest is neither the smallest nor the
    // largest parent.
    let (oldest, largest, smallest) = ([2; 32], [3; 32], [1; 32]);
    for parent in [oldest, largest, smallest] {
        m.orphans.insert(parent, votes[0].clone(), i64::MAX);
    }
    let state = m.export_state();
    assert_eq!(
        state.orphans.iter().map(|(parent, _)| *parent).collect::<Vec<_>>(),
        vec![smallest, largest, oldest]
    );
    m.import_state(state);
    assert_eq!(m.orphans.max_size(), 3);
    m.orphans.insert([9; 32], votes[0].clone(), i64::MAX);
    assert!(m.orphans(&oldest).is_empty());
    assert_eq!(m.orphans(&largest).len(), 1);
    assert_eq!(m.orphans(&smallest).len(), 1);
    assert_eq!(m.orphans(&[9; 32]).len(), 1);
    assert_eq!(m.orphan_count(), 3);
}

#[test]
fn legacy_process_object_uses_list_height_for_trigger_expiry() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::from_fixture(&fx);
    let trigger = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let sb = Superblock::parse(trigger, &p).expect("trigger");
    let expired_height = checked_height(checked_height(sb.height, p.superblock_cycle()), 1);
    let clock = GovClock::new(trigger.time(), trigger.time());
    // Core: governance/governance.cpp:280-292
    let at = |cached: i32, list_height: i32, legacy: bool| {
        let mut m = Manager::new();
        m.updated_block_tip(cached, &fx.list, &clock, true, &p, &lookup);
        assert_eq!(m.cached_height(), cached);
        let list = fx.list.clone().with_height(list_height);
        let out = if legacy {
            m.process_object(trigger, &list, trigger.time(), true, &p, &lookup)
        } else {
            m.process_object_at(trigger, &list, &clock, true, &p, &lookup)
        };
        assert!(out.ok && !out.postponed);
        let stored = m.object(&out.hash);
        if out.held {
            assert!(stored.is_some_and(|state| !state.cached_delete));
            false
        } else {
            assert!(stored.is_none());
            true
        }
    };
    // The legacy path decides expiry from `list.height()`, the runtime path from the cached tip.
    assert!(at(sb.height, expired_height, true));
    assert!(!at(sb.height, expired_height, false));
    assert!(!at(expired_height, sb.height, true));
    assert!(at(expired_height, sb.height, false));
}

/// `LoadCache` adds the stored triggers at the active chain's height: a trigger is kept at its
/// own superblock height, and once that height is past its expiry it is left out of the set and
/// marked for deletion at wall time; the cached height is the tip's after the load.
// Core: governance/governance.cpp:135-147 (dashpay/dash#8097), :1127-1130;
// governance/superblock.cpp:496-502
#[test]
fn load_cache_adds_triggers_at_the_tip_height() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::from_fixture(&fx);
    let trigger = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let hash = object::hash(trigger);
    let sb = Superblock::parse(trigger, &p).expect("trigger");
    let expired_height = checked_height(checked_height(sb.height, p.superblock_cycle()), 1);
    let clock = GovClock::new(trigger.time(), trigger.time());
    let mut m = Manager::new();
    m.updated_block_tip(sb.height, &fx.list, &clock, true, &p, &lookup);
    let out = m.process_object_at(trigger, &fx.list, &clock, true, &p, &lookup);
    assert!(out.held && !m.object(&hash).expect("held").cached_delete);
    let load = GovClock::new(checked_time(clock.now, 50), checked_time(clock.adjusted, 90));
    for (tip, deleted) in [(sb.height, false), (expired_height, true)] {
        let mut restored = Manager::new();
        let effects = restored.load_cache(m.export_state(), tip, &fx.list, &load, false, &p);
        assert!(effects.relay_objects.is_empty() && effects.forget_requests.is_empty());
        assert_eq!(restored.cached_height(), tip);
        assert_eq!(restored.superblocks().get(&hash).is_some(), !deleted, "tip {tip}");
        let state = restored.object(&hash).expect("loaded");
        assert_eq!(state.cached_delete, deleted, "tip {tip}");
        let deletion_time = if deleted {
            load.now
        } else {
            0
        };
        assert_eq!(state.deletion_time, deletion_time, "tip {tip}");
        assert_eq!(restored.trigger_view().cached_height, tip);
    }
}

#[test]
fn init_on_load_marks_refused_triggers_for_deletion_at_wall_time() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let list = trigger_list(&fx, base);
    let mut m = Manager::new();
    let refused = signed_trigger(base, b"{}".to_vec(), base.time());
    let refused_hash = object::hash(&refused);
    let clock = GovClock::new(base.time(), base.time());
    assert_eq!(
        m.add_local_object_at(&refused, &list, &clock, true, &p, &lookup).0,
        LocalAdd::Refused
    );
    let state = m.object(&refused_hash).expect("stored");
    assert!(state.cached_delete && !state.expired);
    let kept_hash = m.process_object(base, &fx.list, base.time(), true, &p, &lookup).hash;
    let mut state = m.export_state();
    let stored = &mut state.objects.get_mut(&refused_hash).expect("stored").1;
    assert!(stored.cached_delete);
    stored.cached_delete = false;
    stored.deletion_time = 0;
    let mut restored = Manager::new();
    let load = GovClock::new(checked_time(base.time(), 50), checked_time(base.time(), 90));
    let tip = Superblock::parse(base, &p).expect("trigger").height;
    restored.load_cache(state, tip, &fx.list, &load, false, &p);
    assert_eq!(restored.cached_height(), tip);
    let state = restored.object(&refused_hash).expect("refused state");
    assert!(state.cached_delete);
    assert_eq!(state.deletion_time, load.now);
    assert!(restored.superblocks().get(&refused_hash).is_none());
    assert!(restored.superblocks().get(&kept_hash).is_some());
}

/// A manager at the fixture trigger's tip, plus the trigger and its tip height.
fn trigger_relay_setup(fx: &Fixture) -> (Manager, GovObject) {
    let p = params();
    let lookup = Collaterals::new(fx, 6);
    let trigger = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger")
        .clone();
    let sb = Superblock::parse(&trigger, &p).expect("superblock");
    let mut m = Manager::new();
    m.updated_block_tip(sb.height, &fx.list, &GovClock::default(), true, &p, &lookup);
    (m, trigger)
}

fn postponed_relays(m: &mut Manager, fx: &Fixture, adjusted: i64, synced: bool) -> Vec<[u8; 32]> {
    let p = params();
    let lookup = Collaterals::new(fx, 6);
    let clock = GovClock::new(adjusted, adjusted);
    m.check_postponed_objects_at(&fx.list, &clock, synced, &p, &lookup);
    m.take_relay_queue().objects
}

#[test]
fn near_future_trigger_is_reannounced_once_after_aging() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (mut m, trigger) = trigger_relay_setup(&fx);
    let t = trigger.time();
    // Created 30 s inside the last minute before the future limit, by the wall clock.
    let arrival = GovClock::new(checked_time(t, -3570), checked_time(t, -3570));
    let out = m.process_object_at(&trigger, &fx.list, &arrival, true, &p, &lookup);
    assert!(out.held && !m.object(&out.hash).expect("held").cached_delete);
    assert_eq!(m.additional_relay.iter().copied().collect::<Vec<_>>(), vec![out.hash]);
    assert_eq!(m.take_relay_queue().objects, vec![out.hash]);
    // Unsynced managers return before the additional-relay pass.
    assert!(postponed_relays(&mut m, &fx, checked_time(t, -3540), false).is_empty());
    assert!(m.additional_relay.contains(&out.hash));
    // Still inside the propagation margin: kept, not relayed.
    assert!(postponed_relays(&mut m, &fx, checked_time(t, -3541), true).is_empty());
    assert!(m.additional_relay.contains(&out.hash));
    assert_eq!(postponed_relays(&mut m, &fx, checked_time(t, -3540), true), vec![out.hash]);
    assert!(m.additional_relay.is_empty());
    assert!(postponed_relays(&mut m, &fx, checked_time(t, -3540), true).is_empty());

    // A trigger arriving 60 s before the limit is not scheduled.
    let (mut edge, _) = trigger_relay_setup(&fx);
    let at_edge = GovClock::new(checked_time(t, -3540), checked_time(t, -3540));
    edge.process_object_at(&trigger, &fx.list, &at_edge, true, &p, &lookup);
    assert!(edge.additional_relay.is_empty());
}

#[test]
fn trigger_relay_schedules_by_wall_time_and_releases_by_adjusted_time() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);

    // Wall clock inside the margin, adjusted clock outside it: scheduled.
    let (mut wall, trigger) = trigger_relay_setup(&fx);
    let ts = trigger.time();
    let by_wall = GovClock::new(checked_time(ts, -3570), ts);
    let hash = wall.process_object_at(&trigger, &fx.list, &by_wall, true, &p, &lookup).hash;
    assert_eq!(wall.additional_relay.iter().copied().collect::<Vec<_>>(), vec![hash]);
    wall.take_relay_queue();

    // Wall clock outside the margin, adjusted clock inside it: not scheduled.
    let (mut adjusted, _) = trigger_relay_setup(&fx);
    let by_adjusted = GovClock::new(ts, checked_time(ts, -3570));
    adjusted.process_object_at(&trigger, &fx.list, &by_adjusted, true, &p, &lookup);
    assert!(adjusted.additional_relay.is_empty());

    // Release: a ready wall clock with a not-ready adjusted clock keeps the entry.
    let not_ready = GovClock::new(checked_time(ts, -3540), checked_time(ts, -3541));
    wall.check_postponed_objects_at(&fx.list, &not_ready, true, &p, &lookup);
    assert!(wall.take_relay_queue().objects.is_empty());
    assert!(wall.additional_relay.contains(&hash));
    // A not-ready wall clock with a ready adjusted clock relays it.
    let ready = GovClock::new(checked_time(ts, -3570), checked_time(ts, -3540));
    wall.check_postponed_objects_at(&fx.list, &ready, true, &p, &lookup);
    assert_eq!(wall.take_relay_queue().objects, vec![hash]);
    assert!(wall.additional_relay.is_empty());
}

#[test]
fn scheduled_trigger_outside_the_window_is_dropped_without_relay() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (mut m, trigger) = trigger_relay_setup(&fx);
    let t = trigger.time();
    let arrival = GovClock::new(checked_time(t, -3570), checked_time(t, -3570));
    let hash = m.process_object_at(&trigger, &fx.list, &arrival, true, &p, &lookup).hash;
    m.take_relay_queue();
    let cycle = i64::from(p.superblock_cycle()) * p.target_spacing();
    let old = checked_time(t, cycle.checked_mul(2).expect("cycle") + 1);
    assert!(postponed_relays(&mut m, &fx, old, true).is_empty());
    assert!(m.additional_relay.is_empty());
    assert!(m.object(&hash).is_some());

    // Both window edges are inclusive.
    let (mut oldest, _) = trigger_relay_setup(&fx);
    oldest.process_object_at(&trigger, &fx.list, &arrival, true, &p, &lookup);
    oldest.take_relay_queue();
    let at_past_edge = checked_time(t, cycle.checked_mul(2).expect("cycle"));
    assert_eq!(postponed_relays(&mut oldest, &fx, at_past_edge, true), vec![hash]);

    let (mut ahead, _) = trigger_relay_setup(&fx);
    ahead.process_object_at(&trigger, &fx.list, &arrival, true, &p, &lookup);
    ahead.take_relay_queue();
    assert!(postponed_relays(&mut ahead, &fx, checked_time(t, -3600), true).is_empty());
    assert!(ahead.additional_relay.contains(&hash));
    assert!(postponed_relays(&mut ahead, &fx, checked_time(t, -3601), true).is_empty());
    assert!(ahead.additional_relay.is_empty());
}

#[test]
fn only_kept_triggers_are_scheduled_for_relay() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (proposal, _) = voted_proposal(&fx);
    let mut m = Manager::new();
    let early = checked_time(proposal.time(), -3570);
    let out =
        m.process_object_at(proposal, &fx.list, &GovClock::new(early, early), true, &p, &lookup);
    assert!(out.held);
    assert!(m.additional_relay.is_empty());

    let (base, trigger_list_for) = {
        let (_, trigger) = trigger_relay_setup(&fx);
        let list = trigger_list(&fx, &trigger);
        (trigger, list)
    };
    let refused = signed_trigger(&base, b"{}".to_vec(), base.time());
    let arrival = GovClock::new(checked_time(base.time(), -3570), checked_time(base.time(), -3570));
    let (mut triggers, _) = trigger_relay_setup(&fx);
    // Core: governance/governance.cpp:280-286
    let out = triggers.process_object_at(&refused, &trigger_list_for, &arrival, true, &p, &lookup);
    assert!(!out.ok && !out.held && !out.postponed && triggers.object(&out.hash).is_none());
    assert!(triggers.additional_relay.is_empty());
}

#[test]
fn erased_scheduled_trigger_is_dropped_and_set_is_not_stored() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (mut m, trigger) = trigger_relay_setup(&fx);
    let t = trigger.time();
    let arrival = GovClock::new(checked_time(t, -3570), checked_time(t, -3570));
    let hash = m.process_object_at(&trigger, &fx.list, &arrival, true, &p, &lookup).hash;
    m.take_relay_queue();
    assert!(m.additional_relay.contains(&hash));

    let mut restored = Manager::new();
    restored.import_state(m.export_state());
    assert!(restored.additional_relay.is_empty());
    let mut reloaded = m.clone();
    reloaded.import_state(m.export_state());
    assert!(reloaded.additional_relay.is_empty());

    m.erase_object(hash, arrival.now, &p);
    assert!(m.object(&hash).is_none());
    assert!(m.additional_relay.contains(&hash));
    assert!(postponed_relays(&mut m, &fx, checked_time(t, -3540), true).is_empty());
    assert!(m.additional_relay.is_empty());
}

fn synthetic_list(fx: &Fixture, regular: u8, evo: u8) -> MnList {
    let mut list = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    for n in 1..=regular {
        list.insert_for_tests(testkit::dmn(n, MnType::Regular));
    }
    for n in regular + 1..=regular + evo {
        list.insert_for_tests(testkit::dmn(n, MnType::Evo));
    }
    list
}

fn hash_with(first: u8, last: u8) -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash[0] = first;
    hash[31] = last;
    hash
}

/// Hold `obj` under `hash` with FUNDING votes from masternodes `yes` and `no` of `list`.
fn hold_voted(
    m: &mut Manager,
    hash: [u8; 32],
    obj: &GovObject,
    list: &MnList,
    yes: &[u8],
    no: &[u8],
) {
    let mut state = ObjectState::new(object::object_type(obj), hash);
    for (voters, outcome) in [(yes, vote::OUTCOME_YES), (no, vote::OUTCOME_NO)] {
        for n in voters {
            let dmn = list.iter().find(|d| d.pro_tx_hash == testkit::pro_tx(*n)).expect("voter");
            state.current.entry(outpoint_key(&dmn.collateral)).or_default().insert(
                vote::SIGNAL_FUNDING,
                VoteInstance {
                    outcome,
                    last_update: 0,
                    creation_time: 0,
                },
            );
        }
    }
    m.objects.insert(hash, state);
    m.object_data.insert(hash, obj.clone());
}

fn with_data(base: &GovObject, data: &[u8]) -> GovObject {
    GovObject::new(
        base.hash_parent(),
        base.revision(),
        base.time(),
        base.collateral_hash(),
        data.to_vec(),
        base.object_type(),
        base.masternode_outpoint(),
        base.sig().clone(),
    )
}

fn approved_hashes(m: &Manager, list: &MnList) -> Vec<[u8; 32]> {
    m.approved_proposals(list, &params()).iter().map(|a| a.hash).collect()
}

#[test]
fn approved_proposals_threshold_uses_evonode_weights_and_skips_non_proposals() {
    let fx = fixture();
    let p = params();
    let (proposal, _) = voted_proposal(&fx);
    let trigger = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    // 6 regular + 11 evonodes: weight 50, so 5 yes are needed (17 by count would need 1).
    let list = synthetic_list(&fx, 6, 11);
    assert_eq!(list.counts().valid_weighted, 50);
    assert!(p.min_quorum() < 5);
    let mut m = Manager::new();
    hold_voted(&mut m, hash_with(1, 0), &with_data(proposal, b"one evonode"), &list, &[7], &[]);
    hold_voted(&mut m, hash_with(2, 0), &with_data(proposal, b"evo+regular"), &list, &[7, 1], &[]);
    hold_voted(&mut m, hash_with(3, 0), &with_data(proposal, b"net four"), &list, &[7, 1], &[2]);
    hold_voted(&mut m, hash_with(4, 0), trigger, &list, &[7, 8], &[]);
    hold_voted(&mut m, hash_with(5, 0), &with_data(proposal, b"deleted"), &list, &[7, 8], &[]);
    let deleted = m.objects.get_mut(&hash_with(5, 0)).expect("held");
    deleted.cached_delete = true;
    deleted.expired = true;
    let approved = m.approved_proposals(&list, &p);
    let got: Vec<_> = approved.iter().map(|a| (a.hash, a.data)).collect();
    assert_eq!(
        got,
        vec![(hash_with(5, 0), &b"deleted"[..]), (hash_with(2, 0), &b"evo+regular"[..])]
    );

    // A small list: weight / 10 is 0, so nGovernanceMinQuorum decides.
    let small = synthetic_list(&fx, 2, 0);
    let quorum = u8::try_from(p.min_quorum()).expect("a small quorum");
    assert!((1..=2).contains(&quorum));
    let mut m = Manager::new();
    let at_quorum: Vec<u8> = (1..=quorum).collect();
    let below: Vec<u8> = (1..quorum).collect();
    hold_voted(&mut m, hash_with(1, 0), proposal, &small, &at_quorum, &[]);
    hold_voted(&mut m, hash_with(2, 0), proposal, &small, &below, &[]);
    assert_eq!(approved_hashes(&m, &small), vec![hash_with(1, 0)]);
}

#[test]
fn approved_proposals_order_by_yes_then_arith_hash_descending() {
    let fx = fixture();
    let (proposal, _) = voted_proposal(&fx);
    let list = synthetic_list(&fx, 3, 0);
    let mut m = Manager::new();
    // Map (memcmp) order is a, b, c, top; UintToArith256 order is c < top < a < b.
    let (a, b, c, top) = (hash_with(1, 1), hash_with(2, 2), hash_with(3, 0), hash_with(4, 0));
    for hash in [a, b, c] {
        hold_voted(&mut m, hash, proposal, &list, &[1], &[]);
    }
    hold_voted(&mut m, top, proposal, &list, &[1, 2], &[]);
    assert_eq!(approved_hashes(&m, &list), vec![top, b, a, c]);
}

#[test]
fn find_by_data_hash_returns_first_in_memcmp_order_including_deleted() {
    let fx = fixture();
    let (proposal, _) = voted_proposal(&fx);
    let first = with_data(proposal, b"same");
    let second = GovObject::new(
        first.hash_parent(),
        first.revision(),
        checked_time(first.time(), 1),
        first.collateral_hash(),
        first.data().clone(),
        first.object_type(),
        first.masternode_outpoint(),
        first.sig().clone(),
    );
    let other = with_data(proposal, b"other");
    let list = synthetic_list(&fx, 1, 0);
    let mut m = Manager::new();
    // The first in memcmp order is neither first nor last in UintToArith256 order, and it is
    // marked for deletion.
    let (deleted, kept, third) = (hash_with(1, 5), hash_with(2, 9), hash_with(3, 1));
    hold_voted(&mut m, kept, &second, &list, &[], &[]);
    hold_voted(&mut m, third, &second, &list, &[], &[]);
    hold_voted(&mut m, deleted, &first, &list, &[], &[]);
    hold_voted(&mut m, hash_with(0, 0), &other, &list, &[], &[]);
    m.objects.get_mut(&deleted).expect("held").mark_for_deletion(1);
    let found = m.find_by_data_hash(&object::data_hash(&first)).expect("found");
    assert_eq!(found.time(), first.time());
    assert_eq!(
        m.find_by_data_hash(&object::data_hash(&other)).map(GovObject::time),
        Some(other.time())
    );
    assert!(m.find_by_data_hash(&[0; 32]).is_none());
}

/// A voted fixture trigger, its first vote and a manager whose cached height is the trigger's.
fn local_setup(fx: &Fixture) -> (Manager, GovObject, GovVote) {
    let p = params();
    let (trigger, votes) = fx
        .objects
        .iter()
        .find(|(o, votes)| object::object_type(o) == TRIGGER && !votes.is_empty())
        .expect("a voted trigger");
    let sb = Superblock::parse(trigger, &p).expect("superblock");
    let mut m = Manager::new();
    let lookup = Collaterals::new(fx, 6);
    m.updated_block_tip(sb.height, &fx.list, &GovClock::default(), true, &p, &lookup);
    m.take_relay_queue();
    (m, trigger.clone(), votes[0].clone())
}

struct NoLookup;

impl CollateralLookup for NoLookup {
    fn find_collateral(&self, _: &[u8; 32]) -> Option<FoundCollateral<'_>> {
        panic!("a trigger has no collateral to look up")
    }
}

fn voter_pro_tx(list: &MnList, vote: &GovVote) -> [u8; 32] {
    *list.get_by_collateral(&vote.masternode_outpoint()).expect("voter").pro_tx_hash.as_bytes()
}

#[test]
fn local_add_relays_only_when_synced_and_bumps_sync() {
    let fx = fixture();
    let p = params();
    let clock = GovClock::new(now(&fx), now(&fx));
    for synced in [true, false] {
        let (mut m, trigger, _) = local_setup(&fx);
        let hash = object::hash(&trigger);
        let generation = m.generation;
        let (added, effects) =
            m.add_local_object_at(&trigger, &fx.list, &clock, synced, &p, &NoLookup);
        assert_eq!(added, LocalAdd::Added);
        let relayed = if synced {
            vec![hash]
        } else {
            vec![]
        };
        assert_eq!(effects.relay_objects, relayed);
        assert!(effects.relay_votes.is_empty() && effects.meta.is_empty());
        assert_eq!(effects.sync_bumps, vec!["CGovernanceManager::AddGovernanceObject"]);
        assert_eq!(m.take_notifications(), [object_note(&trigger)]);
        assert!(m.take_relay_queue().objects.is_empty());
        assert!(m.superblocks().get(&hash).is_some());
        assert!(!m.object(&hash).expect("held").cached_delete);
        assert_eq!(m.generation, generation.wrapping_add(1));
        assert_eq!(m.find_by_data_hash(&object::data_hash(&trigger)), Some(&trigger));
    }
}

#[test]
fn local_add_validity_and_duplicate_return_before_the_rate_update() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (mut m, trigger, _) = local_setup(&fx);
    let key = outpoint_key(&trigger.masternode_outpoint());
    let empty = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    let (invalid, effects) = m.add_local_object_at(&trigger, &empty, &clock, true, &p, &lookup);
    assert!(matches!(invalid, LocalAdd::Invalid(e) if e.starts_with("Failed to find Masternode")));
    assert_eq!(effects, Effects::default());
    assert!(m.objects().is_empty() && m.last_object_record(&key).is_none());

    m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    let generation = m.generation;
    let (dup, effects) = m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(dup, LocalAdd::Duplicate);
    assert_eq!(effects, Effects::default());
    assert_eq!(m.last_object_record(&key).expect("record").buffer.count(), 1);
    assert_eq!(m.generation, generation);
    assert!(m.take_relay_queue().objects.is_empty());
}

#[test]
fn local_add_refused_trigger_is_not_counted_or_relayed() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (mut m, base, _) = local_setup(&fx);
    let list = trigger_list(&fx, &base);
    let clock = GovClock::new(checked_time(now(&fx), 5), now(&fx));
    // Inside the additional-relay window, so a schedule before AddTrigger would show.
    let refused = signed_trigger(&base, b"{}".to_vec(), checked_time(clock.now, 3541));
    let hash = object::hash(&refused);
    let key = outpoint_key(&refused.masternode_outpoint());
    let unsigned = GovVote::new(
        refused.masternode_outpoint(),
        TxHash::from_lendian(hash),
        VoteOutcome::new(vote::OUTCOME_YES as u32),
        VoteSignal::new(vote::SIGNAL_FUNDING as u32),
        base.time(),
        Vec::new(),
    );
    let key42 = BlsSecretKey::<BlsScIetf>::from_ikm(&[42; 32]).expect("fixed key");
    let pending = GovVote::new(
        unsigned.masternode_outpoint(),
        unsigned.parent_hash(),
        unsigned.outcome(),
        unsigned.signal(),
        unsigned.time(),
        key42.sign_with(&vote::signature_hash(&unsigned), BlsSigId::Basic).to_bytes().to_vec(),
    );
    assert_eq!(m.process_vote_at(&pending, &list, &clock, &p).to_request, Some(hash));
    let generation = m.generation;
    let (out, effects) = m.add_local_object_at(&refused, &list, &clock, true, &p, &lookup);
    assert_eq!(out, LocalAdd::Refused);
    assert_eq!(effects, Effects::default());
    assert!(m.take_notifications().is_empty());
    assert_eq!(m.orphans(&hash).len(), 1);
    assert!(m.object(&hash).expect("held").file.is_empty());
    let state = m.object(&hash).expect("held");
    assert!(state.cached_delete && state.deletion_time == clock.now);
    assert!(m.superblocks().get(&hash).is_none());
    // Core: governance/governance.cpp:468-477
    assert!(m.last_object_record(&key).is_none());
    assert!(m.take_relay_queue().objects.is_empty());
    assert_eq!(m.generation, generation.wrapping_add(1));
    assert!(m.additional_relay.is_empty());
    let (dup, _) = m.add_local_object_at(&refused, &list, &clock, true, &p, &lookup);
    assert_eq!(dup, LocalAdd::Duplicate);

    // An expired trigger is refused and left out of the set.
    // Core: governance/superblock.cpp:496-502
    let (_, trigger, _) = local_setup(&fx);
    let sb = Superblock::parse(&trigger, &p).expect("superblock");
    let past = checked_height(checked_height(sb.height, p.superblock_cycle()), 1);
    let mut late = Manager::new();
    late.updated_block_tip(past, &fx.list, &GovClock::default(), true, &p, &lookup);
    late.take_relay_queue();
    let generation = late.generation;
    let (out, effects) = late.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(out, LocalAdd::Refused);
    assert_eq!(effects, Effects::default());
    let hash = object::hash(&trigger);
    assert!(late.object(&hash).expect("held").cached_delete);
    assert!(late.superblocks().get(&hash).is_none());
    assert!(late.last_object_record(&outpoint_key(&trigger.masternode_outpoint())).is_none());
    assert!(late.take_relay_queue().objects.is_empty());
    assert_eq!(late.generation, generation.wrapping_add(1));
}

// Core: governance/governance.cpp:280-286
#[test]
fn network_refused_trigger_leaves_the_generation_unchanged() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (mut m, base) = trigger_relay_setup(&fx);
    m.take_relay_queue();
    let list = trigger_list(&fx, &base);
    let refused = signed_trigger(&base, b"{}".to_vec(), base.time());
    let clock = GovClock::new(base.time(), base.time());
    let generation = m.generation;
    let out = m.process_object_at(&refused, &list, &clock, true, &p, &lookup);
    assert!(!out.ok && !out.held && !out.postponed);
    assert!(m.object(&out.hash).is_none());
    assert!(m.take_relay_queue().objects.is_empty());
    assert_eq!(m.generation, generation);
}

#[test]
fn local_add_replays_the_orphan_vote() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    for synced in [true, false] {
        let (mut m, trigger, vote) = local_setup(&fx);
        let hash = object::hash(&trigger);
        let orphan = m.process_vote_at(&vote, &fx.list, &clock, &p);
        assert_eq!(orphan.to_request, Some(hash));
        let (added, effects) =
            m.add_local_object_at(&trigger, &fx.list, &clock, synced, &p, &lookup);
        assert_eq!(added, LocalAdd::Added);
        assert!(m.orphans(&hash).is_empty());
        assert!(m.object(&hash).expect("held").file.has(&vote::hash(&vote)));
        let (objects, votes) = if synced {
            (vec![hash], vec![vote::hash(&vote)])
        } else {
            (vec![], vec![])
        };
        // The object goes out first: `relay_objects` is announced before `relay_votes`.
        assert_eq!((effects.relay_objects, effects.relay_votes), (objects, votes));
        assert_eq!(
            effects.meta,
            vec![MetaOp::AddGovernanceVote {
                pro_tx_hash: voter_pro_tx(&fx.list, &vote),
                object: hash,
            }]
        );
        assert!(m.take_relay_queue().votes.is_empty());
    }

    // Core: governance/governance.cpp:412. An orphan whose expiry equals the local time
    // is not expired (`expiration < now`) and is replayed.
    let (mut m, trigger, vote) = local_setup(&fx);
    let hash = object::hash(&trigger);
    m.process_vote_at(&vote, &fx.list, &clock, &p);
    assert_eq!(m.orphans(&hash)[0].1, checked_time(clock.now, ORPHAN_EXPIRATION));
    let edge = GovClock::new(checked_time(clock.now, ORPHAN_EXPIRATION), clock.now);
    let (added, effects) = m.add_local_object_at(&trigger, &fx.list, &edge, true, &p, &lookup);
    assert_eq!(added, LocalAdd::Added);
    assert!(m.orphans(&hash).is_empty());
    assert!(m.object(&hash).expect("held").file.has(&vote::hash(&vote)));
    assert_eq!(effects.relay_votes, vec![vote::hash(&vote)]);
    assert_eq!(effects.meta.len(), 1);

    // An orphan past its expiry is dropped without a replay, a relay or a meta record.
    let (mut m, trigger, vote) = local_setup(&fx);
    let hash = object::hash(&trigger);
    m.process_vote_at(&vote, &fx.list, &clock, &p);
    let late = GovClock::new(checked_time(clock.now, ORPHAN_EXPIRATION + 1), clock.now);
    let (added, effects) = m.add_local_object_at(&trigger, &fx.list, &late, true, &p, &lookup);
    assert_eq!(added, LocalAdd::Added);
    assert!(m.orphans(&hash).is_empty());
    assert!(m.object(&hash).expect("held").file.is_empty());
    assert!(effects.relay_votes.is_empty() && effects.meta.is_empty());
}

#[test]
fn local_vote_relays_iff_synced_and_records_meta() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    for synced in [true, false] {
        let (mut m, trigger, vote) = local_setup(&fx);
        let hash = object::hash(&trigger);
        m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
        let generation = m.generation;
        let (out, effects) = m.process_local_vote_at(&vote, &fx.list, &clock, synced, &p);
        assert_eq!(out.result, Ok(true));
        assert!(m.accepted_vote(&vote::hash(&vote)));
        let relayed = if synced {
            vec![vote::hash(&vote)]
        } else {
            vec![]
        };
        assert_eq!(effects.relay_votes, relayed);
        assert_eq!(
            effects.meta,
            vec![MetaOp::AddGovernanceVote {
                pro_tx_hash: voter_pro_tx(&fx.list, &vote),
                object: hash,
            }]
        );
        assert!(effects.sync_bumps.is_empty());
        assert_eq!(m.take_notifications(), [object_note(&trigger), vote_note(&vote)]);
        assert!(m.take_relay_queue().votes.is_empty());
        assert_eq!(m.generation, generation.wrapping_add(1));
        assert_eq!(m.trigger_view().generation, m.generation);
    }

    // The voter is not in the list: ProcessVote fails, nothing is relayed or recorded.
    let (mut m, trigger, vote) = local_setup(&fx);
    m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    let generation = m.generation;
    let empty = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    m.take_notifications();
    let (out, effects) = m.process_local_vote_at(&vote, &empty, &clock, true, &p);
    assert_eq!(out.result.expect_err("unknown voter").kind(), ExceptionType::PermanentError);
    assert_eq!(effects, Effects::default());
    assert!(m.take_notifications().is_empty());
    assert!(m.take_relay_queue().votes.is_empty());
    assert_eq!(m.generation, generation);
}

#[test]
fn local_vote_for_an_unknown_parent_requests_nothing() {
    let fx = fixture();
    let p = params();
    let clock = GovClock::new(now(&fx), now(&fx));
    let (mut m, trigger, vote) = local_setup(&fx);
    let generation = m.generation;
    let (out, effects) = m.process_local_vote_at(&vote, &fx.list, &clock, true, &p);
    assert_eq!(out.result.expect_err("orphan").kind(), ExceptionType::Warning);
    assert_eq!(out.to_request, None);
    assert_eq!(effects, Effects::default());
    assert_eq!(m.orphans(&object::hash(&trigger)).len(), 1);
    assert_eq!(m.generation, generation);
}

#[test]
fn second_local_vote_within_the_hour_is_temporary() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (mut m, trigger, vote) = local_setup(&fx);
    m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(m.process_local_vote_at(&vote, &fx.list, &clock, true, &p).0.result, Ok(true));
    let generation = m.generation;
    // A later vote that only the rate check can refuse before its signature is read.
    let again = GovVote::new(
        vote.masternode_outpoint(),
        vote.parent_hash(),
        VoteOutcome::new(vote::OUTCOME_NO as u32),
        vote.signal(),
        checked_time(vote.time(), 1),
        Vec::new(),
    );
    let within = GovClock::new(clock.now, checked_time(clock.adjusted, 3599));
    let (out, effects) = m.process_local_vote_at(&again, &fx.list, &within, true, &p);
    let e = out.result.expect_err("rate");
    assert_eq!(e.kind(), ExceptionType::TemporaryError);
    assert!(e.message().contains("Masternode voting too often"));
    assert_eq!(effects, Effects::default());
    assert_eq!(m.generation, generation);
    // An hour later the rate check passes and the missing signature is what refuses it.
    let after = GovClock::new(clock.now, checked_time(clock.adjusted, 3600));
    let e = m.process_local_vote_at(&again, &fx.list, &after, true, &p).0.result.expect_err("sig");
    assert_eq!(e.kind(), ExceptionType::PermanentError);
    assert!(e.message().contains("Invalid vote, MN outpoint"));
}

#[test]
fn local_vote_returning_false_has_no_effects() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));

    // Core: governance/governance.cpp:946-950. A known vote is skipped.
    let (mut m, trigger, vote) = local_setup(&fx);
    m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(m.process_local_vote_at(&vote, &fx.list, &clock, true, &p).0.result, Ok(true));
    m.take_relay_queue();
    let generation = m.generation;
    let (out, effects) = m.process_local_vote_at(&vote, &fx.list, &clock, true, &p);
    assert_eq!((out.result, out.to_request), (Ok(false), None));
    assert_eq!(effects, Effects::default());
    assert!(m.take_relay_queue().votes.is_empty());
    assert_eq!(m.generation, generation);

    // Core: governance/governance.cpp:976-979. A parent marked for deletion ignores the vote.
    let (_, trigger, vote) = local_setup(&fx);
    let sb = Superblock::parse(&trigger, &p).expect("superblock");
    let past = checked_height(checked_height(sb.height, p.superblock_cycle()), 1);
    let mut late = Manager::new();
    late.updated_block_tip(past, &fx.list, &GovClock::default(), true, &p, &lookup);
    let (refused, _) = late.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(refused, LocalAdd::Refused);
    late.take_relay_queue();
    let generation = late.generation;
    let (out, effects) = late.process_local_vote_at(&vote, &fx.list, &clock, true, &p);
    assert_eq!((out.result, out.to_request), (Ok(false), None));
    assert_eq!(effects, Effects::default());
    assert!(late.take_relay_queue().votes.is_empty());
    assert_eq!(late.generation, generation);
    assert!(!late.accepted_vote(&vote::hash(&vote)));
    assert!(late.object(&object::hash(&trigger)).expect("held").file.is_empty());
}

#[test]
fn local_proposal_add_checks_collateral_and_never_postpones() {
    let fx = fixture();
    let p = params();
    let (obj, _) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let key = outpoint_key(&obj.masternode_outpoint());
    let clock = GovClock::new(now(&fx), now(&fx));

    let mut missing = Collaterals::new(&fx, 6);
    missing.txs.clear();
    for lookup in [missing, Collaterals::new(&fx, 1)] {
        let mut m = Manager::new();
        let (out, effects) = m.add_local_object_at(obj, &fx.list, &clock, true, &p, &lookup);
        assert_eq!(out, LocalAdd::Invalid("Invalid proposal collateral".to_owned()));
        assert_eq!(effects, Effects::default());
        assert!(m.objects().is_empty() && m.postponed().is_empty());
        assert!(m.take_relay_queue().objects.is_empty());
    }

    let lookup = Collaterals::new(&fx, 6);
    let mut m = Manager::new();
    let generation = m.generation;
    let (out, effects) = m.add_local_object_at(obj, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(out, LocalAdd::Added);
    assert_eq!(effects.relay_objects, vec![hash]);
    assert_eq!(effects.sync_bumps, vec!["CGovernanceManager::AddGovernanceObject"]);
    assert!(m.object(&hash).is_some() && m.postponed().is_empty());
    assert!(m.last_object_record(&key).is_none());
    assert_eq!(m.generation, generation.wrapping_add(1));
}

#[test]
fn postponed_pass_skips_a_proposal_added_locally_meanwhile() {
    let fx = fixture();
    let p = params();
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let key = outpoint_key(&obj.masternode_outpoint());
    let clock = GovClock::new(now(&fx), now(&fx));
    let mut m = Manager::new();
    let unconfirmed = Collaterals::new(&fx, 1);
    let out = m.process_object_at(obj, &fx.list, &clock, true, &p, &unconfirmed);
    assert!(out.postponed && !out.held);

    let confirmed = Collaterals::new(&fx, 6);
    let (added, _) = m.add_local_object_at(obj, &fx.list, &clock, true, &p, &confirmed);
    assert_eq!(added, LocalAdd::Added);
    assert!(m.postponed().contains_key(&hash));
    let (voted, _) = m.process_local_vote_at(&votes[0], &fx.list, &clock, true, &p);
    assert_eq!(voted.result, Ok(true));
    m.take_relay_queue();
    let generation = m.generation;
    let file_len = m.object(&hash).expect("held").file.len();
    assert!(m.last_object_record(&key).is_none());

    let outcomes = m.check_postponed_objects_at(&fx.list, &clock, true, &p, &confirmed);
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].ok && outcomes[0].held);
    assert!(m.postponed().is_empty());
    let state = m.object(&hash).expect("held");
    assert_eq!(state.file.len(), file_len);
    assert!(state.file.has(&vote::hash(&votes[0])));
    assert!(m.accepted_vote(&vote::hash(&votes[0])));
    assert!(m.take_relay_queue().objects.is_empty());
    assert!(m.last_object_record(&key).is_none());
    assert_eq!(m.generation, generation);
}

#[test]
fn synced_clean_dropping_an_expired_trigger_moves_the_generation() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (mut m, trigger, _) = local_setup(&fx);
    let hash = object::hash(&trigger);
    m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    let sb = Superblock::parse(&trigger, &p).expect("superblock");
    let past = checked_height(checked_height(sb.height, p.superblock_cycle()), 1);
    m.updated_block_tip(past, &fx.list, &clock, true, &p, &lookup);
    assert!(m.trigger_view().superblocks.get(&hash).is_some());
    assert!(m.trigger_view().objects.contains_key(&hash));

    // Unsynced, the clean returns before touching anything.
    let generation = m.generation();
    assert_eq!(m.check_and_remove(&fx.list, &clock, false, &p), Effects::default());
    assert_eq!(m.generation(), generation);

    let effects = m.check_and_remove(&fx.list, &clock, true, &p);
    // Marked now, so erased only by a clean at least 600 s later.
    assert!(effects.forget_requests.is_empty());
    assert!(m.object(&hash).expect("held").expired);
    assert_eq!(m.generation(), generation.wrapping_add(1));
    let view = m.trigger_view();
    assert!(view.superblocks.get(&hash).is_none());
    assert!(!view.objects.contains_key(&hash));
    assert_eq!(view.generation, m.generation());
}

#[test]
fn trigger_view_holds_only_the_triggers_in_the_set_and_no_stored_votes() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (mut m, trigger, _) = local_setup(&fx);
    let (proposal, votes) = voted_proposal(&fx);
    m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    m.add_local_object_at(proposal, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(m.objects().len(), 2);
    let state = m.objects.get_mut(&object::hash(&trigger)).expect("stored");
    state
        .current
        .insert(crate::tally::outpoint_key(&votes[0].masternode_outpoint()), Default::default());
    let bare = format!("{state:?}");
    state.file.add(&votes[0]);
    let view = m.trigger_view();
    assert_eq!(view.objects.keys().collect::<Vec<_>>(), vec![&object::hash(&trigger)]);
    assert_eq!(format!("{:?}", view.objects[&object::hash(&trigger)]), bare, "no stored votes");
}

fn governance_vote_meta(list: &MnList, vote: &GovVote, object: [u8; 32]) -> MetaOp {
    MetaOp::AddGovernanceVote {
        pro_tx_hash: voter_pro_tx(list, vote),
        object,
    }
}

#[test]
fn network_vote_records_meta_and_moves_the_generation_only_when_accepted() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let mut m = Manager::new();

    // An orphan for an unknown parent.
    let generation = m.generation;
    let orphan = m.process_vote_at(&votes[0], &fx.list, &clock, &p);
    assert_eq!(orphan.result.expect_err("orphan").kind(), ExceptionType::Warning);
    assert!(m.take_meta().is_empty());
    assert_eq!(m.generation, generation);
    m.remove_orphan_parent(&hash);

    assert!(m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup).held);
    m.take_meta();

    // A rejected vote: the voter is not in the list.
    let empty = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    let generation = m.generation;
    let rejected = m.process_vote_at(&votes[0], &empty, &clock, &p);
    assert_eq!(rejected.result.expect_err("unknown voter").kind(), ExceptionType::PermanentError);
    assert!(m.take_meta().is_empty());
    assert_eq!(m.generation, generation);

    // An accepted proposal vote records meta but affects no trigger: the generation stays.
    let accepted = m.process_vote_at(&votes[0], &fx.list, &clock, &p);
    assert_eq!(accepted.result, Ok(true));
    assert_eq!(m.take_meta(), vec![governance_vote_meta(&fx.list, &votes[0], hash)]);
    assert_eq!(m.generation, generation);

    // A duplicate is `Ok(false)`.
    let duplicate = m.process_vote_at(&votes[0], &fx.list, &clock, &p);
    assert_eq!(duplicate.result, Ok(false));
    assert!(m.take_meta().is_empty());
    assert_eq!(m.generation, generation);

    // An accepted trigger vote records meta and moves the generation once.
    let (mut m, trigger, trigger_vote) = local_setup(&fx);
    m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    m.take_meta();
    let generation = m.generation;
    let accepted = m.process_vote_at(&trigger_vote, &fx.list, &clock, &p);
    assert_eq!(accepted.result, Ok(true));
    assert_eq!(
        m.take_meta(),
        vec![governance_vote_meta(&fx.list, &trigger_vote, object::hash(&trigger))]
    );
    assert_eq!(m.generation, generation.wrapping_add(1));
    assert_eq!(m.trigger_view().generation, m.generation);
    assert_eq!(m.generation(), m.generation);

    // A parent marked for deletion ignores the vote.
    let (trigger, trigger_votes) = fx
        .objects
        .iter()
        .find(|(o, votes)| object::object_type(o) == TRIGGER && !votes.is_empty())
        .expect("a voted trigger");
    let sb = Superblock::parse(trigger, &p).expect("trigger");
    let past = checked_height(checked_height(sb.height, p.superblock_cycle()), 1);
    let all = Collaterals::from_fixture(&fx);
    let mut m = Manager::new();
    let trigger_clock = GovClock::new(trigger.time(), trigger.time());
    m.updated_block_tip(past, &fx.list, &trigger_clock, true, &p, &all);
    assert_eq!(
        m.add_local_object_at(trigger, &fx.list, &trigger_clock, true, &p, &all).0,
        LocalAdd::Refused
    );
    let state = m.object(&object::hash(trigger)).expect("stored");
    assert!(state.cached_delete && !state.expired);
    m.take_meta();
    let generation = m.generation;
    let deleted = m.process_vote_at(&trigger_votes[0], &fx.list, &clock, &p);
    assert_eq!(deleted.result, Ok(false));
    assert!(m.take_meta().is_empty());
    assert_eq!(m.generation, generation);
}

#[test]
fn network_orphan_replay_relays_only_when_synced_and_records_meta() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let vote_hash = vote::hash(&votes[0]);
    for synced in [false, true] {
        let mut m = Manager::new();
        assert_eq!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).to_request, Some(hash));
        let generation = m.generation;
        let out = m.process_object_at(obj, &fx.list, &clock, synced, &p, &lookup);
        assert!(out.ok && out.held);
        assert!(m.orphans(&hash).is_empty());
        assert!(m.object(&hash).expect("held").file.has(&vote_hash));
        let relay = m.take_relay_queue();
        let (objects, relayed) = if synced {
            (vec![hash], vec![vote_hash])
        } else {
            (vec![], vec![])
        };
        assert_eq!((relay.objects, relay.votes), (objects, relayed));
        assert_eq!(m.take_meta(), vec![governance_vote_meta(&fx.list, &votes[0], hash)]);
        assert_eq!(m.generation, generation.wrapping_add(1));
    }
}

#[test]
fn postponed_pass_relays_the_replayed_orphan() {
    let fx = fixture();
    let p = params();
    let clock = GovClock::new(now(&fx), now(&fx));
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let mut m = Manager::new();
    let unconfirmed = Collaterals::new(&fx, 1);
    let out = m.process_object_at(obj, &fx.list, &clock, true, &p, &unconfirmed);
    assert!(out.postponed);
    assert_eq!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).to_request, Some(hash));
    m.take_relay_queue();
    let generation = m.generation;

    let confirmed = Collaterals::new(&fx, 6);
    let outcomes = m.check_postponed_objects_at(&fx.list, &clock, true, &p, &confirmed);
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].held);
    assert!(m.object(&hash).expect("held").file.has(&vote::hash(&votes[0])));
    let relay = m.take_relay_queue();
    assert_eq!((relay.objects, relay.votes), (vec![hash], vec![vote::hash(&votes[0])]));
    assert_eq!(m.take_meta(), vec![governance_vote_meta(&fx.list, &votes[0], hash)]);
    assert_eq!(m.generation, generation.wrapping_add(1));
}

#[test]
fn tip_returns_the_postponed_replay_meta() {
    let fx = fixture();
    let p = params();
    let clock = GovClock::new(now(&fx), now(&fx));
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let mut m = Manager::new();
    let unconfirmed = Collaterals::new(&fx, 1);
    let out = m.process_object_at(obj, &fx.list, &clock, true, &p, &unconfirmed);
    assert!(out.postponed);
    assert_eq!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).to_request, Some(hash));
    m.take_relay_queue();

    let confirmed = Collaterals::new(&fx, 6);
    let effects = m.updated_block_tip(fx.list.height(), &fx.list, &clock, true, &p, &confirmed);
    assert!(m.object(&hash).expect("held").file.has(&vote::hash(&votes[0])));
    assert_eq!(effects.relay_votes, vec![vote::hash(&votes[0])]);
    assert_eq!(effects.meta, vec![governance_vote_meta(&fx.list, &votes[0], hash)]);
    assert!(m.take_meta().is_empty());
}

#[test]
fn clean_returns_pending_vote_meta_before_removals() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let trigger = fx
        .objects
        .iter()
        .find(|(o, _)| object::object_type(o) == TRIGGER)
        .expect("trigger")
        .0
        .clone();
    let sb = Superblock::parse(&trigger, &p).expect("superblock");
    let past = checked_height(checked_height(sb.height, p.superblock_cycle()), 1);
    let mut m = Manager::new();
    m.updated_block_tip(past, &fx.list, &GovClock::default(), true, &p, &lookup);
    let hash = object::hash(&trigger);
    let trigger_clock = GovClock::new(trigger.time(), trigger.time());
    assert_eq!(
        m.add_local_object_at(&trigger, &fx.list, &trigger_clock, true, &p, &lookup).0,
        LocalAdd::Refused
    );
    let state = m.object(&hash).expect("state");
    assert!(state.cached_delete && !state.expired && state.deletion_time == trigger.time());
    let (obj, votes) = voted_proposal(&fx);
    let clock = GovClock::new(now(&fx), now(&fx));
    m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).result, Ok(true));

    let effects = m.check_and_remove(
        &fx.list,
        &GovClock::new(trigger.time() + 600, trigger.time()),
        true,
        &p,
    );
    assert_eq!(
        effects.meta,
        vec![
            governance_vote_meta(&fx.list, &votes[0], object::hash(obj)),
            MetaOp::RemoveObject(hash)
        ]
    );
    assert!(m.take_meta().is_empty());
}

#[test]
fn local_vote_returns_earlier_meta_ahead_of_its_own() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let mut m = Manager::new();
    m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).result, Ok(true));
    let (out, effects) = m.process_local_vote_at(&votes[1], &fx.list, &clock, true, &p);
    assert_eq!(out.result, Ok(true));
    assert_eq!(
        effects.meta,
        vec![
            governance_vote_meta(&fx.list, &votes[0], hash),
            governance_vote_meta(&fx.list, &votes[1], hash)
        ]
    );
    assert!(m.take_meta().is_empty());
}

#[test]
fn meta_queue_is_drained_by_take_and_cleared_by_import() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (obj, votes) = voted_proposal(&fx);
    let mut m = Manager::new();
    m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).result, Ok(true));
    assert_eq!(m.take_meta().len(), 1);
    assert!(m.take_meta().is_empty());

    assert_eq!(m.process_vote_at(&votes[1], &fx.list, &clock, &p).result, Ok(true));
    let state = m.export_state();
    m.import_state(state);
    assert!(m.take_meta().is_empty());
    assert!(m.take_notifications().is_empty());
}

/// `NotifyGovernanceObject`'s: `GetHash()` and the network `core_serialize`.
fn object_note(obj: &GovObject) -> Notification {
    Notification::Object(object::hash(obj), core_serialize(obj).into())
}

/// `NotifyGovernanceVote`'s, as [`object_note`].
fn vote_note(v: &GovVote) -> Notification {
    Notification::Vote(vote::hash(v), core_serialize(v).into())
}

/// ZQ1-8b: an added object notifies once, at the end of the add, after the orphan vote it
/// replayed; on the network path, the postponed pass's and the local add's alike. A seen object,
/// a postponed one and an expired orphan notify nothing.
// Core: governance/governance.cpp:394-423, :455-460, :491-494;
// governance/object.cpp:471-479
#[test]
fn an_added_object_notifies_after_its_replayed_orphan_vote() {
    let fx = fixture();
    let p = params();
    let mut lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (obj, votes) = voted_proposal(&fx);
    let mut m = Manager::new();
    assert!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).result.is_err());
    assert!(m.take_notifications().is_empty());
    assert!(m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup).held);
    assert_eq!(m.take_notifications(), [vote_note(&votes[0]), object_note(obj)]);
    assert!(m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup).held);
    assert!(m.take_notifications().is_empty());

    let mut m = Manager::new();
    lookup.confirmations = Some(1);
    assert!(m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup).postponed);
    assert!(m.take_notifications().is_empty());
    lookup.confirmations = Some(6);
    m.check_postponed_objects_at(&fx.list, &clock, true, &p, &lookup);
    assert_eq!(m.take_notifications(), [object_note(obj)]);

    let (mut m, trigger, vote) = local_setup(&fx);
    m.process_vote_at(&vote, &fx.list, &clock, &p);
    let late = GovClock::new(checked_time(clock.now, ORPHAN_EXPIRATION + 1), clock.now);
    m.add_local_object_at(&trigger, &fx.list, &late, true, &p, &lookup);
    assert_eq!(m.take_notifications(), [object_note(&trigger)], "the expired orphan is dropped");
}

/// ZQ1-8b: `CheckTrigger` refuses the trigger on the network path (not stored, notifies nothing).
/// `local_add_refused_trigger_is_not_counted_or_relayed` covers the local path.
// Core: governance/governance.cpp:280-286
#[test]
fn a_refused_trigger_notifies_nothing() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (mut m, base) = trigger_relay_setup(&fx);
    m.take_notifications();
    let list = trigger_list(&fx, &base);
    let refused = signed_trigger(&base, b"{}".to_vec(), base.time());
    let clock = GovClock::new(base.time(), base.time());
    // Core: governance/governance.cpp:280-286
    let out = m.process_object_at(&refused, &list, &clock, true, &p, &lookup);
    assert!(!out.ok && !out.held && !out.postponed && m.object(&out.hash).is_none());
    assert!(m.take_notifications().is_empty());
}

/// ZQ1-8b: only an accepted vote notifies, once, after it is stored. An orphan, a vote whose
/// voter is not in the list, a known vote and a vote on a parent marked for deletion notify
/// nothing.
// Core: governance/governance.cpp:946-987; governance/object.cpp:383-479
#[test]
fn only_an_accepted_vote_notifies() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (obj, votes) = voted_proposal(&fx);
    let hash = object::hash(obj);
    let mut m = Manager::new();
    assert!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).result.is_err());
    m.remove_orphan_parent(&hash);
    m.process_object_at(obj, &fx.list, &clock, true, &p, &lookup);
    assert_eq!(m.take_notifications(), [object_note(obj)]);

    let empty = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    assert!(m.process_vote_at(&votes[0], &empty, &clock, &p).result.is_err());
    assert!(m.take_notifications().is_empty());
    assert_eq!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).result, Ok(true));
    assert!(m.object(&hash).expect("held").file.has(&vote::hash(&votes[0])));
    assert_eq!(m.take_notifications(), [vote_note(&votes[0])]);
    assert_eq!(m.process_vote_at(&votes[0], &fx.list, &clock, &p).result, Ok(false));
    assert!(m.take_notifications().is_empty());

    let (trigger, trigger_votes) = fx
        .objects
        .iter()
        .find(|(o, votes)| object::object_type(o) == TRIGGER && !votes.is_empty())
        .expect("a voted trigger");
    let sb = Superblock::parse(trigger, &p).expect("trigger");
    let past = checked_height(checked_height(sb.height, p.superblock_cycle()), 1);
    let all = Collaterals::from_fixture(&fx);
    let mut m = Manager::new();
    let trigger_clock = GovClock::new(trigger.time(), trigger.time());
    m.updated_block_tip(past, &fx.list, &trigger_clock, true, &p, &all);
    assert_eq!(
        m.add_local_object_at(trigger, &fx.list, &trigger_clock, true, &p, &all).0,
        LocalAdd::Refused
    );
    let state = m.object(&object::hash(trigger)).expect("stored");
    assert!(state.cached_delete && !state.expired);
    assert!(m.take_notifications().is_empty());
    assert_eq!(m.process_vote_at(&trigger_votes[0], &fx.list, &clock, &p).result, Ok(false));
    assert!(m.take_notifications().is_empty());
}

fn operator_vote(trigger: &GovObject, time: i64) -> GovVote {
    let unsigned = GovVote::new(
        trigger.masternode_outpoint(),
        TxHash::from_lendian(object::hash(trigger)),
        VoteOutcome::new(vote::OUTCOME_YES as u32),
        VoteSignal::new(vote::SIGNAL_VALID as u32),
        time,
        Vec::new(),
    );
    let key = BlsSecretKey::<BlsScIetf>::from_ikm(&[42; 32]).expect("fixed key");
    let sig = key.sign_with(&vote::signature_hash(&unsigned), BlsSigId::Basic).to_bytes().to_vec();
    GovVote::new(
        unsigned.masternode_outpoint(),
        unsigned.parent_hash(),
        unsigned.outcome(),
        unsigned.signal(),
        unsigned.time(),
        sig,
    )
}

struct Superseded {
    m: Manager,
    list: MnList,
    trigger: GovObject,
    old: [u8; 32],
    new: [u8; 32],
    at: i64,
}

/// A trigger with one masternode's vote and that masternode's newer vote on the same signal.
fn superseded(fx: &Fixture) -> Superseded {
    let p = params();
    let lookup = Collaterals::new(fx, 6);
    let base = fx
        .objects
        .iter()
        .find(|(obj, _)| object::object_type(obj) == TRIGGER)
        .map(|(obj, _)| obj)
        .expect("trigger");
    let list = trigger_list(fx, base);
    let trigger = signed_trigger(base, base.data().clone(), base.time());
    let mut m = Manager::new();
    assert!(m.process_object(&trigger, &list, trigger.time(), true, &p, &lookup).held);
    let first = operator_vote(&trigger, trigger.time());
    assert_eq!(m.process_vote(&first, &list, trigger.time(), &p).result, Ok(true));
    let at = checked_time(trigger.time(), dash_governance::tally::UPDATE_MIN);
    let second = operator_vote(&trigger, at);
    assert_eq!(m.process_vote(&second, &list, at, &p).result, Ok(true));
    Superseded {
        m,
        list,
        trigger,
        old: vote::hash(&first),
        new: vote::hash(&second),
        at,
    }
}

/// Erasing an object drops every index entry pointing at it, not only the votes left in its file.
// Core: governance/governance.cpp:579-589
#[test]
fn erase_drops_every_vote_indexed_to_the_object() {
    let fx = fixture();
    let mut s = superseded(&fx);
    assert_eq!(s.m.vote_index_len(), 2);
    assert_eq!(s.m.object(&object::hash(&s.trigger)).expect("state").file.len(), 1);
    s.m.erase_object(object::hash(&s.trigger), s.at, &params());
    assert_eq!(s.m.vote_index_len(), 0);
    assert!(!s.m.accepted_vote(&s.old));
    assert!(!s.m.accepted_vote(&s.new));
}

/// `RemoveOldVotes` leaves the superseded hash indexed: it is no longer held, yet a request for
/// it is still refused.
// Core: governance/governance.cpp:231-237; governance/governance.cpp:764; governance/votedb.cpp:103-118
#[test]
fn a_superseded_vote_stays_indexed_but_is_not_held() {
    let fx = fixture();
    let s = superseded(&fx);
    assert!(!s.m.have_vote(&s.old));
    assert!(s.m.accepted_vote(&s.old));
    assert!(!s.m.confirm_inventory_request(Inventory::Vote(s.old)));
    assert!(s.m.have_vote(&s.new));
    assert!(!s.m.confirm_inventory_request(Inventory::Vote(s.new)));
}

/// The clean pass leaves the index alone: a vote whose masternode left the list stays counted
/// and held. This is not coverage of `ClearMasternodeVotes`: v24.0.0 never runs that pass, since
/// its dirty-object list is never filled.
// Core: governance/governance.cpp:529-542; governance/object.cpp:484-498
#[test]
fn a_vote_from_a_removed_masternode_stays_counted_through_clean() {
    let fx = fixture();
    let s = superseded(&fx);
    let mut m = s.m;
    let mut removed = s.list.clone();
    let mn = removed.get_by_collateral(&s.trigger.masternode_outpoint()).expect("mn").clone();
    removed.remove(&mn.pro_tx_hash).expect("remove");
    m.check_and_remove(&removed, &GovClock::new(s.at, s.at), true, &params());
    assert_eq!(m.vote_index_len(), 2);
    assert!(m.accepted_vote(&s.old));
    assert!(m.accepted_vote(&s.new));
    assert!(m.have_vote(&s.new));
}

/// `RemoveInvalidVotes` erases each removed hash from the index; a superseded hash, no longer in
/// the file, stays.
// Core: governance/governance.cpp:1326-1333
#[test]
fn remove_invalid_votes_erases_the_removed_hashes_from_the_index() {
    let fx = fixture();
    let p = params();
    let s = superseded(&fx);
    let mut m = s.m;
    let clock = GovClock::new(s.at, s.at);
    let mut rekeyed = s.list.clone();
    let mn = rekeyed.get_by_collateral(&s.trigger.masternode_outpoint()).expect("mn").clone();
    let mut cold = (*mn.cold).clone();
    cold.pub_key_operator = testkit::operator_key(91, BlsSchemeKind::Basic);
    rekeyed.update(&mn.pro_tx_hash, mn.hot, Arc::new(testkit::fresh(cold))).expect("rekey");
    m.remove_invalid_votes(&s.list, &clock, &p, true);
    assert_eq!(m.vote_index_len(), 2);
    let effects = m.remove_invalid_votes(&rekeyed, &clock, &p, true);
    assert_eq!(effects.forget_requests, vec![s.new]);
    assert_eq!(m.vote_index_len(), 1);
    assert!(!m.accepted_vote(&s.new));
    assert!(m.accepted_vote(&s.old));
}

fn at_time(base: &GovObject, time: i64) -> GovObject {
    GovObject::new(
        base.hash_parent(),
        base.revision(),
        time,
        base.collateral_hash(),
        base.data().to_vec(),
        base.object_type(),
        base.masternode_outpoint(),
        base.sig().clone(),
    )
}

/// `GetAllNewerThan` keeps a creation time equal to the bound and drops one a second below it,
/// walks the held map then the postponed map in key order, and skips the postponed map unless
/// asked.
// Core: governance/governance.cpp:721-741
#[test]
fn all_newer_than_keeps_the_bound_and_follows_key_order() {
    let fx = fixture();
    let (base, _) = voted_proposal(&fx);
    let t = 1_700_000_000;
    let mut m = Manager::new();
    let held = [(hash_with(3, 0), t + 5), (hash_with(1, 9), t), (hash_with(2, 0), t - 1)];
    for (hash, time) in held {
        m.objects.insert(hash, ObjectState::new(PROPOSAL, hash));
        m.object_data.insert(hash, at_time(base, time));
    }
    for (hash, time) in [(hash_with(1, 0), t + 1), (hash_with(0, 0), t), (hash_with(0, 5), t - 1)] {
        m.postponed.insert(hash, at_time(base, time));
    }
    let times = |include| m.all_newer_than(t, include).iter().map(|o| o.time()).collect::<Vec<_>>();
    assert_eq!(times(false), [t, t + 5]);
    assert_eq!(times(true), [t, t + 5, t, t + 1]);
    assert!(m.all_newer_than(t + 6, true).is_empty());
    assert_eq!(m.all_newer_than(i64::MIN, false).len(), 3);
}

/// The local trigger's rate check is forced and leaves the record as it was: with four close
/// attempts recorded and the status still OK (which `ProcessObject`'s unforced check would
/// bypass), a fifth close trigger fails it; a trigger past the future limit fails it too, while
/// a masternode without a record and any non-trigger pass.
// Core: governance/governance.cpp:862-867, 869-920
#[test]
fn local_rate_check_is_forced_and_marks_nothing() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let list = trigger_list(&fx, base);
    let now = base.time();
    let clock = GovClock::new(now, now);
    let key = outpoint_key(&base.masternode_outpoint());
    let mut m = Manager::new();
    let fifth = signed_trigger(base, base.data().clone(), checked_time(now, 4));
    assert!(m.rate_check_local(&fifth, &clock, &p));
    for i in 0..4 {
        let obj = signed_trigger(base, base.data().clone(), checked_time(now, i));
        assert!(m.process_object(&obj, &list, now, true, &p, &lookup).held);
    }
    let before = m.last_object_record(&key).expect("record").clone();
    assert!(before.status_ok);
    assert!(!m.rate_check_local(&fifth, &clock, &p));
    assert_eq!(m.last_object_record(&key), Some(&before));
    let cycle = i64::from(p.superblock_cycle()) * p.target_spacing();
    let spaced = signed_trigger(base, base.data().clone(), checked_time(now, 3 * cycle));
    let at = GovClock::new(now, spaced.time());
    assert!(m.rate_check_local(&spaced, &at, &p));
    let future = signed_trigger(base, base.data().clone(), checked_time(now, 3601));
    assert!(!Manager::new().rate_check_local(&future, &clock, &p));
    let (proposal, _) = voted_proposal(&fx);
    let mut proposals = Manager::new();
    let at = GovClock::new(0, i64::MAX);
    assert!(proposals.rate_check_local(proposal, &at, &p));
    assert!(proposals.last_object_record(&outpoint_key(&proposal.masternode_outpoint())).is_none());
}

/// `GetCurrentMNVotes` reads the stored object's record for the outpoint: none before the vote,
/// for another outpoint or for an unknown object.
// Core: governance/object.cpp:953-963
#[test]
fn current_mn_votes_reads_the_outpoints_record() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (mut m, trigger, vote) = local_setup(&fx);
    let hash = object::hash(&trigger);
    let voter = vote.masternode_outpoint();
    assert!(m.current_mn_votes(&hash, &voter).is_none());
    m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    assert!(m.current_mn_votes(&hash, &voter).is_none());
    assert_eq!(m.process_local_vote_at(&vote, &fx.list, &clock, true, &p).0.result, Ok(true));
    let record = m.current_mn_votes(&hash, &voter).expect("record");
    let signal = vote::signal(&vote);
    assert_eq!(record.keys().copied().collect::<Vec<_>>(), [signal]);
    assert_eq!(record[&signal].outcome, vote::outcome(&vote));
    assert_eq!(Some(record), m.object(&hash).and_then(|s| s.current.get(&outpoint_key(&voter))));
    let other = fx.list.iter().map(|mn| mn.collateral).find(|c| *c != voter).expect("another");
    assert!(m.current_mn_votes(&hash, &other).is_none());
    assert!(m.current_mn_votes(&[0xee; 32], &voter).is_none());
}

/// `GetActiveTriggers` lists every stored trigger, with its superblock height, in memcmp order.
// Core: governance/superblock.cpp:574-585
#[test]
fn active_triggers_in_map_order() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let clock = GovClock::new(now(&fx), now(&fx));
    let (mut m, trigger, _) = local_setup(&fx);
    assert!(m.active_triggers().is_empty());
    m.add_local_object_at(&trigger, &fx.list, &clock, true, &p, &lookup);
    let height = Superblock::parse(&trigger, &p).expect("superblock").height;
    assert_eq!(m.active_triggers(), [(object::hash(&trigger), height)]);
    let second = signed_trigger(&trigger, trigger.data().clone(), checked_time(trigger.time(), 1));
    let list = trigger_list(&fx, &trigger);
    assert_eq!(m.add_local_object_at(&second, &list, &clock, true, &p, &lookup).0, LocalAdd::Added);
    assert!(m.superblocks().iter().count() > 1, "two triggers");
    let mut want: Vec<_> = m.superblocks().iter().map(|(h, sb)| (*h, sb.height)).collect();
    want.sort();
    assert_eq!(m.active_triggers(), want);
}

// Core: test/governance_vote_processing_tests.cpp:730-756, governance/governance.cpp:265-292
#[test]
fn rejected_triggers_are_not_verified_stored_or_counted() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let sb = Superblock::parse(base, &p).expect("superblock");
    let list = trigger_list(&fx, base);
    let key = outpoint_key(&base.masternode_outpoint());
    let now = base.time();
    let clock = GovClock::new(now, now);
    let mut m = Manager::new();
    m.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);

    let with_height = |height: i32| {
        let mut data: Value = serde_json::from_slice(base.data()).expect("JSON");
        data["event_block_height"] = height.into();
        serde_json::to_vec(&data).expect("JSON")
    };
    let make = |data: Vec<u8>, time: i64, signed: bool| {
        let obj = signed_trigger(base, data, time);
        if signed {
            obj
        } else {
            GovObject::new(
                obj.hash_parent(),
                obj.revision(),
                obj.time(),
                obj.collateral_hash(),
                obj.data().clone(),
                obj.object_type(),
                obj.masternode_outpoint(),
                Vec::new(),
            )
        }
    };

    let too_far_ahead_height = checked_height(sb.height, 2 * p.superblock_cycle());
    let not_a_superblock_height = checked_height(sb.height, 1);
    for i in 0..2 * dash_governance::rate::RATE_BUFFER_SIZE {
        let time = checked_time(now, i as i64);
        for signed in [true, false] {
            let malformed = make(format!(r#"{{"type":2,"salt":{i}}}"#).into_bytes(), time, signed);
            let too_far_ahead = make(with_height(too_far_ahead_height), time, signed);
            let off_cycle = make(with_height(not_a_superblock_height), time, signed);

            let out = m.process_object_at(&malformed, &list, &clock, true, &p, &lookup);
            assert!(!out.ok && !out.held && !out.postponed, "round {i} signed={signed}");
            assert!(!m.have_object_for_hash(&out.hash), "round {i} signed={signed}");

            for not_live in [&too_far_ahead, &off_cycle] {
                let out = m.process_object_at(not_live, &list, &clock, true, &p, &lookup);
                assert!(out.ok && !out.held && !out.postponed, "round {i} signed={signed}");
                assert!(!m.have_object_for_hash(&out.hash), "round {i} signed={signed}");
            }
        }
    }
    assert!(m.last_object_record(&key).is_none());

    let live = signed_trigger(base, base.data().clone(), now);
    let out = m.process_object_at(&live, &list, &clock, true, &p, &lookup);
    assert!(out.ok && out.held && !out.postponed);
    assert!(m.have_syncable_object_for_hash(&out.hash));
    assert_eq!(m.last_object_record(&key).expect("record").buffer.count(), 1);
}

// Core: governance/governance.cpp:468-477, 834-845
#[test]
fn local_add_refused_triggers_do_not_consume_rate_allowance() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger");
    let sb = Superblock::parse(base, &p).expect("superblock");
    let list = trigger_list(&fx, base);
    let key = outpoint_key(&base.masternode_outpoint());
    let now = base.time();
    let clock = GovClock::new(now, now);
    let mut m = Manager::new();
    m.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);

    let mut far_data: Value = serde_json::from_slice(base.data()).expect("JSON");
    far_data["event_block_height"] = checked_height(sb.height, 2 * p.superblock_cycle()).into();
    let far_bytes = serde_json::to_vec(&far_data).expect("JSON");

    for i in 0..dash_governance::rate::RATE_BUFFER_SIZE {
        let time = checked_time(now, i as i64);
        for data in [b"{}".as_slice(), far_bytes.as_slice()] {
            let refused = signed_trigger(base, data.to_vec(), time);
            let (out, effects) = m.add_local_object_at(&refused, &list, &clock, true, &p, &lookup);
            assert_eq!(out, LocalAdd::Refused);
            assert_eq!(effects, Effects::default());
            assert!(m.object(&object::hash(&refused)).expect("stored").cached_delete);
            assert!(m.last_object_record(&key).is_none());
        }
    }

    let live = signed_trigger(base, base.data().clone(), checked_time(now, 5));
    assert!(m.rate_check_local(&live, &clock, &p));
    let out = m.process_object_at(&live, &list, &clock, true, &p, &lookup);
    assert!(out.ok && out.held && !out.postponed);
    assert!(m.superblocks().get(&out.hash).is_some());
    let record = m.last_object_record(&key).expect("record");
    assert!(record.buffer.count() == 1 && record.status_ok);
}

fn sign_operator_vote(
    outpoint: dash_primitives::OutPoint,
    parent: [u8; 32],
    outcome: i32,
    signal: i32,
    time: i64,
    key_byte: u8,
) -> GovVote {
    let make = |sig| {
        GovVote::new(
            outpoint,
            TxHash::from_lendian(parent),
            VoteOutcome::new(outcome as u32),
            VoteSignal::new(signal as u32),
            time,
            sig,
        )
    };
    let unsigned = make(Vec::new());
    let key = BlsSecretKey::<BlsScIetf>::from_ikm(&[key_byte; 32]).expect("fixed key");
    make(key.sign_with(&vote::signature_hash(&unsigned), BlsSigId::Basic).to_bytes().to_vec())
}

fn rekey_operator(list: &MnList, outpoint: &dash_primitives::OutPoint, key_byte: u8) -> MnList {
    let mut updated = list.clone();
    let mn = updated.get_by_collateral(outpoint).expect("voter").clone();
    let mut cold = (*mn.cold).clone();
    cold.pub_key_operator = testkit::operator_key(key_byte, BlsSchemeKind::Basic);
    updated.update(&mn.pro_tx_hash, mn.hot, Arc::new(testkit::fresh(cold))).expect("rekey");
    updated
}

// Core: governance/governance.h:43-60, governance/vote.cpp:265-269,
// governance/governance.cpp:967-969
#[test]
fn multiple_orphans_for_one_parent_are_kept_and_each_requests_the_parent() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = fx
        .objects
        .iter()
        .find(|(o, v)| object::object_type(o) == PROPOSAL && v.len() >= 3)
        .expect("proposal with three votes");
    let parent = object::hash(obj);
    let now = now(&fx);
    let mut m = Manager::new();
    for (i, v) in votes[..3].iter().enumerate() {
        let out = m.process_vote(v, &fx.list, checked_time(now, i as i64), &p);
        let err = out.result.expect_err("orphan");
        assert_eq!((err.kind(), err.penalty()), (ExceptionType::Warning, 0));
        assert_eq!(out.to_request, Some(parent));
    }
    assert_eq!(m.orphan_count(), 3);
    assert_eq!(m.orphan_parents().copied().collect::<Vec<_>>(), vec![parent]);
    assert!(m.process_object(obj, &fx.list, checked_time(now, 10), true, &p, &lookup).held);
    assert_eq!(m.orphan_count(), 0);
    let state = m.object(&parent).expect("stored");
    for v in &votes[..3] {
        assert!(state.file.has(&vote::hash(v)));
        assert!(m.accepted_vote(&vote::hash(v)));
    }
}

// Core: cachemultimap.h:90-107, governance/governance.h:57-60, governance/vote.cpp:265-269,
// governance/governance.cpp:967-969
#[test]
fn duplicate_orphan_order_key_with_different_signature_is_refused_without_request() {
    let fx = fixture();
    let p = params();
    let (obj, votes) = fx
        .objects
        .iter()
        .find(|(o, v)| {
            object::object_type(o) == PROPOSAL
                && v.len() >= 2
                && v.iter().any(|vote| vote::signal(vote) == vote::SIGNAL_FUNDING)
        })
        .expect("proposal with a funding vote");
    let parent = object::hash(obj);
    let first =
        votes.iter().find(|v| vote::signal(v) == vote::SIGNAL_FUNDING).expect("funding vote");
    let other = votes.iter().find(|v| vote::hash(v) != vote::hash(first)).expect("other vote");
    let list = rekey_operator(&fx.list, &first.masternode_outpoint(), 42);
    let same_key_diff_sig = sign_operator_vote(
        first.masternode_outpoint(),
        parent,
        vote::outcome(first),
        vote::signal(first),
        first.time(),
        42,
    );
    assert_ne!(first.sig(), same_key_diff_sig.sig());
    let now = now(&fx);
    assert!(vote::is_valid_for_unknown_parent(&same_key_diff_sig, &list, now, &p));

    let mut m = Manager::new();
    assert_eq!(m.process_vote(first, &list, now, &p).to_request, Some(parent));
    assert_eq!(m.process_vote(other, &list, checked_time(now, 1), &p).to_request, Some(parent));
    assert_eq!(m.orphan_count(), 2);

    let dup = m.process_vote(&same_key_diff_sig, &list, checked_time(now, 5), &p);
    let err = dup.result.expect_err("orphan");
    assert_eq!((err.kind(), err.penalty()), (ExceptionType::Warning, 0));
    assert_eq!(dup.to_request, None);
    assert_eq!(m.orphan_count(), 2);
    let exported = m.export_state().orphans;
    assert_eq!(exported.len(), 2);
    assert!(exported.iter().any(|(h, (v, exp))| {
        *h == parent && v.sig() == first.sig() && *exp == checked_time(now, ORPHAN_EXPIRATION)
    }));
    assert!(!exported.iter().any(|(_, (v, _))| v.sig() == same_key_diff_sig.sig()));
}

// Core: cachemultimap.h:90-107, 206-229
#[test]
fn orphan_capacity_evicts_single_oldest_item_not_whole_parent() {
    let fx = fixture();
    let p = params();
    let (obj_a, votes_a) = voted_proposal(&fx);
    let parent_a = object::hash(obj_a);
    let (obj_b, votes_b) = fx
        .objects
        .iter()
        .find(|(o, v)| object::hash(o) != parent_a && !v.is_empty())
        .expect("second parent with vote");
    let parent_b = object::hash(obj_b);
    let now = now(&fx);

    let mut m = Manager::new();
    m.set_orphan_capacity_for_test(2);
    assert_eq!(m.process_vote(&votes_a[0], &fx.list, now, &p).to_request, Some(parent_a));
    assert_eq!(m.process_vote(&votes_a[1], &fx.list, now, &p).to_request, Some(parent_a));
    assert_eq!(m.orphan_count(), 2);

    assert_eq!(m.process_vote(&votes_b[0], &fx.list, now, &p).to_request, Some(parent_b));
    assert_eq!(m.orphan_count(), 2);
    let kept: Vec<_> = m
        .export_state()
        .orphans
        .into_iter()
        .map(|(parent, (v, _))| (parent, vote::hash(&v)))
        .collect();
    assert_eq!(
        kept,
        vec![(parent_b, vote::hash(&votes_b[0])), (parent_a, vote::hash(&votes_a[1]))]
    );
    assert_eq!(m.process_vote(&votes_a[0], &fx.list, now, &p).to_request, Some(parent_a));
}

// Core: governance/vote.cpp:265-269, governance/governance.cpp:967-969
#[test]
fn one_masternodes_orphan_votes_with_different_outcome_signal_or_time_are_all_kept() {
    let fx = fixture();
    let p = params();
    let (obj, votes) = voted_proposal(&fx);
    let parent = object::hash(obj);
    let outpoint = votes[0].masternode_outpoint();
    let list = rekey_operator(&fx.list, &outpoint, 42);
    let now = now(&fx);
    let base_time = votes[0].time();
    let variants = [
        sign_operator_vote(
            outpoint,
            parent,
            vote::OUTCOME_YES,
            vote::SIGNAL_FUNDING,
            base_time,
            42,
        ),
        sign_operator_vote(outpoint, parent, vote::OUTCOME_NO, vote::SIGNAL_FUNDING, base_time, 42),
        sign_operator_vote(outpoint, parent, vote::OUTCOME_YES, vote::SIGNAL_VALID, base_time, 42),
        sign_operator_vote(
            outpoint,
            parent,
            vote::OUTCOME_YES,
            vote::SIGNAL_FUNDING,
            checked_time(base_time, 1),
            42,
        ),
    ];

    let mut m = Manager::new();
    for v in &variants {
        let out = m.process_vote(v, &list, now, &p);
        assert_eq!(out.result.expect_err("orphan").kind(), ExceptionType::Warning);
        assert_eq!(out.to_request, Some(parent));
    }
    assert_eq!(m.orphan_count(), variants.len());
    let stored: Vec<_> =
        m.export_state().orphans.into_iter().map(|(_, (v, _))| vote::hash(&v)).collect();
    for v in &variants {
        assert!(stored.contains(&vote::hash(v)));
    }
}

// Core: governance/governance.cpp:388-424, 1258-1268
#[test]
fn orphan_expiry_erases_items_individually_in_clean_and_replay() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let parent = object::hash(obj);
    let now = now(&fx);

    let mut clean = Manager::new();
    assert_eq!(clean.process_vote(&votes[0], &fx.list, now, &p).to_request, Some(parent));
    assert_eq!(
        clean.process_vote(&votes[1], &fx.list, checked_time(now, 10), &p).to_request,
        Some(parent)
    );
    assert_eq!(clean.cleanup_orphans(checked_time(now, ORPHAN_EXPIRATION + 1)), vec![parent]);
    assert_eq!(clean.orphan_count(), 1);
    let remaining = clean.export_state().orphans;
    assert_eq!(remaining.len(), 1);
    assert_eq!(vote::hash(&remaining[0].1.0), vote::hash(&votes[1]));
    assert_eq!(remaining[0].1.1, checked_time(now, ORPHAN_EXPIRATION + 10));

    let mut replay = Manager::new();
    assert_eq!(replay.process_vote(&votes[0], &fx.list, now, &p).to_request, Some(parent));
    assert_eq!(
        replay.process_vote(&votes[1], &fx.list, checked_time(now, 10), &p).to_request,
        Some(parent)
    );
    assert!(
        replay
            .process_object(
                obj,
                &fx.list,
                checked_time(now, ORPHAN_EXPIRATION + 1),
                true,
                &p,
                &lookup
            )
            .held
    );
    assert_eq!(replay.orphan_count(), 0);
    let state = replay.object(&parent).expect("stored");
    assert!(!state.file.has(&vote::hash(&votes[0])));
    assert!(state.file.has(&vote::hash(&votes[1])));
}

// Core: governance/governance.cpp:388-424
#[test]
fn orphan_replay_leaves_failing_item_and_erases_expired_and_accepted() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = fx
        .objects
        .iter()
        .find(|(o, v)| object::object_type(o) == PROPOSAL && v.len() >= 3)
        .expect("proposal with three votes");
    let parent = object::hash(obj);
    let v_expired = &votes[0];
    let v_ok = &votes[1];
    let v_fail = votes
        .iter()
        .find(|v| {
            v.masternode_outpoint() != v_ok.masternode_outpoint()
                && vote::hash(v) != vote::hash(v_expired)
        })
        .expect("third voter");
    let now = now(&fx);

    let mut m = Manager::new();
    assert_eq!(m.process_vote(v_expired, &fx.list, now, &p).to_request, Some(parent));
    assert_eq!(m.process_vote(v_ok, &fx.list, checked_time(now, 20), &p).to_request, Some(parent));
    assert_eq!(
        m.process_vote(v_fail, &fx.list, checked_time(now, 20), &p).to_request,
        Some(parent)
    );
    assert_eq!(m.orphan_count(), 3);

    let mut replay_list = fx.list.clone();
    let fail_mn = replay_list
        .get_by_collateral(&v_fail.masternode_outpoint())
        .expect("failing voter")
        .clone();
    let mut cold = (*fail_mn.cold).clone();
    cold.key_id_voting = KeyId::from_base([0xff; 20].into());
    cold.pub_key_operator = testkit::operator_key(99, BlsSchemeKind::Basic);
    replay_list
        .update(&fail_mn.pro_tx_hash, fail_mn.hot, Arc::new(testkit::fresh(cold)))
        .expect("rekey failing voter");

    assert!(
        m.process_object(
            obj,
            &replay_list,
            checked_time(now, ORPHAN_EXPIRATION + 1),
            true,
            &p,
            &lookup
        )
        .held
    );
    let state = m.object(&parent).expect("stored");
    assert!(!state.file.has(&vote::hash(v_expired)));
    assert!(state.file.has(&vote::hash(v_ok)));
    assert!(!state.file.has(&vote::hash(v_fail)));
    assert!(m.accepted_vote(&vote::hash(v_ok)));
    assert_eq!(m.orphan_count(), 1);
    let kept = m.export_state().orphans;
    assert_eq!(kept.len(), 1);
    assert_eq!((kept[0].0, vote::hash(&kept[0].1.0)), (parent, vote::hash(v_fail)));
}

// Core: cachemultimap.h:199-203
#[test]
fn orphan_export_and_import_round_trip_multiple_items_per_parent_in_order() {
    let fx = fixture();
    let p = params();
    let (obj_a, votes_a) = voted_proposal(&fx);
    let parent_a = object::hash(obj_a);
    let other_parents: Vec<_> = fx
        .objects
        .iter()
        .filter(|(o, v)| object::hash(o) != parent_a && !v.is_empty())
        .take(2)
        .collect();
    assert_eq!(other_parents.len(), 2);
    let (parent_b, vote_b) = (object::hash(&other_parents[0].0), &other_parents[0].1[0]);
    let (parent_c, vote_c) = (object::hash(&other_parents[1].0), &other_parents[1].1[0]);
    let now = now(&fx);

    let mut m = Manager::new();
    m.set_orphan_capacity_for_test(3);
    assert_eq!(m.process_vote(&votes_a[0], &fx.list, now, &p).to_request, Some(parent_a));
    assert_eq!(
        m.process_vote(vote_b, &fx.list, checked_time(now, 1), &p).to_request,
        Some(parent_b)
    );
    assert_eq!(
        m.process_vote(&votes_a[1], &fx.list, checked_time(now, 2), &p).to_request,
        Some(parent_a)
    );

    let exported = m.export_state();
    let summary = |items: &[([u8; 32], (GovVote, i64))]| -> Vec<_> {
        items.iter().map(|(h, (v, exp))| (*h, vote::hash(v), *exp)).collect()
    };
    let expected = vec![
        (parent_a, vote::hash(&votes_a[1]), checked_time(now, ORPHAN_EXPIRATION + 2)),
        (parent_b, vote::hash(vote_b), checked_time(now, ORPHAN_EXPIRATION + 1)),
        (parent_a, vote::hash(&votes_a[0]), checked_time(now, ORPHAN_EXPIRATION)),
    ];
    assert_eq!(summary(&exported.orphans), expected);

    let mut restored = Manager::new();
    restored.set_orphan_capacity_for_test(3);
    restored.import_state(exported);
    assert_eq!(restored.orphan_count(), 3);
    assert_eq!(summary(&restored.export_state().orphans), expected);

    assert_eq!(
        restored.process_vote(vote_c, &fx.list, checked_time(now, 3), &p).to_request,
        Some(parent_c)
    );
    assert_eq!(restored.orphan_count(), 3);
    assert_eq!(
        summary(&restored.export_state().orphans),
        vec![
            (parent_c, vote::hash(vote_c), checked_time(now, ORPHAN_EXPIRATION + 3)),
            (parent_a, vote::hash(&votes_a[1]), checked_time(now, ORPHAN_EXPIRATION + 2)),
            (parent_b, vote::hash(vote_b), checked_time(now, ORPHAN_EXPIRATION + 1)),
        ]
    );
}

fn funding_threshold_setup(
    fx: &Fixture,
) -> (GovObject, MnList, Vec<(dash_primitives::OutPoint, u8)>) {
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger")
        .clone();
    let mut list = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    let signer = fx.list.get_by_collateral(&base.masternode_outpoint()).expect("signer").clone();
    let mut cold = (*signer.cold).clone();
    cold.pub_key_operator = testkit::operator_key(42, BlsSchemeKind::Basic);
    let mut signer = (*signer).clone();
    signer.internal_id = 100;
    signer.cold = Arc::new(testkit::fresh(cold));
    list.insert_for_tests(Arc::new(signer));
    // 1 signer + 19 synthetic regular masternodes = weight 20, so funding threshold = 2.
    let mut voters = Vec::new();
    for n in 1u8..=19 {
        let dmn = testkit::dmn(n, MnType::Regular);
        let mut dmn = (*dmn).clone();
        let mut cold = (*dmn.cold).clone();
        cold.version = 2;
        cold.pub_key_operator = testkit::operator_key(100 + n, BlsSchemeKind::Basic);
        dmn.cold = Arc::new(testkit::fresh(cold));
        let outpoint = dmn.collateral;
        list.insert_for_tests(Arc::new(dmn));
        voters.push((outpoint, 100 + n));
    }
    assert_eq!(list.counts().valid_weighted, 20);
    (base, list, voters)
}

fn fill_trigger_rate_ring(
    m: &mut Manager,
    base: &GovObject,
    list: &MnList,
    clock: &GovClock,
    p: &dash_governance::GovParams,
    lookup: &Collaterals,
    trip_fail_status: bool,
) {
    for i in 0..4 {
        let obj = signed_trigger(base, base.data().clone(), checked_time(clock.adjusted, i));
        let out = m.process_object_at(&obj, list, clock, true, p, lookup);
        assert!(out.ok && out.held && !out.postponed);
    }
    let key = outpoint_key(&base.masternode_outpoint());
    assert!(m.last_object_record(&key).expect("record").status_ok);
    if trip_fail_status {
        let fifth = signed_trigger(base, base.data().clone(), checked_time(clock.adjusted, 4));
        let refused = m.process_object_at(&fifth, list, clock, true, p, lookup);
        assert!(refused.ok && !refused.held && !refused.postponed);
        assert!(!m.last_object_record(&key).expect("record").status_ok);
    }
}

fn voting_key_only_funding_vote(
    fx: &Fixture,
    list: &mut MnList,
    outpoint: dash_primitives::OutPoint,
    parent: [u8; 32],
    time: i64,
) -> GovVote {
    let sample_sig = fx
        .objects
        .iter()
        .flat_map(|(_, votes)| votes.iter())
        .find(|v| v.sig().len() == vote::COMPACT_SIG_SIZE)
        .expect("compact signature")
        .sig()
        .clone();
    let vote = GovVote::new(
        outpoint,
        TxHash::from_lendian(parent),
        VoteOutcome::new(vote::OUTCOME_YES as u32),
        VoteSignal::new(vote::SIGNAL_FUNDING as u32),
        time,
        sample_sig,
    );
    let msg_hash = dash_evo::spork::message_hash(&vote::signature_string(&vote));
    let key_id = dash_evo::spork::recover_key_id(&msg_hash, vote.sig()).expect("recoverable key");
    let mn = list.get_by_collateral(&outpoint).expect("voter").clone();
    let mut cold = (*mn.cold).clone();
    cold.key_id_voting = KeyId::from_base(key_id.into());
    list.update(&mn.pro_tx_hash, mn.hot, Arc::new(testkit::fresh(cold))).expect("rekey voting");
    vote
}

// Core: governance/governance.cpp:298-308, 340-386
#[test]
fn rate_failed_trigger_is_taken_at_first_site_at_threshold_and_rejected_below() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, list, voters) = funding_threshold_setup(&fx);
    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let mut m = Manager::new();
    m.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut m, &base, &list, &clock, &p, &lookup, true);

    let trigger = signed_trigger(&base, base.data().clone(), checked_time(now, 5));
    let hash = object::hash(&trigger);
    let v0 = sign_operator_vote(
        voters[0].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[0].1,
    );
    let v1 = sign_operator_vote(
        voters[1].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[1].1,
    );

    assert_eq!(m.process_vote_at(&v0, &list, &clock, &p).to_request, Some(hash));
    let below = m.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(below.ok && !below.held && !below.postponed);
    assert!(m.object(&hash).is_none());

    assert_eq!(m.process_vote_at(&v1, &list, &clock, &p).to_request, Some(hash));
    let taken = m.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(taken.ok && taken.held && !taken.postponed);
    assert!(m.superblocks().get(&hash).is_some());
    let state = m.object(&hash).expect("stored");
    assert!(state.file.has(&vote::hash(&v0)) && state.file.has(&vote::hash(&v1)));
}

// Core: governance/governance.cpp:298-301, 316-323, 340-386
#[test]
fn rate_failed_trigger_is_taken_at_second_site_at_threshold_and_rejected_below() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, list, voters) = funding_threshold_setup(&fx);
    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let key = outpoint_key(&base.masternode_outpoint());
    let trigger = signed_trigger(&base, base.data().clone(), checked_time(now, 5));
    let hash = object::hash(&trigger);
    let v0 = sign_operator_vote(
        voters[0].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[0].1,
    );
    let v1 = sign_operator_vote(
        voters[1].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[1].1,
    );

    // Below threshold: first site is bypassed (status_ok == true), forced second site rejects and
    // marks status_ok = false.
    let mut below_mgr = Manager::new();
    below_mgr.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut below_mgr, &base, &list, &clock, &p, &lookup, false);
    assert_eq!(below_mgr.process_vote_at(&v0, &list, &clock, &p).to_request, Some(hash));
    let below = below_mgr.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(below.ok && !below.held && !below.postponed);
    assert!(!below_mgr.last_object_record(&key).expect("record").status_ok);

    // At threshold: first site is bypassed, forced second site fails rate check, funding votes
    // keep the trigger and it is added.
    let mut ok_mgr = Manager::new();
    ok_mgr.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut ok_mgr, &base, &list, &clock, &p, &lookup, false);
    assert_eq!(ok_mgr.process_vote_at(&v0, &list, &clock, &p).to_request, Some(hash));
    assert_eq!(ok_mgr.process_vote_at(&v1, &list, &clock, &p).to_request, Some(hash));
    let taken = ok_mgr.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(taken.ok && taken.held && !taken.postponed);
    assert!(ok_mgr.superblocks().get(&hash).is_some());
    let record = ok_mgr.last_object_record(&key).expect("record");
    assert_eq!(record.buffer.count(), 5);
    assert!(record.status_ok);
}

// Core: governance/governance.cpp:340-386
#[test]
fn funding_threshold_counts_only_unexpired_funding_yes_votes_from_listed_masternodes() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, list, voters) = funding_threshold_setup(&fx);
    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let mut m = Manager::new();
    m.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut m, &base, &list, &clock, &p, &lookup, true);

    let trigger = signed_trigger(&base, base.data().clone(), checked_time(now, 5));
    let hash = object::hash(&trigger);

    // One valid YES-FUNDING vote (weight 1 < 2).
    let v_valid = sign_operator_vote(
        voters[0].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[0].1,
    );
    // Wrong signal, wrong outcomes, expired orphan, and absent masternode.
    let v_signal = sign_operator_vote(
        voters[1].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_VALID,
        now,
        voters[1].1,
    );
    let v_no = sign_operator_vote(
        voters[2].0,
        hash,
        vote::OUTCOME_NO,
        vote::SIGNAL_FUNDING,
        now,
        voters[2].1,
    );
    let v_abstain = sign_operator_vote(
        voters[3].0,
        hash,
        vote::OUTCOME_ABSTAIN,
        vote::SIGNAL_FUNDING,
        now,
        voters[3].1,
    );
    let v_expired = sign_operator_vote(
        voters[4].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[4].1,
    );
    let v_absent = sign_operator_vote(
        voters[5].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[5].1,
    );

    let early_clock = GovClock::new(checked_time(now, -(ORPHAN_EXPIRATION + 1)), now);
    assert_eq!(m.process_vote_at(&v_expired, &list, &early_clock, &p).to_request, Some(hash));
    for v in [&v_valid, &v_signal, &v_no, &v_abstain, &v_absent] {
        assert_eq!(m.process_vote_at(v, &list, &clock, &p).to_request, Some(hash));
    }

    // Build a tip list without voters[5] (still 20 weight via a 20th regular MN so threshold = 2).
    let mut replay_list = MnList::new(*list.block_hash(), list.height(), 0);
    for dmn in list.iter() {
        if dmn.collateral != voters[5].0 {
            replay_list.insert_for_tests(dmn.clone());
        }
    }
    let extra = testkit::dmn(20, MnType::Regular);
    replay_list.insert_for_tests(extra);
    assert_eq!(replay_list.counts().valid_weighted, 20);

    // v_expired is past its expiry; none of the five non-counting votes reaches threshold.
    let rejected = m.process_object_at(&trigger, &replay_list, &clock, true, &p, &lookup);
    assert!(rejected.ok && !rejected.held && !rejected.postponed);

    // Adding a second listed, unexpired YES-FUNDING vote reaches threshold = 2.
    let v_second = sign_operator_vote(
        voters[6].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[6].1,
    );
    assert_eq!(m.process_vote_at(&v_second, &replay_list, &clock, &p).to_request, Some(hash));
    let taken = m.process_object_at(&trigger, &replay_list, &clock, true, &p, &lookup);
    assert!(taken.ok && taken.held && !taken.postponed);
}

// Core: governance/governance.cpp:364-367, 377-384
#[test]
fn funding_threshold_counts_each_masternodes_weight_once_across_multiple_yes_votes() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, list, voters) = funding_threshold_setup(&fx);
    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let mut m = Manager::new();
    m.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut m, &base, &list, &clock, &p, &lookup, true);

    let trigger = signed_trigger(&base, base.data().clone(), checked_time(now, 5));
    let hash = object::hash(&trigger);
    for dt in 0..3 {
        let v = sign_operator_vote(
            voters[0].0,
            hash,
            vote::OUTCOME_YES,
            vote::SIGNAL_FUNDING,
            checked_time(now, dt),
            voters[0].1,
        );
        assert_eq!(m.process_vote_at(&v, &list, &clock, &p).to_request, Some(hash));
    }
    assert_eq!(m.orphans(&hash).len(), 3);
    let rejected = m.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(rejected.ok && !rejected.held && !rejected.postponed);

    let other = sign_operator_vote(
        voters[1].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[1].1,
    );
    assert_eq!(m.process_vote_at(&other, &list, &clock, &p).to_request, Some(hash));
    let taken = m.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(taken.ok && taken.held && !taken.postponed);
}

// Core: governance/governance.cpp:345, 377-385, governance/vote.cpp:265-269
#[test]
fn funding_threshold_checks_first_yes_vote_in_order_key_order_so_invalid_first_blocks_later_valid()
{
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, mut list, voters) = funding_threshold_setup(&fx);
    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let trigger = signed_trigger(&base, base.data().clone(), checked_time(now, 5));
    let hash = object::hash(&trigger);
    let v0 = sign_operator_vote(
        voters[0].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[0].1,
    );

    // Blocked: MN 2's earlier vote (smaller order key) is voting-key-only (invalid for operator
    // key), blocking its later valid operator-signed vote.
    let invalid_first = voting_key_only_funding_vote(&fx, &mut list, voters[1].0, hash, now);
    let valid_later = sign_operator_vote(
        voters[1].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        checked_time(now, 1),
        voters[1].1,
    );
    let mut blocked = Manager::new();
    blocked.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut blocked, &base, &list, &clock, &p, &lookup, true);
    assert_eq!(blocked.process_vote_at(&v0, &list, &clock, &p).to_request, Some(hash));
    assert_eq!(blocked.process_vote_at(&valid_later, &list, &clock, &p).to_request, Some(hash));
    assert_eq!(blocked.process_vote_at(&invalid_first, &list, &clock, &p).to_request, Some(hash));
    let out = blocked.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(out.ok && !out.held && !out.postponed);

    // Control: swap times so the operator-signed vote is first in order-key order.
    let valid_first = sign_operator_vote(
        voters[1].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[1].1,
    );
    let invalid_later =
        voting_key_only_funding_vote(&fx, &mut list, voters[1].0, hash, checked_time(now, 1));
    let mut allowed = Manager::new();
    allowed.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut allowed, &base, &list, &clock, &p, &lookup, true);
    assert_eq!(allowed.process_vote_at(&v0, &list, &clock, &p).to_request, Some(hash));
    assert_eq!(allowed.process_vote_at(&invalid_later, &list, &clock, &p).to_request, Some(hash));
    assert_eq!(allowed.process_vote_at(&valid_first, &list, &clock, &p).to_request, Some(hash));
    let out = allowed.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(out.ok && out.held && !out.postponed);
}

// Core: governance/governance.cpp:375-384
#[test]
fn funding_threshold_requires_operator_key_not_voting_key() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, mut list, voters) = funding_threshold_setup(&fx);
    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let trigger = signed_trigger(&base, base.data().clone(), checked_time(now, 5));
    let hash = object::hash(&trigger);

    let vk0 = voting_key_only_funding_vote(&fx, &mut list, voters[0].0, hash, now);
    let vk1 = voting_key_only_funding_vote(&fx, &mut list, voters[1].0, hash, now);
    assert!(
        vote::is_valid(&vk0, &list, true, now, &p) && !vote::is_valid(&vk0, &list, false, now, &p)
    );
    assert!(
        vote::is_valid(&vk1, &list, true, now, &p) && !vote::is_valid(&vk1, &list, false, now, &p)
    );

    let mut m = Manager::new();
    m.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut m, &base, &list, &clock, &p, &lookup, true);
    assert_eq!(m.process_vote_at(&vk0, &list, &clock, &p).to_request, Some(hash));
    assert_eq!(m.process_vote_at(&vk1, &list, &clock, &p).to_request, Some(hash));
    let rejected = m.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(rejected.ok && !rejected.held && !rejected.postponed);

    let op2 = sign_operator_vote(
        voters[2].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[2].1,
    );
    let op3 = sign_operator_vote(
        voters[3].0,
        hash,
        vote::OUTCOME_YES,
        vote::SIGNAL_FUNDING,
        now,
        voters[3].1,
    );
    assert_eq!(m.process_vote_at(&op2, &list, &clock, &p).to_request, Some(hash));
    assert_eq!(m.process_vote_at(&op3, &list, &clock, &p).to_request, Some(hash));
    let taken = m.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(taken.ok && taken.held && !taken.postponed);
}

// Core: governance/governance.cpp:46-75, 298-308
#[test]
fn out_of_time_range_trigger_is_rejected_even_when_orphan_votes_reach_threshold() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, list, voters) = funding_threshold_setup(&fx);
    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let cycle = i64::from(p.superblock_cycle()) * p.target_spacing();
    let future = dash_governance::rate::MAX_TIME_FUTURE_DEVIATION;

    let cases = [
        (checked_time(now, -(2 * cycle) - 1), false),
        (checked_time(now, future + 1), false),
        (checked_time(now, -(2 * cycle)), true),
        (checked_time(now, future), true),
    ];
    for (time, expected_taken) in cases {
        let mut m = Manager::new();
        m.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
        fill_trigger_rate_ring(&mut m, &base, &list, &clock, &p, &lookup, true);
        let trigger = signed_trigger(&base, base.data().clone(), time);
        let hash = object::hash(&trigger);
        for &(outpoint, key_byte) in &voters[..2] {
            let v = sign_operator_vote(
                outpoint,
                hash,
                vote::OUTCOME_YES,
                vote::SIGNAL_FUNDING,
                now,
                key_byte,
            );
            assert_eq!(m.process_vote_at(&v, &list, &clock, &p).to_request, Some(hash));
        }
        let out = m.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
        assert!(out.ok && !out.postponed, "time={time}");
        assert_eq!(out.held, expected_taken, "time={time}");
    }
}

// Core: governance/governance.cpp:388-424, governance/object.cpp:422-427
#[test]
fn orphan_replay_applies_newer_vote_first_leaving_older_obsolete_until_expiry() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let parent = object::hash(obj);
    let outpoint = votes[0].masternode_outpoint();
    let list = rekey_operator(&fx.list, &outpoint, 42);
    let now = now(&fx);
    let clock = GovClock::new(now, now);
    let older =
        sign_operator_vote(outpoint, parent, vote::OUTCOME_YES, vote::SIGNAL_VALID, now, 42);
    let newer = sign_operator_vote(
        outpoint,
        parent,
        vote::OUTCOME_NO,
        vote::SIGNAL_VALID,
        checked_time(now, 10),
        42,
    );

    let mut m = Manager::new();
    assert_eq!(m.process_vote_at(&older, &list, &clock, &p).to_request, Some(parent));
    assert_eq!(m.process_vote_at(&newer, &list, &clock, &p).to_request, Some(parent));
    assert_eq!(m.orphans(&parent).len(), 2);

    let out = m.process_object_at(obj, &list, &clock, true, &p, &lookup);
    assert!(out.ok && out.held);
    let state = m.object(&parent).expect("stored");
    assert!(state.file.has(&vote::hash(&newer)));
    assert!(!state.file.has(&vote::hash(&older)));
    assert!(m.accepted_vote(&vote::hash(&newer)));
    assert!(!m.accepted_vote(&vote::hash(&older)));
    assert_eq!(m.take_relay_queue().votes, vec![vote::hash(&newer)]);
    assert_eq!(m.take_notifications(), vec![vote_note(&newer), object_note(obj)]);
    let remaining = m.orphans(&parent);
    assert_eq!(remaining.len(), 1);
    assert_eq!(vote::hash(remaining[0].0), vote::hash(&older));

    assert_eq!(m.cleanup_orphans(checked_time(now, ORPHAN_EXPIRATION + 1)), vec![parent]);
    assert!(m.orphans(&parent).is_empty());
    assert_eq!(m.orphan_count(), 0);
}

// Core: governance/governance.cpp:388-424, governance/object.cpp:428-441
#[test]
fn orphan_replay_at_equal_time_applies_higher_outcome_and_leaves_lower() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let parent = object::hash(obj);
    let outpoint = votes[0].masternode_outpoint();
    let list = rekey_operator(&fx.list, &outpoint, 42);
    let now = now(&fx);
    let clock = GovClock::new(now, now);
    let lower =
        sign_operator_vote(outpoint, parent, vote::OUTCOME_YES, vote::SIGNAL_VALID, now, 42);
    let higher =
        sign_operator_vote(outpoint, parent, vote::OUTCOME_NO, vote::SIGNAL_VALID, now, 42);

    let mut m = Manager::new();
    assert_eq!(m.process_vote_at(&lower, &list, &clock, &p).to_request, Some(parent));
    assert_eq!(m.process_vote_at(&higher, &list, &clock, &p).to_request, Some(parent));
    assert_eq!(m.orphans(&parent).len(), 2);

    let out = m.process_object_at(obj, &list, &clock, true, &p, &lookup);
    assert!(out.ok && out.held);
    let state = m.object(&parent).expect("stored");
    assert!(state.file.has(&vote::hash(&higher)));
    assert!(!state.file.has(&vote::hash(&lower)));
    assert!(m.accepted_vote(&vote::hash(&higher)));
    assert!(!m.accepted_vote(&vote::hash(&lower)));
    assert_eq!(m.take_relay_queue().votes, vec![vote::hash(&higher)]);
    assert_eq!(m.take_notifications(), vec![vote_note(&higher), object_note(obj)]);
    let remaining = m.orphans(&parent);
    assert_eq!(remaining.len(), 1);
    assert_eq!(vote::hash(remaining[0].0), vote::hash(&lower));
}

// Core: governance/governance.cpp:388-424, governance/vote.cpp:265-269
#[test]
fn orphan_replay_with_equal_time_and_outcome_ties_in_ascending_order_key_order() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, _) = voted_proposal(&fx);
    let parent = object::hash(obj);
    let (_, list, voters) = funding_threshold_setup(&fx);
    let now = now(&fx);
    let clock = GovClock::new(now, now);

    // voters[0..4] have collaterals [1; 32] < [2; 32] < [3; 32] < [4; 32].
    // The first three share (now, OUTCOME_YES); the fourth is newer and has the largest outpoint.
    let v1 = sign_operator_vote(
        voters[0].0,
        parent,
        vote::OUTCOME_YES,
        vote::SIGNAL_VALID,
        now,
        voters[0].1,
    );
    let v2 = sign_operator_vote(
        voters[1].0,
        parent,
        vote::OUTCOME_YES,
        vote::SIGNAL_VALID,
        now,
        voters[1].1,
    );
    let v3 = sign_operator_vote(
        voters[2].0,
        parent,
        vote::OUTCOME_YES,
        vote::SIGNAL_VALID,
        now,
        voters[2].1,
    );
    let v4_newer = sign_operator_vote(
        voters[3].0,
        parent,
        vote::OUTCOME_YES,
        vote::SIGNAL_VALID,
        checked_time(now, 10),
        voters[3].1,
    );

    // Insert in scrambled order so insertion order differs from ascending order-key order.
    let mut m = Manager::new();
    for v in [&v3, &v1, &v4_newer, &v2] {
        assert_eq!(m.process_vote_at(v, &list, &clock, &p).to_request, Some(parent));
    }
    let out = m.process_object_at(obj, &list, &clock, true, &p, &lookup);
    assert!(out.ok && out.held);
    let state = m.object(&parent).expect("stored");
    for v in [&v1, &v2, &v3, &v4_newer] {
        assert!(state.file.has(&vote::hash(v)));
    }
    assert!(m.orphans(&parent).is_empty());
    assert_eq!(
        m.take_relay_queue().votes,
        vec![vote::hash(&v4_newer), vote::hash(&v1), vote::hash(&v2), vote::hash(&v3)]
    );
}

// Core: governance/governance.h:176-192, governance/governance.cpp:101-109
#[test]
fn orphan_store_defaults_to_max_cache_size_one_million() {
    assert_eq!(dash_governance::manager::MAX_CACHE_SIZE, 1_000_000);
    assert_eq!(Manager::new().orphans.max_size(), dash_governance::manager::MAX_CACHE_SIZE);
}

// Core: governance/governance.cpp:354-360
#[test]
fn funding_threshold_expiry_uses_wall_clock_not_adjusted_clock() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, list, voters) = funding_threshold_setup(&fx);
    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let mut m = Manager::new();
    m.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut m, &base, &list, &clock, &p, &lookup, true);

    let trigger = signed_trigger(&base, base.data().clone(), checked_time(now, 5));
    let hash = object::hash(&trigger);
    for &(outpoint, key_byte) in &voters[..2] {
        let v = sign_operator_vote(
            outpoint,
            hash,
            vote::OUTCOME_YES,
            vote::SIGNAL_FUNDING,
            now,
            key_byte,
        );
        assert_eq!(m.process_vote_at(&v, &list, &clock, &p).to_request, Some(hash));
    }

    // Wall clock is past expiry while adjusted clock is still `now`: refused.
    let wall_past = GovClock::new(checked_time(now, ORPHAN_EXPIRATION + 1), now);
    let rejected = m.process_object_at(&trigger, &list, &wall_past, true, &p, &lookup);
    assert!(rejected.ok && !rejected.held && !rejected.postponed);

    // At the exact wall-clock expiry edge (`expiration < now` is false): taken.
    let wall_edge = GovClock::new(checked_time(now, ORPHAN_EXPIRATION), now);
    let taken = m.process_object_at(&trigger, &list, &wall_edge, true, &p, &lookup);
    assert!(taken.ok && taken.held && !taken.postponed);
}

// Core: governance/governance.cpp:361-367
#[test]
fn funding_threshold_uses_evonode_voting_weight_of_four() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let base = fx
        .objects
        .iter()
        .map(|(o, _)| o)
        .find(|o| object::object_type(o) == TRIGGER)
        .expect("trigger")
        .clone();
    let mut list = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    let signer = fx.list.get_by_collateral(&base.masternode_outpoint()).expect("signer").clone();
    let mut cold = (*signer.cold).clone();
    cold.pub_key_operator = testkit::operator_key(42, BlsSchemeKind::Basic);
    let mut signer = (*signer).clone();
    signer.internal_id = 100;
    signer.cold = Arc::new(testkit::fresh(cold));
    list.insert_for_tests(Arc::new(signer));

    // 1 regular signer + 1 Evo (weight 4) + 35 regular (weight 35) = 40 -> threshold 4.
    let mut evo = (*testkit::dmn(1, MnType::Evo)).clone();
    let mut evo_cold = (*evo.cold).clone();
    evo_cold.version = 2;
    evo_cold.pub_key_operator = testkit::operator_key(101, BlsSchemeKind::Basic);
    evo.cold = Arc::new(testkit::fresh(evo_cold));
    let evo_outpoint = evo.collateral;
    list.insert_for_tests(Arc::new(evo));

    let mut reg_outpoint = None;
    for n in 2u8..=36 {
        let mut dmn = (*testkit::dmn(n, MnType::Regular)).clone();
        let mut cold = (*dmn.cold).clone();
        cold.version = 2;
        cold.pub_key_operator = testkit::operator_key(100 + n, BlsSchemeKind::Basic);
        dmn.cold = Arc::new(testkit::fresh(cold));
        if n == 2 {
            reg_outpoint = Some(dmn.collateral);
        }
        list.insert_for_tests(Arc::new(dmn));
    }
    let reg_outpoint = reg_outpoint.expect("regular voter");
    assert_eq!(list.counts().valid_weighted, 40);

    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let trigger = signed_trigger(&base, base.data().clone(), checked_time(now, 5));
    let hash = object::hash(&trigger);

    // One regular vote (weight 1 < 4) is not enough.
    let mut reg_mgr = Manager::new();
    reg_mgr.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut reg_mgr, &base, &list, &clock, &p, &lookup, true);
    let reg_vote =
        sign_operator_vote(reg_outpoint, hash, vote::OUTCOME_YES, vote::SIGNAL_FUNDING, now, 102);
    assert_eq!(reg_mgr.process_vote_at(&reg_vote, &list, &clock, &p).to_request, Some(hash));
    let refused = reg_mgr.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(refused.ok && !refused.held && !refused.postponed);

    // One Evo vote (weight 4 >= 4) reaches the threshold alone.
    let mut evo_mgr = Manager::new();
    evo_mgr.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut evo_mgr, &base, &list, &clock, &p, &lookup, true);
    let evo_vote =
        sign_operator_vote(evo_outpoint, hash, vote::OUTCOME_YES, vote::SIGNAL_FUNDING, now, 101);
    assert_eq!(evo_mgr.process_vote_at(&evo_vote, &list, &clock, &p).to_request, Some(hash));
    let taken = evo_mgr.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(taken.ok && taken.held && !taken.postponed);
}

// Core: governance/governance.cpp:370-372
#[test]
fn funding_threshold_uses_valid_weighted_count_excluding_banned_masternodes() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (base, mut list, voters) = funding_threshold_setup(&fx);
    // Add 5 PoSe-banned Evo masternodes (+20 total weight, +0 valid weight):
    // valid_weighted stays 20 (threshold 2) while total_weighted rises to 40 (would need 4).
    for n in 40u8..45 {
        let mut dmn = (*testkit::dmn(n, MnType::Evo)).clone();
        dmn.hot.ban_if_not_banned(list.height());
        list.insert_for_tests(Arc::new(dmn));
    }
    assert_eq!(list.counts().valid_weighted, 20);
    assert_eq!(list.counts().total_weighted, 40);

    let sb = Superblock::parse(&base, &p).expect("superblock");
    let now = base.time();
    let clock = GovClock::new(now, now);
    let mut m = Manager::new();
    m.updated_block_tip(checked_height(sb.height, -1), &list, &clock, true, &p, &lookup);
    fill_trigger_rate_ring(&mut m, &base, &list, &clock, &p, &lookup, true);

    let trigger = signed_trigger(&base, base.data().clone(), checked_time(now, 5));
    let hash = object::hash(&trigger);
    for &(outpoint, key_byte) in &voters[..2] {
        let v = sign_operator_vote(
            outpoint,
            hash,
            vote::OUTCOME_YES,
            vote::SIGNAL_FUNDING,
            now,
            key_byte,
        );
        assert_eq!(m.process_vote_at(&v, &list, &clock, &p).to_request, Some(hash));
    }
    let taken = m.process_object_at(&trigger, &list, &clock, true, &p, &lookup);
    assert!(taken.ok && taken.held && !taken.postponed);
}

/// A trigger whose schedule does not read is logged by `ParsePaymentSchedule` each time it is read;
/// `AddTrigger`, which only a stored trigger reaches unread, adds its own line for any trigger it
/// cannot build.
// Core: governance/superblock.cpp:178-224, :484-492; governance/governance.cpp:1118-1134 v24.0.7
#[test]
fn a_trigger_that_makes_no_superblock_is_logged() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let base = fx.objects.iter().map(|(o, _)| o).find(|o| object::object_type(o) == TRIGGER);
    let base = base.expect("trigger");
    let list = trigger_list(&fx, base);
    let text = String::from_utf8(base.data().clone()).expect("JSON text");
    let hashes = text.split("\"proposal_hashes\": \"").nth(1).expect("hashes");
    let first = hashes.split(['|', '"']).next().expect("a hash");
    let bad_hash = with_data(base, text.replace(first, "zz").as_bytes());
    let line = "CSuperblock::ParsePaymentSchedule -- Invalid proposal hash: zz".to_owned();
    let mut m = Manager::new();
    let out = m.process_object(&bad_hash, &list, base.time(), true, &p, &lookup);
    assert!(!out.ok && !out.held);
    assert_eq!(m.take_log(), std::slice::from_ref(&line));

    let off_height = with_data(
        base,
        text.replace("\"event_block_height\": 180", "\"event_block_height\": 181").as_bytes(),
    );
    let refused = "SuperblockManager::AddTrigger -- Error creating superblock:";
    for (obj, want) in [
        (&bad_hash, vec![line.clone(), format!("{refused} {line}")]),
        (&off_height, vec![format!("{refused} CSuperblock: invalid event_block_height")]),
        (base, vec![]),
    ] {
        let hash = object::hash(obj);
        let state = StoreState {
            objects: [(hash, (obj.clone(), ObjectState::new(TRIGGER, hash)))].into(),
            ..StoreState::default()
        };
        let mut m = Manager::new();
        m.load_cache(state, 179, &fx.list, &GovClock::default(), false, &p);
        assert_eq!(m.take_log(), want);
        assert_eq!(m.superblocks().get(&hash).is_some(), want.is_empty());
    }
}

/// A listed masternode's vote with a signal that has no name is refused and logged with the
/// number, straight away and as a replayed orphan; a vote from no listed masternode is refused
/// before its signal is read.
// Core: governance/object.cpp:388-414; governance/vote.cpp:86 v24.0.7
#[test]
fn a_vote_with_an_unknown_signal_is_logged() {
    let fx = fixture();
    let p = params();
    let lookup = Collaterals::new(&fx, 6);
    let (obj, votes) = voted_proposal(&fx);
    let with_signal = |signal: i32| {
        GovVote::new(
            votes[0].masternode_outpoint(),
            votes[0].parent_hash(),
            votes[0].outcome(),
            VoteSignal::new(signal as u32),
            votes[0].time(),
            Vec::new(),
        )
    };
    let line = |signal: i32| {
        format!("CGovernanceVoting::ConvertSignalToString -- ERROR: Unknown signal {signal}")
    };
    let mut m = Manager::new();
    m.process_object(obj, &fx.list, now(&fx), true, &p, &lookup);
    m.take_log();
    for (signal, want) in [(5, vec![line(5)]), (-1, vec![line(-1)]), (0, vec![]), (4, vec![])] {
        assert!(m.process_vote(&with_signal(signal), &fx.list, now(&fx), &p).result.is_err());
        assert_eq!(m.take_log(), want);
    }
    let none = MnList::new(*fx.list.block_hash(), fx.list.height(), 0);
    assert!(m.process_vote(&with_signal(5), &none, now(&fx), &p).result.is_err());
    assert!(m.take_log().is_empty());

    // A vote like that is not kept as an orphan when it arrives, but a cache file can hold one.
    let mut m = Manager::new();
    let parent = object::hash(obj);
    assert!(m.process_vote(&with_signal(7), &fx.list, now(&fx), &p).result.is_err());
    assert!(m.orphans(&parent).is_empty());
    let state = StoreState {
        orphans: vec![(parent, (with_signal(7), checked_time(now(&fx), 600)))],
        ..StoreState::default()
    };
    m.load_cache(state, 0, &fx.list, &GovClock::default(), false, &p);
    assert!(m.take_log().is_empty(), "no object yet");
    m.process_object(obj, &fx.list, now(&fx), true, &p, &lookup);
    assert_eq!(m.take_log(), [line(7)]);
}
