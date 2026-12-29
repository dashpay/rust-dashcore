//! The in-memory v24 `CGovernanceManager` state machine.
//!
//! The manager owns held objects, postponed objects, orphan votes, the accepted-vote map, trigger
//! rate records and the [`SuperblockSet`]. It performs no I/O and receives the tip
//! list, clock, sync state and collateral index as arguments. Its object and vote transitions are
//! the harness model in `node-l1/src/gov.rs`, which was checked against Core's v24 manager.
//!
//! Core cites are read at the oracle pin (dash-oracle-sys/pins.txt).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_consensus::core_serialize;
use dash_dml::MnList;
use dash_primitives::{GovObject, GovVote};

use crate::GovParams;
use crate::exception::{ExceptionType, GovException};
use crate::object::{self, Check, FoundCollateral, Validity};
use crate::rate::{
    LastObjectRecord, MAX_TIME_FUTURE_DEVIATION, masternode_rate_check, orphan_deadline,
    trigger_time_in_range,
};
use crate::strings::hash_hex;
use crate::superblocks::{AtTip, Objects, SuperblockSet, TriggerStatus, check_trigger_logged};
use crate::tally::{ObjectState, OutpointKey, outpoint_key};
use crate::vote;

pub mod cache;
mod clean;
mod orphans;
pub mod relay;
mod signer;
mod state;
pub mod sync;
mod tip;

pub use cache::{CacheMap, CacheMultiMap, MAX_CACHE_SIZE};
pub use relay::RelayQueue;
pub use signer::{LocalAdd, Submitted};
pub use state::{StoreState, TriggerView};
pub use sync::Inventory;

/// The two Core time domains used by governance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GovClock {
    /// `GetTime()`; used for deletion and orphan maintenance.
    pub now: i64,
    /// `GetAdjustedTime()`; used for validity and rate checks.
    pub adjusted: i64,
}

impl GovClock {
    pub const fn new(now: i64, adjusted: i64) -> Self {
        Self {
            now,
            adjusted,
        }
    }
}

/// `g_txindex->FindTx` plus the active-chain confirmation information used by
/// `IsCollateralValid`.
// Core: governance/object.cpp:791-879
pub trait CollateralLookup {
    fn find_collateral(&self, txid: &[u8; 32]) -> Option<FoundCollateral<'_>>;
}

/// `BumpAssetLastTime`'s argument on a kept object.
pub const ADD_OBJECT_BUMP: &str = "CGovernanceManager::AddGovernanceObject";

/// Core's ten-minute `GOVERNANCE_ORPHAN_EXPIRATION_TIME`.
// Core: governance/governance.cpp:41
pub const ORPHAN_EXPIRATION: i64 = 600;

/// Core's `RELIABLE_PROPAGATION_TIME`: the margin below the future limit that peers with a
/// lagging clock need before they accept a trigger.
// Core: governance/governance.cpp:44
const RELIABLE_PROPAGATION_TIME: i64 = 60;

/// The result of `ProcessObject`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectOutcome {
    pub hash: [u8; 32],
    /// Core's return value, also true for seen, postponed and rate-limited objects.
    pub ok: bool,
    /// Present in the held map, including objects marked for deletion.
    pub held: bool,
    pub postponed: bool,
}

/// `ProcessVote`'s answer and the parent to request for a newly stored orphan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteOutcome {
    pub hash: [u8; 32],
    /// `Ok(false)` is ignored without an exception; an error carries Core's peer penalty.
    pub result: Result<bool, GovException>,
    pub to_request: Option<[u8; 32]>,
}

/// Inventory hash emitted to the node runtime. Wire inventory typing is owned by the node layer.
pub type Inv = [u8; 32];

/// Metadata operation emitted alongside a governance mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetaOp {
    RemoveObject([u8; 32]),
    AddVote([u8; 32]),
    /// `CMasternodeMetaMan::AddGovernanceVote(proTxHash, nGovernanceObjectHash)`.
    AddGovernanceVote {
        pro_tx_hash: [u8; 32],
        object: [u8; 32],
    },
}

/// A `CMainSignals` governance notification, recorded where Core sends it under the governance
/// lock and taken in that order by `take_notifications`: `GetHash()` in internal order, then the
/// `core_serialize` of what Core publishes (DEC-2256).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notification {
    /// `NotifyGovernanceObject`: the object's hash and its `Governance::Object`.
    // Core: governance/governance.cpp:493-494
    Object([u8; 32], Arc<[u8]>),
    /// `NotifyGovernanceVote`: the vote's hash and the vote.
    // Core: governance/object.cpp:477-479
    Vote([u8; 32], Arc<[u8]>),
}

impl Notification {
    fn object(hash: [u8; 32], obj: &GovObject) -> Self {
        Self::Object(hash, core_serialize(obj).into())
    }

    fn vote(hash: [u8; 32], vote: &GovVote) -> Self {
        Self::Vote(hash, core_serialize(vote).into())
    }
}

/// Effects that the node runtime applies after releasing the governance state lock. The runtime
/// announces `relay_objects` before `relay_votes`, so an added object goes out before the orphan
/// votes it replayed, as in Core's single relay queue.
// Core: governance/governance.cpp:485, 491
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    pub relay_objects: Vec<Inv>,
    pub relay_votes: Vec<Inv>,
    /// Erased object hashes for the caller's information. Core takes no request action here.
    pub forget_requests: Vec<Inv>,
    pub sync_bumps: Vec<&'static str>,
    pub meta: Vec<MetaOp>,
    pub request_parent: Option<Inv>,
    /// The data of each trigger `SuperblockManager::Clean` dropped, in its order, `None` for one
    /// without its object; for the caller's log.
    pub cleaned_triggers: Vec<Option<Vec<u8>>>,
}

/// In-memory v24 governance manager.
#[derive(Clone, Debug, Default)]
pub struct Manager {
    objects: BTreeMap<[u8; 32], ObjectState>,
    postponed: BTreeMap<[u8; 32], GovObject>,
    superblocks: SuperblockSet,
    /// Core's `cmapVoteToObject`: each accepted vote's hash to its parent object's hash.
    // Core: governance/governance.cpp:120
    accepted_votes: CacheMap<[u8; 32], [u8; 32]>,
    /// Core's `cmmapOrphanVotes`.
    // Core: governance/governance.h:176-192
    orphans: orphans::OrphanStore,
    last_object: BTreeMap<OutpointKey, LastObjectRecord>,
    /// Core's `nCachedBlockHeight`; set to the tip height by `load_cache` and advanced by
    /// `updated_block_tip`.
    cached_height: i32,
    object_meta: BTreeMap<[u8; 32], (i32, i64)>,
    erased: BTreeMap<[u8; 32], i64>,
    relay: relay::RelayQueue,
    meta: Vec<MetaOp>,
    /// `BumpAssetLastTime` calls of kept objects, drained by `take_sync_bumps`.
    bumps: Vec<&'static str>,
    /// Drained by `take_notifications`.
    notifications: Vec<Notification>,
    /// Drained by `take_log`.
    log: Vec<String>,
    object_data: BTreeMap<[u8; 32], GovObject>,
    last_mn_list: Option<MnList>,
    generation: u64,
    /// Core's `setAdditionalRelayObjects`; not part of the store.
    additional_relay: BTreeSet<[u8; 32]>,
}

impl Manager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn objects(&self) -> &BTreeMap<[u8; 32], ObjectState> {
        &self.objects
    }

    pub fn object(&self, hash: &[u8; 32]) -> Option<&ObjectState> {
        self.objects.get(hash)
    }

    pub fn postponed(&self) -> &BTreeMap<[u8; 32], GovObject> {
        &self.postponed
    }

    /// The held objects created at or after `more_than_time`, in hash order, then, with
    /// `include_postponed`, the postponed ones by the same test, in hash order. Every held object
    /// has its body, as Core's `Assert(govobj)` requires.
    // Core: governance/governance.cpp:721-741
    pub fn all_newer_than(&self, more_than_time: i64, include_postponed: bool) -> Vec<&GovObject> {
        let held = self.objects.keys().map(|hash| &self.object_data[hash]);
        let postponed = self.postponed.values().filter(|_| include_postponed);
        held.chain(postponed).filter(|obj| obj.time() >= more_than_time).collect()
    }

    pub fn superblocks(&self) -> &SuperblockSet {
        &self.superblocks
    }

    /// The republish generation. It moves on every mutation that can change [`TriggerView`]: an
    /// added or refused object, a trigger vote, the tip work, a synced `check_and_remove` and a
    /// vote removal; never on a proposal vote, which affects no trigger.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Set the cache-loaded flag exposed through `AtTip`.
    pub fn set_loaded(&mut self, loaded: bool) {
        self.superblocks.set_loaded(loaded);
    }

    pub fn accepted_vote(&self, hash: &[u8; 32]) -> bool {
        self.accepted_votes.contains_key(hash)
    }

    /// `cmapVoteToObject.GetSize()`.
    // Core: governance/governance.cpp:239-243
    pub fn vote_index_len(&self) -> usize {
        self.accepted_votes.len()
    }

    /// `mapErasedGovernanceObjects.size()`.
    // Core: governance/governance.cpp:1187, :1223
    pub fn erased_len(&self) -> usize {
        self.erased.len()
    }

    pub fn orphans(&self, parent: &[u8; 32]) -> Vec<(&GovVote, i64)> {
        self.orphans.get_all(parent).into_iter().map(|i| (&i.vote, i.expiry)).collect()
    }

    pub fn orphan_count(&self) -> usize {
        self.orphans.len()
    }

    pub fn orphan_parents(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.orphans.parents()
    }

    fn remove_orphan_parent(&mut self, parent: &[u8; 32]) {
        self.orphans.erase_parent(parent);
    }

    #[cfg(test)]
    fn set_orphan_capacity_for_test(&mut self, max_size: usize) {
        self.orphans.set_max_size(max_size);
    }

    pub fn last_object_record(&self, key: &OutpointKey) -> Option<&LastObjectRecord> {
        self.last_object.get(key)
    }

    /// Build GV1a's adapter over this manager's superblocks and object state.
    pub fn at_tip<'a>(
        &'a mut self,
        list: &'a MnList,
        now: i64,
        params: &'a GovParams,
    ) -> AtTip<'a, BTreeMap<[u8; 32], ObjectState>> {
        AtTip {
            set: &self.superblocks,
            objects: &mut self.objects,
            list,
            now,
            params,
        }
    }

    /// Process an object with S1's per-call list-height semantics. Runtime callers use
    /// `process_object_at` after `updated_block_tip` for Core's cached-height path.
    // Core: governance/governance.cpp:265-338
    pub fn process_object<L: CollateralLookup + ?Sized>(
        &mut self,
        obj: &GovObject,
        list: &MnList,
        now: i64,
        synced: bool,
        params: &GovParams,
        lookup: &L,
    ) -> ObjectOutcome {
        self.process_object_inner(
            obj,
            list,
            synced,
            params,
            lookup,
            (GovClock::new(now, now), list.height()),
        )
    }

    /// `ProcessObject` with Core's wall and adjusted clocks supplied separately.
    // Core: governance/governance.cpp:265-338, 869-881
    pub fn process_object_at<L: CollateralLookup + ?Sized>(
        &mut self,
        obj: &GovObject,
        list: &MnList,
        clock: &GovClock,
        synced: bool,
        params: &GovParams,
        lookup: &L,
    ) -> ObjectOutcome {
        self.process_object_inner(obj, list, synced, params, lookup, (*clock, self.cached_height))
    }

    fn process_object_inner<L: CollateralLookup + ?Sized>(
        &mut self,
        obj: &GovObject,
        list: &MnList,
        synced: bool,
        params: &GovParams,
        lookup: &L,
        context: (GovClock, i32),
    ) -> ObjectOutcome {
        let (clock, trigger_height) = context;
        let hash = object::hash(obj);
        let outcome = |ok, held, postponed| ObjectOutcome {
            hash,
            ok,
            held,
            postponed,
        };
        if self.objects.contains_key(&hash)
            || self.postponed.contains_key(&hash)
            || self.erased.contains_key(&hash)
        {
            return outcome(
                true,
                self.objects.contains_key(&hash),
                self.postponed.contains_key(&hash),
            );
        }

        let obj_type = object::object_type(obj);
        // Core: governance/governance.cpp:280-292
        if obj_type == object::TRIGGER {
            match check_trigger_logged(obj, trigger_height, params, &mut self.log) {
                TriggerStatus::Live => {}
                TriggerStatus::Malformed => return outcome(false, false, false),
                TriggerStatus::NotLive => return outcome(true, false, false),
            }
        }
        // Core: governance/governance.cpp:298-308, 316-323
        let gated = obj_type == object::TRIGGER;
        let key = outpoint_key(&obj.masternode_outpoint());
        let mut bypassed = false;
        if gated {
            let rc = masternode_rate_check(
                obj.time(),
                clock.adjusted,
                self.last_object.get_mut(&key),
                false,
                true,
                params,
            );
            if !rc.ok
                && !(trigger_time_in_range(obj.time(), clock.adjusted, params)
                    && self.orphan_votes_reach_funding_threshold(hash, list, &clock, params))
            {
                return outcome(true, false, false);
            }
            bypassed = rc.bypassed;
        }

        let found = lookup.find_collateral(&object::txid_bytes(&obj.collateral_hash()));
        let check = Check::Collateral {
            list,
            found,
        };
        let Validity {
            valid,
            missing_confirmations,
            bad_signature,
            ..
        } = object::is_valid_locally(obj, false, check, params);
        if bad_signature {
            self.log.push(object::BAD_SIGNATURE_LOG.to_owned());
        }
        if bypassed
            && valid
            && !masternode_rate_check(
                obj.time(),
                clock.adjusted,
                self.last_object.get_mut(&key),
                true,
                true,
                params,
            )
            .ok
            && !(trigger_time_in_range(obj.time(), clock.adjusted, params)
                && self.orphan_votes_reach_funding_threshold(hash, list, &clock, params))
        {
            return outcome(true, false, false);
        }
        if !valid {
            if missing_confirmations {
                self.postponed.insert(hash, obj.clone());
                return outcome(true, false, true);
            }
            return outcome(false, false, false);
        }

        let (result, added) = self.add_object_at(obj, list, &clock, synced, params, trigger_height);
        if synced && added && self.objects.get(&hash).is_some_and(|state| !state.cached_delete) {
            self.relay_object(hash);
        }
        result
    }

    // Core: governance/governance.cpp:340-386
    fn orphan_votes_reach_funding_threshold(
        &self,
        hash: [u8; 32],
        list: &MnList,
        clock: &GovClock,
        params: &GovParams,
    ) -> bool {
        let mut yes_votes = Vec::new();
        let mut voters = BTreeSet::new();
        let mut max_weight: i32 = 0;
        for item in self.orphans.get_all(&hash) {
            if item.expiry < clock.now
                || vote::signal(&item.vote) != vote::SIGNAL_FUNDING
                || vote::outcome(&item.vote) != vote::OUTCOME_YES
            {
                continue;
            }
            let outpoint = item.vote.masternode_outpoint();
            let Some(dmn) = list.get_by_collateral(&outpoint) else {
                continue;
            };
            let key = outpoint_key(&outpoint);
            let weight = dmn.weight() as i32;
            yes_votes.push((&item.vote, key, weight));
            if voters.insert(key) {
                max_weight = max_weight.saturating_add(weight);
            }
        }
        let threshold = signer::funding_threshold(list, params);
        if max_weight < threshold {
            return false;
        }
        voters.clear();
        let mut weight: i32 = 0;
        for (vote, key, mn_weight) in yes_votes {
            if !voters.insert(key) || !vote::is_valid(vote, list, false, clock.adjusted, params) {
                continue;
            }
            weight = weight.saturating_add(mn_weight);
            if weight >= threshold {
                return true;
            }
        }
        false
    }

    /// Decode and process one network `govobj` message. Bytes after the object in the
    /// stream are ignored, as in the harness model.
    pub fn process_object_message<L: CollateralLookup + ?Sized>(
        &mut self,
        message: &[u8],
        list: &MnList,
        now: i64,
        synced: bool,
        params: &GovParams,
        lookup: &L,
    ) -> Option<ObjectOutcome> {
        let obj = object::decode_network(&mut &message[..])?;
        Some(self.process_object(&obj, list, now, synced, params, lookup))
    }

    fn add_object_at(
        &mut self,
        obj: &GovObject,
        list: &MnList,
        clock: &GovClock,
        synced: bool,
        params: &GovParams,
        trigger_height: i32,
    ) -> (ObjectOutcome, bool) {
        let hash = object::hash(obj);
        // Core: governance/governance.cpp:455-460
        if self.objects.contains_key(&hash) {
            let outcome = ObjectOutcome {
                hash,
                ok: true,
                held: true,
                postponed: false,
            };
            return (outcome, false);
        }
        let obj_type = object::object_type(obj);
        // Core: governance/governance.cpp:426-496
        let mut state = ObjectState::new(obj_type, hash);
        state.update_sentinel(list, clock.now, params);

        if obj_type == object::TRIGGER {
            // Core: governance/governance.cpp:468-477, 834-845
            // Count only triggers AddTrigger keeps.
            if self.superblocks.add_trigger_logged(obj, trigger_height, params, &mut self.log) {
                let key = outpoint_key(&obj.masternode_outpoint());
                let record = self.last_object.entry(key).or_default();
                record.buffer.add(obj.time());
                record.status_ok = true;
                self.schedule_trigger_relay(hash, obj.time(), clock.now);
            } else {
                state.mark_for_deletion(clock.now);
                self.objects.insert(hash, state);
                self.object_meta.insert(hash, (obj_type, obj.time()));
                self.object_data.insert(hash, obj.clone());
                self.generation = self.generation.wrapping_add(1);
                let outcome = ObjectOutcome {
                    hash,
                    ok: true,
                    held: true,
                    postponed: false,
                };
                return (outcome, false);
            }
        }

        self.check_orphan_votes_at(hash, &mut state, list, clock, synced, params);
        self.objects.insert(hash, state);
        self.object_meta.insert(hash, (obj_type, obj.time()));
        self.object_data.insert(hash, obj.clone());
        self.generation = self.generation.wrapping_add(1);
        let outcome = ObjectOutcome {
            hash,
            ok: true,
            held: true,
            postponed: false,
        };
        // Core: governance/governance.cpp:487
        self.bumps.push(ADD_OBJECT_BUMP);
        // Core: governance/governance.cpp:491-494
        self.notifications.push(Notification::object(hash, obj));
        (outcome, true)
    }

    /// Queue a kept trigger created too close to the future limit for a later re-announcement.
    // Core: governance/governance.cpp:847-860
    fn schedule_trigger_relay(&mut self, hash: [u8; 32], creation_time: i64, now: i64) {
        let limit =
            now.saturating_add(MAX_TIME_FUTURE_DEVIATION).saturating_sub(RELIABLE_PROPAGATION_TIME);
        if creation_time > limit {
            self.additional_relay.insert(hash);
        }
    }

    /// Re-announce scheduled triggers once they have aged past the propagation margin. Unknown
    /// and out-of-window objects are dropped without relay; ones still too new stay queued.
    // Core: governance/governance.cpp:1023-1054
    fn relay_additional_objects(&mut self, adjusted: i64, params: &GovParams) {
        let cycle = i64::from(params.superblock_cycle()).saturating_mul(params.target_spacing());
        let future = adjusted.saturating_add(MAX_TIME_FUTURE_DEVIATION);
        let past = adjusted.saturating_sub(cycle.saturating_mul(2));
        let ready = future.saturating_sub(RELIABLE_PROPAGATION_TIME);
        for hash in std::mem::take(&mut self.additional_relay) {
            let Some(timestamp) = self.object_data.get(&hash).map(GovObject::time) else {
                continue;
            };
            if !(past..=future).contains(&timestamp) {
                continue;
            }
            if timestamp <= ready {
                self.relay_object(hash);
            } else {
                self.additional_relay.insert(hash);
            }
        }
    }

    /// `ProcessVote` over a decoded vote. `to_request` is set whenever a valid orphan is newly
    /// kept. A successfully replayed orphan is indexed, and queued for relay only when it was
    /// not indexed before and the manager is synced. Every accepted vote queues its masternode
    /// meta for `take_meta`.
    // Core: governance/governance.cpp:934-987
    pub fn process_vote(
        &mut self,
        vote: &GovVote,
        list: &MnList,
        now: i64,
        params: &GovParams,
    ) -> VoteOutcome {
        self.process_vote_at(vote, list, &GovClock::new(now, now), params)
    }

    /// `ProcessVote` with separate wall and adjusted clocks. An accepted vote queues
    /// `MetaOp::AddGovernanceVote` for `take_meta` and its notification for `take_notifications`;
    /// one on a trigger also moves the republish generation.
    // Core: governance/governance.cpp:934-987; governance/vote.cpp:213-252
    pub fn process_vote_at(
        &mut self,
        vote: &GovVote,
        list: &MnList,
        clock: &GovClock,
        params: &GovParams,
    ) -> VoteOutcome {
        let hash = vote::hash(vote);
        let parent = object::txid_bytes(&vote.parent_hash());
        let outcome = |result, to_request| VoteOutcome {
            hash,
            result,
            to_request,
        };
        // Core: governance/governance.cpp:946-950
        if self.accepted_votes.contains_key(&hash) {
            return outcome(Ok(false), None);
        }
        let Some(state) = self.objects.get_mut(&parent) else {
            const F: &str = "CGovernanceManager::ProcessVote";
            let short = object::outpoint_short(&vote.masternode_outpoint());
            // Core: governance/governance.cpp:954-960
            if !vote::is_valid_for_unknown_parent(vote, list, clock.adjusted, params) {
                let msg = format!(
                    "{F} -- Invalid vote for unknown parent object {}, MN outpoint = {short}, vote hash = {}",
                    hash_hex(&parent),
                    hash_hex(&hash)
                );
                let alias = list.is_collateral_alias(&vote.masternode_outpoint());
                let penalty = if alias {
                    0
                } else {
                    20
                };
                return outcome(
                    Err(GovException::new(ExceptionType::PermanentError, &msg, penalty)),
                    None,
                );
            }
            let msg = format!(
                "{F} -- Unknown parent object {}, MN outpoint = {short}",
                hash_hex(&parent)
            );
            // Core: governance/governance.cpp:967-969
            let to_request = self
                .orphans
                .insert(parent, vote.clone(), orphan_deadline(clock.now))
                .then_some(parent);
            return outcome(Err(GovException::new(ExceptionType::Warning, &msg, 0)), to_request);
        };
        // Core: governance/governance.cpp:976-987
        if state.cached_delete || state.expired {
            return outcome(Ok(false), None);
        }
        let trigger = state.obj_type == object::TRIGGER;
        self.log.extend(unknown_signal_line(vote, list));
        let result = state.process_vote(vote, list, true, clock.adjusted, params).map(|pro_tx| {
            self.accepted_votes.insert(hash, parent);
            // Core: governance/object.cpp:471
            self.meta.push(MetaOp::AddGovernanceVote {
                pro_tx_hash: *pro_tx.as_bytes(),
                object: parent,
            });
            // Core: governance/object.cpp:471-479
            self.notifications.push(Notification::vote(hash, vote));
            // A proposal's votes affect no trigger, so the published view stays.
            if trigger {
                self.generation = self.generation.wrapping_add(1);
            }
            true
        });
        outcome(result, None)
    }

    /// Decode and process a vote using the legacy single-clock wrapper.
    pub fn process_vote_message(
        &mut self,
        message: &[u8],
        list: &MnList,
        now: i64,
        params: &GovParams,
    ) -> Option<VoteOutcome> {
        let vote = vote::decode_network(message)?;
        Some(self.process_vote(&vote, list, now, params))
    }

    /// Decode and process a vote with separate wall and adjusted clocks.
    pub fn process_vote_message_at(
        &mut self,
        message: &[u8],
        list: &MnList,
        clock: &GovClock,
        params: &GovParams,
    ) -> Option<VoteOutcome> {
        let vote = vote::decode_network(message)?;
        Some(self.process_vote_at(&vote, list, clock, params))
    }

    fn check_orphan_votes_at(
        &mut self,
        hash: [u8; 32],
        state: &mut ObjectState,
        list: &MnList,
        clock: &GovClock,
        synced: bool,
        params: &GovParams,
    ) {
        // Core: governance/governance.cpp:388-424. Expiry is strict (`expiration < now`), on the
        // local clock (:406).
        let mut items: Vec<_> = self.orphans.get_all(&hash).into_iter().cloned().collect();
        items.sort_by_key(|item| std::cmp::Reverse((item.vote.time(), vote::outcome(&item.vote))));
        for item in items {
            if item.expiry < clock.now {
                self.orphans.erase_item(&hash, &item);
                continue;
            }
            self.log.extend(unknown_signal_line(&item.vote, list));
            if let Ok(pro_tx) = state.process_vote(&item.vote, list, false, clock.adjusted, params)
            {
                // Core: governance/object.cpp:471
                self.meta.push(MetaOp::AddGovernanceVote {
                    pro_tx_hash: *pro_tx.as_bytes(),
                    object: hash,
                });
                // Core: governance/object.cpp:471-479
                let vote_hash = vote::hash(&item.vote);
                self.notifications.push(Notification::vote(vote_hash, &item.vote));
                // Core: governance/governance.cpp:414-416 (dashpay/dash#8112); RelayVote
                // :161-177
                if self.accepted_votes.insert(vote_hash, hash)
                    && synced
                    && list.get_by_collateral(&item.vote.masternode_outpoint()).is_some()
                {
                    self.relay_vote(vote_hash);
                }
                self.orphans.erase_item(&hash, &item);
            }
        }
    }

    /// Remove orphan entries whose expiry is before `now`, returning one parent hash per expired
    /// item (a parent can appear more than once).
    // Core: governance/governance.cpp:1258-1268
    pub fn cleanup_orphans(&mut self, now: i64) -> Vec<[u8; 32]> {
        self.cleanup_orphans_at(&GovClock::new(now, now))
    }

    /// Periodic orphan cleanup uses wall time (`GetTime`), independently of adjusted time.
    // Core: governance/governance.cpp:1258-1268
    pub fn cleanup_orphans_at(&mut self, clock: &GovClock) -> Vec<[u8; 32]> {
        self.orphans.cleanup(clock.now)
    }

    /// Recheck postponed proposals while `IsSynced()` is true. They stay queued while confirmations
    /// are missing; once valid, they are moved to the held map and their orphan votes are replayed.
    // Core: governance/governance.cpp:989-1020
    pub fn check_postponed_objects<L: CollateralLookup + ?Sized>(
        &mut self,
        list: &MnList,
        now: i64,
        synced: bool,
        params: &GovParams,
        lookup: &L,
    ) -> Vec<ObjectOutcome> {
        self.check_postponed_objects_at(list, &GovClock::new(now, now), synced, params, lookup)
    }

    /// Recheck postponed proposals with separate clock domains, then run the additional-relay
    /// pass on `clock.adjusted`. Both return early unless `synced` (Core's `IsSynced()`).
    // Core: governance/governance.cpp:989-1054
    pub fn check_postponed_objects_at<L: CollateralLookup + ?Sized>(
        &mut self,
        list: &MnList,
        clock: &GovClock,
        synced: bool,
        params: &GovParams,
        lookup: &L,
    ) -> Vec<ObjectOutcome> {
        if !synced {
            return Vec::new();
        }
        let hashes: Vec<_> = self.postponed.keys().copied().collect();
        let mut outcomes = Vec::new();
        for hash in hashes {
            let Some(obj) = self.postponed.get(&hash).cloned() else {
                continue;
            };
            let found = lookup.find_collateral(&object::txid_bytes(&obj.collateral_hash()));
            let validity = object::collateral_valid(&obj, found);
            if !validity.valid && validity.missing_confirmations {
                continue;
            }
            self.postponed.remove(&hash);
            if !validity.valid
                || !object::is_valid_locally(&obj, false, Check::NoCollateral, params).valid
            {
                outcomes.push(ObjectOutcome {
                    hash,
                    ok: false,
                    held: false,
                    postponed: false,
                });
                continue;
            }
            // Core: governance/governance.cpp:1007
            let (outcome, added) =
                self.add_object_at(&obj, list, clock, true, params, self.cached_height);
            if added && self.objects.get(&hash).is_some_and(|state| !state.cached_delete) {
                self.relay_object(hash);
            }
            outcomes.push(outcome);
        }
        self.relay_additional_objects(clock.adjusted, params);
        outcomes
    }
}

impl Objects for Manager {
    fn state(&self, hash: &[u8; 32]) -> Option<&ObjectState> {
        self.objects.get(hash)
    }

    fn state_mut(&mut self, hash: &[u8; 32]) -> Option<&mut ObjectState> {
        self.objects.get_mut(hash)
    }
}

/// The line `ConvertSignalToString` logs as `ProcessVote` refuses a listed masternode's vote with a
/// signal that has no name.
// Core: governance/object.cpp:409-414; governance/vote.cpp:86 v24.0.7
fn unknown_signal_line(vote: &GovVote, list: &MnList) -> Option<String> {
    let signal = vote::signal(vote);
    let named = (vote::SIGNAL_NONE..vote::SIGNAL_UNKNOWN).contains(&signal);
    (!named && list.get_by_collateral(&vote.masternode_outpoint()).is_some()).then(|| {
        format!("CGovernanceVoting::ConvertSignalToString -- ERROR: Unknown signal {signal}")
    })
}

#[cfg(test)]
mod tests;
