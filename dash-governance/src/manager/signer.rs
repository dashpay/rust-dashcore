//! The manager operations `GovernanceSigner` calls: the approved proposals, the data-hash lookup,
//! the local object add and the local vote (GS1 D5). Also `gobject submit`'s object.
//!
//! Core cites are read at the oracle pin (dash-oracle-sys/pins.txt).

use std::collections::BTreeMap;

use dash_dml::MnList;
use dash_primitives::{GovObject, GovVote, OutPoint};

use crate::GovParams;
use crate::manager::{CollateralLookup, Effects, GovClock, Manager, VoteOutcome};
use crate::object::{self, Check, LoadedType, PROPOSAL, TRIGGER};
use crate::rate::masternode_rate_check;
use crate::signer::{ApprovedProposal, arith_cmp};
use crate::tally::{VoteInstance, outpoint_key};
use crate::vote::SIGNAL_FUNDING;

/// What `AddGovernanceObject(govobj, "<local>")` did with the object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalAdd {
    /// `IsValidLocally` failed with this `strError`; nothing changed.
    Invalid(String),
    /// Already held; nothing changed.
    Duplicate,
    /// `AddTrigger` refused it: held, marked for deletion and not announced.
    Refused,
    /// Held and announced.
    Added,
}

/// What `gobject submit`'s checks and relay did with the object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// `IsValidLocally` failed with this `strError`; nothing changed.
    Invalid(String),
    /// Its collateral still needs confirmations: kept as postponed, and announced while synced.
    Postponed,
    /// Handed to `AddGovernanceObject`, which keeps no second copy of an object it holds.
    Added,
}

// Core: governance/governance.cpp:371-372, 1351-1352 v24.0.7
pub(super) fn funding_threshold(list: &MnList, p: &GovParams) -> i32 {
    let weighted = i32::try_from(list.counts().valid_weighted).unwrap_or(i32::MAX);
    p.min_quorum().max(weighted / 10)
}

impl Manager {
    /// `GetApprovedProposals(tip_mn_list)`: the proposals whose absolute FUNDING yes weight is at
    /// least `max(nGovernanceMinQuorum, m_valid_weighted / 10)`, by that weight descending and
    /// then by hash descending in `UintToArith256` order. Deleted and expired proposals count.
    // Core: governance/governance.cpp:1341-1372
    pub fn approved_proposals(&self, list: &MnList, p: &GovParams) -> Vec<ApprovedProposal<'_>> {
        let required = funding_threshold(list, p);
        let mut approved: Vec<_> = self
            .objects
            .iter()
            .filter(|(_, state)| state.obj_type == PROPOSAL)
            .map(|(hash, state)| (state.absolute_yes(list, SIGNAL_FUNDING), hash))
            .filter(|(yes, _)| *yes >= required)
            .filter_map(|(yes, hash)| self.object_data.get(hash).map(|obj| (yes, *hash, obj)))
            .collect();
        approved.sort_by(|(l_yes, l_hash, _), (r_yes, r_hash, _)| {
            r_yes.cmp(l_yes).then_with(|| arith_cmp(r_hash, l_hash))
        });
        approved
            .into_iter()
            .map(|(_, hash, obj)| ApprovedProposal {
                hash,
                data: obj.data(),
            })
            .collect()
    }

    /// `FindGovernanceObjectByDataHash`: the first held object in hash (memcmp) order whose data
    /// hash matches, including objects marked for deletion or expired.
    // Core: governance/governance.cpp:673-681
    pub fn find_by_data_hash(&self, data_hash: &[u8; 32]) -> Option<&GovObject> {
        self.objects
            .keys()
            .filter_map(|hash| self.object_data.get(hash))
            .find(|obj| object::data_hash(obj) == *data_hash)
    }

    /// `GetCurrentMNVotes(outpoint)` on the stored object `hash`: the masternode's current votes by
    /// signal, `None` for an object not stored or a masternode without a record.
    // Core: governance/object.cpp:953-963
    pub fn current_mn_votes(
        &self,
        hash: &[u8; 32],
        outpoint: &OutPoint,
    ) -> Option<&BTreeMap<i32, VoteInstance>> {
        self.objects.get(hash)?.current.get(&outpoint_key(outpoint))
    }

    /// `GetActiveTriggers()`: each stored trigger's object hash and superblock height, in map
    /// (memcmp) order.
    // Core: governance/superblock.cpp:574-585
    pub fn active_triggers(&self) -> Vec<([u8; 32], i32)> {
        self.superblocks.iter().map(|(hash, sb)| (*hash, sb.height)).collect()
    }

    /// `MasternodeRateCheck(govobj)`: forced, without marking a failure. True for any object but
    /// a trigger; for a trigger, the check `ProcessObject` makes on the same record, at the
    /// adjusted time.
    // Core: governance/governance.cpp:862-867, 869-920
    pub fn rate_check_local(
        &mut self,
        obj: &GovObject,
        clock: &GovClock,
        params: &GovParams,
    ) -> bool {
        if object::object_type(obj) != TRIGGER {
            return true;
        }
        let record = self.last_object.get_mut(&outpoint_key(&obj.masternode_outpoint()));
        masternode_rate_check(obj.time(), clock.adjusted, record, true, false, params).ok
    }

    /// `AddGovernanceObject(govobj, "<local>")` at the cached height. Relays only when `synced`,
    /// as `RelayObject` and `RelayVote` do; the replayed orphan vote also needs its masternode in
    /// `list`, which its acceptance already proved. Only a proposal reads `lookup`, and a local
    /// proposal with missing confirmations is `Invalid`, never postponed.
    ///
    /// `obj`'s data must parse and its type must match the JSON `"type"`, as a locally built
    /// object's `LoadData` guarantees before `IsValidLocally` runs; the data is not reparsed here.
    ///
    /// The object notification stays queued for `take_notifications`.
    // Core: governance/governance.cpp:426-502
    pub fn add_local_object_at<L: CollateralLookup + ?Sized>(
        &mut self,
        obj: &GovObject,
        list: &MnList,
        clock: &GovClock,
        synced: bool,
        params: &GovParams,
        lookup: &L,
    ) -> (LocalAdd, Effects) {
        // Core: governance/object.cpp:741, 747-766
        let found = if object::object_type(obj) == PROPOSAL {
            lookup.find_collateral(&object::txid_bytes(&obj.collateral_hash()))
        } else {
            None
        };
        let check = Check::Collateral {
            list,
            found,
        };
        let validity = object::is_valid_locally(obj, false, check, params);
        if validity.bad_signature {
            self.log.push(object::BAD_SIGNATURE_LOG.to_owned());
        }
        if !validity.valid {
            return (LocalAdd::Invalid(validity.error), Effects::default());
        }
        let hash = object::hash(obj);
        if self.objects.contains_key(&hash) {
            return (LocalAdd::Duplicate, Effects::default());
        }
        let (_, kept) = self.add_object_at(obj, list, clock, synced, params, self.cached_height);
        if !kept {
            return (LocalAdd::Refused, Effects::default());
        }
        if synced {
            self.relay_object(hash);
        }
        let mut effects = Effects {
            sync_bumps: self.take_sync_bumps(),
            meta: self.take_meta(),
            ..Effects::default()
        };
        let relay = self.take_relay_queue();
        effects.relay_objects = relay.objects;
        effects.relay_votes = relay.votes;
        (LocalAdd::Added, effects)
    }

    /// `gobject submit` from `IsValidLocally` on: `AddGovernanceObject(govobj, "<local>")`, or
    /// `AddPostponedObject` and `RelayObject` while the collateral lacks confirmations. `obj` is
    /// not a trigger, which the command refuses; Core's rate check passes every other object.
    // Core: rpc/governance.cpp:386-419 v24.0.7; governance/governance.cpp:149-158, 253-263
    pub fn submit_local_at<L: CollateralLookup + ?Sized>(
        &mut self,
        obj: &GovObject,
        list: &MnList,
        clock: &GovClock,
        synced: bool,
        params: &GovParams,
        lookup: &L,
    ) -> (Submitted, Effects) {
        let unparsable = object::load_data(obj.data()) == LoadedType::Unparsable;
        let check = Check::Collateral {
            list,
            found: lookup.find_collateral(&object::txid_bytes(&obj.collateral_hash())),
        };
        let validity = object::is_valid_locally(obj, unparsable, check, params);
        if validity.valid {
            let (_, effects) = self.add_local_object_at(obj, list, clock, synced, params, lookup);
            return (Submitted::Added, effects);
        }
        if !validity.missing_confirmations {
            return (Submitted::Invalid(validity.error), Effects::default());
        }
        let hash = object::hash(obj);
        self.postponed.entry(hash).or_insert_with(|| obj.clone());
        if synced {
            self.relay_object(hash);
        }
        let relay = self.take_relay_queue();
        let effects = Effects {
            relay_objects: relay.objects,
            relay_votes: relay.votes,
            ..Effects::default()
        };
        (Submitted::Postponed, effects)
    }

    /// `ProcessVoteAndRelay`: `ProcessVote`, then on acceptance `RelayVote` when `synced` and the
    /// voter is in `list`, the masternode meta's `AddGovernanceVote` and the vote notification,
    /// which stays queued for `take_notifications`. A parent to request is dropped, as Core does
    /// for local votes.
    // Core: governance/governance.cpp:922-932, 161-177; governance/object.cpp:471-480
    pub fn process_local_vote_at(
        &mut self,
        vote: &GovVote,
        list: &MnList,
        clock: &GovClock,
        synced: bool,
        params: &GovParams,
    ) -> (VoteOutcome, Effects) {
        let mut outcome = self.process_vote_at(vote, list, clock, params);
        outcome.to_request = None;
        let mut effects = Effects::default();
        if outcome.result != Ok(true) {
            return (outcome, effects);
        }
        if synced && list.get_by_collateral(&vote.masternode_outpoint()).is_some() {
            self.relay_vote(outcome.hash);
        }
        effects.meta = self.take_meta();
        let relay = self.take_relay_queue();
        effects.relay_objects = relay.objects;
        effects.relay_votes = relay.votes;
        (outcome, effects)
    }
}
