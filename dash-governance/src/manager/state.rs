use std::collections::BTreeMap;

use dash_dml::MnList;
use dash_primitives::{GovObject, GovVote};

use crate::GovParams;
use crate::manager::Manager;
use crate::rate::LastObjectRecord;
use crate::superblocks::SuperblockSet;
use crate::tally::{ObjectState, OutpointKey};

/// Serializable governance fields in Core's store order.
// Core: governance/governance.h:202-210
#[derive(Clone, Debug, Default)]
pub struct StoreState {
    pub erased: BTreeMap<[u8; 32], i64>,
    pub orphans: Vec<([u8; 32], (GovVote, i64))>,
    pub objects: BTreeMap<[u8; 32], (GovObject, ObjectState)>,
    pub last_object: BTreeMap<OutpointKey, LastObjectRecord>,
    pub last_mn_list: Option<MnList>,
}

/// Immutable trigger read surface published to chainstate readers. `objects` holds the states of
/// the triggers in `superblocks` only.
#[derive(Clone, Debug)]
pub struct TriggerView {
    pub is_loaded: bool,
    pub cached_height: i32,
    pub superblocks: SuperblockSet,
    pub objects: BTreeMap<[u8; 32], ObjectState>,
    pub generation: u64,
}

impl Manager {
    /// Export the persisted governance fields in Core's store order.
    pub fn export_state(&self) -> StoreState {
        StoreState {
            erased: self.erased.clone(),
            orphans: self.orphans.export(),
            objects: self
                .objects
                .iter()
                .filter_map(|(hash, state)| {
                    self.object_data.get(hash).cloned().map(|obj| (*hash, (obj, state.clone())))
                })
                .collect(),
            last_object: self.last_object.clone(),
            last_mn_list: self.last_mn_list.clone(),
        }
    }

    /// Import persisted governance fields; indexes are rebuilt by `init_on_load`.
    pub fn import_state(&mut self, state: StoreState) {
        self.erased = state.erased;
        self.orphans.import(state.orphans);
        self.objects =
            state.objects.iter().map(|(hash, (_, state))| (*hash, state.clone())).collect();
        self.object_data = state.objects.into_iter().map(|(hash, (obj, _))| (hash, obj)).collect();
        self.object_meta = self
            .object_data
            .iter()
            .filter_map(|(hash, obj)| {
                self.objects.get(hash).map(|state| (*hash, (state.obj_type, obj.time())))
            })
            .collect();
        self.last_object = state.last_object;
        self.last_mn_list = state.last_mn_list;
        self.accepted_votes.clear();
        self.postponed.clear();
        self.additional_relay.clear();
        self.meta.clear();
        self.bumps.clear();
        self.notifications.clear();
        self.log.clear();
        self.superblocks.clear();
        self.cached_height = 0;
        self.generation = 0;
    }

    /// Core's `LoadCache(true)` after a successful read: imports `state`, sets the cached height
    /// to the active chain's height `tip_height`, then runs `check_and_remove` and `init_on_load`
    /// at that height. Returns `check_and_remove`'s effects.
    // Core: governance/governance.cpp v24.0.2:100-112 (dashpay/dash#8097)
    pub fn load_cache(
        &mut self,
        state: StoreState,
        tip_height: i32,
        list: &MnList,
        clock: &crate::manager::GovClock,
        synced: bool,
        params: &GovParams,
    ) -> crate::manager::Effects {
        self.import_state(state);
        self.cached_height = tip_height;
        let effects = self.check_and_remove(list, clock, synced, params);
        self.init_on_load(clock, params);
        effects
    }

    /// Rebuild vote indexes and trigger entries after loading Core's store fields; triggers are
    /// added at the cached height.
    // Core: governance/governance.cpp v24.0.2:1013-1032
    pub fn init_on_load(&mut self, clock: &crate::manager::GovClock, params: &GovParams) {
        self.accepted_votes.clear();
        // Core: cachemap.h:104-106
        for (parent, state) in &self.objects {
            for (hash, _) in state.file.entries() {
                self.accepted_votes.insert(*hash, *parent);
            }
        }
        self.superblocks.clear();
        self.superblocks.set_loaded(true);
        let triggers: Vec<_> = self
            .objects
            .iter()
            .filter(|(_, state)| state.obj_type == crate::object::TRIGGER)
            .map(|(hash, _state)| *hash)
            .collect();
        for hash in triggers {
            let Some(obj) = self.object_data.get(&hash) else {
                continue;
            };
            if !self.superblocks.add_trigger_logged(obj, self.cached_height, params, &mut self.log)
                && let Some(state) = self.objects.get_mut(&hash)
            {
                state.mark_for_deletion(clock.now);
            }
        }
    }

    /// Snapshot the trigger read surface: the set and the states of the triggers in it, without
    /// their stored votes, which each accepted vote would copy again.
    pub fn trigger_view(&self) -> TriggerView {
        TriggerView {
            is_loaded: self.superblocks.is_loaded(),
            cached_height: self.cached_height,
            superblocks: self.superblocks.clone(),
            objects: self
                .superblocks
                .iter()
                .filter_map(|(hash, _)| self.objects.get(hash).map(|s| (*hash, s.without_votes())))
                .collect(),
            generation: self.generation,
        }
    }
}
