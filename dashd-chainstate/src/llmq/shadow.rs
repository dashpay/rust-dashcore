//! The node's side of one mnxcheck comparison (EV addendum §4.3; SB0 §5.4): which members
//! consensus uses for a quorum, read without changing anything consensus reads. A cached roster
//! is the one consensus uses, even once its work block is pruned, so a hit answers it; on a miss
//! the members are computed as the facade would compute them, over `ShadowRows` and a source
//! that leaves the list cache alone.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;

use dash_consensus::BlockId;
use dash_dml::{Dmn, MnList, StoreError};
use dash_evo::cbtx::CoinbaseFacts;
use dash_evo::llmq::{
    LlmqCtx, LlmqError, LlmqSource, MembersRoute, QuorumSnapshot, SnapshotRows, members_gate,
    members_route, members_uncached,
};
use dash_evo::sml::SmlEntry;
use dash_params::LlmqType;
use dash_primitives::BlockHash;

use super::capability::{Capability as _, OnV};
use super::facade::MembersFacade;
use super::rows::{RuntimeRows, SnapshotKey, key};

/// What the node compares with SPV's members of one quorum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MembersObservation {
    /// The roster consensus uses.
    Comparable {
        /// How it was found.
        found: RosterFound,
        /// The members in Core's order, each projected from the list state it was chosen with
        /// ([`Dmn::to_sml_entry`]). No production entry leaves V, so no comparison can decode
        /// one's operator key.
        roster: Vec<SmlEntry>,
    },
    /// The node's answer depends on what only the node knows.
    NotComparable(NotComparable),
}

/// How [`MembersObservation::Comparable`]'s roster was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterFound {
    /// Core answers `{}` whatever its caches hold: the type is not enabled at the base's parent,
    /// or the rotated base's index is out of range.
    Gate,
    /// In the facade's caches.
    Cached,
    /// Not cached: computed as the facade would compute it now.
    Computed,
}

/// Why a roster cannot be compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotComparable {
    /// The roster is not cached and its computation read a block whose data the node cannot give
    /// ([`CoinbaseFacts::BlockDataUnavailable`]): Core then takes the hash-form modifier, which
    /// SPV never does. The block is pruned, or its file does not read; in a node that never
    /// pruned it is the second.
    PrunedWorkBlock,
}

/// The node's side of one comparison, whole under `on_v`: no attempt is open, so a cached roster
/// is never read with rows an attempt has yet to apply (DEC-113). `src` must leave the node's
/// caches alone ([`TipLlmq::observer`](crate::chain::TipLlmq::observer)).
///
/// # Errors
///
/// As [`members`](super::members::members)'s: a fault is never an observation.
// Core: v24.0.7 llmq/utils.cpp:634 GetAllQuorumMembers
pub(crate) fn observe_members(
    on_v: &OnV<'_>,
    ctx: &LlmqCtx<'_, StoreError>,
    src: &dyn LlmqSource<MnList, Error = StoreError>,
    llmq_type: LlmqType,
    base: BlockId,
) -> Result<MembersObservation, LlmqError<StoreError>> {
    observe(on_v.facade(), ctx, src, llmq_type, base)
}

/// §2.6 case 6's negative control: [`observe_members`] with neither V's dispatch nor the gate.
#[cfg(test)]
pub(crate) fn observe_ungated(
    cap: &super::capability::Ungated<'_>,
    ctx: &LlmqCtx<'_, StoreError>,
    src: &dyn LlmqSource<MnList, Error = StoreError>,
    llmq_type: LlmqType,
    base: BlockId,
) -> Result<MembersObservation, LlmqError<StoreError>> {
    observe(cap.0, ctx, src, llmq_type, base)
}

fn observe(
    facade: &MembersFacade,
    ctx: &LlmqCtx<'_, StoreError>,
    src: &dyn LlmqSource<MnList, Error = StoreError>,
    llmq_type: LlmqType,
    base: BlockId,
) -> Result<MembersObservation, LlmqError<StoreError>> {
    if !members_gate(ctx, llmq_type, base)? {
        return Ok(comparable(RosterFound::Gate, &[]));
    }
    if let Some(members) = facade.peek(ctx, llmq_type, base)? {
        return Ok(comparable(RosterFound::Cached, &members));
    }
    if members_route(ctx, llmq_type, base)? == MembersRoute::RotatedIndexOutOfRange {
        return Ok(comparable(RosterFound::Gate, &[]));
    }
    let src = BlockDataWatch {
        src,
        unavailable: Cell::new(false),
    };
    let mut rows = ShadowRows::new(facade.runtime_rows());
    let members = members_uncached(ctx, &src, &mut rows, llmq_type, base)?;
    if src.unavailable.get() {
        return Ok(MembersObservation::NotComparable(NotComparable::PrunedWorkBlock));
    }
    Ok(comparable(RosterFound::Computed, &members))
}

fn comparable(found: RosterFound, members: &[Arc<Dmn>]) -> MembersObservation {
    MembersObservation::Comparable {
        found,
        roster: members.iter().map(|m| m.to_sml_entry()).collect(),
    }
}

/// An observer's rows: a read sees the rows stored here, then the disk's, past the runtime rows'
/// cache; a store stays here and is dropped with them.
pub(crate) struct ShadowRows<'a> {
    overlay: BTreeMap<SnapshotKey, QuorumSnapshot>,
    backing: &'a RuntimeRows,
}

impl<'a> ShadowRows<'a> {
    pub(crate) fn new(backing: &'a RuntimeRows) -> Self {
        Self {
            overlay: BTreeMap::new(),
            backing,
        }
    }
}

impl SnapshotRows for ShadowRows<'_> {
    type Error = StoreError;

    fn get(
        &self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
    ) -> Result<Option<QuorumSnapshot>, StoreError> {
        match self.overlay.get(&key(llmq_type, cycle_base)) {
            Some(snapshot) => Ok(Some(snapshot.clone())),
            None => self.backing.stored_snapshot(llmq_type, cycle_base),
        }
    }

    fn store(
        &mut self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
        snapshot: &QuorumSnapshot,
    ) -> Result<(), StoreError> {
        self.overlay.insert(key(llmq_type, cycle_base), snapshot.clone());
        Ok(())
    }
}

/// A source that records whether it answered [`CoinbaseFacts::BlockDataUnavailable`].
struct BlockDataWatch<'a> {
    src: &'a dyn LlmqSource<MnList, Error = StoreError>,
    unavailable: Cell<bool>,
}

impl LlmqSource<MnList> for BlockDataWatch<'_> {
    type Error = StoreError;

    fn mn_list(&self, at: BlockId) -> Result<Option<Arc<MnList>>, StoreError> {
        self.src.mn_list(at)
    }

    fn coinbase_facts(&self, at: BlockId) -> Result<Option<CoinbaseFacts>, StoreError> {
        let facts = self.src.coinbase_facts(at)?;
        if matches!(facts, Some(CoinbaseFacts::BlockDataUnavailable)) {
            self.unavailable.set(true);
        }
        Ok(facts)
    }

    fn made_up_lists(&self) -> u64 {
        self.src.made_up_lists()
    }
}
