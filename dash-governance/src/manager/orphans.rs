use std::cmp::Ordering;

use dash_primitives::GovVote;

use crate::manager::cache::{CacheMultiMap, MAX_CACHE_SIZE};
use crate::object::txid_bytes;
use crate::tally::{OutpointKey, outpoint_key};
use crate::vote;

/// `governance::OrphanVote`, ordered by `CGovernanceVote::operator<`.
// Core: governance/governance.h:43-60, governance/vote.cpp:265-269 v24.0.7
#[derive(Clone, Debug)]
pub(super) struct OrphanItem {
    pub(super) vote: GovVote,
    pub(super) expiry: i64,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct VoteKey(OutpointKey, [u8; 32], i32, i32, i64);

impl OrphanItem {
    fn key(&self) -> VoteKey {
        VoteKey(
            outpoint_key(&self.vote.masternode_outpoint()),
            txid_bytes(&self.vote.parent_hash()),
            vote::outcome(&self.vote),
            vote::signal(&self.vote),
            self.vote.time(),
        )
    }
}

impl PartialEq for OrphanItem {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}
impl Eq for OrphanItem {}
impl PartialOrd for OrphanItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for OrphanItem {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

/// `cmmapOrphanVotes`: bounded multi-item store keyed by parent hash.
// Core: governance/governance.h:176-192, governance/governance.cpp:105 v24.0.7
#[derive(Clone, Debug)]
pub(super) struct OrphanStore(CacheMultiMap<[u8; 32], OrphanItem>);

impl Default for OrphanStore {
    fn default() -> Self {
        Self(CacheMultiMap::new(MAX_CACHE_SIZE))
    }
}

impl OrphanStore {
    pub(super) fn insert(&mut self, parent: [u8; 32], vote: GovVote, expiry: i64) -> bool {
        self.0.insert(
            parent,
            OrphanItem {
                vote,
                expiry,
            },
        )
    }
    pub(super) fn get_all(&self, parent: &[u8; 32]) -> Vec<&OrphanItem> {
        self.0.get_all(parent)
    }
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
    pub(super) fn parents(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.0.keys()
    }
    pub(super) fn erase_parent(&mut self, parent: &[u8; 32]) {
        self.0.erase(parent);
    }
    pub(super) fn erase_item(&mut self, parent: &[u8; 32], item: &OrphanItem) {
        self.0.erase_value(parent, item);
    }
    // Core: governance/governance.cpp:1260-1268 v24.0.7
    pub(super) fn cleanup(&mut self, now: i64) -> Vec<[u8; 32]> {
        let expired: Vec<_> = self
            .0
            .items()
            .filter(|(_, item)| item.expiry < now)
            .map(|(p, item)| (*p, item.clone()))
            .collect();
        for (p, item) in &expired {
            self.0.erase_value(p, item);
        }
        expired.into_iter().map(|(p, _)| p).collect()
    }
    // Core: cachemultimap.h:199-203 v24.0.7
    pub(super) fn export(&self) -> Vec<([u8; 32], (GovVote, i64))> {
        self.0.items().map(|(p, i)| (*p, (i.vote.clone(), i.expiry))).collect()
    }
    pub(super) fn import(&mut self, items: Vec<([u8; 32], (GovVote, i64))>) {
        self.0 = CacheMultiMap::new(self.0.max_size());
        for (parent, (vote, expiry)) in items.into_iter().rev() {
            self.insert(parent, vote, expiry);
        }
    }
    #[cfg(test)]
    pub(super) fn set_max_size(&mut self, max_size: usize) {
        self.0.set_max_size(max_size);
    }
    #[cfg(test)]
    pub(super) fn max_size(&self) -> usize {
        self.0.max_size()
    }
}
