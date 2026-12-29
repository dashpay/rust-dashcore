//! [`Registry`]: the wallet's descriptors, and which of them each script and key is of.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

use dashd_wallet_api::{KeyId, Pool, Script};

use crate::spk::descriptor::{Change, Entry, WalletDescriptor};

/// Core's id of a descriptor.
pub(crate) type SourceId = [u8; 32];

pub(crate) struct Source {
    pub descriptor: WalletDescriptor,
    /// Which of the pools that a wallet makes for itself it is; `None` when it was imported.
    pub own: Option<Pool>,
    /// For an active descriptor, whether it gives change addresses.
    pub active: Option<bool>,
}

/// A script's or a key's descriptor, and its index there.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Place {
    source: SourceId,
    index: u32,
}

/// Core's `m_spk_managers` with their `m_map_script_pub_keys` and `m_map_pubkeys`. An imported
/// descriptor can have scripts and keys of another one, so each has a list of places, at most one
/// for a descriptor, in the order they came: after a load, that of the descriptors' ids. A list is
/// never empty.
#[derive(Default)]
pub(crate) struct Registry {
    sources: BTreeMap<SourceId, Source>,
    scripts: HashMap<Script, Vec<Place>>,
    keys: HashMap<KeyId, Vec<Place>>,
    generation: u64,
}

/// A descriptor keeps the first index it had `at`.
fn put<K: Eq + Hash>(places: &mut HashMap<K, Vec<Place>>, at: K, place: Place) {
    let places = places.entry(at).or_default();
    if places.iter().all(|other| other.source != place.source) {
        places.push(place);
    }
}

fn take<K: Eq + Hash>(places: &mut HashMap<K, Vec<Place>>, at: &K, place: Place) {
    if let Some(left) = places.get_mut(at) {
        left.retain(|other| *other != place);
        if left.is_empty() {
            places.remove(at);
        }
    }
}

impl Registry {
    /// Takes a descriptor whose scripts are `entries`.
    pub fn insert(&mut self, source: Source, entries: &[Entry]) {
        let id = *source.descriptor.id();
        self.sources.insert(id, source);
        self.add(id, entries);
    }

    fn add(&mut self, source: SourceId, entries: &[Entry]) {
        for entry in entries {
            let place = Place {
                source,
                index: entry.index,
            };
            for script in &entry.scripts {
                put(&mut self.scripts, script.clone(), place);
            }
            for id in &entry.key_ids {
                put(&mut self.keys, *id, place);
            }
        }
        self.generation += u64::from(!entries.is_empty());
    }

    /// Takes back the insertion of a descriptor that had no scripts.
    pub fn remove(&mut self, id: &SourceId) {
        self.sources.remove(id);
    }

    pub fn get(&self, id: &SourceId) -> Option<&Source> {
        self.sources.get(id)
    }

    /// Returns what it was before.
    pub fn set_active(&mut self, id: &SourceId, active: Option<bool>) -> Option<bool> {
        let source = self.sources.get_mut(id).expect("a descriptor of the wallet");
        std::mem::replace(&mut source.active, active)
    }

    /// Runs `f` on a descriptor, and takes the scripts of its change.
    pub fn change<T, E>(
        &mut self,
        id: &SourceId,
        f: impl FnOnce(&mut WalletDescriptor) -> Result<(T, Change), E>,
    ) -> Result<(T, Change), E> {
        let source = self.sources.get_mut(id).expect("a descriptor of the wallet");
        let (out, change) = f(&mut source.descriptor)?;
        self.add(*id, &change.entries);
        Ok((out, change))
    }

    /// Takes the last [`change`](Self::change) back.
    pub fn undo(&mut self, id: &SourceId, change: &Change) {
        for entry in &change.entries {
            let place = Place {
                source: *id,
                index: entry.index,
            };
            for script in &entry.scripts {
                take(&mut self.scripts, script, place);
            }
            for key in &entry.key_ids {
                take(&mut self.keys, key, place);
            }
        }
        self.generation -= u64::from(!change.entries.is_empty());
        let source = self.sources.get_mut(id).expect("a descriptor of the wallet");
        source.descriptor.undo(change);
    }

    /// In Core's order, that of their ids.
    pub fn sources(&self) -> impl Iterator<Item = &Source> {
        self.sources.values()
    }

    fn at(&self, place: &Place) -> (&Source, u32) {
        (&self.sources[&place.source], place.index)
    }

    /// The descriptors that `script` is of, each with its index (`GetScriptPubKeyMans`).
    pub fn find_all(&self, script: &[u8]) -> impl Iterator<Item = (&Source, u32)> {
        self.scripts.get(script).into_iter().flatten().map(|place| self.at(place))
    }

    /// The first of them, which can be another one after a load. Core solves scripts with this one
    /// (`GetSolvingProvider`); where it takes one for an address, that is the one with the lowest
    /// address in memory.
    pub fn find(&self, script: &[u8]) -> Option<(&Source, u32)> {
        self.find_all(script).next()
    }

    /// The same for a public key, by its id. As in Core, the keys of a multisig are not found.
    pub fn find_key(&self, id: &KeyId) -> Option<(&Source, u32)> {
        self.keys.get(id).map(|places| self.at(&places[0]))
    }

    /// `GetActiveScriptPubKeyMans`.
    pub fn active(&self) -> impl Iterator<Item = &Source> {
        self.sources().filter(|source| source.active.is_some())
    }

    /// The descriptor that `pool`'s addresses come from (`GetScriptPubKeyMan(internal)`).
    pub fn pool(&self, pool: Pool) -> Option<&Source> {
        self.sources().find(|source| match pool {
            Pool::External => source.active == Some(false),
            Pool::Internal => source.active == Some(true),
            Pool::CoinJoin => source.own == Some(Pool::CoinJoin),
        })
    }

    pub fn scripts(&self) -> impl Iterator<Item = &Script> {
        self.scripts.keys()
    }

    /// Rises whenever there are more scripts.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}
