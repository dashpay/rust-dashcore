//! Which scripts are the wallet's, and what is public about them.

use std::collections::{HashMap, HashSet};

use dash_signing::key_io::Key;
use dash_signing::script::TxoutType;
use dash_signing::sign::{
    self, DummyCreator, SignatureData, SigningProvider, produce_signature, solver_solutions,
};
use dashd_wallet_api::{IsMine, SolvingData};

use super::*;

/// Core's `IsMineResult`.
// Core: wallet/scriptpubkeyman.cpp:59
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mine {
    No,
    WatchOnly,
    Spendable,
    /// P2SH inside P2SH: no one can spend it, and watching it does not help.
    Invalid,
}

fn hash(solution: &[u8]) -> [u8; 20] {
    solution.try_into().expect("the solver gives a 20-byte hash")
}

/// The key hash of a P2PKH script.
pub(super) fn key_hash(script: &[u8]) -> Option<KeyId> {
    match solver_solutions(script) {
        (TxoutType::PubkeyHash, solutions) => Some(hash(&solutions[0])),
        _ => None,
    }
}

impl LegacyKeys {
    /// `IsMineInner`. `nested`: `script` is a redeem script. Without `recurse`, a P2SH script whose
    /// redeem script is known counts as spendable.
    // Core: wallet/scriptpubkeyman.cpp:89
    fn mine(&self, script: &[u8], nested: bool, recurse: bool) -> Mine {
        let has_key = |id| self.keys.contains_key(&id);
        let (kind, solutions) = solver_solutions(script);
        let spendable = match kind {
            TxoutType::Nonstandard | TxoutType::NullData => false,
            TxoutType::Pubkey => has_key(hash160(&solutions[0])),
            TxoutType::PubkeyHash => has_key(hash(&solutions[0])),
            TxoutType::ScriptHash if nested => return Mine::Invalid,
            TxoutType::ScriptHash => match self.redeem_scripts.get(&hash(&solutions[0])) {
                Some(redeem) if recurse => match self.mine(redeem, true, true) {
                    Mine::No => false,
                    found => return found,
                },
                redeem => redeem.is_some(),
            },
            // Only behind P2SH, and only when every key is the wallet's: with a key of someone else
            // that one could spend it too.
            TxoutType::Multisig => {
                let keys = &solutions[1..solutions.len() - 1];
                nested && keys.iter().all(|key| has_key(hash160(key)))
            }
        };
        if spendable {
            Mine::Spendable
        } else if self.watched.contains(script) {
            Mine::WatchOnly
        } else {
            Mine::No
        }
    }

    /// `IsMine`.
    // Core: wallet/scriptpubkeyman.cpp:170
    pub fn is_mine(&self, script: &[u8]) -> IsMine {
        match self.mine(script, false, true) {
            Mine::Spendable => IsMine::SPENDABLE,
            Mine::WatchOnly => IsMine::WATCH_ONLY,
            Mine::No | Mine::Invalid => IsMine::empty(),
        }
    }

    /// `CanProvide`: the wallet can solve some of `script`, watches it, or could sign with one of
    /// its keys.
    // Core: wallet/scriptpubkeyman.cpp:722
    pub fn can_provide(&self, script: &[u8]) -> bool {
        if matches!(self.mine(script, false, false), Mine::Spendable | Mine::WatchOnly) {
            return true;
        }
        let mut data = SignatureData::default();
        produce_signature(self, &DummyCreator, script, &mut data);
        data.signatures.keys().any(|id| self.keys.contains_key(id))
    }

    /// `IsSolvable`: the wallet knows all that is public to spend `script`.
    // Core: script/sign.cpp:657
    pub fn is_solvable(&self, script: &[u8]) -> bool {
        produce_signature(self, &DummyCreator, script, &mut SignatureData::default())
    }

    /// `GetSolvingProvider`: what the wallet knows about `script` that is public. `None` when that is
    /// nothing.
    // Core: wallet/wallet.cpp:4341, wallet/scriptpubkeyman.cpp:717
    pub fn solving_data(&self, script: &[u8]) -> Option<SolvingData> {
        if !self.can_provide(script) {
            return None;
        }
        let mut data = SolvingData::default();
        let mut script = script;
        loop {
            let (kind, solutions) = solver_solutions(script);
            let keys = match kind {
                TxoutType::Pubkey => solutions,
                TxoutType::Multisig => solutions[1..solutions.len() - 1].to_vec(),
                TxoutType::PubkeyHash => {
                    self.pubkey(&hash(&solutions[0])).map(<[u8]>::to_vec).into_iter().collect()
                }
                TxoutType::ScriptHash => {
                    let Some(redeem) = self.redeem_scripts.get(&hash(&solutions[0])) else {
                        return Some(data);
                    };
                    data.redeem_scripts.push(redeem.clone());
                    script = redeem;
                    continue;
                }
                TxoutType::Nonstandard | TxoutType::NullData => Vec::new(),
            };
            data.pubkeys = keys.into_iter().filter_map(|key| self.known_key(key)).collect();
            return Some(data);
        }
    }

    /// The keys that the wallet's scripts name.
    pub(super) fn named_keys(&self) -> HashMap<KeyId, Vec<u8>> {
        let scripts = self.redeem_scripts.values().chain(&self.watched);
        let keys = scripts.flat_map(|script| match solver_solutions(script) {
            (TxoutType::Pubkey, keys) => keys,
            (TxoutType::Multisig, solutions) => solutions[1..solutions.len() - 1].to_vec(),
            _ => Vec::new(),
        });
        keys.map(|key| (hash160(&key), key)).collect()
    }

    /// `None` for a key of a script that the wallet knows nothing more about.
    fn known_key(&self, pubkey: Vec<u8>) -> Option<PubKeyInfo> {
        let id = hash160(&pubkey);
        let origin = self.key_origin(&id);
        (origin.is_some() || self.pubkey(&id).is_some()).then_some(PubKeyInfo {
            pubkey,
            origin,
        })
    }

    /// `GetAffectedKeys`: the key whose use a payment to `script` shows. As in Core that is one of a
    /// P2PKH script, bare or behind P2SH, and none of a P2PK script or a multisig.
    // Core: wallet/scriptpubkeyman.cpp:1689, script/descriptor.cpp:768, :779, :798
    pub fn affected_key(&self, script: &[u8]) -> Option<KeyId> {
        let script = match solver_solutions(script) {
            (TxoutType::ScriptHash, solutions) => self.redeem_scripts.get(&hash(&solutions[0]))?,
            _ => script,
        };
        // A descriptor cannot have a hybrid key.
        key_hash(script).filter(|id| {
            self.pubkey(id).is_some_and(|pubkey| matches!(pubkey.first(), Some(2..=4)))
        })
    }

    /// Scripts to look for in the chain: every one that is the wallet's now, and some that would be
    /// with one key more. So an import adds to them and never takes one away.
    pub fn monitored(&self) -> HashSet<Script> {
        let keys = self.keys.iter().flat_map(|(id, key)| [p2pkh(id), p2pk(&key.pubkey)]);
        let redeemed = self.redeem_scripts.keys().map(p2sh);
        keys.chain(redeemed).chain(self.watched.iter().cloned()).collect()
    }

    /// Those of them that came with `change`, the last one made, each once.
    pub fn new_scripts(&self, change: &Change) -> Vec<Script> {
        let new = |slot: &Slot| match slot {
            Slot::Key(id, None) => vec![p2pkh(id), p2pk(&self.keys[id].pubkey)],
            Slot::RedeemScript(id, None) => vec![p2sh(id)],
            Slot::Watched(script, false) => vec![script.clone()],
            _ => Vec::new(),
        };
        let mut before = Before::default();
        change.0.iter().for_each(|slot| before.note(slot));
        let mut seen = HashSet::new();
        let mut scripts: Vec<_> = change.0.iter().flat_map(new).collect();
        scripts.retain(|script| !before.monitored(self, script) && seen.insert(script.clone()));
        scripts
    }

    /// Rises with every script of [`new_scripts`](Self::new_scripts). A key counts for two, since
    /// the wallet stops watching its scripts.
    pub fn generation(&self) -> u64 {
        (2 * self.keys.len() + self.redeem_scripts.len() + self.watched.len()) as u64
    }
}

/// What a change added and took away, to tell what was there before it.
#[derive(Default)]
struct Before<'a> {
    new_keys: HashSet<&'a KeyId>,
    new_redeem_scripts: HashSet<&'a ScriptId>,
    new_watched: HashSet<&'a Script>,
    unwatched: HashSet<&'a Script>,
}

impl<'a> Before<'a> {
    fn note(&mut self, slot: &'a Slot) {
        match slot {
            Slot::Key(id, None) => _ = self.new_keys.insert(id),
            Slot::RedeemScript(id, None) => _ = self.new_redeem_scripts.insert(id),
            Slot::Watched(script, false) => _ = self.new_watched.insert(script),
            Slot::Watched(script, true) => _ = self.unwatched.insert(script),
            _ => {}
        }
    }

    /// Whether `script` was one of [`monitored`](LegacyKeys::monitored); `now` has it.
    fn monitored(&self, now: &LegacyKeys, script: &Script) -> bool {
        let key = key_hash(script).or_else(|| watched_key(script).map(hash160));
        let redeem = match solver_solutions(script) {
            (TxoutType::ScriptHash, solutions) => Some(hash(&solutions[0])),
            _ => None,
        };
        self.unwatched.contains(script)
            || (now.watched.contains(script) && !self.new_watched.contains(script))
            || key.is_some_and(|id| now.keys.contains_key(&id) && !self.new_keys.contains(&id))
            || redeem.is_some_and(|id| {
                now.redeem_scripts.contains_key(&id) && !self.new_redeem_scripts.contains(&id)
            })
    }
}

/// Without secret keys: the caller signs with those that it adds.
impl SigningProvider for LegacyKeys {
    fn get_key(&self, _: &KeyId) -> Option<&Key> {
        None
    }

    fn get_cscript(&self, id: &sign::ScriptId) -> Option<&[u8]> {
        self.redeem_scripts.get(id).map(Vec::as_slice)
    }

    fn get_pubkey(&self, id: &KeyId) -> Option<Vec<u8>> {
        self.pubkey(id).map(<[u8]>::to_vec)
    }
}
