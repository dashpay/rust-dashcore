//! The keys and scripts of a legacy wallet: Core's `LegacyScriptPubKeyMan` without its secret keys
//! and its writes. Those are the caller's.
//!
//! - It has the only map from key ids and script ids to keys and scripts that a legacy wallet
//!   needs. Which scripts are the wallet's is worked out from it, as in Core, and not stored.
//! - It holds no secret key. A call that makes keys is given [`pool::NewKeys`].
//! - A call that changes something gives the [`Change`], and leaves everything as it was when it
//!   fails. [`LegacyKeys::undo`] takes changes back, the last one first.

mod export;
pub(crate) mod import;
mod mine;
pub(crate) mod pool;
pub(crate) mod rows;
mod wallet;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;

use dash_signing::key_io::{
    Destination, ExtPubKey, OP_CHECKSIG, hash160, match_pay_to_pubkey, parse_fully_valid,
};
use dashd_wallet_api::{HdAccount, HdInfo, ImportOutcome, KeyId, KeyOrigin, PubKeyInfo, Script};
use thiserror::Error;

use pool::PoolKey;

/// `CScriptID`.
pub(crate) type ScriptId = [u8; 20];

/// `MAX_SCRIPT_ELEMENT_SIZE`: a longer redeem script can never be spent.
const MAX_REDEEM_SCRIPT: usize = 520;
/// The first index of a hardened step.
const HARDENED: u32 = 1 << 31;

/// The key at `m/44'/<coin type>'/0'/<internal>/<index>`. Core uses no other account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HdPlace {
    pub internal: bool,
    pub index: u32,
}

/// Core's `CHDChain` without its secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HdChain {
    pub info: HdInfo,
    /// The first bytes of the master key's id.
    pub fingerprint: [u8; 4],
    /// `ExtCoinType`.
    pub coin_type: u32,
}

impl HdChain {
    /// `SetSeed` and `AddAccount`: the chain of a master key, with no key taken.
    // Core: wallet/hdchain.cpp:127, :170
    pub fn new(chain_id: [u8; 32], master: &ExtPubKey, coin_type: u32) -> HdChain {
        let id = hash160(&master.pubkey.serialize());
        HdChain {
            info: HdInfo {
                chain_id,
                accounts: vec![Some(HdAccount {
                    external_index: 0,
                    internal_index: 0,
                })],
            },
            fingerprint: [id[0], id[1], id[2], id[3]],
            coin_type,
        }
    }

    /// The next index of a chain, which then counts as taken.
    // Core: wallet/hdchain.cpp:189, :199
    fn take_next(&mut self, internal: bool) -> Option<HdPlace> {
        let accounts = &mut self.info.accounts;
        if accounts.is_empty() {
            accounts.push(None);
        }
        let account = accounts[0].get_or_insert(HdAccount {
            external_index: 0,
            internal_index: 0,
        });
        let next = if internal {
            &mut account.internal_index
        } else {
            &mut account.external_index
        };
        let index = *next;
        (index < HARDENED).then(|| {
            *next += 1;
            HdPlace {
                internal,
                index,
            }
        })
    }

    fn origin(&self, place: HdPlace) -> KeyOrigin {
        let HdPlace {
            internal,
            index,
        } = place;
        KeyOrigin {
            fingerprint: self.fingerprint,
            path: [&self.account_path()[..], &[internal.into(), index]].concat(),
        }
    }

    /// The path from the master key of the account that the keys are in.
    fn account_path(&self) -> [u32; 3] {
        account_path(self.coin_type)
    }
}

/// The path of the first account, which own descriptors have too.
pub(crate) fn account_path(coin_type: u32) -> [u32; 3] {
    [44 | HARDENED, coin_type | HARDENED, HARDENED]
}

/// A key whose secret key the wallet has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LegacyKey {
    /// 33 or 65 bytes.
    pub pubkey: Vec<u8>,
    /// `None` for a loose key: an imported one, or one made without an HD chain.
    pub hd: Option<HdPlace>,
}

/// Core's `CKeyMetadata`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeyMeta {
    /// 0 when it is not known, and 1 for an import without a time.
    pub created: i64,
    /// Where an import says the key is from. A key of the HD chain needs none.
    pub origin: Option<KeyOrigin>,
}

/// `GetMetadata` of a script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Details {
    pub created: i64,
    pub origin: Option<KeyOrigin>,
    /// It is the address of a key of the HD chain.
    pub hd: bool,
}

/// How much there is besides the secret keys.
pub(crate) struct Counts {
    pub watched: usize,
    pub known: usize,
    pub redeem_scripts: usize,
    pub pool: usize,
}

/// A redeem script that is too long to be spent.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("{}", dash_signing::sign::CSCRIPT_REFUSED)]
pub(crate) struct ScriptTooLong;

/// One thing that a call changed, with what was there before. The caller writes the row anew from
/// what is there now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    Key(KeyId, Option<LegacyKey>),
    KeyMeta(KeyId, Option<KeyMeta>),
    /// The time of a key that is imported again, or is only watched. No row gets it.
    KeyTime(KeyId, i64),
    Watched(Script, bool),
    /// A key to solve with that no watched script has.
    Known(KeyId, Option<Vec<u8>>),
    RedeemScript(ScriptId, Option<Script>),
    ScriptTime(Script, Option<i64>),
    Chain(Option<HdChain>),
    /// A key that the pool can give out. For its row see [`LegacyKeys::pool_key`]: that stays while
    /// the key is reserved.
    Pool(i64, Option<PoolKey>),
    Reserved(i64, Option<PoolKey>),
    LastPoolIndex(i64),
    BirthTime(Option<i64>),
}

/// What a call changed, in order.
#[derive(Debug, Default, PartialEq, Eq)]
#[must_use = "a change is written, and undone when the write fails"]
pub(crate) struct Change(Vec<Slot>);

impl Change {
    pub fn slots(&self) -> &[Slot] {
        &self.0
    }

    /// The loose keys that it added to `all`, where they still are.
    pub fn new_loose_keys(&self, all: &LegacyKeys) -> impl Iterator<Item = KeyId> {
        self.0.iter().filter_map(|slot| match slot {
            Slot::Key(id, None) => all.keys.get(id).filter(|key| key.hd.is_none()).map(|_| *id),
            _ => None,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LegacyKeys {
    /// `mapKeys`, `mapCryptedKeys` and `mapHdPubKeys`.
    keys: HashMap<KeyId, LegacyKey>,
    /// `mapKeyMetadata`.
    key_meta: HashMap<KeyId, KeyMeta>,
    /// `setWatchOnly`.
    watched: BTreeSet<Script>,
    /// `mapWatchKeys`: the keys of the watched P2PK scripts.
    watched_keys: HashMap<KeyId, Vec<u8>>,
    /// The keys that an import of a whole wallet gave to solve with. Core has none beside
    /// `mapWatchKeys`.
    known: HashMap<KeyId, Vec<u8>>,
    /// `mapScripts`.
    redeem_scripts: BTreeMap<ScriptId, Script>,
    /// `m_script_metadata`: of watched scripts and of redeem scripts.
    script_times: HashMap<ScriptId, i64>,
    chain: Option<HdChain>,
    pool: pool::KeyPool,
    /// `nTimeFirstKey`; 1 when it is not known.
    birth_time: Option<i64>,
}

/// Puts `value` in the place of what `map` has for `key`, and gives that.
fn replace<K: Eq + Hash, V>(map: &mut HashMap<K, V>, key: K, value: Option<V>) -> Option<V> {
    match value {
        Some(value) => map.insert(key, value),
        None => map.remove(&key),
    }
}

pub(crate) fn p2pkh(id: &KeyId) -> Script {
    Destination::PkHash(*id).script()
}

fn p2pk(pubkey: &[u8]) -> Script {
    let len = u8::try_from(pubkey.len()).expect("a public key has at most 65 bytes");
    [&[len], pubkey, &[OP_CHECKSIG]].concat()
}

fn p2sh(id: &ScriptId) -> Script {
    Destination::ScriptHash(*id).script()
}

/// The key that `mapWatchKeys` has for a watched script.
// Core: wallet/scriptpubkeyman.cpp:1075
fn watched_key(script: &[u8]) -> Option<&[u8]> {
    match_pay_to_pubkey(script).filter(|pubkey| parse_fully_valid(pubkey).is_some())
}

/// Loading, from rows or from another wallet. What is loaded later replaces what is there.
impl LegacyKeys {
    /// `created` is 0 when it is not known. An HD key comes after its chain.
    pub fn load_key(&mut self, key: LegacyKey, meta: KeyMeta) {
        self.birth_time = self.birth_with(meta.created);
        let id = hash160(&key.pubkey);
        self.key_meta.insert(id, meta);
        self.keys.insert(id, key);
    }

    /// A key to solve with. False when it is not that of `id`.
    pub fn load_known(&mut self, id: KeyId, pubkey: Vec<u8>) -> bool {
        let valid = hash160(&pubkey) == id && parse_fully_valid(&pubkey).is_some();
        if valid {
            self.known.insert(id, pubkey);
        }
        valid
    }

    /// The time and the origin of a key that the wallet only watches.
    pub fn load_key_meta(&mut self, id: KeyId, meta: KeyMeta) {
        self.birth_time = self.birth_with(meta.created);
        self.key_meta.insert(id, meta);
    }

    pub fn load_watched(&mut self, script: Script, created: Option<i64>) {
        self.load_script_time(&script, created);
        self.swap(&mut Slot::Watched(script, true));
    }

    /// A script that is too long is left out. Core goes on without it, and [`read`](Self::read)
    /// does not.
    // Core: wallet/scriptpubkeyman.cpp:913
    pub fn load_redeem_script(
        &mut self,
        script: Script,
        created: Option<i64>,
    ) -> Result<(), ScriptTooLong> {
        self.load_script_time(&script, created);
        if script.len() > MAX_REDEEM_SCRIPT {
            return Err(ScriptTooLong);
        }
        self.redeem_scripts.insert(hash160(&script), script);
        Ok(())
    }

    fn load_script_time(&mut self, script: &[u8], created: Option<i64>) {
        if let Some(created) = created {
            self.birth_time = self.birth_with(created);
            self.script_times.insert(hash160(script), created);
        }
    }

    pub fn load_chain(&mut self, chain: HdChain) {
        self.chain = Some(chain);
    }

    /// After the keys. False when the wallet does not know the key or has it in the other chain, or
    /// the pool has the key or the index already. No pool comes near the bound of the index.
    // Core: wallet/scriptpubkeyman.cpp:1405
    pub fn load_pool_key(&mut self, index: i64, key: PoolKey) -> bool {
        let new = self.put_in_pool(index, key, &mut Change::default());
        if new {
            self.key_meta.entry(key.id).or_insert(KeyMeta {
                created: key.created,
                origin: None,
            });
        }
        new
    }

    fn put_in_pool(&mut self, index: i64, key: PoolKey, change: &mut Change) -> bool {
        let hd = self.key(&key.id).and_then(|known| known.hd);
        let new = self.pubkey(&key.id).is_some()
            && hd.is_none_or(|place| place.internal == key.internal)
            && (0..1 << 62).contains(&index)
            && self.pool.get(index).is_none()
            && !self.in_pool(&key.id);
        if new {
            if index > self.pool.last_index {
                self.set(Slot::LastPoolIndex(index), change);
            }
            self.set(Slot::Pool(index, Some(key)), change);
        }
        new
    }
}

impl LegacyKeys {
    /// Trades what `slot` has for what is there.
    fn swap(&mut self, slot: &mut Slot) {
        match slot {
            Slot::Key(id, key) => *key = replace(&mut self.keys, *id, key.take()),
            Slot::KeyMeta(id, meta) => *meta = replace(&mut self.key_meta, *id, meta.take()),
            Slot::KeyTime(id, time) => {
                let meta = self.key_meta.get_mut(id).expect("each key has its time");
                std::mem::swap(&mut meta.created, time);
            }
            Slot::Watched(script, watched) => {
                let before = self.watched.contains(script);
                if let Some(pubkey) = watched_key(script) {
                    let new = watched.then(|| pubkey.to_vec());
                    replace(&mut self.watched_keys, hash160(pubkey), new);
                }
                if *watched {
                    self.watched.insert(script.clone());
                } else {
                    self.watched.remove(script);
                }
                *watched = before;
            }
            Slot::Known(id, pubkey) => {
                *pubkey = replace(&mut self.known, *id, pubkey.take());
            }
            Slot::RedeemScript(id, script) => {
                *script = match script.take() {
                    Some(script) => self.redeem_scripts.insert(*id, script),
                    None => self.redeem_scripts.remove(id),
                }
            }
            Slot::ScriptTime(script, time) => {
                *time = replace(&mut self.script_times, hash160(script), time.take());
            }
            Slot::Chain(chain) => std::mem::swap(&mut self.chain, chain),
            Slot::Pool(index, key) => *key = self.pool.replace(*index, key.take()),
            Slot::Reserved(index, key) => {
                *key = match key.take() {
                    Some(key) => self.pool.reserved.insert(*index, key),
                    None => self.pool.reserved.remove(index),
                }
            }
            Slot::LastPoolIndex(index) => std::mem::swap(&mut self.pool.last_index, index),
            Slot::BirthTime(time) => std::mem::swap(&mut self.birth_time, time),
        }
    }

    fn set(&mut self, mut slot: Slot, change: &mut Change) {
        self.swap(&mut slot);
        change.0.push(slot);
    }

    /// Takes the last change back.
    pub fn undo(&mut self, change: Change) {
        self.undo_to(0, &mut { change });
    }

    fn undo_to(&mut self, len: usize, change: &mut Change) {
        for mut slot in change.0.drain(len..).rev() {
            self.swap(&mut slot);
        }
    }

    /// The birth time once there is something of `created`.
    // Core: wallet/scriptpubkeyman.cpp:849
    fn birth_with(&self, created: i64) -> Option<i64> {
        let time = created.max(1);
        Some(self.birth_time.map_or(time, |now| now.min(time)))
    }

    /// `UpdateTimeFirstKey`.
    fn born(&mut self, created: i64, change: &mut Change) {
        let time = self.birth_with(created);
        if self.birth_time != time {
            self.set(Slot::BirthTime(time), change);
        }
    }

    /// `AddKeyPubKeyWithDB` and `AddHDPubKey`: a key that the wallet does not have. Its scripts are
    /// no longer only watched. The birth time stays.
    // Core: wallet/scriptpubkeyman.cpp:874, :1165
    fn add_key(&mut self, key: LegacyKey, meta: KeyMeta, change: &mut Change) -> KeyId {
        let id = hash160(&key.pubkey);
        for script in [p2pkh(&id), p2pk(&key.pubkey)] {
            if self.watched.contains(&script) {
                self.set(Slot::Watched(script, false), change);
            }
        }
        if self.known.contains_key(&id) {
            self.set(Slot::Known(id, None), change);
        }
        self.set(Slot::KeyMeta(id, Some(meta)), change);
        self.set(Slot::Key(id, Some(key)), change);
        id
    }

    /// `AddWatchOnly(script, created)`.
    // Core: wallet/scriptpubkeyman.cpp:1131
    fn watch(&mut self, script: Script, created: i64, change: &mut Change) {
        self.set(Slot::ScriptTime(script.clone(), Some(created)), change);
        self.born(created, change);
        if !self.watched.contains(&script) {
            self.set(Slot::Watched(script, true), change);
        }
    }

    /// `ImportPrivKeys`: the wallet has the secret keys of these public keys, each with its time. A
    /// key that is there already gets the new time, as in Core only until the wallet is loaded again.
    // Core: wallet/scriptpubkeyman.cpp:1743
    pub fn import_keys(
        &mut self,
        keys: impl IntoIterator<Item = (Vec<u8>, i64)>,
    ) -> (Vec<ImportOutcome>, Change) {
        let mut change = Change::default();
        let import = |(pubkey, created)| self.import_key(pubkey, Some(created), &mut change);
        (keys.into_iter().map(import).collect(), change)
    }

    /// The keys of `importelectrumwallet`, which have no times, and the time that the birth time
    /// goes down to.
    // Core: wallet/rpc/backup.cpp:753, :818
    pub fn import_keys_at(
        &mut self,
        keys: impl IntoIterator<Item = Vec<u8>>,
        time: i64,
    ) -> (Vec<ImportOutcome>, Change) {
        let mut change = Change::default();
        let import = |pubkey| self.import_key(pubkey, None, &mut change);
        let outcomes = keys.into_iter().map(import).collect();
        self.born(time, &mut change);
        (outcomes, change)
    }

    /// Without `created`, a key keeps the time that the wallet has for it, and the birth time stays.
    fn import_key(
        &mut self,
        pubkey: Vec<u8>,
        created: Option<i64>,
        change: &mut Change,
    ) -> ImportOutcome {
        let id = hash160(&pubkey);
        if self.keys.contains_key(&id) {
            if let Some(created) = created {
                self.set(Slot::KeyTime(id, created), change);
            }
            return ImportOutcome::AlreadyPresent;
        }
        let mut meta = self.key_meta.get(&id).cloned().unwrap_or_default();
        if let Some(created) = created {
            meta.created = created;
            self.born(created, change);
        }
        let scripts = vec![p2pkh(&id), p2pk(&pubkey)];
        let watched = scripts.iter().any(|script| self.watched.contains(script));
        let key = LegacyKey {
            pubkey,
            hd: None,
        };
        self.add_key(key, meta, change);
        if watched {
            ImportOutcome::Upgraded(scripts)
        } else {
            ImportOutcome::Added(scripts)
        }
    }

    /// `ImportPubKeys`: watches the P2PK script of each key that the wallet does not know, and
    /// takes the origins that are given. As in Core, a new key itself has the time only until the
    /// wallet is loaded again. With `pool`, the new ones go to the internal (true) or the external
    /// key pool, and the time now is given. The keys are fully valid.
    // Core: wallet/scriptpubkeyman.cpp:1766
    pub fn import_pubkeys(
        &mut self,
        keys: &[PubKeyInfo],
        pool: Option<(bool, i64)>,
        created: i64,
    ) -> Change {
        let mut change = Change::default();
        for PubKeyInfo {
            pubkey,
            origin,
        } in keys
        {
            let id = hash160(pubkey);
            let mut meta = self.key_meta.get(&id).cloned().unwrap_or_default();
            meta.origin = origin.clone().or(meta.origin);
            let new = !self.keys.contains_key(&id) && !self.watched_keys.contains_key(&id);
            if new || origin.is_some() {
                self.set(Slot::KeyMeta(id, Some(meta)), &mut change);
            }
            if new {
                self.watch(p2pk(pubkey), created, &mut change);
                self.set(Slot::KeyTime(id, created), &mut change);
            }
            if let Some((internal, now)) = pool.filter(|_| new) {
                let key = PoolKey {
                    id,
                    internal,
                    created: now,
                };
                self.add_to_pool(key, &mut change);
            }
        }
        change
    }

    /// `AddKeyOriginWithDB`: replaces the origins of these keys, also of one that the wallet only
    /// meets in a multisig.
    // Core: wallet/scriptpubkeyman.cpp:1254
    pub fn set_key_origins(&mut self, origins: &[(KeyId, KeyOrigin)]) -> Change {
        let mut change = Change::default();
        for (id, origin) in origins {
            let created = self.key_meta.get(id).map_or(0, |meta| meta.created);
            let meta = KeyMeta {
                created,
                origin: Some(origin.clone()),
            };
            self.set(Slot::KeyMeta(*id, Some(meta)), &mut change);
        }
        change
    }

    /// `ImportScripts`, and `AddCScript` when `created` is 0: scripts that P2SH scripts pay to.
    // Core: wallet/scriptpubkeyman.cpp:1702, :1719
    pub fn import_scripts(
        &mut self,
        scripts: &[&[u8]],
        created: i64,
    ) -> Result<Change, ScriptTooLong> {
        let mut change = Change::default();
        if scripts.iter().any(|script| script.len() > MAX_REDEEM_SCRIPT) {
            return Err(ScriptTooLong);
        }
        for script in scripts {
            let id = hash160(script);
            if !self.redeem_scripts.contains_key(&id) {
                self.set(Slot::RedeemScript(id, Some(script.to_vec())), &mut change);
                if created > 0 {
                    self.set(Slot::ScriptTime(script.to_vec(), Some(created)), &mut change);
                }
            }
        }
        if created > 0 {
            self.born(created, &mut change);
        }
        Ok(change)
    }

    /// `ImportScriptPubKeys`: watches the scripts. With `have_solving_data`, those that are the
    /// wallet's already stay as they are.
    // Core: wallet/scriptpubkeyman.cpp:1797
    pub fn import_script_pubkeys(
        &mut self,
        scripts: &[&[u8]],
        have_solving_data: bool,
        created: i64,
    ) -> Change {
        let mut change = Change::default();
        for script in scripts {
            if !have_solving_data || self.is_mine(script).is_empty() {
                self.watch(script.to_vec(), created, &mut change);
            }
        }
        change
    }

    /// `AddHDChain`. The keys that are there stay, and the pool too:
    /// [`new_key_pool`](Self::new_key_pool) fills it from the chain.
    // Core: wallet/scriptpubkeyman.cpp:464
    pub fn set_chain(&mut self, chain: HdChain) -> Change {
        let mut change = Change::default();
        self.set(Slot::Chain(Some(chain)), &mut change);
        change
    }
}

impl LegacyKeys {
    /// `HaveKey`, with where the key is from.
    pub fn key(&self, id: &KeyId) -> Option<&LegacyKey> {
        self.keys.get(id)
    }

    /// `GetPubKey`: also of a key that is only watched.
    // Core: wallet/scriptpubkeyman.cpp:1263
    pub fn pubkey(&self, id: &KeyId) -> Option<&[u8]> {
        let own = self.keys.get(id).map(|key| &key.pubkey);
        own.or_else(|| self.watched_keys.get(id)).or_else(|| self.known.get(id)).map(|key| &**key)
    }

    /// The path from the master key of a key of the HD chain.
    pub fn hd_path(&self, key: &LegacyKey) -> Option<Vec<u32>> {
        Some(self.chain.as_ref()?.origin(key.hd?).path)
    }

    /// `GetKeyOrigin`: a key of which nothing else is known is its own master key, as in Core.
    // Core: wallet/scriptpubkeyman.cpp:1235
    pub fn key_origin(&self, id: &KeyId) -> Option<KeyOrigin> {
        let own = || KeyOrigin {
            fingerprint: [id[0], id[1], id[2], id[3]],
            path: Vec::new(),
        };
        self.key_meta.get(id).map(|meta| self.stored_origin(id, meta).unwrap_or_else(own))
    }

    /// The origin when `has_key_origin`.
    fn stored_origin(&self, id: &KeyId, meta: &KeyMeta) -> Option<KeyOrigin> {
        let hd = || Some(self.chain.as_ref()?.origin(self.keys.get(id)?.hd?));
        meta.origin.clone().or_else(hd)
    }

    /// `GetMetadata`.
    // Core: wallet/scriptpubkeyman.cpp:819
    pub fn details(&self, script: &[u8]) -> Option<Details> {
        let id = mine::key_hash(script);
        if let Some((id, meta)) = id.and_then(|id| Some((id, self.key_meta.get(&id)?))) {
            return Some(Details {
                created: meta.created,
                origin: self.stored_origin(&id, meta),
                hd: self.keys.get(&id).is_some_and(|key| key.hd.is_some()),
            });
        }
        self.script_time(&hash160(script)).map(|created| Details {
            created,
            origin: None,
            hd: false,
        })
    }

    /// The time of a watched script or a redeem script.
    pub fn script_time(&self, id: &ScriptId) -> Option<i64> {
        self.script_times.get(id).copied()
    }

    /// What is known about each key of the wallet and each that an import named.
    pub fn key_metas(&self) -> impl Iterator<Item = (&KeyId, &KeyMeta)> {
        self.key_meta.iter()
    }

    /// `GetCScripts`, in the order of their ids.
    pub fn redeem_scripts(&self) -> impl Iterator<Item = (&ScriptId, &Script)> {
        self.redeem_scripts.iter()
    }

    /// `HaveWatchOnly()`.
    pub fn has_watched(&self) -> bool {
        !self.watched.is_empty()
    }

    pub fn counts(&self) -> Counts {
        Counts {
            watched: self.watched.len(),
            known: self.known.len(),
            redeem_scripts: self.redeem_scripts.len(),
            pool: self.pool_sizes().iter().sum(),
        }
    }

    /// `GetHDChain`.
    pub fn chain(&self) -> Option<&HdChain> {
        self.chain.as_ref()
    }

    /// `GetTimeFirstKey`; `None` before there is a key or a script.
    pub fn birth_time(&self) -> Option<i64> {
        self.birth_time
    }
}

#[cfg(test)]
pub(crate) mod tests;
