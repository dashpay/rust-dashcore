//! The keys and scripts of a legacy wallet that is imported whole.

use std::collections::{HashSet, hash_map};

use dashd_wallet_api::{
    Birth, KeyUse, RootImport, SecretBytes, WalletImport, WalletKey, WatchImport, flags,
};

use super::*;
use crate::import::{MAX_SCRIPTS, repeated};
use crate::keys::Keystore;
use crate::spk::SpkParams;

/// What a plan gives a legacy wallet.
pub(crate) struct Planned {
    pub legacy: LegacyKeys,
    /// All of it, for [`LegacyKeys::put`].
    pub change: Change,
    pub hd_keys: usize,
    pub loose_keys: usize,
    /// Keys of HD accounts that a wallet here does not have.
    pub other_accounts: usize,
    /// Loose keys that are HD keys too.
    pub twice: usize,
}

struct Planner<'a> {
    legacy: LegacyKeys,
    change: Change,
    /// The creation times of the HD keys that are not made yet.
    times: HashMap<&'a [u8], i64>,
    loose: Vec<WalletKey>,
}

/// Works out the keys and scripts of `plan`, and gives `keys`, which has its seed, the loose ones.
pub(crate) fn plan(
    plan: &WalletImport,
    keys: &mut Keystore,
    params: &SpkParams,
    birth: impl Fn(Birth) -> i64,
) -> Result<Planned, String> {
    let mut planner = Planner {
        legacy: LegacyKeys::default(),
        change: Change::default(),
        times: HashMap::new(),
        loose: Vec::new(),
    };
    for (pubkey, time) in &plan.hd_key_times {
        // 0 is a time that is not known.
        let known = planner.times.entry(pubkey).or_insert(*time);
        *known = [*known, *time].into_iter().filter(|time| *time > 0).min().unwrap_or(0);
    }
    let seed = match plan.seed.as_ref().map(|seed| &seed.root) {
        Some(RootImport::Seed(seed)) => Some(seed),
        // The chain's id is the seed's hash.
        Some(RootImport::MasterKey {
            ..
        }) => return Err("A legacy wallet needs its seed, not only the master key".into()),
        None => None,
    };
    let hd_keys = planner.hd_keys(plan, keys, seed, params)?;
    let other_accounts = planner.loose.len();
    if !planner.times.is_empty() {
        return Err("An HD key is not one that the seed and the counters make".into());
    }
    let twice = planner.loose_keys(plan, &birth)?;
    planner.watch(plan, &birth)?;
    planner.pool(plan)?;
    keys.import(&planner.loose).map_err(|e| e.to_string())?;
    Ok(Planned {
        legacy: planner.legacy,
        change: planner.change,
        hd_keys,
        loose_keys: planner.loose.len() - other_accounts,
        other_accounts,
        twice,
    })
}

impl Planner<'_> {
    fn add(&mut self, key: LegacyKey, created: i64, origin: Option<KeyOrigin>) {
        let meta = KeyMeta {
            created,
            origin,
        };
        self.legacy.born(created, &mut self.change);
        self.legacy.add_key(key, meta, &mut self.change);
    }

    /// The keys below the counters, those of the first account as HD keys. Returns how many those
    /// are.
    fn hd_keys(
        &mut self,
        plan: &WalletImport,
        keys: &Keystore,
        seed: Option<&SecretBytes>,
        params: &SpkParams,
    ) -> Result<usize, String> {
        let mut counters = BTreeMap::new();
        for counter in &plan.hd_counters {
            if counters.insert((counter.account, counter.internal), counter.next_index).is_some() {
                return Err(repeated("HD counter"));
            }
        }
        let (Some(seed), Some(master)) = (seed, keys.master()) else {
            return match counters.is_empty() {
                true => Ok(0),
                false => Err("There are HD counters and no seed".into()),
            };
        };
        if counters.values().map(|next| u64::from(*next)).sum::<u64>() > MAX_SCRIPTS {
            return Err("The HD counters are too high".into());
        }
        let mut chain = HdChain::new(rows::seed_id(seed.as_bytes()), master, params.coin_type);
        let next = |internal| counters.get(&(0, internal)).copied().unwrap_or(0);
        let account = HdAccount {
            external_index: next(false),
            internal_index: next(true),
        };
        chain.info.accounts = vec![Some(account)];
        self.legacy.set(Slot::Chain(Some(chain.clone())), &mut self.change);

        let mut hd_keys = 0;
        let not_made = || "An HD key cannot be made".to_owned();
        for ((account, internal), next) in counters {
            if account >= HARDENED {
                return Err("There is no HD account with that number".into());
            }
            let path = [chain.account_path()[0], chain.account_path()[1], account | HARDENED];
            let parent = keys.derived_xpub(&path, KeyUse::General);
            let parent = parent.and_then(|account| account.derive(internal.into()));
            let pubkeys = parent.and_then(|chain| rows::derive(&chain, next));
            for (index, pubkey) in (0..).zip(pubkeys.ok_or_else(not_made)?) {
                let created = self.times.remove(&pubkey[..]).unwrap_or(0);
                let place = HdPlace {
                    internal,
                    index,
                };
                let mut key = LegacyKey {
                    pubkey,
                    hd: Some(place),
                };
                if account == 0 {
                    self.add(key, created, None);
                    hd_keys += 1;
                    continue;
                }
                let path = [&path[..], &[internal.into(), index]].concat();
                let secret = keys.derived_key(&path, KeyUse::General);
                self.loose.push(secret.ok_or_else(not_made)?);
                key.hd = None;
                let origin = KeyOrigin {
                    fingerprint: chain.fingerprint,
                    path,
                };
                self.add(key, created, Some(origin));
            }
        }
        Ok(hd_keys)
    }

    /// Returns how many of the loose keys are HD keys too.
    fn loose_keys(
        &mut self,
        plan: &WalletImport,
        birth: &impl Fn(Birth) -> i64,
    ) -> Result<usize, String> {
        let (mut seen, mut twice) = (HashSet::new(), 0);
        for import in &plan.keys {
            let key = WalletKey::new(import.secret.clone(), import.compressed);
            let key = key.ok_or("A secret key is not valid")?;
            if !seen.insert(key.key_id()) {
                return Err(repeated("loose key"));
            }
            if self.legacy.key(&key.key_id()).is_some() {
                twice += 1;
                if let Some(origin) = &import.origin {
                    let mut meta = self.legacy.key_meta[&key.key_id()].clone();
                    meta.origin = Some(origin.clone());
                    self.legacy.set(Slot::KeyMeta(key.key_id(), Some(meta)), &mut self.change);
                }
                continue;
            }
            let public = LegacyKey {
                pubkey: key.pubkey().to_vec(),
                hd: None,
            };
            self.add(public, birth(import.birth), import.origin.clone());
            self.loose.push(key);
        }
        Ok(twice)
    }

    fn watch(&mut self, plan: &WalletImport, birth: &impl Fn(Birth) -> i64) -> Result<(), String> {
        let mut scripts: HashMap<&[u8], i64> = HashMap::new();
        for watch in &plan.watch {
            match watch {
                WatchImport::Script {
                    script,
                    birth: time,
                } => match (scripts.entry(script), birth(*time)) {
                    (hash_map::Entry::Vacant(entry), time) => _ = entry.insert(time),
                    (hash_map::Entry::Occupied(mut entry), time) => {
                        *entry.get_mut() = time.min(*entry.get());
                    }
                },
                WatchImport::RedeemScript {
                    script,
                    ..
                } => {
                    // As in Core, the wallet's file has no time for one.
                    let added = self.legacy.import_scripts(&[script], 0);
                    self.change.0.append(&mut added.map_err(|e| e.to_string())?.0);
                }
                WatchImport::PubKey {
                    ..
                }
                | WatchImport::Origin {
                    ..
                } => {}
            }
        }
        for (script, created) in scripts {
            self.legacy.watch(script.to_vec(), created, &mut self.change);
        }
        // What is watched already has its key.
        for watch in &plan.watch {
            let WatchImport::PubKey {
                pubkey,
                origin,
                birth: time,
            } = watch
            else {
                continue;
            };
            if parse_fully_valid(pubkey).is_none() {
                return Err("A public key is not valid".into());
            }
            let (id, created) = (hash160(pubkey), birth(*time));
            // As in Core's file, a watched key without a time of its own has no entry.
            let is_scripts = self.legacy.script_time(&hash160(&p2pk(pubkey))) == Some(created);
            if origin.is_none() && is_scripts && self.legacy.watched_keys.contains_key(&id) {
                continue;
            }
            let mut meta = KeyMeta {
                created,
                origin: origin.clone(),
            };
            if let Some(known) = self.legacy.key_meta.get(&id) {
                meta.origin = meta.origin.or(known.origin.clone());
                // An own key has its time with its secret key.
                meta.created = match self.legacy.key(&id) {
                    Some(_) => known.created,
                    None => created.min(known.created),
                };
            }
            if self.legacy.pubkey(&id).is_none() {
                self.legacy.set(Slot::Known(id, Some(pubkey.clone())), &mut self.change);
            }
            self.legacy.born(meta.created, &mut self.change);
            self.legacy.set(Slot::KeyMeta(id, Some(meta)), &mut self.change);
        }
        for watch in &plan.watch {
            let WatchImport::Origin {
                pubkey,
                origin,
            } = watch
            else {
                continue;
            };
            if parse_fully_valid(pubkey).is_none() {
                return Err("A public key is not valid".into());
            }
            let id = hash160(pubkey);
            if !self.legacy.key_meta.contains_key(&id) {
                self.legacy.born(0, &mut self.change);
                self.change.0.append(&mut self.legacy.set_key_origins(&[(id, origin.clone())]).0);
            }
        }
        Ok(())
    }

    fn pool(&mut self, plan: &WalletImport) -> Result<(), String> {
        let watch_only = plan.flags & flags::DISABLE_PRIVATE_KEYS != 0;
        for import in &plan.key_pool {
            let key = PoolKey {
                id: hash160(&import.pubkey),
                internal: import.internal,
                created: import.created,
            };
            // Only a wallet that never has secret keys hands out the addresses of others' keys.
            if !(watch_only || self.legacy.key(&key.id).is_some())
                || !self.legacy.put_in_pool(import.index, key, &mut self.change)
            {
                return Err(format!(
                    "The key at index {} of the key pool is not the wallet's, or is there twice",
                    import.index
                ));
            }
        }
        Ok(())
    }
}
