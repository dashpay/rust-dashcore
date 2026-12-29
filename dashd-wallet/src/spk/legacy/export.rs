//! What a legacy wallet has of keys and scripts, as the plan that [`import`](super::import) reads.

use std::cell::LazyCell;
use std::collections::HashSet;

use dashd_wallet_api::{
    Birth, HdCounter, KeyImport, KeyUse, Pool, PoolImport, WalletImport, WatchImport,
};

use super::*;
use crate::keys::Keystore;

/// The keys of `map` in an order that does not change.
fn sorted<K: Ord, V>(map: &HashMap<K, V>) -> Vec<(&K, &V)> {
    let mut all: Vec<_> = map.iter().collect();
    all.sort_by_key(|(id, _)| *id);
    all
}

impl LegacyKeys {
    /// Adds the keys and scripts to `plan`. `None` when `keystore` does not give a secret key that
    /// it must have. An origin of a key that no script names stays behind: the wallet has only the
    /// key's id.
    pub(crate) fn export(&self, keystore: &Keystore, plan: &mut WalletImport) -> Option<()> {
        for (id, key) in sorted(&self.keys) {
            let created = self.key_meta[id].created;
            if key.hd.is_some() {
                plan.hd_key_times.push((key.pubkey.clone(), created));
                continue;
            }
            let secret = keystore.loose_key(id, KeyUse::Export).ok()??;
            plan.keys.push(KeyImport {
                secret: secret.secret().clone(),
                compressed: secret.compressed(),
                origin: self.key_meta[id].origin.clone(),
                birth: Birth::Time(created),
            });
        }
        self.export_counters(keystore, plan)?;
        let named = LazyCell::new(|| self.named_keys());
        // A load gives a watched key without an entry the time that it came into the pool.
        let pool = self.pool.all();
        let pooled: HashSet<_> = pool.values().map(|key| (key.id, key.created)).collect();
        let has_entry = |id: &KeyId| {
            let meta = self.key_meta.get(id);
            meta.is_some_and(|meta| meta.origin.is_some() || !pooled.contains(&(*id, meta.created)))
        };
        for (id, meta) in sorted(&self.key_meta) {
            let Some(pubkey) = self.pubkey(id) else {
                if let (Some(pubkey), Some(origin)) = (named.get(id), &meta.origin) {
                    plan.watch.push(WatchImport::Origin {
                        pubkey: pubkey.clone(),
                        origin: origin.clone(),
                    });
                }
                continue;
            };
            // An own key has its time elsewhere, and a loose one its origin too.
            if self.key(id).is_some_and(|key| key.hd.is_none() || meta.origin.is_none())
                || self.watched_keys.contains_key(id) && !has_entry(id)
            {
                continue;
            }
            plan.watch.push(WatchImport::PubKey {
                pubkey: pubkey.to_vec(),
                origin: meta.origin.clone(),
                birth: Birth::Time(meta.created),
            });
        }
        let birth =
            |script: &ScriptId| self.script_time(script).map_or(Birth::Genesis, Birth::Time);
        // Of these only the script has a time.
        for (id, pubkey) in sorted(&self.watched_keys) {
            if !has_entry(id) {
                plan.watch.push(WatchImport::PubKey {
                    pubkey: pubkey.clone(),
                    origin: None,
                    birth: birth(&hash160(&p2pk(pubkey))),
                });
            }
        }
        plan.watch.extend(self.watched.iter().map(|script| WatchImport::Script {
            script: script.clone(),
            birth: birth(&hash160(script)),
        }));
        plan.watch.extend(self.redeem_scripts.iter().map(|(id, script)| {
            WatchImport::RedeemScript {
                script: script.clone(),
                birth: birth(id),
            }
        }));
        for (index, key) in pool {
            plan.key_pool.push(PoolImport {
                index,
                internal: key.internal,
                created: key.created,
                pubkey: self.pubkey(&key.id)?.to_vec(),
            });
        }
        Some(())
    }

    fn export_counters(&self, keystore: &Keystore, plan: &mut WalletImport) -> Option<()> {
        let Some(chain) = &self.chain else {
            return Some(());
        };
        let made: BTreeSet<_> = self
            .keys
            .values()
            .filter_map(|key| key.hd)
            .map(|place| (place.internal, place.index))
            .collect();
        let parent = keystore.account(Pool::External)?;
        for (number, account) in (0..).zip(&chain.info.accounts) {
            let Some(account) = account else {
                continue;
            };
            for (internal, next_index) in
                [(false, account.external_index), (true, account.internal_index)]
            {
                plan.hd_counters.push(HdCounter {
                    account: number,
                    internal,
                    next_index,
                });
                // The chain passed over a loose key. An import makes it an HD key.
                let parent = parent.derive(internal.into())?;
                for index in (0..next_index).filter(|index| !made.contains(&(internal, *index))) {
                    let pubkey = parent.derive(index)?.pubkey.serialize().to_vec();
                    let created = self.key_meta.get(&hash160(&pubkey))?.created;
                    plan.hd_key_times.push((pubkey, created));
                }
            }
        }
        Some(())
    }
}
