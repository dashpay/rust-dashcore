//! The rows of a legacy wallet. A key of the HD chain is a row of `scripts`, a loose key one of
//! `imported`, and `key_meta` has the origins that were imported, also of keys that the wallet only
//! meets in a multisig, and what is known about keys that it only watches.

use std::collections::{BTreeSet, HashMap};
use std::thread;

use dash_consensus::hash::sha256d;
use dashd_wallet_api::{HdSecrets, KeyUse, LockState, Pool, SecretBytes};
use rusqlite::{Connection, OptionalExtension as _};

use super::*;
use crate::keys::{Keystore, only_seed};
use crate::spk::SpkParams;
use crate::stored::{LoadError, meta, put_meta};

/// How many threads derive or check the keys of a wallet that loads.
const THREADS: usize = 4;

const HD_CHAIN_ID: &str = "hd_chain_id";

/// `GetSeedHash`.
pub(crate) fn seed_id(seed: &[u8]) -> [u8; 32] {
    sha256d(seed)
}

impl HdChain {
    /// The chain of a new wallet with these keys. `seed` is theirs when that did not come from a
    /// mnemonic. `None` for keys without a seed.
    pub(crate) fn of(
        keys: &Keystore,
        seed: Option<&SecretBytes>,
        coin_type: u32,
    ) -> Option<HdChain> {
        let from_mnemonic = keys.own_secrets(KeyUse::General);
        let seed = seed.or(from_mnemonic.as_ref().map(|secrets| &secrets.seed))?;
        Some(HdChain::new(seed_id(seed.as_bytes()), keys.master()?, coin_type))
    }
}

/// Writes the loose keys and the HD secrets of a wallet from its old file to the one that replaces
/// it, sealed with `keys`, which are encrypted and unlocked.
pub(crate) fn put_encrypted(
    old: &Connection,
    old_keys: &Keystore,
    new: &Connection,
    keys: &Keystore,
) -> rusqlite::Result<()> {
    let births = loose_births(old)?;
    for id in keys.loose_pubkeys().map(|pubkey| hash160(&pubkey)) {
        let birth = births.get(&p2pkh(&id)).ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        keys.write_loose(new, &id, *birth)?;
    }
    match old_keys.stored_secrets(old, KeyUse::Export)? {
        Some(secrets) => keys.write_secrets(new, &secrets),
        None => Ok(()),
    }
}

/// The source of a chain's rows in `scripts`.
fn source(internal: bool) -> [u8; 1] {
    [internal.into()]
}

fn origin_bytes(origin: &KeyOrigin) -> Vec<u8> {
    let path = origin.path.iter().flat_map(|step| step.to_le_bytes());
    origin.fingerprint.into_iter().chain(path).collect()
}

fn origin_of(bytes: &[u8]) -> Option<KeyOrigin> {
    let (fingerprint, path) = bytes.split_first_chunk::<4>()?;
    let (path, []) = path.as_chunks::<4>() else {
        return None;
    };
    Some(KeyOrigin {
        fingerprint: *fingerprint,
        path: path.iter().map(|step| u32::from_le_bytes(*step)).collect(),
    })
}

/// The rows of a new wallet.
pub(crate) fn create(
    conn: &Connection,
    keys: &Keystore,
    seed: Option<&SecretBytes>,
    params: &SpkParams,
) -> rusqlite::Result<()> {
    if let Some(chain) = HdChain::of(keys, seed, params.coin_type) {
        put_chain(conn, &chain)?;
    }
    seed.map_or(Ok(()), |seed| keys.write_secrets(conn, &only_seed(seed)))
}

fn put_chain(conn: &Connection, chain: &HdChain) -> rusqlite::Result<()> {
    put_meta(conn, HD_CHAIN_ID, &chain.info.chain_id)?;
    let mut put = conn.prepare_cached(
        "INSERT OR REPLACE INTO hd_accounts (account, external_next, internal_next)
         VALUES (?1, ?2, ?3)",
    )?;
    for (number, account) in (0u32..).zip(&chain.info.accounts) {
        if let Some(account) = account {
            put.execute((number, account.external_index, account.internal_index))?;
        }
    }
    Ok(())
}

impl LegacyKeys {
    /// Writes the rows of what `change`, the last one made, changed.
    pub(crate) fn put(
        &self,
        conn: &Connection,
        keystore: &Keystore,
        change: &Change,
    ) -> rusqlite::Result<()> {
        // Whether the key itself is new.
        let mut keys = HashMap::new();
        let mut first_times = HashMap::new();
        let (mut watched, mut redeem_scripts) = (BTreeSet::new(), BTreeSet::new());
        let (mut pool, mut chain) = (BTreeSet::new(), false);
        for slot in &change.0 {
            match slot {
                Slot::Key(id, _) => _ = keys.insert(id, true),
                Slot::KeyMeta(id, _) => _ = keys.entry(id).or_insert(false),
                // As in Core, a second import does not write its time, nor that of a public key.
                Slot::KeyTime(id, old) => _ = first_times.entry(id).or_insert(*old),
                // As in Core, the time of a redeem script is not written.
                Slot::Watched(script, _) | Slot::ScriptTime(script, _) => {
                    _ = watched.insert(script)
                }
                Slot::RedeemScript(id, _) => _ = redeem_scripts.insert(id),
                Slot::Chain(_) => chain = true,
                Slot::Pool(index, _) | Slot::Reserved(index, _) => _ = pool.insert(*index),
                // The key's row has it.
                Slot::Known(..) | Slot::LastPoolIndex(_) | Slot::BirthTime(_) => {}
            }
        }
        for script in watched {
            self.put_watched(conn, script)?;
        }
        for (id, new) in keys {
            let (meta, first) = (&self.key_meta[id], first_times.get(id).copied());
            let only_time = !self.keys.contains_key(id) && meta.origin.is_none() && first.is_some();
            if !only_time {
                self.put_key(conn, keystore, id, new, first.unwrap_or(meta.created))?;
            }
        }
        for id in redeem_scripts {
            conn.prepare_cached(
                "INSERT OR REPLACE INTO redeem_scripts (script_id, script) VALUES (?1, ?2)",
            )?
            .execute((id, &self.redeem_scripts[id]))?;
        }
        for index in pool {
            self.put_pool_key(conn, index)?;
        }
        match &self.chain {
            Some(new) if chain => put_chain(conn, new),
            _ => Ok(()),
        }
    }

    fn put_watched(&self, conn: &Connection, script: &[u8]) -> rusqlite::Result<()> {
        if self.watched.contains(script) {
            conn.prepare_cached("INSERT OR REPLACE INTO watched (script, created) VALUES (?1, ?2)")?
                .execute((script, self.script_time(&hash160(script)).unwrap_or(0)))
        } else {
            conn.prepare_cached("DELETE FROM watched WHERE script = ?1")?.execute((script,))
        }
        .map(drop)
    }

    fn put_key(
        &self,
        conn: &Connection,
        keystore: &Keystore,
        id: &KeyId,
        new: bool,
        created: i64,
    ) -> rusqlite::Result<()> {
        let origin = &self.key_meta[id].origin;
        let key = self.keys.get(id);
        match key {
            Some(LegacyKey {
                pubkey,
                hd: Some(place),
            }) => {
                conn.prepare_cached(
                    "INSERT OR REPLACE INTO scripts (script, source, idx, pubkeys, created)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?
                .execute((
                    p2pkh(id),
                    source(place.internal),
                    place.index,
                    pubkey,
                    created,
                ))?;
            }
            Some(_) if new => keystore.write_loose(conn, id, created)?,
            // A block showed that it was used earlier, or it got another origin.
            Some(_) => {
                conn.prepare_cached("UPDATE imported SET birth = ?2 WHERE script = ?1")?
                    .execute((p2pkh(id), created))?;
            }
            None => {}
        }
        if key.is_none() || origin.is_some() {
            conn.prepare_cached(
                "INSERT OR REPLACE INTO key_meta (key_id, created, origin, pubkey)
                 VALUES (?1, ?2, ?3, ?4)",
            )?
            .execute((
                id,
                created,
                origin.as_ref().map(origin_bytes),
                self.known.get(id),
            ))?;
        } else if new {
            // It may have been watched only.
            conn.prepare_cached("DELETE FROM key_meta WHERE key_id = ?1")?.execute((id,))?;
        }
        Ok(())
    }

    fn put_pool_key(&self, conn: &Connection, index: i64) -> rusqlite::Result<()> {
        match self.pool_key(index) {
            Some(key) => conn
                .prepare_cached(
                    "INSERT OR REPLACE INTO keypool (idx, pubkey, internal, created)
                     VALUES (?1, ?2, ?3, ?4)",
                )?
                .execute((index, self.pubkey(&key.id), key.internal, key.created)),
            None => conn.prepare_cached("DELETE FROM keypool WHERE idx = ?1")?.execute((index,)),
        }
        .map(drop)
    }

    /// Reads a legacy wallet. The keys of the HD chain are derived again, and the `scripts` rows
    /// must be just those: the rows alone never say what is the wallet's.
    pub(crate) fn read(
        conn: &Connection,
        keystore: &Keystore,
        params: &SpkParams,
    ) -> Result<LegacyKeys, LoadError> {
        let descriptors: u32 =
            conn.query_row("SELECT count(*) FROM descriptors", (), |row| row.get(0))?;
        if descriptors > 0 {
            return Err(LoadError::Corrupt);
        }
        if keystore.lock_state() == LockState::Unencrypted {
            check_secrets(conn, keystore, params)?;
        }
        let mut all = LegacyKeys::default();
        let mut births = loose_births(conn)?;
        for pubkey in keystore.loose_pubkeys() {
            let created = births.remove(&p2pkh(&hash160(&pubkey))).ok_or(LoadError::Corrupt)?;
            let key = LegacyKey {
                pubkey,
                hd: None,
            };
            all.load_key(
                key,
                KeyMeta {
                    created,
                    origin: None,
                },
            );
        }
        all.read_hd_keys(conn, keystore, params)?;

        let mut statement = conn.prepare("SELECT script, created FROM watched")?;
        let mut rows = statement.query(())?;
        while let Some(row) = rows.next()? {
            all.load_watched(row.get(0)?, Some(row.get(1)?));
        }
        let mut statement = conn.prepare("SELECT script_id, script FROM redeem_scripts")?;
        let mut rows = statement.query(())?;
        while let Some(row) = rows.next()? {
            let script: Script = row.get(1)?;
            if hash160(&script) != row.get::<_, ScriptId>(0)?
                || all.load_redeem_script(script, None).is_err()
            {
                return Err(LoadError::Corrupt);
            }
        }
        let mut statement = conn.prepare("SELECT key_id, created, origin, pubkey FROM key_meta")?;
        let mut rows = statement.query(())?;
        while let Some(row) = rows.next()? {
            let origin: Option<Vec<u8>> = row.get(2)?;
            let origin = origin.map(|bytes| origin_of(&bytes).ok_or(LoadError::Corrupt));
            let meta = KeyMeta {
                created: row.get(1)?,
                origin: origin.transpose()?,
            };
            let id = row.get(0)?;
            let known: Option<Vec<u8>> = row.get(3)?;
            if known.is_some_and(|pubkey| !all.load_known(id, pubkey))
                || (all.pubkey(&id).is_none() && meta.origin.is_none())
            {
                return Err(LoadError::Corrupt);
            }
            all.load_key_meta(id, meta);
        }
        let mut statement = conn.prepare("SELECT idx, pubkey, internal, created FROM keypool")?;
        let mut rows = statement.query(())?;
        while let Some(row) = rows.next()? {
            let key = PoolKey {
                id: hash160(&row.get::<_, Vec<u8>>(1)?),
                internal: row.get(2)?,
                created: row.get(3)?,
            };
            // Only a wallet that never has secret keys hands out the addresses of others' keys.
            let is_usable = keystore.is_watch_only() || all.key(&key.id).is_some();
            if !is_usable || !all.load_pool_key(row.get(0)?, key) {
                return Err(LoadError::Corrupt);
            }
        }
        Ok(all)
    }

    fn read_hd_keys(
        &mut self,
        conn: &Connection,
        keystore: &Keystore,
        params: &SpkParams,
    ) -> Result<(), LoadError> {
        let mut rows = hd_rows(conn)?;
        let account = conn
            .query_row(
                "SELECT external_next, internal_next FROM hd_accounts WHERE account = 0",
                (),
                |row| {
                    Ok(HdAccount {
                        external_index: row.get(0)?,
                        internal_index: row.get(1)?,
                    })
                },
            )
            .optional()?;
        let (master, account) = match (keystore.master(), account) {
            (Some(master), Some(account)) => (master, account),
            (None, None) if rows.is_empty() => return Ok(()),
            _ => return Err(LoadError::Registry),
        };
        let mut chain = HdChain::new(meta(conn, HD_CHAIN_ID)?, master, params.coin_type);
        let parent = keystore.account(Pool::External).ok_or(LoadError::Registry)?;
        chain.info.accounts = vec![Some(account)];
        self.load_chain(chain);

        for (internal, next) in [(false, account.external_index), (true, account.internal_index)] {
            // A wrong count could be 2^31 keys long.
            if next as usize > rows.len() + self.keys.len() {
                return Err(LoadError::Registry);
            }
            let pubkeys = parent.derive(internal.into()).and_then(|chain| derive(&chain, next));
            for (index, pubkey) in (0..).zip(pubkeys.ok_or(LoadError::Registry)?) {
                let id = hash160(&pubkey);
                let place = HdPlace {
                    internal,
                    index,
                };
                let Some(row) = rows.remove(&p2pkh(&id)) else {
                    // A loose key that the chain passed over.
                    if self.keys.contains_key(&id) {
                        continue;
                    }
                    return Err(LoadError::Registry);
                };
                if (&row.source[..], row.index, &row.pubkey) != (&source(internal), index, &pubkey)
                {
                    return Err(LoadError::Registry);
                }
                let key = LegacyKey {
                    pubkey,
                    hd: Some(place),
                };
                self.load_key(
                    key,
                    KeyMeta {
                        created: row.created,
                        origin: None,
                    },
                );
            }
        }
        if rows.is_empty() {
            Ok(())
        } else {
            Err(LoadError::Registry)
        }
    }
}

/// Compares the secret keys of a legacy wallet with what the wallet says of them in public: each
/// loose key with its public key, and the seed with its id, the master key and the account. They
/// must be readable, so for a wallet with a passphrase the first unlock calls this, and else the
/// load.
// Core: wallet/walletdb.cpp:495
pub(crate) fn check_secrets(
    conn: &Connection,
    keystore: &Keystore,
    params: &SpkParams,
) -> Result<(), LoadError> {
    let pubkeys: Vec<_> = keystore.loose_pubkeys().collect();
    let is_key = |pubkey: &Vec<u8>| {
        let key = keystore.loose_key(&hash160(pubkey), KeyUse::KeyPoolTopUp).ok()??;
        (key.pubkey() == pubkey).then_some(())
    };
    in_threads(&pubkeys, is_key).ok_or(LoadError::Corrupt)?;

    let Some(master) = keystore.master() else {
        return Ok(());
    };
    let chain_id = meta(conn, HD_CHAIN_ID)?;
    let secrets = keystore.hd_secrets(conn, KeyUse::KeyPoolTopUp)?;
    let is_right = |secrets: &HdSecrets| {
        let seed = secrets.seed.as_bytes();
        seed_id(seed) == chain_id && keystore.is_from_seed(seed)
    };
    if !secrets.as_ref().is_some_and(is_right) {
        return Err(LoadError::Registry);
    }
    let path = HdChain::new(chain_id, master, params.coin_type).account_path();
    let own = keystore.derived_xpub(&path, KeyUse::KeyPoolTopUp).map(|own| own.encode());
    // The keystore has the account beside the seed.
    if own != keystore.account(Pool::External).map(|account| account.encode()) {
        return Err(LoadError::Registry);
    }
    Ok(())
}

/// The `birth` of each loose key, by its script.
fn loose_births(conn: &Connection) -> rusqlite::Result<HashMap<Script, i64>> {
    let mut statement = conn.prepare("SELECT script, birth FROM imported")?;
    statement.query_map((), |row| Ok((row.get(0)?, row.get(1)?)))?.collect()
}

/// A `scripts` row of a key of the HD chain.
struct HdRow {
    source: Vec<u8>,
    index: u32,
    pubkey: Vec<u8>,
    created: i64,
}

fn hd_rows(conn: &Connection) -> rusqlite::Result<HashMap<Script, HdRow>> {
    let mut statement =
        conn.prepare("SELECT script, source, idx, pubkeys, created FROM scripts")?;
    let rows = statement.query_map((), |row| {
        let hd = HdRow {
            source: row.get(1)?,
            index: row.get(2)?,
            pubkey: row.get(3)?,
            created: row.get(4)?,
        };
        Ok((row.get(0)?, hd))
    })?;
    rows.collect()
}

/// The first `count` public keys of a chain.
pub(super) fn derive(chain: &ExtPubKey, count: u32) -> Option<Vec<Vec<u8>>> {
    let indexes: Vec<u32> = (0..count).collect();
    in_threads(&indexes, |index| Some(chain.derive(*index)?.pubkey.serialize().to_vec()))
}

/// What `f` makes of each item, or `None` when it fails for one.
fn in_threads<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> Option<U> + Sync) -> Option<Vec<U>> {
    let step = items.len().div_ceil(THREADS).max(1);
    thread::scope(|scope| {
        let f = &f;
        let parts: Vec<_> = items
            .chunks(step)
            .map(|part| scope.spawn(move || part.iter().map(f).collect::<Option<Vec<_>>>()))
            .collect();
        let mut all = Vec::with_capacity(items.len());
        for part in parts {
            all.append(&mut part.join().expect("no item makes it panic")?);
        }
        Some(all)
    })
}
