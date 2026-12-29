//! The `descriptors` and `scripts` rows.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::thread;

use dash_signing::descriptor::DescriptorCache;
use dashd_wallet_api::{KeyId, KeyUse, LockState, Pool, Script};
use rusqlite::{Connection, Error, Row};

use crate::keys::{DescriptorKey, Keystore};
use crate::spk::SpkParams;
use crate::spk::descriptor::{Change, Entry, Position, TopUpError, WalletDescriptor};
use crate::spk::registry::{Registry, Source, SourceId};
use crate::stored::LoadError;

pub(crate) const POOLS: [Pool; 3] = [Pool::External, Pool::Internal, Pool::CoinJoin];

/// How many threads derive the scripts of a wallet that loads.
const THREADS: u32 = 4;

/// `backing_account` and `backing_chain`: 0 is the first BIP44 account, 1 the CoinJoin account.
fn backing(pool: Pool) -> (u32, u32) {
    match pool {
        Pool::External => (0, 0),
        Pool::Internal => (0, 1),
        Pool::CoinJoin => (1, 0),
    }
}

/// Core leaves the CoinJoin descriptor inactive.
pub(crate) fn internal(pool: Pool) -> Option<bool> {
    match pool {
        Pool::External => Some(false),
        Pool::Internal => Some(true),
        Pool::CoinJoin => None,
    }
}

/// Writes the descriptors of a new wallet, each with a full pool, if it has a seed.
// Core: wallet/wallet.cpp:4440-4462, wallet/scriptpubkeyman.cpp:2535-2592
pub(crate) fn create(
    conn: &Connection,
    keys: &Keystore,
    params: &SpkParams,
    now: i64,
) -> rusqlite::Result<()> {
    let Some(master) = keys.master() else {
        return Ok(());
    };
    for pool in POOLS {
        let mut descriptor = WalletDescriptor::own(pool, master, params.coin_type, now, &params.io);
        let change = descriptor
            .top_up(params.keypool, &|id| keys.master_key(id, KeyUse::KeyPoolTopUp))
            .map_err(|e| Error::ToSqlConversionFailure(e.into()))?;
        put_own(conn, &descriptor, pool)?;
        put_active(conn, descriptor.id(), internal(pool))?;
        put_change(conn, descriptor.id(), &change)?;
    }
    Ok(())
}

/// Writes one of the wallet's own descriptors, without its scripts.
pub(crate) fn put_own(
    conn: &Connection,
    descriptor: &WalletDescriptor,
    pool: Pool,
) -> rusqlite::Result<()> {
    let (account, chain) = backing(pool);
    conn.execute(
        "INSERT INTO descriptors (id, descriptor, range_start, range_end, next_index, created,
             active, label, backing_account, backing_chain, xpubs, secret_key_ids)
         VALUES (?1, ?2, 0, 0, 0, 0, 0, '', ?3, ?4, x'', x'')",
        (descriptor.id(), descriptor.text(), account, chain),
    )
    .map(drop)
}

/// Writes the descriptors of a signing device, each with a full pool, and whether each is the active
/// one for change or for the other addresses. One with a hardened step after its public key gives no
/// addresses; as in Core, that is no error.
// Core: wallet/external_signer_scriptpubkeyman.cpp:19
pub(crate) fn create_device(
    conn: &Connection,
    descriptors: Vec<(WalletDescriptor, Option<bool>)>,
    params: &SpkParams,
) -> rusqlite::Result<()> {
    for (mut descriptor, internal) in descriptors {
        let change = match descriptor.top_up(params.keypool, &|_| None) {
            Ok(change) => Some(change),
            Err(TopUpError::NoKey) => None,
            Err(e) => return Err(Error::ToSqlConversionFailure(e.into())),
        };
        put_imported(conn, &descriptor)?;
        put_active(conn, descriptor.id(), internal)?;
        if let Some(change) = change {
            put_change(conn, descriptor.id(), &change)?;
        }
    }
    Ok(())
}

/// Writes what a call changed of a descriptor.
pub(crate) fn put_change(
    conn: &Connection,
    id: &SourceId,
    change: &Change,
) -> rusqlite::Result<()> {
    let mut insert = conn.prepare_cached(
        "INSERT INTO scripts (script, source, idx, pubkeys) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for entry in &change.entries {
        for script in &entry.scripts {
            insert.execute((script, id, entry.index, entry.pubkeys.concat()))?;
        }
    }
    let Position {
        created,
        range_start,
        range_end,
        next_index,
    } = change.after;
    conn.prepare_cached(
        "UPDATE descriptors SET range_start = ?2, range_end = ?3, next_index = ?4, created = ?5
         WHERE id = ?1",
    )?
    .execute((id, range_start, range_end, next_index, created))?;
    if let Some(xpubs) = &change.xpubs {
        conn.execute("UPDATE descriptors SET xpubs = ?2 WHERE id = ?1", (id, xpubs))?;
    }
    Ok(())
}

/// Writes a descriptor that was imported, without its scripts and keys.
pub(crate) fn put_imported(
    conn: &Connection,
    descriptor: &WalletDescriptor,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO descriptors (id, descriptor, range_start, range_end, next_index, created,
             active, label, xpubs, secret_key_ids)
         VALUES (?1, ?2, 0, 0, 0, 0, 0, '', x'', x'')",
        (descriptor.id(), descriptor.text()),
    )
    .map(drop)
}

/// Writes a secret key that was imported with the descriptor `source`, whose other keys are `ids`.
pub(crate) fn put_key<'a>(
    conn: &Connection,
    source: &SourceId,
    ids: impl Iterator<Item = &'a KeyId>,
    (id, key): (&'a KeyId, &DescriptorKey),
) -> rusqlite::Result<()> {
    put_sealed(conn, source, id, key)?;
    let ids: Vec<u8> = ids.chain([id]).flatten().copied().collect();
    conn.execute("UPDATE descriptors SET secret_key_ids = ?2 WHERE id = ?1", (source, ids))
        .map(drop)
}

/// Writes the key's own row.
pub(crate) fn put_sealed(
    conn: &Connection,
    source: &SourceId,
    id: &KeyId,
    key: &DescriptorKey,
) -> rusqlite::Result<()> {
    let (secret, record) = key.columns();
    conn.prepare_cached(
        "INSERT INTO sealed (source, key_id, pubkey, secret, record) VALUES (?1, ?2, ?3, ?4, ?5)",
    )?
    .execute((source, id, key.pubkey(), secret, record))
    .map(drop)
}

pub(crate) fn put_active(
    conn: &Connection,
    id: &SourceId,
    internal: Option<bool>,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE descriptors SET active = ?2, internal = ?3 WHERE id = ?1",
        (id, internal.is_some(), internal),
    )
    .map(drop)
}

/// The `scripts` rows of a descriptor by their index: the scripts, and the keys in them.
type ScriptRows = BTreeMap<u32, (BTreeSet<Script>, Vec<u8>)>;

/// Reads the descriptors, and gives `keys` their secret keys. Their scripts are derived again, and
/// the `scripts` rows must be just those: the rows alone never say what is the wallet's.
pub(crate) fn read(
    conn: &Connection,
    keys: &mut Keystore,
    params: &SpkParams,
) -> Result<Registry, LoadError> {
    let mut scripts = script_rows(conn)?;
    read_keys(conn, keys)?;
    let locked = keys.lock_state() == LockState::Locked;
    if !locked && !check_secrets(conn, keys)? {
        return Err(LoadError::Corrupt);
    }
    let mut registry = Registry::default();
    let mut pools = Vec::new();
    let mut key_count = 0;
    let mut statement = conn.prepare(
        "SELECT id, descriptor, range_start, range_end, next_index, created, active, internal,
             backing_account, backing_chain, xpubs, secret_key_ids
         FROM descriptors ORDER BY id",
    )?;
    let mut rows = statement.query(())?;
    while let Some(row) = rows.next()? {
        let mut source = source(row, params)?;
        let id = *source.descriptor.id();
        let key_ids: Vec<u8> = row.get(11)?;
        let (key_ids, rest) = key_ids.as_chunks::<20>();
        let ids: BTreeSet<_> = key_ids.iter().collect();
        if !rest.is_empty()
            || ids.len() != key_ids.len()
            || !ids.into_iter().eq(keys.imported_ids(&id))
        {
            return Err(LoadError::Corrupt);
        }
        key_count += key_ids.len();
        let stored = scripts.remove(&id).unwrap_or_default();
        // A wrong range could be 2^31 indexes long, so its length comes before the derivation.
        if source.descriptor.position().range_end as usize != stored.len() {
            return Err(LoadError::Registry);
        }
        match source.own {
            Some(pool) => {
                // The row alone must not say which addresses a locked wallet hands out.
                let own = own(pool, keys, params).ok_or(LoadError::Registry)?;
                if (source.descriptor.text(), source.descriptor.xpubs()) != (&own.0, own.1) {
                    return Err(LoadError::Registry);
                }
                // The keystore has the accounts beside the seed. Err: the wallet is locked, and the
                // first unlock asks again.
                let find = keys.of_source(&source, KeyUse::KeyPoolTopUp);
                if source.descriptor.matches_keys(&find) == Ok(false) {
                    return Err(LoadError::Registry);
                }
                pools.push(pool);
            }
            None => {
                let descriptor = &mut source.descriptor;
                let known = stored.iter().all(|(index, (_, pubkeys))| {
                    split(pubkeys).is_some_and(|keys| descriptor.load_pubkeys(*index, &keys))
                });
                let find = keys.of_source(&source, KeyUse::KeyPoolTopUp);
                let matches = match source.descriptor.matches_keys(&find) {
                    Ok(matches) => matches,
                    // The first unlock asks again.
                    Err(_) => locked && !key_ids.is_empty(),
                };
                if !known || !matches {
                    return Err(LoadError::Registry);
                }
            }
        }
        let entries = derive(&source.descriptor).ok_or(LoadError::Registry)?;
        let same = entries.iter().all(|entry| {
            stored.get(&entry.index).is_some_and(|(scripts, pubkeys)| {
                scripts.iter().eq(entry.scripts.iter().collect::<BTreeSet<_>>())
                    && *pubkeys == entry.pubkeys.concat()
            })
        });
        if !same {
            return Err(LoadError::Registry);
        }
        registry.insert(source, &entries);
    }
    let complete = match keys.master() {
        Some(_) => pools.len() == POOLS.len() && POOLS.iter().all(|pool| pools.contains(pool)),
        None => pools.is_empty(),
    };
    if !complete || !scripts.is_empty() {
        return Err(LoadError::Registry);
    }
    let twice = |internal| registry.active().filter(|s| s.active == Some(internal)).count() > 1;
    if twice(false)
        || twice(true)
        || key_count != keys.imported_count()
        || (keys.is_watch_only() && key_count > 0)
    {
        return Err(LoadError::Corrupt);
    }
    Ok(registry)
}

/// Whether every descriptor gives the extended public keys and the scripts it has from the secret
/// keys too.
pub(crate) fn match_keys(registry: &Registry, keys: &Keystore) -> bool {
    registry.sources().all(|source| {
        let find = keys.of_source(source, KeyUse::KeyPoolTopUp);
        source.descriptor.matches_keys(&find) == Ok(true)
    })
}

/// Whether a master key that did not come from the keystore's own mnemonic, and no other one, has the
/// row of [`Keystore::write_secrets`], which can be read and has its seed or none.
pub(crate) fn check_secrets(conn: &Connection, keys: &Keystore) -> rusqlite::Result<bool> {
    let stored: bool =
        conn.query_row("SELECT EXISTS (SELECT 1 FROM sealed WHERE source = x'')", (), |r| {
            r.get(0)
        })?;
    let wanted = keys.master().is_some() && keys.own_secrets(KeyUse::KeyPoolTopUp).is_none();
    if !stored || !wanted {
        return Ok(stored == wanted);
    }
    let secrets = keys.stored_secrets(conn, KeyUse::KeyPoolTopUp)?;
    Ok(secrets.is_some_and(|secrets| {
        let seed = secrets.seed.as_bytes();
        seed.is_empty() || keys.is_from_seed(seed)
    }))
}

fn script_rows(conn: &Connection) -> Result<HashMap<SourceId, ScriptRows>, LoadError> {
    let mut scripts: HashMap<SourceId, ScriptRows> = HashMap::new();
    let mut statement = conn.prepare("SELECT script, source, idx, pubkeys FROM scripts")?;
    let mut rows = statement.query(())?;
    while let Some(row) = rows.next()? {
        let pubkeys: Vec<u8> = row.get(3)?;
        let index = scripts.entry(row.get(1)?).or_default().entry(row.get(2)?);
        let (scripts, known) = index.or_insert_with(|| (BTreeSet::new(), pubkeys.clone()));
        if *known != pubkeys {
            return Err(LoadError::Registry);
        }
        scripts.insert(row.get(0)?);
    }
    Ok(scripts)
}

/// Reads the secret keys that were imported with descriptors. Each must give its public key, that
/// of an encrypted wallet once it is unlocked.
// Core: wallet/walletdb.cpp:747-800
fn read_keys(conn: &Connection, keys: &mut Keystore) -> Result<(), LoadError> {
    let mut statement = conn
        .prepare("SELECT source, key_id, pubkey, secret, record FROM sealed WHERE source <> x''")?;
    let mut rows = statement.query(())?;
    while let Some(row) = rows.next()? {
        let column = |n| row.get_ref(n)?.as_blob_or_null().map_err(Error::from);
        let columns = (column(3)?, column(4)?);
        if !keys.insert_row(row.get(0)?, row.get(1)?, row.get(2)?, columns) {
            return Err(LoadError::Corrupt);
        }
    }
    Ok(())
}

/// The public keys in a `scripts` row.
fn split(mut pubkeys: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut keys = Vec::new();
    while let Some(first) = pubkeys.first() {
        let len = if matches!(first, 2 | 3) {
            33
        } else {
            65
        };
        let (key, rest) = pubkeys.split_at_checked(len)?;
        keys.push(key.to_vec());
        pubkeys = rest;
    }
    Some(keys)
}

fn source(row: &Row<'_>, params: &SpkParams) -> Result<Source, LoadError> {
    let position = Position {
        range_start: row.get(2)?,
        range_end: row.get(3)?,
        next_index: row.get(4)?,
        created: row.get(5)?,
    };
    let text: String = row.get(1)?;
    let xpubs: Vec<u8> = row.get(10)?;
    let descriptor = WalletDescriptor::load(&text, position, &xpubs, &params.io)
        .map_err(|_| LoadError::Corrupt)?;
    let own = match (row.get(8)?, row.get(9)?) {
        (None, None) => None,
        (Some(account), Some(chain)) => {
            let own = POOLS.into_iter().find(|pool| backing(*pool) == (account, chain));
            Some(own.ok_or(LoadError::Corrupt)?)
        }
        _ => return Err(LoadError::Corrupt),
    };
    let (is_active, active): (bool, Option<bool>) = (row.get(6)?, row.get(7)?);
    if *descriptor.id() != row.get::<_, SourceId>(0)? || is_active != active.is_some() {
        return Err(LoadError::Corrupt);
    }
    Ok(Source {
        descriptor,
        own,
        active,
    })
}

/// Every script of a descriptor.
fn derive(descriptor: &WalletDescriptor) -> Option<Vec<Entry>> {
    let end = descriptor.position().range_end;
    let step = end.div_ceil(THREADS).max(1);
    thread::scope(|scope| {
        let parts: Vec<_> = (0..end)
            .step_by(step as usize)
            .map(|start| scope.spawn(move || descriptor.entries(start..end.min(start + step))))
            .collect();
        let mut entries = Vec::with_capacity(end as usize);
        for part in parts {
            entries.append(&mut part.join().expect("deriving does not panic")?);
        }
        Some(entries)
    })
}

/// The string and the [`xpubs`](WalletDescriptor::xpubs) of one of the wallet's own descriptors,
/// from its master key and its account.
fn own(pool: Pool, keys: &Keystore, params: &SpkParams) -> Option<(String, Vec<u8>)> {
    let descriptor = WalletDescriptor::own(pool, keys.master()?, params.coin_type, 0, &params.io);
    let account = keys.account(pool)?;
    let (_, chain) = backing(pool);
    let mut cache = DescriptorCache::default();
    cache.set_parent(0, account.derive(chain)?);
    cache.set_last_hardened(0, account);
    Some((descriptor.text().to_owned(), cache.encode_xpubs()))
}
