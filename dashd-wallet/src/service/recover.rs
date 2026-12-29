//! What a wallet that does not load, or not unlock, still has: a plan of a new one.
//!
//! The plan is made of the secret keys that open. A key binds its own descriptor, whose id it is
//! sealed under, so no edit of the file puts another's descriptor or key into the plan of an
//! encrypted wallet. The rest of the public data has no such proof. Of it the plan takes
//! - how far the ranges reach, up to a limit;
//! - which imported descriptor gives out new addresses, only when there is no master key: else the
//!   wallet's own do;
//! - the kind of the wallet, the address book, and whether addresses are used only once.
//!
//! What is left out, changed or guessed has a line in [`Recovered::notes`].

use std::collections::HashSet;

use dash_signing::key_io::{Key, encode_secret, hash160};
use dashd_lockedpool::Secure;
use dashd_wallet_api::{
    AddressBookEntry, Birth, DescriptorImport, HdCounter, KeyId, KeyImport, KeyUse, Pool,
    RootImport, SecretBytes, WalletError, WalletImport, WalletKind, flags,
};
use rusqlite::{Connection, ToSql};

use super::{WalletService, verification_failed};
use crate::Result;
use crate::encrypt::unlock_error;
use crate::export::seed_of;
use crate::import::MAX_SCRIPTS;
use crate::keys::{DamagedKeys, DescriptorKey, Keystore, RecoveredKeys, hex, key_of};
use crate::spk::SpkParams;
use crate::spk::descriptor::{Position, WalletDescriptor};
use crate::spk::legacy::{account_path, p2pkh};
use crate::spk::registry::Source;
use crate::spk::rows::{POOLS, internal};
use crate::stored::{FEATURE_LATEST, meta, purpose_of, read_rows};

/// The furthest that a range is taken from the file: a load derives all of it.
const FURTHEST: i64 = 1_000_000;

struct Limits {
    /// A full pool.
    pool: i64,
    furthest: i64,
}

impl Limits {
    /// Those of a wallet with `ranged` ranges. All of them can be wrong, and together they must not
    /// be too many scripts for the import.
    fn new(ranged: usize, keypool: u32) -> Limits {
        let share = MAX_SCRIPTS as i64 / 2 / (ranged + POOLS.len()) as i64;
        Limits {
            pool: keypool.into(),
            furthest: share.min(FURTHEST),
        }
    }
}

/// Before the first block. A scan starts there.
const EARLIEST: i64 = 1;

/// How many addresses of each kind are looked for: the rows of some can be damaged too.
const ADDRESSES: u32 = 20;

/// What [`WalletService::recover`] found.
pub struct Recovered {
    /// For [`WalletLoader::import`](dashd_wallet_api::WalletLoader::import), under another name.
    /// It has no transactions: a scan of the chain finds them.
    pub plan: WalletImport,
    /// What is not in the plan, or not as it was, in words.
    pub notes: Vec<String>,
}

struct Stored {
    descriptor: WalletDescriptor,
    /// Its end and the next index.
    range: [i64; 2],
    active: Option<bool>,
}

impl WalletService {
    /// Reads the secret keys of the wallet `name`, which is not loaded, without the checks of a
    /// load and of an unlock. `passphrase` is always asked for, as the file can be wrong about it:
    /// it is empty for a wallet that is not encrypted. The new wallet gets the same one.
    ///
    /// No row of the file changes. It is opened as a load opens it, which finishes what an
    /// interrupted write or encryption left behind.
    pub fn recover(
        &self,
        name: &str,
        passphrase: &mut dyn FnMut() -> Result<SecretBytes>,
    ) -> Result<Recovered> {
        let failed = |e: &dyn std::fmt::Display| {
            WalletError::Wallet(format!("The wallet \"{name}\" cannot be recovered: {e}"))
        };
        let dir = self.base().map_err(|e| verification_failed(&e))?;
        let db = self.open_existing(&dir, name, false).map_err(|e| verification_failed(&e))?;
        self.storage.check_versions(&db).map_err(|e| failed(&e))?;
        let keys = DamagedKeys::read(&db.conn, &self.config.params).map_err(|e| failed(&e))?;
        let given = passphrase()?;
        keys.check_passphrase(&given).map_err(|e| failed(&e))?;
        let has_addresses = |keys: &Keystore| has_addresses(&db.conn, keys, &self.spk_params);
        let keys = keys.open(&given, &self.kdf, has_addresses).map_err(|e| {
            let text = "Error: The wallet passphrase entered was incorrect.";
            unlock_error(e, &given, text)
        })?;
        let mut recovered = plan(&db.conn, keys, &self.spk_params)?;
        let has_keys = recovered.plan.seed.is_some()
            || !(recovered.plan.keys.is_empty() && recovered.plan.descriptors.is_empty());
        if !has_keys {
            let notes = recovered.notes.iter().map(|line| format!("\n{line}")).collect::<String>();
            return Err(failed(&format!("it has no secret key that opens{notes}")));
        }
        recovered.plan.encrypt_with = Some(given).filter(|given| !given.as_bytes().is_empty());
        Ok(recovered)
    }
}

/// Whether the file has an own descriptor of the master key of `keys`, or one of the first addresses
/// that it gives.
fn has_addresses(conn: &Connection, keys: &Keystore, params: &SpkParams) -> bool {
    let is_there = |sql, param: &dyn ToSql| conn.query_row(sql, [param], |row| row.get(0));
    let descriptor = "SELECT EXISTS (SELECT 1 FROM descriptors WHERE descriptor = ?1)";
    let script = "SELECT EXISTS (SELECT 1 FROM scripts WHERE script = ?1)";
    let account = keys.derived_xpub(&account_path(params.coin_type), KeyUse::Export);
    let chains =
        account.iter().flat_map(|account| (0..2).filter_map(|chain| account.derive(chain)));
    let mut addresses = chains.flat_map(|chain| {
        let keys = (0..ADDRESSES).filter_map(move |index| chain.derive(index));
        keys.map(|key| p2pkh(&hash160(&key.pubkey.serialize())))
    });
    own(keys, params).iter().any(|(_, own)| is_there(descriptor, &own.text()).unwrap_or(false))
        || addresses.any(|address| is_there(script, &address).unwrap_or(false))
}

fn plan(conn: &Connection, found: RecoveredKeys, params: &SpkParams) -> Result<Recovered> {
    let RecoveredKeys {
        keys,
        strays,
        secrets,
        mut notes,
    } = found;
    let seed = seed_of(&keys, secrets)?;
    let stored = descriptors(conn, params, &mut notes);
    let ranged = stored.iter().filter(|one| one.descriptor.is_range()).count();
    let limits = Limits::new(ranged, params.keypool);
    let stored_flags = meta(conn, "flags").ok().map(u64::from_le_bytes);
    let wallet_flags = stored_flags.unwrap_or(0);
    let was_legacy = stored.is_empty() && wallet_flags & flags::DESCRIPTORS == 0;
    let has_seed = seed.as_ref().is_none_or(|seed| matches!(seed.root, RootImport::Seed(_)));
    let kind = match was_legacy && has_seed {
        true => WalletKind::Legacy,
        false => WalletKind::Descriptor,
    };
    if was_legacy && !has_seed {
        notes.push(
            "The seed is lost and its master key is not, which only a descriptor wallet can have: \
             the new wallet is one"
                .into(),
        );
    }
    if stored_flags
        .is_none_or(|stored_flags| stored_flags & flags::DESCRIPTORS == 0 && !stored.is_empty())
    {
        let name = match kind {
            WalletKind::Descriptor => "descriptor",
            WalletKind::Legacy => "legacy",
        };
        notes.push(format!(
            "The file does not say rightly of which kind the wallet was: the new one is a {name} \
             wallet. Its setting avoid_reuse can be lost too"
        ));
    }
    let mut plan = WalletImport {
        kind,
        flags: wallet_flags & flags::AVOID_REUSE
            | match kind {
                WalletKind::Descriptor => flags::DESCRIPTORS,
                WalletKind::Legacy => 0,
            },
        version: FEATURE_LATEST,
        birth_time: Some(EARLIEST),
        seed,
        hd_counters: Vec::new(),
        hd_key_times: Vec::new(),
        key_pool: Vec::new(),
        keys: Vec::new(),
        watch: Vec::new(),
        descriptors: Vec::new(),
        txs: Vec::new(),
        address_book: labels(conn, &mut notes),
        dest_data: Vec::new(),
        locked_coins: Vec::new(),
        ext: Vec::new(),
        order_pos_next: 0,
        best_block: Vec::new(),
        encrypt_with: None,
    };
    let mut placed = HashSet::new();
    let mut used = HashSet::new();
    if kind == WalletKind::Descriptor {
        let own = own(&keys, params);
        let is_own = |one: &Stored| own.iter().any(|(_, own)| own.id() == one.descriptor.id());
        let (stored, others): (Vec<_>, Vec<_>) = stored.into_iter().partition(is_own);
        // Nothing binds the mark of the one that gives out new addresses.
        let mut has_active = [!own.is_empty(); 2];
        for one in others {
            let (id, text) = (*one.descriptor.id(), one.descriptor.text().to_owned());
            match imported(one, &keys, params, &limits, &mut notes) {
                Ok((mut import, ids)) => {
                    let side = usize::from(import.internal);
                    if import.active && std::mem::replace(&mut has_active[side], true) {
                        import.active = false;
                        notes.push(format!(
                            "The descriptor {text} gave out new addresses, and no longer does"
                        ));
                    }
                    placed.insert(id);
                    used.extend(ids);
                    plan.descriptors.push((import, false));
                }
                Err(text) => notes.push(text),
            }
        }
        let counters = match was_legacy && !own.is_empty() {
            true => Some(counters(conn, &limits, &mut notes)),
            false => None,
        };
        for (pool, own) in own {
            let internal = internal(pool);
            let (end, next) = match (&counters, internal) {
                (Some(counters), Some(internal)) => {
                    [counters[usize::from(internal)] as i32; 2].into()
                }
                // A legacy wallet had none.
                (Some(_), None) => range([0; 2], &limits),
                (None, _) => {
                    let row = stored.iter().find(|one| one.descriptor.id() == own.id());
                    if row.is_none() {
                        notes.push(format!(
                            "The wallet's own descriptor {} was not in the file: it starts at its \
                             first address, which can have been given out before",
                            own.text()
                        ));
                    }
                    noted_range(
                        own.text(),
                        row.map_or([0; 2], |one| one.range),
                        &limits,
                        &mut notes,
                    )
                }
            };
            let import = DescriptorImport {
                descriptor: own.text().to_owned(),
                active: internal.is_some(),
                internal: internal.unwrap_or(false),
                range: Some((0, end)),
                next_index: Some(next),
                timestamp: Birth::Time(EARLIEST),
                label: None,
            };
            plan.descriptors.push((import, true));
        }
    } else if plan.seed.is_some() {
        let counters = counters(conn, &limits, &mut notes);
        plan.hd_counters = vec![counter(false, counters[0]), counter(true, counters[1])];
    }
    // The other keys, each once.
    let mut others = Vec::new();
    let mut left = strays;
    left.extend(keys.imported().filter_map(|(source, id, key)| match key {
        DescriptorKey::Plain(_) if placed.contains(source) && used.contains(id) => None,
        DescriptorKey::Plain(key) => Some((*id, key.clone())),
        DescriptorKey::Sealed {
            ..
        } => None,
    }));
    for (id, key) in left {
        notes.push(format!(
            "The secret key of the public key {} is in the new wallet without its descriptor",
            hex(&key.pubkey())
        ));
        if used.insert(id) {
            others.push(key);
        }
    }
    for pubkey in keys.loose_pubkeys() {
        let id = hash160(&pubkey);
        let key = keys.loose_key(&id, KeyUse::Export).ok().flatten();
        match key.and_then(|key| key_of(&key.secret()[..], &pubkey)) {
            Some(key) if used.insert(id) => others.push(key),
            Some(_) => {}
            None => {
                notes.push(format!("The secret key of the public key {} is lost", hex(&pubkey)))
            }
        }
    }
    left_out(conn, &mut notes);
    match kind {
        WalletKind::Legacy => {
            let loose = others.iter().map(|key| KeyImport {
                secret: Secure::from_slice(key.secret.bytes()),
                compressed: key.compressed,
                origin: None,
                birth: Birth::Time(EARLIEST),
            });
            plan.keys = loose.collect();
        }
        WalletKind::Descriptor => {
            plan.descriptors.extend(others.iter().map(|key| (combo(key, params), false)));
        }
    }
    Ok(Recovered {
        plan,
        notes,
    })
}

/// The descriptors of the file, each once.
fn descriptors(conn: &Connection, params: &SpkParams, notes: &mut Vec<String>) -> Vec<Stored> {
    let sql = "SELECT id, descriptor, range_end, next_index, active, internal FROM descriptors
               ORDER BY id";
    let all = read_rows(conn, sql, notes, |row| {
        let (id, text): (Vec<u8>, String) = (row.get(0)?, row.get(1)?);
        let range = [row.get(2)?, row.get(3)?];
        let (is_active, internal): (bool, Option<bool>) = (row.get(4)?, row.get(5)?);
        let descriptor = WalletDescriptor::device(&text, EARLIEST, &params.io);
        let stored = descriptor.map(|descriptor| Stored {
            descriptor,
            range,
            active: is_active.then_some(internal.unwrap_or(false)),
        });
        Ok(stored.map_err(|_| format!("The descriptor {} cannot be read", hex(&id))))
    });
    let mut stored: Vec<Stored> = Vec::new();
    let mut seen = HashSet::new();
    for one in all {
        match one {
            Ok(one) if seen.insert(*one.descriptor.id()) => stored.push(one),
            Ok(one) => {
                notes.push(format!("The descriptor {} is there twice", one.descriptor.text()));
            }
            Err(text) => notes.push(text),
        }
    }
    stored
}

/// An imported descriptor, with the ids of its keys, or why it is left out.
fn imported(
    stored: Stored,
    keys: &Keystore,
    params: &SpkParams,
    limits: &Limits,
    notes: &mut Vec<String>,
) -> std::result::Result<(DescriptorImport, Vec<KeyId>), String> {
    let Stored {
        descriptor,
        range,
        active,
    } = stored;
    if keys.imported_ids(descriptor.id()).next().is_none() {
        return Err(format!(
            "The descriptor {} is left out: the wallet has no secret key of it that opens",
            descriptor.text()
        ));
    }
    let range = descriptor.is_range().then(|| noted_range(descriptor.text(), range, limits, notes));
    let source = Source {
        descriptor,
        own: None,
        active: None,
    };
    let find = keys.of_source(&source, KeyUse::Export);
    let descriptor = &source.descriptor;
    let import = DescriptorImport {
        descriptor: std::mem::take(&mut *descriptor.with_known_secrets(&find, &params.io)),
        active: active.is_some() && range.is_some() && descriptor.has_output_type(),
        internal: active.unwrap_or(false),
        range: range.map(|(end, _)| (0, end)),
        next_index: range.map(|(_, next)| next),
        timestamp: Birth::Time(EARLIEST),
        label: None,
    };
    let mut read = WalletDescriptor::import(&import, EARLIEST, &params.io)
        .map_err(|_| format!("The descriptor {} is not valid", descriptor.text()))?;
    // One that cannot be derived would fail the import of the others.
    let first = Position {
        range_start: 0,
        range_end: 1,
        next_index: 0,
        created: EARLIEST,
    };
    if read.descriptor.take_import(descriptor.id(), first, 1, &find).is_err() {
        return Err(format!(
            "The descriptor {} is left out: it has no scripts without the secret key that does not \
             open",
            descriptor.text()
        ));
    }
    Ok((import, read.keys.into_keys().collect()))
}

/// The descriptors that the wallet made for itself.
fn own(keys: &Keystore, params: &SpkParams) -> Vec<(Pool, WalletDescriptor)> {
    let Some(master) = keys.master() else {
        return Vec::new();
    };
    let own = |pool| WalletDescriptor::own(pool, master, params.coin_type, EARLIEST, &params.io);
    POOLS.into_iter().map(|pool| (pool, own(pool))).collect()
}

/// The end of a range from 0 on that has at least a full pool, and the next index in it.
fn range([end, next]: [i64; 2], limits: &Limits) -> (i32, i32) {
    let next = next.clamp(0, limits.furthest);
    let end = end.clamp(next, limits.furthest).max(limits.pool);
    (end as i32, next as i32)
}

/// The same, with a line when it is not what the file has.
fn noted_range(
    text: &str,
    stored: [i64; 2],
    limits: &Limits,
    notes: &mut Vec<String>,
) -> (i32, i32) {
    let (end, next) = range(stored, limits);
    if i64::from(next) != stored[1] || i64::from(end) < stored[0] {
        notes.push(format!(
            "The descriptor {text} had {} scripts and was at address {}, which cannot be: it has \
             {end} and is at {next}",
            stored[0], stored[1]
        ));
    }
    (end, next)
}

/// How many keys a legacy wallet had made, of each kind.
fn counters(conn: &Connection, limits: &Limits, notes: &mut Vec<String>) -> [u32; 2] {
    let sql = "SELECT external_next, internal_next FROM hd_accounts WHERE account = 0";
    let stored: Vec<[i64; 2]> = read_rows(conn, sql, notes, |row| Ok([row.get(0)?, row.get(1)?]));
    let Some(stored) = stored.first() else {
        notes.push(
            "How many addresses the wallet had is lost: it starts at its first one, which can have \
             been given out before"
                .into(),
        );
        return [limits.pool as u32; 2];
    };
    let taken = stored.map(|next| next.clamp(0, limits.furthest));
    if taken != *stored {
        notes.push(format!(
            "The wallet had made {stored:?} addresses of its two kinds, which cannot be: it has \
             {taken:?}"
        ));
    }
    taken.map(|next| next.max(limits.pool) as u32)
}

fn counter(internal: bool, next_index: u32) -> HdCounter {
    HdCounter {
        account: 0,
        internal,
        next_index,
    }
}

/// A key without a descriptor of its own, in a wallet that has only descriptors.
fn combo(key: &Key, params: &SpkParams) -> DescriptorImport {
    let secret = encode_secret(key, &params.io);
    // One that grows leaves copies behind.
    let mut descriptor = String::with_capacity(secret.len() + 7);
    descriptor.push_str("combo(");
    descriptor.push_str(&secret);
    descriptor.push(')');
    DescriptorImport {
        descriptor,
        active: false,
        internal: false,
        range: None,
        next_index: None,
        timestamp: Birth::Time(EARLIEST),
        label: None,
    }
}

fn labels(conn: &Connection, notes: &mut Vec<String>) -> Vec<AddressBookEntry> {
    let sql = "SELECT script, label, purpose FROM address_book";
    let mut entries = read_rows(conn, sql, notes, |row| {
        let purpose: Option<i64> = row.get(2)?;
        Ok(AddressBookEntry {
            script: row.get(0)?,
            label: row.get(1)?,
            purpose: purpose.and_then(|purpose| purpose_of(purpose).ok()),
        })
    });
    let mut seen = HashSet::new();
    entries.retain(|entry| {
        let is_new = seen.insert(entry.script.clone());
        if !is_new {
            notes.push(format!("The address book has the script {} twice", hex(&entry.script)));
        }
        is_new
    });
    if !entries.is_empty() {
        notes.push(
            "The address book is as the file has it, and nothing proves it: check an address \
             before you send to it or give it out"
                .into(),
        );
    }
    entries
}

/// Names what a legacy wallet knew without a secret key.
fn left_out(conn: &Connection, notes: &mut Vec<String>) {
    for (what, sql) in [
        ("redeem script", "SELECT script FROM redeem_scripts"),
        ("watched script", "SELECT script FROM watched"),
    ] {
        let scripts: Vec<Vec<u8>> = read_rows(conn, sql, notes, |row| row.get(0));
        notes.extend(scripts.iter().map(|script| {
            format!("The {what} {} is left out: nothing shows that the wallet had it", hex(script))
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_ranges_are_not_too_many_scripts() {
        for ranged in [0, 1, 7, 100, 4000] {
            let limits = Limits::new(ranged, 1000);
            for wrong in [i64::MAX, i64::MIN] {
                let (end, next) = range([wrong, wrong], &limits);
                assert!((0..=end).contains(&next) && end >= 1000);
                assert!(end as u64 * (ranged + POOLS.len()) as u64 <= MAX_SCRIPTS / 2 + 1000);
            }
            assert_eq!(range([1200, 200], &limits), (1200, 200));
        }
    }
}
