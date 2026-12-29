use std::collections::BTreeSet;

use dashd_wallet_api::{Birth, DescriptorImport, KeyId, KeyUse, Pool};
use rusqlite::Connection;

use super::{MAX_SCRIPTS, repeated};
use crate::keys::Keystore;
use crate::spk::SpkParams;
use crate::spk::descriptor::{Change, Import, WalletDescriptor};
use crate::spk::import::refused;
use crate::spk::rows::{self, POOLS};

struct Planned {
    descriptor: WalletDescriptor,
    own: Option<Pool>,
    /// For an active descriptor, whether it gives change addresses.
    active: Option<bool>,
    change: Change,
}

/// The descriptors of a wallet, with their scripts.
pub(super) struct PlannedDescriptors(Vec<Planned>);

impl PlannedDescriptors {
    /// Gives `keys` the secret keys of `plan`.
    pub fn new(
        plan: &[(DescriptorImport, bool)],
        keys: &mut Keystore,
        params: &SpkParams,
        birth: impl Fn(Birth) -> i64,
    ) -> Result<PlannedDescriptors, String> {
        let ends = plan.iter().map(|(import, _)| import.range.map_or(1, |(_, end)| end.max(0)));
        if ends.map(|end| u64::from(end.unsigned_abs())).sum::<u64>() > MAX_SCRIPTS {
            return Err("The descriptors have too many scripts".into());
        }
        let mut all: Vec<Planned> = Vec::with_capacity(plan.len());
        let mut ids = BTreeSet::new();
        for (import, is_own) in plan {
            let planned = Planned::new(import, *is_own, keys, params, birth(import.timestamp))?;
            if !ids.insert(*planned.descriptor.id()) {
                return Err(repeated("descriptor"));
            }
            if planned.active.is_some() && all.iter().any(|one| one.active == planned.active) {
                return Err("Two descriptors are the active one for the same addresses".into());
            }
            all.push(planned);
        }
        let own: Vec<_> = all.iter().filter_map(|one| one.own).collect();
        let complete = match keys.master() {
            Some(_) => POOLS.iter().all(|pool| own.contains(pool)),
            None => own.is_empty(),
        };
        if !complete {
            return Err("The wallet's own three descriptors go with its master key".into());
        }
        Ok(PlannedDescriptors(all))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// `keys` are those of the wallet, sealed when it is encrypted.
    pub fn write(&self, conn: &Connection, keys: &Keystore) -> rusqlite::Result<()> {
        for one in &self.0 {
            match one.own {
                Some(pool) => rows::put_own(conn, &one.descriptor, pool)?,
                None => rows::put_imported(conn, &one.descriptor)?,
            }
            let id = one.descriptor.id();
            rows::put_change(conn, id, &one.change)?;
            rows::put_active(conn, id, one.active)?;
            let mut written = Vec::new();
            for (key_id, key) in keys.imported_of(id) {
                rows::put_key(conn, id, written.iter().copied(), (key_id, key))?;
                written.push(key_id);
            }
        }
        Ok(())
    }
}

impl Planned {
    fn new(
        import: &DescriptorImport,
        is_own: bool,
        keys: &mut Keystore,
        params: &SpkParams,
        created: i64,
    ) -> Result<Planned, String> {
        let not_taken = |e| refused(e).to_string();
        let Import {
            mut descriptor,
            position,
            keys: secrets,
        } = WalletDescriptor::import(import, created, &params.io).map_err(not_taken)?;
        if keys.is_watch_only() && !secrets.is_empty() {
            return Err("Cannot import private keys to a wallet with private keys disabled".into());
        }
        let mut own = None;
        if is_own {
            let master = keys.master().ok_or("An own descriptor needs the wallet's master key")?;
            let text = plain(descriptor.text());
            let found = POOLS.into_iter().find_map(|pool| {
                let own =
                    WalletDescriptor::own(pool, master, params.coin_type, created, &params.io);
                (plain(own.text()) == text).then_some((pool, own))
            });
            let (pool, found) =
                found.ok_or("An own descriptor is not one that the master key gives")?;
            (own, descriptor) = (Some(pool), found.starting_at(position));
        }
        // Core: wallet/rpc/backup.cpp:1731, :1746
        if import.active && !descriptor.is_range() {
            return Err("Active descriptors must be ranged".into());
        }
        if import.active && !descriptor.has_output_type() {
            return Err("Combo descriptors cannot be set to active".into());
        }
        let id = *descriptor.id();
        // As at Core's load, which tops up the active ones only.
        let size = match import.active {
            true => params.keypool,
            false => 1,
        };
        let find = |key: &KeyId| match own {
            Some(_) => keys.master_key(key, KeyUse::General),
            None => secrets.get(key).cloned(),
        };
        let change = descriptor.take_import(&id, position, size, &find).map_err(not_taken)?;
        if own.is_none() {
            for (key_id, key) in secrets {
                let key = keys.seal(&id, key).map_err(|e| e.to_string())?;
                keys.insert(id, key_id, key);
            }
        }
        Ok(Planned {
            descriptor,
            own,
            active: import.active.then_some(import.internal),
            change,
        })
    }
}

/// A descriptor's string without its checksum, and with one sign for a hardened step.
fn plain(text: &str) -> String {
    text.split('#').next().unwrap_or_default().replace('\'', "h")
}
