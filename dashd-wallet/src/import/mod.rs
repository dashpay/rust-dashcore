//! What [`WalletLoader::import`](dashd_wallet_api::WalletLoader::import) writes: a whole wallet
//! from a plan. Everything is checked and made in memory first, so that writing it fails only when
//! the database does.

mod descriptors;

use std::collections::{BTreeMap, HashSet};
use std::hash::Hash;
use std::result::Result as StdResult;

use dash_consensus::primitives::{BlockHash, OutPoint};
use dash_params::ChainSetup;
use dashd_wallet_api::{
    AddressBookEntry, Birth, ExtTable, HdSecrets, ImportReport, RootImport, Script, SecretBytes,
    SeedImport, WalletChain, WalletError, WalletImport, WalletKind, flags,
};
use rusqlite::Connection;
use zeroize::Zeroizing;

use self::descriptors::PlannedDescriptors;
use crate::Result;
use crate::coins::locks::put_lock;
use crate::coins::mixing::{SALT, create_salt, put_salt};
use crate::encrypt::{PASSPHRASE_WITHOUT_KEYS, encryption_failed, keys_match};
use crate::external_signer::{SIGNER_WITH_KEYS, SIGNER_WITHOUT_DESCRIPTORS};
use crate::keys::{Kdf, Keystore, secrets_fit};
use crate::ledger::import::PlannedTxs;
use crate::spk::SpkParams;
use crate::spk::import::birth_time;
use crate::spk::legacy::import as legacy;
use crate::state::WalletState;
use crate::stored::{
    FEATURE_LATEST, FEATURE_WALLETCRYPT, Stored, kind_of, put_address, put_dest_data, put_ext,
    put_scan_owed,
};

/// The most scripts that the HD counters, or the descriptors, may name together: a load derives
/// them all.
pub(crate) const MAX_SCRIPTS: u64 = 10_000_000;

pub(crate) fn repeated(what: &str) -> String {
    format!("The plan has the same {what} twice")
}

enum Scripts {
    Descriptors(PlannedDescriptors),
    Legacy(Box<legacy::Planned>),
}

/// A wallet that is ready to be written.
pub(crate) struct Import {
    flags: u64,
    version: i32,
    locator: Vec<BlockHash>,
    scan_owed: Option<i64>,
    /// Unlocked, when they are encrypted.
    keys: Keystore,
    secrets: Option<HdSecrets>,
    scripts: Scripts,
    txs: PlannedTxs,
    address_book: Vec<AddressBookEntry>,
    dest_data: Vec<(Script, String, Vec<u8>)>,
    locked_coins: Vec<OutPoint>,
    salt: Option<[u8; 32]>,
    ext: ExtRows,
    warnings: Vec<String>,
}

impl Import {
    pub fn new(
        mut plan: WalletImport,
        params: &ChainSetup,
        spk: &SpkParams,
        chain: &dyn WalletChain,
        kdf: &Kdf,
    ) -> Result<Import> {
        let passphrase = plan.encrypt_with.take();
        let is_empty = passphrase.as_ref().is_some_and(|given| given.as_bytes().is_empty());
        let passphrase = passphrase.filter(|_| !is_empty);
        if passphrase.is_some() && plan.flags & flags::DISABLE_PRIVATE_KEYS != 0 {
            return Err(WalletError::Wallet(PASSPHRASE_WITHOUT_KEYS.into()));
        }
        let mut import = Self::planned(&mut plan, params, spk, chain)
            .map_err(|text| WalletError::Wallet(format!("Wallet import failed. {text}")))?;
        if is_empty {
            // Core: wallet/rpc/wallet.cpp:664
            let text = "Empty string given as passphrase, wallet will not be encrypted.";
            import.warnings.push(text.into());
        }
        // The keys never are in a file in clear.
        if let Some(passphrase) = passphrase {
            kdf.calibrate();
            let encrypted = import.keys.encrypted(&passphrase, kdf);
            import.keys = encrypted.ok_or_else(encryption_failed)?;
            import.version = import.version.max(FEATURE_WALLETCRYPT);
        }
        Ok(import)
    }

    fn planned(
        plan: &mut WalletImport,
        params: &ChainSetup,
        spk: &SpkParams,
        chain: &dyn WalletChain,
    ) -> StdResult<Import, String> {
        check_parts(plan)?;
        let keys = Keystore::empty(plan.flags & flags::DISABLE_PRIVATE_KEYS != 0, params);
        let (mut keys, secrets) = match &plan.seed {
            Some(seed) => with_root(&keys, seed).map(|(keys, secrets)| (keys, Some(secrets)))?,
            None => (keys, None),
        };
        // Core has 0 for a time that it does not know.
        let birth = |birth| match birth {
            Birth::Time(0) => 0,
            birth => birth_time(chain, birth),
        };
        let mut warnings = Vec::new();
        let scripts = match plan.kind {
            WalletKind::Descriptor => {
                let mut labels = plan.descriptors.iter().filter_map(|(d, _)| d.label.as_deref());
                if labels.any(|label| !label.is_empty()) {
                    warnings.push(
                        "The labels beside the descriptors are left out: a wallet has its labels in \
                         the address book"
                            .into(),
                    );
                }
                let planned = PlannedDescriptors::new(&plan.descriptors, &mut keys, spk, birth);
                Scripts::Descriptors(planned?)
            }
            WalletKind::Legacy => {
                let planned = legacy::plan(plan, &mut keys, spk, birth)?;
                if planned.other_accounts > 0 {
                    warnings.push(format!(
                        "{} keys of other HD accounts than the first are loose keys now",
                        planned.other_accounts
                    ));
                }
                if planned.twice > 0 {
                    warnings.push(format!(
                        "{} loose keys are HD keys of the wallet too",
                        planned.twice
                    ));
                }
                Scripts::Legacy(planned.into())
            }
        };
        let (salt, ext) = ext_rows(std::mem::take(&mut plan.ext))?;
        unique("address", plan.address_book.iter().map(|entry| &entry.script))?;
        unique("address record", plan.dest_data.iter().map(|(script, key, _)| (script, key)))?;
        unique("locked coin", plan.locked_coins.iter())?;
        // Else the load starts from the birth of the wallet's own keys, which can be later.
        let scan_owed = plan.birth_time.filter(|_| plan.best_block.is_empty());
        Ok(Import {
            flags: plan.flags,
            version: plan.version,
            locator: std::mem::take(&mut plan.best_block),
            scan_owed: scan_owed.map(|time| time.max(1)),
            keys,
            secrets,
            scripts,
            txs: PlannedTxs::new(std::mem::take(&mut plan.txs), plan.order_pos_next)?,
            address_book: std::mem::take(&mut plan.address_book),
            dest_data: std::mem::take(&mut plan.dest_data),
            locked_coins: std::mem::take(&mut plan.locked_coins),
            salt,
            ext,
            warnings,
        })
    }

    pub fn write(&self, conn: &Connection) -> rusqlite::Result<()> {
        Stored::create(conn, self.flags, self.version, &self.locator)?;
        if self.scan_owed.is_some() {
            put_scan_owed(conn, self.scan_owed)?;
        }
        match &self.salt {
            Some(salt) => put_salt(conn, salt)?,
            None => create_salt(conn)?,
        }
        self.keys.write(conn)?;
        if let Some(secrets) = &self.secrets {
            self.keys.write_secrets(conn, secrets)?;
        }
        match &self.scripts {
            Scripts::Descriptors(planned) => planned.write(conn, &self.keys)?,
            Scripts::Legacy(planned) => planned.legacy.put(conn, &self.keys, &planned.change)?,
        }
        self.txs.write(conn)?;
        self.address_book.iter().try_for_each(|entry| put_address(conn, entry))?;
        for (script, key, value) in &self.dest_data {
            put_dest_data(conn, script, key, Some(value))?;
        }
        self.locked_coins.iter().try_for_each(|outpoint| put_lock(conn, outpoint))?;
        self.ext.iter().try_for_each(|(table, key, value)| put_ext(conn, table, key, value))
    }

    /// Whether `state`, which was read from what [`write`](Self::write) wrote, opens with the
    /// secret keys. A load of an encrypted wallet cannot tell, and leaves it to the first unlock.
    pub fn opens(&self, state: &WalletState) -> Result<bool> {
        keys_match(state, &self.keys)
    }

    pub fn report(self, name: &str) -> ImportReport {
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut count = |what: &str, n: usize| {
            if n > 0 {
                *counts.entry(what.into()).or_default() += n as u64;
            }
        };
        match &self.scripts {
            Scripts::Descriptors(planned) => {
                count("descriptors", planned.len());
                count("descriptor keys", self.keys.imported_count());
            }
            Scripts::Legacy(planned) => {
                let public = planned.legacy.counts();
                count("hd keys", planned.hd_keys);
                count("loose keys", planned.loose_keys + planned.other_accounts);
                count("watched scripts", public.watched);
                count("other public keys", public.known);
                count("redeem scripts", public.redeem_scripts);
                count("pool keys", public.pool);
            }
        }
        count("transactions", self.txs.len());
        count("addresses", self.address_book.len());
        count("address records", self.dest_data.len());
        count("locked coins", self.locked_coins.len());
        self.ext.iter().for_each(|(table, ..)| count(table, 1));
        ImportReport {
            name: name.into(),
            counts,
            warnings: self.warnings,
        }
    }
}

/// Refuses a plan whose parts do not go together.
fn check_parts(plan: &WalletImport) -> StdResult<(), String> {
    let refused = |text: &str| Err(text.into());
    if kind_of(plan.flags) != plan.kind {
        return refused("The wallet's kind is not the one that its flags say");
    }
    if plan.flags & flags::EXTERNAL_SIGNER != 0 {
        if plan.flags & flags::DISABLE_PRIVATE_KEYS == 0 {
            return refused(SIGNER_WITH_KEYS);
        }
        if plan.kind != WalletKind::Descriptor {
            return refused(SIGNER_WITHOUT_DESCRIPTORS);
        }
    }
    if !(0..=FEATURE_LATEST).contains(&plan.version) {
        return Err(format!("There is no wallet version {}", plan.version));
    }
    if plan.kind == WalletKind::Legacy && !plan.descriptors.is_empty() {
        return refused("A legacy wallet has no descriptors");
    }
    let legacy_only = [
        plan.hd_counters.len(),
        plan.hd_key_times.len(),
        plan.key_pool.len(),
        plan.keys.len(),
        plan.watch.len(),
    ];
    if plan.kind == WalletKind::Descriptor && legacy_only != [0; 5] {
        return refused("A descriptor wallet has only descriptors");
    }
    if plan.flags & flags::DISABLE_PRIVATE_KEYS != 0
        && (plan.seed.is_some() || !plan.keys.is_empty())
    {
        return refused("Cannot import private keys to a wallet with private keys disabled");
    }
    Ok(())
}

/// The keystore with the master key of `seed`, and what is kept beside it.
fn with_root(keys: &Keystore, seed: &SeedImport) -> StdResult<(Keystore, HdSecrets), String> {
    let (keys, root) = match &seed.root {
        RootImport::Seed(seed) if seed.as_bytes().is_empty() => {
            return Err("The seed is empty".into());
        }
        RootImport::Seed(seed) => (keys.with_seed(seed.as_bytes()), Some(seed)),
        RootImport::MasterKey {
            secret,
            chain_code,
        } => (keys.with_master(secret, **chain_code), None),
    };
    let keys = keys.ok_or("The master key is not valid")?;
    let phrase = seed.phrase.as_ref();
    let copy = |secret: Option<&SecretBytes>| {
        SecretBytes::new(secret.map_or(&[][..], SecretBytes::as_bytes).to_vec())
    };
    let secrets = HdSecrets {
        seed: copy(root),
        mnemonic: copy(phrase.map(|phrase| &phrase.mnemonic)),
        passphrase: copy(phrase.map(|phrase| &phrase.passphrase)),
    };
    if !secrets_fit(&secrets) {
        return Err("The seed and its phrase are too long".into());
    }
    Ok((keys, secrets))
}

/// Rows with their tables' names.
type ExtRows = Vec<(&'static str, Vec<u8>, Vec<u8>)>;

/// The CoinJoin salt, and the other rows.
fn ext_rows(
    rows: Vec<(ExtTable, Vec<u8>, Vec<u8>)>,
) -> StdResult<(Option<[u8; 32]>, ExtRows), String> {
    unique("row of a table", rows.iter().map(|(table, key, _)| (table, key)))?;
    let (mut salt, mut ext) = (None, Vec::new());
    for (table, key, value) in rows {
        let name = table.known().map_err(|e| e.to_string())?;
        if name != SALT {
            ext.push((name, key, value));
            continue;
        }
        let value = Zeroizing::new(value);
        let bytes = value.as_slice().try_into().ok().filter(|_| key == SALT.as_bytes());
        salt = Some(bytes.ok_or("The CoinJoin salt is not one")?);
    }
    Ok((salt, ext))
}

fn unique<T: Eq + Hash>(what: &str, mut items: impl Iterator<Item = T>) -> StdResult<(), String> {
    let mut seen = HashSet::new();
    match items.all(|item| seen.insert(item)) {
        true => Ok(()),
        false => Err(repeated(what)),
    }
}
