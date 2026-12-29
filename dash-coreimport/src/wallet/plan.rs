//! What a Core wallet becomes in the node's own: a [`WalletImport`], built from a wallet file
//! ([`from_wallet`]) or from `dumpwallet`'s text ([`from_dump`]), for
//! [`WalletLoader::import`](dashd_wallet_api::WalletLoader::import) to write.
//!
//! - An HD wallet's keys come from its seed again. Every public key the file has is compared with
//!   the one derived; one that differs is kept as watch-only.
//! - A phrase goes along only when it makes the seed, and nothing is ever derived from it.
//! - A public key in [`WatchImport::PubKey`] is known to the wallet, for solving, but not watched:
//!   what a legacy wallet watches is its list of scripts, each a [`WatchImport::Script`].
//!
//! Whatever does not carry over is a [`Note`], with what the load's [`Report`](super::Report) has.
//! The notes go into the import's `imp_report` table too.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use bitcoin_hashes::sha256;
use dash_params::{AddrSetup, ChainSetup};
use dash_primitives::{BlockHash, OutPoint, TxHash};
use dashd_lockedpool::Secure;
use dashd_wallet_api::{
    AddressBookEntry, AddressPurpose, Birth, DescriptorImport, ExtTable, HdCounter, KeyImport,
    KeyOrigin, PhraseImport, PoolImport, RootImport, Script, SecretBytes as ApiSecret, SeedImport,
    StoredTxState, TxImport, WalletImport, WalletKind, WatchImport,
};
use zeroize::Zeroizing;

use super::MAX_NOTES;
use super::crypter::{
    ExtKey, HARDENED, KeyBytes, SecretBytes, hash160, hash256, is_point, mnemonic_to_seed,
};
use super::dump::{KeyRole, WalletDump, decode_check, unhex};
use super::load::{
    AddressEntry, CoreWallet, Descriptor, DescriptorKey, FEATURE_LATEST, MAX_REDEEM_SCRIPT, Reason,
    SCRIPT_TOO_LONG, Unmapped, flags,
};
use super::record::{ChainCounters, DescriptorRecord, KeyMeta, PubKey, TxState, WalletTx};
use crate::coin::write_compact_size;
use crate::{Hash256, hash_to_hex};

/// The version of a wallet without a `minversion` record.
// Core: walletutil.h FEATURE_BASE
const FEATURE_BASE: i32 = 10_500;

/// How many keys the HD counters may promise beyond those the wallet has. Core stores each key it
/// derives, so a sound wallet lacks none.
pub(super) const MAX_MISSING_KEYS: u64 = 1_000_000;

/// The most scripts all descriptors may name together. Core derives them all at every load.
const MAX_DESCRIPTOR_RANGE: i64 = 10_000_000;

/// The places a key pool can have.
const POOL_INDEXES: std::ops::Range<i64> = 0..1 << 62;

/// A wallet ready to be written.
pub struct Plan {
    pub import: WalletImport,
    pub notes: Vec<Note>,
}

/// Something of the wallet that is changed or left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// What it is about: a kind, and an address, public key or hash. Never a secret or a label.
    pub item: String,
    pub text: Cow<'static, str>,
}

impl std::fmt::Display for Note {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.item, self.text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    #[error("the wallet is locked")]
    Locked,
    #[error("the wallet is of another network")]
    OtherNetwork,
    #[error("the wallet counts {0} HD keys, far more than it has")]
    TooManyKeys(u64),
    #[error("the wallet's descriptors name more scripts than any real one's")]
    TooManyScripts,
    #[error("a legacy wallet with descriptors")]
    MixedKinds,
    #[error("the wallet is one without secret keys, and has some")]
    NoSecrets,
    #[error("descriptor {id}: {reason}")]
    Descriptor {
        id: String,
        reason: &'static str,
    },
}

/// Plans the import of an unlocked wallet. `encrypt_with` is the new wallet's passphrase; without
/// one it is written unencrypted, whatever the old one was.
///
/// Only SQLite wallets name their network. Any other is taken to be of `chain` unless its extended
/// keys, or all of its addresses or HD keys, are not. The test networks look the same.
pub fn from_wallet(
    wallet: CoreWallet,
    chain: &ChainSetup,
    encrypt_with: Option<ApiSecret>,
) -> Result<Plan, PlanError> {
    if !wallet.is_unlocked() {
        return Err(PlanError::Locked);
    }
    if wallet.network_magic.is_some_and(|magic| magic != chain.message_start) {
        return Err(PlanError::OtherNetwork);
    }
    let kind = if wallet.is_descriptor_wallet() {
        WalletKind::Descriptor
    } else {
        WalletKind::Legacy
    };
    if kind == WalletKind::Legacy && !wallet.descriptors.is_empty() {
        return Err(PlanError::MixedKinds);
    }
    let secrets = wallet.legacy.hd_chain.is_some()
        || !wallet.legacy.keys.is_empty()
        || wallet.descriptors.values().any(|descriptor| !descriptor.keys.is_empty());
    if secrets && wallet.flags & flags::DISABLE_PRIVATE_KEYS != 0 {
        return Err(PlanError::NoSecrets);
    }
    let mut plan = Planner::new(chain, kind, encrypt_with);
    for unmapped in &wallet.report.unmapped {
        let item = format!("record {} ({})", unmapped.position, unmapped.kind);
        plan.note(item, unmapped.reason.to_string());
    }
    if wallet.is_encrypted() && plan.import.encrypt_with.is_none() {
        plan.note("the wallet".to_owned(), "it was encrypted, and the new one is not");
    }
    // Only a scan from the birth time brings such a transaction back. Core rescans too.
    let lost_tx = |record: &Unmapped| {
        record.kind == "tx" && !matches!(record.reason, Reason::TrailingBytes(_))
    };
    let rescan = wallet.report.unmapped.iter().any(lost_tx);
    plan.wallet(wallet)?;
    if rescan {
        plan.import.best_block.clear();
    }
    Ok(plan.finish())
}

/// Plans the import of a dump: a legacy wallet with its keys, scripts and labels. A dump has no
/// transactions, so the import has no best block either, and the first load scans from the birth
/// time.
pub fn from_dump(
    dump: WalletDump,
    chain: &ChainSetup,
    encrypt_with: Option<ApiSecret>,
) -> Result<Plan, PlanError> {
    let addr = &chain.addr_params;
    if dump.network.is_some_and(|network| network.wif_prefix() != addr.secret_key) {
        return Err(PlanError::OtherNetwork);
    }
    let mut plan = Planner::new(chain, WalletKind::Legacy, encrypt_with);
    plan.import.version = FEATURE_LATEST;
    if !dump.complete {
        plan.note("the end".to_owned(), "it is not there: the file may be cut off, and miss keys");
    }
    for skipped in &dump.skipped {
        plan.note(format!("line {}", skipped.line), skipped.reason);
    }
    plan.more_notes += dump.more_skipped;
    let mut hd = None;
    if let Some(section) = dump.hd {
        let phrase = section.phrase_matches();
        plan.seed(&section.seed, phrase, &section.mnemonic, &section.mnemonic_passphrase);
        for (account, counters) in (0u32..).zip(&section.accounts) {
            match counters {
                Some(counters) => plan.account(account, *counters),
                None => plan.note(format!("HD account {account}"), "missing in the dump"),
            }
        }
        hd = HdKeys::new(&section.seed, addr.bip44_idx);
    }

    // Keys made ahead of use, by chain and index; the loose ones have only their place in the file.
    let mut pool = BTreeMap::new();
    let mut used = BTreeSet::new();
    for (place, entry) in dump.keys.into_iter().enumerate() {
        let pubkey = entry.key.public_key(entry.compressed);
        plan.born(entry.created);
        // The path says that the key is the HD chain's, and is checked. `importwallet` does not
        // read it, and has every key as a loose one. The chain makes compressed keys only.
        let position = entry.path.as_deref().and_then(|path| hd_position(path, addr.bip44_idx));
        let position = position.filter(|&(account, internal, index)| {
            hd.as_mut().and_then(|hd| hd.key(account, internal, index)).as_ref() == Some(&entry.key)
        });
        if let Some((account, internal, index)) = position {
            plan.raise_counter(account, internal, index);
        }
        let derived = position.filter(|_| entry.compressed);
        if derived.is_some() {
            plan.import.hd_key_times.push((pubkey.clone(), entry.created));
        } else {
            if entry.path.is_some() {
                plan.note(
                    key_item(&pubkey),
                    "not the key its path gives; it is kept as a loose one",
                );
            }
            plan.key(&entry.key, entry.compressed, None, birth(entry.created));
        }
        let script = p2pkh(&hash160(&pubkey));
        match entry.role {
            KeyRole::Labelled(label) => {
                used.insert(pubkey.clone());
                let label = plan.text(label, || key_item(&pubkey));
                plan.import.address_book.push(AddressBookEntry {
                    script,
                    label: Some(label),
                    // As importwallet sets it.
                    purpose: Some(AddressPurpose::Receive),
                });
            }
            KeyRole::Reserve => {
                let internal = derived.is_some_and(|(_, internal, _)| internal);
                let place = derived
                    .map_or((0, place), |(account, _, index)| (account as usize, index as usize));
                pool.insert((internal, derived.is_some(), place), (entry.created, pubkey));
            }
            KeyRole::Change => {
                used.insert(pubkey);
            }
        }
    }
    let pool = (1..).zip(pool).map(|(index, ((internal, ..), (created, pubkey)))| PoolImport {
        index,
        internal,
        created,
        pubkey,
    });
    plan.pool(pool, |key| !used.contains(&key.pubkey));
    for script in dump.scripts {
        if script.script.len() > MAX_REDEEM_SCRIPT {
            plan.note(format!("line {}", script.line), SCRIPT_TOO_LONG);
            continue;
        }
        if script.created > 0 {
            plan.born(script.created);
        }
        plan.import.watch.push(WatchImport::RedeemScript {
            script: script.script,
            birth: birth(script.created),
        });
    }
    plan.check_counters()?;
    Ok(plan.finish())
}

pub(super) struct Planner<'a> {
    addr: &'a AddrSetup,
    pub(super) import: WalletImport,
    /// By account and whether it is for change; `hd_counters` in the end.
    counters: BTreeMap<(u32, bool), u32>,
    /// The counters that were behind.
    raised: BTreeSet<(u32, bool)>,
    notes: Vec<Note>,
    /// Those past [`MAX_NOTES`].
    more_notes: usize,
}

impl<'a> Planner<'a> {
    pub(super) fn new(
        chain: &'a ChainSetup,
        kind: WalletKind,
        encrypt_with: Option<ApiSecret>,
    ) -> Self {
        Self {
            addr: &chain.addr_params,
            import: WalletImport {
                encrypt_with,
                ..empty_import(kind)
            },
            counters: BTreeMap::new(),
            raised: BTreeSet::new(),
            notes: Vec::new(),
            more_notes: 0,
        }
    }

    /// All of a wallet's content.
    fn wallet(&mut self, wallet: CoreWallet) -> Result<(), PlanError> {
        self.import.flags = wallet.flags;
        self.import.version = wallet.min_version.unwrap_or(FEATURE_BASE);
        self.import.order_pos_next = wallet.next_order.unwrap_or(0);
        self.import.best_block = wallet.best_block.into_iter().map(BlockHash::from).collect();
        self.import.locked_coins = wallet
            .locked_coins
            .iter()
            .map(|coin| OutPoint::new(TxHash::from(coin.txid), coin.vout))
            .collect();
        self.descriptors(wallet.descriptors, wallet.active_external, wallet.active_internal)?;
        self.legacy(wallet.legacy)?;
        self.address_book(wallet.address_book)?;
        for tx in wallet.txs.into_values() {
            self.tx(tx);
        }

        let ext = &mut self.import.ext;
        // Under the names of Core's records, and as it serializes them.
        if let Some(salt) = &wallet.coinjoin.salt {
            ext.push((ExtTable("cj_salt"), b"cj_salt".to_vec(), salt.expose().to_vec()));
        }
        if !wallet.coinjoin.pending.is_empty() {
            let value = pending_observations(&wallet.coinjoin.pending);
            ext.push((ExtTable("cj_pending_obs"), b"cj_pending_obs".to_vec(), value));
        }
        let objects = wallet.governance_objects.into_iter();
        ext.extend(objects.map(|(hash, object)| (ExtTable("gov_objects"), hash.to_vec(), object)));
        let data = wallet.platform_data.into_iter();
        ext.extend(data.map(|(key, value)| (ExtTable("platform_data"), key, value)));
        Ok(())
    }

    fn note(&mut self, item: String, text: impl Into<Cow<'static, str>>) {
        if self.notes.len() == MAX_NOTES {
            self.more_notes += 1;
            return;
        }
        self.notes.push(Note {
            item,
            text: text.into(),
        });
    }

    pub(super) fn finish(mut self) -> Plan {
        for (account, internal) in std::mem::take(&mut self.raised) {
            self.note(
                format!("HD chain {account}/{}", u32::from(internal)),
                "its counter was behind its keys, and is raised",
            );
        }
        if self.more_notes > 0 {
            self.notes.push(Note {
                item: "this list".to_owned(),
                text: format!("{} more are left out", self.more_notes).into(),
            });
        }
        let import = &self.import;
        let empty = import.seed.is_none()
            && import.keys.is_empty()
            && import.watch.is_empty()
            && import.descriptors.is_empty();
        if !empty && import.birth_time.is_none() {
            self.born(0);
        }
        let rows = (0u32..).zip(&self.notes).map(|(n, note)| {
            (ExtTable("imp_report"), n.to_be_bytes().to_vec(), note.to_string().into_bytes())
        });
        self.import.ext.extend(rows);
        let counters = self.counters.into_iter();
        let counters = counters.map(|((account, internal), next_index)| HdCounter {
            account,
            internal,
            next_index,
        });
        self.import.hd_counters = counters.collect();
        Plan {
            import: self.import,
            notes: self.notes,
        }
    }

    /// Text, which Core keeps as whatever bytes it was given.
    fn text(&mut self, bytes: Vec<u8>, item: impl FnOnce() -> String) -> String {
        String::from_utf8(bytes).unwrap_or_else(|error| {
            self.note(item(), "a text is not UTF-8; what does not read is replaced");
            String::from_utf8_lossy(error.as_bytes()).into_owned()
        })
    }

    /// Core's `UpdateTimeFirstKey`: 0 and 1 mean the beginning of time.
    // Core: wallet/scriptpubkeyman.cpp:849
    pub(super) fn born(&mut self, time: i64) {
        let time = time.max(1);
        self.import.birth_time = Some(self.import.birth_time.map_or(time, |t| t.min(time)));
    }

    fn key(&mut self, key: &KeyBytes, compressed: bool, origin: Option<KeyOrigin>, birth: Birth) {
        self.import.keys.push(KeyImport {
            secret: Secure::from_slice(key.expose()),
            compressed,
            origin,
            birth,
        });
    }

    // ---- HD --------------------------------------------------------------------------------

    fn seed(
        &mut self,
        seed: &SecretBytes,
        phrase_matches: Option<bool>,
        mnemonic: &SecretBytes,
        passphrase: &SecretBytes,
    ) {
        self.import.seed = Some(SeedImport {
            root: RootImport::Seed(api_secret(seed)),
            phrase: None,
        });
        self.phrase(phrase_matches, mnemonic, passphrase);
    }

    /// Puts the phrase beside the seed, if it is the seed's.
    fn phrase(&mut self, matches: Option<bool>, mnemonic: &SecretBytes, passphrase: &SecretBytes) {
        match (matches, &mut self.import.seed) {
            (Some(true), Some(seed)) => {
                seed.phrase = Some(PhraseImport {
                    mnemonic: api_secret(mnemonic),
                    passphrase: api_secret(passphrase),
                });
            }
            (Some(false), _) => self.note(
                "the recovery phrase".to_owned(),
                "it does not make the wallet's seed, and is left out; back up the wallet itself",
            ),
            _ => {}
        }
    }

    fn account(&mut self, account: u32, counters: ChainCounters) {
        self.counters.insert((account, false), counters.external);
        self.counters.insert((account, true), counters.internal);
    }

    /// The import derives the keys below each counter, so a key the wallet has must be among them.
    fn raise_counter(&mut self, account: u32, internal: bool, index: u32) {
        self.counters.entry((account, !internal)).or_default();
        let counter = self.counters.entry((account, internal)).or_default();
        if *counter <= index {
            *counter = index + 1;
            self.raised.insert((account, internal));
        }
    }

    fn check_counters(&self) -> Result<(), PlanError> {
        let keys = self.counters.values().map(|&n| u64::from(n)).sum();
        if keys > self.import.hd_key_times.len() as u64 + MAX_MISSING_KEYS {
            return Err(PlanError::TooManyKeys(keys));
        }
        Ok(())
    }

    /// The keys made ahead of use, in their order. The new wallet hands them out, so each must be
    /// `usable`, and is there once.
    fn pool(
        &mut self,
        entries: impl Iterator<Item = PoolImport>,
        usable: impl Fn(&PoolImport) -> bool,
    ) {
        let mut seen = BTreeSet::new();
        for entry in entries {
            if !usable(&entry) || !POOL_INDEXES.contains(&entry.index) {
                self.note(
                    key_item(&entry.pubkey),
                    "not one to hand out, or out of its place; it leaves the key pool",
                );
            } else if !seen.insert(entry.pubkey.clone()) {
                self.note(key_item(&entry.pubkey), "twice in the key pool; the first one stays");
            } else {
                self.import.key_pool.push(entry);
            }
        }
    }

    // ---- legacy wallets --------------------------------------------------------------------

    fn legacy(&mut self, legacy: super::LegacyKeys) -> Result<(), PlanError> {
        let time = |meta: Option<&KeyMeta>| meta.map_or(0, |meta| meta.created);
        // Core trusts the times only when each key and watched script has one.
        // Core: wallet/walletdb.cpp:1048
        let count = legacy.keys.len() + legacy.hd_pubkeys.len() + legacy.watch_scripts.len();
        if count != legacy.key_meta.len() + legacy.script_meta.len() {
            self.born(0);
        }
        let mut hd = None;
        if let Some(chain) = &legacy.hd_chain {
            let phrase = chain.phrase_matches();
            self.seed(&chain.seed, phrase, &chain.mnemonic, &chain.mnemonic_passphrase);
            for (&account, counters) in &chain.accounts {
                self.account(account, *counters);
            }
            // Core makes the first account when it needs one.
            if chain.accounts.is_empty() {
                self.account(0, ChainCounters::default());
            }
            hd = HdKeys::new(&chain.seed, self.addr.bip44_idx);
        }
        let fingerprint = hd.as_ref().map(|hd| hd.fingerprint).unwrap_or_default();
        // Public keys: those with a secret key, and those the seed should make and does not.
        let mut spendable = BTreeSet::new();
        // Those of the wallet's own account, by whether they are for change.
        let mut chains = BTreeMap::new();
        let mut underived = BTreeSet::new();
        // Core derives a key from its row alone: an account need not be known, and any change
        // chain but 0 is the internal one.
        // Core: wallet/scriptpubkeyman.cpp:1225
        for row in &legacy.hd_pubkeys {
            let pubkey = row.pubkey.as_bytes();
            let meta = legacy.key_meta.get(&row.pubkey);
            self.born(time(meta));
            let (internal, index) = (row.change != 0, row.index());
            let key = hd.as_mut().and_then(|hd| hd.key(row.account, internal, index));
            if key.is_some_and(|key| key.matches(pubkey)) {
                self.raise_counter(row.account, internal, index);
                self.import.hd_key_times.push((pubkey.to_vec(), time(meta)));
                // An import can have given it another origin than the chain's.
                let path = [44, self.addr.bip44_idx, row.account].map(|step| HARDENED | step);
                let own = KeyOrigin {
                    fingerprint,
                    path: [&path[..], &[internal.into(), index]].concat(),
                };
                if let Some(origin) = meta.and_then(origin).filter(|origin| *origin != own) {
                    self.import.watch.push(WatchImport::PubKey {
                        pubkey: pubkey.to_vec(),
                        origin: Some(origin),
                        birth: birth(time(meta)),
                    });
                }
                spendable.insert(pubkey);
                if row.account == 0 {
                    chains.insert(pubkey, internal);
                }
            } else {
                underived.insert(pubkey);
                self.underived(pubkey, meta);
            }
        }
        if spendable.is_empty() && !underived.is_empty() && hd.is_some() {
            return Err(PlanError::OtherNetwork);
        }
        self.check_counters()?;

        for (pubkey, key) in &legacy.keys {
            let meta = legacy.key_meta.get(pubkey);
            self.born(time(meta));
            spendable.insert(pubkey.as_bytes());
            let key = key.plain().expect("the wallet is unlocked");
            let compressed = pubkey.as_bytes().len() == 33;
            self.key(key, compressed, meta.and_then(origin), birth(time(meta)));
        }
        let mut watched = BTreeSet::new();
        for script in &legacy.watch_scripts {
            let created = time(legacy.script_meta.get(script));
            self.born(created);
            // Core knows the key of a pay-to-pubkey script it watches.
            if let Some(pubkey) = p2pk_key(script)
                && !spendable.contains(pubkey)
                && !underived.contains(pubkey)
            {
                watched.insert(pubkey);
                let meta = PubKey::new(pubkey).and_then(|key| legacy.key_meta.get(&key));
                self.import.watch.push(WatchImport::PubKey {
                    pubkey: pubkey.to_vec(),
                    origin: meta.and_then(origin),
                    birth: birth(meta.map_or(created, |meta| time(Some(meta)))),
                });
            }
            self.import.watch.push(WatchImport::Script {
                script: script.clone(),
                birth: birth(created),
            });
        }
        for script in &legacy.scripts {
            // Core counts a multisig as its own when it has every key, so one with a key that is
            // only watched now must be watched too.
            if script.windows(33).any(|bytes| underived.contains(bytes)) {
                self.import.watch.push(WatchImport::Script {
                    script: p2sh(&hash160(script)),
                    birth: Birth::Genesis,
                });
            }
            // Core has no time for them.
            self.import.watch.push(WatchImport::RedeemScript {
                script: script.clone(),
                birth: Birth::Genesis,
            });
        }
        // `importmulti` gives origins to the keys of a multisig that are not the wallet's.
        // Core: wallet/scriptpubkeyman.cpp:1254
        for (pubkey, meta) in &legacy.key_meta {
            let pubkey = pubkey.as_bytes();
            let told = [&spendable, &underived, &watched].iter().any(|keys| keys.contains(pubkey));
            if let Some(origin) = origin(meta).filter(|_| !told && is_point(pubkey)) {
                self.import.watch.push(WatchImport::Origin {
                    pubkey: pubkey.to_vec(),
                    origin,
                });
            }
        }
        let pool = legacy.pool.iter().map(|key| PoolImport {
            index: key.index,
            internal: key.internal,
            created: key.created,
            pubkey: key.pubkey.as_bytes().to_vec(),
        });
        // A wallet without secret keys hands out what it watches.
        let watches = self.import.flags & flags::DISABLE_PRIVATE_KEYS != 0;
        self.pool(pool, |key| {
            let pubkey = &key.pubkey[..];
            chains.get(pubkey).is_none_or(|&internal| internal == key.internal)
                && (spendable.contains(pubkey) || watches && watched.contains(pubkey))
        });
        Ok(())
    }

    /// A key Core counts as the wallet's and could not derive to spend from.
    fn underived(&mut self, pubkey: &[u8], meta: Option<&KeyMeta>) {
        self.note(key_item(pubkey), "the seed does not make this key; it is only watched");
        let birth = birth(meta.map_or(0, |meta| meta.created));
        let bare = p2pk(pubkey);
        for script in [bare, p2pkh(&hash160(pubkey))] {
            self.import.watch.push(WatchImport::Script {
                script,
                birth,
            });
        }
        self.import.watch.push(WatchImport::PubKey {
            pubkey: pubkey.to_vec(),
            origin: meta.and_then(origin),
            birth,
        });
    }

    // ---- descriptor wallets ----------------------------------------------------------------

    /// The scripts are derived anew from the text and the keys. Core's cache of extended public
    /// keys, which it derives them from, is left behind.
    fn descriptors(
        &mut self,
        descriptors: BTreeMap<Hash256, Descriptor>,
        external: Option<Hash256>,
        internal: Option<Hash256>,
    ) -> Result<(), PlanError> {
        let own = self.own_descriptors(&descriptors, external);
        let mut scripts = 0;
        for (id, descriptor) in descriptors {
            let record = &descriptor.record;
            let item = || format!("descriptor {}", hash_to_hex(&id));
            let refuse = |reason| PlanError::Descriptor {
                id: hash_to_hex(&id),
                reason,
            };
            if sha256::Hash::hash(record.text.as_bytes()).to_byte_array() != id {
                self.note(item(), "its text is not the one it is stored under; the text is kept");
            }
            let ranged = record.text.contains('*');
            let ((start, end), next) = (record.range, record.next_index);
            if ranged {
                if start < 0 || next < start || end < next {
                    return Err(refuse("its range does not read"));
                }
                scripts += i64::from(end) - i64::from(start);
                if scripts > MAX_DESCRIPTOR_RANGE {
                    return Err(PlanError::TooManyScripts);
                }
            }
            let mut filled = with_secrets(bare_text(record), &descriptor.keys, self.addr)?;
            if filled.underivable {
                return Err(refuse("it derives hardened keys, and has no secret key for them"));
            }
            if filled.used != descriptor.keys.len() {
                self.note(item(), "a secret key that is not in its text is left out");
            }
            if descriptor.keys.iter().any(|key| !self.has_phrase(key)) {
                self.note(item(), "its recovery phrase is left out; its secret key is kept");
            }
            let mut active = [external, internal].contains(&Some(id));
            // Core makes neither kind active.
            if active && (!ranged || record.text.starts_with("combo(")) {
                self.note(item(), "it cannot be the one new addresses come from, and is not now");
                active = false;
            }
            let created = i64::try_from(record.created).unwrap_or(i64::MAX);
            self.born(created);
            let import = DescriptorImport {
                descriptor: std::mem::take(&mut *filled.text),
                active,
                // As Core loads it, one that is active for both is for change.
                internal: internal == Some(id),
                range: ranged.then_some(record.range),
                next_index: ranged.then_some(next),
                timestamp: Birth::Time(created),
                label: None,
            };
            self.import.descriptors.push((import, own.contains(&id)));
        }
        Ok(())
    }

    /// Finds the three descriptors Core makes for a new wallet, all from one master key: receiving,
    /// change and CoinJoin. Their master key becomes the wallet's root, with its phrase; of two such
    /// sets, that of the active descriptor. A wallet without all three has no root, and each
    /// descriptor brings its own key.
    fn own_descriptors(
        &mut self,
        descriptors: &BTreeMap<Hash256, Descriptor>,
        active: Option<Hash256>,
    ) -> Vec<Hash256> {
        let paths = own_paths(self.addr.bip44_idx);
        let mut masters: BTreeMap<&str, [Option<Hash256>; 3]> = BTreeMap::new();
        for (id, descriptor) in descriptors {
            let text = bare_text(&descriptor.record);
            let text = text.strip_prefix("pkh(").and_then(|text| text.strip_suffix(')'));
            let Some((master, path)) = text.and_then(|text| text.split_once('/')) else {
                continue;
            };
            // Core wrote apostrophes until v24.
            let path = path.replace('\'', "h");
            if let Some(place) = paths.iter().position(|own| *own == path) {
                masters.entry(master).or_default()[place] = Some(*id);
            }
        }
        let complete = masters.into_iter().filter_map(|(master, ids)| match ids {
            [Some(a), Some(b), Some(c)] => Some((master, [a, b, c])),
            _ => None,
        });
        let mut complete: Vec<_> = complete.collect();
        complete.sort_by_key(|(_, ids)| active != Some(ids[0]));
        let mut own = Vec::new();
        for (master, ids) in complete {
            // Only a master key has no depth, parent or number.
            let Some(xpub) =
                decode_xpub(master, self.addr).filter(|xpub| xpub[4..XPUB_CHAIN_CODE] == [0; 9])
            else {
                continue;
            };
            let chain_code = &xpub[XPUB_CHAIN_CODE..XPUB_PUBKEY];
            let mut keys = descriptors[&ids[0]].keys.iter();
            let key = keys.find(|key| key.pubkey.as_bytes() == &xpub[XPUB_PUBKEY..]);
            let Some((key, secret)) = key.and_then(|key| Some((key, key.key.plain()?))) else {
                continue;
            };
            if self.import.seed.is_some() {
                self.note("the seed".to_owned(), "the wallet has a second one; its keys are kept");
                continue;
            }
            self.import.seed = Some(SeedImport {
                root: RootImport::MasterKey {
                    secret: Secure::from_slice(secret.expose()),
                    chain_code: Secure::from_slice(chain_code),
                },
                phrase: None,
            });
            // The phrase must make the chain code too.
            let phrase = key.phrase_matches().map(|same| {
                same && phrase_master(key).is_some_and(|k| k.chain_code.expose() == chain_code)
            });
            self.phrase(phrase, &key.mnemonic, &key.mnemonic_passphrase);
            own.extend(ids);
        }
        own
    }

    /// Whether the import has the phrase of `key`, if it has one.
    fn has_phrase(&self, key: &DescriptorKey) -> bool {
        let phrase = self.import.seed.as_ref().and_then(|seed| seed.phrase.as_ref());
        key.mnemonic.is_empty()
            || phrase.is_some_and(|phrase| {
                phrase.mnemonic.as_bytes() == key.mnemonic.expose()
                    && phrase.passphrase.as_bytes() == key.mnemonic_passphrase.expose()
            })
    }

    // ---- what both kinds have --------------------------------------------------------------

    fn address_book(&mut self, book: BTreeMap<Vec<u8>, AddressEntry>) -> Result<(), PlanError> {
        let mut others = 0;
        let count = book.len();
        for (address, entry) in book {
            // What does not read as an address may be anything.
            let item = || match decode_check(&address) {
                Some(data) if data.len() == 21 => format!("address {}", address.escape_ascii()),
                _ => format!("an address book entry of {} bytes", address.len()),
            };
            let Some(script) = script_of(&address, self.addr) else {
                self.note(item(), "not an address of this network; its entry is left out");
                others += 1;
                continue;
            };
            let purpose = match entry.purpose.as_deref() {
                Some(b"receive") => Some(AddressPurpose::Receive),
                Some(b"send") => Some(AddressPurpose::Send),
                Some(b"refund") => Some(AddressPurpose::Refund),
                Some(_) => {
                    self.note(item(), "its purpose is none that Dash Core knows, and is left out");
                    None
                }
                None => None,
            };
            let label = entry.label.map(|label| self.text(label, item));
            if entry.used {
                // Core reads the name and ignores the value it writes.
                self.import.dest_data.push((script.clone(), "used".to_owned(), b"1".to_vec()));
            }
            for (number, request) in entry.receive_requests {
                match String::from_utf8([b"rr", &number[..]].concat()) {
                    Ok(key) => self.import.dest_data.push((script.clone(), key, request)),
                    Err(_) => self.note(item(), "a saved payment request is left out"),
                }
            }
            if label.is_some() || purpose.is_some() {
                self.import.address_book.push(AddressBookEntry {
                    script,
                    label,
                    purpose,
                });
            }
        }
        if others == count && count != 0 {
            return Err(PlanError::OtherNetwork);
        }
        Ok(())
    }

    fn tx(&mut self, tx: WalletTx) {
        let item = || format!("transaction {}", hash_to_hex(&tx.txid));
        let state = match tx.state {
            TxState::Confirmed {
                block,
                index,
            } => StoredTxState::Confirmed {
                block: BlockHash::from(block),
                pos: index.unsigned_abs(),
            },
            TxState::Conflicted {
                block,
            } => StoredTxState::Conflicted {
                block: BlockHash::from(block),
            },
            TxState::Inactive {
                abandoned,
            } => StoredTxState::Inactive {
                abandoned,
            },
            // As Core wrote each one without a block, before v18.
            TxState::Unrecognized {
                block,
                index: -1,
            } if block == [0; 32] => StoredTxState::Inactive {
                abandoned: false,
            },
            TxState::Unrecognized {
                ..
            } => {
                self.note(item(), "its state does not read; Dash Core takes it as unconfirmed too");
                StoredTxState::Inactive {
                    abandoned: false,
                }
            }
        };
        // `time_received_is_tx_time` does not go along: Core sets it on what it sends and never reads
        // it.
        let mut pair = |(name, value)| (self.text(name, item), self.text(value, item));
        let values = tx.values.into_iter().map(&mut pair).collect();
        let order_form = tx.order_form.into_iter().map(&mut pair).collect();
        self.import.txs.push(TxImport {
            bytes: tx.raw,
            state,
            order_pos: tx.order,
            time_received: tx.time_received,
            time_smart: tx.time_smart,
            from_me: tx.from_me,
            values,
            order_form,
        });
    }
}

/// The keys of one HD chain, `m/44'/coin'/account'/change/index`.
// Core: wallet/hdchain.cpp CHDChain::DeriveChildExtKey
struct HdKeys {
    fingerprint: [u8; 4],
    coin: ExtKey,
    chains: BTreeMap<(u32, bool), Option<ExtKey>>,
}

impl HdKeys {
    fn new(seed: &SecretBytes, coin: u32) -> Option<Self> {
        let master = ExtKey::master(seed.expose())?;
        Some(Self {
            fingerprint: master.fingerprint(),
            coin: master.descend(&[HARDENED | 44, HARDENED | coin])?,
            chains: BTreeMap::new(),
        })
    }

    fn key(&mut self, account: u32, internal: bool, index: u32) -> Option<KeyBytes> {
        if account >= HARDENED || index >= HARDENED {
            return None;
        }
        let coin = &self.coin;
        let chain = self
            .chains
            .entry((account, internal))
            .or_insert_with(|| coin.descend(&[HARDENED | account, internal.into()]));
        Some(chain.as_ref()?.child(index)?.key)
    }
}

/// Account, whether it is for change, and index of a key path, if it is one of the HD chain's.
fn hd_position(path: &str, coin: u32) -> Option<(u32, bool, u32)> {
    let rest = path.strip_prefix(&format!("m/44'/{coin}'/"))?;
    let (account, rest) = rest.split_once("'/")?;
    let (change, index) = rest.split_once('/')?;
    let internal = match change {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    Some((account.parse().ok()?, internal, index.parse().ok()?))
}

/// 0 is unknown.
fn birth(created: i64) -> Birth {
    Birth::Time(created.max(0))
}

fn origin(meta: &KeyMeta) -> Option<KeyOrigin> {
    meta.origin.as_ref().map(|origin| KeyOrigin {
        fingerprint: origin.fingerprint,
        path: origin.path.clone(),
    })
}

fn api_secret(secret: &SecretBytes) -> ApiSecret {
    ApiSecret::new(secret.expose().to_vec())
}

fn key_item(pubkey: &[u8]) -> String {
    let hex: String = pubkey.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("key {hex}")
}

/// Core's serialization of a `map<COutPoint, int64_t>`.
fn pending_observations(pending: &BTreeMap<(Hash256, u32), i64>) -> Vec<u8> {
    let mut out = Vec::new();
    write_compact_size(&mut out, pending.len() as u64);
    for ((txid, vout), since) in pending {
        out.extend_from_slice(txid);
        out.extend_from_slice(&vout.to_le_bytes());
        out.extend_from_slice(&since.to_le_bytes());
    }
    out
}

pub(super) fn empty_import(kind: WalletKind) -> WalletImport {
    WalletImport {
        kind,
        flags: 0,
        version: FEATURE_BASE,
        birth_time: None,
        seed: None,
        hd_counters: Vec::new(),
        hd_key_times: Vec::new(),
        key_pool: Vec::new(),
        keys: Vec::new(),
        watch: Vec::new(),
        descriptors: Vec::new(),
        txs: Vec::new(),
        address_book: Vec::new(),
        dest_data: Vec::new(),
        locked_coins: Vec::new(),
        ext: Vec::new(),
        order_pos_next: 0,
        best_block: Vec::new(),
        encrypt_with: None,
    }
}

// ---- scripts and addresses -----------------------------------------------------------------

const OP_CHECKSIG: u8 = 0xac;

pub(super) fn p2pkh(id: &[u8; 20]) -> Script {
    [&[0x76, 0xa9, 20], &id[..], &[0x88, OP_CHECKSIG]].concat()
}

pub(super) fn p2sh(id: &[u8; 20]) -> Script {
    [&[0xa9, 20], &id[..], &[0x87]].concat()
}

pub(super) fn p2pk(pubkey: &[u8]) -> Script {
    [&[pubkey.len() as u8], pubkey, &[OP_CHECKSIG]].concat()
}

/// The key of a pay-to-pubkey script, if it is one.
fn p2pk_key(script: &[u8]) -> Option<&[u8]> {
    let (&size, rest) = script.split_first()?;
    let key = rest.strip_suffix(&[OP_CHECKSIG])?;
    (key.len() == usize::from(size) && is_point(key)).then_some(key)
}

/// The script of an address, as `DecodeDestination` takes it.
fn script_of(address: &[u8], addr: &AddrSetup) -> Option<Script> {
    let data = decode_check(address)?;
    let (&version, id) = data.expose().split_first()?;
    let id: &[u8; 20] = id.try_into().ok()?;
    if version == addr.pubkey_addr {
        Some(p2pkh(id))
    } else if version == addr.script_addr {
        Some(p2sh(id))
    } else {
        None
    }
}

// ---- descriptors ---------------------------------------------------------------------------

/// Where the chain code and the public key are in a decoded extended key.
const XPUB_CHAIN_CODE: usize = 13;
const XPUB_PUBKEY: usize = 45;

/// The descriptor without its checksum, which its secret form would not have.
fn bare_text(record: &DescriptorRecord) -> &str {
    record.text.split_once('#').map_or(&record.text, |(text, _)| text)
}

/// The paths below the master key of the three descriptors Core makes for a new wallet: receiving,
/// change and CoinJoin.
// Core: wallet/scriptpubkeyman.cpp DescriptorScriptPubKeyMan::SetupDescriptorGeneration
pub(super) fn own_paths(coin: u32) -> [String; 3] {
    [format!("44h/{coin}h/0h/0/*"), format!("44h/{coin}h/0h/1/*"), format!("9h/{coin}h/4h/0h/0/*")]
}

fn decode_xpub(text: &str, addr: &AddrSetup) -> Option<[u8; 78]> {
    let xpub: [u8; 78] = decode_check(text.as_bytes())?.expose().try_into().ok()?;
    xpub.starts_with(&addr.ext_pubkey).then_some(xpub)
}

/// The BIP32 master key of a descriptor key's phrase.
fn phrase_master(key: &DescriptorKey) -> Option<ExtKey> {
    let seed = mnemonic_to_seed(key.mnemonic.expose(), key.mnemonic_passphrase.expose());
    ExtKey::master(seed.expose())
}

/// A descriptor with its secret keys.
struct Filled {
    text: Zeroizing<String>,
    /// How many of the keys are in it.
    used: usize,
    /// It has a hardened step after a public key without its secret one.
    underivable: bool,
}

/// `text` with the secret form of each public key that `keys` has one for. Core stores the public
/// form and the keys beside it.
fn with_secrets(text: &str, keys: &[DescriptorKey], addr: &AddrSetup) -> Result<Filled, PlanError> {
    const DELIMITERS: [char; 6] = ['(', ')', ',', '/', '[', ']'];
    // A secret form is no longer than the public one, so growing leaves no copy behind.
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    let mut used = BTreeSet::new();
    let mut underivable = false;
    let keys: SecretsByPubkey =
        keys.iter().filter_map(|key| Some((key.pubkey.as_bytes(), key.key.plain()?))).collect();
    // Whether this is the path of an extended key without its secret form.
    let mut public_path = false;
    let mut raw = false;
    for piece in text.split_inclusive(DELIMITERS) {
        let token = piece.strip_suffix(DELIMITERS).unwrap_or(piece);
        underivable |= public_path && token.ends_with(['h', '\'']);
        let xpub = decode_check(token.as_bytes()).filter(|data| data.len() == 78);
        if xpub.as_ref().is_some_and(|xpub| !xpub.expose().starts_with(&addr.ext_pubkey)) {
            return Err(PlanError::OtherNetwork);
        }
        match secret_form(token, &keys, addr).filter(|_| !raw) {
            Some((pubkey, secret)) => {
                used.insert(pubkey);
                out.push_str(&secret);
                out.push_str(&piece[token.len()..]);
            }
            None => {
                public_path |= xpub.is_some();
                out.push_str(piece);
            }
        }
        public_path &= piece.ends_with('/');
        raw = piece == "raw(";
    }
    Ok(Filled {
        text: out,
        used: used.len(),
        underivable,
    })
}

type SecretsByPubkey<'a> = BTreeMap<&'a [u8], &'a KeyBytes>;

fn secret_form<'a>(
    token: &str,
    keys: &SecretsByPubkey<'a>,
    addr: &AddrSetup,
) -> Option<(&'a [u8], Zeroizing<String>)> {
    if let Some(pubkey) = unhex(token.as_bytes()) {
        let (pubkey, key) = keys.get_key_value(pubkey.expose())?;
        let compressed: &[u8] = if pubkey.len() == 33 {
            &[1]
        } else {
            &[]
        };
        Some((*pubkey, encode_check(&[&[addr.secret_key], key.expose(), compressed])))
    } else {
        let xpub = decode_xpub(token, addr)?;
        let (pubkey, key) = keys.get_key_value(&xpub[XPUB_PUBKEY..])?;
        Some((
            *pubkey,
            encode_check(&[&addr.ext_secret, &xpub[4..XPUB_PUBKEY], &[0], key.expose()]),
        ))
    }
}

/// Base58Check of `parts`, whose first byte is a network's prefix and not 0. The crate's own encoder
/// does not clear its buffers.
pub(super) fn encode_check(parts: &[&[u8]]) -> Zeroizing<String> {
    const DIGITS: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    debug_assert_ne!(parts[0][0], 0);
    let size = parts.iter().map(|part| part.len()).sum::<usize>() + 4;
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    for part in parts {
        bytes.extend_from_slice(part);
    }
    let checksum = hash256(&bytes);
    bytes.extend_from_slice(&checksum[..4]);
    // The least digit first; 138/100 is above the bits of a byte over those of a digit.
    let mut digits: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(size * 138 / 100 + 1));
    for &byte in bytes.iter() {
        let mut carry = u32::from(byte);
        for digit in digits.iter_mut() {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut text = Zeroizing::new(String::with_capacity(digits.len()));
    text.extend(digits.iter().rev().map(|&digit| char::from(DIGITS[usize::from(digit)])));
    text
}

#[cfg(test)]
mod tests {
    use dash_params::{ChainParamsBuilder, Network, Release};

    use super::super::StoredKey;
    use super::*;

    fn regtest() -> AddrSetup {
        let chain = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
        chain.addr_params
    }

    fn descriptor_key(secret: &KeyBytes, compressed: bool) -> DescriptorKey {
        DescriptorKey {
            pubkey: PubKey::new(&secret.public_key(compressed)).unwrap(),
            key: StoredKey::Plain(secret.clone()),
            mnemonic: SecretBytes::new(Vec::new()),
            mnemonic_passphrase: SecretBytes::new(Vec::new()),
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn base58_is_the_crates() {
        for len in [1, 33, 34, 78] {
            let payload: Vec<u8> = (0..len).map(|i| 239u8.wrapping_mul(i + 1)).collect();
            let want = base58ck::Base58CkString::encode(&payload).unwrap();
            assert_eq!(*encode_check(&[&payload[..1], &payload[1..]]), want.as_str());
        }
    }

    #[test]
    fn secret_keys_go_where_their_public_keys_are() {
        let addr = regtest();
        let master = ExtKey::master(&[7; 32]).unwrap();
        let single = KeyBytes::new(&[9; 32]).unwrap();
        let long = KeyBytes::new(&[10; 32]).unwrap();
        let extended = |prefix: &[u8], key: &[u8]| {
            let head = [prefix, &[0; 9], master.chain_code.expose(), key].concat();
            encode_check(&[&head]).to_string()
        };
        let xpub = extended(&addr.ext_pubkey, &master.key.public_key(true));
        let xprv = extended(&addr.ext_secret, &[&[0], &master.key.expose()[..]].concat());
        let (single_hex, long_hex) = (hex(&single.public_key(true)), hex(&long.public_key(false)));
        let wif = encode_check(&[&[239], single.expose(), &[1]]);
        let long_wif = encode_check(&[&[239], long.expose()]);
        let keys = [
            descriptor_key(&master.key, true),
            descriptor_key(&single, true),
            descriptor_key(&long, false),
        ];
        // One key twice, a path, an origin, both kinds of a bare key, and one nobody has.
        let text = |master: &str, single: &str, long: &str| {
            format!(
                "sh(multi(1,[01020304/44h/1]{master}/1h/*,{master}/2/*,{single},{long},\
                 02{}))",
                "11".repeat(32)
            )
        };
        let filled = with_secrets(&text(&xpub, &single_hex, &long_hex), &keys, &addr).unwrap();
        assert!(*filled.text == text(&xprv, &wif, &long_wif));
        assert_eq!((filled.used, filled.underivable), (3, false));

        // The bytes of a script are no key, and an unhardened path needs none.
        for text in [format!("raw({single_hex})"), format!("pkh([01020304/1h]{xpub}/0/*)")] {
            let filled = with_secrets(&text, &keys[1..], &addr).unwrap();
            assert!(*filled.text == text);
            assert_eq!((filled.used, filled.underivable), (0, false));
        }
        for path in ["1h/*", "1'/0/*", "0/*h"] {
            let text = format!("sh(multi(1,{single_hex},{xpub}/{path}))");
            assert!(with_secrets(&text, &keys[1..], &addr).unwrap().underivable, "{path}");
        }
    }

    #[test]
    fn an_hd_position_past_the_last_is_none() {
        let mut hd = HdKeys::new(&SecretBytes::new(vec![7; 32]), 1).unwrap();
        assert!(hd.key(HARDENED - 1, true, HARDENED - 1).is_some());
        assert!(hd.key(HARDENED, false, 0).is_none());
        assert!(hd.key(0, false, HARDENED).is_none());
        assert_eq!(hd_position("m/44'/1'/2'/1/3", 1), Some((2, true, 3)));
        for path in ["m/44'/5'/2'/1/3", "m/44'/1'/2'/2/3", "m/44'/1'/2/1/3", "m", "s"] {
            assert_eq!(hd_position(path, 1), None, "{path}");
        }
    }
}
