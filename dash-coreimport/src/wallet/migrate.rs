//! `migratewallet`: the descriptor wallets that a legacy wallet becomes.
//!
//! The wallet keeps what it can spend. What it only watches goes to `<name>_watchonly`, and the
//! multisig scripts it knows without watching them to `<name>_solvables`.
// Core: wallet/scriptpubkeyman.cpp:1898 LegacyScriptPubKeyMan::MigrateToDescriptor,
// wallet/wallet.cpp:4760 CWallet::ApplyMigrationData, :5015 DoMigration

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use dash_params::{AddrSetup, ChainSetup};
use dash_primitives::TxHash;
use dash_signing::descriptor::{
    KeyOrigin as DescriptorOrigin, ParsedDescriptor, SigningProvider, infer_descriptor_with,
    match_multisig,
};
use dash_signing::key_io::{Destination, Key, KeyIoParams, extract_destination};
use dash_signing::secret::SecretBytes as SigningSecret;
use dashd_lockedpool::Secure;
use dashd_wallet_api::{
    AddressBookEntry, AddressPurpose, Birth, Converted, DescriptorImport, KeyImport, PhraseImport,
    RootImport, Script, SeedImport, TxImport, WalletImport, WalletKind, WatchImport, flags,
};
use zeroize::Zeroizing;

use super::crypter::{ExtKey, HARDENED, KeyBytes, hash160, mnemonic_to_seed};
use super::load::FEATURE_LATEST;
use super::phrase::{below, concat, master_text};
use super::plan::{MAX_MISSING_KEYS, empty_import, own_paths, p2pk, p2pkh, p2sh};
use crate::tx::{Cursor, OutPoint, read_tx};

/// Why a wallet is not migrated. The texts are Core's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MigrateError {
    #[error("Error: This wallet is already a descriptor wallet")]
    NotLegacy,
    #[error(
        "MigrateToDescriptor: legacy HD chain has {0} accounts; migration only supports wallets \
         with a single BIP44 account"
    )]
    Accounts(usize),
    #[error("Error: Transaction {0} in wallet cannot be identified to belong to migrated wallets")]
    Transaction(TxHash),
    #[error(
        "Error: Address book data in wallet cannot be identified to belong to migrated wallets"
    )]
    AddressBook,
    #[error("the wallet's HD chain makes no keys")]
    Seed,
    #[error("the wallet's HD chain counts {0} keys, far more than it has")]
    TooManyKeys(u64),
    #[error("the wallet is one without secret keys, and has some")]
    NoSecrets,
    #[error("a transaction of the wallet does not read")]
    UnreadTransaction,
    #[error("a key or script of the wallet has no descriptor")]
    Descriptor,
}

/// Core has 0 for the time of a key or script that it does not know.
const UNKNOWN: Birth = Birth::Time(0);

/// The descriptor wallets of `legacy`, whose secrets are in the clear. `keypool` is the size of the
/// key pool, `now` is the birth of the addresses still to come, and `new_phrase` makes the phrase of
/// a wallet that has no HD chain.
pub fn convert(
    mut legacy: WalletImport,
    name: &str,
    chain: &ChainSetup,
    key_io: &KeyIoParams,
    keypool: u32,
    now: i64,
    new_phrase: &mut dyn FnMut() -> PhraseImport,
) -> Result<Converted, MigrateError> {
    if legacy.kind != WalletKind::Legacy {
        return Err(MigrateError::NotLegacy);
    }
    let addr = &chain.addr_params;
    let has_secrets = legacy.flags & flags::DISABLE_PRIVATE_KEYS == 0;
    let loose = std::mem::take(&mut legacy.keys);
    let watch = std::mem::take(&mut legacy.watch);
    if !has_secrets && (legacy.seed.is_some() || !loose.is_empty()) {
        return Err(MigrateError::NoSecrets);
    }
    let mut hd = hd_chain(&legacy)?;
    let keys = Keys::new(&loose, &watch, hd.as_ref(), addr.bip44_idx, key_io)?;
    let [mut main, mut watched, mut solvable] = keys.descriptors(addr, keypool, has_secrets)?;

    legacy.hd_counters.clear();
    legacy.hd_key_times.clear();
    legacy.key_pool.clear();
    legacy.kind = WalletKind::Descriptor;
    legacy.flags |= flags::DESCRIPTORS;
    legacy.descriptors = std::mem::take(&mut main.descriptors);
    let mut watch_wallet = watched.wallet(&legacy);
    let solvable_wallet = solvable.wallet(&legacy);

    let moved = split_txs(&mut legacy.txs, &main.scripts, &watched.scripts)?;
    if let Some(wallet) = &mut watch_wallet {
        wallet.order_pos_next = legacy.order_pos_next;
        wallet.txs = moved;
    }

    let mut gone = HashSet::new();
    for entry in std::mem::take(&mut legacy.address_book) {
        if entry.purpose != Some(AddressPurpose::Receive) {
            // Labels of other people's addresses are of use to all.
            watched.label(entry.clone());
            solvable.label(entry.clone());
        } else if !main.scripts.contains(&entry.script) {
            gone.insert(entry.script.clone());
            if watched.scripts.contains(&entry.script) {
                watched.label(entry);
            } else if solvable.scripts.contains(&entry.script) {
                solvable.label(entry);
            } else if !keys.is_unspendable(&entry.script) {
                return Err(MigrateError::AddressBook);
            }
            continue;
        }
        legacy.address_book.push(entry);
    }
    legacy.dest_data.retain(|(script, ..)| !gone.contains(script));

    if has_secrets {
        let phrase = match legacy.seed.take() {
            Some(seed) => seed.phrase,
            None => {
                let phrase = new_phrase();
                let seed =
                    mnemonic_to_seed(phrase.mnemonic.as_bytes(), phrase.passphrase.as_bytes());
                hd = Some(HdChain {
                    master: ExtKey::master(seed.expose()).ok_or(MigrateError::Seed)?,
                    next: [0, 0],
                });
                Some(phrase)
            }
        };
        let hd = hd.expect("of the wallet's seed, or a new one");
        legacy.descriptors.extend(hd.own_descriptors(addr, keypool, now));
        legacy.seed = Some(SeedImport {
            root: RootImport::MasterKey {
                secret: Secure::from_slice(hd.master.key.expose()),
                chain_code: Secure::from_slice(hd.master.chain_code.expose()),
            },
            phrase,
        });
        legacy.flags &= !flags::BLANK_WALLET;
        legacy.birth_time = Some(legacy.birth_time.map_or(now, |time| time.min(now)));
    }

    let prefix = if name.is_empty() {
        "default_wallet"
    } else {
        name
    };
    let mut extra = Vec::new();
    for (suffix, wallet, scripts) in
        [("watchonly", watch_wallet, watched), ("solvables", solvable_wallet, solvable)]
    {
        if let Some(mut wallet) = wallet {
            wallet.address_book = scripts.address_book.into_values().collect();
            extra.push((format!("{prefix}_{suffix}"), wallet));
        }
    }
    Ok(Converted {
        wallet: legacy,
        extra,
    })
}

struct HdChain {
    master: ExtKey,
    /// The next index for receiving and for change.
    next: [u32; 2],
}

fn hd_chain(legacy: &WalletImport) -> Result<Option<HdChain>, MigrateError> {
    let Some(seed) = &legacy.seed else {
        return Ok(None);
    };
    let accounts: BTreeSet<_> = legacy.hd_counters.iter().map(|counter| counter.account).collect();
    if accounts.len() != 1 || !accounts.contains(&0) {
        return Err(MigrateError::Accounts(accounts.len()));
    }
    let master = match &seed.root {
        RootImport::Seed(seed) => ExtKey::master(seed.as_bytes()),
        RootImport::MasterKey {
            secret,
            chain_code,
        } => KeyBytes::new(&secret[..]).map(|key| ExtKey {
            key,
            chain_code: chain_code[..].into(),
        }),
    };
    let mut next = [0, 0];
    for counter in &legacy.hd_counters {
        next[usize::from(counter.internal)] = counter.next_index;
    }
    let count = next.iter().map(|&next| u64::from(next)).sum();
    if next.iter().any(|&next| next > HARDENED)
        || count > legacy.hd_key_times.len() as u64 + MAX_MISSING_KEYS
    {
        return Err(MigrateError::TooManyKeys(count));
    }
    Ok(Some(HdChain {
        master: master.ok_or(MigrateError::Seed)?,
        next,
    }))
}

impl HdChain {
    /// The descriptors of the keys the wallet had: every form of script a key can be paid by.
    fn used_descriptors(&self, addr: &AddrSetup, keypool: u32) -> Vec<DescriptorImport> {
        let mut all = self.descriptors("combo", addr, keypool, UNKNOWN, &[0, 1]);
        all.iter_mut().for_each(|descriptor| descriptor.next_index = Some(0));
        all
    }

    /// The three descriptors of every Core wallet, which go on where the legacy wallet stopped.
    fn own_descriptors(
        &self,
        addr: &AddrSetup,
        keypool: u32,
        now: i64,
    ) -> impl Iterator<Item = (DescriptorImport, bool)> {
        let all = self.descriptors("pkh", addr, keypool, Birth::Time(now), &[0, 1, 2]);
        all.into_iter().zip(0..).map(|(mut descriptor, at)| {
            descriptor.active = at < 2;
            descriptor.internal = at == 1;
            (descriptor, true)
        })
    }

    /// The range goes to the chain's counter, or has `keypool` indexes if these are more: the pool
    /// is filled when the wallet loads.
    // Core: wallet/scriptpubkeyman.cpp:2054, :2433 AdvanceNextIndexTo
    fn descriptors(
        &self,
        function: &str,
        addr: &AddrSetup,
        keypool: u32,
        timestamp: Birth,
        which: &[usize],
    ) -> Vec<DescriptorImport> {
        let xprv = master_text(&self.master, addr);
        let paths = own_paths(addr.bip44_idx);
        let descriptor = |&at: &usize| {
            let next = self.next.get(at).copied().unwrap_or(0);
            let [next, end] =
                [next, next.max(keypool)].map(|at| i32::try_from(at).unwrap_or(i32::MAX));
            DescriptorImport {
                descriptor: std::mem::take(&mut *below(function, &xprv, &paths[at])),
                active: false,
                internal: false,
                range: Some((0, end)),
                next_index: Some(next),
                timestamp,
                label: None,
            }
        };
        which.iter().map(descriptor).collect()
    }
}

/// Without the checksum.
fn bare(mut text: Zeroizing<String>) -> Zeroizing<String> {
    let end = text.rfind('#').unwrap_or(text.len());
    text.truncate(end);
    text
}

/// The descriptors of one new wallet, and what they own.
#[derive(Default)]
struct Scripts {
    descriptors: Vec<(DescriptorImport, bool)>,
    scripts: HashSet<Script>,
    /// For a wallet beside the main one, by script.
    address_book: BTreeMap<Script, AddressBookEntry>,
}

impl Scripts {
    /// A descriptor without a range.
    fn add(
        &mut self,
        mut text: Zeroizing<String>,
        timestamp: Birth,
        key_io: &KeyIoParams,
    ) -> Result<(), MigrateError> {
        let parsed = ParsedDescriptor::parse(&text, key_io, false);
        let scripts = parsed.ok().and_then(|parsed| parsed.expand(0));
        let scripts = scripts.ok_or(MigrateError::Descriptor)?;
        // Core gives the address of a descriptor it adds an empty label.
        // Core: wallet/wallet.cpp CWallet::AddWalletDescriptor
        if let Some(destination) = extract_destination(&scripts[0]) {
            let script = destination.script();
            let entry = AddressBookEntry {
                script: script.clone(),
                label: Some(String::new()),
                purpose: Some(AddressPurpose::Receive),
            };
            self.address_book.insert(script, entry);
        }
        self.scripts.extend(scripts);
        let descriptor = DescriptorImport {
            descriptor: std::mem::take(&mut *text),
            active: false,
            internal: false,
            range: None,
            next_index: None,
            timestamp,
            label: None,
        };
        self.descriptors.push((descriptor, false));
        Ok(())
    }

    /// Takes an entry of the legacy wallet's address book over. Change has no label.
    fn label(&mut self, mut entry: AddressBookEntry) {
        if let Some(old) = self.address_book.remove(&entry.script) {
            entry.label = entry.label.or(old.label);
        }
        self.address_book.insert(entry.script.clone(), entry);
    }

    /// The wallet of the descriptors beside `main`, if there are any.
    fn wallet(&mut self, main: &WalletImport) -> Option<WalletImport> {
        let birth = |(descriptor, _): &(DescriptorImport, bool)| match descriptor.timestamp {
            Birth::Time(time) => time.max(1),
            _ => 1,
        };
        let birth_time = self.descriptors.iter().map(birth).min()?;
        let kept = main.flags & (flags::AVOID_REUSE | flags::KEY_ORIGIN_METADATA);
        Some(WalletImport {
            flags: flags::DISABLE_PRIVATE_KEYS | flags::BLANK_WALLET | flags::DESCRIPTORS | kept,
            version: FEATURE_LATEST,
            birth_time: Some(birth_time),
            // So that they need no rescan.
            best_block: main.best_block.clone(),
            descriptors: std::mem::take(&mut self.descriptors),
            ..empty_import(WalletKind::Descriptor)
        })
    }
}

type Id = [u8; 20];
/// The public form, and the one with the secret keys.
type Descriptor = (Zeroizing<String>, Option<Zeroizing<String>>);

enum Place {
    /// In the wallet's loose keys.
    Loose(usize),
    /// Whether it is for change, and its index.
    Hd(bool, u32),
}

/// Whose a script is.
// Core: wallet/scriptpubkeyman.cpp:59 IsMineResult
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mine {
    No,
    Watched,
    Spendable,
    /// Nobody can spend it.
    Invalid,
}

/// The legacy wallet's keys and scripts, looked up as Core does.
struct Keys<'a> {
    loose: &'a [KeyImport],
    hd: Option<&'a HdChain>,
    coin: u32,
    key_io: &'a KeyIoParams,
    own: HashMap<Id, Place>,
    loose_ids: Vec<Id>,
    /// The redeem scripts, in an order that does not change.
    scripts: BTreeMap<Id, &'a [u8]>,
    watched: BTreeMap<&'a [u8], Birth>,
    provider: SigningProvider,
}

impl<'a> Keys<'a> {
    fn new(
        loose: &'a [KeyImport],
        watch: &'a [WatchImport],
        hd: Option<&'a HdChain>,
        coin: u32,
        key_io: &'a KeyIoParams,
    ) -> Result<Self, MigrateError> {
        let mut keys = Self {
            loose,
            hd,
            coin,
            key_io,
            own: HashMap::new(),
            loose_ids: Vec::with_capacity(loose.len()),
            scripts: BTreeMap::new(),
            watched: BTreeMap::new(),
            provider: SigningProvider::default(),
        };
        // The first origin of a key stays: that of an import is before that of the chain, and an own
        // key's before that of a key the wallet only meets in a script.
        let mut foreign = Vec::new();
        for item in watch {
            match item {
                WatchImport::PubKey {
                    pubkey,
                    origin,
                    ..
                } => {
                    if let Some(origin) = origin {
                        let origin = DescriptorOrigin {
                            fingerprint: origin.fingerprint,
                            path: origin.path.clone(),
                        };
                        keys.provider.add_origin(pubkey, origin);
                    }
                    keys.provider.add_pubkey(pubkey.clone());
                }
                WatchImport::Origin {
                    pubkey,
                    origin,
                } => foreign.push((pubkey, origin)),
                WatchImport::Script {
                    script,
                    birth,
                } => {
                    keys.watched.insert(script, *birth);
                }
                WatchImport::RedeemScript {
                    script,
                    ..
                } => {
                    keys.scripts.insert(hash160(script), script);
                    keys.provider.add_script(script.clone());
                }
            }
        }
        for key in loose {
            let Some(origin) = &key.origin else {
                continue;
            };
            let secret = KeyBytes::new(&key.secret[..]).ok_or(MigrateError::Descriptor)?;
            let origin = DescriptorOrigin {
                fingerprint: origin.fingerprint,
                path: origin.path.clone(),
            };
            keys.provider.add_origin(&secret.public_key(key.compressed), origin);
        }
        if let Some(hd) = hd {
            let id = hash160(&hd.master.key.public_key(true));
            let fingerprint = id[..4].try_into().expect("4 bytes");
            for (internal, next) in [false, true].into_iter().zip(hd.next) {
                let mut path = hd_path(coin, internal, 0);
                let chain = hd.master.descend(&path[..4]).ok_or(MigrateError::Seed)?;
                for index in 0..next {
                    // Core never made a key for an index that has none.
                    let Some(child) = chain.child(index) else {
                        continue;
                    };
                    let pubkey = child.key.public_key(true);
                    path[4] = index;
                    let origin = DescriptorOrigin {
                        fingerprint,
                        path: path.to_vec(),
                    };
                    keys.provider.add_origin(&pubkey, origin);
                    keys.own.insert(hash160(&pubkey), Place::Hd(internal, index));
                    keys.provider.add_pubkey(pubkey);
                }
            }
        }
        for (at, key) in loose.iter().enumerate() {
            let secret = KeyBytes::new(&key.secret[..]).ok_or(MigrateError::Descriptor)?;
            let pubkey = secret.public_key(key.compressed);
            let id = hash160(&pubkey);
            // A key without an origin is its own.
            let origin = match &key.origin {
                Some(origin) => DescriptorOrigin {
                    fingerprint: origin.fingerprint,
                    path: origin.path.clone(),
                },
                None => DescriptorOrigin {
                    fingerprint: id[..4].try_into().expect("4 bytes"),
                    path: Vec::new(),
                },
            };
            keys.provider.add_origin(&pubkey, origin);
            keys.provider.add_pubkey(pubkey);
            keys.own.entry(id).or_insert(Place::Loose(at));
            keys.loose_ids.push(id);
        }
        for (pubkey, origin) in foreign {
            let origin = DescriptorOrigin {
                fingerprint: origin.fingerprint,
                path: origin.path.clone(),
            };
            keys.provider.add_origin(pubkey, origin);
        }
        Ok(keys)
    }

    /// The descriptors for the main wallet, for what is watched, and for what is only solvable.
    fn descriptors(
        &self,
        addr: &AddrSetup,
        keypool: u32,
        has_secrets: bool,
    ) -> Result<[Scripts; 3], MigrateError> {
        let [mut main, mut watched, mut solvable] = <[Scripts; 3]>::default();
        let known = |birth| match birth {
            Birth::Genesis => UNKNOWN,
            birth => birth,
        };
        let birth = |script: &[u8]| self.watched.get(script).map_or(UNKNOWN, |birth| known(*birth));
        let mut rest = self.rest();
        for (at, key) in self.loose.iter().enumerate() {
            let id = &self.loose_ids[at];
            // The seed makes the others, or it is there twice.
            if matches!(self.own[id], Place::Loose(place) if place == at) {
                let script = p2pk(self.provider.pubkey(id).expect("each own key is there"));
                let text = self.descriptor(&script)?.1.ok_or(MigrateError::Descriptor)?;
                let text = text.strip_prefix("pk").ok_or(MigrateError::Descriptor)?;
                main.add(concat(&["combo", text]), known(key.birth), self.key_io)?;
                // `combo()` has not all scripts of an uncompressed key.
                rest.extend([script, p2pkh(id)]);
            }
        }
        if let Some(hd) = self.hd {
            let used = hd.used_descriptors(addr, keypool).into_iter();
            main.descriptors.extend(used.map(|descriptor| (descriptor, false)));
            main.scripts.extend(self.hd_scripts());
        }
        for script in rest {
            if main.scripts.contains(&script) {
                continue;
            }
            let (text, secret) = self.descriptor(&script)?;
            let scripts = if secret.is_some() || !has_secrets {
                &mut main
            } else {
                &mut watched
            };
            scripts.add(secret.unwrap_or(text), birth(&script), self.key_io)?;
        }
        for script in self.unwatched_multisigs() {
            let (text, _) = self.descriptor(&p2sh(&hash160(script)))?;
            solvable.add(text, UNKNOWN, self.key_io)?;
        }
        Ok([main, watched, solvable])
    }

    /// The descriptor of a script, without its checksum, and its form with the secret keys if the
    /// wallet has them all.
    fn descriptor(&self, script: &[u8]) -> Result<Descriptor, MigrateError> {
        let text = infer_descriptor_with(script, &self.provider, self.key_io);
        let mut parsed = ParsedDescriptor::parse(&text, self.key_io, true)
            .map_err(|_| MigrateError::Descriptor)?;
        let mut parts = SigningProvider::default();
        parsed.expand_into(0, &mut parts).ok_or(MigrateError::Descriptor)?;
        for (id, _) in parts.origins() {
            if let Some(key) = self.secret(id) {
                parsed.add_key(key);
            }
        }
        Ok((bare(Zeroizing::new(text)), parsed.to_secret_string(self.key_io).map(bare)))
    }

    fn secret(&self, id: &Id) -> Option<Key> {
        let (bytes, compressed) = match self.own.get(id)? {
            Place::Loose(at) => {
                let key = &self.loose[*at];
                (KeyBytes::new(&key.secret[..])?, key.compressed)
            }
            Place::Hd(internal, index) => {
                let path = hd_path(self.coin, *internal, *index);
                (self.hd?.master.descend(&path)?.key, true)
            }
        };
        Some(Key {
            secret: SigningSecret::new(bytes.expose(), self.key_io.secret_memory)?,
            compressed,
        })
    }

    /// The scripts `combo()` makes of the HD chain's keys.
    fn hd_scripts(&self) -> impl Iterator<Item = Script> {
        self.own.iter().filter(|(_, place)| matches!(place, Place::Hd(..))).flat_map(|(id, _)| {
            let pubkey = self.provider.pubkey(id).expect("each own key is there");
            let to_hash = p2pkh(id);
            let to_script = p2sh(&hash160(&to_hash));
            [p2pk(pubkey), to_hash, to_script]
        })
    }

    // Core: wallet/scriptpubkeyman.cpp:89 IsMineInner. Dash lets uncompressed keys be paid by a
    // script's hash too (PermitsUncompressed), so there is nothing to refuse for that.
    fn mine(&self, script: &[u8], redeem: bool) -> Mine {
        let own = |id: &Id| self.own.contains_key(id);
        let mut mine = Mine::No;
        match extract_destination(script) {
            Some(Destination::PkHash(id)) if own(&id) => mine = Mine::Spendable,
            Some(Destination::ScriptHash(id)) => {
                if redeem {
                    return Mine::Invalid;
                }
                if let Some(script) = self.scripts.get(&id) {
                    mine = self.mine(script, true);
                }
            }
            // A bare multisig is only ever watched.
            None if redeem && self.has_every_key(script) => mine = Mine::Spendable,
            _ => {}
        }
        if mine == Mine::No && self.watched.contains_key(script) {
            mine = Mine::Watched;
        }
        mine
    }

    /// Whether `script` is a multisig of the wallet's own keys only.
    fn has_every_key(&self, script: &[u8]) -> bool {
        match_multisig(script)
            .is_some_and(|(_, keys)| keys.iter().all(|key| self.own.contains_key(&hash160(key))))
    }

    /// Every script that is the wallet's, but for the usual ones of its own keys.
    // Core: wallet/scriptpubkeyman.cpp:1830 LegacyScriptPubKeyMan::GetScriptPubKeys
    fn rest(&self) -> BTreeSet<Script> {
        let ours = |mine| !matches!(mine, Mine::No | Mine::Invalid);
        let mut rest = BTreeSet::new();
        for (id, script) in &self.scripts {
            let paid = p2sh(id);
            if self.mine(script, false) == Mine::Spendable {
                if !matches!(extract_destination(script), Some(Destination::ScriptHash(_))) {
                    rest.insert(paid);
                }
            } else if match_multisig(script).is_some() && ours(self.mine(&paid, false)) {
                rest.insert(paid);
            }
        }
        rest.extend(
            self.watched
                .keys()
                .filter(|script| ours(self.mine(script, false)))
                .map(|script| script.to_vec()),
        );
        rest
    }

    /// The multisigs that the wallet knows and has no money in: it lacks a key and watches none.
    fn unwatched_multisigs(&self) -> impl Iterator<Item = &'a [u8]> {
        self.scripts.iter().filter_map(|(id, script)| {
            (match_multisig(script).is_some() && self.mine(&p2sh(id), false) == Mine::No)
                .then_some(*script)
        })
    }

    /// Whether the script was imported and nobody can spend it, so it goes nowhere.
    fn is_unspendable(&self, script: &[u8]) -> bool {
        self.watched.contains_key(script) && self.mine(script, false) == Mine::Invalid
    }
}

fn hd_path(coin: u32, internal: bool, index: u32) -> [u32; 5] {
    [HARDENED | 44, HARDENED | coin, HARDENED, internal.into(), index]
}

/// Takes out the transactions of the watched scripts; one that is of both stays, too.
///
/// Core looks at them one by one, so a spend that it saw before the coin (a watched address, then a
/// rescan) is missing from its new wallet, which then counts the coin as unspent. Here it is there.
/// Such a spend that pays none of the wallet's own scripts makes Core refuse the wallet.
fn split_txs(
    txs: &mut Vec<TxImport>,
    main: &HashSet<Script>,
    watched: &HashSet<Script>,
) -> Result<Vec<TxImport>, MigrateError> {
    let mut inputs = Vec::with_capacity(txs.len());
    let [mut main_coins, mut watched_coins] = [HashSet::new(), HashSet::new()];
    for tx in txs.iter() {
        let tx =
            read_tx(&mut Cursor::new(&tx.bytes)).map_err(|_| MigrateError::UnreadTransaction)?;
        let is_mine = |scripts: &HashSet<Script>, coins: &mut HashSet<OutPoint>| {
            let mut mine = false;
            for (vout, out) in (0..).zip(&tx.outputs) {
                if scripts.contains(out.script) {
                    mine = true;
                    // Core takes a spend as the wallet's by its amount.
                    if out.value > 0 {
                        coins.insert(OutPoint {
                            txid: tx.txid,
                            vout,
                        });
                    }
                }
            }
            mine
        };
        let (of_main, of_watched) =
            (is_mine(main, &mut main_coins), is_mine(watched, &mut watched_coins));
        inputs.push((tx.txid, tx.inputs, of_main, of_watched));
    }
    let (mut stay, mut moved) = (Vec::new(), Vec::new());
    for (tx, (txid, inputs, of_main, of_watched)) in std::mem::take(txs).into_iter().zip(inputs) {
        let of_main = of_main || inputs.iter().any(|coin| main_coins.contains(coin));
        match of_watched || inputs.iter().any(|coin| watched_coins.contains(coin)) {
            true if of_main => {
                moved.push(tx.clone());
                stay.push(tx);
            }
            true => moved.push(tx),
            false if of_main => stay.push(tx),
            false => return Err(MigrateError::Transaction(TxHash::from(txid))),
        }
    }
    *txs = stay;
    Ok(moved)
}
