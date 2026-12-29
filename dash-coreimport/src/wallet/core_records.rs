//! The way back: the records of a Dash Core v24 wallet, made of a whole wallet of the node's.
//!
//! [`core_records`] turns a [`WalletImport`] into what [`from_wallet`](super::plan::from_wallet)
//! reads one from. Written with [`RawWallet::write_dump`], they are a file that
//! `dash-wallet createfromdump` makes a wallet of, which dashd loads.
//!
//! What Core has no place for is a [`Note`].

use std::collections::{BTreeMap, HashMap, HashSet};

use dash_params::ChainSetup;
use dash_primitives::BlockHash;
use dash_signing::descriptor::{DescriptorCache, ParsedDescriptor};
use dash_signing::key_io::{KeyIoParams, encode_destination, extract_destination};
use dashd_wallet_api::{
    AddressPurpose, Birth, KeyImport, KeyOrigin, PhraseImport, RootImport, SeedImport,
    StoredTxState, TxImport, WalletImport, WalletKind, WatchImport,
};
use zeroize::Zeroizing;

use super::crypter::{
    ExtKey, HARDENED, KeyBytes, MAX_KDF_ROUNDS, MasterKey, MasterKeyRecord, SecretBytes,
    der_from_key, hash160, hash256,
};
use super::plan::{Note, p2pk};
use super::record::XPUB_SIZE;
use super::record_dump::hex;
use super::{RawRecord, RawWallet};
use crate::Hash256;
use crate::coin::write_compact_size;

/// The version records are written with, that of Dash Core v24.0.7.
// Core: clientversion.h CLIENT_VERSION
const CLIENT_VERSION: i32 = 240_007;
/// The version of `CHDChain` and `CHDPubKey`.
const HD_VERSION: i32 = 1;
// Core: walletdb.h CKeyMetadata
const META_VERSION: i32 = 12;
/// The most keys that are derived for the records.
const MAX_KEYS: u64 = 10_000_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordsError {
    #[error("a key of the wallet is not a secret key")]
    Key,
    #[error("the wallet's seed makes no keys")]
    Seed,
    #[error("the wallet counts {0} keys, too many to write")]
    TooManyKeys(u64),
    /// Never the text, which can have a secret key.
    #[error("a descriptor does not read")]
    Descriptor,
    #[error("a descriptor's scripts cannot be derived")]
    Underivable,
}

/// The key Core encrypts a wallet's secrets with, itself encrypted with the passphrase.
pub struct Encryption {
    master: MasterKey,
    record: MasterKeyRecord,
}

impl Encryption {
    /// `random` is the key and the salt of the passphrase, which is hashed `rounds` times. Core
    /// opens no wallet with 0 rounds, and this crate none with more than a file should have.
    pub fn new(passphrase: &[u8], random: &[u8; 40], rounds: u32) -> Self {
        let (master, record) =
            MasterKey::encrypted(passphrase, random, rounds.clamp(1, MAX_KDF_ROUNDS));
        Self {
            master,
            record,
        }
    }
}

/// The wallet as Core would store it. It is written without encryption unless `encryption` is
/// given; [`WalletImport::encrypt_with`] is not looked at.
pub fn core_records(
    wallet: &WalletImport,
    chain: &ChainSetup,
    io: &KeyIoParams,
    encryption: Option<&Encryption>,
) -> Result<(RawWallet, Vec<Note>), RecordsError> {
    let mut writer = Writer {
        io,
        coin_type: chain.addr_params.bip44_idx,
        encryption,
        records: Vec::new(),
        notes: Vec::new(),
    };
    writer.wallet(wallet)?;
    let descriptors = wallet.kind == WalletKind::Descriptor;
    if descriptors {
        writer.descriptors(wallet)?;
    } else {
        writer.legacy(wallet)?;
    }
    // In the order of a Berkeley DB file, which has a key once.
    writer.records.sort_by(|(a, _), (b, _)| a.expose().cmp(b.expose()));
    let mut lost = 0;
    writer.records.dedup_by(|(b, second), (a, first)| {
        lost += usize::from(a == b && first != second);
        a == b
    });
    if lost > 0 {
        writer.note(format!("{lost} records"), "Dash Core has one of the name; the first is kept");
    }
    let raw = RawWallet {
        network_magic: descriptors.then_some(chain.message_start),
        records: writer.records,
    };
    Ok((raw, writer.notes))
}

struct Writer<'a> {
    io: &'a KeyIoParams,
    coin_type: u32,
    encryption: Option<&'a Encryption>,
    records: Vec<RawRecord>,
    notes: Vec<Note>,
}

impl Writer<'_> {
    fn put(&mut self, name: &str, id: &[&[u8]], value: &[&[u8]]) {
        let name = var(name.as_bytes());
        let key = [&[name.expose()], id].concat().concat();
        self.records.push((SecretBytes::new(key), SecretBytes::new(value.concat())));
    }

    fn note(&mut self, item: String, text: &'static str) {
        self.notes.push(Note {
            item,
            text: text.into(),
        });
    }

    // ---- what both kinds have --------------------------------------------------------------

    fn wallet(&mut self, wallet: &WalletImport) -> Result<(), RecordsError> {
        self.put("version", &[], &[&CLIENT_VERSION.to_le_bytes()]);
        self.put("minversion", &[], &[&wallet.version.to_le_bytes()]);
        self.put("flags", &[], &[&wallet.flags.to_le_bytes()]);
        self.put("orderposnext", &[], &[&wallet.order_pos_next.to_le_bytes()]);
        if !wallet.best_block.is_empty() {
            self.put("bestblock", &[], &[&locator(&[])]);
            self.put("bestblock_nomerkle", &[], &[&locator(&wallet.best_block)]);
        }
        if let Some(encryption) = self.encryption {
            let MasterKeyRecord {
                crypted_key,
                salt,
                method,
                rounds,
            } = &encryption.record;
            self.put(
                "mkey",
                &[&1u32.to_le_bytes()],
                &[
                    var(crypted_key.expose()).expose(),
                    var(salt).expose(),
                    &method.to_le_bytes(),
                    &rounds.to_le_bytes(),
                    // The parameters of a method that Core never had.
                    &[0],
                ],
            );
        }
        for tx in &wallet.txs {
            self.put("tx", &[&hash256(&tx.bytes)], &[&transaction(tx)]);
        }
        for coin in &wallet.locked_coins {
            let index = coin.index().to_le_bytes();
            self.put("lockedutxo", &[coin.txid().as_bytes(), &index], &[b"1"]);
        }
        for entry in &wallet.address_book {
            let Some(address) = self.address(&entry.script) else {
                continue;
            };
            if let Some(label) = &entry.label {
                self.put("name", &[&address], &[var(label.as_bytes()).expose()]);
            }
            if let Some(purpose) = entry.purpose {
                let purpose: &[u8] = match purpose {
                    AddressPurpose::Receive => b"receive",
                    AddressPurpose::Send => b"send",
                    AddressPurpose::Refund => b"refund",
                };
                self.put("purpose", &[&address], &[var(purpose).expose()]);
            }
        }
        for (script, key, value) in &wallet.dest_data {
            if let Some(address) = self.address(script) {
                self.put(
                    "destdata",
                    &[&address, var(key.as_bytes()).expose()],
                    &[var(value).expose()],
                );
            }
        }
        for (table, key, value) in &wallet.ext {
            match table.0 {
                name @ ("cj_salt" | "cj_pending_obs") => self.put(name, &[], &[value]),
                "gov_objects" => self.put("g_object", &[key], &[value]),
                "platform_data" => {
                    self.put("platform_data", &[var(key).expose()], &[var(value).expose()]);
                }
                // What an import left out.
                "imp_report" => {}
                name => self.note(format!("the table {name}"), "Dash Core has none like it"),
            }
        }
        Ok(())
    }

    /// The address of a script as a record's text.
    fn address(&mut self, script: &[u8]) -> Option<Vec<u8>> {
        let Some(destination) = extract_destination(script) else {
            self.note("an address book entry".to_owned(), "its script has no address");
            return None;
        };
        Some(var(encode_destination(&destination, self.io).as_bytes()).expose().to_vec())
    }

    /// `CPrivKey` and the hash that saves Core a check, or the encrypted key.
    fn key_value(&self, key: &KeyBytes, pubkey: &[u8]) -> (SecretBytes, Hash256) {
        match self.encryption {
            Some(encryption) => {
                let sealed = encryption.master.encrypt(key.expose(), &hash256(pubkey));
                (var(sealed.expose()), hash256(sealed.expose()))
            }
            None => {
                let der = der_from_key(key, pubkey.len() == 33);
                let both = SecretBytes::new([pubkey, der.expose()].concat());
                (var(der.expose()), hash256(both.expose()))
            }
        }
    }

    /// A seed, or a text that goes with one or with a key. Core leaves an empty one as it is.
    fn text(&self, text: &[u8], owner: &Hash256) -> SecretBytes {
        match self.encryption {
            Some(encryption) if !text.is_empty() => {
                var(encryption.master.encrypt(text, owner).expose())
            }
            _ => var(text),
        }
    }

    fn phrase(&self, phrase: Option<&PhraseImport>, owner: &Hash256) -> [SecretBytes; 2] {
        let texts = phrase.map(|phrase| [&phrase.mnemonic, &phrase.passphrase]);
        let texts = texts.map_or([&b""[..]; 2], |texts| texts.map(|text| text.as_bytes()));
        texts.map(|text| self.text(text, owner))
    }

    // ---- legacy wallets --------------------------------------------------------------------

    fn legacy(&mut self, wallet: &WalletImport) -> Result<(), RecordsError> {
        let derived = match &wallet.seed {
            Some(seed) => self.hd_chain(seed, wallet)?,
            None => HashSet::new(),
        };
        for key in &wallet.keys {
            self.key(key)?;
        }
        let watched: HashSet<&[u8]> = wallet
            .watch
            .iter()
            .filter_map(|watch| match watch {
                WatchImport::Script {
                    script,
                    ..
                } => Some(&script[..]),
                _ => None,
            })
            .collect();
        for watch in &wallet.watch {
            match watch {
                // Its origin is with the key of the chain.
                WatchImport::PubKey {
                    pubkey,
                    ..
                } if derived.contains(pubkey) => {}
                // Core knows it by the script that pays to it.
                WatchImport::PubKey {
                    pubkey,
                    origin,
                    birth,
                } => {
                    if !watched.contains(&p2pk(pubkey)[..]) {
                        self.note(
                            format!("public key {}", hex(pubkey)),
                            "Dash Core knows no key whose script it does not watch",
                        );
                    }
                    if origin.is_some() {
                        self.put(
                            "keymeta",
                            &[var(pubkey).expose()],
                            &[&meta(*birth, origin.as_ref())],
                        );
                    }
                }
                WatchImport::Script {
                    script,
                    birth,
                } => {
                    let id = var(script);
                    self.put("watchs", &[id.expose()], &[b"1"]);
                    self.put("watchmeta", &[id.expose()], &[&meta(*birth, None)]);
                }
                WatchImport::Origin {
                    pubkey,
                    origin,
                } => self.put(
                    "keymeta",
                    &[var(pubkey).expose()],
                    &[&meta(Birth::Time(0), Some(origin))],
                ),
                WatchImport::RedeemScript {
                    script,
                    ..
                } => self.put("cscript", &[&hash160(script)], &[var(script).expose()]),
            }
        }
        for key in &wallet.key_pool {
            self.put(
                "pool",
                &[&key.index.to_le_bytes()],
                &[
                    &CLIENT_VERSION.to_le_bytes(),
                    &key.created.to_le_bytes(),
                    var(&key.pubkey).expose(),
                    &[key.internal.into()],
                ],
            );
        }
        Ok(())
    }

    fn key(&mut self, key: &KeyImport) -> Result<(), RecordsError> {
        let secret = KeyBytes::new(&*key.secret).ok_or(RecordsError::Key)?;
        let pubkey = secret.public_key(key.compressed);
        let id = var(&pubkey);
        let (value, hash) = self.key_value(&secret, &pubkey);
        let name = if self.encryption.is_some() {
            "ckey"
        } else {
            "key"
        };
        self.put(name, &[id.expose()], &[value.expose(), &hash]);
        self.put("keymeta", &[id.expose()], &[&meta(key.birth, key.origin.as_ref())]);
        Ok(())
    }

    /// The chain, and a record for each key derived from it. Returns the public keys.
    // Core: wallet/scriptpubkeyman.cpp AddHDPubKey, wallet/hdchain.cpp DeriveChildExtKey
    fn hd_chain(
        &mut self,
        seed: &SeedImport,
        wallet: &WalletImport,
    ) -> Result<HashSet<Vec<u8>>, RecordsError> {
        let RootImport::Seed(root) = &seed.root else {
            return Err(RecordsError::Seed);
        };
        let root = root.as_bytes();
        let id = hash256(root);
        let mut accounts: BTreeMap<u32, [u32; 2]> = BTreeMap::new();
        for counter in &wallet.hd_counters {
            accounts.entry(counter.account).or_default()[usize::from(counter.internal)] =
                counter.next_index;
        }
        let keys = accounts.values().flatten().map(|&n| u64::from(n)).sum();
        if keys > MAX_KEYS {
            return Err(RecordsError::TooManyKeys(keys));
        }
        let mut counters = Vec::new();
        write_compact_size(&mut counters, accounts.len() as u64);
        for (account, [external, internal]) in &accounts {
            for number in [account, external, internal] {
                counters.extend_from_slice(&number.to_le_bytes());
            }
        }
        let [mnemonic, passphrase] = self.phrase(seed.phrase.as_ref(), &id);
        let sealed = self.text(root, &id);
        let (name, crypted) = match self.encryption {
            Some(_) => ("chdchain", 1),
            None => ("hdchain", 0),
        };
        self.put(
            name,
            &[],
            &[
                &HD_VERSION.to_le_bytes(),
                &id,
                &[crypted],
                sealed.expose(),
                mnemonic.expose(),
                passphrase.expose(),
                &counters,
            ],
        );

        let times: BTreeMap<&[u8], i64> =
            wallet.hd_key_times.iter().map(|(key, time)| (&key[..], *time)).collect();
        // An import can have given a key another origin than the chain's.
        let origins: HashMap<&[u8], &KeyOrigin> = wallet
            .watch
            .iter()
            .filter_map(|watch| match watch {
                WatchImport::PubKey {
                    pubkey,
                    origin: Some(origin),
                    ..
                } => Some((&pubkey[..], origin)),
                _ => None,
            })
            .collect();
        let mut derived = HashSet::new();
        let master = ExtKey::master(root).ok_or(RecordsError::Seed)?;
        let fingerprint = master.fingerprint();
        for (account, counters) in accounts {
            for (change, count) in (0u32..).zip(counters) {
                let path = [HARDENED | 44, HARDENED | self.coin_type, HARDENED | account, change];
                let parent = master.descend(&path).ok_or(RecordsError::Seed)?;
                let parent_id = parent.fingerprint();
                for index in 0..count {
                    let child = parent.child(index).ok_or(RecordsError::Seed)?;
                    let xpub = child.xpub(5, &parent_id, index);
                    let pubkey = &xpub[XPUB_SIZE - 33..];
                    let key = var(pubkey);
                    self.put(
                        "hdpubkey",
                        &[key.expose()],
                        &[
                            &HD_VERSION.to_le_bytes(),
                            var(&xpub).expose(),
                            &id,
                            &account.to_le_bytes(),
                            &change.to_le_bytes(),
                        ],
                    );
                    let birth = Birth::Time(times.get(pubkey).copied().unwrap_or(0));
                    let own = KeyOrigin {
                        fingerprint,
                        path: [&path[..], &[index]].concat(),
                    };
                    let origin = origins.get(pubkey).copied().unwrap_or(&own);
                    self.put("keymeta", &[key.expose()], &[&meta(birth, Some(origin))]);
                    derived.insert(pubkey.to_vec());
                }
            }
        }
        Ok(derived)
    }

    // ---- descriptor wallets ----------------------------------------------------------------

    fn descriptors(&mut self, wallet: &WalletImport) -> Result<(), RecordsError> {
        let master = match wallet.seed.as_ref().map(|seed| &seed.root) {
            Some(RootImport::MasterKey {
                secret,
                ..
            }) => Some(KeyBytes::new(&**secret).ok_or(RecordsError::Key)?.public_key(true)),
            Some(RootImport::Seed(seed)) => {
                let master = ExtKey::master(seed.as_bytes()).ok_or(RecordsError::Seed)?;
                Some(master.key.public_key(true))
            }
            None => None,
        };
        let phrase = wallet.seed.as_ref().and_then(|seed| seed.phrase.as_ref());
        let mut has_root = false;
        let mut keys = 0;
        for (import, _) in &wallet.descriptors {
            let mut desc = ParsedDescriptor::parse(&import.descriptor, self.io, false)
                .map_err(|_| RecordsError::Descriptor)?;
            let (start, end) = import.range.unwrap_or((0, 1));
            if start < 0 || end < start {
                return Err(RecordsError::Underivable);
            }
            let range = start as u32..end as u32;
            keys += range.len() as u64;
            if keys > MAX_KEYS {
                return Err(RecordsError::TooManyKeys(keys));
            }
            let mut cache = DescriptorCache::default();
            for index in range.clone() {
                desc.expand_and_cache(index, &mut cache).ok_or(RecordsError::Underivable)?;
            }
            let text = desc.to_string(self.io);
            let id = desc.id(self.io);
            if import.label.as_ref().is_some_and(|label| !label.is_empty()) {
                self.note(format!("descriptor {}", hex(&id)), "its label is not written");
            }
            self.put(
                "walletdescriptor",
                &[&id],
                &[
                    var(text.as_bytes()).expose(),
                    &created(import.timestamp).to_le_bytes(),
                    &import.next_index.unwrap_or(0).to_le_bytes(),
                    &start.to_le_bytes(),
                    &end.to_le_bytes(),
                ],
            );
            if import.active {
                let name = if import.internal {
                    "activeinternalspk"
                } else {
                    "activeexternalspk"
                };
                self.put(name, &[], &[&id]);
            }
            self.cache(&id, &cache);
            for index in range {
                let xpubs = desc.hardened_xpubs(index).ok_or(RecordsError::Underivable)?;
                for (number, xpub) in xpubs {
                    self.put(
                        "walletdescriptorcache",
                        &[&id, &number.to_le_bytes(), &index.to_le_bytes()],
                        &[var(&xpub.encode()).expose()],
                    );
                }
            }
            for key in desc.take_keys().into_values() {
                let secret =
                    key.secret.with(|key| KeyBytes::new(&*Zeroizing::new(key.to_secret_bytes())));
                let secret = secret.flatten().ok_or(RecordsError::Descriptor)?;
                let pubkey = secret.public_key(key.compressed);
                let owner = hash256(&pubkey);
                let (value, hash) = self.key_value(&secret, &pubkey);
                let is_root = master.as_ref() == Some(&pubkey);
                has_root |= is_root;
                let phrase = phrase.filter(|_| is_root);
                let [mnemonic, passphrase] = self.phrase(phrase, &owner);
                let key = var(&pubkey);
                let texts = [mnemonic.expose(), passphrase.expose()];
                if self.encryption.is_some() {
                    let value = [&[value.expose()], &texts[..]].concat();
                    self.put("walletdescriptorckey", &[&id, key.expose()], &value);
                } else {
                    let value = [&[value.expose(), &hash[..]], &texts[..]].concat();
                    self.put("walletdescriptorkey", &[&id, key.expose()], &value);
                }
            }
        }
        if wallet.seed.is_some() && !has_root {
            self.note(
                "the wallet's seed".to_owned(),
                "no descriptor is of it, and Dash Core keeps none",
            );
        }
        Ok(())
    }

    /// The extended public keys that Core derives the scripts from at each load.
    fn cache(&mut self, id: &Hash256, cache: &DescriptorCache) {
        // Kind, key expression and key.
        const ENTRY: usize = 1 + 4 + XPUB_SIZE;
        for entry in cache.encode_xpubs().as_chunks::<ENTRY>().0 {
            let name = match entry[0] {
                0 => "walletdescriptorcache",
                _ => "walletdescriptorlhcache",
            };
            let number = u32::from_be_bytes(*entry[1..].first_chunk().expect("4 bytes"));
            self.put(name, &[id, &number.to_le_bytes()], &[var(&entry[5..]).expose()]);
        }
    }
}

/// A byte vector or a string as Core serializes it.
fn var(bytes: &[u8]) -> SecretBytes {
    let mut size = Vec::new();
    write_compact_size(&mut size, bytes.len() as u64);
    SecretBytes::new([&size, bytes].concat())
}

// Core: primitives/block.h CBlockLocator
fn locator(blocks: &[BlockHash]) -> Vec<u8> {
    let mut out = CLIENT_VERSION.to_le_bytes().to_vec();
    write_compact_size(&mut out, blocks.len() as u64);
    blocks.iter().for_each(|block| out.extend_from_slice(block.as_bytes()));
    out
}

fn created(birth: Birth) -> i64 {
    match birth {
        Birth::Time(time) => time,
        // Core's oldest.
        Birth::Genesis | Birth::Height(_) => 1,
    }
}

/// `CKeyMetadata`.
fn meta(birth: Birth, origin: Option<&KeyOrigin>) -> Vec<u8> {
    let mut out = [&META_VERSION.to_le_bytes()[..], &created(birth).to_le_bytes()].concat();
    out.extend_from_slice(&origin.map(|origin| origin.fingerprint).unwrap_or_default());
    let path = origin.map(|origin| &origin.path[..]).unwrap_or_default();
    write_compact_size(&mut out, path.len() as u64);
    path.iter().for_each(|step| out.extend_from_slice(&step.to_le_bytes()));
    out.push(origin.is_some().into());
    out
}

// Core: wallet/transaction.h CWalletTx::Serialize
fn transaction(tx: &TxImport) -> Vec<u8> {
    let (block, index) = match tx.state {
        StoredTxState::Confirmed {
            block,
            pos,
        } => (*block.as_bytes(), pos as i32),
        StoredTxState::Conflicted {
            block,
        } => (*block.as_bytes(), -1),
        StoredTxState::Inactive {
            abandoned: false,
        } => ([0; 32], 0),
        StoredTxState::Inactive {
            abandoned: true,
        } => {
            let mut one = [0; 32];
            one[0] = 1;
            (one, -1)
        }
    };
    let mut out = tx.bytes.clone();
    out.extend_from_slice(&block);
    out.push(0); // vMerkleBranch
    out.extend_from_slice(&index.to_le_bytes());
    out.push(0); // vtxPrev
    let mut values: BTreeMap<&[u8], Vec<u8>> =
        tx.values.iter().map(|(name, value)| (name.as_bytes(), value.clone().into())).collect();
    values.insert(b"fromaccount", Vec::new());
    if let Some(order) = tx.order_pos {
        values.insert(b"n", order.to_string().into());
    }
    if tx.time_smart != 0 {
        values.insert(b"timesmart", tx.time_smart.to_string().into());
    }
    write_pairs(&mut out, values.iter().map(|(name, value)| (*name, &value[..])));
    write_pairs(&mut out, tx.order_form.iter().map(|(a, b)| (a.as_bytes(), b.as_bytes())));
    // fTimeReceivedIsTxTime, which Core sets for what it sends and never reads.
    out.extend_from_slice(&u32::from(tx.from_me).to_le_bytes());
    out.extend_from_slice(&tx.time_received.to_le_bytes());
    out.extend_from_slice(&[tx.from_me.into(), 0]);
    out
}

fn write_pairs<'t>(out: &mut Vec<u8>, pairs: impl ExactSizeIterator<Item = (&'t [u8], &'t [u8])>) {
    write_compact_size(out, pairs.len() as u64);
    for text in pairs.flat_map(|(name, value)| [name, value]) {
        write_compact_size(out, text.len() as u64);
        out.extend_from_slice(text);
    }
}
