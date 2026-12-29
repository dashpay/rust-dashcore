//! Core's wallet, assembled from its records as `WalletBatch::LoadWallet` does, with a report of
//! every record that has no place in it.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashSet};

use super::crypter::{
    ExtKey, KeyBytes, MAX_KDF_ROUNDS, MasterKey, MasterKeyRecord, SecretBytes, hash160, hash256,
    key_from_der, mnemonic_to_seed,
};
use super::record::{
    CacheKind, CachedXpub, Decoded, DescriptorRecord, DescriptorSecret, HdChain, HdPubKey, KeyMeta,
    PoolKey, PubKey, Record, WalletTx, XPUB_SIZE, decode, holds_keys, is_legacy_type,
    is_read_by_name, type_name,
};
use super::{MAX_RECORDS, RawWallet, WalletError};
use crate::Hash256;
use crate::tx::OutPoint;

const TOO_MANY_TEXTS: &str = "its transactions have too many texts";

/// The newest wallet version v24 opens.
// Core: walletutil.h FEATURE_LATEST
pub(super) const FEATURE_LATEST: i32 = 120_200;
/// A script above this never went into Core's keystore.
// Core: script/script.h MAX_SCRIPT_ELEMENT_SIZE
pub(super) const MAX_REDEEM_SCRIPT: usize = 520;
pub(super) const SCRIPT_TOO_LONG: &str = "a redeem script too long to be spent";

/// The wallet flags Core v24 knows.
// Core: walletutil.h WalletFlags
pub mod flags {
    pub const AVOID_REUSE: u64 = 1;
    pub const KEY_ORIGIN_METADATA: u64 = 1 << 1;
    pub const LAST_HARDENED_XPUB_CACHED: u64 = 1 << 2;
    pub const DISABLE_PRIVATE_KEYS: u64 = 1 << 32;
    pub const BLANK_WALLET: u64 = 1 << 33;
    pub const DESCRIPTORS: u64 = 1 << 34;
    pub const EXTERNAL_SIGNER: u64 = 1 << 35;
    /// Unknown flags above bit 31 make Core refuse a wallet.
    pub(super) const KNOWN_REQUIRED: u64 =
        DISABLE_PRIVATE_KEYS | BLANK_WALLET | DESCRIPTORS | EXTERNAL_SIGNER;
}

/// A secret key as the file has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredKey {
    Plain(KeyBytes),
    /// Until [`CoreWallet::unlock`].
    Encrypted(SecretBytes),
}

impl StoredKey {
    pub fn plain(&self) -> Option<&KeyBytes> {
        match self {
            Self::Plain(key) => Some(key),
            Self::Encrypted(_) => None,
        }
    }
}

/// A key of a descriptor. When it is encrypted, so are its phrase and passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorKey {
    pub pubkey: PubKey,
    pub key: StoredKey,
    /// Empty when Core has no phrase for the key.
    pub mnemonic: SecretBytes,
    pub mnemonic_passphrase: SecretBytes,
}

impl DescriptorKey {
    /// Whether the phrase makes this key: it is the BIP32 master key of the phrase's seed. `None`
    /// without a phrase, or while the key is encrypted.
    pub fn phrase_matches(&self) -> Option<bool> {
        let key = self.key.plain().filter(|_| !self.mnemonic.is_empty())?;
        let seed = mnemonic_to_seed(self.mnemonic.expose(), self.mnemonic_passphrase.expose());
        Some(ExtKey::master(seed.expose()).is_some_and(|master| master.key == *key))
    }
}

impl HdChain {
    /// Whether the phrase makes the seed. `None` without a phrase, or while encrypted.
    pub fn phrase_matches(&self) -> Option<bool> {
        if self.encrypted || self.mnemonic.is_empty() {
            return None;
        }
        let seed = mnemonic_to_seed(self.mnemonic.expose(), self.mnemonic_passphrase.expose());
        Some(seed == self.seed)
    }
}

/// A descriptor with everything the wallet stores about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    pub record: DescriptorRecord,
    pub keys: Vec<DescriptorKey>,
    /// By key expression.
    pub parent_xpubs: BTreeMap<u32, [u8; XPUB_SIZE]>,
    pub last_hardened_xpubs: BTreeMap<u32, [u8; XPUB_SIZE]>,
    /// By key expression and index.
    pub derived_xpubs: BTreeMap<(u32, u32), [u8; XPUB_SIZE]>,
}

/// The keys and scripts of a legacy wallet. Watched scripts may name any output; `scripts` are the
/// redeem scripts it can sign for or was told of.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyKeys {
    pub keys: BTreeMap<PubKey, StoredKey>,
    pub key_meta: BTreeMap<PubKey, KeyMeta>,
    pub hd_chain: Option<HdChain>,
    pub hd_pubkeys: Vec<HdPubKey>,
    pub pool: Vec<PoolKey>,
    pub scripts: Vec<Vec<u8>>,
    pub watch_scripts: Vec<Vec<u8>>,
    pub script_meta: BTreeMap<Vec<u8>, KeyMeta>,
}

/// What the address book has for one address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressEntry {
    /// `None` for change: Core gives every address it handed out a label, if only an empty one.
    pub label: Option<Vec<u8>>,
    /// `send`, `receive`, `refund`.
    pub purpose: Option<Vec<u8>>,
    /// Spent from before, in a wallet that avoids reuse.
    pub used: bool,
    /// Payment requests the GUI saved, by number.
    pub receive_requests: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// CoinJoin's own records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoinJoinState {
    /// Decides how many extra rounds each coin gets.
    pub salt: Option<SecretBytes>,
    /// Coins a mix may have spent, and since when.
    pub pending: BTreeMap<(Hash256, u32), i64>,
}

/// A record that has no place in [`CoreWallet`], or that lost something on the way in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmapped {
    /// The record's place in the database, from 0.
    pub position: usize,
    /// The type name, escaped and cut; empty if there is none.
    pub kind: String,
    pub reason: Reason,
}

impl Unmapped {
    /// Whether Core loads the wallet with a warning for this record.
    // Core: wallet/walletdb.cpp:350 ReadKeyValue
    pub fn core_warns(&self) -> bool {
        match self.reason {
            // Core reads these apart from the others, and goes on without them.
            Reason::Malformed(_) => !matches!(
                self.kind.as_str(),
                "bestblock"
                    | "bestblock_nomerkle"
                    | "minversion"
                    | "version"
                    | "cj_salt"
                    | "ps_salt"
                    | "cj_pending_obs"
            ),
            Reason::OldKey => true,
            Reason::Contradicts(_) => {
                matches!(self.kind.as_str(), "tx" | "activeexternalspk" | "activeinternalspk")
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Reason {
    #[error("a record type Dash Core v24 does not know")]
    UnknownType,
    #[error("a record type nothing has read for years")]
    Obsolete,
    #[error("a key in the format of 2011, which Dash Core v24 cannot read either")]
    OldKey,
    #[error("{0}")]
    Malformed(String),
    #[error("its key is longer than the one Dash Core reads")]
    LongKey,
    #[error("{0} bytes after the end of the record")]
    TrailingBytes(usize),
    #[error("{0}")]
    Contradicts(&'static str),
}

/// What became of the database's records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Records read, by type name. The others are the [`Reason::Malformed`] and
    /// [`Reason::LongKey`] ones.
    pub read: BTreeMap<String, usize>,
    pub unmapped: Vec<Unmapped>,
}

/// A Core wallet's content. Secrets stay encrypted until [`unlock`](Self::unlock).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoreWallet {
    /// The network's message start, which only SQLite wallets record.
    pub network_magic: Option<[u8; 4]>,
    pub flags: u64,
    pub min_version: Option<i32>,
    /// The last client that opened the wallet.
    pub client_version: Option<i32>,
    pub master_keys: BTreeMap<u32, MasterKeyRecord>,
    pub legacy: LegacyKeys,
    pub descriptors: BTreeMap<Hash256, Descriptor>,
    /// The descriptor new receiving addresses come from.
    pub active_external: Option<Hash256>,
    /// The same for change.
    pub active_internal: Option<Hash256>,
    /// By address, as text.
    pub address_book: BTreeMap<Vec<u8>, AddressEntry>,
    pub txs: BTreeMap<Hash256, WalletTx>,
    pub next_order: Option<i64>,
    pub locked_coins: Vec<OutPoint>,
    /// Block hashes from the last one the wallet saw, back towards genesis.
    pub best_block: Vec<Hash256>,
    pub coinjoin: CoinJoinState,
    /// Governance objects made here, as Core serializes them, by hash.
    pub governance_objects: BTreeMap<Hash256, Vec<u8>>,
    pub platform_data: BTreeMap<Vec<u8>, Vec<u8>>,
    pub report: Report,
}

/// Records that only make sense once all the others are in.
#[derive(Default)]
struct Pending {
    caches: Vec<(usize, CachedXpub)>,
    keys: Vec<(DescriptorSecret, StoredKey)>,
    /// `bestblock`, which wins over `bestblock_nomerkle` unless it is empty.
    best_block: Vec<Hash256>,
    old_salt: Option<SecretBytes>,
    /// The texts of all transactions, which take many times their size in memory.
    texts: usize,
}

impl CoreWallet {
    /// Assembles the wallet. It fails where Core refuses to load it: a record that may hold a key
    /// is damaged, or the wallet needs something v24 does not know. Anything else that does not fit
    /// is left out and reported.
    ///
    /// It also fails where Core loads a wallet that no Core wrote: one it can never unlock
    /// ([`WalletError::MixedEncryption`]), two records with one key, a second HD chain, flags that
    /// are cut off, a seed that is not the chain's, or a plain key that is not its public key's
    /// (Core trusts the checksum).
    ///
    /// A phrase is not checked against its key or seed, here or by [`unlock`](Self::unlock): that
    /// takes 2048 rounds of HMAC each, and a file may have millions. Whoever relies on a phrase asks
    /// [`DescriptorKey::phrase_matches`] or [`HdChain::phrase_matches`].
    pub fn load(raw: &RawWallet) -> Result<Self, WalletError> {
        let mut wallet = Self {
            network_magic: raw.network_magic,
            ..Self::default()
        };
        let mut pending = Pending::default();
        let mut keys = HashSet::with_capacity(raw.records.len());
        let mut deferred = Vec::with_capacity(raw.records.len());
        // Core reads these two first: they decide how to treat the rest.
        for (position, (key, value)) in raw.records.iter().enumerate() {
            if !keys.insert(key.expose()) {
                return Err(WalletError::DuplicateRecord(position));
            }
            match type_name(key.expose()) {
                Ok(b"flags" | b"minversion") => {
                    wallet.add(position, key.expose(), value.expose(), &mut pending)?;
                }
                _ => deferred.push((position, key, value)),
            }
        }
        for (position, key, value) in deferred {
            wallet.add(position, key.expose(), value.expose(), &mut pending)?;
        }
        wallet.finish(pending)?;
        Ok(wallet)
    }

    pub fn is_descriptor_wallet(&self) -> bool {
        self.flags & flags::DESCRIPTORS != 0
    }

    pub fn is_encrypted(&self) -> bool {
        !self.master_keys.is_empty()
    }

    fn unmapped(&mut self, position: usize, kind: &[u8], reason: Reason) {
        self.report.unmapped.push(Unmapped {
            position,
            kind: printable(kind),
            reason,
        });
    }

    // Core: walletdb.cpp WalletBatch::LoadWallet and ReadKeyValue
    fn add(
        &mut self,
        position: usize,
        key: &[u8],
        value: &[u8],
        pending: &mut Pending,
    ) -> Result<(), WalletError> {
        let kind = match type_name(key) {
            Ok(kind) => kind,
            Err(error) => {
                self.unmapped(position, b"", Reason::Malformed(error.to_string()));
                return Ok(());
            }
        };
        if self.is_descriptor_wallet() && is_legacy_type(kind) {
            return Err(WalletError::LegacyRecord(printable(kind)));
        }
        if is_read_by_name(kind) && key.len() != 1 + kind.len() {
            self.unmapped(position, kind, Reason::LongKey);
            return Ok(());
        }
        let corrupt = |reason: &str| WalletError::Corrupt {
            kind: printable(kind),
            position,
            reason: reason.to_owned(),
        };
        let Decoded {
            record,
            trailing,
        } = match decode(key, value) {
            Ok(decoded) => decoded,
            Err(error) if holds_keys(kind) => return Err(corrupt(&error.to_string())),
            Err(_) if kind == b"walletdescriptor" => return Err(WalletError::UnknownDescriptor),
            Err(_) if kind == b"flags" => return Err(corrupt("no wallet flags")),
            Err(error) => {
                self.unmapped(position, kind, Reason::Malformed(error.to_string()));
                return Ok(());
            }
        };
        if trailing != 0 {
            self.unmapped(position, kind, Reason::TrailingBytes(trailing));
        }
        *self.report.read.entry(printable(kind)).or_default() += 1;
        let contradicts = |why| Some(Reason::Contradicts(why));
        let problem = match record {
            Record::Flags(bits) => {
                if bits >> 32 & !(flags::KNOWN_REQUIRED >> 32) != 0 {
                    return Err(WalletError::UnknownFlags(bits));
                }
                self.flags = bits;
                None
            }
            Record::MinVersion(version) => {
                if version > FEATURE_LATEST {
                    return Err(WalletError::TooNew(version));
                }
                self.min_version = Some(version);
                None
            }
            Record::ClientVersion(version) => {
                self.client_version = Some(version);
                None
            }
            Record::Label {
                address,
                label,
            } => {
                self.address_book.entry(address).or_default().label = Some(label);
                None
            }
            Record::Purpose {
                address,
                purpose,
            } => {
                self.address_book.entry(address).or_default().purpose = Some(purpose);
                None
            }
            Record::AddressData {
                address,
                key,
                value,
            } => {
                if key == b"used" {
                    self.address_book.entry(address).or_default().used = true;
                    None
                } else if let Some(number) = key.strip_prefix(b"rr") {
                    let entry = self.address_book.entry(address).or_default();
                    entry.receive_requests.insert(number.to_vec(), value);
                    None
                } else {
                    contradicts("address data of a kind Dash Core v24 does not read")
                }
            }
            Record::Tx {
                hash,
                tx,
            } => match self.txs.entry(hash) {
                _ if tx.txid != hash => {
                    contradicts("the transaction is not the one it is stored under")
                }
                Entry::Occupied(_) => return Err(corrupt("a second one of its transaction")),
                Entry::Vacant(place) => {
                    pending.texts += tx.values.len() + tx.order_form.len();
                    if pending.texts > MAX_RECORDS {
                        return Err(WalletError::Container(TOO_MANY_TEXTS.to_owned()));
                    }
                    place.insert(*tx);
                    None
                }
            },
            Record::Key {
                pubkey,
                der,
                checksum,
            } => {
                let key = plain_key(&pubkey, &der, checksum).map_err(corrupt)?;
                self.legacy.keys.insert(pubkey, StoredKey::Plain(key));
                None
            }
            Record::CryptedKey {
                pubkey,
                ciphertext,
                checksum,
            } => {
                if checksum.is_some_and(|checksum| checksum != hash256(ciphertext.expose())) {
                    return Err(corrupt("the checksum does not match"));
                }
                self.legacy.keys.insert(pubkey, StoredKey::Encrypted(ciphertext));
                None
            }
            Record::MasterKey {
                id,
                key,
            } => {
                if self.master_keys.insert(id, key).is_some() {
                    return Err(corrupt("a second master key with its number"));
                }
                None
            }
            Record::HdChain(chain) => {
                if self.legacy.hd_chain.is_some() {
                    return Err(corrupt("a second HD chain"));
                }
                if !chain.encrypted && chain.id != hash256(chain.seed.expose()) {
                    return Err(corrupt("the seed is not the chain's"));
                }
                self.legacy.hd_chain = Some(chain);
                None
            }
            Record::HdPubKey(key) => {
                self.legacy.hd_pubkeys.push(key);
                None
            }
            Record::KeyMeta {
                pubkey,
                meta,
            } => {
                self.legacy.key_meta.insert(pubkey, meta);
                None
            }
            Record::Pool(key) => {
                self.legacy.pool.push(key);
                None
            }
            Record::Script {
                id,
                script,
            } => {
                if script.len() > MAX_REDEEM_SCRIPT {
                    contradicts(SCRIPT_TOO_LONG)
                } else {
                    // Core never checks the hash; the script is what counts.
                    let matches = id == hash160(&script);
                    self.legacy.scripts.push(script);
                    (!matches).then_some(Reason::Contradicts("the script's hash is another's"))
                }
            }
            Record::WatchScript {
                script,
                watched,
            } => {
                if watched {
                    self.legacy.watch_scripts.push(script);
                    None
                } else {
                    contradicts("a watched script that is turned off")
                }
            }
            Record::WatchMeta {
                script,
                meta,
            } => {
                self.legacy.script_meta.insert(script, meta);
                None
            }
            Record::Descriptor(record) => {
                let id = record.id;
                let descriptor = Descriptor {
                    record,
                    keys: Vec::new(),
                    parent_xpubs: BTreeMap::new(),
                    last_hardened_xpubs: BTreeMap::new(),
                    derived_xpubs: BTreeMap::new(),
                };
                self.descriptors.insert(id, descriptor);
                None
            }
            Record::DescriptorCache(cached) => {
                pending.caches.push((position, cached));
                None
            }
            Record::DescriptorKey {
                secret,
                checksum,
            } => {
                let key =
                    plain_key(&secret.pubkey, &secret.key, Some(checksum)).map_err(corrupt)?;
                pending.keys.push((secret, StoredKey::Plain(key)));
                None
            }
            Record::DescriptorCryptedKey(mut secret) => {
                let key = StoredKey::Encrypted(std::mem::take(&mut secret.key));
                pending.keys.push((secret, key));
                None
            }
            Record::ActiveDescriptor {
                internal,
                id,
            } => {
                let active = if internal {
                    &mut self.active_internal
                } else {
                    &mut self.active_external
                };
                if active.is_some() {
                    contradicts("a second active descriptor; Dash Core keeps the first")
                } else {
                    *active = Some(id);
                    None
                }
            }
            Record::LockedCoin(coin) => {
                self.locked_coins.push(coin);
                None
            }
            Record::BestBlock {
                nomerkle: false,
                locator,
            } => {
                pending.best_block = locator;
                None
            }
            Record::BestBlock {
                nomerkle: true,
                locator,
            } => {
                self.best_block = locator;
                None
            }
            Record::OrderNext(next) => {
                self.next_order = Some(next);
                None
            }
            Record::CoinJoinSalt(salt) => {
                self.coinjoin.salt = Some(salt);
                None
            }
            Record::PrivateSendSalt(salt) => {
                pending.old_salt = Some(salt);
                None
            }
            Record::CoinJoinPending(coins) => {
                self.coinjoin.pending = coins;
                None
            }
            Record::GovernanceObject {
                hash,
                object,
            } => {
                self.governance_objects.insert(hash, object);
                None
            }
            Record::PlatformData {
                key,
                value,
            } => {
                self.platform_data.insert(key, value);
                None
            }
            // Only its validity matters, to Core too.
            Record::DefaultKey => None,
            Record::OldKey => Some(Reason::OldKey),
            Record::Obsolete => Some(Reason::Obsolete),
            Record::Unknown => Some(Reason::UnknownType),
        };
        if let Some(reason) = problem {
            self.unmapped(position, kind, reason);
        }
        Ok(())
    }

    fn finish(&mut self, pending: Pending) -> Result<(), WalletError> {
        // Core loads encrypted keys whose master key is gone, and never finds them again; it loads
        // plain keys beside a master key, and can never unlock that wallet.
        let encrypted = self.is_encrypted();
        let fits = |key: &StoredKey| matches!(key, StoredKey::Encrypted(_)) == encrypted;
        let all_fit =
            self.legacy.keys.values().all(fits) && pending.keys.iter().all(|(_, key)| fits(key));
        // Core refuses only this one.
        if self.legacy.hd_chain.as_ref().is_some_and(|chain| chain.encrypted != encrypted) {
            return Err(WalletError::HdChainEncryption);
        }
        if !all_fit {
            return Err(WalletError::MixedEncryption);
        }
        for (secret, key) in pending.keys {
            // Core would crash: the key is there, and what it is for is not.
            let descriptor = self
                .descriptors
                .get_mut(&secret.descriptor)
                .ok_or(WalletError::KeyWithoutDescriptor)?;
            descriptor.keys.push(DescriptorKey {
                pubkey: secret.pubkey,
                key,
                mnemonic: secret.mnemonic,
                mnemonic_passphrase: secret.mnemonic_passphrase,
            });
        }
        for (position, cached) in pending.caches {
            let Some(descriptor) = self.descriptors.get_mut(&cached.descriptor) else {
                let kind: &[u8] = match cached.kind {
                    CacheKind::LastHardened => b"walletdescriptorlhcache",
                    _ => b"walletdescriptorcache",
                };
                let why = Reason::Contradicts("a cached key of a descriptor that is not there");
                self.unmapped(position, kind, why);
                continue;
            };
            let (index, xpub) = (cached.key_index, cached.xpub);
            match cached.kind {
                CacheKind::Parent => descriptor.parent_xpubs.insert(index, xpub),
                CacheKind::LastHardened => descriptor.last_hardened_xpubs.insert(index, xpub),
                CacheKind::Derived(child) => descriptor.derived_xpubs.insert((index, child), xpub),
            };
        }
        for active in [self.active_external, self.active_internal].into_iter().flatten() {
            if !self.descriptors.contains_key(&active) {
                return Err(WalletError::MissingActiveDescriptor);
            }
        }
        if !pending.best_block.is_empty() {
            self.best_block = pending.best_block;
        }
        if self.coinjoin.salt.is_none() {
            self.coinjoin.salt = pending.old_salt;
        }
        self.legacy.pool.sort_by_key(|key| key.index);
        self.report.unmapped.sort_by_key(|record| record.position);
        Ok(())
    }

    /// Decrypts every secret in place. A wallet that is not encrypted needs no passphrase and is
    /// left as it is; after an error, so is an encrypted one.
    ///
    /// Core checks the first key and trusts the rest once they carried checksums; here every one
    /// must decrypt to the key it is stored under.
    // Core: wallet.cpp CWallet::Unlock, and both script managers' CheckDecryptionKey
    pub fn unlock(&mut self, passphrase: &[u8]) -> Result<(), UnlockError> {
        if !self.is_encrypted() {
            return Ok(());
        }
        let rounds: u64 = self.master_keys.values().map(|key| u64::from(key.rounds)).sum();
        if rounds > u64::from(MAX_KDF_ROUNDS) {
            return Err(UnlockError::TooManyRounds(rounds));
        }
        // The first key the passphrase opens decides: trying each on the whole wallet could take as
        // long as the file has keys.
        let master = self
            .master_keys
            .values()
            .find_map(|record| record.decrypt(passphrase))
            .ok_or(UnlockError::WrongPassphrase)?;
        (self.legacy, self.descriptors) = self.decrypted(&master)?;
        Ok(())
    }

    /// Whether [`unlock`](Self::unlock) has nothing left to do.
    pub fn is_unlocked(&self) -> bool {
        let plain = |key: &StoredKey| key.plain().is_some();
        self.legacy.keys.values().all(plain)
            && self.legacy.hd_chain.as_ref().is_none_or(|chain| !chain.encrypted)
            && self.descriptors.values().flat_map(|d| &d.keys).all(|key| plain(&key.key))
    }

    /// Copies of the parts with secrets, decrypted. The master key opened with the passphrase, so
    /// a secret it does not open is damaged.
    fn decrypted(
        &self,
        master: &MasterKey,
    ) -> Result<(LegacyKeys, BTreeMap<Hash256, Descriptor>), UnlockError> {
        let open = |key: &mut StoredKey, pubkey: &PubKey| {
            if let StoredKey::Encrypted(ciphertext) = key {
                *key = StoredKey::Plain(
                    master
                        .decrypt_key(ciphertext.expose(), pubkey.as_bytes())
                        .ok_or(UnlockError::DamagedKey)?,
                );
                return Ok(true);
            }
            Ok(false)
        };
        let mut legacy = self.legacy.clone();
        for (pubkey, key) in &mut legacy.keys {
            open(key, pubkey)?;
        }
        if let Some(chain) = legacy.hd_chain.as_mut().filter(|chain| chain.encrypted) {
            let id = chain.id;
            for field in [&mut chain.seed, &mut chain.mnemonic, &mut chain.mnemonic_passphrase] {
                decrypt_field(master, field, &id)?;
            }
            if hash256(chain.seed.expose()) != id {
                return Err(UnlockError::DamagedSeed);
            }
            chain.encrypted = false;
        }
        let mut descriptors = self.descriptors.clone();
        for key in descriptors.values_mut().flat_map(|descriptor| &mut descriptor.keys) {
            if open(&mut key.key, &key.pubkey)? {
                let owner = hash256(key.pubkey.as_bytes());
                decrypt_field(master, &mut key.mnemonic, &owner)?;
                decrypt_field(master, &mut key.mnemonic_passphrase, &owner)?;
            }
        }
        Ok((legacy, descriptors))
    }
}

/// An empty field was never encrypted.
fn decrypt_field(
    master: &MasterKey,
    field: &mut SecretBytes,
    owner: &Hash256,
) -> Result<(), UnlockError> {
    if !field.is_empty() {
        *field = master.decrypt(field.expose(), owner).ok_or(UnlockError::DamagedSeed)?;
    }
    Ok(())
}

/// A plain `CPrivKey`, checked against its public key and, if it has one, its checksum.
fn plain_key(
    pubkey: &PubKey,
    der: &SecretBytes,
    checksum: Option<Hash256>,
) -> Result<KeyBytes, &'static str> {
    if let Some(checksum) = checksum {
        let mut both = zeroize::Zeroizing::new(Vec::with_capacity(65 + der.len()));
        both.extend_from_slice(pubkey.as_bytes());
        both.extend_from_slice(der.expose());
        if hash256(&both) != checksum {
            return Err("the checksum does not match");
        }
    }
    let key = key_from_der(der.expose()).ok_or("not a secret key")?;
    if !key.matches(pubkey.as_bytes()) {
        return Err("the secret key is another's");
    }
    Ok(key)
}

/// A type name for people. What does not look like one is not shown: in a damaged file it can be
/// a value, with a secret in it.
fn printable(name: &[u8]) -> String {
    const MAX: usize = 40;
    if name.len() <= MAX && name.iter().all(u8::is_ascii_graphic) {
        name.escape_ascii().to_string()
    } else {
        "unnamed".to_owned()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UnlockError {
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    #[error("the passphrase is right, but a key in the wallet is damaged")]
    DamagedKey,
    #[error("the passphrase is right, but the wallet's seed or phrase is damaged")]
    DamagedSeed,
    #[error("the wallet asks for {0} rounds of key derivation, more than any Dash Core makes")]
    TooManyRounds(u64),
}
