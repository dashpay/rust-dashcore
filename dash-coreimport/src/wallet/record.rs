//! The records of a Core wallet database: one key and value of either container, decoded.
//!
//! A key is a type name (Core's `DBKeys`) and what identifies the record; the value is the rest.
//! Core ignores bytes after what it reads of either, and so does [`decode`], which counts them.
//! Text is kept as bytes: Core stores whatever it was given.

use std::collections::BTreeMap;

use super::MAX_RECORDS;
use super::crypter::{MasterKeyRecord, SecretBytes};
use crate::Hash256;
use crate::error::{Error, Result};
use crate::tx::{Cursor, OutPoint, read_tx};

/// The size of a serialized BIP32 key without its version bytes.
// Core: pubkey.h BIP32_EXTKEY_SIZE
pub const XPUB_SIZE: usize = 74;

/// The record types that belong to legacy wallets only; Core refuses a descriptor wallet with one.
// Core: walletdb.cpp DBKeys::LEGACY_TYPES
const LEGACY_TYPES: [&[u8]; 13] = [
    b"ckey",
    b"chdchain",
    b"cscript",
    b"defaultkey",
    b"hdchain",
    b"hdpubkey",
    b"keymeta",
    b"key",
    b"wkey",
    b"pool",
    b"ps_salt",
    b"watchmeta",
    b"watchs",
];

/// A public key as Core serializes it: 33 or 65 bytes, as its first byte says.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PubKey(Vec<u8>);

impl PubKey {
    // Core: pubkey.h CPubKey::GetLen
    pub(super) fn new(bytes: &[u8]) -> Option<Self> {
        let size = match bytes.first()? {
            2 | 3 => 33,
            4 | 6 | 7 => 65,
            _ => return None,
        };
        (bytes.len() == size).then(|| Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// `CKeyMetadata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMeta {
    /// Unix time; 0 is unknown, and imported keys have 1.
    pub created: i64,
    pub origin: Option<KeyOrigin>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOrigin {
    pub fingerprint: [u8; 4],
    pub path: Vec<u32>,
}

/// `CKeyPool`: a key made ahead of its use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolKey {
    pub index: i64,
    pub created: i64,
    pub pubkey: PubKey,
    /// Set aside for change.
    pub internal: bool,
}

/// `CHDChain`: the seed of a legacy HD wallet. When `encrypted`, the three secrets are ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdChain {
    /// `Hash` of the plain seed.
    pub id: Hash256,
    pub encrypted: bool,
    pub seed: SecretBytes,
    /// Empty for a wallet whose seed is not from a phrase (`sethdseed`).
    pub mnemonic: SecretBytes,
    pub mnemonic_passphrase: SecretBytes,
    pub accounts: BTreeMap<u32, ChainCounters>,
}

/// How many keys an HD account has derived per chain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainCounters {
    pub external: u32,
    pub internal: u32,
}

/// `CHDPubKey`: a public key the wallet derived from its HD chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdPubKey {
    pub pubkey: PubKey,
    pub xpub: [u8; XPUB_SIZE],
    pub chain_id: Hash256,
    pub account: u32,
    /// 0 for receiving, 1 for change.
    pub change: u32,
}

impl HdPubKey {
    /// The key's index in its chain (`extPubKey.nChild`).
    pub fn index(&self) -> u32 {
        u32::from_be_bytes(*self.xpub[5..].first_chunk().expect("74 bytes"))
    }
}

/// A `walletdescriptor` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorRecord {
    pub id: Hash256,
    /// As Core prints it, with its checksum.
    pub text: String,
    pub created: u64,
    pub next_index: i32,
    /// The derived indexes, the end exclusive.
    pub range: (i32, i32),
}

/// An extended public key Core keeps so it can derive without the secret key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedXpub {
    pub descriptor: Hash256,
    /// Which key expression of the descriptor.
    pub key_index: u32,
    pub kind: CacheKind,
    pub xpub: [u8; XPUB_SIZE],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheKind {
    Parent,
    Derived(u32),
    LastHardened,
}

/// A secret with its phrase, as `walletdescriptorkey` (plain) and `walletdescriptorckey`
/// (ciphertext) store them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorSecret {
    pub descriptor: Hash256,
    pub pubkey: PubKey,
    /// The `CPrivKey` DER, or the encrypted 32-byte key.
    pub key: SecretBytes,
    /// Empty when the descriptor was imported, or made before Core stored the phrase.
    pub mnemonic: SecretBytes,
    pub mnemonic_passphrase: SecretBytes,
}

/// What Core last knew of a wallet transaction's place in the chain.
// Core: wallet/transaction.h TxStateInterpretSerialized
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxState {
    Confirmed {
        block: Hash256,
        index: i32,
    },
    /// Conflicts with a transaction of this block.
    Conflicted {
        block: Hash256,
    },
    Inactive {
        abandoned: bool,
    },
    Unrecognized {
        block: Hash256,
        index: i32,
    },
}

/// `CWalletTx`. The fields it has not written for years (merkle branches, previous transactions,
/// accounts, spent flags) are read over, as in Core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletTx {
    pub txid: Hash256,
    /// The transaction as stored.
    pub raw: Vec<u8>,
    pub state: TxState,
    /// `comment`, `to`, and whatever else was set, without the names Core uses for its own fields.
    pub values: BTreeMap<Vec<u8>, Vec<u8>>,
    pub order_form: Vec<(Vec<u8>, Vec<u8>)>,
    /// The position in the wallet's transaction list, if it has one.
    pub order: Option<i64>,
    /// Core's `nTimeSmart`, 0 when unset.
    pub time_smart: u32,
    pub time_received: u32,
    pub time_received_is_tx_time: bool,
    pub from_me: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    Label {
        address: Vec<u8>,
        label: Vec<u8>,
    },
    Purpose {
        address: Vec<u8>,
        purpose: Vec<u8>,
    },
    AddressData {
        address: Vec<u8>,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Tx {
        /// The key's hash, which the transaction must have.
        hash: Hash256,
        tx: Box<WalletTx>,
    },
    WatchScript {
        script: Vec<u8>,
        watched: bool,
    },
    WatchMeta {
        script: Vec<u8>,
        meta: KeyMeta,
    },
    Script {
        id: [u8; 20],
        script: Vec<u8>,
    },
    Key {
        pubkey: PubKey,
        der: SecretBytes,
        /// Absent (or zero) in the oldest wallets.
        checksum: Option<Hash256>,
    },
    CryptedKey {
        pubkey: PubKey,
        ciphertext: SecretBytes,
        checksum: Option<Hash256>,
    },
    KeyMeta {
        pubkey: PubKey,
        meta: KeyMeta,
    },
    MasterKey {
        id: u32,
        key: MasterKeyRecord,
    },
    Pool(PoolKey),
    HdChain(HdChain),
    HdPubKey(HdPubKey),
    DefaultKey,
    Descriptor(DescriptorRecord),
    DescriptorCache(CachedXpub),
    DescriptorKey {
        secret: DescriptorSecret,
        checksum: Hash256,
    },
    DescriptorCryptedKey(DescriptorSecret),
    ActiveDescriptor {
        internal: bool,
        id: Hash256,
    },
    LockedCoin(OutPoint),
    BestBlock {
        /// The `bestblock_nomerkle` record, the one Core reads when `bestblock` is empty.
        nomerkle: bool,
        locator: Vec<Hash256>,
    },
    OrderNext(i64),
    Flags(u64),
    MinVersion(i32),
    /// The last client that opened the wallet.
    ClientVersion(i32),
    CoinJoinSalt(SecretBytes),
    /// The salt's name before v0.17.
    PrivateSendSalt(SecretBytes),
    /// Coins a mix may have spent, and since when.
    CoinJoinPending(BTreeMap<(Hash256, u32), i64>),
    GovernanceObject {
        hash: Hash256,
        /// `Governance::Object` as stored, and not checked: Core drops one that does not read or
        /// is not its hash's.
        object: Vec<u8>,
    },
    PlatformData {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    /// `wkey`, a key format of 2011 that v24 cannot read either.
    OldKey,
    /// `acentry` and `settings`: known to Core, and read by nothing since.
    Obsolete,
    /// A type Core v24 does not know.
    Unknown,
}

/// A decoded record, and how many bytes of its key and value were left over.
pub struct Decoded {
    pub record: Record,
    pub trailing: usize,
}

/// The type name a database key starts with.
pub fn type_name(key: &[u8]) -> Result<&[u8]> {
    Cursor::new(key).var_bytes()
}

/// Whether Core refuses to find this type in a descriptor wallet.
pub(super) fn is_legacy_type(name: &[u8]) -> bool {
    LEGACY_TYPES.contains(&name)
}

/// Whether Core treats a record of this type that does not load as a corrupt wallet: it may hold
/// a key. The descriptor types are ours to add; Core skips one with a warning.
// Core: walletdb.cpp WalletBatch::IsKeyType, and `defaultkey` beside it in LoadWallet
pub(super) fn holds_keys(name: &[u8]) -> bool {
    const TYPES: [&[u8]; 8] = [
        b"key",
        b"mkey",
        b"ckey",
        b"hdchain",
        b"chdchain",
        b"defaultkey",
        b"walletdescriptorkey",
        b"walletdescriptorckey",
    ];
    TYPES.contains(&name)
}

/// Whether Core reads this type by its bare name: there is one record of it, and one whose key goes
/// on after the name is not it.
// Core: walletdb.cpp LoadWallet, ReadBestBlock, ReadCoinJoinSalt and ReadCoinJoinPendingObs
pub(super) fn is_read_by_name(name: &[u8]) -> bool {
    const TYPES: [&[u8]; 8] = [
        b"flags",
        b"minversion",
        b"version",
        b"bestblock",
        b"bestblock_nomerkle",
        b"cj_salt",
        b"ps_salt",
        b"cj_pending_obs",
    ];
    TYPES.contains(&name)
}

/// Decodes one record. An error names the structure and an offset, never the bytes.
// Core: walletdb.cpp ReadKeyValue
pub fn decode(key: &[u8], value: &[u8]) -> Result<Decoded> {
    let mut k = Cursor::new(key);
    let mut v = Cursor::new(value);
    let name = k.var_bytes()?;
    let record = match name {
        b"name" => Record::Label {
            address: string(&mut k)?,
            label: string(&mut v)?,
        },
        b"purpose" => Record::Purpose {
            address: string(&mut k)?,
            purpose: string(&mut v)?,
        },
        b"destdata" => Record::AddressData {
            address: string(&mut k)?,
            key: string(&mut k)?,
            value: string(&mut v)?,
        },
        b"tx" => Record::Tx {
            hash: k.array()?,
            tx: Box::new(wallet_tx(&mut v)?),
        },
        b"watchs" => Record::WatchScript {
            script: string(&mut k)?,
            watched: v.u8()? == b'1',
        },
        b"watchmeta" => Record::WatchMeta {
            script: string(&mut k)?,
            meta: key_meta(&mut v)?,
        },
        b"cscript" => Record::Script {
            id: k.array()?,
            script: string(&mut v)?,
        },
        b"key" => Record::Key {
            pubkey: pubkey(&mut k)?,
            der: secret(&mut v)?,
            checksum: v.array().ok().filter(|hash| *hash != [0; 32]),
        },
        b"ckey" => Record::CryptedKey {
            pubkey: pubkey(&mut k)?,
            ciphertext: secret(&mut v)?,
            checksum: match v.remaining() {
                [] => None,
                _ => Some(v.array()?),
            },
        },
        b"keymeta" => Record::KeyMeta {
            pubkey: pubkey(&mut k)?,
            meta: key_meta(&mut v)?,
        },
        b"mkey" => Record::MasterKey {
            id: k.u32_le()?,
            key: master_key(&mut v)?,
        },
        b"pool" => Record::Pool(pool_key(k.i64_le()?, &mut v)?),
        b"hdchain" | b"chdchain" => {
            let chain = hd_chain(&mut v)?;
            if chain.encrypted != (name == b"chdchain") {
                return Err(Error::malformed("HD chain", "its encryption is not its type's"));
            }
            Record::HdChain(chain)
        }
        b"hdpubkey" => Record::HdPubKey(hd_pubkey(&pubkey(&mut k)?, &mut v)?),
        b"defaultkey" => {
            pubkey(&mut v)?;
            Record::DefaultKey
        }
        b"walletdescriptor" => Record::Descriptor(descriptor(k.array()?, &mut v)?),
        b"walletdescriptorcache" => {
            let (descriptor, key_index) = (k.array()?, k.u32_le()?);
            let kind = match k.remaining().len() {
                0..4 => CacheKind::Parent,
                _ => CacheKind::Derived(k.u32_le()?),
            };
            cached_xpub(descriptor, key_index, kind, &mut v)?
        }
        b"walletdescriptorlhcache" => {
            cached_xpub(k.array()?, k.u32_le()?, CacheKind::LastHardened, &mut v)?
        }
        b"walletdescriptorkey" => {
            let (descriptor, pubkey) = (k.array()?, pubkey(&mut k)?);
            let (key, checksum) = (secret(&mut v)?, v.array()?);
            Record::DescriptorKey {
                secret: descriptor_secret(descriptor, pubkey, key, &mut v),
                checksum,
            }
        }
        b"walletdescriptorckey" => {
            let (descriptor, pubkey, key) = (k.array()?, pubkey(&mut k)?, secret(&mut v)?);
            Record::DescriptorCryptedKey(descriptor_secret(descriptor, pubkey, key, &mut v))
        }
        // Dash has one output type, so unlike Bitcoin's the key does not name it.
        b"activeexternalspk" | b"activeinternalspk" => Record::ActiveDescriptor {
            internal: name == b"activeinternalspk",
            id: v.array()?,
        },
        b"lockedutxo" => {
            // Core writes a byte, and never reads it.
            let _ = v.u8();
            Record::LockedCoin(outpoint(&mut k)?)
        }
        b"bestblock" | b"bestblock_nomerkle" => {
            // CBlockLocator: the client version of its writer, then the hashes.
            v.u32_le()?;
            Record::BestBlock {
                nomerkle: name == b"bestblock_nomerkle",
                locator: hashes(&mut v)?,
            }
        }
        b"orderposnext" => Record::OrderNext(v.i64_le()?),
        b"flags" => Record::Flags(u64::from_le_bytes(v.array()?)),
        b"minversion" => Record::MinVersion(i32_le(&mut v)?),
        b"version" => Record::ClientVersion(i32_le(&mut v)?),
        b"cj_salt" => Record::CoinJoinSalt(v.bytes(32)?.into()),
        b"ps_salt" => Record::PrivateSendSalt(v.bytes(32)?.into()),
        b"cj_pending_obs" => {
            let n = v.compact_size()?;
            let mut pending = BTreeMap::new();
            for _ in 0..n {
                let coin = outpoint(&mut v)?;
                let since = v.i64_le()?;
                pending.entry((coin.txid, coin.vout)).or_insert(since);
            }
            Record::CoinJoinPending(pending)
        }
        b"g_object" => Record::GovernanceObject {
            hash: k.array()?,
            object: rest(&mut v),
        },
        b"platform_data" => Record::PlatformData {
            key: string(&mut k)?,
            value: string(&mut v)?,
        },
        b"wkey" => Record::OldKey,
        b"acentry" | b"settings" => Record::Obsolete,
        _ => Record::Unknown,
    };
    let trailing = match record {
        Record::OldKey | Record::Obsolete | Record::Unknown => 0,
        _ => k.remaining().len() + v.remaining().len(),
    };
    Ok(Decoded {
        record,
        trailing,
    })
}

fn i32_le(c: &mut Cursor<'_>) -> Result<i32> {
    Ok(i32::from_le_bytes(c.array()?))
}

fn boolean(c: &mut Cursor<'_>) -> Result<bool> {
    Ok(c.u8()? != 0)
}

fn string(c: &mut Cursor<'_>) -> Result<Vec<u8>> {
    Ok(c.var_bytes()?.to_vec())
}

fn secret(c: &mut Cursor<'_>) -> Result<SecretBytes> {
    Ok(c.var_bytes()?.into())
}

fn rest(c: &mut Cursor<'_>) -> Vec<u8> {
    let bytes = c.remaining();
    c.bytes(bytes.len()).expect("what remains").to_vec()
}

fn pubkey(c: &mut Cursor<'_>) -> Result<PubKey> {
    PubKey::new(c.var_bytes()?).ok_or_else(|| Error::malformed("public key", "not a key"))
}

fn outpoint(c: &mut Cursor<'_>) -> Result<OutPoint> {
    Ok(OutPoint {
        txid: c.array()?,
        vout: c.u32_le()?,
    })
}

fn hashes(c: &mut Cursor<'_>) -> Result<Vec<Hash256>> {
    let n = c.compact_size()?;
    let mut out = Vec::with_capacity(c.capacity_for(n, 32));
    for _ in 0..n {
        out.push(c.array()?);
    }
    Ok(out)
}

fn string_pairs(c: &mut Cursor<'_>) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let n = c.compact_size()?;
    // A pair takes some 24 times its least size in memory.
    if n > MAX_RECORDS as u64 {
        return Err(Error::malformed("transaction", "it has too many texts"));
    }
    let mut out = Vec::with_capacity(c.capacity_for(n, 2));
    for _ in 0..n {
        out.push((string(c)?, string(c)?));
    }
    Ok(out)
}

// Core: walletdb.h CKeyMetadata
fn key_meta(c: &mut Cursor<'_>) -> Result<KeyMeta> {
    const VERSION_WITH_KEY_ORIGIN: i32 = 12;
    let version = i32_le(c)?;
    let created = c.i64_le()?;
    let mut origin = None;
    if version >= VERSION_WITH_KEY_ORIGIN {
        let fingerprint = c.array()?;
        let n = c.compact_size()?;
        let mut path = Vec::with_capacity(c.capacity_for(n, 4));
        for _ in 0..n {
            path.push(c.u32_le()?);
        }
        origin = boolean(c)?.then_some(KeyOrigin {
            fingerprint,
            path,
        });
    }
    Ok(KeyMeta {
        created,
        origin,
    })
}

// Core: scriptpubkeyman.h CKeyPool; `fInternal` is missing in wallets from before HD.
fn pool_key(index: i64, c: &mut Cursor<'_>) -> Result<PoolKey> {
    i32_le(c)?;
    Ok(PoolKey {
        index,
        created: c.i64_le()?,
        pubkey: pubkey(c)?,
        internal: match c.remaining() {
            [] => false,
            _ => boolean(c)?,
        },
    })
}

// Core: crypter.h CMasterKey
fn master_key(c: &mut Cursor<'_>) -> Result<MasterKeyRecord> {
    let key = MasterKeyRecord {
        crypted_key: secret(c)?,
        salt: string(c)?,
        method: c.u32_le()?,
        rounds: c.u32_le()?,
    };
    // vchOtherDerivationParameters, for the scrypt method Core never had.
    c.var_bytes()?;
    Ok(key)
}

// Core: hdchain.h CHDChain
fn hd_chain(c: &mut Cursor<'_>) -> Result<HdChain> {
    i32_le(c)?;
    let mut chain = HdChain {
        id: c.array()?,
        encrypted: boolean(c)?,
        seed: secret(c)?,
        mnemonic: secret(c)?,
        mnemonic_passphrase: secret(c)?,
        accounts: BTreeMap::new(),
    };
    for _ in 0..c.compact_size()? {
        let account = c.u32_le()?;
        let counters = ChainCounters {
            external: c.u32_le()?,
            internal: c.u32_le()?,
        };
        chain.accounts.entry(account).or_insert(counters);
    }
    Ok(chain)
}

// Core: hdchain.h CHDPubKey, and ReadKeyValue's check against the record's key
fn hd_pubkey(owner: &PubKey, c: &mut Cursor<'_>) -> Result<HdPubKey> {
    i32_le(c)?;
    let xpub = xpub(c)?;
    let pubkey = PubKey::new(&xpub[XPUB_SIZE - 33..])
        .filter(|key| key == owner)
        .ok_or_else(|| Error::malformed("HD public key", "not the key it is stored under"))?;
    Ok(HdPubKey {
        pubkey,
        xpub,
        chain_id: c.array()?,
        account: c.u32_le()?,
        change: c.u32_le()?,
    })
}

// Core: pubkey.h CExtPubKey::Unserialize, and the vector<unsigned char> of the descriptor caches
fn xpub(c: &mut Cursor<'_>) -> Result<[u8; XPUB_SIZE]> {
    c.var_bytes()?.try_into().map_err(|_| Error::malformed("extended public key", "wrong size"))
}

// Core: walletutil.h WalletDescriptor
fn descriptor(id: Hash256, c: &mut Cursor<'_>) -> Result<DescriptorRecord> {
    let text = String::from_utf8(string(c)?)
        .ok()
        .filter(|text| text.is_ascii())
        .ok_or_else(|| Error::malformed("descriptor", "not text"))?;
    Ok(DescriptorRecord {
        id,
        text,
        created: u64::from_le_bytes(c.array()?),
        next_index: i32_le(c)?,
        range: (i32_le(c)?, i32_le(c)?),
    })
}

fn cached_xpub(
    descriptor: Hash256,
    key_index: u32,
    kind: CacheKind,
    c: &mut Cursor<'_>,
) -> Result<Record> {
    Ok(Record::DescriptorCache(CachedXpub {
        descriptor,
        key_index,
        kind,
        xpub: xpub(c)?,
    }))
}

/// The phrase and its passphrase end the record, and are missing in older wallets. One that is cut
/// off is as good as missing, and its bytes are left over; Core takes zeros for it.
fn descriptor_secret(
    descriptor: Hash256,
    pubkey: PubKey,
    key: SecretBytes,
    c: &mut Cursor<'_>,
) -> DescriptorSecret {
    let mut optional = || {
        let mut ahead = Cursor::new(c.remaining());
        let field = secret(&mut ahead).ok()?;
        c.bytes(ahead.position()).ok()?;
        Some(field)
    };
    let mnemonic = optional();
    let mnemonic_passphrase = mnemonic.as_ref().and_then(|_| optional()).unwrap_or_default();
    DescriptorSecret {
        descriptor,
        pubkey,
        key,
        mnemonic: mnemonic.unwrap_or_default(),
        mnemonic_passphrase,
    }
}

// Core: wallet/transaction.h CWalletTx::Unserialize, and the repair in ReadKeyValue
fn wallet_tx(c: &mut Cursor<'_>) -> Result<WalletTx> {
    let stored = c.remaining();
    let start = c.position();
    let txid = read_tx(c)?.txid;
    let raw = stored[..c.position() - start].to_vec();
    let block = c.array()?;
    hashes(c)?; // vMerkleBranch
    let index = i32_le(c)?;
    for _ in 0..c.compact_size()? {
        // vtxPrev, a CMerkleTx each
        read_tx(c)?;
        c.array::<32>()?;
        hashes(c)?;
        i32_le(c)?;
    }
    let mut values = BTreeMap::new();
    for (key, value) in string_pairs(c)? {
        values.entry(key).or_insert(value);
    }
    let order_form = string_pairs(c)?;
    let mut time_received_is_tx_time = c.u32_le()?;
    let time_received = c.u32_le()?;
    let from_me = boolean(c)?;
    c.u8()?; // fSpent
    // Versions 0.3.14.04 to 0.3.17.03 wrote their version here, and the flag after the rest.
    if (31404..=31703).contains(&time_received_is_tx_time) {
        time_received_is_tx_time = 0;
        if !c.remaining().is_empty() {
            time_received_is_tx_time = u32::from(c.u8()?);
            c.u8()?;
            c.var_bytes()?;
        }
    }
    let mut number = |name: &[u8]| values.remove(name).map(|text| atoi64(&text));
    let order = number(b"n").filter(|&n| n != -1);
    let time_smart = number(b"timesmart").unwrap_or(0) as u32;
    values.remove(b"fromaccount".as_slice());
    values.remove(b"spent".as_slice());
    Ok(WalletTx {
        txid,
        raw,
        state: tx_state(block, index),
        values,
        order_form,
        order,
        time_smart,
        time_received,
        time_received_is_tx_time: time_received_is_tx_time != 0,
        from_me,
    })
}

fn tx_state(block: Hash256, index: i32) -> TxState {
    const ZERO: Hash256 = [0; 32];
    const ONE: Hash256 = {
        let mut one = ZERO;
        one[0] = 1;
        one
    };
    match (block, index) {
        (ZERO, 0) => TxState::Inactive {
            abandoned: false,
        },
        (ONE, -1) => TxState::Inactive {
            abandoned: true,
        },
        (ZERO | ONE, _) => TxState::Unrecognized {
            block,
            index,
        },
        (_, 0..) => TxState::Confirmed {
            block,
            index,
        },
        (_, -1) => TxState::Conflicted {
            block,
        },
        _ => TxState::Unrecognized {
            block,
            index,
        },
    }
}

/// Core's `LocaleIndependentAtoi<int64_t>`: leading digits, saturating, 0 for anything else.
fn atoi64(text: &[u8]) -> i64 {
    let spaces = text.iter().take_while(|b| matches!(b, b' ' | b'\t'..=b'\r')).count();
    let mut text = &text[spaces..];
    if let Some(rest) = text.strip_prefix(b"+") {
        if rest.starts_with(b"-") {
            return 0;
        }
        text = rest;
    }
    let (sign, digits) = match text.strip_prefix(b"-") {
        Some(rest) => (-1, rest),
        None => (1, text),
    };
    digits
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .fold(0i64, |n, b| n.saturating_mul(10).saturating_add(sign * i64::from(b - b'0')))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Vec<u8> {
        [&[s.len() as u8], s.as_bytes()].concat()
    }

    fn record(key: &[u8], value: &[u8]) -> Record {
        let decoded = decode(key, value).unwrap();
        assert_eq!(decoded.trailing, 0);
        decoded.record
    }

    /// A transaction without inputs or outputs, and its `CWalletTx` fields.
    fn tx_value(block: Hash256, index: i32, values: &[(&str, &str)], flag: u32) -> Vec<u8> {
        let mut v = vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        v.extend(block);
        v.push(0);
        v.extend(index.to_le_bytes());
        v.push(0);
        v.push(values.len() as u8);
        for (name, value) in values {
            v.extend(text(name));
            v.extend(text(value));
        }
        v.push(0);
        v.extend(flag.to_le_bytes());
        v.extend(7u32.to_le_bytes());
        v.extend([1, 0]);
        v
    }

    fn tx_key() -> Vec<u8> {
        [text("tx"), vec![0; 32]].concat()
    }

    fn wallet_tx_of(value: &[u8]) -> WalletTx {
        let Record::Tx {
            tx,
            ..
        } = record(&tx_key(), value)
        else {
            panic!("a transaction")
        };
        *tx
    }

    #[test]
    fn numbers_read_as_core_reads_them() {
        for (text, want) in [
            ("12", 12),
            (" -3x", -3),
            ("\t\n\x0b\x0c\r 7 8", 7),
            ("-", 0),
            ("+4", 4),
            ("+-4", 0),
            ("", 0),
            ("x", 0),
            ("99999999999999999999", i64::MAX),
            ("-99999999999999999999", i64::MIN),
            ("-9223372036854775808", i64::MIN),
        ] {
            assert_eq!(atoi64(text.as_bytes()), want, "{text:?}");
        }
    }

    #[test]
    fn transaction_states_match_core() {
        let block = [9; 32];
        let mut one = [0; 32];
        one[0] = 1;
        for (hash, index, want) in [
            (
                [0; 32],
                0,
                TxState::Inactive {
                    abandoned: false,
                },
            ),
            (
                one,
                -1,
                TxState::Inactive {
                    abandoned: true,
                },
            ),
            (
                block,
                0,
                TxState::Confirmed {
                    block,
                    index: 0,
                },
            ),
            (
                block,
                -1,
                TxState::Conflicted {
                    block,
                },
            ),
            (
                block,
                -2,
                TxState::Unrecognized {
                    block,
                    index: -2,
                },
            ),
            (
                [0; 32],
                3,
                TxState::Unrecognized {
                    block: [0; 32],
                    index: 3,
                },
            ),
            (
                one,
                0,
                TxState::Unrecognized {
                    block: one,
                    index: 0,
                },
            ),
        ] {
            assert_eq!(wallet_tx_of(&tx_value(hash, index, &[], 0)).state, want);
        }
    }

    #[test]
    fn a_transactions_own_fields_leave_its_values() {
        let values = [
            ("comment", "rent"),
            ("comment", "second"),
            ("fromaccount", ""),
            ("n", "5"),
            ("spent", "1"),
            ("timesmart", "1417713337"),
        ];
        let tx = wallet_tx_of(&tx_value([0; 32], 0, &values, 0));
        assert_eq!(tx.values, BTreeMap::from([(b"comment".to_vec(), b"rent".to_vec())]));
        assert_eq!((tx.order, tx.time_smart), (Some(5), 1_417_713_337));
        assert_eq!((tx.time_received, tx.from_me), (7, true));
        assert_eq!(tx.raw.len(), 10);
        let bare = wallet_tx_of(&tx_value([0; 32], 0, &[("n", "-1")], 0));
        assert_eq!((bare.order, bare.time_smart), (None, 0));
    }

    /// The versions whose `fTimeReceivedIsTxTime` holds a version number.
    #[test]
    fn the_31600_layout_is_repaired() {
        let mut value = tx_value([0; 32], 0, &[], 31600);
        assert!(!wallet_tx_of(&value).time_received_is_tx_time);
        value.extend([1, 0]);
        value.extend(text("x"));
        assert!(wallet_tx_of(&value).time_received_is_tx_time);
        assert!(wallet_tx_of(&tx_value([0; 32], 0, &[], 31703 + 1)).time_received_is_tx_time);
    }

    #[test]
    fn optional_fields_may_be_missing() {
        let key = [&[33u8, 2][..], &[7; 32]].concat();
        let pool = [text("pool"), 3i64.to_le_bytes().to_vec()].concat();
        let mut value = [&1i32.to_le_bytes()[..], &5i64.to_le_bytes(), &key].concat();
        let internal = |value: &[u8]| match record(&pool, value) {
            Record::Pool(entry) => entry.internal,
            _ => panic!("a pool entry"),
        };
        assert!(!internal(&value));
        value.push(1);
        assert!(internal(&value));

        // The oldest `key` records have no checksum, and a zero one means the same.
        let name = [text("key"), key.clone()].concat();
        for value in [vec![1, 0xaa], [vec![1, 0xaa], vec![0; 32]].concat()] {
            let Record::Key {
                checksum,
                ..
            } = record(&name, &value)
            else {
                panic!("a key")
            };
            assert_eq!(checksum, None);
        }
        // An encrypted key's checksum is absent or whole.
        let name = [text("ckey"), key].concat();
        assert!(decode(&name, &[1, 0xaa]).is_ok());
        assert!(decode(&name, &[1, 0xaa, 0]).is_err());
    }

    /// A phrase that is cut off is not taken, and not passed over either.
    #[test]
    fn a_cut_phrase_is_left_over() {
        let key = [&text("walletdescriptorckey")[..], &[1; 32], &[33, 2], &[7; 32]].concat();
        let value = [vec![1, 0xaa], text("words"), text("extra")].concat();
        let read = |end: usize| {
            let decoded = decode(&key, &value[..end]).unwrap();
            let Record::DescriptorCryptedKey(secret) = decoded.record else {
                panic!("a descriptor's key")
            };
            (secret.mnemonic.len(), secret.mnemonic_passphrase.len(), decoded.trailing)
        };
        assert_eq!(read(14), (5, 5, 0));
        assert_eq!(read(13), (5, 0, 5));
        assert_eq!(read(8), (5, 0, 0));
        assert_eq!(read(7), (0, 0, 5));
        assert_eq!(read(3), (0, 0, 1));
        assert_eq!(read(2), (0, 0, 0));
    }

    #[test]
    fn what_is_left_over_is_counted() {
        let decoded = decode(&text("orderposnext"), &[0; 11]).unwrap();
        assert_eq!((decoded.record, decoded.trailing), (Record::OrderNext(0), 3));
        assert_eq!(record(&text("nonesuch"), &[1, 2]), Record::Unknown);
        assert_eq!(record(&text("acentry"), &[1, 2]), Record::Obsolete);
    }

    #[test]
    fn malformed_records_are_refused() {
        assert!(decode(&[], &[]).is_err());
        assert!(decode(&[5, b'k'], &[]).is_err());
        assert!(decode(&text("orderposnext"), &[0; 7]).is_err());
        // A public key whose length is not its header's.
        let short = [&[33u8, 4][..], &[7; 32]].concat();
        assert!(decode(&[text("keymeta"), short].concat(), &[0; 12]).is_err());
        // An HD chain under the other type's name: version, id, `encrypted`, no secrets.
        let chain = [&[1, 0, 0, 0][..], &[0; 32], &[1, 0, 0, 0, 0]].concat();
        assert!(decode(&text("hdchain"), &chain).is_err());
        assert!(decode(&text("chdchain"), &chain).is_ok());
    }
}
