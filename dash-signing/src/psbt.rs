//! Partially signed transactions (BIP 174): `psbt.cpp`'s codec, merge, signing and
//! finalization, and `node/psbt.cpp`'s analysis. Dash has no segwit, so an input's only UTXO
//! form is its whole previous transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_consensus::coins::is_unspendable;
use dash_consensus::primitives::{
    ReadErrorKind, Transaction, TxIn, TxOut, decode_tx, read_compact_size, write_bytes,
    write_compact_size,
};
use dash_consensus::script::{SIGHASH_ALL, ScriptFlags, transaction_sigop_count};
use dash_consensus::{CoreSerialize as _, Tx, TxRef, money_range};
use dash_evo::proof::tx_decode_error_text;

use crate::descriptor::KeyOrigin;
use crate::key_io::{BIP32_EXTKEY_SIZE, ExtPubKey, hash160, parse_fully_valid};
use crate::message::decode_base64;
use crate::sign::{
    Creator, DummyCreator, DummySigningProvider, KeyId, ScriptId, SigPair, SignatureCreator,
    SignatureData, SigningProvider, produce_signature,
};

/// `PSBT_MAGIC_BYTES`.
const MAGIC: [u8; 5] = *b"psbt\xff";
/// `PSBT_HIGHEST_VERSION`.
const HIGHEST_VERSION: u32 = 0;
/// `BIP32_EXTKEY_WITH_VERSION_SIZE`.
const VERSIONED_XPUB_SIZE: usize = BIP32_EXTKEY_SIZE + 4;
/// What libstdc++'s `what()` appends to a `std::ios_base::failure`'s message.
const IOSTREAM_ERROR: &str = ": iostream error";

const GLOBAL_UNSIGNED_TX: u8 = 0x00;
const GLOBAL_XPUB: u8 = 0x01;
const GLOBAL_VERSION: u8 = 0xfb;
const IN_NON_WITNESS_UTXO: u8 = 0x00;
const IN_PARTIAL_SIG: u8 = 0x02;
const IN_SIGHASH: u8 = 0x03;
const IN_REDEEMSCRIPT: u8 = 0x04;
const IN_BIP32_DERIVATION: u8 = 0x06;
const IN_SCRIPTSIG: u8 = 0x07;
const OUT_REDEEMSCRIPT: u8 = 0x00;
const OUT_BIP32_DERIVATION: u8 = 0x02;
/// The type of a proprietary entry in all three maps.
const PROPRIETARY: u8 = 0xfc;

/// The key types of an input's preimages, each with its hash's name and size, in Core's order.
pub const PREIMAGES: [(u8, &str, usize); 4] =
    [(0x0a, "ripemd160", 20), (0x0b, "sha256", 32), (0x0c, "hash160", 20), (0x0d, "hash256", 32)];

/// The message of the `std::ios_base::failure` Core throws.
type Failure = String;

/// A `PSBTProprietary` without its key, which the maps are keyed by as Core's sets are ordered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proprietary {
    pub identifier: Vec<u8>,
    pub subtype: u64,
    pub value: Vec<u8>,
}

/// Entries by their whole key.
pub type Unknown = BTreeMap<Vec<u8>, Vec<u8>>;
/// Proprietary entries by their whole key.
pub type ProprietaryMap = BTreeMap<Vec<u8>, Proprietary>;
/// Key origins by serialized public key.
pub type KeyPaths = BTreeMap<Vec<u8>, KeyOrigin>;

/// A global `CExtPubKey` as its 78 bytes, version included, which Core writes back as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalXpub(pub [u8; VERSIONED_XPUB_SIZE]);

impl GlobalXpub {
    /// `DecodeWithVersion`, `None` where the public key is then not valid.
    // Core: pubkey.cpp:333-337
    fn decode(bytes: &[u8]) -> Option<GlobalXpub> {
        let bytes: [u8; VERSIONED_XPUB_SIZE] = bytes.try_into().ok()?;
        ExtPubKey::decode(bytes[4..].try_into().expect("74 bytes"))?;
        Some(GlobalXpub(bytes))
    }

    /// `CExtPubKey::operator<`'s key: the public key, then the chain code. Two that differ
    /// elsewhere are one entry of a set.
    // Core: pubkey.h:339-346
    fn order(&self) -> ([u8; 33], [u8; 32]) {
        (self.0[45..].try_into().expect("33 bytes"), self.0[13..45].try_into().expect("32 bytes"))
    }
}

/// `std::set<CExtPubKey>`: the first of equal keys stays.
type XpubSet = BTreeMap<([u8; 33], [u8; 32]), GlobalXpub>;

/// A `PSBTInput`.
#[derive(Clone, Default)]
pub struct PsbtInput {
    pub non_witness_utxo: Option<TxRef>,
    pub redeem_script: Vec<u8>,
    pub final_script_sig: Vec<u8>,
    pub hd_keypaths: KeyPaths,
    pub partial_sigs: BTreeMap<KeyId, SigPair>,
    /// The preimages by hash, in [`PREIMAGES`]' order.
    pub preimages: [BTreeMap<Vec<u8>, Vec<u8>>; 4],
    pub unknown: Unknown,
    pub proprietary: ProprietaryMap,
    pub sighash_type: Option<i32>,
}

/// A `PSBTOutput`.
#[derive(Clone, Default)]
pub struct PsbtOutput {
    pub redeem_script: Vec<u8>,
    pub hd_keypaths: KeyPaths,
    pub unknown: Unknown,
    pub proprietary: ProprietaryMap,
}

/// A `PartiallySignedTransaction` over its unsigned transaction, with an entry per input and
/// output of it.
#[derive(Clone)]
pub struct Psbt {
    pub tx: TxRef,
    xpubs: BTreeMap<KeyOrigin, XpubSet>,
    pub inputs: Vec<PsbtInput>,
    pub outputs: Vec<PsbtOutput>,
    pub unknown: Unknown,
    pub version: Option<u32>,
    pub proprietary: ProprietaryMap,
}

/// Bytes read as Core's stream `name` reads them.
struct Reader<'a> {
    buf: &'a [u8],
    name: &'static str,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Failure> {
        let (head, rest) =
            self.buf.split_at_checked(n).ok_or_else(|| self.failure(ReadErrorKind::EndOfData))?;
        self.buf = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Failure> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    fn u32(&mut self) -> Result<u32, Failure> {
        self.array().map(u32::from_le_bytes)
    }

    fn compact_size(&mut self) -> Result<u64, Failure> {
        read_compact_size(&mut self.buf, true).map_err(|kind| self.failure(kind))
    }

    /// A byte vector or a script.
    fn bytes(&mut self) -> Result<Vec<u8>, Failure> {
        let size = self.compact_size()?;
        Ok(self.take(size as usize)?.to_vec())
    }

    fn tx(&mut self) -> Result<Tx, Failure> {
        let start = self.buf;
        decode_tx(&mut self.buf).map(|tx| tx.into_value()).map_err(|e| {
            let text = tx_decode_error_text(e, start);
            text.strip_suffix(IOSTREAM_ERROR).unwrap_or(text).to_owned()
        })
    }

    /// `UnserializeFromVector`: a value prefixed by its size, which is checked after the read.
    // Core: psbt.h:83-94
    fn sized<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let size = self.compact_size()? as usize;
        let before = self.buf.len();
        let value = read(self)?;
        if self.buf.len() + size != before {
            return Err("Size of value was not the stated size".into());
        }
        Ok(value)
    }

    fn failure(&self, kind: ReadErrorKind) -> Failure {
        match kind {
            ReadErrorKind::EndOfData => format!("{}::read(): end of data", self.name),
            kind => kind.to_string(),
        }
    }

    /// `DeserializeHDKeypath`.
    // Core: psbt.h:96-112
    fn key_origin(&mut self) -> Result<KeyOrigin, Failure> {
        let size = self.compact_size()?;
        if !size.is_multiple_of(4) || size == 0 {
            return Err("Invalid length for HD key path".into());
        }
        let fingerprint = self.array()?;
        let path = (1..size / 4).map(|_| self.u32()).collect::<Result<_, _>>()?;
        Ok(KeyOrigin {
            fingerprint,
            path,
        })
    }

    /// The entries of a map up to its separator, each handed to `entry` as its type, its key and
    /// the reader at its value; `false` when the input ends without a separator.
    fn map(
        &mut self,
        mut entry: impl FnMut(&mut Self, Key<'_>) -> Result<(), Failure>,
    ) -> Result<bool, Failure> {
        while !self.buf.is_empty() {
            let key = self.bytes()?;
            if key.is_empty() {
                return Ok(true);
            }
            let mut rest = Reader {
                buf: &key,
                name: "SpanReader",
            };
            let ty = rest.compact_size()?;
            entry(
                self,
                Key {
                    // No type above a byte is known.
                    ty: u8::try_from(ty).ok(),
                    bytes: &key,
                    rest,
                },
            )?;
        }
        Ok(false)
    }
}

/// A map entry's key.
struct Key<'a> {
    ty: Option<u8>,
    /// The whole key, type included.
    bytes: &'a [u8],
    /// The reader after the type.
    rest: Reader<'a>,
}

impl Key<'_> {
    /// The checks of a type that is its whole key and may appear once.
    fn single(&self, seen: bool, duplicate: &str, name: &str) -> Result<(), Failure> {
        if self.bytes.len() != 1 {
            return Err(format!("{name} key is more than one byte type"));
        }
        if seen {
            return Err(format!("Duplicate Key, {duplicate} already provided"));
        }
        Ok(())
    }

    /// A public key after the type.
    fn pubkey(&self, ty: &str) -> Result<Vec<u8>, Failure> {
        if !matches!(self.bytes.len(), 34 | 66) {
            return Err(format!("Size of key was not the expected size for the type {ty}"));
        }
        let pubkey = &self.bytes[1..];
        parse_fully_valid(pubkey).ok_or("Invalid pubkey")?;
        Ok(pubkey.to_vec())
    }

    /// `DeserializeHDKeypaths`.
    // Core: psbt.h:114-136
    fn read_keypath(self, s: &mut Reader<'_>, paths: &mut KeyPaths) -> Result<(), Failure> {
        let pubkey = self.pubkey("BIP32 keypath")?;
        if paths.contains_key(&pubkey) {
            return Err("Duplicate Key, pubkey derivation path already provided".into());
        }
        paths.insert(pubkey, s.key_origin()?);
        Ok(())
    }

    fn read_proprietary(
        mut self,
        s: &mut Reader<'_>,
        map: &mut ProprietaryMap,
    ) -> Result<(), Failure> {
        let identifier = self.rest.bytes()?;
        let subtype = self.rest.compact_size()?;
        if map.contains_key(self.bytes) {
            return Err("Duplicate Key, proprietary key already found".into());
        }
        let value = s.bytes()?;
        map.insert(
            self.bytes.to_vec(),
            Proprietary {
                identifier,
                subtype,
                value,
            },
        );
        Ok(())
    }

    fn read_unknown(self, s: &mut Reader<'_>, map: &mut Unknown) -> Result<(), Failure> {
        if map.contains_key(self.bytes) {
            return Err("Duplicate Key, key for unknown value already provided".into());
        }
        map.insert(self.bytes.to_vec(), s.bytes()?);
        Ok(())
    }
}

/// `SerializeToVector` of a key type and `data`.
fn write_key(ty: u8, data: &[u8], out: &mut Vec<u8>) {
    write_compact_size(1 + data.len() as u64, out);
    out.push(ty);
    out.extend_from_slice(data);
}

/// `SerializeHDKeypath`.
// Core: psbt.h:138-147
fn write_key_origin(origin: &KeyOrigin, out: &mut Vec<u8>) {
    write_compact_size((origin.path.len() as u64 + 1) * 4, out);
    out.extend_from_slice(&origin.fingerprint);
    for step in &origin.path {
        out.extend_from_slice(&step.to_le_bytes());
    }
}

fn write_keypaths(ty: u8, paths: &KeyPaths, out: &mut Vec<u8>) {
    for (pubkey, origin) in paths {
        write_key(ty, pubkey, out);
        write_key_origin(origin, out);
    }
}

/// The proprietary entries, the unknown ones and the separator, which end every map.
fn write_tail(proprietary: &ProprietaryMap, unknown: &Unknown, out: &mut Vec<u8>) {
    let entries = proprietary.iter().map(|(key, p)| (key, &p.value)).chain(unknown);
    for (key, value) in entries {
        write_bytes(key, out);
        write_bytes(value, out);
    }
    out.push(0);
}

/// `std::map::insert` of a range: an entry already under a key stays.
fn insert_missing<K: Ord + Clone, V: Clone>(into: &mut BTreeMap<K, V>, from: &BTreeMap<K, V>) {
    for (key, value) in from {
        if !into.contains_key(key) {
            into.insert(key.clone(), value.clone());
        }
    }
}

fn merge_script(into: &mut Vec<u8>, from: &[u8]) {
    if into.is_empty() {
        *into = from.to_vec();
    }
}

/// The redeem script and key origins of a map in `data`.
fn fill_common(redeem_script: &[u8], paths: &KeyPaths, data: &mut SignatureData) {
    if !redeem_script.is_empty() {
        data.redeem_script = redeem_script.to_vec();
    }
    for (pubkey, origin) in paths {
        data.misc_pubkeys
            .entry(hash160(pubkey))
            .or_insert_with(|| (pubkey.clone(), origin.clone()));
    }
}

/// The redeem script and key origins `data` adds to a map.
fn take_common(redeem_script: &mut Vec<u8>, paths: &mut KeyPaths, data: &SignatureData) {
    merge_script(redeem_script, &data.redeem_script);
    for (pubkey, origin) in data.misc_pubkeys.values() {
        paths.entry(pubkey.clone()).or_insert_with(|| origin.clone());
    }
}

impl PsbtInput {
    // Core: psbt.h:262-466
    fn read(s: &mut Reader<'_>) -> Result<PsbtInput, Failure> {
        let mut input = PsbtInput::default();
        let mut script_sig = None;
        let mut redeem_script = None;
        let complete = s.map(|s, key| match key.ty {
            Some(IN_NON_WITNESS_UTXO) => {
                let seen = input.non_witness_utxo.is_some();
                key.single(seen, "input non-witness utxo", "Non-witness utxo")?;
                input.non_witness_utxo = Some(Arc::new(s.sized(Reader::tx)?));
                Ok(())
            }
            Some(IN_PARTIAL_SIG) => {
                let pubkey = key.pubkey("partial signature pubkey")?;
                let id = hash160(&pubkey);
                if input.partial_sigs.contains_key(&id) {
                    return Err("Duplicate Key, input partial signature for pubkey already \
                                provided"
                        .into());
                }
                input.partial_sigs.insert(id, (pubkey, s.bytes()?));
                Ok(())
            }
            Some(IN_SIGHASH) => {
                key.single(input.sighash_type.is_some(), "input sighash type", "Sighash type")?;
                input.sighash_type = Some(s.sized(Reader::u32)? as i32);
                Ok(())
            }
            Some(IN_REDEEMSCRIPT) => {
                key.single(redeem_script.is_some(), "input redeemScript", "Input redeemScript")?;
                redeem_script = Some(s.bytes()?);
                Ok(())
            }
            Some(IN_BIP32_DERIVATION) => key.read_keypath(s, &mut input.hd_keypaths),
            Some(IN_SCRIPTSIG) => {
                key.single(script_sig.is_some(), "input final scriptSig", "Final scriptSig")?;
                script_sig = Some(s.bytes()?);
                Ok(())
            }
            Some(PROPRIETARY) => key.read_proprietary(s, &mut input.proprietary),
            ty => {
                let Some(i) = PREIMAGES.iter().position(|p| Some(p.0) == ty) else {
                    return key.read_unknown(s, &mut input.unknown);
                };
                let (_, name, size) = PREIMAGES[i];
                let hash = &key.bytes[1..];
                if hash.len() != size {
                    return Err(format!(
                        "Size of key was not the expected size for the type {name} preimage"
                    ));
                }
                if input.preimages[i].contains_key(hash) {
                    return Err(format!("Duplicate Key, input {name} preimage already provided"));
                }
                input.preimages[i].insert(hash.to_vec(), s.bytes()?);
                Ok(())
            }
        })?;
        if !complete {
            return Err("Separator is missing at the end of an input map".into());
        }
        input.redeem_script = redeem_script.unwrap_or_default();
        input.final_script_sig = script_sig.unwrap_or_default();
        Ok(input)
    }

    // Core: psbt.h:185-258
    fn write(&self, out: &mut Vec<u8>) {
        if let Some(utxo) = &self.non_witness_utxo {
            write_key(IN_NON_WITNESS_UTXO, &[], out);
            write_bytes(&utxo.core_serialize(), out);
        }
        if self.final_script_sig.is_empty() {
            for (pubkey, sig) in self.partial_sigs.values() {
                write_key(IN_PARTIAL_SIG, pubkey, out);
                write_bytes(sig, out);
            }
            if let Some(sighash) = self.sighash_type {
                write_key(IN_SIGHASH, &[], out);
                write_bytes(&sighash.to_le_bytes(), out);
            }
            if !self.redeem_script.is_empty() {
                write_key(IN_REDEEMSCRIPT, &[], out);
                write_bytes(&self.redeem_script, out);
            }
            write_keypaths(IN_BIP32_DERIVATION, &self.hd_keypaths, out);
            for ((ty, ..), preimages) in PREIMAGES.iter().zip(&self.preimages) {
                for (hash, preimage) in preimages {
                    write_key(*ty, hash, out);
                    write_bytes(preimage, out);
                }
            }
        } else {
            write_key(IN_SCRIPTSIG, &[], out);
            write_bytes(&self.final_script_sig, out);
        }
        write_tail(&self.proprietary, &self.unknown, out);
    }

    /// `PSBTInputSigned`.
    pub fn is_signed(&self) -> bool {
        !self.final_script_sig.is_empty()
    }

    /// `FillSignatureData` into empty data.
    // Core: psbt.cpp:94-111
    pub fn signature_data(&self) -> SignatureData {
        let mut data = SignatureData::default();
        if self.is_signed() {
            data.script_sig = self.final_script_sig.clone();
            data.complete = true;
            return data;
        }
        data.signatures = self.partial_sigs.clone();
        fill_common(&self.redeem_script, &self.hd_keypaths, &mut data);
        data
    }

    /// `FromSignatureData`.
    // Core: psbt.cpp:113-133
    pub fn update(&mut self, data: &SignatureData) {
        if data.complete {
            self.partial_sigs.clear();
            self.hd_keypaths.clear();
            self.redeem_script.clear();
            if !data.script_sig.is_empty() {
                self.final_script_sig = data.script_sig.clone();
            }
            return;
        }
        insert_missing(&mut self.partial_sigs, &data.signatures);
        take_common(&mut self.redeem_script, &mut self.hd_keypaths, data);
    }

    /// `Merge`, which leaves the sighash type and the proprietary entries as they are.
    // Core: psbt.cpp:135-149
    fn merge(&mut self, other: &PsbtInput) {
        if self.non_witness_utxo.is_none() {
            self.non_witness_utxo = other.non_witness_utxo.clone();
        }
        insert_missing(&mut self.partial_sigs, &other.partial_sigs);
        for (into, from) in self.preimages.iter_mut().zip(&other.preimages) {
            insert_missing(into, from);
        }
        insert_missing(&mut self.hd_keypaths, &other.hd_keypaths);
        insert_missing(&mut self.unknown, &other.unknown);
        merge_script(&mut self.redeem_script, &other.redeem_script);
        merge_script(&mut self.final_script_sig, &other.final_script_sig);
    }
}

impl PsbtOutput {
    // Core: psbt.h:516-587
    fn read(s: &mut Reader<'_>) -> Result<PsbtOutput, Failure> {
        let mut output = PsbtOutput::default();
        let mut redeem_script = None;
        let complete = s.map(|s, key| match key.ty {
            Some(OUT_REDEEMSCRIPT) => {
                key.single(redeem_script.is_some(), "output redeemScript", "Output redeemScript")?;
                redeem_script = Some(s.bytes()?);
                Ok(())
            }
            Some(OUT_BIP32_DERIVATION) => key.read_keypath(s, &mut output.hd_keypaths),
            Some(PROPRIETARY) => key.read_proprietary(s, &mut output.proprietary),
            _ => key.read_unknown(s, &mut output.unknown),
        })?;
        if !complete {
            return Err("Separator is missing at the end of an output map".into());
        }
        output.redeem_script = redeem_script.unwrap_or_default();
        Ok(output)
    }

    // Core: psbt.h:489-512
    fn write(&self, out: &mut Vec<u8>) {
        if !self.redeem_script.is_empty() {
            write_key(OUT_REDEEMSCRIPT, &[], out);
            write_bytes(&self.redeem_script, out);
        }
        write_keypaths(OUT_BIP32_DERIVATION, &self.hd_keypaths, out);
        write_tail(&self.proprietary, &self.unknown, out);
    }

    // Core: psbt.cpp:176-182
    fn merge(&mut self, other: &PsbtOutput) {
        insert_missing(&mut self.hd_keypaths, &other.hd_keypaths);
        insert_missing(&mut self.unknown, &other.unknown);
        merge_script(&mut self.redeem_script, &other.redeem_script);
    }
}

/// `tx` with each input's scriptSig from `script_sig`.
pub fn with_script_sigs(tx: &Transaction, script_sig: impl Fn(usize) -> Vec<u8>) -> Transaction {
    let inputs = tx
        .inputs()
        .iter()
        .enumerate()
        .map(|(i, txin)| TxIn::new(txin.prevout(), script_sig(i).into(), txin.sequence()));
    Transaction::new(
        tx.version(),
        tx.tx_type(),
        inputs.collect(),
        tx.outputs().clone(),
        tx.lock_time(),
        tx.extra_payload().clone(),
    )
}

impl Psbt {
    /// `PartiallySignedTransaction(tx)`: nothing known of any input or output. A reader refuses
    /// the PSBT of a `tx` with scriptSigs.
    pub fn new(tx: Transaction) -> Psbt {
        Psbt {
            inputs: vec![PsbtInput::default(); tx.inputs().len()],
            outputs: vec![PsbtOutput::default(); tx.outputs().len()],
            tx: Arc::new(Tx::new(tx)),
            xpubs: BTreeMap::new(),
            unknown: Unknown::new(),
            version: None,
            proprietary: ProprietaryMap::new(),
        }
    }

    /// `DecodeBase64PSBT`: `Err` holds Core's error.
    // Core: psbt.cpp:379-403
    pub fn from_base64(base64: &str) -> Result<Psbt, String> {
        Psbt::from_bytes(&decode_base64(base64).ok_or("invalid base64")?)
    }

    /// `DecodeRawPSBT`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Psbt, String> {
        let mut s = Reader {
            buf: bytes,
            name: "DataStream",
        };
        let psbt = Psbt::read(&mut s).map_err(|failure| failure + IOSTREAM_ERROR)?;
        if !s.buf.is_empty() {
            return Err("extra data after PSBT".into());
        }
        Ok(psbt)
    }

    // Core: psbt.h:684-852
    fn read(s: &mut Reader<'_>) -> Result<Psbt, Failure> {
        if s.array()? != MAGIC {
            return Err("Invalid PSBT magic bytes".into());
        }
        let mut tx: Option<Tx> = None;
        let mut xpubs = BTreeMap::<KeyOrigin, XpubSet>::new();
        let mut seen_xpubs = BTreeSet::new();
        let mut unknown = Unknown::new();
        let mut version = None;
        let mut proprietary = ProprietaryMap::new();
        let complete = s.map(|s, key| match key.ty {
            Some(GLOBAL_UNSIGNED_TX) => {
                key.single(tx.is_some(), "unsigned tx", "Global unsigned tx")?;
                let unsigned = s.sized(Reader::tx)?;
                if unsigned.inputs().iter().any(|txin| !txin.script_sig().as_bytes().is_empty()) {
                    return Err("Unsigned tx does not have empty scriptSigs.".into());
                }
                tx = Some(unsigned);
                Ok(())
            }
            Some(GLOBAL_XPUB) => {
                if key.bytes.len() != VERSIONED_XPUB_SIZE + 1 {
                    return Err(
                        "Size of key was not the expected size for the type global xpub".into()
                    );
                }
                let xpub = GlobalXpub::decode(&key.bytes[1..]).ok_or("Invalid pubkey")?;
                if !seen_xpubs.insert(xpub.order()) {
                    return Err("Duplicate key, global xpub already provided".into());
                }
                xpubs.entry(s.key_origin()?).or_default().insert(xpub.order(), xpub);
                Ok(())
            }
            Some(GLOBAL_VERSION) => {
                if version.is_some() {
                    return Err("Duplicate Key, version already provided".into());
                }
                key.single(false, "", "Global version")?;
                let v = s.sized(Reader::u32)?;
                if v > HIGHEST_VERSION {
                    return Err("Unsupported version number".into());
                }
                version = Some(v);
                Ok(())
            }
            Some(PROPRIETARY) => key.read_proprietary(s, &mut proprietary),
            _ => key.read_unknown(s, &mut unknown),
        })?;
        if !complete {
            return Err("Separator is missing at the end of the global map".into());
        }
        let tx = tx.ok_or("No unsigned transaction was provided")?;

        let mut inputs = Vec::new();
        for txin in tx.inputs() {
            if s.buf.is_empty() {
                return Err(
                    "Inputs provided does not match the number of inputs in transaction.".into()
                );
            }
            let input = PsbtInput::read(s)?;
            if let Some(utxo) = &input.non_witness_utxo {
                if utxo.txid() != txin.prevout().txid() {
                    return Err("Non-witness UTXO does not match outpoint hash".into());
                }
                if txin.prevout().index() as usize >= utxo.outputs().len() {
                    return Err("Input specifies output index that does not exist".into());
                }
            }
            inputs.push(input);
        }
        let mut outputs = Vec::new();
        for _ in tx.outputs() {
            if s.buf.is_empty() {
                return Err(
                    "Outputs provided does not match the number of outputs in transaction.".into(),
                );
            }
            outputs.push(PsbtOutput::read(s)?);
        }
        Ok(Psbt {
            tx: Arc::new(tx),
            xpubs,
            inputs,
            outputs,
            unknown,
            version,
            proprietary,
        })
    }

    /// The network serialization.
    // Core: psbt.h:628-680
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        write_key(GLOBAL_UNSIGNED_TX, &[], &mut out);
        write_bytes(&self.tx.core_serialize(), &mut out);
        for (origin, xpub) in self.xpubs() {
            write_key(GLOBAL_XPUB, &xpub.0, &mut out);
            write_key_origin(origin, &mut out);
        }
        if self.version() > 0 {
            write_key(GLOBAL_VERSION, &[], &mut out);
            write_bytes(&self.version().to_le_bytes(), &mut out);
        }
        write_tail(&self.proprietary, &self.unknown, &mut out);
        for input in &self.inputs {
            input.write(&mut out);
        }
        for output in &self.outputs {
            output.write(&mut out);
        }
        out
    }

    /// `GetVersion`.
    pub fn version(&self) -> u32 {
        self.version.unwrap_or(0)
    }

    /// The global extended public keys with their origins, in the order Core writes them.
    pub fn xpubs(&self) -> impl Iterator<Item = (&KeyOrigin, &GlobalXpub)> {
        self.xpubs.iter().flat_map(|(origin, set)| set.values().map(move |xpub| (origin, xpub)))
    }

    /// `m_xpubs`' part of a merge: each origin's keys joined.
    pub fn merge_xpubs(&mut self, other: &Psbt) {
        for (origin, set) in &other.xpubs {
            insert_missing(self.xpubs.entry(origin.clone()).or_default(), set);
        }
    }

    /// `Merge`: `false`, changing nothing, over another transaction.
    // Core: psbt.cpp:27-50
    #[must_use]
    pub fn merge(&mut self, other: &Psbt) -> bool {
        if self.tx.txid() != other.tx.txid() {
            return false;
        }
        for (into, from) in self.inputs.iter_mut().zip(&other.inputs) {
            into.merge(from);
        }
        for (into, from) in self.outputs.iter_mut().zip(&other.outputs) {
            into.merge(from);
        }
        self.merge_xpubs(other);
        insert_missing(&mut self.unknown, &other.unknown);
        true
    }

    /// `GetInputUTXO`: the output input `index` spends, from its previous transaction when that
    /// is the prevout's and has the output.
    // Core: psbt.cpp:71-87
    pub fn input_utxo(&self, index: usize) -> Option<&TxOut> {
        let prevout = self.tx.inputs()[index].prevout();
        let utxo = self.inputs[index].non_witness_utxo.as_ref()?;
        let output = utxo.outputs().get(prevout.index() as usize)?;
        (utxo.txid() == prevout.txid()).then_some(output)
    }

    /// The signature creator of input `index`.
    fn creator(&self, index: usize, hash_type: i32) -> Creator<'_> {
        Creator {
            tx: self.tx.raw(),
            n_in: index,
            hash_type,
        }
    }

    /// `PSBTInputSignedAndVerified`: whether the final scriptSig spends the input's UTXO.
    // Core: psbt.cpp:184-209
    pub fn input_verifies(&self, index: usize) -> bool {
        self.input_utxo(index).is_some_and(|utxo| {
            self.creator(index, SIGHASH_ALL)
                .verifies(&self.inputs[index].final_script_sig, utxo.script_pubkey().as_bytes())
        })
    }

    /// `SignPSBTInput`: signs what `provider` can of input `index` under `sighash`, or without
    /// one (Core's null `txdata`) with dummy signatures, for a copy whose size is wanted. Whether
    /// the input is then complete, and the signature data whose missing parts Core reports: empty
    /// when nothing was signed.
    ///
    /// The input's own `sighash_type`, which its sender chose, is not read: a wallet compares it
    /// with the type it means to sign, as Core's `FillPSBT` does.
    // Core: psbt.cpp:264-315
    pub fn sign_input(
        &mut self,
        provider: &dyn SigningProvider,
        index: usize,
        sighash: Option<i32>,
        finalize: bool,
    ) -> (bool, SignatureData) {
        if self.input_verifies(index) {
            return (true, SignatureData::default());
        }
        let Some(utxo) = self.input_utxo(index) else {
            return (false, SignatureData::default());
        };
        let mut data = self.inputs[index].signature_data();
        let script_pubkey = utxo.script_pubkey().as_bytes();
        let complete = match sighash {
            Some(hash_type) => {
                let creator = self.creator(index, hash_type);
                produce_signature(provider, &creator, script_pubkey, &mut data)
            }
            None => produce_signature(provider, &DummyCreator, script_pubkey, &mut data),
        };
        data.complete &= finalize;
        self.inputs[index].update(&data);
        (complete, data)
    }

    /// `UpdatePSBTOutput`: the redeem script and key origins `provider` knows for output `index`,
    /// found by producing a signature that spends it.
    ///
    /// `provider` must have no secret key: Core signs as the transaction's first input, which
    /// need not exist.
    // Core: psbt.cpp:222-240
    pub fn update_output(&mut self, provider: &dyn SigningProvider, index: usize) {
        let output = &mut self.outputs[index];
        let mut data = SignatureData::default();
        fill_common(&output.redeem_script, &output.hd_keypaths, &mut data);
        let creator = Creator {
            tx: self.tx.raw(),
            n_in: 0,
            hash_type: SIGHASH_ALL,
        };
        let script_pubkey = self.tx.outputs()[index].script_pubkey().as_bytes();
        produce_signature(provider, &creator, script_pubkey, &mut data);
        take_common(&mut output.redeem_script, &mut output.hd_keypaths, &data);
    }

    /// `FinalizePSBT`: completes each input its partial signatures suffice for; whether all are.
    /// As in Core, a final scriptSig that came with the PSBT counts as complete without being
    /// verified: [`input_verifies`](Self::input_verifies) tells.
    // Core: psbt.cpp:324-337
    pub fn finalize(&mut self) -> bool {
        let mut complete = true;
        for i in 0..self.inputs.len() {
            complete &= self.sign_input(&DummySigningProvider, i, Some(SIGHASH_ALL), true).0;
        }
        complete
    }

    /// `FinalizeAndExtractPSBT`: the signed transaction, when every input is final. It does not
    /// look at final scriptSigs that came with the PSBT: [`input_verifies`](Self::input_verifies)
    /// does.
    // Core: psbt.cpp:339-352
    pub fn finalize_and_extract(&mut self) -> Option<Transaction> {
        self.finalize().then(|| self.with_final_script_sigs())
    }

    fn with_final_script_sigs(&self) -> Transaction {
        with_script_sigs(self.tx.raw(), |i| self.inputs[i].final_script_sig.clone())
    }
}

/// `PSBTRole`, in the order a transaction passes through them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Creator,
    Updater,
    Signer,
    Finalizer,
    Extractor,
}

impl Role {
    /// `PSBTRoleName`.
    // Core: psbt.cpp:367-377
    pub fn name(self) -> &'static str {
        match self {
            Role::Creator => "creator",
            Role::Updater => "updater",
            Role::Signer => "signer",
            Role::Finalizer => "finalizer",
            Role::Extractor => "extractor",
        }
    }
}

/// A `PSBTInputAnalysis`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputAnalysis {
    pub has_utxo: bool,
    pub is_final: bool,
    pub next: Role,
    pub missing_pubkeys: Vec<KeyId>,
    pub missing_sigs: Vec<KeyId>,
    /// Zero when none is missing.
    pub missing_redeem_script: ScriptId,
}

/// A `PSBTAnalysis`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Analysis {
    pub inputs: Vec<InputAnalysis>,
    pub estimated_vsize: Option<i64>,
    /// Duffs per kB.
    pub estimated_feerate: Option<i64>,
    pub fee: Option<i64>,
    pub next: Role,
    /// Empty for a valid PSBT.
    pub error: String,
}

impl Analysis {
    /// `SetInvalid`: the error alone.
    fn invalid(error: String) -> Analysis {
        Analysis {
            inputs: Vec::new(),
            estimated_vsize: None,
            estimated_feerate: None,
            fee: None,
            next: Role::Creator,
            error,
        }
    }
}

/// `AnalyzePSBT`: what each input lacks and whose turn it is; with every UTXO known the fee, and
/// with every input solvable the final size and fee rate.
// Core: node/psbt.cpp:15-146
pub fn analyze(mut psbt: Psbt, bytes_per_sigop: u32) -> Analysis {
    let mut amount_in = 0;
    let mut have_all_utxos = true;
    let mut inputs = Vec::with_capacity(psbt.inputs.len());
    for i in 0..psbt.inputs.len() {
        let utxo = psbt.input_utxo(i);
        let has_utxo = utxo.is_some();
        have_all_utxos &= has_utxo;
        if let Some(utxo) = utxo {
            let value = utxo.value();
            if !money_range(value) || !money_range(amount_in + value) {
                return Analysis::invalid(format!(
                    "PSBT is not valid. Input {i} has invalid value"
                ));
            }
            amount_in += value;
            if is_unspendable(utxo.script_pubkey().as_bytes()) {
                return Analysis::invalid(format!(
                    "PSBT is not valid. Input {i} spends unspendable output"
                ));
            }
        } else if let Some(utxo) = &psbt.inputs[i].non_witness_utxo
            && psbt.tx.inputs()[i].prevout().index() as usize >= utxo.outputs().len()
        {
            return Analysis::invalid(format!(
                "PSBT is not valid. Input {i} specifies invalid prevout"
            ));
        }
        let mut analysis = InputAnalysis {
            has_utxo,
            is_final: false,
            next: Role::Extractor,
            missing_pubkeys: Vec::new(),
            missing_sigs: Vec::new(),
            missing_redeem_script: [0; 20],
        };
        if psbt.input_verifies(i) {
            analysis.is_final = true;
        } else {
            let (complete, data) =
                psbt.sign_input(&DummySigningProvider, i, Some(SIGHASH_ALL), true);
            analysis.next = if complete {
                Role::Finalizer
            } else if data.missing_pubkeys.is_empty()
                && data.missing_redeem_script == [0; 20]
                && !data.missing_sigs.is_empty()
            {
                Role::Signer
            } else {
                Role::Updater
            };
            if !complete {
                analysis.missing_pubkeys = data.missing_pubkeys;
                analysis.missing_sigs = data.missing_sigs;
                analysis.missing_redeem_script = data.missing_redeem_script;
            }
        }
        inputs.push(analysis);
    }
    let mut result = Analysis {
        next: inputs.iter().map(|i| i.next).min().unwrap_or(Role::Extractor),
        inputs,
        estimated_vsize: None,
        estimated_feerate: None,
        fee: None,
        error: String::new(),
    };
    if !have_all_utxos {
        return result;
    }
    let mut amount_out = 0;
    for output in psbt.tx.outputs() {
        if !money_range(output.value()) || !money_range(amount_out + output.value()) {
            return Analysis::invalid("PSBT is not valid. Output amount invalid".into());
        }
        amount_out += output.value();
    }
    let fee = amount_in - amount_out;
    result.fee = Some(fee);

    let solvable =
        (0..psbt.inputs.len()).all(|i| psbt.sign_input(&DummySigningProvider, i, None, true).0);
    if solvable {
        let tx = Tx::new(psbt.with_final_script_sigs());
        let spent =
            |i: usize| psbt.input_utxo(i).expect("every UTXO is known").script_pubkey().as_bytes();
        let sigops = transaction_sigop_count(tx.raw(), spent, ScriptFlags::STANDARD);
        let vsize =
            i64::from(tx.size()).max(i64::from(sigops).wrapping_mul(i64::from(bytes_per_sigop)));
        result.estimated_vsize = Some(vsize);
        // `CFeeRate(fee, uint32_t)`: a size of 0 has rate 0.
        // Core: policy/feerate.cpp:11-20
        let bytes = i64::from(vsize as u32);
        result.estimated_feerate = Some((fee * 1000).checked_div(bytes).unwrap_or(0));
    }
    result
}

#[cfg(test)]
mod tests;
