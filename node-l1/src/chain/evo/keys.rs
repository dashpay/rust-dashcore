//! The image's ECDSA keys (`keys.json`) and the P2PKH spends they sign (DESIGN-O2b-5 §2 R6).
//!
//! Every key `keys.json` gives as a WIF with its address is read into a [`KeyRing`], keyed by
//! the address's pubkey hash, after checking that the address is the key's. A coin locked to
//! one of them ([`Lock::P2pkh`](super::super::build::Lock::P2pkh)) is spent by [`KeyRing::sign`]:
//! Core's `SignatureHash` with `SIGHASH_ALL` and a low-S DER signature (RFC 6979, as Core's
//! `CKey::Sign`), then the signature and the compressed key as the scriptSig.

use std::collections::BTreeMap;

use dash_consensus::hash::{hash160, sha256d};
use dash_consensus::script::SIGHASH_ALL;
use dash_consensus::script::sighash::signature_hash;
use secp256k1::{Message, PublicKey, SecretKey};

use super::super::build::{OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160, TxPlan, push};

/// A pubkey hash: what a P2PKH output names.
pub type Pkh = [u8; 20];

/// Regtest's (testnet's) WIF prefix (`SECRET_KEY`).
const WIF_PREFIX: u8 = 0xef;
/// Regtest's (testnet's) pubkey-address prefix (`PUBKEY_ADDRESS`).
const ADDRESS_PREFIX: u8 = 0x8c;

/// The keys of an image, by pubkey hash, each with what `keys.json` calls it.
#[derive(Clone, Debug, Default)]
pub struct KeyRing {
    keys: BTreeMap<Pkh, (SecretKey, String)>,
}

impl KeyRing {
    /// A ring of `key` alone.
    #[cfg(feature = "sut")]
    pub(in crate::chain) fn of(key: SecretKey, role: &str) -> KeyRing {
        KeyRing {
            keys: BTreeMap::from([(pubkey_hash(&key), (key, role.to_owned()))]),
        }
    }

    /// Adds the key `wif` names, refusing one whose `address` is not its own. `role` names the
    /// key in errors and [`KeyRing::role`].
    pub fn add(&mut self, wif: &str, address: &str, role: &str) -> Result<Pkh, String> {
        let key = decode_wif(wif).map_err(|e| format!("{role}: {e}"))?;
        let pkh = pubkey_hash(&key);
        if decode_address(address).map_err(|e| format!("{role}: {e}"))? != pkh {
            return Err(format!("{role}: the address is not the key's"));
        }
        self.keys.entry(pkh).or_insert((key, role.to_owned()));
        Ok(pkh)
    }

    pub fn get(&self, pkh: &Pkh) -> Option<&SecretKey> {
        self.keys.get(pkh).map(|(k, _)| k)
    }

    /// The role of the first record that gave the key.
    pub fn role(&self, pkh: &Pkh) -> Option<&str> {
        self.keys.get(pkh).map(|(_, r)| r.as_str())
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Signs input `n` of `tx`, which spends a P2PKH output to `pkh`, with `SIGHASH_ALL`. The
    /// other inputs' scriptSigs are not signed over, so inputs may be signed in any order; any
    /// later change to the transaction outside them needs a new signature.
    pub fn sign(&self, tx: &mut TxPlan, n: usize, pkh: &Pkh) -> Result<(), String> {
        let key = self.get(pkh).ok_or("a P2PKH coin whose key the ring does not hold")?;
        tx.inputs[n].script_sig = p2pkh_script_sig(tx, n, key);
        Ok(())
    }
}

/// `OP_DUP OP_HASH160 <pkh> OP_EQUALVERIFY OP_CHECKSIG`.
pub fn p2pkh_script(pkh: &Pkh) -> Vec<u8> {
    let mut s = vec![OP_DUP, OP_HASH160];
    s.extend(push(pkh));
    s.extend([OP_EQUALVERIFY, OP_CHECKSIG]);
    s
}

/// The compressed key's hash.
pub fn pubkey_hash(key: &SecretKey) -> Pkh {
    hash160(&PublicKey::from_secret_key(key).serialize())
}

/// The scriptSig spending input `n` of `tx` from `key`'s P2PKH output: `<sig> <pubkey>`.
pub fn p2pkh_script_sig(tx: &TxPlan, n: usize, key: &SecretKey) -> Vec<u8> {
    let script_code = p2pkh_script(&pubkey_hash(key));
    let hash = signature_hash(&script_code, tx.tx().raw(), n, SIGHASH_ALL);
    let mut sig = secp256k1::ecdsa::sign(Message::from_digest(hash), key).serialize_der().to_vec();
    sig.push(SIGHASH_ALL as u8);
    [push(&sig), push(&PublicKey::from_secret_key(key).serialize())].concat()
}

/// A compressed regtest WIF's key.
pub fn decode_wif(wif: &str) -> Result<SecretKey, String> {
    let raw = base58check(wif)?;
    match raw.as_slice() {
        [WIF_PREFIX, key @ .., 0x01] if key.len() == 32 => {
            let bytes: [u8; 32] = key.try_into().expect("32 bytes");
            SecretKey::from_secret_bytes(bytes).map_err(|e| format!("a WIF out of range: {e}"))
        }
        _ => Err("not a compressed regtest WIF".to_owned()),
    }
}

/// A regtest P2PKH address's pubkey hash.
pub fn decode_address(address: &str) -> Result<Pkh, String> {
    let raw = base58check(address)?;
    match raw.as_slice() {
        [ADDRESS_PREFIX, pkh @ ..] if pkh.len() == 20 => Ok(pkh.try_into().expect("20 bytes")),
        _ => Err("not a regtest P2PKH address".to_owned()),
    }
}

/// Base58 with its four-byte `sha256d` checksum, the checksum removed.
fn base58check(s: &str) -> Result<Vec<u8>, String> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry =
            ALPHABET.iter().position(|&a| a == c).ok_or("a character outside base58")? as u32;
        for b in bytes.iter_mut().rev() {
            carry += u32::from(*b) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, carry as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut out = vec![0; zeros];
    out.extend(bytes);
    if out.len() < 4 {
        return Err("too short for a checksum".to_owned());
    }
    let (body, sum) = out.split_at(out.len() - 4);
    if sha256d(body)[..4] != *sum {
        return Err("a bad base58 checksum".to_owned());
    }
    Ok(body.to_vec())
}
