//! Core's wallet encryption (`wallet/crypter.cpp`) and the encodings of its secret keys.
//!
//! - The passphrase becomes an AES-256 key and IV through `BytesToKeySHA512AES`: SHA-512 over
//!   passphrase and salt, then `rounds - 1` more passes; bytes 0..32 are the key, 32..48 the IV.
//! - That pair decrypts the `mkey` record into the 32-byte master key.
//! - Every other secret is encrypted under the master key with an IV that names its owner: the
//!   first 16 bytes of `Hash(pubkey)`, or of the chain id for the fields of an HD chain.
//!
//! All of it is AES-256-CBC with PKCS#7 padding. Secrets are kept on the heap, so that moving one
//! copies a pointer; they and the buffers on the way to them are overwritten on drop. What the hash
//! and curve crates put on the stack is not: they take a secret key and return a hash by value.

use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes256Dec, Aes256Enc};
use bitcoin_hashes::hmac::HmacEngine;
use bitcoin_hashes::{Hash as _, HashEngine, hash160, sha256d, sha512};
use secp256k1::{PublicKey, Scalar, SecretKey};
use zeroize::Zeroizing;

use super::record::XPUB_SIZE;
use crate::Hash256;

/// Core's `WALLET_CRYPTO_SALT_SIZE`.
const SALT_LEN: usize = 8;

/// The most key derivation rounds one unlock spends, over all of a wallet's `mkey` records. Core
/// has no bound; it calibrates the count to about 0.1 s (25,000 at least, under a million on
/// today's machines), so only a crafted file exceeds this, and it would hash for hours.
pub(super) const MAX_KDF_ROUNDS: u32 = 10_000_000;

const PBKDF2_ROUNDS: u32 = 2048;
/// `CMnemonic::ToSeed` cuts its salt here.
const MAX_MNEMONIC_SALT: usize = 256;

/// Secret bytes: overwritten on drop, and never printed.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBytes(<{} bytes redacted>)", self.len())
    }
}

/// 32 secret bytes that never leave their place on the heap.
#[derive(PartialEq, Eq)]
struct Secret32(Box<Zeroizing<[u8; 32]>>);

impl Secret32 {
    fn copy_of(bytes: &[u8]) -> Option<Self> {
        let mut out = Self(Box::new(Zeroizing::new([0; 32])));
        if bytes.len() != out.0.len() {
            return None;
        }
        out.0.copy_from_slice(bytes);
        Some(out)
    }
}

impl Clone for Secret32 {
    fn clone(&self) -> Self {
        Self::copy_of(&**self.0).expect("32 bytes")
    }
}

/// A 32-byte secp256k1 secret key that was checked to be in range.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyBytes(Secret32);

impl KeyBytes {
    /// `None` when `bytes` is not 32 bytes, or not a valid secret key.
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let out = Self(Secret32::copy_of(bytes)?);
        let mut key = SecretKey::from_secret_bytes(*out.expose()).ok()?;
        key.non_secure_erase();
        Some(out)
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0.0
    }

    /// The serialized public key, compressed or not.
    pub fn public_key(&self, compressed: bool) -> Vec<u8> {
        let mut key = SecretKey::from_secret_bytes(*self.expose()).expect("checked in `new`");
        let public = PublicKey::from_secret_key(&key);
        key.non_secure_erase();
        if compressed {
            public.serialize().to_vec()
        } else {
            public.serialize_uncompressed().to_vec()
        }
    }

    /// Whether this is the secret key of `pubkey` (`CKey::VerifyPubKey`). A hybrid public key
    /// never matches: Core reads one, but writes only its own serialization.
    pub(super) fn matches(&self, pubkey: &[u8]) -> bool {
        self.public_key(pubkey.len() == 33) == pubkey
    }
}

impl std::fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyBytes(<redacted>)")
    }
}

/// A `CMasterKey`, the value of an `mkey` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterKeyRecord {
    pub crypted_key: SecretBytes,
    pub salt: Vec<u8>,
    /// 0 is SHA-512, the only method Core implements.
    pub method: u32,
    pub rounds: u32,
}

/// The wallet's decrypted master key.
pub(super) struct MasterKey(Secret32);

impl MasterKeyRecord {
    /// Core's `SetKeyFromPassphrase` and `Decrypt`. `None` for a wrong passphrase (the padding of
    /// a 32-byte key is a whole block, so chance does not get past it), and for parameters Core
    /// refuses or that exceed [`MAX_KDF_ROUNDS`].
    pub(super) fn decrypt(&self, passphrase: &[u8]) -> Option<MasterKey> {
        if self.method != 0
            || self.rounds == 0
            || self.rounds > MAX_KDF_ROUNDS
            || self.salt.len() != SALT_LEN
        {
            return None;
        }
        let state = passphrase_key(passphrase, &self.salt, self.rounds);
        let (key, rest) = state.split_first_chunk::<32>().expect("64 bytes");
        let iv = rest.first_chunk::<16>().expect("32 bytes");
        let plain = cbc_decrypt(key, iv, self.crypted_key.expose())?;
        Secret32::copy_of(plain.expose()).map(MasterKey)
    }
}

// Core: wallet/crypter.cpp BytesToKeySHA512AES
fn passphrase_key(passphrase: &[u8], salt: &[u8], rounds: u32) -> Zeroizing<[u8; 64]> {
    let mut engine = sha512::Hash::engine();
    engine.input(passphrase);
    engine.input(salt);
    let mut state = Zeroizing::new(sha512::Hash::from_engine(engine).to_byte_array());
    for _ in 1..rounds {
        *state = sha512::Hash::hash(&*state).to_byte_array();
    }
    state
}

impl MasterKey {
    /// The master key in the first 32 bytes of `random`, and its record: encrypted under the
    /// passphrase and the rest of `random`, the salt.
    // Core: wallet/wallet.cpp CWallet::EncryptWallet
    pub(super) fn encrypted(
        passphrase: &[u8],
        random: &[u8; 32 + SALT_LEN],
        rounds: u32,
    ) -> (Self, MasterKeyRecord) {
        let (master, salt) = random.split_at(32);
        let state = passphrase_key(passphrase, salt, rounds);
        let (key, rest) = state.split_first_chunk::<32>().expect("64 bytes");
        let iv = rest.first_chunk::<16>().expect("32 bytes");
        let record = MasterKeyRecord {
            crypted_key: cbc_encrypt(key, iv, master),
            salt: salt.to_vec(),
            method: 0,
            rounds,
        };
        (Self(Secret32::copy_of(master).expect("32 bytes")), record)
    }

    /// Core's `EncryptSecret`, the reverse of [`decrypt`](Self::decrypt).
    pub(super) fn encrypt(&self, secret: &[u8], owner: &Hash256) -> SecretBytes {
        cbc_encrypt(&self.0.0, owner.first_chunk().expect("32 bytes"), secret)
    }

    /// Core's `DecryptSecret`: `owner` is `Hash(pubkey)`, or the HD chain's id.
    pub(super) fn decrypt(&self, ciphertext: &[u8], owner: &Hash256) -> Option<SecretBytes> {
        cbc_decrypt(&self.0.0, owner.first_chunk().expect("32 bytes"), ciphertext)
    }

    /// Core's `DecryptKey`: the key must also belong to `pubkey`.
    pub(super) fn decrypt_key(&self, ciphertext: &[u8], pubkey: &[u8]) -> Option<KeyBytes> {
        let plain = self.decrypt(ciphertext, &hash256(pubkey))?;
        KeyBytes::new(plain.expose()).filter(|key| key.matches(pubkey))
    }
}

/// AES-256-CBC with PKCS#7 padding. `None` when the length or the padding is wrong, or nothing is
/// left without it: Core never encrypts an empty secret, and does not take one.
// Core: crypto/aes.cpp CBCDecrypt
fn cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], ciphertext: &[u8]) -> Option<SecretBytes> {
    let (blocks, rest) = ciphertext.as_chunks::<16>();
    if blocks.is_empty() || !rest.is_empty() {
        return None;
    }
    let cipher = Aes256Dec::new(key.into());
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    let mut previous = iv;
    for (out, block) in plain.as_chunks_mut::<16>().0.iter_mut().zip(blocks) {
        let out: &mut Array<u8, _> = out.into();
        cipher.decrypt_block(out);
        for (byte, mask) in out.iter_mut().zip(previous) {
            *byte ^= mask;
        }
        previous = block;
    }
    let pad = usize::from(*plain.last()?);
    let end = plain.len().checked_sub(pad).filter(|&end| end > 0 && (1..=16).contains(&pad))?;
    if plain[end..].iter().any(|&b| usize::from(b) != pad) {
        return None;
    }
    plain.truncate(end);
    Some(SecretBytes(plain))
}

// Core: crypto/aes.cpp CBCEncrypt
fn cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plain: &[u8]) -> SecretBytes {
    let size = (plain.len() / 16 + 1) * 16;
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(plain);
    out.resize(size, (size - plain.len()) as u8);
    let cipher = Aes256Enc::new(key.into());
    let mut previous = *iv;
    for block in out.as_chunks_mut::<16>().0 {
        for (byte, mask) in block.iter_mut().zip(previous) {
            *byte ^= mask;
        }
        cipher.encrypt_block((&mut *block).into());
        previous = *block;
    }
    SecretBytes(out)
}

/// What `CPrivKey` has around a key: before it, and between it and its public key. It names the
/// curve's parameters.
// Core: key.cpp ec_seckey_export_der
#[rustfmt::skip]
const DER_COMPRESSED: (&[u8], &[u8]) = (&[
    0x30, 0x81, 0xd3, 0x02, 0x01, 0x01, 0x04, 0x20,
], &[
    0xa0, 0x81, 0x85, 0x30, 0x81, 0x82, 0x02, 0x01, 0x01, 0x30, 0x2c, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x01, 0x01, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f, 0x30, 0x06, 0x04, 0x01, 0x00, 0x04, 0x01, 0x07, 0x04,
    0x21, 0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
    0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
    0x17, 0x98, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e,
    0x8c, 0xd0, 0x36, 0x41, 0x41, 0x02, 0x01, 0x01, 0xa1, 0x24, 0x03, 0x22, 0x00,
]);
#[rustfmt::skip]
const DER_UNCOMPRESSED: (&[u8], &[u8]) = (&[
    0x30, 0x82, 0x01, 0x13, 0x02, 0x01, 0x01, 0x04, 0x20,
], &[
    0xa0, 0x81, 0xa5, 0x30, 0x81, 0xa2, 0x02, 0x01, 0x01, 0x30, 0x2c, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x01, 0x01, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f, 0x30, 0x06, 0x04, 0x01, 0x00, 0x04, 0x01, 0x07, 0x04,
    0x41, 0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
    0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
    0x17, 0x98, 0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11,
    0x08, 0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10,
    0xd4, 0xb8, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e,
    0x8c, 0xd0, 0x36, 0x41, 0x41, 0x02, 0x01, 0x01, 0xa1, 0x44, 0x03, 0x42, 0x00,
]);

/// Core's `CPrivKey` of a key, the reverse of [`key_from_der`].
pub(super) fn der_from_key(key: &KeyBytes, compressed: bool) -> SecretBytes {
    let (start, middle) = if compressed {
        DER_COMPRESSED
    } else {
        DER_UNCOMPRESSED
    };
    let public = key.public_key(compressed);
    SecretBytes::new([start, key.expose(), middle, &public].concat())
}

/// The secret key inside Core's `CPrivKey`, a SEC1 `ECPrivateKey` in DER. Only the start is read,
/// as in Core: the version and the key itself, not the curve parameters after them.
// Core: key.cpp ec_seckey_import_der
pub(super) fn key_from_der(der: &[u8]) -> Option<KeyBytes> {
    let rest = der.strip_prefix(&[0x30])?;
    let (&length_size, rest) = rest.split_first()?;
    let (length, rest) = match length_size {
        0x81 => rest.split_first().map(|(&n, rest)| (usize::from(n), rest))?,
        0x82 => {
            let (n, rest) = rest.split_first_chunk::<2>()?;
            (usize::from(u16::from_be_bytes(*n)), rest)
        }
        _ => return None,
    };
    if rest.len() < length {
        return None;
    }
    let rest = rest.strip_prefix(&[0x02, 0x01, 0x01, 0x04])?;
    let (&size, rest) = rest.split_first()?;
    let secret = rest.get(..usize::from(size))?;
    let mut padded = Zeroizing::new([0u8; 32]);
    let start = padded.len().checked_sub(secret.len())?;
    padded[start..].copy_from_slice(secret);
    KeyBytes::new(&*padded)
}

/// Core's `CPubKey::IsFullyValid`: a public key that is a point of the curve.
pub(super) fn is_point(pubkey: &[u8]) -> bool {
    PublicKey::from_slice(pubkey).is_ok()
}

/// Core's `Hash`: double SHA-256.
pub(super) fn hash256(data: &[u8]) -> Hash256 {
    sha256d::Hash::hash(data).to_byte_array()
}

/// Core's `Hash160`, the id of a public key or script.
pub(super) fn hash160(data: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(data).to_byte_array()
}

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut engine = HmacEngine::<sha512::HashEngine>::new(key);
    for part in parts {
        engine.input(part);
    }
    Zeroizing::new(engine.finalize().to_byte_array())
}

/// Core's `CMnemonic::ToSeed`: BIP39's PBKDF2 over the bytes as they are (no NFKD), with the salt
/// cut at 256 bytes.
pub(super) fn mnemonic_to_seed(mnemonic: &[u8], passphrase: &[u8]) -> SecretBytes {
    let mut salt = Zeroizing::new(Vec::with_capacity(8 + passphrase.len()));
    salt.extend_from_slice(b"mnemonic");
    salt.extend_from_slice(passphrase);
    let salt = &salt[..salt.len().min(MAX_MNEMONIC_SALT)];
    let mut block = hmac_sha512(mnemonic, &[salt, &1u32.to_be_bytes()]);
    let mut seed = Zeroizing::new(block.to_vec());
    for _ in 1..PBKDF2_ROUNDS {
        block = hmac_sha512(mnemonic, &[&*block]);
        for (byte, next) in seed.iter_mut().zip(block.iter()) {
            *byte ^= next;
        }
    }
    SecretBytes(seed)
}

/// The first hardened index of BIP32.
pub(super) const HARDENED: u32 = 1 << 31;

/// A BIP32 secret key with its chain code. `None` below is the 1-in-2^127 case that there is no
/// such key.
pub(super) struct ExtKey {
    pub(super) key: KeyBytes,
    pub(super) chain_code: SecretBytes,
}

impl ExtKey {
    /// The master key of a seed.
    pub(super) fn master(seed: &[u8]) -> Option<Self> {
        let node = hmac_sha512(b"Bitcoin seed", &[seed]);
        let (key, chain_code) = node.split_at(32);
        Some(Self {
            key: KeyBytes::new(key)?,
            chain_code: chain_code.into(),
        })
    }

    // Core: key.cpp CKey::Derive
    pub(super) fn child(&self, index: u32) -> Option<Self> {
        let parent = if index < HARDENED {
            Zeroizing::new(self.key.public_key(true))
        } else {
            let mut key = Zeroizing::new(Vec::with_capacity(33));
            key.push(0);
            key.extend_from_slice(self.key.expose());
            key
        };
        let node = hmac_sha512(self.chain_code.expose(), &[&parent, &index.to_be_bytes()]);
        let (tweak, chain_code) = node.split_first_chunk::<32>().expect("64 bytes");
        let mut tweak = Scalar::from_be_bytes(*tweak).ok()?;
        let mut key = SecretKey::from_secret_bytes(*self.key.expose()).expect("checked in `new`");
        let child = key.add_tweak(&tweak);
        key.non_secure_erase();
        tweak.non_secure_erase();
        let mut child = child.ok()?;
        let bytes = Zeroizing::new(child.to_secret_bytes());
        child.non_secure_erase();
        Some(Self {
            key: KeyBytes::new(&*bytes)?,
            chain_code: chain_code.into(),
        })
    }

    /// `CExtPubKey::Encode`: what is not in the key itself is given.
    pub(super) fn xpub(&self, depth: u8, parent: &[u8; 4], index: u32) -> [u8; XPUB_SIZE] {
        let parts: [&[u8]; 5] = [
            &[depth],
            parent,
            &index.to_be_bytes(),
            self.chain_code.expose(),
            &self.key.public_key(true),
        ];
        parts.concat().try_into().expect("74 bytes")
    }

    /// The first bytes of the public key's id.
    pub(super) fn fingerprint(&self) -> [u8; 4] {
        *hash160(&self.key.public_key(true)).first_chunk().expect("20 bytes")
    }

    pub(super) fn descend(&self, path: &[u32]) -> Option<Self> {
        let (&first, rest) = path.split_first()?;
        rest.iter().try_fold(self.child(first)?, |node, &index| node.child(index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NIST SP 800-38A F.2.6, CBC-AES256: the padding is the only thing it lacks.
    #[test]
    fn cbc_matches_the_nist_vector() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .try_into()
            .unwrap();
        let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let ct = cbc_encrypt(&key, &iv, &plain);
        assert_eq!(
            ct.expose()[..32],
            hex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d")
        );
        assert_eq!(cbc_decrypt(&key, &iv, ct.expose()).unwrap().expose(), plain);
    }

    #[test]
    fn cbc_refuses_bad_lengths_and_padding() {
        let (key, iv) = ([7; 32], [9; 16]);
        for len in [1usize, 15, 16, 17, 64] {
            let plain = vec![0xa5; len];
            let ct = cbc_encrypt(&key, &iv, &plain);
            assert_eq!(cbc_decrypt(&key, &iv, ct.expose()).unwrap().expose(), plain);
            assert!(cbc_decrypt(&key, &iv, &ct.expose()[1..]).is_none());
        }
        assert!(cbc_decrypt(&key, &iv, &[]).is_none());
        // A first block whose decryption is all zero but the last byte: `iv` sets the padding.
        let zero = cbc_encrypt(&key, &[0; 16], &[0; 16]);
        let pad = |last: [u8; 2]| {
            let mut iv = [0; 16];
            iv[14..].copy_from_slice(&last);
            cbc_decrypt(&key, &iv, &zero.expose()[..16]).map(|p| p.len())
        };
        assert_eq!(pad([0, 1]), Some(15));
        assert_eq!(pad([2, 2]), Some(14));
        assert_eq!(pad([1, 2]), None, "the padding bytes disagree");
        assert_eq!(pad([0, 0]), None);
        assert_eq!(pad([0, 17]), None);
        assert!(cbc_decrypt(&key, &[16; 16], &zero.expose()[..16]).is_none(), "padding alone");
    }

    #[test]
    fn a_master_key_opens_with_its_passphrase_only() {
        let mut state = sha512::Hash::hash(b"pw\x01\x01\x01\x01\x01\x01\x01\x01").to_byte_array();
        for _ in 1..3 {
            state = sha512::Hash::hash(&state).to_byte_array();
        }
        let master = [0x42; 32];
        let record = MasterKeyRecord {
            crypted_key: cbc_encrypt(
                state[..32].try_into().unwrap(),
                state[32..48].try_into().unwrap(),
                &master,
            ),
            salt: vec![1; 8],
            method: 0,
            rounds: 3,
        };
        assert_eq!(**record.decrypt(b"pw").unwrap().0.0, master);
        assert!(record.decrypt(b"wp").is_none());
        for refused in [
            MasterKeyRecord {
                salt: vec![1; 7],
                ..record.clone()
            },
            MasterKeyRecord {
                method: 1,
                ..record.clone()
            },
            MasterKeyRecord {
                rounds: 0,
                ..record.clone()
            },
            MasterKeyRecord {
                rounds: MAX_KDF_ROUNDS + 1,
                ..record.clone()
            },
            MasterKeyRecord {
                rounds: 4,
                ..record
            },
        ] {
            assert!(refused.decrypt(b"pw").is_none());
        }
    }

    #[test]
    fn der_keys_are_read_as_core_reads_them() {
        let der = |head: &[u8], key: &[u8]| [head, key, &[0xa0, 0x03, 1, 2, 3]].concat();
        let key = [0x11; 32];
        let good = der(&[0x30, 0x81, 0x2a, 2, 1, 1, 4, 32], &key);
        assert_eq!(key_from_der(&good).unwrap().expose(), &key);
        let long = der(&[0x30, 0x82, 0, 0x2a, 2, 1, 1, 4, 32], &key);
        assert_eq!(key_from_der(&long).unwrap().expose(), &key);
        // A short key is padded on the left.
        let short = der(&[0x30, 0x81, 0x0b, 2, 1, 1, 4, 1], &[5]);
        assert_eq!(key_from_der(&short).unwrap().expose()[31], 5);
        for bad in [
            &good[..good.len() - 1],
            &good[1..],
            &[],
            &der(&[0x30, 0x2a, 2, 1, 1, 4, 32], &key),
            &der(&[0x30, 0x81, 0x2a, 2, 1, 2, 4, 32], &key),
            &der(&[0x30, 0x81, 0x2b, 2, 1, 1, 4, 33], &[1; 33]),
            &der(&[0x30, 0x81, 0x2a, 2, 1, 1, 4, 32], &[0; 32]),
            &der(&[0x30, 0x81, 0x2a, 2, 1, 1, 4, 32], &[0xff; 32]),
        ] {
            assert!(key_from_der(bad).is_none());
        }
    }

    /// BIP39's first English vector, and BIP32's first.
    #[test]
    fn seeds_and_master_keys_match_the_bips() {
        let phrase = [["abandon"; 11].join(" "), "about".to_owned()].join(" ");
        let seed = mnemonic_to_seed(phrase.as_bytes(), b"TREZOR");
        assert_eq!(seed.len(), 64);
        assert_eq!(seed.expose()[..4], [0xc5, 0x52, 0x57, 0xc3]);
        let master = ExtKey::master(&(0..16).collect::<Vec<u8>>()).unwrap();
        let is = |node: &ExtKey, key: &str, chain_code: &str| {
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            assert_eq!(hex(node.key.expose()), key);
            assert_eq!(hex(node.chain_code.expose()), chain_code);
        };
        is(
            &master,
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
            "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508",
        );
        // m/0H and m/0H/1.
        is(
            &master.child(HARDENED).unwrap(),
            "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea",
            "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141",
        );
        is(
            &master.descend(&[HARDENED, 1]).unwrap(),
            "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368",
            "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19",
        );
        // Core cuts the salt at 256 bytes, so only the first 248 of the passphrase count.
        let long = [b'x'; 300];
        assert_eq!(
            mnemonic_to_seed(b"a", &long[..248]).expose(),
            mnemonic_to_seed(b"a", &long).expose()
        );
    }

    #[test]
    fn secrets_are_not_printed() {
        let key = KeyBytes::new(&[0x11; 32]).unwrap();
        assert_eq!(format!("{key:?}"), "KeyBytes(<redacted>)");
        let bytes = SecretBytes::new(vec![0x11; 3]);
        assert_eq!(format!("{bytes:?}"), "SecretBytes(<3 bytes redacted>)");
    }
}
