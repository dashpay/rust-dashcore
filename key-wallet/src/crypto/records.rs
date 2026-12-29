//! The stored records of an encrypted wallet and their byte formats.
//!
//! Plain data: nothing here derives, encrypts or decrypts, so a build without the
//! `encryption` feature still reads and rewrites an encrypted wallet unchanged. All
//! integers are little-endian. A reader refuses whatever it does not know with
//! [`CryptoError::UnsupportedFormat`]; nothing is skipped or preserved.

use core::fmt;

use super::error::CryptoError;
use super::params::KdfParams;

/// Bytes of a salt.
pub(crate) const SALT_LEN: usize = 16;
/// Bytes of an XChaCha20-Poly1305 nonce.
pub(crate) const NONCE_LEN: usize = 24;
/// Bytes of a Poly1305 tag.
pub(crate) const TAG_LEN: usize = 16;
/// Bytes of the master key and of the key that wraps it.
pub(crate) const KEY_LEN: usize = 32;

/// The wallet's master key, encrypted under a key derived from the passphrase. One per
/// wallet; a passphrase change replaces it and nothing else.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | magic `KWMK` |
/// | 4 | 1 | format version, 1 |
/// | 5 | 1 | KDF, 1 = argon2id v0x13 |
/// | 6 | 12 | memory in KiB, passes, lanes (u32 each) |
/// | 18 | 16 | salt |
/// | 34 | 24 | nonce |
/// | 58 | 48 | encrypted master key and its tag |
#[derive(Clone, PartialEq, Eq)]
pub struct MasterKeyRecord([u8; MasterKeyRecord::LEN]);

impl MasterKeyRecord {
    /// Length of an encoded record.
    pub const LEN: usize = Self::WRAPPED + KEY_LEN + TAG_LEN;

    const MAGIC: [u8; 4] = *b"KWMK";
    const VERSION: u8 = 1;
    const KDF_ARGON2ID: u8 = 1;
    const SALT: usize = 18;
    const NONCE: usize = Self::SALT + SALT_LEN;
    const WRAPPED: usize = Self::NONCE + NONCE_LEN;

    /// Reads an encoded record. The KDF parameters are not judged here: that needs the
    /// caller's budget, before the KDF runs.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; Self::LEN] =
            bytes.try_into().map_err(|_| CryptoError::UnsupportedFormat)?;
        if bytes[..4] != Self::MAGIC || bytes[4] != Self::VERSION || bytes[5] != Self::KDF_ARGON2ID
        {
            return Err(CryptoError::UnsupportedFormat);
        }
        Ok(Self(bytes))
    }

    /// The encoded record.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The KDF parameters the record asks for. Unauthenticated until the passphrase has
    /// opened the record.
    pub fn kdf_params(&self) -> KdfParams {
        let field = |at: usize| {
            u32::from_le_bytes([self.0[at], self.0[at + 1], self.0[at + 2], self.0[at + 3]])
        };
        KdfParams {
            m_kib: field(6),
            t: field(10),
            p: field(14),
        }
    }
}

#[cfg(feature = "encryption")]
impl MasterKeyRecord {
    /// A record whose master key is still to be written ([`wrapped_mut`](Self::wrapped_mut)).
    pub(crate) fn new(params: KdfParams, salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN]) -> Self {
        let mut bytes = [0; Self::LEN];
        bytes[..4].copy_from_slice(&Self::MAGIC);
        bytes[4] = Self::VERSION;
        bytes[5] = Self::KDF_ARGON2ID;
        bytes[6..10].copy_from_slice(&params.m_kib.to_le_bytes());
        bytes[10..14].copy_from_slice(&params.t.to_le_bytes());
        bytes[14..18].copy_from_slice(&params.p.to_le_bytes());
        bytes[Self::SALT..Self::NONCE].copy_from_slice(salt);
        bytes[Self::NONCE..Self::WRAPPED].copy_from_slice(nonce);
        Self(bytes)
    }

    /// Every byte before the nonce: the part the encryption authenticates as data.
    pub(crate) fn header(&self) -> &[u8] {
        &self.0[..Self::NONCE]
    }

    pub(crate) fn salt(&self) -> &[u8] {
        &self.0[Self::SALT..Self::NONCE]
    }

    pub(crate) fn nonce(&self) -> &[u8; NONCE_LEN] {
        self.0[Self::NONCE..Self::WRAPPED].try_into().expect("24 bytes")
    }

    /// The encrypted master key and its tag.
    pub(crate) fn wrapped(&self) -> &[u8] {
        &self.0[Self::WRAPPED..]
    }

    pub(crate) fn wrapped_mut(&mut self) -> &mut [u8] {
        &mut self.0[Self::WRAPPED..]
    }
}

/// Shows the format and KDF parameters, never the salt, nonce or key bytes.
impl fmt::Debug for MasterKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKeyRecord")
            .field("version", &self.0[4])
            .field("kdf", &self.kdf_params())
            .finish_non_exhaustive()
    }
}

/// What a [`SealedRecord`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    /// The wallet's mnemonic, seed or root key. One per wallet, record ID zero.
    WalletSecret,
    /// An imported secret key. The record ID is the SHA-256 of its P2PKH script.
    ImportedKey,
    /// A secret the application keeps outside the wallet file, of a kind it numbers itself,
    /// 128 to 255. The record ID is the application's.
    Application(u8),
}

impl RecordKind {
    #[cfg(feature = "encryption")]
    const fn to_byte(self) -> u8 {
        match self {
            RecordKind::WalletSecret => 1,
            RecordKind::ImportedKey => 2,
            RecordKind::Application(kind) => kind,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(RecordKind::WalletSecret),
            2 => Some(RecordKind::ImportedKey),
            128.. => Some(RecordKind::Application(byte)),
            _ => None,
        }
    }

    /// The kind of a record with this kind byte and ID. `None` for a kind this version does
    /// not know, and for a wallet secret under any ID but zero.
    fn of_record(byte: u8, id: &[u8]) -> Option<Self> {
        Self::from_byte(byte).filter(|kind| *kind != Self::WalletSecret || id == [0; 32])
    }
}

/// One secret, encrypted under the wallet's master key.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | magic `KWSR` |
/// | 4 | 1 | format version, 1 |
/// | 5 | 1 | kind |
/// | 6 | 2 | reserved, 0 |
/// | 8 | 32 | record ID |
/// | 40 | 24 | nonce |
/// | 64 | n + 16 | ciphertext and its tag |
#[derive(Clone, PartialEq, Eq)]
pub struct SealedRecord(Vec<u8>);

impl SealedRecord {
    /// The longest secret a record holds, 1 MiB. A longer record is neither written nor read.
    pub const MAX_SECRET_LEN: usize = 1 << 20;

    /// The longest encoded record.
    pub(crate) const MAX_LEN: usize = Self::BODY + Self::MAX_SECRET_LEN + TAG_LEN;

    const MAGIC: [u8; 4] = *b"KWSR";
    const VERSION: u8 = 1;
    const ID: usize = 8;
    const NONCE: usize = Self::ID + 32;
    const BODY: usize = Self::NONCE + NONCE_LEN;

    /// Reads an encoded record.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < Self::BODY + TAG_LEN
            || bytes.len() > Self::MAX_LEN
            || bytes[..4] != Self::MAGIC
            || bytes[4] != Self::VERSION
            || bytes[6..Self::ID] != [0, 0]
        {
            return Err(CryptoError::UnsupportedFormat);
        }
        RecordKind::of_record(bytes[5], &bytes[Self::ID..Self::NONCE])
            .ok_or(CryptoError::UnsupportedFormat)?;
        Ok(Self(bytes.to_vec()))
    }

    /// The encoded record.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// What the record holds.
    pub fn kind(&self) -> RecordKind {
        RecordKind::from_byte(self.0[5]).expect("checked by every constructor")
    }

    /// The record ID.
    pub fn id(&self) -> &[u8; 32] {
        self.0[Self::ID..Self::NONCE].try_into().expect("32 bytes")
    }
}

#[cfg(feature = "encryption")]
impl SealedRecord {
    /// A record holding `plaintext` where its ciphertext belongs, and a zero tag. The caller
    /// encrypts [`body_mut`](Self::body_mut) in place before letting go of it.
    ///
    /// # Errors
    /// `UnsupportedFormat` for a record [`decode`](Self::decode) would refuse.
    pub(crate) fn unsealed(
        kind: RecordKind,
        id: &[u8; 32],
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        if RecordKind::of_record(kind.to_byte(), id) != Some(kind)
            || plaintext.len() > Self::MAX_SECRET_LEN
        {
            return Err(CryptoError::UnsupportedFormat);
        }
        let tag_at = Self::BODY + plaintext.len();
        // Filled in place: a growing buffer would leave a plaintext copy behind.
        let mut bytes = vec![0; tag_at + TAG_LEN];
        bytes[..4].copy_from_slice(&Self::MAGIC);
        bytes[4..Self::ID].copy_from_slice(&[Self::VERSION, kind.to_byte(), 0, 0]);
        bytes[Self::ID..Self::NONCE].copy_from_slice(id);
        bytes[Self::NONCE..Self::BODY].copy_from_slice(nonce);
        bytes[Self::BODY..tag_at].copy_from_slice(plaintext);
        Ok(Self(bytes))
    }

    /// Every byte before the nonce: the part the encryption authenticates as data.
    pub(crate) fn header(&self) -> &[u8] {
        &self.0[..Self::NONCE]
    }

    pub(crate) fn nonce(&self) -> &[u8; NONCE_LEN] {
        self.0[Self::NONCE..Self::BODY].try_into().expect("24 bytes")
    }

    /// The ciphertext and its tag.
    pub(crate) fn body(&self) -> &[u8] {
        &self.0[Self::BODY..]
    }

    pub(crate) fn body_mut(&mut self) -> &mut [u8] {
        &mut self.0[Self::BODY..]
    }
}

/// Shows the format, kind and length, never the record's bytes.
impl fmt::Debug for SealedRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedRecord")
            .field("version", &self.0[4])
            .field("kind", &self.kind())
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master_bytes() -> [u8; MasterKeyRecord::LEN] {
        let mut bytes = [0xA5; MasterKeyRecord::LEN];
        bytes[..6].copy_from_slice(b"KWMK\x01\x01");
        bytes[6..18].copy_from_slice(&[0, 0, 1, 0, 3, 0, 0, 0, 1, 0, 0, 0]);
        bytes
    }

    fn sealed_bytes(kind: u8, id: u8, body: usize) -> Vec<u8> {
        let mut bytes = b"KWSR\x01".to_vec();
        bytes.extend_from_slice(&[kind, 0, 0]);
        bytes.extend_from_slice(&[id; 32]);
        bytes.extend_from_slice(&[0xA5; NONCE_LEN]);
        bytes.resize(64 + body, 0xA5);
        bytes
    }

    #[test]
    fn master_key_record_layout() {
        let bytes = master_bytes();
        assert_eq!(bytes.len(), 106);
        let record = MasterKeyRecord::decode(&bytes).unwrap();
        assert_eq!(record.as_bytes(), &bytes);
        assert_eq!(record.kdf_params(), KdfParams::MOBILE_FLOOR);
    }

    #[test]
    fn master_key_record_is_strict() {
        let good = master_bytes();
        for at in 0..6 {
            for bit in 0..8 {
                let mut bad = good;
                bad[at] ^= 1 << bit;
                assert_eq!(MasterKeyRecord::decode(&bad), Err(CryptoError::UnsupportedFormat));
            }
        }
        for len in (0..good.len()).chain([good.len() + 1]) {
            let mut bad = good.to_vec();
            bad.resize(len, 0);
            assert_eq!(MasterKeyRecord::decode(&bad), Err(CryptoError::UnsupportedFormat));
        }
    }

    #[test]
    fn sealed_record_layout() {
        for (byte, id, kind) in [
            (1, 0, RecordKind::WalletSecret),
            (2, 7, RecordKind::ImportedKey),
            (128, 0, RecordKind::Application(128)),
            (255, 7, RecordKind::Application(255)),
        ] {
            let bytes = sealed_bytes(byte, id, 49);
            let record = SealedRecord::decode(&bytes).unwrap();
            assert_eq!(record.as_bytes(), bytes);
            assert_eq!((record.kind(), record.id()), (kind, &[id; 32]));
        }
    }

    #[test]
    fn sealed_record_is_strict() {
        let good = sealed_bytes(1, 0, TAG_LEN);
        assert!(SealedRecord::decode(&good).is_ok());
        // Magic, version, reserved bytes, and the wallet secret's zero ID.
        for at in (0..5).chain(6..40) {
            for bit in 0..8 {
                let mut bad = good.clone();
                bad[at] ^= 1 << bit;
                assert_eq!(SealedRecord::decode(&bad), Err(CryptoError::UnsupportedFormat));
            }
        }
        for kind in (0..128).filter(|k| ![1, 2].contains(k)) {
            let bad = sealed_bytes(kind, 0, TAG_LEN);
            assert_eq!(SealedRecord::decode(&bad), Err(CryptoError::UnsupportedFormat));
        }
        for len in 0..good.len() {
            assert_eq!(SealedRecord::decode(&good[..len]), Err(CryptoError::UnsupportedFormat));
        }
        let longest = SealedRecord::MAX_SECRET_LEN + TAG_LEN;
        assert!(SealedRecord::decode(&sealed_bytes(1, 0, longest)).is_ok());
        let too_long = SealedRecord::decode(&sealed_bytes(1, 0, longest + 1));
        assert_eq!(too_long, Err(CryptoError::UnsupportedFormat));
    }

    #[test]
    fn debug_shows_no_record_bytes() {
        let master = format!("{:?}", MasterKeyRecord::decode(&master_bytes()).unwrap());
        let sealed = format!("{:?}", SealedRecord::decode(&sealed_bytes(2, 0xA5, 49)).unwrap());
        for text in [&master, &sealed] {
            assert!(!text.contains("165") && !text.to_lowercase().contains("a5"), "{text}");
        }
        assert!(master.contains("65536") && sealed.contains("ImportedKey"));
    }
}
