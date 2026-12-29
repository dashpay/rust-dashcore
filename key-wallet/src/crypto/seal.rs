//! XChaCha20-Poly1305 over the stored records.
//!
//! Each seal draws a fresh 24-byte random nonce. The data authenticated beside a ciphertext
//! is a domain string, every record byte before the nonce and the wallet ID, so a record
//! opens only with its own header, in its own wallet. The nonce is authenticated as the
//! cipher's nonce.

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use super::error::CryptoError;
use super::kdf::{derive_key, KdfPolicy};
use super::params::KdfParams;
use super::records::{
    MasterKeyRecord, RecordKind, SealedRecord, KEY_LEN, NONCE_LEN, SALT_LEN, TAG_LEN,
};

const MASTER_DOMAIN: &[u8] = b"key-wallet/mk/v1";
const RECORD_DOMAIN: &[u8] = b"key-wallet/sr/v1";

type WalletId = [u8; 32];

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, CryptoError> {
    #[cfg(test)]
    tests::draw()?;
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| CryptoError::Rng)?;
    Ok(bytes)
}

fn associated_data(domain: &[u8], header: &[u8], wallet_id: &WalletId) -> Vec<u8> {
    [domain, header, wallet_id].concat()
}

/// Encrypts `body`, a plaintext followed by room for the tag, in place.
fn encrypt(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], data: &[u8], body: &mut [u8]) {
    let (text, tag) = body.split_at_mut(body.len() - TAG_LEN);
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(&XNonce::from(*nonce), data, text.into())
        .expect("far below the cipher's length limit");
    tag.copy_from_slice(&sealed);
}

/// Decrypts `body`, a ciphertext followed by its tag. `None` when the tag does not match,
/// which is checked before anything is decrypted.
fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    data: &[u8],
    body: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let (text, tag) = body.split_at_checked(body.len().checked_sub(TAG_LEN)?)?;
    let mut text = Zeroizing::new(text.to_vec());
    XChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(
            &XNonce::from(*nonce),
            data,
            text.as_mut_slice().into(),
            &Tag::try_from(tag).ok()?,
        )
        .ok()?;
    Some(text)
}

/// The random key every secret of a wallet is sealed under. Wiped on drop.
pub(crate) struct MasterKey(Zeroizing<[u8; KEY_LEN]>);

impl MasterKey {
    pub(crate) fn generate() -> Result<Self, CryptoError> {
        random().map(Self)
    }

    /// Encrypts this key under `passphrase`, with a fresh salt and nonce.
    ///
    /// # Errors
    /// `EmptyPassphrase`; `WeakKdf`, `KdfOverBudget` or `KdfAboveCeiling` when `policy` does
    /// not write `params`; `OutOfMemory`; `Rng`.
    pub(crate) fn wrap(
        &self,
        passphrase: &[u8],
        wallet_id: &WalletId,
        params: KdfParams,
        policy: &KdfPolicy,
    ) -> Result<MasterKeyRecord, CryptoError> {
        if passphrase.is_empty() {
            return Err(CryptoError::EmptyPassphrase);
        }
        policy.check_write(params)?;
        self.wrap_with(passphrase, wallet_id, params, &*random()?, &*random()?)
    }

    fn wrap_with(
        &self,
        passphrase: &[u8],
        wallet_id: &WalletId,
        params: KdfParams,
        salt: &[u8; SALT_LEN],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<MasterKeyRecord, CryptoError> {
        let wrapping_key = derive_key(passphrase, salt, params)?;
        let mut record = MasterKeyRecord::new(params, salt, nonce);
        let data = associated_data(MASTER_DOMAIN, record.header(), wallet_id);
        let body = record.wrapped_mut();
        body[..KEY_LEN].copy_from_slice(self.0.as_slice());
        encrypt(&wrapping_key, nonce, &data, body);
        Ok(record)
    }

    /// Decrypts a wallet's master key.
    ///
    /// # Errors
    /// `KdfAboveCeiling`, `KdfOverBudget` or `UnsupportedFormat` for parameters `policy`
    /// does not read, all before any work is done for them; `OutOfMemory`;
    /// `IncorrectPassphrase` when the record does not open, which a damaged record looks
    /// the same as.
    pub(crate) fn unwrap(
        record: &MasterKeyRecord,
        passphrase: &[u8],
        wallet_id: &WalletId,
        policy: &KdfPolicy,
    ) -> Result<Self, CryptoError> {
        policy.check_read(record.kdf_params())?;
        let wrapping_key = derive_key(passphrase, record.salt(), record.kdf_params())?;
        let data = associated_data(MASTER_DOMAIN, record.header(), wallet_id);
        let opened = decrypt(&wrapping_key, record.nonce(), &data, record.wrapped())
            .ok_or(CryptoError::IncorrectPassphrase)?;
        let mut key = Zeroizing::new([0; KEY_LEN]);
        key.copy_from_slice(&opened);
        Ok(Self(key))
    }

    /// Seals `plaintext`, with a fresh nonce.
    ///
    /// # Errors
    /// `UnsupportedFormat` for a plaintext above [`SealedRecord::MAX_SECRET_LEN`], a wallet
    /// secret under an ID other than zero, or an application kind below 128; `Rng`.
    pub(crate) fn seal(
        &self,
        kind: RecordKind,
        id: &[u8; 32],
        wallet_id: &WalletId,
        plaintext: &[u8],
    ) -> Result<SealedRecord, CryptoError> {
        self.seal_with(kind, id, wallet_id, plaintext, &*random()?)
    }

    fn seal_with(
        &self,
        kind: RecordKind,
        id: &[u8; 32],
        wallet_id: &WalletId,
        plaintext: &[u8],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<SealedRecord, CryptoError> {
        let mut record = SealedRecord::unsealed(kind, id, nonce, plaintext)?;
        let data = associated_data(RECORD_DOMAIN, record.header(), wallet_id);
        encrypt(&self.0, nonce, &data, record.body_mut());
        Ok(record)
    }

    /// Opens a sealed record; `Corrupt` when it was not sealed under this key for this
    /// wallet, or was changed since.
    pub(crate) fn open(
        &self,
        record: &SealedRecord,
        wallet_id: &WalletId,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let data = associated_data(RECORD_DOMAIN, record.header(), wallet_id);
        decrypt(&self.0, record.nonce(), &data, record.body()).ok_or(CryptoError::Corrupt)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::crypto::kdf::tests::{small, DERIVATIONS};
    use core::cell::Cell;

    thread_local! {
        static DRAWS_LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
    }

    pub(super) fn draw() -> Result<(), CryptoError> {
        let left = DRAWS_LEFT.get().checked_sub(1).ok_or(CryptoError::Rng)?;
        DRAWS_LEFT.set(left);
        Ok(())
    }

    /// Runs `f` with a random number generator that fails after `draws` draws.
    pub(crate) fn with_random_draws<T>(draws: usize, f: impl FnOnce() -> T) -> T {
        DRAWS_LEFT.set(draws);
        let result = f();
        DRAWS_LEFT.set(usize::MAX);
        result
    }

    impl MasterKey {
        pub(crate) fn expose_for_tests(&self) -> [u8; KEY_LEN] {
            *self.0
        }
    }

    const WALLET: WalletId = [0x11; 32];
    const PASSPHRASE: &[u8] = b"correct horse\0battery";
    const TEST: KdfParams = KdfParams::TEST;

    fn policy() -> KdfPolicy {
        KdfPolicy::allow_weak_for_tests()
    }

    fn fixed_key() -> MasterKey {
        MasterKey(Zeroizing::new(core::array::from_fn(|i| i as u8)))
    }

    fn fixed_master_record() -> MasterKeyRecord {
        fixed_key().wrap_with(PASSPHRASE, &WALLET, TEST, &[0x22; 16], &[0x33; 24]).unwrap()
    }

    fn fixed_sealed_record() -> SealedRecord {
        let id = [0x44; 32];
        fixed_key()
            .seal_with(RecordKind::ImportedKey, &id, &WALLET, b"a secret", &[0x55; 24])
            .unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Fixed inputs give fixed bytes: a change here means stored wallets no longer open.
    /// `tests/data/encrypted_records.py` computes the same values with PyNaCl and
    /// argon2-cffi.
    #[test]
    fn record_bytes_are_pinned() {
        assert_eq!(hex(fixed_master_record().as_bytes()), MASTER_RECORD);
        assert_eq!(hex(fixed_sealed_record().as_bytes()), SEALED_RECORD);
        // The bytes decode to the same records.
        let record = MasterKeyRecord::decode(fixed_master_record().as_bytes()).unwrap();
        let key = MasterKey::unwrap(&record, PASSPHRASE, &WALLET, &policy()).unwrap();
        assert_eq!(key.0, fixed_key().0);
        let record = SealedRecord::decode(fixed_sealed_record().as_bytes()).unwrap();
        assert_eq!(key.open(&record, &WALLET).unwrap().as_slice(), b"a secret");
    }

    const MASTER_RECORD: &str =
        "4b574d4b010140000000010000000100000022222222222222222222222222222222333333333333\
         33333333333333333333333333333333333316c1e95109e6a307837c4491ab6dfb77653cbb4780ce\
         48c4bcd6718b5d5cfb38350df65ac563be0093c33a76fd7757fa";
    const SEALED_RECORD: &str =
        "4b575352010200004444444444444444444444444444444444444444444444444444444444444444\
         55555555555555555555555555555555555555555555555538a3822f981e68e69665848c2408386c\
         407c9213a86c8f7e";

    #[test]
    fn wrapping_draws_a_fresh_salt_and_nonce() {
        let key = MasterKey::generate().unwrap();
        assert_ne!(key.0, MasterKey::generate().unwrap().0);
        let wrap = || key.wrap(PASSPHRASE, &WALLET, TEST, &policy()).unwrap();
        let (a, b) = (wrap(), wrap());
        assert_ne!(a.salt(), b.salt());
        assert_ne!(a.nonce(), b.nonce());
        for record in [a, b] {
            assert_eq!(record.kdf_params(), TEST);
            let opened = MasterKey::unwrap(&record, PASSPHRASE, &WALLET, &policy()).unwrap();
            assert_eq!(opened.0, key.0);
        }
        let seal = || key.seal(RecordKind::WalletSecret, &[0; 32], &WALLET, b"x").unwrap();
        assert_ne!(seal().nonce(), seal().nonce());
    }

    #[test]
    fn a_wrong_passphrase_is_reported_as_one() {
        let record = fixed_master_record();
        // An embedded NUL counts, as in Core's `wallet_encryption.py`.
        for wrong in
            [&b""[..], b"correct horse", b"correct horse\0batter", b"Correct horse\0battery"]
        {
            let refused = MasterKey::unwrap(&record, wrong, &WALLET, &policy()).map(drop);
            assert_eq!(refused, Err(CryptoError::IncorrectPassphrase));
        }
    }

    #[test]
    fn write_parameters_and_passphrase_are_checked_before_the_kdf_runs() {
        let policy = small(TEST);
        let key = fixed_key();
        let with = |m_kib, t| KdfParams {
            m_kib,
            t,
            p: 1,
        };
        let before = DERIVATIONS.get();
        let wrap = |passphrase: &[u8], params| key.wrap(passphrase, &WALLET, params, &policy);
        assert_eq!(wrap(b"", TEST), Err(CryptoError::EmptyPassphrase));
        assert_eq!(wrap(b"p", with(63, 1)), Err(CryptoError::WeakKdf));
        assert_eq!(
            wrap(b"p", with(129, 1)),
            Err(CryptoError::KdfOverBudget {
                required: with(129, 1)
            })
        );
        assert_eq!(DERIVATIONS.get(), before);
        assert!(wrap(b"p", with(128, 2)).is_ok());
        assert_eq!(DERIVATIONS.get(), before + 1);
    }

    /// Parameters over the budget are refused with no derivation; once the reported ones are
    /// granted, the file opens.
    #[test]
    fn read_parameters_are_checked_before_the_kdf_runs() {
        let key = fixed_key();
        let wide = KdfPolicy::allow_weak_for_tests();
        let tight = small(TEST);
        let at = |m_kib, t, p| {
            let params = KdfParams {
                m_kib,
                t,
                p,
            };
            key.wrap(PASSPHRASE, &WALLET, params, &wide).unwrap()
        };
        let open = |record: &MasterKeyRecord, policy: &KdfPolicy| {
            MasterKey::unwrap(record, PASSPHRASE, &WALLET, policy).map(drop)
        };
        assert_eq!(open(&at(128, 2, 1), &tight), Ok(()));
        for record in [at(129, 2, 1), at(128, 3, 1), at(128, 2, 2)] {
            let before = DERIVATIONS.get();
            let Err(CryptoError::KdfOverBudget {
                required,
            }) = open(&record, &tight)
            else {
                panic!("opened over budget");
            };
            assert_eq!(DERIVATIONS.get(), before);
            assert_eq!(required, record.kdf_params());
            let granted = tight.admitting_unauthenticated(required).unwrap();
            assert_eq!(open(&record, &granted), Ok(()));
        }
    }

    /// Every bit of a master key record is checked: by its decoder, by the policy or by the tag.
    #[test]
    fn no_changed_master_key_record_opens() {
        let good = *fixed_master_record().as_bytes();
        let policy = small(TEST);
        for at in 0..good.len() {
            for bit in 0..8 {
                let mut bad = good;
                bad[at] ^= 1 << bit;
                let result = MasterKeyRecord::decode(&bad)
                    .and_then(|r| MasterKey::unwrap(&r, PASSPHRASE, &WALLET, &policy))
                    .map(drop);
                let expected = match at {
                    0..6 => matches!(result, Err(CryptoError::UnsupportedFormat)),
                    6..18 => matches!(
                        result,
                        Err(CryptoError::UnsupportedFormat
                            | CryptoError::KdfAboveCeiling
                            | CryptoError::KdfOverBudget { .. }
                            | CryptoError::IncorrectPassphrase)
                    ),
                    _ => matches!(result, Err(CryptoError::IncorrectPassphrase)),
                };
                assert!(expected, "byte {at} bit {bit}: {result:?}");
            }
        }
    }

    /// The same for a sealed record.
    #[test]
    fn no_changed_sealed_record_opens() {
        let good = fixed_sealed_record();
        let key = fixed_key();
        for at in 0..good.as_bytes().len() {
            for bit in 0..8 {
                let mut bad = good.as_bytes().to_vec();
                bad[at] ^= 1 << bit;
                let result =
                    SealedRecord::decode(&bad).and_then(|r| key.open(&r, &WALLET)).map(drop);
                let expected = match (at, bit) {
                    // Another known kind.
                    (5, 7) => CryptoError::Corrupt,
                    (0..8, _) => CryptoError::UnsupportedFormat,
                    _ => CryptoError::Corrupt,
                };
                assert_eq!(result, Err(expected), "byte {at} bit {bit}");
            }
        }
        for len in 80..good.as_bytes().len() {
            let short = SealedRecord::decode(&good.as_bytes()[..len]).unwrap();
            assert_eq!(key.open(&short, &WALLET).map(drop), Err(CryptoError::Corrupt));
        }
    }

    #[test]
    fn records_open_only_in_their_own_wallet_kind_and_slot() {
        let other = [0x12; 32];
        let key = fixed_key();
        let master = fixed_master_record();
        let moved = MasterKey::unwrap(&master, PASSPHRASE, &other, &policy()).map(drop);
        assert_eq!(moved, Err(CryptoError::IncorrectPassphrase));
        let sealed = fixed_sealed_record();
        assert_eq!(key.open(&sealed, &other).map(drop), Err(CryptoError::Corrupt));

        // The kind and ID are covered: relabelling a record breaks it.
        let zero_id = key.seal(RecordKind::ImportedKey, &[0; 32], &WALLET, b"a secret").unwrap();
        let mut relabelled = zero_id.as_bytes().to_vec();
        relabelled[5] = 1;
        let relabelled = SealedRecord::decode(&relabelled).unwrap();
        assert_eq!(relabelled.kind(), RecordKind::WalletSecret);
        assert_eq!(key.open(&relabelled, &WALLET).map(drop), Err(CryptoError::Corrupt));

        let another_key = MasterKey::generate().unwrap();
        assert_eq!(another_key.open(&sealed, &WALLET).map(drop), Err(CryptoError::Corrupt));
    }

    /// Whatever is sealed reads back, and what would not is refused before it is sealed.
    #[test]
    fn only_records_the_decoder_reads_are_sealed() {
        use RecordKind::{Application, ImportedKey, WalletSecret};

        let key = fixed_key();
        let longest = vec![7; SealedRecord::MAX_SECRET_LEN];
        for (kind, id, secret) in [
            (WalletSecret, 0, &longest[..]),
            (ImportedKey, 1, &[]),
            (Application(128), 0, b"x"),
            (Application(255), 1, b"x"),
        ] {
            let record = key.seal(kind, &[id; 32], &WALLET, secret).unwrap();
            let record = SealedRecord::decode(record.as_bytes()).unwrap();
            assert_eq!((record.kind(), record.id()), (kind, &[id; 32]));
            assert_eq!(key.open(&record, &WALLET).unwrap().as_slice(), secret);
        }
        let too_long = vec![7; SealedRecord::MAX_SECRET_LEN + 1];
        for (kind, id, secret) in [
            (WalletSecret, 1, &b"x"[..]),
            (Application(0), 0, b"x"),
            (Application(2), 0, b"x"),
            (Application(127), 0, b"x"),
            (ImportedKey, 0, &too_long),
        ] {
            let refused = key.seal(kind, &[id; 32], &WALLET, secret);
            assert_eq!(refused, Err(CryptoError::UnsupportedFormat), "{kind:?}");
        }
    }

    #[test]
    fn sealed_bytes_hold_no_plaintext() {
        let secret = [0xC7; 64];
        let record =
            fixed_key().seal(RecordKind::WalletSecret, &[0; 32], &WALLET, &secret).unwrap();
        assert!(!record.as_bytes().windows(8).any(|w| w == &secret[..8]));
        let master = fixed_master_record();
        let key = fixed_key();
        assert!(!master.as_bytes().windows(8).any(|w| w == &key.0[..8]));
    }

    /// The desktop policy with its real cost: a mobile file opens, and calibration reaches
    /// its target on this machine.
    #[test]
    #[ignore = "256 MiB derivations; run with --release -- --ignored"]
    fn desktop_policy_at_full_cost() {
        use core::time::Duration;
        use std::time::Instant;

        let time = |params| {
            let start = Instant::now();
            KdfPolicy::run_once(params).map(|()| start.elapsed())
        };
        let policy = KdfPolicy::desktop().calibrate(Duration::from_millis(500), time).unwrap();
        let params = policy.write_params();
        assert!(params.t >= 3 && params.t <= 24, "{params:?}");
        let record = fixed_key().wrap(PASSPHRASE, &WALLET, params, &policy).unwrap();
        assert!(MasterKey::unwrap(&record, PASSPHRASE, &WALLET, &policy).is_ok());
        let refused = MasterKey::unwrap(&record, PASSPHRASE, &WALLET, &KdfPolicy::default());
        assert!(matches!(refused, Err(CryptoError::KdfOverBudget { .. })));

        let mobile = KdfParams::MOBILE_FLOOR;
        let record = fixed_key().wrap(PASSPHRASE, &WALLET, mobile, &KdfPolicy::default()).unwrap();
        assert!(MasterKey::unwrap(&record, PASSPHRASE, &WALLET, &policy).is_ok());
    }
}
