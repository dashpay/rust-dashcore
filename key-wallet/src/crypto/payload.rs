//! What the sealed records hold, before encryption.
//!
//! - The wallet secret: the wallet type with its mnemonic, seed or root key (a seedless
//!   wallet has none) in the wallet file's encoding, then the two hashes of [`PublicData`],
//!   then zeros up to at least 1,024 bytes. The padding keeps the record's length from telling
//!   how long the BIP39 passphrase is.
//! - An imported key: its 32 bytes, then 1 for a compressed public key or 0.
//!
//! A payload has been authenticated when it is decoded, so a malformed one is `Corrupt`: a
//! writer's bug, not a foreign format.

use dashcore_hashes::{sha256, HashEngine};
use zeroize::Zeroizing;

use super::error::CryptoError;
use super::records::SealedRecord;
use crate::wallet::codec::{holds_secret, SecretWalletType};
use crate::wallet::file::{encoded_size, limited};
use crate::wallet::WalletType;
use crate::Network;

const MIN_LEN: usize = 1024;
const LEN_STEP: usize = 256;
const HASH_LEN: usize = 32;
const RECORD_SET_DOMAIN: &[u8] = b"key-wallet/rs/v1";
const SETTINGS_DOMAIN: &[u8] = b"key-wallet/st/v1";

/// What the wallet secret says about the wallet's public data, so that a change made in the
/// file shows when the wallet is unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PublicData {
    /// [`record_set_hash`]
    pub(crate) keys: [u8; HASH_LEN],
    /// [`settings_hash`]
    pub(crate) settings: [u8; HASH_LEN],
}

/// The padded length of a wallet secret that encodes to `encoded` bytes.
fn padded_len(encoded: usize) -> usize {
    (encoded + 2 * HASH_LEN).next_multiple_of(LEN_STEP).max(MIN_LEN)
}

/// Hashes the number and the set of imported-key record IDs, in any order.
pub(crate) fn record_set_hash(ids: impl IntoIterator<Item = [u8; 32]>) -> [u8; HASH_LEN] {
    hash_set(&[RECORD_SET_DOMAIN], ids)
}

/// Hashes the wallet's network, whether it keeps an ID it was given, and the IDs of the accounts
/// whose keys it was given.
pub(crate) fn settings_hash(
    network: Network,
    keeps_id: bool,
    given_accounts: impl IntoIterator<Item = [u8; 32]>,
) -> [u8; HASH_LEN] {
    let network = match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Devnet => 2,
        Network::Regtest => 3,
    };
    hash_set(&[SETTINGS_DOMAIN, &[network, u8::from(keeps_id)]], given_accounts)
}

fn hash_set(prefix: &[&[u8]], ids: impl IntoIterator<Item = [u8; 32]>) -> [u8; HASH_LEN] {
    let mut ids: Vec<_> = ids.into_iter().collect();
    ids.sort_unstable();
    let mut engine = sha256::Hash::engine();
    for part in prefix {
        engine.input(part);
    }
    engine.input(&u32::try_from(ids.len()).expect("fewer than 2^32 IDs").to_le_bytes());
    for id in &ids {
        engine.input(id);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// The plaintext of the wallet-secret record.
///
/// # Errors
/// `NoPrivateKeys` for a wallet type that can hold no secret key; `UnsupportedFormat` for one
/// the wallet file cannot hold either, or whose passphrase makes it too long for a record.
pub(crate) fn encode_wallet_secret(
    wallet_type: &WalletType,
    public: &PublicData,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if !holds_secret(wallet_type) {
        return Err(CryptoError::NoPrivateKeys);
    }
    let secret = SecretWalletType(wallet_type);
    let encoded = encoded_size(&secret).map_err(|_| CryptoError::UnsupportedFormat)?;
    let len = padded_len(encoded);
    if len > SealedRecord::MAX_SECRET_LEN {
        return Err(CryptoError::UnsupportedFormat);
    }
    // Filled in place: a growing buffer would leave a copy of the secret behind.
    let mut out = Zeroizing::new(vec![0; len]);
    let (secret_part, rest) = out.split_at_mut(encoded);
    bincode::encode_into_slice(&secret, secret_part, bincode::config::standard())
        .map_err(|_| CryptoError::UnsupportedFormat)?;
    rest[..HASH_LEN].copy_from_slice(&public.keys);
    rest[HASH_LEN..2 * HASH_LEN].copy_from_slice(&public.settings);
    Ok(out)
}

/// Reads [`encode_wallet_secret`]'s output.
pub(crate) fn decode_wallet_secret(bytes: &[u8]) -> Result<(WalletType, PublicData), CryptoError> {
    let (SecretWalletType(wallet_type), read) =
        bincode::decode_from_slice::<SecretWalletType<WalletType>, _>(bytes, limited())
            .map_err(|_| CryptoError::Corrupt)?;
    if bytes.len() != padded_len(read) {
        return Err(CryptoError::Corrupt);
    }
    let (&keys, rest) =
        bytes[read..].split_first_chunk::<HASH_LEN>().ok_or(CryptoError::Corrupt)?;
    let (&settings, padding) = rest.split_first_chunk::<HASH_LEN>().ok_or(CryptoError::Corrupt)?;
    if padding.iter().any(|&b| b != 0) {
        return Err(CryptoError::Corrupt);
    }
    let public = PublicData {
        keys,
        settings,
    };
    Ok((wallet_type, public))
}

/// The plaintext of an imported-key record.
pub(crate) fn encode_imported_key(secret: &[u8; 32], compressed: bool) -> Zeroizing<[u8; 33]> {
    let mut out = Zeroizing::new([0; 33]);
    out[..32].copy_from_slice(secret);
    out[32] = u8::from(compressed);
    out
}

/// Reads [`encode_imported_key`]'s output: the secret key and whether its public key is
/// compressed.
pub(crate) fn decode_imported_key(
    bytes: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, bool), CryptoError> {
    let (secret, compressed) = match bytes.split_first_chunk::<32>() {
        Some((secret, [0])) => (secret, false),
        Some((secret, [1])) => (secret, true),
        _ => return Err(CryptoError::Corrupt),
    };
    let mut out = Zeroizing::new([0; 32]);
    out.copy_from_slice(secret);
    Ok((out, compressed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mnemonic::MnemonicCompat;
    use crate::wallet::initialization::WalletAccountCreationOptions;
    use crate::{Network, Passphrase, Seed, Wallet};

    const WORDS_12: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    /// The longest English 24-word phrases have 8-letter words throughout.
    const WORDS_24: &str =
        "abstract abstract abstract abstract abstract abstract abstract abstract \
        abstract abstract abstract abstract abstract abstract abstract abstract abstract abstract \
        abstract abstract abstract abstract abstract abstract";
    const SET: PublicData = PublicData {
        keys: [0x77; 32],
        settings: [0x78; 32],
    };

    fn wallet_type(phrase: &str, passphrase: &[u8], compat: MnemonicCompat) -> WalletType {
        Wallet::from_phrase(
            phrase,
            Passphrase::from_slice(passphrase),
            compat,
            Network::Testnet,
            WalletAccountCreationOptions::None,
        )
        .unwrap()
        .wallet_type
        .clone()
    }

    fn cases() -> Vec<WalletType> {
        let seed = Wallet::from_seed(
            Seed::new([9; 64]),
            Network::Testnet,
            WalletAccountCreationOptions::None,
        )
        .unwrap();
        let root = seed.root_extended_priv_key().unwrap().clone();
        vec![
            wallet_type(WORDS_12, b"", MnemonicCompat::Bip39),
            seed.wallet_type.clone(),
            WalletType::ExtendedPrivKey(root),
            wallet_type(WORDS_12, b"TREZOR", MnemonicCompat::Bip39),
            wallet_type(WORDS_12, b"nul\0 and \xff", MnemonicCompat::DashCore),
            WalletType::Seedless,
        ]
    }

    #[test]
    fn every_secret_wallet_type_round_trips() {
        for wallet_type in cases() {
            let bytes = encode_wallet_secret(&wallet_type, &SET).unwrap();
            assert_eq!(bytes.len(), 1024);
            let (decoded, set) = decode_wallet_secret(&bytes).unwrap();
            assert_eq!(set, SET);
            assert_eq!(*encode_wallet_secret(&decoded, &SET).unwrap(), *bytes);
        }
    }

    #[test]
    fn wallet_types_without_a_secret_are_refused() {
        for wallet_type in [WalletType::WatchOnly, WalletType::ExternalSignable] {
            let refused = encode_wallet_secret(&wallet_type, &SET).map(drop);
            assert_eq!(refused, Err(CryptoError::NoPrivateKeys));
        }
        for tag in [3, 4, 7, 250] {
            let mut bytes = vec![0; 1024];
            bytes[0] = tag;
            assert!(matches!(decode_wallet_secret(&bytes), Err(CryptoError::Corrupt)), "{tag}");
        }
    }

    /// Longer payloads read back too, up to the longest a record holds; one step more is refused
    /// when it is written.
    #[test]
    fn long_passphrases_round_trip_up_to_the_limit() {
        let with = |passphrase_len: usize| {
            let passphrase = vec![b'p'; passphrase_len];
            wallet_type(WORDS_12, &passphrase, MnemonicCompat::DashCore)
        };
        let max = SealedRecord::MAX_SECRET_LEN;
        for (passphrase_len, len) in [(1000, 1280), (1300, 1536), (max - 400, max)] {
            let bytes = encode_wallet_secret(&with(passphrase_len), &SET).unwrap();
            assert_eq!(bytes.len(), len);
            let (decoded, set) = decode_wallet_secret(&bytes).unwrap();
            assert_eq!(set, SET);
            assert_eq!(*encode_wallet_secret(&decoded, &SET).unwrap(), *bytes);
        }
        let refused = encode_wallet_secret(&with(max), &SET).map(drop);
        assert_eq!(refused, Err(CryptoError::UnsupportedFormat));
    }

    /// Every English phrase with a passphrase of up to 256 bytes gives the same length.
    #[test]
    fn the_length_hides_the_passphrase_length() {
        let len = |passphrase_len: usize| {
            let passphrase = vec![b'p'; passphrase_len];
            let wallet_type = wallet_type(WORDS_12, &passphrase, MnemonicCompat::DashCore);
            encode_wallet_secret(&wallet_type, &SET).unwrap().len()
        };
        assert_eq!((len(1), len(256)), (1024, 1024));
        assert_eq!((len(1000), len(1300)), (1280, 1536));

        // 24 of the longest words and 256 bytes: room to spare in the first step.
        let longest = WORDS_24.len() + 256 + 64 + 16;
        assert_eq!(padded_len(longest), 1024);
    }

    #[test]
    fn padding_boundaries() {
        for (encoded, len) in [(1, 1024), (960, 1024), (961, 1280), (1216, 1280), (1217, 1536)] {
            assert_eq!(padded_len(encoded), len, "{encoded}");
        }
    }

    #[test]
    fn malformed_payloads_are_corrupt() {
        let good = encode_wallet_secret(&cases()[0], &SET).unwrap().to_vec();
        let corrupt =
            |bytes: &[u8]| matches!(decode_wallet_secret(bytes), Err(CryptoError::Corrupt));
        for len in [0, 31, 768, 1023, 1025, 1280] {
            let mut bad = good.clone();
            bad.resize(len, 0);
            assert!(corrupt(&bad), "{len} bytes");
        }
        let hashes = [SET.keys, SET.settings].concat();
        let hashes_at = good.windows(64).position(|w| w == hashes).unwrap();
        for at in hashes_at + 64..good.len() {
            let mut bad = good.clone();
            bad[at] = 1;
            assert!(corrupt(&bad), "padding byte {at}");
        }
    }

    #[test]
    fn record_set_hash_covers_the_count_and_the_set() {
        let (a, b) = ([1; 32], [2; 32]);
        let hash = record_set_hash([a, b]);
        assert_eq!(hash, record_set_hash([b, a]));
        for other in [vec![], vec![a], vec![b], vec![a, a], vec![a, b, b]] {
            assert_ne!(hash, record_set_hash(other));
        }
        let mut data = b"key-wallet/rs/v1\x02\0\0\0".to_vec();
        data.extend_from_slice(&[a, b].concat());
        assert_eq!(hash, sha256::Hash::hash(&data).to_byte_array());
    }

    #[test]
    fn settings_hash_covers_every_part() {
        let ids = [[1; 32], [2; 32]];
        let mut data = b"key-wallet/st/v1\x01\x01\x02\0\0\0".to_vec();
        data.extend_from_slice(&ids.concat());
        let hash = settings_hash(Network::Testnet, true, [ids[1], ids[0]]);
        assert_eq!(hash, sha256::Hash::hash(&data).to_byte_array());
        for network in [Network::Mainnet, Network::Devnet, Network::Regtest] {
            assert_ne!(settings_hash(network, true, ids), hash);
        }
        assert_ne!(settings_hash(Network::Testnet, false, ids), hash);
        assert_ne!(settings_hash(Network::Testnet, true, [ids[0]]), hash);
    }

    #[test]
    fn imported_keys_round_trip_strictly() {
        for compressed in [false, true] {
            let bytes = encode_imported_key(&[5; 32], compressed);
            let (secret, flag) = decode_imported_key(bytes.as_slice()).unwrap();
            assert_eq!((*secret, flag), ([5; 32], compressed));
        }
        for bad in [&[5u8; 32][..], &[2; 33], &[0; 34], &[]] {
            assert!(matches!(decode_imported_key(bad), Err(CryptoError::Corrupt)));
        }
    }
}
