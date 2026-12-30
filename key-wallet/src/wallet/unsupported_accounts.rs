//! Accounts whose keys need a feature that this build lacks.

use bincode::de::{BorrowDecoder, Decoder};
use bincode::enc::Encoder;
use bincode::error::{DecodeError, EncodeError};
use bincode::{BorrowDecode, Decode, Encode};

#[cfg(any(test, not(all(feature = "bls", feature = "eddsa"))))]
use crate::bip32::{ChainCode, ChildNumber, Fingerprint};
#[cfg(any(test, not(all(feature = "bls", feature = "eddsa"))))]
use crate::{AccountType, Network};

/// The accounts of a restored wallet that this build has no type for.
///
/// They are kept for the wallet's next backup, so that a build without a feature doesn't lose them.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnsupportedAccounts {
    #[cfg(not(feature = "bls"))]
    pub(super) operator_keys: Option<UnsupportedAccount<Vec<u8>>>,
    #[cfg(not(feature = "eddsa"))]
    pub(super) platform_keys: Option<UnsupportedAccount<[u8; 32]>>,
}

/// Has the encoding of `BLSAccount` when `K` is `Vec<u8>` and of `EdDSAAccount` when it is
/// `[u8; 32]`.
#[cfg(any(test, not(all(feature = "bls", feature = "eddsa"))))]
#[derive(Debug, Clone, bincode_derive::Encode, bincode_derive::Decode)]
pub(super) struct UnsupportedAccount<K> {
    parent_wallet_id: Option<Vec<u8>>,
    pub(super) account_type: AccountType,
    network: Network,
    key_network: Network,
    depth: u8,
    parent_fingerprint: Fingerprint,
    child_number: ChildNumber,
    pub(super) public_key: K,
    chain_code: ChainCode,
    is_watch_only: bool,
}

/// Writes nothing, because the encoding of [`Wallet`](super::Wallet) has no place for these
/// accounts. Only [`Wallet::backup`](super::Wallet::backup) stores them.
impl Encode for UnsupportedAccounts {
    fn encode<E: Encoder>(&self, _: &mut E) -> Result<(), EncodeError> {
        Ok(())
    }
}

impl<C> Decode<C> for UnsupportedAccounts {
    fn decode<D: Decoder<Context = C>>(_: &mut D) -> Result<Self, DecodeError> {
        Ok(Self::default())
    }
}

impl<'de, C> BorrowDecode<'de, C> for UnsupportedAccounts {
    fn borrow_decode<D: BorrowDecoder<'de, Context = C>>(_: &mut D) -> Result<Self, DecodeError> {
        Ok(Self::default())
    }
}

#[cfg(all(test, feature = "bls", feature = "eddsa"))]
mod tests {
    use super::*;
    use crate::wallet::initialization::WalletAccountCreationOptions;
    use crate::{Seed, Wallet};
    use bincode::config::standard;

    #[test]
    fn unsupported_accounts_keep_their_bytes() {
        let wallet = Wallet::from_seed(
            Seed::new([7; 64]),
            Network::Testnet,
            WalletAccountCreationOptions::Default,
        )
        .unwrap();
        let bls = bincode::encode_to_vec(&wallet.accounts.provider_operator_keys, standard());
        let ed25519 = bincode::encode_to_vec(&wallet.accounts.provider_platform_keys, standard());
        let (bls, ed25519) = (bls.unwrap(), ed25519.unwrap());

        let (account, read): (Option<UnsupportedAccount<Vec<u8>>>, usize) =
            bincode::decode_from_slice(&bls, standard()).unwrap();
        assert_eq!(read, bls.len());
        assert_eq!(account.as_ref().unwrap().account_type, AccountType::ProviderOperatorKeys);
        assert_eq!(bincode::encode_to_vec(account, standard()).unwrap(), bls);

        let (account, read): (Option<UnsupportedAccount<[u8; 32]>>, usize) =
            bincode::decode_from_slice(&ed25519, standard()).unwrap();
        assert_eq!(read, ed25519.len());
        assert_eq!(account.as_ref().unwrap().account_type, AccountType::ProviderPlatformKeys);
        assert_eq!(bincode::encode_to_vec(account, standard()).unwrap(), ed25519);
    }
}
