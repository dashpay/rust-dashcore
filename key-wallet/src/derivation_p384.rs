//! The Dash P-384 tree: BIP32 derivation on NIST P-384 for Platform's `ECDSA_P384` keys. An
//! extended public key derives the non-hardened children, so a watch-only wallet or a DashPay
//! contact can derive P-384 addresses.

use dashcore_crypto::platform::ecdsa_p384::{
    private_key_from_extra_random_bits, EcdsaP384Error, EcdsaP384PublicKey, EcdsaP384SecretKey,
    ECDSA_P384_EXTRA_RANDOM_BITS_LEN, ECDSA_P384_SECRET_KEY_LEN,
};
use dashcore_hashes::{sha512, Hash, HashEngine, Hmac, HmacEngine};
use zeroize::Zeroizing;

use crate::bip32::{self, ChainCode, ChildNumber};
use crate::dip9::P384KeyPath;
use crate::{Error, Result};

/// The HMAC-SHA512 key the master key is made with from a BIP39 seed.
const MASTER_HMAC_KEY: &[u8] = b"Dash P-384 seed";

const CHAIN_CODE_LEN: usize = 32;

/// Returns the extended private key at `key_path`, from a BIP39 `seed`.
pub fn derive_extended_private_key(
    seed: &[u8; 64],
    key_path: &P384KeyPath,
) -> Result<ExtendedP384PrivKey> {
    let mut key = ExtendedP384PrivKey::master(seed)?;
    for child in key_path.path().as_ref() {
        key = key.ckd_priv(*child)?;
    }
    Ok(key)
}

/// A P-384 private key and its chain code. Both are zeroized when it is dropped.
pub struct ExtendedP384PrivKey {
    secret_key: EcdsaP384SecretKey,
    chain_code: Zeroizing<ChainCode>,
}

impl ExtendedP384PrivKey {
    fn master(seed: &[u8; 64]) -> Result<Self> {
        let (secret_key, chain_code) = hmac_sha512_wide(MASTER_HMAC_KEY, &[seed]);
        Ok(Self {
            secret_key: EcdsaP384SecretKey::from_bytes(&secret_key).map_err(key_error)?,
            chain_code,
        })
    }

    /// Returns the child key `child`. A hardened child commits to the private key, any other child
    /// to the public key, which is how [`ExtendedP384PubKey::ckd_pub`] derives the same key.
    pub fn ckd_priv(&self, child: ChildNumber) -> Result<Self> {
        let (tweak, chain_code) = if child.is_hardened() {
            child_tweak(&self.chain_code, &[&[0], self.secret_key.to_bytes().as_slice()], child)
        } else {
            child_tweak(&self.chain_code, &[&self.secret_key.public_key().to_bytes()], child)
        };
        Ok(Self {
            secret_key: self.secret_key.add_tweak(&tweak).map_err(key_error)?,
            chain_code,
        })
    }

    /// Returns the private key.
    pub fn secret_key(&self) -> &EcdsaP384SecretKey {
        &self.secret_key
    }

    /// Returns the chain code.
    pub fn chain_code(&self) -> &ChainCode {
        &self.chain_code
    }

    /// Returns the extended public key, which derives the same non-hardened children.
    pub fn to_extended_pub_key(&self) -> ExtendedP384PubKey {
        ExtendedP384PubKey::new(self.secret_key.public_key(), *self.chain_code)
    }
}

/// A P-384 public key and its chain code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtendedP384PubKey {
    public_key: EcdsaP384PublicKey,
    chain_code: ChainCode,
}

impl ExtendedP384PubKey {
    /// Returns the extended public key of `public_key` and `chain_code`, such as one a DashPay
    /// contact shared.
    pub fn new(public_key: EcdsaP384PublicKey, chain_code: ChainCode) -> Self {
        Self {
            public_key,
            chain_code,
        }
    }

    /// Returns the non-hardened child key `child`. A hardened child needs the private key.
    pub fn ckd_pub(&self, child: ChildNumber) -> Result<Self> {
        if child.is_hardened() {
            return Err(bip32::Error::CannotDeriveFromHardenedKey.into());
        }
        let (tweak, chain_code) =
            child_tweak(&self.chain_code, &[&self.public_key.to_bytes()], child);
        Ok(Self {
            public_key: self.public_key.add_tweak(&tweak).map_err(key_error)?,
            chain_code: *chain_code,
        })
    }

    /// Returns the key at `path` below this one. Every child in `path` must be non-hardened.
    pub fn derive_pub<P: AsRef<[ChildNumber]>>(&self, path: &P) -> Result<Self> {
        path.as_ref().iter().try_fold(*self, |key, child| key.ckd_pub(*child))
    }

    /// Returns the public key.
    pub fn public_key(&self) -> EcdsaP384PublicKey {
        self.public_key
    }

    /// Returns the chain code.
    pub fn chain_code(&self) -> &ChainCode {
        &self.chain_code
    }
}

/// Returns the tweak and chain code of `child` from the parent's chain code and `key_data`: the
/// parent's compressed public key, or `0x00` and its private key for a hardened child. A 256-bit
/// index is hashed whole even below 2^32, as `bip32` does, so it never equals a 32-bit child.
fn child_tweak(
    chain_code: &ChainCode,
    key_data: &[&[u8]],
    child: ChildNumber,
) -> (Zeroizing<[u8; ECDSA_P384_SECRET_KEY_LEN]>, Zeroizing<ChainCode>) {
    let index_32_bit = u32::from(child).to_be_bytes();
    let index: &[u8] = match &child {
        ChildNumber::Normal256(index) | ChildNumber::Hardened256(index) => index,
        ChildNumber::Normal(_) | ChildNumber::Hardened(_) => &index_32_bit,
    };
    let mut data = key_data.to_vec();
    data.push(index);
    hmac_sha512_wide(chain_code.as_ref(), &data)
}

/// Returns a scalar in `[1, n - 1]` and a chain code from two HMAC-SHA512 blocks of `data`, told
/// apart by a trailing counter byte. The scalar takes 72 bytes, which leaves a bias below 2^-192;
/// BIP32's 32 bytes would give the master key only 128-bit security.
fn hmac_sha512_wide(
    key: &[u8],
    data: &[&[u8]],
) -> (Zeroizing<[u8; ECDSA_P384_SECRET_KEY_LEN]>, Zeroizing<ChainCode>) {
    let mut output = Zeroizing::new([0; 2 * sha512::Hash::LEN]);
    let (blocks, _) = output.as_chunks_mut::<{ sha512::Hash::LEN }>();
    for (counter, block) in [1, 2].into_iter().zip(blocks) {
        let mut engine = HmacEngine::<sha512::HashEngine>::new(key);
        for part in data {
            engine.input(part);
        }
        engine.input(&[counter]);
        let hmac: Hmac<sha512::Hash> = engine.finalize();
        *block = hmac.to_byte_array();
    }
    let mut random_bits = Zeroizing::new([0; ECDSA_P384_EXTRA_RANDOM_BITS_LEN]);
    random_bits.copy_from_slice(&output[..ECDSA_P384_EXTRA_RANDOM_BITS_LEN]);
    let mut chain_code = Zeroizing::new([0; CHAIN_CODE_LEN]);
    chain_code.copy_from_slice(&output[ECDSA_P384_EXTRA_RANDOM_BITS_LEN..][..CHAIN_CODE_LEN]);
    (private_key_from_extra_random_bits(&random_bits), Zeroizing::new(ChainCode::from(*chain_code)))
}

fn key_error(error: EcdsaP384Error) -> Error {
    Error::KeyError(error.to_string())
}

#[cfg(test)]
mod tests {
    use hex_conservative::DisplayHex;
    use test_case::test_case;

    use super::*;
    use crate::bip32::ChildIndex;
    use crate::{Mnemonic, Network};

    const MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const USER_IDENTITY_ID: [u8; 32] = [0x11; 32];
    const FRIEND_IDENTITY_ID: [u8; 32] = [0x22; 32];

    fn seed() -> Zeroizing<[u8; 64]> {
        Mnemonic::from_phrase(MNEMONIC).expect("valid mnemonic").to_seed("")
    }

    fn assert_key(key: &ExtendedP384PrivKey, secret_key: &str, chain_code: &str, public_key: &str) {
        assert_eq!(key.secret_key().to_bytes().to_lower_hex_string(), secret_key);
        assert_eq!(key.chain_code().to_string(), chain_code);
        assert_eq!(key.secret_key().public_key().to_bytes().to_lower_hex_string(), public_key);
    }

    /// The values were checked against a separate implementation: Python's `hmac`, `hashlib`
    /// and integers, and OpenSSL 4.1.0 for the public keys.
    #[test]
    fn master_key_matches_the_pinned_vector() {
        assert_key(
            &ExtendedP384PrivKey::master(&seed()).expect("master key"),
            "664d86b023dd98065ef874775ae86ae39a8c1d8d834060ab537518d3b9a24704dae285e517a0cec514fdfae324599083",
            "cdfbf7de3cd8089d1a860849a582d083b4dff7d07390f4e3e63dae5ae40cc986",
            "0243af53ea72a98ca7c1a578d6a0ca2f83cdf5a7984a0d8a377897c729636b7d7cdc0c7f056811488d01ff74d15969468a",
        );
    }

    /// Checked like the master key.
    #[test_case(
        P384KeyPath::identity_authentication(Network::Mainnet, ChildIndex::ZERO, ChildIndex::ZERO),
        "m/9'/5'/5'/0'/10'/0'/0'",
        "6b2093d435d053097917a9984f633aaea89c5f7963aeca304267f4db391077e3ad7d2fe76177e3d7608480db6c7aec95",
        "9f16c66dc4ff0d2b30a1bdd830ad0325ee62164ec1e8f658d201da5e0445a1a4",
        "029fc999543dd78e6ecb086e76d21b94c84bfa76ba06e358421b5e8e47439a351972afb5446f72ffa8e9ffffabd881e05f";
        "identity key"
    )]
    #[test_case(
        P384KeyPath::identity_authentication(
            Network::Testnet,
            ChildIndex::new_const(1),
            ChildIndex::new_const(2),
        ),
        "m/9'/1'/5'/0'/10'/1'/2'",
        "7af6fe78e83ee778e6c059684480001bd0024e90e2eb567badab1abce4ff365ad75e66f7974eccb33b353fa2205dd595",
        "73540c2450eb559bb8532f14efa341c888620e1e69efa1e89e55ea01894fcf6b",
        "02f18a8354677251aa35ee6e654458893134c1cdcfd67fa0e13fa83af79a8fc16cc3252702007f1fce95ee51bf0bb3655d";
        "testnet identity key"
    )]
    #[test_case(
        P384KeyPath::platform_payment_account(Network::Mainnet, ChildIndex::ZERO, ChildIndex::ZERO),
        "m/9'/5'/17'/0'/0'/10'",
        "829ad380bdb6b6b49c01da9549725fb3b796dd859fe6c05e9435a52f8050f932a3472524ab445142bbc46dc920d24412",
        "644ba40c2e378ae1de168805b189a34bd813fcaa1f491630a67e13cc8dde26fb",
        "02f3d5a978e25ae49c24233db3985165a63dda7a050cb1776ff7d0c0a73a963a4aa0f850605ae1a74e8c240ae9080e8f8d";
        "Platform address account"
    )]
    #[test_case(
        P384KeyPath::platform_payment_account(
            Network::Testnet,
            ChildIndex::ZERO,
            ChildIndex::new_const(1),
        ),
        "m/9'/1'/17'/0'/1'/10'",
        "dd68034dd3900393c98b892f93c80b5fad4b9d0c6fa4834e9f38500514ca5f06675990a1a56f09aad01c16ad7315bea9",
        "f7b503b58449c0f6afc0de4a6ba83b3f20dc29408eed6b59375354631014ffc8",
        "0320224d610262276063ddbd4b1355a64c32cb7a537b16bfc749b061bf7fd5f06eef5af605ce2fcb980737a88e8041a68d";
        "testnet Platform address account"
    )]
    #[test_case(
        P384KeyPath::dashpay_receiving_funds(
            Network::Mainnet,
            ChildIndex::ZERO,
            USER_IDENTITY_ID,
            FRIEND_IDENTITY_ID,
        ),
        "m/9'/5'/15'/0'/10'/0x1111111111111111111111111111111111111111111111111111111111111111/0x2222222222222222222222222222222222222222222222222222222222222222",
        "acc023febf513aa4ee20a09c8f03b7de2740abbc88a19f388085bcded913fe6e71645f767d47c21f87ab92a2c08006e5",
        "d930166920f8071948293598e02c54b4097190197a0a7c1fbcaf082b9af2944f",
        "02d62dc51b51e60af13886ef4c0be76b53fe5ff30d7af50b32e3194ecebda75e31811b52e3d201f42e4124f30989b448df";
        "DashPay receiving funds"
    )]
    fn key_path_matches_the_pinned_vector(
        key_path: P384KeyPath,
        path: &str,
        secret_key: &str,
        chain_code: &str,
        public_key: &str,
    ) {
        assert_eq!(key_path.path().to_string(), path);
        let key = derive_extended_private_key(&seed(), &key_path).expect("derive the key");
        assert_key(&key, secret_key, chain_code, public_key);
    }

    /// Checked like the master key. Each child is `(secret key, chain code, public key)`.
    #[test_case(
        P384KeyPath::platform_payment_account(Network::Mainnet, ChildIndex::ZERO, ChildIndex::ZERO),
        [
            (
                "08833c7d16732ddf1690add9c11d109c0d9d5768917069106ccb34872a62a8ccf52787ff70d95549d83bf1f109b0e5fa",
                "8cd6fadbce97ef52744d0029956cec8a4551d368ba68d65c9a985a743078a784",
                "02f33e8abd0b01c46491e5cbf1f5f8f366adb5c6bdb455b43bc715e4e095fd09c55cd3836fb8223174c23cefffe8c8f70b",
            ),
            (
                "358d781d5bca44b5b38bf1aabbd525154d09f4881b1b222e6cc67edbe1d6747cdcb8ba206a3a436cb05cd861f115f597",
                "437c8c06c033ba90e58b552fd0703fe71a5b9547e2d61b0bcdbdefff825a6234",
                "021344af2a7e054669a37ab5baf87bceb73c70f91b33ec2bc15e963649557cebf6920fc2ff0ead608a8f21d946081053b2",
            ),
        ];
        "Platform addresses"
    )]
    #[test_case(
        P384KeyPath::platform_payment_account(
            Network::Testnet,
            ChildIndex::ZERO,
            ChildIndex::new_const(1),
        ),
        [
            (
                "3bce8b2232244cff9d31848299a8e55aa791f14bbe792b4c703372356336a5d4c4bd784817ef0dbbd3e4582c7a355dc0",
                "61fe0a9c1d15a4e6c871e6aafae4a072be984b991fee8d205d1a5163cac59dd4",
                "024d3b6e870ecf6e6662069bdd425457ff83a06d67d43c2dba0cf7440f0b07eb9e00305ada5f8eedb6abc2673ab87ab7c5",
            ),
            (
                "117ab8c7f606046737bef7c4d1aa3349c1c79a42c6c31dcf5714de0c47fc96d171b82d94e5fac07cdc5480feb189ed43",
                "c8a5450f7b4ef6a350d85a8a924b2e91ca75ffa35229f267b97ebc9ed11616ef",
                "03c13f287602e0326635b076ba6fa6249803f1ba376da8bde14b31fa57af24f810547d11a38729ff6e46ac179b7a8c0ef4",
            ),
        ];
        "testnet Platform addresses"
    )]
    #[test_case(
        P384KeyPath::dashpay_receiving_funds(
            Network::Mainnet,
            ChildIndex::ZERO,
            USER_IDENTITY_ID,
            FRIEND_IDENTITY_ID,
        ),
        [
            (
                "b772ecd2610c2235cb7fecc45cd2f21a9804a1f5961f89f7bfba8d4c42388cb3505cceed91a7e2e8bac85350fb612900",
                "2f945c9f76b5dd28ad4e3269add6a1376972a50aabb0e0e5f92470ce0529cbaa",
                "03986efb7be1f0067648039defef06ba7fa86c4cc4b124d02b5a736e844a66d66a9c97d115b93dd75c05708804c02a0867",
            ),
            (
                "7386767782023b3fed6f1492294e8208e8c2f4988b6718086ae2a60d7c6417b10445494048fd7d810f9e84ed643d821b",
                "54ccf7d83133de7d59c40a02836b2f2c5dcddfec38fcaccbed6b1af3598b64c1",
                "02c3e5dbb6e6b15fa8121d6250027af12a4b116ceacd8d17a284e2e134fd03b9c2d9d14e66776f584a4a0c429d09ff23df",
            ),
        ];
        "DashPay addresses"
    )]
    fn extended_public_key_derives_the_pinned_children_of_the_private_key(
        key_path: P384KeyPath,
        children: [(&str, &str, &str); 2],
    ) {
        let key = derive_extended_private_key(&seed(), &key_path).expect("derive the key");
        let extended_pub_key = key.to_extended_pub_key();
        for (index, (secret_key, chain_code, public_key)) in [0, 1].into_iter().zip(children) {
            let child = ChildNumber::Normal(ChildIndex::new_const(index));
            assert_key(
                &key.ckd_priv(child).expect("private child"),
                secret_key,
                chain_code,
                public_key,
            );
            let public_child = extended_pub_key.derive_pub(&[child]).expect("public child");
            assert_eq!(public_child.public_key().to_bytes().to_lower_hex_string(), public_key);
            assert_eq!(public_child.chain_code().to_string(), chain_code);
        }
    }

    fn platform_payment_account() -> ExtendedP384PrivKey {
        let key_path = P384KeyPath::platform_payment_account(
            Network::Mainnet,
            ChildIndex::ZERO,
            ChildIndex::ZERO,
        );
        derive_extended_private_key(&seed(), &key_path).expect("derive the key")
    }

    #[test]
    fn extended_public_key_cannot_derive_a_hardened_child() {
        let account = platform_payment_account();
        for child in [ChildNumber::Hardened(ChildIndex::ZERO), ChildNumber::Hardened256([0; 32])] {
            assert_eq!(
                account.to_extended_pub_key().ckd_pub(child),
                Err(Error::Bip32(bip32::Error::CannotDeriveFromHardenedKey))
            );
        }
    }

    #[test]
    fn child_256_bit_differs_from_32_bit_child_of_the_same_number() {
        let account = platform_payment_account();
        let mut index = [0; 32];
        index[31] = 5;
        for (child_256_bit, child_32_bit) in [
            (ChildNumber::Hardened256(index), ChildNumber::Hardened(ChildIndex::new_const(5))),
            (ChildNumber::Normal256(index), ChildNumber::Normal(ChildIndex::new_const(5))),
        ] {
            let child_256_bit = account.ckd_priv(child_256_bit).expect("child");
            let child_32_bit = account.ckd_priv(child_32_bit).expect("child");
            assert_ne!(
                child_256_bit.secret_key().public_key(),
                child_32_bit.secret_key().public_key()
            );
            assert_ne!(child_256_bit.chain_code(), child_32_bit.chain_code());
        }
    }
}
