//! The Dash hardened tree: hardened-only HMAC-SHA512 derivation with no curve arithmetic, as
//! SLIP-0010 derives Ed25519, for the Platform keys BIP32 cannot derive. It has no extended public
//! keys, so a watch-only wallet cannot derive these keys or their addresses.

use dashcore_crypto::ecdsa_p384::{
    private_key_from_extra_random_bits, ECDSA_P384_EXTRA_RANDOM_BITS_LEN, ECDSA_P384_SECRET_KEY_LEN,
};
use dashcore_hashes::bitcoin_hashes::hkdf::Hkdf;
use dashcore_hashes::{sha256, sha512, Hash, HashEngine, Hmac, HmacEngine};
use zeroize::Zeroizing;

use crate::bip32::ChildNumber;
use crate::dip9::{HardenedKeyPath, HardenedKeyType};
use crate::{Error, Result};

/// The HMAC-SHA512 key the master node is made with from a BIP39 seed.
const MASTER_HMAC_KEY: &[u8] = b"PQ seed";

const SECRET_LEN: usize = 32;

/// Returns the private key at `key_path`, from a BIP39 `seed`, in the form Dash Platform takes it:
/// the seed of the scheme's key generation, or for the composite the ML-DSA-65 seed followed by the
/// P-384 scalar.
pub fn derive_private_key(
    seed: &[u8; 64],
    key_path: &HardenedKeyPath,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut node = Node::master(seed);
    for child in key_path.path().as_ref() {
        node = node.child(*child)?;
    }
    node.private_key(key_path.key_type())
}

/// A node of the tree: the HMAC-SHA512 output it came from, its secret followed by its chain code.
struct Node(Zeroizing<[u8; 64]>);

impl Node {
    fn master(seed: &[u8; 64]) -> Self {
        let mut engine = HmacEngine::<sha512::HashEngine>::new(MASTER_HMAC_KEY);
        engine.input(seed);
        Self::from_engine(engine)
    }

    /// The HMAC input of a 32-bit child is 37 bytes and that of a 256-bit child 65 bytes, so no
    /// 256-bit child shares its input with a 32-bit child of the same node.
    fn child(&self, child: ChildNumber) -> Result<Self> {
        let mut engine = HmacEngine::<sha512::HashEngine>::new(self.chain_code());
        engine.input(&[0]);
        engine.input(self.secret());
        match child {
            ChildNumber::Hardened(_) => engine.input(&u32::from(child).to_be_bytes()),
            ChildNumber::Hardened256(index) => engine.input(&index),
            ChildNumber::Normal(_) | ChildNumber::Normal256(_) => {
                return Err(Error::InvalidDerivationPath(format!(
                    "the hardened tree has no non-hardened child {child}"
                )));
            }
        }
        Ok(Self::from_engine(engine))
    }

    /// The composite's halves are expanded under labels of their own, so neither is ever a
    /// standalone ML-DSA-65 or P-384 key, as RFC 10073 requires.
    fn private_key(&self, key_type: HardenedKeyType) -> Result<Zeroizing<Vec<u8>>> {
        match key_type {
            HardenedKeyType::MlDsa65 => self.expand(b"Dash hardened ML_DSA_65", 32),
            HardenedKeyType::MlKem768 => self.expand(b"Dash hardened ML_KEM_768", 64),
            HardenedKeyType::MlKem1024 => self.expand(b"Dash hardened ML_KEM_1024", 64),
            HardenedKeyType::SlhDsaSha2128s => self.expand(b"Dash hardened SLH_DSA_SHA2_128S", 32),
            HardenedKeyType::MlDsa65Hash256 => self.expand(b"Dash hardened ML_DSA_65_HASH256", 32),
            HardenedKeyType::MlDsa65EcdsaP384 => self.composite_private_key(
                b"Dash hardened ML_DSA_65_ECDSA_P384 ML_DSA_65",
                32,
                b"Dash hardened ML_DSA_65_ECDSA_P384 ECDSA_P384",
            ),
            HardenedKeyType::MlDsa44 => self.expand(b"Dash hardened ML_DSA_44", 32),
        }
    }

    fn expand(&self, label: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>> {
        let mut key = Zeroizing::new(vec![0; len]);
        self.expand_into(label, &mut key)?;
        Ok(key)
    }

    /// Returns `seed_len` bytes expanded under `seed_label`, followed by the P-384 scalar expanded
    /// under `scalar_label`.
    fn composite_private_key(
        &self,
        seed_label: &[u8],
        seed_len: usize,
        scalar_label: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        // The full capacity up front: growing would leave the seed in the freed buffer.
        let mut key = Zeroizing::new(Vec::with_capacity(seed_len + ECDSA_P384_SECRET_KEY_LEN));
        key.resize(seed_len, 0);
        self.expand_into(seed_label, &mut key)?;
        key.extend_from_slice(self.p384_private_key(scalar_label)?.as_slice());
        Ok(key)
    }

    /// Returns the P-384 scalar `(c mod (n - 1)) + 1` of FIPS 186-5 A.2.1, `c` being 72 expanded
    /// bytes.
    fn p384_private_key(&self, label: &[u8]) -> Result<Zeroizing<[u8; ECDSA_P384_SECRET_KEY_LEN]>> {
        let mut random_bits = Zeroizing::new([0; ECDSA_P384_EXTRA_RANDOM_BITS_LEN]);
        self.expand_into(label, random_bits.as_mut_slice())?;
        Ok(private_key_from_extra_random_bits(&random_bits))
    }

    fn expand_into(&self, label: &[u8], out: &mut [u8]) -> Result<()> {
        Hkdf::<sha256::HashEngine>::new(&[], self.secret())
            .expand(label, out)
            .map_err(|e| Error::KeyError(e.to_string()))
    }

    fn from_engine(engine: HmacEngine<sha512::HashEngine>) -> Self {
        let hmac: Hmac<sha512::Hash> = engine.finalize();
        Self(Zeroizing::new(hmac.to_byte_array()))
    }

    fn secret(&self) -> &[u8] {
        &self.0[..SECRET_LEN]
    }

    fn chain_code(&self) -> &[u8] {
        &self.0[SECRET_LEN..]
    }
}

#[cfg(test)]
mod tests {
    use dashcore_crypto::ml_dsa::{MlDsa44SecretKey, MlDsa65SecretKey};
    use dashcore_crypto::ml_dsa_ecdsa_p384::MlDsa65EcdsaP384SecretKey;
    use dashcore_crypto::ml_kem::{encapsulation_key_from_seed, MlKemParameterSet};
    use dashcore_crypto::slh_dsa::SlhDsaSha2128sSecretKey;
    use hex_conservative::DisplayHex;
    use test_case::test_case;

    use super::*;
    use crate::bip32::ChildIndex;
    use crate::dip9::ApplicationKeyPurpose;
    use crate::{Mnemonic, Network};

    const MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const IDENTITY_ID: [u8; 32] = [0x11; 32];
    const REQUEST_ID: [u8; 32] = [0x22; 32];
    const CONTRACT_ID: [u8; 32] = [0x33; 32];

    fn seed() -> Zeroizing<[u8; 64]> {
        Mnemonic::from_phrase(MNEMONIC).expect("valid mnemonic").to_seed("")
    }

    fn node_at(key_path: &HardenedKeyPath) -> Node {
        let mut node = Node::master(&seed());
        for child in key_path.path().as_ref() {
            node = node.child(*child).expect("hardened child");
        }
        node
    }

    fn identity_key(
        network: Network,
        key_type: HardenedKeyType,
        identity_index: u32,
        key_index: u32,
    ) -> HardenedKeyPath {
        HardenedKeyPath::identity_authentication(
            network,
            key_type,
            ChildIndex::new_const(identity_index),
            ChildIndex::new_const(key_index),
        )
    }

    fn public_key_hash(key_type: HardenedKeyType, private_key: &[u8]) -> String {
        let public_key = match key_type {
            HardenedKeyType::MlDsa65 | HardenedKeyType::MlDsa65Hash256 => {
                MlDsa65SecretKey::from_seed(private_key.try_into().expect("32-byte seed"))
                    .public_key()
                    .to_bytes()
                    .to_vec()
            }
            HardenedKeyType::MlKem768 | HardenedKeyType::MlKem1024 => {
                let parameter_set = if key_type == HardenedKeyType::MlKem768 {
                    MlKemParameterSet::MlKem768
                } else {
                    MlKemParameterSet::MlKem1024
                };
                encapsulation_key_from_seed(
                    parameter_set,
                    private_key.try_into().expect("64-byte seed"),
                )
            }
            HardenedKeyType::SlhDsaSha2128s => {
                SlhDsaSha2128sSecretKey::from_seed(private_key.try_into().expect("32-byte seed"))
                    .expect("generate the key")
                    .public_key()
                    .to_bytes()
                    .to_vec()
            }
            HardenedKeyType::MlDsa65EcdsaP384 => {
                MlDsa65EcdsaP384SecretKey::from_bytes(private_key.try_into().expect("80 bytes"))
                    .expect("valid scalar")
                    .public_key()
                    .to_bytes()
                    .to_vec()
            }
            HardenedKeyType::MlDsa44 => {
                MlDsa44SecretKey::from_seed(private_key.try_into().expect("32-byte seed"))
                    .public_key()
                    .to_bytes()
                    .to_vec()
            }
        };
        sha256::Hash::hash(&public_key).to_string()
    }

    /// The values were checked against a separate implementation: Python's `hmac`, `hashlib`
    /// and integers for the nodes and private keys, and OpenSSL 4.1.0 for the public keys.
    #[test]
    fn master_node_matches_the_pinned_vector() {
        let master = Node::master(&seed());
        assert_eq!(
            master.secret().to_lower_hex_string(),
            "0dfed934f180600c7f52c0d0ba4d13345ec80186f8edff3b31e329e3c0c4c001"
        );
        assert_eq!(
            master.chain_code().to_lower_hex_string(),
            "119f6564fd75049d5c2175c456a932cf294d1cd6fde515787000a1cf5ed3cccd"
        );
    }

    /// Checked like the master node.
    #[test_case(
        identity_key(Network::Mainnet, HardenedKeyType::MlDsa65, 0, 0),
        "m/9'/5'/5'/0'/5'/0'/0'",
        "87b56645b312ade7a7522767f3dd3bd8384d52aa19c6718c90fdb4ec0a8a3abb",
        "9e34021fee1cadd6f7238d01259a782b38c861ed3d473f12ac68efd1ea3891af",
        "49292269c9b7a3617e500d3d6106a565539e73763d5e9decb7e76c6584972b17",
        "9a1f7fcaceac203a1b362671c18807a75abf6b8edfb135f164bde765382f5945";
        "identity ML-DSA-65 key"
    )]
    #[test_case(
        identity_key(Network::Mainnet, HardenedKeyType::SlhDsaSha2128s, 0, 0),
        "m/9'/5'/5'/0'/8'/0'/0'",
        "7e4a078a962f1c3b1f93314f1b45efea16129e9347d302659a99fd35a24bbbd3",
        "ce497bcaca135d70346c30ae6aa1f8779bd6876b1e7e9aa95e41672e3e3b98eb",
        "cc98baa251f7222545a3dcdc02a463b8b9d67defe1abfb37b9bb57cd2712db41",
        "dbd4be9205dfb8d14ccb40335d7bc173f5084772aec42cd503bb9af625ba1b5d";
        "identity SLH-DSA-SHA2-128s key"
    )]
    #[test_case(
        identity_key(Network::Mainnet, HardenedKeyType::MlDsa65Hash256, 0, 0),
        "m/9'/5'/5'/0'/9'/0'/0'",
        "2ff21c787999d06f0565c6d910bfbce9c9a6ac6066f05d54daab21909c741766",
        "246d847a1f46cb6876599f6a28ffb719166f20a7a6df6f58e63a248a92b4c68e",
        "3f16dc6a80366e55bfa8e21a87c9da00a2954eb05ee2059c5af8884904196f13",
        "af9b7dbe024de43ee6f24fbcb63d6110aef9e69786c237227c9db8c4e25b2c7d";
        "identity hashed ML-DSA-65 key"
    )]
    #[test_case(
        identity_key(Network::Testnet, HardenedKeyType::MlDsa65, 1, 2),
        "m/9'/1'/5'/0'/5'/1'/2'",
        "58a3881d14973877c696dbdb7857165841cc7aea15ac64570c4abbafdc6ebc9f",
        "503cb38a6627ed6298bd73dd255de61980c43e79f8eb1794b9269a5b1beaaea3",
        "47ec49862f0eff151083bbf7c09bb6dca920fc7050bcbc91120028f58f061fdf",
        "20bb003de00cd2656b638d6271497430db26f2bac337bad14b94d1497ef61483";
        "testnet identity key"
    )]
    #[test_case(
        HardenedKeyPath::application_session_authentication(
            Network::Testnet,
            HardenedKeyType::MlDsa65,
            IDENTITY_ID,
            REQUEST_ID,
        ),
        "m/9'/1'/5'/6'/5'/0x1111111111111111111111111111111111111111111111111111111111111111'/0x2222222222222222222222222222222222222222222222222222222222222222'",
        "64d29957a04f642c7506bb0ac4fac2c9938bd383abff755d0c85ecd40ceda18d",
        "f1beda99d9884999de22950c13d955dfab268936625a46d9e441e96aae3b8872",
        "b13d19ed2c5e76305941e0e782a119b21b48d08d1a6de97299d495a650960b73",
        "9202c4d6bdc424eb85942fa5c0e6329a6d5239ecf2fc1bdb53f6805402997fbe";
        "session key"
    )]
    #[test_case(
        HardenedKeyPath::application_encryption(
            Network::Mainnet,
            HardenedKeyType::MlDsa65,
            IDENTITY_ID,
            CONTRACT_ID,
            ApplicationKeyPurpose::Encryption,
            ChildIndex::ZERO,
        ),
        "m/9'/5'/5'/7'/5'/0x1111111111111111111111111111111111111111111111111111111111111111'/0x3333333333333333333333333333333333333333333333333333333333333333'/1'/0'",
        "e93c54bcef5fb5f8465412336c6c9d845fd6caddd781a6b561e355b135def195",
        "bf97482269a1ce80e0a02753d66ad64da1ff795c647c4877d212591b8c6f342e",
        "49dcbb3dcff15a6245df1cc6bed9b54a49d18e6f82c4787248fb3c5962fbfc2b",
        "dafc885075cfecc4941b78809f26b9445fa296bd561e407169af8d8f266f62de";
        "application encryption key"
    )]
    #[test_case(
        HardenedKeyPath::platform_payment(
            Network::Mainnet,
            ChildIndex::ZERO,
            ChildIndex::ZERO,
            HardenedKeyType::MlDsa65,
            ChildIndex::ZERO,
        ),
        "m/9'/5'/17'/0'/0'/5'/0'",
        "c0ca2cad41b61e93a67c109ce3d852a066c23cdd35749fd4bc269b81df24ff32",
        "def86d88441757079aee198e06a7e1efabe596d855dabfa37b76105337befb35",
        "31af06301512b52de9c62e75c87c899c79dc4f4aad343ea791cf3220c95175b0",
        "9c96c6cd3f70b677d6b20fbb5b71890760340a43cc5571d02024f5384c41bafd";
        "Platform address ML-DSA-65 key"
    )]
    #[test_case(
        HardenedKeyPath::platform_payment(
            Network::Testnet,
            ChildIndex::ZERO,
            ChildIndex::ZERO,
            HardenedKeyType::SlhDsaSha2128s,
            ChildIndex::new_const(3),
        ),
        "m/9'/1'/17'/0'/0'/8'/3'",
        "df9fb6ae5cecb957f9787a25d23add603529e47600f1af1d6b099a6dcd76d303",
        "488f9fae9b3d0582f5ab935c85d9d4f688fdd17c8af18835131112f7d5c197fe",
        "c1aa188cfc16c77eda247512d28b5e7f4cb60d2162d47a9b1b2903ba1af19340",
        "f99758e86619e4ea836d331051a974489b821b0d3fff9550a26e5802b6dd6455";
        "Platform address SLH-DSA-SHA2-128s key"
    )]
    #[test_case(
        identity_key(Network::Mainnet, HardenedKeyType::MlDsa65EcdsaP384, 0, 0),
        "m/9'/5'/5'/0'/11'/0'/0'",
        "9271046c352311876afd3fe7fd179b323350839ca1fceb7b6bb2d71c6f34468f",
        "2f73e99f4d64286a70ca770739ea6dc874173925e63690d369057da0fc42c99c",
        "691fe6336c332b8b4e4c15e7e1deb170c0c80a4e3b3adac05f1f612a2ffbb2b9b71ef91d32ae3c6763af3897275b4b701e0d2fdf1c2a88b362ccdf8bacba63efbc458bdf52a09d7d6863cf0bc8216fe9",
        "77e579d9cf70a599ab17567bcee87141a21c60aa641f142d16e2180e8dd6ba82";
        "identity composite key"
    )]
    #[test_case(
        HardenedKeyPath::application_encryption(
            Network::Mainnet,
            HardenedKeyType::MlKem768,
            IDENTITY_ID,
            CONTRACT_ID,
            ApplicationKeyPurpose::Encryption,
            ChildIndex::ZERO,
        ),
        "m/9'/5'/5'/7'/6'/0x1111111111111111111111111111111111111111111111111111111111111111'/0x3333333333333333333333333333333333333333333333333333333333333333'/1'/0'",
        "624121bf50653b18c9f3378969b062be7d5d1918d436495233e4c6eb96a796d6",
        "487b381a491bc172b78dd396f1fe09f9386c487126b8f6901ef0cc05adf29403",
        "11ca9e9a3ed25c694e737aff0b4ceb3af65c91876a7b978bfbf28d891ae2e85a7510a939b70983cddfe4ccabe72b99ebad09884a3aadaccfa47ec7c916ad3952",
        "10205f7de97adf6e94af898b5d98de6a87dfadf8ecb6ed8a507d1cee72df951d";
        "application encryption ML-KEM-768 key"
    )]
    #[test_case(
        HardenedKeyPath::application_encryption(
            Network::Testnet,
            HardenedKeyType::MlKem1024,
            IDENTITY_ID,
            CONTRACT_ID,
            ApplicationKeyPurpose::Decryption,
            ChildIndex::new_const(1),
        ),
        "m/9'/1'/5'/7'/7'/0x1111111111111111111111111111111111111111111111111111111111111111'/0x3333333333333333333333333333333333333333333333333333333333333333'/2'/1'",
        "0d4e4463765360b508e6e83fdd9da97edb9fa36d248b39342e0e91267d650e74",
        "e734ec51bcdeb33cad5529bfb7161ca0a0511b879647b39c47218443b75386a2",
        "a57666fb62341ef717fdb100b71f14d0f4bc457a1da05a1d8e9c3fa154ec2f2929f073b3670124aae5235f6c0f1484aad6b4a32a32ab899f3b0775c7c544aa43",
        "2a0613ed8720c80d92825c3f677c41fe4dde65867bc29283ab2f192722d77786";
        "application decryption ML-KEM-1024 key"
    )]
    #[test_case(
        HardenedKeyPath::platform_payment(
            Network::Mainnet,
            ChildIndex::ZERO,
            ChildIndex::ZERO,
            HardenedKeyType::MlDsa65EcdsaP384,
            ChildIndex::ZERO,
        ),
        "m/9'/5'/17'/0'/0'/11'/0'",
        "905ffd4a50a73683e1d7d258a5f0b801a6be5fa4f8b0143a4cac840ac621a298",
        "3d354173d469e3e3d38d1abe5ff8dc86cbf65877b365310860913eefd02adfde",
        "e04eeeb3c2bca8ab8647c0233bae861cf8d32f2d3a910a45ce125976cfb8fb61200b6fb6baeb20b04bbb0380c32951addae6591c407ec81c7a525a6f658ccdd6b4f4260c70c4d28bc383a7b775ea0354",
        "2c95f8b2129d9bc8a3874c671edde5efa6e4d86cd7314db9cb436474e865f139";
        "Platform address composite key"
    )]
    #[test_case(
        identity_key(Network::Mainnet, HardenedKeyType::MlDsa44, 0, 0),
        "m/9'/5'/5'/0'/12'/0'/0'",
        "3aaeaf20c8da499104b92be0509fadcf57f0d226f529bed89e782d793c383bc0",
        "e9efaee3d265525d5b7acb57b4b086ad1606fb4514d6893d78353adcae18e43c",
        "eeebfe568a0e12facfe364ef6da072a4b2d40db9ee546d67a1471eea05cbf155",
        "745357017ce93e20c8910e97002b77ec0c252e324880e0afae30f203d070a5f7";
        "identity ML-DSA-44 key"
    )]
    #[test_case(
        HardenedKeyPath::platform_payment(
            Network::Testnet,
            ChildIndex::ZERO,
            ChildIndex::ZERO,
            HardenedKeyType::MlDsa44,
            ChildIndex::new_const(2),
        ),
        "m/9'/1'/17'/0'/0'/12'/2'",
        "6f4c188cdb3bfa2e81b3b17ddae4143218cdd1cd65c3dc95cdc61b9125c6d391",
        "60cd760425afc1f78cb0fd3c87fc998a99161fe8df008baaacac92fa3846e393",
        "3cee1df40ef5081cb78901e09751f843068c22fc095246d35b6d8c4051b5d39a",
        "aa7143dc3ab23845d19f8089f480ab5ed5077cff5a5c50f6c4d419d55af14ebb";
        "Platform address ML-DSA-44 key"
    )]
    fn key_path_matches_the_pinned_vector(
        key_path: HardenedKeyPath,
        path: &str,
        secret: &str,
        chain_code: &str,
        private_key: &str,
        public_key_sha256: &str,
    ) {
        assert_eq!(key_path.path().to_string(), path);
        let node = node_at(&key_path);
        assert_eq!(node.secret().to_lower_hex_string(), secret);
        assert_eq!(node.chain_code().to_lower_hex_string(), chain_code);
        let derived = derive_private_key(&seed(), &key_path).expect("derive the key");
        assert_eq!(derived.to_lower_hex_string(), private_key);
        assert_eq!(public_key_hash(key_path.key_type(), &derived), public_key_sha256);
    }

    /// RFC 10073 forbids using either half of a composite key as a standalone key.
    #[test]
    fn composite_ml_dsa_half_differs_from_the_standalone_key_at_the_same_node() {
        let node = Node::master(&seed());
        let composite = node.private_key(HardenedKeyType::MlDsa65EcdsaP384).expect("expand");
        let ml_dsa = node.private_key(HardenedKeyType::MlDsa65).expect("expand");
        assert_ne!(composite[..32], ml_dsa[..]);
    }

    #[test]
    fn child_256_bit_differs_from_32_bit_child_of_the_same_number() {
        let master = Node::master(&seed());
        let mut index = [0; 32];
        index[31] = 5;
        let child_256_bit = master.child(ChildNumber::Hardened256(index)).expect("hardened");
        let child_32_bit =
            master.child(ChildNumber::Hardened(ChildIndex::new_const(5))).expect("hardened");
        assert_ne!(child_256_bit.secret(), child_32_bit.secret());
        assert_ne!(child_256_bit.chain_code(), child_32_bit.chain_code());
    }
}
