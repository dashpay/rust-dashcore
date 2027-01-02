//! The post-quantum tree: the SLIP-0021 tree, which has no public derivation, with the key
//! generation of SLIP-0027. Where SLIP-0027 has no answer, for the two composites, it follows the
//! DIP that also defines the paths of [`PostQuantumKeyPath`] and the test vectors. That DIP is a
//! draft, <https://github.com/dashpay/dips/pull/217>, so these keys may still change. The tree has
//! no extended public keys, so a watch-only wallet cannot derive these keys or their addresses.

use dashcore_crypto::ecdsa_p384::{
    private_key_from_extra_random_bits, ECDSA_P384_EXTRA_RANDOM_BITS_LEN, ECDSA_P384_SECRET_KEY_LEN,
};
use dashcore_hashes::{sha512, Hash, HashEngine, Hmac, HmacEngine};
use zeroize::Zeroizing;

use crate::dip9::{PostQuantumKeyPath, PostQuantumScheme};

/// The HMAC-SHA512 key SLIP-0021 makes the master node with from a BIP39 seed.
const MASTER_HMAC_KEY: &[u8] = b"Symmetric key seed";

/// The length of each half of a node.
const HALF_LEN: usize = 32;

/// Returns the private key at `key_path`, from a BIP39 `seed`, in the form Dash Platform takes it:
/// the input values of the scheme's key generation one after another, and for a composite those of
/// its post-quantum half followed by the P-384 scalar.
pub fn derive_private_key(seed: &[u8; 64], key_path: &PostQuantumKeyPath) -> Zeroizing<Vec<u8>> {
    key_path
        .labels()
        .iter()
        .fold(Node::master(seed), |node, label| node.child(&label.to_bytes()))
        .private_key(key_path.scheme())
}

/// A SLIP-0021 node: 32 bytes that derive its children, followed by its 32-byte secret key.
struct Node(Zeroizing<[u8; 2 * HALF_LEN]>);

impl Node {
    fn master(seed: &[u8; 64]) -> Self {
        Self::hmac(MASTER_HMAC_KEY, &[seed])
    }

    fn child(&self, label: &[u8]) -> Self {
        Self::hmac(&self.0[..HALF_LEN], &[&[0], label])
    }

    fn secret_key(&self) -> &[u8] {
        &self.0[HALF_LEN..]
    }

    fn private_key(&self, scheme: PostQuantumScheme) -> Zeroizing<Vec<u8>> {
        match scheme {
            PostQuantumScheme::MlDsa44 | PostQuantumScheme::MlDsa65 => {
                self.input_values(&["seed"], 32)
            }
            PostQuantumScheme::MlKem768 | PostQuantumScheme::MlKem1024 => {
                self.input_values(&["d", "z"], 32)
            }
            PostQuantumScheme::SlhDsaSha2128s => {
                self.input_values(&["SK.seed", "SK.prf", "PK.seed"], 16)
            }
            PostQuantumScheme::MlDsa65EcdsaP384 => {
                self.composite_private_key(PostQuantumScheme::MlDsa65)
            }
            PostQuantumScheme::MlKem768EcdhP384 => {
                self.composite_private_key(PostQuantumScheme::MlKem768)
            }
        }
    }

    /// Returns the secret keys of the children `input_labels`, each cut to `len` bytes.
    fn input_values(&self, input_labels: &[&str], len: usize) -> Zeroizing<Vec<u8>> {
        // The full capacity up front: growing would leave secrets in the freed buffer.
        let mut values = Zeroizing::new(Vec::with_capacity(input_labels.len() * len));
        for label in input_labels {
            values.extend_from_slice(&self.child(label.as_bytes()).secret_key()[..len]);
        }
        values
    }

    fn composite_private_key(&self, post_quantum_half: PostQuantumScheme) -> Zeroizing<Vec<u8>> {
        let input_values = self.private_key(post_quantum_half);
        let mut key =
            Zeroizing::new(Vec::with_capacity(input_values.len() + ECDSA_P384_SECRET_KEY_LEN));
        key.extend_from_slice(&input_values);
        key.extend_from_slice(self.p384_private_key().as_slice());
        key
    }

    /// Returns the P-384 half of a composite, reduced from the secret keys of three numbered nodes.
    fn p384_private_key(&self) -> Zeroizing<[u8; ECDSA_P384_SECRET_KEY_LEN]> {
        let input = self.child(b"P-384");
        let mut random_bits = Zeroizing::new([0; ECDSA_P384_EXTRA_RANDOM_BITS_LEN]);
        for (block, out) in random_bits.chunks_mut(HALF_LEN).enumerate() {
            let node = input.child(block.to_string().as_bytes());
            out.copy_from_slice(&node.secret_key()[..out.len()]);
        }
        private_key_from_extra_random_bits(&random_bits)
    }

    fn hmac(key: &[u8], data: &[&[u8]]) -> Self {
        let mut engine = HmacEngine::<sha512::HashEngine>::new(key);
        for part in data {
            engine.input(part);
        }
        let hmac: Hmac<sha512::Hash> = engine.finalize();
        Self(Zeroizing::new(hmac.to_byte_array()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use dashcore::{ScriptBuf, ScriptMerkleRoot};
    use dashcore_crypto::ml_dsa::{MlDsa44SecretKey, MlDsa65SecretKey};
    use dashcore_crypto::ml_dsa_ecdsa_p384::MlDsa65EcdsaP384SecretKey;
    use dashcore_crypto::ml_kem::{encapsulation_key_from_seed, MlKemParameterSet};
    use dashcore_crypto::ml_kem_ecdh_p384::MlKem768EcdhP384DecapsulationKey;
    use dashcore_crypto::slh_dsa::SlhDsaSha2128sSecretKey;
    use dashcore_hashes::sha256;
    use hex_conservative::{decode_to_array, DisplayHex};
    use test_case::test_case;

    use super::*;
    use crate::bip32::ChildIndex;
    use crate::dip9::{ApplicationKeyPurpose, DashpayKeyScheme, PostQuantumKeyType};
    use crate::{Mnemonic, Network};

    const MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    /// The master secret of the SLIP-0027 vectors, the seed of twelve times `all`.
    const SLIP27_SEED: &str = "c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8";
    const IDENTITY_ID: [u8; 32] = [0x11; 32];
    const FRIEND_ID: [u8; 32] = [0x22; 32];
    const REQUEST_ID: [u8; 32] = [0x22; 32];
    const CONTRACT_ID: [u8; 32] = [0x33; 32];

    fn seed() -> Zeroizing<[u8; 64]> {
        Mnemonic::from_phrase(MNEMONIC).expect("valid mnemonic").to_seed("")
    }

    fn identity_key(
        network: Network,
        key_type: PostQuantumKeyType,
        identity_index: u32,
        key_index: u32,
    ) -> PostQuantumKeyPath {
        PostQuantumKeyPath::identity_authentication(
            network,
            key_type,
            ChildIndex::new_const(identity_index),
            ChildIndex::new_const(key_index),
        )
    }

    fn public_key(scheme: PostQuantumScheme, private_key: &[u8]) -> Vec<u8> {
        match scheme {
            PostQuantumScheme::MlDsa44 => {
                MlDsa44SecretKey::from_seed(private_key.try_into().expect("32 bytes"))
                    .public_key()
                    .to_bytes()
                    .to_vec()
            }
            PostQuantumScheme::MlDsa65 => {
                MlDsa65SecretKey::from_seed(private_key.try_into().expect("32 bytes"))
                    .public_key()
                    .to_bytes()
                    .to_vec()
            }
            PostQuantumScheme::MlKem768 => encapsulation_key_from_seed(
                MlKemParameterSet::MlKem768,
                private_key.try_into().expect("64 bytes"),
            ),
            PostQuantumScheme::MlKem1024 => encapsulation_key_from_seed(
                MlKemParameterSet::MlKem1024,
                private_key.try_into().expect("64 bytes"),
            ),
            PostQuantumScheme::SlhDsaSha2128s => {
                SlhDsaSha2128sSecretKey::from_seed(private_key.try_into().expect("48 bytes"))
                    .public_key()
                    .to_bytes()
                    .to_vec()
            }
            PostQuantumScheme::MlDsa65EcdsaP384 => {
                MlDsa65EcdsaP384SecretKey::from_bytes(private_key.try_into().expect("80 bytes"))
                    .expect("valid scalar")
                    .public_key()
                    .to_bytes()
                    .to_vec()
            }
            PostQuantumScheme::MlKem768EcdhP384 => MlKem768EcdhP384DecapsulationKey::from_bytes(
                private_key.try_into().expect("112 bytes"),
            )
            .expect("valid scalar")
            .encapsulation_key()
            .to_bytes()
            .to_vec(),
        }
    }

    fn public_key_hash(scheme: PostQuantumScheme, private_key: &[u8]) -> String {
        sha256::Hash::hash(&public_key(scheme, private_key)).to_string()
    }

    /// The hash of the ML-DSA-65 leaf and that of the SLH-DSA-SHA2-128s leaf of a DashPay address,
    /// and the root of the tree of both.
    fn dashpay_address(
        network: Network,
        account: u32,
        user_id: [u8; 32],
        friend_id: [u8; 32],
        index: u32,
    ) -> [ScriptMerkleRoot; 3] {
        let key = |scheme| {
            let key_path = PostQuantumKeyPath::dashpay_receiving_funds(
                network,
                ChildIndex::new_const(account),
                scheme,
                user_id,
                friend_id,
                ChildIndex::new_const(index),
            );
            public_key(key_path.scheme(), &derive_private_key(&seed(), &key_path))
        };
        let ml_dsa_key = key(DashpayKeyScheme::MlDsa65).try_into().expect("1952 bytes");
        let slh_dsa_key = key(DashpayKeyScheme::SlhDsaSha2128s).try_into().expect("32 bytes");
        let ml_dsa = ScriptMerkleRoot::from_leaf(&ScriptBuf::new_ml_dsa_65_leaf(&ml_dsa_key));
        let slh_dsa =
            ScriptMerkleRoot::from_leaf(&ScriptBuf::new_slh_dsa_sha2_128s_leaf(&slh_dsa_key));
        [ml_dsa, slh_dsa, ScriptMerkleRoot::from_branches(ml_dsa, slh_dsa)]
    }

    /// The nodes of the path of vector 1, from the master node to the one of its input value.
    #[test]
    fn nodes_match_the_dip_vector() {
        let key_path = identity_key(Network::Mainnet, PostQuantumKeyType::MlDsa65, 0, 0);
        let mut labels: Vec<_> = key_path.labels().iter().map(|label| label.to_bytes()).collect();
        labels.push(b"seed".to_vec());
        let mut labels = labels.iter();

        let mut node = Node::master(&seed());
        for (child_key, secret_key) in [
            (
                "26408d122d9d019869f4ef483d1e4d85654ccaf5864008e07e9566bff3f667c7",
                "c375d231c07e3758c13e7b1f823798b2c60648d34e91377c0152cf48b84b4f60",
            ),
            (
                "d143727b862a679b60087004058c378cf77d8de8038c303f3652c40bae8e0d6d",
                "cee0def773cb74f114d1bcdf3a82c5ee9c4a0b69fd2ad469ae36f03417b9004e",
            ),
            (
                "819d566c61e3543133c67eadfb180a1a968e07202bad3214442698e7f1f1a237",
                "759970ec42eff93fef37f84418b26b277389d55495e8788548f051024190d1a2",
            ),
            (
                "85236f290f57cbdfe82ef1461666c2d17e26d65e4caeade3af992f00d39db0af",
                "92650607e027933a7bee2f69da24d215c1be7629b4fadf08caa48ea038d49004",
            ),
            (
                "9ef3a672c4bea79f1f7f01a2cf3419b9d0154ccc49f801d861fec05294236687",
                "3bc401785216c222a48d899da1b1e451f540e47494ba49aa51688e0f91427932",
            ),
            (
                "f1ad461443765729221913ef677b07d02cd0336aa070745f696252d34092a327",
                "54bc1f50ae1e71d523d86ed41814187b0e953225683b07e9abb7bcd0f1970e4c",
            ),
            (
                "2151153a55da203d16a67ecdd95a41a2ba456b28da02a6886de3e03e47757478",
                "39b6be1aca868f8aac09da7bab768c9d0ba9f3e7a0538ed84944ca33008299c7",
            ),
            (
                "f13e60f93edd6f930eaaef2c5986ed7b6aa880fcb333d6548826941edce4ac96",
                "fd7d63dcf7b541a81d32de85c53d258c4080553074663a1ec44ae335e2c93c6f",
            ),
            (
                "9a276d02c8fa9fd9d8b99a2151d32c343cff175788fe4d5b1296bb12479e3952",
                "9dd79d39e9883460038faa5578f6c16bce8224a78bf2beca4908f7cec1f70290",
            ),
            (
                "ec84355967062e05cd76703b9f1f33f458dfdba33a25081a7c4841b9d4b8f697",
                "bfd9cd38982f9242e8f64d67986a78122e6c15f15e36f687558a7d21ca415233",
            ),
        ] {
            assert_eq!(node.0[..HALF_LEN].to_lower_hex_string(), child_key);
            assert_eq!(node.secret_key().to_lower_hex_string(), secret_key);
            if let Some(label) = labels.next() {
                node = node.child(label);
            }
        }
        assert_eq!(labels.next(), None);
    }

    /// The post-quantum vectors of the DIP.
    #[test_case(
        identity_key(Network::Mainnet, PostQuantumKeyType::MlDsa65, 0, 0),
        r#"m/"DIP-0009"/"5"/"5"/"0"/"0"/"5"/"ML-DSA-65"/"0""#,
        "bfd9cd38982f9242e8f64d67986a78122e6c15f15e36f687558a7d21ca415233",
        "5a99ec11d93be03616b20e3afd8f3f2cfadedc5f1c5da9d5e84300c3203ba39b";
        "vector 1"
    )]
    #[test_case(
        identity_key(Network::Mainnet, PostQuantumKeyType::SlhDsaSha2128s, 0, 0),
        r#"m/"DIP-0009"/"5"/"5"/"0"/"0"/"8"/"SLH-DSA-SHA2-128s"/"0""#,
        "11c8bd981d08b1358b17c4ea4299d8862e08dda62657749c70eb74eabe5bf61a6393ca27d2f87f09726528736f360000",
        "c6a520c77774a9b8ffc084bbaea68971b0b204dd7c2ec840985456556a7c2bb6";
        "vector 2"
    )]
    #[test_case(
        identity_key(Network::Mainnet, PostQuantumKeyType::MlDsa65Hash256, 0, 0),
        r#"m/"DIP-0009"/"5"/"5"/"0"/"0"/"9"/"ML-DSA-65"/"0""#,
        "63c12ad48e1d7608dd8a5b47a5d726e7ccb0f3476943bb8929fe338076afd6d3",
        "e4e1a1d1eddc0ba95f6fb918a46727953afa8bc6a13b2af32b7aca843384b787";
        "vector 3"
    )]
    #[test_case(
        identity_key(Network::Testnet, PostQuantumKeyType::MlDsa65, 1, 2),
        r#"m/"DIP-0009"/"1"/"5"/"0"/"1"/"5"/"ML-DSA-65"/"2""#,
        "9a5ef8e21b054ca33bca80ef8e32294cf799daf5a4455eb477f42456ccc73459",
        "e2ce2a865409f556a610eae7e262837e072160149358f8fbf39d4e43eef4636c";
        "vector 4"
    )]
    #[test_case(
        PostQuantumKeyPath::application_session_authentication(Network::Testnet, PostQuantumKeyType::MlDsa65, IDENTITY_ID, REQUEST_ID),
        r#"m/"DIP-0009"/"1"/"5"/"6"/0x1111111111111111111111111111111111111111111111111111111111111111/"5"/"ML-DSA-65"/0x2222222222222222222222222222222222222222222222222222222222222222"#,
        "29d2625d500c6ba29b14a98007c0cbe63218eef9b56f6f4c71ad8e360aee92e3",
        "4c08e3fe5ff7790c2c470caa3bebf97add331e72f53b8cdebf1139ae00cab94f";
        "vector 5"
    )]
    #[test_case(
        PostQuantumKeyPath::application_encryption(Network::Mainnet, PostQuantumKeyType::MlDsa65, IDENTITY_ID, CONTRACT_ID, ApplicationKeyPurpose::Encryption, ChildIndex::ZERO),
        r#"m/"DIP-0009"/"5"/"5"/"7"/0x1111111111111111111111111111111111111111111111111111111111111111/0x3333333333333333333333333333333333333333333333333333333333333333/"1"/"5"/"ML-DSA-65"/"0""#,
        "6a9e3b804145982baeaa35e383ec8b33d62a3afe228ce37979c527fe97dccaeb",
        "ad195e19aabc3811d8b320d63be02e46f5a531d05b4f3a46a43e994b95002bbc";
        "vector 6"
    )]
    #[test_case(
        PostQuantumKeyPath::platform_payment(Network::Mainnet, ChildIndex::ZERO, ChildIndex::ZERO, PostQuantumKeyType::MlDsa65, ChildIndex::ZERO),
        r#"m/"DIP-0009"/"5"/"17"/"0"/"0"/"5"/"ML-DSA-65"/"0""#,
        "12936ec8a46c58f6c7a5932cb8942cf75141f069a546777f693a20ec9b64574e",
        "0c5c5a5b80f044877f10deb80fe430d79dbbfcdf9ff2b53ee9901bfff7449c32";
        "vector 7"
    )]
    #[test_case(
        PostQuantumKeyPath::platform_payment(Network::Testnet, ChildIndex::ZERO, ChildIndex::ZERO, PostQuantumKeyType::SlhDsaSha2128s, ChildIndex::new_const(3)),
        r#"m/"DIP-0009"/"1"/"17"/"0"/"0"/"8"/"SLH-DSA-SHA2-128s"/"3""#,
        "eb9b5c54623c2a4a3677a852073367ab76ec324fa22084bad986142adcf60eb1b1e40c243b8d244711fd61b2ab0c11a8",
        "fa03c6afd546dd30c5d03d2557e0cefbe55c1571200275d6d291fd2646673b29";
        "vector 8"
    )]
    #[test_case(
        identity_key(Network::Mainnet, PostQuantumKeyType::MlDsa65EcdsaP384, 0, 0),
        r#"m/"DIP-0009"/"5"/"5"/"0"/"0"/"11"/"ML_DSA_65_ECDSA_P384"/"0""#,
        "45465a11f53589f5a40c063eb1bb6b549112b9a04e2ae5c19240f539641dee00a8c4a4928791b4d03dbec73b339d3e9f3731011db18751baa241801882fd88d14d5d5fc797e679d45a4e573a12d45368",
        "55d4b2fc3378fa00f52814dc355c832c483bf55b12d5b2e0fa19fef4dcbfafd2";
        "vector 9"
    )]
    #[test_case(
        PostQuantumKeyPath::application_encryption(Network::Mainnet, PostQuantumKeyType::MlKem768, IDENTITY_ID, CONTRACT_ID, ApplicationKeyPurpose::Encryption, ChildIndex::ZERO),
        r#"m/"DIP-0009"/"5"/"5"/"7"/0x1111111111111111111111111111111111111111111111111111111111111111/0x3333333333333333333333333333333333333333333333333333333333333333/"1"/"6"/"ML-KEM-768"/"0""#,
        "8375654c63b891f7f3fafcf863b144a493491563514be4bb7b1c8cb22541698db6437a9adba62d75543cd873bbeaf77aae6a7e6f1f04a359483983ad987c9144",
        "6241d1b5818d6f519f3405f0c10f7ec6dc4bd75bd711a31954b4895d951433eb";
        "vector 10"
    )]
    #[test_case(
        PostQuantumKeyPath::application_encryption(Network::Testnet, PostQuantumKeyType::MlKem1024, IDENTITY_ID, CONTRACT_ID, ApplicationKeyPurpose::Decryption, ChildIndex::new_const(1)),
        r#"m/"DIP-0009"/"1"/"5"/"7"/0x1111111111111111111111111111111111111111111111111111111111111111/0x3333333333333333333333333333333333333333333333333333333333333333/"2"/"7"/"ML-KEM-1024"/"1""#,
        "5ce0f706e3bb5a57f0da22c390a734f086242ef27f5e4b0203e88fb98045e4f79fab4a77786893f33064d6ba1443e9f68b2e22975ff7bfa63799bc7fee99822e",
        "be105479f831ba1a0bc8ec33a8faf89409a14912b33d8d934f9a5935f27f6c3a";
        "vector 11"
    )]
    #[test_case(
        PostQuantumKeyPath::platform_payment(Network::Mainnet, ChildIndex::ZERO, ChildIndex::ZERO, PostQuantumKeyType::MlDsa65EcdsaP384, ChildIndex::ZERO),
        r#"m/"DIP-0009"/"5"/"17"/"0"/"0"/"11"/"ML_DSA_65_ECDSA_P384"/"0""#,
        "00d2aef185bf24a56c7aa031c15e44e4c3df1ed167dd782fcbd39fd48c66562ea87ea5761a0c126eefc28f75f581feca7bbc990ddc75b58d89923ed615f41702c17d81ec9054fc51a5ce3124745f2afb",
        "7aa29c8ccc971e2e6d532b69d428351b9460ffcf4c0b91abd1a712e4ce523053";
        "vector 12"
    )]
    #[test_case(
        identity_key(Network::Mainnet, PostQuantumKeyType::MlDsa44, 0, 0),
        r#"m/"DIP-0009"/"5"/"5"/"0"/"0"/"12"/"ML-DSA-44"/"0""#,
        "021e922a02c712e9ab80f8f5c1170934f184b162231c6be38c8d6abe6be8719b",
        "97c7e3ab61b58a11ccd5d948263bdc2dfd0e286cadedd3063854c1cf60d49c3e";
        "vector 13"
    )]
    #[test_case(
        PostQuantumKeyPath::platform_payment(Network::Testnet, ChildIndex::ZERO, ChildIndex::ZERO, PostQuantumKeyType::MlDsa44, ChildIndex::new_const(2)),
        r#"m/"DIP-0009"/"1"/"17"/"0"/"0"/"12"/"ML-DSA-44"/"2""#,
        "fb737d30a1d0328989d31ef76cdec65d1864be98d3ae44724e319d01b7a28dca",
        "1c85cf439f71da06079b6718568c73713c91d6fec4b4d6164b23d85451ea0b10";
        "vector 14"
    )]
    #[test_case(
        identity_key(Network::Mainnet, PostQuantumKeyType::MlKem768, 0, 0),
        r#"m/"DIP-0009"/"5"/"5"/"0"/"0"/"6"/"ML-KEM-768"/"0""#,
        "dea6bfa5a8da66567746d66c8a748539b4d96639ee0bc78282145791d26e24dba9f1840449151ea455909c28e482d8c1cd477790c6810d1ab1f72efc952ef355",
        "92c7b43a76d0277437fc664e577e7ddbbaa13beee3af4ae565019b655236cf3d";
        "vector 15"
    )]
    #[test_case(
        identity_key(Network::Testnet, PostQuantumKeyType::MlKem1024, 1, 2),
        r#"m/"DIP-0009"/"1"/"5"/"0"/"1"/"7"/"ML-KEM-1024"/"2""#,
        "40dea7f45dad4e001025e274eb05fe20569c40f82568ddb6d80ecb940899f05769764dd61e46c6b884a055f94c02e95adf56967e368777da7a1e914d832bc933",
        "0bfb4b51adc423ed4883fc473f82b90c606ef32326405eef2f6d3fd80899dd95";
        "vector 16"
    )]
    #[test_case(
        PostQuantumKeyPath::dashpay_receiving_funds(Network::Mainnet, ChildIndex::ZERO, DashpayKeyScheme::MlDsa65, IDENTITY_ID, FRIEND_ID, ChildIndex::ZERO),
        r#"m/"DIP-0009"/"5"/"15"/"0"/0x1111111111111111111111111111111111111111111111111111111111111111/0x2222222222222222222222222222222222222222222222222222222222222222/"ML-DSA-65"/"0""#,
        "e28eac89bc40ae399578d233028def81377c8eb30716e0eb4da73f8ca81a0b39",
        "e827ad1d0c2839bca80879de0f5a5c40010b052dc88248f85d2c61c42f232457";
        "vector 17"
    )]
    #[test_case(
        PostQuantumKeyPath::dashpay_receiving_funds(Network::Testnet, ChildIndex::new_const(3), DashpayKeyScheme::MlDsa65, IDENTITY_ID, FRIEND_ID, ChildIndex::new_const(17)),
        r#"m/"DIP-0009"/"1"/"15"/"3"/0x1111111111111111111111111111111111111111111111111111111111111111/0x2222222222222222222222222222222222222222222222222222222222222222/"ML-DSA-65"/"17""#,
        "8dc40d5e913f87f5e62a1371cec74db570a592c70fdc8cb4dc7ed6ee443d210c",
        "17ca70b96f16c2792545e97b3426817905808bc0271b88afa7225aaaaa4a440e";
        "vector 18"
    )]
    #[test_case(
        PostQuantumKeyPath::dashpay_receiving_funds(Network::Mainnet, ChildIndex::ZERO, DashpayKeyScheme::SlhDsaSha2128s, IDENTITY_ID, FRIEND_ID, ChildIndex::ZERO),
        r#"m/"DIP-0009"/"5"/"15"/"0"/0x1111111111111111111111111111111111111111111111111111111111111111/0x2222222222222222222222222222222222222222222222222222222222222222/"SLH-DSA-SHA2-128s"/"0""#,
        "dd78cda857cfe9564b5fa13f64c8d4958b0685a81f62fbad142791c642d75fadb74d8fbe766351cb1f3ef4eeb40deace",
        "9856badd37f91f9ddfeec8f8d8759fa434f06a316f24ebf2e3d113285419854a";
        "vector 19"
    )]
    #[test_case(
        PostQuantumKeyPath::dashpay_receiving_funds(Network::Testnet, ChildIndex::new_const(3), DashpayKeyScheme::SlhDsaSha2128s, IDENTITY_ID, FRIEND_ID, ChildIndex::new_const(17)),
        r#"m/"DIP-0009"/"1"/"15"/"3"/0x1111111111111111111111111111111111111111111111111111111111111111/0x2222222222222222222222222222222222222222222222222222222222222222/"SLH-DSA-SHA2-128s"/"17""#,
        "d3175d0bb7b4e409cf1ea40d389fd3b3b7d875d2562e8bcae316f9ef6132c62af70c7f56fc30cc71ebe72e24cf5c511c",
        "c01c5044d57abbffe4de931a9a2b8b3a163e24589f01bb18d209dc2001fbe612";
        "vector 20"
    )]
    #[test_case(
        identity_key(Network::Mainnet, PostQuantumKeyType::MlDsa65EcdsaP384Hash256, 0, 0),
        r#"m/"DIP-0009"/"5"/"5"/"0"/"0"/"14"/"ML_DSA_65_ECDSA_P384"/"0""#,
        "ed903123ba8070098c64050ee9c4b2a27430f33a7f77cbfbc62b7ba708ffd489f10479cd75b026d038bac988d3f0ef0f36fc0d39eb6bd8e9331123eaaa1cdec4dc085573e1a321cf29537239942e67b7",
        "83bb742b9dfc815a77a2bb5a15a88414a649eb2012ae3ea35115d372ac0ea5c5";
        "vector 21"
    )]
    #[test_case(
        identity_key(Network::Mainnet, PostQuantumKeyType::MlKem768EcdhP384, 0, 0),
        r#"m/"DIP-0009"/"5"/"5"/"0"/"0"/"13"/"ML_KEM_768_ECDH_P384"/"0""#,
        "7c30633a1a285ca9003cd188b976cf5d6c2d2c54fcc52a1eca6775caff6228bb6ec457adac9e4c5fc2eaf8fd24aefa86ea439454a843dd6415239dff6ba511254c2bbf972bc8544243e82f998a43aa6738d32a3812cc60de50b8b1f1e828d072ffb7679e97a5a490d3755b471cf4abb8",
        "809a41b51c22f621cea6e6ba9a7ea74319acf9c2f3e7e0061113cc2ed4c6b5d7";
        "vector 22"
    )]
    #[test_case(
        PostQuantumKeyPath::application_encryption(Network::Mainnet, PostQuantumKeyType::MlKem768EcdhP384, IDENTITY_ID, CONTRACT_ID, ApplicationKeyPurpose::Encryption, ChildIndex::ZERO),
        r#"m/"DIP-0009"/"5"/"5"/"7"/0x1111111111111111111111111111111111111111111111111111111111111111/0x3333333333333333333333333333333333333333333333333333333333333333/"1"/"13"/"ML_KEM_768_ECDH_P384"/"0""#,
        "d8b357bc4543143bc997ed6616ea4eda7284bb8357fced2c2692acc205406bda8c139bfeac5e81863018046d1d74501c365a4f83fd6d5e6d84809116c61499b8465799fc76667fe60f50a1005e2687adef3b165d3ffc5b292dc555d55a9214e2a28fb0089704a90276bde9b93a5493a6",
        "d9140ed4dfd4202dfbe10bd4530fde7be4ce81891c299d1dd6445b65debb3e80";
        "vector 23"
    )]
    #[test_case(
        PostQuantumKeyPath::application_encryption(Network::Testnet, PostQuantumKeyType::MlKem768EcdhP384, IDENTITY_ID, CONTRACT_ID, ApplicationKeyPurpose::Decryption, ChildIndex::new_const(1)),
        r#"m/"DIP-0009"/"1"/"5"/"7"/0x1111111111111111111111111111111111111111111111111111111111111111/0x3333333333333333333333333333333333333333333333333333333333333333/"2"/"13"/"ML_KEM_768_ECDH_P384"/"1""#,
        "ac76713cadcf6951d62302efdf6fd39380c9e5ac02655b23a4efd5aa0a6debd230a020815de8b24d731986ed4aec907daad5fe5086a477e18d0ce3932325dedc60266b8584fc3f7ce96f848d35bd049b4b1df1e52e2c322da67abd9410a05872391f938dd99baf66d712eabcad9f4cc3",
        "7e9ee691135e3d423f02ad3ee0fae8b3b622ef82b1b672c7cb349ea5358516ac";
        "vector 24"
    )]
    #[test_case(
        PostQuantumKeyPath::application_session_authentication(
            Network::Mainnet,
            PostQuantumKeyType::MlDsa65,
            std::array::from_fn(|i| i as u8),
            std::array::from_fn(|i| 32 + i as u8),
        ),
        r#"m/"DIP-0009"/"5"/"5"/"6"/0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f/"5"/"ML-DSA-65"/0x202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"#,
        "9a80a44226e2199ec60e8f949cfb646d50e3ae720c1be63531e86cd8cd698b5f",
        "27f281e9bf2e9440659dec44e5af24b31e4a3b736f6ff0ce9a4577ddfb4f7463";
        "vector 25, identifiers of different bytes"
    )]
    fn key_path_matches_the_dip_vector(
        key_path: PostQuantumKeyPath,
        path: &str,
        private_key: &str,
        public_key_sha256: &str,
    ) {
        assert_eq!(key_path.to_string(), path);
        let derived = derive_private_key(&seed(), &key_path);
        assert_eq!(derived.to_lower_hex_string(), private_key);
        assert_eq!(public_key_hash(key_path.scheme(), &derived), public_key_sha256);
    }

    /// The vectors of SLIP-0027 for its schemes that Dash uses, the input values one after another.
    #[test_case(
        &["SLIP-9999", "60", "2", "ML-DSA-44"],
        PostQuantumScheme::MlDsa44,
        "b5c307ed72d56cb5740d2ed90055080aac5b38de9a266c8bb99606d578583f3f",
        "338d183228287ed83a0830f321fc6e15e7a7555ececd56878eb01c692bcc3323";
        "Example: account-based chain"
    )]
    #[test_case(
        &["SLIP-9999", "ML-KEM-768", "0"],
        PostQuantumScheme::MlKem768,
        "fbc80cf043dd3fda760b91ae15eabdcfe4aed0391cfa8c35132c32bd9d9e98a083d6e147494c5ec783bd521d68751b43fa805a3cc073cd8b8fe43bdf3e061a85",
        "3443760cde51cc47932dd2865f077594aa47ef794d1771276de72fed233fe3a9";
        "Scheme label directly below the application label"
    )]
    #[test_case(
        &["SLIP-9999", "0", "2", "p2mr", "1", "14", "ML-DSA-65"],
        PostQuantumScheme::MlDsa65,
        "9180d82748281a3fefdbf22eafd51d354b09503e28f3174156b418f674075e0b",
        "842ca8dee7d3dc8af96a55c7950d96734c04f7145ef54794b0bbcae6b056eedf";
        "No key pair labels"
    )]
    #[test_case(
        &["SLIP-9999", "0", "ML-DSA-44", "2147483648"],
        PostQuantumScheme::MlDsa44,
        "4604d2825f88ff23137fd6e4c2f11b8fd10785bb990b91bd6172edf14712b774",
        "9b7612938dccda9289e2829abf3af41bf1e7ef12993bc615cbfb6c2c5d00096e";
        "Integer labels 0 and 2147483648"
    )]
    #[test_case(
        &["SLIP-9999", "seed", "ML-DSA-44", "seed"],
        PostQuantumScheme::MlDsa44,
        "5db65e2936b4f0115c6203cce1a3a471b405155d8db72d3a324a0571eaa84408",
        "2ad4b5d21858b04c9cae9612e2050056bcf1214236389e32126d2df4c44f746f";
        "Context label and key pair label equal to an input label"
    )]
    #[test_case(
        &["SLIP-9999", "0", "ML-DSA-44"],
        PostQuantumScheme::MlDsa44,
        "981aa26cd2d83f36a29f8615c63bbbd5175dac07d35aa48074078c39775a8870",
        "213d8ade7467c3d719126f3523d031ce17328e47b15896af09f526db1c3e6997";
        "ML-DSA-44"
    )]
    #[test_case(
        &["SLIP-9999", "0", "ML-DSA-65"],
        PostQuantumScheme::MlDsa65,
        "17c7f701bafe5219ee91c00493f3eaa3925501d9b7ff65c68cd74b982f1ff7a7",
        "5b49700c66b532d2f6522cc8799721e80f9b66b8082b6211cde9b93b8459f672";
        "ML-DSA-65"
    )]
    #[test_case(
        &["SLIP-9999", "0", "ML-KEM-768"],
        PostQuantumScheme::MlKem768,
        "9bf5788638caded447f5a0acd473b2a3fcbea0fb77e9c5a9a2a0a2cfbf996e0547e6acc5ca521452ecc1613ee2b6aced4ab919202bd1f7dc21b849f2cfe19c3a",
        "97a4f2b04ad31e08350a5f4f6118ab71a3b0c58865ed6a6d2cd8eb99b57c2959";
        "ML-KEM-768"
    )]
    #[test_case(
        &["SLIP-9999", "0", "ML-KEM-1024"],
        PostQuantumScheme::MlKem1024,
        "a24ab6fbe7e241dfd96402168a5abf8655d875e4d311f5da2f6623e7713bb43f02490c299332cba7556881aaeb66c7bffa280b215115546096a97a1e08cd5158",
        "c644c9111647a1169ff429c60af1a5d8769d6464fdcba62c2b839bbaa0c2ef57";
        "ML-KEM-1024"
    )]
    #[test_case(
        &["SLIP-9999", "0", "SLH-DSA-SHA2-128s"],
        PostQuantumScheme::SlhDsaSha2128s,
        "ccaa996e23ef0903a04474b2dcfec5df827064c9d387d5ca68d22749829cd97d8c19174b0ef1414901430fcc09bd5cc6",
        "493c38c93427aa04de51d392bba021100602bf851c54e7a6d9d2f7ea3b328815";
        "SLH-DSA-SHA2-128s"
    )]
    fn key_generation_matches_the_slip27_vector(
        labels: &[&str],
        scheme: PostQuantumScheme,
        input_values: &str,
        public_key_sha256: &str,
    ) {
        let seed: [u8; 64] = decode_to_array(SLIP27_SEED).expect("64 bytes");
        let private_key = labels
            .iter()
            .fold(Node::master(&seed), |node, label| node.child(label.as_bytes()))
            .private_key(scheme);
        assert_eq!(private_key.to_lower_hex_string(), input_values);
        assert_eq!(public_key_hash(scheme, &private_key), public_key_sha256);
    }

    /// The DashPay address vectors of the DIP.
    #[test_case(
        dashpay_address(Network::Mainnet, 0, IDENTITY_ID, FRIEND_ID, 0),
        [
            "dacd7f418fa60eb4151ae4bc13b440b1b51e28fd9dfae166ea731f5bec1c5647",
            "9ea8d7cfda0bd98440795b88f9878a80552ca9dc9de0125306c69b2931190f7c",
            "fa9b590e636498ace2073ec7c3c227c849c07257f5a86be726c519a9ce26e372",
        ];
        "first address"
    )]
    #[test_case(
        dashpay_address(Network::Testnet, 3, IDENTITY_ID, FRIEND_ID, 17),
        [
            "9c2a10980acd18db3c3f0452668dde7ab9fff17286e1297f71f7f1ed668216b2",
            "8dee53c29c5691d48c4a2d8e13c81b00cd3a091d04633ce92d0f7f12c45b1175",
            "7d19a08b5fa20a8383d65b4c5323addb766e211d96d76fd234c640d6c38fe7ef",
        ];
        "testnet address"
    )]
    #[test_case(
        dashpay_address(Network::Mainnet, 0, IDENTITY_ID, FRIEND_ID, 255),
        [
            "e93a0dc257b23adc77b2d8fb8e285faa1c1da7e77942dbb54e8b6ef1f07ae4c1",
            "bd3075e700076c02e1b5c5e791e975c5b9d3fd8ff8dddcf327069ac9684e1a9d",
            "ac6e77f2e83106d6366efca76c983e250d5c4aca0c45a872dcf865e1dbba8f20",
        ];
        "last address of the last request"
    )]
    #[test_case(
        dashpay_address(Network::Mainnet, 0, FRIEND_ID, IDENTITY_ID, 0),
        [
            "1bd982d707975d6f47e438cdd566587fcc810e6731e2514925afa43dc21aeac8",
            "b37963f1efa2152dc48a4e888751c53c0a03b896f4caaebdd31a383fc13658f9",
            "be91a8f6f61d7c0d98b343e9c76fbe186752e68cf9a0b246f2886278c6869835",
        ];
        "address in the other direction"
    )]
    fn dashpay_address_matches_the_dip_vector(address: [ScriptMerkleRoot; 3], expected: [&str; 3]) {
        assert_eq!(address.map(|hash| hash.to_string()), expected);
    }

    /// The `addressRoots` vectors of the DIP: a request carries 16 roots.
    #[test_case(
        0,
        "fa9b590e636498ace2073ec7c3c227c849c07257f5a86be726c519a9ce26e372",
        "c5780bf1215e300c16cf52ddb255e59c23b2a4e1af54d42c003a73883a4ad13f",
        "2a63dde9397b36d449de14b96d03fbe03e3acca0c38df6e5142b01fb8c94ba55";
        "first request"
    )]
    #[test_case(
        1,
        "026ba90994d280f30268231d1081dbbca8ae4112ac435aa47727c48dfab5d700",
        "dafb9bd9b8464433f38369c29e992f47b81f272c8c61b512a45394dfc6c1b1b2",
        "4892ed16ffd88ce8428c4bb1dc89480d6cba1a26f145aef3b2bdb2c51e0378e3";
        "second request"
    )]
    fn contact_request_roots_match_the_dip_vector(
        version: u32,
        first_root: &str,
        last_root: &str,
        roots_sha256: &str,
    ) {
        let roots: Vec<_> = (16 * version..16 * (version + 1))
            .map(|index| {
                let [_, _, root] =
                    dashpay_address(Network::Mainnet, 0, IDENTITY_ID, FRIEND_ID, index);
                root.to_byte_array()
            })
            .collect();
        assert_eq!(roots[0].to_lower_hex_string(), first_root);
        assert_eq!(roots[15].to_lower_hex_string(), last_root);
        assert_eq!(sha256::Hash::hash(&roots.concat()).to_string(), roots_sha256);
    }

    #[test]
    fn every_argument_of_a_path_names_another_key() {
        let payment = |network, account, key_class, key_type, index| {
            PostQuantumKeyPath::platform_payment(
                network,
                ChildIndex::new_const(account),
                ChildIndex::new_const(key_class),
                key_type,
                ChildIndex::new_const(index),
            )
        };
        let (mainnet, testnet) = (Network::Mainnet, Network::Testnet);
        let (ml_dsa, hashed_ml_dsa) =
            (PostQuantumKeyType::MlDsa65, PostQuantumKeyType::MlDsa65Hash256);
        let key_paths = [
            payment(mainnet, 0, 0, ml_dsa, 0),
            payment(testnet, 0, 0, ml_dsa, 0),
            payment(mainnet, 1, 0, ml_dsa, 0),
            payment(mainnet, 0, 1, ml_dsa, 0),
            payment(mainnet, 0, 0, hashed_ml_dsa, 0),
            payment(mainnet, 0, 0, ml_dsa, 1),
            payment(mainnet, 0, 0, ml_dsa, (1 << 31) - 1),
        ];
        for key_path in &key_paths {
            assert!(key_path.to_string().starts_with(r#"m/"DIP-0009"/"#), "{key_path}");
        }
        let keys: HashSet<_> = key_paths
            .iter()
            .map(|key_path| derive_private_key(&seed(), key_path).to_vec())
            .collect();
        assert_eq!(keys.len(), key_paths.len());

        for network in [Network::Devnet, Network::Regtest] {
            assert_eq!(payment(network, 0, 0, ml_dsa, 0), payment(testnet, 0, 0, ml_dsa, 0));
        }
    }

    /// RFC 10073 and the Composite ML-KEM specification forbid using a half of a composite key
    /// as a standalone key or in another composite key.
    #[test]
    fn composite_halves_are_no_other_key() {
        let key =
            |key_type| derive_private_key(&seed(), &identity_key(Network::Mainnet, key_type, 0, 0));
        let signature_composite = key(PostQuantumKeyType::MlDsa65EcdsaP384);
        let hashed_composite = key(PostQuantumKeyType::MlDsa65EcdsaP384Hash256);
        let kem_composite = key(PostQuantumKeyType::MlKem768EcdhP384);

        assert_ne!(signature_composite[..32], key(PostQuantumKeyType::MlDsa65)[..]);
        assert_ne!(signature_composite[..32], hashed_composite[..32]);
        assert_ne!(kem_composite[..64], key(PostQuantumKeyType::MlKem768)[..]);
        assert_ne!(kem_composite[64..], signature_composite[32..]);
        assert_ne!(hashed_composite[32..], signature_composite[32..]);
    }
}
