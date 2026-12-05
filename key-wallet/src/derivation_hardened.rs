//! Derivation of the Dash Platform keys that BIP32 cannot derive, in the Dash hardened tree.
//!
//! The tree is hardened only and does no curve arithmetic, the way SLIP-0010 derives Ed25519.
//! A node is a 32-byte secret and a 32-byte chain code, split from an HMAC-SHA512 output. A key is
//! expanded from the secret of the node at the end of its [`HardenedKeyPath`] with HKDF-SHA256,
//! under a label for its key type.
//!
//! No node has an extended public key, so a watch-only wallet cannot derive these keys or the
//! addresses made from them.

use dashcore_hashes::bitcoin_hashes::hkdf::Hkdf;
use dashcore_hashes::{sha256, sha512, Hash, HashEngine, Hmac, HmacEngine};
use zeroize::Zeroizing;

use crate::bip32::ChildNumber;
use crate::dip9::{HardenedKeyPath, HardenedKeyType};
use crate::{Error, Result};

/// The HMAC-SHA512 key the master node is made with from a BIP39 seed.
const MASTER_HMAC_KEY: &[u8] = b"Dash hardened seed";

const SECRET_LEN: usize = 32;

/// Returns the private key at `key_path`, from a BIP39 `seed`, in the form Dash Platform takes it.
///
/// For every key type this is the 32-byte seed the scheme's key generation takes.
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

/// Returns the HKDF info a key of `key_type` is expanded under, and the length of the key.
fn leaf(key_type: HardenedKeyType) -> (&'static [u8], usize) {
    match key_type {
        HardenedKeyType::MlDsa65 => (b"Dash hardened ML_DSA_65", 32),
        HardenedKeyType::SlhDsaSha2128s => (b"Dash hardened SLH_DSA_SHA2_128S", 32),
        HardenedKeyType::MlDsa65Hash256 => (b"Dash hardened ML_DSA_65_HASH256", 32),
    }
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

    fn private_key(&self, key_type: HardenedKeyType) -> Result<Zeroizing<Vec<u8>>> {
        let (info, len) = leaf(key_type);
        let mut key = Zeroizing::new(vec![0; len]);
        Hkdf::<sha256::HashEngine>::new(&[], self.secret())
            .expand(info, &mut key)
            .map_err(|e| Error::KeyError(e.to_string()))?;
        Ok(key)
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
    use dashcore_crypto::ml_dsa::MlDsa65SecretKey;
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
        let seed = private_key.try_into().expect("32-byte seed");
        let public_key = match key_type {
            HardenedKeyType::MlDsa65 | HardenedKeyType::MlDsa65Hash256 => {
                MlDsa65SecretKey::from_seed(seed).public_key().to_bytes().to_vec()
            }
            HardenedKeyType::SlhDsaSha2128s => SlhDsaSha2128sSecretKey::from_seed(seed)
                .expect("generate the key")
                .public_key()
                .to_bytes()
                .to_vec(),
        };
        sha256::Hash::hash(&public_key).to_string()
    }

    /// The values were checked against a separate implementation: Python's `hmac` and `hashlib`
    /// for the nodes and private keys, and OpenSSL 4.1.0 `genpkey` from each seed for the public
    /// keys.
    #[test]
    fn master_node_matches_the_pinned_vector() {
        let master = Node::master(&seed());
        assert_eq!(
            master.secret().to_lower_hex_string(),
            "4b6122d0eaee497ecfd07ac77a9dfccffcfa6594b92a3e371e74395cb5452943"
        );
        assert_eq!(
            master.chain_code().to_lower_hex_string(),
            "7f7c89ccad0f3453f750b7734f01f6dc2bf30201d4d94a9ec23e008b607125bd"
        );
    }

    /// Checked like the master node.
    #[test_case(
        identity_key(Network::Mainnet, HardenedKeyType::MlDsa65, 0, 0),
        "m/9'/5'/5'/0'/5'/0'/0'",
        "6e3944b3575c84c18484f42a7a335a004255924f06ce7746fc321bb0f142b945",
        "1fa7f02cca8c254e395b600aa9585cc06d8340751962483af59d22c163bc50ab",
        "92ba895483fb7deb24c6b22f50d499fd1a7d88bb7749c06d71b3575ed76506a2",
        "a15fab537d045b24515d37e7fe3067be06c64541b52d039ad498a1e96868e33c";
        "identity ML-DSA-65 key"
    )]
    #[test_case(
        identity_key(Network::Mainnet, HardenedKeyType::SlhDsaSha2128s, 0, 0),
        "m/9'/5'/5'/0'/8'/0'/0'",
        "4c5775c800e84de2655d6e26a5a5361e804ef05ac7c0f21ac9700094e0dbd5d4",
        "834759d9e696e9248b258d22c7234c9d3e30c0436d73a86525796f203ff42e0a",
        "2c77268721f6e143259dbf887a80aa4abf3d8c6ef969e5500099351f7f991aa4",
        "4b6f01788b153802a9f0b9255538b72b986424fcaf7c19900f1a373c810526a8";
        "identity SLH-DSA-SHA2-128s key"
    )]
    #[test_case(
        identity_key(Network::Mainnet, HardenedKeyType::MlDsa65Hash256, 0, 0),
        "m/9'/5'/5'/0'/9'/0'/0'",
        "b7e75d5f3f53cdc224a44b199b6da30c2157aa56ab44a627508952993893ab4b",
        "7884ef2e778a4afa8ec357ab87bb31977e35eb126d857f31fca79fa547706b00",
        "98dcc2af6ee44fe4e075e0756e6140e1223a6dc88c01a34e255428cca4aa90d0",
        "64b35f66397885c99a7804c8ddb707fa49de7de2a3bf90ad1137dff69aae6229";
        "identity hashed ML-DSA-65 key"
    )]
    #[test_case(
        identity_key(Network::Testnet, HardenedKeyType::MlDsa65, 1, 2),
        "m/9'/1'/5'/0'/5'/1'/2'",
        "d3b67dc878a3fc9e3f88d7ab92ee88e04d5484f295e6c461211bce129a965c93",
        "41d86e1e8e0b0c8f920cbb0dafc78d94a06c5a374ec7434ff8509615514d3b29",
        "64ac73c532f3f4d3a159f8d044b9ef96a303944a8f28d38741156395984212d7",
        "d2f378cec090f9532e7994a2857a26950ec625b828a5df004a0758660f615c9e";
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
        "b39114ef97b3ab52b18463583225a3448813cf9a2210456ee98ac648a392eb63",
        "c8fb05f7dfc57b1ddc8f688ad9221adbfb31538116abe76cc8f777fb2355ae0a",
        "a7076bc64f2cea2f754b1056c610b7825e51f08058d319b374bcc074e0ebc32d",
        "6c179148dfd1e2754260140264c2b2503ba01efdf9d109ab7210f5c285ae4c29";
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
        "004dd29fc29ea2c1e127c7ee95759ffde68437094937b7005f63d619d628c5da",
        "354efa9eac96b3459813e4d0f6a4ae703bb7245e6d0e78fce282d7a198a3d55a",
        "2ce804062e21acb2ebabc2d46c12f1573f0ab8e3936a29bab04ae989b9c1e2bb",
        "ebc075ddbb84549e6401b54d6bc39c2dd0561bf06b3baa4d66aba8440ae83f74";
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
        "3359c041efef0e3689cc4d8296fbc0ee6a812cf25bb9cc2cbb559ad28ef2e33e",
        "3e2ece81b15c38385dc9a55dfde6cc11c6939138b362ef5e0749e26427b93ff1",
        "95786fcab764d20373714b1c516c7f082b257ecbaf40bc0f04c7a90870f1fd26",
        "1eacd1e9074acac3a5ae0a85f34a3acc0beda30a6ca28c9bd415f5f47229dd92";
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
        "99cd172282a718e907af1f66ca238e56fbabb8b432bcd15fa43ab7b86a9739e9",
        "11e462d827f4d0b2f39d941579c4510126126a8bdb675606d4bf3de1eb8d44b4",
        "5bd08801124e983766b4c42fe75672266b5b1ebdb1c46fe798e7ceb64316d97f",
        "80a2dae70342f65f4cb22663168e30cdfe5840231acfb219123062c8bff11442";
        "Platform address SLH-DSA-SHA2-128s key"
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
