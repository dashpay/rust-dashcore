//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! ML-DSA-65 keys and signatures.

pub use dash_pkc::mldsa::{
    MlDsaCtxStr, MlDsaError as MlDsa65Error, MlDsaPkBytes as MlDsa65PkBytes,
    MlDsaSigBytes as MlDsa65SigBytes, MlDsaSkBytes as MlDsa65SkBytes, MLDSA_CTX_MAX_LEN,
    MLDSA_PK_LEN as MLDSA_65_PK_LEN, MLDSA_SIG_LEN as MLDSA_65_SIG_LEN,
    MLDSA_SK_LEN as MLDSA_65_SEED_LEN,
};
#[cfg(feature = "mldsa")]
pub use dash_pkc::mldsa::{
    MlDsaPublicKey as MlDsa65PublicKey, MlDsaSecretKey as MlDsa65SecretKey,
    MlDsaSignature as MlDsa65Signature,
};

#[cfg(all(test, feature = "mldsa"))]
mod tests {
    use hashes::{sha256, sha256d};
    use hex_conservative::DisplayHex;

    use super::*;
    use crate::platform::address::{P2pqkhHash, PLATFORM_KEY_TYPE_ML_DSA_65};

    const MESSAGE: &[u8] = b"message";
    const CONTEXT: &[u8] = b"DASH_PLATFORM_ADDRESS";

    /// The values are the ones OpenSSL 4.1.0 gives for the seed:
    /// `openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:0707..07`, then
    /// `openssl pkeyutl -sign -rawin -pkeyopt deterministic:1` over `message`, with
    /// `-pkeyopt context-string:DASH_PLATFORM_ADDRESS` for the signature under the context.
    #[test]
    fn ml_dsa_65_seed_gives_the_pinned_public_key_and_signatures() {
        let secret_key = MlDsa65SecretKey::from_bytes(&[7; MLDSA_65_SEED_LEN]);
        let public_key = secret_key.public_key().to_bytes();
        let context = MlDsaCtxStr::from_bytes(CONTEXT).expect("a short context");
        let signature = secret_key.sign_message(MESSAGE, context).expect("sign").to_bytes();
        let under_no_context = secret_key
            .sign_message(MESSAGE, MlDsaCtxStr::default())
            .expect("sign under no context")
            .to_bytes();

        assert_eq!(
            sha256::Hash::hash(&public_key).to_string(),
            "d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa"
        );
        assert_eq!(
            sha256::Hash::hash(&signature).to_string(),
            "c4f3a1fa68133cc89d79effa80703bd8ace7fc9cb25c2dccfb0c623b03f4594e"
        );
        assert_eq!(
            sha256d::Hash::hash(&public_key).as_byte_array().to_lower_hex_string(),
            "8e1d00af5f3afd10b9c2d2c2574b9a997f1b8284fc5645a1962a80ce7b36cdb8"
        );
        assert_eq!(
            sha256d::Hash::hash(&under_no_context).as_byte_array().to_lower_hex_string(),
            "0c5d1550c4d72e91f7d23c7b6b2770a8c5796725b83b157b2fd79e58c54d9870"
        );
        assert_eq!(
            P2pqkhHash::from_public_key(PLATFORM_KEY_TYPE_ML_DSA_65, &public_key).to_string(),
            "242a6c460cd1e07c347582b1882defe9dbaed9ab0497e546dd9fd19799f16eb6"
        );
    }
}
