//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! SLH-DSA-SHA2-128s key generation from the 32 byte seeds Dash Platform stores.
//!
//! FIPS 205 generates a key pair from three 16 byte values and names no shorter form.
//! A 32 byte seed is expanded into them with HKDF-SHA256 (RFC 5869): no salt, the seed as
//! input keying material, `SLH-DSA-SHA2-128s` as info, and 48 bytes of output read as
//! `SK.seed || SK.prf || PK.seed`. The key is no stronger than its seed, so the seed must
//! not also be the private key of a classical key.

use hashes::bitcoin_hashes::hkdf::{Hkdf, MaxLengthError};
use hashes::sha256;
use zeroize::Zeroizing;

use crate::slhdsa::{SlhDsaSha2128sSecretKey, SLHDSA_SHA2_128S_SK_LEN};

/// Length of the seed an SLH-DSA-SHA2-128s key pair is generated from.
pub const SLHDSA_SHA2_128S_SEED_LEN: usize = 32;

const KEY_GENERATION_INFO: &[u8] = b"SLH-DSA-SHA2-128s";

/// Generates the key pair of `seed`. Generating it is slow, so keep the key to both read its
/// public key and sign.
pub fn secret_key_from_seed(
    seed: &[u8; SLHDSA_SHA2_128S_SEED_LEN],
) -> Result<SlhDsaSha2128sSecretKey, MaxLengthError> {
    let mut expanded = Zeroizing::new([0; SLHDSA_SHA2_128S_SK_LEN]);
    Hkdf::<sha256::HashEngine>::new(&[], seed)
        .expand(KEY_GENERATION_INFO, expanded.as_mut_slice())?;
    Ok(SlhDsaSha2128sSecretKey::from_bytes(&expanded))
}

#[cfg(test)]
mod tests {
    use hashes::sha256d;
    use hex_conservative::DisplayHex;

    use super::*;
    use crate::slhdsa::SlhDsaCtxStr;

    const MESSAGE: &[u8] = b"message";
    const CONTEXT: &[u8] = b"DASH_PLATFORM_ADDRESS";

    /// The values are the ones OpenSSL 4.1.0 gives for the seed: `openssl kdf -keylen 48
    /// -kdfopt digest:SHA2-256 -kdfopt hexkey:0707..07 -kdfopt info:SLH-DSA-SHA2-128s HKDF`,
    /// `openssl genpkey -algorithm SLH-DSA-SHA2-128s -pkeyopt hexseed:<those 48 bytes>` and
    /// `openssl pkeyutl -sign -rawin -pkeyopt deterministic:1` over `message`, with
    /// `-pkeyopt context-string:DASH_PLATFORM_ADDRESS` for the signature under the context.
    #[test]
    fn seed_gives_the_pinned_public_key_and_signatures() {
        let secret_key =
            secret_key_from_seed(&[7; SLHDSA_SHA2_128S_SEED_LEN]).expect("generate the key");
        let public_key = secret_key.public_key().to_bytes();
        let context = SlhDsaCtxStr::from_bytes(CONTEXT).expect("a short context");
        let signature = secret_key.sign_message(MESSAGE, context).to_bytes();
        let under_no_context = secret_key.sign_message(MESSAGE, SlhDsaCtxStr::default()).to_bytes();

        assert_eq!(
            public_key.to_lower_hex_string(),
            "af1fbe5703daa9cbb33c3a269f19df645c88ea3df50acd75ee36b3b950d7f0e0"
        );
        assert_eq!(
            under_no_context[..16].to_lower_hex_string(),
            "9ce64a3e64cd4f31f5c97e1c6ec907bc"
        );
        assert_eq!(
            sha256d::Hash::hash(&under_no_context).as_byte_array().to_lower_hex_string(),
            "0725b46a18ffd7772a372d8cb1c3ba457213fc47a7db54c08d0df5734520bcf9"
        );
        assert_eq!(
            sha256::Hash::hash(&public_key).to_string(),
            "06848b272512fc883c392dd36533be6a7ee0485a7f1e695eeee0e86cf252e667"
        );
        assert_eq!(
            sha256::Hash::hash(&signature).to_string(),
            "067e591c73756d3a086eee992f2f763c3cd43d88d9fcfaa20156c71965b3a7b4"
        );
    }
}
