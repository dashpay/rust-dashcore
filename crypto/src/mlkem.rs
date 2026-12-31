//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! ML-KEM-768 key encapsulation.

pub use dash_pkc::mlkem::{
    MlKemCapsule as MlKem768Capsule, MlKemDkBytes as MlKem768DkBytes,
    MlKemEkBytes as MlKem768EkBytes, MlKemError as MlKem768Error, MlKemShared as MlKem768Shared,
    MLKEM_CAPSULE_LEN as MLKEM_768_CAPSULE_LEN, MLKEM_DK_LEN as MLKEM_768_DK_LEN,
    MLKEM_EK_LEN as MLKEM_768_EK_LEN, MLKEM_SHARED_LEN as MLKEM_768_SHARED_LEN,
};
#[cfg(feature = "mlkem")]
pub use dash_pkc::mlkem::{MlKemDecapKey as MlKem768DecapKey, MlKemEncapKey as MlKem768EncapKey};

#[cfg(all(test, feature = "mlkem"))]
mod tests {
    use dash_pkc::rng::RngPattern;
    use hashes::sha256d;
    use hex_conservative::{hex, DisplayHex};

    use super::*;

    /// The values are the ones OpenSSL 4.1.0 gives: `openssl genpkey -algorithm ML-KEM-768
    /// -pkeyopt hexseed:0707..07` for the key, and `openssl pkeyutl -encap -pkeyopt
    /// hexikme:0001..1f` for the ciphertext and the secret.
    #[test]
    fn seed_and_randomness_give_the_pinned_key_ciphertext_and_secret() {
        let decap_key = MlKem768DecapKey::from_bytes(&[7; MLKEM_768_DK_LEN]);
        let encap_key = decap_key.encap_key();
        let randomness = hex!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let (sent, capsule) = encap_key.encapsulate(&mut RngPattern::new(&randomness)).unwrap();

        assert_eq!(
            sha256d::Hash::hash(&encap_key.to_bytes()).as_byte_array().to_lower_hex_string(),
            "5aac0d8129f37f7df44da4c7ac5843c15cc470d42606eb09301efe04f185e014"
        );
        assert_eq!(
            sha256d::Hash::hash(capsule.as_bytes()).as_byte_array().to_lower_hex_string(),
            "498e39d78dd48474d4e30b642fea3fc235e53adca021b262abc3347f8fc5c61b"
        );
        assert_eq!(
            sent.as_bytes().to_lower_hex_string(),
            "75a179b7f03990ddbff0814aeab983a597db538edd9f89c1e8970821041229b3"
        );
        assert_eq!(decap_key.decapsulate(&capsule).as_bytes(), sent.as_bytes());
    }
}
