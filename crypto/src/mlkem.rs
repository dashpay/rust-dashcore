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

#[cfg(any(feature = "mlkem-ecdh-p384", all(test, feature = "mlkem")))]
pub(crate) mod fixed_randomness {
    //! Deterministic ML-KEM-768 encapsulation over `dash-pkc`.

    use core::convert::Infallible;

    use dash_pkc::__deps::rand_core::{TryCryptoRng, TryRng};

    /// Length of the randomness one ML-KEM-768 encapsulation consumes.
    pub(crate) const MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN: usize = 32;

    /// Feeds the caller's randomness to `dash-pkc`, which takes it only from a random source.
    /// `ML-KEM.Encaps` draws all of it in one fill.
    pub(crate) struct FixedRandomness<'a>(
        pub(crate) &'a [u8; MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN],
    );

    impl TryRng for FixedRandomness<'_> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut bytes = [0; 4];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u32::from_le_bytes(bytes))
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut bytes = [0; 8];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u64::from_le_bytes(bytes))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            for (byte, random) in dst.iter_mut().zip(self.0.iter().cycle()) {
                *byte = *random;
            }
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRandomness<'_> {}
}

#[cfg(all(test, feature = "mlkem"))]
mod tests {
    use hashes::sha256d;
    use hex_conservative::DisplayHex;

    use super::fixed_randomness::FixedRandomness;
    use super::*;

    /// The values are the ones OpenSSL 4.1.0 gives: `openssl genpkey -algorithm ML-KEM-768
    /// -pkeyopt hexseed:0707..07` for the key, and `openssl pkeyutl -decap` with that key for
    /// the secret of the ciphertext.
    #[test]
    fn seed_and_randomness_give_the_pinned_key_ciphertext_and_secret() {
        let decap_key = MlKem768DecapKey::from_bytes(&[7; MLKEM_768_DK_LEN]);
        let encap_key = decap_key.encap_key();
        let (sent, capsule) = encap_key.encapsulate(&mut FixedRandomness(&[9; 32]));

        assert_eq!(
            sha256d::Hash::hash(&encap_key.to_bytes()).as_byte_array().to_lower_hex_string(),
            "5aac0d8129f37f7df44da4c7ac5843c15cc470d42606eb09301efe04f185e014"
        );
        assert_eq!(
            sha256d::Hash::hash(capsule.as_bytes()).as_byte_array().to_lower_hex_string(),
            "ede6217f11ddf2e32b190dcdadecfe0d2d7a8be9919ee136451d0b1a044dac0f"
        );
        assert_eq!(
            sent.as_bytes().to_lower_hex_string(),
            "afcf18dfd6b710a09b5cf591d0eb8229d83aa10904934a3ca60a52da5ff36b96"
        );
        assert_eq!(decap_key.decapsulate(&capsule).as_bytes(), sent.as_bytes());
    }
}
