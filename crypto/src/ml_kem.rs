//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! ML-KEM-768 and ML-KEM-1024 (FIPS 203) key encapsulation.
//!
//! Anyone with an [`MlKemEncapsulationKey`] can make a 32 byte shared secret and a ciphertext,
//! and the holder of the [`MlKemDecapsulationKey`] gets the same secret from the ciphertext.
//! Nothing is signed, so an ML-KEM key cannot authenticate anyone.
//!
//! The decapsulation key is stored as the 64 byte seed `d || z` that `ML-KEM.KeyGen_internal`
//! expands into the key pair, the form FIPS 203 recommends.
//!
//! The shared secret is bound to the encapsulation key and to nothing else. A protocol must
//! bind the parties and the purpose itself, for example in the key derivation that follows.

#[cfg(feature = "rand")]
use bitcoin_crypto::key::rand;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024, MlKem768, Seed, SharedKey};
use thiserror::Error as ThisError;
use zeroize::{Zeroize, Zeroizing};

/// Encoded ML-KEM-768 encapsulation key length.
pub const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1184;

/// Encoded ML-KEM-1024 encapsulation key length.
pub const ML_KEM_1024_ENCAPSULATION_KEY_LEN: usize = 1568;

/// ML-KEM-768 ciphertext length.
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

/// ML-KEM-1024 ciphertext length.
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;

/// Length of the shared secret, for both parameter sets.
pub const ML_KEM_SHARED_SECRET_LEN: usize = 32;

/// Length of the seed a key pair is expanded from, for both parameter sets.
pub const ML_KEM_SEED_LEN: usize = 64;

/// Length of the randomness one encapsulation consumes.
pub const ML_KEM_ENCAPSULATION_RANDOMNESS_LEN: usize = 32;

/// An ML-KEM parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlKemParameterSet {
    /// ML-KEM-768, security category 3.
    MlKem768,
    /// ML-KEM-1024, security category 5.
    MlKem1024,
}

impl MlKemParameterSet {
    /// Returns the length of an encoded encapsulation key of the parameter set.
    pub const fn encapsulation_key_len(&self) -> usize {
        match self {
            MlKemParameterSet::MlKem768 => ML_KEM_768_ENCAPSULATION_KEY_LEN,
            MlKemParameterSet::MlKem1024 => ML_KEM_1024_ENCAPSULATION_KEY_LEN,
        }
    }

    /// Returns the length of a ciphertext of the parameter set.
    pub const fn ciphertext_len(&self) -> usize {
        match self {
            MlKemParameterSet::MlKem768 => ML_KEM_768_CIPHERTEXT_LEN,
            MlKemParameterSet::MlKem1024 => ML_KEM_1024_CIPHERTEXT_LEN,
        }
    }
}

/// Errors produced by ML-KEM operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum MlKemError {
    /// The encapsulation key does not have the length of its parameter set. This is the type
    /// check of FIPS 203 section 7.2.
    #[error("invalid ML-KEM encapsulation key length {got} (expected {expected})")]
    InvalidEncapsulationKeyLength {
        /// Length of an encoded encapsulation key of the parameter set.
        expected: usize,
        /// Length of the bytes given.
        got: usize,
    },

    /// The encapsulation key holds a coefficient that is not below the modulus. This is the
    /// modulus check of FIPS 203 section 7.2.
    #[error("ML-KEM encapsulation key holds a coefficient that is not below the modulus")]
    InvalidEncapsulationKey,

    /// The ciphertext does not have the length of a ciphertext of the parameter set.
    #[error("invalid ML-KEM ciphertext length {got} (expected {expected})")]
    InvalidCiphertextLength {
        /// Length of a ciphertext of the parameter set.
        expected: usize,
        /// Length of the bytes given.
        got: usize,
    },
}

/// Runs `$body` with `$key` bound to the `ml-kem` key in `$value`, whatever its parameter set.
macro_rules! with_key {
    ($value:expr, $Of:ident, $key:ident => $body:expr) => {
        match $value {
            $Of::MlKem768($key) => $body,
            $Of::MlKem1024($key) => $body,
        }
    };
}

enum DecapsulationKeyOf {
    MlKem768(Box<DecapsulationKey<MlKem768>>),
    MlKem1024(Box<DecapsulationKey<MlKem1024>>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EncapsulationKeyOf {
    MlKem768(Box<EncapsulationKey<MlKem768>>),
    MlKem1024(Box<EncapsulationKey<MlKem1024>>),
}

/// An ML-KEM decapsulation key. Its key material is zeroized when it is dropped.
pub struct MlKemDecapsulationKey(DecapsulationKeyOf);

impl MlKemDecapsulationKey {
    /// Expands `seed` into its key pair, as `ML-KEM.KeyGen_internal` does.
    pub fn from_seed(parameter_set: MlKemParameterSet, seed: &[u8; ML_KEM_SEED_LEN]) -> Self {
        let mut owned = Seed::from(*seed);
        let key = match parameter_set {
            MlKemParameterSet::MlKem768 => {
                DecapsulationKeyOf::MlKem768(Box::new(DecapsulationKey::from_seed(owned)))
            }
            MlKemParameterSet::MlKem1024 => {
                DecapsulationKeyOf::MlKem1024(Box::new(DecapsulationKey::from_seed(owned)))
            }
        };
        owned.as_mut_slice().zeroize();
        Self(key)
    }

    /// Returns the parameter set of the key.
    pub fn parameter_set(&self) -> MlKemParameterSet {
        match self.0 {
            DecapsulationKeyOf::MlKem768(_) => MlKemParameterSet::MlKem768,
            DecapsulationKeyOf::MlKem1024(_) => MlKemParameterSet::MlKem1024,
        }
    }

    /// Returns the encapsulation key of this key pair.
    pub fn encapsulation_key(&self) -> MlKemEncapsulationKey {
        MlKemEncapsulationKey(match &self.0 {
            DecapsulationKeyOf::MlKem768(key) => {
                EncapsulationKeyOf::MlKem768(Box::new(key.encapsulation_key().clone()))
            }
            DecapsulationKeyOf::MlKem1024(key) => {
                EncapsulationKeyOf::MlKem1024(Box::new(key.encapsulation_key().clone()))
            }
        })
    }

    /// Returns the shared secret `ciphertext` carries, as `ML-KEM.Decaps` does.
    ///
    /// Only the length is checked. A ciphertext made for another key, or altered, gives a
    /// secret that matches nobody else's (implicit rejection), with no error to tell it apart.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>, MlKemError> {
        let invalid_length = MlKemError::InvalidCiphertextLength {
            expected: self.parameter_set().ciphertext_len(),
            got: ciphertext.len(),
        };
        with_key!(&self.0, DecapsulationKeyOf, key => {
            let ciphertext = ciphertext.try_into().map_err(|_| invalid_length)?;
            Ok(protect(key.decapsulate(ciphertext)))
        })
    }
}

/// An ML-KEM encapsulation key that passed the checks of FIPS 203 section 7.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKemEncapsulationKey(EncapsulationKeyOf);

impl MlKemEncapsulationKey {
    /// Decodes an encapsulation key of `parameter_set`. FIPS 203 section 7.2 requires both
    /// checks before encapsulating: the length, and that decoding and encoding again gives the
    /// same bytes. A key that passes is not thereby one whose seed anyone holds.
    pub fn from_bytes(parameter_set: MlKemParameterSet, bytes: &[u8]) -> Result<Self, MlKemError> {
        let invalid_length = MlKemError::InvalidEncapsulationKeyLength {
            expected: parameter_set.encapsulation_key_len(),
            got: bytes.len(),
        };
        let invalid_key = |_| MlKemError::InvalidEncapsulationKey;
        let key = match parameter_set {
            MlKemParameterSet::MlKem768 => EncapsulationKeyOf::MlKem768(Box::new(
                EncapsulationKey::new(bytes.try_into().map_err(|_| invalid_length)?)
                    .map_err(invalid_key)?,
            )),
            MlKemParameterSet::MlKem1024 => EncapsulationKeyOf::MlKem1024(Box::new(
                EncapsulationKey::new(bytes.try_into().map_err(|_| invalid_length)?)
                    .map_err(invalid_key)?,
            )),
        };
        Ok(Self(key))
    }

    /// Returns the parameter set of the key.
    pub fn parameter_set(&self) -> MlKemParameterSet {
        match self.0 {
            EncapsulationKeyOf::MlKem768(_) => MlKemParameterSet::MlKem768,
            EncapsulationKeyOf::MlKem1024(_) => MlKemParameterSet::MlKem1024,
        }
    }

    /// Returns the encoded key.
    pub fn to_bytes(&self) -> Vec<u8> {
        with_key!(&self.0, EncapsulationKeyOf, key => key.to_bytes().to_vec())
    }

    /// Returns a ciphertext for the holder of the key and the shared secret it carries, with
    /// randomness drawn from `rng`, as `ML-KEM.Encaps` does.
    #[cfg(feature = "rand")]
    pub fn encapsulate<R: rand::Rng + rand::CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> (Vec<u8>, Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>) {
        let mut randomness = Zeroizing::new([0; ML_KEM_ENCAPSULATION_RANDOMNESS_LEN]);
        rng.fill_bytes(randomness.as_mut_slice());
        self.encapsulate_deterministic(&randomness)
    }

    /// Returns a ciphertext for the holder of the key and the shared secret it carries, made
    /// from `randomness`, as `ML-KEM.Encaps_internal` does.
    ///
    /// `randomness` decides the secret, so it must be 32 fresh bytes from a cryptographic
    /// random source, used once and never revealed. This is for callers whose random source is
    /// not a Rust one, and for test vectors.
    pub fn encapsulate_deterministic(
        &self,
        randomness: &[u8; ML_KEM_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> (Vec<u8>, Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>) {
        with_key!(&self.0, EncapsulationKeyOf, key => {
            let (ciphertext, shared_secret) = key.encapsulate_deterministic(randomness.into());
            (ciphertext.to_vec(), protect(shared_secret))
        })
    }
}

/// Moves `shared_secret` into a buffer that is zeroized on drop, and wipes the original.
fn protect(mut shared_secret: SharedKey) -> Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]> {
    let mut protected = Zeroizing::new([0; ML_KEM_SHARED_SECRET_LEN]);
    protected.copy_from_slice(&shared_secret);
    shared_secret.as_mut_slice().zeroize();
    protected
}

/// Checks `encapsulation_key`, as [`MlKemEncapsulationKey::from_bytes`] does.
pub fn validate_encapsulation_key(
    parameter_set: MlKemParameterSet,
    encapsulation_key: &[u8],
) -> Result<(), MlKemError> {
    MlKemEncapsulationKey::from_bytes(parameter_set, encapsulation_key).map(|_| ())
}

/// Returns the encoded encapsulation key of the key pair `seed` expands into.
pub fn encapsulation_key_from_seed(
    parameter_set: MlKemParameterSet,
    seed: &[u8; ML_KEM_SEED_LEN],
) -> Vec<u8> {
    MlKemDecapsulationKey::from_seed(parameter_set, seed).encapsulation_key().to_bytes()
}

/// Checks `encapsulation_key` and encapsulates to it, as
/// [`MlKemEncapsulationKey::encapsulate`] does.
#[cfg(feature = "rand")]
pub fn encapsulate<R: rand::Rng + rand::CryptoRng + ?Sized>(
    parameter_set: MlKemParameterSet,
    encapsulation_key: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>), MlKemError> {
    Ok(MlKemEncapsulationKey::from_bytes(parameter_set, encapsulation_key)?.encapsulate(rng))
}

/// Checks `encapsulation_key` and encapsulates to it, as
/// [`MlKemEncapsulationKey::encapsulate_deterministic`] does.
pub fn encapsulate_deterministic(
    parameter_set: MlKemParameterSet,
    encapsulation_key: &[u8],
    randomness: &[u8; ML_KEM_ENCAPSULATION_RANDOMNESS_LEN],
) -> Result<(Vec<u8>, Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>), MlKemError> {
    Ok(MlKemEncapsulationKey::from_bytes(parameter_set, encapsulation_key)?
        .encapsulate_deterministic(randomness))
}

/// Returns the shared secret `ciphertext` carries for the key pair `seed` expands into, as
/// [`MlKemDecapsulationKey::decapsulate`] does.
pub fn decapsulate(
    parameter_set: MlKemParameterSet,
    ciphertext: &[u8],
    seed: &[u8; ML_KEM_SEED_LEN],
) -> Result<Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>, MlKemError> {
    MlKemDecapsulationKey::from_seed(parameter_set, seed).decapsulate(ciphertext)
}

#[cfg(test)]
mod tests {
    use hashes::sha256d;
    use hex_conservative::DisplayHex;

    use super::*;

    const SEED: [u8; ML_KEM_SEED_LEN] = [7; ML_KEM_SEED_LEN];
    const RANDOMNESS: [u8; ML_KEM_ENCAPSULATION_RANDOMNESS_LEN] =
        [9; ML_KEM_ENCAPSULATION_RANDOMNESS_LEN];
    const PARAMETER_SETS: [MlKemParameterSet; 2] =
        [MlKemParameterSet::MlKem768, MlKemParameterSet::MlKem1024];

    /// The modulus `q`. A coefficient is 12 bits and must be below it.
    const MODULUS: u16 = 3329;

    /// Writes `coefficient` as the first 12 bit coefficient of an encoded encapsulation key.
    fn set_first_coefficient(encapsulation_key: &mut [u8], coefficient: u16) {
        encapsulation_key[0] = (coefficient & 0xff) as u8;
        encapsulation_key[1] = (encapsulation_key[1] & 0xf0) | (coefficient >> 8) as u8;
    }

    fn double_sha256_hex(bytes: &[u8]) -> String {
        sha256d::Hash::hash(bytes).as_byte_array().to_lower_hex_string()
    }

    /// The values are the ones OpenSSL 4.1.0 gives: `openssl genpkey -algorithm ML-KEM-768
    /// -pkeyopt hexseed:0707..07` (and `ML-KEM-1024`) for the key, and `openssl pkeyutl -decap`
    /// with that key for the secret of the ciphertext.
    #[test]
    fn seed_and_randomness_give_the_pinned_key_ciphertext_and_secret() {
        for (parameter_set, encapsulation_key_hash, ciphertext_hash, shared_secret) in [
            (
                MlKemParameterSet::MlKem768,
                "5aac0d8129f37f7df44da4c7ac5843c15cc470d42606eb09301efe04f185e014",
                "ede6217f11ddf2e32b190dcdadecfe0d2d7a8be9919ee136451d0b1a044dac0f",
                "afcf18dfd6b710a09b5cf591d0eb8229d83aa10904934a3ca60a52da5ff36b96",
            ),
            (
                MlKemParameterSet::MlKem1024,
                "714483a30bb864cb6877e26cec0b190958884589691e30f0ee6a58f91c637956",
                "c747fcb26581df10a5ea0784f1e862e180aecb75c95851f18bc0a8140d99ccba",
                "a6b0741c68de147722d30abc60415c846f7130a51611c0de65cfe019cd9913f4",
            ),
        ] {
            let encapsulation_key = encapsulation_key_from_seed(parameter_set, &SEED);
            let (ciphertext, sent) =
                encapsulate_deterministic(parameter_set, &encapsulation_key, &RANDOMNESS)
                    .expect("encapsulate");

            assert_eq!(
                double_sha256_hex(&encapsulation_key),
                encapsulation_key_hash,
                "{parameter_set:?}"
            );
            assert_eq!(double_sha256_hex(&ciphertext), ciphertext_hash, "{parameter_set:?}");
            assert_eq!(sent.to_lower_hex_string(), shared_secret, "{parameter_set:?}");
            assert_eq!(decapsulate(parameter_set, &ciphertext, &SEED), Ok(sent));
        }
    }

    /// The key types give what the free functions give, and a decoded key encodes to the
    /// same bytes.
    #[test]
    fn key_types_match_the_free_functions() {
        for parameter_set in PARAMETER_SETS {
            let decapsulation_key = MlKemDecapsulationKey::from_seed(parameter_set, &SEED);
            let encapsulation_key = decapsulation_key.encapsulation_key();
            let encoded = encapsulation_key.to_bytes();
            assert_eq!(decapsulation_key.parameter_set(), parameter_set);
            assert_eq!(encapsulation_key.parameter_set(), parameter_set);
            assert_eq!(encoded, encapsulation_key_from_seed(parameter_set, &SEED));
            assert_eq!(
                MlKemEncapsulationKey::from_bytes(parameter_set, &encoded),
                Ok(encapsulation_key.clone())
            );

            let (ciphertext, sent) = encapsulation_key.encapsulate_deterministic(&RANDOMNESS);
            assert_eq!(
                encapsulate_deterministic(parameter_set, &encoded, &RANDOMNESS),
                Ok((ciphertext.clone(), sent.clone()))
            );
            assert_eq!(decapsulation_key.decapsulate(&ciphertext), Ok(sent.clone()));
            assert_eq!(decapsulate(parameter_set, &ciphertext, &SEED), Ok(sent));
        }
    }

    #[test]
    fn seed_gives_a_key_of_the_encoded_length_that_passes_the_check() {
        assert_eq!(MlKemParameterSet::MlKem768.encapsulation_key_len(), 1184);
        assert_eq!(MlKemParameterSet::MlKem1024.encapsulation_key_len(), 1568);
        assert_eq!(MlKemParameterSet::MlKem768.ciphertext_len(), 1088);
        assert_eq!(MlKemParameterSet::MlKem1024.ciphertext_len(), 1568);
        for parameter_set in PARAMETER_SETS {
            let encapsulation_key = encapsulation_key_from_seed(parameter_set, &SEED);
            assert_eq!(encapsulation_key.len(), parameter_set.encapsulation_key_len());
            assert_eq!(validate_encapsulation_key(parameter_set, &encapsulation_key), Ok(()));
        }
    }

    #[cfg(feature = "rand")]
    #[test]
    fn encapsulation_draws_new_randomness_that_the_seed_holder_decapsulates() {
        let mut rng = rand::rng();
        for parameter_set in PARAMETER_SETS {
            let encapsulation_key = encapsulation_key_from_seed(parameter_set, &SEED);
            let (ciphertext, sent) =
                encapsulate(parameter_set, &encapsulation_key, &mut rng).expect("encapsulate");
            let (other_ciphertext, other_sent) =
                encapsulate(parameter_set, &encapsulation_key, &mut rng).expect("encapsulate");

            assert_eq!(ciphertext.len(), parameter_set.ciphertext_len());
            assert_eq!(decapsulate(parameter_set, &ciphertext, &SEED), Ok(sent.clone()));
            assert_ne!(ciphertext, other_ciphertext);
            assert_ne!(sent, other_sent);
        }
    }

    /// A ciphertext for another key, or an altered one, gives a secret that is not the
    /// sender's, and no error to tell the two cases apart by.
    #[test]
    fn ciphertext_not_made_for_the_key_gives_another_secret() {
        for parameter_set in PARAMETER_SETS {
            let encapsulation_key = encapsulation_key_from_seed(parameter_set, &SEED);
            let (ciphertext, sent) =
                encapsulate_deterministic(parameter_set, &encapsulation_key, &RANDOMNESS)
                    .expect("encapsulate");

            let with_another_seed = decapsulate(parameter_set, &ciphertext, &[8; ML_KEM_SEED_LEN])
                .expect("decapsulate");
            assert_ne!(with_another_seed, sent);

            let mut altered = ciphertext;
            altered[100] ^= 1;
            let of_altered = decapsulate(parameter_set, &altered, &SEED).expect("decapsulate");
            assert_ne!(of_altered, sent);
        }
    }

    #[test]
    fn wrong_lengths_are_errors() {
        for parameter_set in PARAMETER_SETS {
            let encapsulation_key = encapsulation_key_from_seed(parameter_set, &SEED);
            let expected = parameter_set.encapsulation_key_len();
            for got in [0, 20, 33, expected - 1, expected + 1] {
                let bytes = vec![0; got];
                let error = MlKemError::InvalidEncapsulationKeyLength {
                    expected,
                    got,
                };
                assert_eq!(validate_encapsulation_key(parameter_set, &bytes), Err(error));
                assert_eq!(
                    encapsulate_deterministic(parameter_set, &bytes, &RANDOMNESS),
                    Err(error)
                );
            }

            let (ciphertext, _) =
                encapsulate_deterministic(parameter_set, &encapsulation_key, &RANDOMNESS)
                    .expect("encapsulate");
            let expected = parameter_set.ciphertext_len();
            for got in [0, expected - 1, expected + 1] {
                let mut bytes = ciphertext.clone();
                bytes.resize(got, 0);
                assert_eq!(
                    decapsulate(parameter_set, &bytes, &SEED),
                    Err(MlKemError::InvalidCiphertextLength {
                        expected,
                        got
                    })
                );
            }
        }

        let key_768 = encapsulation_key_from_seed(MlKemParameterSet::MlKem768, &SEED);
        let key_1024 = encapsulation_key_from_seed(MlKemParameterSet::MlKem1024, &SEED);
        assert_eq!(
            validate_encapsulation_key(MlKemParameterSet::MlKem1024, &key_768),
            Err(MlKemError::InvalidEncapsulationKeyLength {
                expected: 1568,
                got: 1184
            })
        );
        assert_eq!(
            validate_encapsulation_key(MlKemParameterSet::MlKem768, &key_1024),
            Err(MlKemError::InvalidEncapsulationKeyLength {
                expected: 1184,
                got: 1568
            })
        );
    }

    /// Each coefficient of a key must be below `q` = 3329, so 3328 is the largest a key may
    /// hold and 3329 the smallest it may not. A larger one would decode to the same polynomial
    /// as a valid key, so the same key would have a second encoding.
    #[test]
    fn key_with_a_coefficient_not_below_the_modulus_is_refused() {
        for parameter_set in PARAMETER_SETS {
            let mut encapsulation_key = encapsulation_key_from_seed(parameter_set, &SEED);

            set_first_coefficient(&mut encapsulation_key, MODULUS - 1);
            assert_eq!(
                validate_encapsulation_key(parameter_set, &encapsulation_key),
                Ok(()),
                "{parameter_set:?}: the largest coefficient"
            );

            for coefficient in [MODULUS, MODULUS + 1, 0xfff] {
                set_first_coefficient(&mut encapsulation_key, coefficient);
                assert_eq!(
                    validate_encapsulation_key(parameter_set, &encapsulation_key),
                    Err(MlKemError::InvalidEncapsulationKey),
                    "{parameter_set:?}: coefficient {coefficient}"
                );
                assert_eq!(
                    encapsulate_deterministic(parameter_set, &encapsulation_key, &RANDOMNESS),
                    Err(MlKemError::InvalidEncapsulationKey),
                    "{parameter_set:?}: coefficient {coefficient}"
                );
            }

            // The coefficients end 32 bytes before the end of the key. The 32 bytes after them
            // are the seed of the matrix, which may be any bytes.
            let mut encapsulation_key = encapsulation_key_from_seed(parameter_set, &SEED);
            let end_of_coefficients = encapsulation_key.len() - 32;
            encapsulation_key[end_of_coefficients - 1] = 0xff;
            assert_eq!(
                validate_encapsulation_key(parameter_set, &encapsulation_key),
                Err(MlKemError::InvalidEncapsulationKey),
                "{parameter_set:?}: the last coefficient"
            );
            let mut encapsulation_key = encapsulation_key_from_seed(parameter_set, &SEED);
            encapsulation_key[end_of_coefficients..].fill(0xff);
            assert_eq!(
                validate_encapsulation_key(parameter_set, &encapsulation_key),
                Ok(()),
                "{parameter_set:?}: the seed of the matrix"
            );

            assert_eq!(
                validate_encapsulation_key(
                    parameter_set,
                    &vec![0xff; parameter_set.encapsulation_key_len()]
                ),
                Err(MlKemError::InvalidEncapsulationKey)
            );
        }
    }
}
