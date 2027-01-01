//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! ML-DSA-44 and ML-DSA-65 (FIPS 204) keys and signatures.
//!
//! A signature is over the message itself, under a context string of at most 255 bytes.
//! Signing is the deterministic variant, so a seed, a message and a context always give
//! the same signature.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, Signature,
    VerifyingKey,
};
use thiserror::Error as ThisError;

use crate::MAX_CONTEXT_LEN;

/// Defines the lengths, the error and the keys of one ML-DSA parameter set.
macro_rules! parameter_set {
    (
        $name:literal,
        $Params:ident,
        $SecretKey:ident,
        $PublicKey:ident,
        $Error:ident,
        $PK_LEN:ident = $pk_len:literal,
        $SIG_LEN:ident = $sig_len:literal,
        $SEED_LEN:ident
    ) => {
        #[doc = concat!("Encoded ", $name, " public key length.")]
        pub const $PK_LEN: usize = $pk_len;

        #[doc = concat!("Encoded ", $name, " signature length.")]
        pub const $SIG_LEN: usize = $sig_len;

        #[doc = concat!("Length of the seed an ", $name, " key pair is expanded from.")]
        pub const $SEED_LEN: usize = 32;

        #[doc = concat!("Errors produced by ", $name, " operations.")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
        pub enum $Error {
            /// The public key does not have the length of an encoded key.
            #[error(
                "invalid {name} public key length {0} (expected {expected})",
                name = $name,
                expected = $PK_LEN
            )]
            InvalidPublicKeyLength(usize),

            /// The signature does not have the length of an encoded signature.
            #[error(
                "invalid {name} signature length {0} (expected {expected})",
                name = $name,
                expected = $SIG_LEN
            )]
            InvalidSignatureLength(usize),

            /// The context string is longer than FIPS 204 allows.
            #[error("invalid {name} context length {0} (at most {MAX_CONTEXT_LEN})", name = $name)]
            InvalidContextLength(usize),

            /// The signature has the right length, but its hints are not canonically encoded or
            /// its response is out of range.
            #[error("malformed {} signature", $name)]
            MalformedSignature,

            /// The signature is not one the key made over the message under the context.
            #[error("{} verification failed", $name)]
            VerificationFailed,

            /// Signing found no signature.
            #[error("{} signing failed", $name)]
            SigningFailed,
        }

        impl $Error {
            fn check_context(context: &[u8]) -> Result<(), Self> {
                if context.len() > MAX_CONTEXT_LEN {
                    return Err(Self::InvalidContextLength(context.len()));
                }
                Ok(())
            }
        }

        #[doc = concat!(
            "An ", $name, " secret key. Its key material is zeroized when it is dropped."
        )]
        // Boxed so that a move copies a pointer, not the expanded key of tens of KiB.
        pub struct $SecretKey(Box<ExpandedSigningKey<$Params>>);

        impl $SecretKey {
            /// Expands `seed` into its key pair, as `ML-DSA.KeyGen_internal` does.
            pub fn from_seed(seed: &[u8; $SEED_LEN]) -> Self {
                Self(Box::new(ExpandedSigningKey::from_seed(seed.into())))
            }

            /// Returns the public key of this key pair.
            pub fn public_key(&self) -> $PublicKey {
                $PublicKey(self.0.verifying_key())
            }

            /// Signs `message` under `context`, which may be empty.
            pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<[u8; $SIG_LEN], $Error> {
                $Error::check_context(context)?;
                self.0
                    .sign_deterministic(message, context)
                    .map(|signature| signature.encode().into())
                    .map_err(|_| $Error::SigningFailed)
            }
        }

        #[doc = concat!("An ", $name, " public key.")]
        #[derive(Clone, Debug, PartialEq)]
        pub struct $PublicKey(VerifyingKey<$Params>);

        impl $PublicKey {
            #[doc = concat!(
                "Decodes a public key. Every string of [`", stringify!($PK_LEN), "`] bytes is one."
            )]
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, $Error> {
                let encoded = EncodedVerifyingKey::<$Params>::try_from(bytes)
                    .map_err(|_| $Error::InvalidPublicKeyLength(bytes.len()))?;
                Ok(Self(VerifyingKey::decode(&encoded)))
            }

            /// Returns the encoded public key.
            pub fn to_bytes(&self) -> [u8; $PK_LEN] {
                self.0.encode().into()
            }

            /// Verifies that `signature` is over `message` under `context`.
            pub fn verify(
                &self,
                message: &[u8],
                context: &[u8],
                signature: &[u8],
            ) -> Result<(), $Error> {
                $Error::check_context(context)?;
                let encoded = EncodedSignature::<$Params>::try_from(signature)
                    .map_err(|_| $Error::InvalidSignatureLength(signature.len()))?;
                let signature = Signature::<$Params>::decode(&encoded)
                    .ok_or($Error::MalformedSignature)?;
                if self.0.verify_with_context(message, context, &signature) {
                    Ok(())
                } else {
                    Err($Error::VerificationFailed)
                }
            }
        }
    };
}

parameter_set!(
    "ML-DSA-44",
    MlDsa44,
    MlDsa44SecretKey,
    MlDsa44PublicKey,
    MlDsa44Error,
    ML_DSA_44_PK_LEN = 1312,
    ML_DSA_44_SIG_LEN = 2420,
    ML_DSA_44_SEED_LEN
);

parameter_set!(
    "ML-DSA-65",
    MlDsa65,
    MlDsa65SecretKey,
    MlDsa65PublicKey,
    MlDsa65Error,
    ML_DSA_65_PK_LEN = 1952,
    ML_DSA_65_SIG_LEN = 3309,
    ML_DSA_65_SEED_LEN
);

#[cfg(test)]
mod tests {
    use hashes::{sha256, sha256d};
    use hex_conservative::DisplayHex;

    use super::*;
    use crate::platform_address::{P2pqkhHash, PLATFORM_KEY_TYPE_ML_DSA_65};

    const MESSAGE: &[u8] = b"message";
    const CONTEXT: &[u8] = b"DASH_PLATFORM_ADDRESS";

    /// The values are the ones OpenSSL 4.1.0 gives for the seed:
    /// `openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:0707..07`, then
    /// `openssl pkeyutl -sign -rawin -pkeyopt deterministic:1` over `message`, with
    /// `-pkeyopt context-string:DASH_PLATFORM_ADDRESS` for the signature under the context.
    #[test]
    fn ml_dsa_65_seed_gives_the_pinned_public_key_and_signatures() {
        let secret_key = MlDsa65SecretKey::from_seed(&[7; ML_DSA_65_SEED_LEN]);
        let public_key = secret_key.public_key().to_bytes();
        let signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
        let under_no_context = secret_key.sign(MESSAGE, &[]).expect("sign under no context");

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

    /// The values are the ones OpenSSL 4.1.0 gives, as for ML-DSA-65, with
    /// `-algorithm ML-DSA-44`.
    #[test]
    fn ml_dsa_44_seed_gives_the_pinned_public_key_and_signatures() {
        let secret_key = MlDsa44SecretKey::from_seed(&[7; ML_DSA_44_SEED_LEN]);
        let public_key = secret_key.public_key().to_bytes();
        let signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
        let under_no_context = secret_key.sign(MESSAGE, &[]).expect("sign under no context");

        assert_eq!(
            sha256::Hash::hash(&public_key).to_string(),
            "86c769d3b468de487eb9a09f242f7fa0b997a07ef4ded49627e7bf9539f28b62"
        );
        assert_eq!(
            sha256::Hash::hash(&signature).to_string(),
            "d631fb2385a4a560ab188aa0774d12dc966b4a5926dcda75ec1d3384a4d2e656"
        );
        assert_eq!(
            sha256::Hash::hash(&under_no_context).to_string(),
            "a2b4a95b05c95221e8981b66d801e65967bc991efeec06268a81e92d644bbd27"
        );
    }

    /// Runs the tests that hold for every parameter set against one of them.
    macro_rules! parameter_set_tests {
        (
            $module:ident,
            $SecretKey:ident,
            $PublicKey:ident,
            $Error:ident,
            $PK_LEN:ident,
            $SIG_LEN:ident,
            $SEED_LEN:ident
        ) => {
            mod $module {
                use super::*;

                fn key_pair() -> ($SecretKey, $PublicKey) {
                    let secret_key = $SecretKey::from_seed(&[7; $SEED_LEN]);
                    let public_key = secret_key.public_key();
                    (secret_key, public_key)
                }

                #[test]
                fn decoded_key_verifies_a_signature_only_under_its_context() {
                    let (secret_key, encoded_key) = key_pair();
                    let encoded_key = encoded_key.to_bytes();
                    let public_key = $PublicKey::from_bytes(&encoded_key).expect("decode the key");
                    let signature =
                        secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
                    let under_no_context =
                        secret_key.sign(MESSAGE, &[]).expect("sign under no context");

                    assert_eq!(public_key.to_bytes(), encoded_key);
                    assert_eq!(
                        secret_key.sign(MESSAGE, CONTEXT),
                        Ok(signature),
                        "signing is deterministic"
                    );
                    assert_eq!(public_key.verify(MESSAGE, CONTEXT, &signature), Ok(()));
                    assert_eq!(public_key.verify(MESSAGE, &[], &under_no_context), Ok(()));
                    for (context, signature) in [
                        (&b""[..], &signature),
                        (b"another context", &signature),
                        (CONTEXT, &under_no_context),
                    ] {
                        assert_eq!(
                            public_key.verify(MESSAGE, context, signature),
                            Err($Error::VerificationFailed)
                        );
                    }
                }

                #[test]
                fn tampered_message_signature_or_key_does_not_verify() {
                    let (secret_key, public_key) = key_pair();
                    let signature =
                        secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");

                    assert_eq!(
                        public_key.verify(b"another message", CONTEXT, &signature),
                        Err($Error::VerificationFailed)
                    );

                    let mut tampered_signature = signature;
                    tampered_signature[0] ^= 1;
                    assert_eq!(
                        public_key.verify(MESSAGE, CONTEXT, &tampered_signature),
                        Err($Error::VerificationFailed)
                    );

                    let mut tampered_key = public_key.to_bytes();
                    tampered_key[0] ^= 1;
                    let tampered_key =
                        $PublicKey::from_bytes(&tampered_key).expect("decode the key");
                    assert_eq!(
                        tampered_key.verify(MESSAGE, CONTEXT, &signature),
                        Err($Error::VerificationFailed)
                    );

                    let other_key = $SecretKey::from_seed(&[8; $SEED_LEN]).public_key();
                    assert_eq!(
                        other_key.verify(MESSAGE, CONTEXT, &signature),
                        Err($Error::VerificationFailed)
                    );
                }

                /// Only one encoding of each set of hints is accepted, so a signature cannot be
                /// rewritten into a second form that verifies.
                #[test]
                fn signature_with_a_non_canonical_hint_is_malformed() {
                    let (secret_key, public_key) = key_pair();
                    let mut signature =
                        secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
                    signature[$SIG_LEN - 1] = 0xff;

                    assert_eq!(
                        public_key.verify(MESSAGE, CONTEXT, &signature),
                        Err($Error::MalformedSignature)
                    );
                }

                #[test]
                fn wrong_lengths_are_errors() {
                    let (secret_key, public_key) = key_pair();
                    let signature =
                        secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
                    let encoded_key = public_key.to_bytes();

                    let bytes = [&encoded_key[..], &[0]].concat();
                    for len in [0, 32, $PK_LEN - 1, $PK_LEN + 1] {
                        assert_eq!(
                            $PublicKey::from_bytes(&bytes[..len]),
                            Err($Error::InvalidPublicKeyLength(len))
                        );
                    }
                    let bytes = [&signature[..], &[0]].concat();
                    for len in [0, $SIG_LEN - 1, $SIG_LEN + 1] {
                        assert_eq!(
                            public_key.verify(MESSAGE, CONTEXT, &bytes[..len]),
                            Err($Error::InvalidSignatureLength(len))
                        );
                    }
                    assert_eq!(
                        secret_key.sign(MESSAGE, &[0; 256]),
                        Err($Error::InvalidContextLength(256))
                    );
                    assert_eq!(
                        public_key.verify(MESSAGE, &[0; 256], &signature),
                        Err($Error::InvalidContextLength(256))
                    );
                    assert!(secret_key.sign(MESSAGE, &[0; 255]).is_ok());
                }
            }
        };
    }

    parameter_set_tests!(
        ml_dsa_44,
        MlDsa44SecretKey,
        MlDsa44PublicKey,
        MlDsa44Error,
        ML_DSA_44_PK_LEN,
        ML_DSA_44_SIG_LEN,
        ML_DSA_44_SEED_LEN
    );

    parameter_set_tests!(
        ml_dsa_65,
        MlDsa65SecretKey,
        MlDsa65PublicKey,
        MlDsa65Error,
        ML_DSA_65_PK_LEN,
        ML_DSA_65_SIG_LEN,
        ML_DSA_65_SEED_LEN
    );
}
