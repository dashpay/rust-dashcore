//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! BLS12-381 and BLS24-509 keys, signatures and threshold shares.

mod bls12_public;
mod bls12_secret;
mod bls12_signature;
mod bls24_public;
mod bls24_secret;
mod bls24_signature;
mod error;
mod scheme;

#[cfg(feature = "bls")]
pub use bls12_public::BlsPublicKey;
pub use bls12_public::{BlsPkBytes, BLS_PK_LEN};
#[cfg(feature = "bls")]
pub use bls12_secret::BlsSecretKey;
pub use bls12_secret::{BlsSkBytes, BLS_SK_LEN};
#[cfg(feature = "bls")]
pub use bls12_signature::BlsSignature;
pub use bls12_signature::{BlsSigBytes, BLS_SIG_LEN};
pub use bls24_public::{Bls24PkBytes, Bls24PkHash};
#[cfg(feature = "bls")]
pub use bls24_public::{Bls24PkShare, Bls24PublicKey};
pub use bls24_secret::Bls24SkBytes;
#[cfg(feature = "bls")]
pub use bls24_secret::{Bls24SecretKey, Bls24SkShare};
pub use bls24_signature::Bls24SigBytes;
#[cfg(feature = "bls")]
pub use bls24_signature::{Bls24SigShare, Bls24Signature};
pub use dash_pkc::bls::{BlsShareId, BLS_ID_LEN};
pub use dash_pkc::bls24::{BLS24_PK_HASH_LEN, BLS24_PK_LEN, BLS24_SIG_LEN, BLS24_SK_LEN};
#[cfg(feature = "bls")]
pub use error::BlsError;
#[cfg(feature = "bls")]
pub use scheme::BlsScheme;
