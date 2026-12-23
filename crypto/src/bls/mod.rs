//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! BLS12-381 public key and signatures.

mod bls12_public;
mod bls12_secret;
mod bls12_signature;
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
#[cfg(feature = "bls")]
pub use error::BlsError;
#[cfg(feature = "bls")]
pub use scheme::BlsScheme;
