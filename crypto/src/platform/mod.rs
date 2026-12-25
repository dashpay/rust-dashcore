//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Cryptography for Dash Platform that `dash-pkc` does not provide.

pub mod address;
#[cfg(feature = "ecdsa-p384")]
pub mod ecdsa_p384;
#[cfg(feature = "mldsa")]
pub mod mldsa_44;
#[cfg(feature = "mldsa-ecdsa-p384")]
pub mod mldsa_ecdsa_p384;
#[cfg(feature = "mlkem")]
pub mod mlkem_1024;
#[cfg(feature = "mlkem-ecdh-p384")]
pub mod mlkem_ecdh_p384;
#[cfg(any(feature = "ecdsa-p384", feature = "mlkem-ecdh-p384"))]
mod p384_encoding;
#[cfg(feature = "slhdsa")]
pub mod slhdsa;
