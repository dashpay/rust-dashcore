//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Cryptographic primitives shared by rust-dashcore crates

#![doc(html_logo_url = "https://media.dash.org/wp-content/uploads/dash-d-logo.svg")]
#![doc(html_favicon_url = "https://media.dash.org/wp-content/uploads/dash-d-logo.svg")]

extern crate alloc;

pub extern crate base58ck as base58;
pub extern crate dash_pkc;
pub extern crate dashcore_hashes as hashes;
#[cfg(feature = "serde")]
pub extern crate serde;

pub mod bls;
#[cfg(feature = "bls24-509")]
pub use bls24_verify as bls24_509;
pub mod ecdsa;
#[cfg(feature = "ecdsa-p384")]
pub mod ecdsa_p384;
pub mod eddsa;
pub mod key;
#[cfg(feature = "ml-dsa")]
pub mod ml_dsa;
#[cfg(feature = "ml-dsa-ecdsa-p384")]
pub mod ml_dsa_ecdsa_p384;
#[cfg(feature = "ml-kem")]
pub mod ml_kem;
pub mod platform_address;
pub mod sighash;
#[cfg(feature = "slh-dsa")]
pub mod slh_dsa;

/// The longest context string FIPS 204 and FIPS 205 sign under.
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa"))]
const MAX_CONTEXT_LEN: usize = 255;
