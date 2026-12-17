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
pub mod ecdsa;
pub mod eddsa;
pub mod key;
mod macros;
#[cfg(feature = "mldsa")]
pub mod mldsa;
pub mod platform;
pub mod sighash;
#[cfg(feature = "slhdsa")]
pub mod slhdsa;
#[cfg(test)]
mod tests;

/// The longest context string FIPS 204 and FIPS 205 sign under.
#[cfg(any(feature = "mldsa", feature = "slhdsa"))]
const MAX_CONTEXT_LEN: usize = 255;
