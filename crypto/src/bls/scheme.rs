//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! BLS12-381 encoding schemes.

#[cfg(feature = "bls")]
use dash_pkc::__deps::ff::PrimeField;
#[cfg(feature = "bls")]
use dash_pkc::bls12::Fr;

#[cfg(feature = "bls")]
use super::{BlsError, BLS_SK_LEN};

/// Which BLS scheme a 48- or 96-byte blob was written under.
#[cfg(feature = "bls")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BlsScheme {
    /// The pre-V19 legacy scheme.
    Legacy,
    /// The post-V19 basic scheme.
    Modern,
}

/// Reduces 32 big-endian bytes to the scalar they denote.
#[cfg(feature = "bls")]
pub(super) fn reduce(bytes: &[u8; BLS_SK_LEN]) -> Result<[u8; BLS_SK_LEN], BlsError> {
    let reduced = Fr::from_bendian_reduce(bytes).map_err(|_| BlsError::InvalidTweak)?;

    // `to_repr` is little-endian; these bytes are big-endian.
    let mut out = [0u8; BLS_SK_LEN];
    out.copy_from_slice(reduced.to_repr().as_ref());
    out.reverse();

    Ok(out)
}
