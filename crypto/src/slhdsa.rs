//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! SLH-DSA-SHA2-128s keys and signatures.

pub use dash_pkc::slhdsa::{
    SlhDsaCtxStr, SlhDsaError as SlhDsaSha2128sError, SlhDsaPkBytes as SlhDsaSha2128sPkBytes,
    SlhDsaSigBytes as SlhDsaSha2128sSigBytes, SlhDsaSkBytes as SlhDsaSha2128sSkBytes,
    SLHDSA_CTX_MAX_LEN, SLHDSA_PK_LEN as SLHDSA_SHA2_128S_PK_LEN,
    SLHDSA_SIG_LEN as SLHDSA_SHA2_128S_SIG_LEN, SLHDSA_SK_LEN as SLHDSA_SHA2_128S_SK_LEN,
};
#[cfg(feature = "slhdsa")]
pub use dash_pkc::slhdsa::{
    SlhDsaPublicKey as SlhDsaSha2128sPublicKey, SlhDsaSecretKey as SlhDsaSha2128sSecretKey,
    SlhDsaSignature as SlhDsaSha2128sSignature,
};
