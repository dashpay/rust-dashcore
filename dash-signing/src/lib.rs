//! Dash Core's descriptors, signing and partially signed transactions, over scripts and keys
//! alone: what the node's RPC commands and the wallets share.
//!
//! - [`bech32`], [`key_io`]: `bech32.cpp` and `key_io.cpp`: addresses, WIF secrets and BIP32
//!   extended keys, and their derivation.
//! - [`descriptor`]: `script/descriptor.cpp`: the parser, `Expand` and `InferDescriptor`.
//! - [`sign`]: `script/sign.cpp`: signature data, providers and creators.
//! - [`psbt`]: `psbt.cpp` and `node/psbt.cpp`: the BIP 174 codec, its roles and analysis.
//! - [`message`]: `util/message.cpp`: signed messages.
//! - [`secret`]: the memory the host gives key data.

#![forbid(unsafe_code)]

pub mod bech32;
pub mod descriptor;
pub mod key_io;
pub mod message;
pub mod psbt;
pub mod script;
pub mod secret;
pub mod sign;

#[cfg(test)]
mod testutil;
