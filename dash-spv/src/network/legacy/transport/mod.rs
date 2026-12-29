//! BIP324 V2 encrypted transport for Dash P2P connections.
//!
//! V1 framing is dashcore's `RawNetworkMessageCodec`; the V2 handshake is
//! `bip324::futures::handshake`. This module adds the V2 packet codec.

mod v2;

pub(crate) use v2::{encrypt_message, V2Decoder};
