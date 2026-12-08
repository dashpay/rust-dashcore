//! BIP324 V2 encrypted transport for Dash P2P connections.
//!
//! V1 framing is dashcore's `RawNetworkMessageCodec`; the V2 handshake is
//! `bip324::futures::handshake`. This module adds the V2 packet codec.

mod v2;

use dashcore::consensus::encode;
use dashcore::network::message::{CommandString, RawNetworkMessage};

pub(crate) use v2::{encrypt_message, V2Decoder};

/// One frame read off a connection, by either transport.
pub(crate) enum Frame {
    /// A message and the bytes its frame took on the wire.
    Message(RawNetworkMessage, u64),
    /// A whole frame that failed to decode. The next frame starts right after it.
    Skipped {
        /// The network magic of its frame.
        magic: u32,
        /// Its command, unless that failed to decode too.
        command: Option<CommandString>,
        error: encode::Error,
    },
}

/// Transport preference for peer connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportPreference {
    /// Use V2 encrypted transport only (fail if peer doesn't support).
    V2Only,
    /// Prefer V2 encrypted transport, fallback to V1 if needed (default).
    #[default]
    V2Preferred,
    /// Use V1 unencrypted transport only (for compatibility testing).
    V1Only,
}
