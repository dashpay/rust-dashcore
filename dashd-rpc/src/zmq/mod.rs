//! The wire protocol of Dash Core's ZMQ notifications (`src/zmq/`), spoken without libzmq: a
//! ZMTP 3.x PUB socket with the NULL security mechanism that libzmq SUB and XSUB peers connect
//! to (RFC 23/ZMTP, RFC 37/ZMTP 3.1, RFC 29/PUBSUB).
//!
//! - [`codec`]: the greeting, frames, commands and Core's three-frame notification.
//! - [`peer`]: one subscriber's protocol state machine, free of IO.
//! - [`socket`]: the PUB sockets: binding, accepting peers and fanning messages out.
//! - [`notify`]: Core's notifiers, the validation listener and the publisher's ordered queue.
//! - [`rpc`]: the `getzmqnotifications` command.
//!
//! A peer this codec cannot serve is closed, never guessed at: a ZMTP 1.0 or 2.0 peer, a
//! mechanism other than NULL, a malformed greeting, frame or command, an oversized frame, too
//! many subscriptions, or a socket type a PUB does not talk to.

pub mod codec;
pub mod notify;
pub mod peer;
pub mod rpc;
pub mod socket;

pub use codec::encode_notification;
pub use notify::{BlockBytes, BlockIndex, ClsigBytes, Kind, NotificationInterface, Notifier, Sink};
pub use peer::{Peer, State};
pub use rpc::register_zmq_commands;
pub use socket::{Drops, PubContext, PubSocket, Publish};

/// Why a peer was closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// The greeting's signature is not `0xFF`, 8 bytes, `0x7F`; a ZMTP 1.0 peer's byte 9 has
    /// bit 0 clear.
    Signature,
    /// A major version below 3 (ZMTP 2.0 sends 1).
    Version(u8),
    /// A security mechanism other than NULL.
    Mechanism,
    /// The greeting's as-server or filler field is malformed.
    Greeting,
    /// Reserved flag bits set, or MORE on a command.
    Flags,
    /// A frame body over [`codec::MAX_FRAME`].
    FrameTooLarge,
    /// A malformed command or READY metadata.
    Command,
    /// A command other than READY during the handshake, or a message before it.
    Unexpected,
    /// The peer's `Socket-Type` is not SUB or XSUB (RFC 23 §"Socket Type Property").
    SocketType,
    /// The peer sent ERROR.
    PeerError,
    /// More than [`peer::MAX_SUBSCRIPTIONS`].
    Subscriptions,
    /// More than [`peer::MAX_OUTPUT`] protocol bytes waiting to be sent.
    OutputFull,
}

#[cfg(test)]
mod tests;
