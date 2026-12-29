//! One connection's identity, and how it is reported and reached.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::network::hub::Conn;
use crate::network::{ConnId, PeerRef, PeerRefInner};

static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(0);

/// Identifies one connection, not one address: a late close event from an old
/// connection must not evict a newer live connection to the same address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PeerId {
    addr: SocketAddr,
    connection: u64,
}

impl PeerId {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[cfg(test)]
    pub fn for_test(addr: SocketAddr, connection: u64) -> Self {
        PeerId {
            addr,
            connection,
        }
    }

    /// A new connection to `addr`, from the counter the legacy network and the router share.
    pub(super) fn next(addr: SocketAddr) -> Self {
        PeerId {
            addr,
            connection: NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Not a real connection: the sentinel `dispatch_local` injects under.
    pub fn synthetic(addr: SocketAddr) -> Self {
        PeerId {
            addr,
            connection: u64::MAX,
        }
    }
}

impl Conn for PeerId {
    fn key(&self) -> ConnId {
        ConnId(self.connection)
    }
}

impl PeerRef {
    /// `dispatch_local`'s pseudo-connection on the router: local, so never reported.
    pub(crate) fn local(id: PeerId) -> Self {
        PeerRef {
            addr: id.addr,
            conn: id.key(),
            protocol_version: 0,
            handle: PeerRefInner::Legacy {
                id,
                manual: false,
                local: true,
            },
        }
    }

    /// A connection the mock network reports messages from, one per port.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn mock(addr: SocketAddr, connection: u64) -> Self {
        let id = PeerId {
            addr,
            connection,
        };
        PeerRef {
            addr,
            conn: id.key(),
            protocol_version: dashcore::network::constants::PROTOCOL_VERSION,
            handle: PeerRefInner::Legacy {
                id,
                manual: false,
                local: false,
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn with_protocol_version(mut self, protocol_version: u32) -> Self {
        self.protocol_version = protocol_version;
        self
    }

    pub(crate) fn id(&self) -> PeerId {
        match self.handle {
            PeerRefInner::Legacy {
                id,
                ..
            } => id,
            PeerRefInner::Router {
                id,
                ..
            } => id,
        }
    }
}

impl std::fmt::Display for PeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.addr)
    }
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
