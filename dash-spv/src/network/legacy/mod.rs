//! The network before `SpvRouter`: [`PeerNetworkManager`] and what only it uses.

mod bans;
mod discovery;
mod inbox;
mod manager;
mod peer;
mod peer_set;
mod transport;

pub use manager::PeerNetworkManager;
