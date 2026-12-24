//! Error types for the Dash SPV client.

use dashcore::consensus::encode;
use std::io;
use thiserror::Error;

use crate::sync::ManagerIdentifier;

/// Main error type for the Dash SPV client.
#[derive(Debug, Error)]
pub enum SpvError {
    #[error("Channel failure for: {0} - Failure: {1}")]
    ChannelFailure(String, String),

    #[error("Network error: {0}")]
    Network(#[from] NetworkError),

    #[error("Storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("Sync error: {0}")]
    Sync(#[from] SyncError),

    #[error("Masternode list not current: {0}")]
    MasternodeListNotCurrent(#[from] MasternodeListNotCurrentError),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Quorum lookup error: {0}")]
    QuorumLookupError(String),

    /// No masternode lists surround `height` closely enough, so whether a
    /// quorum exists there is unknown. A proof naming it may be honest.
    #[error("Masternode lists do not cover height {0}")]
    QuorumHistoryNotCovered(u32),
}

/// Why the client cannot confirm that its newest masternode list is current.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MasternodeListNotCurrentError {
    /// The client runs without masternode sync.
    #[error("Masternode sync is disabled")]
    Disabled,

    /// The client is stopped, starting or stopping. A list it still holds is no longer updated.
    #[error("The client is not running")]
    NotRunning,

    /// Header or masternode sync has not caught up, as after a start or the loss of all peers.
    #[error("Masternode list sync has not caught up")]
    Syncing,

    /// The newest list is more than two blocks behind the higher reported header tip.
    #[error("Masternode list at height {list_height} is behind the header tip at {header_tip}")]
    BehindTip {
        list_height: u32,
        header_tip: u32,
    },

    /// Every other check passed, but the mainnet or testnet tip is too old or more than
    /// 2 hours ahead of the host clock. Devnet and regtest have no time limits.
    #[error("Header tip time {tip_time} is outside the allowed range")]
    TipStale {
        /// Block time of the header tip, in seconds since the Unix epoch.
        tip_time: u32,
    },
}

/// Logging-related errors.
#[derive(Debug, Error)]
pub enum LoggingError {
    #[error("Failed to create log directory: {0}")]
    DirectoryCreation(#[from] io::Error),

    #[error("Subscriber initialization failed: {0}")]
    SubscriberInit(String),

    #[error("Log rotation failed: {0}")]
    RotationFailed(String),
}

/// Network-related errors.
#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("Connection failed: {0}")]
    ConnectionFailed(String),

    #[error("Protocol error: {0}")]
    ProtocolError(String),

    #[error("Timeout occurred")]
    Timeout,

    #[error("Peer disconnected")]
    PeerDisconnected,

    #[error("Not connected")]
    NotConnected,

    #[error("Message serialization error: {0}")]
    Serialization(#[from] dashcore::consensus::encode::Error),

    #[error("Address parse error: {0}")]
    AddressParse(String),

    #[error("V2 handshake failed: {0}")]
    V2HandshakeFailed(String),
}

/// Storage-related errors.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Corruption detected: {0}")]
    Corruption(String),

    #[error("Write failed: {0}")]
    WriteFailed(String),

    #[error("Read failed: {0}")]
    ReadFailed(String),

    #[error("IO error: {0}")]
    Io(#[from] io::Error),

    #[error("Data directory locked: {0}")]
    DirectoryLocked(String),
}

impl From<encode::Error> for StorageError {
    fn from(e: encode::Error) -> Self {
        StorageError::Corruption(format!("Failed to decode item: {e}"))
    }
}

/// Synchronization-related errors.
#[derive(Debug, Error)]
pub enum SyncError {
    /// Indicates that a sync operation is already in progress
    #[error("{0} already started")]
    SyncInProgress(ManagerIdentifier),

    /// Indicates an invalid state in the sync process (e.g., unexpected phase transitions)
    /// Use this for sync state machine errors, not validation errors
    #[error("Invalid sync state: {0}")]
    InvalidState(String),

    /// Indicates a missing dependency required for sync (e.g., missing previous block)
    #[error("Missing dependency: {0}")]
    MissingDependency(String),

    /// Network-related errors (e.g., connection failures, protocol errors)
    #[error("Network error: {0}")]
    Network(String),

    /// Validation errors for data received during sync (e.g., invalid headers, invalid proofs)
    /// Use this for data validation errors, not state errors
    #[error("Validation error: {0}")]
    Validation(String),

    /// Storage-related errors (e.g., database failures)
    #[error("Storage error: {0}")]
    Storage(#[from] StorageError),

    /// Masternode sync failed (QRInfo or MnListDiff processing error)
    #[error("Masternode sync failed: {0}")]
    MasternodeSyncFailed(String),

    /// Operation requires the client to be fully synced
    #[error("Client is not synced")]
    NotSynced,
}

/// Type alias for Result with SpvError.
pub type Result<T> = std::result::Result<T, SpvError>;

/// Type alias for network operation results.
pub type NetworkResult<T> = std::result::Result<T, NetworkError>;

/// Type alias for storage operation results.
pub type StorageResult<T> = std::result::Result<T, StorageError>;

/// Type alias for sync operation results.
pub type SyncResult<T> = std::result::Result<T, SyncError>;

/// Type alias for masternode list check results.
pub type MasternodeListResult<T> = std::result::Result<T, MasternodeListNotCurrentError>;

/// Type alias for logging operation results.
pub type LoggingResult<T> = std::result::Result<T, LoggingError>;

impl From<NetworkError> for SyncError {
    fn from(err: NetworkError) -> Self {
        SyncError::Network(err.to_string())
    }
}
