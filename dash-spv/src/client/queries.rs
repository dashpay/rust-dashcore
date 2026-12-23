//! Query methods for peers, masternodes, and balances.
//!
//! This module contains:
//! - Peer queries (count, info, disconnect)
//! - Masternode queries (engine, list, quorums)
//! - Balance queries
//! - Filter availability checks

use crate::error::{MasternodeListNotCurrentError, Result, SpvError};
use crate::network::NetworkManager;
use crate::sml_engine::MasternodeListEngine;
use crate::storage::PersistentBlockHeaderStorage;
use crate::sync::SyncCoordinator;
use dashcore::sml::llmq_type::LLMQType;
use dashcore::sml::masternode_list::MasternodeList;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::transaction::special_transaction::coinbase::CoinbasePayload;
use dashcore::{Network, QuorumHash};
use key_wallet_manager::WalletInterface;
use std::result;
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::RwLock;

use super::DashSpvClient;
use hex_conservative::DisplayHex;

impl<W: WalletInterface, N: NetworkManager> DashSpvClient<W, N> {
    // ============ Peer Queries ============

    /// Get the number of connected peers.
    pub async fn peer_count(&self) -> usize {
        self.network.connected_count().await as usize
    }

    // ============ Masternode Queries ============

    /// Get a reference to the masternode list engine.
    /// Returns an error if the masternode engine is not initialized.
    pub(crate) fn masternode_list_engine(
        &self,
    ) -> Result<Arc<RwLock<MasternodeListEngine<PersistentBlockHeaderStorage>>>> {
        match self.masternode_engine {
            Some(ref masternode_engine) => Ok(masternode_engine.clone()),
            None => Err(SpvError::Config("Masternode list engine not initialized".to_string())),
        }
    }

    /// The newest masternode list, `None` while masternode sync is off or has
    /// not built a list yet.
    pub async fn latest_masternode_list(&self) -> Option<MasternodeList> {
        let engine = self.masternode_engine.as_ref()?;
        engine.read().await.latest_masternode_list().cloned()
    }

    /// Blocking twin of [`Self::latest_masternode_list`] for threads outside the
    /// async runtime, such as FFI callers.
    ///
    /// # Panics
    ///
    /// Panics when called from an async execution context, like
    /// [`RwLock::blocking_read`].
    pub fn latest_masternode_list_blocking(&self) -> Option<MasternodeList> {
        let engine = self.masternode_engine.as_ref()?;
        engine.blocking_read().latest_masternode_list().cloned()
    }

    /// Checks that the client runs, header and masternode sync have caught up, and the list is
    /// within two blocks of the higher tip. The header manager's tip can be older or newer
    /// than the higher tip while reports disagree.
    ///
    /// The header manager's tip may be at most 30 minutes old on mainnet or 2 hours on testnet.
    /// On both networks it may be at most 2 hours ahead of the host clock. Devnet and regtest
    /// have no time limits.
    pub async fn check_masternode_list(&self) -> result::Result<(), MasternodeListNotCurrentError> {
        self.masternode_engine.as_ref().ok_or(MasternodeListNotCurrentError::Disabled)?;
        // A stopping client can hold the coordinator for seconds.
        if !self.is_running() {
            return Err(MasternodeListNotCurrentError::NotRunning);
        }
        let network = self.network().await;
        let coordinator = self.sync_coordinator.lock().await;
        self.check_masternode_list_with(&coordinator, network)
    }

    /// Returns the newest list if [`Self::check_masternode_list`] passes at the time of the read.
    pub async fn current_masternode_list(
        &self,
    ) -> result::Result<MasternodeList, MasternodeListNotCurrentError> {
        let engine =
            self.masternode_engine.as_ref().ok_or(MasternodeListNotCurrentError::Disabled)?;
        self.check_masternode_list().await?;
        let network = self.network().await;
        // Shutdown holds the coordinator while waiting for tasks that may need the engine.
        let coordinator = self.sync_coordinator.lock().await;
        let engine = engine.read().await;
        // Progress and the running flag can change while we wait. Recheck just before cloning.
        self.check_masternode_list_with(&coordinator, network)?;
        engine.latest_masternode_list().cloned().ok_or(MasternodeListNotCurrentError::Syncing)
    }

    fn check_masternode_list_with(
        &self,
        coordinator: &SyncCoordinator,
        network: Network,
    ) -> result::Result<(), MasternodeListNotCurrentError> {
        let progress = coordinator.progress();
        let now = SystemTime::now();
        // Tasks can still publish progress after stop clears the running flag.
        if !self.is_running() {
            return Err(MasternodeListNotCurrentError::NotRunning);
        }
        progress.check_masternode_list(network, now)
    }

    /// The coinbase payload of the newest block a masternode list diff proved it
    /// in, `None` while masternode sync is off, has validated none yet, or has
    /// rolled it back after following a fork.
    ///
    /// It is not checked against the tip: after a restart it is the one stored
    /// before, until sync proves a newer one. It is current once
    /// `progress().masternodes()` has `state() == SyncState::Synced` and
    /// `current_height() >= block_header_tip_height()`. Even then, on the last
    /// block before a fork activates, its version follows the tip's rules, not
    /// the next block's ones that Core checks mempool transactions against.
    pub async fn latest_coinbase(&self) -> Option<CoinbasePayload> {
        let engine = self.masternode_engine.as_ref()?;
        engine.read().await.latest_coinbase().cloned()
    }

    /// Get a quorum entry by type and hash at a specific block height.
    ///
    /// The newest list at or below `height` holding the quorum answers, else the
    /// next list above `height`. Lists more than a few active windows below
    /// `height` and `Invalid` copies are not read. The engine keeps lists within
    /// its retention window below its newest list, a few days of blocks, and
    /// right after a restart only up to the newest list it stored, until sync
    /// catches up.
    ///
    /// Returns `SpvError::QuorumHistoryNotCovered` if no lists surround
    /// `height` closely enough to rule the quorum out, and
    /// `SpvError::QuorumLookupError` if they do and the quorum is not found.
    pub async fn get_quorum_at_height(
        &self,
        height: u32,
        quorum_type: LLMQType,
        quorum_hash: QuorumHash,
    ) -> Result<QualifiedQuorumEntry> {
        let engine = self.masternode_list_engine()?;
        let engine = engine.read().await;
        if let Some((_, quorum)) = engine.quorum_entry_at_height(quorum_type, quorum_hash, height) {
            return Ok(quorum.clone());
        }
        if !engine.lists_cover_height(quorum_type, height) {
            return Err(SpvError::QuorumHistoryNotCovered(height));
        }

        Err({
            let message = format!(
                "Quorum not found: type {} at height {} with hash {}",
                quorum_type,
                height,
                quorum_hash.as_byte_array().to_lower_hex_string()
            );
            tracing::warn!("{}", message);
            SpvError::QuorumLookupError(message)
        })
    }
}
