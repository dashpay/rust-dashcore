//! Query methods for peers, masternodes, and balances.
//!
//! This module contains:
//! - Peer queries (count, info, disconnect)
//! - Masternode queries (engine, list, quorums)
//! - Balance queries
//! - Filter availability checks

use crate::error::{MasternodeListNotCurrentError, MasternodeListResult, Result, SpvError};
use crate::network::NetworkManager;
use crate::sml_engine::MasternodeListEngine;
use crate::storage::PersistentBlockHeaderStorage;
use crate::sync::SyncProgress;
use dashcore::sml::llmq_entry_verification::LLMQEntryVerificationStatus;
use dashcore::sml::llmq_type::LLMQType;
use dashcore::sml::masternode_list::MasternodeList;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::transaction::special_transaction::coinbase::CoinbasePayload;
use dashcore::{Network, QuorumHash};
use key_wallet_manager::WalletInterface;
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::{watch, RwLock};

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

    /// Checks that the client runs, headers and masternodes are synced, and the list trails the
    /// higher tip by at most two blocks. The header tip may be up to 30 minutes old on mainnet
    /// or 2 hours on testnet, or 2 hours ahead on either. Devnet and regtest have no time limits.
    pub async fn check_masternode_list(&self) -> MasternodeListResult<()> {
        self.masternode_engine.as_ref().ok_or(MasternodeListNotCurrentError::Disabled)?;
        // A stopping client can hold the coordinator for seconds.
        if !self.is_running() {
            return Err(MasternodeListNotCurrentError::NotRunning);
        }
        let network = self.network().await;
        let progress = self.subscribe_progress().await;
        self.check_masternode_list_with(&progress, network)
    }

    /// Returns the newest list if [`Self::check_masternode_list`] passes at the time of the read.
    pub async fn current_masternode_list(&self) -> MasternodeListResult<MasternodeList> {
        let engine =
            self.masternode_engine.as_ref().ok_or(MasternodeListNotCurrentError::Disabled)?;
        if !self.is_running() {
            return Err(MasternodeListNotCurrentError::NotRunning);
        }
        let network = self.network().await;
        let progress = self.subscribe_progress().await;
        let engine = engine.read().await;
        self.check_masternode_list_with(&progress, network)?;
        engine.latest_masternode_list().cloned().ok_or(MasternodeListNotCurrentError::Syncing)
    }

    /// Checks the flag before sampling because a restart replaces progress before setting it,
    /// and again afterward because tasks can still publish after a stop clears it.
    fn check_masternode_list_with(
        &self,
        progress: &watch::Receiver<SyncProgress>,
        network: Network,
    ) -> MasternodeListResult<()> {
        if !self.is_running() {
            return Err(MasternodeListNotCurrentError::NotRunning);
        }
        let checked = progress.borrow().check_masternode_list(network, SystemTime::now());
        if !self.is_running() {
            return Err(MasternodeListNotCurrentError::NotRunning);
        }
        checked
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

    /// Get a quorum entry by type and hash at a specific block height, with its
    /// verification status.
    ///
    /// The newest list at or below `height` holding the quorum answers, else the
    /// next list above `height`. Lists more than a few active windows below
    /// `height` are not read, and an `Invalid` quorum is not returned. The engine keeps lists within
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
    ) -> Result<(QualifiedQuorumEntry, LLMQEntryVerificationStatus)> {
        let engine = self.masternode_list_engine()?;
        let engine = engine.read().await;
        if let Some((_, quorum)) = engine.quorum_entry_at_height(quorum_type, quorum_hash, height) {
            return Ok((quorum.clone(), engine.quorum_status(quorum_type, quorum_hash)));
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
