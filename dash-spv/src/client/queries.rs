//! Query methods for peers, masternodes, and balances.
//!
//! This module contains:
//! - Peer queries (count, info, disconnect)
//! - Masternode queries (engine, list, quorums)
//! - Balance queries
//! - Filter availability checks

use crate::error::{Result, SpvError};
use crate::network::NetworkManager;
use crate::sml_engine::MasternodeListEngine;
use crate::storage::PersistentBlockHeaderStorage;
use crate::validation::{InstantLockVerificationError, VerifiedInstantLock};
use dashcore::sml::llmq_type::LLMQType;
use dashcore::sml::masternode_list::MasternodeList;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::transaction::special_transaction::coinbase::CoinbasePayload;
use dashcore::{InstantLock, QuorumHash};
use key_wallet_manager::WalletInterface;
use std::result;
use std::sync::Arc;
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

    /// Verifies a lock against quorum state, without network or wallet access. Returns `None`
    /// without the lock's quorum. Fails for a refuted or malformed lock; a `cyclehash` block that
    /// starts no DKG cycle is caught only with masternode sync. Call before taking write locks.
    pub async fn verify_instant_lock(
        &self,
        instant_lock: &InstantLock,
    ) -> result::Result<Option<VerifiedInstantLock>, InstantLockVerificationError> {
        let network = self.network().await;
        let Some(engine) = &self.masternode_engine else {
            return VerifiedInstantLock::verify::<PersistentBlockHeaderStorage>(
                instant_lock,
                network,
                None,
            )
            .await;
        };
        let engine = engine.read().await;
        VerifiedInstantLock::verify(instant_lock, network, Some(&*engine)).await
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
    /// Returns `SpvError::QuorumLookupError` if the quorum is not found.
    pub async fn get_quorum_at_height(
        &self,
        height: u32,
        quorum_type: LLMQType,
        quorum_hash: QuorumHash,
    ) -> Result<QualifiedQuorumEntry> {
        let engine = self.masternode_list_engine()?;
        let quorum = engine
            .read()
            .await
            .quorum_entry_at_height(quorum_type, quorum_hash, height)
            .map(|(_, quorum)| quorum.clone());

        quorum.ok_or_else(|| {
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
