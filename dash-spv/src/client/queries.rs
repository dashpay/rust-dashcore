//! Query methods for peers, masternodes, and balances.
//!
//! This module contains:
//! - Peer queries (count, info, disconnect)
//! - Masternode queries (list, coinbase, quorums)
//! - Balance queries
//! - Filter availability checks

use crate::error::{MasternodeListNotCurrentError, MasternodeListResult, Result, SpvError};
use crate::network::NetworkManager;
use crate::sync::SyncProgress;
use dashcore::sml::llmq_type::LLMQType;
use dashcore::sml::masternode_list::MasternodeList;
use dashcore::sml::quorum_entry::qualified_quorum_entry::QualifiedQuorumEntry;
use dashcore::transaction::special_transaction::coinbase::CoinbasePayload;
use dashcore::{Network, QuorumHash};
use key_wallet_manager::WalletInterface;
use std::time::SystemTime;
use tokio::sync::watch;

use super::DashSpvClient;

impl<W: WalletInterface, N: NetworkManager> DashSpvClient<W, N> {
    // ============ Peer Queries ============

    /// Get the number of connected peers.
    pub async fn peer_count(&self) -> usize {
        self.network.connected_count().await as usize
    }

    // ============ Masternode Queries ============

    /// The masternode owner's status, once a running client's masternode sync has linked its
    /// owner; `None` while not running, with masternodes off, or before the link.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) async fn masternode_status(
        &self,
    ) -> Option<watch::Receiver<super::mn_status::MnStatus>> {
        let sync_loop = self.sync_loop.lock().await;
        let owner = sync_loop.as_ref()?.chain.mn_route()?.owner()?;
        Some(owner.handle.status.clone())
    }

    /// The newest masternode list on the active chain, from the masternode owner's status: its
    /// entries, its quorums and the roots of the coinbase dash-mnlist proved for it.
    ///
    /// Each quorum's status is `Verified` when dash-mnlist verified it,
    /// `Skipped(NotMarkedForVerification)` for a type it does not verify, and `Unknown`
    /// otherwise; only a `Verified` entry is fit to serve a key. No quorum carries a
    /// `verifying_chain_lock_signature`. The roots are `None` when the list has no coinbase, and
    /// `llmq_merkle_root` also below CbTx version 2.
    ///
    /// `None` with masternodes off or before the masternode sync linked its owner and built a
    /// list. After the client stopped, it is the last list the owner published.
    pub async fn latest_masternode_list(&self) -> Option<MasternodeList> {
        self.latest_masternode_list_blocking()
    }

    /// Twin of [`Self::latest_masternode_list`] for threads outside the async runtime, such as
    /// FFI callers. It reads the owner's status without waiting, so it needs no runtime and may
    /// also be called from an async context.
    pub fn latest_masternode_list_blocking(&self) -> Option<MasternodeList> {
        self.masternodes.as_ref()?.masternode_list()
    }

    /// Checks that the client runs, headers and masternodes are synced, and the list trails the
    /// higher tip by at most two blocks. The header tip may be up to 30 minutes old on mainnet
    /// or 2 hours on testnet, or 2 hours ahead on either. Devnet and regtest have no time limits.
    pub async fn check_masternode_list(&self) -> MasternodeListResult<()> {
        self.masternodes.as_ref().ok_or(MasternodeListNotCurrentError::Disabled)?;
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
        let masternodes =
            self.masternodes.as_ref().ok_or(MasternodeListNotCurrentError::Disabled)?;
        if !self.is_running() {
            return Err(MasternodeListNotCurrentError::NotRunning);
        }
        let network = self.network().await;
        let progress = self.subscribe_progress().await;
        self.check_masternode_list_with(&progress, network)?;
        let list = masternodes.masternode_list().ok_or(MasternodeListNotCurrentError::Syncing)?;
        self.check_masternode_list_with(&progress, network)?;
        Ok(list)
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

    /// The CbTx payload of the coinbase dash-mnlist proved for the list
    /// [`Self::latest_masternode_list`] returns.
    ///
    /// It follows that list: it moves with the active chain, goes down after a reorg to a lower
    /// tip, and is `None` when the list has no coinbase (an empty or genesis-based list), when
    /// dashcore can't read its coinbase as a CbTx, with masternodes off, or before the masternode
    /// sync linked its owner and built a list. After
    /// the client stopped, it is the last list's. On the last block before a fork activates, its
    /// version follows the tip's rules, not the next block's ones that Core checks mempool
    /// transactions against.
    pub async fn latest_coinbase(&self) -> Option<CoinbasePayload> {
        self.masternodes.as_ref()?.coinbase()
    }

    /// Platform's lookup: the quorum of `quorum_type` and `quorum_hash` active at core height
    /// `height`, as dash-mnlist's masternode owner verified it.
    ///
    /// The quorum found is the one active at `height` on the active chain with dash-mnlist's
    /// Platform window W_P: mined at or before `height` and not replaced at or before
    /// `height - W_P`. A quorum is returned only when its commitment is verified on a list whose
    /// coinbase proof the engine checked. Its key is the commitment's as received, its status
    /// `Verified`, and its `verifying_chain_lock_signature` is `None`. The lookup waits up to
    /// `quorum_lookup_timeout`; the owner's requests go on after it, and a later query reads
    /// their answer.
    ///
    /// A failed lookup is one of two errors, which also differ in their text:
    /// - `SpvError::QuorumLookupError`, `"not found: …"`, when no such commitment is active at
    ///   `height`;
    /// - `SpvError::QuorumUnavailable`, `"unavailable: …"`, when that is not decided: the timeout ran out, the masternode sync has
    ///   not linked its owner yet, or the client stopped; or the engine answered unavailable at
    ///   once, because `height` is above the header tip, a commitment active at `height` is
    ///   unavailable or not verified by its type, an end of the window lies below the anchor or
    ///   A_q, or the fetch for it failed or left it undecided; or dashcore refused the found
    ///   commitment, with the bridge's reason after the query.
    ///
    /// `SpvError::Config` with masternodes off.
    pub async fn get_quorum_at_height(
        &self,
        height: u32,
        quorum_type: LLMQType,
        quorum_hash: QuorumHash,
    ) -> Result<QualifiedQuorumEntry> {
        let Some(masternodes) = &self.masternodes else {
            return Err(SpvError::Config("Masternode list engine not initialized".to_string()));
        };
        let deadline = self.config.read().await.quorum_lookup_timeout;
        masternodes
            .quorum_at_height(height, quorum_type, &quorum_hash, deadline)
            .await
            .inspect_err(|e| tracing::warn!("{e}"))
    }
}

#[cfg(test)]
mod tests {
    /// The switch's check: no product code in this file names the old engine, and this test
    /// module is the file's last item, so no product code follows it.
    #[test]
    fn no_product_reader_of_the_old_engine_remains_in_the_queries() {
        let source = include_str!("queries.rs");
        let marker = "#[cfg(test)]\nmod tests {\n";
        assert_eq!(source.matches(marker).count(), 1);
        let (product, tests) = source.split_once(marker).expect("this module");
        assert!(product.contains("self.masternodes"));
        for old in ["masternode_engine", "masternode_list_engine"] {
            assert!(!product.contains(old), "{old}");
        }
        let (_, after) = tests.split_once("\n}\n").expect("the module's end");
        assert!(after.trim().is_empty(), "an item after the test module");
    }
}
