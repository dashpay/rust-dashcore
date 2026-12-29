//! Transaction-related client APIs (e.g., broadcasting)

use std::time::Duration;

use crate::error::{NetworkError, Result, SpvError};
use crate::network::NetworkManager;
use crate::sync::{BroadcastResult, SyncEvent};
use dashcore::network::message::NetworkMessage;
use key_wallet_manager::WalletInterface;
use tokio::sync::broadcast::error::RecvError;

use super::DashSpvClient;

/// Extra wait beyond the manager's acceptance timeout so the resulting
/// `Uncertain` event has time to propagate through the event bus.
const AWAIT_GRACE: Duration = Duration::from_secs(5);

impl<W: WalletInterface, N: NetworkManager> DashSpvClient<W, N> {
    /// Broadcast a transaction to the network.
    ///
    /// With mempool tracking enabled (the default), the transaction is sent to
    /// a subset of connected peers while being withheld from the rest; an
    /// `inv` announcement from a withheld peer proves the transaction relayed
    /// through the network and fires
    /// [`SyncEvent::TransactionBroadcastResult`]. Use
    /// [`broadcast_transaction_and_wait`](Self::broadcast_transaction_and_wait)
    /// to await that outcome directly.
    ///
    /// With mempool tracking disabled there is no acceptance tracking and the
    /// transaction is simply sent to all connected peers.
    ///
    /// Returns [`SpvError::Network`] wrapping [`NetworkError::ProtocolError`]
    /// (`bad-txns-vout-toolarge` or `bad-txns-txouttotal-toolarge`) before checking
    /// peer connectivity if any output or the sum of outputs exceeds `MAX_MONEY`.
    pub async fn broadcast_transaction(&self, tx: &dashcore::Transaction) -> Result<()> {
        crate::sync::check_output_values(tx)
            .map_err(|reason| SpvError::Network(NetworkError::ProtocolError(reason.to_string())))?;

        if self.network.connected_count().await == 0 {
            return Err(SpvError::Network(NetworkError::NotConnected));
        }

        let untracked = !self.config.read().await.enable_mempool_tracking;
        if untracked {
            // Legacy untracked path: fan out to every peer.
            self.network.broadcast(NetworkMessage::Tx(Box::new(tx.clone()))).await?;
        }

        // Inject locally so the mempool manager picks it up through handle_tx.
        // With tracking enabled the manager performs the actual (targeted)
        // network send when it processes this message.
        if !self.network.dispatch_local(NetworkMessage::Tx(Box::new(tx.clone()))) {
            if untracked {
                tracing::warn!("Local dispatch refused transaction {} after broadcast", tx.txid());
                return Ok(());
            }
            return Err(SpvError::Network(NetworkError::Backpressure));
        }

        Ok(())
    }

    /// Broadcast a transaction and wait for its network-level outcome.
    ///
    /// Resolves with [`BroadcastResult::Accepted`] once enough non-recipient
    /// peers announce the txid back (or it is InstantSend-locked/confirmed),
    /// and [`BroadcastResult::Uncertain`] when no acceptance signal arrives
    /// within the timeout (defaults to the configured acceptance timeout plus
    /// a small grace period). There is no negative signal on the p2p network
    /// — modern Dash Core removed the BIP61 `reject` message — so a refused
    /// transaction surfaces as `Uncertain`.
    ///
    /// The mempool manager's own `Uncertain` event (emitted at the configured
    /// acceptance timeout) does not end the wait early: a late echo can still
    /// upgrade the outcome to `Accepted`, so with a caller timeout longer
    /// than the configured one the wait continues until the deadline.
    ///
    /// Requires mempool tracking to be enabled.
    pub async fn broadcast_transaction_and_wait(
        &self,
        tx: &dashcore::Transaction,
        timeout: Option<Duration>,
    ) -> Result<BroadcastResult> {
        let config_timeout = {
            let config = self.config.read().await;
            if !config.enable_mempool_tracking {
                return Err(SpvError::Config(
                    "broadcast_transaction_and_wait requires mempool tracking".to_string(),
                ));
            }
            config.broadcast_acceptance_timeout
        };
        let wait = timeout.unwrap_or(config_timeout + AWAIT_GRACE);
        let txid = tx.txid();

        // Subscribe before dispatching so the outcome event cannot be missed.
        let mut events = self.subscribe_sync_events().await;
        self.broadcast_transaction(tx).await?;

        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, events.recv()).await {
                // An interim `Uncertain` (the manager's acceptance timeout
                // firing) is not returned early: a late echo can still
                // upgrade the outcome, so keep waiting until the deadline.
                Ok(Ok(SyncEvent::TransactionBroadcastResult {
                    txid: event_txid,
                    result,
                })) if event_txid == txid && !matches!(result, BroadcastResult::Uncertain) => {
                    return Ok(result)
                }
                Ok(Ok(_)) => continue,
                Ok(Err(RecvError::Lagged(skipped))) => {
                    tracing::warn!(
                        "Sync event stream lagged by {} while awaiting broadcast result",
                        skipped
                    );
                    continue;
                }
                // Bus closed or deadline elapsed: no definitive outcome observed.
                Ok(Err(RecvError::Closed)) | Err(_) => return Ok(BroadcastResult::Uncertain),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use dashcore::network::message::NetworkMessage;
    use dashcore::Transaction;
    use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
    use key_wallet_manager::WalletManager;
    use tempfile::TempDir;
    use tokio::sync::RwLock;

    use crate::client::{ClientConfig, DashSpvClient};
    use crate::error::{NetworkError, SpvError};
    use crate::test_utils::MockNetworkManager;

    /// A full local queue fails the broadcast instead of dropping the transaction.
    #[tokio::test]
    async fn broadcast_reports_a_full_local_queue() {
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::regtest()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let client = DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![])
            .await
            .expect("client construction must succeed");
        let tx = Transaction {
            version: 1,
            lock_time: 0,
            input: Vec::new(),
            output: Vec::new(),
            special_transaction_payload: None,
        };
        client.broadcast_transaction(&tx).await.expect("the local queue has room");

        client.network.refuse_local(true);
        let refused = client.broadcast_transaction(&tx).await;
        assert!(matches!(refused, Err(SpvError::Network(NetworkError::Backpressure))));
    }

    /// Untracked, the transaction goes to every peer before the local queue is asked, so a
    /// full local queue no longer fails a broadcast that already happened.
    #[tokio::test]
    async fn untracked_broadcast_succeeds_with_a_full_local_queue() {
        let temp_dir = TempDir::new().unwrap();
        let mut config = ClientConfig::regtest()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        config.enable_mempool_tracking = false;
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let client = DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![])
            .await
            .expect("client construction must succeed");
        let tx = Transaction {
            version: 1,
            lock_time: 0,
            input: Vec::new(),
            output: Vec::new(),
            special_transaction_payload: None,
        };

        client.network.refuse_local(true);
        client.broadcast_transaction(&tx).await.expect("the broadcast happened");
        let sent = client.network.broadcast_messages().await;
        assert!(matches!(&sent[..], [NetworkMessage::Tx(sent)] if **sent == tx));
    }

    async fn assert_broadcast_rejects_oversupply(enable_mempool_tracking: bool) {
        use dashcore::blockdata::constants::MAX_MONEY;
        use dashcore::{ScriptBuf, TxOut};
        use futures::FutureExt as _;

        use crate::network::{MessageType, NetworkManager as _, SubCap};

        let temp_dir = TempDir::new().unwrap();
        let mut config = ClientConfig::regtest()
            .without_filters()
            .without_masternodes()
            .with_storage_path(temp_dir.path());
        config.enable_mempool_tracking = enable_mempool_tracking;
        let wallet = Arc::new(RwLock::new(WalletManager::<ManagedWalletInfo>::new(config.network)));
        let client = DashSpvClient::new(config, MockNetworkManager::new(), wallet, vec![])
            .await
            .expect("client construction must succeed");
        let mut sub =
            client.network.subscribe(&[MessageType::Tx], SubCap::for_kind(MessageType::Tx)).await;

        let make_tx = |values: &[u64]| Transaction {
            version: 2,
            lock_time: 0,
            input: Vec::new(),
            output: values
                .iter()
                .map(|&value| TxOut {
                    value,
                    script_pubkey: ScriptBuf::new(),
                })
                .collect(),
            special_transaction_payload: None,
        };

        for (values, want) in [
            (&[MAX_MONEY + 1][..], "bad-txns-vout-toolarge"),
            (&[MAX_MONEY / 2 + 1, MAX_MONEY / 2 + 1][..], "bad-txns-txouttotal-toolarge"),
        ] {
            let tx = make_tx(values);
            let err = client.broadcast_transaction(&tx).await.unwrap_err();
            assert!(
                matches!(&err, SpvError::Network(NetworkError::ProtocolError(msg)) if msg == want),
                "tracking={enable_mempool_tracking} values={values:?}: {err:?}"
            );
            assert!(client.network.broadcast_messages().await.is_empty());
            assert!(client.network.sent_messages().await.is_empty());
            assert!(sub.recv().now_or_never().is_none(), "dispatched locally");
        }

        // The supply check runs before the peer count check.
        client.network.set_connected(0);
        let err = client.broadcast_transaction(&make_tx(&[MAX_MONEY + 1])).await.unwrap_err();
        assert!(
            matches!(&err, SpvError::Network(NetworkError::ProtocolError(msg)) if msg == "bad-txns-vout-toolarge"),
            "tracking={enable_mempool_tracking} disconnected: {err:?}"
        );
    }

    #[tokio::test]
    async fn broadcast_rejects_oversupply_with_tracking_on() {
        assert_broadcast_rejects_oversupply(true).await;
    }

    #[tokio::test]
    async fn broadcast_rejects_oversupply_with_tracking_off() {
        assert_broadcast_rejects_oversupply(false).await;
    }
}
