//! The metadata and Platform quorum services for Core v24.0.2's platform-ban processor.

use std::sync::Arc;

use dash_evo::types::ProTxHash;
use dash_p2p::policy::Throw;
use dash_p2p_core::PlatformBan;
use dash_params::LlmqType;
use dashd_masternode::meta::MasternodeMetaMan;
use dashd_p2p::processing::peer::assert_no_header_cell;
use dashd_p2p::processing::seams::{PlatformBans, PlatformQuorumRead, PlatformQuorums};
use dashd_quorums::traits::PlatformQuorums as QuorumLookup;

pub(super) struct NodePlatformBans(pub Arc<MasternodeMetaMan>);

impl PlatformBans for NodePlatformBans {
    fn already_have(&self, hash: &[u8; 32]) -> bool {
        self.0.already_have_platform_ban(hash)
    }

    fn set(&self, hash: [u8; 32], ban: PlatformBan) -> bool {
        let protx = ProTxHash::from(*ban.pro_tx_hash().as_bytes());
        self.0.set_platform_ban(hash, &protx, ban.requested_height(), ban)
    }

    fn get(&self, hash: &[u8; 32]) -> Option<PlatformBan> {
        self.0.platform_ban(hash)
    }
}

/// The blocking route-B read runs on a worker so msghand can drain V's signal queue.
/// Core: v24.0.2 net_processing.cpp:3896-3903, :5958-5959.
pub(crate) struct NodePlatformQuorums {
    pub lookup: Arc<dyn QuorumLookup + Send + Sync>,
    pub runtime: tokio::runtime::Handle,
}

impl PlatformQuorums for NodePlatformQuorums {
    fn quorum_pubkey(&self, llmq_type: LlmqType, hash: [u8; 32]) -> PlatformQuorumRead {
        assert_no_header_cell();
        let lookup = Arc::clone(&self.lookup);
        let read = self.runtime.spawn_blocking(move || {
            lookup
                .quorum(llmq_type, &hash.into())
                .map(|q| q.map(|q| q.commitment.bls().quorum_public_key.value().clone()))
        });
        Box::pin(async move {
            match read.await {
                Ok(answer) => answer.map_err(|e| Throw::dbwrapper_error(e.to_string())),
                Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
                Err(e) => Err(Throw::dbwrapper_error(e.to_string())),
            }
        })
    }
}

#[cfg(test)]
mod tests;
