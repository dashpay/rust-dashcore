//! The InstantSend signer's question about an asset unlock: may it be locked now? The answer
//! needs the mempool and V together, so it is one turn of V.

use std::sync::Arc;

use dash_consensus::Tx;
use dashd_chainstate::chain::reply::reply;
use dashd_chainstate::chain::{AdmissionFault, ChainCommand, ChainHandle};
use dashd_mempool::accept::unlock_lock::{check_can_lock_asset_unlock, unlock_index};
use dashd_mempool::api::MempoolHandle;

pub use dashd_mempool::accept::unlock_lock::UnlockLock;

/// Why an asset unlock's check has no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnlockFault {
    /// V has stopped or is stopping.
    Stopped,
    /// Core's exception, which nothing on the signer's threads catches.
    Uncaught(String),
}

/// `CheckCanLockAssetUnlock`, less its log line.
pub trait IsUnlockCheck: Send + Sync {
    /// Whether `tx`, a platform transfer, may be locked. It may wait for V, so it is never called
    /// on a thread with the no-wait mark, nor under a lock V takes.
    ///
    /// # Errors
    ///
    /// See [`UnlockFault`].
    // Core: v24.0.7 src/instantsend/signing.cpp:212-263
    fn check(&self, tx: &Tx) -> Result<UnlockLock, UnlockFault>;
}

/// [`IsUnlockCheck`] over the node's V and mempool. Without a mempool no asset unlock is in one.
pub struct ChainUnlockCheck {
    pub chain: ChainHandle,
    pub pool: Option<Arc<dyn MempoolHandle>>,
}

impl IsUnlockCheck for ChainUnlockCheck {
    fn check(&self, tx: &Tx) -> Result<UnlockLock, UnlockFault> {
        if let Err(refused) = unlock_index(tx) {
            return Ok(refused);
        }
        let Some(pool) = self.pool.clone() else {
            return Ok(UnlockLock::Refused("not in mempool".to_owned()));
        };
        let tx = Tx::new(tx.raw().clone());
        let (send, answer) = reply();
        let sent = self.chain.send(ChainCommand::MempoolRead(Box::new(move |turn| {
            send.send(match check_can_lock_asset_unlock(&*pool, turn, &tx) {
                Ok(checked) => Ok(checked),
                Err(AdmissionFault::Unavailable(e) | AdmissionFault::DbError(e)) => {
                    Err(UnlockFault::Uncaught(e))
                }
                Err(AdmissionFault::Fatal(fatal)) => return Err(fatal),
            });
            Ok(())
        })));
        if sent.is_err() {
            return Err(UnlockFault::Stopped);
        }
        answer.recv().unwrap_or(Err(UnlockFault::Stopped))
    }
}
