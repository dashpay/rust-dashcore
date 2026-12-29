//! `InstantSendSigner::CheckCanLockAssetUnlock` over the mempool and V: whether the InstantSend
//! signer may lock an asset unlock.

use dash_consensus::Tx;
use dashd_chainstate::chain::AdmissionFault;

use super::AcceptChain;
use super::special::{asset_unlock_payload, check_special_tx_at_tip};
use crate::api::MempoolHandle;

/// `CheckCanLockAssetUnlock`'s answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnlockLock {
    Lockable,
    /// Not lockable, with the reason Core logs.
    Refused(String),
    /// `GetCreditPool` threw this: not lockable, and Core logs it.
    NoCreditPool(String),
}

impl UnlockLock {
    fn refused(reason: &str) -> UnlockLock {
        UnlockLock::Refused(reason.to_owned())
    }
}

/// `CheckCanLockAssetUnlock`'s checks of the transaction alone, which need no lock: `Err` with
/// the reason, else the withdrawal index. A version 1 instance changes its txid when Platform
/// signs it again, so a lock on it would not outlive that.
// Core: v24.0.7 src/instantsend/signing.cpp:221-225
pub fn unlock_index(tx: &Tx) -> Result<u64, UnlockLock> {
    if !tx.is_asset_unlock_with_stable_txid() {
        return Err(UnlockLock::refused("version 1"));
    }
    asset_unlock_payload(tx)
        .map(|payload| payload.index())
        .ok_or_else(|| UnlockLock::refused("bad payload"))
}

/// `CheckCanLockAssetUnlock`: a version 2 asset unlock may be locked when it is the only one of
/// its withdrawal index in the mempool, may be mined in the next block, and fits the credit
/// pool's limit together with every other pending withdrawal.
///
/// Core holds `cs_main` and the mempool's lock throughout. This runs in a turn of V and takes its
/// mempool facts in one read before the signature check, so the pool is not locked during it.
///
/// # Errors
///
/// What Core leaves uncaught: a fault in the tip's rules or in `CheckSpecialTx`.
// Core: v24.0.7 src/instantsend/signing.cpp:212-263
pub fn check_can_lock_asset_unlock(
    pool: &dyn MempoolHandle,
    chain: &mut dyn AcceptChain,
    tx: &Tx,
) -> Result<UnlockLock, AdmissionFault> {
    let index = match unlock_index(tx) {
        Ok(index) => index,
        Err(refused) => return Ok(refused),
    };
    let (present, instances, pending) = pool.read(|r| {
        (
            r.exists(&tx.txid()),
            r.asset_unlock_txids_by_index(index).len(),
            r.pending_asset_unlock_amount(),
        )
    });
    if !present {
        return Ok(UnlockLock::refused("not in mempool"));
    }
    if instances != 1 {
        return Ok(UnlockLock::refused(
            "another instance of this withdrawal index is in the mempool",
        ));
    }
    let rules = chain.special_tx_rules()?;
    if let Err(reject) = check_special_tx_at_tip(chain, tx, rules)? {
        return Ok(UnlockLock::Refused(reject.to_string()));
    }
    let limit = match chain.credit_pool().map(|pool| &**pool) {
        Some(Ok(pool)) => pool.current_limit,
        Some(Err(e)) => return Ok(UnlockLock::NoCreditPool(e.to_string())),
        None => 0,
    };
    if pending > limit {
        return Ok(UnlockLock::Refused(format!(
            "pending withdrawals {pending} exceed the credit pool limit {limit}"
        )));
    }
    Ok(UnlockLock::Lockable)
}
