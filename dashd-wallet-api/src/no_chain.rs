//! [`NoChain`]: the chain of a wallet that runs without a node.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dash_consensus::primitives::{BlockHash, OutPoint, TxHash};
use dash_consensus::{Block, TxRef};

use crate::chain::*;
use crate::{Amount, Script};

/// A chain with no blocks and no mempool, for the offline tool. It answers as Core's `ChainImpl`
/// does without a mempool, refuses broadcasts and never runs a timer.
// Core: node/interfaces.cpp ChainImpl
#[derive(Clone, Copy, Debug, Default)]
pub struct NoChain;

struct NoHandler;

impl Handler for NoHandler {
    fn disconnect(self: Box<Self>) {}
}

impl WalletChain for NoChain {
    fn tip(&self) -> Option<BlockKey> {
        None
    }
    fn block_hash(&self, _height: i32) -> Option<BlockHash> {
        None
    }
    fn find_block(&self, _hash: &BlockHash) -> Option<BlockMeta> {
        None
    }
    fn read_block(&self, _hash: &BlockHash) -> Result<Option<Arc<Block>>, ChainError> {
        Ok(None)
    }
    fn have_block_on_disk(&self, _height: i32) -> bool {
        false
    }
    fn has_blocks(&self, _hash: &BlockHash, _min_height: i32, _max_height: Option<i32>) -> bool {
        false
    }
    fn have_pruned(&self) -> bool {
        false
    }
    fn tip_locator(&self) -> Vec<BlockHash> {
        Vec::new()
    }
    fn active_chain_locator(&self, _hash: &BlockHash) -> Vec<BlockHash> {
        Vec::new()
    }
    fn find_locator_fork(&self, _locator: &[BlockHash]) -> Option<i32> {
        None
    }
    fn find_first_block_with_time_and_height(
        &self,
        _min_time: i64,
        _min_height: i32,
    ) -> Option<BlockKey> {
        None
    }
    fn find_ancestor_by_height(&self, _hash: &BlockHash, _height: i32) -> Option<BlockKey> {
        None
    }
    fn is_ancestor(&self, _hash: &BlockHash, _ancestor: &BlockHash) -> bool {
        false
    }
    fn find_common_ancestor(&self, _a: &BlockHash, _b: &BlockHash) -> Option<BlockKey> {
        None
    }
    fn guess_verification_progress(&self, _hash: &BlockHash) -> f64 {
        0.0
    }
    fn is_initial_block_download(&self) -> bool {
        true
    }
    fn is_ready_to_broadcast(&self) -> bool {
        false
    }
    fn is_v24_active(&self) -> bool {
        false
    }
    fn has_block_filter_index(&self) -> bool {
        false
    }
    fn block_filter_matches_any(&self, _hash: &BlockHash, _elements: &[Script]) -> Option<bool> {
        None
    }
    fn find_coins(&self, coins: &mut BTreeMap<OutPoint, Option<ChainCoin>>) {
        coins.values_mut().for_each(|coin| *coin = None);
    }
    fn is_in_mempool(&self, _txid: &TxHash) -> bool {
        false
    }
    fn has_descendants_in_mempool(&self, _txid: &TxHash) -> bool {
        false
    }
    fn transaction_ancestry(&self, _txid: &TxHash) -> Ancestry {
        Ancestry::default()
    }
    // Core: policy/policy.h:59, :63
    fn package_limits(&self) -> (u32, u32) {
        (25, 25)
    }
    fn check_chain_limits(&self, _tx: &TxRef) -> Result<(), String> {
        Ok(())
    }
    fn broadcast_transaction(
        &self,
        _tx: &TxRef,
        _max_tx_fee: Amount,
        _relay: bool,
    ) -> Result<(), String> {
        Err("no node to broadcast through".into())
    }
    fn is_non_standard_special_tx(&self, _tx: &TxRef) -> Option<String> {
        None
    }
    fn estimate_smart_fee(&self, _blocks: u32, _conservative: bool) -> FeeEstimate {
        FeeEstimate {
            rate_per_kb: 0,
            returned_target: 0,
            reason: FeeReason::None,
        }
    }
    fn estimate_max_blocks(&self) -> u32 {
        0
    }
    fn mempool_min_fee(&self) -> Amount {
        0
    }
    // Core: policy/policy.h:49
    fn relay_min_fee(&self) -> Amount {
        1000
    }
    // Core: policy/policy.h:35
    fn relay_incremental_fee(&self) -> Amount {
        1000
    }
    // Core: policy/policy.h:47
    fn relay_dust_fee(&self) -> Amount {
        3000
    }
    fn is_instant_send_locked(&self, _txid: &TxHash) -> bool {
        false
    }
    fn has_chain_lock(&self, _height: i32, _hash: &BlockHash) -> bool {
        false
    }
    fn list_mn_collaterals(&self, _outputs: &[(TxRef, u32)]) -> Result<Vec<OutPoint>, ChainError> {
        Ok(Vec::new())
    }
    fn handle_notifications(&self, _sink: Arc<dyn ChainNotifications>) -> Box<dyn Handler> {
        Box::new(NoHandler)
    }
    fn sync_notifications(&self) -> Result<(), ChainError> {
        Ok(())
    }
    fn request_mempool_transactions(&self, _sink: &dyn ChainNotifications) {}
    fn scans_for_wallets(&self) -> bool {
        false
    }
    fn shutdown_requested(&self) -> bool {
        false
    }
    fn init_message(&self, _message: &str) {}
    fn init_warning(&self, _message: &str) {}
    fn set_misc_warning(&self, _warning: &str) {}
    fn init_error(&self, _message: &str) {}
    fn show_progress(&self, _title: &str, _progress: i32, _resume_possible: bool) {}
    fn settings_list(&self, _name: &str) -> Vec<String> {
        Vec::new()
    }
    fn rw_setting(&self, _name: &str) -> Option<String> {
        None
    }
    fn update_rw_setting(&self, _name: &str, _value: Option<String>, _write: bool) -> bool {
        false
    }
    fn run_later(&self, _name: &str, _delay_secs: i64, _f: Box<dyn FnOnce() + Send>) {}
    fn now(&self) -> i64 {
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX)
    }
}
