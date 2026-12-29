use dash_consensus::TxRef;
use dash_dml::MnList;

use super::super::PoolState;
use crate::fee::EstimatorTx;
use crate::types::MemPoolRemovalReason;

impl PoolState {
    /// `removeForBlock`: the fee estimator's `processBlock` at `height` over the mined
    /// transactions in the pool, then each mined transaction in block order, then the rolling
    /// fee's block.
    // Core: txmempool.cpp:1321-1350 at v24.0.2
    pub fn remove_for_block(&mut self, mined: &[TxRef], height: u32, tip_list: &MnList) {
        if let Some(estimator) = &self.fee_estimator {
            let entries: Vec<EstimatorTx> = mined
                .iter()
                .filter_map(|tx| self.entries.get(&tx.txid()))
                .map(Into::into)
                .collect();
            estimator.process_block(height, &entries);
        }
        for tx in mined {
            let id = tx.txid();
            if self.entries.contains_key(&id) {
                let roots = std::collections::BTreeSet::from([id]);
                self.remove_staged(&roots, true, MemPoolRemovalReason::Block);
            }
            self.remove_conflicts(tx);
            self.remove_pro_tx_conflicts(tx, tip_list);
            self.remove_asset_unlock_conflicts(tx);
            self.clear_prioritisation(&id);
        }
        self.rolling_fee_block();
    }
}
