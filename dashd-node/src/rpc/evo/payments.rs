//! `masternode winners` and `masternode payments`' chain reads (RP2b M-2): each a V turn, the
//! block read from the slot's block files between them.

use std::sync::Arc;

use dash_consensus::ctx::{Deployment, DeploymentView as _};
use dash_consensus::params::genesis_block;
use dash_consensus::payments::{MnRewardEra, PaymentParams};
use dash_consensus::subsidy::{SubsidyParams, genesis_reward};
use dash_consensus::{Block, BlockId};
use dash_dml::PayeeRules;
use dash_dml::payments::{BlockReward, block_tx_outs};
use dash_params::BuriedDeployment;
use dash_primitives::BlockHash;
use dashd_chainstate::chain::ChainQuery;
use dashd_chainstate::connect::block_subsidy_after;
use dashd_rpc::blockchain::Chainman as _;
use dashd_rpc::evo::{BlockFailure, EvoError};
use dashd_rpc::masternode::{NodeMnPayments, PaymentsEntry, WinnersRead};
use dashd_rpc::protocol::RpcError;

use super::ChainSlot;

/// Heights `winners` reads in one V turn: the caller sets how many there are in all, and Core
/// walks them outside `cs_main`.
const WINNERS_PER_TURN: usize = 100;

fn buried_after(q: &ChainQuery<'_>, prev: BlockId, d: BuriedDeployment) -> bool {
    q.deployments.active_after(Some(prev), Deployment::Buried(d))
}

/// `GetMNPayee(pindexPrev)` and `GetProjectedMNPayees(pindexPrev, …)`'s deployments after `prev`.
fn payee_rules(q: &ChainQuery<'_>, prev: BlockId) -> PayeeRules {
    PayeeRules {
        v19: buried_after(q, prev, BuriedDeployment::V19),
        mn_rr: buried_after(q, prev, BuriedDeployment::MnRr),
    }
}

fn failed(what: impl std::fmt::Debug) -> EvoError {
    EvoError::Failed(format!("{what:?}"))
}

/// `FillBlockPayments`' masternode outputs for a block after `prev` with `fees`: `GetBlockTxOuts`
/// on `prev`'s list at `GetBlockSubsidy(pindex)`, in the reward era after `prev`, as the
/// connector checks them.
// Core: rpc/masternode.cpp v24.0.3:468-470; masternode/payments.cpp v24.0.2:206-220
fn masternode_outs(
    q: &ChainQuery<'_>,
    prev: BlockId,
    height: i32,
    fees: i64,
) -> Result<Vec<dash_primitives::TxOut>, EvoError> {
    let chain = q.chain.params();
    let reward = genesis_reward(&genesis_block(chain)).map_err(failed)?;
    let subsidy = SubsidyParams::from_chain_params(chain, reward).map_err(failed)?;
    let payments = PaymentParams::from_chain_params(chain).map_err(failed)?;
    let reader = q.chain.reader();
    let subsidy =
        block_subsidy_after(&reader, &q.deployments, Some(prev), &subsidy).map_err(failed)?;
    let era = MnRewardEra::after(
        buried_after(q, prev, BuriedDeployment::V20),
        buried_after(q, prev, BuriedDeployment::MnRr),
    );
    let reward = BlockReward {
        height,
        block_subsidy: subsidy,
        fee_reward: fees,
        era,
    };
    let list = q.evo_view().list_for_block(prev)?;
    let outs = block_tx_outs(&list, payee_rules(q, prev), &reward, &payments).map_err(failed)?;
    Ok(outs.outputs)
}

impl NodeMnPayments for ChainSlot {
    // Core: rpc/masternode.cpp v24.0.3:303-351
    fn winners(&self, count: Result<i32, RpcError>) -> Result<Option<WinnersRead>, EvoError> {
        let writer = self.slot().clone().ok_or(EvoError::Unavailable)?;
        let read = writer.chain.query(move |q| {
            let Some((tip, _)) = q.chain.private_tip() else {
                return Ok::<_, EvoError>(None);
            };
            let count = count.map_err(EvoError::Param)?;
            let tip_height = i32::try_from(tip.height).map_err(|_| EvoError::Unavailable)?;
            let evo = q.evo_view();
            let projection =
                evo.list_for_block(tip.id)?.projected_payees(payee_rules(q, tip.id), 20);
            let read = WinnersRead {
                tip_height,
                tip_list: evo.dmn_list()?,
                payees: Vec::new(),
                projection,
            };
            Ok(Some((tip.id, (tip_height - count).max(1), read)))
        });
        let Some((tip, first, mut winners)) = read.recv().map_err(|_| EvoError::Unavailable)??
        else {
            return Ok(None);
        };
        let mut heights = first..=winners.tip_height;
        loop {
            let turn: Vec<i32> = heights.by_ref().take(WINNERS_PER_TURN).collect();
            if turn.is_empty() {
                return Ok(Some(winners));
            }
            let read = writer.chain.query(move |q| {
                let (reader, evo) = (q.chain.reader(), q.evo_view());
                turn.into_iter()
                    .map(|h| {
                        let prev = reader.ancestor(tip, h as u32 - 1);
                        let prev = prev.ok_or(EvoError::Unavailable)?;
                        let payee = evo.list_for_block(prev)?.payee(payee_rules(q, prev)).cloned();
                        Ok((h, payee))
                    })
                    .collect::<Result<Vec<_>, EvoError>>()
            });
            winners.payees.extend(read.recv().map_err(|_| EvoError::Unavailable)??);
        }
    }

    // Core: rpc/masternode.cpp v24.0.3:404-418, :429
    fn payments_start(&self, hash: Option<BlockHash>) -> Result<Option<BlockHash>, EvoError> {
        let writer = self.slot().clone().ok_or(EvoError::Unavailable)?;
        let read = writer.chain.query(move |q| {
            let reader = q.chain.reader();
            let id = match hash {
                None => match q.chain.private_tip() {
                    Some((tip, _)) => tip.id,
                    None => return Ok(None),
                },
                Some(hash) => {
                    let id = reader.lookup(&hash).ok_or_else(|| EvoError::Block {
                        name: "blockhash",
                        value_str: hash.to_string(),
                        failure: BlockFailure::NotFound(hash),
                    })?;
                    if !q.chain.active_contains_private(id) {
                        return Err(EvoError::NotInMainChain);
                    }
                    id
                }
            };
            let entry = reader.entry(id).ok_or(EvoError::Unavailable)?;
            Ok(entry.prev.map(|_| entry.hash))
        });
        read.recv().map_err(|_| EvoError::Unavailable)?
    }

    // Core: rpc/masternode.cpp v24.0.3:430-433
    fn payments_block(&self, hash: &BlockHash) -> Option<Arc<Block>> {
        let writer = self.slot().clone()?;
        writer.read_block(hash).ok().map(|(_, block)| block)
    }

    /// The payees `GetBlockTxOuts` builds on the parent's list, the tip list and the next block,
    /// in one V turn.
    // Core: rpc/masternode.cpp v24.0.3:466-510
    fn payments_entry(
        &self,
        block: Arc<Block>,
        fees: i64,
        forward: bool,
    ) -> Result<PaymentsEntry, EvoError> {
        let writer = self.slot().clone().ok_or(EvoError::Unavailable)?;
        let read = writer.chain.query(move |q| {
            let reader = q.chain.reader();
            let hash = block.hash();
            let id = reader.lookup(&hash).ok_or(EvoError::Unavailable)?;
            let entry = reader.entry(id).ok_or(EvoError::Unavailable)?;
            let prev = entry.prev.ok_or(EvoError::Unavailable)?;
            let height = i32::try_from(entry.height).map_err(|_| EvoError::Unavailable)?;
            let payees = masternode_outs(q, prev, height, fees)?;
            let list = q.evo_view().list_for_block(prev)?;
            let pro_tx_hash = list.payee(payee_rules(q, prev)).map(|dmn| dmn.pro_tx_hash);
            let next = if forward {
                let active = q.chain.active_contains_private(id);
                active.then(|| q.chain.ancestor_private(entry.height + 1)).flatten()
            } else {
                Some(prev).filter(|&prev| reader.entry(prev).is_some_and(|e| e.prev.is_some()))
            };
            Ok(PaymentsEntry {
                height,
                block_hash: hash,
                payees,
                pro_tx_hash,
                tip_list: q.evo_view().dmn_list()?,
                next: next.and_then(|id| reader.entry(id)).map(|e| e.hash),
            })
        });
        read.recv().map_err(|_| EvoError::Unavailable)?
    }
}
