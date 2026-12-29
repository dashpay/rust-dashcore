//! The `-debug=validation` lines of the signals: a queued one is logged as it is enqueued and
//! again as it is delivered, the others once.
// Core: validationinterface.cpp:175-191 at v24.0.7

use dash_chain::EntryView;
use dash_consensus::BlockId;
use dash_primitives::BlockHash;

use super::Queued;
use crate::chain::seams::RemovalReason;

/// A queued signal with its line, which it has while the category is on.
pub(super) struct Entry {
    pub(super) queued: Queued,
    line: Option<Box<str>>,
}

/// Whether the category is on: only then does a line read its arguments.
pub(super) fn enabled() -> bool {
    tracing::event_enabled!(target: "validation", tracing::Level::DEBUG)
}

impl Entry {
    /// `queued`, logged as enqueued. `block` reads the blocks that it names by id.
    pub(super) fn new(queued: Queued, block: impl Fn(BlockId) -> Option<EntryView>) -> Entry {
        let line = enabled().then(|| line(&queued, block)).flatten().map(String::into_boxed_str);
        if let Some(line) = &line {
            tracing::debug!(target: "validation", "Enqueuing {line}");
        }
        Entry {
            queued,
            line,
        }
    }

    pub(super) fn delivered(&self) {
        if let Some(line) = &self.line {
            tracing::debug!(target: "validation", "{line}");
        }
    }
}

fn line(queued: &Queued, block: impl Fn(BlockId) -> Option<EntryView>) -> Option<String> {
    let hash = |bytes: &[u8; 32]| BlockHash::from(*bytes);
    let at = |id| block(id).map(|b| format!("block hash={} block height={}", b.hash, b.height));
    Some(match queued {
        // Core: validationinterface.cpp:193-205 at v24.0.7
        Queued::UpdatedBlockTip {
            new,
            fork,
            ibd,
        } => {
            let fork = match fork {
                Some(fork) => block(*fork)?.hash.to_string(),
                None => "null".to_owned(),
            };
            format!(
                "UpdatedBlockTip: new block hash={} fork block hash={fork} (in IBD={ibd})",
                block(*new)?.hash
            )
        }
        // Core: validationinterface.cpp:215-256 at v24.0.7
        Queued::TransactionAddedToMempool {
            tx,
            ..
        } => format!("TransactionAddedToMempool: txid={}", tx.txid()),
        Queued::TransactionRemovedFromMempool {
            tx,
            reason,
            ..
        } => {
            let reason = match reason {
                RemovalReason::Expiry => "expiry",
                RemovalReason::SizeLimit => "sizelimit",
                RemovalReason::Reorg => "reorg",
                RemovalReason::Block => "block",
                RemovalReason::Conflict => "conflict",
                RemovalReason::Manual => "manual",
            };
            format!("TransactionRemovedFromMempool: txid={} reason={reason}", tx.txid())
        }
        Queued::BlockConnected {
            id,
            ..
        } => format!("BlockConnected: {}", at(*id)?),
        Queued::BlockDisconnected {
            id,
            ..
        } => format!("BlockDisconnected: {}", at(*id)?),
        Queued::ChainStateFlushed(locator) => match locator.first() {
            Some(tip) => format!("ChainStateFlushed: block hash={tip}"),
            None => "ChainStateFlushed: block hash=null".to_owned(),
        },
        // Core: validationinterface.cpp:279-325 at v24.0.7
        Queued::NotifyTransactionLock {
            tx,
            ..
        } => format!("NotifyTransactionLock: transaction lock txid={}", tx.txid()),
        Queued::NotifyChainLock {
            sig,
            ..
        } => {
            format!("NotifyChainLock: notify chainlock at block={} cl={sig}", sig.block_hash)
        }
        Queued::NotifyGovernanceVote {
            hash: vote,
            ..
        } => format!("NotifyGovernanceVote: notify governance vote: {}", hash(vote)),
        Queued::NotifyGovernanceObject {
            hash: object,
            ..
        } => format!("NotifyGovernanceObject: notify governance object: {}", hash(object)),
        Queued::NotifyInstantSendDoubleSpendAttempt {
            tx,
            conflict,
        } => format!(
            "NotifyInstantSendDoubleSpendAttempt: notify instant doublespendattempt currenttxid={} \
             previoustxid={}",
            tx.txid(),
            conflict.txid()
        ),
        Queued::NotifyRecoveredSig {
            sig,
        } => format!("NotifyRecoveredSig: notify recoveredsig={}", hash(&sig.hash())),
        Queued::Barrier(_) => return None,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use dash_consensus::Tx;
    use dash_consensus::primitives::{Transaction, TxType};
    use dash_evo::locks::RecoveredSig;
    use dash_p2p_core::IsdLock;
    use dash_params::LlmqType;
    use dash_primitives::QuorumHash;

    use super::*;
    use crate::chain::locks::ChainLockSig;

    /// The lines that a chain without quorums doesn't show; rdashd's `block_lines_diff` compares
    /// the others with dashd's.
    #[test]
    fn locks_governance_and_recovered_signatures_have_cores_lines() {
        let tx = |lock_time| {
            let tx = Transaction::new(1, TxType::new(0), vec![], vec![], lock_time, vec![]);
            Arc::new(Tx::new(tx))
        };
        let (a, b) = (tx(1), tx(2));
        let islock = IsdLock::new(1, vec![], a.txid(), Default::default(), [0; 96].into());
        let sig = RecoveredSig {
            llmq_type: LlmqType::LlmqTest,
            quorum_hash: QuorumHash::from([1; 32]),
            id: [2; 32],
            msg_hash: [3; 32],
            sig: [4; 96],
        };
        let recovered = BlockHash::from(sig.hash());
        let mut five = [0; 32];
        five[0] = 5;
        let shown = format!("{}05", "0".repeat(62));
        let zeros = "0".repeat(64);
        let cases = [
            (
                Queued::NotifyTransactionLock {
                    tx: a.clone(),
                    islock: Arc::new(islock),
                },
                format!("NotifyTransactionLock: transaction lock txid={}", a.txid()),
            ),
            (
                Queued::NotifyChainLock {
                    id: BlockId(1),
                    sig: Arc::new(ChainLockSig::null()),
                },
                format!(
                    "NotifyChainLock: notify chainlock at block={zeros} \
                     cl=ChainLockSig(nHeight=-1, blockHash={zeros})"
                ),
            ),
            (
                Queued::NotifyGovernanceVote {
                    hash: five,
                    vote: Arc::from([]),
                },
                format!("NotifyGovernanceVote: notify governance vote: {shown}"),
            ),
            (
                Queued::NotifyGovernanceObject {
                    hash: five,
                    object: Arc::from([]),
                },
                format!("NotifyGovernanceObject: notify governance object: {shown}"),
            ),
            (
                Queued::NotifyInstantSendDoubleSpendAttempt {
                    tx: a.clone(),
                    conflict: b.clone(),
                },
                format!(
                    "NotifyInstantSendDoubleSpendAttempt: notify instant doublespendattempt \
                     currenttxid={} previoustxid={}",
                    a.txid(),
                    b.txid()
                ),
            ),
            (
                Queued::NotifyRecoveredSig {
                    sig: Arc::new(sig),
                },
                format!("NotifyRecoveredSig: notify recoveredsig={recovered}"),
            ),
        ];
        for (queued, text) in cases {
            assert_eq!(line(&queued, |_| None), Some(text));
        }
    }
}
