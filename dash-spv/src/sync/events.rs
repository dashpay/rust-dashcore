use crate::client::anchor::Phase;
use crate::sync::mempool::BroadcastResult;
use crate::sync::ManagerIdentifier;
use dash_mnlist::MnEvent;
use dash_params::LlmqType;
use dash_primitives::QuorumHash;
use dash_types::Numeric;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::{BlockHash, ScriptBuf, Txid};
use key_wallet_manager::{FilterMatchKey, WalletId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Events that managers can emit and subscribe to.
///
/// Each event represents a meaningful state change that other managers
/// may need to react to.
#[derive(Debug, Clone)]
pub enum SyncEvent {
    /// A sync manager has started a sync operation.
    ///
    /// Emitted by: any sync manager via its `start()` implementation
    SyncStart {
        /// Identifies which manager started syncing.
        identifier: ManagerIdentifier,
    },
    /// New block headers have been stored.
    ///
    /// Emitted by: `BlockHeadersManager`
    /// Consumed by: `MasternodesManager`, `FilterHeadersManager`
    BlockHeadersStored {
        /// New tip height after storage
        tip_height: u32,
    },

    /// Headers have reached the chain tip (initial sync complete).
    ///
    /// Emitted by: `BlockHeadersManager`
    /// Consumed by: `MasternodesManager` (to start masternode sync),
    /// `FilterHeadersManager` (to gate its own completion)
    BlockHeaderSyncComplete {
        /// Tip height when sync completed
        tip_height: u32,
        /// The network's count of losses of every peer
        /// (`NetworkManager::disconnects`) when the headers caught up.
        ///
        /// Sync and network events reach a task on separate channels, and a
        /// task can handle this event before the disconnect that preceded it.
        /// Comparing the epoch with the count read when the event is handled
        /// tells a completion from after a disconnect apart from one from
        /// before it, which is stale.
        connection_epoch: u64,
    },

    /// The header chain's tip moved off its branch.
    ///
    /// Emitted by: `ChainEventBridge`, before the new tip's `BlockHeadersStored`
    ChainReorganized {
        /// Height of the last common ancestor of the old and the new tip.
        fork_height: u32,
        /// Headers above the fork that left the active chain.
        disconnected: u32,
        /// Headers above the fork that joined it.
        connected: u32,
    },

    /// New filter headers have been stored.
    ///
    /// Emitted by: `FilterHeadersManager`
    /// Consumed by: `FiltersManager`
    FilterHeadersStored {
        /// Lowest height stored in this batch
        start_height: u32,
        /// Highest height stored in this batch
        end_height: u32,
        /// New tip height after storage
        tip_height: u32,
    },

    /// Filter headers have reached the chain tip (initial sync complete).
    ///
    /// Emitted by: `FilterHeadersManager`
    /// Consumed by: `FiltersManager`
    FilterHeadersSyncComplete {
        /// Tip height when sync completed
        tip_height: u32,
    },

    /// Filters have been stored and are ready for matching.
    ///
    /// Emitted by: `FiltersManager`
    /// Consumed by: (informational, used for progress tracking)
    FiltersStored {
        /// Lowest height stored
        start_height: u32,
        /// Highest height stored
        end_height: u32,
    },

    /// Filter sync has reached the chain tip (all filters processed).
    ///
    /// Emitted by: `FiltersManager`
    /// Consumed by: `BlocksManager` (to transition to Synced)
    FiltersSyncComplete {
        /// Tip height when sync completed
        tip_height: u32,
    },

    /// Filters matched the wallet, blocks need downloading.
    ///
    /// Each block is tagged with the wallets whose addresses matched its filter,
    /// so the block is processed only for those wallets.
    ///
    /// Emitted by: `FiltersManager`
    /// Consumed by: `BlocksManager`
    BlocksNeeded {
        /// Blocks to download (height-ordered by `FilterMatchKey`), each
        /// associated with the wallet ids that need it.
        blocks: BTreeMap<FilterMatchKey, BTreeSet<WalletId>>,
        /// The filters scan that asked; each rescan reset starts a new one.
        scan: u64,
    },

    /// Block downloaded and processed through wallet. Also emitted for each
    /// re-application of a stored block, with the one wallet it was re-applied for.
    ///
    /// Emitted by: `BlocksManager`
    /// Consumed by: `FiltersManager` (for gap limit rescanning),
    ///              `MempoolManager` (to remove confirmed txs)
    BlockProcessed {
        /// Hash of the processed block
        block_hash: BlockHash,
        /// Height of the processed block
        height: u32,
        /// Wallets the block was queued for, ids the store no longer has
        /// included. The filters manager's `finish_in_flight` needs the whole
        /// set to clear the block's in-flight entry.
        wallets: BTreeSet<WalletId>,
        /// Cached scriptPubKeys for addresses freshly derived via wallet
        /// gap-limit maintenance, attributed to the wallet that produced them.
        new_scripts: BTreeMap<WalletId, Vec<ScriptBuf>>,
        /// Transaction IDs confirmed in this block that are relevant to the wallet
        confirmed_txids: Vec<Txid>,
        /// A filters scan no older than any ask this application served.
        scan: u64,
    },

    /// Masternode state updated to a new height.
    ///
    /// Emitted by: `MasternodesManager`
    /// Consumed by: (informational, may be used for ChainLock validation)
    MasternodeStateUpdated {
        /// New masternode state height
        height: u32,
    },

    /// A manager encountered a recoverable error.
    ///
    /// Emitted by: Any manager
    /// Consumed by: Coordinator (for logging/monitoring)
    ManagerError {
        /// Which manager encountered the error
        manager: ManagerIdentifier,
        /// Error description
        error: String,
    },

    /// ChainLock received and processed.
    ///
    /// Emitted by: `ChainLockManager`
    /// Consumed by: External listeners, wallet state updates
    ChainLockReceived {
        /// The complete ChainLock data
        chain_lock: ChainLock,
        /// Whether the BLS signature was validated
        validated: bool,
    },

    /// InstantSend lock received and processed.
    ///
    /// Emitted by: `InstantSendManager`
    /// Consumed by: External listeners, mempool state updates
    InstantLockReceived {
        /// The complete InstantLock data
        instant_lock: InstantLock,
        /// Whether the BLS signature was validated
        validated: bool,
    },

    /// The network-level outcome of a self-broadcast transaction was
    /// determined: accepted (echoed back by non-recipient peers, InstantSend
    /// locked, or confirmed) or uncertain (no signal within the timeout).
    /// An `Uncertain` outcome may later be followed by an `Accepted` one.
    ///
    /// Emitted by: `MempoolManager`
    /// Consumed by: External listeners, `broadcast_transaction_and_wait`
    TransactionBroadcastResult {
        /// The broadcast transaction's txid
        txid: Txid,
        /// The determined outcome
        result: BroadcastResult,
    },

    /// The anchor was lowered for a wallet's birth below it, as the filter scan reaches below it:
    /// headers sync again from the new anchor, and filters from the birth or the wallets' synced
    /// height. With masternode sync on, the run ends; the next run's initial sync establishes it.
    ///
    /// Emitted by: `FiltersManager`
    /// Consumed by: External listeners
    Reanchored {
        /// The anchor's height before
        from_height: u32,
        /// The new anchor's height: a compiled checkpoint's, or 0 for genesis
        to_height: u32,
    },

    /// Sync has reached the chain tip (all managers idle).
    ///
    /// Emitted on every not-synced to synced transition. Cycle 0 is the
    /// initial sync while subsequent cycles are incremental syncs triggered by
    /// new blocks arriving from the network.
    ///
    /// Emitted by: Coordinator
    /// Consumed by: External listeners
    SyncComplete {
        /// Final header tip height
        header_tip: u32,
        /// Sync cycle (0 = initial, 1+ = incremental)
        cycle: u32,
    },

    /// An operator-visible masternode diagnostic. Informational: nothing else changes.
    ///
    /// Emitted by: the task that owns the masternode list engine
    /// Consumed by: External listeners
    MasternodeDiagnostic(MnDiagnostic),
}

/// The masternode initial-sync driver's phase, without its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialSyncPhase {
    /// No anchor is open yet.
    Unopened,
    /// An anchor candidate is chosen.
    Candidate,
    /// The candidate's coverage is being fetched.
    Coverage,
    /// The anchor is being established.
    Establishing,
    /// The anchor is established.
    Established,
    /// Initial sync failed.
    Failed,
}

impl From<&Phase> for InitialSyncPhase {
    fn from(phase: &Phase) -> Self {
        match phase {
            Phase::Unopened => Self::Unopened,
            Phase::Candidate {
                ..
            } => Self::Candidate,
            Phase::Coverage {
                ..
            } => Self::Coverage,
            Phase::Establishing {
                ..
            } => Self::Establishing,
            Phase::Established => Self::Established,
            Phase::Failed => Self::Failed,
        }
    }
}

/// A masternode list diagnostic surfaced to the host's users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MnDiagnostic {
    /// A used commitment needs history below the anchor; its locks report unavailable.
    CoverageMiss {
        /// The commitment's type.
        llmq_type: LlmqType,
        /// Its quorum hash.
        quorum_hash: QuorumHash,
        /// The chain's anchor height.
        anchor: u32,
        /// The missing height; `None` when the base itself is unknown.
        missing: Option<u32>,
    },
    /// The initial-sync driver entered a phase.
    InitialSyncPhase {
        /// The phase entered.
        phase: InitialSyncPhase,
    },
}

impl fmt::Display for MnDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MnDiagnostic::CoverageMiss {
                llmq_type,
                quorum_hash,
                anchor,
                missing,
            } => {
                write!(
                    f,
                    "CoverageMiss(llmq_type={}, quorum_hash={}, anchor={}, missing=",
                    llmq_type.to_base(),
                    quorum_hash,
                    anchor
                )?;
                match missing {
                    Some(height) => write!(f, "{})", height),
                    None => write!(f, "unknown base)"),
                }
            }
            MnDiagnostic::InitialSyncPhase {
                phase,
            } => write!(f, "InitialSyncPhase({:?})", phase),
        }
    }
}

/// Logs each engine event at warn and maps it to one sync event, in input order.
#[cfg_attr(not(test), expect(dead_code, reason = "the engine's task calls it in a later slice"))]
pub(crate) fn surface_mn_events(events: &[MnEvent]) -> Vec<SyncEvent> {
    events
        .iter()
        .map(|event| match event {
            MnEvent::CoverageMiss {
                llmq_type,
                quorum_hash,
                anchor,
                missing,
            } => {
                let diagnostic = MnDiagnostic::CoverageMiss {
                    llmq_type: *llmq_type,
                    quorum_hash: *quorum_hash,
                    anchor: *anchor,
                    missing: *missing,
                };
                tracing::warn!("masternode coverage miss: {}", diagnostic);
                SyncEvent::MasternodeDiagnostic(diagnostic)
            }
        })
        .collect()
}

impl fmt::Display for SyncEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncEvent::SyncStart {
                identifier,
            } => write!(f, "SyncStart(identifier={})", identifier),
            SyncEvent::BlockHeadersStored {
                tip_height,
            } => write!(f, "BlockHeadersStored(tip={})", tip_height),
            SyncEvent::BlockHeaderSyncComplete {
                tip_height,
                connection_epoch,
            } => {
                write!(f, "BlockHeaderSyncComplete(tip={}, epoch={})", tip_height, connection_epoch)
            }
            SyncEvent::ChainReorganized {
                fork_height,
                disconnected,
                connected,
            } => write!(
                f,
                "ChainReorganized(fork={}, disconnected={}, connected={})",
                fork_height, disconnected, connected
            ),
            SyncEvent::FilterHeadersStored {
                start_height,
                end_height,
                tip_height,
            } => write!(
                f,
                "FilterHeadersStored({}-{}, tip={})",
                start_height, end_height, tip_height
            ),
            SyncEvent::FilterHeadersSyncComplete {
                tip_height,
            } => write!(f, "FilterHeadersSyncComplete(tip={})", tip_height),
            SyncEvent::FiltersStored {
                start_height,
                end_height,
            } => write!(f, "FiltersStored({}-{})", start_height, end_height),
            SyncEvent::FiltersSyncComplete {
                tip_height,
            } => write!(f, "FiltersSyncComplete(tip={})", tip_height),
            SyncEvent::BlocksNeeded {
                blocks,
                ..
            } => write!(f, "BlocksNeeded(count={})", blocks.len()),
            SyncEvent::BlockProcessed {
                height,
                new_scripts,
                ..
            } => {
                let total: usize = new_scripts.values().map(|v| v.len()).sum();
                write!(f, "BlockProcessed(height={}, new_scripts={})", height, total)
            }
            SyncEvent::MasternodeStateUpdated {
                height,
            } => write!(f, "MasternodeStateUpdated(height={})", height),
            SyncEvent::ManagerError {
                manager,
                error,
                ..
            } => write!(f, "ManagerError({}, {})", manager, error),
            SyncEvent::ChainLockReceived {
                chain_lock,
                validated,
            } => write!(
                f,
                "ChainLockReceived(height={}, validated={})",
                chain_lock.block_height, validated
            ),
            SyncEvent::InstantLockReceived {
                instant_lock,
                validated,
            } => write!(
                f,
                "InstantLockReceived(txid={}, validated={})",
                instant_lock.txid, validated
            ),
            SyncEvent::TransactionBroadcastResult {
                txid,
                result,
            } => write!(f, "TransactionBroadcastResult(txid={}, result={})", txid, result),
            SyncEvent::Reanchored {
                from_height,
                to_height,
            } => write!(
                f,
                "Reanchored(from={}, to={}, for a wallet's birth)",
                from_height, to_height
            ),
            SyncEvent::SyncComplete {
                header_tip,
                cycle,
            } => write!(f, "SyncComplete(tip={}, cycle={})", header_tip, cycle),
            SyncEvent::MasternodeDiagnostic(diagnostic) => {
                write!(f, "MasternodeDiagnostic({})", diagnostic)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dash_chain::{Anchor, BlockRef};
    use dash_consensus::BlockId;

    fn miss(n: u8, missing: Option<u32>) -> MnEvent {
        MnEvent::CoverageMiss {
            llmq_type: LlmqType::LlmqTestPlatform,
            quorum_hash: QuorumHash::from([n; 32]),
            anchor: 100 + u32::from(n),
            missing,
        }
    }

    fn diagnostic(event: &MnEvent) -> SyncEvent {
        let MnEvent::CoverageMiss {
            llmq_type,
            quorum_hash,
            anchor,
            missing,
        } = event.clone();
        SyncEvent::MasternodeDiagnostic(MnDiagnostic::CoverageMiss {
            llmq_type,
            quorum_hash,
            anchor,
            missing,
        })
    }

    fn as_diagnostic(event: &SyncEvent) -> &MnDiagnostic {
        match event {
            SyncEvent::MasternodeDiagnostic(d) => d,
            other => panic!("not a diagnostic: {other}"),
        }
    }

    #[test]
    fn two_misses_surface_two_events_in_order() {
        let input = [miss(1, Some(42)), miss(2, Some(7))];
        let out = surface_mn_events(&input);
        assert_eq!(out.len(), 2);
        for (event, source) in out.iter().zip(&input) {
            assert_eq!(as_diagnostic(event), as_diagnostic(&diagnostic(source)));
        }
        assert_eq!(
            as_diagnostic(&out[0]),
            &MnDiagnostic::CoverageMiss {
                llmq_type: LlmqType::LlmqTestPlatform,
                quorum_hash: QuorumHash::from([1; 32]),
                anchor: 101,
                missing: Some(42),
            }
        );
    }

    #[test]
    fn unknown_base_maps_through() {
        let out = surface_mn_events(&[miss(3, None)]);
        assert_eq!(out.len(), 1);
        let MnDiagnostic::CoverageMiss {
            missing,
            ..
        } = as_diagnostic(&out[0])
        else {
            panic!("not a coverage miss");
        };
        assert_eq!(*missing, None);
        assert!(out[0].to_string().ends_with("missing=unknown base))"));
        assert!(surface_mn_events(&[]).is_empty());
    }

    #[test]
    fn phase_mapping_covers_every_phase() {
        let tip = BlockRef {
            id: BlockId(1),
            hash: [1; 32].into(),
            height: 1,
        };
        let cases = [
            (Phase::Unopened, InitialSyncPhase::Unopened),
            (
                Phase::Candidate {
                    anchor: Anchor::Genesis,
                },
                InitialSyncPhase::Candidate,
            ),
            (
                Phase::Coverage {
                    anchor: Anchor::Genesis,
                },
                InitialSyncPhase::Coverage,
            ),
            (
                Phase::Establishing {
                    id: 1,
                    anchor: Anchor::Genesis,
                    tip,
                    tip_gen: 0,
                    recorded: None,
                    replaced: None,
                },
                InitialSyncPhase::Establishing,
            ),
            (Phase::Established, InitialSyncPhase::Established),
            (Phase::Failed, InitialSyncPhase::Failed),
        ];
        for (phase, expected) in &cases {
            assert_eq!(InitialSyncPhase::from(phase), *expected, "{phase:?}");
        }
    }
}
