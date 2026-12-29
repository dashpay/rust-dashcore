//! `getquorumproofchain` node glue over [`ChainSlot`].

use std::cell::Cell;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dash_consensus::ctx::{Deployment, DeploymentView};
use dash_consensus::primitives::header_bytes;
use dash_consensus::{Block, BlockId, ChainAncestry, HeaderCtx};
use dash_evo::llmq::{
    BrokenInvariant, LlmqChain, LlmqCtx, MinedCommitment, MinedCommitmentReader, MinedFamily,
    MinedIndexEntry,
};
use dash_evo::proof::{ChainLockTarget, ProofHeader, ProofSource, QuorumProofBuilder};
use dash_evo::sml::SmlEntry;
use dash_num::{Arith256, CompactTarget};
use dash_params::{BuriedDeployment, LlmqType};
use dash_primitives::{BlockHash, QuorumHash};
use dash_types::Numeric as _;
use dashd_chainstate::chain::{BlockFiles, ChainHandle};
use dashd_rpc::evo::{NodeProof, ProofReply, ProofRequest, ProofRpcError};

use super::{ChainSlot, NodeCarriers, aborted, block_pos, published_chainlock};

#[derive(Debug)]
struct NodeProofError(String);

impl fmt::Display for NodeProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<BrokenInvariant> for NodeProofError {
    fn from(err: BrokenInvariant) -> Self {
        Self(err.to_string())
    }
}

struct NodeProofEnv<'a> {
    chain: &'a ChainHandle,
    files: Option<&'a (dyn BlockFiles + Sync)>,
    v_gone: AtomicBool,
    missing_index: AtomicBool,
}

impl NodeProofEnv<'_> {
    fn header_ctx(&self, id: BlockId) -> Option<HeaderCtx> {
        let e = self.chain.reader().entry(id)?;
        Some(HeaderCtx {
            height: e.height,
            hash: e.hash,
            time: e.header.time(),
            bits: CompactTarget::new(e.header.bits()),
            version: e.header.version(),
            mtp: e.mtp,
            chain_work: e.chain_work,
        })
    }

    fn gone(&self) -> NodeProofError {
        self.v_gone.store(true, Ordering::Relaxed);
        NodeProofError(aborted())
    }

    fn fault(&self) -> Option<ProofRpcError> {
        if self.v_gone.load(Ordering::Relaxed) {
            Some(ProofRpcError::Runtime(aborted()))
        } else if self.missing_index.load(Ordering::Relaxed) {
            Some(ProofRpcError::Runtime("missing block index".into()))
        } else {
            None
        }
    }
}

impl LlmqChain for NodeProofEnv<'_> {
    type Error = NodeProofError;

    fn header(&self, id: BlockId) -> Result<HeaderCtx, NodeProofError> {
        self.header_ctx(id).ok_or_else(|| NodeProofError("missing block index".into()))
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Result<Option<BlockId>, NodeProofError> {
        Ok(self.chain.reader().ancestor(id, height))
    }

    fn prev(&self, id: BlockId) -> Result<Option<BlockId>, NodeProofError> {
        let e = self
            .chain
            .reader()
            .entry(id)
            .ok_or_else(|| NodeProofError("missing block index".into()))?;
        Ok(e.prev)
    }
}

impl ChainAncestry for NodeProofEnv<'_> {
    fn header(&self, id: BlockId) -> HeaderCtx {
        self.header_ctx(id).unwrap_or_else(|| {
            self.missing_index.store(true, Ordering::Relaxed);
            HeaderCtx {
                height: 0,
                hash: BlockHash::from([0; 32]),
                time: 0,
                bits: CompactTarget::new(0),
                version: 0,
                mtp: 0,
                chain_work: Arith256::ZERO,
            }
        })
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Option<BlockId> {
        self.chain.reader().ancestor(id, height)
    }

    fn prev(&self, id: BlockId) -> Option<BlockId> {
        self.chain.reader().entry(id).and_then(|e| e.prev)
    }
}

impl DeploymentView for NodeProofEnv<'_> {
    fn active_after(&self, prev: Option<BlockId>, deployment: Deployment) -> bool {
        self.chain
            .query(move |q| q.deployments.active_after(prev, deployment))
            .recv()
            .unwrap_or_else(|_| {
                self.v_gone.store(true, Ordering::Relaxed);
                false
            })
    }

    fn active_at(&self, block: BlockId, deployment: Deployment) -> bool {
        self.chain.query(move |q| q.deployments.active_at(block, deployment)).recv().unwrap_or_else(
            |_| {
                self.v_gone.store(true, Ordering::Relaxed);
                false
            },
        )
    }
}

impl MinedCommitmentReader for NodeProofEnv<'_> {
    type Error = NodeProofError;

    fn chain(&self) -> &dyn ChainAncestry {
        self
    }

    fn mined_commitment(
        &self,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        at: BlockId,
    ) -> Result<Option<MinedCommitment>, NodeProofError> {
        let qh = *quorum_hash;
        self.chain
            .query(move |q| {
                q.evo_view().with_qc(q.bls(), |qc| qc.mined.mined_commitment(llmq_type, &qh, at))
            })
            .recv()
            .map_err(|_| self.gone())?
            .map_err(|e| NodeProofError(e.to_string()))?
            .map_err(|e| NodeProofError(e.to_string()))
    }

    fn mined_index(
        &self,
        llmq_type: LlmqType,
        family: MinedFamily,
        chain_end: BlockId,
        max_mined_height: u32,
        limit: usize,
    ) -> Result<Vec<MinedIndexEntry>, NodeProofError> {
        self.chain
            .query(move |q| {
                q.evo_view().with_qc(q.bls(), |qc| {
                    qc.mined.mined_index(llmq_type, family, chain_end, max_mined_height, limit)
                })
            })
            .recv()
            .map_err(|_| self.gone())?
            .map_err(|e| NodeProofError(e.to_string()))?
            .map_err(|e| NodeProofError(e.to_string()))
    }
}

impl ProofSource for NodeProofEnv<'_> {
    type Error = NodeProofError;

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:537; src/node/blockstorage.cpp:854-868
    fn read_block(&self, id: BlockId) -> Result<Option<Arc<Block>>, NodeProofError> {
        let info = self
            .chain
            .query(move |q| {
                let e = q.chain.reader().entry(id)?;
                Some((e.hash, block_pos(&e)))
            })
            .recv()
            .map_err(|_| self.gone())?;
        let Some((hash, pos)) = info else {
            return Ok(None);
        };
        if pos.file < 0 {
            return Ok(None);
        }
        let Some(files) = self.files else {
            return Ok(None);
        };
        Ok(files.read_block(pos, &hash).inspect_err(|e| tracing::error!("{e}")).ok())
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:555-556
    fn masternode_list(&self, id: BlockId) -> Result<Vec<SmlEntry>, NodeProofError> {
        let list = self
            .chain
            .query(move |q| q.evo_view().list_for_block(id))
            .recv()
            .map_err(|_| self.gone())?
            .map_err(|e| NodeProofError(e.to_string()))?;
        Ok(list.iter().map(|dmn| dmn.to_sml_entry()).collect())
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:587
    fn active_contains(&self, id: BlockId) -> Result<bool, NodeProofError> {
        self.chain
            .query(move |q| q.chain.active_contains_private(id))
            .recv()
            .map_err(|_| self.gone())
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:621
    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, NodeProofError> {
        Ok(self.chain.reader().lookup(hash))
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:672, :725
    fn header(&self, id: BlockId) -> Result<ProofHeader, NodeProofError> {
        let e = self
            .chain
            .reader()
            .entry(id)
            .ok_or_else(|| NodeProofError("missing block index".into()))?;
        Ok(ProofHeader(header_bytes(&e.header)))
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:692
    fn interrupted(&self) -> bool {
        self.chain.shutdown_requested()
    }
}

impl NodeProof for ChainSlot {
    fn ensure_contexts(&self) -> Result<(), ProofRpcError> {
        self.slot().is_some().then_some(()).ok_or(ProofRpcError::NoLlmq)
    }

    // Core: v24.0.7 src/rpc/quorums.cpp:1491-1590
    fn quorum_proof_chain(&self, req: ProofRequest) -> Result<ProofReply, ProofRpcError> {
        let writer = self.slot().clone().ok_or(ProofRpcError::NoLlmq)?;
        let anchor_hash = req.checkpoint_hash;
        let (tip, checkpoint, v20, params, bls) = writer
            .chain
            .query(move |q| {
                let (tip, _) = q.chain.private_tip().ok_or_else(|| {
                    ProofRpcError::Runtime("Internal bug detected: tip != nullptr".into())
                })?;
                let reader = q.chain.reader();
                let cp = reader
                    .lookup(&anchor_hash)
                    .filter(|&id| {
                        reader.entry(id).and_then(|e| reader.ancestor(tip.id, e.height)) == Some(id)
                    })
                    .ok_or(ProofRpcError::CheckpointNotActive)?;
                let v20 =
                    q.chain.params().consensus.deployment_height(BuriedDeployment::V20).to_u32();
                Ok((tip.id, cp, v20, q.chain.params().clone(), q.bls()))
            })
            .recv()
            .map_err(|_| ProofRpcError::Runtime(aborted()))??;

        let env = NodeProofEnv {
            chain: &writer.chain,
            files: writer.files.as_deref(),
            v_gone: AtomicBool::new(false),
            missing_index: AtomicBool::new(false),
        };
        let ctx = LlmqCtx::new(&params, &env, &env, bls)
            .map_err(|e| ProofRpcError::Runtime(e.to_string()))?;
        let builder = QuorumProofBuilder::new(ctx, &env, &env, tip).with_memos(&self.proof_memos);
        let v_gone_carriers = Cell::new(false);
        let carriers = NodeCarriers {
            chain: &writer.chain,
            tip,
            files: writer.files.as_deref(),
            v_gone: &v_gone_carriers,
            memos: &self.proof_memos,
        };
        let mut reader = builder.chainlock_reader(i32::try_from(v20).unwrap_or(i32::MAX), carriers);
        let best = published_chainlock(&writer.chain).map(|b| ChainLockTarget {
            height: b.height,
            block_hash: b.block_hash,
            signature: b.sig,
        });
        let generated = check_step(&env, &v_gone_carriers, || {
            builder.generate(&mut reader, checkpoint, req.minimum, best.as_ref())
        })?;
        let state =
            check_step(&env, &v_gone_carriers, || builder.state_at(Some(generated.target)))?;
        let records = check_step(&env, &v_gone_carriers, || {
            builder.records(generated.target, req.quorum, req.node_count)
        })?;
        let guard = generated.target_guard;
        let active = writer
            .chain
            .query(move |q| q.chain.active_contains_private(guard))
            .recv()
            .map_err(|_| ProofRpcError::Runtime(aborted()))?;
        if !active {
            return Err(ProofRpcError::Runtime(
                "Chain changed during proof construction; retry".into(),
            ));
        }
        let proof_bytes =
            generated.proof.encode().map_err(|e| ProofRpcError::Runtime(e.to_string()))?;
        let bootstrap = if records.is_empty() {
            Vec::new()
        } else {
            generated
                .proof
                .encode_bootstrap_with(&state, &records)
                .map_err(|e| ProofRpcError::Runtime(e.to_string()))?
        };
        Ok(ProofReply {
            proof_bytes,
            bootstrap,
            target: state,
        })
    }
}

fn check_step<T, E: fmt::Display>(
    env: &NodeProofEnv<'_>,
    carrier_gone: &Cell<bool>,
    step: impl FnOnce() -> Result<T, E>,
) -> Result<T, ProofRpcError> {
    let res = step();
    if carrier_gone.get() {
        return Err(ProofRpcError::Runtime(aborted()));
    }
    if let Some(err) = env.fault() {
        return Err(err);
    }
    res.map_err(|e| ProofRpcError::Runtime(e.to_string()))
}

#[cfg(test)]
mod tests {
    use dash_clock::Clock;
    use dash_evo::proof::ProofMemos;
    use dashd_chainstate::chain::{NoFlush, NullConnector, RecordingAbort};

    use super::*;
    use crate::chain::Chain;
    use crate::chain::tests::{SharedFiles, fresh, regtest, startup_over};
    use crate::rpc::MockClock;

    fn started_one() -> (Chain, Arc<dash_params::ChainSetup>) {
        let p = regtest();
        let genesis = dashd_chainstate::chain::genesis_block(&p);
        let time = i64::from(genesis.header().raw().time()) + 3600;
        let clock: Arc<dyn Clock> = Arc::new(MockClock::at(time));
        let abort = Arc::new(RecordingAbort::default());
        let files = SharedFiles::default();
        let mut chain = Chain::start(fresh(&p, &clock, &abort, Box::new(files))).expect("V starts");
        startup_over(&mut chain, Box::new(NullConnector), Box::new(NoFlush));
        (chain, p)
    }

    // A missing block-index entry must never panic on the RPC path.
    #[test]
    fn missing_block_index_returns_error_without_panic() {
        let (mut chain, _params) = started_one();
        let handle = chain.handle().clone();
        let env = NodeProofEnv {
            chain: &handle,
            files: None,
            v_gone: AtomicBool::new(false),
            missing_index: AtomicBool::new(false),
        };
        let missing = BlockId(999_999);
        assert_eq!(LlmqChain::header(&env, missing).unwrap_err().0, "missing block index");
        assert_eq!(LlmqChain::prev(&env, missing).unwrap_err().0, "missing block index");
        assert!(!env.missing_index.load(Ordering::Relaxed));

        let hdr = ChainAncestry::header(&env, missing);
        assert_eq!(hdr.height, 0);
        assert_eq!(hdr.hash, BlockHash::from([0; 32]));
        assert_eq!(hdr.version, 0);
        assert!(env.missing_index.load(Ordering::Relaxed));
        assert_eq!(
            check_step::<(), NodeProofError>(&env, &Cell::new(false), || Ok(())),
            Err(ProofRpcError::Runtime("missing block index".into()))
        );
        chain.stop();
    }

    // A deployment read with a stopped chain actor sets the flag and makes the
    // handler return RPC_MISC_ERROR (aborted) before inspecting the builder call's result.
    #[test]
    fn deployment_read_with_stopped_actor_returns_rpc_error() {
        let (mut chain, params) = started_one();
        let handle = chain.handle().clone();
        let tip =
            handle.query(|q| q.chain.private_tip().map(|(t, _)| t.id)).recv().unwrap().unwrap();
        let tip_hash = handle.reader().entry(tip).unwrap().hash;
        chain.stop();

        let env = NodeProofEnv {
            chain: &handle,
            files: None,
            v_gone: AtomicBool::new(false),
            missing_index: AtomicBool::new(false),
        };
        assert!(!DeploymentView::active_after(
            &env,
            None,
            Deployment::Buried(BuriedDeployment::Dip0024)
        ));
        assert!(env.v_gone.load(Ordering::Relaxed));

        let ctx = LlmqCtx::new(&params, &env, &env, handle.view().bls).expect("ctx");
        let builder = QuorumProofBuilder::new(ctx, &env, &env, tip);
        let carrier_gone = Cell::new(false);
        // Handler checks env.fault() before inspecting either Ok or Err from builder calls.
        assert_eq!(
            check_step(&env, &carrier_gone, || builder.state_at(None)),
            Err(ProofRpcError::Runtime(aborted()))
        );
        assert_eq!(
            check_step::<(), NodeProofError>(&env, &carrier_gone, || Ok(())),
            Err(ProofRpcError::Runtime(aborted()))
        );

        // A deployment read inside a step on a fresh env sets v_gone and returns aborted().
        let env2 = NodeProofEnv {
            chain: &handle,
            files: None,
            v_gone: AtomicBool::new(false),
            missing_index: AtomicBool::new(false),
        };
        assert_eq!(
            check_step(&env2, &Cell::new(false), || {
                assert!(!DeploymentView::active_after(
                    &env2,
                    None,
                    Deployment::Buried(BuriedDeployment::Dip0024)
                ));
                Ok::<(), NodeProofError>(())
            }),
            Err(ProofRpcError::Runtime(aborted()))
        );

        // The record step on a fresh env reaches the stopped actor itself and answers aborted().
        let env3 = NodeProofEnv {
            chain: &handle,
            files: None,
            v_gone: AtomicBool::new(false),
            missing_index: AtomicBool::new(false),
        };
        let ctx3 = LlmqCtx::new(&params, &env3, &env3, handle.view().bls).expect("ctx");
        let builder3 = QuorumProofBuilder::new(ctx3, &env3, &env3, tip);
        assert!(!env3.v_gone.load(Ordering::Relaxed));
        assert_eq!(
            check_step(&env3, &Cell::new(false), || {
                builder3.records(tip, Some((QuorumHash::from([1; 32]), 100)), 1)
            }),
            Err(ProofRpcError::Runtime(aborted()))
        );
        assert!(env3.v_gone.load(Ordering::Relaxed));

        // End-to-end ChainSlot call whose actor has stopped returns ProofRpcError::Runtime(aborted()).
        let slot = ChainSlot::default();
        assert_eq!(slot.ensure_contexts(), Err(ProofRpcError::NoLlmq));
        slot.attach(
            &handle,
            &dashd_chainstate::chain::ValidationSignals::default(),
            None,
            None,
            None,
        );
        assert_eq!(slot.ensure_contexts(), Ok(()));
        assert_eq!(
            slot.quorum_proof_chain(ProofRequest {
                checkpoint_hash: tip_hash,
                minimum: 0,
                quorum: None,
                node_count: 0,
            })
            .err(),
            Some(ProofRpcError::Runtime(aborted()))
        );
    }

    // check_step must read the carrier flag after the step executes, not before.
    #[test]
    fn carrier_flag_set_during_step_returns_aborted_error() {
        use dash_evo::cbtx::historical::CarrierSource as _;

        let (mut chain, _params) = started_one();
        let handle = chain.handle().clone();
        let tip =
            handle.query(|q| q.chain.private_tip().map(|(t, _)| t.id)).recv().unwrap().unwrap();
        chain.stop();

        let env = NodeProofEnv {
            chain: &handle,
            files: None,
            v_gone: AtomicBool::new(false),
            missing_index: AtomicBool::new(false),
        };

        // Direct evaluation-order check: step sets carrier_gone while returning Ok.
        let carrier_gone = Cell::new(false);
        let first = check_step(&env, &carrier_gone, || {
            carrier_gone.set(true);
            Ok::<(), NodeProofError>(())
        });
        assert_eq!(first, Err(ProofRpcError::Runtime(aborted())));
        // A subsequent step (such as state_at) sees the already-set carrier flag too.
        let second = check_step(&env, &carrier_gone, || Ok::<(), NodeProofError>(()));
        assert_eq!(second, Err(ProofRpcError::Runtime(aborted())));

        // NodeCarriers::load sets the flag when the chain actor is gone during the step.
        let load_gone = Cell::new(false);
        let mut carriers = NodeCarriers {
            chain: &handle,
            tip,
            files: None,
            v_gone: &load_gone,
            memos: &ProofMemos::default(),
        };
        let carrier = carriers.ancestor(0).expect("genesis carrier");
        let loaded = check_step(&env, &load_gone, || carriers.load(&carrier));
        assert!(load_gone.get());
        assert_eq!(loaded, Err(ProofRpcError::Runtime(aborted())));
    }

    // Gone-actor Result reads (mined_commitment, mined_index, read_block,
    // masternode_list, active_contains) set v_gone so check_step answers with plain aborted()
    // rather than MemberError::View's "quorum members: ..." prefix.
    #[test]
    fn gone_actor_result_read_returns_plain_aborted_error() {
        let (mut chain, params) = started_one();
        let handle = chain.handle().clone();
        let tip =
            handle.query(|q| q.chain.private_tip().map(|(t, _)| t.id)).recv().unwrap().unwrap();
        chain.stop();

        let env = NodeProofEnv {
            chain: &handle,
            files: None,
            v_gone: AtomicBool::new(false),
            missing_index: AtomicBool::new(false),
        };
        let ctx = LlmqCtx::new(&params, &env, &env, handle.view().bls).expect("ctx");
        let builder = QuorumProofBuilder::new(ctx, &env, &env, tip);
        let kind = params.consensus.llmq_type_chain_locks;
        let res = check_step(&env, &Cell::new(false), || {
            builder.mined_commitment_block(kind, &QuorumHash::from([0; 32]))
        });
        assert!(env.v_gone.load(Ordering::Relaxed));
        assert_eq!(res, Err(ProofRpcError::Runtime(aborted())));
    }
}
