//! P6b's P2P adapter for `getqrinfo`: Core's `BuildQuorumRotationInfo` in one V turn, each inner
//! diff captured as `getmnlistd`'s is, then the block reads in Core's build order.

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

use dash_chain::Status;
use dash_consensus::BlockId;
use dash_dml::StoreError;
use dash_dml::mnlistdiff::{MnListDiffError, PeerOutcome, QuorumKey, SimplifiedMnListDiff};
use dash_dml::qrinfo::{
    QrInfoBuildError, QrInfoFailure, QrInfoParams, QrInfoRequest, QrInfoSource, QuorumRotationInfo,
    build_qrinfo,
};
use dash_evo::llmq::{MinedCommitmentReader, QuorumSnapshot};
use dash_p2p_core::{GetQrInfo, ProtocolVersion};
use dash_params::LlmqType;
use dash_primitives::BlockHash;
use dashd_chainstate::chain::{ChainHandle, ChainQuery, OnV};
use dashd_p2p::processing::seams::{EvoServe, QrInfoError};
use dashd_p2p::processing::serve_mnlistdiff::ServeRefusal;

use super::{EvoBlockReader, NodeBlockReader, build_captured};
use crate::p2p::chain::NodeChain;
use crate::rpc::evo::sml::{self, DiffCapture};

/// One inner `BuildSimplifiedMNListDiff`: the request the builder made and its V capture.
#[derive(Debug)]
pub(crate) struct CapturedDiff {
    pub(crate) base: BlockHash,
    pub(crate) block: BlockHash,
    pub(crate) capture: DiffCapture,
}

impl CapturedDiff {
    fn build(&self, reader: &dyn EvoBlockReader) -> Result<SimplifiedMnListDiff, ServeRefusal> {
        build_captured(&self.capture, self.base, self.block, reader)
    }
}

/// What the V turn leaves for the block reads: the reply, or the diffs built before the refusal,
/// each in build order.
#[derive(Debug)]
pub(crate) enum QrInfoCapture {
    Built(Box<QuorumRotationInfo<CapturedDiff>>),
    Refused {
        built: Vec<CapturedDiff>,
        refusal: ServeRefusal,
    },
}

fn build_refusal<E: fmt::Display>(error: &QrInfoBuildError<E>) -> ServeRefusal {
    let score = match error.peer_outcome() {
        PeerOutcome::Unscored => None,
        PeerOutcome::Misbehaving(score) => Some(score),
    };
    ServeRefusal {
        score,
        text: error.to_string(),
    }
}

/// `BuildQuorumRotationInfo` over a source whose inner diffs are V captures. The build stops at
/// the first capture carrying a deferred quorum-read refusal, as Core stops at that diff; the
/// capture stays last in `built`, so its block read and its error are served in Core's order.
pub(super) fn plan<S>(
    src: &S,
    params: &QrInfoParams<'_>,
    req: &GetQrInfo,
    legacy: bool,
) -> QrInfoCapture
where
    S: QrInfoSource<Error = StoreError, Diff = CapturedDiff>,
{
    let request = QrInfoRequest {
        base_block_hashes: req.base_block_hashes(),
        block_request_hash: req.block_request_hash(),
        extra_share: req.extra_share(),
    };
    let src = StopAtDeferred {
        inner: src,
        stopped: RefCell::new(None),
    };
    match build_qrinfo(&src, params, &request, legacy) {
        Ok(info) => QrInfoCapture::Built(Box::new(info)),
        Err(QrInfoFailure {
            mut built,
            error,
        }) => {
            built.extend(src.stopped.into_inner());
            QrInfoCapture::Refused {
                built,
                refusal: build_refusal(&error),
            }
        }
    }
}

/// A source that refuses the first inner diff whose capture holds a deferred quorum-read
/// refusal, keeping that capture for the block reads.
struct StopAtDeferred<'a, S> {
    inner: &'a S,
    stopped: RefCell<Option<CapturedDiff>>,
}

impl<S> QrInfoSource for StopAtDeferred<'_, S>
where
    S: QrInfoSource<Error = StoreError, Diff = CapturedDiff>,
{
    type Error = StoreError;
    type Diff = CapturedDiff;

    fn lookup(&self, hash: &BlockHash) -> Option<BlockId> {
        self.inner.lookup(hash)
    }

    fn active_genesis(&self) -> Option<BlockId> {
        self.inner.active_genesis()
    }

    fn active_tip(&self) -> Option<BlockId> {
        self.inner.active_tip()
    }

    fn in_active_chain(&self, id: BlockId) -> bool {
        self.inner.in_active_chain(id)
    }

    fn have_data(&self, id: BlockId) -> bool {
        self.inner.have_data(id)
    }

    fn quorum_snapshot(
        &self,
        llmq_type: LlmqType,
        cycle: &BlockHash,
    ) -> Result<Option<Arc<QuorumSnapshot>>, StoreError> {
        self.inner.quorum_snapshot(llmq_type, cycle)
    }

    fn mined(&self) -> &dyn MinedCommitmentReader<Error = StoreError> {
        self.inner.mined()
    }

    fn commitment(&self, quorum: &QuorumKey) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.commitment(quorum)
    }

    // Core: v24.0.2 src/llmq/snapshot.cpp:135-138, :166-169, :185-188, :221-224, :235-238,
    // :243-246, :250-253
    fn mnlistdiff(
        &self,
        base: &BlockHash,
        block: &BlockHash,
    ) -> Result<CapturedDiff, MnListDiffError<StoreError>> {
        let diff = self.inner.mnlistdiff(base, block)?;
        let Some(error) = diff.capture.quorums.deferred_error() else {
            return Ok(diff);
        };
        *self.stopped.borrow_mut() = Some(diff);
        Err(error)
    }
}

/// The block reads after the V turn: each captured diff in build order, the first refusal
/// winning, then the reply at the peer's version.
pub(super) fn serve_captured_qrinfo(
    capture: QrInfoCapture,
    reader: &dyn EvoBlockReader,
    proto: i32,
) -> Result<Vec<u8>, ServeRefusal> {
    match capture {
        QrInfoCapture::Built(info) => Ok(info.try_map(|diff| diff.build(reader))?.to_bytes(proto)),
        QrInfoCapture::Refused {
            built,
            refusal,
        } => {
            for diff in &built {
                diff.build(reader)?;
            }
            Err(refusal)
        }
    }
}

/// V's state in one turn: the active chain, the mined commitments of the chain ending at its
/// tip, the rotation snapshot rows, and each inner diff through `getmnlistd`'s capture.
struct NodeQrInfoSource<'a, 'q, 'v> {
    query: &'a ChainQuery<'q>,
    on_v: &'a OnV<'v>,
    mined: &'a dyn MinedCommitmentReader<Error = StoreError>,
    tip: Option<BlockId>,
}

impl QrInfoSource for NodeQrInfoSource<'_, '_, '_> {
    type Error = StoreError;
    type Diff = CapturedDiff;

    fn lookup(&self, hash: &BlockHash) -> Option<BlockId> {
        self.query.chain.reader().lookup(hash)
    }

    fn active_genesis(&self) -> Option<BlockId> {
        self.query.chain.ancestor_private(0)
    }

    fn active_tip(&self) -> Option<BlockId> {
        self.tip
    }

    fn in_active_chain(&self, id: BlockId) -> bool {
        self.query.chain.active_contains_private(id)
    }

    fn have_data(&self, id: BlockId) -> bool {
        self.query.chain.reader().entry(id).is_some_and(|e| e.status.has(Status::HAVE_DATA))
    }

    fn quorum_snapshot(
        &self,
        llmq_type: LlmqType,
        cycle: &BlockHash,
    ) -> Result<Option<Arc<QuorumSnapshot>>, StoreError> {
        let snapshot = self.query.bind(self.on_v).snapshot_for_block(llmq_type, cycle)?;
        Ok(snapshot.map(Arc::new))
    }

    fn mined(&self) -> &dyn MinedCommitmentReader<Error = StoreError> {
        self.mined
    }

    fn commitment(&self, quorum: &QuorumKey) -> Result<Option<Vec<u8>>, StoreError> {
        match self.tip {
            Some(tip) => sml::mined_commitment(self.mined, quorum, tip),
            None => Ok(None),
        }
    }

    fn mnlistdiff(
        &self,
        base: &BlockHash,
        block: &BlockHash,
    ) -> Result<CapturedDiff, MnListDiffError<StoreError>> {
        Ok(CapturedDiff {
            base: *base,
            block: *block,
            capture: sml::capture(self.on_v, self.query, *base, *block)?,
        })
    }
}

/// The V-side half: one call is one V turn.
pub(crate) trait QrInfoVSource: Send + Sync {
    fn capture(
        &self,
        on_v: &OnV<'_>,
        query: &ChainQuery<'_>,
        req: &GetQrInfo,
        use_legacy_construction: bool,
    ) -> QrInfoCapture;
}

pub(crate) struct NodeQrInfoVSource;

impl QrInfoVSource for NodeQrInfoVSource {
    /// A chain without the DIP0024 InstantSend params refuses unscored here, before the builder's
    /// block lookups, where Core asserts them later (v24.0.2 src/llmq/snapshot.cpp:141-153).
    // Core: v24.0.2 src/net_processing.cpp:5689-5694
    fn capture(
        &self,
        on_v: &OnV<'_>,
        query: &ChainQuery<'_>,
        req: &GetQrInfo,
        use_legacy_construction: bool,
    ) -> QrInfoCapture {
        let tip = query.chain.private_tip().map(|(tip, _)| tip.id);
        let planned = query.evo_view().with_qc(query.bls(), |qc| {
            let setup = qc.llmq.params();
            let llmq_type = setup.consensus.llmq_type_dip0024_instant_send;
            let params = QrInfoParams {
                llmq_type,
                params: setup.consensus.llmq(llmq_type)?,
                genesis_hash: BlockHash::from(*setup.consensus.hash_genesis_block.as_bytes()),
            };
            let src = NodeQrInfoSource {
                query,
                on_v,
                mined: qc.mined,
                tip,
            };
            Some(plan(&src, &params, req, use_legacy_construction))
        });
        let error = match planned {
            Ok(Some(capture)) => return capture,
            Ok(None) => StoreError::NotBuilt("the DIP0024 InstantSend quorum parameters"),
            Err(error) => sml::store_error(error),
        };
        QrInfoCapture::Refused {
            built: Vec::new(),
            refusal: build_refusal(&QrInfoBuildError::Source(error)),
        }
    }
}

pub(super) fn qrinfo_error(refusal: ServeRefusal) -> QrInfoError {
    match refusal.score {
        None => QrInfoError::Unavailable(refusal.text),
        Some(_) => QrInfoError::Refused(refusal.text),
    }
}

pub(in crate::p2p) struct NodeQrInfoServe {
    v: ChainHandle,
    v_source: Arc<dyn QrInfoVSource>,
    reader: Arc<dyn EvoBlockReader>,
}

impl NodeQrInfoServe {
    pub(in crate::p2p) fn new(v: ChainHandle, chain: Arc<NodeChain>) -> Self {
        Self {
            v,
            v_source: Arc::new(NodeQrInfoVSource),
            reader: Arc::new(NodeBlockReader {
                chain,
            }),
        }
    }

    #[cfg(test)]
    pub(super) fn with_sources(
        v: ChainHandle,
        v_source: Arc<dyn QrInfoVSource>,
        reader: Arc<dyn EvoBlockReader>,
    ) -> Self {
        Self {
            v,
            v_source,
            reader,
        }
    }
}

impl EvoServe for NodeQrInfoServe {
    fn qrinfo(
        &self,
        req: &GetQrInfo,
        version: ProtocolVersion,
        use_legacy_construction: bool,
    ) -> Result<Option<Vec<u8>>, QrInfoError> {
        let (v_source, req) = (Arc::clone(&self.v_source), req.clone());
        let capture = self.v.on_v_built(move |on_v, query| {
            v_source.capture(on_v, query, &req, use_legacy_construction)
        });
        let Ok(capture) = capture.recv() else {
            return Ok(None);
        };
        let capture = capture.unwrap_or_else(|e| QrInfoCapture::Refused {
            built: Vec::new(),
            refusal: build_refusal(&QrInfoBuildError::Source(sml::store_error(e))),
        });
        serve_captured_qrinfo(capture, self.reader.as_ref(), version.get())
            .map(Some)
            .map_err(qrinfo_error)
    }
}
