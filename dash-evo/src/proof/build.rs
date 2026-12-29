use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use dash_consensus::merkle::compute_merkle_root;
use dash_consensus::primitives::{
    Block, BlockHash, P2pCommitment, TxType, commitment_hash, header_bytes, write_commitment,
};
use dash_consensus::{BlockId, HeaderCtx};
use dash_params::{LlmqType, Network};
use dash_pkc::bls::core::BlsSigValue;
use dash_pkc::bls::{BlsEagerSig, BlsSchemeKind, BlsSchemeSource};
use dash_primitives::QuorumHash;
use dash_types::Numeric as _;

use crate::cbtx::historical::{CarrierSource, CoinbaseClReader, HistoricalClError};
use crate::llmq::{
    BrokenInvariant, LlmqCtx, LlmqError, MemberError, MinedCommitment, MinedCommitmentReader,
    QuorumMaterializer, SIGN_HEIGHT_OFFSET, ScanCache, ScanEntry, is_quorum_rotation_enabled,
    scan_quorums_from, scan_store_block, select_from_scan,
};
use crate::locks::chainlock_request_id;
use crate::sml::SmlEntry;

use super::parse::coinbase_with;
use super::{
    MAX_PROOF_CERTIFICATES, MAX_PROOF_HEADERS, ProofCertificate, ProofError, ProofHeader,
    ProofLink, ProofMemos, ProofMerklePath, ProofProjection, ProofState, ProofTransaction,
    QuorumProofChain, memo_key, memoized, require,
};

/// The node reads a [`QuorumProofBuilder`] makes that dash-evo cannot compute.
pub trait ProofSource {
    type Error;
    /// `id`'s own block. `Ok(None)` wherever Core's read returns false: pruned, not stored, or a
    /// block whose hash is not `id`'s. `Err` only for a store fault.
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:537 node::ReadBlockFromDisk;
    // src/node/blockstorage.cpp:854-868
    fn read_block(&self, id: BlockId) -> Result<Option<Arc<Block>>, Self::Error>;
    /// An entry for every masternode in `id`'s list, valid or not, in any order.
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:555-556 GetListForBlock()->to_sml()
    fn masternode_list(&self, id: BlockId) -> Result<Vec<SmlEntry>, Self::Error>;
    /// Whether `id` is on the active chain that the mined-commitment reads follow.
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:587 ActiveChain().Contains
    fn active_contains(&self, id: BlockId) -> Result<bool, Self::Error>;
    /// The block index for `hash`, or `Ok(None)` when `hash` is unknown. `Err` only for a store
    /// fault.
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:621 m_blockman.LookupBlockIndex
    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, Self::Error>;
    /// `id`'s 80-byte serialized block header, without reading the block body.
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:672, :725 CBlockIndex::GetBlockHeader
    fn header(&self, id: BlockId) -> Result<ProofHeader, Self::Error>;
    /// Whether proof construction has been asked to stop.
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:692 ShutdownRequested
    fn interrupted(&self) -> bool;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofBuildError<E> {
    Proof(ProofError),
    Llmq(LlmqError<E>),
    ChainLock(HistoricalClError),
}

impl<E: fmt::Display> fmt::Display for ProofBuildError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proof(err) => err.fmt(f),
            Self::Llmq(err) => err.fmt(f),
            Self::ChainLock(err) => err.fmt(f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for ProofBuildError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Proof(err) => Some(err),
            Self::Llmq(err) => Some(err),
            Self::ChainLock(err) => Some(err),
        }
    }
}

impl<E> From<ProofError> for ProofBuildError<E> {
    fn from(err: ProofError) -> Self {
        Self::Proof(err)
    }
}

impl<E> From<LlmqError<E>> for ProofBuildError<E> {
    fn from(err: LlmqError<E>) -> Self {
        Self::Llmq(err)
    }
}

impl<E> From<HistoricalClError> for ProofBuildError<E> {
    fn from(err: HistoricalClError) -> Self {
        Self::ChainLock(err)
    }
}

fn view_err<E>(err: E) -> ProofBuildError<E> {
    ProofBuildError::Llmq(MemberError::View(err))
}

// Core: v24.0.7 src/llmq/quorumproofs.h:63-66
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MasternodeLeaves {
    pub sml: Vec<SmlEntry>,
    pub leaves: Vec<[u8; 32]>,
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:690-731
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub links: Vec<ProofLink>,
    pub needed: P2pCommitment,
}

// Core: v24.0.7 src/chainlock/chainlock.h:23-45 ChainLockSig
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainLockTarget {
    pub height: i32,
    pub block_hash: BlockHash,
    pub signature: [u8; 96],
}

// Core: v24.0.7 src/rpc/quorums.cpp:1504-1546
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Generated {
    pub proof: QuorumProofChain,
    pub target: BlockId,
    pub target_guard: BlockId,
}

// Core: v24.0.7 src/llmq/quorumproofs.h:74-99
pub struct QuorumProofBuilder<'a, E> {
    ctx: LlmqCtx<'a, E>,
    mined: &'a dyn MinedCommitmentReader<Error = E>,
    source: &'a dyn ProofSource<Error = E>,
    tip: BlockId,
    memos: Option<&'a ProofMemos>,
}

impl<'a, E: From<BrokenInvariant>> QuorumProofBuilder<'a, E> {
    /// `tip` is the active tip; every block a proof touches is an ancestor of it.
    // Core: v24.0.7 src/llmq/quorumproofs.h:84-85
    pub fn new(
        ctx: LlmqCtx<'a, E>,
        mined: &'a dyn MinedCommitmentReader<Error = E>,
        source: &'a dyn ProofSource<Error = E>,
        tip: BlockId,
    ) -> Self {
        Self {
            ctx,
            mined,
            source,
            tip,
            memos: None,
        }
    }

    /// Uses and fills what earlier requests left in `memos`.
    #[must_use]
    pub fn with_memos(mut self, memos: &'a ProofMemos) -> Self {
        self.memos = Some(memos);
        self
    }

    fn mined_for(&self, llmq_type: LlmqType, base: BlockId) -> Result<Option<MinedCommitment>, E> {
        let qhash = QuorumHash::from(*self.ctx.chain().header(base)?.hash.as_bytes());
        self.mined.mined_commitment(llmq_type, &qhash, self.tip)
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:527-544
    pub fn state_at(&self, index: Option<BlockId>) -> Result<ProofState, ProofBuildError<E>> {
        let id = index.ok_or(ProofError("invalid checkpoint block"))?;
        let header = self.ctx.chain().header(id).map_err(view_err)?;
        require(header.height > 0, "invalid checkpoint block")?;
        let network = match self.ctx.params().network {
            Network::Main => 0,
            Network::Testnet3 => 1,
            _ => return Err(ProofError("proofs support mainnet/testnet").into()),
        };
        let key = || *header.hash.as_bytes();
        memoized(self.memos, |m| &m.states, key, || self.read_state(id, &header, network))
    }

    fn read_state(
        &self,
        id: BlockId,
        header: &HeaderCtx,
        network: u8,
    ) -> Result<ProofState, ProofBuildError<E>> {
        let block = self
            .source
            .read_block(id)
            .map_err(view_err)?
            .filter(|b| !b.txs().is_empty())
            .ok_or(ProofError("historical block unavailable"))?;
        let cert = ProofCertificate {
            height: header.height,
            header: ProofHeader(header_bytes(block.header().raw())),
            signature: BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
        };
        let cb = coinbase_with(&ProofTransaction::build(&block, 0)?, &cert, self.memos)?;
        Ok(ProofState {
            network,
            height: header.height,
            block_hash: *header.hash.as_bytes(),
            masternode_root: cb.merkle_root_mn_list,
            quorum_root: cb.merkle_root_quorums,
        })
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:479-517;
    // src/llmq/blockprocessor.cpp:835-850, :874-888
    pub fn active_commitments(
        &self,
        index: Option<BlockId>,
    ) -> Result<Vec<P2pCommitment>, ProofBuildError<E>> {
        let id = index.ok_or(ProofError("missing block index"))?;
        let hash = self.ctx.hash(id)?;
        let key = || *hash.as_bytes();
        memoized(self.memos, |m| &m.active_sets, key, || self.read_active_commitments(id))
    }

    fn read_active_commitments(
        &self,
        id: BlockId,
    ) -> Result<Vec<P2pCommitment>, ProofBuildError<E>> {
        let mut items = Vec::new();
        for (ty, p) in self.ctx.params().consensus.llmq_params() {
            let count = usize::from(p.signing_active_quorum_count);
            let bases = if is_quorum_rotation_enabled(&self.ctx, p, id)? {
                (0..count)
                    .filter_map(|i| self.mined.nth_mined_by_index(ty, id, i as i16, 0).transpose())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(view_err)?
            } else {
                self.mined.mined_until(ty, id, count).map_err(view_err)?
            };
            for base in bases {
                let (qc, _) = self
                    .mined_for(ty, base)
                    .map_err(view_err)?
                    .filter(|(qc, mined)| !qc.is_null() && mined.as_bytes() != &[0; 32])
                    .ok_or(ProofError("missing active commitment"))?;
                items.push((commitment_hash(&qc), items.len(), qc));
            }
        }
        items.sort_by_key(|&(h, pos, _)| (h, pos));
        let (hashes, sorted): (Vec<_>, Vec<_>) =
            items.into_iter().map(|(h, _, qc)| (h, (*qc).clone())).unzip();
        let (root, mutated) = compute_merkle_root(hashes);
        let quorum_root = self.state_at(Some(id))?.quorum_root;
        require(root == quorum_root && !mutated, "active quorum root mismatch")?;
        Ok(sorted)
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:546-565;
    // src/evo/simplifiedmns.cpp:73-80; src/evo/deterministicmns.cpp:255-272
    pub fn masternode_leaves_at(
        &self,
        index: Option<BlockId>,
    ) -> Result<MasternodeLeaves, ProofBuildError<E>> {
        let id = index.ok_or(ProofError("missing block index"))?;
        let hash = self.ctx.hash(id)?;
        let key = || *hash.as_bytes();
        memoized(self.memos, |m| &m.leaves, key, || self.read_masternode_leaves(id))
    }

    fn read_masternode_leaves(&self, id: BlockId) -> Result<MasternodeLeaves, ProofBuildError<E>> {
        let mut sml = self.source.masternode_list(id).map_err(view_err)?;
        sml.sort_by_key(|e| *e.pro_reg_tx_hash.as_bytes());
        let leaves: Vec<[u8; 32]> = sml.iter().map(|e| *e.hash().as_bytes()).collect();
        let root = self.state_at(Some(id))?.masternode_root;
        let (computed, mutated) = compute_merkle_root(leaves.clone());
        require(computed == root && !mutated, "masternode root mismatch")?;
        Ok(MasternodeLeaves {
            sml,
            leaves,
        })
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:567-599;
    // src/llmq/quorumsman.cpp:326-464, :892-939
    pub fn chainlock_signing_commitment(
        &self,
        height: i32,
    ) -> Result<Option<P2pCommitment>, ProofBuildError<E>> {
        let ty = self.ctx.params().consensus.llmq_type_chain_locks;
        let (Some(p), Some(start_h)) = (
            self.ctx.params().consensus.llmq(ty),
            height.checked_sub(SIGN_HEIGHT_OFFSET as i32).and_then(|h| u32::try_from(h).ok()),
        ) else {
            return Ok(None);
        };
        let Some(start) = self.ctx.chain().ancestor(self.tip, start_h).map_err(view_err)? else {
            return Ok(None);
        };
        // The block fixes the whole selection history, its branch included; the type and the
        // height fix the rest. Thousands of heights share a few dozen commitments, so a height
        // keeps the commitment's hash and each commitment is kept once.
        let start_hash = self.ctx.hash(start)?;
        let key = memo_key(&[start_hash.as_bytes(), &[ty.to_base()], &height.to_le_bytes()]);
        if let Some(memos) = self.memos
            && let Some(hash) = memos.signers.get(&key)
            && let Some(signer) = memos.signer_commitments.get(&hash)
        {
            return Ok(Some(signer));
        }
        let still_active = || -> Result<(), ProofBuildError<E>> {
            require(
                self.source.active_contains(start).map_err(view_err)?,
                "proof chain changed during construction",
            )?;
            Ok(())
        };
        still_active()?;
        let rotation = is_quorum_rotation_enabled(&self.ctx, p, start)?;
        let pool = usize::from(p.signing_active_quorum_count);
        let Some(store) = scan_store_block(&self.ctx, ty, start, pool)? else {
            return Ok(None);
        };
        let (ctx, mined, tip, mut mat) = (&self.ctx, self.mined, self.tip, Materializer(self));
        let out = scan_quorums_from(ctx, mined, ty, tip, store, pool, ScanCache::Bypass, &mut mat)?;
        let sel = chainlock_request_id(height);
        let signer =
            select_from_scan(ty, p, rotation, &out.result, &sel).map(|entry| (*entry.1).clone());
        // Core selects under one `cs_main`. The index holds the active chain's rows only, so a
        // scan during a reorg can miss some.
        still_active()?;
        if let (Some(memos), Some(signer)) = (self.memos, &signer) {
            let hash = commitment_hash(signer);
            memos.signer_commitments.insert(hash, signer.clone());
            memos.signers.insert(key, hash);
        }
        Ok(signer)
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:601-604
    pub fn on_branch(&self, id: BlockId) -> Result<bool, ProofBuildError<E>> {
        let height = self.ctx.height(id)?;
        Ok(self.ctx.chain().ancestor(self.tip, height).map_err(view_err)? == Some(id))
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:606-625
    pub fn mined_commitment_block(
        &self,
        kind: LlmqType,
        quorum: &QuorumHash,
    ) -> Result<Option<BlockId>, ProofBuildError<E>> {
        // After a reorg the same quorum can be mined in another block, so an entry counts only
        // while its block is an ancestor of this request's tip.
        let key = memo_key(&[&[kind.to_base()], quorum.as_bytes()]);
        if let Some(memos) = self.memos
            && let Some(hash) = memos.mined_in.get(&key)
            && let Some(mined) = self.source.lookup(&hash).map_err(view_err)?
            && self.on_branch(mined)?
        {
            return Ok(Some(mined));
        }
        let Some((qc, mined_hash)) =
            self.mined.mined_commitment(kind, quorum, self.tip).map_err(view_err)?
        else {
            return Ok(None);
        };
        if qc.is_null() {
            return Ok(None);
        }
        let Some(mined) = self.source.lookup(&mined_hash).map_err(view_err)? else {
            return Ok(None);
        };
        if !self.on_branch(mined)? {
            return Ok(None);
        }
        if let Some(memos) = self.memos {
            memos.mined_in.insert(key, mined_hash);
        }
        Ok(Some(mined))
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:633-661
    pub fn mining_transaction(
        &self,
        mined: BlockId,
        kind: LlmqType,
        quorum: &QuorumHash,
    ) -> Result<ProofTransaction, ProofBuildError<E>> {
        let hash = self.ctx.hash(mined)?;
        let key = || memo_key(&[hash.as_bytes(), &[kind.to_base()], quorum.as_bytes()]);
        memoized(
            self.memos,
            |m| &m.mining_txs,
            key,
            || self.read_mining_transaction(mined, kind, quorum),
        )
    }

    fn read_mining_transaction(
        &self,
        mined: BlockId,
        kind: LlmqType,
        quorum: &QuorumHash,
    ) -> Result<ProofTransaction, ProofBuildError<E>> {
        let block = self
            .source
            .read_block(mined)
            .map_err(view_err)?
            .ok_or(ProofError("mining block unavailable"))?;
        for (i, tx) in block.txs().iter().enumerate().skip(1) {
            if tx.tx_type() != TxType::QuorumCommitment {
                continue;
            }
            let raw = tx.extra_payload();
            if raw.len() < 2 + 4 + 2 + 1 + 32
                || raw[2 + 4 + 2] != kind.to_base()
                || &raw[2 + 4 + 2 + 1..2 + 4 + 2 + 1 + 32] != quorum.as_bytes()
            {
                continue;
            }
            if let Some(Ok(decoded)) = tx.payload()
                && decoded.is_complete()
                && let Some(qc) = decoded.commitment()
                && !qc.is_null()
                && qc.llmq_type() == kind
                && qc.quorum_hash() == *quorum
            {
                let index = u32::try_from(i).map_err(|_| ProofError("transaction index"))?;
                return Ok(ProofTransaction::build(&block, index)?);
            }
        }
        Err(ProofError("mining transaction unavailable").into())
    }

    /// The B-only route from `needed`, the target's signer, back to a seed. `chainlocks` reads
    /// this builder's tip chain, and `checkpoint` is on that branch below `target_height`.
    // Core: v24.0.7 src/llmq/quorumproofs.cpp:671-674, :688-731
    pub fn route<C: CarrierSource>(
        &self,
        chainlocks: &mut CoinbaseClReader<C>,
        checkpoint: BlockId,
        target_height: u32,
        seed_hashes: &BTreeSet<QuorumHash>,
        mut needed: P2pCommitment,
    ) -> Result<Option<Route>, ProofBuildError<E>> {
        let kind = self.ctx.params().consensus.llmq_type_chain_locks;
        let checkpoint_height = self.ctx.height(checkpoint)?;
        let mut later = target_height;
        let mut remaining = MAX_PROOF_HEADERS;
        let mut links = Vec::new();
        while !seed_hashes.contains(&needed.quorum_hash()) {
            require(links.len() < MAX_PROOF_CERTIFICATES - 1, "certificate budget exhausted")?;
            require(!self.source.interrupted(), "proof construction interrupted")?;
            let mined = self
                .mined_commitment_block(kind, &needed.quorum_hash())?
                .ok_or(ProofError("mining block unavailable"))?;
            let mined_height = self.ctx.height(mined)?;
            if mined_height <= checkpoint_height {
                return Ok(None);
            }
            let mining = self.mining_transaction(mined, kind, &needed.quorum_hash())?;
            let mut best: Option<ProofLink> = None;
            let mut predecessor: Option<P2pCommitment> = None;
            let mut best_score = f64::INFINITY;
            let maximum = (i64::from(later) - 1)
                .min(i64::from(mined_height) + remaining as i64)
                .min(i64::from(i32::MAX));
            let max_i32 = i32::try_from(maximum).expect("between -1 and i32::MAX");
            let mut height = i64::from(mined_height);
            while height <= maximum {
                if height > i64::from(mined_height) + 8 && best.is_some() {
                    break;
                }
                let min_i32 = i32::try_from(height).expect("at most maximum");
                let Some(entry) = chainlocks.find(min_i32, max_i32)? else {
                    break;
                };
                let entry_h = i64::from(entry.height);
                if entry_h > i64::from(mined_height) + 8 && best.is_some() {
                    break;
                }
                height = entry_h + 1;
                let Some(signer) = self.chainlock_signing_commitment(entry.height)? else {
                    continue;
                };
                if signer.quorum_hash() == needed.quorum_hash() {
                    continue;
                }
                let Some(previous) = self.mined_commitment_block(kind, &signer.quorum_hash())?
                else {
                    continue;
                };
                let prev_height = self.ctx.height(previous)?;
                if prev_height >= mined_height
                    || (prev_height <= checkpoint_height
                        && !seed_hashes.contains(&signer.quorum_hash()))
                {
                    continue;
                }
                let cert_height = entry.height.cast_unsigned();
                let cert_block = self.ctx.ancestor_below(self.tip, cert_height)?;
                let cert_header = self.source.header(cert_block).map_err(view_err)?;
                let signature = entry.decoded(self.ctx.bls(), self.memos)?;
                let cert = ProofCertificate {
                    height: cert_height,
                    header: cert_header,
                    signature,
                };
                if !cert.verify_with(&signer, checkpoint_height, kind, self.memos) {
                    continue;
                }
                let cost = 180
                    + 4
                    + mining.transaction.len()
                    + 9
                    + 32 * mining.path.siblings.len()
                    + 2
                    + 80 * (cert_height - mined_height) as usize;
                let progress = mined_height - checkpoint_height.max(prev_height);
                let score = route_score(cost, progress);
                if score >= best_score {
                    continue;
                }
                best_score = score;
                best = Some(ProofLink {
                    certificate: cert,
                    mining: mining.clone(),
                    ancestors: Vec::new(),
                });
                predecessor = Some(signer);
            }
            let (Some(mut link), Some(next_needed)) = (best, predecessor) else {
                return Err(ProofError("no B-only route within proof budget").into());
            };
            for h in mined_height..link.certificate.height {
                let ancestor = self.ctx.ancestor_below(self.tip, h)?;
                link.ancestors.push(self.source.header(ancestor).map_err(view_err)?);
            }
            remaining -= link.ancestors.len();
            later = link.certificate.height;
            needed = next_needed;
            links.push(link);
        }
        Ok(Some(Route {
            links,
            needed,
        }))
    }

    // Core: v24.0.7 src/rpc/quorums.cpp:1500
    pub fn chainlock_reader<C: CarrierSource>(
        &self,
        v20_height: i32,
        source: C,
    ) -> CoinbaseClReader<C> {
        let tip_h = self
            .ctx
            .height(self.tip)
            .unwrap_or_else(|_| self.mined.chain().header(self.tip).height);
        CoinbaseClReader::new(i32::try_from(tip_h).unwrap_or(i32::MAX), v20_height, source)
    }

    // Core: v24.0.7 src/llmq/quorumproofs.cpp:663-689, :732-746
    pub fn build<C: CarrierSource>(
        &self,
        chainlocks: &mut CoinbaseClReader<C>,
        checkpoint: Option<BlockId>,
        target: &ChainLockTarget,
    ) -> Result<Option<QuorumProofChain>, ProofBuildError<E>> {
        let target_index = u32::try_from(target.height)
            .ok()
            .map(|h| self.ctx.chain().ancestor(self.tip, h))
            .transpose()
            .map_err(view_err)?
            .flatten();
        let (Some(checkpoint), Some(target_index)) = (checkpoint, target_index) else {
            return Err(ProofError("checkpoint/target not on chain").into());
        };
        let target_height = self.ctx.height(target_index)?;
        require(
            self.on_branch(checkpoint)? && self.ctx.height(checkpoint)? < target_height,
            "checkpoint/target not on chain",
        )?;
        require(
            self.ctx.hash(target_index)? == target.block_hash,
            "target ChainLock block mismatch",
        )?;
        let anchor = self.state_at(Some(checkpoint))?;
        let seeds = self.active_commitments(Some(checkpoint))?;
        let kind = self.ctx.params().consensus.llmq_type_chain_locks;
        let (mut seed_hashes, mut seed_leaves) = (BTreeSet::new(), Vec::with_capacity(seeds.len()));
        for s in &seeds {
            seed_leaves.push(commitment_hash(s));
            if s.llmq_type() == kind && s.version() >= 3 {
                seed_hashes.insert(s.quorum_hash());
            }
        }
        let target_sig =
            BlsEagerSig::decode(&target.signature, BlsSchemeSource::Version(BlsSchemeKind::Basic))
                .map_err(|_| HistoricalClError::InvalidSignature)?;
        let target_cert = ProofCertificate {
            height: target_height,
            header: self.source.header(target_index).map_err(view_err)?,
            signature: target_sig,
        };
        let needed = self
            .chainlock_signing_commitment(target.height)?
            .ok_or(ProofError("target signer unavailable"))?;
        let Some(mut routed) =
            self.route(chainlocks, checkpoint, target_height, &seed_hashes, needed)?
        else {
            return Ok(None);
        };
        routed.links.reverse();
        let (mut seed, mut seed_path) = (Vec::new(), ProofMerklePath::default());
        for (i, s) in seeds.iter().enumerate() {
            if s.llmq_type() == kind && s.quorum_hash() == routed.needed.quorum_hash() {
                write_commitment(s, &mut seed);
                seed_path = ProofMerklePath::build(&seed_leaves, i as u32)?;
                break;
            }
        }
        let final_block = self
            .source
            .read_block(target_index)
            .map_err(view_err)?
            .ok_or(ProofError("final block unavailable"))?;
        let proof = QuorumProofChain {
            anchor,
            seed,
            seed_path,
            links: routed.links,
            target: target_cert,
            coinbase: ProofTransaction::build(&final_block, 0)?,
        };
        require(
            proof.verify_with(&proof.anchor, self.memos)? == self.state_at(Some(target_index))?,
            "constructed proof does not match chain",
        )?;
        let _ = proof.encode()?;
        Ok(Some(proof))
    }

    // Core: v24.0.7 src/rpc/quorums.cpp:1501-1546
    pub fn generate<C: CarrierSource>(
        &self,
        chainlocks: &mut CoinbaseClReader<C>,
        checkpoint: BlockId,
        minimum: i32,
        best: Option<&ChainLockTarget>,
    ) -> Result<Generated, ProofBuildError<E>> {
        let tip_height = i64::from(self.ctx.height(self.tip)?);
        let cp_height = i64::from(self.ctx.height(checkpoint)?);
        let start = i64::from(minimum).max(cp_height + 1);
        require(start <= tip_height, "No archived certificate within search budget")?;
        let maximum = tip_height.min(start + MAX_PROOF_HEADERS as i64).min(i64::from(i32::MAX));
        let (tip_i32, max_i32) = (i32::try_from(tip_height).unwrap_or(i32::MAX), maximum as i32);
        let mut next = start;
        while next <= maximum {
            let entry = if minimum == 0 {
                chainlocks.read(tip_i32)?
            } else {
                chainlocks.find(next as i32, max_i32)?
            };
            let mut chosen = match entry {
                Some(e) => Some((
                    ChainLockTarget {
                        height: e.height,
                        block_hash: e.block_hash,
                        signature: e.signed(self.ctx.bls(), self.memos)?,
                    },
                    e.carrier.id,
                )),
                None => None,
            };
            let cur_h = chosen.as_ref().map_or(0, |(t, _)| t.height);
            if (minimum == 0 || chosen.is_none())
                && let Some(live) = best
                && let Ok(live_h) = u32::try_from(live.height)
                && let Some(live_id) =
                    self.ctx.chain().ancestor(self.tip, live_h).map_err(view_err)?
                && self.ctx.hash(live_id)? == live.block_hash
                && i64::from(live.height) >= next
                && live.height > cur_h
                && (minimum == 0 || i64::from(live.height) <= maximum)
            {
                chosen = Some((*live, live_id));
            }
            let Some((target_sig, guard)) = chosen.filter(|(t, _)| i64::from(t.height) > cp_height)
            else {
                return Err(ProofError("No archived certificate within search budget").into());
            };
            let target = self.ctx.ancestor_below(self.tip, target_sig.height.cast_unsigned())?;
            if let Some(proof) = self.build(chainlocks, Some(checkpoint), &target_sig)? {
                return Ok(Generated {
                    proof,
                    target,
                    target_guard: guard,
                });
            }
            if minimum == 0 {
                break;
            }
            next = i64::from(target_sig.height) + 1;
        }
        Err(ProofError("No bridge to snapshot within search budget").into())
    }

    // Core: v24.0.7 src/rpc/quorums.cpp:1548-1581
    pub fn records(
        &self,
        target: BlockId,
        quorum: Option<(QuorumHash, u8)>,
        node_count: u8,
    ) -> Result<Vec<ProofProjection>, ProofBuildError<E>> {
        let mut records = Vec::new();
        if let Some((hash, llmq_type)) = quorum {
            let commitments = self.active_commitments(Some(target))?;
            let leaves: Vec<[u8; 32]> = commitments.iter().map(commitment_hash).collect();
            let Some((i, commitment)) = commitments
                .iter()
                .enumerate()
                .find(|(_, c)| c.quorum_hash() == hash && c.llmq_type().to_base() == llmq_type)
            else {
                return Err(ProofError("Requested quorum is not in the target root").into());
            };
            let mut leaf = Vec::new();
            write_commitment(commitment, &mut leaf);
            records.push(ProofProjection {
                kind: 0,
                leaf,
                path: ProofMerklePath::build(&leaves, i as u32)?,
            });
        }
        if node_count > 0 {
            let MasternodeLeaves {
                sml,
                leaves,
            } = self.masternode_leaves_at(Some(target))?;
            let mut included = 0u8;
            for (i, entry) in sml.iter().enumerate() {
                if included >= node_count {
                    break;
                }
                if !entry.is_valid
                    || entry.confirmed_hash.as_bytes() == &[0u8; 32]
                    || !entry.mn_type.is_evo()
                {
                    continue;
                }
                let mut leaf = Vec::new();
                entry.write_hashed(&mut leaf);
                records.push(ProofProjection {
                    kind: 1,
                    leaf,
                    path: ProofMerklePath::build(&leaves, i as u32)?,
                });
                included += 1;
            }
            require(included > 0, "No eligible EvoNode records at target")?;
        }
        Ok(records)
    }
}

#[allow(
    clippy::float_arithmetic,
    reason = "Core v24.0.7 src/llmq/quorumproofs.cpp:717 double heuristic score"
)]
fn route_score(cost: usize, progress: u32) -> f64 {
    (cost as f64) / f64::from(progress)
}

#[derive(Clone)]
struct ScannedCommitment(BlockId, Arc<P2pCommitment>);

impl ScanEntry for ScannedCommitment {
    fn base(&self) -> BlockId {
        self.0
    }
    fn quorum_hash(&self) -> QuorumHash {
        self.1.quorum_hash()
    }
    fn quorum_index(&self) -> i16 {
        self.1.quorum_index().unwrap_or(0)
    }
}

struct Materializer<'a, E>(&'a QuorumProofBuilder<'a, E>);

impl<E: From<BrokenInvariant>> QuorumMaterializer for Materializer<'_, E> {
    type Quorum = ScannedCommitment;
    type Error = E;

    // Core: v24.0.7 src/llmq/quorumsman.cpp:432-444; src/llmq/blockprocessor.cpp:731-740
    fn get_quorum(
        &mut self,
        llmq_type: LlmqType,
        base: BlockId,
        _populate_cache: bool,
    ) -> Result<Option<Self::Quorum>, LlmqError<E>> {
        let found = self.0.mined_for(llmq_type, base).map_err(MemberError::View)?;
        Ok(found.filter(|(qc, _)| !qc.is_null()).map(|(qc, _)| ScannedCommitment(base, qc)))
    }
}
