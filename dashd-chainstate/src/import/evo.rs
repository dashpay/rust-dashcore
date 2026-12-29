//! The evo part of the import: Core's evodb rows into this store's (CH6b).
//!
//! Core keeps a masternode list as a diff per block and a snapshot every 576 blocks, the credit
//! pool every 576 blocks, and the mined commitments, hard-fork signals and quorum snapshots whole.
//! This store keeps a list record and the credit records of every block, so
//! [`EvoImport::finish`] walks the best chain from the first DIP0003 block and makes the rows that
//! connecting each block makes:
//! - the lists by applying Core's diffs. Each of Core's snapshots must be the list so reached, and
//!   the last list must have the merkle root in the tip's coinbase. Of what that root leaves out,
//!   the source report has the most, such as payout scripts and PoSe scores. It does not have the
//!   hash a quorum's members are scored by, which must be the one made from the confirmed hash in
//!   each masternode a diff adds or changes, nor the internal ids. Those can differ between nodes,
//!   and are Core's word alone since its last snapshot. A payout script must be P2PKH or P2SH, as
//!   the report has only its address.
//!   The count of masternodes ever registered is Core's word at a snapshot. Between two, a block
//!   that is read counts its registrations, and any other only those its diff shows: a masternode
//!   whose collateral is spent in the block that registers it is in no diff. Every block after a
//!   snapshot near V20, or after the tip's last, is read, so the count at the tip is Core's;
//! - the credit pool and the signals from the blocks since V20 and those of the pool's window
//!   before it. Each of Core's own rows must be the one so made, except
//!   that Core keeps a signal which has expired under the present deployments in the rows it wrote
//!   under earlier ones;
//! - the commitments from Core's rows, whose mining and base blocks must be in the chain, with one
//!   height row each. Every block that a row names is read, and must have mined those rows. Below
//!   the blocks read for the count, a block none of whose commitments has a row passes;
//! - the quorum snapshots by drawing the members of every rotated cycle again. Each of Core's rows
//!   must be the one so made, and one that is missing is made.
//!
//! Core keeps the rows of blocks it disconnected; those are dropped. A node reads such a block's
//! rows only once the block connects again, which writes them.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::Arc;

use dash_consensus::BlockId;
use dash_consensus::ctx::{
    ChainAncestry, Deployment, DeploymentPos, DeploymentView, HeaderCtx, bls_ctx_for_block,
};
use dash_consensus::deployments::{
    Deployments, EhfSignals, VERSIONBITS_NUM_BITS, VersionBitsCache,
};
use dash_consensus::hash::HashWriter;
use dash_consensus::primitives::{Block as FullBlock, P2pCommitment, decode_block};
use dash_dml::codec::core_disk::{decode_diff_d4, decode_list_s3};
use dash_dml::creditpool::{ConnectAt, CreditBlockData, CreditPool, PoolEras, connect_records};
use dash_dml::mnhf::{MnhfManager, MnhfView};
use dash_dml::specialtx::trivial::is_valid_payout_script;
use dash_dml::store::{MemEvoStore, MinedCommitmentRecord};
use dash_dml::{DmlDelta, EvoDelta, MnCold, MnList, MnListDiffRecord, merkle_root_mn_list_full};
use dash_evo::cbtx::{CoinbaseFacts, check_mn_list_root};
use dash_evo::llmq::{
    CompleteChain, LlmqCtx, LlmqError, LlmqSource, PREVIOUS_CYCLES, QuorumSnapshot, SnapshotRows,
    WORK_DIFF_DEPTH, is_quorum_rotation_enabled, members_uncached,
};
use dash_num::{Arith256, CompactTarget};
use dash_params::{BuriedDeployment, ChainSetup, LlmqParams, LlmqType};
use dash_primitives::{QuorumHash, SpecialPayload, TxType};
use dash_types::Numeric as _;

use super::*;
use crate::evo::codec::{encode_quorum_snapshot, quorum_snapshot_key, split_mined_key};
use crate::evo::{EvoCf, EvoCodec};

/// How often Core stores a list and a credit pool.
// Core: evo/deterministicmns.h DISK_SNAPSHOT_PERIOD, evo/creditpool.h at v24.0.7
const SNAPSHOT_PERIOD: u32 = 576;

/// How many of the last blocks have their undo records read whole: about a day's, more than a
/// start verifies or pruning keeps. A reorganization below them reads each record's checksum too.
const UNDO_CHECKED: usize = 576;

/// What [`EvoImport::finish`] asks the source for as it walks the chain.
pub trait EvoSource {
    type Error: From<ImportError>;

    /// Core's stored masternode list after `block` (`CDeterministicMNList`), where it has one.
    fn list_snapshot(&mut self, block: &BlockHash) -> Result<Option<Vec<u8>>, Self::Error>;

    /// The bytes of the block stored at `place`.
    fn block(&mut self, place: &StoredBlock) -> Result<Vec<u8>, Self::Error>;

    /// Told of each block the walk has passed.
    fn walked(&mut self, height: u32, tip: u32) {
        let _ = (height, tip);
    }

    /// Checks that the undo record at `place` is the one of a block on `prev`, by its checksum.
    fn check_undo(&mut self, place: &StoredBlock, prev: &BlockHash) -> Result<(), Self::Error>;
}

/// The chain from genesis to the tip; a block's id is its height.
struct BestChain(Vec<BestBlock>);

struct BestBlock {
    hash: BlockHash,
    version: i32,
    time: u32,
    bits: u32,
    n_tx: u32,
    place: StoredBlock,
}

impl BestChain {
    fn tip(&self) -> u32 {
        self.0.len() as u32 - 1
    }

    fn at(&self, height: u32) -> &BestBlock {
        &self.0[height as usize]
    }
}

impl ChainAncestry for BestChain {
    /// The chain work is left out: nothing here compares it.
    fn header(&self, id: BlockId) -> HeaderCtx {
        let block = self.at(id.0);
        // Core: chain.h CBlockIndex::GetMedianTimePast at v24.0.7
        let mut times: Vec<u32> =
            (id.0.saturating_sub(10)..=id.0).map(|height| self.at(height).time).collect();
        times.sort_unstable();
        HeaderCtx {
            height: id.0,
            hash: block.hash,
            time: block.time,
            bits: CompactTarget::new(block.bits),
            version: block.version,
            mtp: i64::from(times[times.len() / 2]),
            chain_work: Arith256::default(),
        }
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Option<BlockId> {
        (height <= id.0).then_some(BlockId(height))
    }

    fn prev(&self, id: BlockId) -> Option<BlockId> {
        id.0.checked_sub(1).map(BlockId)
    }
}

/// An import taking the evo database's rows, in any order.
pub struct EvoImport<'a, E: KvEngine> {
    out: Writer<'a, E>,
    params: &'a ChainSetup,
    codec: EvoCodec,
    blocks: HashMap<BlockHash, Block>,
    chain: BestChain,
    diffs: HashMap<BlockHash, Box<[u8]>>,
    pools: HashMap<BlockHash, Box<[u8]>>,
    /// Each block's row and whether it is a legacy one.
    signals: HashMap<BlockHash, (bool, Box<[u8]>)>,
    /// The commitments each height mined.
    mined: BTreeMap<u32, Vec<MinedCommitmentRecord>>,
    /// Core's height rows: the base height by type, quorum index and mining height.
    mined_at: BTreeMap<(u8, Option<i32>, u32), i32>,
    quorum_snapshots: HashMap<[u8; 32], Box<[u8]>>,
}

fn inconsistent<T>(detail: String) -> Result<T> {
    Err(ImportError::Inconsistent(detail))
}

impl<'a, E: KvEngine> EvoImport<'a, E> {
    pub(super) fn new(
        out: Writer<'a, E>,
        blocks: HashMap<BlockHash, Block>,
        tip: &BlockHash,
        params: &'a ChainSetup,
        codec: EvoCodec,
    ) -> Self {
        let mut chain = Vec::new();
        let mut hash = *tip;
        while let Some(block) = blocks.get(&hash) {
            chain.push(BestBlock {
                hash,
                version: block.version,
                time: block.time,
                bits: block.bits,
                n_tx: block.n_tx,
                place: block.place().expect("checked: the best chain's data is stored"),
            });
            hash = block.prev;
        }
        chain.reverse();
        Self {
            out,
            params,
            codec,
            blocks,
            chain: BestChain(chain),
            diffs: HashMap::new(),
            pools: HashMap::new(),
            signals: HashMap::new(),
            mined: BTreeMap::new(),
            mined_at: BTreeMap::new(),
            quorum_snapshots: HashMap::new(),
        }
    }

    /// `block`'s height, if it is in the best chain.
    fn height(&self, block: &BlockHash) -> Option<u32> {
        let height = self.blocks.get(block)?.height;
        self.chain.0.get(height as usize).is_some_and(|b| b.hash == *block).then_some(height)
    }

    /// What `block` changed in the masternode list (`CDeterministicMNListDiff`).
    pub fn put_list_diff(&mut self, block: BlockHash, value: &[u8]) {
        if self.height(&block).is_some() {
            self.diffs.insert(block, value.into());
        }
    }

    /// The credit pool after `block` (`CCreditPool`).
    pub fn put_credit_pool(&mut self, block: BlockHash, value: &[u8]) {
        if self.height(&block).is_some() {
            self.pools.insert(block, value.into());
        }
    }

    /// The hard-fork signals known after `block`. A `legacy` row gives way to one that is not.
    pub fn put_signals(&mut self, block: BlockHash, legacy: bool, value: &[u8]) {
        if self.height(&block).is_some()
            && !(legacy && self.signals.get(&block).is_some_and(|(old, _)| !old))
        {
            self.signals.insert(block, (legacy, value.into()));
        }
    }

    /// A quorum snapshot (`CQuorumSnapshot`) under the hash of its type and cycle base.
    pub fn put_quorum_snapshot(&mut self, key: [u8; 32], value: &[u8]) {
        self.quorum_snapshots.insert(key, value.into());
    }

    /// A height row: the block at `mined_height` mined a commitment for the quorum based at
    /// `base_height`.
    pub fn put_mined_at(
        &mut self,
        llmq_type: u8,
        index: Option<i32>,
        mined_height: u32,
        base_height: i32,
    ) {
        self.mined_at.insert((llmq_type, index, mined_height), base_height);
    }

    /// A mined commitment: Core's `CFinalCommitment`, then the hash of the block that mined it.
    pub fn put_mined(&mut self, llmq_type: u8, quorum: [u8; 32], value: &[u8]) -> Result<()> {
        let bad = |detail: String| ImportError::Row {
            what: "mined commitment",
            row: format!("of type {llmq_type} for {}", BlockHash::from(quorum)),
            detail,
        };
        let mut rest = value;
        let commitment = P2pCommitment::decode(&mut rest).map_err(|e| bad(e.to_string()))?;
        let block = <[u8; 32]>::try_from(rest)
            .map(BlockHash::from)
            .map_err(|_| bad(format!("{} bytes after the commitment", rest.len())))?;
        let mut canonical = Vec::new();
        commitment.write_core(&mut canonical);
        if canonical != value[..value.len() - rest.len()] {
            return Err(bad("not the encoding of its value".into()));
        }
        let quorum_hash = QuorumHash::from(quorum);
        let of = commitment.llmq_type();
        if of.to_base() != llmq_type || commitment.quorum_hash() != quorum_hash {
            return Err(bad("the commitment is another quorum's".into()));
        }
        if commitment.is_null() || self.params.consensus.llmq(of).is_none() {
            return Err(bad("no commitment this chain mines".into()));
        }
        let height = self
            .height(&block)
            .ok_or_else(|| bad(format!("mined by {block}, which is not in the best chain")))?;
        let base = self
            .height(&BlockHash::from(quorum))
            .filter(|base| *base < height)
            .ok_or_else(|| bad(format!("its base is not in the best chain below {height}")))?;
        self.mined.entry(height).or_default().push(MinedCommitmentRecord {
            llmq_type: of,
            quorum_hash,
            base_height: base,
            rotation_index: commitment.quorum_index(),
            commitment: Arc::new(commitment),
        });
        Ok(())
    }

    /// Ends the evo rows: walks the chain and writes this store's, then begins the coins.
    pub fn finish<S: EvoSource>(mut self, source: &mut S) -> Result<CoinsImport<'a, E>, S::Error> {
        self.pair_height_rows()?;
        let height = self.chain.tip();
        for of in (1..=height).rev().take(UNDO_CHECKED) {
            source.check_undo(&self.chain.at(of).place, &self.chain.at(of - 1).hash)?;
        }
        let masternodes = self.walk(source)?;
        Ok(CoinsImport::new(self.out, self.chain.at(height).hash, masternodes, height))
    }

    /// Each commitment has its height row, and no height row is without one.
    fn pair_height_rows(&mut self) -> Result<()> {
        for (&height, records) in &self.mined {
            for record in records {
                let index = record.rotation_index.map(i32::from);
                let row = self.mined_at.remove(&(record.llmq_type.to_base(), index, height));
                if row.is_none_or(|base| i64::from(base) != i64::from(record.base_height)) {
                    return inconsistent(format!(
                        "the commitment for quorum {} at height {}, mined at {height}, has the \
                         height row {row:?}",
                        record.quorum_hash, record.base_height
                    ));
                }
            }
        }
        match self.mined_at.len() {
            0 => Ok(()),
            n => inconsistent(format!("evodb has {n} quorum height rows with no commitment")),
        }
    }

    /// The list after the tip.
    fn walk<S: EvoSource>(&mut self, source: &mut S) -> Result<Arc<MnList>, S::Error> {
        let Self {
            out,
            params,
            codec,
            chain,
            diffs,
            pools,
            signals,
            mined,
            quorum_snapshots,
            ..
        } = self;
        let (params, chain, tip) = (*params, &*chain, chain.tip());
        let (manager, versionbits, no_rows) =
            (MnhfManager::new(), VersionBitsCache::new(), MemEvoStore::new());
        let store = no_rows.view(chain);
        let mnhf = MnhfView {
            manager: &manager,
            params,
            chain,
            store: &store,
        };
        let deployments = Deployments::new(params, chain, &mnhf, &versionbits);
        let buried = |id, deployment| deployments.active_at(id, Deployment::Buried(deployment));

        let first = params.consensus.deployment_height(BuriedDeployment::Dip0003).to_u32().max(1);
        // Core never connects genesis, so with DIP0003 active there its list is made up.
        // Core: evo/deterministicmns.cpp:883-888 at v24.0.7
        let mut list = Arc::new(if buried(BlockId(0), BuriedDeployment::Dip0003) {
            MnList::new(chain.at(0).hash, 0, 0)
        } else {
            MnList::default_pre_dip3()
        });
        let mut cycles = Cycles::new(params, first);
        let mut pool = CreditPool::default();
        let counted = counted_from(params, tip);
        let period = u32::try_from(params.credit_pool_period_blocks).unwrap_or(0).max(1);
        // The credit data of the window: the blocks `period` to 1 below the next.
        let mut window: VecDeque<CreditBlockData> = VecDeque::new();
        for height in first..=tip {
            let (id, at) = (BlockId(height), chain.at(height));
            let fault = |detail: String| {
                ImportError::Inconsistent(format!("block {} at height {height}: {detail}", at.hash))
            };
            let v20 = buried(id, BuriedDeployment::V20);
            let read = height > counted || height == tip || mined.contains_key(&height);
            let block = if read {
                Some(read_block(at, &source.block(&at.place)?).map_err(fault)?)
            } else {
                None
            };

            let periodic = height.is_multiple_of(SNAPSHOT_PERIOD);
            let snapshot = periodic || height == first;
            let theirs = if snapshot {
                source.list_snapshot(&at.hash)?
            } else {
                None
            };
            if theirs.is_none() && periodic {
                return Err(fault("evodb has no masternode list".into()).into());
            }
            let diff = diffs
                .remove(&at.hash)
                .ok_or_else(|| fault("evodb has no masternode list diff".into()))?;
            let registered = block.as_ref().map_or(0, registrations);
            let (record, next) =
                next_list(&list, at.hash, height, &diff, registered, theirs.as_deref())
                    .map_err(fault)?;
            list = Arc::new(next);
            for (llmq_type, snapshot) in cycles
                .connect(params, chain, &deployments, id, &list, block.as_ref())
                .map_err(|e| fault(format!("its quorum members: {e}")))?
            {
                let ours = snapshot.as_ref().map(encode_quorum_snapshot);
                let theirs = quorum_snapshots.remove(&core_snapshot_key(llmq_type, &at.hash));
                if theirs.is_some() && theirs.as_deref() != ours.as_deref() {
                    let detail = "evodb's quorum snapshot is not the one its lists make";
                    return Err(fault(detail.into()).into());
                }
                if let Some(row) = ours {
                    out.put(cf("llmq_snapshot"), &quorum_snapshot_key(llmq_type, &at.hash), &row)?;
                }
            }

            let mut delta = EvoDelta {
                block: at.hash,
                height,
                dml: Some(DmlDelta {
                    block: at.hash,
                    height: height as i32,
                    record: Arc::new(record),
                    snapshot: snapshot.then(|| Arc::clone(&list)),
                }),
                mined_commitments: mined.remove(&height).unwrap_or_default(),
                // As of a block with no unlock; a coinbase has no balance before V20.
                credit_data: Some(CreditBlockData::default()),
                credit_pool: None,
                mnhf_signals: None,
                erased_mined: Vec::new(),
                evo_tip: Some(at.hash),
            };
            if let Some(block) = &block {
                check_commitments(block, &delta.mined_commitments).map_err(fault)?;
                let v24 = deployments
                    .try_active_after(chain.prev(id), Deployment::Versionbits(DeploymentPos::V24))
                    .map_err(|e| fault(e.to_string()))?;
                let connect_at = ConnectAt {
                    dip3: true,
                    v20,
                    eras: PoolEras {
                        v24,
                        withdrawals: buried(id, BuriedDeployment::Withdrawals),
                    },
                };
                // The window starts below DIP0003 while it is not full.
                let start = (height >= period).then(|| {
                    let full = window.len() == period as usize;
                    window.front().filter(|_| full).copied().unwrap_or_default()
                });
                let records = connect_records(block, connect_at, &pool, start.as_ref());
                delta.credit_data = records.data;
                delta.credit_pool = records.pool.map(Arc::new);
            }
            if let (Some(made), Some(block)) = (&delta.credit_pool, &block) {
                pool = (**made).clone().map_err(|e| fault(format!("the credit pool: {e:?}")))?;
                if let Some(row) = pools.remove(&at.hash)
                    && !is_encoding(&row, |out| pool.encode(out))
                {
                    return Err(fault("evodb's credit pool is not the blocks'".into()).into());
                }
                let row = mnhf
                    .process_block(block, id, false)
                    .map_err(|e| fault(format!("the hard-fork signals: {e:?}")))?
                    .row
                    .expect("V20 is active");
                let mn_rr = buried(id, BuriedDeployment::MnRr);
                match signals.remove(&at.hash).filter(|(legacy, _)| !(*legacy && mn_rr)) {
                    Some((_, theirs)) if !same_signals(&deployments, id, height, &theirs, &row) => {
                        let detail = "evodb's hard-fork signals are not the blocks'";
                        return Err(fault(detail.into()).into());
                    }
                    None if height == tip => {
                        return Err(fault("evodb has no hard-fork signals".into()).into());
                    }
                    _ => {}
                }
                delta.mnhf_signals = Some(row);
            }
            if window.len() == period as usize {
                window.pop_front();
            }
            window.push_back(delta.credit_data.unwrap_or_default());
            if let Some(block) = block.as_ref().filter(|_| height == tip) {
                check_root(block, &list).map_err(fault)?;
            }
            let rows = codec.rows(&delta).map_err(|e| fault(e.to_string()))?;
            for (kind, block, value) in &rows.by_hash {
                out.put(EvoCf::cf(*kind), kind.key(block).as_bytes(), value)?;
            }
            for (key, value) in rows.mined.iter().chain(&rows.index) {
                let (family, key) = split_mined_key(key);
                out.put(family.cf(), key, value)?;
            }
            source.walked(height, tip);
        }
        let left = [
            ("masternode list diffs", diffs.len()),
            ("credit pools", pools.len()),
            ("mined commitments", mined.len()),
        ];
        if let Some((what, n)) = left.into_iter().find(|(_, n)| *n > 0) {
            let detail = format!("evodb has {n} {what} the best chain has no place for");
            return Err(ImportError::Inconsistent(detail).into());
        }
        Ok(list)
    }
}

/// The key of Core's row for the quorum snapshot of `cycle_base`.
///
/// Core stores one for each block it checks at a cycle base, past the check's rollback, so a node
/// that makes block templates has rows of blocks no index has. Those are dropped too.
// Core: llmq/snapshot.cpp:299-329, llmq/blockprocessor.cpp:224, validation.cpp:4954 at v24.0.7
fn core_snapshot_key(llmq_type: LlmqType, cycle_base: &BlockHash) -> [u8; 32] {
    let mut key = HashWriter::new();
    key.input(&[llmq_type.to_base()]);
    key.input(cycle_base.as_bytes());
    key.finish()
}

/// What the rotated cycles draw their members from, as the walk passes it.
struct Cycles<'a> {
    rotating: Vec<(LlmqType, &'a LlmqParams)>,
    works: WorkBlocks,
    snapshots: Snapshots,
}

/// The list after each work block of the last cycles, and its coinbase if the block was read.
struct WorkBlocks {
    /// The first DIP0003 block, where the walk starts.
    first: u32,
    blocks: BTreeMap<BlockId, (Arc<MnList>, Option<CoinbaseFacts>)>,
}

struct Snapshots(HashMap<(LlmqType, BlockHash), QuorumSnapshot>);

impl LlmqSource<MnList> for WorkBlocks {
    type Error = Infallible;

    /// Below DIP0003 the empty list: a cycle's first block can be the first DIP0003 block.
    // Core: evo/deterministicmns.cpp:830-832 at v24.0.7
    fn mn_list(&self, at: BlockId) -> Result<Option<Arc<MnList>>, Infallible> {
        if at.0 < self.first {
            return Ok(Some(Arc::new(MnList::default_pre_dip3())));
        }
        Ok(self.blocks.get(&at).map(|(list, _)| Arc::clone(list)))
    }

    fn coinbase_facts(&self, at: BlockId) -> Result<Option<CoinbaseFacts>, Infallible> {
        Ok(self.blocks.get(&at).and_then(|(_, facts)| facts.clone()))
    }
}

impl SnapshotRows for Snapshots {
    type Error = Infallible;

    fn get(
        &self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
    ) -> Result<Option<QuorumSnapshot>, Infallible> {
        Ok(self.0.get(&(llmq_type, *cycle_base)).cloned())
    }

    fn store(
        &mut self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
        snapshot: &QuorumSnapshot,
    ) -> Result<(), Infallible> {
        self.0.insert((llmq_type, *cycle_base), snapshot.clone());
        Ok(())
    }
}

impl<'a> Cycles<'a> {
    fn new(params: &'a ChainSetup, first: u32) -> Self {
        Self {
            rotating: params
                .consensus
                .llmq_params()
                .filter(|(_, llmq)| llmq.use_rotation)
                .collect(),
            works: WorkBlocks {
                first,
                blocks: BTreeMap::new(),
            },
            snapshots: Snapshots(HashMap::new()),
        }
    }

    /// Takes the block `id` with the list after it. For each type of which it begins a rotated
    /// cycle: the snapshot connecting it stores, or `None` where it stores none.
    // Core: llmq/blockprocessor.cpp:35-44 at v24.0.7 PreComputeQuorumMembers
    fn connect(
        &mut self,
        params: &ChainSetup,
        chain: &BestChain,
        deployments: &dyn DeploymentView,
        id: BlockId,
        list: &Arc<MnList>,
        block: Option<&FullBlock>,
    ) -> Result<Vec<(LlmqType, Option<QuorumSnapshot>)>, String> {
        let height = id.0;
        let interval = |llmq: &LlmqParams| u32::from(llmq.dkg_interval).max(1);
        let begins = |at: u32, llmq| at.is_multiple_of(interval(llmq));
        if self.rotating.iter().any(|(_, llmq)| begins(height + WORK_DIFF_DEPTH, llmq)) {
            let facts = block.map(|block| CoinbaseFacts::of(Some(block)));
            self.works.blocks.insert(id, (Arc::clone(list), facts));
            let longest = self.rotating.iter().map(|(_, llmq)| interval(llmq)).max().unwrap_or(1);
            // A cycle more than is read: another type's work block may be the newest.
            let oldest = height.saturating_sub((PREVIOUS_CYCLES as u32 + 1) * longest);
            self.works.blocks = self.works.blocks.split_off(&BlockId(oldest));
        }
        let complete = CompleteChain::<Infallible>::new(chain);
        let bls = bls_ctx_for_block(params, height);
        let ctx = LlmqCtx::new(params, &complete, deployments, bls).map_err(|e| e.to_string())?;
        let error = |e: LlmqError<Infallible>| e.to_string();
        let hash = chain.at(height).hash;
        let mut begun = Vec::new();
        for &(llmq_type, llmq) in &self.rotating {
            if begins(height, llmq) && is_quorum_rotation_enabled(&ctx, llmq, id).map_err(error)? {
                members_uncached(&ctx, &self.works, &mut self.snapshots, llmq_type, id)
                    .map_err(error)?;
                begun.push((llmq_type, self.snapshots.0.get(&(llmq_type, hash)).cloned()));
            }
        }
        Ok(begun)
    }
}

/// Whether `write` makes `row`.
fn is_encoding(row: &[u8], write: impl FnOnce(&mut Vec<u8>)) -> bool {
    let mut made = Vec::with_capacity(row.len());
    write(&mut made);
    made == row
}

/// The block at `at`, whole and with the transactions its header commits to.
fn read_block(at: &BestBlock, mut bytes: &[u8]) -> Result<FullBlock, String> {
    let block = decode_block(&mut bytes).map_err(|e| e.to_string())?.into_value();
    if !bytes.is_empty() || block.hash() != at.hash {
        return Err("the block file holds another block".into());
    }
    if block.merkle() != (block.header().raw().merkle_root(), false) {
        return Err("its transactions are not those of its merkle root".into());
    }
    if block.txs().len() as u64 != u64::from(at.n_tx) {
        return Err(format!(
            "the block index counts {} transactions, and it has {}",
            at.n_tx,
            block.txs().len()
        ));
    }
    Ok(block)
}

/// What `cold` has that no provider transaction leaves in a list, and that the source report may
/// not show: it has a legacy script's address only, and of a shared masternode neither the owner
/// key nor the payouts.
// Core: evo/providertx.cpp:21-24, :330-345, evo/specialtxman.cpp:1482-1490,
//       evo/core_write.cpp:165-186 at v24.0.7
fn cold_fault(cold: &MnCold) -> Option<&'static str> {
    let bad = |script: &[u8]| !is_valid_payout_script(script);
    let set_and_bad = |script: &[u8]| !script.is_empty() && bad(script);
    if set_and_bad(&cold.script_payout)
        || cold.payouts.iter().any(|payout| bad(payout.script_payout().as_bytes()))
        || cold
            .shares
            .iter()
            .any(|s| bad(s.script_refund().as_bytes()) || set_and_bad(s.script_reward().as_bytes()))
    {
        return Some("an owner payout script that is neither P2PKH nor P2SH");
    }
    if set_and_bad(&cold.script_operator_payout) {
        return Some("an operator payout script that is neither P2PKH nor P2SH");
    }
    if cold.is_shared() {
        (!cold.payouts.is_empty() || cold.key_id_owner != Default::default())
            .then_some("shares, and an owner key or payouts beside them")
    } else {
        (cold.early_period_blocks != 0 || cold.early_penalty != 0)
            .then_some("an early period or penalty without shares")
    }
}

/// The list after a block, from its parent's and Core's `diff`, with the record of the change.
/// The block has at least `registered` registrations. `theirs` is Core's own list after it.
fn next_list(
    prev: &MnList,
    block: BlockHash,
    height: u32,
    mut diff: &[u8],
    registered: u32,
    theirs: Option<&[u8]>,
) -> Result<(MnListDiffRecord, MnList), String> {
    let decoded = decode_diff_d4(&mut diff).map_err(|e| format!("its list diff: {}", e.0))?;
    if !diff.is_empty() {
        return Err(format!("its list diff has {} trailing bytes", diff.len()));
    }
    let mut next = prev.clone();
    next.apply_diff(block, height as i32, &decoded)
        .map_err(|e| format!("its list diff does not apply: {}", e.core_message()))?;
    let updated = decoded.updated.iter().filter_map(|(id, _)| next.get_by_internal_id(*id));
    let changed = decoded.added.iter().chain(updated);
    for dmn in changed {
        if !dmn.cold.is_confirmed_hash_whole(&dmn.pro_tx_hash) {
            return Err(format!(
                "masternode {} has a confirmedHashWithProRegTxHash that its confirmedHash does \
                 not make",
                dmn.pro_tx_hash
            ));
        }
        if let Some(fault) = cold_fault(&dmn.cold) {
            return Err(format!("masternode {} has {fault}", dmn.pro_tx_hash));
        }
    }
    // A masternode registered and spent in one block took an id, and is in no diff.
    let mut total = prev.total_registered().saturating_add(registered);
    if let Some(mut bytes) = theirs {
        let theirs = decode_list_s3(&mut bytes).map_err(|e| format!("its list: {}", e.0))?;
        let ids = |list: &MnList| {
            list.iter().map(|dmn| (dmn.pro_tx_hash, dmn.internal_id)).collect::<BTreeMap<_, _>>()
        };
        if !bytes.is_empty() || !next.is_equal(&theirs) || ids(&next) != ids(&theirs) {
            return Err("evodb's masternode list is not the one its diffs make".into());
        }
        total = total.max(theirs.total_registered());
    }
    let mut record = MnListDiffRecord::build(prev, &next);
    if total > next.total_registered() {
        record.total_registered_after = total;
        next = prev.clone();
        next.apply_record(block, &record).map_err(|e| e.core_message())?;
    }
    Ok((record, next))
}

/// The height of the last snapshot below the blocks since V20 and the credit pool's window before
/// it, or of the tip's last if that is lower. The import reads each block above it, so from there
/// on its count of registered masternodes is Core's.
pub(super) fn counted_from(params: &ChainSetup, tip: u32) -> u32 {
    let v20 = params.consensus.deployment_height(BuriedDeployment::V20).to_u32();
    let window = u32::try_from(params.credit_pool_period_blocks).unwrap_or(0).max(1);
    let read = v20.saturating_sub(window).saturating_sub(1).min(tip);
    read - read % SNAPSHOT_PERIOD
}

/// How many masternodes `block` registers.
fn registrations(block: &FullBlock) -> u32 {
    block.txs().iter().filter(|tx| tx.tx_type() == TxType::ProviderRegister).count() as u32
}

/// Whether the commitments `block` mines are `rows`. One whose bytes are a row's is not decoded:
/// that decodes three BLS points.
fn check_commitments(block: &FullBlock, rows: &[MinedCommitmentRecord]) -> Result<(), String> {
    // Core: evo/specialtx.h, llmq/commitment.h CFinalCommitmentTxPayload at v24.0.7: nVersion, nHeight
    const BEFORE_COMMITMENT: usize = 6;
    let encoded = |row: &MinedCommitmentRecord| {
        let mut bytes = Vec::new();
        row.commitment.write_core(&mut bytes);
        bytes
    };
    let encoded: Vec<_> = rows.iter().map(encoded).collect();
    let mut mined = 0;
    for tx in block.txs().iter().filter(|tx| tx.tx_type() == TxType::QuorumCommitment) {
        if let Some(bytes) = tx.extra_payload().get(BEFORE_COMMITMENT..)
            && encoded.iter().any(|row| row == bytes)
        {
            mined += 1;
            continue;
        }
        let payload = tx.payload().and_then(Result::ok);
        let Some(commitment) = payload.and_then(|p| p.commitment()).filter(|c| !c.is_null()) else {
            continue;
        };
        mined += 1;
        if !rows.iter().any(|row| *row.commitment == *commitment) {
            return Err(format!(
                "evodb has no commitment for its quorum {} of type {}",
                commitment.quorum_hash(),
                commitment.llmq_type().to_base()
            ));
        }
    }
    if mined != rows.len() {
        return Err(format!("it mines {mined} commitments, and evodb has {}", rows.len()));
    }
    Ok(())
}

/// Whether `list` has the root the coinbase of its block commits to.
fn check_root(block: &FullBlock, list: &MnList) -> Result<(), String> {
    let payload = block.txs().first().and_then(|tx| tx.payload()?.ok());
    let Some(SpecialPayload::CoinbaseCommitment(cbtx)) = payload.map(|p| p.payload()) else {
        return Err("its coinbase commits to no masternode list".into());
    };
    let root = merkle_root_mn_list_full(list).map_err(|e| e.reject_reason().to_string())?;
    check_mn_list_root(cbtx, &root)
        .map_err(|_| "the masternode list has not the merkle root of its coinbase".into())
}

/// Whether Core's row `theirs` of the block `id` at `height` holds the block's signals, `ours`, and
/// besides them only expired ones, which the next block does not take over.
// Core: evo/mnhftx.cpp:62-93 GetSignalsStage at v24.0.7
fn same_signals(
    deployments: &Deployments<'_>,
    id: BlockId,
    height: u32,
    theirs: &[u8],
    ours: &EhfSignals,
) -> bool {
    let Some(theirs) = core_signals(theirs) else {
        return false;
    };
    if theirs == *ours {
        return true;
    }
    let next = |signals: EhfSignals| {
        deployments.ehf_signals_stage_from(Some(id), |_| Ok::<_, Infallible>(signals))
    };
    ours.iter().all(|(bit, at)| theirs.get(bit) == Some(at))
        && theirs.iter().all(|(_, at)| u32::try_from(at).is_ok_and(|at| at <= height))
        && next(theirs) == next(*ours)
}

/// The signals of a row of Core's, in any order: before v24 Core wrote them in a hash table's.
// Core: versionbits.h:108 at v23.1.0, versionbits.h:113 at v24.0.7 AbstractEHFManager::Signals
fn core_signals(row: &[u8]) -> Option<EhfSignals> {
    let (&count, entries) = row.split_first()?;
    let mut signals = EhfSignals::new();
    for entry in entries.chunks(5) {
        let [bit, height @ ..] = <[u8; 5]>::try_from(entry).ok()?;
        if i32::from(bit) >= VERSIONBITS_NUM_BITS || signals.get(bit).is_some() {
            return None;
        }
        signals.insert(bit, i32::from_le_bytes(height));
    }
    (signals.len() == usize::from(count)).then_some(signals)
}

#[cfg(test)]
mod tests {
    use dash_dml::MnType;
    use dash_dml::testkit::{cold_state, list_disk_bytes};
    use dash_primitives::{CollateralShare, PayoutShare};

    use super::*;

    #[test]
    fn a_row_of_signals_is_read_in_any_order() {
        let (a, b) = ([4, 200, 0, 0, 0], [13, 0, 1, 0, 0]);
        let row = |count: u8, entries: &[[u8; 5]]| [&[count], &entries.concat()[..]].concat();
        let signals = core_signals(&row(2, &[a, b])).unwrap();
        assert_eq!(signals.iter().collect::<Vec<_>>(), [(4, 200), (13, 256)]);
        assert_eq!(core_signals(&row(2, &[b, a])), Some(signals));
        assert_eq!(core_signals(&row(0, &[])), Some(EhfSignals::new()));

        let high = [29, 0, 1, 0, 0];
        for bad in [row(2, &[a, a]), row(1, &[high]), row(1, &[a, b]), row(2, &[a]), vec![]] {
            assert_eq!(core_signals(&bad), None, "{bad:?}");
        }
        let long = [&row(1, &[a])[..], &[0]].concat();
        assert_eq!(core_signals(&long), None);
    }

    /// A list after a block counts the block's registrations, and what Core's own list counts if
    /// that is more; the record of the change carries it.
    #[test]
    fn a_registration_in_no_diff_is_counted() {
        let list =
            |hash: u8, height, total| MnList::new(BlockHash::from([hash; 32]), height, total);
        let (prev, hash) = (list(1, 10, 5), BlockHash::from([2; 32]));
        // Nothing added, updated or removed.
        let diff = [0; 3];
        for (registered, core, total) in
            [(0, None, 5), (2, None, 7), (0, Some(6), 6), (1, Some(8), 8), (2, Some(6), 7)]
        {
            let core = core.map(|total| list_disk_bytes(&list(2, 11, total)));
            let (record, next) =
                next_list(&prev, hash, 11, &diff, registered, core.as_deref()).unwrap();
            assert_eq!((record.total_registered_after, next.total_registered()), (total, total));
            let mut again = prev.clone();
            again.apply_record(hash, &record).unwrap();
            assert_eq!(again.total_registered(), total);
        }
    }

    #[test]
    fn a_masternode_the_report_does_not_show_whole_is_at_fault() {
        let p2pkh = [&[0x76, 0xa9, 20][..], &[7; 20], &[0x88, 0xac]].concat();
        let p2sh = [&[0xa9, 20][..], &[7; 20], &[0x87]].concat();
        let p2pk = [&[33, 2][..], &[7; 32], &[0xac]].concat();
        let payout = |script: &Vec<u8>| PayoutShare::new(script.clone().into(), 10_000);
        let share = |refund: &Vec<u8>, reward: &Vec<u8>| {
            CollateralShare::new(1, refund.clone().into(), reward.clone().into(), [1; 20].into())
        };
        let fault = |change: &dyn Fn(&mut MnCold)| {
            let mut cold = cold_state(1, MnType::Regular);
            change(&mut cold);
            cold_fault(&cold)
        };
        let shared = |cold: &mut MnCold| {
            cold.key_id_owner = Default::default();
            cold.shares = vec![share(&p2pkh, &vec![]), share(&p2sh, &p2pkh)];
            (cold.early_period_blocks, cold.early_penalty) = (5, 6);
        };
        for good in [&p2pkh, &p2sh] {
            assert_eq!(fault(&|c| c.script_payout = good.clone()), None);
            assert_eq!(fault(&|c| c.script_operator_payout = good.clone()), None);
            assert_eq!(fault(&|c| c.payouts = vec![payout(good)]), None);
        }
        assert_eq!(fault(&shared), None);

        let owner = Some("an owner payout script that is neither P2PKH nor P2SH");
        let operator = Some("an operator payout script that is neither P2PKH nor P2SH");
        for bad in [&p2pk, &vec![0x6a]] {
            assert_eq!(fault(&|c| c.script_payout = bad.clone()), owner);
            assert_eq!(fault(&|c| c.script_operator_payout = bad.clone()), operator);
            assert_eq!(fault(&|c| c.payouts = vec![payout(&p2pkh), payout(bad)]), owner);
            for bad in [share(bad, &vec![]), share(&p2pkh, bad)] {
                let with = |c: &mut MnCold| {
                    shared(c);
                    c.shares.push(bad.clone());
                };
                assert_eq!(fault(&with), owner);
            }
        }
        assert_eq!(fault(&|c| c.payouts = vec![payout(&vec![])]), owner);
        assert_eq!(fault(&|c| c.shares = vec![share(&vec![], &p2pkh)]), owner);
        let beside = Some("shares, and an owner key or payouts beside them");
        let without = Some("an early period or penalty without shares");
        let keyed = |c: &mut MnCold| {
            shared(c);
            c.key_id_owner = [1; 20].into();
        };
        let paying = |c: &mut MnCold| {
            shared(c);
            c.payouts = vec![payout(&p2pkh)];
        };
        assert_eq!(fault(&keyed), beside);
        assert_eq!(fault(&paying), beside);
        assert_eq!(fault(&|c| c.early_period_blocks = 1), without);
        assert_eq!(fault(&|c| c.early_penalty = 1), without);
    }
}
