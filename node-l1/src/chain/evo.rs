//! O2b-5c [OPUS-ONLY]: the evo part of the generator's world model on S3+ (DESIGN-O2b-5 §1.0,
//! §1.1; DEC-2293), and the helpers that build a valid evo block on it.
//!
//! - [`EvoAt`]: what the model knows after one block: the masternode list (dash-dml's build),
//!   the credit pool and its window data, the active commitment hashes and the CbTx's best
//!   ChainLock.
//! - [`Mirror`]: the image's blocks replayed into an [`EvoAt`] each, at load, every CbTx root,
//!   balance and payment output checked against the recorded block.
//! - [`EvoWorld`]: the mirror plus the generated blocks' states, on [`World::evo`]; [`state`]
//!   reads (and if need be computes) a block's, [`record`] adds a generated one.
//! - [`draft`]: a new block's [`CbDraft`], Core's `CreateNewBlock` CbTx and `FillBlockPayments`
//!   over the block's other transactions; a family changes a field before
//!   [`CbDraft::coinbase`] writes the coinbase. [`seal`] does both on a block plan: the block
//!   builder's coinbase for every family.
//! - [`signer`], [`keyed`], [`reserved`]: the keyed pool coins' signing, and the collateral
//!   coins kept out of plain spends.
//! - [`keys`]: the image's ECDSA keys and the P2PKH spends they sign.
//!
//! Every part reads stock regtest's parameters with V24 at the image's activation height.

pub mod keys;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, LazyLock};

use dash_consensus::payments::{MnRewardEra, PaymentParams};
use dash_consensus::primitives::{Header, decode_block, decode_header};
use dash_consensus::{Block, BlockId, ChainAncestry, HeaderCtx};
use dash_dml::creditpool::{
    ConnectAt, CreditBlockData, CreditPool, PoolEras, connect_records, credit_pool_diff_for_block,
    platform_reward,
};
use dash_dml::netinfo::NetInfoRules;
use dash_dml::payments::{BlockReward, block_tx_outs};
use dash_dml::testkit::replay::{CORE_NET_INFO, mainnet};
use dash_dml::{
    DmlParams, DmlRules, Dmn, MnList, NoCoins, NoTrace, PayeeRules, PrevBlock, ProTxHash,
    StoreError, build_new_list_from_block, merkle_root_mn_list_full,
};
use dash_evo::EffectSink;
use dash_evo::llmq::{MemberError, QuorumMemberSource, QuorumMembers};
use dash_evo::sml::root::{BlockQc, QcHashes, QuorumRootParams, merkle_root_quorums};
use dash_num::{Arith256, CompactTarget};
use dash_params::{BuriedDeployment, ChainSetup, LlmqType};
use dash_pkc::bls::BlsSigBytes;
use dash_primitives::{
    BlockHash, CbCommitmentVersion, CoinbaseCommitment, MerkleRoot, SpecialPayload, TxType,
};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec as _;

use super::build::{self, BlockPlan, Lock, REGTEST_BITS, TxPlan};
use super::cbcl;
use super::evo_image::EvoImage;
use super::generate::fee_total;
use super::quorum::{self, QuorumTable};
use super::world::{Coin, Outpoint, World};
use keys::KeyRing;

/// `CCbTx::Version`s.
const CBTX_MERKLE_ROOT_MNLIST: u16 = 1;
const CBTX_MERKLE_ROOT_QUORUMS: u16 = 2;
const CBTX_CLSIG_AND_BALANCE: u16 = 3;
const CBTX_MERKLE_ROOT_ASSETUNLOCKS: u16 = 4;
/// The version of a special transaction.
const SPECIAL_TX_VERSION: i16 = 3;

/// Stock regtest's parameters as the evo builders read them.
struct Params {
    chain: &'static ChainSetup,
    dml: DmlParams,
    net_info: NetInfoRules,
    payments: PaymentParams,
}

fn params() -> &'static Params {
    static P: LazyLock<Params> = LazyLock::new(|| {
        let chain = build::regtest();
        Params {
            chain,
            dml: DmlParams::new(chain),
            net_info: NetInfoRules::new(chain, mainnet(), CORE_NET_INFO),
            payments: PaymentParams::from_chain_params(chain).expect("regtest's payments"),
        }
    });
    &P
}

/// The deployments a block at a height runs under (each active at the block, which for a
/// buried deployment is active after its parent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Eras {
    pub dip3: bool,
    pub dip8: bool,
    pub v19: bool,
    pub v20: bool,
    pub mn_rr: bool,
    pub withdrawals: bool,
    pub v24: bool,
}

impl Eras {
    /// The eras of the block at `height` with V24 active from `v24`.
    pub fn at(height: u32, v24: u32) -> Eras {
        let c = &params().chain.consensus;
        let buried = |d| height >= c.deployment_height(d).to_u32();
        Eras {
            dip3: buried(BuriedDeployment::Dip0003),
            dip8: buried(BuriedDeployment::Dip0008),
            v19: buried(BuriedDeployment::V19),
            v20: buried(BuriedDeployment::V20),
            mn_rr: buried(BuriedDeployment::MnRr),
            withdrawals: buried(BuriedDeployment::Withdrawals),
            v24: height >= v24,
        }
    }

    /// `CCbTx::nVersion` (`node/miner.cpp:285-293`).
    pub fn cbtx_version(self) -> u16 {
        if self.v24 && self.v20 {
            CBTX_MERKLE_ROOT_ASSETUNLOCKS
        } else if self.v20 {
            CBTX_CLSIG_AND_BALANCE
        } else if self.dip8 {
            CBTX_MERKLE_ROOT_QUORUMS
        } else {
            CBTX_MERKLE_ROOT_MNLIST
        }
    }

    pub fn payee_rules(self) -> PayeeRules {
        PayeeRules {
            v19: self.v19,
            mn_rr: self.mn_rr,
        }
    }

    fn dml_rules(self) -> DmlRules<'static> {
        let p = params();
        DmlRules {
            params: &p.dml,
            net_info: &p.net_info,
            v19: self.v19,
            mn_rr: self.mn_rr,
            v24: self.v24,
        }
    }
}

/// What the model knows after one block of an evo chain.
#[derive(Clone, Debug)]
pub struct EvoAt {
    /// The masternode list after the block (`GetListForBlock`).
    pub list: Arc<MnList>,
    /// `GetCreditDataFromBlock`: what the window start's read takes of the block.
    pub credit: CreditBlockData,
    /// `GetCreditPool` of the block.
    pub pool: CreditPool,
    /// `GetQcHashes` of the block: the active commitments' hashes.
    pub qcs: QcHashes,
    /// The block's CbTx best ChainLock: its height difference and signature; `None` for the
    /// null one (or no CbTx).
    pub cl: Option<(u64, [u8; 96])>,
}

impl EvoAt {
    fn genesis() -> EvoAt {
        EvoAt {
            // Core's default list, which every block before DIP0003 keeps.
            list: Arc::new(MnList::new(BlockHash::from([0; 32]), -1, 0)),
            credit: CreditBlockData::default(),
            pool: CreditPool::default(),
            qcs: QcHashes::default(),
            cl: None,
        }
    }
}

/// A chain as Core's block index sees it: `BlockId(h)` is its block at height `h`, `base` the
/// image's headers below the generated ones in `top`.
pub struct ChainPath<'a> {
    base: &'a [HeaderCtx],
    top: Vec<HeaderCtx>,
}

impl ChainPath<'_> {
    fn get(&self, height: u32) -> HeaderCtx {
        let h = height as usize;
        if h < self.base.len() {
            self.base[h]
        } else {
            self.top[h - self.base.len()]
        }
    }

    fn tip(&self) -> u32 {
        (self.base.len() + self.top.len() - 1) as u32
    }
}

impl ChainAncestry for ChainPath<'_> {
    fn header(&self, id: BlockId) -> HeaderCtx {
        self.get(id.0)
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Option<BlockId> {
        (height <= id.0 && id.0 <= self.tip()).then_some(BlockId(height))
    }

    fn prev(&self, id: BlockId) -> Option<BlockId> {
        id.0.checked_sub(1).map(BlockId)
    }
}

fn header_ctx(height: u32, header: &Header) -> HeaderCtx {
    HeaderCtx {
        height,
        hash: header.hash(),
        time: header.raw().time(),
        bits: CompactTarget::new(header.raw().bits()),
        version: header.version(),
        // Neither is read by the list build.
        mtp: 0,
        chain_work: Arith256::default(),
    }
}

fn decode_header_ctx(height: u32, raw: &[u8; 80]) -> Result<HeaderCtx, String> {
    let header = decode_header(&mut &raw[..]).map_err(|e| format!("header {height}: {e}"))?;
    Ok(header_ctx(height, header.value()))
}

/// `GetAllQuorumMembers` as the model answers it: the members `keys.json` (or a later family)
/// recorded for the quorum, each the parent's list entry; none for a quorum without them, which
/// [`members_known`] allows only for a commitment whose members are all valid (then the build
/// reads no member). A member the parent's list no longer has is an entry under its proTxHash
/// on another masternode's record: the build skips a member the new list lacks, reading only
/// its hash, as Core's `HandleQuorumCommitment` does (specialtxman.cpp:313-316).
struct Members<'a> {
    list: &'a MnList,
    chain: &'a ChainPath<'a>,
    quorums: &'a QuorumTable,
}

impl QuorumMemberSource for Members<'_> {
    type Entry = Arc<Dmn>;
    type Error = StoreError;

    fn members(
        &self,
        llmq_type: LlmqType,
        base: BlockId,
        _: &mut dyn EffectSink,
    ) -> Result<QuorumMembers<Arc<Dmn>>, MemberError<StoreError>> {
        let hash = *self.chain.header(base).hash.as_bytes();
        let Some(members) = self
            .quorums
            .rows
            .iter()
            .find(|r| r.llmq_type == llmq_type && r.quorum_hash == hash)
            .and_then(|r| r.members.as_ref())
        else {
            return Ok(QuorumMembers::from(Vec::new()));
        };
        members
            .iter()
            .map(|m| {
                let pro_tx = ProTxHash::from(*m);
                if let Some(dmn) = self.list.get(&pro_tx) {
                    return Ok(Arc::clone(dmn));
                }
                let any = self.list.iter().next().ok_or(MemberError::Missing(base))?;
                Ok(Arc::new(Dmn {
                    pro_tx_hash: pro_tx,
                    ..Dmn::clone(any)
                }))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(QuorumMembers::from)
    }
}

/// The block's commitments as `CalcCbTxMerkleRootQuorums` reads them, each non-null one with its
/// `SerializeHash`.
fn block_qcs(block: &Block) -> Vec<(BlockQc, Option<quorum::Qc>)> {
    block
        .txs()
        .iter()
        .skip(1)
        .filter(|tx| tx.is_special_tx_version() && tx.tx_type() == TxType::QuorumCommitment)
        .map(|tx| match quorum::read_qc_payload(tx.raw().extra_payload()) {
            None => (BlockQc::BadPayload, None),
            Some((_, qc)) if qc.is_null() => (BlockQc::Null, None),
            Some((_, qc)) => (
                BlockQc::Commitment {
                    llmq_type: LlmqType::from_base(qc.llmq_type),
                    quorum_index: qc.quorum_index,
                    hash: dash_consensus::hash::sha256d(&qc.to_bytes()),
                },
                Some(qc),
            ),
        })
        .collect()
}

/// Refuses a block with a non-null commitment some of whose members are not valid when the
/// model has no members for its quorum: the build would punish members it cannot name.
fn members_known(block: &Block, quorums: &QuorumTable) -> Result<(), String> {
    for (_, qc) in block_qcs(block) {
        let Some(qc) = qc else {
            continue;
        };
        let known = quorums.rows.iter().any(|r| {
            r.llmq_type.to_base() == qc.llmq_type
                && r.quorum_hash == qc.quorum_hash
                && r.members.is_some()
        });
        if !known && qc.valid_members.iter().any(|v| !v) {
            return Err(format!(
                "a commitment of type {} with invalid members the model has no members for",
                qc.llmq_type
            ));
        }
    }
    Ok(())
}

fn root_params(parent_height: u32) -> impl Fn(LlmqType) -> Option<QuorumRootParams> {
    move |t| {
        quorum::params(t).map(|p| QuorumRootParams {
            signing_active_quorum_count: usize::from(p.signing_active_quorum_count),
            rotation: quorum::rotation_enabled(&p, parent_height),
        })
    }
}

/// `GetQcHashes` after a block: `prev`'s, with the block's non-null commitments mined.
fn next_qcs(prev: &QcHashes, block: &Block) -> Result<QcHashes, String> {
    let mut qcs = prev.clone();
    for (qc, _) in block_qcs(block) {
        let BlockQc::Commitment {
            llmq_type,
            quorum_index,
            hash,
        } = qc
        else {
            continue;
        };
        let p = quorum::params(llmq_type).ok_or("a commitment of an unknown type")?;
        if p.use_rotation {
            qcs.insert_indexed(llmq_type, quorum_index, hash);
        } else {
            let hashes = qcs.plain.entry(llmq_type.to_base()).or_default();
            hashes.insert(0, hash);
            hashes.truncate(usize::from(p.signing_active_quorum_count));
        }
    }
    Ok(qcs)
}

/// The block's CbTx, where its coinbase carries one that decodes.
pub fn block_cbtx(block: &Block) -> Option<CoinbaseCommitment> {
    let cb = block.txs().first()?;
    match cb.payload()?.ok()?.payload() {
        SpecialPayload::CoinbaseCommitment(c) => Some(c.clone()),
        _ => None,
    }
}

fn cbtx_cl(c: &CoinbaseCommitment) -> Option<(u64, [u8; 96])> {
    let diff = c.best_cl_height_diff()?;
    let sig = *c.best_cl_signature()?.as_bytes();
    (sig != [0; 96]).then_some((diff, sig))
}

/// `ConstructCreditPool`'s window start for a block at `height`: its ancestor
/// `CreditPoolPeriodBlocks()` below it, none where the chain is shorter.
fn window_start(height: u32) -> Option<u32> {
    let period = u32::try_from(params().chain.credit_pool_period_blocks).ok()?;
    height.checked_sub(period)
}

/// The image's blocks replayed: each one's [`EvoAt`] (`at[h]` is block `h`'s), its header, and
/// the image's keys.
pub struct Mirror {
    v24: u32,
    headers: Vec<HeaderCtx>,
    at: Vec<Arc<EvoAt>>,
    pub keys: KeyRing,
}

impl fmt::Debug for Mirror {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mirror {{ blocks: {}, keys: {} }}", self.at.len(), self.keys.len())
    }
}

impl Mirror {
    /// The image replayed from genesis. Every block's CbTx and masternode payments are checked
    /// against what the mirror computes for it; the first difference is the error.
    pub fn of_image(img: &EvoImage) -> Result<Mirror, String> {
        let blocks = img.blocks.iter().map(|b| (b.hash, &b.header, &b.bytes[..]));
        Mirror::of_blocks(blocks, &img.quorums, img.v24_height()?, image_keys(img)?)
    }

    /// `world`'s blocks replayed as [`Mirror::of_image`] replays an image's, V24 never active, with
    /// `keys` for the coins above them.
    #[cfg(feature = "sut")]
    pub(in crate::chain) fn of_world(world: &World, keys: KeyRing) -> Result<Mirror, String> {
        let built = world.blocks[1..].iter().map(|b| b.built.as_ref().ok_or("a block not built"));
        let built = built.collect::<Result<Vec<_>, _>>()?;
        let blocks = built.iter().map(|b| (b.hash, &b.header, &b.bytes[..]));
        Mirror::of_blocks(blocks, &world.quorums, u32::MAX, keys)
    }

    /// The blocks above genesis, each its hash, header and bytes, replayed under stock regtest's
    /// parameters with V24 active from `v24`.
    fn of_blocks<'a>(
        blocks: impl Iterator<Item = ([u8; 32], &'a [u8; 80], &'a [u8])> + Clone,
        quorums: &QuorumTable,
        v24: u32,
        keys: KeyRing,
    ) -> Result<Mirror, String> {
        let genesis = dash_consensus::params::genesis_block(params().chain);
        let mut headers = vec![header_ctx(0, &Header::new(genesis.header()))];
        for (height, (_, header, _)) in (1..).zip(blocks.clone()) {
            headers.push(decode_header_ctx(height, header)?);
        }
        let mut mirror = Mirror {
            v24,
            headers,
            at: vec![Arc::new(EvoAt::genesis())],
            keys,
        };
        for (height, (hash, _, bytes)) in (1..).zip(blocks) {
            let block = decode_block(&mut &bytes[..])
                .map_err(|e| format!("block {height}: {e}"))?
                .into_value();
            let chain = ChainPath {
                base: &mirror.headers,
                top: Vec::new(),
            };
            let parent = Arc::clone(&mirror.at[height as usize - 1]);
            let window = window_start(height).map(|h| mirror.at[h as usize].credit);
            mirror.check_block(&chain, height, &parent, &block, quorums, 0)?;
            let at = mirror.apply(&chain, height, hash, &parent, window, &block, quorums)?;
            mirror.at.push(Arc::new(at));
        }
        Ok(mirror)
    }

    pub fn eras(&self, height: u32) -> Eras {
        Eras::at(height, self.v24)
    }

    /// The state after image block `height`.
    pub fn at(&self, height: u32) -> Option<&Arc<EvoAt>> {
        self.at.get(height as usize)
    }

    /// The list after `block` at `height` on `parent` (its block hash null, as Core's build
    /// leaves it); `None` before DIP0003, where the list stays the default.
    fn list_after(
        &self,
        chain: &ChainPath<'_>,
        height: u32,
        parent: &EvoAt,
        block: &Block,
        quorums: &QuorumTable,
    ) -> Result<Option<MnList>, String> {
        let eras = self.eras(height);
        if !eras.dip3 {
            return Ok(None);
        }
        members_known(block, quorums)?;
        let prev_id = BlockId(height - 1);
        let prev = PrevBlock {
            id: prev_id,
            hash: chain.header(prev_id).hash,
            height: (height - 1) as i32,
            chain,
        };
        let members = Members {
            list: &parent.list,
            chain,
            quorums,
        };
        build_new_list_from_block(
            block,
            prev,
            &parent.list,
            &NoCoins,
            &members,
            &eras.dml_rules(),
            &mut Vec::new(),
            &mut NoTrace,
        )
        .map(|built| Some(built.list))
        .map_err(|e| format!("the list build at {height}: {e:?}"))
    }

    /// The state after `block` (hash `hash`) at `height` on `parent`, `window` the credit window
    /// start's data.
    #[allow(clippy::too_many_arguments, reason = "the block, where it stands and its context")]
    fn apply(
        &self,
        chain: &ChainPath<'_>,
        height: u32,
        hash: [u8; 32],
        parent: &EvoAt,
        window: Option<CreditBlockData>,
        block: &Block,
        quorums: &QuorumTable,
    ) -> Result<EvoAt, String> {
        let eras = self.eras(height);
        let list = match self.list_after(chain, height, parent, block, quorums)? {
            Some(list) => Arc::new(list.with_block_hash(BlockHash::from(hash))),
            None => Arc::clone(&parent.list),
        };
        let qcs = next_qcs(&parent.qcs, block)?;
        let at = ConnectAt {
            dip3: eras.dip3,
            v20: eras.v20,
            eras: PoolEras {
                v24: eras.v24,
                withdrawals: eras.withdrawals,
            },
        };
        let records = connect_records(block, at, &parent.pool, window.as_ref());
        let pool = match records.pool {
            None => CreditPool::default(),
            Some(Ok(pool)) => pool,
            Some(Err(e)) => return Err(format!("the credit pool at {height}: {e:?}")),
        };
        Ok(EvoAt {
            list,
            credit: records.data.unwrap_or_default(),
            pool,
            qcs,
            cl: block_cbtx(block).as_ref().and_then(cbtx_cl),
        })
    }

    /// What Core's `CreateNewBlock` writes into the coinbase of a block at `height` on `parent`
    /// whose other transactions are `block`'s after its coinbase, which nothing here reads.
    fn draft(
        &self,
        chain: &ChainPath<'_>,
        height: u32,
        parent: &EvoAt,
        block: &Block,
        fees: i64,
        quorums: &QuorumTable,
    ) -> Result<CbDraft, String> {
        let eras = self.eras(height);
        let p = params();
        let subsidy = build::subsidy_at(height, eras.v20)?;
        let list = self.list_after(chain, height, parent, block, quorums)?;
        let mn_root = merkle_root_mn_list_full(list.as_ref().unwrap_or(&parent.list))
            .map_err(|e| format!("merkleRootMNList at {height}: {e:?}"))?;
        let quorums_root = merkle_root_quorums(
            parent.qcs.clone(),
            block_qcs(block).into_iter().map(|(qc, _)| qc),
            root_params(height - 1),
        )
        .map_err(|e| format!("merkleRootQuorums at {height}: {e:?}"))?;
        let h = height as i32;
        let reward = platform_reward(eras.mn_rr, h, subsidy, &p.payments)
            .map_err(|e| format!("PlatformShare at {height}: {e:?}"))?;
        let balance = credit_pool_diff_for_block(block, &parent.pool, reward)
            .map_err(|e| format!("the credit diff at {height}: {e:?}"))?
            .total_locked()
            .ok_or_else(|| format!("the credit total at {height} overflows"))?;
        let outs = block_tx_outs(
            &parent.list,
            eras.payee_rules(),
            &BlockReward {
                height: h,
                block_subsidy: subsidy,
                fee_reward: fees,
                era: MnRewardEra::after(eras.v20, eras.mn_rr),
            },
            &p.payments,
        )
        .map_err(|e| format!("GetBlockTxOuts at {height}: {e}"))?;
        Ok(CbDraft {
            height,
            version: eras.cbtx_version(),
            mn_root,
            quorums_root,
            cl: parent.cl.map(|(diff, sig)| (diff + 1, sig)),
            balance,
            unlocks_root: dash_consensus::block::asset_unlocks_merkle_root(block),
            reward: subsidy + fees,
            payments: outs
                .outputs
                .iter()
                .map(|o| (o.value(), o.script_pubkey().as_bytes().to_vec()))
                .collect(),
        })
    }

    /// Image block `height`'s CbTx and payments against the draft over its own transactions: the
    /// fees are what its coinbase pays beyond the subsidy (Core's miner takes them all), less
    /// `over`, what a generated block pays its miner over the reward ([`cbcl::overpay`]; 0 for
    /// Core's).
    fn check_block(
        &self,
        chain: &ChainPath<'_>,
        height: u32,
        parent: &EvoAt,
        block: &Block,
        quorums: &QuorumTable,
        over: i64,
    ) -> Result<(), String> {
        let cb = block.txs().first().ok_or_else(|| format!("block {height} has no coinbase"))?;
        let Some(cbtx) = block_cbtx(block) else {
            return if self.eras(height).dip3 {
                Err(format!("block {height} carries no CbTx after DIP0003"))
            } else {
                Ok(())
            };
        };
        let paid: i64 = cb.outputs().iter().map(|o| o.value()).sum();
        let subsidy = build::subsidy_at(height, self.eras(height).v20)?;
        let draft = self.draft(chain, height, parent, block, paid - subsidy - over, quorums)?;
        // The best ChainLock is Core's choice (its own best lock, or the parent's carried).
        let ours = CbDraft {
            cl: cbtx_cl(&cbtx),
            ..draft
        };
        let fail = |what: &str| Err(format!("image block {height}: {what} is not the mirror's"));
        if ours.cbtx() != dash_evo::cbtx::at_version(&cbtx) {
            return fail("the CbTx");
        }
        let outputs: Vec<(i64, Vec<u8>)> = cb
            .outputs()
            .iter()
            .skip(1)
            .map(|o| (o.value(), o.script_pubkey().as_bytes().to_vec()))
            .collect();
        if outputs != ours.payments {
            return fail("the masternode payment");
        }
        Ok(())
    }
}

/// The image's ECDSA keys: the pool's, each masternode's collateral, owner, voting and payout
/// keys, and the credit outputs'.
fn image_keys(img: &EvoImage) -> Result<KeyRing, String> {
    let mut ring = KeyRing::default();
    for p in &img.keys.pool {
        ring.add(&p.wif, &p.address, &format!("pool {}:{}", p.txid, p.vout))?;
    }
    for m in &img.keys.mns {
        for (role, wif, address) in [
            ("collateral", &m.collateral.wif, &m.collateral.address),
            ("owner", &m.owner.wif, &m.owner.address),
            ("voting", &m.voting.wif, &m.voting.address),
            ("payout", &m.payout.wif, &m.payout.address),
        ] {
            ring.add(wif, address, &format!("mn {} {role}", m.index))?;
        }
    }
    for c in &img.keys.credit {
        for o in &c.outputs {
            ring.add(&o.wif, &o.address, &format!("credit {} output", c.txid))?;
        }
    }
    Ok(ring)
}

/// A new block's CbTx fields and payments, as Core's `CreateNewBlock` makes them; a family
/// changes a field before [`CbDraft::coinbase`] writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CbDraft {
    pub height: u32,
    pub version: u16,
    pub mn_root: MerkleRoot,
    pub quorums_root: MerkleRoot,
    /// The best ChainLock's height difference and signature; `None` writes the null one. The
    /// draft carries the parent's forward, one block older.
    pub cl: Option<(u64, [u8; 96])>,
    pub balance: i64,
    pub unlocks_root: MerkleRoot,
    /// The block's subsidy and fees: what the coinbase pays in all.
    pub reward: i64,
    /// `FillBlockPayments`' outputs, which follow the miner's, in Core's order.
    pub payments: Vec<(i64, Vec<u8>)>,
}

impl CbDraft {
    /// The CbTx with the fields its version serializes.
    pub fn cbtx(&self) -> CoinbaseCommitment {
        let (diff, sig) = self.cl.unwrap_or((0, [0; 96]));
        dash_evo::cbtx::at_version(&CoinbaseCommitment::new(
            CbCommitmentVersion::new(self.version),
            self.height.into(),
            self.mn_root,
            Some(self.quorums_root),
            Some(diff),
            Some(BlsSigBytes::from(sig)),
            Some(self.balance),
            Some(self.unlocks_root),
        ))
    }

    /// The CbTx's bytes.
    pub fn payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.cbtx().encode(&mut out);
        out
    }

    /// What the miner's output gets: the reward less the payments.
    pub fn miner(&self) -> i64 {
        self.payments.iter().fold(self.reward, |left, (value, _)| left - value)
    }

    /// The coinbase: [`build::coinbase`]'s input (the height and `tag`), the miner's output to
    /// `OP_TRUE`, the payments, and the CbTx.
    pub fn coinbase(&self, tag: u64) -> TxPlan {
        let mut cb = build::coinbase(self.height, self.miner(), tag);
        cb.version = SPECIAL_TX_VERSION;
        cb.tx_type = TxType::CoinbaseCommitment.to_base();
        cb.outputs.extend(self.payments.iter().cloned());
        cb.extra_payload = self.payload();
        cb
    }
}

/// The evo model of a world: the image's [`Mirror`] and the states of the blocks above it.
#[derive(Clone)]
pub struct EvoWorld {
    mirror: Arc<Mirror>,
    image_tip: usize,
    blocks: HashMap<usize, Arc<EvoAt>>,
    /// Coins plain spends leave alone: R6's collateral-sized pool outputs, for the families
    /// that fund collateral.
    reserved: BTreeSet<Outpoint>,
    /// The blocks the input recorded a ChainLock for on the evo schedules, with the signature
    /// it sent: the locks a generated CbTx may carry besides its parent's
    /// ([`cbcl::best_for`]).
    locks: BTreeMap<usize, [u8; 96]>,
    /// The mutated blocks the mirror cannot apply, whose state is their parent's.
    inherited: BTreeSet<usize>,
}

impl fmt::Debug for EvoWorld {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EvoWorld {{ {:?}, generated: {} }}", self.mirror, self.blocks.len())
    }
}

impl EvoWorld {
    /// The model of a world whose blocks `0..=image_tip` are the image's (id = height).
    pub fn new(mirror: Arc<Mirror>, image_tip: usize) -> EvoWorld {
        EvoWorld {
            mirror,
            image_tip,
            blocks: HashMap::new(),
            reserved: BTreeSet::new(),
            locks: BTreeMap::new(),
            inherited: BTreeSet::new(),
        }
    }

    pub fn mirror(&self) -> &Mirror {
        &self.mirror
    }

    /// Keeps the coin at `outpoint` out of plain spends ([`reserved`]).
    pub fn reserve(&mut self, outpoint: Outpoint) {
        self.reserved.insert(outpoint);
    }

    /// The coins kept out of plain spends.
    pub fn reserved(&self) -> &BTreeSet<Outpoint> {
        &self.reserved
    }

    /// Notes the input's ChainLock on block `id`, signed `sig`, unless it has one: Core keeps the
    /// first lock it accepts at a height, and a later record there is stale.
    pub fn sign_lock(&mut self, id: usize, sig: [u8; 96]) {
        self.locks.entry(id).or_insert(sig);
    }

    /// The signature of the input's ChainLock on block `id`, if it recorded one.
    pub fn signed_lock(&self, id: usize) -> Option<[u8; 96]> {
        self.locks.get(&id).copied()
    }

    /// The chain from genesis to `tip`.
    fn path<'a>(&'a self, w: &World, tip: usize) -> Result<ChainPath<'a>, String> {
        let mut top = Vec::new();
        let mut id = tip;
        while id > self.image_tip {
            let b = &w.blocks[id];
            let built = b.built.as_ref().ok_or("a generated block without its bytes")?;
            top.push(decode_header_ctx(b.height, &built.header)?);
            id = b.parent.ok_or("a generated block without a parent")?;
        }
        top.reverse();
        Ok(ChainPath {
            base: &self.mirror.headers[..=id],
            top,
        })
    }

    /// The credit window start's data for a block at `height` on `parent`.
    fn window(
        &mut self,
        w: &World,
        parent: usize,
        height: u32,
    ) -> Result<Option<CreditBlockData>, String> {
        let Some(start) = window_start(height).and_then(|h| w.ancestor(parent, h)) else {
            return Ok(None);
        };
        Ok(Some(self.state(w, start)?.credit))
    }

    /// The state after block `id`. A block above the image the generator did not record is
    /// computed from its bytes. A mutated one the mirror cannot apply (Core refuses it) takes
    /// its parent's state, which only its descendants, refused as well, read; for any other
    /// block that is an error.
    pub fn state(&mut self, w: &World, id: usize) -> Result<Arc<EvoAt>, String> {
        let mut todo = Vec::new();
        let mut at = id;
        while at > self.image_tip && !self.blocks.contains_key(&at) {
            todo.push(at);
            at = w.blocks[at].parent.ok_or("a block above the image without a parent")?;
        }
        for &b in todo.iter().rev() {
            let state = match self.apply_block(w, b) {
                Ok(state) => Arc::new(state),
                Err(e) if w.blocks[b].mutation.is_none() => {
                    return Err(format!("block {b} at {}: {e}", w.blocks[b].height));
                }
                Err(_) => {
                    self.inherited.insert(b);
                    let parent = w.blocks[b].parent.expect("checked above");
                    self.state(w, parent)?
                }
            };
            self.blocks.insert(b, state);
        }
        if id <= self.image_tip {
            return self.mirror.at.get(id).cloned().ok_or_else(|| format!("no image block {id}"));
        }
        Ok(Arc::clone(&self.blocks[&id]))
    }

    fn apply_block(&mut self, w: &World, id: usize) -> Result<EvoAt, String> {
        let b = &w.blocks[id];
        let built = b.built.as_ref().ok_or("a block without its bytes")?;
        let block = decode_block(&mut &built.bytes[..])
            .map_err(|e| format!("block {}: {e}", b.height))?
            .into_value();
        let parent_id = b.parent.ok_or("a block without a parent")?;
        let parent = self.state(w, parent_id)?;
        let window = self.window(w, parent_id, b.height)?;
        let chain = self.path(w, parent_id)?;
        self.mirror.apply(&chain, b.height, b.hash, &parent, window, &block, &w.quorums)
    }

    /// Whether block `id`'s state is in the model (recorded, or computed by [`state`](Self::state)).
    #[cfg(test)]
    pub fn has_state(&self, id: usize) -> bool {
        self.blocks.contains_key(&id)
    }

    /// Whether the model applied block `id` itself: false for a mutated block the mirror cannot
    /// apply, whose state is its parent's ([`state`](Self::state)).
    pub fn applied(&mut self, w: &World, id: usize) -> Result<bool, String> {
        self.state(w, id)?;
        Ok(!self.inherited.contains(&id))
    }

    /// Records generated block `id`'s state: an error if the mirror cannot apply it.
    pub fn record(&mut self, w: &World, id: usize) -> Result<Arc<EvoAt>, String> {
        let state = Arc::new(self.apply_block(w, id)?);
        self.blocks.insert(id, Arc::clone(&state));
        Ok(state)
    }

    /// The [`CbDraft`] of a block on `parent` whose transactions after the coinbase are `body`,
    /// paying `fees`.
    pub fn draft(
        &mut self,
        w: &World,
        parent: usize,
        body: &[TxPlan],
        fees: i64,
    ) -> Result<CbDraft, String> {
        let height = w.blocks[parent].height + 1;
        let state = self.state(w, parent)?;
        let mut txs = vec![build::coinbase(height, 0, 0)];
        txs.extend(body.iter().cloned());
        let plan = BlockPlan {
            prev: w.blocks[parent].hash,
            version: build::VERSION_BITS_TOP,
            time: w.blocks[parent].time,
            bits: REGTEST_BITS,
            txs,
            merkle_override: None,
        };
        let block = decode_block(&mut &plan.build().bytes[..])
            .map_err(|e| format!("the draft block at {height}: {e}"))?
            .into_value();
        let chain = self.path(w, parent)?;
        let mut d = self.mirror.draft(&chain, height, &state, &block, fees, &w.quorums)?;
        d.cl = cbcl::best_for(w, self.locks.keys().copied(), parent, d.cl);
        d.reward += cbcl::overpay(height);
        Ok(d)
    }

    /// The masternode list after the block `plan` builds on `parent`, as the model builds it.
    pub fn list_after(
        &mut self,
        w: &World,
        parent: usize,
        plan: &BlockPlan,
    ) -> Result<Arc<MnList>, String> {
        let height = w.blocks[parent].height + 1;
        let state = self.state(w, parent)?;
        let block = decode_block(&mut &plan.build().bytes[..])
            .map_err(|e| format!("the block at {height}: {e}"))?
            .into_value();
        let chain = self.path(w, parent)?;
        Ok(match self.mirror.list_after(&chain, height, &state, &block, &w.quorums)? {
            Some(list) => Arc::new(list),
            None => Arc::clone(&state.list),
        })
    }

    /// Block `id`'s state set to `at`: a test's world in a state no input reaches.
    #[cfg(test)]
    pub(crate) fn seed_state(&mut self, id: usize, at: EvoAt) {
        self.blocks.insert(id, Arc::new(at));
    }
}

/// Runs `f` on `w`'s evo model, which it may extend.
fn with_evo<T>(
    w: &mut World,
    f: impl FnOnce(&mut EvoWorld, &World) -> Result<T, String>,
) -> Result<T, String> {
    let mut evo = w.evo.take().ok_or("a world without an evo model")?;
    let out = f(&mut evo, w);
    w.evo = Some(evo);
    out
}

/// The block builder's coinbase on the evo schedules, for every family's valid block: `plan`'s
/// first transaction rewritten from the [`draft`] of the rest, paying their fees on `parent`'s
/// coins, after `edit` (a family's change to a CbTx field or a payment), with `tag`.
pub fn seal(
    w: &mut World,
    parent: usize,
    plan: &mut BlockPlan,
    tag: u64,
    edit: impl FnOnce(&mut CbDraft),
) -> Result<CbDraft, String> {
    let body = plan.txs.get(1..).ok_or("a block without a coinbase")?;
    let fees = fee_total(body, &w.utxos(parent));
    let mut d = draft(w, parent, body, fees)?;
    edit(&mut d);
    plan.txs[0] = d.coinbase(tag);
    Ok(d)
}

/// [`EvoWorld::state`] on `w`'s model.
pub fn state(w: &mut World, id: usize) -> Result<Arc<EvoAt>, String> {
    with_evo(w, |evo, w| evo.state(w, id))
}

/// [`EvoWorld::applied`] on `w`'s model.
pub fn applied(w: &mut World, id: usize) -> Result<bool, String> {
    with_evo(w, |evo, w| evo.applied(w, id))
}

/// [`EvoWorld::record`] on `w`'s model.
pub fn record(w: &mut World, id: usize) -> Result<Arc<EvoAt>, String> {
    with_evo(w, |evo, w| evo.record(w, id))
}

/// [`EvoWorld::draft`] on `w`'s model.
pub fn draft(w: &mut World, parent: usize, body: &[TxPlan], fees: i64) -> Result<CbDraft, String> {
    with_evo(w, |evo, w| evo.draft(w, parent, body, fees))
}

/// [`EvoWorld::list_after`] on `w`'s model.
pub fn list_after(w: &mut World, parent: usize, plan: &BlockPlan) -> Result<Arc<MnList>, String> {
    with_evo(w, |evo, w| evo.list_after(w, parent, plan))
}

/// Whether a coin needs a key to spend.
pub fn keyed(coin: &Coin) -> bool {
    matches!(coin.lock, Lock::P2pkh(_))
}

/// Whether `w`'s evo model keeps `coin` out of plain spends ([`EvoWorld::reserve`]).
pub fn reserved(w: &World, coin: &Coin) -> bool {
    w.evo.as_ref().is_some_and(|e| e.reserved.contains(&coin.outpoint))
}

/// The signer of `w`'s keyed coins: [`sign_spends`] with its key ring, which outlives `w`'s
/// borrow. Panics on a keyed coin where the world has no evo model.
pub fn signer(w: &World) -> impl Fn(&mut TxPlan, &[Coin]) + use<> {
    let mirror = w.evo.as_ref().map(|e| Arc::clone(&e.mirror));
    move |tx, coins| {
        if let Err(e) = sign_spends(mirror.as_ref().map(|m| &m.keys), tx, coins) {
            panic!("signing a keyed spend: {e}");
        }
    }
}

/// Signs every input of `tx` that spends a keyed coin of `coins` with `ring`.
pub fn sign_spends(ring: Option<&KeyRing>, tx: &mut TxPlan, coins: &[Coin]) -> Result<(), String> {
    for n in 0..tx.inputs.len() {
        let prevout = tx.inputs[n].prevout;
        if let Some(Coin {
            lock: Lock::P2pkh(pkh),
            ..
        }) = coins.iter().find(|c| c.outpoint == prevout)
        {
            ring.ok_or("a keyed coin without a key ring")?.sign(tx, n, pkh)?;
        }
    }
    Ok(())
}
