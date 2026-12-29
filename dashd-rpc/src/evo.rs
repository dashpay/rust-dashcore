use std::collections::BTreeMap;
use std::sync::Arc;

use dash_consensus::BlsCtx;
use dash_consensus::primitives::P2pCommitment;
use dash_dml::mnlistdiff::{QuorumClSig, QuorumKey};
use dash_dml::qrinfo::QuorumRotationInfo;
use dash_dml::store::StoreError;
use dash_dml::{Dmn, MnList, MnStateDiff, ProTxHash};
use dash_evo::sml::SmlEntry;
use dash_num::Hash256;
use dash_primitives::BlockHash;
use dashd_wallet_api::{Wallet, WalletLoader};

use crate::UniValue;
use crate::core_write::{CollateralTxLookup, TxJsonParams};
use crate::protocol::{RPC_INTERNAL_ERROR, RPC_INVALID_PARAMETER, RPC_INVALID_REQUEST, RpcError};
use crate::request::{JsonRpcRequest, get_int_u8};
use crate::server::{Command, NodeControl, RpcServer};
use crate::wallet::optional_wallet;

mod bls;
mod diff;
#[cfg(test)]
mod evodb_tests;
mod owned;
mod proof;
mod protx;
mod quorum;
mod recsig;
mod register;
mod sign;

pub use register::{
    RegisterRpc, RegistrationNode, RegistrationSnapshot, SpecialTxRefusal,
    register_protx_wallet_commands,
};

/// Range checks and the null-hash genesis alias are resolved by the adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockRef {
    Hash(BlockHash),
    Height(i32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockArg {
    pub name: &'static str,
    pub value_str: String,
    pub syntax: Result<BlockRef, RpcError>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockFailure {
    BadArg,
    NotFound(BlockHash),
}

impl BlockArg {
    pub fn failure(&self, failure: BlockFailure) -> EvoError {
        EvoError::Block {
            name: self.name,
            value_str: self.value_str.clone(),
            failure,
        }
    }

    pub fn hash(
        &self,
        tip: i32,
        hash_at_height: impl FnOnce(i32) -> Option<BlockHash>,
    ) -> Result<BlockHash, EvoError> {
        match self.syntax.clone().map_err(EvoError::Param)? {
            BlockRef::Hash(hash) => Ok(hash),
            BlockRef::Height(height) if (1..=tip).contains(&height) => {
                hash_at_height(height).ok_or_else(|| self.failure(BlockFailure::BadArg))
            }
            BlockRef::Height(_) => Err(self.failure(BlockFailure::BadArg)),
        }
    }
}

/// `protx list`'s type argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MnListType {
    Registered,
    /// Not PoSe-banned (`IsMNValid`).
    Valid,
    Evo,
}

impl MnListType {
    pub fn includes(self, dmn: &Dmn) -> bool {
        match self {
            MnListType::Registered => true,
            MnListType::Valid => dmn.is_valid(),
            MnListType::Evo => dmn.is_evo(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MnListRequest {
    /// `protx list` at a height of the active chain, the tip by default.
    Height {
        height: Option<i32>,
        mn_type: MnListType,
        detailed: bool,
    },
    /// `protx info` at a block, the tip by default.
    Info {
        pro_tx_hash: ProTxHash,
        block: Option<BlockHash>,
    },
}

impl MnListRequest {
    /// The entries `BuildDMNListEntry` prints in full, the only ones whose collateral and meta
    /// info Core reads: a non-detailed list reads none, and `info` reads its one masternode.
    // Core: rpc/evo.cpp:1595-1597, :1735-1747, :1834-1836
    pub fn detailed_entries<'a>(&self, list: &'a MnList) -> Vec<&'a Arc<Dmn>> {
        match *self {
            MnListRequest::Height {
                mn_type,
                detailed: true,
                ..
            } => list.iter().filter(|dmn| mn_type.includes(dmn)).collect(),
            MnListRequest::Height {
                detailed: false,
                ..
            } => Vec::new(),
            MnListRequest::Info {
                pro_tx_hash,
                ..
            } => list.get(&pro_tx_hash).into_iter().collect(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MnListAt {
    pub height: i32,
    pub block: BlockHash,
    pub list: Arc<MnList>,
    pub tip_height: i32,
    /// Raw confirmations at the current tip of each of the request's
    /// [`MnListRequest::detailed_entries`]; -1 for spent or unknown collateral.
    pub confirmations: BTreeMap<ProTxHash, i32>,
    /// For a read at a block (`protx info`), the height of the block the txindex holds a spent
    /// collateral's transaction in, an ancestor of that block.
    pub collateral_mined: BTreeMap<ProTxHash, i32>,
    /// The scripts of the same entries' collateral outputs: from the coins at the current tip,
    /// else, for a read at a block, from that transaction. A list has none for spent collateral.
    pub collateral_scripts: BTreeMap<ProTxHash, Vec<u8>>,
    /// Meta info of the same entries.
    pub meta: BTreeMap<ProTxHash, MetaFacts>,
    pub now: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetaFacts {
    pub last_dsq: i64,
    pub mixing_tx_count: i32,
    pub outbound_attempt_count: i32,
    pub last_outbound_attempt: i64,
    pub last_outbound_success: i64,
    pub is_platform_banned: bool,
    pub platform_ban_height_updated: i32,
}

/// Added, removed and updated entries retain internal-id order.
#[derive(Clone, Debug)]
pub struct MnListDiffFacts {
    pub base_height: i32,
    pub block_height: i32,
    pub added: Vec<Arc<Dmn>>,
    pub removed: Vec<ProTxHash>,
    /// Target states paired with their diffs, in internal-id order.
    pub updated: Vec<(Arc<Dmn>, MnStateDiff)>,
}

#[derive(Clone, Debug)]
pub struct SmlEntryFacts {
    pub entry: SmlEntry,
    pub dmn: Arc<Dmn>,
}

#[derive(Clone, Debug)]
pub struct SmlDiffFacts {
    pub base_hash_echo: BlockHash,
    /// Target list hash, which is null before DIP3.
    pub block_hash: BlockHash,
    pub cbtx_hex: String,
    pub merkle_tree_hex: String,
    pub deleted: Vec<ProTxHash>,
    pub entries: Vec<SmlEntryFacts>,
    pub deleted_quorums: Vec<QuorumKey>,
    pub new_quorums: Vec<P2pCommitment>,
    pub roots: Option<(Hash256, Option<Hash256>)>,
    pub cl_sigs: Vec<QuorumClSig>,
    pub bls: BlsCtx,
}

pub type QuorumMemberFacts = (Arc<Dmn>, bool);

#[derive(Clone, Debug)]
pub struct QuorumFacts {
    pub type_name: String,
    pub rotated: bool,
    pub base_height: i32,
    pub hash: BlockHash,
    pub index: i16,
    pub mined_block: BlockHash,
    pub prev_failures: Option<i32>,
    pub members: Vec<QuorumMemberFacts>,
    /// Valid bits among the actual members; members.len() is the health denominator.
    pub valid_count: usize,
    pub single_member: bool,
    pub bls: BlsCtx,
    /// Public key bytes serialized under bls.
    pub quorum_pk: [u8; 48],
    /// Per member, Core's `GetPubKeyShare(i)` under bls where it is valid; empty for a
    /// single-member type or a quorum read for a list.
    pub pub_key_shares: Vec<Option<[u8; 48]>>,
    /// Core's `GetSkShare()`, only when `includeSkShare` asked for it and the share is valid.
    pub sk_share: Option<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct QuorumListFacts<T = QuorumFacts> {
    pub type_name: String,
    pub quorums: Vec<T>,
}

/// The contexts `quorum dkginfo` is gated on: Core's `node.active_ctx` and `node.observer_ctx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkgRole {
    Neither,
    /// `-watchquorums` without an active masternode.
    Observer,
    /// An active masternode with `nodeman->GetProTxHash()`, the null hash before its `Init`.
    Masternode(ProTxHash),
}

/// Whether `quorum dkginfo` could tell an upcoming session's membership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DkgParticipation {
    /// V20 is not active after the work block.
    PreV20,
    /// `ComputeQuorumMembersFromWorkBlock` returned `nullopt`.
    NoPrediction,
    Known {
        is_member: bool,
        work_height: i32,
        work_hash: BlockHash,
    },
}

/// One `upcoming_dkgs` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpcomingDkg {
    pub llmq_type: u8,
    pub quorum_index: i32,
    pub quorum_height: i32,
    pub blocks_until_start: i32,
    pub participation: DkgParticipation,
}

/// What `quorum dkginfo` reads: the debug manager's session count, the blocks to the next
/// potential session and, for a proTxHash, its upcoming sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgInfoFacts {
    pub active_dkgs: usize,
    pub next_dkg: i32,
    pub upcoming: Vec<UpcomingDkg>,
}

#[derive(Clone, Debug)]
pub struct QuorumRotationInfoFacts(pub QuorumRotationInfo<SmlDiffFacts>, pub Vec<P2pCommitment>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvoError {
    Unavailable,
    ChainmanUnavailable,
    LlmqUnavailable,
    InvalidRequest(String),
    NotInMainChain,
    InvalidHeight,
    HeightOutOfRange,
    MasternodeNotFound(ProTxHash),
    InvalidQuorumType,
    QuorumNotFound,
    ListUnavailable(String),
    Store(String),
    Block {
        name: &'static str,
        value_str: String,
        failure: BlockFailure,
    },
    Param(RpcError),
    Failed(String),
}

impl EvoError {
    /// Maps shared errors; block failures keep the handler's RPC-specific policy.
    pub fn into_rpc(self, block_error: impl FnOnce(Self) -> RpcError) -> RpcError {
        match self {
            EvoError::Unavailable => {
                RpcError::new(RPC_INTERNAL_ERROR, "Node evo context unavailable")
            }
            EvoError::ChainmanUnavailable => crate::blockchain::no_chainman(),
            EvoError::LlmqUnavailable => {
                RpcError::new(RPC_INTERNAL_ERROR, "Node LLMQ context not found")
            }
            EvoError::InvalidRequest(text) => RpcError::new(RPC_INVALID_REQUEST, text),
            error @ EvoError::Block {
                ..
            } => block_error(error),
            EvoError::Param(error) => error,
            EvoError::NotInMainChain => {
                RpcError::new(RPC_INVALID_PARAMETER, "Block is not in main chain")
            }
            EvoError::InvalidHeight => {
                RpcError::new(RPC_INVALID_PARAMETER, "invalid height specified")
            }
            EvoError::HeightOutOfRange => {
                RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range")
            }
            EvoError::MasternodeNotFound(hash) => {
                RpcError::new(RPC_INVALID_PARAMETER, format!("{hash} not found"))
            }
            EvoError::InvalidQuorumType => {
                RpcError::new(RPC_INVALID_PARAMETER, "invalid LLMQ type")
            }
            EvoError::QuorumNotFound => RpcError::new(RPC_INVALID_PARAMETER, "quorum not found"),
            EvoError::ListUnavailable(message)
            | EvoError::Store(message)
            | EvoError::Failed(message) => RpcError::Runtime(message),
        }
    }
}

impl From<StoreError> for EvoError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotBuilt(_) => Self::Unavailable,
            StoreError::ListUnavailable(_) => Self::ListUnavailable(error.to_string()),
            StoreError::Read {
                ..
            }
            | StoreError::Decode(_)
            | StoreError::Inconsistent {
                ..
            } => Self::Store(error.to_string()),
        }
    }
}

pub trait NodeEvo: Send + Sync {
    fn permissive_bool(&self) -> bool;
    fn mn_list(&self, request: MnListRequest) -> Result<MnListAt, EvoError>;
    fn mn_list_diff(&self, base: BlockArg, block: BlockArg) -> Result<MnListDiffFacts, EvoError>;
    fn sml_diff(
        &self,
        base: BlockArg,
        block: BlockArg,
        extended: Result<bool, RpcError>,
    ) -> Result<SmlDiffFacts, EvoError>;
    /// The quorums' hashes.
    fn quorum_list(&self, count: Option<i32>) -> Result<Vec<QuorumListFacts<BlockHash>>, EvoError>;
    fn quorum_list_extended(&self, height: Option<i32>) -> Result<Vec<QuorumListFacts>, EvoError>;
    fn llmq_type_known(&self, llmq_type: u8) -> bool;
    /// `EnsureChainman`, before any argument is parsed.
    // Core: v24.0.7 src/rpc/quorums.cpp:971
    fn chainman_context(&self) -> Result<(), EvoError> {
        Ok(())
    }
    /// `quorum info`'s `EnsureLLMQContext`, before its type is parsed.
    // Core: v24.0.3 src/rpc/quorums.cpp:297-300
    fn llmq_context(&self) -> Result<(), EvoError>;
    fn quorum_rotation_info(
        &self,
        _block: BlockHash,
        _extra_share: bool,
        _bases: Vec<BlockHash>,
    ) -> Result<QuorumRotationInfoFacts, EvoError> {
        Err(EvoError::Unavailable)
    }
    fn quorum_info(
        &self,
        llmq_type: u8,
        hash: BlockHash,
        include_sk_share: bool,
    ) -> Result<QuorumFacts, EvoError>;
    /// `quorum dkgstatus`'s answer at `detail` (0, 1 or 2): the debug manager's sessions, the
    /// quorum connections and the mineable commitments. A node that serves none has no chain.
    fn dkg_status(&self, detail: i32) -> Result<UniValue, EvoError> {
        let _ = detail;
        Err(EvoError::Unavailable)
    }
    /// `quorum dkginfo`'s gate. A node that serves neither context has no chain.
    fn dkg_role(&self) -> Result<DkgRole, EvoError> {
        Err(EvoError::Unavailable)
    }
    /// `quorum dkginfo`'s reads in one turn at the tip, the upcoming sessions only for
    /// `pro_tx_hash`.
    fn dkg_info(&self, pro_tx_hash: Option<ProTxHash>) -> Result<DkgInfoFacts, EvoError> {
        let _ = pro_tx_hash;
        Err(EvoError::Unavailable)
    }
    /// `quorum dkgsimerror` after its rate check: `SetSimulatedDKGErrorRate` of the type
    /// `DKGError::from_string` names, or `false` for a name it does not know.
    // Core: v24.0.2 src/rpc/quorums.cpp:889-894
    fn dkg_sim_error(&self, kind: &str, rate: i32) -> Result<bool, EvoError> {
        let _ = (kind, rate);
        Err(EvoError::Unavailable)
    }
    /// `quorum getdata` steps 6 and 7: the quorum lookup, then the request to the fully
    /// connected, verified peer.
    // Core: v24.0.7 src/rpc/quorums.cpp:935-947
    fn quorum_getdata(
        &self,
        node_id: i64,
        llmq_type: u8,
        quorum_hash: BlockHash,
        data_mask: u16,
        pro_tx_hash: ProTxHash,
    ) -> Result<bool, EvoError> {
        let _ = (node_id, llmq_type, quorum_hash, data_mask, pro_tx_hash);
        Err(EvoError::Unavailable)
    }
    /// `quorum memberof`'s reads in one turn at the tip: `None` when the tip list lacks
    /// `pro_tx_hash`, else [`quorum_list`](Self::quorum_list)'s scan with each rotated quorum's
    /// `previousConsecutiveDKGFailures`.
    fn quorum_member_of(
        &self,
        pro_tx_hash: ProTxHash,
        count: Option<i32>,
    ) -> Result<Option<Vec<QuorumListFacts>>, EvoError> {
        let _ = (pro_tx_hash, count);
        Err(EvoError::Unavailable)
    }
    /// `evodb verify`: resolves `start`/`stop` in one V turn and verifies diffs off V; with
    /// `repair`, `evodb repair`, the repaired diffs then written in one V turn.
    // Core: rpc/evo.cpp:2012 evodb_verify_or_repair_impl
    fn evodb(
        &self,
        _start: Option<BlockArg>,
        _stop: Option<BlockArg>,
        _repair: bool,
    ) -> Result<dash_dml::RecalcDiffsResult, EvoError> {
        Err(EvoError::Unavailable)
    }
}

/// Core's `ParseLLMQType`: `getInt<uint8_t>`, then "invalid LLMQ type" for a type the chain does
/// not know.
// Core: v24.0.3 src/rpc/quorums.cpp:50-57
fn parse_llmq_type(value: &UniValue, evo: &dyn NodeEvo) -> Result<u8, RpcError> {
    let llmq_type = get_int_u8(value)?;
    if !evo.llmq_type_known(llmq_type) {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "invalid LLMQ type"));
    }
    Ok(llmq_type)
}

/// `wallets` is what `protx list` and `protx info` find the request's wallet in; `None` when the
/// wallet is disabled.
pub fn register_evo_commands(
    server: &RpcServer,
    evo: Arc<dyn NodeEvo>,
    p: TxJsonParams,
    collateral_lookup: Option<Arc<dyn CollateralTxLookup>>,
    wallets: Option<Arc<dyn WalletLoader>>,
) {
    for name in ["protx", "quorum"] {
        server.append_command(Command::new(name, |_| {
            Err(RpcError::new(RPC_INVALID_PARAMETER, "Must be a valid command"))
        }));
    }
    type Handler = fn(&JsonRpcRequest, &dyn NodeEvo, &TxJsonParams) -> Result<UniValue, RpcError>;
    for (name, handler) in [
        ("quorum list", quorum::list as Handler),
        ("quorum listextended", quorum::list_extended as Handler),
        ("quorum info", quorum::info as Handler),
        ("quorum dkgstatus", quorum::dkg_status as Handler),
        ("quorum dkginfo", quorum::dkg_info as Handler),
        ("quorum dkgsimerror", quorum::dkg_sim_error as Handler),
        ("quorum memberof", quorum::member_of as Handler),
        ("quorum getdata", quorum::get_data as Handler),
    ] {
        let evo = Arc::clone(&evo);
        let p = p.clone();
        server
            .append_command(Command::new(name, move |request| handler(request, evo.as_ref(), &p)));
    }
    // A failed `CHECK_NONFATAL` answers with the node's identity, which needs the control.
    type ProtxHandler = fn(
        &JsonRpcRequest,
        &dyn NodeEvo,
        &TxJsonParams,
        &dyn NodeControl,
        Option<&dyn CollateralTxLookup>,
    ) -> Result<UniValue, RpcError>;
    for (name, handler) in [
        ("protx listdiff", protx::list_diff as ProtxHandler),
        ("quorum rotationinfo", quorum::rotation_info as ProtxHandler),
    ] {
        let evo = Arc::clone(&evo);
        let p = p.clone();
        let collateral_lookup = collateral_lookup.clone();
        let control = Arc::clone(server.control());
        server.append_command(Command::new(name, move |request| {
            handler(request, evo.as_ref(), &p, control.as_ref(), collateral_lookup.as_deref())
        }));
    }
    type WalletHandler = fn(
        &JsonRpcRequest,
        &dyn NodeEvo,
        &TxJsonParams,
        &dyn NodeControl,
        Option<&dyn CollateralTxLookup>,
        Option<&dyn Wallet>,
    ) -> Result<UniValue, RpcError>;
    for (name, handler) in
        [("protx list", protx::list as WalletHandler), ("protx info", protx::info as WalletHandler)]
    {
        let evo = Arc::clone(&evo);
        let p = p.clone();
        let collateral_lookup = collateral_lookup.clone();
        let wallets = wallets.clone();
        let control = Arc::clone(server.control());
        server.append_command(Command::new(name, move |request| {
            let wallet = optional_wallet(wallets.as_deref(), request);
            handler(
                request,
                evo.as_ref(),
                &p,
                control.as_ref(),
                collateral_lookup.as_deref(),
                wallet.as_deref(),
            )
        }));
    }
    for (name, repair) in [("evodb verify", false), ("evodb repair", true)] {
        let evodb_evo = Arc::clone(&evo);
        server.append_command(Command::new(name, move |r| {
            diff::evodb_verify(r, evodb_evo.as_ref(), repair)
        }));
    }
    let control = Arc::clone(server.control());
    server.append_command(Command::new("protx diff", move |request| {
        diff::diff(request, evo.as_ref(), &p, control.as_ref())
    }));
}

pub use bls::register as register_bls_commands;
pub use proof::register_proof_commands;
pub use proof::{
    NodeProof, ProofReply, ProofRequest, ProofRpcError, register_proof_build_commands,
};
pub(crate) use protx::info_error;
pub use protx::masternodes;
pub use recsig::NodeRecSigs;

/// `quorum hasrecsig`, `getrecsig` and `isconflicting`, over the node's evo reads and its signing
/// manager.
pub fn register_recsig_commands(
    server: &RpcServer,
    evo: Arc<dyn NodeEvo>,
    sigs: Arc<dyn NodeRecSigs>,
) {
    for (name, handler) in [
        ("quorum hasrecsig", recsig::has as recsig::Handler),
        ("quorum getrecsig", recsig::get as recsig::Handler),
        ("quorum isconflicting", recsig::is_conflicting as recsig::Handler),
    ] {
        let (evo, sigs) = (Arc::clone(&evo), Arc::clone(&sigs));
        server.append_command(Command::new(name, move |request| {
            handler(request, evo.as_ref(), sigs.as_ref())
        }));
    }
}

pub use sign::{NodeQuorumSign, OwnSigShare, SelectedQuorum, SignArgs, VerifyArgs, VerifyAt};

/// `quorum sign`, `platformsign`, `selectquorum` and `verify`, over the node's evo reads and its
/// share manager.
pub fn register_sign_commands(
    server: &RpcServer,
    evo: Arc<dyn NodeEvo>,
    node: Arc<dyn NodeQuorumSign>,
) {
    for (name, handler) in [
        ("quorum sign", sign::sign as sign::Handler),
        ("quorum platformsign", sign::platform_sign as sign::Handler),
        ("quorum selectquorum", sign::select_quorum as sign::Handler),
        ("quorum verify", sign::verify as sign::Handler),
    ] {
        let (evo, node) = (Arc::clone(&evo), Arc::clone(&node));
        server.append_command(Command::new(name, move |request| {
            handler(request, evo.as_ref(), node.as_ref())
        }));
    }
}

#[cfg(test)]
mod tests;
