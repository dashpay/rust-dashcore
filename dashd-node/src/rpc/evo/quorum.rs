use super::{ChainSlot, DkgStatusSource};
use dash_consensus::ctx::{BlockId, Deployment, DeploymentView as _};
use dash_consensus::primitives::P2pCommitment;
use dash_consensus::{BlsCtx, ChainAncestry};
use dash_dml::StoreError;
use dash_evo::llmq::{
    BasePages, LlmqCtx, MemberError, OperatorKeyView, TypeEnabledOverrides, WORK_DIFF_DEPTH,
    enabled_quorum_params, is_quorum_rotation_enabled, is_quorum_type_enabled,
    is_quorum_type_enabled_with,
};
use dash_evo::types::ProTxHash;
use dash_llmq::quorum::QuorumView;
use dash_params::{BuriedDeployment, LlmqParams, LlmqParamsExt, LlmqType};
use dash_primitives::{BlockHash, QuorumHash};
use dash_types::Numeric;
use dashd_chainstate::chain::{ChainHandle, ChainQuery, OlderQuorums, OnV, OnVMembersError};
use dashd_chainstate::llmq::quorum::QuorumPtr;
use dashd_masternode::mnconn::{LlmqTopology, QuorumTopology};
use dashd_rpc::UniValue;
use dashd_rpc::core_write::commitment_to_json;
use dashd_rpc::evo::{
    DkgInfoFacts, DkgParticipation, DkgRole, EvoError, QuorumFacts, QuorumListFacts, UpcomingDkg,
};
use dashd_rpc::protocol::{RPC_INVALID_PARAMETER, RpcError};
use std::collections::BTreeMap;
use std::sync::PoisonError;

/// Quorums built in one V turn, as `dashd-quorums` builds them: Core builds them outside `cs_main`.
/// Tests take two, since no type of regtest keeps more than four.
pub(crate) const QUORUMS_PER_TURN: usize = if cfg!(test) {
    2
} else {
    4
};

/// Quorums whose hashes alone are read in one V turn.
const HASHES_PER_TURN: usize = 100;

// Core: rpc/quorums.cpp:80
pub(super) fn list(
    slot: &ChainSlot,
    count: Option<i32>,
) -> Result<Vec<QuorumListFacts<BlockHash>>, EvoError> {
    Ok(scan(slot, None, count, None, Hashes)?.unwrap_or_default())
}

// Core: rpc/quorums.cpp:147
pub(super) fn list_extended(
    slot: &ChainSlot,
    height: Option<i32>,
) -> Result<Vec<QuorumListFacts>, EvoError> {
    Ok(scan(slot, height, None, None, Extended)?.unwrap_or_default())
}

// Core: v24.0.2 src/rpc/quorums.cpp:487-511
pub(super) fn member_of(
    slot: &ChainSlot,
    pro_tx_hash: ProTxHash,
    count: Option<i32>,
) -> Result<Option<Vec<QuorumListFacts>>, EvoError> {
    scan(slot, None, count, Some(pro_tx_hash), WithMember(pro_tx_hash))
}

/// What a scan reads of its quorums, on V.
trait ScanRead: Copy + Send + 'static {
    type Out: Send + 'static;
    /// How many quorums past those the scan cache holds one V turn reads.
    const PER_TURN: usize = QUORUMS_PER_TURN;

    /// `None` for a quorum to leave out.
    fn read(
        self,
        q: &ChainQuery<'_>,
        quorum: &QuorumPtr,
        params: &LlmqParams,
    ) -> Result<Option<Self::Out>, EvoError>;

    /// The next `max` quorums past those the scan cache holds.
    fn older(
        self,
        on_v: &OnV<'_>,
        q: &ChainQuery<'_>,
        (llmq_type, params): (LlmqType, &LlmqParams),
        pages: &mut BasePages,
        max: usize,
    ) -> Result<OlderQuorums<Option<Self::Out>>, EvoError> {
        let scanned = q.bind(on_v).scan_older(llmq_type, pages, max);
        Ok(match scanned.map_err(read_error)? {
            OlderQuorums::Read(quorums) => {
                let read = quorums.iter().map(|quorum| self.read(q, quorum, params));
                OlderQuorums::Read(read.collect::<Result<_, _>>()?)
            }
            OlderQuorums::Missing => OlderQuorums::Missing,
            OlderQuorums::ChainLeft => OlderQuorums::ChainLeft,
        })
    }
}

#[derive(Clone, Copy)]
struct Hashes;

impl ScanRead for Hashes {
    type Out = BlockHash;
    const PER_TURN: usize = HASHES_PER_TURN;

    fn read(
        self,
        _: &ChainQuery<'_>,
        quorum: &QuorumPtr,
        _: &LlmqParams,
    ) -> Result<Option<BlockHash>, EvoError> {
        Ok(Some(quorum.base_hash))
    }

    fn older(
        self,
        on_v: &OnV<'_>,
        q: &ChainQuery<'_>,
        (llmq_type, _): (LlmqType, &LlmqParams),
        pages: &mut BasePages,
        max: usize,
    ) -> Result<OlderQuorums<Option<BlockHash>>, EvoError> {
        let hashes = q.bind(on_v).older_hashes(llmq_type, pages, max);
        Ok(match hashes.map_err(read_error)? {
            OlderQuorums::Read(hashes) => {
                OlderQuorums::Read(hashes.into_iter().map(Some).collect())
            }
            OlderQuorums::Missing => OlderQuorums::Missing,
            OlderQuorums::ChainLeft => OlderQuorums::ChainLeft,
        })
    }
}

#[derive(Clone, Copy)]
struct Extended;

impl ScanRead for Extended {
    type Out = QuorumFacts;

    fn read(
        self,
        q: &ChainQuery<'_>,
        quorum: &QuorumPtr,
        params: &LlmqParams,
    ) -> Result<Option<QuorumFacts>, EvoError> {
        Ok(Some(facts_on_v(q, quorum, params)))
    }
}

#[derive(Clone, Copy)]
struct WithMember(ProTxHash);

impl ScanRead for WithMember {
    type Out = QuorumFacts;

    fn read(
        self,
        q: &ChainQuery<'_>,
        quorum: &QuorumPtr,
        params: &LlmqParams,
    ) -> Result<Option<QuorumFacts>, EvoError> {
        if !quorum.members.iter().any(|m| m.pro_tx_hash == self.0) {
            return Ok(None);
        }
        let mut facts = facts_on_v(q, quorum, params);
        facts.prev_failures = prev_failures(q, quorum, params, &facts)?;
        Ok(Some(facts))
    }
}

/// `ScanQuorums(type, start, count)` for each type `GetEnabledQuorumTypes` gives at `start`, the
/// block at `height` or the tip; `None` when the tip's list doesn't have the member asked for.
// Core: v24.0.2 src/rpc/quorums.cpp:91-98
fn scan<R: ScanRead>(
    slot: &ChainSlot,
    height: Option<i32>,
    count: Option<i32>,
    member: Option<ProTxHash>,
    read: R,
) -> Result<Option<Vec<QuorumListFacts<R::Out>>>, EvoError> {
    let chain = slot.slot().as_ref().ok_or(EvoError::Unavailable)?.chain.clone();
    loop {
        if let Scan::Done(lists) = scan_one_chain(&chain, height, count, member, read)? {
            return Ok(lists);
        }
    }
}

enum Scan<T> {
    Done(Option<Vec<QuorumListFacts<T>>>),
    /// A reorg took the scan's start off the active chain between two turns.
    ChainLeft,
}

fn scan_one_chain<R: ScanRead>(
    chain: &ChainHandle,
    height: Option<i32>,
    count: Option<i32>,
    member: Option<ProTxHash>,
    read: R,
) -> Result<Scan<R::Out>, EvoError> {
    let aborted = |_| EvoError::Failed(dashd_rpc::blockchain::ABORTED.into());
    let first = chain.on_v_built(move |on_v, q| {
        let (tip, _) = q.chain.private_tip().ok_or(EvoError::Unavailable)?;
        if let Some(hash) = member
            && q.evo_view().list_for_block(tip.id)?.get(&hash).is_none()
        {
            return Ok(None);
        }
        let start = match height {
            Some(h) if h < 0 || i64::from(h) > i64::from(tip.height) => {
                return Err(EvoError::HeightOutOfRange);
            }
            Some(h) => q.chain.ancestor(tip.id, h as u32).ok_or(EvoError::HeightOutOfRange)?,
            None => tip.id,
        };
        let enabled = q
            .evo_view()
            .with_qc(q.bls(), |qc| {
                enabled_quorum_params(&qc.llmq, start)
                    .map(|types| types.into_iter().map(|(t, p)| (t, *p)).collect::<Vec<_>>())
            })
            .map_err(read_error)?
            .map_err(|e| read_error(e.into()))?;
        let mut builds = 0;
        let lists = enabled.into_iter().map(|(llmq_type, params)| {
            let count = count
                .filter(|n| *n >= 0)
                .map_or_else(|| usize::from(params.signing_active_quorum_count), |n| n as usize);
            let scan = TypeScan {
                llmq_type,
                params,
                start,
                count,
            };
            let unbuilt = q.bind(on_v).unbuilt_newest(llmq_type, start, count);
            let unbuilt = unbuilt.map_err(read_error)?;
            if !unbuilt.is_empty() && builds + unbuilt.len() > QUORUMS_PER_TURN {
                return Ok((scan, Newest::Unbuilt(unbuilt)));
            }
            builds += unbuilt.len();
            Ok((scan, scan.newest(on_v, q, read)?))
        });
        lists.collect::<Result<Vec<_>, EvoError>>().map(Some)
    });
    let Some(scans) = first.recv().map_err(aborted)?.map_err(read_error)?? else {
        return Ok(Scan::Done(None));
    };
    let mut lists = Vec::with_capacity(scans.len());
    for (scan, mut newest) in scans {
        let (mut quorums, mut older) = loop {
            let mut unbuilt = match newest {
                Newest::Read(quorums, older) => break (quorums, older),
                Newest::Unbuilt(unbuilt) => unbuilt,
            };
            #[cfg(test)]
            before_turn(scan.llmq_type, Some(unbuilt.len()));
            let turn = chain.on_v_built(move |on_v, q| {
                if !on_active_chain(q, scan.start) {
                    return Ok(None);
                }
                if unbuilt.is_empty() {
                    return scan.newest(on_v, q, read).map(Some);
                }
                let rest = unbuilt.split_off(unbuilt.len().min(QUORUMS_PER_TURN));
                q.bind(on_v).build_quorums(scan.llmq_type, &unbuilt).map_err(read_error)?;
                Ok::<_, EvoError>(Some(Newest::Unbuilt(rest)))
            });
            newest = match turn.recv().map_err(aborted)?.map_err(read_error)?? {
                Some(newest) => newest,
                None => return Ok(Scan::ChainLeft),
            };
        };
        while let Some((mut pages, left)) = older {
            let max = left.min(R::PER_TURN);
            #[cfg(test)]
            before_turn(scan.llmq_type, None);
            let turn = chain.on_v_built(move |on_v, q| {
                if !on_active_chain(q, scan.start) {
                    return Ok((OlderQuorums::ChainLeft, pages));
                }
                let types = (scan.llmq_type, &scan.params);
                read.older(on_v, q, types, &mut pages, max).map(|read| (read, pages))
            });
            let (read, pages) = turn.recv().map_err(aborted)?.map_err(read_error)??;
            let read = match read {
                OlderQuorums::Read(read) => read,
                OlderQuorums::Missing => {
                    quorums.clear();
                    break;
                }
                OlderQuorums::ChainLeft => return Ok(Scan::ChainLeft),
            };
            older = (read.len() == max && left > max).then(|| (pages, left - max));
            quorums.extend(read.into_iter().flatten());
        }
        lists.push(QuorumListFacts {
            type_name: scan.llmq_type.to_string(),
            quorums,
        });
    }
    Ok(Scan::Done(Some(lists)))
}

#[cfg(test)]
thread_local! {
    /// Called before each further turn of this thread's scans, with the type and, in a turn for its
    /// newest quorums, how many it has yet to build.
    pub(crate) static BEFORE_TURN: std::cell::RefCell<Option<TurnHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) type TurnHook = Box<dyn FnMut(LlmqType, Option<usize>)>;

#[cfg(test)]
fn before_turn(llmq_type: LlmqType, unbuilt: Option<usize>) {
    BEFORE_TURN.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook(llmq_type, unbuilt);
        }
    });
}

fn on_active_chain(q: &ChainQuery<'_>, block: BlockId) -> bool {
    q.chain
        .private_tip()
        .and_then(|(tip, _)| q.chain.ancestor(tip.id, q.chain.header(block).height))
        .is_some_and(|at| at == block)
}

/// One type's scan.
#[derive(Clone, Copy)]
struct TypeScan {
    llmq_type: LlmqType,
    params: LlmqParams,
    start: BlockId,
    count: usize,
}

/// The quorums of a scan that the scan cache holds, or takes from it.
enum Newest<T> {
    /// To build first, in turns of their own: more than the first turn had left to build.
    Unbuilt(Vec<BlockId>),
    /// Read, and where the scan goes on for how many more.
    Read(Vec<T>, Option<(BasePages, usize)>),
}

impl TypeScan {
    fn newest<R: ScanRead>(
        self,
        on_v: &OnV<'_>,
        q: &ChainQuery<'_>,
        read: R,
    ) -> Result<Newest<R::Out>, EvoError> {
        let newest = q.bind(on_v).scan_newest(self.llmq_type, self.start, self.count);
        let (scanned, pages) = newest.map_err(read_error)?;
        let older = pages.map(|pages| (pages, self.count - scanned.len()));
        let mut quorums = Vec::with_capacity(scanned.len());
        for quorum in &scanned {
            quorums.extend(read.read(q, quorum, &self.params)?);
        }
        Ok(Newest::Read(quorums, older))
    }
}

// Core: v24.0.3 src/rpc/quorums.cpp:297-300
pub(super) fn llmq_context(slot: &ChainSlot) -> Result<(), EvoError> {
    if slot.slot().is_some() {
        Ok(())
    } else {
        Err(EvoError::LlmqUnavailable)
    }
}

/// [`info`]'s read without a turn on V: a built quorum whose mining block is on the published
/// active chain (its base block then is too, which is checked as well). `None` for any other, and
/// for a rotated type, whose previous quorum is in V's stores. Only a quorum it answers with gets
/// the object cache's recency stamp, as on V; the mined commitments' caches get none. Like the
/// other reads of the published tip it answers after V aborted, until the slot is detached.
pub(crate) fn published_info(
    slot: &ChainSlot,
    llmq_type: u8,
    hash: &BlockHash,
) -> Option<(QuorumFacts, QuorumPtr, LlmqParams)> {
    let chain = slot.slot().as_ref()?.chain.clone();
    let (view, reader) = (chain.view(), chain.reader());
    let cache = slot.quorum_cache.lock().unwrap_or_else(PoisonError::into_inner).clone()?;
    let llmq_type = LlmqType::from_base(llmq_type);
    let params = cache.params.consensus.llmq(llmq_type).filter(|params| !params.use_rotation)?;
    let quorum = cache.facade.peek_quorum(llmq_type, hash)?;
    let mined = reader.entry(reader.lookup(&quorum.mined_block)?)?;
    let base = reader.entry(quorum.base)?;
    let active = &view.snap.active;
    if active.at(mined.height) != Some(mined.id) || active.at(base.height) != Some(base.id) {
        return None;
    }
    cache.facade.use_quorum(llmq_type, hash, &quorum);
    Some((facts(base.height as i32, *view.bls(), &quorum, params), quorum, *params))
}

/// [`published_info`] answers what it can, the rest is read in one V turn.
// Core: rpc/quorums.cpp:291
pub(super) fn info(
    slot: &ChainSlot,
    llmq_type: u8,
    hash: BlockHash,
    include_sk_share: bool,
) -> Result<QuorumFacts, EvoError> {
    if let Some((mut facts, quorum, params)) = published_info(slot, llmq_type, &hash) {
        add_shares(&mut facts, &quorum, &params, include_sk_share);
        return Ok(facts);
    }
    let chain = slot.slot().as_ref().ok_or(EvoError::Unavailable)?.chain.clone();
    let (mut facts, quorum, params) = chain
        .on_v_built(move |on_v: &OnV<'_>, q: &ChainQuery<'_>| {
            let llmq_type = LlmqType::from_base(llmq_type);
            let params =
                q.chain.params().consensus.llmq(llmq_type).ok_or(EvoError::InvalidQuorumType)?;
            let hash = QuorumHash::from(*hash.as_bytes());
            let quorum = q
                .bind(on_v)
                .quorum(llmq_type, &hash)
                .map_err(read_error)?
                .ok_or(EvoError::QuorumNotFound)?;
            let mut facts = facts_on_v(q, &quorum, params);
            facts.prev_failures = prev_failures(q, &quorum, params, &facts)?;
            Ok::<_, EvoError>((facts, quorum, *params))
        })
        .recv()
        .map_err(|_| EvoError::Failed(dashd_rpc::blockchain::ABORTED.into()))?
        .map_err(read_error)??;
    add_shares(&mut facts, &quorum, &params, include_sk_share);
    Ok(facts)
}

// Core: v24.0.7 src/rpc/quorums.cpp:913-915, 935-947
pub(super) fn get_data(
    slot: &ChainSlot,
    node_id: i64,
    llmq_type: u8,
    hash: BlockHash,
    data_mask: u16,
    pro_tx: ProTxHash,
) -> Result<bool, EvoError> {
    let chain = slot.slot().as_ref().ok_or(EvoError::LlmqUnavailable)?.chain.clone();
    let net_quorum = slot.net_quorum.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let net_quorum = net_quorum.ok_or(EvoError::LlmqUnavailable)?;
    let llmq_type = LlmqType::from_base(llmq_type);
    let quorum_hash = chain
        .on_v_built(move |on_v: &OnV<'_>, q: &ChainQuery<'_>| {
            let _ =
                q.chain.params().consensus.llmq(llmq_type).ok_or(EvoError::InvalidQuorumType)?;
            let hash = QuorumHash::from(*hash.as_bytes());
            let quorum = q
                .bind(on_v)
                .quorum(llmq_type, &hash)
                .map_err(read_error)?
                .ok_or(EvoError::QuorumNotFound)?;
            Ok::<_, EvoError>(BlockHash::from(*quorum.commitment.quorum_hash().as_bytes()))
        })
        .recv()
        .map_err(|_| EvoError::Failed(dashd_rpc::blockchain::ABORTED.into()))?
        .map_err(read_error)??;
    Ok(net_quorum.request_rpc(
        node_id,
        dash_llmq::qdata::tracker::Request {
            llmq_type,
            quorum_hash,
            data_mask,
            pro_tx,
            error: dash_llmq::qdata::tracker::Request::ERROR_UNDEFINED,
        },
    ))
}

/// The key shares Core's `BuildQuorumInfo` reads from the cached quorum, off V. The keys lock is
/// taken per read, as Core takes `cs_vvec_shShare` per `GetPubKeyShare`, so a cold share build
/// for a large quorum does not hold the signers off for the whole answer. Its presence rules are
/// `dash_llmq::quorum::quorum_info`'s (dash-llmq/src/quorum/info.rs), which takes the lock once;
/// a change to one is a change to both.
// Core: v24.0.0 src/rpc/quorums.cpp:225-244, src/llmq/quorums.cpp:155-179
pub(crate) fn add_shares(
    facts: &mut QuorumFacts,
    quorum: &QuorumPtr,
    params: &LlmqParams,
    include_sk: bool,
) {
    let scheme = facts.bls.scheme();
    let keys = || quorum.keys.lock().unwrap_or_else(PoisonError::into_inner);
    if !params.is_single_member() {
        let members: Vec<ProTxHash> = quorum.members.iter().map(|m| m.pro_tx_hash).collect();
        let operator_keys: Vec<_> = quorum.members.iter().map(|m| m.operator_key()).collect();
        let view = QuorumView {
            llmq: params,
            commitment: &quorum.commitment,
            fields: quorum.commitment.bls(),
            members: &members,
            operator_keys: &operator_keys,
        };
        facts.pub_key_shares = (0..members.len())
            .map(|i| {
                let share = keys().pub_key_share(&view, i);
                share.is_valid().then(|| share.to_bytes(scheme))
            })
            .collect();
    }
    if include_sk {
        facts.sk_share = keys().sk_share().filter(|sk| sk.is_valid()).map(|sk| sk.to_bytes(scheme));
    }
}

// Core: v24.0.2 src/rpc/quorums.cpp:203-211
fn prev_failures(
    q: &ChainQuery<'_>,
    quorum: &QuorumPtr,
    params: &LlmqParams,
    facts: &QuorumFacts,
) -> Result<Option<i32>, EvoError> {
    if !params.use_rotation {
        return Ok(None);
    }
    let previous = q
        .evo_view()
        .with_qc(q.bls(), |qc| {
            qc.mined.nth_mined_by_index(quorum.llmq_type, quorum.base, facts.index, 0)
        })
        .map_err(read_error)?
        .map_err(EvoError::from)?;
    Ok(Some(previous.map_or(0, |base| {
        (facts.base_height - q.chain.header(base).height as i32) / i32::from(params.dkg_interval)
            - 1
    })))
}

// Core: rpc/quorums.cpp:197
fn facts_on_v(q: &ChainQuery<'_>, quorum: &QuorumPtr, params: &LlmqParams) -> QuorumFacts {
    facts(q.chain.header(quorum.base).height as i32, q.bls(), quorum, params)
}

fn facts(base_height: i32, bls: BlsCtx, quorum: &QuorumPtr, params: &LlmqParams) -> QuorumFacts {
    let index = quorum.commitment.quorum_index().unwrap_or(0);
    let members: Vec<_> = quorum
        .members
        .iter()
        .enumerate()
        .map(|(i, member)| {
            (member.clone(), quorum.commitment.valid_members().get(i as u64).unwrap_or(false))
        })
        .collect();
    let valid_count = members.iter().filter(|(_, valid)| *valid).count();
    QuorumFacts {
        type_name: quorum.llmq_type.to_string(),
        rotated: params.use_rotation,
        base_height,
        hash: quorum.base_hash,
        index,
        mined_block: quorum.mined_block,
        prev_failures: None,
        members,
        valid_count,
        single_member: params.is_single_member(),
        bls,
        quorum_pk: quorum.commitment.bls().quorum_public_key.to_bytes(bls.scheme()),
        pub_key_shares: vec![],
        sk_share: None,
    }
}

fn read_error(error: OnVMembersError) -> EvoError {
    match error {
        OnVMembersError::Members(MemberError::View(error)) => error.into(),
        error => EvoError::Failed(error.to_string()),
    }
}

/// One `quorumConnections` entry as V read it: the type and quorum index, and at an active
/// masternode a base at or below the tip.
pub(crate) struct ConnRead {
    pub(crate) llmq_type: LlmqType,
    pub(crate) params: LlmqParams,
    pub(crate) quorum_index: i64,
    pub(crate) base: Option<ConnBase>,
}

/// A quorum's base block, the tip it was read at and the quorum's members.
pub(crate) struct ConnBase {
    pub(crate) height: i64,
    pub(crate) hash: BlockHash,
    pub(crate) tip_height: i64,
    pub(crate) members: Vec<[u8; 32]>,
}

/// What `quorum dkgstatus` reads in one V turn: the entries per enabled type and index, then the
/// mineable commitments.
pub(crate) type DkgStatusRead = (Vec<ConnRead>, Vec<P2pCommitment>);

/// `quorum dkgstatus`.
///
/// A build without `dkg-runtime` does not serve the command: it answers as the `quorum` family
/// does for an unknown subcommand. With `dkg-runtime`, a node with neither role answers Core's
/// object without `session` (the miner node `mine_quorum` reads).
// Core: v24.0.0 src/rpc/quorums.cpp:336-454 quorum_dkgstatus
pub(super) fn dkg_status(slot: &ChainSlot, detail: i32) -> Result<UniValue, EvoError> {
    let source = slot.dkg.get().cloned();
    if cfg!(not(feature = "dkg-runtime")) && source.is_none() {
        return Err(EvoError::Param(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Must be a valid command",
        )));
    }
    let chain = slot.slot().as_ref().ok_or(EvoError::Unavailable)?.chain.clone();
    let active = source.as_ref().is_some_and(|s| s.active_pro_tx().is_some());
    let read: DkgStatusRead =
        chain
            .on_v(move |on_v, q| dkg_status_read(on_v, q, active))
            .recv()
            .map_err(|_| EvoError::Failed(dashd_rpc::blockchain::ABORTED.into()))??;
    Ok(write_dkg_status(source.as_deref(), detail, read))
}

/// `quorum dkgsimerror` after its rate check: `DKGError::from_string`, then
/// `SetSimulatedDKGErrorRate` on the node's one store, whether or not this node runs a DKG
/// session (Core's map is process-global). A build without `dkg-runtime` does not serve the
/// command, as for `quorum dkgstatus`.
// Core: v24.0.2 src/rpc/quorums.cpp:889-894, src/llmq/dkgsession.cpp:42-48
pub(super) fn dkg_sim_error(slot: &ChainSlot, kind: &str, rate: i32) -> Result<bool, EvoError> {
    #[cfg(feature = "dkg-runtime")]
    {
        let Some(kind) = dash_llmq::dkg::sim::SimError::from_name(kind) else {
            return Ok(false);
        };
        slot.dkg_sim
            .set(kind, rate)
            .map_err(|e| EvoError::Param(RpcError::new(RPC_INVALID_PARAMETER, e.to_string())))?;
        Ok(true)
    }
    #[cfg(not(feature = "dkg-runtime"))]
    {
        let _ = (slot, kind, rate);
        Err(EvoError::Param(RpcError::new(RPC_INVALID_PARAMETER, "Must be a valid command")))
    }
}

// Core: v24.0.0 src/rpc/quorums.cpp:360-453
pub(crate) fn write_dkg_status(
    source: Option<&dyn DkgStatusSource>,
    detail: i32,
    (reads, mineable): DkgStatusRead,
) -> UniValue {
    let mut ret = source.map_or_else(UniValue::new_object, |s| s.debug_json(detail));
    let me = source.and_then(|s| s.active_pro_tx()).unwrap_or([0; 32]);
    let mut connected = BTreeMap::new();
    for (pro_tx, addr) in source.map(|s| s.connected_pro_txs()).unwrap_or_default() {
        connected.entry(pro_tx).or_insert(addr);
    }
    let mut connections = Vec::new();
    for read in reads {
        let mut obj = UniValue::new_object();
        obj.push_kv_end("llmqType", read.llmq_type.to_string().into());
        obj.push_kv_end("quorumIndex", read.quorum_index.into());
        if let (Some(base), Some(source)) = (read.base, source) {
            obj.push_kv_end("pQuorumBaseBlockIndex", base.height.into());
            obj.push_kv_end("quorumHash", base.hash.to_string().into());
            obj.push_kv_end("pindexTip", base.tip_height.into());
            let members = base.members;
            let all_connected = source.all_members_connected(read.llmq_type);
            let params = &read.params;
            let all =
                sorted(LlmqTopology.quorum_connections(params, &members, me, false, all_connected));
            let outbound =
                LlmqTopology.quorum_connections(params, &members, me, true, all_connected);
            let arr = all
                .into_iter()
                .map(|pro_tx| {
                    let mut ecj = UniValue::new_object();
                    ecj.push_kv_end("proTxHash", ProTxHash::from(pro_tx).to_string().into());
                    let addr = connected.get(&pro_tx);
                    ecj.push_kv_end("connected", addr.is_some().into());
                    if let Some(addr) = addr {
                        ecj.push_kv_end("address", addr.clone().into());
                    }
                    ecj.push_kv_end("outbound", outbound.contains(&pro_tx).into());
                    ecj
                })
                .collect();
            obj.push_kv_end("quorumConnections", UniValue::Arr(arr));
        }
        connections.push(obj);
    }
    ret.push_kv_end("quorumConnections", UniValue::Arr(connections));
    let mineable = mineable.iter().map(commitment_to_json).collect();
    ret.push_kv_end("minableCommitments", UniValue::Arr(mineable));
    ret
}

/// `std::set<uint256>`'s order: the stored bytes, compared as `memcmp` compares them.
fn sorted(set: impl IntoIterator<Item = [u8; 32]>) -> Vec<[u8; 32]> {
    let mut v: Vec<_> = set.into_iter().collect();
    v.sort_unstable();
    v
}

// Core: v24.0.0 src/rpc/quorums.cpp:369-450
fn dkg_status_read(
    on_v: &OnV<'_>,
    q: &ChainQuery<'_>,
    active: bool,
) -> Result<DkgStatusRead, EvoError> {
    let (tip, _) = q.chain.private_tip().ok_or(EvoError::Unavailable)?;
    let tip_height = i64::from(tip.height);
    let pool = q.evo_view().mineable();
    let enabled = q
        .evo_view()
        .with_qc(q.bls(), |qc| -> Result<_, EvoError> {
            let types =
                enabled_quorum_params(&qc.llmq, tip.id).map_err(|e| read_error(e.into()))?;
            let mut out = Vec::new();
            for (llmq_type, params) in types {
                let rotation = is_quorum_rotation_enabled(&qc.llmq, params, tip.id)
                    .map_err(|e| read_error(e.into()))?;
                let mineable = pool
                    .mineable_commitments(qc, llmq_type, params, tip.id, tip.height + 1)
                    .map_err(|e| EvoError::Failed(format!("{e:?}")))?;
                out.push((llmq_type, *params, rotation, mineable.unwrap_or_default()));
            }
            Ok(out)
        })
        .map_err(read_error)??;
    let mut reads = Vec::new();
    let mut mineable = Vec::new();
    for (llmq_type, params, rotation, commitments) in enabled {
        let count = if rotation {
            i64::from(params.signing_active_quorum_count)
        } else {
            1
        };
        for quorum_index in 0..count {
            let mut read = ConnRead {
                llmq_type,
                params,
                quorum_index,
                base: None,
            };
            let height = tip_height - tip_height % i64::from(params.dkg_interval) + quorum_index;
            if active && height <= tip_height {
                let base = q.chain.ancestor(tip.id, height as u32).ok_or(EvoError::Unavailable)?;
                let hash = q.chain.header(base).hash;
                let members = q.bind(on_v).members(llmq_type, base, false).map_err(read_error)?;
                let members = members.iter().map(|m| *m.pro_tx_hash.as_bytes()).collect();
                read.base = Some(ConnBase {
                    height,
                    hash,
                    tip_height,
                    members,
                });
            }
            reads.push(read);
        }
        mineable.extend(commitments);
    }
    Ok((reads, mineable))
}

/// `quorum dkginfo`'s gate: the DKG source is set at step 7c on an active masternode or a
/// `-watchquorums` observer, and only a masternode has an active proTxHash. A build without
/// `dkg-runtime` does not serve the command, as it does not serve `quorum dkgstatus`.
// Core: v24.0.2 src/rpc/quorums.cpp:1043-1045, :1088-1089
pub(super) fn dkg_role(slot: &ChainSlot) -> Result<DkgRole, EvoError> {
    let Some(source) = slot.dkg.get() else {
        if cfg!(not(feature = "dkg-runtime")) {
            return Err(EvoError::Param(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Must be a valid command",
            )));
        }
        return Ok(DkgRole::Neither);
    };
    Ok(source.active_pro_tx().map_or(DkgRole::Observer, |own| DkgRole::Masternode(own.into())))
}

/// `quorum dkginfo`'s reads: the debug manager's session count, then in one V turn at the tip
/// `next_dkg` and, for `pro_tx_hash`, the upcoming sessions.
// Core: v24.0.2 src/rpc/quorums.cpp:1046-1173
pub(super) fn dkg_info(
    slot: &ChainSlot,
    pro_tx_hash: Option<ProTxHash>,
) -> Result<DkgInfoFacts, EvoError> {
    let active_dkgs = slot.dkg.get().map_or(0, |source| source.session_count());
    let chain = slot.slot().as_ref().ok_or(EvoError::Unavailable)?.chain.clone();
    let (next_dkg, upcoming) = chain
        .on_v(move |on_v, q| dkg_info_read(on_v, q, pro_tx_hash))
        .recv()
        .map_err(|_| EvoError::Failed(dashd_rpc::blockchain::ABORTED.into()))??;
    Ok(DkgInfoFacts {
        active_dkgs,
        next_dkg,
        upcoming,
    })
}

/// `minNextDKG`: 1 inside a rotated type's signing window, else the fewest blocks to any
/// configured type's next interval.
// Core: v24.0.2 src/rpc/quorums.cpp:1056-1066
fn next_dkg(llmqs: &[(LlmqType, LlmqParams)], tip_height: i64) -> i64 {
    let mut min = i64::from(i32::MAX);
    for (_, params) in llmqs {
        let interval = i64::from(params.dkg_interval);
        if params.use_rotation
            && tip_height % interval <= i64::from(params.signing_active_quorum_count)
        {
            return 1;
        }
        min = min.min(interval - tip_height % interval);
    }
    min
}

/// An `upcoming_dkgs` entry before its work block is read: the type, index, quorum height and
/// work height.
struct Upcoming {
    llmq_type: LlmqType,
    quorum_index: i64,
    quorum_height: i64,
    work_height: i64,
}

// Core: v24.0.2 src/rpc/quorums.cpp:1051-1170
fn dkg_info_read(
    on_v: &OnV<'_>,
    q: &ChainQuery<'_>,
    pro_tx_hash: Option<ProTxHash>,
) -> Result<(i32, Vec<UpcomingDkg>), EvoError> {
    let (tip, _) = q.chain.private_tip().ok_or(EvoError::Unavailable)?;
    let tip_height = i64::from(tip.height);
    let consensus = &q.chain.params().consensus;
    let llmqs: Vec<(LlmqType, LlmqParams)> =
        consensus.llmq_params().map(|(t, p)| (t, *p)).collect();
    let next = i32::try_from(next_dkg(&llmqs, tip_height)).unwrap_or(i32::MAX);
    let Some(pro_tx_hash) = pro_tx_hash else {
        return Ok((next, Vec::new()));
    };
    let ancestor = |height: i64| {
        u32::try_from(height)
            .ok()
            .filter(|h| i64::from(*h) <= tip_height)
            .and_then(|h| q.chain.ancestor(tip.id, h))
    };
    let dip24_height = i64::from(consensus.deployment_height(BuriedDeployment::Dip0024).to_u32());
    let dip24_quorums_height = i64::from(consensus.dip0024_quorums_height.to_u32());
    // Core: v24.0.2 src/rpc/quorums.cpp:1068-1083 quorum_type_known_enabled
    let known_enabled = |ctx: &LlmqCtx<'_, StoreError>, llmq_type, base_height: i64| {
        let predecessor = base_height - 1;
        if predecessor <= tip_height {
            return match ancestor(predecessor) {
                Some(prev) => is_quorum_type_enabled(ctx, llmq_type, Some(prev)),
                None => Ok(false),
            };
        }
        let overrides = TypeEnabledOverrides {
            dip24_active: Some(base_height >= dip24_height),
            have_dip24_quorums: Some(predecessor >= dip24_quorums_height),
        };
        is_quorum_type_enabled_with(ctx, llmq_type, Some(tip.id), overrides)
    };
    let entries = q
        .evo_view()
        .with_qc(q.bls(), |qc| -> Result<Vec<Upcoming>, EvoError> {
            let mut entries = Vec::new();
            for (llmq_type, params) in &llmqs {
                let interval = i64::from(params.dkg_interval);
                let count = if params.use_rotation {
                    i64::from(params.signing_active_quorum_count)
                } else {
                    1
                };
                for quorum_index in 0..count {
                    let mut quorum_height = tip_height - tip_height % interval + quorum_index;
                    if quorum_height <= tip_height {
                        quorum_height += interval;
                    }
                    let cycle_base = quorum_height - quorum_index;
                    if !known_enabled(&qc.llmq, *llmq_type, cycle_base)
                        .map_err(|e| read_error(e.into()))?
                    {
                        continue;
                    }
                    // Core: v24.0.2 src/rpc/quorums.cpp:1116-1119
                    if params.use_rotation && (cycle_base < 1 || cycle_base < dip24_height) {
                        continue;
                    }
                    // Core: v24.0.2 src/rpc/quorums.cpp:1132-1135
                    let work_height = cycle_base - i64::from(WORK_DIFF_DEPTH);
                    if work_height > tip_height {
                        continue;
                    }
                    entries.push(Upcoming {
                        llmq_type: *llmq_type,
                        quorum_index,
                        quorum_height,
                        work_height,
                    });
                }
            }
            Ok(entries)
        })
        .map_err(read_error)??;
    let v20 = Deployment::Buried(BuriedDeployment::V20);
    let int = |n: i64| i32::try_from(n).map_err(|_| EvoError::InvalidHeight);
    let mut upcoming = Vec::new();
    for entry in entries {
        // Core: v24.0.2 src/rpc/quorums.cpp:1137-1168
        let work = ancestor(entry.work_height);
        let participation = match work {
            _ if !q.deployments.active_after(work, v20) => DkgParticipation::PreV20,
            None => return Err(EvoError::Unavailable),
            Some(work) => {
                let predicted = q
                    .bind(on_v)
                    .members_from_work_block(entry.llmq_type, work, int(entry.quorum_height)?)
                    .map_err(read_error)?;
                match predicted {
                    None => DkgParticipation::NoPrediction,
                    Some(members) => DkgParticipation::Known {
                        is_member: members.iter().any(|m| m.pro_tx_hash == pro_tx_hash),
                        work_height: int(entry.work_height)?,
                        work_hash: q.chain.header(work).hash,
                    },
                }
            }
        };
        upcoming.push(UpcomingDkg {
            llmq_type: entry.llmq_type.to_base(),
            quorum_index: int(entry.quorum_index)?,
            quorum_height: int(entry.quorum_height)?,
            blocks_until_start: int(entry.quorum_height - tip_height)?,
            participation,
        });
    }
    Ok((next, upcoming))
}
