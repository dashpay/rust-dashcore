//! The `gobject` reads of `rpc/governance.cpp` (RP2b G-1): the bare command, `count`, `list`,
//! `diff`, `get` and `getcurrentvotes`. Any other subcommand reaches `gobject` itself. Also
//! `getgovernanceinfo` and `getsuperblockbudget` (RP2b G-2), which read the chain and the chain
//! parameters only, never `node.govman`. `gobject check` and `gobject deserialize` (RP2b G-3),
//! which parse their argument only. `gobject submit` (WL5), which needs no wallet.
//!
//! `DataString` is the object's data as text, and `deserialize` answers the text Core's writer
//! gives. Core returns the raw bytes; where they are not valid UTF-8 this returns
//! `String::from_utf8_lossy` of them, the one declared difference (DEC-2381 Q7).

use std::sync::Arc;

use dash_args::strencodings::{DEFAULT_TRIM_PATTERN, trim_string};
use dash_dml::{Dmn, MnList, ProTxHash};
use dash_governance::GovParams;
use dash_governance::exception::{ExceptionType, GovException};
use dash_governance::json::Value;
use dash_governance::manager::{self, Manager, Submitted};
use dash_governance::object::{self, Check, LoadedType, PROPOSAL, TRIGGER};
use dash_governance::proposal::validate_proposal;
use dash_governance::strings::{hash_hex, hex_str, parse_hex};
use dash_governance::tally::ObjectState;
use dash_governance::{trigger, vote};
use dash_primitives::{GovObject, GovVote, OutPoint, TxHash, VoteOutcome, VoteSignal};
use dash_types::Numeric as _;

use crate::UniValue;
use crate::blockchain::{ABORTED, parse_hash_v};
use crate::commands::{internal_bug, internal_bug_message};
use crate::message::decode_base64;
use crate::peers::amount;
use crate::protocol::{
    self, RPC_CLIENT_IN_INITIAL_DOWNLOAD, RPC_DATABASE_ERROR, RPC_INTERNAL_ERROR,
    RPC_INVALID_PARAMETER, RpcError,
};
use crate::request::{get_int_i32, get_int_i64, param};
use crate::server::{Command, NodeControl, RpcServer};

/// `node.govman`, with the chain reads its RPCs make around it.
pub trait GovernanceRead: Send + Sync {
    /// `GetListAtChainTip()`.
    fn tip_list(&self) -> Arc<MnList>;
    /// `g_txindex->BlockUntilSyncedToCurrentChain()` when a txindex runs.
    fn block_until_synced(&self);
    /// `f` on the manager and the governance parameters under the governance lock. `f` blocks on
    /// nothing: the tip list and the txindex wait come before it.
    fn read(&self, f: &mut dyn FnMut(&Manager, &GovParams));
    /// `GetLastDiffTime()`.
    fn last_diff_time(&self) -> i64;
    /// `UpdateLastDiffTime(GetTime())`.
    fn update_last_diff_time(&self);
    /// `vote.IsValid(tip_mn_list, use_voting_key)` then `ProcessVoteAndRelay`: `None` when
    /// `IsValid` fails, else the intake's outcome.
    // Core: rpc/governance.cpp v24.0.6:930-935
    fn vote_raw(
        &self,
        vote: &GovVote,
        list: &MnList,
        use_voting_key: bool,
    ) -> Option<manager::VoteOutcome>;
    /// `ProcessVoteAndRelay`.
    fn vote(&self, vote: &GovVote, list: &MnList) -> manager::VoteOutcome;
    /// `node.mn_sync->IsBlockchainSynced()`.
    fn blockchain_synced(&self) -> bool;
    /// `GetAdjustedTime()`.
    fn adjusted_time(&self) -> i64;
    /// `IsValidLocally` of `obj` at the tip, then `AddGovernanceObject`, or `AddPostponedObject`
    /// and `RelayObject`; `None` once the node stops. `obj` is not a trigger.
    // Core: rpc/governance.cpp v24.0.7:386-419
    fn submit(&self, obj: GovObject) -> Option<Submitted>;
}

/// The node's `NodeContext::govman`.
pub trait NodeGovernanceRead: Send + Sync {
    /// `None` until init constructs it (step 7), and once shutdown has stopped the RPC server.
    fn govman(&self) -> Option<Arc<dyn GovernanceRead>>;
}

// Core: rpc/governance.cpp v24.0.6:1034-1049
pub fn register_governance_commands(
    server: &RpcServer,
    node: Arc<dyn NodeGovernanceRead>,
    chain: Arc<dyn GovernanceChainRead>,
) {
    // Core: rpc/governance.cpp v24.0.2:827-859
    server.append_command(Command::new("gobject", |_| {
        Err(RpcError::new(RPC_INVALID_PARAMETER, "Must be a valid command"))
    }));
    let reads: [(&str, Read); 6] = [
        ("gobject count", count),
        ("gobject list", |c, g, p| list_or_diff(c, g, p, false)),
        ("gobject diff", |c, g, p| list_or_diff(c, g, p, true)),
        ("gobject get", get),
        ("gobject getcurrentvotes", getcurrentvotes),
        ("gobject submit", submit),
    ];
    for (name, read) in reads {
        let control = Arc::clone(server.control());
        let node = Arc::clone(&node);
        server.append_command(Command::new(name, move |r| read(&*control, &*node, &r.params)));
    }
    let control = Arc::clone(server.control());
    server.append_command(Command::new("voteraw", move |r| {
        voteraw(&*control, &*node, &*chain, &r.params)
    }));
}

/// The network's half of `gobject check`'s `GetAdjustedTime()`.
pub trait TimeOffset: Send + Sync {
    /// `GetTimeOffset()`: 0 until the network has peers' samples.
    fn time_offset(&self) -> i64;
}

/// `gobject check` and `gobject deserialize`. `params` are the chain's, `None` only where init
/// would refuse them.
// Core: rpc/governance.cpp v24.0.2:1040-1041
pub fn register_governance_check_commands(
    server: &RpcServer,
    offset: Arc<dyn TimeOffset>,
    params: Option<GovParams>,
) {
    server.append_command(Command::new("gobject deserialize", |r| deserialize(&r.params)));
    let control = Arc::clone(server.control());
    server.append_command(Command::new("gobject check", move |r| {
        check(&*control, &*offset, params.as_ref(), &r.params)
    }));
}

/// The argument's bytes read as JSON, then written as far as the read got.
// Core: rpc/governance.cpp v24.0.2:72-95
fn deserialize(params: &UniValue) -> Result<UniValue, RpcError> {
    let data = parse_hex(param(params, 0).get_str()?.as_bytes());
    let text = Value::read(&data).1.write().map_err(RpcError::Runtime)?;
    Ok(String::from_utf8_lossy(&text).into_owned().into())
}

/// `LoadData()`'s type, then `ValidateProposal` of a proposal at the adjusted time.
// Core: rpc/governance.cpp v24.0.2:97-140
fn check(
    control: &dyn NodeControl,
    offset: &dyn TimeOffset,
    p: Option<&GovParams>,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let hex = param(params, 0).get_str()?.as_bytes();
    if load_data(&parse_hex(hex)) != LoadedType::Type(PROPOSAL) {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Invalid object type, only proposals can be validated",
        ));
    }
    let adjusted_now = control.now() + offset.time_offset();
    validate_proposal(hex, true, true, adjusted_now, gov_params(control, p)?)
        .map_err(invalid_proposal)?;
    let mut ret = UniValue::new_object();
    ret.push_kv_end("Object status", "OK".into());
    Ok(ret)
}

/// The chain reads of `getgovernanceinfo`.
pub trait GovernanceChainRead: Send + Sync {
    /// The active tip's height and `GetListAtChainTip()`; `None` before the chainstate loads.
    fn tip(&self) -> Option<(i32, Arc<MnList>)>;
}

/// `getgovernanceinfo` and `getsuperblockbudget`. `params` are the chain's, `None` only where
/// init would refuse them.
// Core: rpc/governance.cpp v24.0.2:1036-1037
pub fn register_governance_info_commands(
    server: &RpcServer,
    chain: Arc<dyn GovernanceChainRead>,
    params: Option<GovParams>,
) {
    let params = Arc::new(params);
    let control = Arc::clone(server.control());
    let p = Arc::clone(&params);
    server.append_command(Command::new("getgovernanceinfo", move |_| {
        getgovernanceinfo(&*control, &*chain, p.as_ref().as_ref())
    }));
    let control = Arc::clone(server.control());
    server.append_command(Command::new("getsuperblockbudget", move |r| {
        getsuperblockbudget(&*control, params.as_ref().as_ref(), &r.params)
    }));
}

// Core: rpc/governance.cpp v24.0.2:944-991
fn getgovernanceinfo(
    control: &dyn NodeControl,
    chain: &dyn GovernanceChainRead,
    p: Option<&GovParams>,
) -> Result<UniValue, RpcError> {
    let (height, list) = chain.tip().ok_or_else(|| {
        internal_bug(control, "chainman.ActiveChain().Tip()", file!(), line!(), "operator()")
    })?;
    let p = gov_params(control, p)?;
    let (last, next) = trigger::nearest_superblock_heights_checked(height, p).ok_or_else(|| {
        let check = "nearest superblock heights fit in int";
        let message =
            internal_bug_message(control, check, file!(), line!(), "GetNearestSuperblocksHeights");
        RpcError::new(RPC_INTERNAL_ERROR, message)
    })?;
    let budget = payments_limit(control, next, p)?;
    let mut obj = UniValue::new_object();
    obj.push_kv_end("governanceminquorum", p.min_quorum().into());
    obj.push_kv_end("proposalfee", amount(object::PROPOSAL_FEE));
    obj.push_kv_end("superblockcycle", p.superblock_cycle().into());
    obj.push_kv_end("superblockmaturitywindow", p.superblock_maturity_window().into());
    obj.push_kv_end("lastsuperblock", last.into());
    obj.push_kv_end("nextsuperblock", next.into());
    obj.push_kv_end("fundingthreshold", (list.counts().valid_weighted / 10).into());
    obj.push_kv_end("governancebudget", amount(budget));
    Ok(obj)
}

// Core: rpc/governance.cpp v24.0.2:993-1018
fn getsuperblockbudget(
    control: &dyn NodeControl,
    p: Option<&GovParams>,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let height = get_int_i32(param(params, 0))?;
    if height < 0 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range"));
    }
    let p = gov_params(control, p)?;
    Ok(amount(payments_limit(control, height, p)?))
}

fn gov_params<'a>(
    control: &dyn NodeControl,
    p: Option<&'a GovParams>,
) -> Result<&'a GovParams, RpcError> {
    p.ok_or_else(|| internal_bug(control, "Params()", file!(), line!(), "operator()"))
}

/// `CSuperblock::GetPaymentsLimit`. Where Core's subsidy code asserts (a superblock at height 0
/// under `-budgetparams`, which aborts dashd), -32603 with the internal-bug text (DEC-2381 Q9).
fn payments_limit(control: &dyn NodeControl, height: i32, p: &GovParams) -> Result<i64, RpcError> {
    trigger::payments_limit(height, p).map_err(|_| {
        let message =
            internal_bug_message(control, "isDevnet", file!(), line!(), "GetBlockSubsidyHelper");
        RpcError::new(RPC_INTERNAL_ERROR, message)
    })
}

type Read = fn(&dyn NodeControl, &dyn NodeGovernanceRead, &UniValue) -> Result<UniValue, RpcError>;

/// `CHECK_NONFATAL(node.govman)`.
fn govman(
    control: &dyn NodeControl,
    node: &dyn NodeGovernanceRead,
    func: &str,
) -> Result<Arc<dyn GovernanceRead>, RpcError> {
    node.govman().ok_or_else(|| {
        crate::commands::internal_bug(control, "node.govman", file!(), line!(), func)
    })
}

/// The string argument `i`, or `default` when it is null.
fn str_or<'a>(params: &'a UniValue, i: usize, default: &'a str) -> Result<&'a str, RpcError> {
    match param(params, i) {
        UniValue::Null => Ok(default),
        v => Ok(v.get_str()?),
    }
}

/// `ToJson()` or `ToString()` of the manager.
// Core: rpc/governance.cpp v24.0.2:56-67; governance/governance.cpp v24.0.2:1058-1120
fn count(
    control: &dyn NodeControl,
    node: &dyn NodeGovernanceRead,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let mode = str_or(params, 0, "json")?;
    if mode != "json" && mode != "all" {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "mode can be 'json' or 'all'"));
    }
    let gov = govman(control, node, "operator()")?;
    let mut counts = [0u64; 6];
    gov.read(&mut |m, _| {
        let [total, proposals, triggers, other, erased, votes] = &mut counts;
        for st in m.objects().values() {
            match st.obj_type {
                PROPOSAL => *proposals += 1,
                TRIGGER => *triggers += 1,
                _ => *other += 1,
            }
        }
        *total = m.objects().len() as u64;
        *erased = m.erased_len() as u64;
        *votes = m.vote_index_len() as u64;
    });
    let [total, proposals, triggers, other, erased, votes] = counts;
    if mode == "all" {
        return Ok(format!(
            "Governance Objects: {total} (Proposals: {proposals}, Triggers: {triggers}, Other: \
             {other}; Erased: {erased}), Votes: {votes}"
        )
        .into());
    }
    let mut ret = UniValue::new_object();
    let keys = ["objects_total", "proposals", "triggers", "other", "erased", "votes"];
    for (key, n) in keys.into_iter().zip(counts) {
        ret.push_kv_end(key, n.into());
    }
    Ok(ret)
}

/// `gobject list` and `gobject diff`: a bad signal or type is a string result. `ListObjects`
/// reads the tip list, waits for the txindex, then takes the objects created at or after the
/// start under the governance lock, and sets the last-diff time. Core passes the start as an
/// `int`, which wraps once the clock reaches 2^31; the full time is kept here.
// Core: rpc/governance.cpp v24.0.2:625-656, :688-711
fn list_or_diff(
    control: &dyn NodeControl,
    node: &dyn NodeGovernanceRead,
    params: &UniValue,
    diff: bool,
) -> Result<UniValue, RpcError> {
    let signal = str_or(params, 0, "valid")?;
    if !["valid", "funding", "delete", "endorsed", "all"].contains(&signal) {
        return Ok(
            "Invalid signal, should be 'valid', 'funding', 'delete', 'endorsed' or 'all'".into()
        );
    }
    let ty = str_or(params, 1, "all")?;
    if !["proposals", "triggers", "all"].contains(&ty) {
        return Ok("Invalid type, should be 'proposals', 'triggers' or 'all'".into());
    }
    let gov = govman(control, node, "operator()")?;
    let start = if diff {
        gov.last_diff_time()
    } else {
        0
    };
    let list = gov.tip_list();
    gov.block_until_synced();
    let mut ret = UniValue::new_object();
    gov.read(&mut |m, p| {
        for obj in m.all_newer_than(start, false) {
            let hash = object::hash(obj);
            let Some(st) = m.object(&hash) else {
                continue;
            };
            let flag = match signal {
                "valid" => st.cached_valid,
                "funding" => st.cached_funding,
                "delete" => st.cached_delete,
                "endorsed" => st.cached_endorsed,
                _ => true,
            };
            let kind = match ty {
                "proposals" => st.obj_type == PROPOSAL,
                "triggers" => st.obj_type == TRIGGER,
                _ => true,
            };
            if !flag || !kind {
                continue;
            }
            let mut entry = state_json(obj, st, p, "fBlockchainValidity");
            push_votes(&mut entry, st, &list, vote::SIGNAL_FUNDING);
            ret.push_kv_end(hash_hex(&hash), entry);
        }
    });
    gov.update_last_diff_time();
    Ok(ret)
}

/// `gobject get <hash>`: the state with `fLocalValidity` and the counts of each signal.
// Core: rpc/governance.cpp v24.0.2:737-770
fn get(
    control: &dyn NodeControl,
    node: &dyn NodeGovernanceRead,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let hash = gov_hash(param(params, 0), "GovObj hash")?;
    let gov = govman(control, node, "operator()")?;
    gov.block_until_synced();
    let list = gov.tip_list();
    let mut ret = None;
    gov.read(&mut |m, p| {
        let (Some(st), Some(obj)) = (m.object(&hash), m.object_for_hash(&hash)) else {
            return;
        };
        let mut entry = state_json(obj, st, p, "fLocalValidity");
        let results = [
            ("FundingResult", vote::SIGNAL_FUNDING),
            ("ValidResult", vote::SIGNAL_VALID),
            ("DeleteResult", vote::SIGNAL_DELETE),
            ("EndorsedResult", vote::SIGNAL_ENDORSED),
        ];
        for (key, signal) in results {
            entry.push_kv_end(key, votes_json(st, &list, signal));
        }
        ret = Some(entry);
    });
    ret.ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Unknown governance object"))
}

/// `gobject getcurrentvotes <hash> [txid] [vout]`: the filter applies only when both are given,
/// and a null outpoint filters nothing.
// Core: rpc/governance.cpp v24.0.2:773-825; governance/governance.cpp v24.0.2:568-604
fn getcurrentvotes(
    control: &dyn NodeControl,
    node: &dyn NodeGovernanceRead,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let hash = gov_hash(param(params, 0), "Governance hash")?;
    let mut filter = None;
    if !param(params, 1).is_null() && !param(params, 2).is_null() {
        let txid: TxHash = parse_hash_v(param(params, 1), "Masternode Collateral hash")?;
        let outpoint = OutPoint::new(txid, atoi_u32(param(params, 2).get_str()?));
        filter = (!outpoint.is_null()).then_some(outpoint);
    }
    let gov = govman(control, node, "operator()")?;
    let list = gov.tip_list();
    let mut ret = None;
    gov.read(&mut |m, _| {
        if m.object(&hash).is_none() {
            return;
        }
        let mut votes = UniValue::new_object();
        for v in m.get_current_votes(&hash, filter.as_ref(), &list) {
            let op = v.masternode_outpoint();
            let weight = list.get_by_collateral(&op).map_or(0, |d| d.weight());
            let text = format!(
                "{}:{}:{}:{}:{weight}",
                object::outpoint_short(&op),
                v.time(),
                vote::outcome_to_string(vote::outcome(&v)),
                vote::signal_to_string(vote::signal(&v)),
            );
            votes.push_kv_end(hash_hex(&vote::hash(&v)), text.into());
        }
        ret = Some(votes);
    });
    ret.ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Unknown governance-hash"))
}

/// `gobject submit <parent> <revision> <time> <data> <fee txid>`: an object whose collateral is on
/// the chain, checked and relayed.
// Core: rpc/governance.cpp v24.0.7:312-423
fn submit(
    control: &dyn NodeControl,
    node: &dyn NodeGovernanceRead,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let gov = govman(control, node, "operator()")?;
    if !gov.blockchain_synced() {
        let m =
            "Must wait for client to sync with masternode network. Try again in a minute or so.";
        return Err(RpcError::new(RPC_CLIENT_IN_INITIAL_DOWNLOAD, m));
    }
    let collateral = parse_hash_v(param(params, 4), "fee-txid")?;
    let (parent, revision, time, data_hex) = object_params(params)?;
    let obj = new_object(parent, revision, time, collateral, data_hex);
    let hash = hash_hex(&object::hash(&obj));
    let plain = String::from_utf8_lossy(obj.data());
    tracing::debug!(target: "gobject", "gobject_submit -- GetDataAsPlainString = {plain}, hash = {hash}, txid = {collateral}");
    match object::object_type(&obj) {
        TRIGGER => {
            tracing::info!(
                "govobject(submit) -- Object submission rejected because submission of trigger is disabled"
            );
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Submission of triggers is not available",
            ));
        }
        PROPOSAL => check_proposal(&*gov, data_hex)?,
        _ => {}
    }
    gov.block_until_synced();
    match gov.submit(obj).ok_or_else(|| RpcError::new(RPC_DATABASE_ERROR, ABORTED))? {
        Submitted::Invalid(e) => {
            tracing::info!(
                "gobject(submit) -- Object submission rejected because object is not valid - hash = {hash}, strError = {e}"
            );
            let m = format!("Governance object is not valid - {hash} - {e}");
            Err(RpcError::new(RPC_INTERNAL_ERROR, m))
        }
        Submitted::Postponed | Submitted::Added => {
            tracing::info!("gobject(submit) -- Adding locally created governance object - {hash}");
            Ok(hash.into())
        }
    }
}

/// The parent (`"0"` is the root), revision, creation time and data hex that `gobject submit` and
/// `gobject prepare` begin with.
// Core: rpc/governance.cpp v24.0.7:173-184, :352-364
fn object_params(params: &UniValue) -> Result<(TxHash, i32, i64, &str), RpcError> {
    let parent = match param(params, 0).get_str()? {
        "0" => TxHash::from([0; 32]),
        _ => parse_hash_v(param(params, 0), "parent-hash")?,
    };
    let revision = get_int_i32(param(params, 1))?;
    let time = get_int_i64(param(params, 2))?;
    Ok((parent, revision, time, param(params, 3).get_str()?))
}

/// The `LoadData()` of a `CGovernanceObject` built from `data`, with its log line.
// Core: governance/object.cpp:634-656 v24.0.7
fn load_data(data: &[u8]) -> LoadedType {
    object::try_load_data(data).unwrap_or_else(|line| {
        tracing::info!("{line}");
        LoadedType::Unparsable
    })
}

/// `CGovernanceObject(parent, revision, time, collateral, data)`, unsigned.
// Core: governance/object.cpp v24.0.7:311-318
fn new_object(
    parent: TxHash,
    revision: i32,
    time: i64,
    collateral: TxHash,
    data_hex: &str,
) -> GovObject {
    let data = parse_hex(data_hex.as_bytes());
    let ty = match load_data(&data) {
        LoadedType::Type(ty) => ty,
        LoadedType::Unchanged | LoadedType::Unparsable => 0,
    };
    let no_masternode = OutPoint::new(TxHash::from([0; 32]), u32::MAX);
    let ty = dash_primitives::GovObjectType::from_base(ty);
    GovObject::new(parent, revision, time, collateral, data, ty, no_masternode, Vec::new())
}

/// `ValidateProposal` of the data `gobject submit` and `gobject prepare` were given.
fn check_proposal(gov: &dyn GovernanceRead, data_hex: &str) -> Result<(), RpcError> {
    let now = gov.adjusted_time();
    let mut verdict = Ok(());
    gov.read(&mut |_, p| verdict = validate_proposal(data_hex.as_bytes(), true, true, now, p));
    verdict.map_err(invalid_proposal)
}

fn invalid_proposal(e: String) -> RpcError {
    RpcError::new(RPC_INVALID_PARAMETER, format!("Invalid proposal data, error messages: {e}"))
}

/// `voteraw`: check the arguments, object, base64 signature, tip masternode and signature in
/// Core's order, then hand the vote to `ProcessVoteAndRelay`.
// Core: rpc/governance.cpp v24.0.6:861-942; governance/object.cpp v24.0.6:326-333
fn voteraw(
    control: &dyn NodeControl,
    node: &dyn NodeGovernanceRead,
    chain: &dyn GovernanceChainRead,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let mn_txid: TxHash = parse_hash_v(param(params, 0), "mn collateral tx hash")?;
    let outpoint = OutPoint::new(mn_txid, get_int_i32(param(params, 1))? as u32);
    let parent: TxHash = parse_hash_v(param(params, 2), "Governance hash")?;
    let (signal, outcome) = vote_params(param(params, 3), param(params, 4))?;
    let gov = govman(control, node, "operator()")?;
    let mut obj_type = None;
    gov.read(&mut |m, _| obj_type = m.object(&object::txid_bytes(&parent)).map(|st| st.obj_type));
    let obj_type = obj_type.ok_or_else(object_not_found)?;
    let time = get_int_i64(param(params, 5))?;
    let sig = decode_base64(param(params, 6).get_str()?).ok_or_else(|| {
        RpcError::new(protocol::RPC_INVALID_ADDRESS_OR_KEY, "Malformed base64 encoding")
    })?;
    let (_, list) = chain
        .tip()
        .ok_or_else(|| internal_bug(control, "node.dmnman", file!(), line!(), "operator()"))?;
    if list.get_valid_by_collateral(&outpoint).is_none() {
        let m =
            format!("Failure to find masternode in list : {}", object::outpoint_short(&outpoint));
        return Err(RpcError::new(RPC_INTERNAL_ERROR, m));
    }
    let vote = GovVote::new(
        outpoint,
        parent,
        VoteOutcome::new(outcome as u32),
        VoteSignal::new(signal as u32),
        time,
        sig,
    );
    let use_voting_key = obj_type == PROPOSAL && signal == vote::SIGNAL_FUNDING;
    let res = gov
        .vote_raw(&vote, &list, use_voting_key)
        .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "Failure to verify vote."))?;
    match vote_result(res) {
        Ok(()) => Ok("Voted successfully".into()),
        Err(e) => Err(RpcError::new(RPC_INTERNAL_ERROR, format!("Error voting : {e}"))),
    }
}

/// The signal and outcome of a vote command.
fn vote_params(signal: &UniValue, outcome: &UniValue) -> Result<(i32, i32), RpcError> {
    let (signal_text, outcome_text) = (signal.get_str()?, outcome.get_str()?);
    let signal = vote::convert_signal(signal_text);
    if signal == vote::SIGNAL_NONE {
        tracing::info!(
            "CGovernanceVoting::ConvertVoteSignal -- ERROR: Unknown signal {signal_text}"
        );
        let m =
            "Invalid vote signal. Please use one of the following: (funding|valid|delete|endorsed)";
        return Err(RpcError::new(RPC_INVALID_PARAMETER, m));
    }
    let outcome = vote::convert_outcome(outcome_text);
    if outcome == vote::OUTCOME_NONE {
        if outcome_text != "none" {
            tracing::info!(
                "CGovernanceVoting::ConvertVoteOutcome -- ERROR: Unknown outcome {outcome_text}"
            );
        }
        let m = "Invalid vote outcome. Please use one of the following: 'yes', 'no' or 'abstain'";
        return Err(RpcError::new(RPC_INVALID_PARAMETER, m));
    }
    Ok((signal, outcome))
}

fn object_not_found() -> RpcError {
    RpcError::new(RPC_INVALID_PARAMETER, "Governance object not found")
}

/// Whether `ProcessVoteAndRelay` took a vote, else its exception's `GetMessage()`.
fn vote_result(outcome: manager::VoteOutcome) -> Result<(), String> {
    match outcome.result {
        Ok(true) => Ok(()),
        Ok(false) => Err(GovException::new(ExceptionType::None, "", 0).message().to_owned()),
        Err(e) => Err(e.message().to_owned()),
    }
}

/// `ParseHashV(v, name)` as a governance hash in internal byte order.
fn gov_hash(v: &UniValue, name: &str) -> Result<[u8; 32], RpcError> {
    let hash: TxHash = parse_hash_v(v, name)?;
    Ok(object::txid_bytes(&hash))
}

/// `LocaleIndependentAtoi<uint32_t>`: leading digits after trimming and one `+`, saturating at
/// the maximum; anything else, a sign included, is 0.
// Core: util/strencodings.h v24.0.2:119-145
fn atoi_u32(s: &str) -> u32 {
    let mut s = trim_string(s, DEFAULT_TRIM_PATTERN);
    if let Some(rest) = s.strip_prefix('+') {
        if rest.starts_with('-') {
            return 0;
        }
        s = rest;
    }
    let digits = s.bytes().take_while(u8::is_ascii_digit);
    digits
        .map(|d| u32::from(d - b'0'))
        .try_fold(0u32, |n, d| n.checked_mul(10)?.checked_add(d))
        .unwrap_or(u32::MAX)
}

/// `GetStateJson(chainman, tip_mn_list, local_valid_key)`, the validity checked without the
/// collateral.
// Core: governance/object.cpp v24.0.2:603-624
fn state_json(obj: &GovObject, st: &ObjectState, p: &GovParams, local_valid_key: &str) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("DataHex", hex_str(obj.data()).into());
    ret.push_kv_end("DataString", String::from_utf8_lossy(obj.data()).into_owned().into());
    ret.push_kv_end("Hash", hash_hex(&st.hash).into());
    ret.push_kv_end("CollateralHash", hash_hex(&object::txid_bytes(&obj.collateral_hash())).into());
    ret.push_kv_end("ObjectType", st.obj_type.into());
    ret.push_kv_end("CreationTime", obj.time().into());
    let outpoint = obj.masternode_outpoint();
    if !outpoint.is_null() {
        ret.push_kv_end("SigningMasternode", object::outpoint_short(&outpoint).into());
    }
    let unparsable = matches!(object::load_data(obj.data()), LoadedType::Unparsable);
    let local = object::is_valid_locally(obj, unparsable, Check::NoCollateral, p);
    ret.push_kv_end(local_valid_key, local.valid.into());
    ret.push_kv_end("IsValidReason", local.error.into());
    ret.push_kv_end("fCachedValid", st.cached_valid.into());
    ret.push_kv_end("fCachedFunding", st.cached_funding.into());
    ret.push_kv_end("fCachedDelete", st.cached_delete.into());
    ret.push_kv_end("fCachedEndorsed", st.cached_endorsed.into());
    ret
}

/// `GetVotesJson(tip_mn_list, signal)`.
// Core: governance/object.cpp v24.0.2:679-687
fn votes_json(st: &ObjectState, list: &MnList, signal: i32) -> UniValue {
    let mut ret = UniValue::new_object();
    push_votes(&mut ret, st, list, signal);
    ret
}

/// `GetVotesJson`'s four counts, pushed onto `obj`.
fn push_votes(obj: &mut UniValue, st: &ObjectState, list: &MnList, signal: i32) {
    obj.push_kv_end("AbsoluteYesCount", st.absolute_yes(list, signal).into());
    obj.push_kv_end("YesCount", st.yes(list, signal).into());
    obj.push_kv_end("NoCount", st.no(list, signal).into());
    obj.push_kv_end("AbstainCount", st.abstain(list, signal).into());
}

#[cfg(test)]
mod check_tests;
#[cfg(test)]
mod info_tests;
#[cfg(test)]
mod tests;
mod wallet;

pub use wallet::register_governance_wallet_commands;
