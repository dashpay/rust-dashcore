//! The wallet's half of `gobject` (WL5): `prepare`, `list-prepared`, `vote-many` and `vote-alias`
//! over the node's wallet. No wallet lock is taken while a vote is checked and relayed.

use std::collections::BTreeMap;
use std::sync::Arc;

use dash_consensus::CoreSerialize as _;
use dash_primitives::GovObjectType;
use dashd_wallet_api::{ExtTable, IsMine, KeyUse, Recipient, Wallet, WalletOps};

use super::*;
use crate::key_io::{Destination, encode_destination};
use crate::message::sign_compact;
use crate::protocol::{RPC_INVALID_ADDRESS_OR_KEY, RPC_WALLET_ERROR};
use crate::request::JsonRpcRequest;
use crate::wallet::backup::signing_key;
use crate::wallet::spend::coin_control;
use crate::wallet::{WalletRpc, locked, wallet_for_request};

/// Core's `gobject` records: by its hash, the object with type 0 and an empty signature.
const PREPARED: ExtTable = ExtTable("gov_objects");

type Entry =
    (&'static str, fn(&WalletRpc, &dyn NodeGovernanceRead, &UniValue, &dyn Wallet) -> Reply);
type Reply = Result<UniValue, RpcError>;

const COMMANDS: [Entry; 4] = [
    ("gobject list-prepared", list_prepared),
    ("gobject prepare", prepare),
    ("gobject vote-alias", vote_alias),
    ("gobject vote-many", vote_many),
];

/// Registered beside the wallet's own commands, so not with `-disablewallet`.
// Core: rpc/governance.cpp v24.0.7 GetWalletGovernanceRPCCommands
pub fn register_governance_wallet_commands(
    server: &RpcServer,
    ctx: &Arc<WalletRpc>,
    node: &Arc<dyn NodeGovernanceRead>,
) {
    for (name, handler) in COMMANDS {
        let (ctx, node) = (Arc::clone(ctx), Arc::clone(node));
        server.append_command(Command::new(name, move |r: &JsonRpcRequest| {
            handler(&ctx, &*node, &r.params, &*wallet_for_request(&*ctx.loader, r)?)
        }));
    }
}

/// `EnsureWalletIsUnlocked`.
fn ensure_unlocked(wallet: &dyn Wallet) -> Result<(), RpcError> {
    locked(wallet, |ops| Ok(ops.require(KeyUse::General)?))
}

/// `gobject prepare <parent> <revision> <time> <data> [use-IS] [txid] [vout]`: pays the
/// proposal's fee to an output that names the object, and stores the object in the wallet.
// Core: rpc/governance.cpp v24.0.7:144-257
fn prepare(
    ctx: &WalletRpc,
    node: &dyn NodeGovernanceRead,
    params: &UniValue,
    wallet: &dyn Wallet,
) -> Reply {
    ensure_unlocked(wallet)?;
    let (parent, revision, time, data_hex) = object_params(params)?;
    let obj = new_object(parent, revision, time, TxHash::from([0; 32]), data_hex);
    let ty = object::object_type(&obj);
    let key = object::hash(&obj);
    let hash = hash_hex(&key);
    let plain = String::from_utf8_lossy(obj.data());
    // The fee cannot be had back: the log keeps the parameters `submit` needs.
    let given = |i| param(params, i).get_val_str();
    tracing::info!(
        "gobject_prepare -- params: {} {} {} {}, data: {plain}, hash: {hash}",
        given(0),
        given(1),
        given(2),
        given(3)
    );
    let gov = govman(&*ctx.control, node, "operator()")?;
    if ty == PROPOSAL {
        check_proposal(&*gov, data_hex)?;
    }
    if ty == TRIGGER {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Trigger objects need not be prepared (however only masternodes can create them)",
        ));
    }
    gov.block_until_synced();
    let unparsable = matches!(object::load_data(obj.data()), LoadedType::Unparsable);
    let mut verdict = None;
    gov.read(&mut |_, p| {
        verdict = Some(object::is_valid_locally(&obj, unparsable, Check::NoCollateral, p));
    });
    if let Some(refused) = verdict.filter(|v| !v.valid) {
        let m = format!("Governance object is not valid - {hash} - {}", refused.error);
        return Err(RpcError::new(RPC_INTERNAL_ERROR, m));
    }
    let input = fee_input(param(params, 5), param(params, 6))?;
    let recipient = Recipient {
        // OP_RETURN and a push of the hash.
        script: [&[0x6a, 32][..], &key].concat(),
        amount: object::min_collateral_fee(ty),
        subtract_fee: false,
        platform: false,
    };
    let mut control = coin_control(ctx);
    if let Some(input) = input {
        // Core: wallet/spend.cpp v24.0.7:1308-1312
        control.selected_inputs.insert(input);
        control.allow_other_inputs = false;
    }
    let txid = locked(wallet, |ops| {
        let created = ops
            .create_transaction(&[recipient], &control, Some(KeyUse::General))
            .map_err(|e| {
                tracing::info!("GenBudgetSystemCollateralTx -- Error: {e}");
                let mut m = String::from(
                    "Error making collateral transaction for governance object. Please check your wallet balance and make sure your wallet is unlocked.",
                );
                if input.is_some() {
                    m += "Please verify your specified output is valid and is enough for the combined proposal fee and transaction fee.";
                }
                RpcError::new(RPC_INTERNAL_ERROR, m)
            })?;
        // Not an error in here: that would give back the change key, which Core keeps.
        if ops.ext_get(PREPARED, &key)?.is_some() {
            return Ok(None);
        }
        let stored = GovObject::new(
            parent,
            revision,
            time,
            created.tx.txid(),
            obj.data().clone(),
            GovObjectType::from_base(0),
            obj.masternode_outpoint(),
            Vec::new(),
        );
        ops.ext_put(PREPARED, &key, &stored.core_serialize())?;
        Ok(Some(ops.commit_transaction(created.tx, BTreeMap::new(), Vec::new())?))
    })?
    .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "WriteGovernanceObject failed"))?;
    tracing::debug!(target: "gobject", "gobject_prepare -- GetDataAsPlainString = {plain}, hash = {hash}, txid = {txid}");
    Ok(txid.to_string().into())
}

/// The output to pay the fee from, when both its arguments are given.
fn fee_input(txid: &UniValue, vout: &UniValue) -> Result<Option<OutPoint>, RpcError> {
    if txid.is_null() || vout.is_null() {
        return Ok(None);
    }
    let hash: TxHash = parse_hash_v(txid, "outputHash")?;
    let index = get_int_i32(vout)?;
    match u32::try_from(index) {
        Ok(index) if hash != TxHash::from([0; 32]) => Ok(Some(OutPoint::new(hash, index))),
        _ => {
            let m = format!("invalid hash or index: {hash}-{index}");
            Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, m))
        }
    }
}

/// `gobject list-prepared [count]`: the newest objects this wallet prepared, oldest first.
// Core: rpc/governance.cpp v24.0.7:259-306
fn list_prepared(
    _: &WalletRpc,
    _: &dyn NodeGovernanceRead,
    params: &UniValue,
    wallet: &dyn Wallet,
) -> Reply {
    ensure_unlocked(wallet)?;
    let count = match params {
        UniValue::Arr(given) if !given.is_empty() => get_int_i64(&given[0])?,
        _ => 10,
    };
    let count = usize::try_from(count)
        .map_err(|_| RpcError::new(RPC_INVALID_PARAMETER, "Negative count"))?;
    let mut objects = Vec::new();
    locked(wallet, |ops| {
        Ok(ops.ext_scan(PREPARED, &[], &mut |_, value| {
            objects.push(object::decode_network(&mut &value[..]));
            true
        })?)
    })?;
    let mut objects = objects
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| RpcError::new(RPC_WALLET_ERROR, "Invalid governance object"))?;
    objects.sort_by(|a, b| (a.time(), a.data()).cmp(&(b.time(), b.data())));
    let newest = &objects[objects.len().saturating_sub(count)..];
    Ok(UniValue::Arr(newest.iter().map(prepared_json).collect::<Result<_, _>>()?))
}

/// `Governance::Object::ToJson`.
// Core: governance/common.cpp v24.0.7:55-72
fn prepared_json(obj: &GovObject) -> Reply {
    let mut data = match UniValue::read(obj.data()) {
        None => {
            let plain = String::from_utf8_lossy(obj.data()).into_owned();
            UniValue::Obj(vec![("plain".to_owned(), plain.into())])
        }
        Some(data) => data,
    };
    let UniValue::Obj(entries) = &mut data else {
        let ty = data.value_type().name();
        let m = format!("JSON value of type {ty} is not of expected type object");
        return Err(RpcError::Runtime(m));
    };
    let hex = UniValue::from(hex_str(obj.data()));
    match entries.iter_mut().find(|(key, _)| key == "hex") {
        Some((_, value)) => *value = hex,
        None => entries.push(("hex".to_owned(), hex)),
    }
    let mut ret = UniValue::new_object();
    ret.push_kv_end("objectHash", hash_hex(&object::hash(obj)).into());
    ret.push_kv_end("parentHash", obj.hash_parent().to_string().into());
    ret.push_kv_end("collateralHash", obj.collateral_hash().to_string().into());
    ret.push_kv_end("createdAt", obj.time().into());
    ret.push_kv_end("revision", obj.revision().into());
    ret.push_kv_end("data", data);
    Ok(ret)
}

/// Core's `votingKeys`: voting key ids by `proTxHash`, in its bytes' order.
type VotingKeys = BTreeMap<ProTxHash, [u8; 20]>;

/// What a vote command votes.
struct Ballot {
    parent: TxHash,
    signal: i32,
    outcome: i32,
}

impl Ballot {
    fn from_params(params: &UniValue) -> Result<Ballot, RpcError> {
        let parent = parse_hash_v(param(params, 0), "Object hash")?;
        let (signal, outcome) = vote_params(param(params, 1), param(params, 2))?;
        Ok(Ballot {
            parent,
            signal,
            outcome,
        })
    }
}

/// `CheckWalletOwnsKey`.
// Core: rpc/governance.cpp v24.0.7 CheckWalletOwnsKey
fn owns_key(ops: &dyn WalletOps, key: &[u8; 20]) -> bool {
    ops.is_mine(&Destination::PkHash(*key).script()) == IsMine::SPENDABLE
}

/// `gobject vote-many <hash> <signal> <outcome>`: with every valid masternode whose voting key
/// the wallet has.
// Core: rpc/governance.cpp v24.0.7 gobject_vote_many
fn vote_many(
    ctx: &WalletRpc,
    node: &dyn NodeGovernanceRead,
    params: &UniValue,
    wallet: &dyn Wallet,
) -> Reply {
    let ballot = Ballot::from_params(params)?;
    ensure_unlocked(wallet)?;
    let gov = govman(&*ctx.control, node, "operator()")?;
    let list = gov.tip_list();
    let keys = locked(wallet, |ops| {
        let keys = list.iter_valid().map(|dmn| (dmn.pro_tx_hash, *voting_key(dmn)));
        Ok(keys.filter(|(_, key)| owns_key(ops, key)).collect())
    })?;
    vote_with_masternodes(&*gov, wallet, &keys, &ballot)
}

/// `gobject vote-alias <hash> <signal> <outcome> <proTxHash>`.
// Core: rpc/governance.cpp v24.0.7 gobject_vote_alias
fn vote_alias(
    ctx: &WalletRpc,
    node: &dyn NodeGovernanceRead,
    params: &UniValue,
    wallet: &dyn Wallet,
) -> Reply {
    let ballot = Ballot::from_params(params)?;
    ensure_unlocked(wallet)?;
    let pro_tx: TxHash = parse_hash_v(param(params, 3), "protx-hash")?;
    let pro_tx = ProTxHash::from(object::txid_bytes(&pro_tx));
    let gov = govman(&*ctx.control, node, "operator()")?;
    let list = gov.tip_list();
    let dmn = list
        .get_valid(&pro_tx)
        .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Invalid or unknown proTxHash"))?;
    let key = *voting_key(dmn);
    if !locked(wallet, |ops| Ok(owns_key(ops, &key)))? {
        let address = encode_destination(&Destination::PkHash(key), &ctx.key_io);
        let m = format!("Private key for voting address {address} not known by wallet");
        return Err(RpcError::new(RPC_INVALID_PARAMETER, m));
    }
    vote_with_masternodes(&*gov, wallet, &VotingKeys::from([(pro_tx, key)]), &ballot)
}

fn voting_key(dmn: &Dmn) -> &[u8; 20] {
    dmn.cold.key_id_voting.as_bytes()
}

/// `VoteWithMasternodes`: one vote each, and what became of it.
// Core: rpc/governance.cpp v24.0.7 VoteWithMasternodes
fn vote_with_masternodes(
    gov: &dyn GovernanceRead,
    wallet: &dyn Wallet,
    keys: &VotingKeys,
    ballot: &Ballot,
) -> Reply {
    let mut found = None;
    gov.read(&mut |m, p| {
        found = m.object(&object::txid_bytes(&ballot.parent)).map(|_| p.clone());
    });
    let p = found.ok_or_else(object_not_found)?;
    let list = gov.tip_list();
    let mut detail = UniValue::new_object();
    let mut failed = 0;
    for (pro_tx, key) in keys {
        let result = match list.get_valid(pro_tx) {
            None => Err("Can't find masternode by proTxHash".to_owned()),
            Some(dmn) => signed_vote(wallet, key, dmn.collateral, ballot, gov.adjusted_time(), &p)
                .ok_or_else(|| "Failure to sign.".to_owned())
                .and_then(|vote| vote_result(gov.vote(&vote, &list))),
        };
        let mut status = UniValue::new_object();
        match result {
            Ok(()) => status.push_kv_end("result", "success".into()),
            Err(message) => {
                failed += 1;
                status.push_kv_end("result", "failed".into());
                status.push_kv_end("errorMessage", message.into());
            }
        }
        detail.push_kv_end(pro_tx.to_string(), status);
    }
    let voted = keys.len() - failed;
    let mut ret = UniValue::new_object();
    let overall = format!("Voted successfully {voted} time(s) and failed {failed} time(s).");
    ret.push_kv_end("overall", overall.into());
    ret.push_kv_end("detail", detail);
    Ok(ret)
}

/// `SignGovernanceVote`, then `CheckSignature`; `None` when either fails.
// Core: wallet/wallet.cpp v24.0.7:2470-2496
fn signed_vote(
    wallet: &dyn Wallet,
    key: &[u8; 20],
    masternode: OutPoint,
    ballot: &Ballot,
    time: i64,
    p: &GovParams,
) -> Option<GovVote> {
    let vote = |sig| {
        GovVote::new(
            masternode,
            ballot.parent,
            VoteOutcome::new(ballot.outcome as u32),
            VoteSignal::new(ballot.signal as u32),
            time,
            sig,
        )
    };
    let hash = vote::voting_key_hash(&vote(Vec::new()), p);
    let mut sig = None;
    let asked = locked(wallet, |ops| {
        let mut sign = |key: &_| sig = Some(sign_compact(&signing_key(key), &hash));
        Ok(ops.with_key(key, KeyUse::MessageSign, &mut sign)?)
    });
    if let Err(e) = asked {
        tracing::info!("SignGovernanceVote failed due to: {e:?}");
    }
    Some(vote(sig?.to_vec())).filter(|vote| vote::check_voting_signature(vote, key, p))
}
