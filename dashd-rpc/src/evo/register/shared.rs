// SPDX-License-Identifier: MIT
//! `protx shared_*`: the commands of `rpc/evo.cpp` for a masternode with several owners, and
//! `PrepareSharedRegistration`, `SignShared`, `CombineShared`, `DissolveShared`,
//! `PrepareSharedDissolution`, `UpdateShare` and `PrepareSharedRegistrarUpdate` of
//! `evo/providertx_service.cpp`.
//!
//! Preparing a registration or a dissolution uses no wallet, and combining uses one only for a
//! registrar update, whose fee inputs it signs again.

use std::collections::BTreeMap;
use std::sync::Arc;

use dash_consensus::payments::split_amount_by_shares;
use dash_consensus::primitives::{
    CorePayload, ProRegTxUnsigned, Tx, protx_key_scheme, write_bytes,
};
use dash_consensus::script::interpreter::SEQUENCE_LOCKTIME_DISABLE_FLAG;
use dash_consensus::tx::is_final_tx;
use dash_consensus::{format_money, money_range};
use dash_dml::specialtx::covenant::SHARED_COLLATERAL_SCRIPT;
use dash_dml::specialtx::shared::{PRODIS_MAX_FEE, in_early_period};
use dash_dml::specialtx::sig::{
    payload_sig_hash, payload_sig_hash_with_key, pro_dis_sign_hash,
    shared_reg_consent_hash_with_key,
};
use dash_dml::specialtx::trivial::{
    MAX_EARLY_PERIOD_BLOCKS, MAX_SHARES, MIN_SHARES, collateral_amount,
};
use dash_dml::specialtx::validated_payload;
use dash_dml::{Dmn, MnType, ProTxHash};
use dash_pkc::bls::{BlsPkBytes, BlsSchemeKind};
use dash_primitives::{
    CollateralShare, EcdsaRecSigArray, OperatorKey, PlatformNodeId, ProDisTx, ProRegTx,
    ProTxVersion, ProUpShareTx, ProUpSharedRegTx, SpecialPayload, Transaction, TxHash, TxIn, TxOut,
    TxType,
};
use dash_types::codec::BaseCodec;
use dashd_wallet_api::{IsMine, Wallet, WalletOps};

use super::payload::{Network, inputs_hash, payload_type};
use super::request::{
    core_p2p_addrs, key_id, operator_key, operator_reward, platform, required_fee_source, submit,
};
use super::update::{current_version, pro_tx_hash};
use super::{
    COMPACT_SIGNATURE_SIZE, RegisterRpc, RegistrationSnapshot, broadcast, check_and_sign,
    check_unlocked, decoded_payload, encode_hex_tx, ensure_unlocked, finish, fund, internal,
    invalid, invalid_key, provider_tx, sign_payload, wallet_error, with_payload,
};
use crate::UniValue;
use crate::core_write::TxJsonParams;
use crate::core_write::evo::payload_to_json;
use crate::descriptor::hex;
use crate::key_io::{
    Destination, KeyIoParams, decode_destination, encode_destination, extract_destination,
};
use crate::message::{decode_base64, encode_base64};
use crate::mining::decode_hex_tx;
use crate::peers::amount;
use crate::protocol::RpcError;
use crate::request::{
    JsonRpcRequest, find_value, get_array, get_int_i32, get_int_i64, get_obj, param, parse_bool_v,
};
use crate::server::{Command, RpcServer};
use crate::wallet::{locked, wallet_for_request};

const ZERO_PENALTY_WARNING: &str = "earlyPenalty is zero: any participant can force an early exit \
                                    at no cost beyond the transaction fee";
const NOT_DESERIALIZABLE: &str = "transaction not deserializable";
const NO_PAYLOAD: &str = "transaction payload not deserializable";
const NOT_A_REGISTRATION: &str = "transaction is not a shared masternode registration";
const NOT_SHARED: &str = "transaction is not a shared masternode transaction";

/// `CURRENT_VERSION` of a dissolution's and an update's payload.
const PAYLOAD_VERSION: u16 = 1;

/// The default of a dissolution's `fee`, in duffs.
const DISSOLUTION_FEE: i64 = 100_000;

/// `CompactSignature`.
type Signature = [u8; COMPACT_SIGNATURE_SIZE];

pub(super) fn register_commands(server: &RpcServer, ctx: &Arc<RegisterRpc>) {
    for (name, mn_type) in [
        ("protx shared_register_prepare", MnType::Regular),
        ("protx shared_register_prepare_evo", MnType::Evo),
    ] {
        let ctx = Arc::clone(ctx);
        server.append_command(Command::new(name, move |request| prepare(&ctx, request, mn_type)));
    }
    type Handler = fn(&RegisterRpc, &JsonRpcRequest) -> Result<UniValue, RpcError>;
    let commands: [(&str, Handler); 6] = [
        ("protx shared_sign", shared_sign),
        ("protx shared_combine", shared_combine),
        ("protx shared_dissolve", shared_dissolve),
        ("protx shared_dissolve_prepare", shared_dissolve_prepare),
        ("protx shared_update_share", shared_update_share),
        ("protx shared_update_registrar_prepare", shared_update_registrar_prepare),
    ];
    for (name, handler) in commands {
        let ctx = Arc::clone(ctx);
        server.append_command(Command::new(name, move |request| handler(&ctx, request)));
    }
}

/// `ParseShares(value, "shares")`.
fn parse_shares(value: &UniValue, key_io: &KeyIoParams) -> Result<Vec<CollateralShare>, RpcError> {
    let entries = get_array(value).map_err(|_| invalid("shares must be an array"))?;
    if !(MIN_SHARES..=MAX_SHARES).contains(&entries.len()) {
        return Err(invalid(format!(
            "shares must contain between {MIN_SHARES} and {MAX_SHARES} entries"
        )));
    }
    let script = |address: &str, name: &str| {
        decode_destination(address, key_io)
            .map(|dest| dest.script())
            .ok_or_else(|| invalid_key(format!("invalid {name} address: {address}")))
    };
    let share = |entry: &UniValue| {
        let entry = get_obj(entry).map_err(|_| invalid("shares entries must be objects"))?;
        let value = find_value(entry, "amount");
        let addresses = (find_value(entry, "refundAddress"), find_value(entry, "ownerAddress"));
        let (UniValue::Num(_), (UniValue::Str(refund), UniValue::Str(owner))) = (value, addresses)
        else {
            return Err(invalid(
                "shares entries must include numeric amount, refundAddress and ownerAddress",
            ));
        };
        let duffs = get_int_i64(value)?;
        let refund = script(refund, "refund")?;
        let reward = match find_value(entry, "rewardAddress") {
            UniValue::Str(address) if !address.is_empty() => script(address, "reward")?,
            _ => Vec::new(),
        };
        let Some(Destination::PkHash(owner)) = decode_destination(owner, key_io) else {
            return Err(invalid_key(format!("invalid share owner address: {owner}")));
        };
        Ok(CollateralShare::new(duffs, refund.into(), reward.into(), owner.into()))
    };
    entries.iter().map(share).collect()
}

/// The version of a shared registration, which is the first that has shares.
fn registration_version(snapshot: &RegistrationSnapshot) -> Result<ProTxVersion, RpcError> {
    Some(current_version(snapshot)).filter(|version| *version >= ProTxVersion::CoreV24).ok_or_else(
        || invalid("shared masternode registration requires provider transaction version 3"),
    )
}

/// The payload object `TxToUniv` prints.
fn terms(ctx: &RegisterRpc, payload: &CorePayload) -> Result<UniValue, RpcError> {
    let params = TxJsonParams {
        key_io: ctx.wallet.key_io.clone(),
        service: ctx.wallet.service,
    };
    let json = payload_to_json(payload, &params, (ctx.wallet.bls)())
        .map_err(|e| e.into_rpc_error(&*ctx.wallet.control))?;
    let (_, json) = json.expect("a shared masternode's payload has an object");
    Ok(json)
}

/// A registration's payload serialized with `signature`. The operator key keeps its bytes.
fn registration_bytes(payload: &ProRegTx, signature: &[u8]) -> Vec<u8> {
    let unsigned = ProRegTxUnsigned {
        payload,
        operator_key: *payload.pub_key_operator().as_bytes().as_bytes(),
    };
    let mut bytes = unsigned.bytes();
    write_bytes(signature, &mut bytes);
    bytes
}

// Core: rpc/evo.cpp protx_shared_register_prepare_wrapper; evo/providertx_service.cpp
// PrepareSharedRegistration
fn prepare(
    ctx: &RegisterRpc,
    request: &JsonRpcRequest,
    mn_type: MnType,
) -> Result<UniValue, RpcError> {
    let (params, key_io) = (&request.params, &ctx.wallet.key_io);
    let funding = decode_hex_tx(param(params, 0).get_str()?)
        .ok_or_else(|| invalid("funding transaction not deserializable"))?;
    registration_version(&ctx.node.snapshot(None, None)?)?;
    let shares = parse_shares(param(params, 1), key_io)?;
    let core_p2p = core_p2p_addrs(param(params, 2), true)?;
    let operator = operator_key(param(params, 3).get_str()?, false)?;
    let voting = key_id(param(params, 4).get_str()?, "voting address", key_io)?;
    let operator_reward = operator_reward(param(params, 5))?;
    let early_period_blocks = u32::try_from(get_int_i64(param(params, 6))?)
        .ok()
        .filter(|blocks| *blocks <= MAX_EARLY_PERIOD_BLOCKS)
        .ok_or_else(|| invalid("earlyPeriodBlocks out of range"))?;
    let early_penalty = get_int_i64(param(params, 7))?;
    let platform = match mn_type {
        MnType::Regular => None,
        MnType::Evo => Some(platform(params, 8, true)?),
    };

    let snapshot = ctx.node.snapshot(None, None)?;
    if mn_type == MnType::Evo && !snapshot.shared_evo {
        return Err(invalid(
            "EvoNode shared registration requires the evo_shares deployment to be active",
        ));
    }
    let version = registration_version(&snapshot)?;
    let net = Network::new(&core_p2p, platform.as_ref(), true, version, &ctx.net_info)?;
    let node_id = platform.map(|platform| PlatformNodeId::from(platform.node_id));
    net.check(ctx, mn_type, version, node_id.as_ref(), true)?;

    let (inputs, mut outputs) = (funding.inputs().to_vec(), funding.outputs().to_vec());
    let collateral_index = outputs.len() as u32;
    let collateral = SHARED_COLLATERAL_SCRIPT.to_vec();
    outputs.push(TxOut::from_duffs(collateral_amount(mn_type), collateral.into()));
    let unsigned = EcdsaRecSigArray::from_bytes([0; COMPACT_SIGNATURE_SIZE]);
    let join_sigs = vec![unsigned.into(); shares.len()];
    let payload = ProRegTx::new(
        version,
        payload_type(mn_type),
        0,
        TxHash::from([0; 32]),
        collateral_index,
        net.info,
        [0; 20].into(),
        OperatorKey::from(BlsPkBytes::from_bytes(
            operator.get().to_bytes(protx_key_scheme(version)),
        )),
        voting.into(),
        operator_reward,
        Vec::new().into(),
        Vec::new(),
        shares,
        join_sigs,
        early_period_blocks,
        early_penalty,
        inputs_hash(&inputs),
        node_id,
        net.p2p_port,
        net.https_port,
    );
    let bytes = registration_bytes(&payload, &[]);
    let tx_type = TxType::ProviderRegister;
    let tx = Tx::new(Transaction::new(3, tx_type, inputs, outputs, funding.lock_time(), bytes));
    // Terms that consensus refuses fail before anyone signs them.
    validated_payload::<ProRegTx>(tx_type, tx.payload(), true, true).map_err(|state| {
        invalid(format!("invalid shared registration terms: {}", state.reject_reason()))
    })?;
    let decoded = decoded_payload(&tx).expect("the payload was checked");
    let mut hash = consent_hash(&payload, decoded, &tx);
    hash.reverse();

    let mut reply = UniValue::new_object();
    reply.push_kv_end("tx", encode_hex_tx(tx.raw()).into());
    reply.push_kv_end("collateralIndex", u64::from(collateral_index).into());
    reply.push_kv_end("consentHash", hex(&hash).into());
    reply.push_kv_end("terms", terms(ctx, decoded)?);
    if early_penalty == 0 {
        reply.push_kv_end("warning", ZERO_PENALTY_WARNING.into());
    }
    Ok(reply)
}

/// `MakeSharedRegConsentHash(tx)`, where `payload` is what `decoded` holds.
fn consent_hash(payload: &ProRegTx, decoded: &CorePayload, tx: &Tx) -> [u8; 32] {
    let operator = decoded.operator_key().expect("a registration has an operator key");
    shared_reg_consent_hash_with_key(payload, operator, tx)
        .expect("the payload has a version Core defines")
}

/// `SnapshotChain` with the shared masternode `pro_tx`.
// Core: evo/providertx_service.cpp GetSharedMn
fn shared_masternode(
    ctx: &RegisterRpc,
    pro_tx: TxHash,
) -> Result<(Arc<Dmn>, RegistrationSnapshot), RpcError> {
    let mut snapshot = ctx.node.snapshot(Some(ProTxHash::from(*pro_tx.as_bytes())), None)?;
    let dmn = snapshot.masternode.take().filter(|dmn| dmn.cold.is_shared());
    dmn.map(|dmn| (dmn, snapshot)).ok_or_else(|| invalid("shared masternode not found"))
}

/// What the dissolution of `shares` by the share `actor` pays: to each other share, in share order,
/// its amount and its part of `penalty`, then to the actor what `penalty` and `fee` leave.
// Core: evo/providertx_service.cpp BuildDissolution
fn dissolution_outputs(
    shares: &[CollateralShare],
    actor: usize,
    penalty: i64,
    fee: i64,
) -> Result<Vec<TxOut>, RpcError> {
    let payer = shares.get(actor).ok_or_else(|| invalid("actorIndex out of range"))?;
    if fee <= 0 {
        return Err(invalid("fee must be positive"));
    }
    if fee > PRODIS_MAX_FEE {
        return Err(invalid(format!(
            "fee exceeds the consensus ceiling of {PRODIS_MAX_FEE} duffs"
        )));
    }
    let rest = payer.amount() - penalty - fee;
    if rest < 0 {
        return Err(invalid("penalty and fee exceed the actor's share"));
    }
    let others =
        || shares.iter().enumerate().filter(move |(i, _)| *i != actor).map(|(_, share)| share);
    let amounts: Vec<i64> = others().map(|share| share.amount()).collect();
    let bonuses =
        split_amount_by_shares(penalty, &amounts).map_err(|e| RpcError::Runtime(e.to_string()))?;
    let output = |value, share: &CollateralShare| {
        TxOut::from_duffs(value, share.script_refund().as_bytes().to_vec().into())
    };
    let mut outputs: Vec<_> =
        others().zip(bonuses).map(|(share, bonus)| output(share.amount() + bonus, share)).collect();
    if rest > 0 {
        outputs.push(output(rest, payer));
    }
    Ok(outputs)
}

/// Whether `tx` pays what `shared_dissolve_prepare` builds: every share's amount back to its
/// refund script, less a fee from the actor's.
// Core: evo/providertx_service.cpp ReturnsPrincipal
pub(super) fn returns_principal(shares: &[CollateralShare], actor: usize, tx: &Tx) -> bool {
    let mut paid = 0;
    for out in tx.outputs() {
        if !money_range(out.value()) || !money_range(paid + out.value()) {
            return false;
        }
        paid += out.value();
    }
    let fee = shares.iter().map(|share| share.amount()).sum::<i64>() - paid;
    dissolution_outputs(shares, actor, 0, fee)
        .is_ok_and(|expected| tx.outputs().iter().eq(&expected))
}

/// Whether `tx` has a lock time that the next block does not satisfy, or an input with a relative
/// lock.
// Core: evo/providertx_service.cpp HasTimeLock
fn has_time_lock(tx: &Tx, snapshot: &RegistrationSnapshot) -> bool {
    let next = snapshot.height as i32 + 1;
    !is_final_tx(tx, next, snapshot.median_time_past)
        || tx.inputs().iter().any(|input| input.sequence() & SEQUENCE_LOCKTIME_DISABLE_FLAG == 0)
}

/// What the share owners sign.
pub(super) struct Consent<'a> {
    /// `SharedSignResult::Kind`, as the reply names it.
    kind: &'static str,
    payload: &'a CorePayload,
    shares: Vec<CollateralShare>,
    pub(super) hash: [u8; 32],
    zero_penalty: bool,
}

impl<'a> Consent<'a> {
    /// The shares and the hash to sign, refused as `SignShared` refuses them.
    // Core: evo/providertx_service.cpp SignShared
    pub(super) fn new(
        ctx: &RegisterRpc,
        tx: &'a Tx,
        allow_time_locks: bool,
    ) -> Result<Consent<'a>, RpcError> {
        let check_time_lock = |what: &str, snapshot: &RegistrationSnapshot| {
            if allow_time_locks || !has_time_lock(tx, snapshot) {
                return Ok(());
            }
            Err(invalid(format!(
                "{what} carries a lock time or relative lock, which delays when it can confirm; \
                 pass allowTimeLocks=true to sign it anyway"
            )))
        };
        let decoded = decoded_payload(tx).map(|decoded| (decoded, decoded.payload()));
        match tx.tx_type() {
            TxType::ProviderRegister => {
                let Some((payload, SpecialPayload::ProviderRegister(p))) = decoded else {
                    return Err(invalid(NOT_A_REGISTRATION));
                };
                if p.shares().is_empty() {
                    return Err(invalid(NOT_A_REGISTRATION));
                }
                if !allow_time_locks {
                    check_time_lock("registration", &ctx.node.snapshot(None, None)?)?;
                }
                Ok(Consent {
                    kind: "registration",
                    payload,
                    shares: p.shares().clone(),
                    hash: consent_hash(p, payload, tx),
                    zero_penalty: p.early_penalty() == 0,
                })
            }
            TxType::ProviderDissolve => {
                let Some((payload, SpecialPayload::ProviderDissolve(p))) = decoded else {
                    return Err(invalid(NO_PAYLOAD));
                };
                // The hash covers the signature count, so these signatures fit only a dissolution
                // that every share signs.
                if !p.sigs().is_empty() {
                    return Err(invalid(
                        "transaction already carries dissolution signatures; a unilateral \
                         dissolution is created fully signed by \"protx shared_dissolve\" and \
                         needs no shared_sign step",
                    ));
                }
                let (dmn, snapshot) = shared_masternode(ctx, p.pro_tx_hash())?;
                let shares = dmn.cold.shares.clone();
                if !returns_principal(&shares, usize::from(p.actor_index()), tx) {
                    return Err(invalid(format!(
                        "dissolution does not return every share's principal to its refund \
                         address, less a fee of at most {PRODIS_MAX_FEE} duffs from the actor's \
                         share; only dissolutions as built by \"protx shared_dissolve_prepare\" \
                         are signed"
                    )));
                }
                check_time_lock("dissolution", &snapshot)?;
                Ok(Consent {
                    kind: "dissolution",
                    payload,
                    hash: pro_dis_sign_hash(p, tx, shares.len() as u8),
                    shares,
                    zero_penalty: false,
                })
            }
            TxType::ProviderUpdateSharedRegistrar => {
                let Some((payload, SpecialPayload::ProviderUpdateSharedRegistrar(p))) = decoded
                else {
                    return Err(invalid(NO_PAYLOAD));
                };
                let (dmn, _) = shared_masternode(ctx, p.pro_tx_hash())?;
                let operator = payload.operator_key().expect("the update has an operator key");
                Ok(Consent {
                    kind: "registrarUpdate",
                    payload,
                    shares: dmn.cold.shares.clone(),
                    hash: payload_sig_hash_with_key(p, operator)
                        .expect("the payload has a version Core defines"),
                    zero_penalty: false,
                })
            }
            _ => Err(invalid(NOT_SHARED)),
        }
    }
}

/// An optional argument that is false by default.
fn flag(ctx: &RegisterRpc, value: &UniValue, name: &str) -> Result<bool, RpcError> {
    Ok(!value.is_null() && parse_bool_v(value, name, ctx.permissive_bool)?)
}

// Core: rpc/evo.cpp protx_shared_sign; evo/providertx_service.cpp SignShared
fn shared_sign(ctx: &RegisterRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
    let wallet = &*wallet;
    ensure_unlocked(wallet)?;
    let tx = decode_hex_tx(param(&request.params, 0).get_str()?)
        .ok_or_else(|| invalid(NOT_DESERIALIZABLE))?;
    let allow_time_locks = flag(ctx, param(&request.params, 1), "allowTimeLocks")?;

    locked(wallet, |ops| check_unlocked(ops))?;
    let consent = Consent::new(ctx, &tx, allow_time_locks)?;
    let mut signatures = Vec::new();
    for (index, share) in consent.shares.iter().enumerate() {
        // A share whose owner key this wallet does not have is left out.
        let owner = share.key_id_owner();
        if let Some(signature) = sign_payload(wallet, owner.as_bytes(), &consent.hash) {
            let mut entry = UniValue::new_object();
            entry.push_kv_end("shareIndex", (index as u64).into());
            entry.push_kv_end("signature", encode_base64(&signature).into());
            signatures.push(entry);
        }
    }
    if signatures.is_empty() {
        return Err(invalid_key("none of the share owner keys were found in this wallet"));
    }

    let mut terms = terms(ctx, consent.payload)?;
    if tx.tx_type() == TxType::ProviderDissolve {
        let output = |out: &TxOut| {
            let script = out.script_pubkey().as_bytes();
            let address = extract_destination(script)
                .map_or_else(|| hex(script), |dest| encode_destination(&dest, &ctx.wallet.key_io));
            let mut entry = UniValue::new_object();
            entry.push_kv_end("address", address.into());
            entry.push_kv_end("amount", amount(out.value()));
            entry
        };
        terms.push_kv_end("outputs", UniValue::Arr(tx.outputs().iter().map(output).collect()));
    }
    let mut reply = UniValue::new_object();
    reply.push_kv_end("type", consent.kind.into());
    reply.push_kv_end("terms", terms);
    if consent.zero_penalty {
        reply.push_kv_end("warning", ZERO_PENALTY_WARNING.into());
    }
    reply.push_kv_end("signatures", UniValue::Arr(signatures));
    Ok(reply)
}

/// The signatures given to `shared_combine`, by share index.
fn parse_signatures(value: &UniValue) -> Result<BTreeMap<u64, Signature>, RpcError> {
    let mut signatures = BTreeMap::new();
    for entry in get_array(value)? {
        // Core finds no member in an entry that is not an object.
        let entry = get_obj(entry).unwrap_or_default();
        let index = u64::try_from(get_int_i64(find_value(entry, "shareIndex"))?).ok();
        let signature = decode_base64(find_value(entry, "signature").get_str()?)
            .and_then(|bytes| Signature::try_from(bytes).ok());
        let (Some(index), Some(signature)) = (index, signature) else {
            return Err(invalid("invalid signature entry"));
        };
        if signatures.insert(index, signature).is_some() {
            return Err(invalid("duplicate shareIndex"));
        }
    }
    Ok(signatures)
}

/// `payload` with `signatures` in place of its join signatures.
fn join(payload: &ProRegTx, signatures: &BTreeMap<u64, Signature>) -> Result<ProRegTx, RpcError> {
    if signatures.len() != payload.shares().len() {
        return Err(invalid("a registration requires a signature from every share"));
    }
    // As many indexes as shares, each once: none is missing when the last is in range.
    if signatures.keys().any(|index| *index >= payload.shares().len() as u64) {
        return Err(invalid("shareIndex out of range"));
    }
    let join_sigs =
        signatures.values().map(|bytes| EcdsaRecSigArray::from_bytes(*bytes).into()).collect();
    Ok(ProRegTx::new(
        payload.version(),
        payload.mn_type(),
        payload.mode(),
        payload.collateral_hash(),
        payload.collateral_index(),
        payload.net_info().clone(),
        payload.key_id_owner(),
        payload.pub_key_operator(),
        payload.key_id_voting(),
        payload.operator_reward(),
        payload.script_payout().clone(),
        payload.payouts().clone(),
        payload.shares().clone(),
        join_sigs,
        payload.early_period_blocks(),
        payload.early_penalty(),
        payload.inputs_hash(),
        payload.platform_node_id(),
        payload.platform_p2p_port(),
        payload.platform_http_port(),
    ))
}

/// `InsertUnanimousSignatures`: one signature for each share of `pro_tx`, in share order.
// Core: evo/providertx_service.cpp InsertUnanimousSignatures
fn unanimous<T: From<EcdsaRecSigArray>>(
    ctx: &RegisterRpc,
    pro_tx: TxHash,
    signatures: &BTreeMap<u64, Signature>,
    count_error: &str,
) -> Result<Vec<T>, RpcError> {
    let (dmn, _) = shared_masternode(ctx, pro_tx)?;
    if signatures.len() != dmn.cold.shares.len() {
        return Err(invalid(count_error));
    }
    let signature = |index: u64| {
        signatures
            .get(&index)
            .map(|bytes| EcdsaRecSigArray::from_bytes(*bytes).into())
            .ok_or_else(|| invalid(format!("missing signature for share {index}")))
    };
    (0..signatures.len() as u64).map(signature).collect()
}

fn encoded(payload: &impl BaseCodec) -> Vec<u8> {
    let mut bytes = Vec::new();
    payload.encode(&mut bytes);
    bytes
}

// Core: rpc/evo.cpp protx_shared_combine; evo/providertx_service.cpp CombineShared
fn shared_combine(ctx: &RegisterRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let params = &request.params;
    let tx =
        decode_hex_tx(param(params, 0).get_str()?).ok_or_else(|| invalid(NOT_DESERIALIZABLE))?;
    let signatures = parse_signatures(param(params, 1))?;
    let submit = flag(ctx, param(params, 2), "submit")?;

    let decoded = decoded_payload(&tx).map(CorePayload::payload);
    match tx.tx_type() {
        TxType::ProviderRegister => {
            let Some(SpecialPayload::ProviderRegister(p)) = decoded else {
                return Err(invalid(NOT_A_REGISTRATION));
            };
            if p.shares().is_empty() {
                return Err(invalid(NOT_A_REGISTRATION));
            }
            if submit {
                return Err(invalid(
                    "a combined registration still needs its funding inputs signed; submit it \
                     with sendrawtransaction afterwards",
                ));
            }
            let payload = registration_bytes(&join(p, &signatures)?, p.sig().as_slice());
            Ok(encode_hex_tx(&with_payload(&tx, payload)).into())
        }
        TxType::ProviderDissolve => {
            let Some(SpecialPayload::ProviderDissolve(p)) = decoded else {
                return Err(invalid(NO_PAYLOAD));
            };
            let count_error = "a dissolution combined through shared_combine requires a signature \
                               from every share; a unilateral dissolution is created fully signed \
                               by \"protx shared_dissolve\"";
            let sigs = unanimous(ctx, p.pro_tx_hash(), &signatures, count_error)?;
            let p = ProDisTx::new(p.version(), p.pro_tx_hash(), p.actor_index(), sigs);
            submit_dissolution(ctx, with_payload(&tx, encoded(&p)), submit)
        }
        TxType::ProviderUpdateSharedRegistrar => {
            let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
            let wallet = &*wallet;
            ensure_unlocked(wallet)?;
            let Some(SpecialPayload::ProviderUpdateSharedRegistrar(p)) = decoded else {
                return Err(invalid(NO_PAYLOAD));
            };
            let count_error = "a shared registrar update requires a signature from every share";
            let sigs = unanimous(ctx, p.pro_tx_hash(), &signatures, count_error)?;
            let p = ProUpSharedRegTx::new(
                p.version(),
                p.pro_tx_hash(),
                p.pub_key_operator(),
                p.key_id_voting(),
                p.inputs_hash(),
                sigs,
            );
            combine_registrar_update(ctx, wallet, with_payload(&tx, encoded(&p)), submit)
        }
        _ => Err(invalid(NOT_SHARED)),
    }
}

/// `Submit`: a dissolution spends the collateral without an input signature, so its payload's
/// signatures complete it.
// Core: evo/providertx_service.cpp Submit
fn submit_dissolution(
    ctx: &RegisterRpc,
    tx: Transaction,
    submit: bool,
) -> Result<UniValue, RpcError> {
    if !submit {
        return Ok(encode_hex_tx(&tx).into());
    }
    let tx = Arc::new(Tx::new(tx));
    ctx.node.check_special_tx(&tx)?;
    broadcast(ctx, &tx).map(UniValue::from)
}

/// Signs the fee inputs of a registrar update again: the share owners' signatures changed the
/// payload since they were signed.
fn combine_registrar_update(
    ctx: &RegisterRpc,
    wallet: &dyn Wallet,
    tx: Transaction,
    submit: bool,
) -> Result<UniValue, RpcError> {
    locked(wallet, |ops| {
        check_unlocked(ops)?;
        check_funding(ops, &tx)
    })?;
    finish(ctx, wallet, tx, submit).map(UniValue::from)
}

/// `CheckRegistrarUpdateFunding`. The share owners sign the inputs but not the outputs, so before
/// the wallet signs, `tx` has to have the shape its own funding gave it: unlocked coins of one
/// address, change to that address, and a fee within `-maxtxfee`.
// Core: evo/providertx_service.cpp CheckRegistrarUpdateFunding
fn check_funding(ops: &dyn WalletOps, tx: &Transaction) -> Result<(), RpcError> {
    let not_the_funder =
        || wallet_error("a shared registrar update must be combined by the wallet that funded it");
    let not_one_address = || {
        wallet_error(
            "a shared registrar update must spend from and return change to a single address",
        )
    };
    let mut fee_source = None;
    let mut spent = 0;
    for input in tx.inputs() {
        let coin = ops
            .txo(&input.prevout())
            .filter(|coin| coin.depth >= 0 && ops.is_mine(&coin.script).contains(IsMine::SPENDABLE))
            .ok_or_else(not_the_funder)?;
        let source = extract_destination(&coin.script).ok_or_else(not_the_funder)?;
        if ops.is_locked_coin(&input.prevout()) {
            return Err(wallet_error("a shared registrar update must not spend a locked coin"));
        }
        if fee_source.is_some_and(|other| other != source) {
            return Err(not_one_address());
        }
        fee_source = Some(source);
        spent += coin.value;
        if !money_range(spent) {
            return Err(invalid("transaction input value out of range"));
        }
    }
    if fee_source.is_none() {
        return Err(not_the_funder());
    }
    let mut paid = 0;
    for out in tx.outputs() {
        if !money_range(out.value()) || !money_range(paid + out.value()) {
            return Err(invalid("transaction output value out of range"));
        }
        paid += out.value();
        // Funding without change leaves an output of no value.
        if out.value() != 0 && extract_destination(out.script_pubkey().as_bytes()) != fee_source {
            return Err(not_one_address());
        }
    }
    let (fee, max_fee) = (spent - paid, ops.fee_limits().max_tx_fee);
    if fee > max_fee {
        return Err(wallet_error(format!(
            "a shared registrar update fee of {} exceeds this wallet's maximum fee ({})",
            format_money(fee),
            format_money(max_fee)
        )));
    }
    Ok(())
}

/// `ParseShareIndex`.
fn share_index(value: &UniValue, name: &str) -> Result<u16, RpcError> {
    u16::try_from(get_int_i32(value)?).map_err(|_| invalid(format!("{name} out of range")))
}

/// The masternode, the actor and the fee that both dissolving commands start with.
fn dissolution_params(params: &UniValue) -> Result<(TxHash, u16, i64), RpcError> {
    let pro_tx = pro_tx_hash(params)?;
    let actor = share_index(param(params, 1), "actorIndex")?;
    let fee = match param(params, 2) {
        UniValue::Null => DISSOLUTION_FEE,
        value => get_int_i64(value)?,
    };
    Ok((pro_tx, actor, fee))
}

/// The dissolution of `dmn` without signatures, and its payload.
// Core: evo/providertx_service.cpp BuildDissolution
fn dissolution(dmn: &Dmn, actor: u16, penalty: i64, fee: i64) -> Result<(ProDisTx, Tx), RpcError> {
    let outputs = dissolution_outputs(&dmn.cold.shares, usize::from(actor), penalty, fee)?;
    let pro_tx = TxHash::from(*dmn.pro_tx_hash.as_bytes());
    let payload = ProDisTx::new(PAYLOAD_VERSION, pro_tx, actor, Vec::new());
    let collateral = TxIn::new(dmn.collateral, Vec::new().into(), u32::MAX);
    let tx_type = TxType::ProviderDissolve;
    let tx = provider_tx(tx_type, vec![collateral], outputs, encoded(&payload));
    Ok((payload, Tx::new(tx)))
}

/// `PreparedSharedConsent`: a transaction for the share owners, and the hash each of them signs.
fn consent_reply(tx: &Transaction, mut hash: [u8; 32]) -> UniValue {
    hash.reverse();
    let mut reply = UniValue::new_object();
    reply.push_kv_end("tx", encode_hex_tx(tx).into());
    reply.push_kv_end("signHash", hex(&hash).into());
    reply
}

// Core: rpc/evo.cpp protx_shared_dissolve; evo/providertx_service.cpp DissolveShared
fn shared_dissolve(ctx: &RegisterRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
    let wallet = &*wallet;
    ensure_unlocked(wallet)?;
    let params = &request.params;
    let (pro_tx, actor, fee) = dissolution_params(params)?;
    let submit = submit(ctx, param(params, 3))?;
    let pay_penalty = match param(params, 4) {
        UniValue::Null => None,
        value => Some(parse_bool_v(value, "payPenalty", ctx.permissive_bool)?),
    };

    locked(wallet, |ops| check_unlocked(ops))?;
    let (dmn, snapshot) = shared_masternode(ctx, pro_tx)?;
    let state = &*dmn.cold;
    let early = in_early_period(state, snapshot.height as i32 + 1);
    let pay_penalty = pay_penalty.unwrap_or(early);
    // One without the penalty can be kept, as it becomes valid when the period ends.
    if early && !pay_penalty && submit {
        return Err(invalid(
            "a unilateral dissolution during the early period must pay the penalty; pass \
             submit=false to build a standby for later",
        ));
    }
    let penalty = if pay_penalty {
        state.early_penalty
    } else {
        0
    };
    let (payload, tx) = dissolution(&dmn, actor, penalty, fee)?;
    let owner = state.shares[usize::from(actor)].key_id_owner();
    let signature = sign_payload(wallet, owner.as_bytes(), &pro_dis_sign_hash(&payload, &tx, 1))
        .and_then(|signature| Signature::try_from(signature).ok())
        .ok_or_else(|| {
            invalid_key("private key for the actor share's owner address not found in this wallet")
        })?;
    let signatures = vec![EcdsaRecSigArray::from_bytes(signature).into()];
    let payload = ProDisTx::new(PAYLOAD_VERSION, pro_tx, actor, signatures);
    submit_dissolution(ctx, with_payload(&tx, encoded(&payload)), submit)
}

// Core: rpc/evo.cpp protx_shared_dissolve_prepare; evo/providertx_service.cpp
// PrepareSharedDissolution
fn shared_dissolve_prepare(
    ctx: &RegisterRpc,
    request: &JsonRpcRequest,
) -> Result<UniValue, RpcError> {
    let (pro_tx, actor, fee) = dissolution_params(&request.params)?;
    let (dmn, _) = shared_masternode(ctx, pro_tx)?;
    let (payload, tx) = dissolution(&dmn, actor, 0, fee)?;
    let hash = pro_dis_sign_hash(&payload, &tx, dmn.cold.shares.len() as u8);
    Ok(consent_reply(tx.raw(), hash))
}

// Core: rpc/evo.cpp protx_shared_update_share; evo/providertx_service.cpp UpdateShare
fn shared_update_share(ctx: &RegisterRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
    let wallet = &*wallet;
    ensure_unlocked(wallet)?;
    let (params, key_io) = (&request.params, &ctx.wallet.key_io);
    let pro_tx = pro_tx_hash(params)?;
    let index = share_index(param(params, 1), "shareIndex")?;
    let reward = param(params, 2).get_str()?;
    let reward = decode_destination(reward, key_io)
        .ok_or_else(|| invalid_key(format!("invalid reward address: {reward}")))?;
    let pay_from = required_fee_source(param(params, 3), key_io)?;
    let submit = submit(ctx, param(params, 4))?;

    locked(wallet, |ops| check_unlocked(ops))?;
    let (dmn, _) = shared_masternode(ctx, pro_tx)?;
    let share = dmn.cold.shares.get(usize::from(index));
    let owner = share.ok_or_else(|| invalid("shareIndex out of range"))?.key_id_owner();
    let payload = |inputs: &[TxIn], signature: Vec<u8>| {
        let (script, inputs) = (reward.script().into(), inputs_hash(inputs));
        ProUpShareTx::new(PAYLOAD_VERSION, pro_tx, index, script, inputs, signature)
    };
    let tx_type = TxType::ProviderUpdateShare;
    let template = encoded(&payload(&[], vec![0; COMPACT_SIGNATURE_SIZE]));
    let (inputs, outputs) = fund(ctx, wallet, tx_type, Vec::new(), template, &pay_from)?;
    let hash = payload_sig_hash(&payload(&inputs, Vec::new()))
        .expect("the payload has a version Core defines");
    let signature = sign_payload(wallet, owner.as_bytes(), &hash)
        .ok_or_else(|| internal("failed to sign special tx"))?;
    let payload = encoded(&payload(&inputs, signature));
    let tx = provider_tx(tx_type, inputs, outputs, payload);
    if submit {
        return finish(ctx, wallet, tx, true).map(UniValue::from);
    }
    // Another wallet can sign the inputs that this one could not.
    let (signed, _) = check_and_sign(ctx, wallet, tx)?;
    Ok(encode_hex_tx(&signed).into())
}

// Core: rpc/evo.cpp protx_shared_update_registrar_prepare; evo/providertx_service.cpp
// PrepareSharedRegistrarUpdate
fn shared_update_registrar_prepare(
    ctx: &RegisterRpc,
    request: &JsonRpcRequest,
) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
    let wallet = &*wallet;
    ensure_unlocked(wallet)?;
    let (params, key_io) = (&request.params, &ctx.wallet.key_io);
    let pro_tx = pro_tx_hash(params)?;
    let operator = match param(params, 1).get_str()? {
        "" => None,
        text => Some(operator_key(text, false)?),
    };
    let voting = match param(params, 2).get_str()? {
        "" => None,
        address => Some(key_id(address, "voting address", key_io)?),
    };
    let pay_from = required_fee_source(param(params, 3), key_io)?;

    locked(wallet, |ops| check_unlocked(ops))?;
    let (dmn, _) = shared_masternode(ctx, pro_tx)?;
    let state = &*dmn.cold;
    let operator = operator.unwrap_or_else(|| state.pub_key_operator.clone());
    let operator_bytes = operator.clone().get().to_bytes(BlsSchemeKind::Basic);
    let voting = voting.unwrap_or(*state.key_id_voting.as_bytes());
    // Unsigned, but of the size that every share's signature gives it.
    let payload = |inputs: &[TxIn]| {
        let unsigned = EcdsaRecSigArray::from_bytes([0; COMPACT_SIGNATURE_SIZE]);
        ProUpSharedRegTx::new(
            PAYLOAD_VERSION,
            pro_tx,
            OperatorKey::from(BlsPkBytes::from_bytes(operator_bytes)),
            voting.into(),
            inputs_hash(inputs),
            vec![unsigned.into(); state.shares.len()],
        )
    };
    let tx_type = TxType::ProviderUpdateSharedRegistrar;
    let template = encoded(&payload(&[]));
    let (inputs, outputs) = fund(ctx, wallet, tx_type, Vec::new(), template, &pay_from)?;
    let payload = payload(&inputs);
    let hash = payload_sig_hash_with_key(&payload, &operator)
        .expect("the payload has a version Core defines");
    // Core's reply carries input signatures that the payload change after funding made invalid.
    let tx = provider_tx(tx_type, inputs, outputs, encoded(&payload));
    Ok(consent_reply(&tx, hash))
}
