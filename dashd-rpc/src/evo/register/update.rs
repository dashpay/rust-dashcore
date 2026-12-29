// SPDX-License-Identifier: MIT
//! `protx update_service*`, `protx update_registrar*` and `protx revoke`: the commands of
//! `rpc/evo.cpp`, and `UpdateService`, `UpdateRegistrar` and `Revoke` of
//! `evo/providertx_service.cpp`.

use std::sync::Arc;

use dash_consensus::primitives::{ProUpRegTxUnsigned, protx_key_scheme, write_bytes};
use dash_dml::netinfo::is_empty;
use dash_dml::specialtx::sig::{SignedPayload, payload_sig_hash, payload_sig_hash_with_key};
use dash_dml::specialtx::trivial::{OwnerPayouts, reward_script};
use dash_dml::{MnCold, MnType, ProTxHash};
use dash_pkc::bls::{BlsLazyPk, BlsPkBytes, BlsSchemeKind};
use dash_primitives::{
    OperatorKey, PlatformNodeId, ProTxVersion, ProUpRegTx, ProUpRevTx, ProUpServTx,
    RevocationReason, TxHash, TxIn, TxType,
};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec;
use dashd_lockedpool::Secure;
use dashd_wallet_api::{IsMine, Wallet};

use super::payload::{Network, inputs_hash, payload_type, payout_fields};
use super::request::{
    MAX_REWARD, core_p2p_addrs, extended_payouts_refused, fee_source, key_id, operator_key,
    parse_payouts, platform, submit,
};
use super::{
    COMPACT_SIGNATURE_SIZE, RegisterRpc, RegistrationSnapshot, check_legacy_mn, check_unlocked,
    ensure_unlocked, finish, fund, internal, invalid, invalid_key, provider_tx, provider_version,
    sign_payload,
};
use crate::UniValue;
use crate::blockchain::parse_hash_v;
use crate::core_write::dmn::mn_type_description;
use crate::evo::bls;
use crate::key_io::{Destination, decode_destination, encode_destination, extract_destination};
use crate::protocol::RpcError;
use crate::request::{JsonRpcRequest, get_int_i32, param};
use crate::server::{Command, RpcServer};
use crate::wallet::{locked, wallet_for_request};

/// `CBLSSignature::SerSize`.
const BLS_SIGNATURE_SIZE: usize = 96;

/// `CProUpRevTx::REASON_LAST`.
const REASON_LAST: u16 = 3;

pub(super) fn register_commands(server: &RpcServer, ctx: &Arc<RegisterRpc>) {
    for (name, mn_type) in
        [("protx update_service", MnType::Regular), ("protx update_service_evo", MnType::Evo)]
    {
        let ctx = Arc::clone(ctx);
        server.append_command(Command::new(name, move |request| {
            update_service(&ctx, request, mn_type)
        }));
    }
    for (name, legacy) in
        [("protx update_registrar", false), ("protx update_registrar_legacy", true)]
    {
        let ctx = Arc::clone(ctx);
        server.append_command(Command::new(name, move |request| {
            update_registrar(&ctx, request, legacy)
        }));
    }
    let ctx = Arc::clone(ctx);
    server.append_command(Command::new("protx revoke", move |request| revoke(&ctx, request)));
}

pub(super) fn pro_tx_hash(params: &UniValue) -> Result<TxHash, RpcError> {
    parse_hash_v(param(params, 0), "proTxHash")
}

/// `SnapshotChain` with the masternode `pro_tx`, then `CheckWallet`.
fn read_chain(
    ctx: &RegisterRpc,
    wallet: &dyn Wallet,
    pro_tx: &TxHash,
) -> Result<RegistrationSnapshot, RpcError> {
    let snapshot = ctx.node.snapshot(Some(ProTxHash::from(*pro_tx.as_bytes())), None)?;
    locked(wallet, |ops| check_unlocked(ops))?;
    Ok(snapshot)
}

/// `DeploymentToProtxVersion(tip, chainman)`.
pub(super) fn current_version(snapshot: &RegistrationSnapshot) -> ProTxVersion {
    provider_version(snapshot.v24, !snapshot.v19)
}

fn check_operator_key(secret: &Secure<32>, state: &MnCold) -> Result<(), RpcError> {
    if bls::public_key(secret) == state.pub_key_operator.clone().get() {
        Ok(())
    } else {
        Err(invalid("the operator key does not belong to the registered public key"))
    }
}

/// `GetOwnerPayouts(state)`.
fn owner_payouts(state: &MnCold) -> Vec<(Vec<u8>, u16)> {
    OwnerPayouts::new(state.version as u16, &state.payouts, &state.script_payout)
        .iter()
        .map(|(script, reward)| (script.to_vec(), reward))
        .collect()
}

/// `ResolveFeeSource`: the address asked for, else the operator's payout, else the first of the
/// owner's or the first share's.
// Core: evo/providertx_service.cpp ResolveFeeSource, Fund; evo/dmnstate.cpp GetOwnerRewardScripts
fn resolve_fee_source(
    fee_source: Option<Destination>,
    operator_payout: &[u8],
    state: &MnCold,
    missing: &str,
) -> Result<Destination, RpcError> {
    if let Some(dest) = fee_source {
        return Ok(dest);
    }
    if !operator_payout.is_empty() {
        return extract_destination(operator_payout)
            .ok_or_else(|| internal("No source of funds specified"));
    }
    let reward = match state.shares.first() {
        Some(share) => extract_destination(reward_script(share)),
        None => owner_payouts(state).first().and_then(|(script, _)| extract_destination(script)),
    };
    reward.ok_or_else(|| invalid(missing))
}

/// How an update is paid for and whether it is sent.
struct Funding {
    pay_from: Destination,
    submit: bool,
}

/// `Fund`, `SignPayload` with the operator's key and `Finish`, for the payload that `payload`
/// makes for a transaction with the given inputs.
fn finish_operator_update<T: BaseCodec + SignedPayload>(
    ctx: &RegisterRpc,
    wallet: &dyn Wallet,
    tx_type: TxType,
    payload: impl Fn(&[TxIn]) -> T,
    (operator, legacy): (&Secure<32>, bool),
    funding: &Funding,
) -> Result<UniValue, RpcError> {
    let encoded = |payload: &T| {
        let mut bytes = Vec::new();
        payload.encode(&mut bytes);
        bytes
    };
    let template = encoded(&payload(&[]));
    let (inputs, outputs) = fund(ctx, wallet, tx_type, Vec::new(), template, &funding.pay_from)?;
    let payload = payload(&inputs);
    let hash = payload_sig_hash(&payload).expect("the payload has a version Core defines");
    // The signature is the payload's last field.
    let mut bytes = encoded(&payload);
    bytes.truncate(bytes.len() - BLS_SIGNATURE_SIZE);
    let signature =
        bls::sign(operator, &hash, legacy).ok_or_else(|| internal("failed to sign special tx"))?;
    bytes.extend(signature);
    finish(ctx, wallet, provider_tx(tx_type, inputs, outputs, bytes), funding.submit)
        .map(UniValue::from)
}

// Core: rpc/evo.cpp protx_update_service_common_wrapper; evo/providertx_service.cpp UpdateService
fn update_service(
    ctx: &RegisterRpc,
    request: &JsonRpcRequest,
    mn_type: MnType,
) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
    let wallet = &*wallet;
    ensure_unlocked(wallet)?;
    let (params, key_io) = (&request.params, &ctx.wallet.key_io);
    let pro_tx = pro_tx_hash(params)?;
    let core_p2p = core_p2p_addrs(param(params, 1), false)?;
    let operator = bls::parse_secret(param(params, 2).get_str()?, "operatorKey")?;
    let (platform, at) = match mn_type {
        MnType::Regular => (None, 3),
        MnType::Evo => {
            let extended = current_version(&ctx.node.snapshot(None, None)?);
            (Some(platform(params, 3, extended >= ProTxVersion::CoreV24)?), 6)
        }
    };
    let operator_payout = match param(params, at) {
        UniValue::Null => None,
        value => match value.get_str()? {
            "" => None,
            address => Some(decode_destination(address, key_io).ok_or_else(|| {
                invalid_key(format!("invalid operator payout address: {address}"))
            })?),
        },
    };
    let fee_source = fee_source(param(params, at + 1), key_io)?;
    let submit = submit(ctx, param(params, at + 2))?;

    let snapshot = read_chain(ctx, wallet, &pro_tx)?;
    let Some(dmn) = &snapshot.masternode else {
        return Err(RpcError::Runtime(format!("masternode with proTxHash {pro_tx} not found")));
    };
    if dmn.mn_type != mn_type.to_raw() {
        let name = mn_type_description(mn_type.to_raw().0);
        let message = format!("masternode with proTxHash {pro_tx} is not a {name}");
        return Err(RpcError::Runtime(message));
    }
    let state = &*dmn.cold;
    check_operator_key(&operator, state)?;
    let version = current_version(&snapshot);
    let net = Network::new(&core_p2p, platform.as_ref(), false, version, &ctx.net_info)?;
    let node_id = platform.map(|platform| PlatformNodeId::from(platform.node_id));
    net.check(ctx, mn_type, version, node_id.as_ref(), false)?;
    let operator_payout =
        operator_payout.map_or_else(|| state.script_operator_payout.clone(), |dest| dest.script());
    let pay_from = resolve_fee_source(
        fee_source,
        &operator_payout,
        state,
        "masternode has no default fee source; specify feeSourceAddress",
    )?;
    let payload = |inputs: &[TxIn]| {
        ProUpServTx::new(
            version,
            payload_type(mn_type),
            pro_tx,
            net.info.clone(),
            operator_payout.clone().into(),
            inputs_hash(inputs),
            node_id,
            net.p2p_port,
            net.https_port,
        )
    };
    let signer = (&operator, version == ProTxVersion::LegacyBls);
    let funding = Funding {
        pay_from,
        submit,
    };
    finish_operator_update(ctx, wallet, TxType::ProviderUpdateService, payload, signer, &funding)
}

// Core: rpc/evo.cpp protx_revoke; evo/providertx_service.cpp Revoke
fn revoke(ctx: &RegisterRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
    let wallet = &*wallet;
    ensure_unlocked(wallet)?;
    let params = &request.params;
    let pro_tx = pro_tx_hash(params)?;
    let operator = bls::parse_secret(param(params, 1).get_str()?, "operatorKey")?;
    let reason = match param(params, 2) {
        UniValue::Null => 0,
        value => get_int_i32(value)?,
    };
    let reason =
        u16::try_from(reason).ok().filter(|reason| *reason <= REASON_LAST).ok_or_else(|| {
            invalid(format!("invalid reason {reason}, must be between 0 and {REASON_LAST}"))
        })?;
    let fee_source = fee_source(param(params, 3), &ctx.wallet.key_io)?;
    let submit = submit(ctx, param(params, 4))?;

    let snapshot = read_chain(ctx, wallet, &pro_tx)?;
    let Some(dmn) = &snapshot.masternode else {
        return Err(invalid(format!("masternode {pro_tx} not found")));
    };
    let state = &*dmn.cold;
    check_operator_key(&operator, state)?;
    let version = current_version(&snapshot);
    let pay_from = resolve_fee_source(
        fee_source,
        &state.script_operator_payout,
        state,
        "No payout or fee source addresses found, can't revoke",
    )?;
    let payload = |inputs: &[TxIn]| {
        ProUpRevTx::new(version, pro_tx, RevocationReason::from_base(reason), inputs_hash(inputs))
    };
    let signer = (&operator, version == ProTxVersion::LegacyBls);
    let funding = Funding {
        pay_from,
        submit,
    };
    finish_operator_update(ctx, wallet, TxType::ProviderUpdateRevoke, payload, signer, &funding)
}

/// `ProviderUpdateRegistrarRequest`: `None` keeps what the masternode has.
struct RegistrarUpdate {
    /// The operator key is in the legacy BLS scheme.
    legacy: bool,
    operator: Option<BlsLazyPk>,
    voting: Option<[u8; 20]>,
    payouts: Option<Vec<(Destination, u16)>>,
    /// The payouts came as an array.
    extended_payouts: bool,
}

/// The payload of a registrar update but for its inputs hash and signature.
struct RegistrarDraft {
    version: ProTxVersion,
    operator: BlsLazyPk,
    voting: [u8; 20],
    /// Never empty.
    payouts: Vec<(Vec<u8>, u16)>,
    /// The address of the first payout.
    payout: Destination,
    /// The key that signs.
    owner: [u8; 20],
}

impl RegistrarDraft {
    /// The payload's fields, refused as `UpdateRegistrar` refuses them.
    // Core: evo/providertx_service.cpp UpdateRegistrar
    fn new(
        update: RegistrarUpdate,
        snapshot: &RegistrationSnapshot,
        pro_tx: &TxHash,
    ) -> Result<RegistrarDraft, RpcError> {
        let Some(dmn) = &snapshot.masternode else {
            return Err(invalid(format!("masternode {pro_tx} not found")));
        };
        let state = &*dmn.cold;
        if state.is_shared() {
            return Err(invalid(
                "masternode is shared; use protx shared_update_share or protx \
                 shared_update_registrar_prepare",
            ));
        }
        let mut version = provider_version(snapshot.v24, update.legacy);
        // Comparing can decode a key in place, so the list's own is left alone.
        let registered = state.pub_key_operator.clone();
        let keeps_operator =
            update.operator.as_ref().is_none_or(|key| key.get() == registered.get());
        // Only a service update names an EvoNode's Platform addresses, so this one leaves an
        // EvoNode that has addresses at the version it is.
        let keeps_version = dmn.is_evo()
            && keeps_operator
            && !is_empty(&state.net_info)
            && state.version < i32::from(u16::from(version))
            && state.version < i32::from(u16::from(ProTxVersion::CoreV24));
        if keeps_version {
            version = provider_version(false, state.version == 1);
        }
        let operator = match update.operator {
            Some(key) => key,
            // A revoked masternode's null key goes by the state's version, whichever scheme the
            // list holds it under.
            None if registered == BlsLazyPk::new(registered.scheme()) => {
                BlsLazyPk::new(state.key_scheme())
            }
            None if !update.legacy && registered.scheme() == BlsSchemeKind::Legacy => {
                BlsLazyPk::from_value(registered.get(), BlsSchemeKind::Basic)
            }
            None => registered,
        };
        if (operator.scheme() == BlsSchemeKind::Legacy) != (version == ProTxVersion::LegacyBls) {
            return Err(invalid("operator key encoding does not match ProTx version"));
        }
        let payouts: Vec<_> = match update.payouts {
            Some(payouts) => {
                let whole = matches!(payouts[..], [(_, MAX_REWARD)]);
                if version < ProTxVersion::CoreV24
                    && (!whole || (update.extended_payouts && !keeps_version))
                {
                    return Err(if keeps_version {
                        invalid(
                            "payout shares require the EvoNode to be upgraded first with protx \
                             update_service_evo listing its Platform addresses",
                        )
                    } else {
                        extended_payouts_refused()
                    });
                }
                payouts.iter().map(|(dest, reward)| (dest.script(), *reward)).collect()
            }
            None => owner_payouts(state),
        };
        let payout = payouts
            .first()
            .and_then(|(script, _)| extract_destination(script))
            .ok_or_else(|| invalid("masternode has no payout address"))?;
        Ok(RegistrarDraft {
            version,
            operator,
            voting: update.voting.unwrap_or(*state.key_id_voting.as_bytes()),
            payouts,
            payout,
            owner: *state.key_id_owner.as_bytes(),
        })
    }

    fn operator_bytes(&self) -> [u8; 48] {
        self.operator.clone().get().to_bytes(protx_key_scheme(self.version))
    }

    /// The payload for a transaction with `inputs`. Its signature is empty.
    fn payload(&self, pro_tx: TxHash, inputs: &[TxIn]) -> ProUpRegTx {
        let (script_payout, payouts) = payout_fields(self.version, &self.payouts);
        ProUpRegTx::new(
            self.version,
            pro_tx,
            0,
            OperatorKey::from(BlsPkBytes::from_bytes(self.operator_bytes())),
            self.voting.into(),
            script_payout.into(),
            payouts,
            inputs_hash(inputs),
        )
    }

    /// `payload` serialized with `signature`.
    fn bytes(&self, payload: &ProUpRegTx, signature: &[u8]) -> Vec<u8> {
        let unsigned = ProUpRegTxUnsigned {
            payload,
            operator_key: self.operator_bytes(),
        };
        let mut bytes = unsigned.bytes();
        write_bytes(signature, &mut bytes);
        bytes
    }
}

// Core: rpc/evo.cpp protx_update_registrar_wrapper; evo/providertx_service.cpp UpdateRegistrar
fn update_registrar(
    ctx: &RegisterRpc,
    request: &JsonRpcRequest,
    legacy: bool,
) -> Result<UniValue, RpcError> {
    check_legacy_mn(ctx, legacy)?;
    let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
    let wallet = &*wallet;
    ensure_unlocked(wallet)?;
    let (params, key_io) = (&request.params, &ctx.wallet.key_io);
    let pro_tx = pro_tx_hash(params)?;
    let operator = match param(params, 1).get_str()? {
        "" => None,
        text => Some(operator_key(text, legacy)?),
    };
    let voting = match param(params, 2).get_str()? {
        "" => None,
        address => Some(key_id(address, "voting address", key_io)?),
    };
    let payouts = param(params, 3);
    let extended_payouts = matches!(payouts, UniValue::Arr(_));
    let payouts = if extended_payouts || !payouts.get_str()?.is_empty() {
        if extended_payouts
            && provider_version(ctx.node.snapshot(None, None)?.v24, legacy) < ProTxVersion::CoreV24
        {
            return Err(extended_payouts_refused());
        }
        Some(parse_payouts(payouts, key_io)?)
    } else {
        None
    };
    let fee_source = fee_source(param(params, 4), key_io)?;
    let submit = submit(ctx, param(params, 5))?;

    let snapshot = read_chain(ctx, wallet, &pro_tx)?;
    let update = RegistrarUpdate {
        legacy,
        operator,
        voting,
        payouts,
        extended_payouts,
    };
    let draft = RegistrarDraft::new(update, &snapshot, &pro_tx)?;
    let address = Destination::PkHash(draft.owner);
    if !locked(wallet, |ops| Ok(ops.is_mine(&address.script()).contains(IsMine::SPENDABLE)))? {
        return Err(RpcError::Runtime(format!(
            "Private key for owner address {} not found in your wallet",
            encode_destination(&address, key_io)
        )));
    }
    let tx_type = TxType::ProviderUpdateRegistrar;
    let template = draft.bytes(&draft.payload(pro_tx, &[]), &[0; COMPACT_SIGNATURE_SIZE]);
    let pay_from = fee_source.unwrap_or(draft.payout);
    let (inputs, outputs) = fund(ctx, wallet, tx_type, Vec::new(), template, &pay_from)?;
    let payload = draft.payload(pro_tx, &inputs);
    let hash = payload_sig_hash_with_key(&payload, &draft.operator)
        .expect("the payload has a version Core defines");
    let signature = sign_payload(wallet, &draft.owner, &hash)
        .ok_or_else(|| internal("failed to sign special tx"))?;
    let payload = draft.bytes(&payload, &signature);
    finish(ctx, wallet, provider_tx(tx_type, inputs, outputs, payload), submit).map(UniValue::from)
}
