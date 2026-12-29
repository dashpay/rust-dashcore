//! `masternode count`, and `masternodelist` with its composite twin `masternode list`.

use std::collections::BTreeMap;
use std::sync::Arc;

use dash_dml::{Dmn, MnCold, MnList, ProTxHash};

use crate::UniValue;
use crate::core_write::dmn::{evo_net, mn_type_description, push_kv};
use crate::core_write::evo::{AddressMode, key_address_text, lazy_key_text, script_address_text};
use crate::core_write::{CheckFailed, TxJsonParams};
use crate::evo::info_error;
use crate::protocol::{RPC_INVALID_PARAMETER, RpcError};
use crate::request::param;
use crate::server::NodeControl;

use super::NodeMasternode;

/// The tip list and what `masternodelist` reads beside it, in the turn that reads the list.
#[derive(Clone, Debug)]
pub struct MnListTip {
    /// `GetListAtChainTip()`.
    pub list: Arc<MnList>,
    /// `ActiveChain().Tip()->nHeight`.
    pub tip_height: i32,
    /// `Params().GetConsensus().nSuperblockCycle`.
    pub superblock_cycle: i32,
    /// `GetUTXOCoin`'s scriptPubKey of each listed masternode's collateral; absent for a spent
    /// or unknown coin.
    pub collateral_scripts: BTreeMap<ProTxHash, Vec<u8>>,
    /// `ActiveChain()[h]->nTime` of each listed masternode's `nLastPaidHeight` above 0.
    pub paid_times: BTreeMap<i32, u32>,
}

/// `strMode`, lower-cased.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Addr,
    Full,
    Info,
    Json,
    OwnerAddress,
    VotingAddress,
    LastPaidTime,
    LastPaidBlock,
    Payee,
    PubKeyOperator,
    Status,
    Recent,
    Evo,
}

impl Mode {
    // Core: rpc/masternode.cpp v24.0.2:641-651
    fn parse(mode: &str) -> Option<Mode> {
        Some(match mode {
            "addr" => Mode::Addr,
            "full" => Mode::Full,
            "info" => Mode::Info,
            "json" => Mode::Json,
            "owneraddress" => Mode::OwnerAddress,
            "votingaddress" => Mode::VotingAddress,
            "lastpaidtime" => Mode::LastPaidTime,
            "lastpaidblock" => Mode::LastPaidBlock,
            "payee" => Mode::Payee,
            "pubkeyoperator" => Mode::PubKeyOperator,
            "status" => Mode::Status,
            "recent" => Mode::Recent,
            "evo" => Mode::Evo,
            _ => return None,
        })
    }
}

// Core: rpc/masternode.cpp v24.0.2:89-140
pub(super) fn count(node: &dyn NodeMasternode) -> Result<UniValue, RpcError> {
    let counts = node.tip_list().map_err(info_error)?.counts();
    let pair = |total: u64, enabled: u64| {
        let mut obj = UniValue::new_object();
        obj.push_kv_end("total", total.into());
        obj.push_kv_end("enabled", enabled.into());
        obj
    };
    let mut obj = pair(counts.total(), counts.enabled());
    let mut detailed = UniValue::new_object();
    detailed.push_kv_end("regular", pair(counts.total_mn, counts.valid_mn));
    detailed.push_kv_end("evo", pair(counts.total_evo, counts.valid_evo));
    obj.push_kv_end("detailed", detailed);
    Ok(obj)
}

/// `PadString(str, size)`: left-padded with spaces to `size`.
// Core: util/string.h v24.0.2:59-63
fn pad(text: &str, size: usize) -> String {
    format!("{text:>size$}")
}

/// `GetOwnerRewardScripts`: each share's reward script (its refund script when none is set),
/// else each payout's script, else the payout script.
// Core: evo/dmnstate.cpp v24.0.2:34-47
pub(super) fn owner_reward_scripts(cold: &MnCold) -> Vec<&[u8]> {
    if !cold.shares.is_empty() {
        cold.shares
            .iter()
            .map(|share| match share.script_reward().as_bytes() {
                [] => share.script_refund().as_bytes(),
                reward => reward,
            })
            .collect()
    } else if cold.version >= 3 {
        cold.payouts.iter().map(|payout| payout.script_payout().as_bytes()).collect()
    } else {
        vec![&cold.script_payout[..]]
    }
}

/// `GetOwnerPayoutsString`: each owner reward script's address, joined with ", ".
// Core: rpc/masternode.cpp v24.0.2:272-284
fn owner_payouts(cold: &MnCold, p: &TxJsonParams) -> Result<String, CheckFailed> {
    let scripts = owner_reward_scripts(cold);
    let mut payees = Vec::with_capacity(scripts.len());
    for script in scripts {
        payees.push(script_address_text(script, p).ok_or(CheckFailed {
            check: "Unreachable code reached (non-fatal)",
            func: "GetOwnerPayoutsString",
            file: file!(),
            line: line!(),
        })?);
    }
    Ok(if payees.is_empty() {
        "UNKNOWN".into()
    } else {
        payees.join(", ")
    })
}

/// `GetOwnerAddressesString`: the owner, or each share's owner joined with ", ".
// Core: rpc/masternode.cpp v24.0.2:550-560
fn owner_addresses(cold: &MnCold, p: &TxJsonParams) -> String {
    if cold.shares.is_empty() {
        return key_address_text(&cold.key_id_owner, p);
    }
    let owners: Vec<_> =
        cold.shares.iter().map(|share| key_address_text(&share.key_id_owner(), p)).collect();
    owners.join(", ")
}

// Core: rpc/masternode.cpp v24.0.2:562-820
pub(super) fn list(
    node: &dyn NodeMasternode,
    params: &UniValue,
    p: &TxJsonParams,
    control: &dyn NodeControl,
) -> Result<UniValue, RpcError> {
    let mode = param(params, 0);
    let mode = if mode.is_null() {
        "json"
    } else {
        mode.get_str()?
    };
    let filter = param(params, 1);
    let filter = if filter.is_null() {
        ""
    } else {
        filter.get_str()?
    };
    let mode = mode.to_ascii_lowercase();
    let Some(mode) = Mode::parse(&mode) else {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, format!("strMode {mode} not found")));
    };
    let tip = node.tip_details().map_err(info_error)?;
    let mut obj = UniValue::new_object();
    for pro_tx_hash in tip.list.core_order().iter() {
        let Some(dmn) = tip.list.get(pro_tx_hash) else {
            continue;
        };
        if mode == Mode::Recent
            && dmn.hot.is_banned()
            && tip.tip_height - dmn.hot.banned_height() > tip.superblock_cycle
        {
            continue;
        }
        if mode == Mode::Evo && !dmn.is_evo() {
            continue;
        }
        let outpoint = format!("{}-{}", dmn.collateral.txid(), dmn.collateral.index());
        if let Some(value) =
            entry(mode, dmn, &tip, &outpoint, filter, p).map_err(|e| e.into_rpc_error(control))?
        {
            push_kv(&mut obj, &outpoint, value);
        }
    }
    Ok(obj)
}

/// One masternode's value in `mode`, or `None` when `filter` drops it.
// Core: rpc/masternode.cpp v24.0.2:661-806
fn entry(
    mode: Mode,
    dmn: &Dmn,
    tip: &MnListTip,
    outpoint: &str,
    filter: &str,
    p: &TxJsonParams,
) -> Result<Option<UniValue>, CheckFailed> {
    let (hot, cold) = (&dmn.hot, &*dmn.cold);
    let net = evo_net(dmn.mn_type.0, cold);
    let collateral = tip
        .collateral_scripts
        .get(&dmn.pro_tx_hash)
        .and_then(|script| script_address_text(script, p))
        .unwrap_or_else(|| "UNKNOWN".into());
    let payee = owner_payouts(cold, p)?;
    let status = if hot.is_banned() {
        "POSE_BANNED"
    } else {
        "ENABLED"
    };
    // `static_cast<int>(pindex->nTime)`.
    let paid_time = match hot.last_paid_height {
        0 => 0,
        height => tip.paid_times.get(&height).map_or(0, |&time| time as i32),
    };
    let address = net.entry_texts().join(" ");
    let found =
        |text: &str| filter.is_empty() || text.contains(filter) || outpoint.contains(filter);
    // The text the filter matches beside the outpoint: none in the outpoint-only modes.
    let (text, value): (String, UniValue) = match mode {
        Mode::Addr => (address.clone(), address.into()),
        Mode::Full => {
            let full = format!(
                "{} {} {} {} {} {}",
                pad(status, 18),
                hot.pose_penalty,
                payee,
                pad(&paid_time.to_string(), 10),
                pad(&hot.last_paid_height.to_string(), 6),
                address
            );
            (full.clone(), full.into())
        }
        Mode::Info => {
            let info = format!("{} {} {} {}", pad(status, 18), hot.pose_penalty, payee, address);
            (info.clone(), info.into())
        }
        Mode::Json | Mode::Recent | Mode::Evo => {
            let owner = owner_addresses(cold, p);
            let voting = key_address_text(&cold.key_id_voting, p);
            let operator = lazy_key_text(&cold.pub_key_operator);
            let info = format!(
                "{} {} {} {} {} {} {} {} {} {} {}",
                dmn.pro_tx_hash,
                address,
                payee,
                status,
                hot.pose_penalty,
                paid_time,
                hot.last_paid_height,
                owner,
                voting,
                collateral,
                operator
            );
            if !found(&info) {
                return Ok(None);
            }
            let mut obj = UniValue::new_object();
            obj.push_kv_end("proTxHash", dmn.pro_tx_hash.to_string().into());
            if p.service {
                obj.push_kv_end("address", net.service());
            }
            obj.push_kv_end("addresses", net.addresses(AddressMode::FullState));
            obj.push_kv_end("payee", payee.into());
            obj.push_kv_end("status", status.into());
            obj.push_kv_end("type", mn_type_description(dmn.mn_type.0).into());
            net.push_evo_fields(Some(&cold.platform_node_id), &mut obj, p)?;
            obj.push_kv_end("pospenaltyscore", i64::from(hot.pose_penalty).into());
            obj.push_kv_end("consecutivePayments", i64::from(hot.consecutive_payments).into());
            obj.push_kv_end("lastpaidtime", i64::from(paid_time).into());
            obj.push_kv_end("lastpaidblock", i64::from(hot.last_paid_height).into());
            obj.push_kv_end("owneraddress", owner.into());
            obj.push_kv_end("votingaddress", voting.into());
            obj.push_kv_end("collateraladdress", collateral.into());
            obj.push_kv_end("pubkeyoperator", operator.into());
            return Ok(Some(obj));
        }
        Mode::LastPaidBlock => (String::new(), i64::from(hot.last_paid_height).into()),
        Mode::LastPaidTime => (String::new(), i64::from(paid_time).into()),
        Mode::Payee => (payee.clone(), payee.into()),
        Mode::OwnerAddress => (String::new(), owner_addresses(cold, p).into()),
        Mode::PubKeyOperator => (String::new(), lazy_key_text(&cold.pub_key_operator).into()),
        Mode::Status => (status.into(), status.into()),
        Mode::VotingAddress => (String::new(), key_address_text(&cold.key_id_voting, p).into()),
    };
    Ok(found(&text).then_some(value))
}
