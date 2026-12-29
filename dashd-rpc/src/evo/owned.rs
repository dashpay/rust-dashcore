//! A wallet's part in the masternodes: what `protx list wallet` lists, and the `wallet` object of
//! a detailed entry of `protx list` and `protx info`.
//!
//! The node is never read under the wallet's lock, nor the wallet asked inside a node read.

use std::collections::BTreeSet;
use std::sync::Arc;

use dash_dml::{Dmn, KeyId, MnCold};
use dash_primitives::OutPoint;
use dashd_wallet_api::{IsMine, Wallet, WalletOps};

use super::protx::{info_error, listed};
use super::{MnListAt, MnListRequest, MnListType, NodeEvo};
use crate::UniValue;
use crate::core_write::evo::{PROTX_EXT_ADDR, key_destination};
use crate::protocol::RpcError;
use crate::wallet::locked;

/// `protx list wallet`: the list at `height` and the masternodes of it, in Core's order, that
/// `wallet` has a part in. A detailed list is one read of the node, as for the other types: its
/// height and what it prints are of one tip.
// Core: rpc/evo.cpp:1703-1736
pub(super) fn list(
    evo: &dyn NodeEvo,
    wallet: &dyn Wallet,
    height: Option<i32>,
    detailed: bool,
) -> Result<(MnListAt, Vec<Arc<Dmn>>), RpcError> {
    let coins = unspent(wallet)?;
    let request = MnListRequest::Height {
        height,
        mn_type: MnListType::Registered,
        detailed,
    };
    let at = evo.mn_list(request).map_err(info_error)?;
    let mut dmns = listed(&at.list, MnListType::Registered);
    locked(wallet, |ops| {
        dmns.retain(|dmn| coins.contains(&dmn.collateral) || has_part(ops, &dmn.cold));
        Ok(())
    })?;
    Ok((at, dmns))
}

/// The `wallet` object of each of `dmns`, which are entries of `at`.
// Core: rpc/evo.cpp:1619-1639
pub(super) fn objects(
    wallet: &dyn Wallet,
    dmns: &[Arc<Dmn>],
    at: &MnListAt,
) -> Result<Vec<UniValue>, RpcError> {
    locked(wallet, |ops| {
        let object = |dmn: &Arc<Dmn>| {
            let cold = &dmn.cold;
            let collateral = at.collateral_scripts.get(&dmn.pro_tx_hash);
            let mut obj = UniValue::new_object();
            for (key, value) in [
                ("hasOwnerKey", owns_owner_key(ops, cold)),
                ("hasOperatorKey", false),
                ("hasVotingKey", owns_key(ops, &cold.key_id_voting)),
                ("ownsCollateral", collateral.is_some_and(|script| owns(ops, script))),
                ("ownsPayeeScript", owns_payout(ops, cold)),
                ("ownsOperatorRewardScript", owns(ops, &cold.script_operator_payout)),
            ] {
                obj.push_kv_end(key, value.into());
            }
            obj
        };
        Ok(dmns.iter().map(object).collect())
    })
}

/// `setWalletUTXO`. Core's `ListProTxCoins` keeps those of it that are a collateral in the tip's
/// list, which changes nothing at an older height: a masternode leaves the list when its coin is
/// spent or when another is registered on the coin, so an unspent coin of the older list is in
/// the tip's too.
// Core: wallet/wallet.cpp:2927-2943, evo/specialtxman.cpp:391-396, :748-760
fn unspent(wallet: &dyn Wallet) -> Result<BTreeSet<OutPoint>, RpcError> {
    locked(wallet, |ops| {
        let mut coins = BTreeSet::new();
        ops.unspent_outpoints(&mut |tx, index| {
            coins.insert(OutPoint::new(tx.txid(), index));
        });
        Ok(coins)
    })
}

/// Whether the wallet has a part in a masternode besides its collateral coin.
// Core: rpc/evo.cpp:1728-1733
fn has_part(ops: &dyn WalletOps, cold: &MnCold) -> bool {
    owns_owner_key(ops, cold)
        || owns_key(ops, &cold.key_id_voting)
        || owns_payout(ops, cold)
        || cold.shares.iter().any(|share| owns(ops, share.script_refund().as_bytes()))
        || owns(ops, &cold.script_operator_payout)
}

/// `CheckWalletOwnsScript`: spendable, so not a script the wallet only watches.
// Core: rpc/evo.cpp:1550-1555
fn owns(ops: &dyn WalletOps, script: &[u8]) -> bool {
    ops.is_mine(script) == IsMine::SPENDABLE
}

/// `CheckWalletOwnsKey`.
// Core: rpc/evo.cpp:1565-1567
fn owns_key(ops: &dyn WalletOps, key: &KeyId) -> bool {
    owns(ops, &key_destination(key).script())
}

/// `CheckWalletOwnsAnyOwnerKey`: a shared masternode has its share owners' keys.
// Core: rpc/evo.cpp:1569-1579
fn owns_owner_key(ops: &dyn WalletOps, cold: &MnCold) -> bool {
    if cold.is_shared() {
        cold.shares.iter().any(|share| owns_key(ops, &share.key_id_owner()))
    } else {
        owns_key(ops, &cold.key_id_owner)
    }
}

/// `CheckWalletOwnsAnyPayout`, over `GetOwnerRewardScripts`.
// Core: rpc/evo.cpp:1557-1563, evo/dmnstate.cpp:34-49
fn owns_payout(ops: &dyn WalletOps, cold: &MnCold) -> bool {
    if cold.is_shared() {
        cold.shares.iter().any(|share| match share.script_reward().as_bytes() {
            [] => owns(ops, share.script_refund().as_bytes()),
            reward => owns(ops, reward),
        })
    } else if cold.version >= i32::from(PROTX_EXT_ADDR) {
        cold.payouts.iter().any(|payout| owns(ops, payout.script_payout().as_bytes()))
    } else {
        owns(ops, &cold.script_payout)
    }
}

#[cfg(test)]
mod tests;
