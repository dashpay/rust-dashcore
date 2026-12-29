// SPDX-License-Identifier: MIT
//! `wallet/rpc/spend.cpp`'s PSBT commands, and `CWallet::FillPSBT`.

use std::sync::Arc;

use dash_consensus::script::SIGHASH_ALL;
use dash_consensus::{CoreSerialize as _, Tx};
use dashd_wallet_api::{IsMine, LockState, PubKeyInfo, Wallet, WalletKind, WalletOps, flags};

use super::spend::{add_signing_key, coin_control, fund, has_key_manager, signing_keys};
use super::{
    Entry, WalletRpc, ensure_unlocked, has_flag, locked_synced, member, optional_bool,
    wallet_for_request,
};
use crate::UniValue;
use crate::commands::internal_bug;
use crate::core_write::TxoutType;
use crate::descriptor::{self, KeyOrigin, hex};
use crate::key_io::{Destination, Key, hash160};
use crate::peers::amount;
use crate::protocol::{
    RPC_DESERIALIZATION_ERROR, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RPC_TRANSACTION_ERROR,
    RpcError,
};
use crate::psbt::Psbt;
use crate::rawtransaction::psbt::{decode, to_base64};
use crate::rawtransaction::{construct_transaction, parse_sighash_string};
use crate::request::{JsonRpcRequest, get_obj, param};
use crate::sign::{FillableSigningProvider, KeyId, ScriptId, SigningProvider, solver_solutions};

pub(super) const COMMANDS: &[Entry] =
    &[("walletcreatefundedpsbt", walletcreatefundedpsbt), ("walletprocesspsbt", walletprocesspsbt)];

/// What a wallet knows of one script: Core's `HidingSigningProvider`, which holds only what the
/// caller may see.
#[derive(Default)]
struct Known {
    public: descriptor::SigningProvider,
    secret: FillableSigningProvider,
}

impl SigningProvider for Known {
    fn get_key(&self, id: &KeyId) -> Option<&Key> {
        self.secret.get_key(id)
    }

    fn get_cscript(&self, id: &ScriptId) -> Option<&[u8]> {
        self.public.script(id)
    }

    fn get_pubkey(&self, id: &KeyId) -> Option<Vec<u8>> {
        self.public.get_pubkey(id)
    }

    fn get_key_origin(&self, id: &KeyId) -> Option<&KeyOrigin> {
        self.public.get_key_origin(id)
    }
}

/// The keys whose signatures `script` asks for, by Core's `Solver`.
pub(super) fn script_keys(script: &[u8]) -> Vec<(KeyId, Option<Vec<u8>>)> {
    let (kind, solutions) = solver_solutions(script);
    let keys = match kind {
        TxoutType::Pubkey => &solutions[..],
        TxoutType::PubkeyHash => {
            return vec![(solutions[0].as_slice().try_into().expect("a Hash160"), None)];
        }
        TxoutType::Multisig => &solutions[1..solutions.len() - 1],
        _ => &[],
    };
    keys.iter().map(|key| (hash160(key), Some(key.clone()))).collect()
}

/// How `FillPSBT` was called.
#[derive(Clone, Copy)]
struct Fill {
    legacy: bool,
    /// Add secret keys (`!hide_secret`).
    sign: bool,
    /// Add key origins (`!hide_origin`).
    bip32derivs: bool,
}

impl Fill {
    /// What the wallet knows of `script`. A descriptor wallet also gives the keys of `listed`, which
    /// the PSBT names. Core's legacy wallet is itself the provider, so there every key of `script`
    /// and of the PSBT's `redeem_script` is found by id.
    // Core: wallet/scriptpubkeyman.cpp:773-823, :2809-2882
    fn known(
        self,
        ops: &dyn WalletOps,
        script: &[u8],
        redeem_script: &[u8],
        listed: impl Iterator<Item = KeyId>,
    ) -> Result<Known, RpcError> {
        let mut known = Known::default();
        if let Some(public) = ops.solving_data(script) {
            for script in &public.redeem_scripts {
                known.public.add_script(script.clone());
            }
            for key in &public.pubkeys {
                self.add_pubkey(ops, key, &mut known);
            }
        }
        if self.sign {
            known.secret = signing_keys(ops, &[script])?;
        }
        let keys: Vec<_> = if self.legacy {
            let scripts = [script, redeem_script].into_iter().chain(known.public.scripts());
            scripts.flat_map(script_keys).collect()
        } else {
            listed.map(|id| (id, None)).collect()
        };
        for (id, named) in keys {
            if let Some(public) = ops.pubkey(&id) {
                self.add_pubkey(ops, &public, &mut known);
            } else if self.bip32derivs
                && let (Some(pubkey), Some(origin)) = (named, ops.key_origin(&id))
            {
                // Without the key itself: the wallet does not find it by its id.
                let origin = KeyOrigin {
                    fingerprint: origin.fingerprint,
                    path: origin.path,
                };
                known.public.add_origin(&pubkey, origin);
            }
            if self.sign {
                add_signing_key(ops, &id, &mut known.secret)?;
            }
        }
        Ok(known)
    }

    /// A legacy wallet gives a key of its own without an origin the start of the key's own id. Core
    /// does the same for a watched key until it restarts, since it does not store the entry that
    /// `ImportPubKeys` makes; here such a key has no origin from the start.
    // Core: wallet/scriptpubkeyman.cpp:1235-1252
    fn add_pubkey(self, ops: &dyn WalletOps, public: &PubKeyInfo, known: &mut Known) {
        known.public.add_pubkey(public.pubkey.clone());
        if !self.bip32derivs {
            return;
        }
        let id = hash160(&public.pubkey);
        let origin = match &public.origin {
            Some(origin) => KeyOrigin {
                fingerprint: origin.fingerprint,
                path: origin.path.clone(),
            },
            None if self.legacy
                && ops.is_mine(&Destination::PkHash(id).script()).contains(IsMine::SPENDABLE) =>
            {
                KeyOrigin {
                    fingerprint: id[..4].try_into().expect("four bytes"),
                    path: Vec::new(),
                }
            }
            None => return,
        };
        known.public.add_origin(&public.pubkey, origin);
    }
}

/// `CWallet::FillPSBT`'s arguments.
#[derive(Clone, Copy)]
pub(super) struct FillOptions {
    pub hash_type: i32,
    pub sign: bool,
    pub bip32derivs: bool,
    pub finalize: bool,
}

/// The device of `-signer` signs: each of the wallet's key managers asks it, until every input is
/// final. In Core an imported descriptor's does so only once the wallet was loaded again. The device
/// may give back another transaction, which Core takes too.
// Core: wallet/external_signer_scriptpubkeyman.cpp:65-88
fn sign_externally(
    ctx: &WalletRpc,
    ops: &dyn WalletOps,
    psbt: &mut Psbt,
    finalize: bool,
) -> Result<(), RpcError> {
    let mut managers = 0;
    ops.descriptors(false, &mut |_, _| managers += 1)?;
    for _ in 0..managers {
        if psbt.inputs.iter().all(|input| input.is_signed()) {
            break;
        }
        let signed = ctx.signer.sign_transaction(psbt);
        *psbt = signed.map_err(|e| RpcError::new(RPC_MISC_ERROR, e))?.ok_or_else(|| {
            RpcError::new(RPC_TRANSACTION_ERROR, "External signer failed to sign")
        })?;
        if finalize {
            psbt.finalize();
        }
    }
    Ok(())
}

/// `CWallet::FillPSBT`: the previous transactions, scripts and key origins the wallet has, and
/// with `sign` its signatures, unless it is locked or unlocked for mixing only. Whether every
/// input is then final.
///
/// Core asks each of the wallet's key managers in turn, in the order of their addresses, and each
/// one's signatures count for the next. Here one provider holds what all of them know, so an input
/// that several of them could finish takes the keys that come first in its script.
// Core: wallet/wallet.cpp:2385-2441
pub(super) fn fill_psbt(
    ctx: &WalletRpc,
    wallet: &dyn Wallet,
    ops: &dyn WalletOps,
    psbt: &mut Psbt,
    options: FillOptions,
) -> Result<bool, RpcError> {
    let FillOptions {
        hash_type,
        sign,
        bip32derivs,
        finalize,
    } = options;
    let unlocked = matches!(ops.lock_state(), LockState::Unencrypted | LockState::Unlocked);
    let fill = Fill {
        legacy: wallet.kind() == WalletKind::Legacy,
        sign: sign && unlocked,
        bip32derivs,
    };
    for (input, txin) in psbt.inputs.iter_mut().zip(psbt.tx.inputs()) {
        if !input.is_signed() && input.non_witness_utxo.is_none() {
            input.non_witness_utxo = ops.tx(&txin.prevout().txid()).map(|from| from.tx);
        }
    }
    if fill.sign && has_flag(ops, flags::EXTERNAL_SIGNER) {
        sign_externally(ctx, ops, psbt, finalize)?;
    } else if has_key_manager(wallet, ops)? {
        for i in 0..psbt.inputs.len() {
            let input = &psbt.inputs[i];
            if input.is_signed() {
                continue;
            }
            if fill.sign && input.sighash_type.is_some_and(|given| given != hash_type) {
                return Err(RpcError::new(
                    RPC_DESERIALIZATION_ERROR,
                    "Specified sighash value does not match value stored in PSBT",
                ));
            }
            if input.non_witness_utxo.is_none() {
                continue;
            }
            let script = psbt.input_utxo(i).map(|utxo| utxo.script_pubkey().as_bytes());
            let script = script
                .ok_or_else(|| RpcError::new(RPC_TRANSACTION_ERROR, "Inputs missing or spent"))?;
            let listed = input.hd_keypaths.keys().map(|pubkey| hash160(pubkey));
            let known = fill.known(ops, script, &input.redeem_script, listed)?;
            psbt.sign_input(&known, i, Some(hash_type), finalize);
        }
        let fill = Fill {
            sign: false,
            ..fill
        };
        let tx = Arc::clone(&psbt.tx);
        for (i, output) in tx.outputs().iter().enumerate() {
            let script = output.script_pubkey().as_bytes();
            let redeem_script = &psbt.outputs[i].redeem_script;
            let known = fill.known(ops, script, redeem_script, std::iter::empty())?;
            psbt.update_output(&known, i);
        }
    }
    Ok(psbt.inputs.iter().all(|input| input.is_signed()))
}

// Core: wallet/rpc/spend.cpp:1364-1417
fn walletprocesspsbt(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    locked_synced(&*wallet, |ops| {
        let mut psbt = decode(arg(0))?;
        let hash_type = parse_sighash_string(arg(2))?;
        let sign = optional_bool(arg(1))?.unwrap_or(true);
        let bip32derivs = optional_bool(arg(3))?.unwrap_or(true);
        let finalize = optional_bool(arg(4))?.unwrap_or(true);
        if sign {
            ensure_unlocked(ops)?;
        }
        let options = FillOptions {
            hash_type,
            sign,
            bip32derivs,
            finalize,
        };
        let complete = fill_psbt(ctx, &*wallet, ops, &mut psbt, options)?;
        let mut result = UniValue::new_object();
        result.push_kv_end("psbt", to_base64(&psbt));
        result.push_kv_end("complete", complete.into());
        if complete {
            // An input can be final without its UTXO, and then it cannot be checked.
            let tx = psbt.finalize_and_extract().ok_or_else(|| {
                let check = "FinalizeAndExtractPSBT(psbtx, mtx)";
                internal_bug(&*ctx.control, check, file!(), line!(), "operator()")
            })?;
            result.push_kv_end("hex", hex(&tx.core_serialize()).into());
        }
        Ok(result)
    })
}

/// `SetOptionsInputWeights`: the `size` of an input moves to the options, where it may not be.
// Core: wallet/rpc/spend.cpp:736-751
pub(super) fn move_input_sizes(
    inputs: &UniValue,
    options: &mut Vec<(String, UniValue)>,
) -> Result<(), RpcError> {
    if options.iter().any(|(name, _)| name == "input_sizes") {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Input sizes should be specified in inputs rather than in options.",
        ));
    }
    if let UniValue::Arr(inputs) = inputs
        && !inputs.is_empty()
    {
        let sized = inputs.iter().filter(|input| member(input, "size").is_some());
        options.push(("input_sizes".into(), UniValue::Arr(sized.cloned().collect())));
    }
    Ok(())
}

/// An argument of options: none for null.
pub(super) fn options_of(value: &UniValue) -> Result<Vec<(String, UniValue)>, RpcError> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    Ok(get_obj(value)?.to_vec())
}

// Core: wallet/rpc/spend.cpp:1491-1543
fn walletcreatefundedpsbt(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    locked_synced(&*wallet, |ops| {
        let mut options = options_of(arg(3))?;
        let tx = construct_transaction(&ctx.key_io, arg(0), arg(1), arg(2))?;
        let mut control = coin_control(ctx);
        control.allow_other_inputs = tx.inputs().is_empty();
        move_input_sizes(arg(0), &mut options)?;
        let created =
            fund(ctx, ops, Arc::new(Tx::new(tx)), &UniValue::Obj(options), control, true)?;
        let mut psbt = Psbt::new(created.tx.raw().clone());
        let bip32derivs = optional_bool(arg(4))?.unwrap_or(true);
        let options = FillOptions {
            hash_type: SIGHASH_ALL,
            sign: false,
            bip32derivs,
            finalize: true,
        };
        fill_psbt(ctx, &*wallet, ops, &mut psbt, options)?;
        let mut result = UniValue::new_object();
        result.push_kv_end("psbt", to_base64(&psbt));
        result.push_kv_end("fee", amount(created.fee));
        result.push_kv_end("changepos", created.change_pos.map_or(-1, i64::from).into());
        Ok(result)
    })
}

#[cfg(test)]
pub(super) mod tests;
