// SPDX-License-Identifier: MIT
//! `wallet/rpc/encrypt.cpp`: the wallet's passphrase and lock.

use dashd_wallet_api::{LockState, SecretBytes, Wallet, WalletError, flags};

use super::{Entry, WalletRpc, has_flag, locked, optional_bool, wallet_for_request};
use crate::UniValue;
use crate::protocol::{
    RPC_INVALID_PARAMETER, RPC_WALLET_ALREADY_UNLOCKED, RPC_WALLET_ENCRYPTION_FAILED,
    RPC_WALLET_ERROR, RPC_WALLET_PASSPHRASE_INCORRECT, RPC_WALLET_WRONG_ENC_STATE, RpcError,
};
use crate::request::{JsonRpcRequest, get_int_i64, param};

pub(super) const COMMANDS: &[Entry] = &[
    ("encryptwallet", encryptwallet),
    ("walletlock", walletlock),
    ("walletpassphrase", walletpassphrase),
    ("walletpassphrasechange", walletpassphrasechange),
];

/// The longest `walletpassphrase` timeout.
pub(super) const MAX_SLEEP_TIME: i64 = 100_000_000;

/// The wallet's lock state, refused when the wallet is not encrypted; `command` was called.
fn encrypted(wallet: &dyn Wallet, command: &str) -> Result<LockState, RpcError> {
    match locked(wallet, |ops| Ok(ops.lock_state()))? {
        LockState::Unencrypted => Err(RpcError::new(
            RPC_WALLET_WRONG_ENC_STATE,
            format!("Error: running with an unencrypted wallet, but {command} was called."),
        )),
        state => Ok(state),
    }
}

/// The refusal while a rescan needs the wallet unlocked; `before` is what the command does.
fn no_scan(wallet: &dyn Wallet, before: &str) -> Result<(), RpcError> {
    if wallet.scanning().is_some_and(|scan| scan.with_passphrase) {
        return Err(RpcError::new(
            RPC_WALLET_ERROR,
            format!(
                "Error: the wallet is currently being used to rescan the blockchain for related transactions. Please call `abortrescan` before {before}."
            ),
        ));
    }
    Ok(())
}

/// A passphrase argument.
pub(super) fn passphrase(value: &UniValue) -> Result<SecretBytes, RpcError> {
    Ok(SecretBytes::new(value.get_str()?.as_bytes().to_vec()))
}

fn not_empty(passphrases: &[&SecretBytes]) -> Result<(), RpcError> {
    if passphrases.iter().any(|p| p.as_bytes().is_empty()) {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "passphrase cannot be empty"));
    }
    Ok(())
}

/// `walletpassphrase`'s and `upgradetohd`'s words for a wrong passphrase with a null character.
pub(super) const WRONG_WITH_NULL: &str = "Error: The wallet passphrase entered is incorrect. It contains a null character (ie - a zero byte). If the passphrase was set with a version of this software prior to 23.0, please try again with only the characters up to — but not including — the first null character. If this is successful, please set a new passphrase to avoid this issue in the future.";

/// Core's words for a wrong passphrase, `with_null` when it contains a null character.
pub(super) fn incorrect(e: WalletError, passphrase: &SecretBytes, with_null: &str) -> RpcError {
    match e {
        WalletError::PassphraseIncorrect(_) => RpcError::new(
            RPC_WALLET_PASSPHRASE_INCORRECT,
            if passphrase.as_bytes().contains(&0) {
                with_null
            } else {
                "Error: The wallet passphrase entered was incorrect."
            },
        ),
        other => other.into(),
    }
}

// Core: wallet/rpc/encrypt.cpp:35-122
fn walletpassphrase(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let state = encrypted(&*wallet, "walletpassphrase")?;
    let secret = passphrase(param(&request.params, 0))?;
    let timeout = get_int_i64(param(&request.params, 1))?;
    if timeout < 0 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Timeout cannot be negative."));
    }
    let mixing_only = optional_bool(param(&request.params, 2))?.unwrap_or(false);
    if mixing_only && state == LockState::Unlocked {
        return Err(RpcError::new(
            RPC_WALLET_ALREADY_UNLOCKED,
            "Error: Wallet is already fully unlocked.",
        ));
    }
    not_empty(&[&secret])?;
    wallet
        .unlock(&secret, timeout.min(MAX_SLEEP_TIME), mixing_only)
        .map_err(|e| incorrect(e, &secret, WRONG_WITH_NULL))?;
    Ok(UniValue::Null)
}

// Core: wallet/rpc/encrypt.cpp:140-180
fn walletpassphrasechange(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    encrypted(&*wallet, "walletpassphrasechange")?;
    no_scan(&*wallet, "changing the passphrase")?;
    let old = passphrase(param(&request.params, 0))?;
    let new = passphrase(param(&request.params, 1))?;
    not_empty(&[&old, &new])?;
    wallet.change_passphrase(&old, &new).map_err(|e| {
        incorrect(
            e,
            &old,
            "Error: The old wallet passphrase entered is incorrect. It contains a null character (ie - a zero byte). If the old passphrase was set with a version of this software prior to 23.0, please try again with only the characters up to — but not including — the first null character.",
        )
    })?;
    Ok(UniValue::Null)
}

// Core: wallet/rpc/encrypt.cpp:203-221
fn walletlock(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    encrypted(&*wallet, "walletlock")?;
    no_scan(&*wallet, "locking the wallet")?;
    wallet.lock()?;
    Ok(UniValue::Null)
}

/// Core's one text, but for a file that the encryption has left or lost.
// Core: wallet/rpc/encrypt.cpp:275
fn not_encrypted(e: WalletError) -> RpcError {
    match e {
        WalletError::WrongEncState(_) | WalletError::EncryptionFailed(_) => e.into(),
        WalletError::Database(text) => RpcError::new(RPC_WALLET_ENCRYPTION_FAILED, text),
        _ => RpcError::new(RPC_WALLET_ENCRYPTION_FAILED, "Error: Failed to encrypt the wallet."),
    }
}

/// `upgradetohd`'s one text, unless the wallet is encrypted all the same or its file has failed.
// Core: wallet/rpc/wallet.cpp:446
pub(super) fn hd_not_encrypted(e: WalletError, is_unencrypted: bool) -> RpcError {
    if is_unencrypted && !matches!(e, WalletError::Database(_)) {
        return RpcError::new(RPC_WALLET_ENCRYPTION_FAILED, "Failed to encrypt HD wallet");
    }
    not_encrypted(e)
}

// Core: wallet/rpc/encrypt.cpp:249-283
fn encryptwallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        if has_flag(ops, flags::DISABLE_PRIVATE_KEYS) {
            return Err(RpcError::new(
                RPC_WALLET_ENCRYPTION_FAILED,
                "Error: wallet does not contain private keys, nothing to encrypt.",
            ));
        }
        if ops.lock_state() != LockState::Unencrypted {
            return Err(RpcError::new(
                RPC_WALLET_WRONG_ENC_STATE,
                "Error: running with an encrypted wallet, but encryptwallet was called.",
            ));
        }
        Ok(())
    })?;
    no_scan(&*wallet, "encrypting the wallet")?;
    let secret = passphrase(param(&request.params, 0))?;
    not_empty(&[&secret])?;
    wallet.encrypt(&secret).map_err(not_encrypted)?;
    let hd = locked(&*wallet, |ops| Ok(ops.hd_enabled()))?;
    Ok(if hd {
        "wallet encrypted; If you forget the passphrase, you will lose access to your funds. Make sure that you have backup of your seed or mnemonic."
    } else {
        "wallet encrypted; The keypool has been flushed. You need to make a new backup with the backupwallet RPC."
    }
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_is_left_or_lost_is_told() {
        let failed = "Error: Failed to encrypt the wallet.";
        for (error, code, text) in [
            (WalletError::EncryptionFailed("it is left".into()), -16, "it is left"),
            (WalletError::Database("it was lost".into()), -16, "it was lost"),
            (WalletError::WrongEncState("it is encrypted".into()), -15, "it is encrypted"),
            (WalletError::Misc("something else".into()), -16, failed),
        ] {
            assert_eq!(not_encrypted(error), RpcError::new(code, text));
        }
        let hd = "Failed to encrypt HD wallet";
        for (error, is_unencrypted, text) in [
            (WalletError::EncryptionFailed(failed.into()), true, hd),
            (WalletError::Misc("something else".into()), true, hd),
            (WalletError::EncryptionFailed("it is left".into()), false, "it is left"),
            (WalletError::Database("it was lost".into()), true, "it was lost"),
        ] {
            assert_eq!(hd_not_encrypted(error, is_unencrypted), RpcError::new(-16, text));
        }
    }
}
