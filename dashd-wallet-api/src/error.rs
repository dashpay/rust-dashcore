//! [`WalletError`].

use crate::chain::ChainError;

/// Why a wallet call failed: Core's `RPC_WALLET_*` cases, each with Core's message byte for byte.
/// It is printed and logged freely, so whoever makes one must keep out of its message any secret
/// and any text the caller passed as one, even one that did not parse.
// Core: rpc/protocol.h:23-92
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WalletError {
    /// `RPC_WALLET_ERROR`.
    #[error("{0}")]
    Wallet(String),
    /// `RPC_WALLET_INSUFFICIENT_FUNDS`.
    #[error("{0}")]
    InsufficientFunds(String),
    /// `RPC_WALLET_INVALID_LABEL_NAME`.
    #[error("{0}")]
    InvalidLabel(String),
    /// `RPC_WALLET_KEYPOOL_RAN_OUT`.
    #[error("{0}")]
    KeypoolRanOut(String),
    /// `RPC_WALLET_UNLOCK_NEEDED`.
    #[error("{0}")]
    UnlockNeeded(String),
    /// `RPC_WALLET_PASSPHRASE_INCORRECT`.
    #[error("{0}")]
    PassphraseIncorrect(String),
    /// `RPC_WALLET_WRONG_ENC_STATE`.
    #[error("{0}")]
    WrongEncState(String),
    /// `RPC_WALLET_ENCRYPTION_FAILED`.
    #[error("{0}")]
    EncryptionFailed(String),
    /// `RPC_WALLET_ALREADY_UNLOCKED`.
    #[error("{0}")]
    AlreadyUnlocked(String),
    /// `RPC_WALLET_NOT_FOUND`.
    #[error("{0}")]
    NotFound(String),
    /// `RPC_WALLET_NOT_SPECIFIED`.
    #[error("{0}")]
    NotSpecified(String),
    /// `RPC_WALLET_ALREADY_LOADED`.
    #[error("{0}")]
    AlreadyLoaded(String),
    /// `RPC_WALLET_ALREADY_EXISTS`.
    #[error("{0}")]
    AlreadyExists(String),
    /// `RPC_INVALID_ADDRESS_OR_KEY`.
    #[error("{0}")]
    InvalidAddressOrKey(String),
    /// `RPC_INVALID_PARAMETER`.
    #[error("{0}")]
    InvalidParameter(String),
    /// `RPC_DATABASE_ERROR`.
    #[error("{0}")]
    Database(String),
    /// `RPC_MISC_ERROR`.
    #[error("{0}")]
    Misc(String),
    /// The chain seam failed: `RPC_MISC_ERROR`.
    #[error(transparent)]
    Chain(#[from] ChainError),
}

impl WalletError {
    /// The JSON-RPC error code.
    // Core: rpc/protocol.h:23-92
    pub fn code(&self) -> i32 {
        match self {
            WalletError::Misc(_) | WalletError::Chain(_) => -1,
            WalletError::Wallet(_) => -4,
            WalletError::InvalidAddressOrKey(_) => -5,
            WalletError::InsufficientFunds(_) => -6,
            WalletError::InvalidParameter(_) => -8,
            WalletError::InvalidLabel(_) => -11,
            WalletError::KeypoolRanOut(_) => -12,
            WalletError::UnlockNeeded(_) => -13,
            WalletError::PassphraseIncorrect(_) => -14,
            WalletError::WrongEncState(_) => -15,
            WalletError::EncryptionFailed(_) => -16,
            WalletError::AlreadyUnlocked(_) => -17,
            WalletError::NotFound(_) => -18,
            WalletError::NotSpecified(_) => -19,
            WalletError::Database(_) => -20,
            WalletError::AlreadyLoaded(_) => -35,
            WalletError::AlreadyExists(_) => -36,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_has_cores_code_and_its_own_text() {
        type Make = fn(String) -> WalletError;
        let cases: [(Make, i32); 17] = [
            (WalletError::Misc, -1),
            (WalletError::Wallet, -4),
            (WalletError::InvalidAddressOrKey, -5),
            (WalletError::InsufficientFunds, -6),
            (WalletError::InvalidParameter, -8),
            (WalletError::InvalidLabel, -11),
            (WalletError::KeypoolRanOut, -12),
            (WalletError::UnlockNeeded, -13),
            (WalletError::PassphraseIncorrect, -14),
            (WalletError::WrongEncState, -15),
            (WalletError::EncryptionFailed, -16),
            (WalletError::AlreadyUnlocked, -17),
            (WalletError::NotFound, -18),
            (WalletError::NotSpecified, -19),
            (WalletError::Database, -20),
            (WalletError::AlreadyLoaded, -35),
            (WalletError::AlreadyExists, -36),
        ];
        for (make, code) in cases {
            let error = make("Core's text".into());
            assert_eq!((error.code(), error.to_string()), (code, "Core's text".to_owned()));
        }
        let chain = WalletError::from(ChainError::Stopped);
        assert_eq!((chain.code(), chain.to_string()), (-1, "shutting down".to_owned()));
    }
}
