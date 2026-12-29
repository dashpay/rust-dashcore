//! Wallet encryption.
//!
//! A random master key encrypts each of a wallet's secrets ([`SealedRecord`]), and a key
//! derived from the passphrase encrypts the master key ([`MasterKeyRecord`]).
//!
//! The error, lock-state, KDF parameter and record types are always compiled, so APIs that
//! exist without the `encryption` feature (such as [`Wallet::try_wallet_seed_bytes`] and
//! [`Wallet::require`]) can name them.
//!
//! [`Wallet::try_wallet_seed_bytes`]: crate::Wallet::try_wallet_seed_bytes
//! [`Wallet::require`]: crate::Wallet::require

pub mod error;
#[cfg(feature = "encryption")]
mod kdf;
pub mod params;
#[cfg(feature = "encryption")]
pub(crate) mod payload;
pub mod records;
#[cfg(feature = "encryption")]
mod seal;

pub use error::{CryptoError, LockState, SecretUse, TamperKind, UnlockMode};
#[cfg(feature = "encryption")]
pub use kdf::KdfPolicy;
pub use params::{KdfBudget, KdfParams};
pub use records::{MasterKeyRecord, RecordKind, SealedRecord};
#[cfg(feature = "encryption")]
pub(crate) use seal::MasterKey;

#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) use super::kdf::tests::small;
    pub(crate) use super::seal::tests::with_random_draws;
}

/// The longest unlock, in seconds (Core `MAX_SLEEP_TIME`).
const MAX_UNLOCK_SECS: i64 = 100_000_000;

/// When a wallet unlocked at `now_unix` for `timeout_secs` locks again, in Unix seconds.
/// Core `walletpassphrase`'s rules: a longer timeout than 100,000,000 seconds is cut to it.
///
/// # Errors
/// `NegativeTimeout` for a timeout below zero.
pub fn relock_deadline(now_unix: u64, timeout_secs: i64) -> Result<u64, CryptoError> {
    let secs = u64::try_from(timeout_secs.min(MAX_UNLOCK_SECS))
        .map_err(|_| CryptoError::NegativeTimeout)?;
    Ok(now_unix.saturating_add(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relock_deadline_follows_core() {
        for (timeout, want) in [
            (0, Ok(1000)),
            (60, Ok(1060)),
            (100_000_000, Ok(100_001_000)),
            (100_000_001, Ok(100_001_000)),
            (i64::MAX, Ok(100_001_000)),
            (-1, Err(CryptoError::NegativeTimeout)),
            (i64::MIN, Err(CryptoError::NegativeTimeout)),
        ] {
            assert_eq!(relock_deadline(1000, timeout), want, "{timeout}");
        }
        assert_eq!(relock_deadline(u64::MAX, 60), Ok(u64::MAX));
    }
}
