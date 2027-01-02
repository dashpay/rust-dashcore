//! Wallet backup and restore functionality
//!
//! The format is in `file.rs`.

#[cfg(feature = "bincode")]
use super::file;
use crate::wallet::Wallet;
#[cfg(feature = "bincode")]
use crate::Error;

impl Wallet {
    /// Create a backup of this wallet
    ///
    /// The backup contains the wallet's secrets unencrypted. Builds with any features can restore
    /// it, but older versions of this crate can't.
    ///
    /// This fails if [`Wallet::restore`] would refuse the backup, for example because
    /// [`Wallet::accounts`] has a DashPay account under another key than its own.
    ///
    /// # Returns
    /// A `Vec<u8>` containing the serialized wallet data
    ///
    /// # Examples
    /// ```no_run
    /// use key_wallet::wallet::Wallet;
    ///
    /// let wallet = Wallet::new_random(
    ///     key_wallet::Network::Testnet,
    ///     key_wallet::wallet::initialization::WalletAccountCreationOptions::Default,
    /// ).unwrap();
    ///
    /// let backup_data = wallet.backup().unwrap();
    /// // Store backup_data securely...
    /// ```
    #[cfg(feature = "bincode")]
    pub fn backup(&self) -> Result<Vec<u8>, Error> {
        file::encode(self)
    }

    /// Restore a wallet from a backup
    ///
    /// This also reads the backups of older versions, and the `bincode` encoding of a wallet, from
    /// builds with any features. If this build lacks the feature `bls` or `eddsa`, it can't use the
    /// account that needs it, but the wallet and its clones keep it for the next
    /// [`Wallet::backup`]. Their `serde` and `bincode` encodings leave it out, and so does a new
    /// wallet made from [`Wallet::accounts`].
    ///
    /// The older backups don't say how long they are. One that was cut can read as a wallet without
    /// its last accounts, so compare its length where that is known.
    ///
    /// # Arguments
    /// * `backup_data` - The serialized wallet data
    ///
    /// # Returns
    /// The restored `Wallet`
    ///
    /// # Examples
    /// ```no_run
    /// use key_wallet::wallet::Wallet;
    ///
    /// let backup_data: Vec<u8> = vec![]; // Load from storage
    /// let restored_wallet = Wallet::restore(&backup_data).unwrap();
    /// ```
    #[cfg(feature = "bincode")]
    pub fn restore(backup_data: &[u8]) -> Result<Self, Error> {
        file::decode(backup_data)
    }
}

#[cfg(all(test, feature = "bincode"))]
mod tests {
    use super::*;
    use crate::mnemonic::Mnemonic;
    use crate::wallet::initialization::WalletAccountCreationOptions;
    use crate::Network;

    #[test]
    fn test_backup_restore() {
        // Create a wallet
        let mnemonic = Mnemonic::from_phrase("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();

        let original = Wallet::from_mnemonic(
            mnemonic,
            Network::Testnet,
            WalletAccountCreationOptions::Default,
        )
        .unwrap();

        // Create backup
        let backup_data = original.backup().unwrap();
        assert!(!backup_data.is_empty());

        // Restore from backup
        let restored = Wallet::restore(&backup_data).unwrap();

        // Verify the restored wallet matches the original
        assert_eq!(original.wallet_id, restored.wallet_id);
        assert_eq!(original.accounts.count(), restored.accounts.count());
    }

    #[test]
    fn test_restore_invalid_data() {
        let invalid_data = vec![0xFF, 0xFF, 0xFF, 0xFF];
        let result = Wallet::restore(&invalid_data);
        assert!(result.is_err());
    }
}
