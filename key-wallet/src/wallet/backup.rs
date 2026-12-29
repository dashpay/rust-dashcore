//! Wallet backup and restore functionality
//!
//! A backup is the wallet file (`wallet/file.rs`), the same whatever features the build has.

use crate::wallet::Wallet;
#[cfg(feature = "bincode")]
use crate::Error;

impl Wallet {
    /// Create a backup of this wallet
    ///
    /// The bytes are those of [`Wallet::to_bytes`]. Unless the wallet is encrypted, they hold its
    /// secrets (mnemonic, seed, keys) in clear: store them only somewhere as protected as the keys
    /// themselves.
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
        self.to_bytes()
    }

    /// Restore a wallet from a backup
    ///
    /// Reads what [`Wallet::from_bytes`] does: also the backups of older versions, which were
    /// `bincode`-encoded [`Wallet`]s, of builds with any features. [`Wallet::wrong_keys`] finds a
    /// damaged key.
    ///
    /// Those older backups do not say how long they are. One that was cut can read as a wallet
    /// without its last accounts, so compare its length where that is known.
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
        Self::from_bytes(backup_data)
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
