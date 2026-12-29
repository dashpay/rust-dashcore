use std::sync::Arc;

use dashd_wallet_api::{Amount, WalletChain};

use crate::spend::Settings;

/// What a wallet takes from the options as it is loaded or created.
// Core: wallet/wallet.cpp:3425-3558
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub settings: Settings,
    /// `-walletbroadcast`.
    pub broadcast: bool,
    /// `-dustprotectionthreshold`.
    pub dust_protection_threshold: Amount,
    /// What Core warns of at each load.
    pub warnings: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            settings: Settings::default(),
            broadcast: true,
            dust_protection_threshold: 0,
            warnings: Vec::new(),
        }
    }
}

/// Reads the options for a wallet that is being loaded. An error, with Core's text, fails the load.
pub type ReadOptions = Arc<dyn Fn(&dyn WalletChain) -> Result<Options, String> + Send + Sync>;
