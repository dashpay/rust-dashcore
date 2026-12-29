use dash_consensus::primitives::BlockHash;
use dashd_wallet_api::{
    AddressOps as _, Amount, BlockKey, CoinOps as _, InfoOps, KeyOps as _, LockState, Pool,
    Wallet as _, WalletChain, WalletError, WalletInfo, WalletKind, flags,
};

use crate::Result;
use crate::ops::Ops;
use crate::ops::address::count;
use crate::stored::{FEATURE_LATEST, FEATURE_WALLETCRYPT};

/// The flags that change after the wallet's creation. `BLANK_WALLET` only goes away.
// Core: wallet/wallet.h:156 MUTABLE_WALLET_FLAGS, and what its wallets set themselves
const SETTABLE: u64 = flags::AVOID_REUSE
    | flags::KEY_ORIGIN_METADATA
    | flags::LAST_HARDENED_XPUB_CACHED
    | flags::BLANK_WALLET;

/// The versions a wallet can have, but for those that an old one brings along.
// Core: wallet/walletutil.h:15
const FEATURES: [i32; 4] = [FEATURE_LATEST, 60_000, FEATURE_WALLETCRYPT, 10_500];

impl InfoOps for Ops<'_> {
    fn display_name(&self) -> String {
        self.state.tag()
    }

    fn info(&self) -> WalletInfo {
        let has = |flag: u64| self.flags() & flag != 0;
        let legacy = self.state.legacy();
        let key_pool_size = match legacy {
            Some(legacy) => count(legacy.pool_sizes()[0]),
            None => {
                let external = self.state.registry().pool(Pool::External);
                external.map_or(0, |source| source.descriptor.key_pool_size())
            }
        };
        WalletInfo {
            name: self.wallet.name().to_owned(),
            version: self.state.version,
            format: "sqlite",
            balances: self.balances(0, true, false),
            tx_count: self.state.ledger().len(),
            time_first_key: legacy.map(|legacy| legacy.birth_time().unwrap_or(0)),
            key_pool_oldest: legacy.map(|legacy| legacy.oldest_pool_time(self.state.now())),
            key_pool_size,
            key_pool_size_internal: self.key_pool_size() - key_pool_size,
            keys_left: self.state.keys_left(),
            unlocked_until: (self.lock_state() != LockState::Unencrypted)
                .then_some(self.state.relock_time),
            pay_tx_fee: self.state.settings().pay_tx_fee,
            hd: self.hd_info(),
            private_keys_enabled: !has(flags::DISABLE_PRIVATE_KEYS),
            avoid_reuse: has(flags::AVOID_REUSE),
            scanning: self.wallet.scanning(),
            descriptors: self.wallet.kind() == WalletKind::Descriptor,
            external_signer: has(flags::EXTERNAL_SIGNER),
            last_processed_block: self.state.last_block(),
        }
    }

    fn flags(&self) -> u64 {
        self.state.flags()
    }

    fn set_flag(&mut self, flag: u64, on: bool) -> Result<()> {
        if flag & !SETTABLE != 0 || (on && flag & flags::BLANK_WALLET != 0) {
            return Err(WalletError::Misc(format!("the wallet flag {flag:#x} does not change")));
        }
        self.state.write(|state| {
            let flags = state.flags();
            state.set_flags(if on {
                flags | flag
            } else {
                flags & !flag
            })
        })
    }

    fn last_block(&self) -> Option<BlockKey> {
        self.state.last_block()
    }

    fn best_block_locator(&self) -> Vec<BlockHash> {
        self.state.locator().to_vec()
    }

    fn birth_time(&self) -> Option<i64> {
        let owed = self.state.scan_owed().filter(|_| self.is_light());
        owed.into_iter().chain(self.state.first_key_time()).min()
    }

    fn scan_owed(&self) -> Option<i64> {
        self.state.scan_owed()
    }

    fn version(&self) -> i32 {
        self.state.version
    }

    // Core: wallet/wallet.cpp:3697
    fn upgrade(&mut self, version: i32) -> Result<()> {
        if version != 0 && version < self.state.version {
            return Err(WalletError::Wallet(format!(
                "Cannot downgrade wallet from version {} to version {version}. Wallet version \
                 unchanged.",
                self.state.version
            )));
        }
        let to = match version {
            0 => FEATURE_LATEST,
            // Core: wallet/walletutil.cpp:38
            version => FEATURES.into_iter().find(|feature| version >= *feature).unwrap_or(0),
        };
        if to <= self.state.version {
            return Ok(());
        }
        self.state.write(|state| state.set_version(to))
    }

    fn set_pay_tx_fee(&mut self, rate_per_kb: Amount) -> Result<()> {
        self.state.set_pay_tx_fee(rate_per_kb);
        Ok(())
    }

    fn chain(&self) -> &dyn WalletChain {
        &*self.wallet.chain
    }
}
