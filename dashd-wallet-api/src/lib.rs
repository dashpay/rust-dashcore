//! The node wallet's interface (WL2 design, Part I): what the RPC handlers, the node and the
//! wallet's other clients see of it. `dashd-wallet` implements it.
//!
//! - [`loader`]: wallets by name: create, load, unload, restore, import.
//! - [`wallet`]: one wallet's handle, and [`with_ops`], the scope of Core's `LOCK(cs_wallet)`.
//! - [`ops`]: what can be done under that lock.
//! - [`keys`]: lock state, secret keys and descriptors.
//! - [`chain`]: what the wallet asks of the node (Core's `interfaces::Chain`).
//! - [`events`]: what the wallet tells its listeners.
//! - [`import`]: a whole wallet as data, for the importers.
//! - `fake`, with the feature of that name: a chain and wallets in memory, for unit tests.
//!
//! Core lines are at v24.0.7, under `src/`.

#![forbid(unsafe_code)]

pub mod chain;
pub mod error;
pub mod events;
#[cfg(feature = "fake")]
pub mod fake;
pub mod import;
pub mod keys;
pub mod loader;
mod no_chain;
pub mod ops;
pub mod wallet;

pub use chain::{
    Ancestry, BlockInfo, BlockKey, BlockMeta, ChainCoin, ChainError, ChainNotifications,
    FeeEstimate, FeeReason, Handler, MEMPOOL_EXPIRY, MempoolRemovalReason, WalletChain,
};
pub use error::WalletError;
pub use events::{ChangeType, LoaderListener, Subscription, TxNotice, WalletListener};
pub use import::{
    HdCounter, ImportReport, KeyImport, PhraseImport, PoolImport, RootImport, SeedImport,
    StoredTxState, TxImport, WalletImport, WatchImport,
};
pub use keys::{
    Birth, DescriptorImport, DescriptorInfo, DumpEntry, HdAccount, HdInfo, HdSecrets,
    ImportOutcome, KeyOps, KeyOrigin, KeyUse, LockState, Mnemonic, PubKeyInfo, SecretBytes,
    SigningData, SolvingData, WalletKey,
};
pub use loader::{Converted, CreateOptions, Loaded, Migrated, WalletLoader};
pub use no_chain::NoChain;
pub use ops::{
    AddressBookEntry, AddressInfo, AddressOps, AddressPurpose, AutoBackup, Balances, Coin,
    CoinControl, CoinFilter, CoinJoinOps, CoinOps, CoinType, Created, ExtStore, ExtTable,
    FeeEstimateMode, FeeLimits, InfoOps, IsMine, LedgerOps, OutputEntry, Pool, Recipient, Reserved,
    SpendOps, TxAmounts, TxState, WalletInfo, WalletOps, WalletTx, flags,
};
pub use wallet::{
    MonitorSet, RescanRequest, RescanReservation, RescanResult, ScanProgress, ScanStatus, Wallet,
    WalletKind, with_ops,
};

/// Core's `CAmount`, in duffs.
pub use dash_consensus::Amount;

/// Core's `CKeyID`: Hash160 of a serialized public key.
pub type KeyId = [u8; 20];

/// Core's `CScriptID`: Hash160 of a script.
pub type ScriptId = [u8; 20];

/// A scriptPubKey or redeem script, raw bytes.
pub type Script = Vec<u8>;
