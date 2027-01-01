/// Re-export key-wallet so consumers can access wallet primitives through this crate.
pub use key_wallet;

/// High-level wallet management for Dash
///
/// This module provides high-level wallet functionality that builds on top of
/// the low-level primitives in `key-wallet`
///
/// ## Features
///
/// - Multiple wallet management
/// - BIP 157/158 compact block filter support
/// - Address generation and gap limit handling
/// - Blockchain synchronization
mod accessors;
mod error;
mod events;
mod matching;
mod process_block;
mod wallet_interface;

pub use error::WalletError;
pub use events::{DerivedAddress, WalletEvent};
pub use matching::{
    check_compact_filters_for_elements, check_compact_filters_shard, FilterMatchKey,
};
pub use wallet_interface::{BlockProcessingResult, MempoolTransactionResult, WalletInterface};

use dashcore::blockdata::transaction::{OutPoint, Transaction};
use dashcore::prelude::CoreBlockHeight;
use dashcore::Txid;
use key_wallet::account::{AccountCollection, StandardAccountType};
use key_wallet::bip32::ChildNumber;
use key_wallet::managed_account::transaction_record::TransactionRecord;
use key_wallet::transaction_checking::{DerivedAddressInfo, TransactionContext};
use key_wallet::wallet::managed_wallet_info::coin_selection::SelectionStrategy;
use key_wallet::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::managed_wallet_info::AbandonOutcome;
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet::ChildIndex;
use key_wallet::{AccountType, Address, ExtendedPrivKey, Mnemonic, Network, Wallet};
use key_wallet::{ExtendedPubKey, WalletCoreBalance};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use dashcore::address::NetworkUnchecked;
use key_wallet::wallet::managed_wallet_info::fee::FeeRate;
use tokio::sync::{broadcast, mpsc};

/// Default capacity for the wallet event bus.
const DEFAULT_WALLET_EVENT_CAPACITY: usize = 1000;

/// The depth of `m/44'/coin'/account'`.
const ACCOUNT_DEPTH: u8 = 3;

/// Unique identifier for a wallet (32-byte hash)
pub type WalletId = [u8; 32];

/// Unique identifier for an account within a wallet
pub type AccountId = u32;

/// The actual account type that was used for address generation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountTypeUsed {
    /// BIP44 account was used
    BIP44,
    /// BIP32 account was used
    BIP32,
}

/// Result of address generation
#[derive(Debug, Clone)]
pub struct AddressGenerationResult {
    /// The generated address, if successful
    pub address: Option<Address>,
    /// The account type that was used (if an address was generated)
    pub account_type_used: Option<AccountTypeUsed>,
}

/// Result of checking a transaction against all wallets
#[derive(Debug, Clone, Default)]
pub struct CheckTransactionsResult {
    /// Wallets that found the transaction relevant
    pub affected_wallets: Vec<WalletId>,
    /// Set to false if the transaction was already stored and is being re-processed (e.g., during rescan)
    pub is_new_transaction: bool,
    /// Addresses derived during gap-limit maintenance, attributed to the
    /// wallet that produced them. Each entry carries the originating
    /// account type, pool type, and full
    /// [`AddressInfo`](key_wallet::managed_account::address_pool::AddressInfo)
    /// so downstream emitters can attribute the derivation precisely without
    /// re-deriving.
    pub new_addresses: BTreeMap<WalletId, Vec<DerivedAddressInfo>>,
    /// Total value received across all wallets
    pub total_received: u64,
    /// Total value sent across all wallets
    pub total_sent: u64,
    /// Addresses involved across all wallets
    pub involved_addresses: Vec<Address>,
    /// Records newly recorded by this check, grouped by wallet.
    pub per_wallet_new_records: BTreeMap<WalletId, Vec<TransactionRecord>>,
    /// Records whose state was updated by this check (confirmation or
    /// InstantSend lock on a previously stored record), grouped by wallet.
    pub per_wallet_updated_records: BTreeMap<WalletId, Vec<TransactionRecord>>,
    /// Transactions this check *removed*, grouped by wallet: recorded spends
    /// the arriving transaction provably beat to one of its inputs. See
    /// [`crate::events::WalletEvent::TransactionsSwept`]
    /// — a consumer mirroring wallet state must delete these rows, since no
    /// other signal on the bus reports a removal.
    pub per_wallet_swept: BTreeMap<WalletId, Vec<Txid>>,
    /// Outpoints released as a side effect of `per_wallet_swept`, grouped by
    /// wallet: inputs the removed transactions claimed to spend that no
    /// surviving record spends too. Parallels `per_wallet_swept` rather than
    /// folding into it because the two have different owners downstream —
    /// see [`crate::events::WalletEvent::TransactionsSwept`] for why a
    /// consumer needs this set named explicitly instead of re-deriving it.
    pub per_wallet_released_outpoints: BTreeMap<WalletId, Vec<OutPoint>>,
    /// Outpoints this check added to each wallet's lock set, grouped by
    /// wallet: the collateral of a ProRegTx (see
    /// [`ManagedWalletInfo::locked_outpoints`]). Gathered whether or not the
    /// transaction is relevant to the wallet: a ProRegTx in a block locks a
    /// coin the wallet holds even when nothing else ties it to the wallet.
    /// Block and mempool processing forward them on
    /// [`crate::events::WalletEvent::BlockProcessed`] and
    /// [`crate::events::WalletEvent::TransactionDetected`].
    pub per_wallet_locked_outpoints: BTreeMap<WalletId, Vec<OutPoint>>,
}

/// High-level wallet manager that manages multiple wallets
///
/// Each wallet can contain multiple accounts following BIP44 standard.
/// This is the main entry point for wallet operations.
#[derive(Debug)]
pub struct WalletManager<T: WalletInfoInterface + Send + Sync + 'static = ManagedWalletInfo> {
    /// Network the managed wallets are used for
    network: Network,
    /// Immutable wallets indexed by wallet ID
    wallets: BTreeMap<WalletId, Wallet>,
    /// Mutable wallet info indexed by wallet ID
    wallet_infos: BTreeMap<WalletId, T>,
    /// Per removed wallet, the generation the same wallet starts at when it is added again. It is
    /// above every one a scan of the removed wallet can have noted.
    past_generations: BTreeMap<WalletId, u64>,
    /// Event sender for wallet events.
    ///
    /// This is a *bounded, lossy* fan-out (capacity
    /// [`DEFAULT_WALLET_EVENT_CAPACITY`]): under a heavy SPV catch-up a
    /// subscriber that drains slower than blocks are processed overflows the
    /// ring and receives `RecvError::Lagged`, silently dropping every
    /// record/UTXO/watermark event in between. That is acceptable for the
    /// *incidental* subscribers reached via [`subscribe_events`] (dash-spv's
    /// `EventHandler` fan-out, unit tests) but NOT for the durable-persistence
    /// consumer — see `persistence_sender`.
    ///
    /// [`subscribe_events`]: WalletManager::subscribe_events
    event_sender: broadcast::Sender<WalletEvent>,
    /// Lossless, unbounded persistence event channel (dashpay/platform#4069).
    ///
    /// Carries the *same* event stream, in the *same* order, to the single
    /// durable-persistence consumer with **no drops**. The platform consumer
    /// projects each event into a persisted changeset; a dropped
    /// record/watermark event there lets the durable sync watermark advance
    /// past rows that never reached disk, which its `#4069` guard then latches
    /// into a permanent freeze. An unbounded `mpsc` can never `Lagged`, so that
    /// guard never fires.
    ///
    /// It is deliberately unbounded rather than a bounded back-pressuring
    /// channel: several emit sites run *inside this manager's `RwLock` write
    /// guard* (SPV block processing holds `wallet.write().await` across
    /// `process_block_for_wallets`), while the consumer needs a `read()` lock
    /// on the same manager to project each event. A bounded
    /// `send().await`/`blocking_send` that parked under the write guard would
    /// therefore deadlock the very consumer that must drain it. A non-blocking
    /// unbounded enqueue keeps the emit paths lock-safe. See [`emit_event`].
    ///
    /// Persistence delivery is **opt-in**: this is `None` until a durable
    /// consumer installs itself by calling [`take_persistence_receiver`], which
    /// creates the channel and returns the receive half. Until then
    /// [`emit_event`] enqueues nothing, so a `WalletManager` used without a
    /// persistence consumer (e.g. a pure wallet-management embedding that never
    /// drives block processing, or one that simply never installs a consumer)
    /// cannot accumulate an unbounded backlog of undrained events. The
    /// documented contract is that the consumer takes the receiver *before* the
    /// manager is shared with any producer, so no pre-consumer events are lost.
    ///
    /// [`take_persistence_receiver`]: WalletManager::take_persistence_receiver
    /// [`emit_event`]: WalletManager::emit_event
    persistence_sender: Option<mpsc::UnboundedSender<WalletEvent>>,
    /// Latches `true` the first time a persistence send fails because the
    /// installed consumer dropped its receiver while the manager is still
    /// running, so that anomaly is surfaced (logged) exactly once instead of on
    /// every subsequent emit.
    persistence_consumer_lost: std::sync::atomic::AtomicBool,
    /// Latches `true` on the first [`emit_event`] call. Read by
    /// [`take_persistence_receiver`] to warn when a persistence consumer
    /// installs itself only AFTER events have already been emitted — those
    /// events reached only the lossy broadcast and are permanently absent from
    /// the persistence stream, with no `Lagged`-style marker to reveal the gap.
    ///
    /// [`emit_event`]: WalletManager::emit_event
    /// [`take_persistence_receiver`]: WalletManager::take_persistence_receiver
    events_emitted: std::sync::atomic::AtomicBool,
}

impl<T: WalletInfoInterface + Send + Sync + 'static> WalletManager<T> {
    /// Create a new wallet manager
    pub fn new(network: Network) -> Self {
        Self {
            network,
            wallets: BTreeMap::new(),
            wallet_infos: BTreeMap::new(),
            past_generations: BTreeMap::new(),
            event_sender: broadcast::Sender::new(DEFAULT_WALLET_EVENT_CAPACITY),
            // Persistence delivery is opt-in; the channel is created lazily when
            // a consumer calls `take_persistence_receiver`. See that field's docs.
            persistence_sender: None,
            persistence_consumer_lost: std::sync::atomic::AtomicBool::new(false),
            events_emitted: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Emit a wallet event to BOTH the incidental broadcast fan-out and the
    /// lossless persistence channel (dashpay/platform#4069).
    ///
    /// This is the single emit choke point, so both channels observe events in
    /// the same order (the manager is the only producer). The persistence send
    /// is a non-blocking, non-dropping `mpsc` enqueue: it is safe to call from
    /// the synchronous emit paths that run while this manager's `RwLock` write
    /// guard is held, whereas a bounded blocking send there would deadlock the
    /// persistence consumer (which needs a `read()` lock to drain). See the
    /// `persistence_sender` field docs for the full rationale.
    fn emit_event(&self, event: WalletEvent) {
        self.events_emitted.store(true, std::sync::atomic::Ordering::Relaxed);
        // Lossless path: the persistence consumer must never miss a row-bearing
        // or watermark event, or its durable sync height freezes. Only enqueue
        // once a consumer has installed itself (opt-in), so a manager with no
        // persistence consumer never accumulates an undrained backlog.
        if let Some(sender) = &self.persistence_sender {
            // `send` fails only after the consumer dropped its receiver. Under
            // the documented contract that happens at manager shutdown, when
            // there is nothing left to persist to. If it happens *while the
            // manager is still running* (a consumer task that exited early),
            // durable persistence has silently stopped: surface it loudly, once.
            // We do not halt in-memory state advancement — the manager does not
            // own durable state, and on restart the wallet re-scans from the
            // last persisted height, so a lost consumer causes no durable
            // corruption (dashpay/platform#4069).
            if sender.send(event.clone()).is_err()
                && !self.persistence_consumer_lost.swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                tracing::error!(
                    "wallet-manager persistence consumer dropped its receiver while the manager is \
                     still running; durable persistence has stopped. In-memory state keeps \
                     advancing and is recovered by a re-scan from the last persisted height on \
                     restart, so there is no durable corruption (dashpay/platform#4069)."
                );
            }
        }
        // Lossy-tolerant fan-out for incidental subscribers (dash-spv
        // `EventHandler` dispatch, tests). A `Lagged` drop here never affects
        // the durable watermark.
        let _ = self.event_sender.send(event);
    }

    /// Create a new wallet from mnemonic and add it to the manager.
    /// The mnemonic may be in any supported BIP-39 language (detected
    /// automatically). Returns the computed wallet ID.
    pub fn create_wallet_from_mnemonic(
        &mut self,
        mnemonic: &str,
        birth_height: CoreBlockHeight,
        account_creation_options: key_wallet::wallet::initialization::WalletAccountCreationOptions,
    ) -> Result<WalletId, WalletError> {
        let mnemonic_obj = Mnemonic::from_phrase(mnemonic)
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;

        let wallet = Wallet::from_mnemonic(mnemonic_obj, self.network, account_creation_options)
            .map_err(|e| WalletError::WalletCreation(e.to_string()))?;

        // Compute wallet ID from the wallet's root public key
        let wallet_id = wallet.compute_wallet_id();

        // Check if wallet already exists
        if self.wallets.contains_key(&wallet_id) {
            return Err(WalletError::WalletExists(wallet_id));
        }

        // Create managed wallet info from the wallet to properly initialize accounts
        // This ensures the ManagedAccountCollection is synchronized with the Wallet's accounts
        let managed_info = T::from_wallet(&wallet, birth_height);

        // The wallet already has accounts created according to the provided options
        let wallet_mut = wallet.clone();

        // Add the account to managed info and generate initial addresses
        // Note: Address generation would need to be done through proper derivation from the account's xpub
        // For now, we'll just store the wallet with the account ready

        self.wallets.insert(wallet_id, wallet_mut);
        self.wallet_infos.insert(wallet_id, managed_info);
        Ok(wallet_id)
    }

    /// Create a wallet from mnemonic and return it as serialized bytes
    ///
    /// This function creates a wallet from a mnemonic phrase and returns it as bincode-serialized bytes.
    /// It supports downgrading to a public-key-only wallet for security purposes.
    ///
    /// # Arguments
    /// * `mnemonic` - The mnemonic phrase, in any supported BIP-39 language
    /// * `birth_height` - Birth height for wallet scanning (0 to sync from genesis)
    /// * `account_creation_options` - Which accounts to create initially
    /// * `downgrade_to_pubkey_wallet` - If true, creates a wallet without private keys
    /// * `allow_external_signing` - If true and downgraded, creates an externally signable wallet (e.g., for hardware wallets)
    ///
    /// # Returns
    /// A tuple containing:
    /// * The serialized wallet bytes
    /// * The wallet ID
    ///
    /// # Security Note
    /// When `downgrade_to_pubkey_wallet` is true, the returned wallet contains NO private key material,
    /// making it safe to use on potentially compromised systems or for creating watch-only wallets.
    #[cfg(feature = "bincode")]
    pub fn create_wallet_from_mnemonic_return_serialized_bytes(
        &mut self,
        mnemonic: &str,
        birth_height: CoreBlockHeight,
        account_creation_options: key_wallet::wallet::initialization::WalletAccountCreationOptions,
        downgrade_to_pubkey_wallet: bool,
        allow_external_signing: bool,
    ) -> Result<(Vec<u8>, WalletId), WalletError> {
        use zeroize::Zeroize;

        let mnemonic_obj = Mnemonic::from_phrase(mnemonic)
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;

        let mut wallet =
            Wallet::from_mnemonic(mnemonic_obj, self.network, account_creation_options)
                .map_err(|e| WalletError::WalletCreation(e.to_string()))?;

        // Downgrade to pubkey-only wallet if requested
        let final_wallet = if downgrade_to_pubkey_wallet {
            // Carry over the wallet id and accounts (watch-only variants do not
            // need the root xpub — per-account xpubs in `accounts` plus derivation
            // paths are enough for address generation and signing routing).
            let wallet_id = wallet.wallet_id;
            let accounts = wallet.accounts.clone();
            let network = wallet.network;

            // Zeroize the wallet containing private keys before dropping
            wallet.zeroize();
            drop(wallet);

            if allow_external_signing {
                Wallet::new_external_signable(network, wallet_id, accounts)
            } else {
                Wallet::new_watch_only(network, wallet_id, accounts)
            }
        } else {
            wallet
        };

        // Compute wallet ID
        let wallet_id = final_wallet.compute_wallet_id();

        // Check if wallet already exists
        if self.wallets.contains_key(&wallet_id) {
            return Err(WalletError::WalletExists(wallet_id));
        }

        // Serialize the wallet to bytes
        let serialized_bytes = bincode::encode_to_vec(&final_wallet, bincode::config::standard())
            .map_err(|e| {
            WalletError::InvalidParameter(format!("Failed to serialize wallet: {}", e))
        })?;

        // Add the wallet to the manager
        let managed_info = T::from_wallet(&final_wallet, birth_height);

        self.wallets.insert(wallet_id, final_wallet);
        self.wallet_infos.insert(wallet_id, managed_info);

        Ok((serialized_bytes, wallet_id))
    }

    /// Create a new wallet with a random mnemonic and add it to the manager
    /// Returns the generated wallet ID
    pub fn create_wallet_with_random_mnemonic(
        &mut self,
        account_creation_options: key_wallet::wallet::initialization::WalletAccountCreationOptions,
    ) -> Result<WalletId, WalletError> {
        // Generate a random mnemonic (24 words for maximum security)
        let mnemonic =
            Mnemonic::generate(24, key_wallet::mnemonic::Language::English).map_err(|e| {
                WalletError::WalletCreation(format!("Failed to generate mnemonic: {}", e))
            })?;

        let wallet = Wallet::from_mnemonic(mnemonic, self.network, account_creation_options)
            .map_err(|e| WalletError::WalletCreation(e.to_string()))?;

        // Compute wallet ID from the wallet's root public key
        let wallet_id = wallet.compute_wallet_id();

        // Check if wallet already exists
        if self.wallets.contains_key(&wallet_id) {
            return Err(WalletError::WalletExists(wallet_id));
        }

        // Create managed wallet info
        let managed_info = T::from_wallet(&wallet, self.last_processed_height());

        self.wallets.insert(wallet_id, wallet);
        self.wallet_infos.insert(wallet_id, managed_info);
        Ok(wallet_id)
    }

    /// Import a wallet from an extended private key and add it to the manager
    ///
    /// # Arguments
    /// * `xprv` - The extended private key string (base58check encoded)
    /// * `birth_height` - Birth height for wallet scanning (0 to sync from genesis)
    /// * `account_creation_options` - Specifies which accounts to create during initialization
    ///
    /// # Returns
    /// * `Ok(WalletId)` - The computed wallet ID
    /// * `Err(WalletError)` - If the wallet already exists or creation fails
    pub fn import_wallet_from_extended_priv_key(
        &mut self,
        xprv: &str,
        birth_height: CoreBlockHeight,
        account_creation_options: key_wallet::wallet::initialization::WalletAccountCreationOptions,
    ) -> Result<WalletId, WalletError> {
        // Parse the extended private key
        let extended_priv_key = ExtendedPrivKey::from_str(xprv)
            .map_err(|e| WalletError::InvalidParameter(format!("Invalid xprv: {}", e)))?;

        // Create wallet from extended private key
        let wallet = Wallet::from_extended_key(extended_priv_key, account_creation_options)
            .map_err(|e| WalletError::WalletCreation(e.to_string()))?;

        // Compute wallet ID from the wallet's root public key
        let wallet_id = wallet.compute_wallet_id();

        // Check if wallet already exists
        if self.wallets.contains_key(&wallet_id) {
            return Err(WalletError::WalletExists(wallet_id));
        }

        // Create managed wallet info
        let managed_info = T::from_wallet(&wallet, birth_height);

        self.wallets.insert(wallet_id, wallet);
        self.wallet_infos.insert(wallet_id, managed_info);
        Ok(wallet_id)
    }

    /// Import a wallet from an extended public key and add it to the manager
    ///
    /// The wallet can't sign by itself, and it has no accounts, because an extended public key
    /// can't derive them. Add each with its own key with [`create_account`](Self::create_account),
    /// or import the key of an account with
    /// [`import_wallet_from_account_xpub`](Self::import_wallet_from_account_xpub).
    ///
    /// # Arguments
    /// * `xpub` - The extended public key string (base58check encoded)
    /// * `birth_height` - Birth height for wallet scanning (0 to sync from genesis)
    /// * `can_sign_externally` - If true, creates an externally signable wallet (e.g., for hardware wallets).
    ///   If false, creates a pure watch-only wallet.
    ///
    /// # Returns
    /// * `Ok(WalletId)` - The computed wallet ID
    /// * `Err(WalletError)` - If the wallet already exists or creation fails
    pub fn import_wallet_from_xpub(
        &mut self,
        xpub: &str,
        birth_height: CoreBlockHeight,
        can_sign_externally: bool,
    ) -> Result<WalletId, WalletError> {
        // Parse the extended public key
        let extended_pub_key = ExtendedPubKey::from_str(xpub)
            .map_err(|e| WalletError::InvalidParameter(format!("Invalid xpub: {}", e)))?;

        // Create an empty account collection for the watch-only wallet
        let accounts = AccountCollection::default();

        // Create watch-only or externally signable wallet from extended public key
        let wallet = Wallet::from_xpub(extended_pub_key, accounts, can_sign_externally)
            .map_err(|e| WalletError::WalletCreation(e.to_string()))?;

        // Compute wallet ID from the wallet's root public key
        let wallet_id = wallet.compute_wallet_id();

        // Check if wallet already exists
        if self.wallets.contains_key(&wallet_id) {
            return Err(WalletError::WalletExists(wallet_id));
        }

        // Create managed wallet info
        let managed_info = T::from_wallet(&wallet, birth_height);

        self.wallets.insert(wallet_id, wallet);
        self.wallet_infos.insert(wallet_id, managed_info);
        Ok(wallet_id)
    }

    /// Import the extended public key of a BIP44 account (`m/44'/coin'/account'`) as a wallet with
    /// that account
    ///
    /// The wallet can't sign by itself. It gets the account number that the key names. The key
    /// doesn't name its purpose, so one from another path at this depth is taken for a BIP44
    /// account. A `tpub` key fits every network but mainnet.
    ///
    /// A wallet from the seed of this account has another ID. A manager that holds both counts the
    /// account's coins twice.
    ///
    /// # Arguments
    /// * `xpub` - The extended public key string (base58check encoded)
    /// * `birth_height` - Birth height for wallet scanning (0 to sync from genesis)
    /// * `can_sign_externally` - Whether another device holds the keys and signs
    ///
    /// # Returns
    /// * `Ok(WalletId)` - The wallet ID, which depends only on the key and the network
    /// * `Err(WalletError)` - If the key is not one of an account on this network, or the wallet
    ///   already exists
    pub fn import_wallet_from_account_xpub(
        &mut self,
        xpub: &str,
        birth_height: CoreBlockHeight,
        can_sign_externally: bool,
    ) -> Result<WalletId, WalletError> {
        let mut key = ExtendedPubKey::from_str(xpub)
            .map_err(|e| WalletError::InvalidParameter(format!("Invalid xpub: {e}")))?;
        if (key.network == Network::Mainnet) != (self.network == Network::Mainnet) {
            return Err(WalletError::InvalidParameter(format!(
                "The xpub is not for {}",
                self.network
            )));
        }
        key.network = self.network;
        let index = match key.child_number {
            ChildNumber::Hardened(index) if key.depth == ACCOUNT_DEPTH => index,
            _ => {
                return Err(WalletError::InvalidParameter(
                    "The xpub is not that of a BIP44 account".to_string(),
                ))
            }
        };
        let account_type = AccountType::Standard {
            index,
            standard_account_type: StandardAccountType::BIP44Account,
        };
        let mut wallet = Wallet::from_xpub(key, AccountCollection::new(), can_sign_externally)
            .map_err(|e| WalletError::WalletCreation(e.to_string()))?;
        wallet
            .add_account(account_type, Some(key))
            .map_err(|e| WalletError::AccountCreation(e.to_string()))?;
        let wallet_id = wallet.wallet_id;
        if self.wallets.contains_key(&wallet_id) {
            return Err(WalletError::WalletExists(wallet_id));
        }
        let managed_info = T::from_wallet(&wallet, birth_height);
        self.wallets.insert(wallet_id, wallet);
        self.wallet_infos.insert(wallet_id, managed_info);
        Ok(wallet_id)
    }

    /// Import a wallet from serialized bytes
    ///
    /// Deserializes a wallet from bincode-encoded bytes and adds it to the manager.
    /// This is useful for restoring wallets from backups or transferring wallets
    /// between systems.
    ///
    /// The serialized form contains only the immutable `Wallet`, not the mutable
    /// `ManagedWalletInfo`, so the caller must supply a `birth_height` to seed the
    /// new wallet's sync checkpoint. Pass 0 to rescan from genesis, or the chain
    /// tip if no historical scan is desired.
    ///
    /// # Arguments
    /// * `wallet_bytes` - The bincode-serialized wallet bytes
    /// * `birth_height` - Birth height for wallet scanning (0 to sync from genesis)
    ///
    /// # Returns
    /// * `Ok(WalletId)` - The computed wallet ID of the imported wallet
    /// * `Err(WalletError)` - If deserialization fails or the wallet already exists
    #[cfg(feature = "bincode")]
    pub fn import_wallet_from_bytes(
        &mut self,
        wallet_bytes: &[u8],
        birth_height: CoreBlockHeight,
    ) -> Result<WalletId, WalletError> {
        // Deserialize the wallet from bincode
        let wallet: Wallet = bincode::decode_from_slice(wallet_bytes, bincode::config::standard())
            .map_err(|e| {
                WalletError::InvalidParameter(format!("Failed to deserialize wallet: {}", e))
            })?
            .0;

        // Compute wallet ID from the wallet's root public key
        let wallet_id = wallet.compute_wallet_id();

        // Check if wallet already exists
        if self.wallets.contains_key(&wallet_id) {
            return Err(WalletError::WalletExists(wallet_id));
        }

        // Create managed wallet info from the imported wallet
        let managed_info = T::from_wallet(&wallet, birth_height);

        self.wallets.insert(wallet_id, wallet);
        self.wallet_infos.insert(wallet_id, managed_info);
        Ok(wallet_id)
    }

    /// Check a transaction against all wallets and update their states if relevant.
    ///
    /// Collects — but does not emit — the per-wallet records affected by the
    /// check. Callers are responsible for emitting the appropriate
    /// `WalletEvent` *after* refreshing wallet balances so events never
    /// carry a stale balance.
    pub async fn check_transaction_in_all_wallets(
        &mut self,
        tx: &Transaction,
        context: TransactionContext,
        update_state_if_found: bool,
        update_balance: bool,
    ) -> CheckTransactionsResult {
        let wallet_ids: BTreeSet<WalletId> = self.wallets.keys().cloned().collect();
        self.check_transaction_in_wallets(
            tx,
            context,
            &wallet_ids,
            update_state_if_found,
            update_balance,
        )
        .await
    }

    /// Check a transaction against the given subset of wallets and update their states if relevant.
    pub(crate) async fn check_transaction_in_wallets(
        &mut self,
        tx: &Transaction,
        context: TransactionContext,
        wallet_ids: &BTreeSet<WalletId>,
        update_state_if_found: bool,
        update_balance: bool,
    ) -> CheckTransactionsResult {
        let mut result = CheckTransactionsResult::default();

        for wallet_id in wallet_ids {
            // Get mutable references to both wallet and wallet_info
            // We need to use split borrowing to get around Rust's borrow checker
            let wallet_opt = self.wallets.get_mut(wallet_id);
            let wallet_info_opt = self.wallet_infos.get_mut(wallet_id);

            if let (Some(wallet), Some(wallet_info)) = (wallet_opt, wallet_info_opt) {
                let check_result = wallet_info
                    .check_core_transaction(
                        tx,
                        context.clone(),
                        wallet,
                        update_state_if_found,
                        update_balance,
                    )
                    .await;

                if check_result.is_relevant {
                    result.affected_wallets.push(*wallet_id);
                    if check_result.is_new_transaction {
                        result.is_new_transaction = true;
                    }

                    result.total_received =
                        result.total_received.saturating_add(check_result.total_received);
                    result.total_sent = result.total_sent.saturating_add(check_result.total_sent);
                    for account_match in &check_result.affected_accounts {
                        for addr_info in account_match.account_type_match.all_involved_addresses() {
                            result.involved_addresses.push(addr_info.address);
                        }
                    }

                    if !check_result.new_records.is_empty() {
                        result
                            .per_wallet_new_records
                            .entry(*wallet_id)
                            .or_default()
                            .extend(check_result.new_records);
                    }
                    if !check_result.updated_records.is_empty() {
                        result
                            .per_wallet_updated_records
                            .entry(*wallet_id)
                            .or_default()
                            .extend(check_result.updated_records);
                    }
                }

                // Gathered outside the relevance branch above: a sweep can
                // fire for a transaction this wallet finds irrelevant — the
                // shared input is gone from `utxos` and the winner may pay
                // only external addresses — and the removal still has to
                // reach the consumer.
                if !check_result.swept_transactions.is_empty() {
                    result
                        .per_wallet_swept
                        .entry(*wallet_id)
                        .or_default()
                        .extend(check_result.swept_transactions);
                    result
                        .per_wallet_released_outpoints
                        .entry(*wallet_id)
                        .or_default()
                        .extend(check_result.released_outpoints);
                }

                if !check_result.locked_outpoints.is_empty() {
                    result
                        .per_wallet_locked_outpoints
                        .entry(*wallet_id)
                        .or_default()
                        .extend(check_result.locked_outpoints);
                }

                if !check_result.new_addresses.is_empty() {
                    result
                        .new_addresses
                        .entry(*wallet_id)
                        .or_default()
                        .extend(check_result.new_addresses);
                }
            }
        }

        result
    }

    /// Adds an account to a wallet and registers it with the wallet's info.
    /// Registering a core account rewinds the sync checkpoint, so its history gets scanned.
    pub fn create_account(
        &mut self,
        wallet_id: &WalletId,
        account_type: AccountType,
        account_xpub: Option<ExtendedPubKey>,
    ) -> Result<(), WalletError> {
        let (wallet, info) = self
            .get_wallet_mut_and_info_mut(wallet_id)
            .ok_or(WalletError::WalletNotFound(*wallet_id))?;

        // `Wallet` cannot remove an account, so add it to a copy and keep the copy only
        // once the info has registered it.
        let mut updated = wallet.clone();
        updated
            .add_account(account_type, account_xpub)
            .map_err(|e| WalletError::AccountCreation(e.to_string()))?;
        info.add_managed_account(&updated, account_type)
            .map_err(|e| WalletError::AccountCreation(e.to_string()))?;
        *wallet = updated;
        Ok(())
    }
}

impl WalletManager<ManagedWalletInfo> {
    /// Abandon `root` in `wallet_id`, and every recorded transaction
    /// descending from it, then recompute the balance.
    ///
    /// The manager-level entry point for
    /// [`ManagedWalletInfo::abandon_transaction_with_spends`] — the only
    /// production path that clears a transaction the network never accepted.
    /// The conflict sweep cannot reach that case: it needs a competing final
    /// spend to prove the loser dead, and a transaction nobody ever saw has
    /// no competitor. Its outputs would otherwise be credited forever, and as
    /// trusted self-send change they are counted confirmed and are spendable.
    ///
    /// `external_spends` maps an outpoint to the transaction a caller's
    /// persistence mirror recorded as spending it, for descendants whose own
    /// records the load path never restored. Pass an empty map to walk only
    /// the recorded transactions.
    ///
    /// **This asserts the root is dead; it does not establish it.** There is
    /// no negative signal on the p2p network — Dash Core removed BIP61
    /// `reject` — so silence is not proof, and abandoning a transaction that
    /// is merely quiet re-exposes its inputs to coin selection. Settled roots
    /// are refused, but the judgement otherwise belongs to the caller that
    /// owns broadcast policy.
    ///
    /// Returns `None` when the wallet is unknown.
    pub fn abandon_transaction(
        &mut self,
        wallet_id: &WalletId,
        root: Txid,
        external_spends: &BTreeMap<OutPoint, Txid>,
    ) -> Option<AbandonOutcome> {
        let info = self.get_wallet_info_mut(wallet_id)?;
        let outcome = info.abandon_transaction_with_spends(root, external_spends);
        if !outcome.is_empty() {
            info.update_balance();
            tracing::info!(
                %root,
                abandoned = outcome.abandoned.len(),
                records_removed = outcome.records_removed,
                utxos_removed = outcome.utxos_removed,
                "Abandoned a dead transaction and everything built on it"
            );
        }
        Some(outcome)
    }

    /// Get receive address from a specific wallet and account
    pub fn next_receive_address(
        &mut self,
        wallet_id: &WalletId,
        account_index: ChildIndex,
        account_type_pref: AccountTypePreference,
        mark_as_used: bool,
    ) -> Option<Address> {
        // Get the wallet account to access the xpub
        let (wallet, managed_info) = self.get_wallet_and_info_mut(wallet_id)?;

        managed_info.next_receive_address(wallet, account_index, account_type_pref, mark_as_used)
    }

    /// Get change address from a specific wallet and account
    pub fn next_change_address(
        &mut self,
        wallet_id: &WalletId,
        account_index: ChildIndex,
        account_type_pref: AccountTypePreference,
        mark_as_used: bool,
    ) -> Option<Address> {
        // Get the wallet account to access the xpub
        let (wallet, managed_info) = self.get_wallet_and_info_mut(wallet_id)?;

        managed_info.next_change_address(wallet, account_index, account_type_pref, mark_as_used)
    }

    pub async fn build_and_sign_transaction(
        &mut self,
        wallet_id: &WalletId,
        sources: &[AccountTypePreference],
        source_index: ChildIndex,
        outputs: Vec<(Address<NetworkUnchecked>, u64)>,
        fee_rate: FeeRate,
        strategy: SelectionStrategy,
    ) -> Result<(Transaction, u64), WalletError> {
        // Get the managed account for UTXOs and signing data
        let (wallet, managed_wallet) = self
            .get_wallet_and_info_mut(wallet_id)
            .ok_or(WalletError::WalletNotFound(*wallet_id))?;

        managed_wallet
            .build_and_sign_transaction(wallet, sources, source_index, outputs, fee_rate, strategy)
            .await
            .map_err(|e| WalletError::TransactionBuild(e.to_string()))
    }
}

/// Helper function for getting current timestamp
fn current_timestamp() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[cfg(test)]
mod event_tests;
#[cfg(test)]
mod test_helpers;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;
