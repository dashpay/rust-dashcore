//! Managed account FFI bindings
//!
//! This module provides FFI-compatible managed account functionality that wraps
//! ManagedAccount instances from the key-wallet crate. FFIManagedCoreAccount is a
//! simple wrapper around `Arc<ManagedAccount>` without additional fields.

use dash_network::ffi::FFINetwork;
use std::os::raw::{c_char, c_uint};
use std::ptr::slice_from_raw_parts_mut;
use std::sync::Arc;

use crate::address_pool::{FFIAddressPool, FFIAddressPoolType};
use crate::error::{ok_or_invalid_input, FFIError, FFIErrorCode};
use crate::special_payload::FFISpecialTransactionPayload;
use crate::types::{
    FFIAccountKind, FFIInputDetail, FFIOutputDetail, FFITransactionContext,
    FFITransactionDirection, FFITransactionType,
};
use crate::wallet_manager::FFIWalletManager;
use crate::{check_ptr, deref_ptr, unwrap_or_return};
use key_wallet::account::account_collection::{DashpayAccountKey, PlatformPaymentAccountKey};
use key_wallet::account::TransactionRecord;
use key_wallet::managed_account::address_pool::AddressPool;
use key_wallet::managed_account::managed_account_trait::ManagedAccountTrait;
use key_wallet::managed_account::managed_platform_account::ManagedPlatformAccount;
use key_wallet::managed_account::{ManagedCoreFundsAccount, ManagedCoreKeysAccount};
use key_wallet::{AccountType, ChildIndex, ManagedAccountType};

/// Internal handle variant: a funds-bearing account or a keys-only account.
pub(crate) enum FFIManagedCoreAccountInner {
    Funds(Arc<ManagedCoreFundsAccount>),
    Keys(Arc<ManagedCoreKeysAccount>),
}

/// Opaque managed account handle.
///
/// Wraps either a [`ManagedCoreFundsAccount`] (Standard, CoinJoin, DashPay)
/// or a [`ManagedCoreKeysAccount`] (identity, asset-lock, provider). Funds-only
/// accessors (`get_balance`, `get_utxo_count`, …) return zero / null /
/// false on the keys variant; trait-shared accessors (`get_network`,
/// `get_account_type`, address pools, transactions) work on both.
pub struct FFIManagedCoreAccount {
    pub(crate) inner: FFIManagedCoreAccountInner,
}

impl FFIManagedCoreAccount {
    /// Create a new FFI managed account handle wrapping a funds-bearing account.
    pub fn new(account: &ManagedCoreFundsAccount) -> Self {
        FFIManagedCoreAccount {
            inner: FFIManagedCoreAccountInner::Funds(Arc::new(account.clone())),
        }
    }

    /// Create a new FFI managed account handle wrapping a keys-only account.
    pub fn new_keys(account: &ManagedCoreKeysAccount) -> Self {
        FFIManagedCoreAccount {
            inner: FFIManagedCoreAccountInner::Keys(Arc::new(account.clone())),
        }
    }

    /// Returns the funds-bearing account if this handle wraps one, `None`
    /// otherwise. Use this in funds-only FFI entry points.
    pub fn as_funds(&self) -> Option<&ManagedCoreFundsAccount> {
        match &self.inner {
            FFIManagedCoreAccountInner::Funds(a) => Some(a.as_ref()),
            FFIManagedCoreAccountInner::Keys(_) => None,
        }
    }

    /// Returns the keys-only account if this handle wraps one, `None`
    /// otherwise.
    pub fn as_keys(&self) -> Option<&ManagedCoreKeysAccount> {
        match &self.inner {
            FFIManagedCoreAccountInner::Funds(_) => None,
            FFIManagedCoreAccountInner::Keys(a) => Some(a.as_ref()),
        }
    }

    /// Returns the inner [`ManagedCoreKeysAccount`] regardless of variant —
    /// for the funds-bearing variant this returns the composed-inner keys
    /// account; for the keys-only variant it returns the account itself.
    /// Use this when the desired data lives on the shared keys-account state
    /// (address pools, transactions, network, monitor revision).
    pub fn keys_account(&self) -> &ManagedCoreKeysAccount {
        match &self.inner {
            FFIManagedCoreAccountInner::Funds(a) => a.keys(),
            FFIManagedCoreAccountInner::Keys(a) => a.as_ref(),
        }
    }
}

/// Opaque managed platform account handle that wraps ManagedPlatformAccount
///
/// This is different from FFIManagedCoreAccount because ManagedPlatformAccount
/// has a different structure optimized for Platform Payment accounts (DIP-17):
/// - Simple u64 credit balance instead of WalletCoreBalance
/// - Per-address balances tracked directly
/// - No transactions or UTXOs (Platform handles these)
pub struct FFIManagedPlatformAccount {
    /// The underlying managed platform account
    pub(crate) account: Arc<ManagedPlatformAccount>,
}

impl FFIManagedPlatformAccount {
    /// Create a new FFI managed platform account handle
    pub fn new(account: &ManagedPlatformAccount) -> Self {
        FFIManagedPlatformAccount {
            account: Arc::new(account.clone()),
        }
    }

    /// Get a reference to the inner managed platform account
    pub fn inner(&self) -> &ManagedPlatformAccount {
        self.account.as_ref()
    }
}

/// FFI Result type for ManagedPlatformAccount operations
#[repr(C)]
pub struct FFIManagedPlatformAccountResult {
    /// The managed platform account handle if successful, NULL if error
    pub account: *mut FFIManagedPlatformAccount,
    /// Error code (0 = success)
    pub error_code: i32,
    /// Error message (NULL if success, must be freed by caller if not NULL)
    pub error_message: *mut std::os::raw::c_char,
}

impl FFIManagedPlatformAccountResult {
    /// Create a success result
    pub fn success(account: *mut FFIManagedPlatformAccount) -> Self {
        FFIManagedPlatformAccountResult {
            account,
            error_code: 0,
            error_message: std::ptr::null_mut(),
        }
    }

    /// Create an error result
    pub fn error(code: FFIErrorCode, message: String) -> Self {
        use std::ffi::CString;
        let c_message = CString::new(message).unwrap_or_else(|_| {
            CString::new("Unknown error").expect("Hardcoded string should never fail")
        });
        FFIManagedPlatformAccountResult {
            account: std::ptr::null_mut(),
            error_code: code as i32,
            error_message: c_message.into_raw(),
        }
    }
}

/// C-compatible platform payment account key
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FFIPlatformPaymentAccountKey {
    /// Account index (hardened)
    pub account: c_uint,
    /// Key class (hardened)
    pub key_class: c_uint,
}

impl From<&PlatformPaymentAccountKey> for FFIPlatformPaymentAccountKey {
    fn from(key: &PlatformPaymentAccountKey) -> Self {
        FFIPlatformPaymentAccountKey {
            account: key.account.get(),
            key_class: key.key_class.get(),
        }
    }
}

impl TryFrom<FFIPlatformPaymentAccountKey> for PlatformPaymentAccountKey {
    type Error = key_wallet::bip32::Error;

    fn try_from(key: FFIPlatformPaymentAccountKey) -> Result<Self, Self::Error> {
        Ok(PlatformPaymentAccountKey {
            account: ChildIndex::new(key.account)?,
            key_class: ChildIndex::new(key.key_class)?,
        })
    }
}

/// FFI Result type for ManagedAccount operations
#[repr(C)]
pub struct FFIManagedCoreAccountResult {
    /// The managed account handle if successful, NULL if error
    pub account: *mut FFIManagedCoreAccount,
    /// Error code (0 = success)
    pub error_code: i32,
    /// Error message (NULL if success, must be freed by caller if not NULL)
    pub error_message: *mut std::os::raw::c_char,
}

impl FFIManagedCoreAccountResult {
    /// Create a success result
    pub fn success(account: *mut FFIManagedCoreAccount) -> Self {
        FFIManagedCoreAccountResult {
            account,
            error_code: 0,
            error_message: std::ptr::null_mut(),
        }
    }

    /// Create an error result
    pub fn error(code: FFIErrorCode, message: String) -> Self {
        use std::ffi::CString;
        let c_message = CString::new(message).unwrap_or_else(|_| {
            CString::new("Unknown error").expect("Hardcoded string should never fail")
        });
        FFIManagedCoreAccountResult {
            account: std::ptr::null_mut(),
            error_code: code as i32,
            error_message: c_message.into_raw(),
        }
    }
}

/// Get a managed account from a managed wallet
///
/// This function gets a ManagedAccount from the wallet manager's managed wallet info,
/// returning a managed account handle that wraps the ManagedAccount.
///
/// # Safety
///
/// - `manager` must be a valid pointer to an FFIWalletManager instance
/// - `wallet_id` must be a valid pointer to a 32-byte wallet ID
/// - The caller must ensure all pointers remain valid for the duration of this call
/// - The returned account must be freed with `managed_core_account_free` when no longer needed
#[no_mangle]
pub unsafe extern "C" fn managed_wallet_get_account(
    manager: *const FFIWalletManager,
    wallet_id: *const u8,
    account_index: c_uint,
    account_type: FFIAccountKind,
) -> FFIManagedCoreAccountResult {
    if manager.is_null() {
        return FFIManagedCoreAccountResult::error(
            FFIErrorCode::InvalidInput,
            "Manager is null".to_string(),
        );
    }

    if wallet_id.is_null() {
        return FFIManagedCoreAccountResult::error(
            FFIErrorCode::InvalidInput,
            "Wallet ID is null".to_string(),
        );
    }

    let account_type_rust = ok_or_invalid_input!(
        account_type.to_account_type(account_index),
        FFIManagedCoreAccountResult
    );

    // Get the managed wallet info from the manager
    let mut error = FFIError::default();
    let managed_wallet_ptr = crate::wallet_manager::wallet_manager_get_managed_wallet_info(
        manager, wallet_id, &mut error,
    );

    if managed_wallet_ptr.is_null() {
        return FFIManagedCoreAccountResult::error(
            error.code,
            if error.message.is_null() {
                "Failed to get managed wallet info".to_string()
            } else {
                let c_str = std::ffi::CStr::from_ptr(error.message);
                c_str.to_string_lossy().to_string()
            },
        );
    }

    let managed_wallet = &*managed_wallet_ptr;

    let result = {
        use key_wallet::account::StandardAccountType;

        let managed_collection = &managed_wallet.inner().accounts;
        let ffi_account: Option<FFIManagedCoreAccount> = match account_type_rust {
            AccountType::Standard {
                index,
                standard_account_type,
            } => match standard_account_type {
                StandardAccountType::BIP44Account => managed_collection
                    .standard_bip44_accounts
                    .get(&index)
                    .map(FFIManagedCoreAccount::new),
                StandardAccountType::BIP32Account => managed_collection
                    .standard_bip32_accounts
                    .get(&index)
                    .map(FFIManagedCoreAccount::new),
            },
            AccountType::CoinJoin {
                index,
            } => managed_collection.coinjoin_accounts.get(&index).map(FFIManagedCoreAccount::new),
            AccountType::IdentityRegistration => managed_collection
                .identity_registration
                .as_ref()
                .map(FFIManagedCoreAccount::new_keys),
            AccountType::IdentityTopUp {
                registration_index,
            } => managed_collection
                .identity_topup
                .get(&registration_index)
                .map(FFIManagedCoreAccount::new_keys),
            AccountType::IdentityTopUpNotBoundToIdentity => managed_collection
                .identity_topup_not_bound
                .as_ref()
                .map(FFIManagedCoreAccount::new_keys),
            AccountType::IdentityInvitation => {
                managed_collection.identity_invitation.as_ref().map(FFIManagedCoreAccount::new_keys)
            }
            AccountType::AssetLockAddressTopUp => managed_collection
                .asset_lock_address_topup
                .as_ref()
                .map(FFIManagedCoreAccount::new_keys),
            AccountType::AssetLockShieldedAddressTopUp => managed_collection
                .asset_lock_shielded_address_topup
                .as_ref()
                .map(FFIManagedCoreAccount::new_keys),
            AccountType::ProviderVotingKeys => managed_collection
                .provider_voting_keys
                .as_ref()
                .map(FFIManagedCoreAccount::new_keys),
            AccountType::ProviderOwnerKeys => {
                managed_collection.provider_owner_keys.as_ref().map(FFIManagedCoreAccount::new_keys)
            }
            AccountType::ProviderOperatorKeys => managed_collection
                .provider_operator_keys
                .as_ref()
                .map(FFIManagedCoreAccount::new_keys),
            AccountType::ProviderPlatformKeys => managed_collection
                .provider_platform_keys
                .as_ref()
                .map(FFIManagedCoreAccount::new_keys),
            AccountType::DashpayReceivingFunds {
                ..
            }
            | AccountType::DashpayExternalAccount {
                ..
            }
            | AccountType::PlatformPayment {
                ..
            } => None,
        };

        match ffi_account {
            Some(ffi_account) => {
                FFIManagedCoreAccountResult::success(Box::into_raw(Box::new(ffi_account)))
            }
            None => FFIManagedCoreAccountResult::error(
                FFIErrorCode::NotFound,
                "Account not found".to_string(),
            ),
        }
    };

    // Clean up the managed wallet pointer
    crate::managed_wallet::managed_wallet_info_free(managed_wallet_ptr);

    result
}

/// Get a managed IdentityTopUp account with a specific registration index
///
/// This is used for top-up accounts that are bound to a specific identity.
/// Returns a managed account handle that wraps the ManagedAccount.
///
/// # Safety
///
/// - `manager` must be a valid pointer to an FFIWalletManager instance
/// - `wallet_id` must be a valid pointer to a 32-byte wallet ID
/// - The caller must ensure all pointers remain valid for the duration of this call
/// - The returned account must be freed with `managed_core_account_free` when no longer needed
#[no_mangle]
pub unsafe extern "C" fn managed_wallet_get_top_up_account_with_registration_index(
    manager: *const FFIWalletManager,
    wallet_id: *const u8,
    registration_index: c_uint,
) -> FFIManagedCoreAccountResult {
    if manager.is_null() {
        return FFIManagedCoreAccountResult::error(
            FFIErrorCode::InvalidInput,
            "Manager is null".to_string(),
        );
    }

    if wallet_id.is_null() {
        return FFIManagedCoreAccountResult::error(
            FFIErrorCode::InvalidInput,
            "Wallet ID is null".to_string(),
        );
    }

    let registration_index =
        ok_or_invalid_input!(ChildIndex::new(registration_index), FFIManagedCoreAccountResult);

    // Get the managed wallet info from the manager
    let mut error = FFIError::default();
    let managed_wallet_ptr = crate::wallet_manager::wallet_manager_get_managed_wallet_info(
        manager, wallet_id, &mut error,
    );

    if managed_wallet_ptr.is_null() {
        return FFIManagedCoreAccountResult::error(
            error.code,
            if error.message.is_null() {
                "Failed to get managed wallet info".to_string()
            } else {
                let c_str = std::ffi::CStr::from_ptr(error.message);
                c_str.to_string_lossy().to_string()
            },
        );
    }

    let managed_wallet = &*managed_wallet_ptr;

    let result = match managed_wallet.inner().accounts.identity_topup.get(&registration_index) {
        Some(account) => {
            let ffi_account = FFIManagedCoreAccount::new_keys(account);
            FFIManagedCoreAccountResult::success(Box::into_raw(Box::new(ffi_account)))
        }
        None => FFIManagedCoreAccountResult::error(
            FFIErrorCode::NotFound,
            format!(
                "IdentityTopUp account for registration index {} not found",
                registration_index
            ),
        ),
    };

    // Clean up the managed wallet pointer
    crate::managed_wallet::managed_wallet_info_free(managed_wallet_ptr);

    result
}

/// Get a managed DashPay receiving funds account by composite key
///
/// # Safety
/// - `manager`, `wallet_id` must be valid
/// - `user_identity_id` and `friend_identity_id` must each point to 32 bytes
#[no_mangle]
pub unsafe extern "C" fn managed_wallet_get_dashpay_receiving_account(
    manager: *const FFIWalletManager,
    wallet_id: *const u8,
    account_index: c_uint,
    user_identity_id: *const u8,
    friend_identity_id: *const u8,
) -> FFIManagedCoreAccountResult {
    if manager.is_null()
        || wallet_id.is_null()
        || user_identity_id.is_null()
        || friend_identity_id.is_null()
    {
        return FFIManagedCoreAccountResult::error(
            FFIErrorCode::InvalidInput,
            "Null pointer provided".to_string(),
        );
    }
    let mut user_id = [0u8; 32];
    let mut friend_id = [0u8; 32];
    core::ptr::copy_nonoverlapping(user_identity_id, user_id.as_mut_ptr(), 32);
    core::ptr::copy_nonoverlapping(friend_identity_id, friend_id.as_mut_ptr(), 32);
    let key = DashpayAccountKey {
        index: ok_or_invalid_input!(ChildIndex::new(account_index), FFIManagedCoreAccountResult),
        user_identity_id: user_id,
        friend_identity_id: friend_id,
    };

    let mut error = FFIError::default();
    let managed_wallet_ptr = crate::wallet_manager::wallet_manager_get_managed_wallet_info(
        manager, wallet_id, &mut error,
    );
    if managed_wallet_ptr.is_null() {
        return FFIManagedCoreAccountResult::error(
            error.code,
            if error.message.is_null() {
                "Failed to get managed wallet info".to_string()
            } else {
                std::ffi::CStr::from_ptr(error.message).to_string_lossy().to_string()
            },
        );
    }
    let managed_wallet = &*managed_wallet_ptr;

    let result = match managed_wallet.inner().accounts.dashpay_receival_accounts.get(&key) {
        Some(account) => FFIManagedCoreAccountResult::success(Box::into_raw(Box::new(
            FFIManagedCoreAccount::new(account),
        ))),
        None => FFIManagedCoreAccountResult::error(
            FFIErrorCode::NotFound,
            "Account not found".to_string(),
        ),
    };
    crate::managed_wallet::managed_wallet_info_free(managed_wallet_ptr);
    result
}

/// Get a managed DashPay external account by composite key
///
/// # Safety
/// - Pointers must be valid
#[no_mangle]
pub unsafe extern "C" fn managed_wallet_get_dashpay_external_account(
    manager: *const FFIWalletManager,
    wallet_id: *const u8,
    account_index: c_uint,
    user_identity_id: *const u8,
    friend_identity_id: *const u8,
) -> FFIManagedCoreAccountResult {
    if manager.is_null()
        || wallet_id.is_null()
        || user_identity_id.is_null()
        || friend_identity_id.is_null()
    {
        return FFIManagedCoreAccountResult::error(
            FFIErrorCode::InvalidInput,
            "Null pointer provided".to_string(),
        );
    }
    let mut user_id = [0u8; 32];
    let mut friend_id = [0u8; 32];
    core::ptr::copy_nonoverlapping(user_identity_id, user_id.as_mut_ptr(), 32);
    core::ptr::copy_nonoverlapping(friend_identity_id, friend_id.as_mut_ptr(), 32);
    let key = DashpayAccountKey {
        index: ok_or_invalid_input!(ChildIndex::new(account_index), FFIManagedCoreAccountResult),
        user_identity_id: user_id,
        friend_identity_id: friend_id,
    };

    let mut error = FFIError::default();
    let managed_wallet_ptr = crate::wallet_manager::wallet_manager_get_managed_wallet_info(
        manager, wallet_id, &mut error,
    );
    if managed_wallet_ptr.is_null() {
        return FFIManagedCoreAccountResult::error(
            error.code,
            if error.message.is_null() {
                "Failed to get managed wallet info".to_string()
            } else {
                std::ffi::CStr::from_ptr(error.message).to_string_lossy().to_string()
            },
        );
    }
    let managed_wallet = &*managed_wallet_ptr;

    let result = match managed_wallet.inner().accounts.dashpay_external_accounts.get(&key) {
        Some(account) => FFIManagedCoreAccountResult::success(Box::into_raw(Box::new(
            FFIManagedCoreAccount::new(account),
        ))),
        None => FFIManagedCoreAccountResult::error(
            FFIErrorCode::NotFound,
            "Account not found".to_string(),
        ),
    };
    crate::managed_wallet::managed_wallet_info_free(managed_wallet_ptr);
    result
}

/// Get the network of a managed account
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
/// - Returns `FFINetwork::Mainnet` if the account is null
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_network(
    account: *const FFIManagedCoreAccount,
) -> FFINetwork {
    if account.is_null() {
        return FFINetwork::Mainnet;
    }

    let account = &*account;
    account.keys_account().network().into()
}

/// Get the parent wallet ID of a managed account
///
/// Note: ManagedAccount doesn't store the parent wallet ID directly.
/// The wallet ID is typically known from the context (e.g., when getting the account from a managed wallet).
///
/// # Safety
///
/// - `wallet_id` must be a valid pointer to a 32-byte wallet ID buffer that was provided by the caller
/// - The returned pointer is the same as the input pointer for convenience
/// - The caller must not free the returned pointer as it's the same as the input
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_parent_wallet_id(
    wallet_id: *const u8,
) -> *const u8 {
    // Simply return the wallet_id that was passed in
    // This function exists for API consistency but ManagedAccount doesn't store parent wallet ID
    wallet_id
}

/// Get the account type of a managed account
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
/// - `index_out` must be a valid pointer to receive the account index (or null)
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_account_type(
    account: *const FFIManagedCoreAccount,
    index_out: *mut c_uint,
) -> FFIAccountKind {
    if account.is_null() {
        return FFIAccountKind::StandardBIP44; // Default type
    }

    let account = &*account;
    let managed_account = account.keys_account();
    let account_type_rust = managed_account.managed_account_type().to_account_type();

    // Set the index if output pointer is provided
    if !index_out.is_null() {
        *index_out = account_type_rust.index().unwrap_or_default().get();
    }

    // Convert to FFI account type
    match account_type_rust {
        AccountType::Standard {
            standard_account_type,
            ..
        } => {
            use key_wallet::account::StandardAccountType;
            match standard_account_type {
                StandardAccountType::BIP44Account => FFIAccountKind::StandardBIP44,
                StandardAccountType::BIP32Account => FFIAccountKind::StandardBIP32,
            }
        }
        AccountType::CoinJoin {
            ..
        } => FFIAccountKind::CoinJoin,
        AccountType::IdentityRegistration => FFIAccountKind::IdentityRegistration,
        AccountType::IdentityTopUp {
            ..
        } => FFIAccountKind::IdentityTopUp,
        AccountType::IdentityTopUpNotBoundToIdentity => {
            FFIAccountKind::IdentityTopUpNotBoundToIdentity
        }
        AccountType::IdentityInvitation => FFIAccountKind::IdentityInvitation,
        AccountType::AssetLockAddressTopUp => FFIAccountKind::AssetLockAddressTopUp,
        AccountType::AssetLockShieldedAddressTopUp => FFIAccountKind::AssetLockShieldedAddressTopUp,
        AccountType::ProviderVotingKeys => FFIAccountKind::ProviderVotingKeys,
        AccountType::ProviderOwnerKeys => FFIAccountKind::ProviderOwnerKeys,
        AccountType::ProviderOperatorKeys => FFIAccountKind::ProviderOperatorKeys,
        AccountType::ProviderPlatformKeys => FFIAccountKind::ProviderPlatformKeys,
        AccountType::DashpayReceivingFunds {
            ..
        } => FFIAccountKind::DashpayReceivingFunds,
        AccountType::DashpayExternalAccount {
            ..
        } => FFIAccountKind::DashpayExternalAccount,
        AccountType::PlatformPayment {
            ..
        } => FFIAccountKind::PlatformPayment,
    }
}

/// Get the balance of a managed account.
///
/// Returns `false` (and leaves `balance_out` untouched) when the handle wraps
/// a keys-only account (identity / asset-lock / provider) — those don't track
/// per-account balances. Use [`managed_core_account_get_account_type`] to
/// disambiguate, or only call this for funds-bearing accounts.
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
/// - `balance_out` must be a valid pointer to an FFIBalance structure
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_balance(
    account: *const FFIManagedCoreAccount,
    balance_out: *mut crate::types::FFIBalance,
) -> bool {
    if account.is_null() || balance_out.is_null() {
        return false;
    }

    let account = &*account;
    let Some(funds) = account.as_funds() else {
        return false;
    };
    let balance = funds.balance;

    *balance_out = crate::types::FFIBalance {
        confirmed: balance.confirmed(),
        unconfirmed: balance.unconfirmed(),
        immature: balance.immature(),
        locked: balance.locked(),
        total: balance.total(),
    };

    true
}

#[cfg(feature = "keep-finalized-transactions")]
/// Get the number of transactions in a managed account
///
/// Only available with the `keep-finalized-transactions` Cargo feature. With
/// the feature off (the default), records of chainlocked transactions are
/// dropped from the in-memory map, so the count would not reflect the full
/// history — the function is intentionally not exposed.
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_transaction_count(
    account: *const FFIManagedCoreAccount,
) -> c_uint {
    if account.is_null() {
        return 0;
    }

    let account = &*account;
    account.keys_account().transactions().len() as c_uint
}

/// Get the number of UTXOs in a managed account.
///
/// Always returns 0 for keys-only accounts (identity / asset-lock / provider),
/// which do not track per-account UTXOs.
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_utxo_count(
    account: *const FFIManagedCoreAccount,
) -> c_uint {
    if account.is_null() {
        return 0;
    }

    let account = &*account;
    account.as_funds().map_or(0, |f| f.utxos.len() as c_uint)
}

/// FFI-compatible owning-account descriptor for a [`FFITransactionRecord`].
///
/// Mirrors the Rust-side `TransactionRecord::account_type`. `kind` is the
/// discriminant; `index` is the primary index (`0` for variants that have no
/// meaningful primary index — identity-singletons, provider-key, asset-lock);
/// `index_secondary` carries the secondary index (`registration_index` for
/// `IdentityTopUp`, `key_class` for `PlatformPayment`) or `-1` when not
/// applicable. The `identity_user` and `identity_friend` pointers are non-null
/// only for the Dashpay variants and point to 32-byte identity hashes owned by
/// this struct (freed by its `Drop` impl). `key_class` is `-1` unless
/// this is a `PlatformPayment` record, in which case it carries the `key_class`
/// hardened index (also exposed in `index_secondary` for symmetry with the
/// existing FFI tuple contract).
#[repr(C)]
pub struct FFIAccountType {
    /// Discriminant identifying the owning account variant.
    pub kind: FFIAccountKind,
    /// Primary account index for variants that carry one.
    pub index: u32,
    /// Secondary account index when applicable, `-1` otherwise.
    pub index_secondary: i32,
    /// Pointer to the 32-byte `user_identity_id` of the Dashpay account that
    /// owns this record, null when the account is not a Dashpay variant. The
    /// pointee is owned by this struct and freed when it is dropped.
    pub identity_user: *const [u8; 32],
    /// Pointer to the 32-byte `friend_identity_id` of the Dashpay account
    /// that owns this record, null when the account is not a Dashpay variant.
    /// The pointee is owned by this struct and freed when it is dropped.
    pub identity_friend: *const [u8; 32],
    /// `PlatformPayment` `key_class` hardened index, `-1` for any other
    /// account variant. Mirrors `index_secondary` for `PlatformPayment`.
    pub key_class: i32,
}

impl From<&AccountType> for FFIAccountType {
    fn from(account_type: &AccountType) -> Self {
        use key_wallet::account::StandardAccountType;
        let (kind, index, index_secondary) = match *account_type {
            AccountType::Standard {
                index,
                standard_account_type: StandardAccountType::BIP44Account,
            } => (FFIAccountKind::StandardBIP44, index.get(), -1),
            AccountType::Standard {
                index,
                standard_account_type: StandardAccountType::BIP32Account,
            } => (FFIAccountKind::StandardBIP32, index.get(), -1),
            AccountType::CoinJoin {
                index,
            } => (FFIAccountKind::CoinJoin, index.get(), -1),
            AccountType::IdentityRegistration => (FFIAccountKind::IdentityRegistration, 0, -1),
            AccountType::IdentityTopUp {
                registration_index,
            } => (FFIAccountKind::IdentityTopUp, 0, registration_index.get() as i32),
            AccountType::IdentityTopUpNotBoundToIdentity => {
                (FFIAccountKind::IdentityTopUpNotBoundToIdentity, 0, -1)
            }
            AccountType::IdentityInvitation => (FFIAccountKind::IdentityInvitation, 0, -1),
            AccountType::AssetLockAddressTopUp => (FFIAccountKind::AssetLockAddressTopUp, 0, -1),
            AccountType::AssetLockShieldedAddressTopUp => {
                (FFIAccountKind::AssetLockShieldedAddressTopUp, 0, -1)
            }
            AccountType::ProviderVotingKeys => (FFIAccountKind::ProviderVotingKeys, 0, -1),
            AccountType::ProviderOwnerKeys => (FFIAccountKind::ProviderOwnerKeys, 0, -1),
            AccountType::ProviderOperatorKeys => (FFIAccountKind::ProviderOperatorKeys, 0, -1),
            AccountType::ProviderPlatformKeys => (FFIAccountKind::ProviderPlatformKeys, 0, -1),
            AccountType::DashpayReceivingFunds {
                index,
                ..
            } => (FFIAccountKind::DashpayReceivingFunds, index.get(), -1),
            AccountType::DashpayExternalAccount {
                index,
                ..
            } => (FFIAccountKind::DashpayExternalAccount, index.get(), -1),
            AccountType::PlatformPayment {
                account,
                key_class,
            } => (FFIAccountKind::PlatformPayment, account.get(), key_class.get() as i32),
        };

        let (identity_user, identity_friend) = match *account_type {
            AccountType::DashpayReceivingFunds {
                user_identity_id,
                friend_identity_id,
                ..
            }
            | AccountType::DashpayExternalAccount {
                user_identity_id,
                friend_identity_id,
                ..
            } => (
                Box::into_raw(Box::new(user_identity_id)) as *const [u8; 32],
                Box::into_raw(Box::new(friend_identity_id)) as *const [u8; 32],
            ),
            _ => (std::ptr::null(), std::ptr::null()),
        };

        let key_class = match *account_type {
            AccountType::PlatformPayment {
                key_class,
                ..
            } => key_class.get() as i32,
            _ => -1,
        };

        FFIAccountType {
            kind,
            index,
            index_secondary,
            identity_user,
            identity_friend,
            key_class,
        }
    }
}

impl Drop for FFIAccountType {
    fn drop(&mut self) {
        if !self.identity_user.is_null() {
            let _ = unsafe { Box::from_raw(self.identity_user as *mut [u8; 32]) };
            self.identity_user = std::ptr::null();
        }
        if !self.identity_friend.is_null() {
            let _ = unsafe { Box::from_raw(self.identity_friend as *mut [u8; 32]) };
            self.identity_friend = std::ptr::null();
        }
    }
}

/// FFI-compatible transaction record
///
/// Heap-allocated fields are freed automatically when the record is dropped
/// (see `Drop` impl below).
#[repr(C)]
pub struct FFITransactionRecord {
    /// Transaction ID (32 bytes)
    pub txid: [u8; 32],
    /// Net amount for this account (positive = received, negative = sent)
    pub net_amount: i64,
    /// Transaction context (mempool, instant-send, in-block, chain-locked + block info)
    pub context: FFITransactionContext,
    /// Classified transaction type
    pub transaction_type: FFITransactionType,
    /// Direction of the transaction relative to the wallet
    pub direction: FFITransactionDirection,
    /// Fee if known, 0 if unknown
    pub fee: u64,
    /// Owning-account descriptor (discriminant + indices + identity ids).
    pub account_type: FFIAccountType,
    /// Input details array
    pub input_details: *mut FFIInputDetail,
    /// Number of input details
    pub input_details_count: usize,
    /// Output details array
    pub output_details: *mut FFIOutputDetail,
    /// Number of output details
    pub output_details_count: usize,
    /// Consensus-serialized transaction bytes
    pub tx_data: *mut u8,
    /// Length of `tx_data`
    pub tx_len: usize,
    /// Optional label (null if not set)
    pub label: *mut c_char,
    /// Typed DIP-2 special-transaction payload (null for classical
    /// transactions). Owned by this record and freed with it.
    pub special_transaction_payload: *mut FFISpecialTransactionPayload,
}

impl From<&TransactionRecord> for FFITransactionRecord {
    fn from(value: &TransactionRecord) -> Self {
        let txid = value.txid.to_byte_array();
        let net_amount = value.net_amount;
        let context = FFITransactionContext::from(value.context.clone());
        let transaction_type = FFITransactionType::from(value.transaction_type);
        let direction = FFITransactionDirection::from(value.direction);
        let fee = value.fee.unwrap_or(0);

        let account_type = FFIAccountType::from(&value.account_type);

        // Serialize transaction bytes
        let tx_slice = dashcore::consensus::serialize(&value.transaction).into_boxed_slice();
        let tx_len = tx_slice.len();
        let tx_data = if tx_slice.is_empty() {
            std::ptr::null_mut()
        } else {
            Box::into_raw(tx_slice) as *mut u8
        };

        // Input details
        let input_slice: Box<[FFIInputDetail]> =
            value.input_details.iter().map(|d| d.into()).collect::<Vec<_>>().into_boxed_slice();
        let input_details_count = input_slice.len();
        let input_details = if input_slice.is_empty() {
            std::ptr::null_mut()
        } else {
            Box::into_raw(input_slice) as *mut FFIInputDetail
        };

        // Label
        let label = if value.label.is_empty() {
            std::ptr::null_mut()
        } else {
            std::ffi::CString::new(value.label.as_str()).unwrap_or_default().into_raw()
        };

        // Output details
        let output_slice: Box<[FFIOutputDetail]> =
            value.output_details.iter().map(|d| d.into()).collect::<Vec<_>>().into_boxed_slice();
        let output_details_count = output_slice.len();
        let output_details = if output_slice.is_empty() {
            std::ptr::null_mut()
        } else {
            Box::into_raw(output_slice) as *mut FFIOutputDetail
        };

        // Typed special-transaction payload (ProRegTx service IP etc.)
        let special_transaction_payload = match &value.transaction.special_transaction_payload {
            Some(payload) => Box::into_raw(Box::new(FFISpecialTransactionPayload::from(payload))),
            None => std::ptr::null_mut(),
        };

        FFITransactionRecord {
            txid,
            net_amount,
            context,
            transaction_type,
            direction,
            fee,
            account_type,
            input_details,
            input_details_count,
            output_details,
            output_details_count,
            tx_data,
            tx_len,
            label,
            special_transaction_payload,
        }
    }
}

impl Drop for FFITransactionRecord {
    fn drop(&mut self) {
        if !self.input_details.is_null() && self.input_details_count > 0 {
            let slice_ptr =
                std::ptr::slice_from_raw_parts_mut(self.input_details, self.input_details_count);
            let _ = unsafe { Box::from_raw(slice_ptr) };

            self.input_details = std::ptr::null_mut();
            self.input_details_count = 0;
        }

        if !self.output_details.is_null() && self.output_details_count > 0 {
            let slice_ptr =
                std::ptr::slice_from_raw_parts_mut(self.output_details, self.output_details_count);
            let _ = unsafe { Box::from_raw(slice_ptr) };

            self.output_details = std::ptr::null_mut();
            self.output_details_count = 0;
        }

        if !self.tx_data.is_null() && self.tx_len > 0 {
            let slice_ptr = std::ptr::slice_from_raw_parts_mut(self.tx_data, self.tx_len);
            let _ = unsafe { Box::from_raw(slice_ptr) };

            self.tx_data = std::ptr::null_mut();
            self.tx_len = 0;
        }

        if !self.label.is_null() {
            let _ = unsafe { std::ffi::CString::from_raw(self.label) };

            self.label = std::ptr::null_mut();
        }

        if !self.special_transaction_payload.is_null() {
            let _ = unsafe { Box::from_raw(self.special_transaction_payload) };

            self.special_transaction_payload = std::ptr::null_mut();
        }
    }
}

#[cfg(feature = "keep-finalized-transactions")]
/// Get all transactions from a managed account
///
/// Returns an array of FFITransactionRecord structures.
///
/// Only available with the `keep-finalized-transactions` Cargo feature. With
/// the feature off (the default), records of chainlocked transactions are
/// dropped from the in-memory map, so this would only return a partial
/// history — the function is intentionally not exposed.
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
/// - `transactions_out` must be a valid pointer to receive the transactions array pointer
/// - `count_out` must be a valid pointer to receive the count
/// - The caller must free the returned array using `managed_core_account_free_transactions`
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_transactions(
    account: *const FFIManagedCoreAccount,
    transactions_out: *mut *mut FFITransactionRecord,
    count_out: *mut usize,
) -> bool {
    if account.is_null() || transactions_out.is_null() || count_out.is_null() {
        return false;
    }

    let account = &*account;
    let transactions = account.keys_account().transactions();

    if transactions.is_empty() {
        *transactions_out = std::ptr::null_mut();
        *count_out = 0;
        return true;
    }

    // Allocate array for transaction records
    let ffi_tx = transactions.values().map(FFITransactionRecord::from).collect::<Vec<_>>();

    *count_out = ffi_tx.len();
    *transactions_out = Box::into_raw(ffi_tx.into_boxed_slice()) as *mut FFITransactionRecord;
    true
}

/// Get the transactions of a managed account that carry a DIP-2 special
/// payload (provider registrations / updates, asset locks, …).
///
/// Unlike `managed_core_account_get_transactions` this is available in
/// every feature configuration: provider-relevant records are retained
/// in memory even after their block is chainlocked (see
/// `ManagedCoreKeysAccount::drop_finalized_transaction` in `key-wallet`),
/// so a provider-key account's registration history — including each
/// masternode's service IP — remains queryable without the
/// `keep-finalized-transactions` feature.
///
/// Returns records in txid order. Each record's
/// `special_transaction_payload` field is non-null.
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
/// - `transactions_out` must be a valid pointer to receive the transactions array pointer
/// - `count_out` must be a valid pointer to receive the count
/// - The caller must free the returned array using `managed_core_account_free_transactions`
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_special_transactions(
    account: *const FFIManagedCoreAccount,
    transactions_out: *mut *mut FFITransactionRecord,
    count_out: *mut usize,
) -> bool {
    if account.is_null() || transactions_out.is_null() || count_out.is_null() {
        return false;
    }

    let account = &*account;
    let ffi_tx = account
        .keys_account()
        .transactions()
        .values()
        .filter(|record| record.transaction.special_transaction_payload.is_some())
        .map(FFITransactionRecord::from)
        .collect::<Vec<_>>();

    if ffi_tx.is_empty() {
        *transactions_out = std::ptr::null_mut();
        *count_out = 0;
        return true;
    }

    *count_out = ffi_tx.len();
    *transactions_out = Box::into_raw(ffi_tx.into_boxed_slice()) as *mut FFITransactionRecord;
    true
}

/// Free a transactions array returned by
/// `managed_core_account_get_transactions` or
/// `managed_core_account_get_special_transactions`.
///
/// # Safety
///
/// - `transactions` must be a pointer returned by one of the paired getters
/// - `count` must be the count returned alongside it
/// - This function must only be called once per allocation
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_free_transactions(
    transactions: *mut FFITransactionRecord,
    count: usize,
) {
    if transactions.is_null() || count == 0 {
        return;
    }

    let _ = Box::from_raw(slice_from_raw_parts_mut(transactions, count));
}

/// Set or clear a label on a transaction record in the shared wallet manager state
///
/// # Safety
///
/// - `manager` must be a valid pointer to an FFIWalletManager instance
/// - `wallet_id` must be a valid pointer to a 32-byte wallet ID
/// - `txid` must be a valid pointer to a 32-byte transaction ID
/// - `label` must be a valid null-terminated UTF-8 string, or null to clear the label
/// - `error` must be a valid pointer to an FFIError structure
/// - The caller must ensure all pointers remain valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn wallet_manager_set_transaction_label(
    manager: *mut FFIWalletManager,
    wallet_id: *const u8,
    account_type: FFIAccountKind,
    account_index: c_uint,
    txid: *const u8,
    label: *const c_char,
    error: *mut FFIError,
) -> bool {
    let manager_ref = deref_ptr!(manager, error, false);
    check_ptr!(wallet_id, error, false);
    check_ptr!(txid, error, false);

    let mut wallet_id_array = [0u8; 32];
    std::ptr::copy_nonoverlapping(wallet_id, wallet_id_array.as_mut_ptr(), 32);

    let mut txid_bytes = [0u8; 32];
    std::ptr::copy_nonoverlapping(txid, txid_bytes.as_mut_ptr(), 32);
    let txid = dashcore::Txid::from_byte_array(txid_bytes);

    let account_type_rust =
        unwrap_or_return!(account_type.to_account_type(account_index), error, false);

    let new_label = if label.is_null() {
        None
    } else {
        match std::ffi::CStr::from_ptr(label).to_str() {
            Ok(s) => Some(s.to_owned()),
            Err(e) => {
                (*error).set(FFIErrorCode::InvalidInput, &format!("Invalid UTF-8 in label: {}", e));
                return false;
            }
        }
    };

    let result: Result<(), (FFIErrorCode, String)> = manager_ref.runtime.block_on(async {
        let mut manager_guard = manager_ref.manager.write().await;
        let wallet_info = manager_guard
            .get_wallet_info_mut(&wallet_id_array)
            .ok_or_else(|| (FFIErrorCode::NotFound, "Wallet not found".to_string()))?;
        let mut account = crate::address_pool::get_managed_account_by_type_mut(
            &mut wallet_info.accounts,
            &account_type_rust,
        )
        .ok_or_else(|| (FFIErrorCode::NotFound, "Account not found".to_string()))?;
        let record = account
            .transactions_mut()
            .get_mut(&txid)
            .ok_or_else(|| (FFIErrorCode::NotFound, "Transaction not found".to_string()))?;
        match new_label {
            None => {
                record.label = String::new();
                Ok(())
            }
            Some(s) => record.set_label(s).map_err(|e| (FFIErrorCode::InvalidInput, e.to_string())),
        }
    });

    if let Err((code, msg)) = result {
        (*error).set(code, &msg);
        return false;
    }

    true
}

/// Free a managed account handle
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount that was allocated by this library
/// - The pointer must not be used after calling this function
/// - This function must only be called once per allocation
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_free(account: *mut FFIManagedCoreAccount) {
    if !account.is_null() {
        let _ = Box::from_raw(account);
    }
}

/// Free a managed account result's error message (if any)
/// Note: This does NOT free the account handle itself - use managed_core_account_free for that
///
/// # Safety
///
/// - `result` must be a valid pointer to an FFIManagedCoreAccountResult
/// - The error_message field must be either null or a valid CString allocated by this library
/// - The caller must ensure the result pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_result_free_error(
    result: *mut FFIManagedCoreAccountResult,
) {
    if !result.is_null() {
        let result = &mut *result;
        if !result.error_message.is_null() {
            let _ = std::ffi::CString::from_raw(result.error_message);
            result.error_message = std::ptr::null_mut();
        }
    }
}

/// Get number of accounts in a managed wallet
///
/// # Safety
///
/// - `manager` must be a valid pointer to an FFIWalletManager instance
/// - `wallet_id` must be a valid pointer to a 32-byte wallet ID
/// - `error` must be a valid pointer to an FFIError structure
/// - The caller must ensure all pointers remain valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn managed_wallet_get_account_count(
    manager: *const FFIWalletManager,
    wallet_id: *const u8,
    error: *mut FFIError,
) -> c_uint {
    check_ptr!(manager, error);
    check_ptr!(wallet_id, error);

    let wallet_ptr = crate::wallet_manager::wallet_manager_get_wallet(manager, wallet_id, error);
    if wallet_ptr.is_null() {
        // Error already set by wallet_manager_get_wallet
        return 0;
    }

    let wallet = &*wallet_ptr;
    let accounts = &wallet.inner().accounts;
    let count = accounts.standard_bip44_accounts.len()
        + accounts.standard_bip32_accounts.len()
        + accounts.coinjoin_accounts.len()
        + accounts.identity_registration.is_some() as usize
        + accounts.identity_topup.len()
        + accounts.identity_topup_not_bound.is_some() as usize
        + accounts.identity_invitation.is_some() as usize
        + accounts.asset_lock_address_topup.is_some() as usize
        + accounts.asset_lock_shielded_address_topup.is_some() as usize
        + accounts.provider_voting_keys.is_some() as usize
        + accounts.provider_owner_keys.is_some() as usize
        + {
            #[cfg(feature = "bls")]
            {
                accounts.provider_operator_keys.is_some() as usize
            }
            #[cfg(not(feature = "bls"))]
            {
                0
            }
        }
        + {
            #[cfg(feature = "eddsa")]
            {
                accounts.provider_platform_keys.is_some() as usize
            }
            #[cfg(not(feature = "eddsa"))]
            {
                0
            }
        }
        + accounts.dashpay_receival_accounts.len()
        + accounts.dashpay_external_accounts.len()
        + accounts.platform_payment_accounts.len();

    // Clean up the wallet pointer
    crate::wallet::wallet_free_const(wallet_ptr);

    count as c_uint
}

// Note: BLS and EdDSA accounts are handled through regular FFIManagedCoreAccount
// since ManagedAccountCollection stores all accounts as ManagedAccount type

/// Get the account index from a managed account
///
/// Returns the primary account index for Standard and CoinJoin accounts.
/// Returns 0 for account types that don't have an index (like Identity or Provider accounts).
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_index(
    account: *const FFIManagedCoreAccount,
) -> c_uint {
    if account.is_null() {
        return 0;
    }

    let account = &*account;
    account.keys_account().managed_account_type().index_or_default().get()
}

/// Get the external address pool from a managed account
///
/// This function returns the external (receive) address pool for Standard accounts.
/// Returns NULL for account types that don't have separate external/internal pools.
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
/// - The returned pool must be freed with `address_pool_free` when no longer needed
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_external_address_pool(
    account: *const FFIManagedCoreAccount,
) -> *mut FFIAddressPool {
    if account.is_null() {
        return std::ptr::null_mut();
    }

    let account = &*account;
    let managed_account = account.keys_account();

    // External pool exists for the dual-pool account types (Standard and CoinJoin).
    match managed_account.managed_account_type() {
        ManagedAccountType::Standard {
            external_addresses,
            ..
        }
        | ManagedAccountType::CoinJoin {
            external_addresses,
            ..
        } => {
            let ffi_pool = FFIAddressPool {
                pool: external_addresses as *const AddressPool as *mut AddressPool,
                pool_type: FFIAddressPoolType::External,
            };
            Box::into_raw(Box::new(ffi_pool))
        }
        _ => std::ptr::null_mut(),
    }
}

/// Get the internal address pool from a managed account
///
/// This function returns the internal (change) address pool for Standard accounts.
/// Returns NULL for account types that don't have separate external/internal pools.
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
/// - The returned pool must be freed with `address_pool_free` when no longer needed
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_internal_address_pool(
    account: *const FFIManagedCoreAccount,
) -> *mut FFIAddressPool {
    if account.is_null() {
        return std::ptr::null_mut();
    }

    let account = &*account;
    let managed_account = account.keys_account();

    // Internal pool exists for the dual-pool account types (Standard and CoinJoin).
    use key_wallet::managed_account::managed_account_type::ManagedAccountType;
    match managed_account.managed_account_type() {
        ManagedAccountType::Standard {
            internal_addresses,
            ..
        }
        | ManagedAccountType::CoinJoin {
            internal_addresses,
            ..
        } => {
            let ffi_pool = FFIAddressPool {
                pool: internal_addresses as *const AddressPool as *mut AddressPool,
                pool_type: FFIAddressPoolType::Internal,
            };
            Box::into_raw(Box::new(ffi_pool))
        }
        _ => std::ptr::null_mut(),
    }
}

/// Get an address pool from a managed account by type
///
/// This function returns the appropriate address pool based on the pool type parameter.
/// For Standard accounts with External/Internal pool types, returns the corresponding pool.
/// For non-standard accounts with Single pool type, returns their single address pool.
///
/// # Safety
///
/// - `manager` must be a valid pointer to an FFIWalletManager instance
/// - `account` must be a valid pointer to an FFIManagedCoreAccount instance
/// - `wallet_id` must be a valid pointer to a 32-byte wallet ID
/// - The returned pool must be freed with `address_pool_free` when no longer needed
#[no_mangle]
pub unsafe extern "C" fn managed_core_account_get_address_pool(
    account: *const FFIManagedCoreAccount,
    pool_type: FFIAddressPoolType,
) -> *mut FFIAddressPool {
    if account.is_null() {
        return std::ptr::null_mut();
    }

    let account = &*account;
    let managed_account = account.keys_account();

    use key_wallet::managed_account::managed_account_type::ManagedAccountType;

    let pool = match pool_type {
        FFIAddressPoolType::External => {
            // Only standard accounts have external pools
            match managed_account.managed_account_type() {
                ManagedAccountType::Standard {
                    external_addresses,
                    ..
                } => external_addresses,
                ManagedAccountType::CoinJoin {
                    external_addresses,
                    ..
                } => external_addresses,
                _ => return std::ptr::null_mut(),
            }
        }
        FFIAddressPoolType::Internal => {
            // Only standard accounts have internal pools
            match managed_account.managed_account_type() {
                ManagedAccountType::Standard {
                    internal_addresses,
                    ..
                } => internal_addresses,
                ManagedAccountType::CoinJoin {
                    internal_addresses,
                    ..
                } => internal_addresses,
                _ => return std::ptr::null_mut(),
            }
        }
        FFIAddressPoolType::Single => {
            // Get the single address pool for non-standard accounts
            match managed_account.managed_account_type() {
                ManagedAccountType::Standard {
                    ..
                } => {
                    // Standard accounts don't have a "single" pool
                    return std::ptr::null_mut();
                }
                ManagedAccountType::CoinJoin {
                    ..
                } => {
                    // Conjoin accounts don't have a "single" pool
                    return std::ptr::null_mut();
                }
                ManagedAccountType::IdentityRegistration {
                    addresses,
                } => addresses,
                ManagedAccountType::IdentityTopUp {
                    addresses,
                    ..
                } => addresses,
                ManagedAccountType::IdentityTopUpNotBoundToIdentity {
                    addresses,
                } => addresses,
                ManagedAccountType::IdentityInvitation {
                    addresses,
                } => addresses,
                ManagedAccountType::AssetLockAddressTopUp {
                    addresses,
                } => addresses,
                ManagedAccountType::AssetLockShieldedAddressTopUp {
                    addresses,
                } => addresses,
                ManagedAccountType::ProviderVotingKeys {
                    addresses,
                } => addresses,
                ManagedAccountType::ProviderOwnerKeys {
                    addresses,
                } => addresses,
                ManagedAccountType::ProviderOperatorKeys {
                    addresses,
                } => addresses,
                ManagedAccountType::ProviderPlatformKeys {
                    addresses,
                } => addresses,
                ManagedAccountType::DashpayReceivingFunds {
                    addresses,
                    ..
                } => addresses,
                ManagedAccountType::DashpayExternalAccount {
                    addresses,
                    ..
                } => addresses,
                ManagedAccountType::PlatformPayment {
                    addresses,
                    ..
                } => addresses,
            }
        }
    };

    let ffi_pool = FFIAddressPool {
        pool: pool as *const AddressPool as *mut AddressPool,
        pool_type,
    };
    Box::into_raw(Box::new(ffi_pool))
}

// ==================== Platform Payment Account Functions ====================

/// Get a managed platform payment account from a managed wallet
///
/// Platform Payment accounts (DIP-17) are identified by account index and key_class.
/// Returns a platform account handle that wraps the ManagedPlatformAccount.
///
/// # Safety
///
/// - `manager` must be a valid pointer to an FFIWalletManager instance
/// - `wallet_id` must be a valid pointer to a 32-byte wallet ID
/// - The caller must ensure all pointers remain valid for the duration of this call
/// - The returned account must be freed with `managed_platform_account_free` when no longer needed
#[no_mangle]
pub unsafe extern "C" fn managed_wallet_get_platform_payment_account(
    manager: *const FFIWalletManager,
    wallet_id: *const u8,
    account_index: c_uint,
    key_class: c_uint,
) -> FFIManagedPlatformAccountResult {
    if manager.is_null() {
        return FFIManagedPlatformAccountResult::error(
            FFIErrorCode::InvalidInput,
            "Manager is null".to_string(),
        );
    }

    if wallet_id.is_null() {
        return FFIManagedPlatformAccountResult::error(
            FFIErrorCode::InvalidInput,
            "Wallet ID is null".to_string(),
        );
    }

    let key = PlatformPaymentAccountKey {
        account: ok_or_invalid_input!(
            ChildIndex::new(account_index),
            FFIManagedPlatformAccountResult
        ),
        key_class: ok_or_invalid_input!(
            ChildIndex::new(key_class),
            FFIManagedPlatformAccountResult
        ),
    };

    // Get the managed wallet info from the manager
    let mut error = FFIError::default();
    let managed_wallet_ptr = crate::wallet_manager::wallet_manager_get_managed_wallet_info(
        manager, wallet_id, &mut error,
    );

    if managed_wallet_ptr.is_null() {
        return FFIManagedPlatformAccountResult::error(
            error.code,
            if error.message.is_null() {
                "Failed to get managed wallet info".to_string()
            } else {
                let c_str = std::ffi::CStr::from_ptr(error.message);
                c_str.to_string_lossy().to_string()
            },
        );
    }

    let managed_wallet = &*managed_wallet_ptr;

    let result = match managed_wallet.inner().accounts.platform_payment_accounts.get(&key) {
        Some(account) => {
            let ffi_account = FFIManagedPlatformAccount::new(account);
            FFIManagedPlatformAccountResult::success(Box::into_raw(Box::new(ffi_account)))
        }
        None => FFIManagedPlatformAccountResult::error(
            FFIErrorCode::NotFound,
            format!(
                "Platform Payment account (account: {}, key_class: {}) not found",
                account_index, key_class
            ),
        ),
    };

    // Clean up the managed wallet pointer
    crate::managed_wallet::managed_wallet_info_free(managed_wallet_ptr);

    result
}

/// Get the network of a managed platform account
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount instance
/// - Returns `FFINetwork::Mainnet` if the account is null
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_get_network(
    account: *const FFIManagedPlatformAccount,
) -> FFINetwork {
    if account.is_null() {
        return FFINetwork::Mainnet;
    }

    let account = &*account;
    account.inner().network.into()
}

/// Get the account index of a managed platform account
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_get_account_index(
    account: *const FFIManagedPlatformAccount,
) -> c_uint {
    if account.is_null() {
        return 0;
    }

    let account = &*account;
    account.inner().account.get()
}

/// Get the key class of a managed platform account
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_get_key_class(
    account: *const FFIManagedPlatformAccount,
) -> c_uint {
    if account.is_null() {
        return 0;
    }

    let account = &*account;
    account.inner().key_class.get()
}

/// Get the total credit balance of a managed platform account
///
/// Returns the balance in credits (1000 credits = 1 duff)
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_get_credit_balance(
    account: *const FFIManagedPlatformAccount,
) -> u64 {
    if account.is_null() {
        return 0;
    }

    let account = &*account;
    account.inner().total_credit_balance()
}

/// Get the total balance in duffs of a managed platform account
///
/// Returns the balance in duffs (credit_balance / 1000)
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_get_duff_balance(
    account: *const FFIManagedPlatformAccount,
) -> u64 {
    if account.is_null() {
        return 0;
    }

    let account = &*account;
    account.inner().duff_balance()
}

/// Get the number of funded addresses in a managed platform account
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_get_funded_address_count(
    account: *const FFIManagedPlatformAccount,
) -> c_uint {
    if account.is_null() {
        return 0;
    }

    let account = &*account;
    account.inner().funded_address_count() as c_uint
}

/// Get the total number of addresses in a managed platform account
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_get_total_address_count(
    account: *const FFIManagedPlatformAccount,
) -> c_uint {
    if account.is_null() {
        return 0;
    }

    let account = &*account;
    account.inner().addresses.addresses().len() as c_uint
}

/// Check if a managed platform account is watch-only
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount instance
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_get_is_watch_only(
    account: *const FFIManagedPlatformAccount,
) -> bool {
    if account.is_null() {
        return false;
    }

    let account = &*account;
    account.inner().is_watch_only
}

/// Get the address pool from a managed platform account
///
/// Platform accounts only have a single address pool.
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount instance
/// - The returned pool must be freed with `address_pool_free` when no longer needed
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_get_address_pool(
    account: *const FFIManagedPlatformAccount,
) -> *mut FFIAddressPool {
    if account.is_null() {
        return std::ptr::null_mut();
    }

    let account = &*account;
    let pool_ref = &account.inner().addresses;

    let ffi_pool = FFIAddressPool {
        pool: pool_ref as *const AddressPool as *mut AddressPool,
        pool_type: FFIAddressPoolType::Single,
    };
    Box::into_raw(Box::new(ffi_pool))
}

/// Free a managed platform account handle
///
/// # Safety
///
/// - `account` must be a valid pointer to an FFIManagedPlatformAccount that was allocated by this library
/// - The pointer must not be used after calling this function
/// - This function must only be called once per allocation
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_free(account: *mut FFIManagedPlatformAccount) {
    if !account.is_null() {
        let _ = Box::from_raw(account);
    }
}

/// Free a managed platform account result's error message (if any)
/// Note: This does NOT free the account handle itself - use managed_platform_account_free for that
///
/// # Safety
///
/// - `result` must be a valid pointer to an FFIManagedPlatformAccountResult
/// - The error_message field must be either null or a valid CString allocated by this library
/// - The caller must ensure the result pointer remains valid for the duration of this call
#[no_mangle]
pub unsafe extern "C" fn managed_platform_account_result_free_error(
    result: *mut FFIManagedPlatformAccountResult,
) {
    if !result.is_null() {
        let result = &mut *result;
        if !result.error_message.is_null() {
            let _ = std::ffi::CString::from_raw(result.error_message);
            result.error_message = std::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address_pool::address_pool_free;
    use crate::types::{FFIAccountCreationOptionType, FFIWalletAccountCreationOptions};
    // These types are only used by the FFITransactionRecord tests, which run
    // only when transactions stay in memory.
    #[cfg(feature = "keep-finalized-transactions")]
    use crate::types::{
        FFIBlockInfo, FFIInputDetail, FFIOutputDetail, FFIOutputRole, FFITransactionContext,
        FFITransactionContextType, FFITransactionDirection, FFITransactionType,
    };
    use crate::wallet_manager::{
        wallet_manager_add_wallet_from_mnemonic_with_options, wallet_manager_create,
        wallet_manager_free, wallet_manager_free_wallet_ids, wallet_manager_get_wallet_ids,
    };
    use dash_network::ffi::FFINetwork;
    use dashcore::Transaction;
    #[cfg(feature = "keep-finalized-transactions")]
    use key_wallet::managed_account::transaction_record::{OutputDetail, OutputRole};
    use key_wallet::managed_account::transaction_record::{
        TransactionDirection, TransactionRecord,
    };
    use key_wallet::transaction_checking::transaction_context::TransactionContext;
    use key_wallet::transaction_checking::transaction_router::TransactionType;
    use std::ffi::CString;
    use std::ptr;

    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn test_managed_account_basic() {
        unsafe {
            let mut error = FFIError::default();

            // Create wallet manager
            let manager = wallet_manager_create(FFINetwork::Testnet, &mut error);
            assert!(!manager.is_null());
            assert_eq!(error.code, FFIErrorCode::Success);

            // Add a wallet with default accounts
            let mnemonic = CString::new(TEST_MNEMONIC).unwrap();

            let success = wallet_manager_add_wallet_from_mnemonic_with_options(
                manager,
                mnemonic.as_ptr(),
                ptr::null(),
                &mut error,
            );
            assert!(success);
            assert_eq!(error.code, FFIErrorCode::Success);

            // Get wallet IDs
            let mut wallet_ids_out: *mut u8 = ptr::null_mut();
            let mut count_out: usize = 0;

            let success = wallet_manager_get_wallet_ids(
                manager,
                &mut wallet_ids_out,
                &mut count_out,
                &mut error,
            );
            assert!(success);
            assert_eq!(count_out, 1);
            assert!(!wallet_ids_out.is_null());

            // Get a managed account
            let result = managed_wallet_get_account(
                manager,
                wallet_ids_out,
                0,
                FFIAccountKind::StandardBIP44,
            );

            assert!(!result.account.is_null());
            assert_eq!(result.error_code, 0);
            assert!(result.error_message.is_null());

            // Verify the account was created successfully
            let _account = &*result.account;

            // Clean up
            managed_core_account_free(result.account);
            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);
        }
    }

    #[test]
    fn test_managed_account_not_found() {
        unsafe {
            let mut error = FFIError::default();

            // Create wallet manager
            let manager = wallet_manager_create(FFINetwork::Testnet, &mut error);
            assert!(!manager.is_null());

            // Add a wallet with minimal accounts
            let mnemonic = CString::new(TEST_MNEMONIC).unwrap();

            let mut options = FFIWalletAccountCreationOptions::default_options();
            options.option_type = FFIAccountCreationOptionType::BIP44AccountsOnly;
            let bip44_indices = [0];
            options.bip44_indices = bip44_indices.as_ptr();
            options.bip44_count = bip44_indices.len();

            let success = wallet_manager_add_wallet_from_mnemonic_with_options(
                manager,
                mnemonic.as_ptr(),
                &options,
                &mut error,
            );
            assert!(success);

            // Get wallet IDs
            let mut wallet_ids_out: *mut u8 = ptr::null_mut();
            let mut count_out: usize = 0;

            let success = wallet_manager_get_wallet_ids(
                manager,
                &mut wallet_ids_out,
                &mut count_out,
                &mut error,
            );
            assert!(success);
            assert_eq!(count_out, 1);

            // Try to get a non-existent CoinJoin account
            let mut result =
                managed_wallet_get_account(manager, wallet_ids_out, 0, FFIAccountKind::CoinJoin);

            assert!(result.account.is_null());
            assert_ne!(result.error_code, 0);
            assert!(!result.error_message.is_null());

            // Clean up error message
            managed_core_account_result_free_error(&mut result as *mut _);

            // Clean up
            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);
        }
    }

    #[test]
    fn test_managed_core_account_free_null() {
        unsafe {
            // Should not crash when freeing null
            managed_core_account_free(ptr::null_mut());
        }
    }

    #[test]
    fn test_managed_wallet_get_account_count() {
        unsafe {
            let mut error = FFIError::default();

            // Create wallet manager
            let manager = wallet_manager_create(FFINetwork::Testnet, &mut error);
            assert!(!manager.is_null());

            // Add a wallet with multiple accounts
            let mnemonic = CString::new(TEST_MNEMONIC).unwrap();

            let mut options = FFIWalletAccountCreationOptions::default_options();
            options.option_type = FFIAccountCreationOptionType::AllAccounts;

            let bip44_indices = [0, 1, 2];
            let bip32_indices = [0];
            let coinjoin_indices = [0];

            options.bip44_indices = bip44_indices.as_ptr();
            options.bip44_count = bip44_indices.len();
            options.bip32_indices = bip32_indices.as_ptr();
            options.bip32_count = bip32_indices.len();
            options.coinjoin_indices = coinjoin_indices.as_ptr();
            options.coinjoin_count = coinjoin_indices.len();

            let success = wallet_manager_add_wallet_from_mnemonic_with_options(
                manager,
                mnemonic.as_ptr(),
                &options,
                &mut error,
            );
            assert!(success);

            // Get wallet IDs
            let mut wallet_ids_out: *mut u8 = ptr::null_mut();
            let mut count_out: usize = 0;

            let success = wallet_manager_get_wallet_ids(
                manager,
                &mut wallet_ids_out,
                &mut count_out,
                &mut error,
            );
            assert!(success);

            // Get account count
            let count = managed_wallet_get_account_count(manager, wallet_ids_out, &mut error);

            // Should have at least the accounts we created
            assert!(count >= 5); // 3 BIP44 + 1 BIP32 + 1 CoinJoin
            assert_eq!(error.code, FFIErrorCode::Success);

            // Clean up
            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);
        }
    }

    #[test]
    fn test_managed_account_getters() {
        unsafe {
            let mut error = FFIError::default();

            // Create wallet manager
            let manager = wallet_manager_create(FFINetwork::Testnet, &mut error);
            assert!(!manager.is_null());
            assert_eq!(error.code, FFIErrorCode::Success);

            // Add a wallet with default accounts
            let mnemonic = CString::new(TEST_MNEMONIC).unwrap();

            let success = wallet_manager_add_wallet_from_mnemonic_with_options(
                manager,
                mnemonic.as_ptr(),
                ptr::null(),
                &mut error,
            );
            assert!(success);
            assert_eq!(error.code, FFIErrorCode::Success);

            // Get wallet IDs
            let mut wallet_ids_out: *mut u8 = ptr::null_mut();
            let mut count_out: usize = 0;

            let success = wallet_manager_get_wallet_ids(
                manager,
                &mut wallet_ids_out,
                &mut count_out,
                &mut error,
            );
            assert!(success);
            assert_eq!(count_out, 1);
            assert!(!wallet_ids_out.is_null());

            // Get a managed account
            let result = managed_wallet_get_account(
                manager,
                wallet_ids_out,
                0,
                FFIAccountKind::StandardBIP44,
            );

            assert!(!result.account.is_null());
            assert_eq!(result.error_code, 0);
            assert!(result.error_message.is_null());

            let account = result.account;

            // Test get_network
            let network = managed_core_account_get_network(account);
            assert_eq!(network, FFINetwork::Testnet);

            // Test get_account_type
            let mut index_out: c_uint = 999; // Initialize with unexpected value
            let account_type = managed_core_account_get_account_type(account, &mut index_out);
            assert_eq!(account_type, FFIAccountKind::StandardBIP44);
            assert_eq!(index_out, 0);

            // Test get_balance
            let mut balance_out = crate::types::FFIBalance {
                confirmed: 999,
                unconfirmed: 999,
                immature: 999,
                locked: 999,
                total: 999,
            };
            let success = managed_core_account_get_balance(account, &mut balance_out);
            assert!(success);
            // Initially, balance should be 0
            assert_eq!(balance_out.confirmed, 0);
            assert_eq!(balance_out.unconfirmed, 0);
            assert_eq!(balance_out.immature, 0);
            assert_eq!(balance_out.locked, 0);
            assert_eq!(balance_out.total, 0);

            // Test get_transaction_count (only available with the
            // `keep-finalized-transactions` feature; without it the function
            // is not exposed because chainlocked records are pruned and the
            // count would be incomplete)
            #[cfg(feature = "keep-finalized-transactions")]
            {
                let tx_count = managed_core_account_get_transaction_count(account);
                assert_eq!(tx_count, 0); // Initially no transactions
            }

            // Test get_utxo_count
            let utxo_count = managed_core_account_get_utxo_count(account);
            assert_eq!(utxo_count, 0); // Initially no UTXOs

            // Test get_parent_wallet_id
            let parent_id = managed_core_account_get_parent_wallet_id(wallet_ids_out);
            assert_eq!(parent_id, wallet_ids_out); // Should return the same pointer

            // Clean up
            managed_core_account_free(account);
            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);
        }
    }

    #[test]
    fn test_managed_account_getter_edge_cases() {
        unsafe {
            // Test null account for get_network
            let network = managed_core_account_get_network(ptr::null());
            assert_eq!(network, FFINetwork::Mainnet);

            let mut index_out: c_uint = 0;
            let account_type = managed_core_account_get_account_type(ptr::null(), &mut index_out);
            assert_eq!(account_type, FFIAccountKind::StandardBIP44); // Default type

            #[cfg(feature = "keep-finalized-transactions")]
            {
                let tx_count = managed_core_account_get_transaction_count(ptr::null());
                assert_eq!(tx_count, 0);
            }

            let utxo_count = managed_core_account_get_utxo_count(ptr::null());
            assert_eq!(utxo_count, 0);

            // Test new getters with null account
            let index = managed_core_account_get_index(ptr::null());
            assert_eq!(index, 0);

            // Test null balance_out
            let mut error = FFIError::default();
            let manager = wallet_manager_create(FFINetwork::Testnet, &mut error);
            assert!(!manager.is_null());

            // Add a wallet
            let mnemonic = CString::new(TEST_MNEMONIC).unwrap();

            let success = wallet_manager_add_wallet_from_mnemonic_with_options(
                manager,
                mnemonic.as_ptr(),
                ptr::null(),
                &mut error,
            );
            assert!(success);

            // Get wallet IDs
            let mut wallet_ids_out: *mut u8 = ptr::null_mut();
            let mut count_out: usize = 0;

            let success = wallet_manager_get_wallet_ids(
                manager,
                &mut wallet_ids_out,
                &mut count_out,
                &mut error,
            );
            assert!(success);

            // Get an account
            let result = managed_wallet_get_account(
                manager,
                wallet_ids_out,
                0,
                FFIAccountKind::StandardBIP44,
            );
            assert!(!result.account.is_null());

            // Test balance with null output
            let success = managed_core_account_get_balance(result.account, ptr::null_mut());
            assert!(!success);

            // Clean up
            managed_core_account_free(result.account);
            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);
        }
    }

    #[test]
    fn test_managed_account_address_pools() {
        unsafe {
            let mut error = FFIError::default();

            // Create wallet manager
            let mut manager = wallet_manager_create(FFINetwork::Testnet, &mut error);
            assert!(!manager.is_null());
            assert_eq!(error.code, FFIErrorCode::Success);

            // Add a wallet with default accounts
            let mnemonic = CString::new(TEST_MNEMONIC).unwrap();

            let success = wallet_manager_add_wallet_from_mnemonic_with_options(
                manager,
                mnemonic.as_ptr(),
                ptr::null(),
                &mut error,
            );
            assert!(success);
            assert_eq!(error.code, FFIErrorCode::Success);

            // Get wallet IDs
            let mut wallet_ids_out: *mut u8 = ptr::null_mut();
            let mut count_out: usize = 0;

            let success = wallet_manager_get_wallet_ids(
                manager,
                &mut wallet_ids_out,
                &mut count_out,
                &mut error,
            );
            assert!(success);
            assert_eq!(count_out, 1);
            assert!(!wallet_ids_out.is_null());

            // Get a standard BIP44 managed account
            let result = managed_wallet_get_account(
                manager,
                wallet_ids_out,
                0,
                FFIAccountKind::StandardBIP44,
            );

            assert!(!result.account.is_null());
            assert_eq!(result.error_code, 0);

            let account = result.account;

            // Test get_index
            let index = managed_core_account_get_index(account);
            assert_eq!(index, 0);

            // Test get_external_address_pool
            let external_pool = managed_core_account_get_external_address_pool(account);
            assert!(!external_pool.is_null());

            // Test get_internal_address_pool
            let internal_pool = managed_core_account_get_internal_address_pool(account);
            assert!(!internal_pool.is_null());

            // Test get_address_pool with External type
            let external_pool2 =
                managed_core_account_get_address_pool(account, FFIAddressPoolType::External);
            assert!(!external_pool2.is_null());

            // Test get_address_pool with Internal type
            let internal_pool2 =
                managed_core_account_get_address_pool(account, FFIAddressPoolType::Internal);
            assert!(!internal_pool2.is_null());

            // Test get_address_pool with Single type (should return null for Standard account)
            let single_pool =
                managed_core_account_get_address_pool(account, FFIAddressPoolType::Single);
            assert!(single_pool.is_null());

            // Clean up address pools
            address_pool_free(external_pool);
            address_pool_free(internal_pool);
            address_pool_free(external_pool2);
            address_pool_free(internal_pool2);

            // Clean up account
            managed_core_account_free(account);

            // Now test with different account types from the same wallet
            // The default wallet should have been created with StandardBIP44 index 0
            // Let's try creating a wallet with CoinJoin accounts first

            // Clean up and start fresh for the second test
            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);

            // Create a new manager
            manager = wallet_manager_create(FFINetwork::Testnet, &mut error);
            assert!(!manager.is_null());

            // Create wallet with CoinJoin account
            let mut options = FFIWalletAccountCreationOptions::default_options();
            options.option_type = FFIAccountCreationOptionType::SpecificAccounts;
            let coinjoin_indices = [0];
            options.coinjoin_indices = coinjoin_indices.as_ptr();
            options.coinjoin_count = coinjoin_indices.len();

            let mnemonic2 = CString::new(TEST_MNEMONIC).unwrap();
            let success = wallet_manager_add_wallet_from_mnemonic_with_options(
                manager,
                mnemonic2.as_ptr(),
                &options,
                &mut error,
            );
            assert!(success);

            // Get wallet IDs
            let success = wallet_manager_get_wallet_ids(
                manager,
                &mut wallet_ids_out,
                &mut count_out,
                &mut error,
            );
            assert!(success);
            assert_eq!(count_out, 1);

            // Get CoinJoin account
            let cj_result =
                managed_wallet_get_account(manager, wallet_ids_out, 0, FFIAccountKind::CoinJoin);
            assert!(!cj_result.account.is_null());

            let cj_account = cj_result.account;

            let cj_external = managed_core_account_get_external_address_pool(cj_account);
            assert!(!cj_external.is_null());

            let cj_internal = managed_core_account_get_internal_address_pool(cj_account);
            assert!(!cj_internal.is_null());

            let cj_single =
                managed_core_account_get_address_pool(cj_account, FFIAddressPoolType::Single);
            assert!(cj_single.is_null());

            // Clean up
            address_pool_free(cj_external);
            address_pool_free(cj_internal);
            managed_core_account_free(cj_account);
            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);
        }
    }

    #[test]
    fn test_address_pool_free_null() {
        unsafe {
            // Should not crash when freeing null
            address_pool_free(ptr::null_mut());
        }
    }

    #[cfg(feature = "keep-finalized-transactions")]
    #[test]
    fn test_free_transactions_null_safety() {
        unsafe {
            managed_core_account_free_transactions(std::ptr::null_mut(), 0);
            managed_core_account_free_transactions(std::ptr::null_mut(), 5);
        }
    }

    #[cfg(feature = "keep-finalized-transactions")]
    /// Helper to create a wallet manager with a default testnet wallet and account.
    /// Returns (manager, wallet_ids_out, wallet_ids_count, account).
    unsafe fn setup_account(
    ) -> (*mut crate::wallet_manager::FFIWalletManager, *mut u8, usize, *mut FFIManagedCoreAccount)
    {
        let mut error = FFIError::default();
        let manager = wallet_manager_create(FFINetwork::Testnet, &mut error);
        assert!(!manager.is_null());

        let mnemonic = CString::new(TEST_MNEMONIC).unwrap();
        let success = wallet_manager_add_wallet_from_mnemonic_with_options(
            manager,
            mnemonic.as_ptr(),
            ptr::null(),
            &mut error,
        );
        assert!(success);

        let mut wallet_ids_out: *mut u8 = ptr::null_mut();
        let mut count_out: usize = 0;
        let success =
            wallet_manager_get_wallet_ids(manager, &mut wallet_ids_out, &mut count_out, &mut error);
        assert!(success);
        assert_eq!(count_out, 1);

        let result =
            managed_wallet_get_account(manager, wallet_ids_out, 0, FFIAccountKind::StandardBIP44);
        assert!(!result.account.is_null());

        (manager, wallet_ids_out, count_out, result.account)
    }

    #[cfg(feature = "keep-finalized-transactions")]
    /// Helper to insert a test `TransactionRecord` into the shared wallet manager state
    /// and return its txid bytes.
    unsafe fn insert_test_transaction(
        manager: *mut crate::wallet_manager::FFIWalletManager,
        wallet_id: *const u8,
        account_index: c_uint,
        account_type: FFIAccountKind,
        label: Option<&str>,
    ) -> [u8; 32] {
        let tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();
        let txid_bytes = txid.to_byte_array();

        let account_type_rust = account_type.to_account_type(account_index).unwrap();

        let mut record = TransactionRecord::new(
            tx,
            account_type_rust,
            TransactionContext::Mempool,
            TransactionType::Standard,
            TransactionDirection::Incoming,
            vec![],
            vec![OutputDetail {
                index: 0,
                role: OutputRole::Received,
                address: None,
                value: 50_000,
            }],
            50_000,
        );
        record.set_fee(226);
        if let Some(l) = label {
            record.set_label(l.to_owned()).unwrap();
        }

        let mut wallet_id_array = [0u8; 32];
        ptr::copy_nonoverlapping(wallet_id, wallet_id_array.as_mut_ptr(), 32);

        let manager_ref = &*manager;
        manager_ref.runtime.block_on(async {
            let mut manager_guard = manager_ref.manager.write().await;
            let wallet_info = manager_guard.get_wallet_info_mut(&wallet_id_array).expect("wallet");
            let mut account = crate::address_pool::get_managed_account_by_type_mut(
                &mut wallet_info.accounts,
                &account_type_rust,
            )
            .expect("account");
            account.transactions_mut().insert(txid, record);
        });

        txid_bytes
    }

    #[cfg(feature = "keep-finalized-transactions")]
    /// Helper to get transactions from an account. Returns (pointer, count).
    unsafe fn get_transactions(
        account: *mut FFIManagedCoreAccount,
    ) -> (*mut FFITransactionRecord, usize) {
        let mut txs_out: *mut FFITransactionRecord = ptr::null_mut();
        let mut txs_count: usize = 0;
        let success = managed_core_account_get_transactions(account, &mut txs_out, &mut txs_count);
        assert!(success);
        (txs_out, txs_count)
    }

    #[cfg(feature = "keep-finalized-transactions")]
    #[test]
    fn test_transaction_label_lifecycle() {
        unsafe {
            let (manager, wallet_ids_out, count_out, account) = setup_account();
            managed_core_account_free(account);

            let txid_bytes = insert_test_transaction(
                manager,
                wallet_ids_out,
                0,
                FFIAccountKind::StandardBIP44,
                Some("Coffee payment"),
            );

            let result = managed_wallet_get_account(
                manager,
                wallet_ids_out,
                0,
                FFIAccountKind::StandardBIP44,
            );
            assert!(!result.account.is_null());
            let account = result.account;
            assert_eq!(managed_core_account_get_transaction_count(account), 1);

            let (txs_out, txs_count) = get_transactions(account);
            assert_eq!(txs_count, 1);
            assert!(!txs_out.is_null());
            let record = &*txs_out;
            assert_eq!(record.txid, txid_bytes);
            assert_eq!(record.net_amount, 50_000);
            assert_eq!(record.fee, 226);
            assert!(!record.label.is_null());
            let label_str = std::ffi::CStr::from_ptr(record.label).to_str().unwrap();
            assert_eq!(label_str, "Coffee payment");
            managed_core_account_free_transactions(txs_out, txs_count);
            managed_core_account_free(account);

            let mut error = FFIError::default();
            let new_label = CString::new("Rent payment").unwrap();
            let success = wallet_manager_set_transaction_label(
                manager,
                wallet_ids_out,
                FFIAccountKind::StandardBIP44,
                0,
                txid_bytes.as_ptr(),
                new_label.as_ptr(),
                &mut error,
            );
            assert!(success);
            assert_eq!(error.code, FFIErrorCode::Success);

            let result = managed_wallet_get_account(
                manager,
                wallet_ids_out,
                0,
                FFIAccountKind::StandardBIP44,
            );
            assert!(!result.account.is_null());
            let account = result.account;
            let (txs_out, txs_count) = get_transactions(account);
            assert_eq!(txs_count, 1);
            let label_str = std::ffi::CStr::from_ptr((*txs_out).label).to_str().unwrap();
            assert_eq!(label_str, "Rent payment");
            managed_core_account_free_transactions(txs_out, txs_count);
            managed_core_account_free(account);

            let success = wallet_manager_set_transaction_label(
                manager,
                wallet_ids_out,
                FFIAccountKind::StandardBIP44,
                0,
                txid_bytes.as_ptr(),
                ptr::null(),
                &mut error,
            );
            assert!(success);

            let result = managed_wallet_get_account(
                manager,
                wallet_ids_out,
                0,
                FFIAccountKind::StandardBIP44,
            );
            assert!(!result.account.is_null());
            let account = result.account;
            let (txs_out, txs_count) = get_transactions(account);
            assert_eq!(txs_count, 1);
            assert!((*txs_out).label.is_null());
            managed_core_account_free_transactions(txs_out, txs_count);
            managed_core_account_free(account);

            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);
        }
    }

    #[cfg(feature = "keep-finalized-transactions")]
    #[test]
    fn test_set_transaction_label_errors() {
        unsafe {
            let mut error = FFIError::default();
            let txid = [0u8; 32];
            let wallet_id = [0u8; 32];
            let label = CString::new("label").unwrap();

            let success = wallet_manager_set_transaction_label(
                ptr::null_mut(),
                wallet_id.as_ptr(),
                FFIAccountKind::StandardBIP44,
                0,
                txid.as_ptr(),
                label.as_ptr(),
                &mut error,
            );
            assert!(!success);
            assert_eq!(error.code, FFIErrorCode::InvalidInput);
            error.clean();

            let (manager, wallet_ids_out, count_out, account) = setup_account();
            managed_core_account_free(account);

            let success = wallet_manager_set_transaction_label(
                manager,
                ptr::null(),
                FFIAccountKind::StandardBIP44,
                0,
                txid.as_ptr(),
                label.as_ptr(),
                &mut error,
            );
            assert!(!success);
            assert_eq!(error.code, FFIErrorCode::InvalidInput);
            error.clean();

            let success = wallet_manager_set_transaction_label(
                manager,
                wallet_ids_out,
                FFIAccountKind::StandardBIP44,
                0,
                ptr::null(),
                label.as_ptr(),
                &mut error,
            );
            assert!(!success);
            assert_eq!(error.code, FFIErrorCode::InvalidInput);
            error.clean();

            let unknown_wallet_id = [0u8; 32];
            let fake_txid_for_unknown_wallet = [0xaau8; 32];
            let success = wallet_manager_set_transaction_label(
                manager,
                unknown_wallet_id.as_ptr(),
                FFIAccountKind::StandardBIP44,
                0,
                fake_txid_for_unknown_wallet.as_ptr(),
                label.as_ptr(),
                &mut error,
            );
            assert!(!success);
            assert_eq!(error.code, FFIErrorCode::NotFound);
            error.clean();

            let fake_txid = [0xffu8; 32];
            let success = wallet_manager_set_transaction_label(
                manager,
                wallet_ids_out,
                FFIAccountKind::StandardBIP44,
                0,
                fake_txid.as_ptr(),
                label.as_ptr(),
                &mut error,
            );
            assert!(!success);
            assert_eq!(error.code, FFIErrorCode::NotFound);
            error.clean();

            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);
        }
    }

    #[cfg(feature = "keep-finalized-transactions")]
    #[test]
    fn test_ffi_transaction_record_roundtrip() {
        let mut records = Vec::new();

        // First record: with sub-allocations
        let output_slice = vec![FFIOutputDetail {
            index: 0,
            role: FFIOutputRole::Received,
            value: 0,
            address: std::ptr::null_mut(),
        }]
        .into_boxed_slice();
        // Create input details
        let input_slice = vec![FFIInputDetail {
            index: 0,
            value: 0,
            address: CString::new("XtestAddress123").unwrap().into_raw(),
        }]
        .into_boxed_slice();
        // Create tx data
        let tx_slice = vec![0u8; 10].into_boxed_slice();

        let r0 = FFITransactionRecord {
            txid: [0xaa; 32],
            net_amount: 50000,
            context: FFITransactionContext {
                context_type: FFITransactionContextType::Mempool,
                block_info: FFIBlockInfo::empty(),
                islock_data: std::ptr::null(),
                islock_len: 0,
            },
            transaction_type: FFITransactionType::Standard,
            direction: FFITransactionDirection::Incoming,
            fee: 226,
            account_type: FFIAccountType {
                kind: FFIAccountKind::StandardBIP44,
                index: 0,
                index_secondary: -1,
                identity_user: std::ptr::null(),
                identity_friend: std::ptr::null(),
                key_class: -1,
            },
            input_details_count: input_slice.len(),
            input_details: Box::into_raw(input_slice) as *mut FFIInputDetail,
            output_details_count: output_slice.len(),
            output_details: Box::into_raw(output_slice) as *mut FFIOutputDetail,
            tx_len: tx_slice.len(),
            tx_data: Box::into_raw(tx_slice) as *mut u8,

            // Create label
            label: CString::new("Payment for coffee").unwrap().into_raw(),
            special_transaction_payload: std::ptr::null_mut(),
        };

        // Second record: empty sub-arrays
        let r1 = FFITransactionRecord {
            txid: [0xbb; 32],
            net_amount: -10000,
            context: FFITransactionContext {
                context_type: FFITransactionContextType::Mempool,
                block_info: FFIBlockInfo::empty(),
                islock_data: std::ptr::null(),
                islock_len: 0,
            },
            transaction_type: FFITransactionType::Standard,
            direction: FFITransactionDirection::Outgoing,
            fee: 0,
            account_type: FFIAccountType {
                kind: FFIAccountKind::StandardBIP44,
                index: 0,
                index_secondary: -1,
                identity_user: std::ptr::null(),
                identity_friend: std::ptr::null(),
                key_class: -1,
            },
            input_details: std::ptr::null_mut(),
            input_details_count: 0,
            output_details: std::ptr::null_mut(),
            output_details_count: 0,
            tx_data: std::ptr::null_mut(),
            tx_len: 0,
            label: std::ptr::null_mut(),
            special_transaction_payload: std::ptr::null_mut(),
        };

        records.push(r0);
        records.push(r1);

        let count = records.len();
        let records = records.into_boxed_slice();
        let records_ptr = Box::into_raw(records) as *mut FFITransactionRecord;

        // Free should not crash
        unsafe {
            managed_core_account_free_transactions(records_ptr, count);
        }
    }

    /// Masternode-registration transaction wrapping the mainnet-shape
    /// ProRegTx payload fixture (service `54.148.58.128:9999`).
    fn proreg_transaction() -> Transaction {
        use dashcore::blockdata::transaction::special_transaction::TransactionPayload;

        Transaction {
            version: 3,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: Some(TransactionPayload::ProviderRegistrationPayloadType(
                crate::special_payload::mainnet_shape_proreg_payload(),
            )),
        }
    }

    /// A provider transaction whose payload didn't decode (here a truncated
    /// ProUpServTx, kept as raw bytes) reaches C as the raw type with no
    /// typed pointer, so a consumer switching on `payload_type` never
    /// dereferences a null provider struct.
    #[test]
    fn test_transaction_record_reports_undecoded_provider_payload_as_raw() {
        use dashcore::blockdata::transaction::special_transaction::TransactionPayload;
        use dashcore::consensus::{deserialize, serialize};

        let mut bytes = serialize(&proreg_transaction());
        // Retype the ProRegTx as a ProUpServTx: its payload doesn't decode as one.
        bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
        let tx: Transaction = deserialize(&bytes).expect("decodes with a raw payload");
        assert!(matches!(
            tx.special_transaction_payload,
            Some(TransactionPayload::RawPayloadType(2, _))
        ));
        let record = TransactionRecord::new(
            tx,
            key_wallet::AccountType::ProviderOwnerKeys,
            TransactionContext::Mempool,
            TransactionType::ProviderUpdateService,
            TransactionDirection::Internal,
            vec![],
            vec![],
            0,
        );

        let ffi = FFITransactionRecord::from(&record);
        let payload = unsafe { &*ffi.special_transaction_payload };
        assert_eq!(payload.payload_type, crate::special_payload::FFI_SPECIAL_PAYLOAD_TYPE_RAW);
        assert!(payload.provider_registration.is_null());
        assert!(payload.provider_update_service.is_null());
        assert!(payload.provider_update_registrar.is_null());
        assert!(payload.provider_update_revocation.is_null());
        let tx_data = unsafe { std::slice::from_raw_parts(ffi.tx_data, ffi.tx_len) };
        assert_eq!(tx_data, bytes.as_slice());
    }

    /// Acceptance round-trip for issue #875: a stored `ProRegTx` record
    /// exposes its typed payload — service address included — without the
    /// consumer decoding `tx_data`.
    #[test]
    fn test_transaction_record_exposes_typed_proreg_payload() {
        let tx = proreg_transaction();
        let record = TransactionRecord::new(
            tx,
            key_wallet::AccountType::ProviderOwnerKeys,
            TransactionContext::Mempool,
            TransactionType::ProviderRegistration,
            TransactionDirection::Internal,
            vec![],
            vec![],
            0,
        );

        let ffi = FFITransactionRecord::from(&record);
        assert!(!ffi.special_transaction_payload.is_null());
        let payload = unsafe { &*ffi.special_transaction_payload };
        assert_eq!(payload.payload_type, 1, "DIP-2 type 1 = ProRegTx");
        assert!(!payload.provider_registration.is_null());

        let reg = unsafe { &*payload.provider_registration };
        let service =
            unsafe { std::ffi::CStr::from_ptr(reg.service_address) }.to_str().expect("utf8");
        assert_eq!(service, "54.148.58.128:9999");
        assert_eq!(reg.service_port, 9999);
        let expected_hash =
            hex_conservative::decode_to_array::<20>("70993555a01f7e8d6179d6135b5c56809d2d1d36")
                .expect("hash160");
        assert_eq!(reg.owner_key_hash, expected_hash);
        assert_eq!(reg.voting_key_hash, expected_hash);

        // The raw bytes escape hatch still round-trips alongside the
        // typed payload.
        let tx_bytes = unsafe { std::slice::from_raw_parts(ffi.tx_data, ffi.tx_len) };
        let decoded: Transaction =
            dashcore::consensus::deserialize(tx_bytes).expect("tx_data must stay decodable");
        assert_eq!(decoded.txid().to_byte_array(), ffi.txid);
    }

    /// `managed_core_account_get_special_transactions` surfaces
    /// payload-carrying records from a provider keys account in every
    /// feature configuration (this is how retained `ProRegTx` records
    /// stay queryable without `keep-finalized-transactions`).
    #[test]
    fn test_get_special_transactions_returns_proreg_record() {
        use key_wallet::transaction_checking::BlockInfo;

        unsafe {
            let mut error = FFIError::default();
            let manager = wallet_manager_create(FFINetwork::Testnet, &mut error);
            assert!(!manager.is_null());

            let mnemonic = CString::new(TEST_MNEMONIC).unwrap();
            assert!(wallet_manager_add_wallet_from_mnemonic_with_options(
                manager,
                mnemonic.as_ptr(),
                ptr::null(),
                &mut error,
            ));

            let mut wallet_ids_out: *mut u8 = ptr::null_mut();
            let mut count_out: usize = 0;
            assert!(wallet_manager_get_wallet_ids(
                manager,
                &mut wallet_ids_out,
                &mut count_out,
                &mut error,
            ));
            assert_eq!(count_out, 1);

            // Insert a chainlocked ProRegTx record into the provider
            // owner-keys account plus a payload-less control record.
            let proreg_tx = proreg_transaction();
            let proreg_txid = proreg_tx.txid();
            let plain_tx = Transaction {
                version: 2,
                lock_time: 0,
                input: vec![],
                output: vec![],
                special_transaction_payload: None,
            };
            let account_type_rust = key_wallet::AccountType::ProviderOwnerKeys;
            let block_hash = dashcore::BlockHash::from_byte_array([9u8; 32]);

            let mut wallet_id_array = [0u8; 32];
            ptr::copy_nonoverlapping(wallet_ids_out, wallet_id_array.as_mut_ptr(), 32);

            let manager_ref = &*manager;
            manager_ref.runtime.block_on(async {
                let mut manager_guard = manager_ref.manager.write().await;
                let wallet_info =
                    manager_guard.get_wallet_info_mut(&wallet_id_array).expect("wallet");
                let mut account = crate::address_pool::get_managed_account_by_type_mut(
                    &mut wallet_info.accounts,
                    &account_type_rust,
                )
                .expect("provider owner keys account");
                for (tx, tx_type) in [
                    (proreg_tx.clone(), TransactionType::ProviderRegistration),
                    (plain_tx.clone(), TransactionType::Standard),
                ] {
                    let txid = tx.txid();
                    let record = TransactionRecord::new(
                        tx,
                        account_type_rust,
                        TransactionContext::InChainLockedBlock(BlockInfo::new(
                            100,
                            block_hash,
                            1_700_000_000,
                        )),
                        tx_type,
                        TransactionDirection::Internal,
                        vec![],
                        vec![],
                        0,
                    );
                    account.transactions_mut().insert(txid, record);
                }
            });

            let result = managed_wallet_get_account(
                manager,
                wallet_ids_out,
                0,
                FFIAccountKind::ProviderOwnerKeys,
            );
            assert!(!result.account.is_null());

            let mut txs_out: *mut FFITransactionRecord = ptr::null_mut();
            let mut txs_count: usize = 0;
            assert!(managed_core_account_get_special_transactions(
                result.account,
                &mut txs_out,
                &mut txs_count,
            ));
            assert_eq!(txs_count, 1, "only the payload-carrying record is returned");

            let record = &*txs_out;
            assert_eq!(record.txid, proreg_txid.to_byte_array());
            assert!(!record.special_transaction_payload.is_null());
            let payload = &*record.special_transaction_payload;
            assert_eq!(payload.payload_type, 1);
            let reg = &*payload.provider_registration;
            let service = std::ffi::CStr::from_ptr(reg.service_address).to_str().expect("utf8");
            assert_eq!(service, "54.148.58.128:9999");

            managed_core_account_free_transactions(txs_out, txs_count);
            managed_core_account_free(result.account);
            wallet_manager_free_wallet_ids(wallet_ids_out, count_out);
            wallet_manager_free(manager);
        }
    }
}
