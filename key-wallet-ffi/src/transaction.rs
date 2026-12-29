//! Transaction building and management

use crate::error::{FFIError, FFIErrorCode};
use crate::types::{
    transaction_context_from_ffi, FFIBlockInfo, FFITransactionContextType, FFIWallet,
};
use crate::{check_ptr, FFIWalletManager};
use crate::{deref_ptr, deref_ptr_mut, unwrap_or_return};
use dash_network::ffi::FFINetwork;
use dashcore::blockdata::script::Builder;
use dashcore::ecdsa::EcdsaSecretKey;
use dashcore::{
    consensus, sighash::SighashCache, EcdsaSighashType, Network, OutPoint, Script, ScriptBuf,
    Transaction, TxIn, TxOut, Txid,
};
use key_wallet::wallet::managed_wallet_info::asset_lock_builder::{
    AssetLockFundingType, CreditOutputFunding,
};
use key_wallet::wallet::managed_wallet_info::coin_selection::SelectionStrategy::BranchAndBound;
use key_wallet::wallet::managed_wallet_info::fee::FeeRate;
use key_wallet::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use key_wallet::ChildIndex;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;
use std::slice;
use std::str::FromStr;
// MARK: - Transaction Types

/// Opaque handle for a transaction
pub struct FFITransaction {
    inner: Transaction,
}

/// FFI-compatible transaction input
#[repr(C)]
pub struct FFITxIn {
    /// Transaction ID (32 bytes)
    pub txid: [u8; 32],
    /// Output index
    pub vout: u32,
    /// Script signature length
    pub script_sig_len: u32,
    /// Script signature data pointer
    pub script_sig: *const u8,
    /// Sequence number
    pub sequence: u32,
}

/// FFI-compatible transaction output
#[repr(C)]
pub struct FFITxOut {
    /// Amount in duffs
    pub amount: u64,
    /// Script pubkey length
    pub script_pubkey_len: u32,
    /// Script pubkey data pointer
    pub script_pubkey: *const u8,
}

/// Transaction output for building (legacy structure)
#[repr(C)]
pub struct FFITxOutput {
    pub address: *const c_char,
    pub amount: u64,
}

/// Build and sign a transaction using the wallet's managed info
///
/// This is the recommended way to build transactions. It handles:
/// - UTXO selection using coin selection algorithms
/// - Fee calculation
/// - Change address generation
/// - Transaction signing
///
/// # Safety
///
/// - `manager` must be a valid pointer to an FFIWalletManager
/// - `wallet` must be a valid pointer to an FFIWallet
/// - `account_index` must be a valid BIP44 account index present in the wallet
/// - `outputs` must be a valid pointer to an array of FFITxOutput with at least `outputs_count` elements
/// - `fee_rate` must be a valid variant of FFIFeeRate
/// - `fee_out` must be a valid, non-null pointer to a `u64`; on success it receives the
///   calculated transaction fee in duffs
/// - `tx_bytes_out` must be a valid pointer to store the transaction bytes pointer
/// - `tx_len_out` must be a valid pointer to store the transaction length
/// - `error` must be a valid pointer to an FFIError
/// - The returned transaction bytes must be freed with `transaction_bytes_free`
#[no_mangle]
pub unsafe extern "C" fn wallet_build_and_sign_transaction(
    manager: *const FFIWalletManager,
    wallet: *const FFIWallet,
    account_index: u32,
    outputs: *const FFITxOutput,
    outputs_count: usize,
    fee_per_kb: u64,
    fee_out: *mut u64,
    tx_bytes_out: *mut *mut u8,
    tx_len_out: *mut usize,
    error: *mut FFIError,
) -> bool {
    let manager_ref = deref_ptr!(manager, error);
    let wallet_ref = deref_ptr!(wallet, error);
    check_ptr!(outputs, error);
    check_ptr!(tx_bytes_out, error);
    check_ptr!(tx_len_out, error);
    check_ptr!(fee_out, error);

    if outputs_count == 0 {
        (*error).set(FFIErrorCode::InvalidInput, "At least one output required");
        return false;
    }

    let ffi_outputs = slice::from_raw_parts(outputs, outputs_count);
    let mut outputs = Vec::with_capacity(outputs_count);

    for output in ffi_outputs {
        if output.address.is_null() {
            (*error).set(FFIErrorCode::InvalidInput, "Output address pointer is null");
            return false;
        }

        // Convert address from C string
        let address_str = unwrap_or_return!(CStr::from_ptr(output.address).to_str(), error);

        // Parse address using dashcore
        let address = unwrap_or_return!(dashcore::Address::from_str(address_str), error);

        outputs.push((address, output.amount));
    }

    let wallet_id = wallet_ref.inner().wallet_id;
    let account_index = unwrap_or_return!(ChildIndex::new(account_index), error);

    unsafe {
        manager_ref.runtime.block_on(async {
            let mut manager = manager_ref.manager.write().await;

            let (transaction, fee) = unwrap_or_return!(
                manager
                    .build_and_sign_transaction(
                        &wallet_id,
                        &[AccountTypePreference::BIP44],
                        account_index,
                        outputs,
                        FeeRate::new(fee_per_kb),
                        BranchAndBound
                    )
                    .await,
                error
            );
            *fee_out = fee;

            // Serialize the transaction
            let serialized = consensus::serialize(&transaction);
            let size = serialized.len();

            let boxed = serialized.into_boxed_slice();
            let tx_bytes = Box::into_raw(boxed) as *mut u8;

            *tx_bytes_out = tx_bytes;
            *tx_len_out = size;

            (*error).clean();
            true
        })
    }
}

// Transaction context for checking
// FFITransactionContextType is imported from types module at the top
/// Transaction check result
#[repr(C)]
pub struct FFITransactionCheckResult {
    /// Whether the transaction belongs to the wallet
    pub is_relevant: bool,
    /// Total amount received
    pub total_received: u64,
    /// Total amount sent
    pub total_sent: u64,
    /// Number of affected accounts
    pub affected_accounts_count: u32,
}

/// Check if a transaction belongs to the wallet using ManagedWalletInfo
///
/// # Safety
///
/// - `wallet` must be a valid mutable pointer to an FFIWallet
/// - `tx_bytes` must be a valid pointer to transaction bytes with at least `tx_len` bytes
/// - `result_out` must be a valid pointer to store the result
/// - `error` must be a valid pointer to an FFIError
#[no_mangle]
pub unsafe extern "C" fn wallet_check_transaction(
    wallet: *mut FFIWallet,
    tx_bytes: *const u8,
    tx_len: usize,
    context_type: FFITransactionContextType,
    block_info: FFIBlockInfo,
    islock_data: *const u8,
    islock_len: usize,
    update_state: bool,
    result_out: *mut FFITransactionCheckResult,
    error: *mut FFIError,
) -> bool {
    let wallet = deref_ptr_mut!(wallet, error);
    check_ptr!(tx_bytes, error);
    check_ptr!(result_out, error);

    unsafe {
        let tx_slice = slice::from_raw_parts(tx_bytes, tx_len);

        use dashcore::consensus::Decodable;
        let tx =
            unwrap_or_return!(dashcore::Transaction::consensus_decode(&mut &tx_slice[..]), error);

        // Build the transaction context
        let context = unwrap_or_return!(
            transaction_context_from_ffi(context_type, &block_info, islock_data, islock_len),
            error
        );

        // Create a ManagedWalletInfo from the wallet
        use key_wallet::transaction_checking::WalletTransactionChecker;
        use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;

        let mut managed_info = ManagedWalletInfo::from_wallet(wallet.inner(), 0);

        // Check the transaction - wallet is always required now
        let wallet_mut = unwrap_or_return!(wallet.inner_mut(), error);

        // Block on the async check_transaction call
        let check_result = tokio::runtime::Handle::current().block_on(
            managed_info.check_core_transaction(&tx, context, wallet_mut, update_state, true),
        );

        // If we updated state, we need to update the wallet's managed info
        // Note: This would require storing ManagedWalletInfo in FFIWallet
        // For now, we just return the result without persisting changes

        // Fill the result
        *result_out = FFITransactionCheckResult {
            is_relevant: check_result.is_relevant,
            total_received: check_result.total_received,
            total_sent: check_result.total_sent,
            affected_accounts_count: check_result.affected_accounts.len() as u32,
        };

        (*error).clean();
        true
    }
}

/// Free transaction bytes
///
/// # Safety
///
/// - `tx_bytes` must be a valid pointer created by transaction functions or null
/// - After calling this function, the pointer becomes invalid
#[no_mangle]
pub unsafe extern "C" fn transaction_bytes_free(tx_bytes: *mut u8) {
    if !tx_bytes.is_null() {
        unsafe {
            let _ = Box::from_raw(tx_bytes);
        }
    }
}

// MARK: - Transaction Creation

/// Create a new empty transaction
///
/// # Returns
/// - Pointer to FFITransaction on success
/// - NULL on error
#[no_mangle]
pub extern "C" fn transaction_create() -> *mut FFITransaction {
    let tx = Transaction {
        version: 2,
        lock_time: 0,
        input: vec![],
        output: vec![],
        special_transaction_payload: None,
    };

    Box::into_raw(Box::new(FFITransaction {
        inner: tx,
    }))
}

/// Add an input to a transaction
///
/// # Safety
/// - `tx` must be a valid pointer to an FFITransaction
/// - `input` must be a valid pointer to an FFITxIn
///
/// # Returns
/// - 0 on success
/// - -1 on error
#[no_mangle]
pub unsafe extern "C" fn transaction_add_input(
    tx: *mut FFITransaction,
    input: *const FFITxIn,
) -> i32 {
    if tx.is_null() || input.is_null() {
        return -1;
    }

    let tx = &mut *tx;
    let input = &*input;

    // Convert txid
    let txid = match Txid::from_slice(&input.txid) {
        Ok(txid) => txid,
        Err(_) => {
            return -1;
        }
    };

    // Convert script
    let script_sig = if input.script_sig.is_null() || input.script_sig_len == 0 {
        ScriptBuf::new()
    } else {
        let script_slice = slice::from_raw_parts(input.script_sig, input.script_sig_len as usize);
        ScriptBuf::from(script_slice.to_vec())
    };

    let tx_in = TxIn {
        previous_output: OutPoint {
            txid,
            vout: input.vout,
        },
        script_sig,
        sequence: input.sequence,
        witness: Default::default(),
    };

    tx.inner.input.push(tx_in);
    0
}

/// Add an output to a transaction
///
/// # Safety
/// - `tx` must be a valid pointer to an FFITransaction
/// - `output` must be a valid pointer to an FFITxOut
///
/// # Returns
/// - 0 on success
/// - -1 on error
#[no_mangle]
pub unsafe extern "C" fn transaction_add_output(
    tx: *mut FFITransaction,
    output: *const FFITxOut,
) -> i32 {
    if tx.is_null() || output.is_null() {
        return -1;
    }

    let tx = &mut *tx;
    let output = &*output;

    // Convert script
    let script_pubkey = if output.script_pubkey.is_null() || output.script_pubkey_len == 0 {
        return -1;
    } else {
        let script_slice =
            slice::from_raw_parts(output.script_pubkey, output.script_pubkey_len as usize);
        ScriptBuf::from(script_slice.to_vec())
    };

    let tx_out = TxOut {
        value: output.amount,
        script_pubkey,
    };

    tx.inner.output.push(tx_out);
    0
}

/// Get the transaction ID
///
/// # Safety
/// - `tx` must be a valid pointer to an FFITransaction
/// - `txid_out` must be a valid pointer to a buffer of at least 32 bytes
///
/// # Returns
/// - 0 on success
/// - -1 on error
#[no_mangle]
pub unsafe extern "C" fn transaction_get_txid(tx: *const FFITransaction, txid_out: *mut u8) -> i32 {
    if tx.is_null() || txid_out.is_null() {
        return -1;
    }

    let tx = &*tx;
    let txid = tx.inner.txid();

    let txid_bytes = txid.as_byte_array();
    ptr::copy_nonoverlapping(txid_bytes.as_ptr(), txid_out, 32);
    0
}

/// Get transaction ID from raw transaction bytes
///
/// # Safety
/// - `tx_bytes` must be a valid pointer to transaction bytes
/// - `tx_len` must be the correct length of the transaction
/// - `error` must be a valid pointer to an FFIError
///
/// # Returns
/// - Pointer to null-terminated hex string of TXID (must be freed with string_free)
/// - NULL on error
#[no_mangle]
pub unsafe extern "C" fn transaction_get_txid_from_bytes(
    tx_bytes: *const u8,
    tx_len: usize,
    error: *mut FFIError,
) -> *mut c_char {
    check_ptr!(tx_bytes, error);
    let tx_slice = slice::from_raw_parts(tx_bytes, tx_len);
    let tx: Transaction = unwrap_or_return!(consensus::deserialize(tx_slice), error);
    unwrap_or_return!(CString::new(tx.txid().to_string()), error).into_raw()
}

/// Serialize a transaction
///
/// # Safety
/// - `tx` must be a valid pointer to an FFITransaction
/// - `out_buf` can be NULL to get size only
/// - `out_len` must be a valid pointer to store the size
///
/// # Returns
/// - 0 on success
/// - -1 on error
#[no_mangle]
pub unsafe extern "C" fn transaction_serialize(
    tx: *const FFITransaction,
    out_buf: *mut u8,
    out_len: *mut u32,
) -> i32 {
    if tx.is_null() || out_len.is_null() {
        return -1;
    }

    let tx = &*tx;
    let serialized = consensus::serialize(&tx.inner);
    let size = serialized.len() as u32;

    if out_buf.is_null() {
        // Just return size
        *out_len = size;
        return 0;
    }

    let provided_size = *out_len;
    if provided_size < size {
        *out_len = size;
        return -1;
    }

    ptr::copy_nonoverlapping(serialized.as_ptr(), out_buf, serialized.len());
    *out_len = size;
    0
}

/// Deserialize a transaction
///
/// # Safety
/// - `data` must be a valid pointer to serialized transaction data
/// - `len` must be the correct length of the data
///
/// # Returns
/// - Pointer to FFITransaction on success
/// - NULL on error
#[no_mangle]
pub unsafe extern "C" fn transaction_deserialize(data: *const u8, len: u32) -> *mut FFITransaction {
    if data.is_null() {
        return ptr::null_mut();
    }

    let slice = slice::from_raw_parts(data, len as usize);

    match consensus::deserialize::<Transaction>(slice) {
        Ok(tx) => Box::into_raw(Box::new(FFITransaction {
            inner: tx,
        })),
        Err(_) => ptr::null_mut(),
    }
}

/// Destroy a transaction
///
/// # Safety
/// - `tx` must be a valid pointer to an FFITransaction created by transaction functions or null
/// - After calling this function, the pointer becomes invalid
#[no_mangle]
pub unsafe extern "C" fn transaction_destroy(tx: *mut FFITransaction) {
    if !tx.is_null() {
        let _ = Box::from_raw(tx);
    }
}

// MARK: - Transaction Signing

/// Calculate signature hash for an input
///
/// # Safety
/// - `tx` must be a valid pointer to an FFITransaction
/// - `script_pubkey` must be a valid pointer to the script pubkey
/// - `hash_out` must be a valid pointer to a buffer of at least 32 bytes
///
/// # Returns
/// - 0 on success
/// - -1 on error, including a `sighash_type` above 0xff
#[no_mangle]
pub unsafe extern "C" fn transaction_sighash(
    tx: *const FFITransaction,
    input_index: u32,
    script_pubkey: *const u8,
    script_pubkey_len: u32,
    sighash_type: u32,
    hash_out: *mut u8,
) -> i32 {
    // The signature carries only the low byte, so a wider flag would sign
    // a hash nobody can reproduce.
    if tx.is_null() || script_pubkey.is_null() || hash_out.is_null() || sighash_type > 0xff {
        return -1;
    }

    let tx = &*tx;
    let script_slice = slice::from_raw_parts(script_pubkey, script_pubkey_len as usize);
    let script = Script::from_bytes(script_slice);

    let cache = SighashCache::new(&tx.inner);

    match cache.legacy_signature_hash(input_index as usize, script, sighash_type) {
        Ok(hash) => {
            let hash_bytes: &[u8] = hash.as_ref();
            ptr::copy_nonoverlapping(hash_bytes.as_ptr(), hash_out, 32);
            0
        }
        Err(_) => -1,
    }
}

/// Sign a transaction input
///
/// # Safety
/// - `tx` must be a valid pointer to an FFITransaction
/// - `private_key` must be a valid pointer to a 32-byte private key
/// - `script_pubkey` must be a valid pointer to the script pubkey
///
/// # Returns
/// - 0 on success
/// - -1 on error, including a `sighash_type` above 0xff
#[no_mangle]
pub unsafe extern "C" fn transaction_sign_input(
    tx: *mut FFITransaction,
    input_index: u32,
    private_key: *const u8,
    script_pubkey: *const u8,
    script_pubkey_len: u32,
    sighash_type: u32,
) -> i32 {
    if tx.is_null() || private_key.is_null() || script_pubkey.is_null() {
        return -1;
    }

    let tx = &mut *tx;
    let input_index = input_index as usize;

    if input_index >= tx.inner.input.len() {
        return -1;
    }

    // Only the low byte of the type is appended to the signature, and that
    // byte is what the input is verified under.
    if u8::try_from(sighash_type).is_err() {
        return -1;
    }

    // Calculate sighash
    let mut sighash = [0u8; 32];
    if transaction_sighash(
        tx as *const FFITransaction,
        input_index as u32,
        script_pubkey,
        script_pubkey_len,
        sighash_type,
        sighash.as_mut_ptr(),
    ) != 0
    {
        return -1;
    }

    // Parse private key
    let Ok(privkey_bytes) = <[u8; 32]>::try_from(slice::from_raw_parts(private_key, 32)) else {
        return -1;
    };
    let privkey = match EcdsaSecretKey::from_bytes(&privkey_bytes) {
        Ok(k) => k,
        Err(_) => {
            return -1;
        }
    };

    // Sign
    let sig = privkey.sign(&sighash);

    // Build signature script (simplified P2PKH)
    let pubkey = dashcore::PublicKey::new(privkey.public_key());
    tx.inner.input[input_index].script_sig = Builder::new()
        .push_slice(
            dashcore::ecdsa::Signature {
                signature: sig.into(),
                sighash_type: EcdsaSighashType::from_consensus(sighash_type),
            }
            .serialize(),
        )
        .push_key(&pubkey)
        .into_script();
    0
}

// MARK: - Script Utilities

/// Create a P2PKH script pubkey
///
/// # Safety
/// - `pubkey_hash` must be a valid pointer to a 20-byte public key hash
/// - `out_buf` can be NULL to get size only
/// - `out_len` must be a valid pointer to store the size
///
/// # Returns
/// - 0 on success
/// - -1 on error
#[no_mangle]
pub unsafe extern "C" fn script_p2pkh(
    pubkey_hash: *const u8,
    out_buf: *mut u8,
    out_len: *mut u32,
) -> i32 {
    if pubkey_hash.is_null() || out_len.is_null() {
        return -1;
    }

    let hash = <[u8; 20]>::try_from(slice::from_raw_parts(pubkey_hash, 20)).expect("20 bytes");
    let script = ScriptBuf::new_p2pkh(&dashcore::PubkeyHash::from_byte_array(hash));

    let size = script.len() as u32;

    if out_buf.is_null() {
        *out_len = size;
        return 0;
    }

    let provided_size = *out_len;
    if provided_size < size {
        *out_len = size;
        return -1;
    }

    ptr::copy_nonoverlapping(script.as_bytes().as_ptr(), out_buf, script.len());
    *out_len = size;
    0
}

/// Extract public key hash from P2PKH address
///
/// # Safety
/// - `address` must be a valid pointer to a null-terminated C string
/// - `hash_out` must be a valid pointer to a buffer of at least 20 bytes
///
/// # Returns
/// - 0 on success
/// - -1 on error
#[no_mangle]
pub unsafe extern "C" fn address_to_pubkey_hash(
    address: *const c_char,
    network: FFINetwork,
    hash_out: *mut u8,
) -> i32 {
    if address.is_null() || hash_out.is_null() {
        return -1;
    }

    let address_str = match CStr::from_ptr(address).to_str() {
        Ok(s) => s,
        Err(_) => {
            return -1;
        }
    };

    let expected_network: Network = network.into();

    match address_str.parse::<dashcore::Address<_>>() {
        Ok(addr) => {
            if !addr.is_valid_for_network(expected_network) {
                return -1;
            }

            match addr.payload() {
                dashcore::address::Payload::PubkeyHash(hash) => {
                    let hash_bytes = hash.as_byte_array();
                    ptr::copy_nonoverlapping(hash_bytes.as_ptr(), hash_out, 20);
                    0
                }
                _ => -1,
            }
        }
        Err(_) => -1,
    }
}

// MARK: - Asset Lock Transaction

/// The type of funding account used for asset lock key derivation.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FFIAssetLockFundingType {
    /// Identity registration: m/9'/coinType'/5'/0'/index'
    IdentityRegistration = 0,
    /// Identity top-up (bound to a specific identity): m/9'/coinType'/5'/1'/reg_index'/index'
    IdentityTopUp = 1,
    /// Identity top-up (not bound to identity): m/9'/coinType'/5'/1'/index'
    IdentityTopUpNotBound = 2,
    /// Identity invitation: m/9'/coinType'/5'/3'/index'
    IdentityInvitation = 3,
    /// Asset lock address top-up: m/9'/coinType'/5'/4'/index'
    AssetLockAddressTopUp = 4,
    /// Asset lock shielded address top-up: m/9'/coinType'/5'/5'/index'
    AssetLockShieldedAddressTopUp = 5,
}

impl From<FFIAssetLockFundingType> for AssetLockFundingType {
    fn from(ffi: FFIAssetLockFundingType) -> Self {
        match ffi {
            FFIAssetLockFundingType::IdentityRegistration => Self::IdentityRegistration,
            FFIAssetLockFundingType::IdentityTopUp => Self::IdentityTopUp,
            FFIAssetLockFundingType::IdentityTopUpNotBound => Self::IdentityTopUpNotBound,
            FFIAssetLockFundingType::IdentityInvitation => Self::IdentityInvitation,
            FFIAssetLockFundingType::AssetLockAddressTopUp => Self::AssetLockAddressTopUp,
            FFIAssetLockFundingType::AssetLockShieldedAddressTopUp => {
                Self::AssetLockShieldedAddressTopUp
            }
        }
    }
}

/// Which family of accounts a funding source names.
///
/// The discriminant of [`FFIAccountTypePreference`]; the two `Dashpay…` kinds
/// are the ones that read the identity IDs alongside it.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FFIAccountTypePreferenceKind {
    /// The standard transparent account, `m/44'/coinType'/index'`.
    BIP44 = 0,
    /// The legacy standard account, `m/index'`.
    BIP32 = 1,
    /// Mixed CoinJoin funds. Asset locks accept these only as the *sole*
    /// source, and only in drain mode — pooling mixed outputs with transparent
    /// ones in one transaction links them and undoes the mixing.
    ///
    /// `wallet_build_and_sign_asset_lock_transaction` never drains, so this
    /// kind always fails there; it exists for the drain entry points.
    CoinJoin = 2,
    /// One contact's receiving account, named by both identity IDs.
    DashpayFriendshipReceivingFunds = 3,
    /// Every receiving account of one identity; reads `user_identity_id` only.
    DashpayIdentityReceivingFunds = 4,
    /// Every DashPay receiving account this wallet can sign for. Ignores both
    /// identity ID fields.
    AllDashpayReceivingFunds = 5,
}

/// A funding source offered to an asset lock's coin selection.
///
/// `kind` selects the family; the identity IDs are read only by the kinds that
/// name one (see [`FFIAccountTypePreferenceKind`]) and may be left zeroed
/// otherwise.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FFIAccountTypePreference {
    /// Which family of accounts this source names.
    pub kind: FFIAccountTypePreferenceKind,
    /// The local identity whose accounts to draw from. Read by
    /// `DashpayFriendshipReceivingFunds` and `DashpayIdentityReceivingFunds`.
    pub user_identity_id: [u8; 32],
    /// The contact on the other side of the friendship. Read by
    /// `DashpayFriendshipReceivingFunds` only.
    pub friend_identity_id: [u8; 32],
}

impl From<FFIAccountTypePreference> for AccountTypePreference {
    fn from(ffi: FFIAccountTypePreference) -> Self {
        match ffi.kind {
            FFIAccountTypePreferenceKind::BIP44 => Self::BIP44,
            FFIAccountTypePreferenceKind::BIP32 => Self::BIP32,
            FFIAccountTypePreferenceKind::CoinJoin => Self::CoinJoin,
            FFIAccountTypePreferenceKind::DashpayFriendshipReceivingFunds => {
                Self::DashpayFriendshipReceivingFunds {
                    user_identity_id: ffi.user_identity_id,
                    friend_identity_id: ffi.friend_identity_id,
                }
            }
            FFIAccountTypePreferenceKind::DashpayIdentityReceivingFunds => {
                Self::DashpayIdentityReceivingFunds {
                    user_identity_id: ffi.user_identity_id,
                }
            }
            FFIAccountTypePreferenceKind::AllDashpayReceivingFunds => {
                Self::AllDashpayReceivingFunds
            }
        }
    }
}

/// Build and sign an asset lock transaction for Core to Platform transfers.
///
/// Creates a special transaction (type 8) with `AssetLockPayload` that locks
/// Dash for Platform credits. Derives one unique private key per credit output
/// from the specified funding account types.
///
/// Funding is POOLED across the caller's `funding_sources`: coin selection
/// draws from the union of those accounts' UTXOs, so a lock no longer needs the
/// whole amount sitting in one account. Which accounts to pool is the caller's
/// policy — this layer applies no default and never widens the list — so a
/// client that wants only the primary transparent balance passes a single
/// `BIP44` source and gets exactly the pre-pooling behavior.
///
/// # Parameters
///
/// - `funding_sources`: Array of `funding_sources_count` accounts to fund from,
///   in priority order. The FIRST source supplies the change address, so pass
///   the account that should receive change first. At least one is required.
///   A single source is strict — it fails if the wallet has no such account —
///   while a list of two or more skips the sources this wallet has nothing for
///   and fails only if none of them funds anything. This entry point builds a
///   non-drain lock, so `CoinJoin` is rejected here even as the sole source:
///   mixed funds can only back a drain.
/// - `funding_sources_count`: Number of entries in `funding_sources`.
/// - `account_index`: Index addressing the standard families (BIP44, BIP32,
///   CoinJoin). DashPay sources span their own indices and ignore it.
/// - `funding_types`: Array of `credit_outputs_count` funding account types,
///   one per credit output (registration, top-up, invitation, etc.)
/// - `identity_indices`: Array of `credit_outputs_count` identity indices.
///   Only used for `IdentityTopUp` entries; ignored for other funding types.
/// - `private_keys_out`: Caller-allocated array of `credit_outputs_count` × 32-byte
///   buffers. On success, each `private_keys_out[i]` receives the one-time private
///   key corresponding to `credit_output_scripts[i]`.
///
/// # Safety
///
/// - All pointer parameters must be valid and non-null
/// - `funding_sources` must have at least `funding_sources_count` elements
/// - Every `funding_sources[i].kind` must be a declared
///   [`FFIAccountTypePreferenceKind`] discriminant (`0..=5`). Reading any other
///   value as that enum is undefined behavior, so it cannot be rejected here —
///   pass the generated C enum rather than a cast integer.
/// - All other parallel arrays must have at least `credit_outputs_count` elements
/// - `private_keys_out` must point to an array of `credit_outputs_count` × `[u8; 32]` buffers
/// - Caller must free `tx_bytes_out` with `transaction_bytes_free`
#[no_mangle]
pub unsafe extern "C" fn wallet_build_and_sign_asset_lock_transaction(
    manager: *const FFIWalletManager,
    wallet: *const FFIWallet,
    funding_sources: *const FFIAccountTypePreference,
    funding_sources_count: usize,
    account_index: u32,
    funding_types: *const FFIAssetLockFundingType,
    identity_indices: *const u32,
    credit_output_scripts: *const *const u8,
    credit_output_script_lens: *const usize,
    credit_output_amounts: *const u64,
    credit_outputs_count: usize,
    fee_per_kb: u64,
    fee_out: *mut u64,
    tx_bytes_out: *mut *mut u8,
    tx_len_out: *mut usize,
    private_keys_out: *mut [u8; 32],
    error: *mut FFIError,
) -> bool {
    check_ptr!(manager, error);
    check_ptr!(wallet, error);
    check_ptr!(funding_sources, error);
    check_ptr!(funding_types, error);
    check_ptr!(identity_indices, error);
    check_ptr!(credit_output_scripts, error);
    check_ptr!(credit_output_script_lens, error);
    check_ptr!(credit_output_amounts, error);
    check_ptr!(tx_bytes_out, error);
    check_ptr!(tx_len_out, error);
    check_ptr!(fee_out, error);
    check_ptr!(private_keys_out, error);

    if credit_outputs_count == 0 {
        (*error).set(FFIErrorCode::InvalidInput, "At least one credit output required");
        return false;
    }

    // No implicit default: an empty list would mean `AccountTypePreference::DEFAULT`
    // one layer down, which is this layer picking the caller's funding policy.
    if funding_sources_count == 0 {
        (*error).set(FFIErrorCode::InvalidInput, "At least one funding source required");
        return false;
    }

    unsafe {
        let manager_ref = &*manager;
        let wallet_ref = &*wallet;

        let scripts_slice = slice::from_raw_parts(credit_output_scripts, credit_outputs_count);
        let lens_slice = slice::from_raw_parts(credit_output_script_lens, credit_outputs_count);
        let amounts_slice = slice::from_raw_parts(credit_output_amounts, credit_outputs_count);
        let funding_types_slice = slice::from_raw_parts(funding_types, credit_outputs_count);
        let identity_indices_slice = slice::from_raw_parts(identity_indices, credit_outputs_count);

        let funding_sources: Vec<AccountTypePreference> =
            slice::from_raw_parts(funding_sources, funding_sources_count)
                .iter()
                .map(|&source| source.into())
                .collect();

        let account_index = unwrap_or_return!(ChildIndex::new(account_index), error);

        // Convert FFI arrays to domain types
        let mut fundings = Vec::with_capacity(credit_outputs_count);
        for i in 0..credit_outputs_count {
            if scripts_slice[i].is_null() {
                (*error).set(
                    FFIErrorCode::InvalidInput,
                    &format!("Credit output script {} is null", i),
                );
                return false;
            }
            let script_bytes = slice::from_raw_parts(scripts_slice[i], lens_slice[i]);
            fundings.push(CreditOutputFunding {
                output: TxOut {
                    value: amounts_slice[i],
                    script_pubkey: ScriptBuf::from(script_bytes.to_vec()),
                },
                funding_type: funding_types_slice[i].into(),
                identity_index: unwrap_or_return!(
                    ChildIndex::new(identity_indices_slice[i]),
                    error
                ),
            });
        }

        manager_ref.runtime.block_on(async {
            let mut manager = manager_ref.manager.write().await;
            let wallet_id = wallet_ref.inner().wallet_id;

            let managed_wallet = unwrap_or_return!(manager.get_wallet_info_mut(&wallet_id), error);

            let result = unwrap_or_return!(managed_wallet.build_asset_lock(
                wallet_ref.inner(),
                &funding_sources,
                account_index,
                fundings,
                fee_per_kb,
                false,
            ).await, error);

            // Write outputs
            *fee_out = result.fee;

            // `build_asset_lock` always returns private keys; the signer-variant
            // path uses a different FFI entry point.
            let private_keys = match &result.keys {
                key_wallet::wallet::managed_wallet_info::asset_lock_builder::AssetLockCreditKeys::Private(k) => k,
                key_wallet::wallet::managed_wallet_info::asset_lock_builder::AssetLockCreditKeys::Public(_) => {
                    (*error).set(FFIErrorCode::WalletError, "Unexpected public-key result from build_asset_lock");
                    return false;
                }
            };
            let keys_out = slice::from_raw_parts_mut(private_keys_out, credit_outputs_count);
            for (i, key) in private_keys.iter().enumerate() {
                if i < keys_out.len() {
                    keys_out[i] = *key;
                }
            }

            let serialized = consensus::serialize(&result.transaction);
            let size = serialized.len();
            let boxed = serialized.into_boxed_slice();
            *tx_bytes_out = Box::into_raw(boxed) as *mut u8;
            *tx_len_out = size;

            (*error).clean();
            true
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dashcore::ecdsa::EcdsaSignature;

    #[test]
    fn script_p2pkh_is_dup_hash160_push_equalverify_checksig() {
        let hash = [0x11u8; 20];
        let mut out = [0u8; 25];
        let mut len = out.len() as u32;
        assert_eq!(unsafe { script_p2pkh(hash.as_ptr(), out.as_mut_ptr(), &mut len) }, 0);
        assert_eq!(len, 25);
        assert_eq!(out[..3], [0x76, 0xa9, 0x14]);
        assert_eq!(out[3..23], hash);
        assert_eq!(out[23..], [0x88, 0xac]);
    }

    /// A type that fits in a byte signs, and the scriptSig carries that byte
    /// with a signature over the sighash computed under it; a wider type is
    /// refused.
    #[test_case::test_case(0x01, true ; "all")]
    #[test_case::test_case(0x81, true ; "all anyone can pay")]
    #[test_case::test_case(0x04, true ; "non-standard")]
    #[test_case::test_case(0x101, false ; "all with a high bit")]
    #[test_case::test_case(0xffff_ff81, false ; "all anyone can pay with high bits")]
    fn sign_input_appends_the_sighash_type_it_signed(sighash_type: u32, ok: bool) {
        let secret = [0x42u8; 32];
        let pubkey = EcdsaSecretKey::from_bytes(&secret).unwrap().public_key();
        let script_pubkey = ScriptBuf::new_p2pkh(&dashcore::PublicKey::new(pubkey).pubkey_hash());

        unsafe {
            let tx = transaction_create();
            let input = FFITxIn {
                txid: [1; 32],
                vout: 0,
                script_sig_len: 0,
                script_sig: ptr::null(),
                sequence: u32::MAX,
            };
            assert_eq!(transaction_add_input(tx, &input), 0);

            let signed = transaction_sign_input(
                tx,
                0,
                secret.as_ptr(),
                script_pubkey.as_bytes().as_ptr(),
                script_pubkey.len() as u32,
                sighash_type,
            );
            assert_eq!(signed == 0, ok);

            if ok {
                let mut pushes = (&(*tx).inner.input)[0]
                    .script_sig
                    .instructions()
                    .map(|i| i.unwrap().push_bytes().unwrap().as_bytes().to_vec());
                let sig = pushes.next().unwrap();
                let (&hash_ty, der) = sig.split_last().unwrap();
                assert_eq!(hash_ty as u32, sighash_type);
                assert_eq!(pushes.next().unwrap(), pubkey.to_compressed());
                assert_eq!(pushes.next(), None);

                let mut sighash = [0u8; 32];
                assert_eq!(
                    transaction_sighash(
                        tx,
                        0,
                        script_pubkey.as_bytes().as_ptr(),
                        script_pubkey.len() as u32,
                        hash_ty as u32,
                        sighash.as_mut_ptr(),
                    ),
                    0
                );
                let sig = EcdsaSignature::from_der(der).unwrap();
                pubkey.verify(&sighash, sig).unwrap();
            }

            transaction_destroy(tx);
        }
    }

    fn preference(kind: FFIAccountTypePreferenceKind) -> FFIAccountTypePreference {
        FFIAccountTypePreference {
            kind,
            user_identity_id: [7u8; 32],
            friend_identity_id: [9u8; 32],
        }
    }

    #[test]
    fn sighash_rejects_flags_wider_than_a_byte() {
        let tx = FFITransaction {
            inner: Transaction {
                version: 2,
                lock_time: 0,
                input: vec![TxIn::default()],
                output: vec![TxOut::default()],
                special_transaction_payload: None,
            },
        };
        let script = [0x51u8];
        let sighash = |flag: u32| {
            let mut out = [0u8; 32];
            let ret =
                unsafe { transaction_sighash(&tx, 0, script.as_ptr(), 1, flag, out.as_mut_ptr()) };
            (ret, out)
        };

        assert_eq!(sighash(0x01).0, 0);
        assert_eq!(sighash(0xff).0, 0);
        assert_eq!(sighash(0x100).0, -1);
        assert_eq!(sighash(0x181).0, -1);
    }

    /// Every kind must map to its own preference. A transposed arm here would
    /// silently fund an asset lock from an account the caller did not name —
    /// and the build would succeed, so nothing downstream would catch it.
    #[test]
    fn every_funding_source_kind_maps_to_its_own_preference() {
        use FFIAccountTypePreferenceKind as Kind;

        assert_eq!(
            AccountTypePreference::from(preference(Kind::BIP44)),
            AccountTypePreference::BIP44
        );
        assert_eq!(
            AccountTypePreference::from(preference(Kind::BIP32)),
            AccountTypePreference::BIP32
        );
        assert_eq!(
            AccountTypePreference::from(preference(Kind::CoinJoin)),
            AccountTypePreference::CoinJoin
        );
        assert_eq!(
            AccountTypePreference::from(preference(Kind::AllDashpayReceivingFunds)),
            AccountTypePreference::AllDashpayReceivingFunds
        );
    }

    /// The identity IDs ride alongside the tag rather than inside it, so the
    /// kinds that read them must read the right ones — and a friendship source
    /// must not collapse to the whole-identity one.
    #[test]
    fn dashpay_sources_carry_the_identity_ids_they_name() {
        use FFIAccountTypePreferenceKind as Kind;

        assert_eq!(
            AccountTypePreference::from(preference(Kind::DashpayFriendshipReceivingFunds)),
            AccountTypePreference::DashpayFriendshipReceivingFunds {
                user_identity_id: [7u8; 32],
                friend_identity_id: [9u8; 32],
            }
        );
        assert_eq!(
            AccountTypePreference::from(preference(Kind::DashpayIdentityReceivingFunds)),
            AccountTypePreference::DashpayIdentityReceivingFunds {
                user_identity_id: [7u8; 32],
            }
        );
    }
}
