//! Error handling for FFI interface

use key_wallet::transaction_checking::PlatformAccountConversionError;
use key_wallet::wallet::managed_wallet_info::asset_lock_builder::AssetLockError;
use key_wallet::wallet::managed_wallet_info::transaction_builder::BuilderError;
use std::ffi::CString;
use std::os::raw::c_char;
use std::str::Utf8Error;
use std::{ffi, io, ptr};

/// Dereference a raw `*const` pointer as `&T`, or early-return after writing
/// `InvalidInput` into `*error`. The two-arg form returns `Default::default()`.
#[macro_export]
macro_rules! deref_ptr {
    ($ptr:expr, $error:expr, $return_value:expr) => {{
        (*$error).clean();

        if $ptr.is_null() {
            return {
                (*$error).set(
                    $crate::error::FFIErrorCode::InvalidInput,
                    &format!("{} ptr is null", stringify!($ptr)),
                );
                $return_value
            };
        }
        unsafe { &*$ptr }
    }};

    ($ptr:expr, $error:expr) => {{
        (*$error).clean();

        if $ptr.is_null() {
            return {
                (*$error).set(
                    $crate::error::FFIErrorCode::InvalidInput,
                    &format!("{} ptr is null", stringify!($ptr)),
                );
                Default::default()
            };
        }
        unsafe { &*$ptr }
    }};
}

/// Mutable variant of [`deref_ptr!`]: yields `&mut T` on success, otherwise
/// sets `*error` to `InvalidInput` and early-returns.
#[macro_export]
macro_rules! deref_ptr_mut {
    ($ptr:expr, $error:expr, $return_value:expr) => {{
        (*$error).clean();

        if $ptr.is_null() {
            return {
                (*$error).set(
                    $crate::error::FFIErrorCode::InvalidInput,
                    &format!("{} ptr is null", stringify!($ptr)),
                );
                $return_value
            };
        }
        unsafe { &mut *$ptr }
    }};

    ($ptr:expr, $error:expr) => {{
        (*$error).clean();

        if $ptr.is_null() {
            return {
                (*$error).set(
                    $crate::error::FFIErrorCode::InvalidInput,
                    &format!("{} ptr is null", stringify!($ptr)),
                );
                Default::default()
            };
        }
        unsafe { &mut *$ptr }
    }};
}

/// Null-check a raw pointer without dereferencing it. On null, sets
/// `*error` to `InvalidInput` and early-returns. Use this for out-parameters
/// where the pointer may point to uninitialized memory and forming a Rust
/// reference would be unsound.
#[macro_export]
macro_rules! check_ptr {
    ($ptr:expr, $error:expr, $return_value:expr) => {{
        (*$error).clean();

        if $ptr.is_null() {
            (*$error).set(
                $crate::error::FFIErrorCode::InvalidInput,
                &format!("{} ptr is null", stringify!($ptr)),
            );
            return $return_value;
        }
    }};

    ($ptr:expr, $error:expr) => {{
        (*$error).clean();

        if $ptr.is_null() {
            (*$error).set(
                $crate::error::FFIErrorCode::InvalidInput,
                &format!("{} ptr is null", stringify!($ptr)),
            );
            return Default::default();
        }
    }};
}

/// Unwrap a `Result`/`Option` via [`FfiErrMapper`], writing any error into
/// `*error` and early-returning. The two-arg form returns `Default::default()`.
#[macro_export]
macro_rules! unwrap_or_return {
    ($expr:expr, $error:expr, $return_value:expr) => {{
        match $crate::error::FfiErrMapper::map_to_ffi_err($expr, &mut *$error) {
            Some(v) => v,
            None => return $return_value,
        }
    }};

    ($expr:expr, $error:expr) => {{
        match $crate::error::FfiErrMapper::map_to_ffi_err($expr, &mut *$error) {
            Some(v) => v,
            None => return Default::default(),
        }
    }};
}

/// Unwrap a `Result`, or return `<$result>::error` with `InvalidInput` and the error's text.
macro_rules! ok_or_invalid_input {
    ($expr:expr, $result:ty) => {
        match $expr {
            Ok(value) => value,
            Err(e) => {
                return <$result>::error($crate::error::FFIErrorCode::InvalidInput, e.to_string())
            }
        }
    };
}
pub(crate) use ok_or_invalid_input;

/// FFI Error code
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FFIErrorCode {
    Success = 0,
    InvalidInput = 1,
    AllocationFailed = 2,
    InvalidMnemonic = 3,
    InvalidDerivationPath = 4,
    InvalidNetwork = 5,
    InvalidAddress = 6,
    InvalidTransaction = 7,
    WalletError = 8,
    SerializationError = 9,
    NotFound = 10,
    InvalidState = 11,
    InternalError = 12,
    NulByteError = 13,
    TransactionBuildingError = 14,
    AssetLockerError = 15,
    PlatformAccountConversionError = 16,
    IOError = 17,
}

/// FFI Error structure
#[repr(C)]
#[derive(Debug)]
pub struct FFIError {
    pub code: FFIErrorCode,
    pub message: *mut c_char,
}

impl FFIError {
    /// # Safety
    ///
    /// This will call FFIError::clean, to ensure message is deallocated
    /// before poinitng to a new string. FFIError::clean Safety consideation apply here.
    pub unsafe fn set(&mut self, code: FFIErrorCode, msg: &str) {
        self.clean();

        self.message = CString::new(msg).unwrap_or_default().into_raw();
        self.code = code;
    }

    /// Returns the error to the default state, deallocating the message if it exists
    ///
    /// # Safety
    ///
    /// The message pointer must have been allocated by this library.
    pub unsafe fn clean(&mut self) {
        self.code = FFIErrorCode::Success;

        if !self.message.is_null() {
            let _ = unsafe { CString::from_raw(self.message) };
            self.message = ptr::null_mut();
        }
    }
}

impl Default for FFIError {
    fn default() -> Self {
        FFIError {
            code: FFIErrorCode::Success,
            message: ptr::null_mut(),
        }
    }
}

pub trait FfiErrMapper<T>: Sized {
    /// Map `self` into an `FFIError` via `FfiErrMapperImpl`, clearing any prior
    /// error message stored in `error` first.
    ///
    /// # Safety
    ///
    /// If `error` currently holds a message pointer, it must have been allocated
    /// by this library; it will be freed before being overwritten.
    unsafe fn map_to_ffi_err(self, error: &mut FFIError) -> Option<T> {
        error.clean();

        self.map_to_ffi_err_impl(error)
    }

    fn map_to_ffi_err_impl(self, err: &mut FFIError) -> Option<T>;
}

impl<T, E> FfiErrMapper<T> for Result<T, E>
where
    E: Into<FFIError>,
{
    fn map_to_ffi_err_impl(self, err: &mut FFIError) -> Option<T> {
        match self {
            Ok(item) => Some(item),
            Err(e) => {
                *err = e.into();
                None
            }
        }
    }
}

impl<T> FfiErrMapper<T> for Option<T> {
    fn map_to_ffi_err_impl(self, err: &mut FFIError) -> Option<T> {
        if self.is_none() {
            err.code = FFIErrorCode::NotFound;
            err.message = CString::new("Item not found").unwrap().into_raw();
        }

        self
    }
}

impl From<key_wallet::Error> for FFIError {
    fn from(value: key_wallet::Error) -> Self {
        use key_wallet::Error;

        let code = match &value {
            Error::InvalidDerivationPath(_) => FFIErrorCode::InvalidDerivationPath,
            Error::InvalidMnemonic(_) => FFIErrorCode::InvalidMnemonic,
            Error::InvalidParameter(_) => FFIErrorCode::InvalidInput,
            Error::InvalidNetwork => FFIErrorCode::InvalidNetwork,
            Error::InvalidAddress(_) => FFIErrorCode::InvalidAddress,
            Error::Serialization(_) => FFIErrorCode::SerializationError,
            Error::InvalidState(_)
            | Error::WatchOnly
            | Error::CoinJoinNotEnabled
            | Error::NoKeySource
            | Error::KeylessWalletRequiresAccountKey {
                ..
            }
            | Error::TruncateBelowChainLock {
                ..
            } => FFIErrorCode::InvalidState,
            Error::Bip32(_)
            | Error::Slip10(_)
            | Error::BLS(_)
            | Error::Base58
            | Error::KeyError(_) => FFIErrorCode::WalletError,
        };

        FFIError {
            code,
            message: CString::new(value.to_string())
                .unwrap_or(
                    CString::new("Rust key_wallet::Error message contains null byte").unwrap(),
                )
                .into_raw(),
        }
    }
}

impl From<key_wallet::bip32::Error> for FFIError {
    fn from(value: key_wallet::bip32::Error) -> Self {
        FFIError {
            code: FFIErrorCode::InvalidInput,
            message: CString::new(value.to_string())
                .unwrap_or(
                    CString::new("Rust key_wallet::bip32::Error message contains null byte")
                        .unwrap(),
                )
                .into_raw(),
        }
    }
}

impl From<key_wallet_manager::WalletError> for FFIError {
    fn from(value: key_wallet_manager::WalletError) -> Self {
        use key_wallet_manager::WalletError;

        let code = match &value {
            WalletError::WalletCreation(_) => FFIErrorCode::WalletError,
            WalletError::WalletNotFound(_) => FFIErrorCode::NotFound,
            WalletError::WalletExists(_) => FFIErrorCode::InvalidState,
            WalletError::InvalidMnemonic(_) => FFIErrorCode::InvalidMnemonic,
            WalletError::AccountCreation(_) => FFIErrorCode::WalletError,
            WalletError::AccountNotFound(_) => FFIErrorCode::NotFound,
            WalletError::AddressGeneration(_) => FFIErrorCode::InvalidAddress,
            WalletError::InvalidNetwork => FFIErrorCode::InvalidNetwork,
            WalletError::InvalidParameter(_) => FFIErrorCode::InvalidInput,
            WalletError::TransactionBuild(_) => FFIErrorCode::InvalidTransaction,
            WalletError::InsufficientFunds
            | WalletError::TruncateBelowChainLock {
                ..
            }
            | WalletError::Unsupported(_) => FFIErrorCode::InvalidState,
        };

        FFIError {
            code,
            message: CString::new(value.to_string())
                .unwrap_or(
                    CString::new("Rust key_wallet_manager::WalletError message contains null byte")
                        .unwrap(),
                )
                .into_raw(),
        }
    }
}

impl From<ffi::NulError> for FFIError {
    fn from(value: ffi::NulError) -> Self {
        FFIError {
            code: FFIErrorCode::NulByteError,
            message: CString::new(value.to_string())
                .unwrap_or(CString::new("Rust ffi::NulError message contains null byte").unwrap())
                .into_raw(),
        }
    }
}

impl From<Utf8Error> for FFIError {
    fn from(value: Utf8Error) -> Self {
        FFIError {
            code: FFIErrorCode::InvalidInput,
            message: CString::new(value.to_string())
                .unwrap_or(CString::new("Rust Utf8Error message contains null byte").unwrap())
                .into_raw(),
        }
    }
}

impl From<dashcore::address::Error> for FFIError {
    fn from(value: dashcore::address::Error) -> Self {
        FFIError {
            code: FFIErrorCode::InvalidAddress,
            message: CString::new(value.to_string())
                .unwrap_or(
                    CString::new("Rust dashcore::address::Error message contains null byte")
                        .unwrap(),
                )
                .into_raw(),
        }
    }
}

impl From<dashcore::consensus::encode::Error> for FFIError {
    fn from(value: dashcore::consensus::encode::Error) -> Self {
        FFIError {
            code: FFIErrorCode::InvalidInput,
            message: CString::new(value.to_string())
                .unwrap_or(
                    CString::new(
                        "Rust dashcore::consensus::encode::Error message contains null byte",
                    )
                    .unwrap(),
                )
                .into_raw(),
        }
    }
}

impl From<BuilderError> for FFIError {
    fn from(value: BuilderError) -> Self {
        FFIError {
            code: FFIErrorCode::TransactionBuildingError,
            message: CString::new(value.to_string())
                .unwrap_or(
                    CString::new(
                        "Rust key_wallet::wallet::managed_wallet_info::transaction_builder::BuilderError message contains null byte",
                    ).unwrap()
                ).into_raw(),
        }
    }
}

impl From<AssetLockError> for FFIError {
    fn from(value: AssetLockError) -> Self {
        FFIError {
            code: FFIErrorCode::AssetLockerError,
            message: CString::new(value.to_string())
                .unwrap_or(
                    CString::new(
                        "Rust key_wallet::wallet::managed_wallet_info::asset_lock_builder::AssetLockError message contains null byte",
                    ).unwrap()
                ).into_raw(),
        }
    }
}

impl From<PlatformAccountConversionError> for FFIError {
    fn from(value: PlatformAccountConversionError) -> Self {
        FFIError {
            code: FFIErrorCode::PlatformAccountConversionError,
            message: CString::new(value.to_string())
                .unwrap_or(
                    CString::new(
                        "Rust key_wallet::transaction_checking::transaction_router::PlatformAccountConversionError message contains null byte",
                    ).unwrap()
                ).into_raw(),
        }
    }
}

impl From<io::Error> for FFIError {
    fn from(value: io::Error) -> Self {
        FFIError {
            code: FFIErrorCode::IOError,
            message: CString::new(value.to_string())
                .unwrap_or(CString::new("Rust io::Error message contains null byte").unwrap())
                .into_raw(),
        }
    }
}

// TODO: Some Results contain a str as the error, need to change that
//  so the conversion can be more specific, this is to generic
impl From<&str> for FFIError {
    fn from(value: &str) -> Self {
        FFIError {
            code: FFIErrorCode::InternalError,
            message: CString::new(value.to_string())
                .unwrap_or(CString::new("Rust error message contains null byte").unwrap())
                .into_raw(),
        }
    }
}

impl Drop for FFIError {
    fn drop(&mut self) {
        unsafe {
            self.clean();
        }
    }
}

/// Free an error message
///
/// # Safety
///
/// - `message` must be a valid pointer to a C string that was allocated by this library
/// - The pointer must not be used after calling this function
/// - This function must only be called once per allocation
#[no_mangle]
pub unsafe extern "C" fn error_message_free(message: *mut c_char) {
    if !message.is_null() {
        let _ = CString::from_raw(message);
    }
}
