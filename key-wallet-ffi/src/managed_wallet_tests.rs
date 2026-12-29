//! Tests for managed wallet FFI module

#[cfg(test)]
mod tests {
    use crate::address_pool::{
        managed_wallet_generate_addresses_to_index, managed_wallet_get_address_pool_info,
        managed_wallet_mark_address_used, FFIAddressPoolInfo, FFIAddressPoolType,
    };
    use crate::error::{FFIError, FFIErrorCode};
    use crate::managed_wallet::*;
    use crate::types::{FFIAccountKind, FFIWallet};
    use crate::wallet;
    use crate::wallet_manager::FFIWalletManager;
    use crate::wallet_manager::{
        wallet_manager_add_wallet_from_mnemonic, wallet_manager_create, wallet_manager_free,
        wallet_manager_free_wallet_ids, wallet_manager_get_managed_wallet_info,
        wallet_manager_get_wallet, wallet_manager_get_wallet_ids,
    };
    use dash_network::ffi::FFINetwork;
    use std::ffi::CString;
    use std::ptr;

    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// Helper: build a manager populated with a single wallet derived from TEST_MNEMONIC
    /// and return the manager, the retrieved wallet, the managed wallet info, the raw
    /// wallet-id buffer owned by the manager, and the wallet-id length. The caller is
    /// responsible for calling `cleanup_fixture` once done.
    unsafe fn setup_fixture(
        error: &mut FFIError,
    ) -> (*mut FFIWalletManager, *const FFIWallet, *mut FFIManagedWalletInfo, *mut u8, usize) {
        let manager = wallet_manager_create(FFINetwork::Testnet, error);
        assert!(!manager.is_null());

        let mnemonic = CString::new(TEST_MNEMONIC).unwrap();

        let added = wallet_manager_add_wallet_from_mnemonic(manager, mnemonic.as_ptr(), error);
        assert!(added);
        assert_eq!(error.code, FFIErrorCode::Success);

        let mut wallet_ids: *mut u8 = ptr::null_mut();
        let mut id_count: usize = 0;
        let got_ids = wallet_manager_get_wallet_ids(
            manager,
            &mut wallet_ids as *mut *mut u8,
            &mut id_count as *mut usize,
            error,
        );
        assert!(got_ids);
        assert_eq!(id_count, 1);
        assert!(!wallet_ids.is_null());

        let wallet = wallet_manager_get_wallet(manager, wallet_ids, error);
        assert!(!wallet.is_null());

        let managed_wallet = wallet_manager_get_managed_wallet_info(manager, wallet_ids, error);
        assert!(!managed_wallet.is_null());

        (manager, wallet, managed_wallet, wallet_ids, id_count)
    }

    unsafe fn cleanup_fixture(
        manager: *mut FFIWalletManager,
        wallet: *const FFIWallet,
        managed_wallet: *mut FFIManagedWalletInfo,
        wallet_ids: *mut u8,
        id_count: usize,
    ) {
        if !managed_wallet.is_null() {
            managed_wallet_info_free(managed_wallet);
        }
        if !wallet.is_null() {
            wallet::wallet_free_const(wallet);
        }
        if !wallet_ids.is_null() {
            wallet_manager_free_wallet_ids(wallet_ids, id_count);
        }
        if !manager.is_null() {
            wallet_manager_free(manager);
        }
    }

    #[test]
    fn test_managed_wallet_info_from_manager_success() {
        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };

        assert!(!managed_wallet.is_null());
        assert_eq!(error.code, FFIErrorCode::Success);

        unsafe {
            cleanup_fixture(manager, wallet, managed_wallet, wallet_ids, id_count);
        }
    }

    #[test]
    fn test_managed_wallet_info_from_manager_null_manager() {
        let mut error = FFIError::default();
        let wallet_id = [0u8; 32];

        let managed_wallet = unsafe {
            wallet_manager_get_managed_wallet_info(ptr::null(), wallet_id.as_ptr(), &mut error)
        };

        assert!(managed_wallet.is_null());
        assert_eq!(error.code, FFIErrorCode::InvalidInput);
    }

    #[test]
    fn test_managed_wallet_info_from_manager_unknown_wallet_id() {
        let mut error = FFIError::default();
        let manager = unsafe { wallet_manager_create(FFINetwork::Testnet, &mut error) };
        assert!(!manager.is_null());

        let bogus_wallet_id = [0u8; 32];
        let managed_wallet = unsafe {
            wallet_manager_get_managed_wallet_info(manager, bogus_wallet_id.as_ptr(), &mut error)
        };

        assert!(managed_wallet.is_null());
        assert_eq!(error.code, FFIErrorCode::NotFound);

        unsafe {
            wallet_manager_free(manager);
        }
    }

    #[test]
    fn test_managed_wallet_mark_address_used_valid() {
        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };

        // Well-formed testnet address. It may or may not belong to any pool of this
        // wallet, but the function must at minimum parse it without panicking.
        let address = CString::new("yXdxAYfK7KGx7gNpVHUfRsQMNpMj5cAadG").unwrap();
        let success = unsafe {
            managed_wallet_mark_address_used(managed_wallet, address.as_ptr(), &mut error)
        };

        // Should succeed or fail gracefully depending on address validation
        // The function validates the address format internally
        if success {
            assert_eq!(error.code, FFIErrorCode::Success);
        } else {
            // Address validation might fail due to library version differences
            assert_eq!(error.code, FFIErrorCode::InvalidAddress);
        }

        unsafe {
            cleanup_fixture(manager, wallet, managed_wallet, wallet_ids, id_count);
        }
    }

    #[test]
    fn test_managed_wallet_mark_address_used_invalid() {
        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };

        let address = CString::new("invalid_address").unwrap();
        let success = unsafe {
            managed_wallet_mark_address_used(managed_wallet, address.as_ptr(), &mut error)
        };

        assert!(!success);
        assert_eq!(error.code, FFIErrorCode::InvalidAddress);

        unsafe {
            cleanup_fixture(manager, wallet, managed_wallet, wallet_ids, id_count);
        }
    }

    #[test]
    fn test_managed_wallet_mark_address_used_null_inputs() {
        let mut error = FFIError::default();

        let success =
            unsafe { managed_wallet_mark_address_used(ptr::null_mut(), ptr::null(), &mut error) };

        assert!(!success);
        assert_eq!(error.code, FFIErrorCode::InvalidInput);
    }

    #[test]
    fn test_managed_wallet_get_next_bip44_receive_address_null_inputs() {
        let mut error = FFIError::default();

        let address = unsafe {
            managed_wallet_get_next_bip44_receive_address(
                ptr::null_mut(),
                ptr::null(),
                0,
                &mut error,
            )
        };

        assert!(address.is_null());
        assert_eq!(error.code, FFIErrorCode::InvalidInput);
    }

    #[test]
    fn test_managed_wallet_get_next_bip44_change_address_null_inputs() {
        let mut error = FFIError::default();

        let address = unsafe {
            managed_wallet_get_next_bip44_change_address(
                ptr::null_mut(),
                ptr::null(),
                0,
                &mut error,
            )
        };

        assert!(address.is_null());
        assert_eq!(error.code, FFIErrorCode::InvalidInput);
    }

    #[test]
    fn test_managed_wallet_free_null() {
        // Should handle null gracefully
        unsafe {
            managed_wallet_free(ptr::null_mut());
            managed_wallet_info_free(ptr::null_mut());
        }
    }

    #[test]
    fn test_managed_wallet_info_free_valid() {
        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };
        assert!(!managed_wallet.is_null());

        // Free the managed wallet info independently — should not crash.
        unsafe { managed_wallet_info_free(managed_wallet) };

        // Pass null to cleanup_fixture so it doesn't double-free managed_wallet.
        unsafe {
            cleanup_fixture(manager, wallet, ptr::null_mut(), wallet_ids, id_count);
        }
    }

    #[test]
    fn test_ffi_managed_wallet_info_methods() {
        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };
        assert!(!managed_wallet.is_null());

        // Verify we can access the inner methods on FFIManagedWalletInfo.
        unsafe {
            let managed_ref = &*managed_wallet;
            let _inner = managed_ref.inner();

            let managed_mut = &mut *managed_wallet;
            let _inner_mut = managed_mut.inner_mut();
        }

        unsafe {
            cleanup_fixture(manager, wallet, managed_wallet, wallet_ids, id_count);
        }
    }

    #[test]
    fn test_managed_wallet_mark_address_used_utf8_error() {
        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };

        // Invalid UTF-8 bytes with null terminator.
        let invalid_utf8 = [0xFFu8, 0xFE, 0xFD, 0x00];
        let success = unsafe {
            managed_wallet_mark_address_used(
                managed_wallet,
                invalid_utf8.as_ptr() as *const std::os::raw::c_char,
                &mut error,
            )
        };

        assert!(!success);
        assert_eq!(error.code, FFIErrorCode::InvalidInput);

        unsafe {
            cleanup_fixture(manager, wallet, managed_wallet, wallet_ids, id_count);
        }
    }

    #[test]
    fn test_managed_wallet_address_operations_with_real_wallet() {
        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };
        assert!(!managed_wallet.is_null());

        // Get the next receive address for BIP44 account 0 — with a fully populated
        // managed wallet this should succeed.
        let address_ptr = unsafe {
            managed_wallet_get_next_bip44_receive_address(managed_wallet, wallet, 0, &mut error)
        };
        assert!(!address_ptr.is_null(), "expected a receive address, error: {:?}", error.code);
        assert_eq!(error.code, FFIErrorCode::Success);
        unsafe {
            // Reclaim the C string allocated by the FFI function.
            let _ = CString::from_raw(address_ptr);
        }

        // Same for the next change address.
        let address_ptr = unsafe {
            managed_wallet_get_next_bip44_change_address(managed_wallet, wallet, 0, &mut error)
        };
        assert!(!address_ptr.is_null(), "expected a change address, error: {:?}", error.code);
        assert_eq!(error.code, FFIErrorCode::Success);
        unsafe {
            let _ = CString::from_raw(address_ptr);
        }

        unsafe {
            cleanup_fixture(manager, wallet, managed_wallet, wallet_ids, id_count);
        }
    }

    type RangeFn = unsafe extern "C" fn(
        *mut FFIManagedWalletInfo,
        *const FFIWallet,
        std::os::raw::c_uint,
        std::os::raw::c_uint,
        std::os::raw::c_uint,
        *mut *mut *mut std::os::raw::c_char,
        *mut usize,
        *mut FFIError,
    ) -> bool;

    fn pool_type(external: bool) -> FFIAddressPoolType {
        if external {
            FFIAddressPoolType::External
        } else {
            FFIAddressPoolType::Internal
        }
    }

    /// The number of addresses generated in a pool of BIP44 account 0.
    unsafe fn generated(
        managed_wallet: *mut FFIManagedWalletInfo,
        external: bool,
        error: &mut FFIError,
    ) -> u32 {
        let mut info = FFIAddressPoolInfo {
            pool_type: pool_type(external),
            generated_count: 0,
            used_count: 0,
            current_gap: 0,
            gap_limit: 0,
            highest_used_index: -1,
        };
        assert!(managed_wallet_get_address_pool_info(
            managed_wallet,
            FFIAccountKind::StandardBIP44,
            0,
            pool_type(external),
            &mut info,
            error,
        ));
        info.generated_count
    }

    #[test]
    fn test_bip44_address_range_empty_range_generates_nothing() {
        use crate::address::address_array_free;

        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };

        let generated = |external: bool, error: &mut FFIError| unsafe {
            generated(managed_wallet, external, error)
        };
        let range = |get: RangeFn, start: u32, end: u32, error: &mut FFIError| unsafe {
            let mut addresses = ptr::null_mut();
            let mut count = usize::MAX;
            assert!(get(managed_wallet, wallet, 0, start, end, &mut addresses, &mut count, error));
            assert_eq!(error.code, FFIErrorCode::Success);
            if !addresses.is_null() {
                address_array_free(addresses, count);
            }
            count
        };

        for (external, get) in [
            (true, managed_wallet_get_bip_44_external_address_range as RangeFn),
            (false, managed_wallet_get_bip_44_internal_address_range),
        ] {
            let before = generated(external, &mut error);
            let end = before + 20;
            assert_eq!(range(get, end + 50, end, &mut error), 0);
            assert_eq!(range(get, end, end, &mut error), 0);
            assert_eq!(generated(external, &mut error), before);
            assert_eq!(range(get, 0, 2, &mut error), 2);
            assert_eq!(generated(external, &mut error), before);
            assert_eq!(range(get, end - 1, end, &mut error), 1);
            assert_eq!(generated(external, &mut error), end);
        }

        unsafe {
            cleanup_fixture(manager, wallet, managed_wallet, wallet_ids, id_count);
        }
    }

    const INDEX_LIMIT: u32 = 1 << 31;
    /// No such account: an index that passes the check fails at the account lookup.
    const NO_ACCOUNT: u32 = 999;

    #[test]
    fn test_bip44_address_range_index_limit() {
        use FFIErrorCode::{InvalidInput, NotFound, Success};

        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };

        for (external, get) in [
            (true, managed_wallet_get_bip_44_external_address_range as RangeFn),
            (false, managed_wallet_get_bip_44_internal_address_range),
        ] {
            let before = unsafe { generated(managed_wallet, external, &mut error) };
            for (account, start, end, expected) in [
                (NO_ACCOUNT, 0, INDEX_LIMIT, NotFound),
                (NO_ACCOUNT, INDEX_LIMIT - 1, INDEX_LIMIT, NotFound),
                (NO_ACCOUNT, 0, INDEX_LIMIT + 1, InvalidInput),
                (0, 0, INDEX_LIMIT + 1, InvalidInput),
                (0, INDEX_LIMIT, INDEX_LIMIT + 1, InvalidInput),
                (0, INDEX_LIMIT, u32::MAX, InvalidInput),
                (0, INDEX_LIMIT, INDEX_LIMIT, Success),
                (0, u32::MAX, u32::MAX, Success),
                (0, u32::MAX, 0, Success),
            ] {
                let (mut addresses, mut count) = (ptr::null_mut(), 0);
                let ok = unsafe {
                    get(
                        managed_wallet,
                        wallet,
                        account,
                        start,
                        end,
                        &mut addresses,
                        &mut count,
                        &mut error,
                    )
                };
                let case = format!("account {account}, {start}..{end}");
                assert_eq!((error.code, ok, count), (expected, expected == Success, 0), "{case}");
            }
            let after = unsafe { generated(managed_wallet, external, &mut error) };
            assert_eq!(after, before);
        }

        unsafe {
            cleanup_fixture(manager, wallet, managed_wallet, wallet_ids, id_count);
        }
    }

    #[test]
    fn test_generate_addresses_to_index_limit() {
        use FFIErrorCode::{InvalidInput, NotFound, Success};

        let mut error = FFIError::default();
        let (manager, wallet, managed_wallet, wallet_ids, id_count) =
            unsafe { setup_fixture(&mut error) };

        for external in [true, false] {
            let before = unsafe { generated(managed_wallet, external, &mut error) };
            for (account, target, expected, total) in [
                (NO_ACCOUNT, INDEX_LIMIT - 1, NotFound, before),
                (NO_ACCOUNT, INDEX_LIMIT, InvalidInput, before),
                (0, INDEX_LIMIT, InvalidInput, before),
                (0, u32::MAX, InvalidInput, before),
                (0, before, Success, before + 1),
            ] {
                let ok = unsafe {
                    managed_wallet_generate_addresses_to_index(
                        managed_wallet,
                        wallet,
                        FFIAccountKind::StandardBIP44,
                        account,
                        pool_type(external),
                        target,
                        &mut error,
                    )
                };
                let case = format!("account {account}, target {target}");
                assert_eq!((error.code, ok), (expected, expected == Success), "{case}");
                let after = unsafe { generated(managed_wallet, external, &mut error) };
                assert_eq!(after, total, "{case}");
            }
        }

        unsafe {
            cleanup_fixture(manager, wallet, managed_wallet, wallet_ids, id_count);
        }
    }
}
