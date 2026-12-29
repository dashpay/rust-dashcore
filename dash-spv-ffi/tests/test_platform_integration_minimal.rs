//! Minimal platform integration test to verify FFI functions

use dash_network::ffi::FFINetwork;
use dash_spv_ffi::*;
use std::ffi::{CStr, CString};
use std::ptr;

#[test]
fn test_basic_null_checks() {
    unsafe {
        // Test error code
        let mut height: u32 = 0;
        let result =
            ffi_dash_spv_get_platform_activation_height(ptr::null_mut(), &mut height as *mut u32);
        assert_eq!(result.error_code, FFIErrorCode::NullPointer as i32);
    }
}

/// A lookup the client cannot decide returns `ValidationError` with the lookup's own
/// "unavailable: " message: here on a client whose masternode sync has not run.
#[test]
fn a_quorum_lookup_before_the_masternode_sync_is_unavailable() {
    unsafe {
        let dir = tempfile::TempDir::new().unwrap();
        let config = dash_spv_ffi_config_new(FFINetwork::Regtest);
        let path = CString::new(dir.path().to_str().unwrap()).unwrap();
        assert_eq!(dash_spv_ffi_config_set_data_dir(config, path.as_ptr()), 0);
        assert_eq!(dash_spv_ffi_config_set_masternode_sync_enabled(config, true), 0);
        let client = dash_spv_ffi_client_new(config, FFIEventCallbacks::default());
        assert!(!client.is_null());

        let quorum_hash = [7u8; 32];
        let mut key = [0u8; 48];
        let result = ffi_dash_spv_get_quorum_public_key(
            client,
            100,
            quorum_hash.as_ptr(),
            1000,
            key.as_mut_ptr(),
            key.len(),
        );
        assert_eq!(result.error_code, FFIErrorCode::ValidationError as i32);
        let message = CStr::from_ptr(result.error_message).to_str().unwrap();
        assert!(message.starts_with("unavailable: "), "{message}");

        dash_spv_ffi_client_destroy(client);
        dash_spv_ffi_config_destroy(config);
    }
}
