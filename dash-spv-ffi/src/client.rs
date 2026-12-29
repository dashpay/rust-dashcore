use crate::events::FfiEventSink;
use crate::{
    null_check, set_last_error, FFIClientConfig, FFIErrorCode, FFIEventCallbacks,
    FFIExtEventCallbacks, FFIMasternodeEventCallbacks, FFISyncProgress, FFIWalletManager,
    OnCoverageMissCallback, OnEventsResyncedCallback,
};
// Import wallet types from key-wallet-ffi
use key_wallet_ffi::FFIWalletManager as KeyWalletFFIWalletManager;

use dash_spv::DashSpvClient;
use tracing::dispatcher::{get_default, set_default};

use std::mem::{forget, offset_of};
use std::ptr::{self, addr_of};
use std::sync::Arc;
use tokio::runtime::Runtime;

/// FFI wrapper around `DashSpvClient`.
type InnerClient = DashSpvClient<
    key_wallet_manager::WalletManager<key_wallet::wallet::managed_wallet_info::ManagedWalletInfo>,
>;

/// The runtime's async workers when the config asks for none (`worker_threads == 0`): SB0 §7's
/// mobile budget.
pub const MOBILE_WORKER_THREADS: usize = 2;
/// The runtime's blocking threads (the SPV store's calls, header decompression, DNS lookups), at
/// most. Calls beyond it wait in tokio's queue: a slow lookup can delay a store call, the price
/// of SB0 §7's bounded count.
pub const MOBILE_MAX_BLOCKING_THREADS: usize = 2;

/// The smallest `size` `dash_spv_ffi_client_set_ext_event_callbacks` accepts: the end of
/// `on_events_resynced`, the first callback.
pub(crate) const EXT_MIN_SIZE: usize =
    offset_of!(FFIExtEventCallbacks, on_events_resynced) + size_of::<OnEventsResyncedCallback>();

// Every field from `EXT_MIN_SIZE` on is one pointer-sized callback, so a `size` ends on a whole
// field exactly when it is a multiple of the pointer size.
const _: () = assert!(EXT_MIN_SIZE == offset_of!(FFIExtEventCallbacks, on_chain_reorganized));
const _: () = assert!(EXT_MIN_SIZE.is_multiple_of(size_of::<usize>()));
const _: () = assert!(size_of::<FFIExtEventCallbacks>().is_multiple_of(size_of::<usize>()));

/// The smallest `size` `dash_spv_ffi_client_set_masternode_event_callbacks` accepts: the end of
/// `on_coverage_miss`, the first callback.
pub(crate) const MASTERNODE_MIN_SIZE: usize =
    offset_of!(FFIMasternodeEventCallbacks, on_coverage_miss) + size_of::<OnCoverageMissCallback>();

const _: () =
    assert!(MASTERNODE_MIN_SIZE == offset_of!(FFIMasternodeEventCallbacks, on_initial_sync_phase));
const _: () = assert!(MASTERNODE_MIN_SIZE.is_multiple_of(size_of::<usize>()));
const _: () = assert!(size_of::<FFIMasternodeEventCallbacks>().is_multiple_of(size_of::<usize>()));

pub struct FFIDashSpvClient {
    pub(crate) inner: InnerClient,
    pub(crate) runtime: Arc<Runtime>,
    pub(crate) sink: Arc<FfiEventSink>,
}

/// Create a new SPV client and return an opaque pointer.
///
/// # Safety
/// - `config` must be a valid, non-null pointer for the duration of the call.
/// - `callbacks` is taken by value (function pointers and `user_data` pointers
///   are copied internally). The struct itself may be dropped after the call,
///   but all `user_data` pointer targets must remain valid until
///   `dash_spv_ffi_client_stop` or `dash_spv_ffi_client_destroy` is called.
/// - Callback functions and `user_data` pointees must be safe to use from
///   background threads; different callback groups may be invoked concurrently.
/// - Callbacks run on one of the client's two runtime workers and must return promptly:
///   copy what you need and defer the work. A callback that blocks indefinitely stops the
///   client's progress and is a caller bug.
/// - The returned pointer must be freed with `dash_spv_ffi_client_destroy`.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_new(
    config: *const FFIClientConfig,
    callbacks: FFIEventCallbacks,
) -> *mut FFIDashSpvClient {
    null_check!(config, std::ptr::null_mut());

    let config = &(*config);
    // The runtime's threads are bounded (SB0 §7, DEC-112 O5): the configured workers (0 =>
    // MOBILE_WORKER_THREADS) and MOBILE_MAX_BLOCKING_THREADS blocking threads. dash-spv's CPU
    // work runs on these workers too (DEC-900).
    let workers = match config.worker_threads {
        0 => MOBILE_WORKER_THREADS,
        n => n as usize,
    };
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder
        .thread_name("dash-spv-worker")
        .worker_threads(workers)
        .max_blocking_threads(MOBILE_MAX_BLOCKING_THREADS)
        .enable_all();

    // Propagate the caller's tracing subscriber to worker threads so that
    // thread-local subscribers (used by tests for per-test log isolation)
    // capture logs from spawned async tasks.
    let dispatch = get_default(|d| d.clone());
    builder.on_thread_start(move || {
        let guard = set_default(&dispatch);
        forget(guard);
    });
    let runtime = match builder.build() {
        Ok(rt) => Arc::new(rt),
        Err(e) => {
            set_last_error(&format!("Failed to create runtime: {}", e));
            return std::ptr::null_mut();
        }
    };

    let client_config = config.clone_inner();
    let sink = Arc::new(FfiEventSink::new(callbacks));
    let handler = Arc::clone(&sink);

    let client_result = runtime.block_on(async move {
        let wallet = key_wallet_manager::WalletManager::<
            key_wallet::wallet::managed_wallet_info::ManagedWalletInfo,
        >::new(client_config.network);
        let wallet = std::sync::Arc::new(tokio::sync::RwLock::new(wallet));

        let deps = dash_spv::network::RouterDeps::new();
        DashSpvClient::with_router(client_config, deps, wallet, vec![handler]).await
    });

    match client_result {
        Ok(client) => {
            let ffi_client = FFIDashSpvClient {
                inner: client,
                runtime,
                sink,
            };
            Box::into_raw(Box::new(ffi_client))
        }
        Err(e) => {
            set_last_error(&format!("Failed to create client: {}", e));
            std::ptr::null_mut()
        }
    }
}

/// Set the extension event callbacks, replacing any set before.
///
/// Takes effect for events dispatched after it returns; set it before
/// `dash_spv_ffi_client_run` to see every event. A null `callbacks` clears the table.
///
/// `size` must be `sizeof(FFIExtEventCallbacks)` as the caller compiled it and `version` must be
/// at least 1. The library reads the first `size` bytes, up to the fields it knows, and leaves
/// every callback beyond `size` unset. A callback whose event this library does not emit is
/// never called.
///
/// The callbacks in this table are called from the sync, network and wallet event monitors,
/// which are separate tasks, so they may run concurrently with one another and with the frozen
/// tables' callbacks. Calls that come from one bus are serial. Callbacks run on one of the
/// client's two runtime workers and must return promptly: copy what you need and defer the
/// work. A callback that blocks indefinitely stops the client's progress and is a caller bug.
/// A callback may call this function.
///
/// Callbacks that fall too far behind lose events: `on_events_resynced` reports how many, and
/// is the only notice of lost wallet events. Read the wallets again through
/// `dash_spv_ffi_client_get_wallet_manager` then. After a resync, the events the bus still
/// retained are delivered; they are older than the resync's state, so delivered tips may step
/// back until that backlog drains.
///
/// # Safety
/// - `client` must be a valid pointer to an `FFIDashSpvClient`.
/// - `callbacks` must be null or point to at least `size` readable bytes.
/// - The `user_data` pointee must stay valid until `dash_spv_ffi_client_stop` or
///   `dash_spv_ffi_client_destroy`, even after a later call replaces the table: a callback
///   already running may still use it.
///
/// # Returns
/// `0` (`Success`) on success, `1` (`NullPointer`) when `client` is null, and `2`
/// (`InvalidArgument`) when `size` is below the end of `on_events_resynced` or not a multiple of
/// the pointer size, or when `version` is 0. A rejected table changes nothing.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_set_ext_event_callbacks(
    client: *mut FFIDashSpvClient,
    callbacks: *const FFIExtEventCallbacks,
) -> i32 {
    null_check!(client);
    let client = &(*client);
    if callbacks.is_null() {
        client.sink.set_ext(FFIExtEventCallbacks::default());
        return FFIErrorCode::Success as i32;
    }

    let size = ptr::read_unaligned(addr_of!((*callbacks).size));
    if size < EXT_MIN_SIZE || !size.is_multiple_of(size_of::<usize>()) {
        set_last_error(&format!("Invalid FFIExtEventCallbacks size {size}"));
        return FFIErrorCode::InvalidArgument as i32;
    }
    let version = ptr::read_unaligned(addr_of!((*callbacks).version));
    if version == 0 {
        set_last_error("Invalid FFIExtEventCallbacks version 0");
        return FFIErrorCode::InvalidArgument as i32;
    }

    let mut table = FFIExtEventCallbacks::default();
    ptr::copy_nonoverlapping(
        callbacks as *const u8,
        &mut table as *mut FFIExtEventCallbacks as *mut u8,
        size.min(size_of::<FFIExtEventCallbacks>()),
    );
    table.size = size_of::<FFIExtEventCallbacks>();
    client.sink.set_ext(table);
    FFIErrorCode::Success as i32
}

/// Set the masternode event callbacks, replacing any set before.
///
/// Takes effect for events dispatched after it returns; set it before
/// `dash_spv_ffi_client_run` to see every event. A null `callbacks` clears the table.
///
/// `size` must be `sizeof(FFIMasternodeEventCallbacks)` as the caller compiled it and `version`
/// must be at least 1. The library reads the first `size` bytes, up to the fields it knows, and
/// leaves every callback beyond `size` unset. A callback whose event this library does not emit
/// is never called.
///
/// The callbacks in this table are called from the sync event monitor, one call per event, and
/// may run concurrently with the other tables' callbacks. Callbacks run on one of the client's
/// two runtime workers and must return promptly: copy what you need and defer the work. A
/// callback that blocks indefinitely stops the client's progress and is a caller bug. A
/// callback may call this function.
///
/// # Safety
/// - `client` must be a valid pointer to an `FFIDashSpvClient`.
/// - `callbacks` must be null or point to at least `size` readable bytes.
/// - The `user_data` pointee must stay valid until `dash_spv_ffi_client_stop` or
///   `dash_spv_ffi_client_destroy`, even after a later call replaces the table: a callback
///   already running may still use it.
///
/// # Returns
/// `0` (`Success`) on success, `1` (`NullPointer`) when `client` is null, and `2`
/// (`InvalidArgument`) when `size` is below the end of `on_coverage_miss` or not a multiple of
/// the pointer size, or when `version` is 0. A rejected table changes nothing.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_set_masternode_event_callbacks(
    client: *mut FFIDashSpvClient,
    callbacks: *const FFIMasternodeEventCallbacks,
) -> i32 {
    null_check!(client);
    let client = &(*client);
    if callbacks.is_null() {
        client.sink.set_masternode(FFIMasternodeEventCallbacks::default());
        return FFIErrorCode::Success as i32;
    }

    let size = ptr::read_unaligned(addr_of!((*callbacks).size));
    if size < MASTERNODE_MIN_SIZE || !size.is_multiple_of(size_of::<usize>()) {
        set_last_error(&format!("Invalid FFIMasternodeEventCallbacks size {size}"));
        return FFIErrorCode::InvalidArgument as i32;
    }
    let version = ptr::read_unaligned(addr_of!((*callbacks).version));
    if version == 0 {
        set_last_error("Invalid FFIMasternodeEventCallbacks version 0");
        return FFIErrorCode::InvalidArgument as i32;
    }

    let mut table = FFIMasternodeEventCallbacks::default();
    ptr::copy_nonoverlapping(
        callbacks as *const u8,
        &mut table as *mut FFIMasternodeEventCallbacks as *mut u8,
        size.min(size_of::<FFIMasternodeEventCallbacks>()),
    );
    table.size = size_of::<FFIMasternodeEventCallbacks>();
    client.sink.set_masternode(table);
    FFIErrorCode::Success as i32
}

/// Update the running client's configuration.
///
/// # Safety
/// - `client` must be a valid pointer to an `FFIDashSpvClient`.
/// - `config` must be a valid pointer to an `FFIClientConfig`.
/// - The network in `config` must match the client's network; changing networks at runtime is not supported.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_update_config(
    client: *mut FFIDashSpvClient,
    config: *const FFIClientConfig,
) -> i32 {
    null_check!(client);
    null_check!(config);

    let client = &(*client);
    let new_config = (&*config).clone_inner();

    let result = client.runtime.block_on(async { client.inner.update_config(new_config).await });

    match result {
        Ok(()) => FFIErrorCode::Success as i32,
        Err(e) => {
            set_last_error(&e.to_string());
            FFIErrorCode::from(e) as i32
        }
    }
}

/// Stop the SPV client.
///
/// # Safety
/// - `client` must be a valid, non-null pointer to a created client.
///
/// # Returns
/// 0 on success; the client is stopped either way. An error code means the storage flush
/// failed (what was stored since the last flush may be lost), or a storage job was still
/// running at the stop's limit (the flush ran, but the job still holds the data directory:
/// don't reopen or delete it until the job has ended; its write lands after the flush and may
/// be lost). The last error tells them apart.
///
/// The stop also fails when the header task did not stop within its 30 s bound: it may still
/// write, so the storage drain is skipped and what was stored since the last flush may be
/// lost. A later stop runs the skipped drain once the task has stopped; until then
/// `dash_spv_ffi_client_clear_storage` fails the same way. That stop trips the client's
/// fail-stop, so the client never runs again. With masternode sync on, an error the masternode
/// sync's stop finds (the masternode owner's fault, or the driver's) fails the stop too, after
/// the drain; one while the client runs instead is a fail-stop: it stops the client and reaches
/// the error callback.
///
/// This function calls no error callback for its own failure: read the last error. A fail-stop
/// tripped during the stop reaches the callbacks only if `dash_spv_ffi_client_run` is called
/// again. When nothing above failed the stop, it fails the stop, after the drain, with
/// `StorageError` for a storage failure and `RuntimeError` for the others, and the last error
/// names it. So 0 from the stop that ended a running client means that no fail-stop had
/// tripped by its last step without reaching the callbacks. A stop that finds the client
/// stopped returns none.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_stop(client: *mut FFIDashSpvClient) -> i32 {
    null_check!(client);

    let client = &(*client);

    match client.runtime.block_on(client.inner.try_stop()) {
        Ok(()) => FFIErrorCode::Success as i32,
        Err(e) => {
            set_last_error(&e.to_string());
            FFIErrorCode::from(e) as i32
        }
    }
}

/// Start the SPV client and begin syncing in the background.
///
/// Uses the event callbacks provided at client creation time. Returns once
/// the storage, the sync managers and the network are started.
///
/// Starting can take a few seconds, e.g. when peers have to be discovered
/// through DNS. If blocking the calling thread that long is a problem (such as
/// a UI thread), call this from another thread.
///
/// With masternode sync on, a run whose anchor is lowered for a wallet born
/// below it ends once, through the error callback; call this again to start
/// the next run.
///
/// Fails, and starts nothing, once the client's fail-stop has been tripped (a storage, chain or
/// internal failure it cannot go on from): `StorageError` for a storage failure, `RuntimeError`
/// for the others. Destroy the client and create a new one.
///
/// # Safety
/// - `client` must be a valid, non-null pointer to a created client.
///
/// # Returns
/// 0 on success, error code on failure.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_run(client: *mut FFIDashSpvClient) -> i32 {
    null_check!(client);

    let client = &(*client);

    let result = client.runtime.block_on(client.inner.run());

    match result {
        Ok(()) => FFIErrorCode::Success as i32,
        Err(e) => {
            set_last_error(&e.to_string());
            FFIErrorCode::from(e) as i32
        }
    }
}

/// Get the current sync progress snapshot.
///
/// # Safety
/// - `client` must be a valid, non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_get_sync_progress(
    client: *mut FFIDashSpvClient,
) -> *mut FFISyncProgress {
    null_check!(client, std::ptr::null_mut());

    let client = &(*client);

    let progress = client.runtime.block_on(async { client.inner.progress().await });

    Box::into_raw(Box::new(FFISyncProgress::from(progress)))
}

/// Stop the client and clear all persisted SPV storage (headers, filters, metadata, sync state).
///
/// The stop runs as in `dash_spv_ffi_client_stop`. When it fails, for one because the header
/// task did not stop within its bound, this fails with nothing cleared; call it again once a
/// later stop has succeeded. A fail-stop tripped during the stop fails it once: a second call
/// clears.
///
/// # Safety
/// - `client` must be a valid, non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_clear_storage(client: *mut FFIDashSpvClient) -> i32 {
    null_check!(client);

    let client = &(*client);

    let result = client.runtime.block_on(client.inner.clear_storage());

    match result {
        Ok(_) => FFIErrorCode::Success as i32,
        Err(e) => {
            set_last_error(&e.to_string());
            FFIErrorCode::from(e) as i32
        }
    }
}

/// Broadcasts a transaction to the Dash network via connected peers.
///
/// # Safety
///
/// - `client` must be a valid, non-null pointer to an initialized FFIDashSpvClient
/// - `tx_bytes` must be a valid, non-null pointer to the transaction data
/// - `length` must be the length of the transaction data in bytes
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_broadcast_transaction(
    client: *mut FFIDashSpvClient,
    tx_bytes: *const u8,
    length: usize,
) -> i32 {
    null_check!(client);
    null_check!(tx_bytes);

    let tx_bytes = std::slice::from_raw_parts(tx_bytes, length);

    let tx = match dashcore::consensus::deserialize::<dashcore::Transaction>(tx_bytes) {
        Ok(t) => t,
        Err(e) => {
            set_last_error(&format!("Invalid transaction: {}", e));
            return FFIErrorCode::InvalidArgument as i32;
        }
    };

    let client = &(*client);

    let spv_client = client.inner.clone();

    let result = client.runtime.block_on(async { spv_client.broadcast_transaction(&tx).await });

    match result {
        Ok(_) => FFIErrorCode::Success as i32,
        Err(e) => {
            set_last_error(&format!("Failed to broadcast transaction: {}", e));
            FFIErrorCode::from(e) as i32
        }
    }
}

/// Network-level outcome of a broadcast, as returned by
/// `dash_spv_ffi_client_broadcast_transaction_and_wait`.
///
/// Plain value type — nothing to free.
#[repr(C)]
pub struct FFIBroadcastResult {
    /// The determined outcome.
    pub status: crate::FFIBroadcastStatus,
    /// Distinct non-recipient peers that announced the txid back
    /// (meaningful for `Accepted`).
    pub relayed_by: u32,
}

/// Broadcasts a transaction and waits for its network-level outcome.
///
/// Blocks until the network accepts the transaction (non-recipient peers
/// announce it back, it is InstantSend-locked, or confirmed) or the timeout
/// elapses (outcome `Uncertain`). `timeout_secs == 0` uses the configured
/// acceptance timeout plus a small grace period.
///
/// Requires mempool tracking to be enabled in the client config.
///
/// # Safety
///
/// - `client` must be a valid, non-null pointer to an initialized FFIDashSpvClient
/// - `tx_bytes` must be a valid, non-null pointer to the transaction data
/// - `length` must be the length of the transaction data in bytes
/// - `out_result` must be a valid, non-null pointer to an FFIBroadcastResult
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_broadcast_transaction_and_wait(
    client: *mut FFIDashSpvClient,
    tx_bytes: *const u8,
    length: usize,
    timeout_secs: u32,
    out_result: *mut FFIBroadcastResult,
) -> i32 {
    null_check!(client);
    null_check!(tx_bytes);
    null_check!(out_result);

    let tx_bytes = std::slice::from_raw_parts(tx_bytes, length);

    let tx = match dashcore::consensus::deserialize::<dashcore::Transaction>(tx_bytes) {
        Ok(t) => t,
        Err(e) => {
            set_last_error(&format!("Invalid transaction: {}", e));
            return FFIErrorCode::InvalidArgument as i32;
        }
    };

    let client = &(*client);
    let spv_client = client.inner.clone();
    let timeout = (timeout_secs > 0).then(|| std::time::Duration::from_secs(timeout_secs as u64));

    let result = client
        .runtime
        .block_on(async { spv_client.broadcast_transaction_and_wait(&tx, timeout).await });

    match result {
        Ok(outcome) => {
            use dash_spv::BroadcastResult;
            let ffi = match outcome {
                BroadcastResult::Accepted {
                    relayed_by,
                } => FFIBroadcastResult {
                    status: crate::FFIBroadcastStatus::Accepted,
                    relayed_by: relayed_by as u32,
                },
                BroadcastResult::Uncertain => FFIBroadcastResult {
                    status: crate::FFIBroadcastStatus::Uncertain,
                    relayed_by: 0,
                },
            };
            std::ptr::write(out_result, ffi);
            FFIErrorCode::Success as i32
        }
        Err(e) => {
            set_last_error(&format!("Failed to broadcast transaction: {}", e));
            FFIErrorCode::from(e) as i32
        }
    }
}

/// Destroy the client and free associated resources.
///
/// Stops the client, then shuts its network down for good and waits for its final saves, also
/// for a client that never ran; a failure is logged.
///
/// # Safety
/// - `client` must be either null or a pointer obtained from `dash_spv_ffi_client_new`.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_destroy(client: *mut FFIDashSpvClient) {
    if !client.is_null() {
        // A callback running during the shutdown may still call a setter through `client`, so the
        // client stays boxed until it returns; the shutdown consumes a clone sharing its state.
        let running = &*client;
        if let Err(e) = running.runtime.block_on(running.inner.clone().shutdown()) {
            tracing::error!("Shutting the client down: {e}");
        }
        drop(Box::from_raw(client));

        tracing::info!("FFI client destroyed and all tasks cleaned up");
    }
}

// Wallet operations

/// Get the wallet manager from the SPV client
///
/// Returns a pointer to an `FFIWalletManager` wrapper that clones the underlying
/// `Arc<RwLock<WalletManager>>`. This allows direct interaction with the wallet
/// manager without going back through the client for each call.
///
/// # Safety
///
/// The caller must ensure that:
/// - The client pointer is valid
/// - The returned pointer is released exactly once using
///   `dash_spv_ffi_wallet_manager_free`
///
/// # Returns
///
/// A pointer to the wallet manager wrapper, or NULL if the client is not initialized.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_client_get_wallet_manager(
    client: *mut FFIDashSpvClient,
) -> *mut FFIWalletManager {
    null_check!(client, std::ptr::null_mut());

    let client = &*client;

    // Clone the Arc to the wallet manager
    let wallet_arc = client.inner.wallet().clone();
    let runtime = client.runtime.clone();

    // Create the FFIWalletManager with the cloned Arc
    let manager = KeyWalletFFIWalletManager::from_arc(wallet_arc, runtime);

    Box::into_raw(Box::new(manager)) as *mut FFIWalletManager
}

/// Release a wallet manager obtained from `dash_spv_ffi_client_get_wallet_manager`.
///
/// This simply forwards to `wallet_manager_free` in key-wallet-ffi so that
/// lifetime management is consistent between direct key-wallet usage and the
/// SPV client pathway.
///
/// # Safety
/// - `manager` must either be null or a pointer previously returned by
///   `dash_spv_ffi_client_get_wallet_manager`.
#[no_mangle]
pub unsafe extern "C" fn dash_spv_ffi_wallet_manager_free(manager: *mut FFIWalletManager) {
    if manager.is_null() {
        return;
    }

    key_wallet_ffi::wallet_manager::wallet_manager_free(manager as *mut KeyWalletFFIWalletManager);
}
