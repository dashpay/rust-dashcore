#[cfg(test)]
mod tests {
    use crate::client::EXT_MIN_SIZE;
    use crate::events::FfiEventSink;
    use crate::*;
    use dash_network::ffi::FFINetwork;
    use dash_spv::network::{MessageType, NetworkEvent};
    use dash_spv::test_utils::{at_line, lag_harness};
    use dash_spv::{
        BlockHeadersProgress, EventBus, EventHandler, FailStopCause, FailStopSource, LagSnapshot,
        PeersSnapshot, SyncEvent, SyncProgress,
    };
    use dashcore::BlockHash;
    use key_wallet_ffi::types::FFIBalance;
    use key_wallet_manager::WalletEvent;
    use std::array;
    use std::ffi::{c_char, c_void, CStr, CString};
    use std::fmt::Display;
    use std::mem::offset_of;
    use std::ptr::{self, addr_of_mut};
    use std::slice;
    use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    const GARBAGE: u8 = 0xAB;
    const SUCCESS: i32 = FFIErrorCode::Success as i32;
    const INVALID: i32 = FFIErrorCode::InvalidArgument as i32;

    #[derive(Debug, PartialEq)]
    struct Checkpoint {
        wallet_id: String,
        height: u32,
        locator: Option<Vec<[u8; 32]>>,
        count: usize,
    }

    #[derive(Default)]
    struct Recorder {
        resynced: AtomicU32,
        reorgs: AtomicU32,
        last_reorg: [AtomicU32; 3],
        headers_stored: AtomicU32,
        peer_connected: AtomicU32,
        peer_disconnected: AtomicU32,
        peers_updated: AtomicU32,
        progress: AtomicU32,
        sync_height_advanced: AtomicU32,
        checkpoints: Mutex<Vec<Checkpoint>>,
        truncations: Mutex<Vec<u32>>,
        resets: Mutex<Vec<(String, u32, bool)>>,
        stalled: Mutex<Vec<Option<Vec<String>>>>,
        pinned_failing: Mutex<Vec<(String, u32, String)>>,
        order: Arc<Mutex<Vec<&'static str>>>,
        errors: AtomicU32,
    }

    impl Recorder {
        fn as_user_data(&self) -> *mut c_void {
            self as *const Self as *mut c_void
        }
    }

    fn recorder<'a>(user_data: *mut c_void) -> &'a Recorder {
        unsafe { &*(user_data as *const Recorder) }
    }

    extern "C" fn on_resynced(_bus: FFIEventBus, _missed: u64, user_data: *mut c_void) {
        recorder(user_data).resynced.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn on_reorg(fork: u32, disconnected: u32, connected: u32, user_data: *mut c_void) {
        let r = recorder(user_data);
        for (slot, value) in r.last_reorg.iter().zip([fork, disconnected, connected]) {
            slot.store(value, Ordering::SeqCst);
        }
        r.reorgs.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn on_headers_stored(_tip: u32, user_data: *mut c_void) {
        recorder(user_data).headers_stored.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn on_peer_connected(_address: *const c_char, user_data: *mut c_void) {
        recorder(user_data).peer_connected.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn on_peer_disconnected(_address: *const c_char, user_data: *mut c_void) {
        recorder(user_data).peer_disconnected.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn on_peers_updated(_count: u32, _best: u32, user_data: *mut c_void) {
        recorder(user_data).peers_updated.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn on_subscriber_stalled(
        commands: *const *const c_char,
        count: u32,
        user_data: *mut c_void,
    ) {
        let entry = if commands.is_null() {
            assert_eq!(count, 0, "null commands pointer with non-zero count");
            None
        } else {
            let ptrs = unsafe { slice::from_raw_parts(commands, count as usize) };
            let names = ptrs
                .iter()
                .map(|&p| unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned())
                .collect();
            Some(names)
        };
        recorder(user_data).stalled.lock().unwrap().push(entry);
    }

    extern "C" fn on_pinned_peer_failing(
        addr: *const c_char,
        failures: u32,
        last: *const c_char,
        user_data: *mut c_void,
    ) {
        let addr = unsafe { CStr::from_ptr(addr) }.to_str().unwrap().to_owned();
        let last = unsafe { CStr::from_ptr(last) }.to_str().unwrap().to_owned();
        recorder(user_data).pinned_failing.lock().unwrap().push((addr, failures, last));
    }

    extern "C" fn on_progress(_progress: *const FFISyncProgress, user_data: *mut c_void) {
        recorder(user_data).progress.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn on_sync_height_advanced(
        _wallet_id: *const c_char,
        _height: u32,
        user_data: *mut c_void,
    ) {
        let rec = recorder(user_data);
        rec.sync_height_advanced.fetch_add(1, Ordering::SeqCst);
        rec.order.lock().unwrap().push("frozen");
    }

    extern "C" fn on_sync_checkpoint(
        wallet_id: *const c_char,
        height: u32,
        locator: *const [u8; 32],
        count: usize,
        user_data: *mut c_void,
    ) {
        let wallet_id = unsafe { CStr::from_ptr(wallet_id) }.to_str().unwrap().to_owned();
        let locator =
            (!locator.is_null()).then(|| unsafe { slice::from_raw_parts(locator, count) }.to_vec());
        recorder(user_data).order.lock().unwrap().push("ext");
        recorder(user_data).checkpoints.lock().unwrap().push(Checkpoint {
            wallet_id,
            height,
            locator,
            count,
        });
    }

    extern "C" fn on_chain_truncated(
        _wallet_id: *const c_char,
        height: u32,
        _txids: *const [u8; 32],
        _txids_count: usize,
        _unconfirmed_txids: *const [u8; 32],
        _unconfirmed_txids_count: usize,
        _restored_outpoints: *const FFIOutPoint,
        _restored_outpoints_count: usize,
        _balance: *const FFIBalance,
        _account_balances: *const FFIAccountBalance,
        _account_balances_count: u32,
        user_data: *mut c_void,
    ) {
        recorder(user_data).order.lock().unwrap().push("frozen");
        recorder(user_data).truncations.lock().unwrap().push(height);
    }

    extern "C" fn on_chain_truncated_reset(
        wallet_id: *const c_char,
        height: u32,
        reset: bool,
        user_data: *mut c_void,
    ) {
        let wallet_id = unsafe { CStr::from_ptr(wallet_id) }.to_str().unwrap().to_owned();
        recorder(user_data).order.lock().unwrap().push("ext");
        recorder(user_data).resets.lock().unwrap().push((wallet_id, height, reset));
    }

    extern "C" fn on_error(_error: *const c_char, user_data: *mut c_void) {
        recorder(user_data).errors.fetch_add(1, Ordering::SeqCst);
    }

    struct Client {
        ptr: *mut FFIDashSpvClient,
        _dir: TempDir,
    }

    impl Client {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            unsafe {
                let config = dash_spv_ffi_config_new(FFINetwork::Regtest);
                let path = CString::new(dir.path().to_str().unwrap()).unwrap();
                assert_eq!(dash_spv_ffi_config_set_data_dir(config, path.as_ptr()), 0);
                let ptr = dash_spv_ffi_client_new(config, FFIEventCallbacks::default());
                dash_spv_ffi_config_destroy(config);
                assert!(!ptr.is_null());
                Self {
                    ptr,
                    _dir: dir,
                }
            }
        }

        fn sink(&self) -> &FfiEventSink {
            unsafe { &(*self.ptr).sink }
        }

        fn set(&self, table: *const FFIExtEventCallbacks) -> i32 {
            unsafe { dash_spv_ffi_client_set_ext_event_callbacks(self.ptr, table) }
        }

        fn set_table(&self, table: &FFIExtEventCallbacks) -> i32 {
            self.set(table)
        }
    }

    impl Drop for Client {
        fn drop(&mut self) {
            unsafe { dash_spv_ffi_client_destroy(self.ptr) };
        }
    }

    /// A caller's table as raw bytes: `len` bytes of garbage with the v1 fields written over
    /// the start, so a field the library must not read is a non-null pointer.
    struct RawTable {
        words: Vec<usize>,
    }

    impl RawTable {
        fn new(len: usize, fields: FFIExtEventCallbacks) -> Self {
            let bytes = len.max(size_of::<FFIExtEventCallbacks>());
            let mut words = vec![0; bytes.div_ceil(size_of::<usize>())];
            let table = words.as_mut_ptr() as *mut FFIExtEventCallbacks;
            unsafe {
                ptr::write_bytes(table as *mut u8, GARBAGE, bytes);
                ptr::copy_nonoverlapping(
                    &fields as *const FFIExtEventCallbacks as *const u8,
                    table as *mut u8,
                    len.min(size_of::<FFIExtEventCallbacks>()),
                );
                addr_of_mut!((*table).size).write(len);
            }
            Self {
                words,
            }
        }

        fn as_ptr(&self) -> *const FFIExtEventCallbacks {
            self.words.as_ptr() as *const FFIExtEventCallbacks
        }
    }

    fn full_table(recorder: &Recorder) -> FFIExtEventCallbacks {
        FFIExtEventCallbacks {
            user_data: recorder.as_user_data(),
            on_events_resynced: Some(on_resynced),
            on_chain_reorganized: Some(on_reorg),
            on_subscriber_stalled: Some(on_subscriber_stalled),
            on_pinned_peer_failing: Some(on_pinned_peer_failing),
            on_sync_checkpoint: Some(on_sync_checkpoint),
            on_chain_truncated_reset: Some(on_chain_truncated_reset),
            ..FFIExtEventCallbacks::default()
        }
    }

    fn no_callback_set(table: &FFIExtEventCallbacks) -> bool {
        table.on_events_resynced.is_none()
            && table.on_chain_reorganized.is_none()
            && table.on_fail_stop.is_none()
            && table.on_subscriber_stalled.is_none()
            && table.on_pinned_peer_failing.is_none()
            && table.on_sync_checkpoint.is_none()
            && table.on_chain_truncated_reset.is_none()
    }

    #[test]
    fn ext_size_min_accepted() {
        let client = Client::new();
        let rec = Recorder::default();
        let raw = RawTable::new(EXT_MIN_SIZE, full_table(&rec));
        assert_eq!(
            unsafe { dash_spv_ffi_client_set_ext_event_callbacks(ptr::null_mut(), raw.as_ptr()) },
            FFIErrorCode::NullPointer as i32
        );

        assert_eq!(client.set(raw.as_ptr()), SUCCESS);
        let tables = client.sink().ext();
        let ext = &tables.ext;
        assert_eq!(ext.size, size_of::<FFIExtEventCallbacks>());
        assert_eq!(ext.user_data, rec.as_user_data());
        assert!(ext.on_events_resynced.is_some());
        assert!(ext.on_chain_reorganized.is_none());
        assert!(ext.on_fail_stop.is_none());
        assert!(ext.on_subscriber_stalled.is_none());
        assert!(ext.on_pinned_peer_failing.is_none());

        client.sink().chain_reorganized(10, 1, 2);
        client.sink().on_network_event(&NetworkEvent::SubscriberStalled {
            kinds: vec![MessageType::Headers],
        });
        client.sink().on_network_event(&NetworkEvent::PinnedPeerFailing {
            addr: "127.0.0.1:19999".parse().unwrap(),
            failures: 5,
            last: "refused".into(),
        });
        assert_eq!(rec.reorgs.load(Ordering::SeqCst), 0);
        assert!(rec.stalled.lock().unwrap().is_empty());
        assert!(rec.pinned_failing.lock().unwrap().is_empty());
    }

    /// The client holds the only other reference to its stored sink: the handler it dispatches
    /// through.
    #[test]
    fn stored_sink_is_the_dispatched_handler() {
        let client = Client::new();
        assert_eq!(Arc::strong_count(unsafe { &(*client.ptr).sink }), 2);
    }

    #[test]
    fn ext_size_min_minus_one_rejected() {
        let client = Client::new();
        let rec = Recorder::default();
        for size in [EXT_MIN_SIZE - 1, EXT_MIN_SIZE - size_of::<usize>()] {
            let raw = RawTable::new(size, full_table(&rec));
            assert_eq!(client.set(raw.as_ptr()), INVALID, "size {size}");
            assert!(no_callback_set(&client.sink().ext().ext));
        }
    }

    #[test]
    fn ext_size_partial_field_rejected() {
        let client = Client::new();
        let active = Recorder::default();
        assert_eq!(client.set_table(&full_table(&active)), SUCCESS);

        let other = Recorder::default();
        let raw = RawTable::new(EXT_MIN_SIZE + 4, full_table(&other));
        assert_eq!(client.set(raw.as_ptr()), INVALID);

        client.sink().chain_reorganized(10, 1, 2);
        assert_eq!(active.reorgs.load(Ordering::SeqCst), 1);
        assert_eq!(active.last_reorg.each_ref().map(|v| v.load(Ordering::SeqCst)), [10, 1, 2]);
        assert_eq!(active.resynced.load(Ordering::SeqCst), 0);
        assert_eq!(other.reorgs.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn ext_version_zero_rejected() {
        let client = Client::new();
        let rec = Recorder::default();
        let table = FFIExtEventCallbacks {
            version: 0,
            ..full_table(&rec)
        };
        assert_eq!(client.set_table(&table), INVALID);
        assert!(no_callback_set(&client.sink().ext().ext));
    }

    #[test]
    fn ext_version_two_larger_size_reads_v1_fields() {
        let client = Client::new();
        let rec = Recorder::default();
        let table = FFIExtEventCallbacks {
            version: 2,
            ..full_table(&rec)
        };
        let raw = RawTable::new(size_of::<FFIExtEventCallbacks>() + 16, table);
        assert_eq!(client.set(raw.as_ptr()), SUCCESS);

        let tables = client.sink().ext();
        assert_eq!(tables.ext.size, size_of::<FFIExtEventCallbacks>());
        assert!(tables.ext.on_events_resynced.is_some());
        assert!(tables.ext.on_fail_stop.is_none());
        assert!(tables.ext.on_subscriber_stalled.is_some());
        assert!(tables.ext.on_pinned_peer_failing.is_some());
        client.sink().chain_reorganized(7, 2, 3);
        client.sink().on_network_event(&NetworkEvent::SubscriberStalled {
            kinds: vec![MessageType::Inv],
        });
        client.sink().on_network_event(&NetworkEvent::PinnedPeerFailing {
            addr: "127.0.0.1:19999".parse().unwrap(),
            failures: 5,
            last: "timeout".into(),
        });
        assert_eq!(rec.reorgs.load(Ordering::SeqCst), 1);
        assert_eq!(rec.last_reorg.each_ref().map(|v| v.load(Ordering::SeqCst)), [7, 2, 3]);
        assert_eq!(*rec.stalled.lock().unwrap(), [Some(vec!["inv".to_owned()])]);
        assert_eq!(
            *rec.pinned_failing.lock().unwrap(),
            [("127.0.0.1:19999".to_owned(), 5, "timeout".to_owned())]
        );
    }

    #[test]
    fn ext_null_table_clears() {
        let client = Client::new();
        let rec = Recorder::default();
        assert_eq!(client.set_table(&full_table(&rec)), SUCCESS);
        assert_eq!(client.set(ptr::null()), SUCCESS);
        assert!(no_callback_set(&client.sink().ext().ext));
        client.sink().chain_reorganized(10, 1, 2);
        client.sink().on_network_event(&NetworkEvent::SubscriberStalled {
            kinds: vec![MessageType::Headers],
        });
        client.sink().on_network_event(&NetworkEvent::PinnedPeerFailing {
            addr: "127.0.0.1:19999".parse().unwrap(),
            failures: 5,
            last: "refused".into(),
        });
        assert_eq!(rec.reorgs.load(Ordering::SeqCst), 0);
        assert!(rec.stalled.lock().unwrap().is_empty());
        assert!(rec.pinned_failing.lock().unwrap().is_empty());
    }

    struct Reentry {
        client: *mut FFIDashSpvClient,
        next: FFIExtEventCallbacks,
        setter_result: AtomicI32,
    }

    extern "C" fn reorg_sets_next_table(_f: u32, _d: u32, _c: u32, user_data: *mut c_void) {
        let reentry = unsafe { &*(user_data as *const Reentry) };
        let result =
            unsafe { dash_spv_ffi_client_set_ext_event_callbacks(reentry.client, &reentry.next) };
        reentry.setter_result.store(result, Ordering::SeqCst);
    }

    #[test]
    fn ext_setter_from_inside_callback() {
        let client = Client::new();
        let next = Box::leak(Box::new(Recorder::default()));
        let reentry = Box::leak(Box::new(Reentry {
            client: client.ptr,
            next: full_table(next),
            setter_result: AtomicI32::new(-1),
        }));
        let table = FFIExtEventCallbacks {
            user_data: reentry as *mut Reentry as *mut c_void,
            on_chain_reorganized: Some(reorg_sets_next_table),
            ..FFIExtEventCallbacks::default()
        };
        assert_eq!(client.set_table(&table), SUCCESS);

        let (done, returned) = mpsc::channel();
        let sink = client.sink() as *const FfiEventSink as usize;
        thread::spawn(move || {
            let sink = unsafe { &*(sink as *const FfiEventSink) };
            sink.chain_reorganized(10, 1, 2);
            done.send(()).unwrap();
        });
        returned
            .recv_timeout(Duration::from_secs(10))
            .expect("a callback that sets the table must return");
        assert_eq!(reentry.setter_result.load(Ordering::SeqCst), SUCCESS);

        client.sink().chain_reorganized(11, 1, 3);
        assert_eq!(next.reorgs.load(Ordering::SeqCst), 1);
        assert_eq!(next.last_reorg.each_ref().map(|v| v.load(Ordering::SeqCst)), [11, 1, 3]);
    }

    #[test]
    fn ext_null_callbacks_ignored() {
        let client = Client::new();
        let rec = Recorder::default();
        let table = FFIExtEventCallbacks {
            user_data: rec.as_user_data(),
            ..FFIExtEventCallbacks::default()
        };
        assert_eq!(client.set_table(&table), SUCCESS);
        client.sink().chain_reorganized(10, 1, 2);
        client.sink().on_sync_event(&SyncEvent::BlockHeadersStored {
            tip_height: 5,
        });
        client.sink().on_network_event(&NetworkEvent::SubscriberStalled {
            kinds: vec![MessageType::Headers],
        });
        client.sink().on_network_event(&NetworkEvent::PinnedPeerFailing {
            addr: "127.0.0.1:19999".parse().unwrap(),
            failures: 5,
            last: "refused".into(),
        });
        assert_eq!(rec.reorgs.load(Ordering::SeqCst), 0);
        assert_eq!(rec.resynced.load(Ordering::SeqCst), 0);
        assert!(rec.stalled.lock().unwrap().is_empty());
        assert!(rec.pinned_failing.lock().unwrap().is_empty());
    }

    fn wallet_id() -> [u8; 32] {
        array::from_fn(|i| i as u8)
    }

    fn wallet_id_hex() -> String {
        (0..32u8).map(|i| format!("{i:02x}")).collect()
    }

    /// A recorder for the frozen table that logs into `ext`'s order, so a test sees the order of
    /// the two tables' calls and which `user_data` each got.
    fn frozen_recorder(ext: &Recorder) -> Recorder {
        Recorder {
            order: Arc::clone(&ext.order),
            ..Recorder::default()
        }
    }

    fn truncation(height: u32, reset: bool) -> WalletEvent {
        WalletEvent::ChainTruncated {
            wallet_id: wallet_id(),
            height,
            txids: Vec::new(),
            unconfirmed_txids: Vec::new(),
            restored_outpoints: Vec::new(),
            reset,
            balance: Default::default(),
            account_balances: Default::default(),
        }
    }

    #[test]
    fn sync_checkpoint_carries_the_locator() {
        let rec = Recorder::default();
        let frozen_rec = frozen_recorder(&rec);
        let mut frozen = FFIEventCallbacks::default();
        frozen.wallet.on_sync_height_advanced = Some(on_sync_height_advanced);
        frozen.wallet.user_data = frozen_rec.as_user_data();
        let sink = FfiEventSink::new(frozen);
        sink.set_ext(full_table(&rec));

        let hashes = [[1; 32], array::from_fn(|i| i as u8), [3; 32]];
        sink.on_wallet_event(&WalletEvent::SyncHeightAdvanced {
            wallet_id: wallet_id(),
            height: 42,
            locator: hashes.map(BlockHash::from_byte_array).to_vec(),
        });

        assert_eq!(*rec.order.lock().unwrap(), ["frozen", "ext"]);
        assert_eq!(frozen_rec.sync_height_advanced.load(Ordering::SeqCst), 1);
        assert_eq!(rec.sync_height_advanced.load(Ordering::SeqCst), 0);
        assert!(frozen_rec.checkpoints.lock().unwrap().is_empty());
        assert_eq!(
            *rec.checkpoints.lock().unwrap(),
            [Checkpoint {
                wallet_id: wallet_id_hex(),
                height: 42,
                locator: Some(hashes.to_vec()),
                count: 3,
            }]
        );
    }

    #[test]
    fn sync_checkpoint_after_a_height_only_advance_has_no_locator() {
        let rec = Recorder::default();
        let sink = FfiEventSink::new(FFIEventCallbacks::default());
        sink.set_ext(full_table(&rec));
        sink.on_wallet_event(&WalletEvent::SyncHeightAdvanced {
            wallet_id: [0xab; 32],
            height: 43,
            locator: Vec::new(),
        });
        assert_eq!(
            *rec.checkpoints.lock().unwrap(),
            [Checkpoint {
                wallet_id: "ab".repeat(32),
                height: 43,
                locator: None,
                count: 0,
            }]
        );
    }

    #[test]
    fn chain_truncated_reset_carries_the_flag() {
        let rec = Recorder::default();
        let frozen_rec = frozen_recorder(&rec);
        let mut frozen = FFIEventCallbacks::default();
        frozen.wallet.on_chain_truncated = Some(on_chain_truncated);
        frozen.wallet.user_data = frozen_rec.as_user_data();
        let sink = FfiEventSink::new(frozen);
        sink.set_ext(full_table(&rec));

        sink.on_wallet_event(&truncation(41, true));
        sink.on_wallet_event(&truncation(40, false));

        assert_eq!(*frozen_rec.truncations.lock().unwrap(), [41, 40]);
        assert!(rec.truncations.lock().unwrap().is_empty());
        assert!(frozen_rec.resets.lock().unwrap().is_empty());
        assert_eq!(*rec.order.lock().unwrap(), ["frozen", "ext", "frozen", "ext"]);
        assert_eq!(
            *rec.resets.lock().unwrap(),
            [(wallet_id_hex(), 41, true), (wallet_id_hex(), 40, false)]
        );
    }

    #[test]
    fn ext_table_of_the_previous_size_leaves_the_new_callbacks_unset() {
        let rec = Recorder::default();
        let client = Client::new();
        let checkpoint = WalletEvent::SyncHeightAdvanced {
            wallet_id: [0xab; 32],
            height: 42,
            locator: Vec::new(),
        };
        let truncated = truncation(41, true);
        assert_eq!(client.set_table(&full_table(&rec)), SUCCESS);
        client.sink().on_wallet_event(&checkpoint);
        client.sink().on_wallet_event(&truncated);
        assert_eq!(rec.checkpoints.lock().unwrap().len(), 1);
        assert_eq!(rec.resets.lock().unwrap().len(), 1);

        let previous_size = offset_of!(FFIExtEventCallbacks, on_pinned_peer_failing)
            + size_of::<OnPinnedPeerFailingCallback>();
        let raw = RawTable::new(previous_size, full_table(&rec));
        assert_eq!(client.set(raw.as_ptr()), SUCCESS);
        let tables = client.sink().ext();
        assert!(tables.ext.on_sync_checkpoint.is_none());
        assert!(tables.ext.on_chain_truncated_reset.is_none());
        client.sink().on_wallet_event(&checkpoint);
        client.sink().on_wallet_event(&truncated);
        assert_eq!(rec.checkpoints.lock().unwrap().len(), 1);
        assert_eq!(rec.resets.lock().unwrap().len(), 1);
    }

    #[test]
    fn each_event_delivered_once() {
        let rec = Recorder::default();
        let user_data = rec.as_user_data();
        let mut frozen = FFIEventCallbacks::default();
        frozen.sync.on_block_headers_stored = Some(on_headers_stored);
        frozen.sync.user_data = user_data;
        frozen.network.on_peers_updated = Some(on_peers_updated);
        frozen.network.user_data = user_data;
        frozen.progress.on_progress = Some(on_progress);
        frozen.progress.user_data = user_data;
        frozen.wallet.on_sync_height_advanced = Some(on_sync_height_advanced);
        frozen.wallet.on_chain_truncated = Some(on_chain_truncated);
        frozen.wallet.user_data = user_data;
        frozen.error.on_error = Some(on_error);
        frozen.error.user_data = user_data;
        let sink = FfiEventSink::new(frozen);
        sink.set_ext(full_table(&rec));

        sink.on_sync_event(&SyncEvent::BlockHeadersStored {
            tip_height: 5,
        });
        sink.on_network_event(&NetworkEvent::PeersUpdated {
            addresses: Vec::new(),
            best_height: 5,
        });
        sink.on_progress(&SyncProgress::default());
        sink.on_wallet_event(&WalletEvent::SyncHeightAdvanced {
            wallet_id: [1; 32],
            height: 5,
            locator: Vec::new(),
        });
        sink.on_wallet_event(&truncation(4, false));
        sink.on_error("boom");
        sink.on_sync_event(&SyncEvent::ChainReorganized {
            fork_height: 4,
            disconnected: 1,
            connected: 2,
        });
        sink.on_network_event(&NetworkEvent::SubscriberStalled {
            kinds: vec![MessageType::Headers, MessageType::Inv],
        });
        sink.on_network_event(&NetworkEvent::PinnedPeerFailing {
            addr: "127.0.0.1:19999".parse().unwrap(),
            failures: 5,
            last: "refused".into(),
        });

        for (name, count) in [
            ("headers_stored", &rec.headers_stored),
            ("peers_updated", &rec.peers_updated),
            ("progress", &rec.progress),
            ("sync_height_advanced", &rec.sync_height_advanced),
            ("errors", &rec.errors),
            ("reorgs", &rec.reorgs),
        ] {
            assert_eq!(count.load(Ordering::SeqCst), 1, "{name}");
        }
        assert_eq!(rec.checkpoints.lock().unwrap().len(), 1);
        assert_eq!(rec.truncations.lock().unwrap().len(), 1);
        assert_eq!(rec.resets.lock().unwrap().len(), 1);
        assert_eq!(rec.stalled.lock().unwrap().len(), 1);
        assert_eq!(rec.pinned_failing.lock().unwrap().len(), 1);
        assert_eq!(rec.resynced.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn subscriber_stall_and_pinned_peer_reach_ffi() {
        let rec = Recorder::default();
        let frozen_rec = Recorder::default();
        let mut frozen = FFIEventCallbacks::default();
        frozen.network.on_peer_connected = Some(on_peer_connected);
        frozen.network.on_peer_disconnected = Some(on_peer_disconnected);
        frozen.network.on_peers_updated = Some(on_peers_updated);
        frozen.network.user_data = frozen_rec.as_user_data();

        let stalled_event = NetworkEvent::SubscriberStalled {
            kinds: MessageType::ALL.to_vec(),
        };
        let failing_event = NetworkEvent::PinnedPeerFailing {
            addr: "10.0.0.1:19999".parse().unwrap(),
            failures: 5,
            last: "connection refused".into(),
        };

        let sink = FfiEventSink::new(frozen.clone());
        sink.set_ext(full_table(&rec));
        sink.on_network_event(&stalled_event);
        sink.on_network_event(&failing_event);

        let expected_commands: Vec<String> =
            MessageType::ALL.iter().map(|kind| kind.cmd().to_owned()).collect();
        assert_eq!(*rec.stalled.lock().unwrap(), [Some(expected_commands)]);
        assert_eq!(
            *rec.pinned_failing.lock().unwrap(),
            [("10.0.0.1:19999".to_owned(), 5, "connection refused".to_owned())]
        );
        assert_eq!(frozen_rec.peer_connected.load(Ordering::SeqCst), 0);
        assert_eq!(frozen_rec.peer_disconnected.load(Ordering::SeqCst), 0);
        assert_eq!(frozen_rec.peers_updated.load(Ordering::SeqCst), 0);

        let baseline = FfiEventSink::new(frozen);
        baseline.on_network_event(&stalled_event);
        baseline.on_network_event(&failing_event);
        assert_eq!(frozen_rec.peer_connected.load(Ordering::SeqCst), 0);
        assert_eq!(frozen_rec.peer_disconnected.load(Ordering::SeqCst), 0);
        assert_eq!(frozen_rec.peers_updated.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn subscriber_stalled_empty_kinds_passes_null() {
        let rec = Recorder::default();
        let sink = FfiEventSink::new(FFIEventCallbacks::default());
        sink.set_ext(full_table(&rec));
        sink.on_network_event(&NetworkEvent::SubscriberStalled {
            kinds: Vec::new(),
        });
        assert_eq!(*rec.stalled.lock().unwrap(), [None]);
    }

    #[test]
    fn pinned_peer_failing_delivers_ipv6_and_empty_last() {
        let rec = Recorder::default();
        let sink = FfiEventSink::new(FFIEventCallbacks::default());
        sink.set_ext(full_table(&rec));
        sink.on_network_event(&NetworkEvent::PinnedPeerFailing {
            addr: "[::1]:19999".parse().unwrap(),
            failures: 7,
            last: String::new(),
        });
        assert_eq!(
            *rec.pinned_failing.lock().unwrap(),
            [("[::1]:19999".to_owned(), 7, String::new())]
        );
    }

    #[test]
    fn ext_shorter_table_leaves_network_callbacks_unset() {
        let client = Client::new();
        let rec = Recorder::default();
        let stalled = NetworkEvent::SubscriberStalled {
            kinds: vec![MessageType::ChainLock, MessageType::MnListDiff],
        };
        let failing = NetworkEvent::PinnedPeerFailing {
            addr: "1.2.3.4:19999".parse().unwrap(),
            failures: 5,
            last: "closed before its handshake".into(),
        };

        let before_network =
            offset_of!(FFIExtEventCallbacks, on_fail_stop) + size_of::<OnFailStopCallback>();
        let raw = RawTable::new(before_network, full_table(&rec));
        assert_eq!(client.set(raw.as_ptr()), SUCCESS);
        let tables = client.sink().ext();
        assert!(tables.ext.on_subscriber_stalled.is_none());
        assert!(tables.ext.on_pinned_peer_failing.is_none());
        client.sink().on_network_event(&stalled);
        client.sink().on_network_event(&failing);
        assert!(rec.stalled.lock().unwrap().is_empty());
        assert!(rec.pinned_failing.lock().unwrap().is_empty());

        let through_stalled = offset_of!(FFIExtEventCallbacks, on_subscriber_stalled)
            + size_of::<OnSubscriberStalledCallback>();
        let raw = RawTable::new(through_stalled, full_table(&rec));
        assert_eq!(client.set(raw.as_ptr()), SUCCESS);
        let tables = client.sink().ext();
        assert!(tables.ext.on_subscriber_stalled.is_some());
        assert!(tables.ext.on_pinned_peer_failing.is_none());
        client.sink().on_network_event(&stalled);
        client.sink().on_network_event(&failing);
        assert_eq!(
            *rec.stalled.lock().unwrap(),
            [Some(vec!["clsig".to_owned(), "mnlistdiff".to_owned()])]
        );
        assert!(rec.pinned_failing.lock().unwrap().is_empty());

        let partial =
            offset_of!(FFIExtEventCallbacks, on_subscriber_stalled) + size_of::<usize>() / 2;
        let other = Recorder::default();
        let raw = RawTable::new(partial, full_table(&other));
        assert_eq!(client.set(raw.as_ptr()), INVALID);
        client.sink().on_network_event(&stalled);
        assert_eq!(rec.stalled.lock().unwrap().len(), 2);
        assert!(other.stalled.lock().unwrap().is_empty());
    }

    /// One C call, as its callback got it.
    #[derive(Clone, Debug, PartialEq)]
    enum Call {
        Resynced(FFIEventBus, u64),
        HeadersStored(u32),
        PeersUpdated(u32, u32),
        Progress,
        SyncHeightAdvanced(u32),
        Reorganized(u32, u32, u32),
        Error(String),
        FailStop(FFIFailStopSource, String),
    }

    type Calls = Mutex<Vec<Call>>;

    fn log(user_data: *mut c_void, call: Call) {
        unsafe { &*(user_data as *const Calls) }.lock().unwrap().push(call);
    }

    extern "C" fn log_resynced(bus: FFIEventBus, missed: u64, user_data: *mut c_void) {
        log(user_data, Call::Resynced(bus, missed));
    }

    extern "C" fn log_headers_stored(tip: u32, user_data: *mut c_void) {
        log(user_data, Call::HeadersStored(tip));
    }

    extern "C" fn log_peers_updated(count: u32, best: u32, user_data: *mut c_void) {
        log(user_data, Call::PeersUpdated(count, best));
    }

    extern "C" fn log_progress(_progress: *const FFISyncProgress, user_data: *mut c_void) {
        log(user_data, Call::Progress);
    }

    extern "C" fn log_sync_height(_wallet: *const c_char, height: u32, user_data: *mut c_void) {
        log(user_data, Call::SyncHeightAdvanced(height));
    }

    extern "C" fn log_reorg(fork: u32, disconnected: u32, connected: u32, user_data: *mut c_void) {
        log(user_data, Call::Reorganized(fork, disconnected, connected));
    }

    extern "C" fn log_error(error: *const c_char, user_data: *mut c_void) {
        let error = unsafe { CStr::from_ptr(error) }.to_str().unwrap().to_owned();
        log(user_data, Call::Error(error));
    }

    extern "C" fn log_fail_stop(
        source: FFIFailStopSource,
        message: *const c_char,
        user_data: *mut c_void,
    ) {
        let message = unsafe { CStr::from_ptr(message) }.to_str().unwrap().to_owned();
        log(user_data, Call::FailStop(source, message));
    }

    /// A sink whose frozen tables, and with `ext` the extension table, log each call into `calls`.
    fn logging_sink(calls: &Arc<Calls>, ext: bool) -> FfiEventSink {
        let user_data = Arc::as_ptr(calls) as *mut c_void;
        let mut frozen = FFIEventCallbacks::default();
        frozen.sync.on_block_headers_stored = Some(log_headers_stored);
        frozen.sync.user_data = user_data;
        frozen.network.on_peers_updated = Some(log_peers_updated);
        frozen.network.user_data = user_data;
        frozen.progress.on_progress = Some(log_progress);
        frozen.progress.user_data = user_data;
        frozen.wallet.on_sync_height_advanced = Some(log_sync_height);
        frozen.wallet.user_data = user_data;
        frozen.error.on_error = Some(log_error);
        frozen.error.user_data = user_data;
        let sink = FfiEventSink::new(frozen);
        if ext {
            sink.set_ext(FFIExtEventCallbacks {
                user_data,
                on_events_resynced: Some(log_resynced),
                on_chain_reorganized: Some(log_reorg),
                on_fail_stop: Some(log_fail_stop),
                ..FFIExtEventCallbacks::default()
            });
        }
        sink
    }

    fn progress_at(tip_height: u32) -> SyncProgress {
        let mut headers = BlockHeadersProgress::default();
        headers.update_tip_height(tip_height);
        let mut progress = SyncProgress::default();
        progress.update_headers(headers);
        progress
    }

    /// The C calls for events 1 to 7 of `bus`, 2 to 6 sent while the callback for 1 is held on a
    /// bus of 2, so 2 to 4 are missed. The snapshot's header tip is 777.
    async fn calls_across_a_lag<E>(
        bus: EventBus,
        event: impl Fn(u32) -> E,
        dispatch: impl Fn(&dyn EventHandler, &E) + Send + Sync + 'static,
        expected: usize,
    ) -> Vec<Call>
    where
        E: Clone + Display + Send + 'static,
    {
        let calls = Arc::new(Calls::default());
        let mut harness = lag_harness(Arc::new(logging_sink(&calls, true)), bus, 2, dispatch);
        harness.overflow(event(1), (2..=6).map(&event), progress_at(777)).await;
        let reached = async |count: usize| {
            tokio::time::timeout(Duration::from_secs(10), async {
                while calls.lock().unwrap().len() < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{count} calls, got {:?}", calls.lock().unwrap()))
        };
        reached(expected - 1).await;
        let _ = harness.tx.send(event(7));
        reached(expected).await;
        assert!(harness.failure.try_recv().is_err());
        harness.shutdown.cancel();
        harness.task.await.unwrap();
        let calls = calls.lock().unwrap().clone();
        calls
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ffi_lag_replays_snapshot_then_continues() {
        let stored = |tip_height| SyncEvent::BlockHeadersStored {
            tip_height,
        };
        let calls = calls_across_a_lag(EventBus::Sync, stored, |h, e| h.on_sync_event(e), 6).await;
        assert_eq!(
            calls,
            [
                Call::HeadersStored(1),
                Call::Resynced(FFIEventBus::Sync, 3),
                Call::HeadersStored(777),
                Call::HeadersStored(5),
                Call::HeadersStored(6),
                Call::HeadersStored(7),
            ],
            "the replay calls no `on_progress`"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ffi_network_lag_replays_peers() {
        let updated = |best_height| NetworkEvent::PeersUpdated {
            addresses: Vec::new(),
            best_height,
        };
        let calls =
            calls_across_a_lag(EventBus::Network, updated, |h, e| h.on_network_event(e), 6).await;
        assert_eq!(
            calls,
            [
                Call::PeersUpdated(0, 1),
                Call::Resynced(FFIEventBus::Network, 3),
                Call::PeersUpdated(3, 1000),
                Call::PeersUpdated(0, 5),
                Call::PeersUpdated(0, 6),
                Call::PeersUpdated(0, 7),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ffi_wallet_lag_notice_only() {
        let advanced = |height| WalletEvent::SyncHeightAdvanced {
            wallet_id: wallet_id(),
            height,
            locator: Vec::new(),
        };
        let calls =
            calls_across_a_lag(EventBus::Wallet, advanced, |h, e| h.on_wallet_event(e), 5).await;
        assert_eq!(
            calls,
            [
                Call::SyncHeightAdvanced(1),
                Call::Resynced(FFIEventBus::Wallet, 3),
                Call::SyncHeightAdvanced(5),
                Call::SyncHeightAdvanced(6),
                Call::SyncHeightAdvanced(7),
            ]
        );
    }

    #[test]
    fn a_fail_stop_during_the_stop_fails_it_and_names_the_cause() {
        let client = Client::new();
        let latch = Arc::clone(unsafe { (*client.ptr).inner.fail_stop() });
        assert_eq!(unsafe { dash_spv_ffi_client_run(client.ptr) }, SUCCESS);
        let trip = at_line("Shutting down SyncCoordinator", move || {
            latch.trip_cause(FailStopCause::new(FailStopSource::Storage, "a late write"));
        });
        let stopped = unsafe { dash_spv_ffi_client_stop(client.ptr) };
        drop(trip);
        assert_eq!(stopped, FFIErrorCode::StorageError as i32);
        let error = unsafe { CStr::from_ptr(dash_spv_ffi_get_last_error()) };
        assert_eq!(error.to_str().unwrap(), "fail-stop: storage: a late write");
        assert_eq!(unsafe { dash_spv_ffi_client_stop(client.ptr) }, SUCCESS, "nothing to stop");
    }

    #[test]
    fn ffi_fail_stop_prefix_then_ext() {
        for (source, ffi, name) in [
            (FailStopSource::Storage, FFIFailStopSource::Storage, "storage"),
            (FailStopSource::Chain, FFIFailStopSource::Chain, "chain"),
            (FailStopSource::Other, FFIFailStopSource::Other, "other"),
        ] {
            let cause = FailStopCause::new(source, "wal sync");
            let error = Call::Error(format!("fail-stop: {name}: wal sync"));
            let calls = Arc::new(Calls::default());
            logging_sink(&calls, true).on_fail_stop(&cause);
            assert_eq!(
                *calls.lock().unwrap(),
                [error.clone(), Call::FailStop(ffi, "wal sync".into())]
            );
            let calls = Arc::new(Calls::default());
            logging_sink(&calls, false).on_fail_stop(&cause);
            assert_eq!(*calls.lock().unwrap(), [error]);
        }
    }

    #[test]
    fn a_reorg_reaches_the_ext_table_before_the_next_stored_headers() {
        let calls = Arc::new(Calls::default());
        for ext in [true, false] {
            let sink = logging_sink(&calls, ext);
            sink.on_sync_event(&SyncEvent::ChainReorganized {
                fork_height: 5,
                disconnected: 1,
                connected: 3,
            });
            sink.on_sync_event(&SyncEvent::BlockHeadersStored {
                tip_height: 8,
            });
        }
        assert_eq!(
            *calls.lock().unwrap(),
            [Call::Reorganized(5, 1, 3), Call::HeadersStored(8), Call::HeadersStored(8)]
        );
    }

    /// A caller of the frozen tables alone gets a lag's sync and network replay, and nothing for
    /// a wallet lag. With no header progress a sync lag replays nothing.
    #[test]
    fn a_lag_reaches_the_frozen_tables_without_an_ext_table() {
        let calls = Arc::new(Calls::default());
        let sink = logging_sink(&calls, false);
        let mut latest = LagSnapshot {
            progress: SyncProgress::default(),
            peers: PeersSnapshot {
                connected: 2,
                best_height: 9,
            },
        };
        sink.on_events_lagged(EventBus::Sync, 1, &latest);
        sink.on_events_lagged(EventBus::Wallet, 1, &latest);
        assert_eq!(*calls.lock().unwrap(), []);
        latest.progress = progress_at(8);
        sink.on_events_lagged(EventBus::Sync, 1, &latest);
        sink.on_events_lagged(EventBus::Network, 1, &latest);
        assert_eq!(*calls.lock().unwrap(), [Call::HeadersStored(8), Call::PeersUpdated(2, 9)]);
    }
}
