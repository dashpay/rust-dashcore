//! D4: `dash_spv_ffi_client_destroy` shuts the client down through `DashSpvClient::shutdown`.
//! The network's stop line is counted on every thread through one process-wide
//! subscriber, which the FFI runtime's threads inherit, so these tests have a binary of their own.

use std::ffi::{c_char, c_void, CString};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use dash_network::ffi::FFINetwork;
use dash_spv_ffi::*;
use serial_test::serial;
use tempfile::TempDir;

/// The messages of the events at `INFO` and above, from every thread.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for &'static Lines {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        *meta.level() <= tracing::Level::INFO
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0.lock().unwrap().push(message.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The process-wide lines, emptied for the calling test.
fn lines() -> &'static Lines {
    static LINES: OnceLock<&'static Lines> = OnceLock::new();
    let lines = *LINES.get_or_init(|| {
        let lines: &'static Lines = Box::leak(Box::default());
        tracing::subscriber::set_global_default(lines).expect("the only subscriber");
        lines
    });
    lines.0.lock().unwrap().clear();
    lines
}

impl Lines {
    /// How often the network's stop began.
    fn network_stops(&self) -> usize {
        let lines = self.0.lock().unwrap();
        lines.iter().filter(|l| l.contains("network manager stopping: cancelling peers")).count()
    }
}

/// How often a client reported a failed sync loop, which then stops itself.
static SELF_STOPS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn on_error(_: *const c_char, _: *mut c_void) {
    SELF_STOPS.fetch_add(1, Ordering::SeqCst);
}

fn callbacks() -> FFIEventCallbacks {
    FFIEventCallbacks {
        error: FFIClientErrorCallback {
            on_error: Some(on_error),
            user_data: std::ptr::null_mut(),
        },
        ..FFIEventCallbacks::default()
    }
}

fn config() -> (*mut FFIClientConfig, TempDir) {
    let temp_dir = TempDir::new().unwrap();
    let config = dash_spv_ffi_config_new(FFINetwork::Regtest);
    let path = CString::new(temp_dir.path().to_str().unwrap()).unwrap();
    unsafe { dash_spv_ffi_config_set_data_dir(config, path.as_ptr()) };
    (config, temp_dir)
}

/// A new client on `config`'s directory opens: the destroyed one released it.
unsafe fn reopens(config: *mut FFIClientConfig) {
    let again = dash_spv_ffi_client_new(config, FFIEventCallbacks::default());
    assert!(!again.is_null(), "the directory was kept");
    dash_spv_ffi_client_destroy(again);
}

/// Destroy shuts a client down even if it never ran: its network is stopped, which the client's
/// own stop skips when no sync ran, and the directory is released.
#[test]
#[serial]
fn destroy_shuts_down_a_client_that_never_ran() {
    let lines = lines();
    let (config, _temp_dir) = config();
    unsafe {
        let client = dash_spv_ffi_client_new(config, callbacks());
        assert!(!client.is_null());
        dash_spv_ffi_client_destroy(client);
        assert_eq!(lines.network_stops(), 1, "the network was not shut down");
        reopens(config);
        dash_spv_ffi_config_destroy(config);
    }
}

/// Destroy after a stop shuts the network down once more, and the directory is released. A run
/// whose sync loop fails stops itself; the stop then finds it stopped. Either way, one stop.
#[test]
#[serial]
fn destroy_after_stop() {
    let lines = lines();
    let (config, _temp_dir) = config();
    let self_stops = SELF_STOPS.load(Ordering::SeqCst);
    unsafe {
        let client = dash_spv_ffi_client_new(config, callbacks());
        assert!(!client.is_null());
        assert_eq!(dash_spv_ffi_client_run(client), FFIErrorCode::Success as i32);
        assert_eq!(dash_spv_ffi_client_stop(client), FFIErrorCode::Success as i32);
        assert_eq!(lines.network_stops(), 1, "the stop did not stop the network");
        dash_spv_ffi_client_destroy(client);
        assert_eq!(lines.network_stops(), 2, "the network was not shut down");
        reopens(config);
        dash_spv_ffi_config_destroy(config);
    }
    println!("self-stops: {}", SELF_STOPS.load(Ordering::SeqCst) - self_stops);
}
