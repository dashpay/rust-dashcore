//! A [`NodeControl`] and the chains' [`KeyIoParams`] for unit tests.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::key_io::KeyIoParams;
use crate::server::{NodeControl, RpcServer};

pub const CATEGORIES: [&str; 3] = ["http", "net", "rpc"];

#[derive(Default)]
pub struct FakeControl {
    pub shutdown: AtomicBool,
    pub enabled: Mutex<Vec<&'static str>>,
    /// `Params().IsMockableChain()` is false.
    pub main_chain: AtomicBool,
    /// Each mocking call: `setmocktime` and `mockscheduler`'s.
    pub mocks: Mutex<Vec<String>>,
}

impl NodeControl for FakeControl {
    fn start_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
    fn shutdown_requested(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }
    fn now(&self) -> i64 {
        1_000_100
    }
    fn startup_time(&self) -> i64 {
        1_000_000
    }
    fn log_ips(&self) -> bool {
        false
    }
    fn log_path(&self) -> String {
        "/data/regtest/debug.log".into()
    }
    fn enable_log_category(&self, name: &str) -> bool {
        let mut enabled = self.enabled.lock().unwrap();
        if name == "all" || name == "1" {
            *enabled = CATEGORIES.to_vec();
            return true;
        }
        match CATEGORIES.iter().find(|c| **c == name) {
            Some(c) => {
                if !enabled.contains(c) {
                    enabled.push(c);
                }
                true
            }
            None => false,
        }
    }
    fn disable_log_category(&self, name: &str) -> bool {
        let mut enabled = self.enabled.lock().unwrap();
        if name == "all" || name == "1" {
            enabled.clear();
            return true;
        }
        let known = CATEGORIES.contains(&name);
        enabled.retain(|c| *c != name);
        known
    }
    fn log_categories(&self) -> Vec<(&'static str, bool)> {
        let enabled = self.enabled.lock().unwrap();
        CATEGORIES.iter().map(|c| (*c, enabled.contains(c))).collect()
    }
    fn package_name(&self) -> &'static str {
        "rdashd"
    }
    fn full_version(&self) -> &'static str {
        "v0.0.0"
    }
    fn is_mockable_chain(&self) -> bool {
        !self.main_chain.load(Ordering::SeqCst)
    }
    fn set_mocktime(&self, time: i64) {
        self.mocks.lock().unwrap().push(format!("mocktime {time}"));
    }
    fn mock_scheduler(&self, delta: Duration) {
        self.mocks.lock().unwrap().push(format!("scheduler {}", delta.as_secs()));
    }
}

/// A started server with the control commands, out of warmup.
pub fn server() -> (Arc<RpcServer>, Arc<FakeControl>) {
    let control = Arc::new(FakeControl::default());
    let server = Arc::new(RpcServer::new(Arc::clone(&control) as _));
    crate::commands::register_control_commands(&server);
    server.start();
    server.set_warmup_finished();
    (server, control)
}

/// Dash Core's options parsed from `argv` on regtest, with a data directory that exists.
pub struct TestArgs {
    pub args: dash_args::ArgsManager,
    pub dir: tempfile::TempDir,
}

pub fn test_args(argv: &[&str]) -> TestArgs {
    let dir = tempfile::tempdir().unwrap();
    let args = dash_args::ArgsManager::new();
    dash_args::Program::Dashd.setup_args(&args);
    let datadir = format!("-datadir={}", dir.path().display());
    let mut full = vec!["dashd", datadir.as_str(), "-regtest"];
    full.extend_from_slice(argv);
    args.parse_parameters(&full).unwrap();
    args.select_base_params(&args.get_chain_name().unwrap()).unwrap();
    std::fs::create_dir_all(args.get_data_dir_net().unwrap()).unwrap();
    TestArgs {
        args,
        dir,
    }
}

/// `CMainParams`' Base58 prefixes, which Core's descriptor tests run on.
// Core: chainparams.cpp:263-273
pub(crate) fn mainnet() -> KeyIoParams {
    KeyIoParams {
        pubkey_address: 76,
        script_address: 16,
        secret_key: 204,
        ext_public_key: [0x04, 0x88, 0xB2, 0x1E],
        ext_secret_key: [0x04, 0x88, 0xAD, 0xE4],
        platform_hrp: Some("dash".into()),
        secret_memory: &crate::KEY_MEMORY,
    }
}

/// `CRegTestParams`' (testnet's and the devnets' too).
// Core: chainparams.cpp:933-943
pub(crate) fn regtest() -> KeyIoParams {
    KeyIoParams {
        pubkey_address: 140,
        script_address: 19,
        secret_key: 239,
        ext_public_key: [0x04, 0x35, 0x87, 0xCF],
        ext_secret_key: [0x04, 0x35, 0x83, 0x94],
        platform_hrp: Some("tdash".into()),
        secret_memory: &crate::KEY_MEMORY,
    }
}

/// The lines `f` logs on this thread whose event `keep` accepts.
pub fn logged<T>(
    keep: fn(&tracing::Metadata<'_>) -> bool,
    f: impl FnOnce() -> T,
) -> (T, Vec<String>) {
    struct Lines(fn(&tracing::Metadata<'_>) -> bool, Mutex<Vec<String>>);
    struct Message(String);
    impl tracing::field::Visit for Message {
        fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
            if f.name() == "message" {
                self.0 = format!("{v:?}");
            }
        }
    }
    impl tracing::Subscriber for Lines {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if (self.0)(event.metadata()) {
                let mut m = Message(String::new());
                event.record(&mut m);
                self.1.lock().unwrap().push(m.0);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    // Never the only registered dispatcher, or a thread without one that registers a callsite
    // first caches `Interest::never` for it.
    static KEEP: OnceLock<tracing::Dispatch> = OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
    let lines = Arc::new(Lines(keep, Mutex::default()));
    let out = tracing::subscriber::with_default(Arc::clone(&lines), f);
    let lines = std::mem::take(&mut *lines.1.lock().unwrap());
    (out, lines)
}
