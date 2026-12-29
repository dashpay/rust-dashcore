//! dashd and rdashd on one regtest chain, for the template differentials: rdashd as a whole node in
//! this process behind its RPC server, and dashd `v24::CORE_VERSION`, both with the same chain
//! arguments, mock time, blocks and pool transactions.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, Once, RwLock};
use std::time::{Duration, Instant};

use dash_args::ArgsManager;
use dash_consensus::primitives::core_serialize;
use dash_consensus::{Block, Tx};
use dashd_node::Node;
use dashd_node::init::{init_config, setup_server_args};
use dashd_node::logging::{CoreSubscriber, Logger};
use dashd_node::ui::Ui;
use serde_json::{Value, json};

use crate::v24::{Dashd, T0, hex, rpc_reply};

/// One whole node per process at a time.
static ONE_NODE: Mutex<()> = Mutex::new(());

/// dashd and rdashd on one chain. Drop shuts rdashd down before dashd stops and the dir goes.
pub struct Pair {
    node: Option<Node>,
    port: u16,
    pub dashd: Dashd,
    dir: tempfile::TempDir,
    _one: MutexGuard<'static, ()>,
}

impl Pair {
    /// Both nodes with the chain and debug arguments `chain_args`, at the mock time [`T0`].
    pub fn start(binary: &Path, chain_args: &[&str]) -> Pair {
        let one = ONE_NODE.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let dashd = Dashd::start_with(binary, &dir.path().join("dashd"), chain_args);
        let datadir = dir.path().join("rdashd");
        std::fs::create_dir_all(&datadir).unwrap();
        let port = node_test_ports::free_port();
        let mut argv: Vec<String> = [
            "rdashd".to_owned(),
            "-regtest".to_owned(),
            format!("-datadir={}", datadir.display()),
            "-printtoconsole=0".to_owned(),
            "-server=1".to_owned(),
            format!("-rpcport={port}"),
            "-rpcuser=mn0".to_owned(),
            "-rpcpassword=mn0".to_owned(),
            "-listen=0".to_owned(),
            "-connect=0".to_owned(),
            "-dnsseed=0".to_owned(),
            "-fixedseeds=0".to_owned(),
            format!("-mocktime={T0}"),
        ]
        .into();
        argv.extend(chain_args.iter().map(|a| (*a).to_owned()));
        let args = ArgsManager::new();
        setup_server_args(&args);
        args.parse_parameters(&argv).expect("rdashd's arguments");
        let params = init_config(&args).expect("rdashd's config");
        let logger = Arc::new(Logger::new());
        to_node_log(Some(CoreSubscriber::new(Arc::clone(&logger))));
        let ui = Arc::new(Ui::with_stderr(logger, Box::new(|_| {})));
        let mut node = Node::new(Arc::new(args), ui, params);
        assert!(node.app_init_early() && node.app_init_main(), "rdashd starts");
        let pair = Pair {
            node: Some(node),
            port,
            dashd,
            dir,
            _one: one,
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        while pair.reply("getblockcount", json!([])).is_none_or(|r| !r["error"].is_null()) {
            assert!(Instant::now() < deadline, "rdashd's RPC never came up");
            std::thread::sleep(Duration::from_millis(200));
        }
        pair
    }

    pub fn reply(&self, method: &str, params: Value) -> Option<Value> {
        rpc_reply(self.port, method, params)
    }

    pub fn ours(&self, method: &str, params: Value) -> Value {
        let reply = self.reply(method, params.clone()).expect("rdashd replies");
        assert!(reply["error"].is_null(), "rdashd {method} {params}: {}", reply["error"]);
        reply["result"].clone()
    }

    /// Both nodes' whole replies: dashd's, then rdashd's.
    pub fn both(&self, method: &str, params: Value) -> [Value; 2] {
        let core = self.dashd.reply(method, params.clone()).expect("dashd replies");
        [core, self.reply(method, params).expect("rdashd replies")]
    }

    pub fn set_time(&self, time: i64) {
        self.dashd.call("setmocktime", json!([time]));
        self.ours("setmocktime", json!([time]));
    }

    /// `tx` to dashd's pool, then rdashd's; both accept it.
    pub fn send(&self, tx: &Tx) {
        self.send_to_dashd(tx);
        self.send_to_ours(tx);
    }

    pub fn send_to_dashd(&self, tx: &Tx) {
        let id = self.dashd.call("sendrawtransaction", json!([hex(&core_serialize(tx))]));
        assert_eq!(id, json!(tx.txid().to_string()));
    }

    pub fn send_to_ours(&self, tx: &Tx) {
        let id = self.ours("sendrawtransaction", json!([hex(&core_serialize(tx))]));
        assert_eq!(id, json!(tx.txid().to_string()));
    }

    /// Both nodes' templates at the mock time `now`, which must be equal; dashd's.
    pub fn template(&self, now: i64, what: &str) -> Value {
        let [core, ours] = self.both("getblocktemplate", json!([]));
        assert!(core["error"].is_null(), "dashd's template {what}: {core}");
        let (core, ours) = (&core["result"], &ours["result"]);
        for (field, value) in core.as_object().expect("a template") {
            assert_eq!(ours.get(field), Some(value), "{field} {what}");
        }
        assert_eq!(ours, core, "the template {what}");
        let mintime = core["mintime"].as_i64().unwrap();
        assert_eq!(core["curtime"], json!(now.max(mintime)), "UpdateTime {what}");
        core.clone()
    }

    /// Both nodes' proposal answers on `block`, each a `result` beside a null `error`: dashd's,
    /// then rdashd's.
    pub fn propose(&self, block: &Block) -> [Value; 2] {
        let request = json!([{"mode": "proposal", "data": hex(&core_serialize(block))}]);
        self.both("getblocktemplate", request).map(|reply| {
            let reply = reply.as_object().expect("a JSON-RPC reply");
            assert_eq!(
                reply.get("error"),
                Some(&Value::Null),
                "an answer, not an error: {reply:?}"
            );
            reply.get("result").expect("a result").clone()
        })
    }

    /// rdashd's debug log.
    pub fn our_log(&self) -> PathBuf {
        self.dir.path().join("rdashd/regtest/debug.log")
    }

    pub fn pools(&self) -> [Vec<String>; 2] {
        self.both("getrawmempool", json!([])).map(|r| {
            let mut ids: Vec<String> = serde_json::from_value(r["result"].clone()).unwrap();
            ids.sort();
            ids
        })
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        if let Some(mut node) = self.node.take() {
            node.interrupt();
            node.shutdown();
        }
        to_node_log(None);
    }
}

/// The running node's subscriber: rdashd's `main` makes its `CoreSubscriber` the global one, and
/// this binary starts a node per test, so its one global subscriber forwards to [`NODE_LOG`].
static NODE_LOG: RwLock<Option<CoreSubscriber>> = RwLock::new(None);

/// Sends the process's `tracing` events to `subscriber`'s node from now on.
fn to_node_log(subscriber: Option<CoreSubscriber>) {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(ToNode).expect("the binary's one global subscriber")
    });
    *NODE_LOG.write().unwrap_or_else(|p| p.into_inner()) = subscriber;
}

struct ToNode;

impl tracing::Subscriber for ToNode {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }

    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        NODE_LOG.read().unwrap_or_else(|p| p.into_inner()).as_ref().is_some_and(|s| s.enabled(meta))
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if let Some(s) = NODE_LOG.read().unwrap_or_else(|p| p.into_inner()).as_ref() {
            s.event(event);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}
