use std::collections::{HashMap, HashSet};
use std::fmt::Display;
use std::fs::{self, File};
use std::future::Future;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use dash_spv::test_utils::{
    create_account_wallet, find_available_port, retain_test_dir, retain_test_dir_now, SYNC_TIMEOUT,
};
use dash_spv::Network;
use dashcore::address::NetworkUnchecked;
use dashcore::consensus::encode::serialize_hex;
use dashcore::{Address, Amount, BlockHash, Transaction, Txid};
use dashcore_rpc::jsonrpc::{self, http::simple_http::SimpleHttpTransport};
use dashcore_rpc::{Client, RpcApi};
use parking_lot::Mutex;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;

use super::sut::{PeerHistory, PeerWait, Progress, SpvUnderTest, Stopped, WalletBalance};

const START_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(60);
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const FINAL_ROUND_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const START_POLL_INTERVAL: Duration = Duration::from_millis(50);
const STDERR_TAIL_LINES: usize = 50;
const RPC_IN_WARMUP: i32 = -28;
const RPC_INVALID_ADDRESS_OR_KEY: i32 = -5;

#[derive(Clone, Copy, Debug)]
enum PeerEvent {
    Connected(SocketAddr),
    Disconnected(SocketAddr),
}

#[derive(Clone, Debug)]
struct MempoolPollerState {
    finished_caught_up: u64,
    last_detail: String,
}

#[derive(Debug)]
enum RpcCallError {
    Exited(String),
    Rpc {
        code: i32,
        message: String,
    },
    Transport(String),
}

enum RoundStop {
    Retry(String),
    Fail(String),
    Exit,
}

struct RdashdProcess {
    child: Mutex<Option<Child>>,
    exited: Mutex<Option<ExitStatus>>,
    cookie: Mutex<Option<String>>,
    poller_err: Mutex<Option<String>>,
    stopping: AtomicBool,
    mempool_started: AtomicU64,
    datadir: PathBuf,
    stderr_path: PathBuf,
    debug_log_path: PathBuf,
    rpc_port: u16,
    log_offset: u64,
    retain_fresh: bool,
}

impl RdashdProcess {
    fn retain_now(&self) {
        retain_test_dir_now(&self.datadir, &format!("rdashd-{}", self.rpc_port));
    }

    fn fail(&self, msg: impl Display) -> ! {
        self.retain_now();
        panic!("{msg}");
    }

    fn record_poller_err(&self, msg: String) {
        self.retain_now();
        let mut slot = self.poller_err.lock();
        if slot.is_none() {
            *slot = Some(msg);
        }
    }

    fn stderr_tail(&self) -> String {
        tail_lines(&fs::read_to_string(&self.stderr_path).unwrap_or_default(), STDERR_TAIL_LINES)
    }

    fn debug_log_since(&self) -> String {
        let bytes = fs::read(&self.debug_log_path).unwrap_or_default();
        let start = usize::try_from(self.log_offset).unwrap_or(usize::MAX).min(bytes.len());
        String::from_utf8_lossy(&bytes[start..]).into_owned()
    }

    fn format_exit(&self, status: ExitStatus) -> String {
        format!(
            "rdashd (rpc port {}) exited early with {status}\nlast {STDERR_TAIL_LINES} lines of stderr:\n{}",
            self.rpc_port,
            self.stderr_tail()
        )
    }

    fn check_alive(&self) -> Result<(), String> {
        if let Some(status) = *self.exited.lock() {
            return Err(self.format_exit(status));
        }
        let exited = {
            let mut guard = self.child.lock();
            let Some(child) = guard.as_mut() else {
                return Ok(());
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    Some(status)
                }
                Ok(None) => None,
                Err(e) => return Err(format!("try_wait on rdashd failed: {e}")),
            }
        };
        if let Some(status) = exited {
            *self.exited.lock() = Some(status);
            if !self.stopping.load(Ordering::Acquire) {
                self.retain_now();
                return Err(self.format_exit(status));
            }
        }
        Ok(())
    }

    fn kill_child(&self) {
        if let Some(mut child) = self.child.lock().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    async fn rpc_call(&self, method: &str, params: Vec<Value>) -> Result<Value, RpcCallError> {
        self.check_alive().map_err(RpcCallError::Exited)?;
        let cookie = self
            .cookie
            .lock()
            .clone()
            .ok_or_else(|| RpcCallError::Transport("RPC cookie not initialized".to_owned()))?;
        let (port, method_owned) = (self.rpc_port, method.to_owned());
        let res = tokio::task::spawn_blocking(move || {
            build_rpc_client(port, &cookie).call::<Value>(&method_owned, &params)
        })
        .await
        .map_err(|e| RpcCallError::Transport(format!("RPC task join error: {e}")))?;

        match res {
            Ok(v) => Ok(v),
            Err(dashcore_rpc::Error::JsonRpc(jsonrpc::Error::Rpc(e))) => {
                self.check_alive().map_err(RpcCallError::Exited)?;
                Err(RpcCallError::Rpc {
                    code: e.code,
                    message: e.message,
                })
            }
            Err(e) => {
                self.check_alive().map_err(RpcCallError::Exited)?;
                tokio::time::sleep(Duration::from_millis(20)).await;
                self.check_alive().map_err(RpcCallError::Exited)?;
                Err(RpcCallError::Transport(e.to_string()))
            }
        }
    }

    async fn rpc_ok(&self, method: &str, params: Vec<Value>) -> Value {
        match self.rpc_call(method, params).await {
            Ok(v) => v,
            Err(RpcCallError::Exited(msg)) => panic!("{msg}"),
            Err(other) => self.fail(format!(
                "rdashd RPC `{method}` failed: {other:?}\nlast {STDERR_TAIL_LINES} lines of stderr:\n{}",
                self.stderr_tail()
            )),
        }
    }
}

pub(super) struct RdashdSpv {
    proc: Arc<RdashdProcess>,
    peer_rx: broadcast::Receiver<PeerEvent>,
    mempool_rx: mpsc::UnboundedReceiver<Txid>,
    mempool_round_rx: watch::Receiver<MempoolPollerState>,
    peers: PeerHistory,
    peer_task: Option<JoinHandle<()>>,
    mempool_task: Option<JoinHandle<()>>,
    _temp_dir: Option<TempDir>,
}

impl RdashdSpv {
    pub(super) async fn spawn(
        binary: &Path,
        datadir: Option<PathBuf>,
        mnemonic: &str,
        peers: &[SocketAddr],
    ) -> Result<Self, String> {
        let (datadir, temp_dir, retain_fresh) = match datadir {
            Some(dir) => (dir, None, false),
            None => {
                let tmp = TempDir::new().map_err(|e| format!("create rdashd temp dir: {e}"))?;
                (tmp.path().to_path_buf(), Some(tmp), true)
            }
        };
        prepare_datadir(&datadir)?;

        let regtest = datadir.join("regtest");
        let debug_log_path = regtest.join("debug.log");
        let log_offset = fs::metadata(&debug_log_path).map(|m| m.len()).unwrap_or(0);
        let cookie_path = regtest.join(".cookie");
        let _ = fs::remove_file(&cookie_path);

        let rpc_port = find_available_port();
        let stderr_path = datadir.join(format!("rdashd-{rpc_port}-stderr.log"));
        let stderr_file = File::create(&stderr_path)
            .map_err(|e| format!("create {}: {e}", stderr_path.display()))?;

        let mut cmd = Command::new(binary);
        cmd.args([
            "-regtest",
            "-spv",
            &format!("-datadir={}", datadir.display()),
            "-keypool=20",
            "-blocksonly=0",
            "-unsafesqlitesync",
            "-rpcthreads=2",
            &format!("-rpcport={rpc_port}"),
            "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1",
            "-server=1",
            "-daemon=0",
            "-daemonwait=0",
            "-shrinkdebugfile=0",
            "-printtoconsole=0",
            "-debug=net",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));
        if peers.is_empty() {
            cmd.arg("-connect=0");
        } else {
            for peer in peers {
                cmd.arg(format!("-connect={peer}"));
            }
        }
        let child = cmd.spawn().map_err(|e| format!("spawn {} failed: {e}", binary.display()))?;

        let proc = Arc::new(RdashdProcess {
            child: Mutex::new(Some(child)),
            exited: Mutex::new(None),
            cookie: Mutex::new(None),
            poller_err: Mutex::new(None),
            stopping: AtomicBool::new(false),
            mempool_started: AtomicU64::new(0),
            datadir,
            stderr_path,
            debug_log_path,
            rpc_port,
            log_offset,
            retain_fresh,
        });

        let (peer_tx, peer_rx) = broadcast::channel(256);
        let (mempool_tx, mempool_rx) = mpsc::unbounded_channel();
        let (mempool_round_tx, mempool_round_rx) = watch::channel(MempoolPollerState {
            finished_caught_up: 0,
            last_detail: "poller not yet run".to_owned(),
        });

        let mut sut = Self {
            proc,
            peer_rx,
            mempool_rx,
            mempool_round_rx,
            peers: PeerHistory::default(),
            peer_task: None,
            mempool_task: None,
            _temp_dir: temp_dir,
        };
        sut.wait_ready(&cookie_path).await?;
        sut.add_wallet(mnemonic).await?;
        let initial_peers = parse_peer_entries(&sut.proc.rpc_ok("getpeerinfo", vec![]).await)
            .unwrap_or_else(|e| sut.proc.fail(e));
        for &addr in initial_peers.values() {
            sut.peers.on_connected(addr);
        }
        sut.peer_task = Some(spawn_peer_poller(Arc::clone(&sut.proc), initial_peers, peer_tx));
        sut.mempool_task =
            Some(spawn_mempool_poller(Arc::clone(&sut.proc), mempool_tx, mempool_round_tx));
        Ok(sut)
    }

    async fn wait_ready(&mut self, cookie_path: &Path) -> Result<(), String> {
        let deadline = Instant::now() + START_TIMEOUT;
        let mut last_err = String::from("waiting for cookie");
        loop {
            self.proc.check_alive()?;
            if let Ok(raw) = fs::read_to_string(cookie_path) {
                let cookie = raw.trim().to_owned();
                if !cookie.is_empty() {
                    *self.proc.cookie.lock() = Some(cookie);
                    match self.proc.rpc_call("getspvinfo", vec![]).await {
                        Ok(_) => return Ok(()),
                        Err(RpcCallError::Exited(msg)) => return Err(msg),
                        Err(RpcCallError::Rpc {
                            code: RPC_IN_WARMUP,
                            message,
                        }) => last_err = format!("warmup: {message}"),
                        Err(other) => last_err = format!("{other:?}"),
                    }
                }
            }
            if Instant::now() >= deadline {
                self.proc.kill_child();
                self.proc.retain_now();
                return Err(format!(
                    "rdashd (rpc port {}) did not answer getspvinfo within {START_TIMEOUT:?} \
                     (last error: {last_err})\nlast {STDERR_TAIL_LINES} lines of stderr:\n{}",
                    self.proc.rpc_port,
                    self.proc.stderr_tail()
                ));
            }
            tokio::time::sleep(START_POLL_INTERVAL).await;
        }
    }

    /// Loads a new wallet with the keys of account 0. The next start does not load it.
    async fn add_wallet(&self, mnemonic: &str) -> Result<(), String> {
        let name = format!("w{}", self.proc.rpc_port);
        create_account_wallet(&name, mnemonic, false, async |method, params| {
            self.proc.rpc_ok(method, params).await
        })
        .await
    }

    fn panic_if_exited(&self) {
        if let Some(msg) = self.proc.poller_err.lock().clone() {
            panic!("{msg}");
        }
        if let Err(msg) = self.proc.check_alive() {
            panic!("{msg}");
        }
    }

    fn apply_peer_event(&mut self, event: PeerEvent) {
        match event {
            PeerEvent::Connected(addr) => self.peers.on_connected(addr),
            PeerEvent::Disconnected(addr) => self.peers.on_disconnected(addr),
        }
    }

    fn fail_peer_recv(&self, lagged: Option<u64>) -> ! {
        self.panic_if_exited();
        match lagged {
            Some(n) => self.proc.fail(format!("peer poller receiver lagged by {n} events")),
            None => self.proc.fail("peer poller ended unexpectedly"),
        }
    }

    async fn poll_until<T, F, Fut>(&mut self, timeout: Duration, mut step: F) -> Result<T, T>
    where
        F: FnMut(Arc<RdashdProcess>) -> Fut,
        Fut: Future<Output = ControlFlow<T, T>>,
    {
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        loop {
            self.panic_if_exited();
            let last = match step(Arc::clone(&self.proc)).await {
                ControlFlow::Break(done) => return Ok(done),
                ControlFlow::Continue(val) => val,
            };
            tokio::select! {
                _ = &mut deadline => {
                    self.panic_if_exited();
                    return Err(last);
                }
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
            }
        }
    }

    async fn recv_peer_until<F>(&mut self, timeout: Duration, mut done: F) -> bool
    where
        F: FnMut(&PeerHistory, PeerEvent) -> bool,
    {
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        loop {
            self.panic_if_exited();
            tokio::select! {
                _ = &mut deadline => {
                    self.panic_if_exited();
                    return false;
                }
                res = self.peer_rx.recv() => match res {
                    Ok(event) => {
                        self.apply_peer_event(event);
                        if done(&self.peers, event) {
                            return true;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => self.fail_peer_recv(Some(n)),
                    Err(broadcast::error::RecvError::Closed) => self.fail_peer_recv(None),
                }
            }
        }
    }

    fn stop_pollers(&mut self) {
        self.proc.stopping.store(true, Ordering::Release);
        for task in [self.peer_task.take(), self.mempool_task.take()].into_iter().flatten() {
            task.abort();
        }
    }
}

impl Drop for RdashdSpv {
    fn drop(&mut self) {
        self.stop_pollers();
        self.proc.kill_child();
        if self.proc.retain_fresh {
            retain_test_dir(&self.proc.datadir, &format!("rdashd-{}", self.proc.rpc_port));
        }
    }
}

#[async_trait]
impl SpvUnderTest for RdashdSpv {
    async fn stop(mut self: Box<Self>) -> Stopped {
        self.panic_if_exited();
        self.stop_pollers();

        let progress = parse_progress(&self.proc.rpc_ok("getspvinfo", vec![]).await);
        let bal = parse_balances(&self.proc.rpc_ok("getbalances", vec![]).await);
        let txs = self
            .proc
            .rpc_ok("listtransactions", vec![json!("*"), json!(1_000_000), json!(0), json!(true)])
            .await;
        let txids = parse_txids(&txs);
        let transaction_count = txids.len();

        match self.proc.rpc_call("stop", vec![]).await {
            Ok(_) | Err(RpcCallError::Transport(_)) | Err(RpcCallError::Exited(_)) => {}
            Err(other) => self.proc.fail(format!("rdashd RPC `stop` failed: {other:?}")),
        }

        let child = self.proc.child.lock().take();
        let status = match child {
            Some(mut c) => {
                let deadline = Instant::now() + STOP_TIMEOUT;
                loop {
                    match c.try_wait() {
                        Ok(Some(status)) => break status,
                        Ok(None) if Instant::now() >= deadline => {
                            let _ = c.kill();
                            let _ = c.wait();
                            self.proc.fail(format!(
                                "rdashd (rpc port {}) did not exit within {STOP_TIMEOUT:?} after stop RPC\n\
                                 last {STDERR_TAIL_LINES} lines of stderr:\n{}",
                                self.proc.rpc_port,
                                self.proc.stderr_tail()
                            ));
                        }
                        Ok(None) => tokio::time::sleep(Duration::from_millis(25)).await,
                        Err(e) => self.proc.fail(format!("waiting for rdashd stop failed: {e}")),
                    }
                }
            }
            None => (*self.proc.exited.lock()).unwrap_or_else(|| {
                self.proc.fail(format!(
                    "rdashd (rpc port {}) child handle lost before stop",
                    self.proc.rpc_port
                ))
            }),
        };
        if status.code() != Some(0) {
            self.proc.fail(format!(
                "rdashd (rpc port {}) exited with {status} after stop RPC\n\
                 last {STDERR_TAIL_LINES} lines of stderr:\n{}",
                self.proc.rpc_port,
                self.proc.stderr_tail()
            ));
        }

        let log = self.proc.debug_log_since();
        if !log.contains("Shutdown: done") {
            self.proc.fail(format!(
                "rdashd (rpc port {}) debug.log lacks `Shutdown: done` after clean exit:\n{}",
                self.proc.rpc_port,
                tail_lines(&log, STDERR_TAIL_LINES)
            ));
        }

        Stopped {
            progress,
            txids,
            transaction_count,
            spendable: bal.spendable,
        }
    }

    async fn wait_progress(
        &mut self,
        pred: &(dyn for<'p> Fn(&'p Progress) -> bool + Send + Sync),
        timeout: Duration,
    ) -> Result<Progress, Progress> {
        self.poll_until(timeout, |proc| async move {
            let snap = parse_progress(&proc.rpc_ok("getspvinfo", vec![]).await);
            if pred(&snap) {
                ControlFlow::Break(snap)
            } else {
                ControlFlow::Continue(snap)
            }
        })
        .await
    }

    async fn best_block_hash(&self) -> BlockHash {
        self.panic_if_exited();
        let hash = self.proc.rpc_ok("getbestblockhash", vec![]).await;
        hash.as_str()
            .and_then(|s| BlockHash::from_str(s).ok())
            .unwrap_or_else(|| self.proc.fail(format!("getbestblockhash returned {hash}")))
    }

    async fn balance(&self) -> WalletBalance {
        self.panic_if_exited();
        parse_balances(&self.proc.rpc_ok("getbalances", vec![]).await)
    }

    async fn transaction_count(&self) -> usize {
        self.panic_if_exited();
        let txs = self
            .proc
            .rpc_ok("listtransactions", vec![json!("*"), json!(1_000_000), json!(0), json!(true)])
            .await;
        parse_txids(&txs).len()
    }

    async fn has_transaction(&self, txid: &Txid) -> bool {
        self.panic_if_exited();
        match self.proc.rpc_call("gettransaction", vec![json!(txid.to_string())]).await {
            Ok(_) => true,
            Err(RpcCallError::Rpc {
                code: RPC_INVALID_ADDRESS_OR_KEY,
                ..
            }) => false,
            Err(RpcCallError::Exited(msg)) => panic!("{msg}"),
            Err(other) => self.proc.fail(format!("gettransaction({txid}) failed: {other:?}")),
        }
    }

    async fn receive_address(&self) -> Address {
        self.panic_if_exited();
        let address = self.proc.rpc_ok("getnewaddress", vec![]).await;
        let first = address.as_str().expect("getnewaddress answers an address");
        first
            .parse::<Address<NetworkUnchecked>>()
            .unwrap_or_else(|e| panic!("invalid address `{first}`: {e}"))
            .require_network(Network::Regtest)
            .unwrap_or_else(|e| panic!("non-regtest address `{first}`: {e}"))
    }

    async fn wait_wallet_synced(&mut self, target: u32) {
        let res = self
            .poll_until(SYNC_TIMEOUT, |proc| async move {
                let info = proc.rpc_ok("getspvinfo", vec![]).await;
                let h = info["wallet_synced_height"]
                    .as_u64()
                    .unwrap_or_else(|| panic!("getspvinfo missing wallet_synced_height: {info}"))
                    as u32;
                if h >= target {
                    ControlFlow::Break(h)
                } else {
                    ControlFlow::Continue(h)
                }
            })
            .await;
        if let Err(last) = res {
            panic!(
                "wallet did not reach synced_height {target} within {SYNC_TIMEOUT:?}, got {last}"
            );
        }
    }

    async fn wait_mempool_tx(&mut self, timeout: Duration) -> Option<Txid> {
        self.panic_if_exited();
        match tokio::time::timeout(timeout, self.mempool_rx.recv()).await {
            Ok(Some(txid)) => return Some(txid),
            Ok(None) => {
                self.panic_if_exited();
                self.proc.fail("mempool poller ended unexpectedly");
            }
            Err(_) => {}
        }
        self.panic_if_exited();
        if let Ok(txid) = self.mempool_rx.try_recv() {
            return Some(txid);
        }
        let target_round = self.proc.mempool_started.load(Ordering::Acquire) + 1;
        let final_deadline = tokio::time::sleep(FINAL_ROUND_TIMEOUT);
        tokio::pin!(final_deadline);
        loop {
            self.panic_if_exited();
            if self.mempool_round_rx.borrow().finished_caught_up >= target_round {
                break;
            }
            tokio::select! {
                biased;
                maybe = self.mempool_rx.recv() => match maybe {
                    Some(txid) => return Some(txid),
                    None => {
                        self.panic_if_exited();
                        self.proc.fail("mempool poller ended unexpectedly");
                    }
                },
                changed = self.mempool_round_rx.changed() => {
                    if changed.is_err() {
                        self.panic_if_exited();
                        self.proc.fail("mempool poller ended unexpectedly");
                    }
                }
                _ = &mut final_deadline => {
                    self.panic_if_exited();
                    let s = self.mempool_round_rx.borrow().clone();
                    self.proc.fail(format!(
                        "mempool poller finished no caught-up round after deadline \
                         (needed round >= {target_round}, last finished {}, last state: {})",
                        s.finished_caught_up, s.last_detail
                    ));
                }
            }
        }
        self.panic_if_exited();
        self.mempool_rx.try_recv().ok()
    }

    async fn wait_peer(&mut self, what: PeerWait, timeout: Duration) -> bool {
        match what {
            PeerWait::Connected => {
                self.recv_peer_until(timeout, |_, e| matches!(e, PeerEvent::Connected(_))).await
            }
            PeerWait::Disconnected(target) => {
                self.recv_peer_until(timeout, |_, e| {
                    matches!(e, PeerEvent::Disconnected(addr) if target.is_none_or(|t| t == addr))
                })
                .await
            }
            PeerWait::AllDisconnected(addrs) => {
                self.skip_peer_events();
                if self.peers.all_disconnected(&addrs) {
                    return true;
                }
                self.recv_peer_until(timeout, |peers, _| peers.all_disconnected(&addrs)).await
            }
        }
    }

    fn skip_peer_events(&mut self) {
        loop {
            match self.peer_rx.try_recv() {
                Ok(event) => self.apply_peer_event(event),
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(broadcast::error::TryRecvError::Lagged(n)) => self.fail_peer_recv(Some(n)),
                Err(broadcast::error::TryRecvError::Closed) => self.fail_peer_recv(None),
            }
        }
    }

    async fn broadcast(&self, tx: &Transaction) -> Result<Txid, String> {
        self.panic_if_exited();
        match self.proc.rpc_call("sendrawtransaction", vec![json!(serialize_hex(tx))]).await {
            Ok(val) => {
                let s = val
                    .as_str()
                    .ok_or_else(|| format!("sendrawtransaction returned non-string: {val}"))?;
                Txid::from_str(s).map_err(|e| format!("invalid txid `{s}`: {e}"))
            }
            Err(RpcCallError::Exited(msg)) => panic!("{msg}"),
            Err(RpcCallError::Rpc {
                code,
                message,
            }) => Err(format!("sendrawtransaction RPC error {code}: {message}")),
            Err(RpcCallError::Transport(e)) => Err(e),
        }
    }
}

async fn poll_rpc(
    proc: &RdashdProcess,
    method: &str,
    params: Vec<Value>,
) -> Result<Value, RoundStop> {
    match proc.rpc_call(method, params).await {
        Ok(val) => Ok(val),
        Err(RpcCallError::Exited(_)) => Err(RoundStop::Exit),
        Err(_) if proc.stopping.load(Ordering::Acquire) => Err(RoundStop::Exit),
        Err(e) => Err(RoundStop::Retry(format!("RPC `{method}` failed: {e:?}"))),
    }
}

fn spawn_peer_poller(
    proc: Arc<RdashdProcess>,
    mut prev: HashMap<u64, SocketAddr>,
    tx: broadcast::Sender<PeerEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if proc.stopping.load(Ordering::Acquire) || proc.check_alive().is_err() {
                return;
            }
            match poll_rpc(&proc, "getpeerinfo", vec![]).await {
                Ok(val) => match parse_peer_entries(&val) {
                    Ok(current) => {
                        for (id, addr) in &prev {
                            if !current.contains_key(id) {
                                let _ = tx.send(PeerEvent::Disconnected(*addr));
                            }
                        }
                        for (id, addr) in &current {
                            if !prev.contains_key(id) {
                                let _ = tx.send(PeerEvent::Connected(*addr));
                            }
                        }
                        prev = current;
                    }
                    Err(msg) => {
                        proc.record_poller_err(format!("peer poller failed: {msg}"));
                        return;
                    }
                },
                Err(RoundStop::Retry(_)) => {}
                Err(RoundStop::Fail(msg)) => {
                    proc.record_poller_err(format!("peer poller failed: {msg}"));
                    return;
                }
                Err(RoundStop::Exit) => return,
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
}

/// Returns `Ok(Some(headers))` when `filters_committed` and `wallet_synced_height` both match
/// `headers`. `getspvinfo` omits the wallet locator anchor, so during a reorg before rewind an old
/// block's transactions can still show 0 confirmations at unchanged `(H, H, H)`; no ported test
/// replaces a block that holds a transaction of its wallet.
fn caught_up_height(info: &Value) -> Result<Option<u32>, String> {
    let field = |name| {
        info[name]
            .as_u64()
            .ok_or_else(|| format!("getspvinfo missing u64 `{name}`: {info}"))
            .map(|v| v as u32)
    };
    let (h, f, w) =
        (field("headers")?, field("filters_committed")?, field("wallet_synced_height")?);
    Ok((f == h && w == h).then_some(h))
}

fn collect_new_mempool_txs(
    val: &Value,
    seen_mempool: &mut HashSet<Txid>,
    seen_mined: &mut HashSet<Txid>,
) -> Result<Vec<Txid>, String> {
    let arr =
        val.as_array().ok_or_else(|| format!("listtransactions returned non-array: {val}"))?;
    let mut newly_seen = Vec::new();
    for entry in arr {
        let confs = entry["confirmations"].as_i64().ok_or_else(|| {
            format!("listtransactions entry missing i64 `confirmations`: {entry}")
        })?;
        let txid_str = entry["txid"]
            .as_str()
            .ok_or_else(|| format!("listtransactions entry missing string `txid`: {entry}"))?;
        let txid = Txid::from_str(txid_str)
            .map_err(|e| format!("listtransactions invalid `txid` `{txid_str}`: {e}"))?;
        if confs != 0 {
            seen_mined.insert(txid);
        } else if seen_mined.contains(&txid) {
            return Err(format!(
                "mined transaction {txid} reappeared with 0 confirmations in a caught-up round"
            ));
        } else if seen_mempool.insert(txid) {
            newly_seen.push(txid);
        }
    }
    Ok(newly_seen)
}

async fn mempool_round(
    proc: &RdashdProcess,
    seen_mempool: &mut HashSet<Txid>,
    seen_mined: &mut HashSet<Txid>,
) -> Result<(u32, Vec<Txid>), RoundStop> {
    let before = poll_rpc(proc, "getspvinfo", vec![]).await?;
    let height = caught_up_height(&before)
        .map_err(RoundStop::Fail)?
        .ok_or_else(|| RoundStop::Retry(format!("not caught up before: {before}")))?;
    let txs = poll_rpc(
        proc,
        "listtransactions",
        vec![json!("*"), json!(1_000_000), json!(0), json!(true)],
    )
    .await?;
    let after = poll_rpc(proc, "getspvinfo", vec![]).await?;
    match caught_up_height(&after).map_err(RoundStop::Fail)? {
        Some(h) if h == height => collect_new_mempool_txs(&txs, seen_mempool, seen_mined)
            .map(|new_txs| (height, new_txs))
            .map_err(RoundStop::Fail),
        _ => Err(RoundStop::Retry(format!(
            "tip changed during poll (before={height}, after={after})"
        ))),
    }
}

fn spawn_mempool_poller(
    proc: Arc<RdashdProcess>,
    tx: mpsc::UnboundedSender<Txid>,
    round_tx: watch::Sender<MempoolPollerState>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let (mut seen_mempool, mut seen_mined, mut finished_caught_up) =
            (HashSet::new(), HashSet::new(), 0u64);
        loop {
            if proc.stopping.load(Ordering::Acquire) || proc.check_alive().is_err() {
                return;
            }
            let round_id = proc.mempool_started.fetch_add(1, Ordering::AcqRel) + 1;
            match mempool_round(&proc, &mut seen_mempool, &mut seen_mined).await {
                Ok((height, new_txs)) => {
                    for txid in new_txs {
                        if tx.send(txid).is_err() {
                            return;
                        }
                    }
                    finished_caught_up = round_id;
                    let _ = round_tx.send(MempoolPollerState {
                        finished_caught_up,
                        last_detail: format!("caught up at {height}"),
                    });
                }
                Err(RoundStop::Retry(last_detail)) => {
                    let _ = round_tx.send(MempoolPollerState {
                        finished_caught_up,
                        last_detail,
                    });
                }
                Err(RoundStop::Fail(msg)) => {
                    proc.record_poller_err(format!("mempool poller failed: {msg}"));
                    return;
                }
                Err(RoundStop::Exit) => return,
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
}

fn prepare_datadir(datadir: &Path) -> Result<(), String> {
    let regtest = datadir.join("regtest");
    fs::create_dir_all(&regtest).map_err(|e| format!("create {}: {e}", regtest.display()))?;
    set_mode(datadir, 0o700)?;
    set_mode(&regtest, 0o700)
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {:o} {}: {e}", mode, path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

fn build_rpc_client(port: u16, cookie: &str) -> Client {
    let transport = SimpleHttpTransport::builder()
        .url(&format!("http://127.0.0.1:{port}"))
        .expect("invalid rpc url")
        .cookie_auth(cookie)
        .timeout(RPC_TIMEOUT)
        .build();
    Client::from_jsonrpc(jsonrpc::Client::with_transport(transport))
}

fn parse_progress(info: &Value) -> Progress {
    Progress {
        headers: info["headers"].as_u64().unwrap_or(0) as u32,
        filter_headers: info["filter_headers"].as_u64().unwrap_or(0) as u32,
        filters_committed: info["filters_committed"].as_u64().unwrap_or(0) as u32,
        synced: info["synced"].as_bool().unwrap_or(false),
        mempool_synced: info["mempool"].as_str() == Some("Synced"),
    }
}

fn parse_balances(val: &Value) -> WalletBalance {
    let mine = &val["mine"];
    let duffs = |field| {
        let btc = mine[field]
            .as_f64()
            .unwrap_or_else(|| panic!("getbalances missing float `mine.{field}`: {val}"));
        Amount::from_btc(btc)
            .unwrap_or_else(|e| panic!("invalid DASH amount `{btc}` in `mine.{field}`: {e}"))
            .to_sat()
    };
    WalletBalance {
        spendable: duffs("trusted") + duffs("untrusted_pending"),
        immature: duffs("immature"),
    }
}

fn parse_txids(val: &Value) -> HashSet<Txid> {
    val.as_array()
        .unwrap_or_else(|| panic!("listtransactions returned non-array: {val}"))
        .iter()
        .map(|e| {
            let s = e["txid"]
                .as_str()
                .unwrap_or_else(|| panic!("listtransactions entry missing `txid`: {e}"));
            Txid::from_str(s).unwrap_or_else(|err| panic!("invalid txid `{s}`: {err}"))
        })
        .collect()
}

fn parse_peer_entries(val: &Value) -> Result<HashMap<u64, SocketAddr>, String> {
    let arr = val.as_array().ok_or_else(|| format!("getpeerinfo returned non-array: {val}"))?;
    let mut peers = HashMap::with_capacity(arr.len());
    for entry in arr {
        let id = entry["id"]
            .as_u64()
            .ok_or_else(|| format!("getpeerinfo entry missing u64 `id`: {entry}"))?;
        let addr_str = entry["addr"]
            .as_str()
            .ok_or_else(|| format!("getpeerinfo entry missing string `addr`: {entry}"))?;
        let addr = addr_str
            .parse::<SocketAddr>()
            .map_err(|e| format!("getpeerinfo invalid `addr` `{addr_str}`: {e}"))?;
        peers.insert(id, addr);
    }
    Ok(peers)
}

fn tail_lines(text: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        "(empty)".to_owned()
    } else {
        lines[lines.len().saturating_sub(max_lines)..].join("\n")
    }
}

#[test]
fn stderr_tail_keeps_last_50_lines() {
    let text: String = (1..=80).map(|n| format!("line-{n}\n")).collect();
    let tail = tail_lines(&text, STDERR_TAIL_LINES);
    let lines: Vec<&str> = tail.lines().collect();
    assert_eq!((lines.len(), lines[0], lines[49]), (50, "line-31", "line-80"));
    assert_eq!(tail_lines("", STDERR_TAIL_LINES), "(empty)");
}

#[test]
fn mempool_poller_and_peer_parsers_enforce_strict_checks() {
    assert_eq!(
        caught_up_height(
            &json!({"headers": 120, "filters_committed": 120, "wallet_synced_height": 120})
        ),
        Ok(Some(120))
    );
    assert_eq!(
        caught_up_height(
            &json!({"headers": 120, "filters_committed": 119, "wallet_synced_height": 120})
        ),
        Ok(None)
    );
    assert_eq!(
        caught_up_height(
            &json!({"headers": 120, "filters_committed": 120, "wallet_synced_height": 119})
        ),
        Ok(None)
    );
    assert!(caught_up_height(&json!({"headers": 120, "filters_committed": 120})).is_err());

    let (mined, mempool) = (Txid::from_byte_array([1; 32]), Txid::from_byte_array([2; 32]));
    let (mut seen_mempool, mut seen_mined) = (HashSet::new(), HashSet::new());
    let first = collect_new_mempool_txs(
        &json!([
            {"txid": mined.to_string(), "confirmations": 3},
            {"txid": mempool.to_string(), "confirmations": 0},
            {"txid": mempool.to_string(), "confirmations": 0},
        ]),
        &mut seen_mempool,
        &mut seen_mined,
    )
    .unwrap();
    assert_eq!(first, vec![mempool]);

    let err = collect_new_mempool_txs(
        &json!([{"txid": mined.to_string(), "confirmations": 0}]),
        &mut seen_mempool,
        &mut seen_mined,
    )
    .unwrap_err();
    assert!(err.contains("reappeared with 0 confirmations"), "{err}");
    assert!(collect_new_mempool_txs(
        &json!([{"txid": mempool.to_string()}]),
        &mut seen_mempool,
        &mut seen_mined
    )
    .is_err());
    assert!(collect_new_mempool_txs(
        &json!([{"confirmations": 0}]),
        &mut seen_mempool,
        &mut seen_mined
    )
    .is_err());

    assert!(parse_peer_entries(&json!([{"id": 1, "addr": "127.0.0.1:9999"}])).is_ok());
    assert!(parse_peer_entries(&json!([{"id": 1, "addr": "not-a-socket"}])).is_err());
    assert!(parse_peer_entries(&json!([{"id": 1}])).is_err());
    assert!(parse_peer_entries(&json!({})).is_err());
}

#[tokio::test]
async fn rdashd_killed_mid_run_fails_promptly() {
    let super::sut::SpvImpl::Rdashd(binary) = super::sut::SpvImpl::from_env() else {
        return;
    };
    let mut sut = RdashdSpv::spawn(&binary, None, super::helpers::EMPTY_MNEMONIC, &[])
        .await
        .expect("spawn rdashd -spv");
    let proc = Arc::clone(&sut.proc);
    let started = Instant::now();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Some(child) = proc.child.lock().as_mut() {
            let _ = child.kill();
        }
    });

    let err = tokio::spawn(async move {
        let _ = sut.wait_mempool_tx(Duration::from_secs(30)).await;
    })
    .await
    .expect_err("killing rdashd mid-wait must panic the test");

    assert!(started.elapsed() < Duration::from_secs(5), "took {:?}", started.elapsed());
    let panic = err.into_panic();
    let msg = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or("");
    assert!(msg.contains("exited early") && msg.contains("last 50 lines of stderr"), "{msg}");
}
