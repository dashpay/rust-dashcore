//! End-to-end masternode network tests against an external `rdashd -regtest -spv` process.
//!
//! Run with:
//! ```text
//! RDASHD_PATH=<rdashd> cargo test -p dash-spv --test dashd_masternode -- --ignored tests_rdashd --test-threads=2
//! ```

use std::fmt::{self, Display};
use std::fs::{self, File};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use dash_spv::test_utils::{
    create_account_wallet, find_available_port, retain_test_dir, retain_test_dir_now, DashCoreNode,
    MasternodeTestContext,
};
use dash_spv::Network;
use dashcore::address::NetworkUnchecked;
use dashcore::{Address, Amount, Txid};
use dashcore_rpc::jsonrpc::{self, http::simple_http::SimpleHttpTransport};
use dashcore_rpc::{Client, RpcApi};
use serde_json::{json, Value};
use tokio::time;

use super::setup::{wait_for_controller_islock, TestContext, SYNC_TIMEOUT};

const START_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(60);
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const WAIT_TIMEOUT: Duration = Duration::from_secs(SYNC_TIMEOUT);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const START_POLL_INTERVAL: Duration = Duration::from_millis(50);
const STDERR_TAIL_LINES: usize = 50;
const WALLET: &str = "w";

const RPC_INTERNAL_ERROR: i32 = -32603;
const RPC_IN_WARMUP: i32 = -28;
const RPC_INVALID_ADDRESS_OR_KEY: i32 = -5;
const SPORK_OFF: i64 = 4_070_908_800;
const SEND_AMOUNT: Amount = Amount::from_sat(50_000_000);

enum RpcCallError {
    Exited(String),
    Rpc {
        code: i32,
        message: String,
    },
    Transport(String),
}

impl Display for RpcCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(message) | Self::Transport(message) => f.write_str(message),
            Self::Rpc {
                code,
                message,
            } => write!(f, "RPC error {code}: {message}"),
        }
    }
}

fn rdashd_binary() -> PathBuf {
    let raw = std::env::var_os("RDASHD_PATH")
        .filter(|v| !v.is_empty())
        .expect("RDASHD_PATH must be set to an rdashd binary to run tests_rdashd");
    let path = PathBuf::from(raw);
    assert!(path.is_file(), "RDASHD_PATH is not a file: {}", path.display());
    path
}

struct RdashdSpv {
    child: Option<Child>,
    exited: Option<ExitStatus>,
    cookie: Option<String>,
    stopping: bool,
    retained: bool,
    datadir: PathBuf,
    stderr_path: PathBuf,
    debug_log_path: PathBuf,
    rpc_port: u16,
    log_offset: u64,
}

impl RdashdSpv {
    async fn start(binary: &Path, datadir: PathBuf, mn: &MasternodeTestContext) -> Self {
        Self::start_on(binary, datadir, mn, mn.controller_addr).await
    }

    /// [`Self::start`] with `peer` as its only peer.
    async fn start_on(
        binary: &Path,
        datadir: PathBuf,
        mn: &MasternodeTestContext,
        peer: SocketAddr,
    ) -> Self {
        let had_wallet = datadir.exists();
        let regtest = prepare_datadir(&datadir).unwrap_or_else(|e| panic!("{e}"));
        let debug_log_path = regtest.join("debug.log");
        let log_offset = fs::metadata(&debug_log_path).map(|m| m.len()).unwrap_or(0);
        let cookie_path = regtest.join(".cookie");
        let _ = fs::remove_file(&cookie_path);

        let rpc_port = find_available_port();
        let stderr_path = datadir.join(format!("rdashd-{rpc_port}-stderr.log"));
        let stderr_file = File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("create {}: {e}", stderr_path.display()));

        let mut cmd = Command::new(binary);
        cmd.args([
            "-regtest",
            "-spv",
            &format!("-datadir={}", datadir.display()),
            "-keypool=20",
            "-blocksonly=0",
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
        .args(&mn.metadata.dashd_extra_args)
        .arg(format!("-connect={peer}"))
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));

        let child =
            cmd.spawn().unwrap_or_else(|e| panic!("spawn {} failed: {e}", binary.display()));

        let mut proc = Self {
            child: Some(child),
            exited: None,
            cookie: None,
            stopping: false,
            retained: false,
            datadir,
            stderr_path,
            debug_log_path,
            rpc_port,
            log_offset,
        };
        proc.wait_ready(&cookie_path).await;
        proc.keep_wallet(&mn.wallet.mnemonic, had_wallet).await;
        proc
    }

    /// The first start on a data directory makes the wallet, with the controller wallet's keys. The
    /// later ones must have loaded it.
    async fn keep_wallet(&mut self, mnemonic: &str, had_wallet: bool) {
        if !had_wallet {
            create_account_wallet(WALLET, mnemonic, true, async |method, params| {
                self.rpc_ok(method, params).await
            })
            .await
            .unwrap_or_else(|e| self.fail(e));
        }
        assert_eq!(self.rpc_ok("listwallets", vec![]).await, json!([WALLET]));
    }

    fn retain_now(&mut self) {
        if !self.retained {
            self.retained = true;
            retain_test_dir_now(&self.datadir, &format!("rdashd-{}", self.rpc_port));
        }
    }

    fn kill_child(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn fail(&mut self, msg: impl Display) -> ! {
        self.stopping = true;
        self.kill_child();
        self.retain_now();
        panic!("{msg}");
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

    fn check_alive(&mut self) -> Result<(), String> {
        if let Some(status) = self.exited {
            return Err(self.format_exit(status));
        }
        let Some(child) = self.child.as_mut() else {
            return Ok(());
        };
        let exited = match child.try_wait() {
            Ok(Some(status)) => {
                self.child = None;
                Some(status)
            }
            Ok(None) => None,
            Err(e) => return Err(format!("try_wait on rdashd failed: {e}")),
        };
        if let Some(status) = exited {
            self.exited = Some(status);
            if !self.stopping {
                self.retain_now();
                return Err(self.format_exit(status));
            }
        }
        Ok(())
    }

    async fn wait_ready(&mut self, cookie_path: &Path) {
        let deadline = Instant::now() + START_TIMEOUT;
        let mut last_err = String::from("waiting for cookie");
        loop {
            if let Err(msg) = self.check_alive() {
                panic!("{msg}");
            }
            if let Ok(raw) = fs::read_to_string(cookie_path) {
                let cookie = raw.trim().to_owned();
                if !cookie.is_empty() {
                    self.cookie = Some(cookie);
                    match self.rpc_call("getspvinfo", vec![]).await {
                        Ok(_) => return,
                        Err(RpcCallError::Exited(msg)) => panic!("{msg}"),
                        Err(RpcCallError::Rpc {
                            code: RPC_IN_WARMUP,
                            message,
                        }) => last_err = format!("warmup: {message}"),
                        Err(other) => last_err = other.to_string(),
                    }
                }
            }
            if Instant::now() >= deadline {
                let port = self.rpc_port;
                let stderr = self.stderr_tail();
                self.fail(format!(
                    "rdashd (rpc port {port}) did not answer getspvinfo within {START_TIMEOUT:?} \
                     (last error: {last_err})\nlast {STDERR_TAIL_LINES} lines of stderr:\n{stderr}"
                ));
            }
            time::sleep(START_POLL_INTERVAL).await;
        }
    }

    async fn rpc_call(&mut self, method: &str, params: Vec<Value>) -> Result<Value, RpcCallError> {
        self.check_alive().map_err(RpcCallError::Exited)?;
        let cookie = self
            .cookie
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
                time::sleep(Duration::from_millis(20)).await;
                self.check_alive().map_err(RpcCallError::Exited)?;
                Err(RpcCallError::Transport(e.to_string()))
            }
        }
    }

    async fn rpc_ok(&mut self, method: &str, params: Vec<Value>) -> Value {
        match self.rpc_call(method, params).await {
            Ok(v) => v,
            Err(RpcCallError::Exited(msg)) => panic!("{msg}"),
            Err(other) => {
                let stderr = self.stderr_tail();
                self.fail(format!(
                    "rdashd RPC `{method}` failed: {other}\nlast {STDERR_TAIL_LINES} lines of stderr:\n{stderr}"
                ));
            }
        }
    }

    async fn wait_rpc(
        &mut self,
        what: &str,
        method: &str,
        params: Vec<Value>,
        retry_rpc_err: impl Fn(i32, &str) -> bool,
        pred: impl Fn(&Value) -> bool,
    ) -> Value {
        let deadline = Instant::now() + WAIT_TIMEOUT;
        loop {
            let last = match self.rpc_call(method, params.clone()).await {
                Ok(v) if pred(&v) => return v,
                Ok(v) => v.to_string(),
                Err(RpcCallError::Rpc {
                    code,
                    message,
                }) if retry_rpc_err(code, &message) => format!("RPC error {code}: {message}"),
                Err(RpcCallError::Exited(msg)) => panic!("{msg}"),
                Err(other) => {
                    let stderr = self.stderr_tail();
                    self.fail(format!(
                        "while waiting for {what}, RPC `{method}` failed: {other}\n\
                         last {STDERR_TAIL_LINES} lines of stderr:\n{stderr}"
                    ));
                }
            };
            if Instant::now() >= deadline {
                let stderr = self.stderr_tail();
                self.fail(format!(
                    "timed out after {WAIT_TIMEOUT:?} waiting for {what}; last reply: {last}\n\
                     last {STDERR_TAIL_LINES} lines of stderr:\n{stderr}"
                ));
            }
            time::sleep(POLL_INTERVAL).await;
        }
    }

    async fn wait_synced_to(&mut self, height: u32) -> Value {
        let target = u64::from(height);
        self.wait_rpc(
            &format!("getspvinfo synced (masternodes + mempool) at height >= {height}"),
            "getspvinfo",
            vec![],
            |_, _| false,
            |info| {
                info["synced"].as_bool() == Some(true)
                    && info["masternodes"].as_str() == Some("Synced")
                    && info["mempool"].as_str() == Some("Synced")
                    && info["headers"].as_u64() >= Some(target)
                    && info["filter_headers"].as_u64() >= Some(target)
                    && info["filters_committed"].as_u64() >= Some(target)
                    && info["wallet_synced_height"].as_u64() >= Some(target)
            },
        )
        .await
    }

    async fn wait_tx(&mut self, txid: &Txid, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        self.wait_rpc(
            &format!("gettransaction({txid}): {what}"),
            "gettransaction",
            vec![json!(txid.to_string())],
            |code, _| code == RPC_INVALID_ADDRESS_OR_KEY,
            pred,
        )
        .await
    }

    async fn wait_chainlock(&mut self, min_height: u32) -> Value {
        let target = u64::from(min_height);
        self.wait_rpc(
            &format!("getbestchainlock height >= {min_height} with known_block=true"),
            "getbestchainlock",
            vec![],
            |code, msg| code == RPC_INTERNAL_ERROR && msg == "Unable to find any ChainLock",
            |cl| {
                cl["height"].as_u64().is_some_and(|h| h >= target)
                    && cl["known_block"].as_bool() == Some(true)
            },
        )
        .await
    }

    async fn receive_address(&mut self) -> Address {
        let answer = self.rpc_ok("getnewaddress", vec![]).await;
        answer
            .as_str()
            .and_then(|a| a.parse::<Address<NetworkUnchecked>>().ok())
            .and_then(|a| a.require_network(Network::Regtest).ok())
            .unwrap_or_else(|| panic!("getnewaddress gave no regtest address: {answer}"))
    }

    async fn stop(mut self) {
        if let Err(msg) = self.check_alive() {
            panic!("{msg}");
        }
        self.stopping = true;
        match self.rpc_call("stop", vec![]).await {
            Ok(_) | Err(RpcCallError::Transport(_)) | Err(RpcCallError::Exited(_)) => {}
            Err(other) => self.fail(format!("rdashd RPC `stop` failed: {other}")),
        }

        let status = match self.child.take() {
            Some(mut c) => {
                let deadline = Instant::now() + STOP_TIMEOUT;
                loop {
                    match c.try_wait() {
                        Ok(Some(status)) => break status,
                        Ok(None) if Instant::now() >= deadline => {
                            let _ = c.kill();
                            let _ = c.wait();
                            let port = self.rpc_port;
                            let stderr = self.stderr_tail();
                            self.fail(format!(
                                "rdashd (rpc port {port}) did not exit within {STOP_TIMEOUT:?} after stop RPC\n\
                                 last {STDERR_TAIL_LINES} lines of stderr:\n{stderr}"
                            ));
                        }
                        Ok(None) => time::sleep(Duration::from_millis(25)).await,
                        Err(e) => self.fail(format!("waiting for rdashd stop failed: {e}")),
                    }
                }
            }
            None => self.exited.unwrap_or_else(|| {
                let port = self.rpc_port;
                self.fail(format!("rdashd (rpc port {port}) child handle lost before stop"))
            }),
        };

        if status.code() != Some(0) {
            let port = self.rpc_port;
            let stderr = self.stderr_tail();
            self.fail(format!(
                "rdashd (rpc port {port}) exited with {status} after stop RPC\n\
                 last {STDERR_TAIL_LINES} lines of stderr:\n{stderr}"
            ));
        }

        let log = self.debug_log_since();
        if !log.contains("Shutdown: done") {
            let port = self.rpc_port;
            self.fail(format!(
                "rdashd (rpc port {port}) debug.log lacks `Shutdown: done` after clean exit:\n{}",
                tail_lines(&log, STDERR_TAIL_LINES)
            ));
        }
    }
}

impl Drop for RdashdSpv {
    fn drop(&mut self) {
        self.stopping = true;
        self.kill_child();
        if !self.retained {
            retain_test_dir(&self.datadir, &format!("rdashd-{}", self.rpc_port));
        }
    }
}

fn prepare_datadir(datadir: &Path) -> Result<PathBuf, String> {
    let regtest = datadir.join("regtest");
    fs::create_dir_all(&regtest).map_err(|e| format!("create {}: {e}", regtest.display()))?;
    set_mode(datadir, 0o700)?;
    set_mode(&regtest, 0o700)?;
    Ok(regtest)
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

fn tail_lines(text: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        "(empty)".to_owned()
    } else {
        lines[lines.len().saturating_sub(max_lines)..].join("\n")
    }
}

async fn controller_height(ctx: &mut TestContext) -> u32 {
    ctx.blocking(|mn| mn.controller.get_block_count()).await
}

async fn controller_chainlock_height(ctx: &mut TestContext) -> Option<u32> {
    ctx.blocking(|mn| {
        mn.controller
            .try_rpc_call("getbestchainlock", &[])
            .and_then(|cl| cl["height"].as_u64())
            .map(|h| h as u32)
    })
    .await
}

fn tx_block_height(node: &DashCoreNode, txid: &Txid, top: u32) -> u32 {
    let txid = txid.to_string();
    (0..=top)
        .rev()
        .find(|&height| {
            let hash = node.get_block_hash(height).to_string();
            let block = node.try_rpc_call("getblock", &[hash.into(), 1.into()]).expect("getblock");
            block["tx"].as_array().is_some_and(|txs| txs.iter().any(|t| t.as_str() == Some(&txid)))
        })
        .unwrap_or_else(|| panic!("no block at or below {top} carries {txid}"))
}

/// The DIP24 cycle whose quorum signed `txid`'s InstantSend lock, as the controller has it.
async fn islock_cycle(ctx: &mut TestContext, txid: Txid) -> String {
    let locks = ctx
        .blocking(move |mn| mn.controller.try_rpc_call("getislocks", &[json!([txid.to_string()])]))
        .await
        .expect("getislocks");
    locks[0]["cycleHash"].as_str().unwrap_or_else(|| panic!("no cycleHash in {locks}")).to_owned()
}

fn assert_receive_detail(tx: &Value, addr: &Address, expected: Amount) {
    let addr_str = addr.to_string();
    let details = tx["details"].as_array().unwrap_or_else(|| panic!("missing details in {tx}"));
    let found = details.iter().any(|d| {
        d["category"].as_str() == Some("receive")
            && d["address"].as_str() == Some(addr_str.as_str())
            && d["amount"].as_f64().and_then(|btc| Amount::from_btc(btc).ok()) == Some(expected)
    });
    assert!(found, "expected receive detail of {expected} to {addr_str} in {tx}");
}

async fn assert_chainlock_matches_controller(ctx: &mut TestContext, cl: &Value, min_height: u32) {
    let got_height =
        cl["height"].as_u64().unwrap_or_else(|| panic!("missing height in {cl}")) as u32;
    assert!(got_height >= min_height, "getbestchainlock height {got_height} < {min_height}: {cl}");
    assert_eq!(cl["known_block"].as_bool(), Some(true), "chainlock block must be known: {cl}");
    let expected_hash = ctx.blocking(move |mn| mn.controller.get_block_hash(got_height)).await;
    assert_eq!(
        cl["blockhash"].as_str(),
        Some(expected_hash.to_string().as_str()),
        "getbestchainlock hash mismatch at height {got_height}: {cl}"
    );
}

fn assert_confirmed_chainlock_tx(tx: &Value, tx_height: u32, tip: u32) {
    assert_eq!(tx["chainlock"].as_bool(), Some(true), "expected chainlock=true: {tx}");
    assert_eq!(
        tx["lastprocessedblock"]["height"].as_u64(),
        Some(u64::from(tip)),
        "expected lastprocessedblock.height == {tip}: {tx}"
    );
    assert_eq!(
        tx["blockheight"].as_u64(),
        Some(u64::from(tx_height)),
        "expected blockheight == {tx_height}: {tx}"
    );
    let expected_confs = i64::from(tip - tx_height + 1);
    assert_eq!(
        tx["confirmations"].as_i64(),
        Some(expected_confs),
        "expected confirmations == {expected_confs}: {tx}"
    );
}

async fn sync_after_dkg(ctx: &mut TestContext, spv: &mut RdashdSpv, prev_tip: u32) -> u32 {
    let tip = controller_height(ctx).await;
    assert!(tip > prev_tip, "DKG cycle should advance tip past {prev_tip}, got {tip}");
    spv.wait_synced_to(tip).await;
    if let Some(cl) = controller_chainlock_height(ctx).await.filter(|&h| h > prev_tip) {
        spv.wait_chainlock(cl).await;
    }
    tip
}

/// Counterpart to `tests_instantsend::test_instantsend_full_lifecycle`:
/// sync -> DKG cycle -> payment -> 0-conf InstantSend lock -> ChainLock -> confirmed wallet tx.
#[tokio::test]
#[ignore = "needs RDASHD_PATH"]
async fn test_rdashd_instantsend_full_lifecycle() {
    let binary = rdashd_binary();
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    let mut spv = RdashdSpv::start(&binary, ctx.storage_path().join("rdashd"), &ctx.mn_ctx).await;
    let initial_tip = ctx.mn_ctx.expected_height;
    spv.wait_synced_to(initial_tip).await;

    ctx.blocking(|mn| mn.mine_dkg_cycle()).await.expect("DKG cycle should succeed");
    sync_after_dkg(&mut ctx, &mut spv, initial_tip).await;

    let addr = spv.receive_address().await;
    let to = addr.clone();
    let txid = ctx.blocking(move |mn| mn.controller.send_to_address(&to, SEND_AMOUNT)).await;
    wait_for_controller_islock(&mut ctx, &txid, 60).await;

    let seen =
        spv.wait_tx(&txid, "payment in wallet", |v| v["confirmations"].as_i64() == Some(0)).await;
    assert_eq!(
        seen["chainlock"].as_bool(),
        Some(false),
        "unmined tx must not be chainlocked: {seen}"
    );
    assert_receive_detail(&seen, &addr, SEND_AMOUNT);

    let locked = spv
        .wait_tx(&txid, "InstantSend lock at 0 confirmations", |v| {
            v["confirmations"].as_i64() == Some(0)
                && v["instantlock"].as_bool() == Some(true)
                && v["instantlock_internal"].as_bool() == Some(true)
                && v["chainlock"].as_bool() == Some(false)
        })
        .await;
    assert_receive_detail(&locked, &addr, SEND_AMOUNT);

    let cl_height = ctx
        .blocking(|mn| mn.mine_blocks_and_wait_for_chainlock(3, 60))
        .await
        .expect("ChainLock should be produced after DKG cycle completion");
    let tx_height = ctx.blocking(move |mn| tx_block_height(&mn.controller, &txid, cl_height)).await;
    let tip = controller_height(&mut ctx).await;

    let cl = spv.wait_chainlock(cl_height).await;
    assert_chainlock_matches_controller(&mut ctx, &cl, cl_height).await;

    spv.wait_synced_to(tip).await;
    let confirmed = spv
        .wait_tx(&txid, "chainlocked confirmation", |v| {
            v["chainlock"].as_bool() == Some(true)
                && v["confirmations"].as_i64().is_some_and(|c| c >= 1)
                && v["lastprocessedblock"]["height"].as_u64() == Some(u64::from(tip))
        })
        .await;
    assert_confirmed_chainlock_tx(&confirmed, tx_height, tip);
    assert_eq!(
        confirmed["instantlock"].as_bool(),
        Some(true),
        "expected instantlock=true: {confirmed}"
    );

    spv.stop().await;
}

/// Counterpart to `tests_instantsend::test_instantsend_across_quorum_rotation`:
/// payment and 0-conf InstantSend lock before and after a second DKG cycle.
#[tokio::test]
#[ignore = "needs RDASHD_PATH"]
async fn test_rdashd_instantsend_across_quorum_rotation() {
    let binary = rdashd_binary();
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    let mut spv = RdashdSpv::start(&binary, ctx.storage_path().join("rdashd"), &ctx.mn_ctx).await;
    let initial_tip = ctx.mn_ctx.expected_height;
    spv.wait_synced_to(initial_tip).await;

    ctx.blocking(|mn| mn.mine_dkg_cycle()).await.expect("first DKG cycle should succeed");
    let post_first_tip = sync_after_dkg(&mut ctx, &mut spv, initial_tip).await;

    let addr1 = spv.receive_address().await;
    let to1 = addr1.clone();
    let pre_txid = ctx.blocking(move |mn| mn.controller.send_to_address(&to1, SEND_AMOUNT)).await;
    wait_for_controller_islock(&mut ctx, &pre_txid, 60).await;
    let pre = spv
        .wait_tx(&pre_txid, "pre-rotation InstantSend lock", |v| {
            v["confirmations"].as_i64() == Some(0)
                && v["instantlock"].as_bool() == Some(true)
                && v["instantlock_internal"].as_bool() == Some(true)
                && v["chainlock"].as_bool() == Some(false)
        })
        .await;
    assert_receive_detail(&pre, &addr1, SEND_AMOUNT);

    ctx.blocking(|mn| mn.mine_dkg_cycle()).await.expect("second DKG cycle should succeed");
    ctx.blocking(|mn| mn.bump_mocktime(30)).await;
    sync_after_dkg(&mut ctx, &mut spv, post_first_tip).await;

    let addr2 = spv.receive_address().await;
    let to2 = addr2.clone();
    let post_txid = ctx.blocking(move |mn| mn.controller.send_to_address(&to2, SEND_AMOUNT)).await;
    wait_for_controller_islock(&mut ctx, &post_txid, 60).await;
    let post = spv
        .wait_tx(&post_txid, "post-rotation InstantSend lock", |v| {
            v["confirmations"].as_i64() == Some(0)
                && v["instantlock"].as_bool() == Some(true)
                && v["instantlock_internal"].as_bool() == Some(true)
                && v["chainlock"].as_bool() == Some(false)
        })
        .await;
    assert_receive_detail(&post, &addr2, SEND_AMOUNT);
    assert_ne!(
        islock_cycle(&mut ctx, pre_txid).await,
        islock_cycle(&mut ctx, post_txid).await,
        "the second lock must come from the new cycle"
    );

    spv.stop().await;
}

/// Counterpart to `tests_instantsend::test_instantsend_islock_arrives_before_tx`:
/// stop process, send and wait for controller IS lock, restart on the same data directory.
#[tokio::test]
#[ignore = "needs RDASHD_PATH"]
async fn test_rdashd_instantsend_islock_arrives_before_tx() {
    let binary = rdashd_binary();
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    let datadir = ctx.storage_path().join("rdashd");
    let mut spv = RdashdSpv::start(&binary, datadir.clone(), &ctx.mn_ctx).await;
    let initial_tip = ctx.mn_ctx.expected_height;
    spv.wait_synced_to(initial_tip).await;

    ctx.blocking(|mn| mn.mine_dkg_cycle()).await.expect("DKG cycle should succeed");
    let post_dkg_tip = sync_after_dkg(&mut ctx, &mut spv, initial_tip).await;
    let addr = spv.receive_address().await;
    spv.stop().await;

    let to = addr.clone();
    let txid = ctx.blocking(move |mn| mn.controller.send_to_address(&to, SEND_AMOUNT)).await;
    wait_for_controller_islock(&mut ctx, &txid, 60).await;
    ctx.blocking(|mn| mn.bump_mocktime(30)).await;

    let mut spv = RdashdSpv::start(&binary, datadir, &ctx.mn_ctx).await;
    spv.wait_synced_to(post_dkg_tip).await;
    ctx.blocking(|mn| mn.bump_mocktime(30)).await;

    let locked = spv
        .wait_tx(&txid, "InstantSend lock after reconnect", |v| {
            v["confirmations"].as_i64() == Some(0)
                && v["instantlock"].as_bool() == Some(true)
                && v["instantlock_internal"].as_bool() == Some(true)
                && v["chainlock"].as_bool() == Some(false)
        })
        .await;
    assert_receive_detail(&locked, &addr, SEND_AMOUNT);

    spv.stop().await;
}

/// Counterpart to `tests_chainlock::test_chainlock_promotes_in_block_tx`:
/// SPORK_2 off -> unlocked mempool payment -> mined and ChainLocked without InstantSend.
#[tokio::test]
#[ignore = "needs RDASHD_PATH"]
async fn test_rdashd_chainlock_without_instantsend() {
    let binary = rdashd_binary();
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    let mut spv = RdashdSpv::start(&binary, ctx.storage_path().join("rdashd"), &ctx.mn_ctx).await;
    let initial_tip = ctx.mn_ctx.expected_height;
    spv.wait_synced_to(initial_tip).await;

    ctx.blocking(|mn| {
        mn.controller
            .try_rpc_call("sporkupdate", &["SPORK_2_INSTANTSEND_ENABLED".into(), SPORK_OFF.into()])
    })
    .await
    .expect("disable SPORK_2_INSTANTSEND_ENABLED");

    ctx.blocking(|mn| mn.mine_dkg_cycle()).await.expect("DKG cycle should succeed");
    ctx.blocking(|mn| {
        for node in &mn.masternodes {
            let start = Instant::now();
            loop {
                let off = node
                    .try_rpc_call("spork", &["show".into()])
                    .is_some_and(|s| s["SPORK_2_INSTANTSEND_ENABLED"] == SPORK_OFF);
                if off {
                    break;
                }
                assert!(start.elapsed() < WAIT_TIMEOUT, "masternode did not receive SPORK_2 off");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    })
    .await;
    sync_after_dkg(&mut ctx, &mut spv, initial_tip).await;

    let addr = spv.receive_address().await;
    let to = addr.clone();
    let txid = ctx.blocking(move |mn| mn.controller.send_to_address(&to, SEND_AMOUNT)).await;

    let unconfirmed = spv
        .wait_tx(&txid, "unlocked mempool payment", |v| v["confirmations"].as_i64() == Some(0))
        .await;
    assert_eq!(
        unconfirmed["instantlock"].as_bool(),
        Some(false),
        "expected no lock: {unconfirmed}"
    );
    assert_eq!(
        unconfirmed["instantlock_internal"].as_bool(),
        Some(false),
        "expected no InstantSend lock: {unconfirmed}"
    );
    assert_eq!(
        unconfirmed["chainlock"].as_bool(),
        Some(false),
        "expected no chainlock: {unconfirmed}"
    );
    assert_receive_detail(&unconfirmed, &addr, SEND_AMOUNT);

    let cl_height = ctx
        .blocking(|mn| mn.mine_blocks_and_wait_for_chainlock(3, 60))
        .await
        .expect("ChainLock should be produced after DKG cycle completion");
    let tx_height = ctx.blocking(move |mn| tx_block_height(&mn.controller, &txid, cl_height)).await;
    let tip = controller_height(&mut ctx).await;

    let cl = spv.wait_chainlock(cl_height).await;
    assert_chainlock_matches_controller(&mut ctx, &cl, cl_height).await;

    spv.wait_synced_to(tip).await;
    let confirmed = spv
        .wait_tx(&txid, "chainlocked tx without InstantSend", |v| {
            v["chainlock"].as_bool() == Some(true)
                && v["confirmations"].as_i64().is_some_and(|c| c >= 1)
                && v["lastprocessedblock"]["height"].as_u64() == Some(u64::from(tip))
        })
        .await;
    assert_confirmed_chainlock_tx(&confirmed, tx_height, tip);
    assert_eq!(
        confirmed["instantlock_internal"].as_bool(),
        Some(false),
        "no lock may come from InstantSend when SPORK_2 is off: {confirmed}"
    );
    assert_eq!(
        confirmed["instantlock"].as_bool(),
        Some(true),
        "Core sets instantlock=true once chainlocked: {confirmed}"
    );

    spv.stop().await;
}

/// Counterpart to `tests_sync::test_masternode_list_sync_with_restart`. A start that reaches no
/// peer has the stored headers and the height of the stored ChainLock (`getbestchainlock`, as in
/// Core, waits for the next lock). After new blocks and a DKG cycle, the next start follows the
/// network again: it verifies a ChainLock made after it.
#[tokio::test]
#[ignore = "needs RDASHD_PATH"]
async fn test_rdashd_restart_with_new_blocks_and_dkg_cycle() {
    let binary = rdashd_binary();
    let Some(mut ctx) = TestContext::new(false).await else {
        return;
    };

    let datadir = ctx.storage_path().join("rdashd");
    let mut spv = RdashdSpv::start(&binary, datadir.clone(), &ctx.mn_ctx).await;
    let initial_tip = ctx.mn_ctx.expected_height;
    spv.wait_synced_to(initial_tip).await;
    ctx.blocking(|mn| mn.mine_dkg_cycle()).await.expect("DKG cycle should succeed");
    sync_after_dkg(&mut ctx, &mut spv, initial_tip).await;
    let first_cl = ctx
        .blocking(|mn| mn.mine_blocks_and_wait_for_chainlock(1, 60))
        .await
        .expect("ChainLock should be produced after DKG cycle completion");
    let first_tip = controller_height(&mut ctx).await;
    let kept = spv.wait_chainlock(first_cl).await;
    spv.wait_synced_to(first_tip).await;
    spv.stop().await;

    let nobody = format!("127.0.0.1:{}", find_available_port()).parse().expect("an address");
    let mut spv = RdashdSpv::start_on(&binary, datadir.clone(), &ctx.mn_ctx, nobody).await;
    let kept_height = kept["height"].as_u64().expect("a ChainLock's height");
    let info = spv
        .wait_rpc(
            &format!("getspvinfo chainlock_height >= {kept_height} from the store"),
            "getspvinfo",
            vec![],
            |_, _| false,
            |info| info["chainlock_height"].as_u64() >= Some(kept_height),
        )
        .await;
    assert_eq!(info["peers"].as_u64(), Some(0), "{info}");
    let chain = spv.rpc_ok("getblockchaininfo", vec![]).await;
    assert_eq!(chain["headers"].as_u64(), Some(u64::from(first_tip)), "{chain}");
    spv.stop().await;

    ctx.blocking(|mn| {
        mn.move_blocks(2);
        mn.mine_dkg_cycle()
    })
    .await
    .expect("DKG cycle while stopped should succeed");
    let after_dkg_tip = controller_height(&mut ctx).await;
    assert!(after_dkg_tip > first_tip);
    let expected_tip_hash = ctx.blocking(|mn| mn.controller.get_best_block_hash()).await;

    let mut spv = RdashdSpv::start(&binary, datadir, &ctx.mn_ctx).await;
    spv.wait_synced_to(after_dkg_tip).await;
    assert_eq!(spv.rpc_ok("getblockcount", vec![]).await.as_u64(), Some(u64::from(after_dkg_tip)));
    assert_eq!(
        spv.rpc_ok("getbestblockhash", vec![]).await.as_str(),
        Some(expected_tip_hash.to_string().as_str())
    );

    let cl_height = ctx
        .blocking(|mn| mn.mine_blocks_and_wait_for_chainlock(3, 60))
        .await
        .expect("ChainLock after restart should succeed");
    assert!(cl_height > after_dkg_tip);
    let cl = spv.wait_chainlock(cl_height).await;
    assert_chainlock_matches_controller(&mut ctx, &cl, cl_height).await;

    let final_tip = controller_height(&mut ctx).await;
    spv.wait_synced_to(final_tip).await;
    spv.stop().await;
}
