//! One dash-spv sync, or one start without a network, timed and written to `summary.txt`.
//! Settings come from `BENCH_*` variables. The ones run.sh doesn't set:
//!
//! - `BENCH_MOBILE_RUNTIME=1`: dash-spv-ffi's 2 workers and 2 blocking threads.
//! - `BENCH_STORAGE_KEEP=1`: open `BENCH_STORAGE_DIR` as it is instead of emptying it. Needs
//!   `BENCH_OUTPUT_DIR`, so that the store takes no logs.
//! - `BENCH_OUTPUT_DIR`: where the log, profiles and summary go (default: the storage dir).
//! - `BENCH_NO_NETWORK=1`: start on a kept store without peers, idle, and fail if one connected.
//!   Needs `BENCH_STORAGE_KEEP=1`.
//! - `BENCH_NO_MEMPOOL=1`: disable mempool tracking.
//! - `BENCH_IDLE_SECS`: the idle time before RSS is read (default 30 without a network, else 0).
//! - `BENCH_TIMEOUT_SECS`: how long a sync may take (default 1800).

mod dashboard;
mod metrics;
#[cfg(target_os = "linux")]
mod profile;
#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use dash_spv::network::NetworkManager;
use dash_spv::{BlockHeaderTip, ClientConfig, DashSpvClient, EventHandler};
use dashcore::Network;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet::wallet::ManagedWalletInfo;
use key_wallet::ExtendedPubKey;
use key_wallet_manager::{WalletId, WalletInterface, WalletManager};
use tokio::runtime::Runtime;
use tokio::sync::RwLock;
use tracing_subscriber::prelude::*;

use crate::dashboard::Dashboard;
use crate::metrics::{BenchEventHandler, IdleWindow, RunMetrics};

/// dash-spv-ffi's constants of the same names, SB0 §7's mobile budget. A test compares them.
const MOBILE_WORKER_THREADS: usize = 2;
const MOBILE_MAX_BLOCKING_THREADS: usize = 2;

/// How long a no-network run idles once ready, unless `BENCH_IDLE_SECS` says otherwise.
const NO_NETWORK_IDLE_SECS: u64 = 30;

type Wallets = WalletManager<ManagedWalletInfo>;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var(key).ok().map(|v| PathBuf::from(v.trim())).filter(|p| !p.as_os_str().is_empty())
}

fn env_flag(key: &str) -> Result<bool> {
    match env_or(key, "").trim() {
        "" | "0" => Ok(false),
        "1" => Ok(true),
        other => Err(anyhow!("{key} must be 0 or 1, got '{other}'")),
    }
}

fn env_secs(key: &str, default: u64) -> Result<Duration> {
    match env_or(key, "").trim() {
        "" => Ok(Duration::from_secs(default)),
        v => v.parse().map(Duration::from_secs).with_context(|| format!("bad {key} '{v}'")),
    }
}

/// The configuration `mode` names. It finds peers itself when the mode does and none are given,
/// but never with `no_network`.
fn client_config(mode: &str, peers: &[SocketAddr], no_network: bool) -> Result<ClientConfig> {
    let (network, remote) = match mode {
        "local" => (Network::Testnet, false),
        "testnet" => (Network::Testnet, true),
        "mainnet" => (Network::Mainnet, true),
        "regtest" => (Network::Regtest, false),
        other => {
            return Err(anyhow!(
                "BENCH_MODE must be 'local', 'testnet', 'mainnet' or 'regtest', got '{other}'"
            ))
        }
    };
    if no_network && !peers.is_empty() {
        return Err(anyhow!("BENCH_NO_NETWORK=1 requires an empty BENCH_PEERS"));
    }
    if !remote && peers.is_empty() && !no_network {
        return Err(anyhow!("BENCH_MODE={mode} requires BENCH_PEERS (the local peer addresses)"));
    }
    let mut config = ClientConfig::new(network);
    let discover = remote && peers.is_empty() && !no_network;
    config.restrict_to_configured_peers = !discover;
    // A plain regtest chain has no masternodes to sync.
    config.enable_masternodes = network != Network::Regtest;
    for addr in peers {
        config.add_peer(*addr);
    }
    Ok(config)
}

/// The client's storage: `dir`, emptied unless `keep`, or a temporary one. A run that would harm a
/// kept store is refused before anything is touched.
fn storage_dir(
    dir: Option<PathBuf>,
    output: Option<&Path>,
    keep: bool,
    no_network: bool,
) -> Result<(PathBuf, Option<tempfile::TempDir>)> {
    if no_network && !keep {
        return Err(anyhow!("BENCH_NO_NETWORK=1 requires BENCH_STORAGE_KEEP=1"));
    }
    if keep && output.is_none() {
        return Err(anyhow!("BENCH_STORAGE_KEEP=1 requires BENCH_OUTPUT_DIR"));
    }
    match (dir, keep) {
        (Some(path), true) if path.is_dir() => Ok((path, None)),
        (Some(path), true) => {
            Err(anyhow!("BENCH_STORAGE_KEEP=1: {} is not a directory", path.display()))
        }
        (None, true) => Err(anyhow!("BENCH_STORAGE_KEEP=1 requires BENCH_STORAGE_DIR")),
        (Some(path), false) => {
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).context("create bench storage dir")?;
            Ok((path, None))
        }
        (None, false) => {
            let td = tempfile::tempdir().context("temp storage dir")?;
            Ok((td.path().to_path_buf(), Some(td)))
        }
    }
}

/// The wallet file's lines: each a mnemonic or an account-level BIP44 account-0 xpub.
fn load_wallet_lines() -> Vec<String> {
    std::env::var("BENCH_WALLET_FILE")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .and_then(|path| std::fs::read_to_string(&path).ok())
        .map(|contents| {
            contents
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn proc_status_kb(field: &str) -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix(field))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn add_wallets(
    manager: &mut Wallets,
    lines: &[String],
    birth_height: u32,
) -> Result<Vec<WalletId>> {
    lines
        .iter()
        .map(|line| {
            if ExtendedPubKey::from_str(line).is_ok() {
                return manager
                    .import_bip44_account_xpub(line, birth_height)
                    .map_err(|e| anyhow!("wallet from xpub: {e}"));
            }
            manager
                .create_wallet_from_mnemonic(
                    line,
                    birth_height,
                    WalletAccountCreationOptions::default(),
                )
                .map_err(|e| anyhow!("wallet from mnemonic: {e}"))
        })
        .collect()
}

/// Adds the wallets to a client opened on a synced store, born at its tip so that an idle window
/// measures no rescan.
async fn add_wallets_at_tip<N: NetworkManager>(
    client: &DashSpvClient<Wallets, N>,
    lines: &[String],
) -> Result<(BlockHeaderTip, Vec<WalletId>)> {
    let tip = client.tip_header().await.context("BENCH_NO_NETWORK=1 needs a synced store")?;
    let ids = add_wallets(&mut *client.wallet().write().await, lines, tip.height())?;
    Ok((tip, ids))
}

/// Keeps a client without a network idle for `window` and reports what it saw since its start.
async fn idle<W: WalletInterface, N: NetworkManager>(
    client: &DashSpvClient<W, N>,
    handler: &BenchEventHandler,
    window: Duration,
) -> IdleWindow {
    tokio::time::sleep(window).await;
    handler.idle_window(client.peer_count().await)
}

/// The sync's figures and, after a finished one, the RSS in KiB once it idled for `window`. They
/// are read last, so they include an error from the idle time.
async fn synced(handler: &BenchEventHandler, window: Duration) -> (RunMetrics, Option<u64>) {
    let mut rss_kb = None;
    if handler.completed() && !window.is_zero() {
        tokio::time::sleep(window).await;
        rss_kb = proc_status_kb("VmRSS:");
    }
    (handler.snapshot(), rss_kb)
}

fn runtime(mobile: bool) -> std::io::Result<Runtime> {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if mobile {
        runtime
            .worker_threads(MOBILE_WORKER_THREADS)
            .max_blocking_threads(MOBILE_MAX_BLOCKING_THREADS);
    }
    runtime.enable_all().build()
}

fn main() -> Result<()> {
    runtime(env_flag("BENCH_MOBILE_RUNTIME")?).context("tokio runtime")?.block_on(run())
}

async fn run() -> Result<()> {
    let dashboard = Arc::new(Dashboard::new());

    let mode = env_or("BENCH_MODE", "local").trim().to_ascii_lowercase();
    let peers: Vec<SocketAddr> = std::env::var("BENCH_PEERS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| p.parse::<SocketAddr>().with_context(|| format!("bad peer {p}")))
        .collect::<Result<_>>()?;
    let no_network = env_flag("BENCH_NO_NETWORK")?;
    let config = client_config(&mode, &peers, no_network)?;

    let output_dir = env_path("BENCH_OUTPUT_DIR");
    let (storage_dir, _tempdir_guard) = storage_dir(
        env_path("BENCH_STORAGE_DIR"),
        output_dir.as_deref(),
        env_flag("BENCH_STORAGE_KEEP")?,
        no_network,
    )?;
    let output_dir = output_dir.unwrap_or_else(|| storage_dir.clone());
    std::fs::create_dir_all(&output_dir).context("create bench output dir")?;

    let log_file = std::fs::File::create(output_dir.join("run.log")).context("create run.log")?;
    let terminal_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,dash_spv_bench=info"));
    let file_filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new("warn,dash_spv=debug,dash_spv_bench=debug")
    });
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(dashboard.log_writer())
                .with_filter(terminal_filter),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(log_file))
                .with_filter(file_filter),
        )
        .init();

    #[cfg(target_os = "linux")]
    let profilers = profile::start();

    let start_height: Option<u32> =
        std::env::var("BENCH_START_HEIGHT").ok().and_then(|v| v.trim().parse().ok());

    let wallet_lines = load_wallet_lines();
    let timeout = env_secs("BENCH_TIMEOUT_SECS", 1800)?;
    let idle_secs = env_secs(
        "BENCH_IDLE_SECS",
        if no_network {
            NO_NETWORK_IDLE_SECS
        } else {
            0
        },
    )?;

    tracing::info!(
        "dash-spv-bench: mode={} ({}) on {:?}, wallets={}",
        mode,
        if config.restrict_to_configured_peers {
            format!("{} peers", peers.len())
        } else {
            "DNS discovery".to_string()
        },
        config.network,
        wallet_lines.len(),
    );

    // The milestones count from the line above: what comes before it is in the time from spawn to
    // the log's first line.
    let handler = Arc::new(BenchEventHandler::new(dashboard.clone()));

    let mut config = config.with_storage_path(storage_dir);
    config.start_from_height = start_height;
    if env_flag("BENCH_NO_MEMPOOL")? {
        config.enable_mempool_tracking = false;
    }
    if let Ok(v) = std::env::var("BENCH_MAX_PEERS") {
        if let Ok(n) = v.trim().parse() {
            config.max_peers = n;
        }
    }

    let mut wallet_manager = Wallets::new(config.network);
    let mut wallet_ids = Vec::new();
    if !no_network {
        wallet_ids = add_wallets(&mut wallet_manager, &wallet_lines, start_height.unwrap_or(0))?;
    }
    let wallet = Arc::new(RwLock::new(wallet_manager));
    let wallet_probe = wallet.clone();

    let client = DashSpvClient::with_router(
        config,
        dash_spv::network::RouterDeps::new(),
        wallet,
        vec![handler.clone() as Arc<dyn EventHandler>],
    )
    .await
    .map_err(|e| anyhow!("client new: {e}"))?;

    let mut report = String::new();
    if no_network {
        let (tip, ids) = add_wallets_at_tip(&client, &wallet_lines).await?;
        wallet_ids = ids;
        let _ = writeln!(report, "store_tip_height:     {}", tip.height());
        let _ = writeln!(report, "store_tip_hash:       {}", tip.hash());
    }

    if let Err(e) = client.run().await {
        let _ = client.shutdown().await;
        return Err(anyhow!("client run: {e}"));
    }
    let ready_wall_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();

    let mut idle_window = None;
    let mut synced_peak_rss_kb = None;
    if no_network {
        let seen = idle(&client, &handler, idle_secs).await;
        let _ = writeln!(report, "ready_wall_ms:        {ready_wall_ms}");
        if let Some(kb) = proc_status_kb("VmRSS:") {
            let _ = writeln!(report, "idle_rss_mib:         {}", kb / 1024);
        }
        let _ = writeln!(report, "{seen}");
        idle_window = Some(seen);
    } else {
        tokio::select! {
            _ = handler.wait_done() => {}
            _ = tokio::time::sleep(timeout) => {}
            _ = tokio::signal::ctrl_c() => eprintln!("ctrl-c received, shutting down..."),
        }
        let (metrics, rss_kb) = synced(&handler, idle_secs).await;
        synced_peak_rss_kb = proc_status_kb("VmHWM:");
        let _ = writeln!(report, "{metrics}");
        if let Some(kb) = rss_kb {
            let _ = writeln!(report, "synced_rss_mib:       {}", kb / 1024);
        }
    }

    client.shutdown().await.map_err(|e| anyhow!("client shutdown: {e}"))?;

    let peak_rss_kb = proc_status_kb("VmHWM:");
    #[cfg(target_os = "linux")]
    profilers.finish(&output_dir);

    if let Some(kb) = synced_peak_rss_kb {
        let _ = writeln!(report, "synced_peak_rss_mib:  {:.1}", kb as f64 / 1024.0);
    }
    if let Some(kb) = peak_rss_kb {
        let _ = writeln!(report, "peak_rss_mib:         {}", kb / 1024);
    }

    if !wallet_ids.is_empty() {
        let w = wallet_probe.read().await;
        let synced_height = w.synced_height();
        let _ = writeln!(report, "wallet_synced_height: {synced_height}");
        if !no_network {
            let ms = handler
                .wallet_synced_ms(synced_height)
                .map_or_else(|| "-".to_string(), |ms| ms.to_string());
            let _ = writeln!(report, "wallet_synced_ms:     {ms}");
        }
        let _ = writeln!(report, "wallet_addresses:     {}", w.monitored_addresses().len());

        for (i, id) in wallet_ids.iter().enumerate() {
            let txs: usize = w
                .get_wallet_info(id)
                .map(|info| info.accounts().all_accounts().iter().map(|a| a.tx_count()).sum())
                .unwrap_or(0);

            let (confirmed, total) =
                w.get_wallet_balance(id).map(|b| (b.confirmed(), b.total())).unwrap_or((0, 0));

            let _ = writeln!(
                report,
                "wallet[{i}] transactions={txs} confirmed_sat={confirmed} total_sat={total}"
            );
        }

        let _ = writeln!(report, "wallet_describe:\n{}", w.describe().await);
    }

    print!("\n{report}");
    if let Err(e) = std::fs::write(output_dir.join("summary.txt"), &report) {
        tracing::warn!("could not write summary.txt: {e}");
    }
    tracing::info!("run outputs written to {}", output_dir.display());

    idle_window.map_or(Ok(()), |seen| seen.check())
}
