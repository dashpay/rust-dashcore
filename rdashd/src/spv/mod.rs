//! `-spv`: the dash-spv client as dashd-node's [`SpvHost`]. The client and its tasks run on their
//! own small runtime; init, shutdown and the liveness job run on the node's threads.

mod chain;
mod config;
mod events;
mod liveness;
mod owned;
pub mod panic;
mod rerun;
mod rpc;
#[cfg(test)]
mod wallet_tests;
mod wallets;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak, mpsc};
use std::time::{Duration, Instant};

use dash_args::ArgsManager;
use dash_clock::Clock as _;
use dash_consensus::BlsCtx;
use dash_consensus::primitives::BlockHash;
use dash_params::ChainSetup;
use dash_spv::network::RouterDeps;
use dash_spv::{ClientConfig, DashSpvClient, EventHandler, SpvFailStop};
use dashd_node::InitFailure;
use dashd_node::logging::Logger;
use dashd_node::spv_mode::{SpvHost, SpvSetup, SpvStart};
use dashd_node::wallet::{WalletHost, Wallets};
use dashd_node::warnings::Warnings;
use dashd_rpc::core_write::TxJsonParams;
use dashd_rpc::server::RpcServer;
use dashd_wallet_api::WalletLoader;
use tokio::runtime::Runtime;
use tokio::sync::RwLock;

use chain::{Client, SpvChain};
use events::{RdashdEvents, SpvCache};
use liveness::{Liveness, Ticks};
use panic::Fatal;
use rerun::Reruns;
use rpc::{RpcSlot, SpvStaticInfo};
use wallets::{SpvWallets, Tracker};

pub type SpvClient = DashSpvClient<SpvWallets>;

const SPV_WORKERS: usize = 2;
const SPV_BLOCKING: usize = 2;
/// How long shutdown waits before it asks whether the runtime still runs, and for the runtime.
const SHUTDOWN_STEP: Duration = Duration::from_secs(10);
/// The most shutdown waits for a client whose runtime still runs.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(120);
const STALLED: &str = "SPV runtime stalled; the store was not flushed";
const TOO_SLOW: &str =
    "the SPV client did not stop within 120 s; whether its store was flushed is not known";

/// What the liveness job, the heartbeat and shutdown share.
#[derive(Default)]
struct Shared {
    stopping: AtomicBool,
    /// Set before the abort when the runtime stalled: shutdown must not wait on its workers.
    runtime_stalled: AtomicBool,
    /// Counts up every second the runtime runs.
    beat: AtomicU64,
    /// Held for a whole liveness tick.
    ticks: Mutex<Ticks>,
    reruns: Reruns,
}

impl Shared {
    /// Ends the liveness job: no tick holds the client when this returns. No further run starts.
    fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.reruns.wake();
        drop(self.ticks.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

/// SPV mode's client. Shutdown takes each part before it stops it, so main's catch path can run
/// shutdown again after a panic in it.
pub struct SpvNode {
    rt: Option<Runtime>,
    /// The one handle left at shutdown, which consumes the client. The client clones itself into its
    /// own tasks, which its stop joins.
    client: Option<Arc<SpvClient>>,
    /// Says when the task that runs the client again has ended.
    reruns_end: Option<mpsc::Receiver<Result<(), String>>>,
    /// The client and caches for the RPC commands, filled in `start` and emptied in `drop_rpc`.
    rpc: Arc<RpcSlot>,
    /// Set before the client.
    fatal: Option<Fatal>,
    shared: Arc<Shared>,
    /// The runtime stalled: the client was leaked and the runtime must not be waited for.
    leaked: bool,
    logger: Option<Arc<Logger>>,
    warnings: Arc<Warnings>,
    /// What the wallets see; set in `construct`.
    chain: Option<Arc<SpvChain>>,
    /// Set in `construct`, unless the wallet is disabled.
    wallets: Option<SpvWallet>,
}

/// The wallets with what their commands are made of.
struct SpvWallet {
    wallets: Wallets,
    args: Arc<ArgsManager>,
    params: ChainSetup,
}

impl Default for SpvNode {
    fn default() -> Self {
        Self::new(Arc::new(Warnings::new()))
    }
}

impl SpvNode {
    pub fn new(warnings: Arc<Warnings>) -> Self {
        let shared = Arc::new(Shared::default());
        let cache = Arc::new(SpvCache::default());
        let rpc = Arc::new(RpcSlot::new(Arc::clone(&shared), cache, Arc::clone(&warnings)));
        Self {
            rt: None,
            client: None,
            reruns_end: None,
            rpc,
            fatal: None,
            shared,
            leaked: false,
            logger: None,
            warnings,
            chain: None,
            wallets: None,
        }
    }
}

impl SpvHost for SpvNode {
    fn construct(&mut self, setup: SpvSetup<'_>) -> Result<(), InitFailure> {
        let host = WalletHost::new(
            Arc::clone(setup.args),
            (Arc::clone(&setup.ui), Arc::clone(&self.warnings)),
            setup.clock,
            setup.shutdown,
        );
        let genesis = BlockHash::from(*setup.chain.consensus.hash_genesis_block.as_bytes());
        let chain = Arc::clone(self.chain.insert(Arc::new(SpvChain::new(host, genesis))));
        let wallets = Wallets::construct(setup.args, setup.chain, &setup.ui, chain as _)?;
        self.wallets = wallets.map(|wallets| SpvWallet {
            wallets,
            args: Arc::clone(setup.args),
            params: setup.chain.clone(),
        });
        Ok(())
    }

    fn start(&mut self, ctx: SpvStart<'_>) -> Result<(), InitFailure> {
        let logger = Arc::clone(ctx.ui.logger());
        self.logger = Some(Arc::clone(&logger));
        self.fatal = Some(Fatal::new(&ctx.abort));
        let (config, peers) = config::client_config(&ctx)?;
        let filters_enabled = config.enable_filters;
        let local_relay = config.enable_mempool_tracking;
        let subversion = config.user_agent.clone();
        let cache = self.rpc.cache();
        cache.reset_start_time(ctx.clock.node_now().secs());
        let chain = self.chain.as_ref().expect("constructed");
        let own = self.wallets.as_ref().map(|own| &own.wallets);
        let shared = Arc::clone(&self.shared);
        let events = Arc::new(RdashdEvents::new(&ctx, cache, Arc::clone(chain), shared));
        if let Some(own) = own {
            own.verify(ctx.args)?;
        }
        let loader = own.map(|own| Arc::clone(own.service()) as Arc<dyn WalletLoader>);
        let wallets = SpvWallets::new(loader.clone(), Arc::clone(chain), config.network);
        let tracker = Arc::clone(wallets.tracker());

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(SPV_WORKERS)
            .max_blocking_threads(SPV_BLOCKING)
            .thread_name("spv")
            .enable_all()
            .build()
            .map_err(|e| InitFailure::Error(format!("Cannot start the SPV runtime: {e}")))?;
        let rt = self.rt.insert(rt);
        // Shutdown reads it from here on: after a failed start too.
        rt.spawn(heartbeat(Arc::clone(&self.shared)));
        let client = rt.block_on(connect(config, wallets, Arc::clone(&events)))?;
        let client = self.client.insert(Arc::new(client));
        chain.attach(Client {
            headers: Arc::new(rt.block_on(client.header_reader())),
            relay: Arc::clone(&self.rpc) as _,
        });
        if let Some(own) = own {
            chain.host().start_timers()?;
            own.load()?;
        }
        let run = client.run();
        #[cfg(feature = "test-hooks")]
        let run = crate::test_hooks::spv_run(run);
        rt.block_on(run).map_err(|e| error(e.to_string()))?;
        events.started();
        let again = {
            let (client, events) = (Arc::downgrade(client), Arc::clone(&events));
            move || run_again(Weak::clone(&client), Arc::clone(&tracker), Arc::clone(&events))
        };
        let (tx, rx) = mpsc::sync_channel(1);
        self.reruns_end = Some(rx);
        let shared = Arc::clone(&self.shared);
        rt.spawn(async move {
            shared.reruns.serve(&shared.stopping, again).await;
            let _ = tx.send(Ok(()));
        });

        let info = SpvStaticInfo {
            chain_name: ctx
                .chain
                .devnet_name
                .clone()
                .unwrap_or_else(|| ctx.chain.network.network_id().to_owned()),
            genesis_time: i64::from(ctx.chain.genesis.time),
            spv_dir: ctx.spv_dir.clone(),
            tx_json: TxJsonParams {
                key_io: dashd_node::rpc::key_io_params(ctx.chain),
                service: dashd_rpc::server::is_deprecated_rpc_enabled(ctx.args, "service"),
            },
            subversion,
            local_services: client.local_services(),
            local_relay,
            filters_enabled,
            wallets: loader.map(|loader| (loader, Arc::clone(chain))),
        };
        self.rpc.attach(Arc::clone(client), rt.handle().clone(), info);
        let liveness = Liveness::new(&ctx, client, events, Arc::clone(&self.shared));
        ctx.scheduler.schedule_every(move || liveness.tick(), liveness::TICK);
        if let Some(own) = own {
            own.service().start_wallets();
        }
        logger.log_printf(&format!(
            "SPV mode: store {}, wallets {}, peers {peers}\n",
            ctx.spv_dir.display(),
            own.map_or(0, |own| own.service().wallets().len())
        ));
        #[cfg(feature = "test-hooks")]
        crate::test_hooks::after_spv_start(rt, client.fail_stop(), &ctx.spv_dir);
        Ok(())
    }

    fn register_rpc(&self, table: &Arc<RpcServer>) -> Result<(), InitFailure> {
        rpc::register(table, Arc::clone(&self.rpc));
        if let Some(own) = &self.wallets {
            let bls = Box::new(|| BlsCtx::BASIC);
            own.wallets.register(table, &own.args, &own.params, bls)?;
        }
        Ok(())
    }

    /// Nothing to interrupt: only [`shutdown`](Self::shutdown) stops the client's network.
    fn interrupt(&self) {
        #[cfg(feature = "test-hooks")]
        crate::test_hooks::in_spv_interrupt(self.client.as_deref());
    }

    fn shutdown(&mut self) -> Result<(), String> {
        self.shared.stop();
        self.drop_rpc();
        if let Some(chain) = &self.chain {
            chain.host().stop_timers();
        }
        self.rpc.wait_in_flight(rpc::DRAIN_BOUND);
        let stopped = self.client.take().map_or(Ok(()), |client| self.stop_client(client));
        #[cfg(feature = "test-hooks")]
        crate::test_hooks::in_spv_shutdown();
        if let Some(chain) = self.chain.take() {
            chain.detach();
        }
        if let Some(own) = self.wallets.take() {
            own.wallets.shutdown();
        }
        if let Some(rt) = self.rt.take() {
            if self.leaked {
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(SHUTDOWN_STEP);
            }
        }
        stopped
    }
}

impl SpvNode {
    /// Takes the client from the RPC commands, which the stopped RPC server no longer runs.
    fn drop_rpc(&self) {
        self.rpc.detach();
    }

    /// Stops the client and closes its store. A stalled runtime, or a handle that outlived the
    /// RPC commands', leaks the client: the store stays unflushed, and its lock ends with the
    /// process.
    fn stop_client(&mut self, client: Arc<SpvClient>) -> Result<(), String> {
        let rt = self.rt.as_ref().expect("the client runs on it");
        if self.shared.runtime_stalled.load(Ordering::SeqCst) {
            self.leaked = true;
            std::mem::forget(client);
            return Err(STALLED.to_owned());
        }
        let beat = || self.shared.beat.load(Ordering::SeqCst);
        // A run that has begun holds the client.
        if let Some(end) = self.reruns_end.take()
            && let Err(gave_up) = wait_for_stop(&end, beat, SHUTDOWN_STEP, SHUTDOWN_LIMIT)
        {
            self.leaked = true;
            std::mem::forget(client);
            return Err(gave_up.to_owned());
        }
        let client = Arc::try_unwrap(client).map_err(|client| {
            let handles = Arc::strong_count(&client);
            self.leaked = true;
            std::mem::forget(client);
            if let Some(logger) = &self.logger {
                logger.log_printf(&format!("SPV client still has {handles} handles at shutdown\n"));
            }
            "SPV client handles outlived shutdown; the store was not flushed".to_owned()
        })?;
        let latch = Arc::clone(client.fail_stop());
        let (tx, rx) = mpsc::sync_channel(1);
        rt.spawn(async move {
            #[cfg(feature = "test-hooks")]
            crate::test_hooks::before_spv_stop().await;
            let _ = tx.send(client.shutdown().await.map_err(|e| e.to_string()));
        });
        let stopped = wait_for_stop(&rx, beat, SHUTDOWN_STEP, SHUTDOWN_LIMIT);
        stopped.unwrap_or_else(|gave_up| {
            self.leaked = true;
            Err(gave_up.to_owned())
        })?;
        unreported(&latch, self.fatal.as_ref().expect("set before the client"))
    }
}

/// The error of a stop that found no fault: a fail-stop that tripped once the shutdown was
/// requested, which the events and the liveness job leave to the shutdown. The client's own stop
/// only logs its failed flush.
fn unreported(latch: &SpvFailStop, fatal: &Fatal) -> Result<(), String> {
    match latch.reason() {
        Some(cause) if !fatal.reported() => Err(cause),
        _ => Ok(()),
    }
}

/// The client's stop result, or why the wait for it ended: a whole `step` passed without a
/// heartbeat, or `limit` passed. A tokio timeout is no bound when every worker is blocked.
fn wait_for_stop(
    rx: &mpsc::Receiver<Result<(), String>>,
    beat: impl Fn() -> u64,
    step: Duration,
    limit: Duration,
) -> Result<Result<(), String>, &'static str> {
    let deadline = Instant::now() + limit;
    loop {
        let before = beat();
        match rx.recv_timeout(step) {
            Ok(stopped) => return Ok(stopped),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Ok(Err("the SPV client's stop panicked".to_owned()));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if beat() == before {
                    return Err(STALLED);
                }
                if Instant::now() >= deadline {
                    return Err(TOO_SLOW);
                }
            }
        }
    }
}

/// Runs the client again after its chain went back to an earlier start. An error of the run is the
/// client's end.
async fn run_again(client: Weak<SpvClient>, tracker: Arc<Tracker>, events: Arc<RdashdEvents>) {
    let Some(client) = client.upgrade() else {
        return;
    };
    // The headers do not read before the stop has ended, and may have no block before the run.
    client.stop().await;
    tokio::task::block_in_place(|| tracker.chain_starts_again());
    match client.run().await {
        Ok(()) => tokio::task::block_in_place(|| tracker.chain_starts_again()),
        Err(e) => events.stopped(&e.to_string()),
    }
}

async fn heartbeat(shared: Arc<Shared>) {
    let mut every = tokio::time::interval(Duration::from_secs(1));
    loop {
        every.tick().await;
        shared.beat.fetch_add(1, Ordering::SeqCst);
    }
}

fn error(text: impl Into<String>) -> InitFailure {
    InitFailure::Error(text.into())
}

/// The client on the router, over its opened store.
async fn connect(
    config: ClientConfig,
    wallets: SpvWallets,
    events: Arc<RdashdEvents>,
) -> Result<SpvClient, InitFailure> {
    let handlers: Vec<Arc<dyn EventHandler>> = vec![events];
    let wallets = Arc::new(RwLock::new(wallets));
    DashSpvClient::with_router(config, RouterDeps::new(), wallets, handlers)
        .await
        .map_err(|e| error(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stop that outlasts one step is waited for while the runtime runs, up to the limit, and
    /// given up on once it does not.
    #[test]
    fn a_slow_stop_is_waited_for_while_the_runtime_beats() {
        let (step, long) = (Duration::from_millis(50), Duration::from_secs(60));
        let beat = AtomicU64::new(0);
        let beats = || beat.fetch_add(1, Ordering::SeqCst);

        let (tx, rx) = mpsc::sync_channel(1);
        let slow = std::thread::spawn(move || {
            std::thread::sleep(step * 5);
            tx.send(Ok(())).unwrap();
        });
        assert_eq!(wait_for_stop(&rx, beats, step, long), Ok(Ok(())));
        slow.join().unwrap();

        let (tx, rx) = mpsc::sync_channel(1);
        let slower = std::thread::spawn(move || {
            std::thread::sleep(step * 20);
            let _ = tx.send(Ok(()));
        });
        assert_eq!(wait_for_stop(&rx, beats, step, step * 2), Err(TOO_SLOW));
        slower.join().unwrap();

        let (tx, rx) = mpsc::sync_channel(1);
        assert_eq!(wait_for_stop(&rx, || 7, step, long), Err(STALLED), "no beat in a step");
        drop(tx);
        let ended = wait_for_stop(&rx, || 7, step, long);
        assert_eq!(ended, Ok(Err("the SPV client's stop panicked".to_owned())));
    }
}
