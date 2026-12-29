//! The wallets' mixing clients in the node: what they read of it, their commands, and the thread
//! that runs them. Without a loaded wallet there is no thread and no listener on V's signals. Core
//! citations are v24.0.7.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;

use dash_args::{ArgsManager, RuntimeError};
use dash_coinjoin::inouts::CoinView as _;
use dash_coinjoin::options::{ClientArgs, ClientOptions};
use dash_consensus::BlockId;
use dash_consensus::coins::Coin;
use dash_evo::types::ProTxHash;
use dash_p2p::{NetCore, OutMsg, Service};
use dash_p2p_core::ProtocolVersion;
use dash_params::Network;
use dash_primitives::{OutPoint, Transaction, TxHash, TxOut};
use dashd_chainstate::chain::{ChainViewHandle, ValidationInterface, ValidationSignals};
use dashd_coinjoin::client_env::{ClientHost, NodeClientEnv};
use dashd_coinjoin::clients::Clients;
use dashd_coinjoin::dsq::SharedQueues;
use dashd_coinjoin::server::ServerClock as _;
use dashd_coinjoin::wallet::{
    CallContext, ClientCall, ClientNode, ClientRuntime, MixingSigner, Worker,
};
use dashd_masternode::meta::MasternodeMetaMan;
use dashd_masternode::tip::TipMnList;
use dashd_p2p::Shared;
use dashd_rpc::protocol::RpcError;
use dashd_rpc::sign::sign_transaction;
use dashd_rpc::wallet::{MixingInfo, MixingMasternode, MixingOff, MixingSession, NodeMixing};
use dashd_store::flatfile::{FlatFs as _, MIN_DISK_SPACE, OsFs};
use dashd_wallet::spend::signing_provider;
use dashd_wallet_api::{LoaderListener, SigningData, Subscription, Wallet, WalletLoader};

use super::adapters::{NodeChainView, NodeRandom, NodeServerClock};
use super::mempool::NodeMempool;
use super::role::{Tick, Ticks};
use crate::host::trace_thread;

/// What step 7c gives the clients of the node.
pub(super) struct NodeParts {
    pub chain: NodeChainView,
    pub tip: TipMnList,
    pub mempool: NodeMempool,
    pub meta: Arc<MasternodeMetaMan>,
    pub clock: NodeServerClock,
    pub core: Arc<NetCore>,
    pub shared: Arc<Shared>,
    pub view: ChainViewHandle,
    pub signals: ValidationSignals,
}

/// What the clients ask of the node beyond its adapters.
pub struct Host {
    core: Arc<NetCore>,
    network: Network,
    datadir: PathBuf,
}

impl ClientHost for Host {
    fn network(&self) -> Network {
        self.network
    }

    /// An unreadable free space counts as plenty, as in the node's own check.
    // Core: util/fs_helpers.cpp CheckDiskSpace
    fn has_disk_space(&self) -> bool {
        OsFs::new().available_space(&self.datadir).unwrap_or(u64::MAX) >= MIN_DISK_SPACE
    }

    fn is_masternode_or_disconnect_requested(&self, address: &Service) -> bool {
        self.core.is_masternode_or_disconnect_requested(address)
    }

    fn peer_version(&self, address: &Service) -> Option<ProtocolVersion> {
        let peers = self.core.peers();
        let peer = peers.iter().find(|p| {
            p.addr().service == *address && p.successfully_connected() && !p.disconnect_requested()
        });
        peer.map(|p| p.common_version())
    }
}

/// `CWallet::SignTransaction` over the coins the client gives.
struct Signer;

impl MixingSigner for Signer {
    fn sign(
        &self,
        tx: &mut Transaction,
        spent: &BTreeMap<OutPoint, TxOut>,
        keys: &SigningData,
        hash_type: i32,
    ) -> bool {
        let coin = |out: &TxOut| Coin::new(out.value(), out.script_pubkey().as_bytes(), 0, false);
        let coins = spent.iter().map(|(outpoint, out)| (*outpoint, coin(out))).collect();
        let errors = sign_transaction(tx, &signing_provider(keys), &coins, hash_type);
        errors.keys().all(|&i| !spent.contains_key(&tx.inputs()[i].prevout()))
    }
}

/// The node as the clients use it, on their thread.
pub struct NodeClients {
    chain: NodeChainView,
    tip: TipMnList,
    mempool: NodeMempool,
    meta: Arc<MasternodeMetaMan>,
    random: NodeRandom,
    host: Host,
    shared: Arc<Shared>,
    clock: NodeServerClock,
    /// The latest `GetTime()` a call has had.
    now: i64,
    unspent: Box<dyn Fn(&OutPoint) -> bool + Send>,
}

impl ClientNode for NodeClients {
    type Env<'a> = NodeClientEnv<'a, NodeChainView, NodeMempool, NodeRandom, Host>;

    fn call(&mut self) -> ClientCall<'_, Self::Env<'_>> {
        self.now = self.now.max(self.clock.now());
        ClientCall {
            env: NodeClientEnv {
                chain: &self.chain,
                list: Arc::clone(&self.tip.load().list),
                mempool: &self.mempool,
                meta: &self.meta,
                random: &mut self.random,
                host: &self.host,
                now: self.now,
                adjusted_time: self.clock.adjusted_time(),
            },
            cx: CallContext {
                signer: &Signer,
                is_unspent_on_network: &*self.unspent,
            },
        }
    }

    fn connect(&self, pro_tx_hash: &TxHash) {
        self.host.core.add_pending_masternode(*pro_tx_hash.as_bytes());
    }

    fn send(&self, masternode: &Service, message: OutMsg) {
        self.shared.push_to_addr(masternode, message);
    }
}

type Runtime = ClientRuntime<NodeClients>;

/// Core's `cj_walletman` and `CoinJoinLoaderImpl`: made with the node's wallets, and given its
/// clients at step 7c.
// Core: coinjoin/interfaces.cpp:23-70
pub struct Mixing {
    /// `-enablecoinjoin`.
    enabled: bool,
    /// `-coinjoinautostart`.
    autostart: bool,
    options: ClientOptions,
    /// `nCoinJoinRounds` for the wallets, which count a coin's rounds up to it.
    rounds: Arc<AtomicI32>,
    /// The node is a light client, on which no wallet mixes.
    light: bool,
    network: Network,
    datadir: PathBuf,
    installed: OnceLock<Installed>,
    /// The clients' and [`Starter`]'s on the wallets.
    subscriptions: Mutex<Vec<Subscription>>,
}

struct Installed {
    runtime: Arc<Runtime>,
    queues: SharedQueues,
    tip: TipMnList,
    view: ChainViewHandle,
    signals: ValidationSignals,
    thread: Mutex<Thread>,
    /// There is a thread to give work to.
    runs: AtomicBool,
}

enum Thread {
    /// Without a wallet, or with one when the system gave no thread.
    Waits(Worker<NodeClients>),
    Runs(JoinHandle<Worker<NodeClients>>, Arc<dyn ValidationInterface>),
    /// While it starts or ends, and once the node has stopped the mixing.
    Ended,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Mixing {
    pub fn new(
        args: &ArgsManager,
        network: Network,
        light: bool,
    ) -> Result<Arc<Mixing>, RuntimeError> {
        let number = |name: &str| -> Result<Option<i64>, RuntimeError> {
            args.is_arg_set(name).then(|| args.get_int_arg(name, 0)).transpose()
        };
        let enabled = args.get_bool_arg("-enablecoinjoin", true)?;
        let options = ClientOptions::from_args(&ClientArgs {
            multi_session: Some(args.get_bool_arg("-coinjoinmultisession", false)?),
            sessions: number("-coinjoinsessions")?,
            rounds: number("-coinjoinrounds")?,
            amount: number("-coinjoinamount")?,
            denoms_goal: number("-coinjoindenomsgoal")?,
            denoms_hard_cap: number("-coinjoindenomshardcap")?,
        });
        Ok(Arc::new(Mixing {
            enabled,
            rounds: Arc::new(options.rounds.into()),
            autostart: args.get_bool_arg("-coinjoinautostart", false)?,
            options: ClientOptions {
                enabled,
                ..options
            },
            light,
            network,
            datadir: args.get_data_dir_net()?,
            installed: OnceLock::new(),
            subscriptions: Mutex::default(),
        }))
    }

    /// `CCoinJoinClientOptions::IsEnabled`.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn rounds(&self) -> &Arc<AtomicI32> {
        &self.rounds
    }

    /// Step 7c: the clients over the node, which join `queues`.
    pub(super) fn install(&self, node: NodeParts, queues: SharedQueues) -> Clients {
        let NodeParts {
            chain,
            tip,
            mempool,
            meta,
            clock,
            core,
            shared,
            view,
            signals,
        } = node;
        let pool = mempool.clone();
        let clients = NodeClients {
            chain,
            tip: tip.clone(),
            mempool,
            meta,
            random: NodeRandom,
            host: Host {
                core,
                network: self.network,
                datadir: self.datadir.clone(),
            },
            shared,
            clock,
            now: 0,
            unspent: Box::new(move |outpoint| {
                pool.coin(outpoint).is_some() && !pool.is_spent(outpoint)
            }),
        };
        let (runtime, worker) = ClientRuntime::new(clients, self.options, queues.clone());
        let clients = runtime.clients().clone();
        let installed = self.installed.set(Installed {
            runtime,
            queues,
            tip,
            view,
            signals,
            thread: Mutex::new(Thread::Waits(worker)),
            runs: AtomicBool::new(false),
        });
        assert!(installed.is_ok(), "step 7c runs once");
        clients
    }

    /// Before step 9 loads the first wallet: each has a client from its load to its unload.
    // Core: coinjoin/interfaces.cpp:38-45
    pub fn follow(self: &Arc<Self>, loader: &dyn WalletLoader) {
        if let Some(installed) = self.installed.get() {
            let clients = installed.runtime.follow(loader);
            let starter = loader.subscribe(Arc::new(Starter(Arc::downgrade(self))));
            *lock(&self.subscriptions) = vec![clients, starter];
        }
    }

    /// The masternodes the wallets mix on, whose connections the maintenance leaves alone.
    pub fn masternodes(&self) -> Vec<Service> {
        self.running().map_or_else(Vec::new, |installed| installed.runtime.clients().masternodes())
    }

    /// `ticks` with the clients': their second after the queues', and their minute. The ticks do
    /// not keep the clients, which hold the chain, past the node's shutdown.
    // Core: coinjoin/walletman.cpp:121-138, :210-219
    pub fn add_to(self: &Arc<Self>, ticks: &mut Ticks) {
        ticks.wallet = ticks.wallet.take().map(|queues| {
            let this = Arc::downgrade(self);
            Arc::new(move |down| {
                queues(down);
                let mixing = this.upgrade().filter(|_| !down);
                if let Some(installed) = mixing.as_ref().and_then(|mixing| mixing.running()) {
                    installed.runtime.clients().tick();
                }
            }) as Tick
        });
        let this = Arc::downgrade(self);
        ticks.pending = Some(Arc::new(move |down| {
            let Some(mixing) = this.upgrade().filter(|_| !down) else {
                return;
            };
            if let Some(installed) = mixing.installed.get() {
                if installed.fails() {
                    installed.start();
                }
                if mixing.running().is_some() {
                    installed.runtime.clients().check_pending();
                }
            }
        }));
    }

    /// Before the wallets close: the clients release what they took and mix no more.
    // Core: init.cpp:339-341, wallet/load.cpp:160-170
    pub fn flush(&self) {
        if let Some(installed) = self.installed.get() {
            installed.runtime.flush();
        }
    }

    /// Once the wallets are unloaded: no client runs after this returns.
    pub fn stop(&self) {
        lock(&self.subscriptions).clear();
        if let Some(installed) = self.installed.get() {
            let mut thread = lock(&installed.thread);
            installed.stop(&mut thread);
            *thread = Thread::Ended;
        }
    }

    fn running(&self) -> Option<&Installed> {
        self.installed.get().filter(|installed| installed.runs.load(Ordering::Acquire))
    }

    /// `f` on the client of `wallet`; `None` when it has just been unloaded.
    fn client<T>(&self, wallet: &str, f: impl FnOnce(&Runtime, &str) -> Option<T>) -> Option<T> {
        self.installed.get().and_then(|installed| f(&installed.runtime, wallet))
    }
}

impl Installed {
    /// The thread and the listener, for the first wallet.
    fn start(&self) {
        let mut thread = lock(&self.thread);
        if self.runtime.is_empty() {
            return;
        }
        let worker = match std::mem::replace(&mut *thread, Thread::Ended) {
            Thread::Waits(worker) => Arc::new(Mutex::new(Some(worker))),
            other => return *thread = other,
        };
        let given = Arc::clone(&worker);
        let run = move || {
            let worker = lock(&given).take().expect("given to this thread");
            worker.run()
        };
        match trace_thread("cj-clients", run) {
            Ok(handle) => {
                let listener: Arc<dyn ValidationInterface> = Arc::new(TipListener {
                    clients: self.runtime.clients().clone(),
                    view: self.view.clone(),
                });
                self.signals.register(Arc::clone(&listener));
                *thread = Thread::Runs(handle, listener);
                self.runs.store(true, Ordering::Release);
            }
            Err(e) => {
                tracing::error!("the CoinJoin clients' thread did not start: {e}");
                if let Some(worker) = lock(&worker).take() {
                    *thread = Thread::Waits(worker);
                }
            }
        }
    }

    /// The system gave no thread for the loaded wallets.
    fn fails(&self) -> bool {
        !self.runs.load(Ordering::Acquire) && !self.runtime.is_empty()
    }

    fn stop(&self, thread: &mut Thread) {
        let (handle, listener) = match std::mem::replace(thread, Thread::Ended) {
            Thread::Runs(handle, listener) => (handle, listener),
            other => return *thread = other,
        };
        self.runs.store(false, Ordering::Release);
        self.signals.unregister(&listener);
        self.runtime.clients().stop();
        // A panic there has already ended the process.
        if let Ok(worker) = handle.join() {
            *thread = Thread::Waits(worker);
        }
    }
}

/// `CoinJoinLoaderImpl::AddWallet`, after the clients' own listener made the client; and the end of
/// their thread with the last one, which waits for the thread: no wallet is left that could keep it.
struct Starter(std::sync::Weak<Mixing>);

impl LoaderListener for Starter {
    // Core: coinjoin/interfaces.cpp:38-45, wallet/init.cpp:212-226
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        let Some(mixing) = self.0.upgrade() else {
            return;
        };
        let Some(installed) = mixing.installed.get() else {
            return;
        };
        installed.start();
        if !mixing.enabled {
            return;
        }
        if mixing.autostart {
            mixing.start(wallet.name());
        }
        let options = mixing.options();
        tracing::info!(
            "CoinJoin: autostart={}, multisession={},sessions={}, rounds={}, amount={}, denoms_goal={}, denoms_hardcap={}",
            i32::from(mixing.autostart),
            i32::from(options.multi_session),
            options.sessions,
            options.rounds,
            options.amount,
            options.denoms_goal,
            options.denoms_hard_cap,
        );
    }

    fn unloading(&self, _: &str) {
        let mixing = self.0.upgrade();
        if let Some(installed) = mixing.as_ref().and_then(|mixing| mixing.installed.get()) {
            let mut thread = lock(&installed.thread);
            if installed.runtime.is_empty() {
                installed.stop(&mut thread);
            }
        }
    }
}

/// `cj_walletman` among V's listeners.
struct TipListener {
    clients: Clients,
    view: ChainViewHandle,
}

impl ValidationInterface for TipListener {
    // Core: coinjoin/walletman.cpp:140-146
    fn updated_block_tip(&self, new: BlockId, fork: Option<BlockId>, ibd: bool) {
        if ibd || fork == Some(new) {
            return;
        }
        if let Some(height) = self.view.entry(new).and_then(|e| i32::try_from(e.height).ok()) {
            self.clients.updated_block_tip(height);
        }
    }
}

/// A client that is unloaded while a command waits for it answers as an idle one, where Core reports
/// an internal bug.
impl NodeMixing for Mixing {
    fn off(&self) -> Option<MixingOff> {
        if self.light {
            Some(MixingOff::Light)
        } else if !self.enabled {
            Some(MixingOff::Option)
        } else if self.installed.get().is_none_or(Installed::fails) {
            Some(MixingOff::Internal)
        } else {
            None
        }
    }

    fn options(&self) -> ClientOptions {
        let installed = self.installed.get();
        installed.map_or(self.options, |installed| installed.runtime.options(|options| *options))
    }

    fn set_rounds(&self, rounds: i32) {
        if let Some(installed) = self.installed.get() {
            installed.runtime.options(|options| options.rounds = rounds);
            self.rounds.store(rounds, Ordering::Relaxed);
        }
    }

    fn set_amount(&self, amount: i32) {
        if let Some(installed) = self.installed.get() {
            installed.runtime.options(|options| options.amount = amount);
        }
    }

    fn is_mixing(&self, wallet: &str) -> bool {
        self.client(wallet, |runtime, name| runtime.with_client(name, |c| c.is_mixing()))
            .unwrap_or(false)
    }

    fn start(&self, wallet: &str) -> bool {
        self.client(wallet, |runtime, name| runtime.with_client(name, |c| c.start_mixing()))
            .unwrap_or(false)
    }

    fn stop(&self, wallet: &str) -> bool {
        self.client(wallet, |runtime, name| {
            runtime.with_client(name, |client| {
                let mixed = client.is_mixing();
                client.stop_mixing();
                mixed
            })
        })
        .unwrap_or(false)
    }

    fn reset(&self, wallet: &str) -> Result<(), RpcError> {
        let reset = self.client(wallet, |runtime, name| {
            runtime.call(name, |client, mixing| client.reset_pool(mixing))
        });
        reset.transpose()?;
        Ok(())
    }

    fn statuses(&self, wallet: &str) -> Result<Option<Vec<String>>, RpcError> {
        let statuses = self.client(wallet, |runtime, name| {
            runtime.call(name, |client, mixing| {
                client.is_mixing().then(|| client.session_statuses(mixing))
            })
        });
        Ok(statuses.transpose()?.flatten())
    }

    fn info(&self, wallet: &str) -> MixingInfo {
        let Some(installed) = self.installed.get() else {
            return MixingInfo::default();
        };
        let list = installed.tip.load().list;
        let info = installed.runtime.with_client(wallet, |client| MixingInfo {
            running: client.is_mixing(),
            pending_inputs: client.pending().len(),
            sessions: client
                .session_infos()
                .map(|session| MixingSession {
                    masternode: session.masternode.map(|mn| MixingMasternode {
                        pro_tx_hash: mn.pro_tx_hash,
                        collateral: mn.collateral,
                        service: mn.address.clone(),
                        net_info: list
                            .get(&ProTxHash::from(*mn.pro_tx_hash.as_bytes()))
                            .map(|dmn| dash_primitives::NetInfo::clone(&dmn.cold.net_info)),
                    }),
                    denomination: session.denomination,
                    state: session.state,
                    entries_count: session.entries_count,
                })
                .collect(),
        });
        info.unwrap_or_default()
    }

    fn queue_size(&self) -> Option<usize> {
        self.installed.get()?.queues.size()
    }
}

#[cfg(test)]
mod tests {
    use dash_primitives::{TxIn, TxType};
    use dashd_wallet_api::fake::{FakeChain, FakeLoader};
    use dashd_wallet_api::{CreateOptions, KeyUse, Pool, with_ops};

    use super::*;

    /// `SIGHASH_ALL | SIGHASH_ANYONECANPAY`, as in a session.
    const HASH_TYPE: i32 = 0x81;

    /// The wallet's inputs get signatures and another's stays as it is; an input of the wallet that
    /// its keys cannot sign is a failure.
    // Core: coinjoin/client.cpp:592-606
    #[test]
    fn the_signer_answers_for_the_wallets_inputs() {
        let loader = FakeLoader::new(FakeChain::new());
        loader.create("w", CreateOptions::default()).expect("a new name");
        let wallet = loader.fake("w").expect("just made");
        let ours = with_ops(&*wallet, |ops| Ok(ops.reserve_destination(Pool::External)?.script))
            .expect("a key");
        let other = [&[0x76, 0xa9, 20][..], &[7; 20], &[0x88, 0xac]].concat();
        let outpoint = |n| OutPoint::new(TxHash::from([n; 32]), 0);
        let input = |n| TxIn::new(outpoint(n), Vec::new().into(), u32::MAX);
        let out = |script: &Vec<u8>| TxOut::from_duffs(100_001, script.clone().into());
        let sign = |spent: &[(u8, &Vec<u8>)]| {
            let outputs = vec![out(&other)];
            let inputs = vec![input(2), input(1)];
            let mut tx = Transaction::new(2, TxType::Spend, inputs, outputs, 0, Vec::new());
            let spent = spent.iter().map(|&(n, script)| (outpoint(n), out(script))).collect();
            let signed = with_ops(&*wallet, |ops| {
                let mut signed = false;
                ops.with_signing_data(&[&ours], KeyUse::CoinJoin, &mut |keys| {
                    signed = Signer.sign(&mut tx, &spent, keys, HASH_TYPE);
                })?;
                Ok(signed)
            });
            // The hash type of the signature each starts with.
            let types = tx.inputs().iter().map(|input| {
                let script = input.script_sig().as_bytes();
                script.first().map(|&length| script[usize::from(length)])
            });
            (signed.expect("an unlocked wallet"), types.collect::<Vec<_>>())
        };
        let ours_only = vec![None, Some(0x81)];
        assert_eq!(sign(&[(1, &ours)]), (true, ours_only.clone()));
        assert_eq!(sign(&[(1, &ours), (2, &other)]), (false, ours_only));
        assert_eq!(sign(&[(1, &ours), (2, &ours)]), (true, vec![Some(0x81); 2]));
    }
}
