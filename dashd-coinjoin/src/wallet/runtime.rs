//! The loaded wallets' clients, and the worker that runs them. The message thread and the
//! scheduler reach them only through [`Clients`]: a call here takes a wallet's lock and may wait.

use std::collections::BTreeMap;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use dash_coinjoin::manager::{ClientEffect, ClientEnv, ClientManager, Mixing};
use dash_coinjoin::options::ClientOptions;
use dash_coinjoin::pending::PendingNotice;
use dash_coinjoin::pool::PoolState;
use dash_netaddr::Service;
use dash_p2p::{CommandString, OutMsg};
use dash_p2p_core::DsSignedInputs;
use dash_primitives::TxHash;
use dashd_p2p::processing::logic::out_msg;
use dashd_wallet_api::{
    LoaderListener, Subscription, Wallet, WalletError, WalletListener, WalletLoader,
};

use super::mixer::{CallResult, Mixer};
use super::ops::{CallContext, OpsWallet};
use crate::clients::{Clients, Event, Joined};
use crate::dsq::SharedQueues;

const DSA: CommandString = CommandString::from_static("dsa");
const DSI: CommandString = CommandString::from_static("dsi");
const DSS: CommandString = CommandString::from_static("dss");

/// The node for one call of a client.
pub struct ClientCall<'a, E> {
    pub env: E,
    pub cx: CallContext<'a>,
}

/// The node as the clients use it.
pub trait ClientNode: Send + 'static {
    type Env<'a>: ClientEnv<Address = Service>
    where
        Self: 'a;

    fn call(&mut self) -> ClientCall<'_, Self::Env<'_>>;

    /// `CConnman::AddPendingMasternode`.
    fn connect(&self, pro_tx_hash: &TxHash);

    /// Push `message` to the masternode, if it is connected.
    fn send(&self, masternode: &Service, message: OutMsg);
}

struct Client {
    wallet: Weak<dyn Wallet>,
    mixer: Mixer,
    _subscription: Subscription,
}

impl Client {
    fn is_busy(&self) -> bool {
        let client = self.mixer.client();
        client.is_mixing() || client.session_infos().next().is_some() || self.mixer.owes_release()
    }
}

struct State<N> {
    node: N,
    options: ClientOptions,
    queues: SharedQueues,
    wallets: BTreeMap<String, Client>,
    /// To back up once the state is released.
    backups: Vec<Weak<dyn Wallet>>,
}

impl<N: ClientNode> State<N> {
    /// One call of the client of wallet `name`; `None` without that wallet.
    fn call<T>(
        &mut self,
        name: &str,
        f: impl FnOnce(
            &mut ClientManager<Service, u64>,
            &mut Mixing<'_, OpsWallet<'_>, N::Env<'_>>,
            &mut SharedQueues,
        ) -> T,
    ) -> Option<Result<T, WalletError>> {
        let client = self.wallets.get_mut(name)?;
        let wallet = client.wallet.upgrade()?;
        let ClientCall {
            mut env,
            cx,
        } = self.node.call();
        let queues = &mut self.queues;
        let result = client.mixer.call(&*wallet, cx, &mut env, &self.options, |client, mixing| {
            f(client, mixing, queues)
        });
        Some(result.map(
            |CallResult {
                 value,
                 wants_backup,
             }| {
                if wants_backup {
                    self.backups.push(client.wallet.clone());
                }
                value
            },
        ))
    }

    fn names(&self, f: impl Fn(&Client) -> bool) -> Vec<String> {
        self.wallets.iter().filter(|(_, c)| f(c)).map(|(name, _)| name.clone()).collect()
    }

    fn sessions(&self) -> Vec<Joined> {
        let sessions = self.wallets.values().flat_map(|c| c.mixer.client().session_infos());
        sessions
            .filter_map(|session| {
                session.masternode.map(|mn| Joined {
                    pro_tx_hash: mn.pro_tx_hash,
                    collateral: mn.collateral,
                    address: mn.address.clone(),
                    waiting: session.state == PoolState::Queue,
                })
            })
            .collect()
    }

    fn flush(&mut self, name: &str) {
        if self.wallets.get(name).is_some_and(Client::is_busy) {
            // An error ends the sessions too.
            let _ = self.call(name, |client, mixing, _| client.flush(mixing));
        }
        if let Some(client) = self.wallets.get_mut(name) {
            client.mixer.client_mut().stop_mixing();
        }
    }

    fn perform(&self, name: &str, effects: Vec<ClientEffect<Service>>) {
        for effect in effects {
            match effect {
                ClientEffect::Connect(pro_tx_hash) => self.node.connect(&pro_tx_hash),
                ClientEffect::Accept {
                    peer,
                    accept,
                } => self.node.send(&peer, out_msg(DSA, &accept)),
                ClientEffect::Entry {
                    peer,
                    entry,
                } => self.node.send(&peer, out_msg(DSI, &entry)),
                ClientEffect::SignedInputs {
                    peer,
                    inputs,
                } => self.node.send(&peer, out_msg(DSS, &DsSignedInputs::new(inputs))),
                ClientEffect::Pending(notice) => log_pending(&notice),
                ClientEffect::Idle(reason) => tracing::debug!(
                    target: "coinjoin",
                    "[{}] CCoinJoinClientSession::DoAutomaticDenominating -- {reason}",
                    if name.is_empty() { "default wallet" } else { name }
                ),
            }
        }
    }
}

fn log_pending(notice: &PendingNotice) {
    match notice {
        PendingNotice::Unreadable => tracing::warn!(
            "CoinJoin: the wallet's list of coins from finished sessions cannot be read; they \
             stay locked"
        ),
        PendingNotice::WriteFailed(coins) => tracing::warn!(
            "CoinJoin: the locks of {coins} coins from finished sessions could not be saved"
        ),
        PendingNotice::NeverSeen(outpoint) => tracing::warn!(
            "CoinJoin: the mixing transaction that spends {outpoint} was never seen; the coin \
             is unlocked"
        ),
    }
}

/// `cj_walletman`'s clients, for the worker, the RPCs and the wallet loader.
pub struct ClientRuntime<N> {
    state: Mutex<State<N>>,
    clients: Clients,
}

impl<N: ClientNode> ClientRuntime<N> {
    /// The clients of no wallet yet, and what runs them.
    pub fn new(node: N, options: ClientOptions, queues: SharedQueues) -> (Arc<Self>, Worker<N>) {
        let (clients, events) = Clients::new();
        let runtime = Arc::new(Self {
            state: Mutex::new(State {
                node,
                options,
                queues,
                wallets: BTreeMap::new(),
                backups: Vec::new(),
            }),
            clients,
        });
        let worker = Worker {
            runtime: Arc::clone(&runtime),
            events,
        };
        (runtime, worker)
    }

    /// What the message thread and the scheduler use.
    pub fn clients(&self) -> &Clients {
        &self.clients
    }

    /// Follow the wallets of `loader` until the subscription is dropped.
    // Core: coinjoin/walletman.cpp:188 CJWalletManagerImpl::addWallet
    pub fn follow(self: &Arc<Self>, loader: &dyn WalletLoader) -> Subscription {
        let subscription = loader.subscribe(Arc::new(Follower(Arc::downgrade(self))));
        for wallet in loader.wallets() {
            self.add(&wallet);
        }
        subscription
    }

    /// Whether no wallet has a client.
    pub fn is_empty(&self) -> bool {
        self.state().wallets.is_empty()
    }

    fn add(&self, wallet: &Arc<dyn Wallet>) {
        let subscription = wallet.subscribe(Arc::new(NewKeypool(self.clients.clone())));
        let client = Client {
            wallet: Arc::downgrade(wallet),
            mixer: Mixer::default(),
            _subscription: subscription,
        };
        let mut state = self.state();
        let known = state.wallets.get(wallet.name());
        let unused = if known.is_some_and(|known| known.wallet.ptr_eq(&client.wallet)) {
            Some(client)
        } else {
            state.wallets.insert(wallet.name().to_owned(), client)
        };
        self.clients.publish(state.sessions());
        // Its subscription ends without the lock.
        drop(state);
        drop(unused);
    }

    // Core: wallet/load.cpp:160 FlushWallets; coinjoin/walletman.cpp:196 flushWallet
    /// Release what the clients took and stop mixing: before the wallets close, which refuse every
    /// call from then on.
    pub fn flush(&self) {
        let mut state = self.state();
        for name in state.names(|_| true) {
            state.flush(&name);
        }
        self.clients.publish(state.sessions());
    }

    // Core: coinjoin/walletman.cpp:196 CJWalletManagerImpl::flushWallet, :204 removeWallet
    /// Release what the client took and drop it. Its wallet is still open, and closes whatever
    /// this does. The locks and the reservations of a wallet that refuses the release end with
    /// it, so there is nothing to try again; the keys of a sent entry may then be used twice.
    fn remove(&self, name: &str) {
        let removed = {
            let mut state = self.state();
            state.flush(name);
            let removed = state.wallets.remove(name);
            if let Some((coins, keys)) = removed.as_ref().map(|client| client.mixer.owed())
                && (coins, keys) != (0, 0)
            {
                tracing::warn!(
                    "CoinJoin: wallet {name:?} is unloaded and refused to release up to {coins} \
                     coins and to mark {keys} keys as used"
                );
            }
            self.clients.publish(state.sessions());
            removed
        };
        drop(removed);
    }

    /// `f` on the client of wallet `name`, for what needs no wallet. Never from inside
    /// [`Wallet::with`]: the worker holds the lock this takes while it waits for a wallet.
    pub fn with_client<T>(
        &self,
        name: &str,
        f: impl FnOnce(&mut ClientManager<Service, u64>) -> T,
    ) -> Option<T> {
        self.state().wallets.get_mut(name).map(|client| f(client.mixer.client_mut()))
    }

    /// `f` on the client of wallet `name`, under its lock. Never from inside
    /// [`Wallet::with`].
    pub fn call<T>(
        &self,
        name: &str,
        f: impl FnOnce(
            &mut ClientManager<Service, u64>,
            &mut Mixing<'_, OpsWallet<'_>, N::Env<'_>>,
        ) -> T,
    ) -> Option<Result<T, WalletError>> {
        let mut state = self.state();
        let result = state.call(name, |client, mixing, _| f(client, mixing));
        self.clients.publish(state.sessions());
        result
    }

    /// `CCoinJoinClientOptions`: read or change them. Never from inside
    /// [`Wallet::with`] either.
    pub fn options<T>(&self, f: impl FnOnce(&mut ClientOptions) -> T) -> T {
        f(&mut self.state().options)
    }

    fn state(&self) -> MutexGuard<'_, State<N>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for name in self.clients.take_stopping() {
            if let Some(client) = state.wallets.get_mut(&name) {
                client.mixer.client_mut().stop_mixing();
            }
        }
        state
    }

    fn handle(&self, event: Event) {
        let backups = {
            let mut state = self.state();
            match event {
                Event::Tick => {
                    for name in state.names(Client::is_busy) {
                        self.run(&mut state, &name, |client, mixing, queues| {
                            // Core looks for space at every message, a `dsq` too.
                            if client.is_mixing() {
                                client.check_disk_space(mixing);
                            }
                            client.maintain(mixing, queues)
                        });
                    }
                }
                Event::CheckPending => {
                    let owes = |client: &Client| {
                        client.mixer.owes_release() || !client.mixer.client().pending().is_settled()
                    };
                    for name in state.names(owes) {
                        self.run(&mut state, &name, |client, mixing, _| {
                            let (synced, now) = (mixing.env.is_synced(), mixing.env.now());
                            let notices = client.check_pending(&mut *mixing.wallet, synced, now);
                            notices.into_iter().map(ClientEffect::Pending).collect()
                        });
                    }
                }
                Event::Tip(height) => {
                    for client in state.wallets.values_mut() {
                        client.mixer.client_mut().updated_block_tip(height);
                    }
                }
                Event::Submit(pro_tx_hash) => {
                    let waits = |client: &Client| {
                        client.mixer.client().session_infos().any(|session| {
                            session.state == PoolState::Queue
                                && session
                                    .masternode
                                    .is_some_and(|mn| mn.pro_tx_hash == pro_tx_hash)
                        })
                    };
                    if let Some(name) = state.names(waits).first() {
                        self.run(&mut state, name, |client, mixing, _| {
                            if !client.check_disk_space(mixing) {
                                return Vec::new();
                            }
                            client.try_submit_denominate(mixing, &pro_tx_hash).unwrap_or_default()
                        });
                    }
                }
                Event::Message(peer, message) => {
                    let mixes = |client: &Client| {
                        client.mixer.client().masternodes().any(|mn| mn.address == peer)
                    };
                    for name in state.names(mixes) {
                        self.run(&mut state, &name, |client, mixing, _| {
                            client.process_message(mixing, &peer, &message)
                        });
                    }
                }
                Event::Stop => {}
            }
            std::mem::take(&mut state.backups)
        };
        for backup in backups {
            let Some(wallet) = backup.upgrade() else {
                continue;
            };
            let result = wallet.auto_backup();
            if let Err(error) = &result {
                tracing::warn!("CoinJoin: automatic backup of {:?} failed: {error}", wallet.name());
            }
            let mut state = self.state();
            if let Some(client) = state.wallets.get_mut(wallet.name())
                && client.wallet.ptr_eq(&backup)
            {
                client.mixer.backed_up(result.is_ok());
            }
        }
    }

    /// One call and its effects. The sessions are published first: an answer to what is sent
    /// finds them.
    fn run(
        &self,
        state: &mut State<N>,
        name: &str,
        f: impl FnOnce(
            &mut ClientManager<Service, u64>,
            &mut Mixing<'_, OpsWallet<'_>, N::Env<'_>>,
            &mut SharedQueues,
        ) -> Vec<ClientEffect<Service>>,
    ) {
        let result = state.call(name, f);
        self.clients.publish(state.sessions());
        if let Some(Ok(effects)) = result {
            state.perform(name, effects);
        }
    }
}

/// Runs the clients, on a thread of its own.
pub struct Worker<N> {
    runtime: Arc<ClientRuntime<N>>,
    events: Receiver<Event>,
}

impl<N: ClientNode> Worker<N> {
    /// Until [`Clients::stop`]; it may run again.
    pub fn run(self) -> Self {
        while let Ok(event) = self.events.recv() {
            self.runtime.clients.taken(&event);
            if matches!(event, Event::Stop) {
                break;
            }
            self.runtime.handle(event);
        }
        self
    }

    /// What is queued now, for a caller that has no thread for it.
    pub fn run_queued(&self) {
        while self.run_next() {}
    }

    /// The first thing that is queued now; `false` without one.
    pub fn run_next(&self) -> bool {
        let Ok(event) = self.events.try_recv() else {
            return false;
        };
        self.runtime.clients.taken(&event);
        self.runtime.handle(event);
        true
    }
}

struct Follower<N>(Weak<ClientRuntime<N>>);

impl<N: ClientNode> LoaderListener for Follower<N> {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        if let Some(runtime) = self.0.upgrade() {
            runtime.add(wallet);
        }
    }

    fn unloading(&self, name: &str) {
        if let Some(runtime) = self.0.upgrade() {
            runtime.remove(name);
        }
    }
}

/// Tells the clients without their lock: a callback may run on the worker's own thread, during a
/// call.
struct NewKeypool(Clients);

impl WalletListener for NewKeypool {
    fn keypool_replaced(&self, wallet: &str) {
        self.0.stop_mixing(wallet);
    }
}
