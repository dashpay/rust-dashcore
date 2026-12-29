//! The runtime: a session over the simulated network, and the wallets that come and go.

use std::sync::Mutex;
use std::sync::atomic::AtomicI64;
use std::time::Duration;

use dash_coinjoin::queue::MixingMasternode;
use dash_p2p::conn::Permissions;
use dash_p2p::{CommandString, OutMsg};
use dash_p2p_core::{DsFinalTx, DsQueue, DsSignedInputs};
use dash_params::{ChainParamsBuilder, Release};
use dash_pkc::bls::core::BlsPkValue;
use dash_pkc::bls::{BlsScIetf, BlsSchemeKind, BlsSecretKey, BlsSigId};
use dash_types::codec::BaseCodec;
use dashd_coinjoin::dsq::DsqRuntime;
use dashd_coinjoin::testing::FakeMnLists;
use dashd_coinjoin::wallet::{ClientCall, ClientNode, ClientRuntime, Worker};
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
use dashd_p2p::processing::logic::ProcessorOptions;
use dashd_p2p::sim::{PeerVersionMsg, SIM_START, Sim, SimPeer};
use dashd_p2p::{Registry, Seams};
use dashd_wallet_api::{AutoBackup, LoaderListener, Subscription};

use super::*;

/// A message to a masternode: its command and payload.
type Sent = (CommandString, Vec<u8>);

struct Node {
    view: FakeChainView,
    list: Arc<MnList>,
    mempool: FakeMempool,
    meta: MasternodeMetaMan,
    random: FakeRandom,
    host: Host,
    now: Arc<AtomicI64>,
    sent: Arc<Mutex<Vec<Sent>>>,
}

impl ClientNode for Node {
    type Env<'a> = Env<'a>;

    fn call(&mut self) -> ClientCall<'_, Env<'_>> {
        let now = self.now.fetch_add(1, Ordering::Relaxed);
        ClientCall {
            env: NodeClientEnv {
                chain: &self.view,
                list: Arc::clone(&self.list),
                mempool: &self.mempool,
                meta: &self.meta,
                random: &mut self.random,
                host: &self.host,
                now,
                adjusted_time: now,
            },
            cx: context(),
        }
    }

    fn connect(&self, _pro_tx_hash: &TxHash) {
        self.host.connected.store(true, Ordering::Relaxed);
    }

    fn send(&self, peer: &Service, message: OutMsg) {
        assert_eq!(*peer, masternode());
        self.sent.lock().unwrap().push((message.command, message.payload));
    }
}

fn encode(value: &impl BaseCodec) -> Vec<u8> {
    let mut out = Vec::new();
    value.encode(&mut out);
    out
}

/// Looks at a wallet that is being unloaded, after the runtime was told.
struct LastLook {
    wallet: Mutex<Option<Arc<FakeWallet>>>,
    locked: Mutex<Option<Vec<OutPoint>>>,
}

impl LoaderListener for LastLook {
    fn unloading(&self, _name: &str) {
        let wallet = self.wallet.lock().unwrap().take().expect("one unload");
        let locked = with_ops(&*wallet, |ops| Ok(ops.locked_coins())).expect("a read");
        *self.locked.lock().unwrap() = Some(locked);
    }
}

/// A mixing wallet's runtime behind a node's message handler.
struct Net {
    world: World,
    runtime: Arc<ClientRuntime<Node>>,
    worker: Worker<Node>,
    sent: Arc<Mutex<Vec<Sent>>>,
    sim: Sim,
    mn: SimPeer,
    other: SimPeer,
    queues: DsqRuntime<FakeChainView, FakeMnLists>,
    follows: Option<Subscription>,
}

impl Net {
    fn new() -> Self {
        let mut world = World::mixing();
        let view = || FakeChainView {
            synced: true,
            ..FakeChainView::default()
        };
        let mut lists = FakeMnLists {
            enabled: 100,
            ..FakeMnLists::default()
        };
        let pro_tx_hash = TxHash::from(*world.list.core_order()[0].as_bytes());
        lists.valid.insert(
            pro_tx_hash,
            MixingMasternode {
                pro_tx_hash,
                collateral: OutPoint::new(foreign(9).txid(), 1),
                operator_key: BlsPkValue::from_canonical(
                    &key().public_key().to_bytes(),
                    BlsSchemeKind::Basic,
                )
                .expect("a key"),
            },
        );
        let queues = DsqRuntime::new(true, Arc::new(view()), Arc::new(lists), Arc::default());
        let sent = Arc::new(Mutex::default());
        let node = Node {
            view: view(),
            list: Arc::clone(&world.list),
            mempool: std::mem::take(&mut world.mempool),
            meta: MasternodeMetaMan::new(),
            random: FakeRandom::default(),
            host: Host {
                connected: AtomicBool::new(false),
            },
            now: Arc::new(AtomicI64::new(NOW)),
            sent: Arc::clone(&sent),
        };
        let (runtime, worker) = ClientRuntime::new(node, options(), queues.joinable());
        let follows = runtime.follow(&*world.loader);
        let queues = queues.with_clients(runtime.clients().clone());

        let mut registry = Registry::new();
        registry.register(Box::new(queues.clone()));
        let params = Arc::new(
            ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().expect("regtest"),
        );
        let identity = local_identity(&params, &IdentityOptions::new()).expect("an identity");
        let mut sim = Sim::with(
            params,
            identity,
            ProcessorOptions::default(),
            registry,
            Seams::default(),
            |_| {},
        );
        sim.chain.set_ibd(false);
        let mut peer = |n| {
            let peer = sim.accept(n, Permissions::NONE).expect("a free slot");
            sim.handshake(&peer, PeerVersionMsg::v24(SIM_START));
            sim.pass();
            peer
        };
        let (mn, other) = (peer(1), peer(2));
        Self {
            world,
            runtime,
            worker,
            sent,
            sim,
            mn,
            other,
            queues,
            follows: Some(follows),
        }
    }

    fn start(&self) {
        assert_eq!(self.runtime.with_client("mix", ClientManager::start_mixing), Some(true));
    }

    fn tick(&self) {
        self.runtime.clients().tick();
        self.worker.run_queued();
    }

    /// What the clients sent since the last call.
    fn sent(&self) -> Vec<(CommandString, Vec<u8>)> {
        std::mem::take(&mut self.sent.lock().unwrap())
    }

    /// The one message sent, which is a `cmd`.
    fn take(&self, cmd: &'static str) -> Vec<u8> {
        let mut sent = self.sent();
        assert_eq!(sent.len(), 1);
        let (sent_cmd, payload) = sent.remove(0);
        assert_eq!(sent_cmd, CommandString::from_static(cmd));
        payload
    }

    fn deliver(&mut self, from_mn: bool, cmd: &str, payload: Vec<u8>) {
        let peer = if from_mn {
            &self.mn
        } else {
            &self.other
        };
        self.sim.deliver(peer, &[(cmd, payload)]);
        self.sim.pass();
    }

    fn states(&self) -> Vec<PoolState> {
        self.runtime
            .with_client("mix", |client| client.session_infos().map(|s| s.state).collect())
            .expect("the wallet is loaded")
    }

    /// A call that locks a coin, which the wallet refuses; `twice` refuses the release too.
    fn undone_call(&self, twice: bool) {
        let wallet = &self.world.wallet;
        wallet.fail_next_write(refusal());
        let result = self.runtime.call("mix", |_, mixing| {
            mixing.wallet.lock_coin(&foreign(1));
            if twice {
                wallet.fail_next_write(refusal());
            }
        });
        assert!(result.expect("the wallet is loaded").is_err());
    }

    /// Unload the wallet; the coins that were locked when its client had let go of it.
    fn unload(&mut self) -> Vec<OutPoint> {
        let wallet = std::mem::replace(&mut self.world.wallet, World::new(None).wallet);
        let last = Arc::new(LastLook {
            wallet: Mutex::new(Some(Arc::clone(&wallet))),
            locked: Mutex::default(),
        });
        let _subscription = self.world.loader.subscribe(last.clone());
        self.world.loader.unload(wallet, None).expect("it was loaded");
        let locked = last.locked.lock().unwrap().take();
        locked.expect("the loader told its listeners")
    }

    fn load(&mut self) {
        self.world.loader.load("mix", None).expect("it is on disk");
        self.world.wallet = self.world.loader.fake("mix").expect("loaded");
    }

    /// Go to an accepted `dsa`.
    fn reach_queue(&mut self) {
        self.start();
        for _ in 0..15 {
            self.tick();
            if !self.sent.lock().unwrap().is_empty() {
                break;
            }
        }
        self.take("dsa");
        // Another peer has no say in it, however much it sends: its messages don't wait with the
        // masternode's.
        let refusal = DsStatusUpdate::new(
            0,
            PoolState::Error as i32,
            PoolStatusUpdate::Rejected as i32,
            PoolMessage::ErrDenom as i32,
        );
        for _ in 0..300 {
            self.deliver(false, "dssu", encode(&refusal));
        }
        self.deliver(true, "dssu", encode(&accepted()));
        self.worker.run_queued();
        assert_eq!(self.states(), [PoolState::Queue]);
    }

    /// Go on to a sent entry, once the masternode's queue is ready.
    fn reach_entry(&mut self) -> DsEntry {
        self.reach_queue();
        self.deliver(false, "dsq", encode(&self.ready_queue()));
        self.worker.run_queued();
        let payload = self.take("dsi");
        DsEntry::decode(&mut &payload[..]).expect("an entry")
    }

    fn ready_queue(&self) -> DsQueue {
        let pro_tx_hash = TxHash::from(*self.world.list.core_order()[0].as_bytes());
        let new = |sig| DsQueue::new(1 << 4, pro_tx_hash, SIM_START, true, sig);
        let sig = key().sign_with(new(Vec::new()).signature_hash().as_bytes(), BlsSigId::Basic);
        new(sig.to_bytes().to_vec())
    }
}

fn key() -> BlsSecretKey<BlsScIetf> {
    BlsSecretKey::from_ikm(&[7; 32]).expect("a key")
}

/// The final transaction, with the coins of two others.
fn final_tx(entry: &DsEntry) -> DsFinalTx {
    let (mut inputs, mut outputs) = (entry.inputs().clone(), entry.outputs().clone());
    for n in [1, 2] {
        inputs.push(unsigned(foreign(n)));
        outputs.push(TxOut::from_duffs(SMALLEST_DENOMINATION, foreign_script(n + 2).into()));
    }
    let mut tx = spend(inputs, outputs);
    sort_bip69(&mut tx);
    DsFinalTx::new(SESSION, tx)
}

/// `dsa`, `dssu`, `dsq`, `dsi`, `dsf`, `dss` and `dsc`, with every message through the node's
/// handler.
#[test]
fn session_over_the_network() {
    let mut net = Net::new();
    let entry = net.reach_entry();
    assert!(net.queues.is_empty(), "a queue that was joined is not kept");

    net.deliver(true, "dsf", encode(&final_tx(&entry)));
    net.worker.run_queued();
    let payload = net.take("dss");
    let signed = DsSignedInputs::decode(&mut &payload[..]).expect("inputs");
    assert_eq!(signed.inputs().len(), entry.inputs().len());

    net.deliver(true, "dsc", encode(&DsComplete::new(SESSION, PoolMessage::MsgSuccess as i32)));
    net.worker.run_queued();
    assert!(net.states().is_empty());
    let mut ours: Vec<_> = entry.inputs().iter().map(TxIn::prevout).collect();
    ours.sort_unstable();
    assert_eq!(net.world.locked(), ours);

    // With no session on the masternode, its next queue is kept for whoever joins.
    net.deliver(false, "dsq", encode(&net.ready_queue()));
    assert_eq!(net.queues.len(), 1);

    // The coins of the finished session stay locked in the wallet's file too.
    assert_eq!(net.unload(), ours);
    net.load();
    assert_eq!(net.world.locked(), ours);
}

/// Whatever a session's masternode sends, its queue still counts, and once the worker has caught up
/// its messages do again.
#[test]
fn flood_from_the_masternode() {
    let mut net = Net::new();
    net.reach_queue();
    for _ in 0..300 {
        net.deliver(true, "dssu", encode(&accepted()));
    }
    net.deliver(false, "dsq", encode(&net.ready_queue()));
    assert!(net.queues.is_empty());
    // The entry is submitted once: a second ready queue is an ordinary one.
    net.deliver(false, "dsq", encode(&net.ready_queue()));
    assert_eq!(net.queues.len(), 1);
    net.worker.run_queued();
    let payload = net.take("dsi");
    let entry = DsEntry::decode(&mut &payload[..]).expect("an entry");

    // One final transaction waits, and the next one once it was taken, whatever else waits.
    let other_session = DsFinalTx::new(SESSION + 1, final_tx(&entry).tx().clone());
    net.deliver(true, "dsf", encode(&other_session));
    net.deliver(true, "dsf", encode(&final_tx(&entry)));
    net.worker.run_queued();
    assert!(net.sent().is_empty());

    net.deliver(true, "dsf", encode(&other_session));
    for _ in 0..300 {
        net.deliver(true, "dssu", encode(&accepted()));
    }
    assert!(net.worker.run_next());
    net.deliver(true, "dsf", encode(&final_tx(&entry)));
    net.deliver(true, "dsc", encode(&DsComplete::new(SESSION, PoolMessage::MsgSuccess as i32)));
    let waiting = std::iter::from_fn(|| net.worker.run_next().then_some(())).count();
    assert_eq!(waiting, 16 + 2);
    net.take("dss");
    assert!(net.states().is_empty());
}

/// A masternode's queue counts again in the next session on it.
#[test]
fn second_session_on_a_masternode() {
    let mut net = Net::new();
    net.reach_entry();
    net.undone_call(false);
    assert!(net.states().is_empty());
    net.runtime.with_client("mix", ClientManager::stop_mixing).expect("the wallet is loaded");
    net.reach_entry();
}

/// The message thread waits neither for a wallet nor for the clients.
#[test]
fn messages_do_not_wait() {
    let mut net = Net::new();
    net.reach_queue();
    let wallet = Arc::clone(&net.world.wallet);
    let runtime = Arc::clone(&net.runtime);
    let result = runtime.with_client("mix", |_| {
        with_ops(&*wallet, |_| {
            net.deliver(true, "dssu", encode(&accepted()));
            net.deliver(true, "dsc", encode(&DsComplete::new(1, 0)));
            net.deliver(false, "dsq", encode(&net.ready_queue()));
            runtime.clients().tick();
            runtime.clients().check_pending();
            runtime.clients().updated_block_tip(7);
            Ok(())
        })
    });
    assert!(matches!(result, Some(Ok(()))));
    net.worker.run_queued();
    net.take("dsi");
}

/// A wallet that is unloaded gets back what its client took.
#[test]
fn unload_during_a_session() {
    let mut net = Net::new();
    let first = net.world.next_script();
    assert!(net.runtime.clients().masternodes().is_empty());
    net.reach_entry();
    assert_eq!(net.runtime.clients().masternodes(), [net.mn.handle.addr().service.clone()]);
    assert!(!net.world.locked().is_empty() && !net.runtime.is_empty());
    assert_eq!(net.unload(), []);
    assert!(net.runtime.is_empty() && net.runtime.clients().masternodes().is_empty());
    assert_eq!(net.runtime.with_client("mix", |_| ()), None);

    // Its masternode's messages find no session.
    net.deliver(true, "dsf", vec![]);
    net.worker.run_queued();
    assert!(net.sent().is_empty());

    net.load();
    assert_eq!(net.world.next_script(), first);
    assert_eq!(net.runtime.with_client("mix", |client| client.is_mixing()), Some(false));
}

/// Once flushed, the clients have nothing of the wallets and mix no more.
#[test]
fn flush_before_the_wallets_close() {
    let mut net = Net::new();
    let first = net.world.next_script();
    net.reach_entry();
    net.runtime.flush();
    assert!(net.world.locked().is_empty() && net.states().is_empty());
    assert_eq!(net.world.next_script(), first);
    net.tick();
    assert_eq!(net.runtime.with_client("mix", |client| client.is_mixing()), Some(false));
}

/// It mixes no more even when the wallet still refuses an earlier release.
#[test]
fn flush_is_refused() {
    let mut net = Net::new();
    net.reach_entry();
    net.undone_call(true);
    net.runtime.with_client("mix", ClientManager::start_mixing).expect("the wallet is loaded");
    net.world.wallet.fail_next_write(refusal());
    net.runtime.flush();
    assert_eq!(net.runtime.with_client("mix", |client| client.is_mixing()), Some(false));
    net.tick();
    assert!(net.world.locked().is_empty() && net.states().is_empty());
}

/// What a refused release left is released by the next tick, or before the wallet is unloaded.
#[test]
fn owed_release() {
    for unloads in [false, true] {
        let mut net = Net::new();
        net.reach_entry();
        net.undone_call(true);
        assert!(!net.world.locked().is_empty());
        if unloads {
            assert_eq!(net.unload(), []);
        } else {
            net.tick();
            assert!(net.world.locked().is_empty());
        }
    }
}

/// A wallet that refuses the release until it closes: its locks end with it, and the keys of the
/// sent entry are still marked as used.
#[test]
fn unload_refuses_the_release() {
    let mut net = Net::new();
    let first = net.world.next_script();
    net.reach_entry();
    let locked = net.world.locked();
    net.undone_call(true);
    net.world.wallet.fail_next_write(refusal());
    assert_eq!(net.unload(), locked);
    assert!(net.runtime.with_client("mix", |_| ()).is_none());

    net.load();
    assert!(net.world.locked().is_empty());
    assert_ne!(net.world.next_script(), first);
}

/// A wallet the runtime knows keeps its client; another one with the name gets a new client.
#[test]
fn follow_again() {
    let mut net = Net::new();
    net.reach_queue();
    let again = net.runtime.follow(&*net.world.loader);
    assert_eq!(net.states(), [PoolState::Queue]);

    // Nobody tells the runtime that the wallet goes.
    drop((again, net.follows.take()));
    net.unload();
    net.load();
    net.follows = Some(net.runtime.follow(&*net.world.loader));
    assert!(net.states().is_empty());
    assert!(matches!(net.runtime.call("mix", |client, _| client.is_mixing()), Some(Ok(false))));
}

/// The step of every minute takes no wallet's lock when nothing is pending.
#[test]
fn idle_check_needs_no_wallet() {
    let net = Net::new();
    // The first one reads the saved record.
    net.runtime.clients().check_pending();
    net.worker.run_queued();
    net.runtime.clients().check_pending();
    let (done, is_done) = std::sync::mpsc::channel();
    let (wallet, worker) = (&net.world.wallet, net.worker);
    std::thread::scope(|scope| {
        with_ops(&**wallet, |_| {
            scope.spawn(move || {
                worker.run_queued();
                done.send(()).expect("the test waits");
            });
            assert!(is_done.recv_timeout(Duration::from_secs(20)).is_ok());
            Ok(())
        })
    })
    .expect("no write");
}

/// Core: coinjoin/client.cpp:944. With few keys left each pass wants a backup, and goes on when the
/// one before was made.
#[test]
fn few_keys_left() {
    let net = Net::new();
    let wallet = &net.world.wallet;
    let backups = || wallet.edit(|data| data.auto_backups);
    wallet.edit(|data| {
        data.auto_backup = Some(AutoBackup::KeysLeft(60));
        data.auto_backup_error = Some(WalletError::Wallet("no room".to_owned()));
    });
    net.start();
    for _ in 0..30 {
        net.tick();
    }
    assert!(net.sent().is_empty(), "no backup was made");
    let failed = backups();
    assert!(failed > 1, "it tries again");

    wallet.edit(|data| data.auto_backup_error = None);
    for _ in 0..30 {
        net.tick();
        if !net.sent().is_empty() {
            assert!(backups() > failed + 1, "the pass that goes on wants the next one");
            return;
        }
    }
    panic!("never mixes");
}

#[test]
fn new_keypool_stops_mixing() {
    let net = Net::new();
    net.start();
    with_ops(&*net.world.wallet, |ops| ops.new_keypool()).expect("an unlocked wallet");
    assert_eq!(net.runtime.with_client("mix", |client| client.is_mixing()), Some(false));
}

/// The worker ends when it is told to, after what was queued before, and may run again.
#[test]
fn stop() {
    let net = Net::new();
    net.start();
    net.runtime.clients().updated_block_tip(1);
    net.runtime.clients().stop();
    let Net {
        worker,
        runtime,
        ..
    } = net;
    let worker = std::thread::spawn(move || worker.run()).join().expect("the worker returns");
    runtime.clients().stop();
    worker.run();
}
