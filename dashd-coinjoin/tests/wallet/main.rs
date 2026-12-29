//! The mixing client over the wallet interface's in-memory wallet: what it reads, what it writes,
//! and what is left of a call the wallet undid.

mod runtime;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dash_coinjoin::denom::{
    COLLATERAL_AMOUNT, MAX_COLLATERAL_AMOUNT, SMALLEST_DENOMINATION, STANDARD_DENOMINATIONS,
};
use dash_coinjoin::funding::Tally;
use dash_coinjoin::inouts::{ViewCoin, sort_bip69};
use dash_coinjoin::manager::{
    ClientEffect, ClientEnv, ClientManager, Mixing, MixingWallet, SessionMessage,
};
use dash_coinjoin::options::ClientOptions;
use dash_coinjoin::pending::{PendingRecord, PendingWallet, SavedRecord};
use dash_coinjoin::pool::{PoolMessage, PoolState, PoolStatusUpdate};
use dash_coinjoin::queue::QueueManager;
use dash_coinjoin::selection::{GroupFilter, MixingCoins};
use dash_consensus::primitives::Tx;
use dash_consensus::script::push_data;
use dash_consensus::script::sighash::signature_hash;
use dash_dml::testkit::dmn_with;
use dash_dml::{MnList, MnType};
use dash_netaddr::{NetAddr, Service};
use dash_p2p_core::{DsComplete, DsEntry, DsStatusUpdate, ProtocolVersion};
use dash_params::Network;
use dash_primitives::{
    AddrV1, BlockHash, NetInfo, NetInfoV1, OutPoint, ServiceV1, Transaction, TxHash, TxIn, TxOut,
    TxType,
};
use dashd_coinjoin::client_env::{ClientHost, NodeClientEnv};
use dashd_coinjoin::testing::{FakeChainView, FakeMempool, FakeRandom};
use dashd_coinjoin::wallet::{CallContext, CallResult, Mixer, MixingSigner, OpsWallet, Taken};
use dashd_masternode::meta::MasternodeMetaMan;
use dashd_wallet_api::fake::{FakeChain, FakeCoin, FakeLoader, FakeTx, FakeWallet};
use dashd_wallet_api::{
    AutoBackup, Coin, CoinType, CreateOptions, Created, ExtTable, FeeReason, LockState, Pool,
    Reserved, Script, SecretBytes, SigningData, TxState, Wallet, WalletError, WalletLoader,
    WalletTx, with_ops,
};
use secp256k1::{Message, SecretKey};

const NOW: i64 = 1_760_000_000;
const SESSION: i32 = 7;

type Env<'a> = NodeClientEnv<'a, FakeChainView, FakeMempool, FakeRandom, Host>;
type Effects = Vec<ClientEffect<Service>>;

struct Host {
    connected: AtomicBool,
}

impl ClientHost for Host {
    fn network(&self) -> Network {
        Network::Regtest
    }

    fn has_disk_space(&self) -> bool {
        true
    }

    fn is_masternode_or_disconnect_requested(&self, _address: &Service) -> bool {
        false
    }

    fn peer_version(&self, _address: &Service) -> Option<ProtocolVersion> {
        self.connected.load(Ordering::Relaxed).then_some(ProtocolVersion::V24_0)
    }
}

/// Signs pay-to-pubkey-hash inputs.
struct Signer;

impl MixingSigner for Signer {
    fn sign(
        &self,
        tx: &mut Transaction,
        spent: &BTreeMap<OutPoint, TxOut>,
        keys: &SigningData,
        hash_type: i32,
    ) -> bool {
        let mut inputs = tx.inputs().clone();
        let mut signed = 0;
        for (index, input) in inputs.iter_mut().enumerate() {
            let Some(out) = spent.get(&input.prevout()) else {
                continue;
            };
            let script = out.script_pubkey().as_bytes();
            let id = script[3..23].try_into().expect("20 bytes");
            let Some(key) = keys.key(&id) else {
                return false;
            };
            let secret = SecretKey::from_secret_bytes(**key.secret()).expect("valid key");
            let hash = signature_hash(script, tx, index, hash_type);
            let mut signature = secp256k1::ecdsa::sign(Message::from_digest(hash), &secret)
                .serialize_der()
                .to_vec();
            signature.push(u8::try_from(hash_type).expect("one byte"));
            let mut script_sig = Vec::new();
            push_data(&mut script_sig, &signature);
            push_data(&mut script_sig, key.pubkey());
            *input = TxIn::new(input.prevout(), script_sig.into(), input.sequence());
            signed += 1;
        }
        *tx = spend(inputs, tx.outputs().clone());
        signed == spent.len()
    }
}

fn spend(inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> Transaction {
    Transaction::new(2, TxType::Spend, inputs, outputs, 0, Vec::new())
}

fn unsigned(outpoint: OutPoint) -> TxIn {
    TxIn::new(outpoint, Vec::new().into(), u32::MAX)
}

/// The hash type of the signature an input starts with.
fn hash_type(input: &TxIn) -> u8 {
    let script = input.script_sig().as_bytes();
    script[usize::from(script[0])]
}

fn masternode() -> Service {
    Service::new(NetAddr::ipv4([127, 0, 0, 1]), 40_001)
}

fn options() -> ClientOptions {
    ClientOptions {
        enabled: true,
        multi_session: true,
        sessions: 1,
        rounds: 2,
        denoms_goal: 10,
        ..ClientOptions::default()
    }
}

fn context() -> CallContext<'static> {
    CallContext {
        signer: &Signer,
        is_unspent_on_network: &|_| true,
    }
}

fn accepted() -> DsStatusUpdate {
    DsStatusUpdate::new(
        SESSION,
        PoolState::Queue as i32,
        PoolStatusUpdate::Accepted as i32,
        PoolMessage::MsgNoErr as i32,
    )
}

fn finished() -> SessionMessage {
    SessionMessage::Complete(DsComplete::new(SESSION, PoolMessage::MsgSuccess as i32))
}

fn foreign(n: u8) -> OutPoint {
    OutPoint::new(TxHash::from([n; 32]), 0)
}

fn foreign_script(n: u8) -> Script {
    [&[0x76, 0xa9, 20][..], &[n; 20], &[0x88, 0xac]].concat()
}

/// A wallet, its client and the node around them.
struct World {
    chain: Arc<FakeChain>,
    loader: Arc<FakeLoader>,
    wallet: Arc<FakeWallet>,
    mixer: Mixer,
    queues: QueueManager,
    mempool: FakeMempool,
    list: Arc<MnList>,
    meta: MasternodeMetaMan,
    host: Host,
    now: i64,
    funded: u8,
}

impl World {
    fn new(passphrase: Option<&str>) -> Self {
        let chain = FakeChain::new();
        chain.set_time(NOW);
        let loader = FakeLoader::new(Arc::clone(&chain));
        let options = CreateOptions {
            passphrase: passphrase.map(|p| SecretBytes::new(p.as_bytes().to_vec())),
            ..CreateOptions::default()
        };
        loader.create("mix", options).expect("a new name");
        let wallet = loader.fake("mix").expect("just made");

        let mut list = MnList::default_pre_dip3().with_height(1_000);
        list.insert_for_tests(dmn_with(1, MnType::Regular, |dmn, cold| {
            // Just paid: a client passes over the masternode that is paid next.
            dmn.hot.last_paid_height = 1_000;
            cold.net_info = Arc::new(NetInfo::Legacy(NetInfoV1::new(ServiceV1::new(
                AddrV1::from([127, 0, 0, 1]),
                masternode().port,
            ))));
        }));
        Self {
            chain,
            loader,
            wallet,
            mixer: Mixer::default(),
            queues: QueueManager::default(),
            mempool: FakeMempool {
                default_accept_fee: Some(COLLATERAL_AMOUNT),
                ..FakeMempool::default()
            },
            list: Arc::new(list),
            meta: MasternodeMetaMan::new(),
            host: Host {
                connected: AtomicBool::new(false),
            },
            now: NOW,
            funded: 0,
        }
    }

    fn mixing() -> Self {
        Self::mixing_with(MAX_COLLATERAL_AMOUNT)
    }

    /// A wallet that mixes, with a coin for the collateral and three smallest ones, and two coins
    /// of others.
    fn mixing_with(collateral: i64) -> Self {
        let mut world = Self::new(None);
        world.fund(collateral, CoinType::OnlyCoinJoinCollateral);
        for _ in 0..3 {
            world.fund(SMALLEST_DENOMINATION, CoinType::OnlyReadyToMix);
        }
        for n in [1, 2] {
            world.mempool.coins.insert(
                foreign(n),
                ViewCoin {
                    out: TxOut::from_duffs(SMALLEST_DENOMINATION, foreign_script(n).into()),
                    in_mempool: false,
                },
            );
        }
        assert!(world.mixer.client_mut().start_mixing());
        world
    }

    /// A confirmed coin at a new address.
    fn fund(&mut self, value: i64, kind: CoinType) -> OutPoint {
        self.fund_all(&[value], kind)[0]
    }

    /// The same, one for each of `values` in one transaction.
    fn fund_all(&mut self, values: &[i64], kind: CoinType) -> Vec<OutPoint> {
        self.funded += 1;
        let outs: Vec<_> = values
            .iter()
            .map(|value| {
                let script = with_ops(&*self.wallet, |ops| {
                    let reserved = ops.reserve_destination(Pool::External)?;
                    let script = reserved.script.clone();
                    ops.keep_destination(reserved)?;
                    Ok(script)
                });
                TxOut::from_duffs(*value, script.expect("a key").into())
            })
            .collect();
        let tx = Tx::new(spend(vec![unsigned(foreign(0x40 + self.funded))], outs.clone()));
        let txid = tx.txid();
        self.wallet.put_tx(FakeTx {
            trusted: true,
            ..FakeTx::from(WalletTx {
                tx: Arc::new(tx),
                state: TxState::Confirmed {
                    block: BlockHash::default(),
                    height: 0,
                    pos: 0,
                },
                order_pos: i64::from(self.funded),
                time_received: 0,
                time_smart: 0,
                from_me: false,
                values: BTreeMap::new(),
                order_form: Vec::new(),
            })
        });
        (0..)
            .zip(outs)
            .map(|(index, out)| {
                let outpoint = OutPoint::new(txid, index);
                self.wallet.edit(|data| {
                    data.coins.push(FakeCoin {
                        coin: Coin {
                            outpoint,
                            value: out.value(),
                            script: out.script_pubkey().as_bytes().to_vec(),
                            depth: 1,
                            spendable: true,
                            solvable: true,
                            safe: true,
                            from_me: false,
                            coinbase: false,
                            time: 0,
                            reused: false,
                            coinjoin_rounds: 0,
                            input_bytes: Some(147),
                        },
                        spent: false,
                        types: vec![kind],
                    });
                    data.max_signed_size = Some(192);
                });
                let coin = ViewCoin {
                    out,
                    in_mempool: false,
                };
                self.mempool.coins.insert(outpoint, coin);
                outpoint
            })
            .collect()
    }

    /// `f` on the adapter, committed.
    fn on_wallet<T>(&self, f: impl FnOnce(&mut OpsWallet<'_>) -> T) -> T {
        let mut taken = Taken::default();
        with_ops(&*self.wallet, |ops| {
            let mut wallet = OpsWallet::new(ops, context(), &mut taken);
            let value = f(&mut wallet);
            wallet.finish()?;
            Ok(value)
        })
        .expect("no write fails")
    }

    fn call<T>(
        &mut self,
        f: impl FnOnce(
            &mut ClientManager<Service, u64>,
            &mut Mixing<'_, OpsWallet<'_>, Env<'_>>,
            &mut QueueManager,
        ) -> T,
    ) -> Result<CallResult<T>, WalletError> {
        let view = FakeChainView {
            synced: true,
            ..FakeChainView::default()
        };
        let mut random = FakeRandom::default();
        let mut env = NodeClientEnv {
            chain: &view,
            list: Arc::clone(&self.list),
            mempool: &self.mempool,
            meta: &self.meta,
            random: &mut random,
            host: &self.host,
            now: self.now,
            adjusted_time: self.now,
        };
        let queues = &mut self.queues;
        self.mixer.call(&*self.wallet, context(), &mut env, &options(), |client, mixing| {
            f(client, mixing, queues)
        })
    }

    fn maintain(&mut self) -> Result<CallResult<Effects>, WalletError> {
        self.now += 1;
        self.call(|client, mixing, queues| client.maintain(mixing, queues))
    }

    fn check_pending(&mut self) -> Result<(), WalletError> {
        let checked = self.call(|client, mixing, _| {
            let now = mixing.env.now();
            client.check_pending(&mut *mixing.wallet, true, now)
        });
        checked.map(drop)
    }

    fn message(&mut self, message: SessionMessage) -> Effects {
        self.call(|client, mixing, _| client.process_message(mixing, &masternode(), &message))
            .expect("no write fails")
            .value
    }

    /// Go to an accepted `dsa`.
    fn reach_queue(&mut self) {
        let effects = (0..15)
            .map(|_| self.maintain().expect("no write fails").value)
            .find(|effects| !effects.is_empty())
            .expect("the client starts a queue");
        assert!(matches!(effects[..], [ClientEffect::Connect(_)]), "{effects:?}");
        self.host.connected.store(true, Ordering::Relaxed);
        let effects = self.maintain().expect("no write fails").value;
        let [
            ClientEffect::Accept {
                accept,
                ..
            },
        ] = &effects[..]
        else {
            panic!("{effects:?}")
        };
        assert_eq!(accept.collateral().inputs().iter().map(hash_type).collect::<Vec<_>>(), [0x01]);
        self.message(SessionMessage::Status(accepted()));
        assert_eq!(self.states(), [PoolState::Queue]);
    }

    /// Go on to a sent entry.
    fn reach_entry(&mut self) -> DsEntry {
        self.reach_queue();
        let mn = self.list.core_order()[0];
        let effects = self
            .call(|client, mixing, _| {
                client.try_submit_denominate(mixing, &TxHash::from(*mn.as_bytes()))
            })
            .expect("no write fails")
            .value
            .expect("a session with the masternode");
        let [
            ClientEffect::Entry {
                entry,
                ..
            },
        ] = &effects[..]
        else {
            panic!("{effects:?}")
        };
        entry.clone()
    }

    /// Go on to the signed inputs of the final transaction, with the coins of two others.
    fn reach_signing(&mut self) -> DsEntry {
        let entry = self.reach_entry();
        let (mut inputs, mut outputs) = (entry.inputs().clone(), entry.outputs().clone());
        for n in [1, 2] {
            inputs.push(unsigned(foreign(n)));
            outputs.push(TxOut::from_duffs(SMALLEST_DENOMINATION, foreign_script(n + 2).into()));
        }
        let mut tx = spend(inputs, outputs);
        sort_bip69(&mut tx);
        let effects = self.message(SessionMessage::FinalTx {
            session_id: SESSION,
            tx,
        });
        let [
            ClientEffect::SignedInputs {
                inputs,
                ..
            },
        ] = &effects[..]
        else {
            panic!("{effects:?}")
        };
        assert_eq!(inputs.len(), entry.inputs().len());
        // SIGHASH_ALL | SIGHASH_ANYONECANPAY
        assert!(inputs.iter().all(|input| hash_type(input) == 0x81));
        entry
    }

    fn states(&self) -> Vec<PoolState> {
        self.mixer.client().session_infos().map(|session| session.state).collect()
    }

    fn locked(&self) -> Vec<OutPoint> {
        with_ops(&*self.wallet, |ops| Ok(ops.locked_coins())).expect("a read")
    }

    /// The script the wallet gives out next.
    fn next_script(&self) -> Script {
        with_ops(&*self.wallet, |ops| {
            let reserved = ops.reserve_destination(Pool::External)?;
            let script = reserved.script.clone();
            ops.return_destination(reserved);
            Ok(script)
        })
        .expect("a key")
    }
}

fn refusal() -> WalletError {
    WalletError::Misc("disk full".into())
}

#[test]
fn reads() {
    let mut world = World::new(None);
    let small = world.fund(SMALLEST_DENOMINATION, CoinType::OnlyReadyToMix);
    let large = world.fund(STANDARD_DENOMINATIONS[0], CoinType::OnlyFullyMixed);
    let pair = world.fund_all(&[123_456_789, 345_678_912], CoinType::All);
    let (odd, spent) = (pair[0], pair[1]);
    let collateral = world.fund(COLLATERAL_AMOUNT, CoinType::OnlyCoinJoinCollateral);
    let untrusted = world.fund(234_567_891, CoinType::All);
    world.wallet.edit(|data| {
        data.txs.get_mut(&untrusted.txid()).expect("just funded").trusted = false;
        data.coins.iter_mut().find(|c| c.coin.outpoint == spent).expect("just funded").spent = true;
        data.fully_mixed.insert(large);
        data.balances.coinjoin = 1;
        data.balances.denominated_trusted = 2;
        data.balances.denominated_untrusted_pending = 3;
    });

    world.on_wallet(|wallet| {
        let balances = wallet.balances();
        assert_eq!(
            (balances.anonymized, balances.denominated_trusted, balances.denominated_untrusted),
            (1, 2, 3)
        );
        for (kind, coin) in [
            (MixingCoins::ReadyToMix, small),
            (MixingCoins::FullyMixed, large),
            (MixingCoins::Collateral, collateral),
        ] {
            let coins = wallet.coins(kind, false);
            assert_eq!(coins.iter().map(|c| c.outpoint).collect::<Vec<_>>(), [coin]);
            assert_eq!(wallet.wallet_output(&coin), Some(coins[0].out.clone()));
        }
        assert_eq!(wallet.wallet_output(&OutPoint::new(small.txid(), 1)), None);
        assert_eq!(wallet.wallet_output(&foreign(1)), None);

        let tally = wallet.denomination_tally();
        assert_eq!((tally[0], tally.iter().sum::<i32>()), (1, 2));

        let amounts = |wallet: &OpsWallet<'_>, anonymizable| {
            let filter = GroupFilter {
                anonymizable,
                ..GroupFilter::default()
            };
            let mut amounts: Vec<_> = wallet.tallies(filter).iter().map(|t| t.amount).collect();
            amounts.sort_unstable();
            amounts
        };
        assert_eq!(
            amounts(wallet, false),
            [COLLATERAL_AMOUNT, SMALLEST_DENOMINATION, 123_456_789, STANDARD_DENOMINATIONS[0]]
        );
        assert_eq!(amounts(wallet, true), [SMALLEST_DENOMINATION, 123_456_789]);
        wallet.lock_coin(&odd);
        assert_eq!(amounts(wallet, true), [SMALLEST_DENOMINATION]);
        wallet.unlock_coin(&odd);

        let fees = wallet.funding_fees();
        assert_eq!((fees.rate, fees.discard_rate, fees.max_tx_fee), (1_000, 10_000, 10_000_000));
        assert_eq!(wallet.signed_size(&[small]), Some(192));
    });
}

/// The record is Core's `std::map<COutPoint, int64_t>`, and its coins stay locked over a restart.
#[test]
fn pending_record() {
    const TABLE: ExtTable = ExtTable("cj_pending_obs");
    const KEY: &[u8] = b"cj_pending_obs";
    let world = World::new(None);
    let mut low = [0; 32];
    low[31] = 1;
    let mut high = [0; 32];
    high[0] = 2;
    let coins = [OutPoint::new(TxHash::from(high), 300), OutPoint::new(TxHash::from(low), 1)];
    let record: PendingRecord = [(coins[0], 5), (coins[1], -1)].into();

    world.on_wallet(|wallet| {
        assert_eq!(wallet.read_pending(), SavedRecord::Missing);
        wallet.lock_coin(&coins[0]);
        assert!(wallet.write_pending(&record));
        assert_eq!(wallet.read_pending(), SavedRecord::Found(record.clone()));
    });
    let stored = with_ops(&*world.wallet, |ops| ops.ext_get(TABLE, KEY)).expect("a read");
    let mut expected = vec![2];
    // `uint256` compares its bytes in memory order.
    for (hash, vout, time) in [(low, 1u32, -1i64), (high, 300, 5)] {
        expected.extend(hash);
        expected.extend(vout.to_le_bytes());
        expected.extend(time.to_le_bytes());
    }
    assert_eq!(stored, Some(expected));
    // Only a coin that is locked gets a lasting lock.
    assert_eq!(world.locked(), [coins[0]]);

    let valid = stored.expect("a record");
    for bad in [&valid[..valid.len() - 1], &[&valid[..], &[0]].concat(), &[3], &[]] {
        with_ops(&*world.wallet, |ops| ops.ext_put(TABLE, KEY, bad)).expect("a write");
        assert_eq!(world.on_wallet(|wallet| wallet.read_pending()), SavedRecord::Unreadable);
    }
}

/// An encrypted wallet signs once it is unlocked for mixing only.
#[test]
fn signs_when_unlocked_for_mixing() {
    let mut world = World::new(Some("pass"));
    let coin = world.fund(1_000_000, CoinType::All);
    let out = TxOut::from_duffs(900_000, foreign_script(9).into());
    let created = spend(vec![unsigned(coin)], vec![out.clone()]);
    let fund = |world: &World| {
        world.wallet.push_created(Ok(Created {
            tx: Arc::new(Tx::new(created.clone())),
            fee: 100_000,
            change_pos: None,
            fee_reason: FeeReason::Fallback,
        }));
        world.on_wallet(|wallet| {
            let tally = Tally {
                destination: wallet
                    .wallet_output(&coin)
                    .expect("ours")
                    .script_pubkey()
                    .as_bytes()
                    .to_vec(),
                amount: 1_000_000,
                outpoints: vec![coin],
            };
            wallet.create_funding(&tally, std::slice::from_ref(&out))
        })
    };
    assert!(world.on_wallet(|wallet| wallet.is_locked_for_mixing()));
    assert!(fund(&world).is_none());

    world.wallet.unlock(&SecretBytes::new(b"pass".to_vec()), 60, true).expect("the passphrase");
    let state = with_ops(&*world.wallet, |ops| Ok(ops.lock_state())).expect("a read");
    assert_eq!(state, LockState::UnlockedMixingOnly);
    assert!(!world.on_wallet(|wallet| wallet.is_locked_for_mixing()));
    let funding = fund(&world).expect("signed");
    assert_eq!((&funding.tx, funding.fee, funding.has_change), (&created, 100_000, false));
    let signed = world.on_wallet(|wallet| wallet.sign_transaction(&created)).expect("signed");
    assert_eq!(hash_type(&signed.inputs()[0]), 0x01);

    assert!(world.on_wallet(|wallet| wallet.commit_funding(funding.tx.clone())));
    let sent: Vec<_> = world.chain.broadcasts().iter().map(|tx| tx.txid()).collect();
    let txid = Tx::new(funding.tx).txid();
    assert_eq!(sent, [txid]);

    // Only the named inputs are signed.
    let mixed = spend(vec![unsigned(foreign(1)), unsigned(coin)], vec![out.clone()]);
    let signed = world.on_wallet(|wallet| wallet.sign_inputs(&mixed, &[1])).expect("signed");
    assert_eq!(signed.iter().map(TxIn::prevout).collect::<Vec<_>>(), [coin]);
    assert_eq!(world.on_wallet(|wallet| wallet.sign_inputs(&mixed, &[0])), None);

    // An output the wallet knows but has no key for: signed in part is not signed.
    let paid = OutPoint::new(txid, 0);
    let both = spend(vec![unsigned(coin), unsigned(paid)], vec![out.clone()]);
    world.on_wallet(|wallet| {
        assert_eq!(wallet.wallet_output(&paid), Some(out));
        assert_eq!(wallet.sign_transaction(&both), None);
        assert_eq!(wallet.sign_inputs(&both, &[0, 1]), None);
    });
}

/// A whole session: its coins stay locked for good after it, and its outputs' keys are used.
#[test]
fn session() {
    let mut world = World::mixing();
    let first = world.next_script();
    let entry = world.reach_signing();
    let ours: Vec<_> = entry.inputs().iter().map(TxIn::prevout).collect();
    assert_eq!(world.locked().len(), ours.len() + 1);
    assert_eq!(entry.outputs()[0].script_pubkey().as_bytes(), &first[..]);

    let effects = world.message(finished());
    assert!(effects.is_empty(), "{effects:?}");
    assert_eq!(world.mixer.client().pending().len(), ours.len());
    assert!(ours.iter().all(|coin| world.locked().contains(coin)));
    assert_ne!(world.next_script(), first);
    let expected = ours.iter().map(|coin| (*coin, world.now)).collect();
    assert_eq!(world.on_wallet(|wallet| wallet.read_pending()), SavedRecord::Found(expected));
}

/// After a call the wallet undid, the sessions are gone and their coins are free, however far the
/// call or a session had come. The keys of an entry that was sent are not given out again.
#[test]
fn undone_call() {
    // The first call that takes something. This collateral has no change, so no key either.
    let mut world = World::mixing_with(COLLATERAL_AMOUNT);
    world.wallet.fail_next_write(refusal());
    let error = (0..15).find_map(|_| world.maintain().err()).expect("it locks the collateral");
    assert_eq!(error.to_string(), refusal().to_string());
    assert!(world.states().is_empty() && world.locked().is_empty());
    assert!(world.mixer.client().is_mixing());

    // A session with an entry.
    let mut world = World::mixing();
    let first = world.next_script();
    world.reach_entry();
    assert_ne!(world.next_script(), first);
    world.wallet.fail_next_write(refusal());
    let result = world.call(|_, mixing, _| mixing.wallet.lock_coin(&foreign(1)));
    assert!(result.is_err());
    assert!(world.states().is_empty() && world.locked().is_empty());
    assert_ne!(world.next_script(), first);

    // The client goes on.
    world.host.connected.store(false, Ordering::Relaxed);
    world.reach_queue();
}

/// A funding transaction is in the mempool at once, for the next session of the same pass. A write
/// refused after it undoes only the rest: the coins locked before it are released too, and the key
/// it pays is used.
#[test]
fn undone_call_after_a_funding() {
    let mut world = World::mixing();
    let coins = [1_000_000, 2_000_000].map(|value| world.fund(value, CoinType::All));
    let first = world.next_script();
    let wallet = Arc::clone(&world.wallet);
    let mut sent = None;
    let result = world.call(|_, mixing, _| {
        mixing.wallet.lock_coin(&coins[1]);
        let (token, script) = mixing.wallet.reserve_destination(false).expect("a key");
        let funding =
            spend(vec![unsigned(coins[0])], vec![TxOut::from_duffs(900_000, script.into())]);
        assert!(mixing.wallet.commit_funding(funding.clone()));
        let txid = Tx::new(funding).txid();
        let output = mixing.wallet.wallet_output(&OutPoint::new(txid, 0));
        assert_eq!(output.map(|out| out.value()), Some(900_000));
        sent = Some((txid, token));
        wallet.fail_next_write(refusal());
        mixing.wallet.lock_coin(&coins[0]);
    });
    assert_eq!(result.expect_err("a refused lock").to_string(), refusal().to_string());
    let (txid, token) = sent.expect("it was sent");
    assert_eq!(world.chain.broadcasts().iter().map(|tx| tx.txid()).collect::<Vec<_>>(), [txid]);
    let state = with_ops(&*world.wallet, |ops| Ok(ops.tx(&txid).map(|tx| tx.state)));
    assert_eq!(state.expect("a read"), Some(TxState::InMempool));
    assert!(world.locked().is_empty() && !world.mixer.owes_release());
    assert_ne!(world.next_script(), first, "the funding pays it");
    let again = Reserved::new(first, Vec::new(), token);
    let again = with_ops(&*world.wallet, |ops| ops.keep_destination(again));
    assert!(again.is_err(), "it was kept already");
}

/// A call with a refused write is undone, so it sends no funding, and the coin whose unlock was
/// refused is released after it.
#[test]
fn no_funding_after_a_refused_write() {
    let mut world = World::mixing();
    let coin = world.fund(1_000_000, CoinType::All);
    world.call(|_, mixing, _| mixing.wallet.lock_coin(&coin)).expect("no write fails");
    let wallet = Arc::clone(&world.wallet);
    let result = world.call(|_, mixing, _| {
        wallet.fail_next_write(refusal());
        mixing.wallet.unlock_coin(&coin);
        let out = TxOut::from_duffs(900_000, foreign_script(9).into());
        assert!(!mixing.wallet.commit_funding(spend(vec![unsigned(coin)], vec![out])));
    });
    assert!(result.is_err());
    assert!(world.chain.broadcasts().is_empty() && world.locked().is_empty());
}

/// When the wallet refuses the release too, mixing stops, and the next call releases first.
#[test]
fn refused_release() {
    let mut world = World::mixing();
    let first = world.next_script();
    world.reach_entry();
    let locked = world.locked();
    let wallet = Arc::clone(&world.wallet);
    wallet.fail_next_write(refusal());
    let result = world.call(|_, mixing, _| {
        mixing.wallet.lock_coin(&foreign(1));
        wallet.fail_next_write(refusal());
    });
    assert!(result.is_err());
    assert_eq!(world.locked(), locked);
    assert!(!world.mixer.client().is_mixing());

    let left = world.call(|_, mixing, _| {
        locked.iter().filter(|coin| mixing.wallet.is_locked_coin(coin)).count()
    });
    assert_eq!(left.expect("no write fails").value, 0);
    assert_ne!(world.next_script(), first);
}

/// A key the wallet refuses for good keeps neither the coins locked nor the client from running,
/// and the other keys are used.
#[test]
fn refused_key() {
    let mut world = World::mixing();
    let first = world.next_script();
    world.reach_entry();
    let wallet = Arc::clone(&world.wallet);
    // Somebody else uses the first key, so the wallet no longer knows its token.
    let keep = |token| {
        let reserved = Reserved::new(Vec::new(), Vec::new(), token);
        with_ops(&*wallet, |ops| ops.keep_destination(reserved)).is_ok()
    };
    assert!((0..32).any(keep), "the entry reserved a key");
    let other = world.call(|_, mixing, _| mixing.wallet.reserve_destination(false));
    let (other, _) = other.expect("no write fails").value.expect("a key");
    wallet.fail_next_write(refusal());
    assert!(world.call(|_, mixing, _| mixing.wallet.lock_coin(&foreign(1))).is_err());
    assert!(world.locked().is_empty() && world.mixer.client().is_mixing());
    assert!(world.mixer.owes_release());
    assert!(!keep(other), "it was kept already");
    assert_ne!(world.next_script(), first);

    world.host.connected.store(false, Ordering::Relaxed);
    world.reach_entry();
    let locked = world.locked();
    assert!(world.call(|_, _, _| ()).is_ok());
    assert_eq!(world.locked(), locked, "the new session keeps its coins");
}

/// The coins of finished sessions stay locked when a later call is undone, also when that call
/// was the one that finished the session.
#[test]
fn undone_call_keeps_finished_sessions() {
    let mut world = World::mixing();
    let first = world.next_script();
    let entry = world.reach_signing();
    let ours: Vec<_> = entry.inputs().iter().map(TxIn::prevout).collect();
    world.wallet.fail_next_write(refusal());
    let result =
        world.call(|client, mixing, _| client.process_message(mixing, &masternode(), &finished()));
    assert!(result.is_err());
    assert_eq!(world.mixer.client().pending().len(), ours.len());
    assert_eq!(world.locked(), ours);
    assert_ne!(world.next_script(), first, "the mixing transaction pays it");

    assert!(world.check_pending().is_ok());
    let expected = ours.iter().map(|coin| (*coin, world.now)).collect();
    assert_eq!(world.on_wallet(|wallet| wallet.read_pending()), SavedRecord::Found(expected));

    // A check that dropped a coin and was undone: the saved record still has it.
    world.wallet.edit(|data| {
        let coin = data.coins.iter_mut().find(|c| c.coin.outpoint == ours[0]);
        coin.expect("ours").spent = true;
    });
    world.wallet.fail_next_write(refusal());
    assert!(world.check_pending().is_err());
    assert_eq!(world.locked(), ours);
    assert!(world.check_pending().is_ok());
    assert_eq!(world.locked(), ours[1..]);
}

/// A backup lets the client go on while the keys stay few. When they run low once more, it waits
/// for a new one.
#[test]
fn a_backup_is_good_until_there_are_enough_keys() {
    let mut world = World::new(None);
    let mut goes_on = |keys, backed_up: Option<bool>| {
        world.wallet.edit(|data| data.auto_backup = Some(AutoBackup::KeysLeft(keys)));
        if let Some(done) = backed_up {
            world.mixer.backed_up(done);
        }
        world.call(|_, mixing, _| mixing.wallet.auto_backup()).expect("no write fails").value
    };
    assert!(!goes_on(99, None));
    assert!(goes_on(99, Some(true)));
    assert!(goes_on(60, None));
    goes_on(100, None);
    assert!(!goes_on(99, None));
    assert!(goes_on(99, Some(true)));
}

/// A lock somebody else removed is no longer the client's: when they lock the coin again, an
/// undone call leaves it alone.
#[test]
fn foreign_lock_survives_an_undone_call() {
    let mut world = World::mixing();
    world.reach_entry();
    let coin = world.locked()[0];
    let wallet = Arc::clone(&world.wallet);
    with_ops(&*wallet, |ops| ops.unlock_coin(&coin, false)).expect("no write fails");
    world.call(|_, _, _| ()).expect("no write fails");
    with_ops(&*wallet, |ops| ops.lock_coin(&coin, false)).expect("no write fails");
    wallet.fail_next_write(refusal());
    assert!(world.call(|_, mixing, _| mixing.wallet.lock_coin(&foreign(1))).is_err());
    assert_eq!(world.locked(), [coin]);
}
