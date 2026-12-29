//! The behaviour the fake has of its own: what the lanes' unit tests rely on.
#![cfg(feature = "fake")]

use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::Duration;

use dash_consensus::primitives::{BlockHash, OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
use dash_consensus::{Tx, TxRef};
use dashd_wallet_api::fake::{FakeChain, FakeCoin, FakeLoader, FakeScript, FakeWallet};
use dashd_wallet_api::*;

const HOUR: i64 = 3600;

/// Writes down what a wallet, a loader and a chain tell their listeners.
#[derive(Default)]
struct Log(Mutex<Vec<String>>);

impl Log {
    fn add(&self, line: impl Into<String>) {
        self.0.lock().unwrap().push(line.into());
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl WalletListener for Log {
    fn transaction_changed(&self, _wallet: &str, notice: &TxNotice) {
        self.add(format!("tx {:?} {:?}", notice.change, notice.state));
    }
    fn address_book_changed(&self, _wallet: &str, _script: &[u8], change: ChangeType) {
        self.add(format!("label {change:?}"));
    }
    fn lock_state_changed(&self, _wallet: &str, state: LockState) {
        self.add(format!("{state:?}"));
    }
    fn locked_coins_changed(&self, _wallet: &str) {
        self.add("coins");
    }
    fn scripts_added(&self, _wallet: &str, scripts: &[Script], _generation: u64) {
        self.add(format!("{} scripts", scripts.len()));
    }
    fn keypool_replaced(&self, _wallet: &str) {
        self.add("keypool");
    }
    fn instant_lock_received(&self, _wallet: &str, _txid: &TxHash) {
        self.add("instant lock");
    }
}

impl ChainNotifications for Log {
    fn transaction_added_to_mempool(&self, tx: &TxRef, _accept_time: i64, _sequence: u64) {
        self.add(format!("+{}", tx.raw().lock_time()));
    }
    fn transaction_removed_from_mempool(
        &self,
        tx: &TxRef,
        reason: MempoolRemovalReason,
        _sequence: u64,
    ) {
        self.add(format!("-{} {reason:?}", tx.raw().lock_time()));
    }
    fn block_connected(&self, block: &BlockInfo) {
        self.add(format!("connect {}", block.key.height));
    }
    fn block_disconnected(&self, block: &BlockInfo) {
        self.add(format!("disconnect {}", block.key.height));
    }
    fn updated_block_tip(&self) {
        self.add("tip");
    }
    fn chain_state_flushed(&self, _locator: &[BlockHash]) {}
    fn notify_chain_lock(&self, block: &BlockKey) {
        self.add(format!("chainlock {}", block.height));
    }
    fn notify_transaction_lock(&self, tx: &TxRef) {
        self.add(format!("islock {}", tx.raw().lock_time()));
    }
    fn advanced(&self, _to: &BlockKey) {}
    fn rewound(&self, _to: &BlockKey) {}
}

/// A transaction that spends `inputs`; `id` is its lock time, and tells it from the others.
fn tx(id: u32, inputs: &[OutPoint]) -> TxRef {
    let inputs = inputs.iter().map(|input| TxIn::new(*input, vec![].into(), 0)).collect();
    let outputs = vec![TxOut::from_duffs(1000, vec![0x51].into())];
    Arc::new(Tx::new(Transaction::new(2, TxType::Spend, inputs, outputs, id, vec![])))
}

fn coin(byte: u8) -> OutPoint {
    OutPoint::new(TxHash::from([byte; 32]), 0)
}

fn secret(text: &str) -> SecretBytes {
    SecretBytes::new(text.as_bytes().to_vec())
}

fn legacy() -> CreateOptions {
    CreateOptions {
        descriptors: false,
        ..CreateOptions::default()
    }
}

fn key(byte: u8) -> WalletKey {
    WalletKey::new(dashd_lockedpool::Secure::from_slice(&[byte; 32]), true).unwrap()
}

fn origin(step: u32) -> KeyOrigin {
    KeyOrigin {
        fingerprint: [0; 4],
        path: vec![step],
    }
}

fn hash160(bytes: &[u8]) -> [u8; 20] {
    bitcoin_hashes::hash160::Hash::hash(bytes).to_byte_array()
}

fn p2pkh(pubkey: &[u8]) -> Script {
    [&[0x76, 0xa9, 20][..], &hash160(pubkey), &[0x88, 0xac]].concat()
}

fn p2pk(pubkey: &[u8]) -> Script {
    [&[33][..], pubkey, &[0xac]].concat()
}

/// An active descriptor, the CoinJoin one.
fn descriptor(range: Option<(i32, i32)>) -> DescriptorInfo {
    DescriptorInfo {
        descriptor: "pkh()".into(),
        timestamp: 1,
        active: true,
        internal: Some(false),
        range,
        next_index: None,
        coinjoin: true,
    }
}

struct Setup {
    chain: Arc<FakeChain>,
    loader: Arc<FakeLoader>,
    wallet: Arc<FakeWallet>,
    log: Arc<Log>,
    _subscription: Subscription,
}

fn setup(opts: CreateOptions) -> Setup {
    let chain = FakeChain::new();
    let loader = FakeLoader::new(chain.clone());
    loader.create("w", opts).unwrap();
    let wallet = loader.fake("w").unwrap();
    let log = Arc::new(Log::default());
    let subscription = wallet.subscribe(log.clone());
    Setup {
        chain,
        loader,
        wallet,
        log,
        _subscription: subscription,
    }
}

fn encrypted() -> Setup {
    setup(CreateOptions {
        passphrase: Some(secret("right")),
        ..legacy()
    })
}

/// The code and the message of a call that failed.
#[track_caller]
fn error<T>(result: Result<T, WalletError>) -> (i32, String) {
    let error = result.err().expect("it fails");
    (error.code(), error.to_string())
}

fn lock_state(wallet: &FakeWallet) -> LockState {
    with_ops(wallet, |ops| Ok(ops.lock_state())).unwrap()
}

#[test]
fn with_commits_on_ok_and_leaves_nothing_on_err() {
    let s = setup(legacy());
    let table = ExtTable("gov_objects");
    let write = |ops: &mut dyn WalletOps| {
        ops.new_destination("label", None)?;
        ops.lock_coin(&coin(1), false)?;
        ops.ext_put(table, b"key", b"value")?;
        ops.commit_transaction(tx(1, &[]), BTreeMap::new(), Vec::new())
    };
    let found = || {
        with_ops(&*s.wallet, |ops| {
            let mut labels = 0;
            ops.address_book(&mut |_| labels += 1);
            let value = ops.ext_get(table, b"key")?;
            Ok((labels, ops.locked_coins().len(), value.is_some(), ops.tx_count()))
        })
        .unwrap()
    };

    let failed = with_ops(&*s.wallet, |ops| {
        write(ops)?;
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert_eq!(error(failed), (-1, "no".into()));
    assert_eq!(found(), (0, 0, false, 0));
    assert!(s.log.take().is_empty() && s.chain.broadcasts().is_empty());

    let txid = with_ops(&*s.wallet, |ops| {
        let txid = write(ops)?;
        assert!(s.log.take().is_empty() && s.chain.broadcasts().is_empty(), "before the commit");
        Ok(txid)
    })
    .unwrap();
    assert_eq!(found(), (1, 1, true, 1));
    assert_eq!(s.chain.broadcasts().iter().map(|tx| tx.txid()).collect::<Vec<_>>(), [txid]);
    assert_eq!(
        s.log.take(),
        ["label New", "coins", "tx New Inactive { abandoned: false }", "tx Updated InMempool"]
    );
}

/// An error leaves what was submitted before it, with its notices.
#[test]
fn a_submitted_transaction_outlives_an_error() {
    let s = setup(legacy());
    let commit = |ops: &mut dyn WalletOps, n| {
        ops.commit_transaction(tx(n, &[]), BTreeMap::new(), Vec::new())
    };
    let failed = with_ops(&*s.wallet, |ops| {
        let txid = commit(ops, 1)?;
        ops.submit_now()?;
        assert_eq!(ops.tx(&txid).unwrap().state, TxState::InMempool);
        commit(ops, 2)?;
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert_eq!(error(failed), (-1, "no".into()));
    assert_eq!(with_ops(&*s.wallet, |ops| Ok(ops.tx_count())).unwrap(), 1);
    assert_eq!(s.chain.broadcasts().len(), 1);
    assert_eq!(s.log.take(), ["tx New Inactive { abandoned: false }", "tx Updated InMempool"]);

    s.chain.refuse_broadcasts(Some("no"));
    let state = with_ops(&*s.wallet, |ops| {
        let txid = commit(ops, 3)?;
        ops.submit_now()?;
        Ok(ops.tx(&txid).unwrap().state)
    });
    assert_eq!(
        state.unwrap(),
        TxState::Inactive {
            abandoned: false
        }
    );
}

#[test]
fn a_refused_broadcast_leaves_the_transaction_inactive() {
    let s = setup(legacy());
    s.chain.refuse_broadcasts(Some("no"));
    let state =
        with_ops(&*s.wallet, |ops| ops.commit_transaction(tx(1, &[]), BTreeMap::new(), Vec::new()))
            .and_then(|txid| with_ops(&*s.wallet, |ops| Ok(ops.tx(&txid).unwrap().state)));
    assert_eq!(
        state.unwrap(),
        TxState::Inactive {
            abandoned: false
        }
    );
}

#[test]
fn a_failed_write_leaves_nothing_and_the_rest_commits() {
    let s = setup(legacy());
    s.wallet.fail_next_write(WalletError::Database("disk".into()));
    let label = with_ops(&*s.wallet, |ops| {
        let size = ops.key_pool_size();
        assert_eq!(error(ops.new_destination("a", None)), (-20, "disk".into()));
        assert_eq!(ops.key_pool_size(), size);
        let script = ops.new_destination("b", None)?;
        let mut labels = Vec::new();
        ops.address_book(&mut |entry| labels.push(entry.label.clone()));
        assert_eq!(labels, [Some("b".into())]);
        Ok(ops.address_info(&script).label)
    });
    assert_eq!(label.unwrap().unwrap(), "b");
    assert_eq!(s.log.take(), ["label New"]);
}

#[test]
fn an_op_the_fake_does_not_model_says_so() {
    let s = setup(legacy());
    let failed = with_ops(&*s.wallet, |ops| ops.add_redeem_script(&[]));
    assert_eq!(error(failed), (-1, "not modelled by the fake: add_redeem_script".into()));
    let failed = with_ops(&*s.wallet, |ops| ops.ext_get(ExtTable("other"), b""));
    assert_eq!(error(failed).0, -1);
}

#[test]
fn wallets_are_found_by_name_and_keep_what_they_had() {
    let chain = FakeChain::new();
    let loader = FakeLoader::new(chain.clone());
    let names = || loader.wallets().iter().map(|w| w.name().to_owned()).collect::<Vec<_>>();
    loader.create("b", CreateOptions::default()).unwrap();
    let wallet = loader.create("a", legacy()).unwrap().wallet;
    assert_eq!(names(), ["b", "a"]);
    assert_eq!(
        (wallet.kind(), loader.wallets()[0].kind()),
        (WalletKind::Legacy, WalletKind::Descriptor)
    );

    with_ops(&*wallet, |ops| {
        ops.set_address_book(b"script", "kept", None)?;
        ops.lock_coin(&coin(1), true)?;
        ops.lock_coin(&coin(2), false)?;
        ops.lock_coin(&coin(3), true)?;
        ops.unlock_coin(&coin(1), false)?;
        ops.unlock_coin(&coin(3), true)
    })
    .unwrap();
    let mined = chain.mine(vec![]);
    chain.set_settings_read_only(true);
    let warnings = loader.unload(wallet, Some(false)).unwrap();
    assert_eq!(
        warnings,
        ["Wallet load on startup setting could not be updated, so wallet may \
                           still be loaded next node startup."]
    );
    assert_eq!(
        (names(), loader.list_wallet_dir().unwrap()),
        (vec!["b".into()], vec!["a".into(), "b".into()])
    );
    assert!(loader.get("a").is_none());

    let text = "Wallet file verification failed. Failed to create database path \
                '/fake/wallets/a'. Database already exists.";
    assert_eq!(error(loader.create("a", legacy())), (-4, text.into()));
    let text = "Wallet file verification failed. Failed to load database path '/fake/wallets/c'. \
                Path does not exist.";
    assert_eq!(error(loader.load("c", None)), (-18, text.into()));
    assert_eq!(error(loader.load("b", None)), (-35, "Wallet \"b\" is already loaded.".into()));

    let wallet = loader.load("a", None).unwrap().wallet;
    let (label, locked, locator) = with_ops(&*wallet, |ops| {
        let entry = ops.address_book_entry(b"script").unwrap();
        Ok((entry.label, ops.locked_coins(), ops.best_block_locator()))
    })
    .unwrap();
    assert_eq!((label.unwrap(), locked, locator[0]), ("kept".into(), vec![coin(1)], mined.hash));
}

#[test]
fn unload_waits_for_the_last_handle_and_only_one_unload_wins() {
    let s = setup(legacy());
    let (first, second) = (s.loader.get("w").unwrap(), s.loader.get("w").unwrap());
    let other = s.wallet;
    let (done, unloaded) = mpsc::channel();
    let loader = s.loader.clone();
    let winner = thread::spawn(move || {
        let warnings = loader.unload(first, None);
        done.send(()).unwrap();
        warnings
    });
    while s.loader.get("w").is_some() {
        thread::yield_now();
    }
    assert_eq!(
        error(s.loader.unload(second, None)),
        (-1, "Requested wallet already unloaded".into())
    );
    assert!(unloaded.recv_timeout(Duration::from_millis(50)).is_err(), "a handle is left");
    assert_eq!(error(s.loader.load("w", None)).0, -4);
    drop(other);
    assert!(winner.join().unwrap().unwrap().is_empty());
    s.loader.load("w", None).unwrap();
}

#[test]
fn the_lock_states_refuse_with_cores_texts() {
    let s = setup(legacy());
    let (right, wrong, empty) = (secret("right"), secret("wrong\0"), secret(""));
    let unencrypted = |command| {
        (-15, format!("Error: running with an unencrypted wallet, but {command} was called."))
    };
    assert_eq!(error(s.wallet.unlock(&right, -1, false)), unencrypted("walletpassphrase"));
    assert_eq!(error(s.wallet.lock()), unencrypted("walletlock"));
    assert_eq!(
        error(s.wallet.change_passphrase(&right, &right)),
        unencrypted("walletpassphrasechange")
    );
    assert_eq!(error(s.wallet.encrypt(&empty)), (-8, "passphrase cannot be empty".into()));

    s.wallet.encrypt(&right).unwrap();
    assert_eq!(lock_state(&s.wallet), LockState::Locked);
    assert_eq!(error(s.wallet.encrypt(&right)).0, -15);
    assert_eq!(
        error(s.wallet.unlock(&right, -1, false)),
        (-8, "Timeout cannot be negative.".into())
    );
    assert_eq!(error(s.wallet.unlock(&empty, 0, false)).0, -8);
    let (code, text) = error(s.wallet.unlock(&wrong, 0, false));
    assert!(code == -14 && text.contains("It contains a null character"));
    let text = "Error: The wallet passphrase entered was incorrect.";
    assert_eq!(error(s.wallet.unlock(&secret("wrong"), 0, false)), (-14, text.into()));

    let require = |use_| with_ops(&*s.wallet, |ops| ops.require(use_));
    let text = "Error: Please enter the wallet passphrase with walletpassphrase first.";
    assert_eq!(error(require(KeyUse::CoinJoin)), (-13, text.into()));
    s.wallet.unlock(&right, HOUR, true).unwrap();
    require(KeyUse::CoinJoin).unwrap();
    assert_eq!(error(require(KeyUse::General)), (-13, text.into()));
    s.wallet.unlock(&right, HOUR, false).unwrap();
    require(KeyUse::General).unwrap();
    assert_eq!(
        error(s.wallet.unlock(&right, HOUR, true)),
        (-17, "Error: Wallet is already fully unlocked.".into())
    );

    s.wallet.change_passphrase(&right, &secret("new")).unwrap();
    assert_eq!(lock_state(&s.wallet), LockState::Unlocked);
    assert_eq!(error(s.wallet.change_passphrase(&right, &right)).0, -14);
    assert_eq!(lock_state(&s.wallet), LockState::Locked);
    s.wallet.unlock(&secret("new"), HOUR, false).unwrap();
}

#[test]
fn each_lock_state_allows_its_key_uses() {
    const USES: [KeyUse; 5] = [
        KeyUse::General,
        KeyUse::CoinJoin,
        KeyUse::KeyPoolTopUp,
        KeyUse::Export,
        KeyUse::MessageSign,
    ];
    let s = setup(legacy());
    s.wallet.edit(|data| data.descriptors.push(descriptor(None)));
    // The state, then 0 or the error's code for each use, and for a listing with secret keys.
    let row = || {
        with_ops(&*s.wallet, |ops| {
            let code = |result: Result<(), WalletError>| result.map_or_else(|e| e.code(), |()| 0);
            let mut calls = 0;
            let listed = code(ops.descriptors(true, &mut |_, _| calls += 1));
            assert_eq!(calls, i32::from(listed == 0), "it fails before a call");
            Ok((ops.lock_state(), USES.map(|use_| code(ops.require(use_))), listed))
        })
        .unwrap()
    };
    let right = secret("right");
    assert_eq!(row(), (LockState::Unencrypted, [0; 5], 0));
    s.wallet.encrypt(&right).unwrap();
    assert_eq!(row(), (LockState::Locked, [-13, -13, -12, -13, -13], -13));
    s.wallet.unlock(&right, HOUR, true).unwrap();
    assert_eq!(row(), (LockState::UnlockedMixingOnly, [-13, 0, 0, -13, -13], -13));
    s.wallet.unlock(&right, HOUR, false).unwrap();
    assert_eq!(row(), (LockState::Unlocked, [0; 5], 0));
}

#[test]
fn the_relock_timer_locks_once_and_a_new_unlock_replaces_it() {
    let s = encrypted();
    let start = s.chain.now();
    let fire_at = |time| {
        s.chain.set_time(time);
        s.chain.fire_timers();
        s.log.take()
    };
    s.wallet.unlock(&secret("right"), 10, false).unwrap();
    s.wallet.unlock(&secret("right"), 20, false).unwrap();
    assert_eq!(s.log.take(), ["Unlocked"]);
    assert!(fire_at(start + 10).is_empty());
    assert_eq!(fire_at(start + 20), ["Locked"]);
    assert_eq!(with_ops(&*s.wallet, |ops| Ok(ops.unlocked_until())).unwrap(), 0);

    s.wallet.unlock(&secret("right"), 10, false).unwrap();
    s.wallet.lock().unwrap();
    assert_eq!(s.log.take(), ["Unlocked", "Locked"]);
    assert!(fire_at(start + 30).is_empty(), "the timer is stale");
}

#[test]
fn one_rescan_is_reserved_at_a_time() {
    let s = setup(legacy());
    let other = s.loader.create("other", legacy()).unwrap().wallet;
    let request = RescanRequest {
        start_height: 0,
        stop_height: None,
        update: false,
    };
    assert!(!s.wallet.abort_rescan() && s.wallet.scanning().is_none());
    let reservation = s.wallet.reserve_rescan(false).unwrap();
    assert!(s.wallet.reserve_rescan(false).is_none());
    assert_eq!(s.wallet.rescan(&*reservation, request).unwrap().status, ScanStatus::Success);
    assert_eq!(error(other.rescan(&*reservation, request)).0, -1);
    assert!(s.wallet.abort_rescan() && !s.wallet.abort_rescan());
    assert!(s.wallet.scanning().unwrap().aborting);
    drop(reservation);
    assert!(s.wallet.reserve_rescan(false).is_some());
}

#[test]
fn a_scan_with_a_passphrase_refuses_a_lock_and_delays_the_relock() {
    let s = encrypted();
    s.wallet.unlock(&secret("right"), 10, false).unwrap();
    let reservation = s.wallet.reserve_rescan(true).unwrap();
    let refusal = |before| {
        let text = format!(
            "Error: the wallet is currently being used to rescan the blockchain for related \
             transactions. Please call `abortrescan` before {before}."
        );
        (-4, text)
    };
    let right = secret("right");
    assert_eq!(error(s.wallet.lock()), refusal("locking the wallet"));
    assert_eq!(
        error(s.wallet.change_passphrase(&right, &right)),
        refusal("changing the passphrase")
    );
    s.chain.set_time(s.chain.now() + 10);
    s.chain.fire_timers();
    assert_eq!(lock_state(&s.wallet), LockState::Unlocked);
    drop(reservation);
    assert_eq!(lock_state(&s.wallet), LockState::Locked);

    s.wallet.unlock(&right, 10, false).unwrap();
    let reservation = s.wallet.reserve_rescan(true).unwrap();
    s.chain.set_time(s.chain.now() + 10);
    s.chain.fire_timers();
    s.wallet.unlock(&right, HOUR, false).unwrap();
    drop(reservation);
    assert_eq!(lock_state(&s.wallet), LockState::Unlocked, "the relock that came due is stale");
}

#[test]
fn a_locked_legacy_wallet_runs_out_of_keys() {
    let s = encrypted();
    s.wallet.unlock(&secret("right"), HOUR, false).unwrap();
    s.wallet.lock().unwrap();
    with_ops(&*s.wallet, |ops| {
        let kept = ops.reserve_destination(Pool::External)?;
        let returned = ops.reserve_destination(Pool::External)?;
        let last = ops.reserve_destination(Pool::External)?;
        assert!(kept.script != returned.script && returned.script != last.script);
        let text = "Error: Keypool ran out, please call keypoolrefill first";
        assert_eq!(error(ops.reserve_destination(Pool::External)), (-12, text.into()));
        assert_eq!(error(ops.top_up(None)), (-12, text.into()));

        let script = returned.script.clone();
        ops.keep_destination(kept)?;
        ops.return_destination(returned);
        assert_eq!(ops.new_destination("", None)?, script);
        assert_eq!(ops.is_mine(&script), IsMine::SPENDABLE);
        ops.keep_destination(last)
    })
    .unwrap();

    s.wallet.unlock(&secret("right"), HOUR, false).unwrap();
    with_ops(&*s.wallet, |ops| ops.new_destination("", None)).unwrap();
}

#[test]
fn labels_and_destination_data() {
    let s = setup(legacy());
    with_ops(&*s.wallet, |ops| {
        let own = ops.new_destination("own", None)?;
        ops.set_address_book(b"other", "a", Some(AddressPurpose::Send))?;
        ops.set_address_book(b"other", "b", None)?;
        ops.set_dest_data(b"other", "rr1", Some(b"request"))?;
        let entry = ops.address_book_entry(b"other").unwrap();
        assert_eq!(
            (entry.label.as_deref(), entry.purpose),
            (Some("b"), Some(AddressPurpose::Send))
        );
        assert_eq!(ops.dest_data(b"other", "rr1").as_deref(), Some(&b"request"[..]));
        assert!(!ops.del_address_book(&own)? && ops.del_address_book(b"other")?);
        assert!(ops.dest_data(b"other", "rr1").is_none());
        Ok(())
    })
    .unwrap();
    assert_eq!(s.log.take(), ["label New", "label New", "label Updated", "label Deleted"]);
}

#[test]
fn coins_and_new_transactions_are_what_the_test_sets() {
    let s = setup(legacy());
    let fake = |byte, value, spent, types: &[CoinType]| FakeCoin {
        coin: Coin {
            outpoint: coin(byte),
            value,
            script: vec![byte],
            depth: 1,
            spendable: true,
            solvable: true,
            safe: true,
            from_me: false,
            coinbase: false,
            time: 0,
            reused: false,
            coinjoin_rounds: 0,
            input_bytes: Some(148),
        },
        spent,
        types: types.to_vec(),
    };
    let collateral = CoinType::OnlyMasternodeCollateral;
    s.wallet.edit(|data| {
        data.coins = vec![
            fake(1, 10, false, &[]),
            fake(2, 20, true, &[]),
            fake(3, 30, false, &[collateral]),
        ];
    });
    s.wallet.push_created(Ok(Created {
        tx: tx(1, &[coin(1)]),
        fee: 5,
        change_pos: None,
        fee_reason: FeeReason::Fallback,
    }));
    with_ops(&*s.wallet, |ops| {
        ops.lock_coin(&coin(3), false)?;
        let found = |filter: CoinFilter| {
            ops.available_coins(&filter).iter().map(|coin| coin.value).collect::<Vec<_>>()
        };
        assert_eq!(found(CoinFilter::default()), [10]);
        let unlocked = CoinFilter {
            include_locked: true,
            ..CoinFilter::default()
        };
        assert_eq!(found(unlocked.clone()), [10, 30]);
        assert_eq!(
            found(CoinFilter {
                min_sum: 10,
                ..unlocked
            }),
            [10]
        );
        assert_eq!(
            found(CoinFilter {
                coin_type: collateral,
                ..CoinFilter::default()
            }),
            [30]
        );
        assert!(ops.is_spent(&coin(2)) && !ops.is_spent(&coin(1)));

        let control = CoinControl::default();
        assert_eq!(ops.create_transaction(&[], &control, Some(KeyUse::General))?.fee, 5);
        let failed = ops.create_transaction(&[], &control, Some(KeyUse::General));
        assert_eq!(error(failed), (-1, "not modelled by the fake: create_transaction".into()));
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_wallet_unlocked_for_mixing_signs_no_payment() {
    let s = encrypted();
    s.wallet.unlock(&secret("right"), 100, true).unwrap();
    with_ops(&*s.wallet, |ops| {
        let mut code = |sign| error(ops.create_transaction(&[], &CoinControl::default(), sign)).0;
        // -1: past the lock, and nothing is queued.
        assert_eq!(code(None), -1);
        assert_eq!(code(Some(KeyUse::CoinJoin)), -1);
        assert_eq!(code(Some(KeyUse::General)), -13);
        Ok(())
    })
    .unwrap();
}

#[test]
fn the_monitor_set_tells_an_import_from_a_top_up() {
    let s = setup(legacy());
    let before = s.wallet.monitor_set();
    with_ops(&*s.wallet, |ops| ops.top_up(Some(9))).unwrap();
    let topped_up = s.wallet.monitor_set();
    assert!(topped_up.generation > before.generation);
    assert_eq!(topped_up.import_generation, before.import_generation);
    assert_eq!(s.log.take(), ["18 scripts"]);
    with_ops(&*s.wallet, |ops| ops.new_keypool()).unwrap();
    assert_eq!(s.log.take(), ["keypool", "9 scripts"]);

    let key = key(7);
    let script = s.wallet.put_key(&key, None);
    assert_eq!(s.log.take(), ["1 scripts"]);
    let imported = s.wallet.monitor_set();
    assert!(imported.scripts.contains(&script));
    assert!(imported.import_generation > topped_up.import_generation);
    let mut signed = false;
    with_ops(&*s.wallet, |ops| {
        ops.with_signing_data(&[&script], KeyUse::General, &mut |data| {
            signed = data.key(&key.key_id()).is_some();
        })
    })
    .unwrap();
    assert!(signed);
}

#[test]
fn a_reorg_is_told_in_order() {
    let chain = FakeChain::new();
    let log = Arc::new(Log::default());
    let handler = chain.handle_notifications(log.clone());
    let (kept, replaced, rival) = (tx(1, &[coin(1)]), tx(2, &[coin(2)]), tx(3, &[coin(2)]));
    chain.add_to_mempool(kept.clone());
    let first = chain.mine(vec![kept.clone()]);
    chain.mine(vec![replaced]);
    assert_eq!(log.take(), ["+1", "connect 1", "tip", "connect 2", "tip"]);

    let pending = tx(4, &[coin(3)]);
    chain.add_to_mempool(pending);
    chain.reorg(2, vec![vec![rival], vec![tx(5, &[coin(3)])], vec![]]);
    assert_eq!(
        log.take(),
        [
            "+4",
            "disconnect 2",
            "disconnect 1",
            "-4 Conflict",
            "+1",
            "connect 1",
            "connect 2",
            "connect 3",
            "tip"
        ]
    );
    assert_eq!(chain.tip().unwrap().height, 3);
    assert!(chain.is_in_mempool(&kept.txid()));
    let stale = chain.find_block(&first.hash).unwrap();
    assert!(!stale.in_active_chain && stale.next.is_none());
    assert_eq!(chain.find_locator_fork(&chain.active_chain_locator(&first.hash)), Some(0));

    chain.lock_tip();
    chain.lock_transaction(kept.clone());
    chain.remove_from_mempool(&kept.txid(), MempoolRemovalReason::Expiry);
    assert_eq!(log.take(), ["chainlock 3", "islock 1", "-1 Expiry"]);
    handler.disconnect();
    chain.mine(vec![]);
    assert!(log.take().is_empty());
}

#[test]
fn a_return_to_a_block_is_told_in_order() {
    let chain = FakeChain::new();
    let log = Arc::new(Log::default());
    let _handler = chain.handle_notifications(log.clone());
    let (one, two, three) = (tx(1, &[coin(1)]), tx(2, &[coin(2)]), tx(3, &[coin(3)]));
    chain.mine(vec![one.clone()]);
    let first = chain.mine(vec![two.clone()]);
    log.take();
    chain.reorg(2, vec![vec![], vec![], vec![three.clone()]]);
    let left = ["disconnect 2", "disconnect 1", "+1", "+2"];
    let blocks = ["connect 1", "connect 2", "connect 3", "tip"];
    assert_eq!(log.take(), [&left[..], &blocks].concat());

    chain.return_to(&first.hash);
    let left = ["disconnect 3", "disconnect 2", "disconnect 1", "+3"];
    let blocks = ["connect 1", "connect 2", "tip"];
    assert_eq!(log.take(), [&left[..], &blocks].concat());
    assert_eq!(chain.tip().unwrap(), first);
    assert!(chain.is_in_mempool(&three.txid()));
    assert!(!chain.is_in_mempool(&one.txid()) && !chain.is_in_mempool(&two.txid()));
}

// Core: validation.cpp MaybeUpdateMempoolForReorg, txmempool.cpp removeRecursive
#[test]
fn a_reorg_leaves_no_orphans_in_the_mempool() {
    let chain = FakeChain::new();
    let log = Arc::new(Log::default());
    let _handler = chain.handle_notifications(log.clone());
    let out = |tx: &TxRef| OutPoint::new(tx.txid(), 0);
    let coinbase = tx(1, &[OutPoint::new(TxHash::default(), u32::MAX)]);
    let reward = tx(2, &[out(&coinbase)]);
    let parent = tx(3, &[coin(1)]);
    let child = tx(4, &[out(&parent)]);
    let grandchild = tx(5, &[out(&child)]);
    let last = tx(6, &[out(&grandchild)]);
    let (kept, other) = (tx(7, &[coin(2)]), tx(8, &[coin(3)]));
    chain.mine(vec![coinbase, parent, kept.clone()]);
    chain.mine(vec![child, other.clone()]);
    for tx in [&grandchild, &last, &reward] {
        chain.add_to_mempool(tx.clone());
    }
    log.take();

    chain.reorg(2, vec![vec![tx(9, &[coin(1)])], vec![], vec![]]);
    let mut family = [(grandchild.txid(), "-5 Reorg"), (last.txid(), "-6 Reorg")];
    family.sort_unstable();
    let [first, second] = family.map(|(_, text)| text);
    let mempool = ["-2 Reorg", "+7", first, second, "+8"];
    let blocks = ["connect 1", "connect 2", "connect 3", "tip"];
    let expected = [&["disconnect 2", "disconnect 1"][..], &mempool, &blocks].concat();
    assert_eq!(log.take(), expected);

    // A conflict takes its descendants along.
    let next = tx(10, &[out(&kept)]);
    chain.add_to_mempool(next.clone());
    log.take();
    chain.mine(vec![tx(11, &[coin(2)])]);
    let mut family = [(kept.txid(), "-7 Conflict"), (next.txid(), "-10 Conflict")];
    family.sort_unstable();
    let [first, second] = family.map(|(_, text)| text);
    assert_eq!(log.take(), [first, second, "connect 4", "tip"]);
    assert!(chain.is_in_mempool(&other.txid()));
}

/// Makes every call a listener may make, and every call that waits.
struct Caller(Arc<FakeLoader>, Mutex<Vec<(i32, String)>>);

impl Caller {
    fn call(&self, wallet: &Arc<dyn Wallet>) {
        with_ops(&**wallet, |ops| ops.lock_coin(&coin(1), false)).unwrap();
        drop(wallet.subscribe(Arc::new(Log::default())));
        let reservation = wallet.reserve_rescan(false).unwrap();
        let request = RescanRequest {
            start_height: 0,
            stop_height: None,
            update: false,
        };
        self.1.lock().unwrap().extend([
            error(wallet.sync_with_chain()),
            error(wallet.rescan(&*reservation, request)),
            error(wallet.rescan_from_time(&*reservation, 0, false)),
            error(wallet.encrypt(&secret("a"))),
            error(wallet.backup("b".as_ref())),
            error(self.0.drain()),
            error(self.0.load("c", None)),
            error(self.0.create("c", legacy())),
            error(self.0.unload(wallet.clone(), None)),
        ]);
    }
}

impl WalletListener for Caller {
    fn chain_lock_received(&self, wallet: &str, _height: i32) {
        self.call(&self.0.get(wallet).unwrap());
    }
}

impl LoaderListener for Caller {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        self.call(wallet);
    }
}

#[test]
fn a_call_that_waits_fails_at_once_in_a_listener() {
    let s = setup(legacy());
    let caller = Arc::new(Caller(s.loader.clone(), Mutex::default()));
    let _wallet = s.wallet.subscribe(caller.clone());
    let _loader = s.loader.subscribe(caller.clone());
    s.chain.lock_tip();
    s.loader.create("other", legacy()).unwrap();
    let errors = caller.1.lock().unwrap();
    assert_eq!(errors.len(), 18);
    let no_wait = (-1, "called from a thread that may not wait".to_owned());
    assert!(errors.iter().all(|error| *error == no_wait), "{errors:?}");
    s.wallet.sync_with_chain().unwrap();
}

#[test]
fn a_call_that_waits_panics_inside_with() {
    let s = setup(legacy());
    s.loader.create("other", legacy()).unwrap();
    let calls: [(&str, &dyn Fn()); 5] = [
        ("sync_with_chain", &|| drop(s.wallet.sync_with_chain())),
        ("drain", &|| drop(s.loader.drain())),
        ("load", &|| drop(s.loader.load("none", None))),
        ("create", &|| drop(s.loader.create("new", legacy()))),
        ("unload", &|| drop(s.loader.unload(s.loader.get("other").unwrap(), None))),
    ];
    for (name, call) in calls {
        let inside = || {
            with_ops(&*s.wallet, |_| {
                call();
                Ok(())
            })
        };
        assert!(panic::catch_unwind(AssertUnwindSafe(inside)).is_err(), "{name}");
    }
    s.wallet.sync_with_chain().unwrap();
    s.loader.unload(s.loader.get("other").unwrap(), None).unwrap();
}

/// Subscribes to each wallet as it is loaded, and writes down whether it is listed yet.
struct Follower(Arc<FakeLoader>, Mutex<Vec<String>>, Mutex<Vec<Subscription>>, Weak<Follower>);

impl Follower {
    fn add(&self, what: &str, wallet: &str) {
        let listed = self.0.get(wallet).is_some();
        self.1.lock().unwrap().push(format!("{what}, listed: {listed}"));
    }
}

impl LoaderListener for Follower {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        self.add("loaded", wallet.name());
        self.2.lock().unwrap().push(wallet.subscribe(self.3.upgrade().unwrap()));
    }
    fn unloading(&self, name: &str) {
        self.add("unloading", name);
    }
}

impl WalletListener for Follower {
    fn lock_state_changed(&self, wallet: &str, state: LockState) {
        self.add(&format!("{state:?}"), wallet);
    }
}

#[test]
fn a_load_is_told_before_its_notices_and_both_before_it_is_listed() {
    let loader = FakeLoader::new(FakeChain::new());
    let follower = Arc::new_cyclic(|me| {
        Follower(loader.clone(), Mutex::default(), Mutex::default(), me.clone())
    });
    let _subscription = loader.subscribe(follower.clone());
    let opts = CreateOptions {
        passphrase: Some(secret("right")),
        ..legacy()
    };
    let wallet = loader.create("w", opts).unwrap().wallet;
    wallet.unlock(&secret("right"), HOUR, false).unwrap();
    loader.unload(wallet, None).unwrap();
    assert_eq!(
        *follower.1.lock().unwrap(),
        [
            "loaded, listed: false",
            "Locked, listed: false",
            "Unlocked, listed: true",
            "unloading, listed: false"
        ]
    );
}

#[test]
fn descriptors_come_with_the_mnemonic_only_when_secrets_are_asked_for() {
    let s = setup(CreateOptions::default());
    s.wallet.edit(|data| {
        data.mnemonic = Some(("words".into(), "phrase".into()));
        data.descriptors.push(descriptor(None));
    });
    let listed = |with_secrets| {
        let mut listed = Vec::new();
        with_ops(&*s.wallet, |ops| {
            ops.descriptors(with_secrets, &mut |info, mnemonic| {
                let mnemonic = mnemonic.map(|(words, _)| words.as_bytes().to_vec());
                listed.push((info.coinjoin, mnemonic));
            })
        })
        .unwrap();
        listed
    };
    assert_eq!(listed(false), [(true, None)]);
    assert_eq!(listed(true), [(true, Some(b"words".to_vec()))]);
}

/// Mines a block when it hears of the first one, and tries to wait for the delivery it is in.
struct Miner(Arc<FakeChain>, Arc<Log>, Mutex<bool>);

impl WalletListener for Miner {
    fn chain_lock_received(&self, _wallet: &str, height: i32) {
        self.1.add(format!("wallet hears {height}"));
        if !std::mem::replace(&mut self.2.lock().unwrap(), true) {
            self.0.mine(vec![]);
            assert_eq!(self.0.sync_notifications(), Err(ChainError::NoWait));
            self.1.add("mined");
        }
    }
}

#[test]
fn drain_returns_once_every_event_is_applied() {
    let s = setup(legacy());
    let miner = Arc::new(Miner(s.chain.clone(), s.log.clone(), Mutex::new(false)));
    let _subscription = s.wallet.subscribe(miner);
    let _handler = s.chain.handle_notifications(s.log.clone());
    s.chain.lock_tip();
    s.loader.drain().unwrap();
    assert_eq!(s.log.take(), ["wallet hears 0", "mined", "chainlock 0", "connect 1", "tip"]);
    let last = with_ops(&*s.wallet, |ops| Ok(ops.last_block())).unwrap();
    assert_eq!(last, s.chain.tip());
}

/// Says that it hears of a ChainLock, and returns when it is let go.
struct Gate(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>);

impl WalletListener for Gate {
    fn chain_lock_received(&self, _wallet: &str, _height: i32) {
        self.0.send(()).unwrap();
        self.1.lock().unwrap().recv().unwrap();
    }
}

#[test]
fn drain_and_sync_wait_for_another_threads_delivery() {
    let s = setup(legacy());
    let ((hears, heard), (let_go, gate)) = (mpsc::channel(), mpsc::channel());
    let _subscription = s.wallet.subscribe(Arc::new(Gate(hears, Mutex::new(gate))));
    let (returns, returned) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(|| s.chain.lock_tip());
        heard.recv().unwrap();
        for call in ["drain", "sync_with_chain"] {
            let (s, returns) = (&s, returns.clone());
            scope.spawn(move || {
                match call {
                    "drain" => s.loader.drain().unwrap(),
                    _ => s.wallet.sync_with_chain().unwrap(),
                }
                returns.send(call).unwrap();
            });
        }
        let early = returned.recv_timeout(Duration::from_millis(50));
        let_go.send(()).unwrap();
        assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
    });
    drop(returns);
    assert_eq!(returned.iter().count(), 2);
}

#[test]
fn an_instant_lock_is_told_to_the_wallet_that_has_the_transaction() {
    let s = setup(legacy());
    let (own, other) = (tx(1, &[]), tx(2, &[]));
    with_ops(&*s.wallet, |ops| ops.commit_transaction(own.clone(), BTreeMap::new(), vec![]))
        .unwrap();
    s.log.take();
    s.chain.lock_transaction(other);
    assert!(s.log.take().is_empty());
    s.chain.lock_transaction(own);
    assert_eq!(s.log.take(), ["instant lock"]);
}

#[test]
fn a_light_clients_sink_moves_one_wallet() {
    let s = setup(legacy());
    s.loader.create("other", legacy()).unwrap();
    let (old, tip) = (s.chain.mine(vec![]), s.chain.mine(vec![]));
    let last_block = |name: &str| {
        with_ops(&*s.loader.get(name).unwrap(), |ops| Ok(ops.last_block().unwrap())).unwrap()
    };
    let sink = s.loader.notifications_for("w").unwrap();
    assert!(s.loader.notifications_for("none").is_none());
    sink.advanced(&old);
    assert_eq!(last_block("w"), tip, "never back");
    sink.rewound(&old);
    assert_eq!((last_block("w"), last_block("other")), (old, tip));
    s.loader.unload(s.loader.get("other").unwrap(), None).unwrap();

    drop(s.wallet);
    s.chain.set_scans_for_wallets(true);
    s.loader.unload(s.loader.get("w").unwrap(), None).unwrap();
    sink.advanced(&tip);
    s.loader.load("w", None).unwrap();
    assert_eq!(last_block("w"), old, "the chain brings it to the tip");
}

#[test]
fn a_dump_lists_the_keys_by_birth_and_then_the_redeem_scripts() {
    let s = encrypted();
    let put = |byte, birth, step| {
        s.chain.set_time(birth);
        s.wallet.put_key(&key(byte), Some(origin(step)));
    };
    put(1, 20, 7);
    put(2, 10, 8);
    let watched = PubKeyInfo {
        pubkey: vec![2; 33],
        origin: None,
    };
    let script = |redeem_scripts, pubkeys| FakeScript {
        mine: IsMine::WATCH_ONLY,
        solving: Some(SolvingData {
            redeem_scripts,
            pubkeys,
        }),
        parent_descriptor: None,
        timestamp: Some(30),
    };
    s.wallet.edit(|data| {
        data.scripts.insert(p2pkh(&watched.pubkey), script(vec![], vec![watched.clone()]));
        data.scripts.insert(b"p2sh".to_vec(), script(vec![b"redeem".to_vec()], vec![watched]));
    });

    let dump = || {
        let (mut lines, mut pooled) = (Vec::new(), 0);
        with_ops(&*s.wallet, |ops| {
            ops.dump(&mut |entry| match entry {
                DumpEntry::Key {
                    in_pool: true,
                    ..
                } => pooled += 1,
                DumpEntry::Key {
                    id,
                    key,
                    birth,
                    path,
                    ..
                } => {
                    lines.push(format!("{birth} {:?} {path:?}", key.map(|key| key.key_id() == id)))
                }
                DumpEntry::Script {
                    script,
                    created,
                } => lines.push(format!("{} {created:?}", str::from_utf8(script).unwrap())),
            })
        })
        .map(|()| (lines, pooled))
    };
    assert_eq!(error(dump()).0, -13);
    s.wallet.unlock(&secret("right"), HOUR, false).unwrap();
    let lines =
        ["10 Some(true) Some([8])", "20 Some(true) Some([7])", "30 None None", "redeem Some(30)"];
    assert_eq!(dump().unwrap(), (lines.map(str::to_owned).to_vec(), 9));
}

#[test]
fn the_hd_secrets_need_an_hd_wallet_and_an_unlock() {
    let s = encrypted();
    let secrets = || {
        let mut found = None;
        with_ops(&*s.wallet, |ops| {
            let hd = ops.with_hd_secrets(&mut |hd| {
                found = Some([&hd.seed, &hd.mnemonic].map(|secret| secret.as_bytes().to_vec()));
            })?;
            Ok((ops.hd_enabled(), hd))
        })
        .map(|out| (out, found))
    };
    assert_eq!(secrets().unwrap(), ((false, false), None));
    s.wallet.edit(|data| {
        data.hd_seed = b"seed".to_vec();
        data.hd = Some(HdInfo {
            chain_id: [0; 32],
            accounts: Vec::new(),
        });
    });
    assert_eq!(error(secrets()).0, -13);
    s.wallet.unlock(&secret("right"), HOUR, false).unwrap();
    assert_eq!(secrets().unwrap(), ((true, true), Some([b"seed".to_vec(), Vec::new()])));

    let s = setup(CreateOptions::default());
    let enabled = |ranges: &[Option<(i32, i32)>]| {
        s.wallet.edit(|data| {
            data.descriptors = ranges.iter().map(|range| descriptor(*range)).collect();
        });
        with_ops(&*s.wallet, |ops| Ok(ops.hd_enabled())).unwrap()
    };
    assert!(!enabled(&[]) && !enabled(&[Some((0, 1)), None]) && enabled(&[Some((0, 1))]));
}

fn public(key: &WalletKey, origin: Option<KeyOrigin>) -> PubKeyInfo {
    PubKeyInfo {
        pubkey: key.pubkey().to_vec(),
        origin,
    }
}

// Core: wallet/scriptpubkeyman.cpp:1743
#[test]
fn imported_keys_are_added_upgraded_or_only_dated() {
    let s = encrypted();
    let (raw, script) = (p2pk(key(1).pubkey()), p2pkh(key(1).pubkey()));
    let import = |byte, time| {
        with_ops(&*s.wallet, |ops| {
            ops.import_keys(&mut std::iter::once((key(byte), Birth::Time(time))))
        })
    };
    assert_eq!(error(import(1, 5)).0, -13);
    s.wallet.unlock(&secret("right"), HOUR, false).unwrap();
    with_ops(&*s.wallet, |ops| ops.import_script_pubkeys(None, &[&raw], false, 4)).unwrap();
    s.log.take();

    assert_eq!(import(1, 5).unwrap(), [ImportOutcome::Upgraded(vec![script.clone()])]);
    assert_eq!(import(2, 6).unwrap(), [ImportOutcome::Added(vec![p2pkh(key(2).pubkey())])]);
    assert_eq!(s.log.take(), ["1 scripts", "1 scripts"]);
    assert_eq!(import(1, 3).unwrap(), [ImportOutcome::AlreadyPresent]);
    assert!(s.log.take().is_empty());
    with_ops(&*s.wallet, |ops| {
        assert_eq!([&raw, &script].map(|script| ops.is_mine(script)), [IsMine::SPENDABLE; 2]);
        assert_eq!(ops.address_info(&script).timestamp, Some(3));
        assert_eq!((ops.birth_time(), ops.have_watch_only()), (Some(4), false));
        assert!(ops.with_key(&key(2).key_id(), KeyUse::General, &mut |_| ())?);
        Ok(())
    })
    .unwrap();
}

// Core: wallet/rpc/backup.cpp:753, :818
#[test]
fn keys_from_a_height_have_no_time() {
    let s = setup(CreateOptions {
        blank: true,
        ..legacy()
    });
    let blocks = [400_000, 300_000].map(|time| {
        s.chain.set_time(time);
        s.chain.mine(Vec::new()).height
    });
    let watched = PubKeyInfo {
        pubkey: key(2).pubkey().to_vec(),
        origin: None,
    };
    with_ops(&*s.wallet, |ops| {
        assert_eq!(ops.import_keys_at(&mut std::iter::empty(), blocks[0])?, []);
        assert_eq!(ops.birth_time(), Some(400_000));
        ops.import_pubkeys(&[watched], false, false, 500_000)?;
        ops.import_keys(&mut std::iter::once((key(3), Birth::Time(600_000))))?;
        assert_eq!(ops.import_keys_at(&mut [1, 2, 3].map(key).into_iter(), blocks[1])?.len(), 3);
        assert_eq!(ops.birth_time(), Some(300_000));
        // A key that the wallet has, or only watches, keeps its time.
        let time = |byte| ops.address_info(&p2pkh(key(byte).pubkey())).timestamp;
        assert_eq!([1, 2, 3].map(time), [Some(0), Some(500_000), Some(600_000)]);
        Ok(())
    })
    .unwrap();
}

// Core: wallet/scriptpubkeyman.cpp:1719
#[test]
fn an_imported_redeem_script_is_solved_for_and_never_imported_twice() {
    let s = setup(CreateOptions {
        blank: true,
        ..legacy()
    });
    let redeem_script: &[u8] = b"redeem";
    let script = [&[0xa9, 20][..], &hash160(redeem_script), &[0x87]].concat();
    with_ops(&*s.wallet, |ops| {
        ops.import_scripts(&[redeem_script], 5)?;
        ops.import_scripts(&[redeem_script], 4)?;
        ops.import_scripts(&[b"undated"], 0)?;
        assert_eq!(ops.solving_data(&script).unwrap().redeem_scripts, [redeem_script]);
        assert_eq!((ops.is_mine(&script), ops.birth_time()), (IsMine::empty(), Some(4)));
        assert_eq!(ops.flags() & flags::BLANK_WALLET, 0);
        let mut dumped = Vec::new();
        ops.dump(&mut |entry| {
            if let DumpEntry::Script {
                script,
                created,
            } = entry
            {
                dumped.push((script.to_vec(), created));
            }
        })?;
        dumped.sort();
        assert_eq!(dumped, [(b"redeem".to_vec(), Some(5)), (b"undated".to_vec(), None)]);
        Ok(())
    })
    .unwrap();
    assert!(s.log.take().is_empty(), "nothing to watch");
}

// Core: wallet/scriptpubkeyman.cpp:1766
#[test]
fn an_imported_public_key_is_watched_and_can_join_the_pool() {
    let s = setup(CreateOptions {
        disable_private_keys: true,
        ..legacy()
    });
    let (first, second) = (public(&key(1), None), public(&key(2), Some(origin(2))));
    let (raw, script) = (p2pk(&second.pubkey), p2pkh(&second.pubkey));
    with_ops(&*s.wallet, |ops| {
        ops.import_pubkeys(std::slice::from_ref(&first), false, false, 5)?;
        assert_eq!(error(ops.reserve_destination(Pool::Internal)).0, -12);
        let again = public(&key(1), Some(origin(1)));
        ops.import_pubkeys(&[again.clone(), second.clone()], true, true, 6)?;

        assert_eq!(ops.pubkey(&key(1).key_id()), Some(again), "its origin is new");
        assert_eq!(ops.address_info(&p2pkh(&first.pubkey)).timestamp, Some(5), "and not its time");
        assert_eq!(
            (ops.is_mine(&raw), ops.is_mine(&script)),
            (IsMine::WATCH_ONLY, IsMine::empty())
        );
        assert_eq!(ops.solving_data(&script).unwrap().pubkeys[0], second);
        assert_eq!(ops.key_pool_size(), 1);
        let reserved = ops.reserve_destination(Pool::Internal)?;
        assert_eq!((&reserved.script, &reserved.pubkey), (&script, &second.pubkey));
        ops.keep_destination(reserved)
    })
    .unwrap();
}

// Core: wallet/scriptpubkeyman.cpp:1797
#[test]
fn an_imported_script_is_watched_dated_and_labelled() {
    let s = setup(legacy());
    let raw = p2pk(key(1).pubkey());
    let import = |have_solving_data, timestamp| {
        with_ops(&*s.wallet, |ops| {
            let scripts: [&[u8]; 2] = [&raw, b"no address"];
            ops.import_script_pubkeys(Some("label"), &scripts, have_solving_data, timestamp)?;
            Ok((ops.is_mine(&raw), ops.address_info(&raw).timestamp))
        })
        .unwrap()
    };
    assert_eq!(import(false, 5), (IsMine::WATCH_ONLY, Some(5)));
    assert_eq!(import(true, 6), (IsMine::WATCH_ONLY, Some(5)), "already the wallet's");
    assert_eq!(import(false, 7), (IsMine::WATCH_ONLY, Some(7)));
    assert_eq!(s.log.take(), ["label New", "2 scripts", "label Updated", "label Updated"]);
    with_ops(&*s.wallet, |ops| {
        let mut book = Vec::new();
        ops.address_book(&mut |entry| book.push((entry.script.clone(), entry.purpose)));
        assert_eq!(book, [(p2pkh(key(1).pubkey()), Some(AddressPurpose::Receive))]);
        Ok(())
    })
    .unwrap();
}

// Core: wallet/scriptpubkeyman.cpp:1254
#[test]
fn an_origin_is_replaced_and_an_unknown_key_ignored() {
    let s = setup(legacy());
    let script = s.wallet.put_key(&key(1), Some(origin(1)));
    let (known, unknown) = (key(1).key_id(), key(2).key_id());
    with_ops(&*s.wallet, |ops| {
        ops.set_key_origins(&[(unknown, origin(3)), (known, origin(2))])?;
        assert_eq!(ops.pubkey(&known).unwrap().origin, Some(origin(2)));
        assert_eq!(ops.address_info(&script).origin, Some(origin(2)));
        assert!(ops.pubkey(&unknown).is_none());
        Ok(())
    })
    .unwrap();
}

// Core: wallet/wallet.cpp:1936-1973
#[test]
fn a_descriptor_wallet_takes_no_legacy_import() {
    let s = setup(CreateOptions::default());
    with_ops(&*s.wallet, |ops| {
        let refused = [
            ops.import_keys(&mut std::iter::empty()).map(drop),
            ops.import_keys_at(&mut std::iter::empty(), 0).map(drop),
            ops.import_scripts(&[], 1),
            ops.import_pubkeys(&[], false, false, 1),
            ops.set_key_origins(&[]),
            ops.import_script_pubkeys(None, &[], false, 1),
        ];
        assert_eq!(refused.map(|result| error(result).0), [-4; 6]);
        Ok(())
    })
    .unwrap();
}

// Core: wallet/rpc/backup.cpp:323, wallet/wallet.cpp:1078 AddToWallet
#[test]
fn pruned_funds_are_added_once_as_confirmed() {
    let s = setup(legacy());
    let (now, funds) = (s.chain.now(), tx(1, &[]));
    let block = s.chain.mine(vec![funds.clone()]);
    s.chain.set_time(now + HOUR);
    let import = |pos| {
        with_ops(&*s.wallet, |ops| {
            ops.import_pruned_funds(funds.clone(), block, pos)?;
            assert_eq!(ops.tx_count(), 1);
            Ok(ops.tx(&funds.txid()).unwrap())
        })
        .unwrap()
    };
    let added = import(0);
    let confirmed = |pos| TxState::Confirmed {
        block: block.hash,
        height: 1,
        pos,
    };
    assert_eq!((added.state, added.from_me), (confirmed(0), false));
    let times = [added.time_received, added.time_smart].map(i64::from);
    assert_eq!(times, [now + HOUR, now], "it is dated by its block");
    s.chain.set_time(now + 2 * HOUR);
    let again = import(1);
    assert_eq!((again.state, again.time_received), (confirmed(0), added.time_received));
    let state = format!("{:?}", confirmed(0));
    assert_eq!(s.log.take(), [format!("tx New {state}"), format!("tx Updated {state}")]);
}

// Core: wallet/scriptpubkeyman.cpp:409 GenerateNewHDChain
#[test]
fn an_upgrade_to_hd_brings_a_chain_and_a_new_key_pool() {
    let s = encrypted();
    let upgrade = || {
        with_ops(&*s.wallet, |ops| {
            ops.upgrade_to_hd(Some(&secret("words")), Some(&secret("phrase")))?;
            let mut phrase = Vec::new();
            ops.with_hd_secrets(&mut |hd| {
                assert!(!hd.seed.as_bytes().is_empty());
                phrase = [hd.mnemonic.as_bytes(), hd.passphrase.as_bytes()].concat();
            })?;
            Ok((ops.hd_enabled(), ops.hd_info().unwrap().accounts.len(), phrase))
        })
    };
    assert_eq!(error(upgrade()).0, -13);
    s.wallet.unlock(&secret("right"), HOUR, false).unwrap();
    s.log.take();
    assert_eq!(upgrade().unwrap(), (true, 1, b"wordsphrase".to_vec()));
    assert_eq!(s.log.take(), ["keypool", "9 scripts"]);

    let s = setup(CreateOptions::default());
    let failed = with_ops(&*s.wallet, |ops| ops.upgrade_to_hd(None, None));
    let text = "not modelled by the fake: upgrade_to_hd of a descriptor wallet";
    assert_eq!(error(failed), (-1, text.into()));
}

/// `-walletnotify`'s notice.
#[derive(Default)]
struct Added(Mutex<Vec<(&'static str, TxHash, Option<i32>)>>);

impl WalletListener for Added {
    fn transaction_changed(&self, _wallet: &str, notice: &TxNotice) {
        self.0.lock().unwrap().push(("changed", notice.txid, None));
    }
    fn transaction_added(&self, _wallet: &str, txid: &TxHash, block: Option<&BlockKey>) {
        let height = block.map(|block| block.height);
        self.0.lock().unwrap().push(("added", *txid, height));
    }
}

#[test]
fn a_transaction_that_is_added_is_told_after_its_change() {
    let s = setup(legacy());
    let added = Arc::new(Added::default());
    let _subscription = s.wallet.subscribe(added.clone());
    let told = || std::mem::take(&mut *added.0.lock().unwrap());

    let commit =
        |ops: &mut dyn WalletOps| ops.commit_transaction(tx(1, &[]), BTreeMap::new(), Vec::new());
    let sent = with_ops(&*s.wallet, commit).unwrap();
    let once = [("changed", sent, None), ("added", sent, None)];
    assert_eq!(told(), [once, once].concat(), "the commit, then the mempool");

    let block = s.chain.mine(vec![tx(2, &[])]);
    let import = |ops: &mut dyn WalletOps| ops.import_pruned_funds(tx(2, &[]), block, 0);
    let mined = tx(2, &[]).txid();
    for _ in 0..2 {
        with_ops(&*s.wallet, import).unwrap();
        let height = Some(block.height);
        assert_eq!(told(), [("changed", mined, None), ("added", mined, height)], "new or not");
    }
    with_ops(&*s.wallet, |ops| ops.remove_txs(&[mined])).unwrap();
    assert_eq!(told(), [("changed", mined, None)]);
}
