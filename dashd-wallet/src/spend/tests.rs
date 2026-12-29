use std::collections::BTreeSet;
use std::sync::Arc;

use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
use dash_consensus::subsidy::COIN;
use dash_consensus::{CoreSerialize as _, MAX_MONEY, Tx, TxRef};
use dash_types::Numeric as _;
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::{FakeChain, FakeCoin, FakeLoader, FakeTx, FakeWallet};
use dashd_wallet_api::{
    Amount, Coin, CoinControl, CoinType, CreateOptions, Created, FeeReason, KeyUse, PubKeyInfo,
    Recipient, Script, SecretBytes, SolvingData, TxState, Wallet as _, WalletChain, WalletError,
    WalletKey, WalletLoader as _, WalletOps, WalletTx, with_ops,
};

use super::size::max_signed_input_size;
use super::*;

/// Core's `CENT`, and the fee rate its tests use.
const CENT: Amount = 1_000_000;
const RATE: Amount = 1000;
/// A signed input that spends the P2PKH output of a compressed key.
const P2PKH_INPUT: u32 = 147;

/// A wallet in memory, its chain, and the options the tests change.
struct Rig {
    chain: Arc<FakeChain>,
    wallet: Arc<FakeWallet>,
    control: CoinControl,
    settings: Settings,
    /// Whether the keys that receive are. Core's test wallet is so old that its own are not.
    compressed: bool,
    seed: u8,
}

/// A script nobody in the test has the key for.
fn script(n: u32) -> Script {
    [&[0x76, 0xa9, 0x14][..], &n.to_le_bytes(), &[0xee; 16], &[0x88, 0xac]].concat()
}

fn pay(amount: Amount, subtract_fee: bool) -> Recipient {
    Recipient {
        script: script(0),
        amount,
        subtract_fee,
        platform: false,
    }
}

fn payment(amounts: &[(Amount, bool)]) -> Vec<Recipient> {
    let recipient = |(n, (amount, subtract_fee)): (usize, &(Amount, bool))| Recipient {
        script: script(n as u32),
        ..pay(*amount, *subtract_fee)
    };
    amounts.iter().enumerate().map(recipient).collect()
}

fn coinbase(seed: u8, outputs: Vec<TxOut>) -> TxRef {
    let from = OutPoint::new(TxHash::from_lendian([seed; 32]), 0);
    let input = TxIn::new(from, Vec::new().into(), u32::MAX);
    Arc::new(Tx::new(Transaction::new(2, TxType::Spend, vec![input], outputs, 0, Vec::new())))
}

const SIGN: Option<KeyUse> = Some(KeyUse::General);

impl Rig {
    fn new() -> Rig {
        Rig::with_options(CreateOptions::default())
    }

    /// A wallet as Core's `CreateTransactionTest` has it.
    fn uncompressed() -> Rig {
        Rig {
            compressed: false,
            ..Rig::new()
        }
    }

    fn with_options(options: CreateOptions) -> Rig {
        let chain = FakeChain::new();
        let loader = FakeLoader::new(Arc::clone(&chain));
        loader.create("w", options).unwrap();
        Rig {
            chain,
            wallet: loader.fake("w").unwrap(),
            control: CoinControl {
                fee_rate: Some(RATE),
                ..CoinControl::default()
            },
            settings: Settings::default(),
            compressed: true,
            seed: 0,
        }
    }

    /// Mines a transaction that pays `amounts`, each to a new key of the wallet's.
    fn receive(&mut self, amounts: &[Amount]) -> Vec<OutPoint> {
        self.seed += 1;
        let scripts: Vec<Script> = (0..amounts.len())
            .map(|n| {
                let mut secret = Secure::<32>::zeroed();
                secret[0] = self.seed;
                secret[24..].copy_from_slice(&(n as u64 + 1).to_be_bytes());
                self.wallet.put_key(&WalletKey::new(secret, self.compressed).unwrap(), None)
            })
            .collect();
        let outputs = amounts
            .iter()
            .zip(&scripts)
            .map(|(amount, script)| TxOut::from_duffs(*amount, script.clone().into()))
            .collect();
        let tx = coinbase(self.seed, outputs);
        let block = self.chain.mine(vec![tx.clone()]);
        self.wallet.put_tx(FakeTx::from(WalletTx {
            tx: tx.clone(),
            state: TxState::Confirmed {
                block: block.hash,
                height: block.height,
                pos: 0,
            },
            order_pos: self.seed.into(),
            time_received: 0,
            time_smart: 0,
            from_me: false,
            values: Default::default(),
            order_form: Vec::new(),
        }));
        let input_bytes = if self.compressed {
            P2PKH_INPUT
        } else {
            P2PKH_INPUT + 32
        };
        let outpoints: Vec<_> =
            (0..amounts.len()).map(|n| OutPoint::new(tx.txid(), n as u32)).collect();
        self.wallet.edit(|data| {
            for ((outpoint, amount), script) in outpoints.iter().zip(amounts).zip(scripts) {
                data.coins.push(FakeCoin {
                    coin: Coin {
                        outpoint: *outpoint,
                        value: *amount,
                        script,
                        depth: 6,
                        spendable: true,
                        solvable: true,
                        safe: true,
                        from_me: false,
                        coinbase: false,
                        time: 0,
                        reused: false,
                        coinjoin_rounds: 0,
                        input_bytes: Some(input_bytes),
                    },
                    spent: false,
                    types: Vec::new(),
                });
            }
        });
        outpoints
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut dyn WalletOps) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        with_ops(&*self.wallet, f)
    }

    /// What `CreateTransaction` with a signature gives; its error is the text.
    fn create(&self, recipients: &[Recipient]) -> Result<Created, String> {
        self.create_at(recipients, None)
    }

    fn create_at(&self, recipients: &[Recipient], at: Option<u32>) -> Result<Created, String> {
        self.with(|ops| create::create(ops, &self.settings, recipients, at, &self.control, SIGN, 0))
            .map_err(|e| e.to_string())
    }

    #[track_caller]
    fn refused(&self, recipients: &[Recipient], error: &str) {
        assert_eq!(self.create(recipients).err().as_deref(), Some(error));
    }

    fn fund(
        &self,
        template: &TxRef,
        at: Option<u32>,
        subtract_fee: &[u32],
        lock: bool,
    ) -> Result<Created, String> {
        let subtract_fee: BTreeSet<u32> = subtract_fee.iter().copied().collect();
        self.with(|ops| {
            let settings = &self.settings;
            fund_transaction(ops, settings, template, at, &subtract_fee, &self.control, lock)
        })
        .map_err(|e| e.to_string())
    }
}

fn values(tx: &TxRef) -> Vec<Amount> {
    tx.raw().outputs().iter().map(TxOut::value).collect()
}

/// Core's fourteen payments from coins worth 100000 in all: `+` with change, `-` without, `x`
/// refused.
// Core: wallet/test/wallet_tests.cpp:1379-1533
#[test]
fn payments_from_selected_coins_come_out_as_cores() {
    let payments: [&[(Amount, bool)]; 14] = [
        &[(1000, false)],
        &[(1000, true)],
        &[(10000, false)],
        &[(10000, true)],
        &[(34000, false), (40000, false)],
        &[(37000, false), (40000, false)],
        &[(50000, false), (50000, false)],
        &[(50000, true), (50000, false)],
        &[(50000, false), (50001, false)],
        &[(50000, true), (50001, true)],
        &[(100000, false)],
        &[(100000, true)],
        &[(100001, false)],
        &[(100001, true)],
    ];
    for (coins, slow, fast) in [
        (&[100000][..], "++++++x-xxx-xx", "+x+x-xx-xxx-xx"),
        (&[1000, 5000, 10000, 84000], "+x++++x-xxx-xx", "+x+xxxxxxxx-xx"),
        (&[10000; 10], "+x++++x-xxx-xx", "xxxxxxxxxxxxxx"),
    ] {
        let mut rig = Rig::uncompressed();
        rig.control.allow_other_inputs = false;
        rig.control.selected_inputs = rig.receive(coins).into_iter().collect();
        for (rate, expected) in [(RATE, slow), (100 * RATE, fast)] {
            rig.control.fee_rate = Some(rate);
            for (i, (amounts, expected)) in payments.iter().zip(expected.chars()).enumerate() {
                let found = match rig.create(&payment(amounts)) {
                    Ok(created) => {
                        let change = usize::from(created.change_pos.is_some());
                        assert_eq!(created.tx.raw().outputs().len(), amounts.len() + change);
                        ['-', '+'][change]
                    }
                    Err(_) => 'x',
                };
                assert_eq!(found, expected, "{} coins, {rate}, payment {i}", coins.len());
            }
        }
    }
}

// Core: wallet/test/wallet_tests.cpp:1534-1583
#[test]
fn the_wallet_finds_the_coins_itself() {
    let mut rig = Rig::uncompressed();
    rig.receive(&[
        1000, 1000, 1000, 1000, 1000, 1100, 1200, 1300, 1400, 1500, 3000, 3000, 2000, 2000, 1000,
    ]);
    let cases: [(&[(Amount, bool)], bool); 25] = [
        (&[(100, false)], false),
        (&[(1000, true)], true),
        (&[(1100, false)], true),
        (&[(1100, true)], true),
        (&[(2200, false)], true),
        (&[(3300, false)], true),
        (&[(4400, false)], true),
        (&[(5500, false)], true),
        (&[(5500, true)], true),
        (&[(6600, false)], true),
        (&[(7700, false)], true),
        (&[(8800, false)], true),
        (&[(9900, false)], true),
        (&[(9900, true)], true),
        (&[(10000, false)], true),
        (&[(10000, false), (10000, false)], false),
        (&[(10000, false), (12500, true)], true),
        (&[(10000, true), (10000, true)], true),
        (&[(1000, false), (2000, false), (3000, false), (4000, false)], true),
        (&[(1234, false)], true),
        (&[(1234, false), (4321, false)], true),
        (&[(1234, false), (4321, false), (5678, false)], true),
        (&[(1234, false), (4321, false), (5678, false), (8765, false)], false),
        (&[(1234, false), (4321, false), (5678, false), (8765, true)], true),
        (&[(1000000, false)], false),
    ];
    for (amounts, paid) in cases {
        assert_eq!(rig.create(&payment(amounts)).is_ok(), paid, "{amounts:?}");
    }
}

// Core: wallet/test/wallet_tests.cpp:1584-1595, :1658
#[test]
fn change_goes_where_it_was_asked_for() {
    let mut rig = Rig::uncompressed();
    rig.receive(&[100000]);
    let recipients = payment(&[(25000, false); 3]);
    for at in 0..=3 {
        let created = rig.create_at(&recipients, Some(at)).unwrap();
        assert_eq!(created.change_pos, Some(at));
        let mut left = values(&created.tx);
        left.remove(at as usize);
        assert_eq!(left, [25000; 3]);
    }
    let error = rig.create_at(&recipients, Some(4)).err();
    assert_eq!(error.as_deref(), Some("Transaction change output index out of range"));
}

// Core: wallet/test/wallet_tests.cpp:1596-1659
#[test]
fn errors_are_cores() {
    let mut rig = Rig::uncompressed();
    let some = payment(&[(1000, false)]);
    rig.refused(&some, "Insufficient funds.");
    rig.control.coin_type = CoinType::OnlyNonDenominated;
    let text = "Unable to locate enough non-denominated funds for this transaction.";
    rig.refused(&some, text);
    rig.control.coin_type = CoinType::OnlyFullyMixed;
    let text = "Unable to locate enough mixed funds for this transaction. CoinJoin uses exact \
                denominated amounts to send funds, you might simply need to mix some more coins.";
    rig.refused(&some, text);
    rig.control.coin_type = CoinType::All;

    rig.receive(&[100 * COIN]);
    rig.refused(&payment(&[(-5000, false)]), "Transaction amounts must not be negative");
    rig.refused(&[], "Transaction must have at least one recipient");
    rig.refused(&payment(&[(545, false)]), "Transaction amount too small");
    rig.refused(&payment(&[(545, true)]), "Transaction amount too small");
    let after = "The transaction amount is too small to send after the fee has been deducted";
    rig.refused(&payment(&[(546, true)]), after);
    let mut many = vec![(5000, false); 100];
    many.push((600, true));
    rig.refused(&payment(&many), "The transaction amount is too small to pay the fee");

    let selected = CoinControl {
        fee_rate: Some(0),
        override_fee_rate: true,
        ..rig.control.clone()
    };
    let normal = std::mem::replace(&mut rig.control, selected);
    let burn = Recipient {
        script: vec![0x6a],
        ..pay(0, false)
    };
    rig.refused(
        &[burn],
        "Transaction requires one destination of non-0 value, a non-0 feerate, or a pre-selected \
         input",
    );
    rig.control = normal;

    rig.settings.max_tx_fee = 0;
    let text = "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)";
    rig.refused(&some, text);
    rig.settings.max_tx_fee = Settings::default().max_tx_fee;

    rig.control.fee_rate = Some(999);
    rig.refused(
        &some,
        "Fee rate (0.999 duff/B) is lower than the minimum fee rate setting (1.000 duff/B)",
    );
    rig.control.fee_rate = None;
    rig.settings.fallback_fee = 0;
    rig.refused(
        &some,
        "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.",
    );
}

// Core: wallet/test/wallet_tests.cpp:1645-1651
#[test]
fn a_transaction_is_at_most_100000_bytes() {
    let mut rig = Rig::uncompressed();
    rig.receive(&[100 * COIN]);
    assert!(rig.create(&payment(&[(5000, false); 2934])).is_ok());
    rig.refused(&payment(&[(5000, false); 2935]), "Transaction too large");
}

/// The recipient gets what is left of the coins after the fee, whether or not that is what was
/// asked for.
// Core: wallet/test/spend_tests.cpp:17-62
#[test]
fn a_recipient_that_pays_the_fee_gets_the_rest() {
    let mut rig = Rig::new();
    rig.receive(&[500 * COIN]);
    rig.control.fee_rate = Some(10000);
    rig.control.override_fee_rate = true;
    let fee_of = |left_over| {
        let recipient = Recipient {
            script: vec![0x00, 0xac],
            ..pay(500 * COIN - left_over, true)
        };
        let created = rig.create(&[recipient]).unwrap();
        assert_eq!(values(&created.tx), [500 * COIN - created.fee]);
        created.fee
    };
    let fee = fee_of(0);
    assert_eq!(fee, 1680, "168 bytes");
    for left_over in [123, fee, fee + 123] {
        assert_eq!(fee_of(left_over), fee);
    }
}

// Core: wallet/test/spend_tests.cpp:116-164
#[test]
fn selected_coins_are_not_counted_twice() {
    let mut rig = Rig::new();
    let coins = rig.receive(&[500 * COIN; 4]);
    rig.control.selected_inputs = coins[..3].iter().copied().collect();
    for subtract_fee in [true, false] {
        rig.refused(&[pay(2999 * COIN, subtract_fee)], "Insufficient funds.");
    }
    let created = rig.create(&[pay(1999 * COIN, false)]).unwrap();
    assert_eq!(created.tx.raw().inputs().len(), 4);
}

/// The inputs and outputs are in BIP69 order, the lock time is the tip's height or a little less,
/// and the fee is the rate's for the size a signature may take.
#[test]
fn a_payment_has_cores_shape() {
    let mut rig = Rig::new();
    for _ in 0..120 {
        rig.chain.mine(Vec::new());
    }
    rig.receive(&[CENT, 2 * CENT, 3 * CENT]);
    let tip = rig.chain_height();
    let mut below = 0;
    for _ in 0..100 {
        let recipients = payment(&[(4 * CENT, false), (CENT, false)]);
        let created = rig.create(&recipients).unwrap();
        let raw = created.tx.raw();
        assert!(dash_coinjoin::inouts::is_bip69_sorted(raw));
        assert!(raw.inputs().iter().all(|input| input.sequence() == u32::MAX - 1));
        assert_eq!((raw.version(), raw.extra_payload().len()), (2, 0));
        let lock_time = raw.lock_time();
        assert!((tip - 99..=tip).contains(&lock_time), "{lock_time} at {tip}");
        below += u32::from(lock_time < tip);

        let paid_in: Amount = raw.inputs().iter().map(|input| rig.value(&input.prevout())).sum();
        assert_eq!(created.fee, paid_in - values(&created.tx).iter().sum::<Amount>());
        let outputs = raw.outputs().len() as Amount;
        let size = 10 + raw.inputs().len() as Amount * Amount::from(P2PKH_INPUT) + 34 * outputs;
        assert_eq!(created.fee, size, "one duff per byte");
        assert!(raw.core_size() as Amount <= size);
    }
    assert!((1..50).contains(&below), "one in ten is lower: {below}");

    rig.chain.set_time(1_700_000_000 + 8 * 60 * 60 + 1);
    assert_eq!(rig.create(&[pay(CENT, false)]).unwrap().tx.raw().lock_time(), 0);
}

impl Rig {
    fn chain_height(&self) -> u32 {
        self.with(|ops| Ok(ops.last_block().unwrap().height as u32)).unwrap()
    }

    fn value(&self, outpoint: &OutPoint) -> Amount {
        self.with(|ops| Ok(ops.txo(outpoint).unwrap().value)).unwrap()
    }

    fn pool(&self) -> u32 {
        self.with(|ops| Ok(ops.info().key_pool_size_internal)).unwrap()
    }
}

/// The change key is used up by a payment, even one without change, and goes back when the
/// payment fails. A second try with whole addresses uses the first one's change script.
// Core: wallet/spend.cpp:1149, :1196-1204
#[test]
fn a_change_key_is_used_once_per_payment() {
    let mut rig = Rig::new();
    rig.receive(&[CENT, 100 * COIN]);
    let before = rig.pool();
    rig.refused(&payment(&[(200 * COIN, false)]), "Insufficient funds.");
    assert_eq!(rig.pool(), before);
    let created = rig.create(&payment(&[(COIN, false)])).unwrap();
    assert!(created.change_pos.is_some());
    assert_eq!(rig.pool(), before - 1);

    let to = script(77);
    rig.control.change_script = Some(to.clone());
    let created = rig.create(&payment(&[(COIN, false)])).unwrap();
    let change = &created.tx.raw().outputs()[created.change_pos.unwrap() as usize];
    assert_eq!(change.script_pubkey().as_bytes(), to);
    assert_eq!(rig.pool(), before - 1);
}

/// A wallet with no change key still pays what needs no change.
// Core: wallet/spend.cpp:868-882, :1134
#[test]
fn a_missing_change_key_matters_only_with_change() {
    let mut rig = Rig::with_options(CreateOptions {
        blank: true,
        ..CreateOptions::default()
    });
    rig.receive(&[COIN]);
    assert!(rig.create(&[pay(COIN, true)]).is_ok());
    let error = rig.create(&[pay(CENT, false)]).err().unwrap();
    let text = "Transaction needs a change address, but we can't generate it. Error: No addresses \
                available.";
    assert_eq!(error, text);
}

/// Coins of one address go together when that costs no more than `-maxapsfee` allows.
// Core: wallet/spend.cpp:1187-1220
#[test]
fn an_address_is_spent_whole_when_that_is_cheap_enough() {
    let mut rig = Rig::new();
    let coins = rig.receive(&[COIN, COIN]);
    rig.wallet.edit(|data| {
        let script = data.coins[0].coin.script.clone();
        data.coins[1].coin.script = script;
    });
    assert_eq!(coins.len(), 2);
    let count = |rig: &Rig| {
        let control = CoinControl {
            fee_rate: Some(RATE),
            ..CoinControl::default()
        };
        // Unsigned: the second coin's script is not its output's.
        rig.with(|ops| create_transaction(ops, &rig.settings, &[pay(CENT, false)], &control, None))
            .unwrap()
            .tx
            .raw()
            .inputs()
            .len()
    };
    assert_eq!(count(&rig), 1);
    rig.settings.max_aps_fee = 146;
    assert_eq!(count(&rig), 1);
    rig.settings.max_aps_fee = 147;
    assert_eq!(count(&rig), 2);
    rig.settings.max_aps_fee = -1;
    assert_eq!(count(&rig), 1);
}

/// An asset lock for Platform recipients: the credits in its payload, their sum burnt.
// Core: wallet/spend.cpp:786-823
#[test]
fn platform_recipients_are_paid_with_an_asset_lock() {
    let mut rig = Rig::new();
    rig.receive(&[10 * COIN]);
    let platform = |amount| Recipient {
        platform: true,
        ..pay(amount, false)
    };
    let recipients = [platform(COIN), pay(2 * COIN, false), platform(3 * COIN)];
    let created = rig.create(&recipients).unwrap();
    let raw = created.tx.raw();
    assert_eq!((raw.version(), raw.tx_type()), (3, TxType::AssetLock));
    let burnt: Vec<_> =
        raw.outputs().iter().filter(|out| out.script_pubkey().as_bytes() == [0x6a, 0]).collect();
    assert_eq!(burnt.iter().map(|out| out.value()).collect::<Vec<_>>(), [4 * COIN]);
    // The version, the count, and two outputs of 34 bytes.
    let payload = raw.extra_payload();
    assert_eq!((payload.len(), payload[0], payload[1]), (70, 2, 2));
    assert_eq!(created.fee, 10 + 147 + 34 + 11 + 34 + 71);

    let error = rig.create_at(&recipients, Some(0)).err().unwrap();
    let text = "Platform recipients cannot be combined with an explicit change position";
    assert_eq!(error, text);
}

/// A template keeps its inputs, their order and its payload; the wallet adds inputs and change.
// Core: wallet/spend.cpp:1224-1303
#[test]
fn a_template_is_funded() {
    let mut rig = Rig::new();
    let coins = rig.receive(&[COIN, 2 * COIN]);
    let own = TxIn::new(coins[1], vec![1, 2].into(), 7);
    let outputs =
        vec![TxOut::from_duffs(COIN, script(1).into()), TxOut::from_duffs(CENT, script(2).into())];
    let raw = |inputs| {
        Arc::new(Tx::new(Transaction::new(
            3,
            TxType::Spend,
            inputs,
            outputs.clone(),
            5,
            Vec::new(),
        )))
    };
    let created = rig.fund(&raw(vec![own.clone()]), Some(2), &[], false).unwrap();
    let funded = created.tx.raw();
    assert_eq!((funded.version(), funded.lock_time()), (3, 5));
    assert_eq!(funded.inputs(), &[own]);
    assert_eq!(created.change_pos, Some(2));
    let size = 10 + 147 + 3 * 34;
    assert_eq!(created.fee, size);
    assert_eq!(values(&created.tx), [COIN, CENT, 2 * COIN - COIN - CENT - size]);

    // Without a position the outputs are sorted first, and counted then.
    let created = rig.fund(&raw(Vec::new()), None, &[1], true).unwrap();
    assert_eq!(created.tx.raw().inputs().len(), 1);
    let paid = values(&created.tx);
    assert!(paid.contains(&CENT) && !paid.contains(&COIN));
    let locked = rig.with(|ops| Ok(ops.locked_coins())).unwrap();
    assert_eq!(locked, [created.tx.raw().inputs()[0].prevout()]);

    let nowhere = OutPoint::new(TxHash::from_lendian([9; 32]), 0);
    let unknown = raw(vec![TxIn::new(nowhere, Vec::new().into(), 0)]);
    let error = rig.fund(&unknown, None, &[], false).err().unwrap();
    assert_eq!(error, "Unable to find UTXO for external input");
}

/// The size limit counts the template's payload, where Core's `protx` commands fund before they
/// add it.
#[test]
fn a_funding_is_limited_with_its_payload() {
    let mut rig = Rig::new();
    let coins = rig.receive(&[COIN; 670]);
    let template = |payload: usize| {
        let inputs = coins.iter().map(|coin| TxIn::new(*coin, Vec::new().into(), u32::MAX));
        Arc::new(Tx::new(Transaction::new(
            3,
            TxType::ProviderRegister,
            inputs.collect(),
            vec![TxOut::from_duffs(CENT, script(1).into())],
            0,
            vec![0; payload],
        )))
    };
    assert!(rig.fund(&template(0), None, &[], false).is_ok());
    let error = rig.fund(&template(2_000), None, &[], false).err().unwrap();
    assert_eq!(error, "Transaction too large");
}

/// A coin of someone else's is spent when the caller says how large its input gets.
// Core: wallet/spend.cpp:155-201
#[test]
fn an_external_input_needs_a_size() {
    let mut rig = Rig::new();
    let foreign = coinbase(200, vec![TxOut::from_duffs(COIN, script(9).into())]);
    rig.chain.mine(vec![foreign.clone()]);
    let outpoint = OutPoint::new(foreign.txid(), 0);
    let template = Arc::new(Tx::new(Transaction::new(
        2,
        TxType::Spend,
        vec![TxIn::new(outpoint, Vec::new().into(), u32::MAX)],
        vec![TxOut::from_duffs(CENT, script(1).into())],
        0,
        Vec::new(),
    )));
    let error = rig.fund(&template, None, &[], false).err().unwrap();
    let text = format!("Not solvable pre-selected input COutPoint({}, 0)", foreign.txid());
    assert_eq!(error, text);
    rig.control.input_weights.insert(outpoint, 300);
    let created = rig.fund(&template, None, &[], false).unwrap();
    assert_eq!(created.fee, 10 + 300 + 2 * 34);
}

/// What the caller brings solves an external input, and the wallet's own keys don't.
// Core: wallet/spend.cpp:169-180
#[test]
fn an_external_input_is_solved_by_the_caller() {
    let mut rig = Rig::new();
    let coins = rig.receive(&[COIN]);
    let known = rig.with(|ops| Ok(ops.txo(&coins[0]).unwrap())).unwrap();
    let output = TxOut::from_duffs(COIN, known.script.clone().into());
    let foreign = coinbase(200, vec![output]);
    rig.chain.mine(vec![foreign.clone()]);
    let outpoint = OutPoint::new(foreign.txid(), 0);
    let template = Arc::new(Tx::new(Transaction::new(
        2,
        TxType::Spend,
        vec![TxIn::new(outpoint, Vec::new().into(), u32::MAX)],
        vec![TxOut::from_duffs(CENT, script(1).into())],
        0,
        Vec::new(),
    )));
    let error = rig.fund(&template, None, &[], false).err().unwrap();
    assert!(error.starts_with("Not solvable pre-selected input"), "{error}");
    let solving = rig.with(|ops| Ok(ops.solving_data(&known.script)));
    rig.control.external_provider = solving.unwrap().unwrap();
    let created = rig.fund(&template, None, &[], false).unwrap();
    // Another signer's signature may have a high R.
    assert_eq!(created.fee, 10 + 148 + 2 * 34);
}

/// Where watch-only coins count, the estimate and the final size both have the longest signature.
#[test]
fn a_watching_payment_has_room_for_any_signature() {
    let mut rig = Rig::new();
    rig.receive(&[COIN]);
    rig.control.allow_watch_only = true;
    let recipients = payment(&[(CENT, false)]);
    let created =
        rig.with(|ops| create_transaction(ops, &rig.settings, &recipients, &rig.control, None));
    assert_eq!(created.unwrap().fee, 10 + 148 + 2 * 34);
}

#[test]
fn a_locked_wallet_signs_nothing() {
    let mut rig = Rig::new();
    rig.receive(&[COIN]);
    rig.wallet.encrypt(&SecretBytes::new(b"pass".to_vec())).unwrap();
    let error = rig.create(&payment(&[(CENT, false)])).err().unwrap();
    assert!(error.contains("walletpassphrase"), "{error}");
}

#[test]
fn a_wallet_unlocked_for_mixing_signs_a_mixing_transaction_and_no_payment() {
    let mut rig = Rig::new();
    rig.receive(&[COIN]);
    let passphrase = SecretBytes::new(b"pass".to_vec());
    rig.wallet.encrypt(&passphrase).unwrap();
    rig.wallet.unlock(&passphrase, 100, true).unwrap();
    let recipients = payment(&[(CENT, false)]);
    let create = |use_| {
        rig.with(|ops| {
            create_transaction(ops, &rig.settings, &recipients, &rig.control, Some(use_))
        })
    };
    let mixing = create(KeyUse::CoinJoin).unwrap();
    assert!(!mixing.tx.raw().inputs()[0].script_sig().as_bytes().is_empty(), "signed");
    assert_eq!(create(KeyUse::General).err().unwrap().code(), -13);
}

/// A 2-of-3 redeem script: two signatures, and the script behind an `OP_PUSHDATA1`.
#[test]
fn a_multisig_input_is_sized_by_its_redeem_script() {
    let keys = [[2; 33], [3; 33], [2; 33]];
    let mut redeem = vec![0x52];
    for key in &keys {
        redeem.push(33);
        redeem.extend(key);
    }
    redeem.extend([0x53, 0xae]);
    let hash = size::script_id(&redeem);
    let script = [&[0xa9, 0x14][..], &hash, &[0x87]].concat();
    let pubkey = |key: &[u8; 33]| PubKeyInfo {
        pubkey: key.to_vec(),
        origin: None,
    };
    let mut solving = SolvingData {
        redeem_scripts: vec![redeem],
        pubkeys: keys.iter().map(pubkey).collect(),
    };
    let size = |solving: &SolvingData, max| max_signed_input_size(&script, solving, max);
    let script_sig = 1 + 2 * (1 + 71) + 2 + 105;
    assert_eq!(size(&solving, false), Some(40 + 1 + script_sig));
    assert_eq!(size(&solving, true), Some(40 + 3 + script_sig + 2));
    solving.redeem_scripts.clear();
    assert_eq!(size(&solving, false), None);
}

// Core: wallet/fees.cpp:22-92
#[test]
fn rates_are_chosen_as_cores() {
    let rig = Rig::new();
    let chain: &dyn WalletChain = &*rig.chain;
    let mut settings = Settings {
        fallback_fee: 5000,
        ..Settings::default()
    };
    let mut control = CoinControl::default();
    let rate =
        |settings: &Settings, control: &CoinControl| minimum_fee_rate(settings, chain, control);
    assert_eq!(rate(&settings, &control), (5000, FeeReason::Fallback));
    settings.pay_tx_fee = 2000;
    assert_eq!(rate(&settings, &control), (2000, FeeReason::PayTxFee));
    control.confirm_target = Some(2);
    assert_eq!(rate(&settings, &control), (5000, FeeReason::Fallback));
    control.fee_rate = Some(500);
    assert_eq!(rate(&settings, &control), (1000, FeeReason::Required));
    settings.min_fee = 3000;
    assert_eq!(rate(&settings, &control), (3000, FeeReason::Required));
    control.override_fee_rate = true;
    assert_eq!(rate(&settings, &control), (500, FeeReason::PayTxFee));
    assert_eq!(discard_rate(&settings, chain), 10_000);
    settings.discard_rate = 100;
    assert_eq!(discard_rate(&settings, chain), 3000);

    assert_eq!([fee_at(1000, 191), fee_at(1500, 1), fee_at(1, 1), fee_at(0, 9)], [191, 2, 1, 0]);
    assert!(fee_at(Amount::MAX, 100) > MAX_MONEY);
    assert_eq!(dust_threshold(&script(0), 3000), 546);
    assert_eq!(dust_threshold(&[0x6a], 3000), 0);
}
