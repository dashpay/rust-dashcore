//! Cost of key derivation, wallet creation and recovery, account creation and gap limit upkeep.
//!
//! Run with:
//! `cargo bench -p key-wallet --bench wallet_operations`

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use key_wallet::account::StandardAccountType;
use key_wallet::managed_account::address_pool::AddressPoolType;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::{
    AccountType, AddressPool, ChildIndex, ChildNumber, DerivationPath, ExtendedPrivKey, KeySource,
    Mnemonic, Network, Wallet,
};

const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const NETWORK: Network = Network::Testnet;

const BIP44_ACCOUNT: AccountType = AccountType::Standard {
    index: ChildIndex::ZERO,
    standard_account_type: StandardAccountType::BIP44Account,
};

fn master_key() -> ExtendedPrivKey {
    let seed = Mnemonic::from_phrase(PHRASE).unwrap().to_seed("");
    ExtendedPrivKey::new_master(NETWORK, &seed[..]).unwrap()
}

fn bench_key_derivation(c: &mut Criterion) {
    let master = master_key();
    let address_path = BIP44_ACCOUNT
        .derivation_path(NETWORK)
        .child(ChildNumber::Normal(ChildIndex::ZERO))
        .child(ChildNumber::Normal(ChildIndex::ZERO));
    let deep_path = DerivationPath::from(
        (0..10).map(|i| ChildNumber::Hardened(ChildIndex::new_const(i))).collect::<Vec<_>>(),
    );

    let mut group = c.benchmark_group("key_derivation");

    group
        .bench_function("bip44_address", |b| b.iter(|| master.derive_priv(&address_path).unwrap()));

    group.bench_function("depth_10", |b| b.iter(|| master.derive_priv(&deep_path).unwrap()));

    group.finish();
}

fn bench_wallet_creation(c: &mut Criterion) {
    let mnemonic = Mnemonic::from_phrase(PHRASE).unwrap();

    let mut group = c.benchmark_group("wallet_creation");

    group.bench_function("new_random", |b| {
        b.iter(|| Wallet::new_random(NETWORK, WalletAccountCreationOptions::None).unwrap())
    });

    group.bench_function("from_mnemonic", |b| {
        b.iter_batched(
            || mnemonic.clone(),
            |mnemonic| {
                Wallet::from_mnemonic(mnemonic, NETWORK, WalletAccountCreationOptions::None)
                    .unwrap()
            },
            BatchSize::SmallInput,
        )
    });

    group.finish();
}

fn bench_add_account(c: &mut Criterion) {
    let wallet = Wallet::from_mnemonic(
        Mnemonic::from_phrase(PHRASE).unwrap(),
        NETWORK,
        WalletAccountCreationOptions::None,
    )
    .unwrap();

    c.bench_function("add_bip44_account", |b| {
        b.iter_batched(
            || wallet.clone(),
            |mut wallet| {
                wallet.add_account(BIP44_ACCOUNT, None).unwrap();
                wallet
            },
            BatchSize::SmallInput,
        )
    });
}

fn bench_gap_limit(c: &mut Criterion) {
    let account_path = BIP44_ACCOUNT.derivation_path(NETWORK);
    let key_source = KeySource::Private(master_key().derive_priv(&account_path).unwrap());
    let base_path = DerivationPath::from(vec![ChildNumber::Normal(ChildIndex::ZERO)]);

    // Used up to index 75, so each iteration derives indexes 76 to 95 to restore the gap.
    let mut pool =
        AddressPool::new_without_generation(base_path, AddressPoolType::External, 20, NETWORK);
    pool.generate_addresses(76, &key_source).unwrap();

    for index in [0, 1, 5, 10, 25, 50, 75] {
        let address = pool.address_at_index(index).unwrap();
        pool.mark_used(&address);
    }

    c.bench_function("maintain_gap_limit", |b| {
        b.iter_batched(
            || pool.clone(),
            |mut pool| {
                let derived = pool.maintain_gap_limit(&key_source).unwrap();
                (pool, derived)
            },
            BatchSize::SmallInput,
        )
    });
}

criterion_group!(
    benches,
    bench_key_derivation,
    bench_wallet_creation,
    bench_add_account,
    bench_gap_limit
);
criterion_main!(benches);
