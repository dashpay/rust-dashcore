mod ahead;
mod auto_backup;
mod backup;
mod coins;
#[cfg(unix)]
mod crash;
mod encrypt;
#[cfg(unix)]
mod encrypt_crash;
mod encrypt_legacy;
mod events;
mod export;
mod files;
mod import_plan;
#[cfg(unix)]
mod import_plan_crash;
mod import_plan_random;
mod imports;
mod keys;
mod layouts;
mod ledger;
mod legacy;
mod migrate;
#[cfg(unix)]
mod migrate_crash;
mod model;
#[cfg(unix)]
mod recording;
mod recover;
mod registry;
mod scan;
mod signer;
mod wallet;
#[cfg(windows)]
mod windows;

use std::collections::BTreeMap;
#[cfg(unix)]
pub(crate) use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::sync::mpsc::channel;

use dash_params::{ChainParamsBuilder, ChainSetup, Network, Release};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    CreateOptions, ExtTable, Pool, Script, SecretBytes, Wallet, WalletError, WalletLoader as _,
    WalletTx, flags, with_ops,
};
use tempfile::TempDir;

use crate::coins::CoinRules;
use crate::db::tables::{ALL, TableSet};
use crate::db::{OsFs, Storage};
use crate::keys::Kdf;
use crate::spk::SpkParams;
use crate::state::WalletState;
use crate::wallet::LoadedWallet;
use crate::{HdDefaults, Options, ServiceConfig, WalletService};

/// The next version of the `ext` tables: a new table, and a change to every row that shows when
/// it is made twice.
const NEXT: &[TableSet] = &[
    ALL[0],
    TableSet {
        owner: "ext",
        migrations: &[
            ALL[1].migrations[0],
            "CREATE TABLE more (id INTEGER PRIMARY KEY) STRICT;
             UPDATE ext_kv SET value = CAST(value || x'ff' AS BLOB);",
        ],
    },
];

/// Nobody but the owner reads the file `path`. On Windows its directory sees to that, as with Core.
fn assert_owner_only(path: &Path) {
    let meta = std::fs::metadata(path).expect("is there");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        assert_eq!(meta.mode() & 0o777, 0o600, "{}", path.display());
    }
    assert!(meta.is_file());
}

/// `target` starts at `link`'s directory.
#[cfg(windows)]
pub(crate) fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
    use std::os::windows::fs::{symlink_dir, symlink_file};

    // With the slash of Windows, as a link does not take the other one.
    let target: std::path::PathBuf = target.as_ref().components().collect();
    let link = link.as_ref();
    match link.with_file_name("").join(&target).is_dir() {
        true => symlink_dir(target, link),
        false => symlink_file(target, link),
    }
}

fn params() -> Arc<ChainSetup> {
    let builder = ChainParamsBuilder::new(Network::Regtest, Release::V24_0);
    Arc::new(builder.build().expect("regtest"))
}

fn config(wallet_dir: &Path) -> ServiceConfig {
    ServiceConfig {
        params: params(),
        datadir: wallet_dir.to_owned(),
        wallet_dir: Some(wallet_dir.to_owned()),
        wallet_arg_set: true,
        unsafe_sync: false,
        cross_chain: false,
        options: Arc::new(|_| Ok(Options::default())),
        backups: Arc::default(),
        keypool: KEYPOOL,
        hd: hd(),
        hd_later: None,
        signer: String::new(),
        coinjoin_enabled: true,
        coinjoin_rounds: Arc::new(AtomicI32::new(4)),
    }
}

fn rules() -> CoinRules {
    CoinRules {
        spend_zero_conf_change: true,
        dust_protection_threshold: 0,
        coinjoin_enabled: true,
        coinjoin_rounds: Arc::new(AtomicI32::new(4)),
    }
}

fn with_options(wallet_dir: &Path, options: Options) -> ServiceConfig {
    ServiceConfig {
        options: Arc::new(move |_| Ok(options.clone())),
        ..config(wallet_dir)
    }
}

const KEYPOOL: u32 = 3;

/// From Core's own test data (`test/data/bip39_vectors.json`), as is the passphrase.
const MNEMONIC: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
const PASSPHRASE: &str = "TREZOR";

fn hd() -> HdDefaults {
    HdDefaults {
        mnemonic: SecretBytes::new(MNEMONIC.into()),
        passphrase: SecretBytes::new(PASSPHRASE.into()),
        ..HdDefaults::default()
    }
}

fn kdf() -> Arc<Kdf> {
    Arc::new(Kdf::new(&params()))
}

/// The wallet itself, which no service has loaded.
fn open(dir: &Path, name: &str, keypool: u32) -> Arc<LoadedWallet> {
    open_on(dir, name, keypool, FakeChain::new())
}

fn open_on(dir: &Path, name: &str, keypool: u32, chain: Arc<FakeChain>) -> Arc<LoadedWallet> {
    open_with(dir, name, keypool, chain, kdf())
}

fn open_with(
    dir: &Path,
    name: &str,
    keypool: u32,
    chain: Arc<FakeChain>,
    kdf: Arc<Kdf>,
) -> Arc<LoadedWallet> {
    let storage = Storage::new(&params(), Arc::new(OsFs), ALL, false);
    let storage = Arc::new(storage);
    let db = storage.open(&dir.join(name), true).expect("opens");
    let params = SpkParams::new(&params(), keypool, &hd());
    let state = WalletState::load(db, name, chain.clone(), params, rules()).expect("reads");
    LoadedWallet::new(name, state, chain, (storage, kdf), channel().0)
}

/// A new wallet directory with mode 0700, and a service over it.
fn service() -> (TempDir, Arc<WalletService>) {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = service_at(dir.path());
    (dir, service)
}

fn service_at(dir: &Path) -> Arc<WalletService> {
    service_with(dir, FakeChain::new())
}

fn service_with(dir: &Path, chain: Arc<FakeChain>) -> Arc<WalletService> {
    WalletService::new(config(dir), chain)
}

fn blank() -> CreateOptions {
    CreateOptions {
        blank: true,
        ..CreateOptions::default()
    }
}

fn create(service: &WalletService, name: &str) -> Arc<dyn Wallet> {
    service.create(name, blank()).expect("creates").wallet
}

/// A new descriptor wallet with the seed of [`hd`].
fn create_keyed(service: &WalletService, name: &str) -> Arc<dyn Wallet> {
    service.create(name, CreateOptions::default()).expect("creates").wallet
}

/// A new legacy wallet with the seed of [`hd`].
fn create_legacy(service: &WalletService, name: &str) -> Arc<dyn Wallet> {
    let options = CreateOptions {
        descriptors: false,
        ..CreateOptions::default()
    };
    service.create(name, options).expect("creates").wallet
}

/// The next `n` scripts of `pool`, which stay to be given out.
fn ahead(wallet: &dyn Wallet, pool: Pool, n: usize) -> Vec<Script> {
    let mut scripts = Vec::new();
    let undone = with_ops(wallet, |ops| {
        for _ in 0..n {
            scripts.push(ops.reserve_destination(pool)?.script);
        }
        Err::<(), _>(WalletError::Misc("undone".into()))
    });
    assert_eq!(undone, Err(WalletError::Misc("undone".into())));
    scripts
}

fn load(service: &WalletService, name: &str) -> Arc<dyn Wallet> {
    service.load(name, None).expect("loads").wallet
}

fn code_and_text(error: WalletError) -> (i32, String) {
    (error.code(), error.to_string())
}

/// Not UTF-8.
const REQUEST: &[u8] = b"\0\xff\xfe";

const TABLE: ExtTable = ExtTable("platform_data");

fn set_label(wallet: &dyn Wallet, script: &[u8], label: &str) -> Result<(), WalletError> {
    with_ops(wallet, |ops| ops.set_address_book(script, label, None))
}

fn label(wallet: &dyn Wallet, script: &[u8]) -> Option<String> {
    with_ops(wallet, |ops| Ok(ops.address_book_entry(script).and_then(|entry| entry.label)))
        .expect("reads")
}

/// All of an entry.
fn text(tx: &WalletTx) -> String {
    let WalletTx {
        tx,
        state,
        order_pos,
        time_received,
        time_smart,
        from_me,
        values,
        order_form,
    } = tx;
    format!(
        "{:?} {state:?} {order_pos} {time_received} {time_smart} {from_me} {values:?} \
         {order_form:?}",
        tx.raw()
    )
}

/// What a wallet has, as its handle tells it.
type State = BTreeMap<String, String>;

fn state(wallet: &dyn Wallet) -> State {
    with_ops(wallet, |ops| {
        let mut state = State::from([
            ("flags".to_owned(), ops.flags().to_string()),
            ("version".to_owned(), ops.version().to_string()),
            ("locator".to_owned(), format!("{:?}", ops.best_block_locator())),
            ("last block".to_owned(), format!("{:?}", ops.last_block())),
        ]);
        ops.address_book(&mut |entry| {
            state.insert(format!("address {:?}", entry.script), format!("{entry:?}"));
            if let Some(value) = ops.dest_data(&entry.script, "rr0") {
                state.insert(format!("rr0 {:?}", entry.script), format!("{value:?}"));
            }
        });
        let with_secrets = ops.flags() & flags::DISABLE_PRIVATE_KEYS == 0;
        ops.descriptors(with_secrets, &mut |info, mnemonic| {
            let mnemonic = mnemonic.map(|(words, _)| words.as_bytes().to_vec());
            let next = format!("{:?} {:?} {mnemonic:?}", info.next_index, info.timestamp);
            state.insert(format!("descriptor {}", info.descriptor), next);
        })?;
        if ops.flags() & flags::DESCRIPTORS == 0 {
            legacy::add_state(ops, &mut state)?;
        }
        ops.txs_ordered(&mut |tx| {
            let txid = tx.tx.txid();
            state.insert(format!("tx {txid}"), text(tx));
            state.insert(format!("conflicts {txid}"), format!("{:?}", ops.conflicts(&txid)));
            true
        });
        state.insert("locked".to_owned(), format!("{:?}", ops.locked_coins()));
        state.insert("balances".to_owned(), format!("{:?}", ops.balances(0, true, false)));
        let mut unspent = Vec::new();
        ops.unspent_outpoints(&mut |tx, n| unspent.push(format!("{} {n}", tx.txid())));
        state.insert("unspent".to_owned(), unspent.join(", "));
        for table in ExtTable::KNOWN {
            ops.ext_scan(ExtTable(table), &[], &mut |key, value| {
                state.insert(format!("{table} {key:?}"), format!("{value:?}"));
                true
            })?;
        }
        Ok(state)
    })
    .expect("reads")
}
