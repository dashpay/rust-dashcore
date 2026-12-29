//! Damage to the rows of a wallet's file: the wallet loads or it says why not, and one that loads
//! answers and loads again. Either way what is left of its keys makes a new wallet, or there are
//! none. For this crate's tests and the `wallet_db_rows` fuzz target.
//!
//! Input: byte 0 picks the wallet, and the rest is edits. An edit is a table, a row, a column, a
//! kind and what the kind takes. The schema's own checks refuse some of them, which then change
//! nothing.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, OnceLock};

use dash_consensus::primitives::{OutPoint, Transaction, Tx, TxIn, TxOut, TxType};
use dash_params::{ChainParamsBuilder, Network, Release};
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    Birth, CoinControl, CoinFilter, CreateOptions, DescriptorImport, ExtTable, IsMine, KeyUse,
    Recipient, RescanRequest, Script, SecretBytes, Wallet, WalletChain as _, WalletError,
    WalletKey, WalletLoader as _, with_ops,
};
use rusqlite::types::Value;
use rusqlite::{Connection, params_from_iter};
use tempfile::TempDir;

use crate::db::tables::ALL;
use crate::db::{OsFs, Storage};
use crate::keys::Kdf;
use crate::{HdDefaults, Options, ServiceConfig, WalletService};

// Core: test/data/bip39_vectors.json
const MNEMONIC: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
const PASSPHRASE: &[u8] = b"pass";

type Result<T> = std::result::Result<T, WalletError>;

/// The files of whole wallets, and the chain they were on.
struct Files {
    chain: Arc<FakeChain>,
    wallets: Vec<Vec<u8>>,
}

static FILES: OnceLock<Files> = OnceLock::new();

/// What went wrong with a wallet that loaded, or with a whole one.
#[derive(Debug)]
pub struct Broken {
    pub what: &'static str,
    pub error: WalletError,
}

fn service(dir: &Path, chain: Arc<FakeChain>) -> Arc<WalletService> {
    let params = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build();
    let config = ServiceConfig {
        params: Arc::new(params.expect("regtest")),
        datadir: dir.to_owned(),
        wallet_dir: Some(dir.to_owned()),
        wallet_arg_set: true,
        unsafe_sync: true,
        cross_chain: false,
        options: Arc::new(|_| Ok(Options::default())),
        backups: Arc::default(),
        keypool: 3,
        hd: HdDefaults {
            mnemonic: SecretBytes::new(MNEMONIC.into()),
            ..HdDefaults::default()
        },
        hd_later: None,
        signer: String::new(),
        coinjoin_enabled: true,
        coinjoin_rounds: Arc::new(AtomicI32::new(4)),
    };
    let storage = Storage::new(&config.params, Arc::new(OsFs), ALL, config.unsafe_sync);
    WalletService::with_storage(config, (storage, Kdf::weak()), chain)
}

fn pays(from: OutPoint, scripts: &[&Script]) -> dash_consensus::TxRef {
    let outputs = scripts.iter().map(|script| TxOut::from_duffs(100_000, (*script).clone().into()));
    let input = TxIn::new(from, Vec::new().into(), 0xffff_ffff);
    let tx = Transaction::new(2, TxType::Spend, vec![input], outputs.collect(), 0, Vec::new());
    Arc::new(Tx::new(tx))
}

const KINDS: u8 = 5;

/// Whether a wallet is a legacy one, is encrypted, and only watches.
fn is(kind: u8) -> (bool, bool, bool) {
    (kind % 2 == 1, kind / 2 == 1, kind == 4)
}

/// Gives a wallet a row in every table that its kind uses.
fn fill(wallet: &dyn Wallet, chain: &FakeChain, kind: u8) -> Result<()> {
    let (legacy, _, watches) = is(kind);
    let mut scripts = Vec::new();
    if watches {
        with_ops(wallet, |ops| {
            for descriptor in ["raw(51)", "raw(5151)"] {
                ops.import_descriptor(&DescriptorImport {
                    descriptor: descriptor.into(),
                    active: false,
                    internal: false,
                    range: None,
                    next_index: None,
                    timestamp: Birth::Genesis,
                    label: Some("watched".into()),
                })?;
            }
            Ok(())
        })?;
        scripts = vec![vec![0x51], vec![0x51, 0x51]];
    } else {
        with_ops(wallet, |ops| {
            for _ in 0..2 {
                scripts.push(ops.new_destination("a label", None)?);
            }
            Ok(())
        })?;
    }
    if legacy {
        let key = WalletKey::new(Secure::from_slice(&[0xb7; 32]), true).expect("a key");
        with_ops(wallet, |ops| {
            ops.import_key(&key, Birth::Genesis)?;
            ops.import_scripts(&[&[0x51, 0x52][..]], 1)?;
            ops.import_script_pubkeys(Some("watched"), &[&[0x53][..]], false, 1)
        })?;
    }
    let outside = |n| OutPoint::new([kind + 1; 32].into(), n);
    let first = pays(outside(0), &[&scripts[0], &scripts[1]]);
    let second = pays(OutPoint::new(first.txid(), 0), &[&scripts[1]]);
    chain.mine(vec![first.clone()]);
    wallet.sync_with_chain()?;
    let form =
        [("Message", "a message"), ("n", "1")].map(|(key, value)| (key.into(), value.into()));
    with_ops(wallet, |ops| ops.commit_transaction(second.clone(), BTreeMap::new(), form.to_vec()))?;
    chain.mine(vec![second.clone()]);
    chain.add_to_mempool(pays(outside(1), &[&scripts[0]]));
    wallet.sync_with_chain()?;
    with_ops(wallet, |ops| {
        ops.set_tx_value(&second.txid(), "comment", "a comment")?;
        ops.lock_coin(&OutPoint::new(first.txid(), 1), true)?;
        ops.set_dest_data(&scripts[0], "used", Some(b"1"))?;
        ops.ext_put(ExtTable("platform_data"), b"key", b"value")
    })
}

impl Files {
    fn new() -> Result<Files> {
        let dir = tempfile::tempdir().map_err(|e| WalletError::Misc(e.to_string()))?;
        let chain = FakeChain::new();
        let service = service(dir.path(), chain.clone());
        let mut wallets = Vec::new();
        for kind in 0..KINDS {
            let name = kind.to_string();
            let (legacy, encrypted, watches) = is(kind);
            let options = CreateOptions {
                descriptors: !legacy,
                disable_private_keys: watches,
                ..CreateOptions::default()
            };
            let wallet = service.create(&name, options)?.wallet;
            fill(&*wallet, &chain, kind)?;
            if encrypted {
                wallet.encrypt(&SecretBytes::new(PASSPHRASE.into()))?;
            }
        }
        for wallet in service.wallets() {
            // All of them are at the same tip.
            wallet.sync_with_chain()?;
            let file = dir.path().join(wallet.name()).join("wallet.dat");
            service.unload(wallet, None)?;
            wallets.push(fs::read(file).map_err(|e| WalletError::Misc(e.to_string()))?);
        }
        // Every load offers the wallet's transactions, and one input must not change the next's.
        chain.refuse_broadcasts(Some("damage"));
        Ok(Files {
            chain,
            wallets,
        })
    }
}

/// The input, which ends in zeros.
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn array<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.0.split_off_first().copied().unwrap_or_default())
    }

    fn below(&mut self, end: usize) -> usize {
        let [n] = self.array();
        usize::from(n) % end.max(1)
    }

    fn take(&mut self) -> Vec<u8> {
        let len = self.below(80);
        (0..len).map(|_| self.array::<1>()[0]).collect()
    }
}

/// Changes a value, or gives the one of another row.
fn change(old: Value, other: Value, data: &mut Bytes<'_>) -> Value {
    let bytes = |f: &mut dyn FnMut(&mut Vec<u8>)| match &old {
        Value::Blob(blob) => {
            let mut blob = blob.clone();
            f(&mut blob);
            Value::Blob(blob)
        }
        Value::Text(text) => {
            let mut text = text.clone().into_bytes();
            f(&mut text);
            Value::Text(String::from_utf8_lossy(&text).into_owned())
        }
        old => old.clone(),
    };
    match data.below(9) {
        0 => Value::Integer(i64::from_le_bytes(data.array())),
        1 => Value::Integer(i8::from_le_bytes(data.array()).into()),
        2 => match old {
            Value::Integer(n) => {
                Value::Integer(n.wrapping_add(i8::from_le_bytes(data.array()).into()))
            }
            old => old,
        },
        3 => {
            let ([at, more], [xor]) = (data.array(), data.array());
            bytes(&mut |bytes| {
                let len = bytes.len().max(1);
                if let Some(byte) = bytes.get_mut(usize::from(u16::from_le_bytes([at, more])) % len)
                {
                    *byte ^= xor;
                }
            })
        }
        4 => {
            let end = data.below(256);
            bytes(&mut |bytes| bytes.truncate(end))
        }
        5 => {
            let more = data.take();
            bytes(&mut |bytes| bytes.extend(&more))
        }
        6 => match old {
            Value::Text(_) => Value::Text(String::from_utf8_lossy(&data.take()).into_owned()),
            _ => Value::Blob(data.take()),
        },
        7 => Value::Null,
        _ => other,
    }
}

fn edit(conn: &Connection, data: &mut Bytes<'_>) -> rusqlite::Result<()> {
    let names = |sql: &str| -> rusqlite::Result<Vec<String>> {
        conn.prepare(sql)?.query_map((), |row| row.get(0))?.collect()
    };
    let tables = names("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")?;
    let table = &tables[data.below(tables.len())];
    let columns = names(&format!("SELECT name FROM pragma_table_info('{table}') ORDER BY cid"))?;
    let keys =
        names(&format!("SELECT name FROM pragma_table_info('{table}') WHERE pk > 0 ORDER BY pk"))?;
    let rows = format!("SELECT count(*) FROM {table}");
    let rows: u32 = conn.query_row(&rows, (), |row| row.get(0))?;
    let rows = rows as usize;
    if rows == 0 {
        return Ok(());
    }
    let (row, other) = (data.below(rows), data.below(rows));
    let column = &columns[data.below(columns.len())];
    let order = keys.join(", ");
    let key = |at: usize| -> rusqlite::Result<Vec<Value>> {
        let sql = format!("SELECT {order} FROM {table} ORDER BY {order} LIMIT 1 OFFSET {at}");
        conn.query_row(&sql, (), |row| (0..keys.len()).map(|n| row.get(n)).collect())
    };
    let is_key: Vec<_> = keys.iter().map(|name| format!("{name} IS ?")).collect();
    let is_key = is_key.join(" AND ");
    let get = |at: usize| -> rusqlite::Result<Value> {
        let sql = format!("SELECT {column} FROM {table} WHERE {is_key}");
        conn.query_row(&sql, params_from_iter(key(at)?), |row| row.get(0))
    };
    let mut values = key(row)?;
    if data.below(8) == 7 {
        let sql = format!("DELETE FROM {table} WHERE {is_key}");
        return conn.execute(&sql, params_from_iter(values)).map(drop);
    }
    values.insert(0, change(get(row)?, get(other)?, data));
    let sql = format!("UPDATE {table} SET {column} = ? WHERE {is_key}");
    conn.execute(&sql, params_from_iter(values)).map(drop)
}

/// Everything there is to ask, and a scan.
fn ask(wallet: &dyn Wallet, tip: i32) -> Result<()> {
    let _ = wallet.monitor_set();
    with_ops(wallet, |ops| {
        let _ = (ops.info(), ops.birth_time(), ops.best_block_locator(), ops.key_pool_size());
        let _ = (ops.balances(0, true, true), ops.address_balances(), ops.address_groupings());
        for coin in ops.available_coins(&CoinFilter::default()) {
            let _ = ops.coinjoin_rounds(&coin.outpoint);
        }
        let mut txs = Vec::new();
        ops.txs_ordered(&mut |tx| {
            txs.push(tx.clone());
            true
        });
        for tx in &txs {
            let all = IsMine::SPENDABLE | IsMine::WATCH_ONLY;
            let _ = (ops.amounts(tx, all, true), ops.depth(tx), ops.is_trusted(tx));
            let _ = (ops.conflicts(&tx.tx.txid()), ops.can_abandon(&tx.tx.txid()));
        }
        let mut scripts = Vec::new();
        ops.address_book(&mut |entry| scripts.push(entry.script.clone()));
        for script in &scripts {
            let _ = (ops.address_info(script), ops.parent_descriptors(script));
        }
        Ok(())
    })?;
    // A locked wallet and one of the other kind refuse some of these.
    let _ = with_ops(wallet, |ops| ops.descriptors(false, &mut |_, _| ()));
    let _ = with_ops(wallet, |ops| ops.dump(&mut |_| ()));
    let _ = with_ops(wallet, |ops| ops.new_destination("", None));
    let _ = with_ops(wallet, |ops| ops.new_change_destination());
    let recipient = Recipient {
        script: vec![0x51],
        amount: 50_000,
        subtract_fee: true,
        platform: false,
    };
    let control = CoinControl::default();
    let _ = with_ops(wallet, |ops| {
        ops.create_transaction(&[recipient], &control, Some(KeyUse::General))
    });
    if let Some(reservation) = wallet.reserve_rescan(false) {
        let _ = wallet.rescan(
            &*reservation,
            RescanRequest {
                start_height: 0,
                stop_height: Some(tip),
                update: true,
            },
        );
    }
    // Only a write tells that an earlier one broke the wallet.
    with_ops(wallet, |ops| ops.ext_put(ExtTable("platform_data"), b"key", b"value"))
}

/// The most keys of one descriptor that a new wallet is made with here: each takes its time.
const MOST: i32 = 1000;

/// A new wallet of the keys that open in the wallet `w`.
fn recover(service: &WalletService, kind: u8, whole: bool) -> std::result::Result<(), Broken> {
    let (_, encrypted, watches) = is(kind);
    let passphrase = match encrypted {
        true => PASSPHRASE,
        false => b"",
    };
    let broken = |what, error| Broken {
        what,
        error,
    };
    let plan = match service.recover("w", &mut || Ok(SecretBytes::new(passphrase.into()))) {
        Ok(recovered) => recovered.plan,
        Err(e) if whole && !watches => {
            return Err(broken("nothing comes out of a whole wallet", e));
        }
        Err(_) => return Ok(()),
    };
    let ends = plan.descriptors.iter().filter_map(|(import, _)| Some(import.range?.1));
    let counters = plan.hd_counters.iter().map(|counter| counter.next_index as i32);
    if ends.chain(counters).all(|end| end <= MOST) {
        service.import("new", plan).map_err(|e| broken("the import refuses what came out", e))?;
    }
    Ok(())
}

/// Damages the rows of a wallet as `data` says. True when it still loads.
pub fn check(data: &[u8]) -> std::result::Result<bool, Broken> {
    let files = FILES.get_or_init(|| Files::new().expect("the wallets"));
    let mut data = Bytes(data);
    let kind = data.below(files.wallets.len());
    let wallet = &files.wallets[kind];
    let whole = data.0.is_empty();
    let dir: TempDir = tempfile::tempdir().expect("a directory under TMPDIR");
    let path = dir.path().join("w");
    fs::create_dir(&path).expect("a new directory");
    fs::write(path.join("wallet.dat"), wallet).expect("writes");
    let conn = Connection::open(path.join("wallet.dat")).expect("opens");
    conn.execute_batch("PRAGMA synchronous = OFF; PRAGMA journal_mode = MEMORY").expect("sets");
    while !data.0.is_empty() {
        // What the schema refuses changes nothing.
        let _ = edit(&conn, &mut data);
    }
    drop(conn);

    let service = service(dir.path(), files.chain.clone());
    let broken = |what, error| Broken {
        what,
        error,
    };
    recover(&service, kind as u8, whole)?;
    let loaded = match service.load("w", None) {
        Ok(loaded) => loaded,
        Err(e) if whole => return Err(broken("a whole wallet is refused", e)),
        Err(_) => return Ok(false),
    };
    let tip = files.chain.tip().map_or(0, |tip| tip.height);
    ask(&*loaded.wallet, tip).map_err(|e| broken("does not answer", e))?;
    let _ = service.export("w");
    if loaded.wallet.unlock(&SecretBytes::new(PASSPHRASE.into()), 60, false).is_ok() {
        ask(&*loaded.wallet, tip).map_err(|e| broken("does not answer when unlocked", e))?;
        let _ = service.export("w");
    }
    service.unload(loaded.wallet, None).map_err(|e| broken("does not unload", e))?;
    let again = service.load("w", None).map_err(|e| broken("loads once only", e))?;
    ask(&*again.wallet, tip).map_err(|e| broken("answers once only", e))?;
    service.unload(again.wallet, None).map_err(|e| broken("does not unload", e))?;
    files.chain.take_offered();
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use proptest::prelude::*;
    use proptest::test_runner::TestRunner;

    use super::*;

    #[test]
    fn whole_wallets_load() {
        for kind in 0..KINDS {
            assert!(check(&[kind]).expect("answers"), "wallet {kind}");
        }
    }

    #[test]
    fn a_wallet_that_a_write_broke_does_not_answer() {
        check(&[0]).unwrap();
        let files = FILES.get().unwrap();
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("w")).unwrap();
        fs::write(dir.path().join("w/wallet.dat"), &files.wallets[0]).unwrap();
        let service = service(dir.path(), files.chain.clone());
        service.load("w", None).unwrap();
        let wallet = service.loaded("w");
        ask(&*wallet, 1).unwrap();
        let broken = wallet.locked(|ops| ops.state.sql(|conn| conn.execute_batch("nonsense")));
        assert!(matches!(broken, Err(WalletError::Database(_))));
        assert!(matches!(ask(&*wallet, 1), Err(WalletError::Database(_))));
    }

    /// A transaction whose block is unknown is one to send again.
    #[test]
    fn no_input_changes_the_chain_of_the_next() {
        check(&[0]).unwrap();
        let chain = &FILES.get().unwrap().chain;
        let broadcasts = chain.broadcasts().len();
        for row in 0..12 {
            // One byte of `txs.block`.
            assert!(check(&[0, 16, row, 0, 3, 0, 3, 0, 0, 1]).unwrap(), "row {row}");
        }
        assert_eq!(chain.broadcasts().len(), broadcasts);
    }

    /// Random edits seldom reach the lengths in this one.
    #[test]
    fn an_order_form_with_a_wrong_byte_is_read_or_refused() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), &Files::new().unwrap().wallets[0]).unwrap();
        let conn = Connection::open(file.path()).unwrap();
        let number = |sql: &str| conn.query_row(sql, (), |row| row.get::<_, u8>(0)).unwrap();
        let table = "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name < 'txs'";
        let column = "SELECT cid FROM pragma_table_info('txs') WHERE name = 'order_form'";
        let longest = "SELECT txid FROM txs ORDER BY length(order_form) DESC LIMIT 1";
        let row = format!("SELECT count(*) FROM txs WHERE txid < ({longest})");
        let len = number("SELECT max(length(order_form)) FROM txs");
        assert!(len > 20, "{len}");
        let edit = [0, number(table), number(&row), 0, number(column), 0, 3];
        let refused = (0..len).filter(|at| !check(&[&edit[..], &[*at, 0, 0x40]].concat()).unwrap());
        assert!(refused.count() >= 5, "the count and the lengths");
    }

    /// `PROPTEST_CASES` asks for more.
    #[test]
    fn a_damaged_wallet_loads_and_answers_or_says_why_not() {
        let config = ProptestConfig {
            cases: ProptestConfig::default().cases / 4,
            failure_persistence: None,
            ..ProptestConfig::default()
        };
        let loaded = Cell::new([0, 0]);
        let data = prop::collection::vec(any::<u8>(), 1..30);
        let checked = TestRunner::new(config).run(&data, |data| {
            let loads = check(&data).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
            let mut counts = loaded.get();
            counts[usize::from(loads)] += 1;
            loaded.set(counts);
            Ok(())
        });
        checked.unwrap_or_else(|e| panic!("{e}"));
        assert!(loaded.get().iter().all(|count| *count > 0), "{loaded:?}");
    }
}
