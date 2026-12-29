//! The commands of `dash-wallet` over the wallets of rdashd: `create`, `createfromdump`, `dump`,
//! `info` and `wipetxes`, with Core's texts and exit status (US-WAL-11); and `recover`, which Core
//! does not have.
//!
//! What differs from Core:
//! - There is one kind of file, `sqlite`. A legacy wallet goes in it too, and `-format` changes
//!   nothing but the warning that it is not the dump's.
//! - `createfromdump` makes a wallet of what the records say, where Core copies them unread. So it
//!   refuses the records of a wallet that would not load, and asks for the passphrase of an
//!   encrypted one, which the new wallet has too. What it leaves out goes to standard error.
//! - `dump` writes the records that Core would have of the wallet, so that Core's `createfromdump`
//!   makes the same one. It asks for the passphrase of an encrypted wallet, which the records are
//!   encrypted under too. What Core has no place for goes to standard error.
//!   A descriptor says `h` where the wallet it came from had `'`, and a birth at 0 is at 1.
//! - `dump` can write to the wallet it reads, also when it fails then: it brings an older file up
//!   to date, as each load does, and makes a CoinJoin salt where there is none.
//! - A pool that is used up gets one key, which a node would give it too: in a new wallet, and in
//!   an encrypted one that is dumped.
//! - No file that is there is written to or replaced, wherever the name of a new wallet leads. A
//!   link to nowhere and what looks like the log of another database count too.
//!
//! As Core's tool, and unlike the imports, these commands do not take the lock of the data
//! directory: a node may be running. The lock of the wallet's file keeps the two apart.

use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::time::{Duration, Instant};

use dash_args::ArgsManager;
use dash_args::paths::absolute;
use dash_coreimport::wallet::RecordDump;
use dash_coreimport::wallet::core_records::{Encryption, core_records};
use dash_params::ChainSetup;
use dashd_node::rpc::key_io_params;
use dashd_wallet::{HdDefaults, Options, ServiceConfig, WalletService};
use dashd_wallet_api::{CreateOptions, Loaded, SecretBytes, WalletError, WalletLoader};
use zeroize::Zeroizing;

use crate::Failure;
use crate::import::{
    NewDirs, Secrets, check_addresses, free, inside, inside_and_free, records_plan,
};
use crate::import_all::shown;
use crate::wallet::{Info, dump_file, line, show, write_dump};

pub(crate) const CREATE: &str = "create";
pub(crate) const CREATE_FROM_DUMP: &str = "createfromdump";
pub(crate) const WIPE_TXES: &str = "wipetxes";
pub(crate) const RECOVER: &str = "recover";

/// Core's default for `-keypool`.
const KEYPOOL: u32 = 1000;
/// Core's default for `-coinjoinrounds`, which a wallet that is only written does not use.
const COINJOIN_ROUNDS: i32 = 4;

/// How long a wallet stays unlocked, in seconds: longer than it takes to read it.
const UNLOCKED: i64 = 1_000_000;
/// The least a passphrase is hashed.
// Core: wallet/crypter.h CMasterKey::CMasterKey
const LEAST_ROUNDS: u32 = 25_000;
const TRY: Duration = Duration::from_millis(100);

/// The wallets in the chain's data directory `datadir`.
pub(crate) fn service(params: &ChainSetup, datadir: PathBuf, hd: HdDefaults) -> Arc<WalletService> {
    WalletService::offline(config(params, datadir, hd))
}

fn config(params: &ChainSetup, datadir: PathBuf, hd: HdDefaults) -> ServiceConfig {
    ServiceConfig {
        params: Arc::new(params.clone()),
        datadir,
        wallet_dir: None,
        wallet_arg_set: true,
        unsafe_sync: false,
        cross_chain: false,
        options: Arc::new(|_| Ok(Options::default())),
        // Core: wallet/wallettool.cpp:60 MakeWallet, which makes none.
        backups: Arc::default(),
        keypool: KEYPOOL,
        hd,
        hd_later: None,
        signer: String::new(),
        coinjoin_enabled: false,
        coinjoin_rounds: Arc::new(AtomicI32::new(COINJOIN_ROUNDS)),
    }
}

/// The service has the text that a node shows at its start.
pub(crate) fn refusal(error: WalletError) -> Failure {
    let text = error.to_string();
    let text = text.strip_prefix("Wallet file verification failed. ").unwrap_or(&text);
    line(text.to_owned())
}

/// The service of a command that leaves the pools of its wallet as they are.
fn unfilled(params: &ChainSetup, datadir: PathBuf) -> Arc<WalletService> {
    WalletService::offline(ServiceConfig {
        keypool: 1,
        ..config(params, datadir, HdDefaults::default())
    })
}

/// The wallet `name` if it is one of rdashd's; `None` if it is not.
pub(crate) fn load(
    name: &str,
    args: &ArgsManager,
    params: &ChainSetup,
) -> Result<Option<(Arc<WalletService>, Loaded)>, Failure> {
    let loader = unfilled(params, args.get_data_dir_net()?);
    if !loader.is_ours(name) {
        return Ok(None);
    }
    let loaded = loader.load(name, None).map_err(refusal)?;
    Ok(Some((loader, loaded)))
}

/// Shows the wallet `name` if it is one of rdashd's, and says whether it is.
pub(crate) fn info(
    name: &str,
    args: &ArgsManager,
    params: &ChainSetup,
    out: &mut dyn Write,
) -> Result<bool, Failure> {
    let Some((loader, loaded)) = load(name, args, params)? else {
        return Ok(false);
    };
    show_loaded(&*loader, loaded, out)?;
    Ok(true)
}

/// Writes the wallet `name` as Core's records if it is one of rdashd's, and says whether it is.
pub(crate) fn dump(
    name: &str,
    args: &ArgsManager,
    params: &ChainSetup,
    out: &mut dyn Write,
) -> Result<bool, Failure> {
    let Some((loader, loaded)) = load(name, args, params)? else {
        return Ok(false);
    };
    for warning in &loaded.warnings {
        eprintln!("{warning}");
    }
    let file = dump_file(args)?;
    let passphrase = unlock(&loaded)?;
    let encryption = passphrase.map(|passphrase| encrypt(passphrase.as_bytes()));
    let plan = loader.export(name).map_err(refusal)?;
    loader.unload(loaded.wallet, None).map_err(refusal)?;
    let io = key_io_params(params);
    let written = core_records(&plan, params, &io, encryption.as_ref());
    drop((plan, encryption));
    let (mut raw, notes) = written
        .map_err(|e| line(format!("The wallet cannot be written as one of Dash Core's: {e}")))?;
    // The kind of the file that is dumped, also of a legacy wallet.
    raw.network_magic = Some(params.message_start);
    write_dump(&raw, &file, out)?;
    for note in notes {
        eprintln!("Warning: {note}");
    }
    Ok(true)
}

/// Unlocks a wallet that is encrypted: with this passphrase, which is asked for.
pub(crate) fn unlock(loaded: &Loaded) -> Result<Option<SecretBytes>, Failure> {
    let mut encrypted = false;
    let read = loaded.wallet.with(&mut |ops| {
        encrypted = ops.info().unlocked_until.is_some();
        Ok(())
    });
    read.map_err(refusal)?;
    if !encrypted {
        return Ok(None);
    }
    let mut typed = Secrets::stdin().line("Passphrase of the wallet").map_err(line)?;
    let passphrase = SecretBytes::new(std::mem::take(&mut *typed));
    loaded.wallet.unlock(&passphrase, UNLOCKED, false).map_err(refusal)?;
    Ok(Some(passphrase))
}

/// A new key under `passphrase`, which takes [`TRY`] to try.
// Core: wallet/wallet.cpp CWallet::EncryptWallet
fn encrypt(passphrase: &[u8]) -> Encryption {
    let mut random = Zeroizing::new([0u8; 40]);
    let (key, salt) = random.split_first_chunk_mut::<32>().expect("40 bytes");
    dashd_random::get_strong_rand_bytes(key);
    dashd_random::get_strong_rand_bytes(salt.first_chunk_mut::<8>().expect("8 bytes"));
    // The rounds of a tenth of a second, as `rounds` of them show it.
    let measured = |rounds: u32| {
        let start = Instant::now();
        Encryption::new(passphrase, &random, rounds);
        f64::from(rounds) * TRY.as_secs_f64() / start.elapsed().as_secs_f64()
    };
    let first = measured(LEAST_ROUNDS) as u32;
    let rounds = (f64::from(first) + measured(first.max(1))) / 2.0;
    Encryption::new(passphrase, &random, (rounds as u32).max(LEAST_ROUNDS))
}

// Core: wallet/wallettool.cpp ExecuteWalletToolFunc
pub(crate) fn wipe_txes(args: &ArgsManager, params: &ChainSetup) -> Result<(), Failure> {
    let name = args.get_arg("-wallet", "")?;
    let Some((loader, loaded)) = load(&name, args, params)? else {
        return Err(line(format!("There is no wallet of rdashd's with the name \"{name}\".")));
    };
    let mut all = false;
    let wiped = loaded.wallet.with(&mut |ops| {
        let mut txids = Vec::new();
        ops.txs_ordered(&mut |tx| {
            txids.push(tx.tx.txid());
            true
        });
        all = ops.remove_txs(&txids)?.len() == txids.len();
        Ok(())
    });
    wiped.map_err(refusal)?;
    loader.unload(loaded.wallet, None).map_err(refusal)?;
    if !all {
        return Err(line("Could not properly delete transactions".to_owned()));
    }
    Ok(())
}

fn show_loaded(
    loader: &dyn WalletLoader,
    loaded: Loaded,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    for warning in &loaded.warnings {
        eprintln!("{warning}");
    }
    let mut shown = None;
    let read = loaded.wallet.with(&mut |ops| {
        let info = ops.info();
        let mut addresses = 0;
        ops.address_book(&mut |_| addresses += 1);
        shown = Some(Info {
            name: info.name,
            format: info.format,
            descriptors: info.descriptors,
            encrypted: info.unlocked_until.is_some(),
            hd: ops.hd_enabled(),
            key_pool: info.key_pool_size + info.key_pool_size_internal,
            txs: info.tx_count,
            addresses,
        });
        Ok(())
    });
    read.map_err(refusal)?;
    loader.unload(loaded.wallet, None).map_err(refusal)?;
    show(&shown.expect("the wallet was read"), out)
}

// Core: wallet/wallettool.cpp ExecuteWalletToolFunc, WalletCreate
pub(crate) fn create(
    args: &ArgsManager,
    params: &ChainSetup,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let [legacy_set, descriptors_set] = ["-legacy", "-descriptors"].map(|o| args.is_arg_set(o));
    let legacy = args.get_bool_arg("-legacy", false)?;
    let descriptors = match (descriptors_set, legacy_set) {
        (true, _) => args.get_bool_arg("-descriptors", true)?,
        (false, legacy_set) => !legacy_set,
    };
    if legacy == descriptors {
        return Err(line(
            if legacy {
                "Only one of -legacy or -descriptors can be set to true, not both"
            } else {
                "One of -legacy or -descriptors must be set to true (or omitted)"
            }
            .to_owned(),
        ));
    }
    let datadir = crate::own_data_dir(args).map_err(line)?;
    let name = args.get_arg("-wallet", "")?;
    free(&name).map_err(line)?;
    let hd = HdDefaults {
        use_hd: args.is_arg_set("-usehd").then(|| args.get_bool_arg("-usehd", true)).transpose()?,
        ..HdDefaults::default()
    };
    let loader = service(params, datadir, hd);
    let options = CreateOptions {
        descriptors,
        ..CreateOptions::default()
    };
    let dirs = NewDirs::make(args).map_err(line)?;
    let created = refuse_existing(&*loader, &name)
        .and_then(|()| loader.create(&name, options).map_err(refusal))
        .inspect_err(|_| dirs.remove());
    let created = match created {
        // The exit status is 0 all the same, as Core's.
        Err(Failure::Text(text)) => {
            eprint!("{text}");
            return Ok(());
        }
        created => created?,
    };
    writeln!(out, "Topping up keypool...")?;
    show_loaded(&*loader, created, out)
}

/// Refuses a name that leads to a file that the new wallet would write to or replace. The data
/// directories have to be there: the wallets' directory depends on them.
// Core: wallet/walletdb.cpp MakeDatabase
fn refuse_existing(loader: &dyn WalletLoader, name: &str) -> Result<(), Failure> {
    let wallets = loader.wallet_dir();
    // `join` would end the path with a slash.
    let path = if name.is_empty() {
        wallets
    } else {
        wallets.join(name)
    };
    let shown = path.display();
    // A link is not followed: one to nowhere is somebody's too.
    let is_there = |file: &Path| match std::fs::symlink_metadata(file) {
        Ok(_) => Ok(true),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(false),
        Err(e) => {
            let why = e.to_string();
            let why = why.split(" (os error").next().unwrap_or_default();
            Err(line(format!(
                "Failed to access database path '{shown}': filesystem error: symlink_status: \
                 {why} [{}]",
                file.display()
            )))
        }
    };
    is_there(&path)?;
    if path.is_file() || is_there(&path.join("wallet.dat"))? {
        return Err(line(format!(
            "Failed to create database path '{shown}'. Database already exists."
        )));
    }
    for log in ["wallet.dat-journal", "wallet.dat-wal", "wallet.dat-shm"] {
        if is_there(&path.join(log))? {
            return Err(line(format!(
                "Failed to create database path '{shown}'. It has the file {log}, which can be \
                 part of another wallet."
            )));
        }
    }
    Ok(())
}

// Core: wallet/dump.cpp CreateFromDump
pub(crate) fn create_from_dump(
    args: &ArgsManager,
    params: &ChainSetup,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let file = args.get_arg("-dumpfile", "")?;
    if file.is_empty() {
        return Err(line(
            "No dump file provided. To use createfromdump, -dumpfile=<filename> must be provided."
                .to_owned(),
        ));
    }
    let path = absolute(Path::new(&file))?;
    if !path.exists() {
        return Err(line(format!("Dump file {} does not exist.", path.display())));
    }
    let dump = RecordDump::open(&path).map_err(|e| line(e.to_string()))?;
    let format = args.get_arg("-format", &dump.format())?;
    if format.is_empty() {
        return Err(line(
            "No wallet file format provided. To use createfromdump, -format=<format> must be \
             provided."
                .to_owned(),
        ));
    }
    RecordDump::check_format(&format).map_err(|e| line(e.to_string()))?;
    if format != dump.format() {
        writeln!(
            out,
            "Warning: Dumpfile wallet format \"{}\" does not match command line specified format \
             \"{format}\".",
            dump.format()
        )?;
    }
    let datadir = crate::own_data_dir(args).map_err(line)?;
    let name = args.get_arg("-wallet", "")?;
    free(&name).map_err(line)?;
    let loader = unfilled(params, datadir);
    let dirs = NewDirs::make(args).map_err(line)?;
    let import = || -> Result<_, Failure> {
        refuse_existing(&*loader, &name)?;
        let records = dump.records().map_err(|e| line(shown(&e.to_string())))?;
        drop(dump);
        let plan = records_plan(records, params, None, Secrets::stdin());
        let plan = plan.map_err(|e| line(shown(&e)))?;
        check_addresses(&plan.import, args).map_err(line)?;
        let report = loader.import(&name, plan.import).map_err(refusal)?;
        Ok((report, plan.notes))
    };
    let (report, notes) = import().inspect_err(|_| dirs.remove())?;
    let notes = notes.iter().map(ToString::to_string);
    for warning in report.warnings.into_iter().chain(notes) {
        eprintln!("Warning: {}", shown(&warning));
    }
    Ok(())
}

/// Makes the wallet `operands` of what the wallet `-wallet` still has. No row of that one changes.
pub(crate) fn recover(
    args: &ArgsManager,
    params: &ChainSetup,
    operands: &[String],
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let [new] = operands else {
        return Err(line(format!("Usage: -wallet=<damaged wallet> {RECOVER} <new wallet>")));
    };
    let name = args.get_arg("-wallet", "")?;
    inside(&name).map_err(line)?;
    inside_and_free(new).map_err(line)?;
    let datadir = crate::own_data_dir(args).map_err(line)?;
    let loader = service(params, datadir, HdDefaults::default());
    refuse_existing(&*loader, new)?;
    let mut passphrase = || {
        let typed = Secrets::stdin().line("Passphrase of the wallet (empty if it has none)");
        typed
            .map(|mut typed| SecretBytes::new(std::mem::take(&mut *typed)))
            .map_err(WalletError::Misc)
    };
    let recovered = loader.recover(&name, &mut passphrase).map_err(refusal)?;
    for note in &recovered.notes {
        eprintln!("Warning: {note}");
    }
    let report = loader.import(new, recovered.plan).map_err(refusal)?;
    for warning in &report.warnings {
        eprintln!("Warning: {warning}");
    }
    writeln!(
        out,
        "The wallet \"{new}\" has the keys of \"{name}\". Its transactions come with the scan of \
         the chain when it is loaded for the first time."
    )?;
    Ok(())
}
