//! The commands of `dash-wallet` that only read: `info` and `dump`, over the wallet files of Dash
//! Core, with its texts and exit status (US-WAL-11). Those of a wallet of rdashd are in [`own`].
//!
//! The file is opened read-only; Core's own tool leaves a `db.log` beside a Berkeley DB wallet.
//! What else differs from Core:
//! - A wallet that Core did not close, one with keys that cannot be used (one that is damaged, a
//!   descriptor's among them, one of a descriptor that is not there, plain ones beside a master
//!   key) and one of an extreme size are refused, with a text of this program's. Core shows some
//!   of these, says of others that another process uses them, or crashes. A wallet with more than
//!   one fault can be refused for another of them than Core names.
//! - `info` shows a wallet whose cache of a descriptor's keys is damaged, with a warning; Core
//!   takes it for one in use. It does not check governance objects, and a record of
//!   a key pool or of a key's birth that has no public key is damaged; Core takes it as it is.
//! - `dump` does not write through a dangling link. It checks that everything was written, and
//!   removes the file when it was not.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{ErrorKind, Read as _, Write};
use std::path::{Path, PathBuf};

use dash_args::ArgsManager;
use dash_args::paths::absolute;
use dash_coreimport::wallet::{CoreWallet, RawWallet, WalletError, file_of, read_file};
use dash_params::ChainSetup;
use dash_signing::key_io::decode_destination;
use dashd_node::rpc::key_io_params;
use zeroize::Zeroizing;

use crate::{Failure, own};

pub(crate) const INFO: &str = "info";
pub(crate) const DUMP: &str = "dump";

const DUMP_WARNING: &str = "The dumpfile may contain private keys. To ensure the safety of your \
                            Bitcoin, do not share the dumpfile.";

// Core: wallet/wallettool.cpp ExecuteWalletToolFunc
pub(crate) fn run(
    command: &str,
    args: &ArgsManager,
    params: &ChainSetup,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let name = args.get_arg("-wallet", "")?;
    let wallets = wallet_dir(args)?;
    // `join` would end the path with a slash.
    let path = if name.is_empty() {
        wallets
    } else {
        wallets.join(&name)
    };
    let own = match command {
        DUMP => own::dump,
        _ => own::info,
    };
    if own(&name, args, params, out)? {
        return Ok(());
    }
    let raw = open(&path, params.message_start).map_err(line)?;
    if command == DUMP {
        write_dump(&raw, &dump_file(args)?, out)
    } else {
        info(&raw, &name, params, out)
    }
}

pub(crate) fn line(text: String) -> Failure {
    Failure::Text(text + "\n")
}

// Core: wallet/walletutil.cpp GetWalletDir; the tool has no -walletdir.
fn wallet_dir(args: &ArgsManager) -> Result<PathBuf, Failure> {
    let net = args.get_data_dir_net()?;
    let wallets = net.join("wallets");
    Ok(if wallets.is_dir() {
        wallets
    } else {
        net
    })
}

// Core: wallet/walletdb.cpp MakeDatabase
fn open(path: &Path, message_start: [u8; 4]) -> Result<RawWallet, String> {
    let failed = |why: &str| format!("Failed to load database path '{}'. {why}", path.display());
    const UNRECOGNIZED: &str = "Data is not in recognized format.";
    if let Err(e) = path.symlink_metadata() {
        return Err(match e.kind() {
            ErrorKind::NotFound | ErrorKind::NotADirectory => failed("Path does not exist."),
            _ => format!("Failed to access database path '{}': {e}", path.display()),
        });
    }
    if path.is_dir() && !path.join("wallet.dat").exists() || is_other_database(path, message_start)
    {
        return Err(failed(UNRECOGNIZED));
    }
    read_file(path).map_err(|e| match e {
        // Core only knows a file for a wallet's once it has read its start.
        WalletError::NotAWallet | WalletError::File(_) => failed(UNRECOGNIZED),
        // Core: wallet/bdb.cpp BerkeleyEnvironment::Open
        WalletError::DirectoryInUse(dir)
        | WalletError::DirectoryLock {
            dir,
            ..
        } => {
            // Core: util/fs.h quoted
            let dir = dir.display().to_string().replace('&', "&&").replace('"', "&\"");
            format!("Error initializing wallet database environment \"{dir}\"!")
        }
        // Core: wallet/sqlite.cpp SQLiteDatabase::Open
        WalletError::InUse => "SQLiteDatabase: Unable to obtain an exclusive lock on the \
                               database, is it being used by another instance of Dash Core?\n"
            .to_owned(),
        e => failed(&format!("{e}.")),
    })
}

/// Whether an SQLite file is at `path` that Core does not take for a wallet: it knows one by its
/// directory, and one of another network not at all.
// Core: wallet/db.cpp IsSQLiteFile
fn is_other_database(path: &Path, message_start: [u8; 4]) -> bool {
    let file = file_of(path);
    // The start of a dump can be a key.
    let mut header = Zeroizing::new([0; 72]);
    let is_sqlite = file.is_file()
        && File::open(file).is_ok_and(|mut file| file.read_exact(&mut *header).is_ok())
        && header.starts_with(b"SQLite format 3\0");
    is_sqlite && (!path.is_dir() || header[68..] != message_start)
}

/// Where `-dumpfile` says, if nothing is there.
// Core: wallet/dump.cpp DumpWallet
pub(crate) fn dump_file(args: &ArgsManager) -> Result<PathBuf, Failure> {
    let file = args.get_arg("-dumpfile", "")?;
    if file.is_empty() {
        return Err(line(
            "No dump file provided. To use dump, -dumpfile=<filename> must be provided.".into(),
        ));
    }
    let path = absolute(Path::new(&file))?;
    // A link that leads nowhere is something too.
    match path.symlink_metadata() {
        Ok(_) => Err(already_there(&path)),
        Err(e) if e.kind() == ErrorKind::NotFound && path.parent().is_some_and(Path::is_dir) => {
            Ok(path)
        }
        Err(_) => Err(cannot_open(&path)),
    }
}

fn cannot_open(path: &Path) -> Failure {
    line(format!("Unable to open {} for writing", path.display()))
}

fn already_there(path: &Path) -> Failure {
    line(format!(
        "File {} already exists. If you are sure this is what you want, move it out of the way \
         first.",
        path.display()
    ))
}

// Core: wallet/dump.cpp DumpWallet
pub(crate) fn write_dump(raw: &RawWallet, path: &Path, out: &mut dyn Write) -> Result<(), Failure> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // Core sets the process's umask to this.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut dump = options.open(path).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => already_there(path),
        _ => cannot_open(path),
    })?;
    if let Err(e) = raw.write_dump(&mut dump).and_then(|()| dump.sync_all()) {
        drop(dump);
        let removed = std::fs::remove_file(path);
        let left = removed.err().map(|_| "; remove what is there of it").unwrap_or_default();
        return Err(line(format!("Unable to write {}: {e}{left}", path.display())));
    }
    Ok(writeln!(out, "{DUMP_WARNING}")?)
}

/// Core's text if it refuses the wallet too, and else the reader's.
fn load_error(name: &str, error: &WalletError) -> Failure {
    let why = match error {
        WalletError::Corrupt {
            kind,
            ..
        } if !matches!(&kind[..], "walletdescriptorkey" | "walletdescriptorckey" | "flags") => {
            ": Wallet corrupted"
        }
        WalletError::UnknownFlags(_) | WalletError::HdChainEncryption => ": Wallet corrupted",
        WalletError::TooNew(_) => ": Wallet requires newer version of Dash Core",
        WalletError::LegacyRecord(_) | WalletError::UnknownDescriptor => "",
        e => return line(format!("Error loading {name}: {e}")),
    };
    Failure::Text(format!("Error loading {name}{why}"))
}

// Core: wallet/wallettool.cpp MakeWallet
fn info(
    raw: &RawWallet,
    name: &str,
    params: &ChainSetup,
    out: &mut dyn Write,
) -> Result<(), Failure> {
    let wallet = CoreWallet::load(raw).map_err(|e| load_error(name, &e))?;
    let mut damaged = wallet.report.unmapped.iter().filter(|record| record.core_warns()).peekable();
    let some_damaged = damaged.peek().is_some();
    // Core: wallet/walletdb.cpp WalletBatch::LoadWallet
    if damaged.any(|record| record.kind == "tx") {
        eprint!(
            "Error reading {name}! Some transaction data might be missing or incorrect. Wallet \
             requires a rescan."
        );
    } else if some_damaged {
        eprint!(
            "Error reading {name}! All keys read correctly, but transaction data or address book \
             entries might be missing or incorrect."
        );
    }
    let (hd, key_pool) = keys(&wallet);
    // Core has a place for each before it looks at the transaction.
    let tx =
        |key: &'_ [u8]| -> Option<[u8; 32]> { key.strip_prefix(b"\x02tx")?.first_chunk().copied() };
    let txs: BTreeSet<_> = raw.records.iter().filter_map(|(key, _)| tx(key.expose())).collect();
    let shown = Info {
        name: name.to_owned(),
        format: raw.format(),
        descriptors: wallet.is_descriptor_wallet(),
        encrypted: wallet.is_encrypted(),
        hd,
        key_pool,
        txs: txs.len(),
        addresses: addresses(&wallet, params),
    };
    show(&shown, out)
}

pub(crate) struct Info {
    pub(crate) name: String,
    pub(crate) format: &'static str,
    pub(crate) descriptors: bool,
    pub(crate) encrypted: bool,
    pub(crate) hd: bool,
    pub(crate) key_pool: u32,
    pub(crate) txs: usize,
    pub(crate) addresses: usize,
}

// Core: wallet/wallettool.cpp WalletShowInfo
pub(crate) fn show(info: &Info, out: &mut dyn Write) -> Result<(), Failure> {
    let yes = |yes| {
        if yes {
            "yes"
        } else {
            "no"
        }
    };
    write!(
        out,
        "Wallet info\n===========\nName: {}\nFormat: {}\nDescriptors: {}\nEncrypted: {}\n\
         HD (hd seed available): {}\nKeypool Size: {}\nTransactions: {}\nAddress Book: {}\n",
        info.name,
        info.format,
        yes(info.descriptors),
        yes(info.encrypted),
        yes(info.hd),
        info.key_pool,
        info.txs,
        info.addresses,
    )?;
    Ok(())
}

/// The size of Core's address book. Each record of an address that does not read, or is another
/// network's, has a place of its own there.
// Core: script/standard.h CNoDestination, all of which are less than each other
fn addresses(wallet: &CoreWallet, params: &ChainSetup) -> usize {
    let key_io = key_io_params(params);
    let mut known = BTreeSet::new();
    let mut others = 0;
    for (address, entry) in &wallet.address_book {
        let address = std::str::from_utf8(address).ok();
        if let Some(destination) = address.and_then(|text| decode_destination(text, &key_io)) {
            known.insert(destination.script());
        } else {
            let one_each = [entry.label.is_some(), entry.purpose.is_some(), entry.used];
            others +=
                one_each.into_iter().filter(|has| *has).count() + entry.receive_requests.len();
        }
    }
    known.len() + others
}

/// Whether all of the wallet's new addresses come from a seed, and how many are made ahead.
// Core: wallet/wallet.cpp IsHDEnabled and GetKeyPoolSize
fn keys(wallet: &CoreWallet) -> (bool, u32) {
    if !wallet.is_descriptor_wallet() {
        return (wallet.legacy.hd_chain.is_some(), wallet.legacy.pool.len() as u32);
    }
    let active: BTreeSet<_> =
        wallet.active_external.iter().chain(&wallet.active_internal).collect();
    let mut keys = (!active.is_empty(), 0u32);
    for id in active {
        // A wallet whose active descriptor is missing does not load.
        let descriptor = &wallet.descriptors[id].record;
        // Only a range has the star.
        keys.0 &= descriptor.text.contains('*');
        keys.1 = keys.1.wrapping_add(descriptor.range.1.wrapping_sub(descriptor.next_index) as u32);
    }
    keys
}
