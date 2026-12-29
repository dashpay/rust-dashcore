//! Core's wallets: `wallet.dat` files and `dumpwallet` text (WL3; US-IMP-03 to 06 and 13).
//!
//! - [`read_file`] reads the records out of a wallet file: SQLite for descriptor wallets, Berkeley
//!   DB for legacy ones, or the text `dash-wallet dump` writes of either.
//! - [`record`] decodes one record of either container.
//! - [`CoreWallet::load`] assembles them as Core does when it loads a wallet, and
//!   [`CoreWallet::unlock`] decrypts what is encrypted. Its [`Report`] lists every record that has
//!   no place in the result.
//! - [`dump`] reads `dumpwallet`'s text, and [`read`] a file of any of these kinds.
//! - [`RawWallet::write_dump`] writes what `dash-wallet dump` does.
//! - [`plan`] turns either into what the node's wallet service imports, and [`phrase`] makes that of
//!   a recovery phrase. [`core_records`] goes the other way.
//!
//! Nothing here changes a wallet: that is the service's part.
//!
//! # Secrets
//!
//! Every type that holds a secret, encrypted or not, clears it on drop and redacts it in `Debug`, no
//! error quotes a file's bytes, and nothing is logged. What SQLite and the file cache keep of a
//! file is theirs.

use std::fs::File;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

use bitcoin_hashes::{HashEngine as _, sha256};
use zeroize::Zeroizing;

mod bdb;
pub mod core_records;
mod crypter;
pub mod dump;
pub mod find;
mod load;
mod lock;
pub mod migrate;
pub mod phrase;
pub mod plan;
pub mod record;
mod record_dump;
mod sqlite;

pub use crypter::{KeyBytes, MasterKeyRecord, SecretBytes};
pub use load::{
    AddressEntry, CoinJoinState, CoreWallet, Descriptor, DescriptorKey, LegacyKeys, Reason, Report,
    StoredKey, UnlockError, Unmapped, flags,
};

pub use record_dump::{RecordDump, RecordDumpError};

use crate::netstate::{LoadError, open_regular_file};

/// The start of a file that tells what it is: SQLite's file header, and the first bytes of its
/// first page. Every file of either kind is longer.
const HEADER: usize = 105;
/// The largest wallet file read; decoding one takes about three times its size in memory.
const MAX_FILE: u64 = 1 << 30;
/// SQLite may read this far past the end of a damaged file that it has as bytes.
const PADDING: usize = 20;
/// Bounds what small records cost in memory beyond their bytes.
const MAX_RECORDS: usize = 4_000_000;
const TOO_MANY_RECORDS: &str = "it has too many records";
/// The most notes kept about a wallet; the rest are counted.
const MAX_NOTES: usize = 10_000;

/// A database key and its value. Either may hold a secret.
pub type RawRecord = (SecretBytes, SecretBytes);

/// The records of a wallet file, in the database's order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawWallet {
    /// The network's message start, which SQLite wallets record and Berkeley DB ones do not.
    pub network_magic: Option<[u8; 4]>,
    pub records: Vec<RawRecord>,
}

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error(transparent)]
    File(#[from] LoadError),
    #[error("not a Dash Core wallet file")]
    NotAWallet,
    #[error(transparent)]
    Dump(#[from] dump::DumpError),
    #[error(transparent)]
    RecordDump(#[from] RecordDumpError),
    #[error("the wallet file is larger than {0} bytes")]
    TooLarge(u64),
    #[error("the wallet is open in another program; close it there first")]
    InUse,
    /// Core locks the directory of a Berkeley DB wallet, and not the wallet.
    #[error("a wallet in {} is open in another program; close it there first", .0.display())]
    DirectoryInUse(PathBuf),
    #[error("whether a wallet in {} is open cannot be told: {source}", .dir.display())]
    DirectoryLock {
        dir: PathBuf,
        source: std::io::Error,
    },
    #[error("the file changed while it was read; close any program that uses it first")]
    Changed,
    #[error("the wallet was not closed cleanly; open and close it in Dash Core once")]
    UncleanShutdown,
    #[error("the wallet file does not read: {0}")]
    Container(String),
    #[error("record {position} ({kind}) is damaged: {reason}")]
    Corrupt {
        kind: String,
        position: usize,
        reason: String,
    },
    #[error("record {0} has the key of an earlier one")]
    DuplicateRecord(usize),
    #[error("the wallet needs version {0} of the wallet format")]
    TooNew(i32),
    #[error("the wallet uses features this version does not know (flags {0:#x})")]
    UnknownFlags(u64),
    #[error(
        "a descriptor wallet with a legacy record ({0}); Dash Core refuses it as tampered with"
    )]
    LegacyRecord(String),
    #[error("the wallet has a descriptor that does not read")]
    UnknownDescriptor,
    #[error("the wallet has a key of a descriptor that is not there")]
    KeyWithoutDescriptor,
    #[error("the wallet's active descriptor is not there")]
    MissingActiveDescriptor,
    /// A plain secret beside a master key, or an encrypted one without. Dash Core loads some of
    /// these wallets, and can never unlock them.
    #[error("some of the wallet's secrets are encrypted and some are not")]
    MixedEncryption,
    #[error("only one of the wallet and its HD chain is encrypted")]
    HdChainEncryption,
}

/// What a wallet can come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A wallet's records, for [`CoreWallet::load`].
    Records(RawWallet),
    /// What `dumpwallet` wrote.
    Dump(dump::WalletDump),
}

/// Reads a wallet in any form Dash Core gives it: what [`read_file`] takes, or the text of
/// `dash-wallet dump` or `dumpwallet`.
pub fn read(path: &Path) -> Result<Source, WalletError> {
    match read_file(path) {
        Ok(raw) => Ok(Source::Records(raw)),
        // `dumpwallet` starts with a comment; `importwallet` does not ask for it.
        Err(WalletError::NotAWallet) if !path.is_dir() => {
            let mut file = open_regular_file(path)?;
            let text = read_whole(&mut file, path)?;
            if text.starts_with(record_dump::MAGIC) {
                let dump = RecordDump::new(text)?;
                let records = dump.records()?;
                RecordDump::check_format(&dump.format())?;
                return Ok(Source::Records(records));
            }
            match dump::parse(&text) {
                Err(dump::DumpError::NotADump) => Err(WalletError::NotAWallet),
                dump => Ok(Source::Dump(dump?)),
            }
        }
        Err(error) => Err(error),
    }
}

/// The file of a wallet that is named by it or by its directory.
pub fn file_of(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.join("wallet.dat")
    } else {
        path.to_path_buf()
    }
}

/// The SHA-256 of what [`read`] reads, as `sha256sum` shows it.
pub fn sha256_of(path: &Path) -> Result<String, WalletError> {
    let path = file_of(path);
    let _alone = lock::alone();
    let file = open_regular_file(&path)?;
    if file_size(&file, &path)? > MAX_FILE {
        return Err(WalletError::TooLarge(MAX_FILE));
    }
    // The limit is also that of a file that grows meanwhile.
    let mut file = file.take(MAX_FILE);
    let mut engine = sha256::Hash::engine();
    let mut part = Zeroizing::new([0; 1 << 16]);
    loop {
        match file.read(&mut *part) {
            Ok(0) => {
                let hash = sha256::Hash::from_engine(engine).to_byte_array();
                return Ok(hash.iter().map(|byte| format!("{byte:02x}")).collect());
            }
            Ok(n) => engine.input(&part[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(source) => return Err(io_error(&path, source)),
        }
    }
}

/// Reads the records of a wallet: a file, or the directory that has it as `wallet.dat`.
pub fn read_file(path: &Path) -> Result<RawWallet, WalletError> {
    let path = file_of(path);
    let _alone = lock::alone();
    // The start of a dump can be a key.
    let mut header = Zeroizing::new([0u8; HEADER]);
    let mut file = open_regular_file(&path)?;
    match file.read_exact(&mut *header) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(WalletError::NotAWallet);
        }
        Err(source) => return Err(io_error(&path, source)),
    }
    let sqlite = header.starts_with(sqlite::MAGIC);
    if !sqlite && !is_berkeley_db(&header) {
        return Err(WalletError::NotAWallet);
    }
    let size = file_size(&file, &path)?;
    // Core: wallet/db.cpp:92, :116
    let least = if sqlite {
        512
    } else {
        4096
    };
    if size < least {
        return Err(WalletError::NotAWallet);
    }
    if size > MAX_FILE {
        return Err(WalletError::TooLarge(MAX_FILE));
    }
    if sqlite {
        return sqlite::read(&path, file);
    }
    let mut wallet = lock::Locked::open(&path)?;
    bdb::read(&read_whole(&mut wallet.file, &path)?)
}

fn file_size(file: &File, path: &Path) -> Result<u64, WalletError> {
    Ok(file.metadata().map_err(|source| io_error(path, source))?.len())
}

/// The size of a file, and the times that a write to it changes.
fn stamp(file: &File) -> std::io::Result<(u64, impl PartialEq + use<>)> {
    let data = file.metadata()?;
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;
        (data.ctime(), data.ctime_nsec())
    };
    #[cfg(not(unix))]
    let changed = ();
    Ok((data.len(), (data.modified()?, changed)))
}

/// All of `file`, as it was at one time. [`PADDING`] zeros follow it in memory.
fn read_whole(file: &mut File, path: &Path) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let io = |source| io_error(path, source);
    let before = stamp(file).map_err(io)?;
    let (size, _) = before;
    if size > MAX_FILE {
        return Err(WalletError::TooLarge(MAX_FILE));
    }
    // Filled in place, so growing leaves no copy behind.
    let size = size as usize;
    let mut bytes = Zeroizing::new(vec![0; size + PADDING]);
    file.rewind().and_then(|()| file.read_exact(&mut bytes[..size])).map_err(io)?;
    bytes.truncate(size);
    if before != stamp(file).map_err(io)? {
        return Err(WalletError::Changed);
    }
    Ok(bytes)
}

/// Reads the records of a legacy wallet from the bytes of its Berkeley DB file.
pub fn read_berkeley_db(file: &[u8]) -> Result<RawWallet, WalletError> {
    bdb::read(file)
}

fn io_error(path: &Path, source: std::io::Error) -> WalletError {
    WalletError::File(LoadError::Io {
        path: PathBuf::from(path),
        source,
    })
}

/// A Berkeley DB btree, of either byte order.
// Core: wallet/db.cpp IsBDBFile
fn is_berkeley_db(header: &[u8; HEADER]) -> bool {
    let magic: [u8; 4] = *header[12..].first_chunk().expect("it is longer");
    u32::from_le_bytes(magic) == bdb::BTREE_MAGIC || u32::from_be_bytes(magic) == bdb::BTREE_MAGIC
}
