//! Wallet names and the directories behind them.

use std::ffi::OsString;
#[cfg(not(windows))]
use std::fs::canonicalize;
use std::fs::{self, FileType};
use std::io;
use std::path::{Path, PathBuf, is_separator};

use dash_args::strencodings::quoted;
#[cfg(windows)]
use dashd_store::flatfile::canonicalize;

use crate::db::{FileError, Format, Status, Storage, data_file, is_missing};

/// The directory of the wallets when `-walletdir` is not set.
// Core: wallet/walletutil.cpp:21-27
pub(super) fn default_wallet_dir(datadir: &Path) -> PathBuf {
    let wallets = datadir.join("wallets");
    if wallets.is_dir() {
        return wallets;
    }
    datadir.to_owned()
}

/// Core's checks of `-walletdir`, and its canonical path.
// Core: wallet/load.cpp:33-51
pub(super) fn check_wallet_dir(dir: &Path) -> Result<PathBuf, FileError> {
    let refused =
        |why: &str| FileError::other(format!("Specified -walletdir \"{}\" {why}", dir.display()));
    let canonical = canonicalize(dir).map_err(|_| refused("does not exist"))?;
    if !canonical.is_dir() {
        return Err(refused("is not a directory"));
    }
    if !dir.is_absolute() {
        return Err(refused("is a relative path"));
    }
    Ok(canonical)
}

/// The path of the wallet `name`, which does not have to exist.
// Core: util/fs.cpp:34 AbsPathJoin
pub(super) fn join(wallet_dir: &Path, name: &str) -> PathBuf {
    if name.is_empty() {
        // `join` would end the path with a separator.
        return wallet_dir.to_owned();
    }
    wallet_dir.join(name)
}

/// What tells two paths apart in Core on a POSIX system, where `fs::path` passes over a repeated separator but not
/// over a `.`, as [`Path`] does.
pub(super) fn compared(path: OsString) -> Vec<u8> {
    let mut path = path.into_encoded_bytes();
    path.dedup_by(|a, b| [*a, *b] == *b"//");
    path
}

/// Checks that the wallet `name` may be at its path, and says whether something is there.
// Core: wallet/wallet.cpp:3211 MakeWalletDatabase
pub(super) fn check_path(wallet_dir: &Path, name: &str) -> Result<bool, FileError> {
    let path = join(wallet_dir, name);
    let kind = match fs::symlink_metadata(&path) {
        Ok(meta) => meta.file_type(),
        Err(e) if is_missing(&e) => return Ok(false),
        Err(e) => return Err(FileError::filesystem("symlink_status", &e, &path)),
    };
    let is_file_name = !name.contains(is_separator);
    let allowed =
        kind.is_dir() || (kind.is_symlink() && path.is_dir()) || (kind.is_file() && is_file_name);
    if !allowed {
        return Err(FileError::other(format!(
            "Invalid -wallet path '{name}'. -wallet path should point to a directory where \
             wallet.dat and database/log.?????????? files can be stored, a location where such a \
             directory could be created, or (for backwards compatibility) the name of an existing \
             data file in -walletdir ({})",
            quoted(&wallet_dir.to_string_lossy())
        )));
    }
    Ok(true)
}

/// [`check_path`] for a wallet that has to exist; its path.
// Core: wallet/walletdb.cpp:1324
pub(super) fn existing(wallet_dir: &Path, name: &str) -> Result<PathBuf, FileError> {
    let exists = check_path(wallet_dir, name)?;
    let path = join(wallet_dir, name);
    if !exists {
        return Err(FileError::new(
            Status::NotFound,
            format!("Failed to load database path '{}'. Path does not exist.", path.display()),
        ));
    }
    Ok(path)
}

/// The names of the wallets of this program under `wallet_dir`, sorted.
// Core: wallet/db.cpp:19 ListDatabases
pub(super) fn list(storage: &Storage, wallet_dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut dirs = vec![wallet_dir.to_owned()];
    while let Some(dir) = dirs.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::info!("ListDatabases: {e} {} -- skipping.", dir.display());
                continue;
            }
        };
        for entry in entries {
            let scanned = entry.and_then(|entry| Ok((entry.path(), entry.file_type()?)));
            let (path, kind) = match scanned {
                Ok(scanned) => scanned,
                Err(e) => {
                    tracing::info!("ListDatabases: {e} {}", dir.display());
                    continue;
                }
            };
            match is_wallet(storage, wallet_dir, &path, kind) {
                Ok(true) if kind.is_file() => names.push(String::new()),
                Ok(true) => {
                    let name = path.strip_prefix(wallet_dir).unwrap_or(&path);
                    names.push(name.to_string_lossy().into_owned());
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::info!("ListDatabases: Error scanning {}: {e}", path.display());
                    continue;
                }
            }
            if kind.is_dir() {
                dirs.push(path);
            }
        }
    }
    names.sort();
    names
}

/// Whether `path` is a wallet's directory, or the unnamed wallet's file.
fn is_wallet(
    storage: &Storage,
    wallet_dir: &Path,
    path: &Path,
    kind: FileType,
) -> io::Result<bool> {
    let file = if kind.is_file() {
        if path != data_file(wallet_dir) {
            return Ok(false);
        }
        path.to_owned()
    } else if kind.is_dir() || path.is_dir() {
        data_file(path)
    } else {
        return Ok(false);
    };
    Ok(storage.format(&file)? == Format::Ours)
}
