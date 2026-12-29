//! The wallets in a wallet directory of Dash Core's.

use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::{HEADER, file_of, is_berkeley_db, lock, sqlite};
use crate::netstate::{LoadError, open_regular_file};

/// What [`find`] found, sorted.
#[derive(Debug, Default)]
pub struct Found {
    /// The names Core has for the wallets: paths from the wallet directory, and the empty one for
    /// its own `wallet.dat`.
    pub wallets: Vec<PathBuf>,
    /// What did not read, and why. There can be wallets in it.
    pub unread: Vec<(PathBuf, std::io::Error)>,
}

/// The wallets that Core's `listwalletdir` lists for `wallet_dir`. If that is `the_data_dir`, those of
/// other networks are in it, and are passed over.
// Core: wallet/db.cpp:19 ListDatabases
pub fn find(wallet_dir: &Path, message_start: [u8; 4], the_data_dir: bool) -> Found {
    let mut found = Found::default();
    let mut dirs = vec![wallet_dir.to_owned()];
    while let Some(dir) = dirs.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                found.unread.push((dir, e));
                continue;
            }
        };
        let top = dir == wallet_dir;
        for entry in entries {
            let (path, kind) = match entry.and_then(|entry| Ok((entry.path(), entry.file_type()?)))
            {
                Ok(entry) => entry,
                Err(e) => {
                    found.unread.push((dir.clone(), e));
                    continue;
                }
            };
            let of = match std::fs::metadata(&path) {
                Ok(of) => of,
                // Also a link to nothing: its disk may not be there.
                Err(e) => {
                    found.unread.push((path, e));
                    continue;
                }
            };
            let name = path.strip_prefix(wallet_dir).unwrap_or(&path).to_owned();
            // Core takes a link to a directory too, and does not go into it.
            let (file, is_wallet) = if of.is_dir() {
                if top && the_data_dir && is_network(&path) {
                    continue;
                }
                let file = file_of(&path);
                let is_wallet = is_wallet(&file, message_start);
                if kind.is_dir() {
                    dirs.push(path);
                }
                (file, is_wallet)
            } else if top && of.is_file() && name == Path::new("wallet.dat") {
                // Core does not list a link, but loads it at each start.
                // Core: wallet/load.cpp:60
                found.wallets.push(PathBuf::new());
                continue;
            } else if top && kind.is_file() {
                let is_wallet = match path.extension() {
                    Some(end) if end == "bak" => Ok(false),
                    _ => is_bdb(&path),
                };
                (path, is_wallet)
            } else {
                continue;
            };
            match is_wallet {
                Ok(true) => found.wallets.push(name),
                Ok(false) => {}
                Err(e) => found.unread.push((file, e)),
            }
        }
    }
    found.wallets.sort();
    found.unread.sort_by(|(a, _), (b, _)| a.cmp(b));
    found
}

/// Whether a directory in the data directory is that of a network but mainnet.
// Core: chainparamsbase.cpp:46 CreateBaseChainParams
fn is_network(dir: &Path) -> bool {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    (["testnet3", "regtest", "devnet"].contains(&&*name) || name.starts_with("devnet-"))
        && dir.join("blocks").is_dir()
}

/// The start of a file and its size, if it is a file and has that much.
fn header(path: &Path) -> std::io::Result<Option<(Zeroizing<[u8; HEADER]>, u64)>> {
    // It can be the start of a key.
    let mut header = Zeroizing::new([0; HEADER]);
    let _alone = lock::alone();
    let mut read = || -> std::io::Result<u64> {
        let mut file = open_regular_file(path).map_err(|e| match e {
            LoadError::Io {
                source,
                ..
            } => source,
            other => std::io::Error::other(other),
        })?;
        file.read_exact(&mut *header)?;
        Ok(file.metadata()?.len())
    };
    match read() {
        Ok(size) => Ok(Some((header, size))),
        Err(e) => match e.kind() {
            ErrorKind::NotFound | ErrorKind::InvalidInput | ErrorKind::UnexpectedEof => Ok(None),
            _ => Err(e),
        },
    }
}

// Core: wallet/db.cpp:83 IsBDBFile
fn is_bdb(file: &Path) -> std::io::Result<bool> {
    Ok(header(file)?.is_some_and(|(header, size)| size >= 4096 && is_berkeley_db(&header)))
}

// Core: wallet/db.cpp:108 IsSQLiteFile
fn is_wallet(file: &Path, message_start: [u8; 4]) -> std::io::Result<bool> {
    Ok(is_bdb(file)?
        || header(file)?.is_some_and(|(header, size)| {
            size >= 512 && header.starts_with(sqlite::MAGIC) && header[68..72] == message_start
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(root: &Path, names: &[&str]) {
        let wallet = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/wallet/bdb-hd.dat");
        for name in names {
            let file = root.join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::copy(&wallet, file).unwrap();
        }
    }

    #[test]
    fn other_networks_are_passed_over_in_the_data_directory_alone() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        put(root, &["regtest/wallet.dat", "regtest/lost/wallet.dat", "team/savings/wallet.dat"]);
        put(root, &["devnet/wallet.dat", "devnet-x/wallet.dat", "devnetx/wallet.dat"]);
        for name in ["regtest", "team", "devnet", "devnet-x", "devnetx"] {
            std::fs::create_dir(root.join(name).join("blocks")).unwrap();
        }
        let found = |the_data_dir| {
            let found = find(root, [0; 4], the_data_dir);
            assert!(found.unread.is_empty());
            found.wallets
        };
        assert_eq!(found(true), ["devnetx", "team/savings"].map(Path::new));
        assert_eq!(found(false).len(), 6);
    }

    #[cfg(unix)]
    #[test]
    fn what_does_not_open_is_told() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        put(root, &["a/wallet.dat", "b/wallet.dat", "c.dat"]);
        std::os::unix::fs::symlink("a/wallet.dat", root.join("wallet.dat")).unwrap();
        std::os::unix::fs::symlink("nothing", root.join("link")).unwrap();
        for name in ["b/wallet.dat", "c.dat"] {
            std::fs::set_permissions(root.join(name), std::fs::Permissions::from_mode(0o0))
                .unwrap();
        }
        if std::fs::File::open(root.join("c.dat")).is_ok() {
            eprintln!("root reads every file: not tested");
            return;
        }
        let found = find(root, [0; 4], false);
        assert_eq!(found.wallets, ["", "a"].map(Path::new));
        let unread: Vec<_> = found.unread.iter().map(|(path, _)| path.as_path()).collect();
        assert_eq!(unread, ["b/wallet.dat", "c.dat", "link"].map(|name| root.join(name)));
    }
}
