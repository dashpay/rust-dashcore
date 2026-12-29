//! What a data file is, told by its first bytes, and the database files this process has open.

use std::fs::{self, File, Metadata};
use std::io::{self, Read as _};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use dash_params::{ChainSetup, Network};

/// The application ids of a network's wallet files, in the byte order of the file.
#[derive(Clone, Copy)]
pub(super) struct AppIds {
    pub ours: [u8; 4],
    /// The network's message start.
    // Core: wallet/sqlite.cpp:327
    core: [u8; 4],
}

impl AppIds {
    pub fn new(params: &ChainSetup) -> AppIds {
        let network = match params.network {
            Network::Main => 1,
            Network::Testnet3 => 2,
            Network::Devnet => 3,
            Network::Regtest => 4,
        };
        AppIds {
            ours: [b'R', b'D', b'W', network],
            core: params.message_start,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Missing,
    /// Empty, or zeros where the header would be.
    Blank,
    Ours,
    Core,
    Unknown,
}

#[cfg(not(windows))]
pub(super) type FileId = (u64, u64);
#[cfg(windows)]
pub(super) type FileId = (u64, u128);

/// [`file_id`] of a file that is open.
#[cfg(unix)]
pub(super) fn id_of(file: &File) -> Option<FileId> {
    file.metadata().ok().map(|meta| (meta.dev(), meta.ino()))
}

#[cfg(windows)]
pub(super) fn id_of(file: &File) -> Option<FileId> {
    dashd_store::flatfile::file_id(file).ok()
}

/// The database files that are open. Closing any descriptor of a file drops this process's locks
/// on it, SQLite's too, so one that is listed here is not opened to look at it. None is a file that
/// has no number on its system.
static OPEN: Mutex<Vec<Option<FileId>>> = Mutex::new(Vec::new());

/// An entry of [`OPEN`].
pub(super) struct OpenFile(Option<FileId>);

impl OpenFile {
    pub fn new(path: &Path) -> io::Result<OpenFile> {
        let id = file_id(path, &fs::metadata(path)?);
        OPEN.lock().unwrap_or_else(PoisonError::into_inner).push(id);
        Ok(OpenFile(id))
    }

    pub fn is(&self, file: &File) -> bool {
        is_same(self.0, id_of(file))
    }

    /// Whether the file is still the one that `path` names, which is not opened for that.
    pub fn has_name(&self, path: &Path) -> bool {
        fs::metadata(path).is_ok_and(|meta| is_same(self.0, file_id(path, &meta)))
    }
}

/// Whether two files are one. One without a number may be any other.
pub(super) fn is_same(a: Option<FileId>, b: Option<FileId>) -> bool {
    a.is_some() && a == b
}

/// Runs `f`, which opens the file `path` and closes it, unless that is a database that is open.
/// None is opened meanwhile: every load waits for `f`.
pub(super) fn unless_open<T>(path: &Path, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
    let id = file_id(path, &fs::metadata(path)?);
    let busy = |text| Err(io::Error::new(io::ErrorKind::ResourceBusy, text));
    if id.is_some() && open.contains(&id) {
        return busy("A loaded wallet uses it");
    }
    // One without a number may be any other.
    if open.iter().any(|other| other.is_none() || id.is_none()) {
        return busy(
            "A loaded wallet may use it, as a file system here does not number its files. Unload \
             the other wallets first",
        );
    }
    f()
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = open.iter().position(|id| *id == self.0) {
            open.swap_remove(at);
        }
    }
}

/// What the file `path` is on its system. `meta` is its metadata.
#[cfg(unix)]
pub(super) fn file_id(_path: &Path, meta: &Metadata) -> Option<FileId> {
    Some((meta.dev(), meta.ino()))
}

/// What the file `path` is on its system, which its metadata does not say here. Opened without any
/// access, which a database that is open allows too. A directory has one as well.
#[cfg(windows)]
pub(super) fn file_id(path: &Path, _meta: &Metadata) -> Option<FileId> {
    use std::os::windows::fs::OpenOptionsExt as _;

    let mut options = File::options();
    options.access_mode(0).custom_flags(super::fs::FILE_FLAG_BACKUP_SEMANTICS);
    id_of(&options.open(path).ok()?)
}

const MAGIC: &[u8] = b"SQLite format 3\0";

/// Whether `error` means that there is no such file.
// Core: `std::filesystem::status` says `not_found` for ENOENT and ENOTDIR.
pub(crate) fn is_missing(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory)
}

// Core: wallet/db.cpp:83 IsBDBFile, :108 IsSQLiteFile
pub(super) fn format(path: &Path, ids: AppIds) -> io::Result<Format> {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if is_missing(&e) => return Ok(Format::Missing),
        Err(e) => return Err(e),
    };
    if !meta.is_file() {
        return Ok(Format::Unknown);
    }
    let open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
    if file_id(path, &meta).is_some_and(|id| open.contains(&Some(id))) {
        return Ok(Format::Ours);
    }
    let Ok(file) = File::open(path) else {
        return Ok(Format::Unknown);
    };
    format_of(&file, ids)
}

/// [`format()`] of a regular file, read from its start.
pub(super) fn format_of(file: &File, ids: AppIds) -> io::Result<Format> {
    let len = file.metadata()?.len();
    let mut header = Vec::with_capacity(72);
    file.take(72).read_to_end(&mut header)?;
    if header.iter().all(|byte| *byte == 0) {
        return Ok(Format::Blank);
    }
    let bdb_magic = header.get(12..16);
    if len >= 4096
        && [[0x62, 0x31, 0x05, 0x00], [0x00, 0x05, 0x31, 0x62]]
            .iter()
            .any(|magic| bdb_magic == Some(magic))
    {
        return Ok(Format::Core);
    }
    if len < 512 || !header.starts_with(MAGIC) {
        return Ok(Format::Unknown);
    }
    let id = header.get(68..72);
    Ok(if id == Some(&ids.ours) {
        Format::Ours
    } else if id == Some(&ids.core) {
        Format::Core
    } else {
        Format::Unknown
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_number_says_that_two_files_are_one() {
        let [file, other] = [(); 2].map(|()| tempfile::tempfile().expect("a file under TMPDIR"));
        assert!(is_same(id_of(&file), id_of(&file)));
        assert!(!is_same(id_of(&other), id_of(&file)));
        assert!(!is_same(None, id_of(&file)));
        assert!(!is_same(None, None));
    }
}
