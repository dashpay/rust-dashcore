mod replace;

use std::collections::BTreeMap;
use std::fs::{self, DirEntry, File, TryLockError};
use std::io::{self, Read as _, Seek as _};
use std::path::{self, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use dash_args::strencodings::quoted;
use dash_params::ChainSetup;
use dashd_random::get_rand_bytes;
use rusqlite::backup::{Backup, StepResult};
use rusqlite::ffi::{self, SQLITE_BUSY};
use rusqlite::types::ToSqlOutput;
use rusqlite::{Connection, ErrorCode, OpenFlags, Transaction};

use super::file::{
    self, AppIds, FileId, Format, OpenFile, id_of, is_missing, is_same, unless_open,
};
use super::fs::{
    WalletFs, has_other_name, is_in_use, is_sole, keep_sole, keep_unused, lock_file, open_regular,
    open_sole,
};
use super::migrate::{MigrateError, apply, known_versions, migrate};
use super::tables::TableSet;
use crate::keys::StoredKeys;

pub(crate) use replace::Beside;

/// Why a wallet's file could not be opened or made, with Core's text where Core has one.
#[derive(Debug, thiserror::Error)]
#[error("{text}")]
pub(crate) struct FileError {
    pub status: Status,
    pub text: String,
}

/// What a caller tells apart of Core's `DatabaseStatus`.
// Core: wallet/db.h:246
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    NotFound,
    /// A Dash Core wallet.
    Core,
    BadFormat,
    /// `FAILED_ALREADY_EXISTS`.
    Exists,
    /// `FAILED_INVALID_BACKUP_FILE`.
    NoBackup,
    /// Core has caught an exception.
    Unexpected,
    Other,
}

/// The message of `strerror`.
fn reason(error: &io::Error) -> String {
    let error = error.to_string();
    error.split(" (os error").next().unwrap_or_default().to_owned()
}

impl FileError {
    pub fn new(status: Status, text: impl Into<String>) -> FileError {
        FileError {
            status,
            text: text.into(),
        }
    }

    pub fn other(text: impl Into<String>) -> FileError {
        FileError::new(Status::Other, text)
    }

    /// The text of the `std::filesystem` exception Core's `call` throws.
    pub fn filesystem(call: &str, error: &io::Error, path: &Path) -> FileError {
        FileError::other(format!(
            "filesystem error: {call}: {} [{}]",
            reason(error),
            path.display()
        ))
    }

    /// [`filesystem`](Self::filesystem) for `copy_file`.
    fn copy(error: &io::Error, from: &Path, to: &Path) -> FileError {
        FileError::other(format!(
            "filesystem error: cannot copy file: {} [{}] [{}]",
            reason(error),
            from.display(),
            to.display()
        ))
    }

    fn unexpected(self) -> FileError {
        FileError {
            status: Status::Unexpected,
            ..self
        }
    }

    fn recognized(path: &Path, format: Format) -> Result<(), FileError> {
        let (status, why) = match format {
            Format::Ours => return Ok(()),
            Format::Core => {
                (Status::Core, "It is a Dash Core wallet; import it with rdash-wallet import-core.")
            }
            _ => (Status::BadFormat, "Data is not in recognized format."),
        };
        let path = path.display();
        Err(FileError::new(status, format!("Failed to load database path '{path}'. {why}")))
    }

    fn io(what: &str, path: &Path, error: &io::Error) -> FileError {
        FileError::other(format!("Failed to {what} '{}': {error}", path.display()))
    }

    // Core: wallet/sqlite.cpp:282
    fn in_use() -> FileError {
        FileError::other(
            "SQLiteDatabase: Unable to obtain an exclusive lock on the database, is it being used \
             by another instance of Dash Core?\n",
        )
    }

    /// Core's text for a damaged Berkeley DB file, without the tool that repairs only those.
    // Core: wallet/bdb.cpp:296
    fn open(file: &Path, error: &rusqlite::Error) -> FileError {
        match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseCorrupt) => {
                let file = quoted(&file.to_string_lossy());
                FileError::other(format!("{file} corrupt. Try restoring a backup."))
            }
            _ => FileError::sql("open database", error),
        }
    }

    fn sql(what: &str, error: &rusqlite::Error) -> FileError {
        match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => FileError::in_use(),
            _ => FileError::other(format!("SQLiteDatabase: Failed to {what}: {error}\n")),
        }
    }
}

/// The wallet file in `dir`.
// Core: wallet/db.cpp:78 SQLiteDataFile
pub(crate) fn data_file(dir: &Path) -> PathBuf {
    dir.join("wallet.dat")
}

/// The file that the wallet path `path` means: `path` itself when it is one.
// Core: wallet/db.cpp:64 BDBDataFile
fn named_file(path: &Path) -> PathBuf {
    if path.is_file() {
        return path.to_owned();
    }
    data_file(path)
}

/// `file` while it is being made. A user would not give a copy this name.
fn unfinished(file: &Path) -> PathBuf {
    beside(file, ".rdashd-new")
}

/// What a wipe writes first: the sector with the header. If a disk wrote a part of it only, the
/// file would be refused, not wiped.
const HEADER_SECTOR: u64 = 512;

/// What the names of a database's rollback journal, write-ahead log and the log's index end in.
const LOGS: [&str; 3] = ["-journal", "-wal", "-shm"];

/// Whether `file` has a name of those this service removes or reads on its own.
fn is_reserved(file: &Path) -> bool {
    let ours = file.extension().unwrap_or_default().as_encoded_bytes().starts_with(b"rdashd-");
    let name = file.as_os_str().as_encoded_bytes();
    ours || LOGS.iter().any(|end| name.ends_with(end.as_bytes()))
}

/// The file of a wallet that was just encrypted, as it was before. A user would not give a copy
/// this name either.
fn unencrypted(dir: &Path) -> PathBuf {
    beside(&data_file(dir), ".rdashd-old")
}

/// The file whose lock is that of `dir`. It is not Core's `.walletlock`, which a running Dash Core
/// can have in the same directory.
fn lock_path(dir: &Path) -> PathBuf {
    beside(&data_file(dir), ".rdashd-lock")
}

/// What the name of a backup ends in while it is being made.
pub(crate) const UNFINISHED_BACKUP: &str = ".rdashd-backup";

/// The file a backup to `dest` is written to before it gets that name.
fn unfinished_backup(dest: &Path) -> PathBuf {
    beside(dest, UNFINISHED_BACKUP)
}

/// The same with a name of its own each time.
fn own_unfinished_backup(dest: &Path) -> PathBuf {
    let mut id = [0; 8];
    get_rand_bytes(&mut id);
    beside(dest, &format!(".{:016x}{UNFINISHED_BACKUP}", u64::from_be_bytes(id)))
}

/// `file` with `suffix` after its whole name.
fn beside(file: &Path, suffix: &str) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Where the [`LOGS`] of `file` can be. SQLite has them beside the file that a link names, on Windows
/// beside the link.
fn logs(file: &Path) -> impl Iterator<Item = PathBuf> {
    let real = fs::canonicalize(file).ok().filter(|real| real != file);
    let files = [Some(file.to_owned()), real].into_iter().flatten();
    files.flat_map(|file| LOGS.map(|end| beside(&file, end)))
}

/// SQLite writes to whatever has the name of one of the [`LOGS`].
fn check_logs(file: &Path) -> Result<(), FileError> {
    for name in logs(file) {
        match is_sole(&name) {
            Ok(true) => {}
            Ok(false) if name.is_dir() => {
                return Err(FileError::other(format!(
                    "'{}' is no file of its own but a directory, which can be another wallet. '{}' \
                     needs its place: move the directory away, and keep it",
                    name.display(),
                    file.display()
                )));
            }
            Ok(false) => {
                return Err(FileError::other(format!(
                    "'{}' is no file of its own, and would be written to. If it belongs to '{}', put \
                     a copy of it in its place, as that may be damaged without it. Otherwise remove \
                     it",
                    name.display(),
                    file.display()
                )));
            }
            Err(e) if is_missing(&e) => {}
            Err(e) => return Err(FileError::io("read", &name, &e)),
        }
    }
    Ok(())
}

/// Whether a crash may have left files of a wallet in `dir` for [`Storage::recover`].
fn is_unfinished(dir: &Path) -> bool {
    let is_ours = |entry: io::Result<DirEntry>| {
        entry.is_ok_and(|e| e.file_name().as_encoded_bytes().starts_with(b"wallet.dat.rdashd-"))
    };
    fs::read_dir(dir).is_ok_and(|mut entries| entries.any(is_ours))
}

/// A wallet directory that no other process and no other [`Db`] of this one uses. SQLite's own
/// lock comes too late: recovery moves files before SQLite opens one.
///
/// It is the lock of a file, since Windows cannot lock a directory and Linux locks one on NFS for
/// this machine only. The file stays when the lock goes.
pub(crate) struct DirLock(File);

impl Drop for DirLock {
    fn drop(&mut self) {
        // Closing it is not enough: a command that is being started has the descriptor too until it
        // runs, and with it the lock.
        let _ = self.0.unlock();
    }
}

impl DirLock {
    pub fn take(dir: &Path) -> Result<DirLock, FileError> {
        let path = lock_path(dir);
        lock_file(&path).map(DirLock).map_err(|e| match e {
            TryLockError::WouldBlock => FileError::in_use(),
            TryLockError::Error(e) => FileError::io("lock", &path, &e),
        })
    }

    /// Gives up the lock on `dir` and removes its file.
    fn remove(self, dir: &Path) {
        // Windows removes no lock's file that is open, so one that somebody has by then stays.
        // Elsewhere the lock has to last until the file is gone.
        let lock = (!cfg!(windows)).then_some(self);
        let _ = fs::remove_file(lock_path(dir));
        drop(lock);
    }
}

/// An open wallet file, with SQLite's exclusive lock.
pub(crate) struct Db {
    pub conn: Connection,
    file: PathBuf,
    storage: Storage,
    /// The file from before the encryption, when it is still there.
    old: Option<File>,
    // Fields drop in this order: the connection closes first.
    open: Option<OpenFile>,
    /// None for one that its maker has locked.
    lock: Option<DirLock>,
}

/// Why a wallet's file was not replaced by [`Storage::rebuild`].
pub(crate) enum RebuildError {
    /// The wallet goes on with the file it had.
    Kept(FileError),
    /// The wallet has no open file any more. Loading it again finishes the change or drops it.
    Lost(FileError),
}

impl Db {
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Copies the wallet to `dest`, whole or not at all. A database that was there is replaced,
    /// unless somebody uses it; when that fails, it is whole, but may have left its WAL mode. Needs a
    /// connection without a transaction.
    // Core: wallet/sqlite.cpp:343
    pub fn backup(&self, dest: &Path) -> Result<(), FileError> {
        // What is unfinished is of a crash, since this process makes one backup at a time.
        self.copy_to(dest, |dest| {
            let new = unfinished_backup(dest);
            self.storage.discard_any(&new)?;
            Ok(new)
        })
    }

    /// [`backup`](Self::backup) in a directory where another node may be making a backup of the
    /// same name.
    pub fn auto_backup(&self, dest: &Path) -> Result<(), FileError> {
        self.copy_to(dest, |dest| Ok(own_unfinished_backup(dest)))
    }

    fn copy_to(
        &self,
        dest: &Path,
        unfinished: impl FnOnce(&Path) -> Result<PathBuf, FileError>,
    ) -> Result<(), FileError> {
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        let failed = |e| FileError::io("back up to", dest, &e);
        let mut dest = path::absolute(dest).map_err(failed)?;
        let dir = |dest: &Path| dest.parent().map(Path::to_owned).unwrap_or_default();
        let mut replaces = false;
        match fs::canonicalize(&dest) {
            Ok(file) if file.is_file() => {
                replaces = true;
                dest = file;
            }
            Ok(_) => return Err(failed(io::Error::other("Not a file"))),
            // A link that names no file yet is followed, as by SQLite.
            Err(e) if is_missing(&e) => {
                while let Ok(target) = fs::read_link(&dest) {
                    dest = dir(&dest).join(target);
                }
            }
            Err(e) => return Err(failed(e)),
        }
        if is_reserved(&dest) {
            return Err(failed(io::Error::other("The name is reserved")));
        }
        // Where a wallet may be, its directory's lock keeps a create, a load and a restore away.
        let _wallet = match dest == data_file(&dir(&dest)) {
            true => {
                let dir = dir(&dest);
                fs::metadata(&dir).map_err(failed)?;
                let lock = DirLock::take(&dir)?;
                // Its keys are only there, and its next load would take the backup for its own file.
                if self.storage.is_left(&unencrypted(&dir))? {
                    return Err(failed(io::Error::other(
                        "The wallet there has to be loaded first",
                    )));
                }
                Some(lock)
            }
            false => None,
        };
        let mut replaced = None;
        if replaces {
            let open = OpenFile::new(&dest).map_err(failed)?;
            let conn = self.storage.connect(&dest)?;
            // SQLite leaves the write-ahead log of a database that loses its name, and would play it
            // back into the backup.
            conn.execute_batch("PRAGMA journal_mode = DELETE; BEGIN EXCLUSIVE;")
                .map_err(|e| FileError::sql("lock", &e))?;
            replaced = Some((conn, open));
        }
        let new = unfinished(&dest)?;
        // A drive that fails to flush the directory says so before the old backup is gone.
        if cfg!(windows) {
            self.storage.sync_dir(&dir(&dest)).map_err(failed)?;
        }
        self.storage.write_new(&new, &dest, |new| {
            self.storage.fill(new, |conn| match Backup::new(&self.conn, conn)?.step(-1)? {
                StepResult::Done => Ok(()),
                _ => Err(rusqlite::Error::SqliteFailure(ffi::Error::new(SQLITE_BUSY), None)),
            })
        })?;
        // Windows replaces no file that SQLite has open.
        if cfg!(windows) {
            replaced = None;
        }
        self.storage.give_name(&new, &dest)?;
        drop(replaced);
        // The new file stays when this fails: the old one is gone.
        self.storage.sync_named(&dest).map_err(failed)
    }
}

/// What [`Storage::restore`] has made besides the wallet's file.
pub(crate) struct Restored {
    pub lock: DirLock,
    pub file: Option<FileId>,
    pub made_dir: bool,
}

/// How this service opens and makes wallet files.
#[derive(Clone)]
pub(crate) struct Storage {
    pub fs: Arc<dyn WalletFs>,
    /// SQLite's VFS; its default when `None`.
    pub vfs: Option<&'static str>,
    pub tables: &'static [TableSet],
    pub unsafe_sync: bool,
    ids: AppIds,
}

/// For the user who finds a file with the name of the one from before the encryption.
const OLD_FILE_ADVICE: &str = "That file may have keys in clear, and some that the wallet does not \
     have. Move it to a place outside the wallet's directory that only you can read, on the same \
     disk if you can, together with the files of the same name and -journal, -wal or -shm if there \
     are any. Then load the wallet and unlock it. Delete what you moved, under each name that it \
     has, only when you know that you need none of its keys.";

impl Storage {
    pub fn new(
        params: &ChainSetup,
        fs: Arc<dyn WalletFs>,
        tables: &'static [TableSet],
        unsafe_sync: bool,
    ) -> Storage {
        Storage {
            fs,
            vfs: None,
            tables,
            unsafe_sync,
            ids: AppIds::new(params),
        }
    }

    pub fn format(&self, path: &Path) -> io::Result<Format> {
        file::format(path, self.ids)
    }

    /// Opens the wallet at `path`, after it has finished what a crash left undone.
    // Core: wallet/walletdb.cpp:1299 MakeDatabase
    pub fn open(&self, path: &Path, verify: bool) -> Result<Db, FileError> {
        // Where nothing is ours, nothing is left behind, not even a lock's file.
        if let Err(e) = self.our_file(path)
            && !is_unfinished(path)
        {
            return Err(e);
        }
        let lock = DirLock::take(path)?;
        self.recover(path)?;
        self.open_locked(path, lock, verify)
    }

    /// The file of the wallet at `path`, which has to be one of ours.
    fn our_file(&self, path: &Path) -> Result<PathBuf, FileError> {
        let named = named_file(path);
        let format = match self.format(&named).map_err(|e| FileError::io("read", &named, &e))? {
            Format::Ours if named == path => Format::Unknown,
            format => format,
        };
        FileError::recognized(path, format)?;
        Ok(named)
    }

    // Core: wallet/sqlite.cpp:244 Open, :187 Verify
    pub fn open_locked(&self, path: &Path, lock: DirLock, verify: bool) -> Result<Db, FileError> {
        let file = self.our_file(path)?;
        let (conn, open) = self.open_file(&file)?;
        if verify {
            check_integrity(&conn)?;
        }
        Ok(self.db(conn, file, open, Some(lock)))
    }

    fn db(&self, conn: Connection, file: PathBuf, open: OpenFile, lock: Option<DirLock>) -> Db {
        Db {
            conn,
            file,
            storage: self.clone(),
            old: None,
            open: Some(open),
            lock,
        }
    }

    /// The caller drops the connection first.
    fn open_file(&self, file: &Path) -> Result<(Connection, OpenFile), FileError> {
        self.open_by(file, Self::connect)
    }

    fn open_by(
        &self,
        file: &Path,
        connect: impl FnOnce(&Self, &Path) -> Result<Connection, FileError>,
    ) -> Result<(Connection, OpenFile), FileError> {
        let open = OpenFile::new(file).map_err(|e| FileError::io("read", file, &e))?;
        let conn = connect(self, file)?;
        self.lock_and_configure(&conn).map_err(|e| FileError::open(file, &e))?;
        if conn.is_readonly("main").unwrap_or(true) {
            return Err(FileError::other(
                "SQLiteDatabase: Database opened in readonly mode but read-write permissions are \
                 needed",
            ));
        }
        Ok((conn, open))
    }

    fn connect(&self, file: &Path) -> Result<Connection, FileError> {
        self.connect_with(file, OpenFlags::empty())
    }

    /// [`connect`](Self::connect) for an unfinished file, whose name somebody else may have given to
    /// another one. It has to be `empty` before it is filled.
    fn connect_new(&self, new: &Path, empty: bool) -> Result<Connection, FileError> {
        let real = path::absolute(new).and_then(|new| match (new.parent(), new.file_name()) {
            // SQLite takes no link in the whole path then. On Windows it doesn't look for them.
            (Some(dir), Some(name)) if cfg!(unix) => Ok(fs::canonicalize(dir)?.join(name)),
            _ => Ok(new),
        });
        let real = real.map_err(|e| FileError::io("read", new, &e))?;
        // On Windows a file that SQLite has open keeps its name too.
        let _kept = keep_sole(new, empty).map_err(|e| FileError::io("open", new, &e))?;
        self.connect_with(&real, OpenFlags::SQLITE_OPEN_NOFOLLOW)
    }

    fn connect_with(&self, file: &Path, more: OpenFlags) -> Result<Connection, FileError> {
        check_logs(file)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | more;
        let conn = match self.vfs {
            Some(vfs) => Connection::open_with_flags_and_vfs(file, flags, vfs),
            None => Connection::open_with_flags(file, flags),
        };
        let conn = conn.map_err(|e| FileError::sql("open database", &e))?;
        conn.busy_timeout(Duration::ZERO).map_err(|e| FileError::sql("open database", &e))?;
        Ok(conn)
    }

    // Core: wallet/sqlite.cpp:276-296
    fn lock_and_configure(&self, conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch(
            "PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = OFF;
             PRAGMA fullfsync = TRUE;
             BEGIN EXCLUSIVE;
             COMMIT;
             PRAGMA journal_mode = DELETE;",
        )?;
        let synchronous = if self.unsafe_sync {
            tracing::info!(
                "WARNING SQLite is configured to not wait for data to be flushed to disk. Data \
                 loss and corruption may occur."
            );
            "OFF"
        } else {
            "FULL"
        };
        conn.pragma_update(None, "synchronous", synchronous)
    }

    /// Makes the wallet in `dir` with what `fill` writes, whole or not at all, and opens it.
    pub fn create(
        &self,
        dir: &Path,
        fill: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<()>,
    ) -> Result<Db, FileError> {
        let lock = self.make_new(dir, |new| self.build(new, fill))?;
        self.open_locked(dir, lock, false)
    }

    /// [`create`](Self::create), once `check` has found the finished file right, and without opening
    /// the wallet. When it fails, there is no wallet.
    pub fn create_checked(
        &self,
        dir: &Path,
        fill: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<()>,
        check: impl FnOnce(Db) -> Result<(), FileError>,
    ) -> Result<(), FileError> {
        self.make_new(dir, |new| self.build_checked(new, fill, check)).map(drop)
    }

    fn make_new(
        &self,
        dir: &Path,
        write: impl FnOnce(&Path) -> Result<(), FileError>,
    ) -> Result<DirLock, FileError> {
        let (lock, made_dir) = self.new_dir(dir)?;
        self.keep_made(dir, lock, made_dir, self.make_wallet(dir, write))
    }

    /// The directory for a new wallet, with its lock, and whether this has made it.
    fn new_dir(&self, dir: &Path) -> Result<(DirLock, bool), FileError> {
        self.check_free(dir)?;
        let made_dir = self.create_dirs(dir)?;
        let lock = DirLock::take(dir)?;
        let done = self.recover(dir).and_then(|()| self.check_free(dir));
        Ok((self.keep_made(dir, lock, made_dir, done)?, made_dir))
    }

    /// Err with [`Status::Exists`] when there is a wallet in `dir`.
    // Core: wallet/walletdb.cpp:1336
    pub fn check_free(&self, dir: &Path) -> Result<(), FileError> {
        let file = named_file(dir);
        match self.format(&file) {
            Ok(Format::Missing) => Ok(()),
            // `create_dirs` refuses it.
            Ok(format) if file == dir && format != Format::Core => Ok(()),
            Ok(_) => Err(FileError::new(
                Status::Exists,
                format!(
                    "Failed to create database path '{}'. Database already exists.",
                    dir.display()
                ),
            )),
            Err(e) => Err(FileError::io("read", &file, &e)),
        }
    }

    /// Whether it has made `dir`.
    // Core: util/fs_helpers.cpp:312 TryCreateDirectories
    fn create_dirs(&self, dir: &Path) -> Result<bool, FileError> {
        let error = |e: io::Error| {
            let e = match e.kind() {
                io::ErrorKind::AlreadyExists => io::Error::other("Not a directory"),
                _ => e,
            };
            FileError::filesystem("cannot create directories", &e, dir)
        };
        let mut missing: Vec<&Path> = dir.ancestors().take_while(|dir| !dir.is_dir()).collect();
        let mut made_last = false;
        while let Some(dir) = missing.pop() {
            made_last = match self.fs.create_dir(dir) {
                Err(_) if dir.is_dir() => false,
                made => made.map(|()| true).map_err(error)?,
            };
            if let Some(parent) = dir.parent() {
                self.sync_dir(parent).map_err(|e| {
                    // Another try would take it for one that has a durable name.
                    let _ = self.fs.remove_dir(dir);
                    error(e)
                })?;
            }
        }
        Ok(made_last)
    }

    /// Makes the wallet's file in `dir`; its name is durable.
    fn make_wallet(
        &self,
        dir: &Path,
        write: impl FnOnce(&Path) -> Result<(), FileError>,
    ) -> Result<(), FileError> {
        let file = data_file(dir);
        self.make(&unfinished(&file), &file, write)?;
        self.sync_named(&file).map_err(|e| {
            // Not wiped: a crash could bring the name back, with nothing but zeros.
            let _ = self.fs.remove(&file);
            FileError::io("sync", dir, &e)
        })
    }

    /// Makes `file` whole or not at all: `write` fills an empty one that is called `new`.
    fn make(
        &self,
        new: &Path,
        file: &Path,
        write: impl FnOnce(&Path) -> Result<(), FileError>,
    ) -> Result<(), FileError> {
        self.write_new(new, file, write)?;
        self.give_name(new, file)
    }

    /// Makes the file `new`, which gets the name `file` later, with what `write` fills it with,
    /// synced.
    fn write_new(
        &self,
        new: &Path,
        file: &Path,
        write: impl FnOnce(&Path) -> Result<(), FileError>,
    ) -> Result<(), FileError> {
        self.fs.create(new, file).map_err(|e| FileError::io("create", new, &e))?;
        write(new)
            .and_then(|()| match self.unsafe_sync {
                true => Ok(()),
                false => self.sync_file(new),
            })
            .inspect_err(|_| {
                let _ = self.discard(new);
            })
    }

    /// Gives the finished file its name, or wipes it.
    fn give_name(&self, new: &Path, file: &Path) -> Result<(), FileError> {
        let name = || {
            let unused = self.keep_unused(file)?;
            // A journal without its database would be played back into the new one.
            self.wipe_logs(file)?;
            let named = self.rename(new, file);
            drop(unused);
            match named {
                // NTFS replaces a file that we have open. Others may not.
                Err(_) if cfg!(windows) => self.rename(new, file),
                named => named,
            }
        };
        name().inspect_err(|_| {
            let _ = self.discard(new);
        })
    }

    /// [`build`](Self::build), and has `check` look at the file.
    fn build_checked(
        &self,
        new: &Path,
        fill: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<()>,
        check: impl FnOnce(Db) -> Result<(), FileError>,
    ) -> Result<(), FileError> {
        self.build(new, fill)?;
        let (conn, open) = self.open_by(new, |storage, new| storage.connect_new(new, false))?;
        check(self.db(conn, new.to_owned(), open, None))
    }

    fn build(
        &self,
        new: &Path,
        fill: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<()>,
    ) -> Result<(), FileError> {
        self.fill(new, |conn| {
            let tx = conn.transaction()?;
            tx.pragma_update(None, "application_id", i32::from_be_bytes(self.ids.ours))?;
            apply(&tx, self.tables, &BTreeMap::new())?;
            fill(&tx)?;
            tx.commit()
        })
    }

    /// Fills the empty file `new`. Nobody reads it before it is synced, so it needs no journal on
    /// disk.
    fn fill(
        &self,
        new: &Path,
        fill: impl FnOnce(&mut Connection) -> rusqlite::Result<()>,
    ) -> Result<(), FileError> {
        let sql = |e: rusqlite::Error| FileError::sql("create new database", &e);
        let mut conn = self.connect_new(new, true)?;
        conn.execute_batch(
            "PRAGMA journal_mode = MEMORY;
             PRAGMA synchronous = OFF;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = OFF;",
        )
        .map_err(sql)?;
        fill(&mut conn).map_err(sql)?;
        conn.close().map_err(|(_, e)| sql(e))
    }

    fn sync_file(&self, file: &Path) -> Result<(), FileError> {
        self.sync_regular(file).map_err(|e| FileError::io("sync", file, &e))
    }

    fn sync_regular(&self, file: &Path) -> io::Result<()> {
        self.fs.sync_file(file, &open_regular(file)?)
    }

    /// Wipes an unfinished file that a crash left, if there is one.
    fn discard_any(&self, file: &Path) -> Result<(), FileError> {
        match self.discard(file) {
            Err(e) if !is_missing(&e) => Err(FileError::io("remove", file, &e)),
            _ => Ok(()),
        }
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), FileError> {
        self.fs.rename(from, to).map_err(|e| FileError::io("rename", from, &e))
    }

    /// Makes the name that `file` has got durable.
    fn sync_named(&self, file: &Path) -> io::Result<()> {
        // FAT writes a directory with a file in it, and so may a server that flushes no directory.
        if cfg!(windows) && !self.unsafe_sync {
            match self.sync_regular(file) {
                // Somebody reads it, a virus scanner say. The rename was written through.
                Err(e) if is_in_use(&e) => {}
                done => done?,
            }
        }
        self.sync_dir(file.parent().expect("a file in a directory"))
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        if self.unsafe_sync {
            return Ok(());
        }
        self.fs.sync_dir(dir)
    }

    /// Overwrites a file and removes it, so that the secret keys in it are not left on the disk.
    // A file system that writes elsewhere, or a flash disk, may keep them all the same.
    fn wipe(&self, file: &Path) -> io::Result<()> {
        self.zero(file, &open_sole(file, false)?)?;
        self.fs.remove(file)
    }

    fn zero(&self, path: &Path, file: &File) -> io::Result<()> {
        self.zero_first(path, file, u64::MAX)
    }

    fn zero_first(&self, path: &Path, file: &File, most: u64) -> io::Result<()> {
        self.fs.overwrite_zero(path, file, most)?;
        self.fs.sync_file(path, file)
    }

    /// Wipes an unfinished file, or only removes it when it cannot be written to.
    fn discard(&self, file: &Path) -> io::Result<()> {
        self.wipe(file).or_else(|e| {
            self.fs.remove(file)?;
            tracing::warn!("{} was removed, but not overwritten: {e}", file.display());
            Ok(())
        })
    }

    /// Another program that uses the file on Windows keeps it from being replaced, and needs its
    /// [`LOGS`].
    fn keep_unused(&self, file: &Path) -> Result<Option<File>, FileError> {
        keep_unused(file).map_err(|e| FileError::io("replace", file, &e))
    }

    /// Wipes the [`LOGS`] of `file`, which have pages of it. SQLite plays one beside a link back into
    /// a file that replaces the link.
    fn wipe_logs(&self, file: &Path) -> Result<(), FileError> {
        self.each_log(file, |log| self.wipe(log))
    }

    /// [`wipe_logs`](Self::wipe_logs) while SQLite has the journal open, which it closes with the
    /// file.
    fn wipe_open_logs(&self, file: &Path) -> Result<(), FileError> {
        // Windows does not remove it before that.
        if cfg!(windows) {
            return self.each_log(file, |log| self.zero(log, &open_sole(log, true)?));
        }
        self.wipe_logs(file)
    }

    fn each_log(
        &self,
        file: &Path,
        wipe: impl Fn(&Path) -> io::Result<()>,
    ) -> Result<(), FileError> {
        logs(file).try_for_each(|log| match wipe(&log) {
            Err(e) if !is_missing(&e) => Err(FileError::io("remove", &log, &e)),
            _ => Ok(()),
        })
    }

    /// Wipes `was`, the file from before the encryption, now that `wallet.dat` is the new one, whose
    /// name has to be durable first, also with `unsafe_sync`. It is left alone when somebody has
    /// moved it.
    fn wipe_unencrypted(&self, dir: &Path, was: &File) -> Result<(), FileError> {
        let old = unencrypted(dir);
        // The user's own `wallet.dat` may have been a link, which is followed.
        let wipe = |()| match fs::metadata(&old) {
            Ok(meta) if is_same(file::file_id(&old, &meta), id_of(was)) => {
                self.zero_first(&old, was, HEADER_SECTOR)?;
                self.zero(&old, was)?;
                self.fs.remove(&old)
            }
            Ok(_) => Err(io::Error::other(format!(
                "it can't be told from another file with its name. {OLD_FILE_ADVICE}"
            ))),
            Err(e) if is_missing(&e) => Ok(()),
            Err(e) => Err(e),
        };
        self.fs
            .sync_dir(dir)
            // FAT writes a directory with a file in it.
            .and_then(|()| match cfg!(windows) {
                true => self.sync_regular(&data_file(dir)),
                false => Ok(()),
            })
            .and_then(wipe)
            .and_then(|()| self.fs.sync_dir(dir))
            .map_err(|e| FileError::io("wipe", &old, &e))
    }

    /// Tries again to wipe the file that an encryption left.
    pub fn wipe_left(&self, db: &mut Db) -> Result<(), FileError> {
        if let Some(old) = &db.old {
            self.wipe_unencrypted(db.file.parent().expect("a file in a directory"), old)?;
            db.old = None;
        }
        Ok(())
    }

    /// Replaces the file of `db`, which has no transaction under way, by a new one with what `fill`
    /// writes from the old one. The old one is wiped: the inner error says why it was not, and
    /// [`wipe_left`](Self::wipe_left) or the next [`open`](Self::open) does it then. A crash leaves
    /// the old wallet or the new one. A `wallet.dat` that was a link is a file of its own after it,
    /// and the file that it named has zeros.
    pub fn rebuild(
        &self,
        db: &mut Db,
        fill: impl FnOnce(&Connection, &Transaction<'_>) -> rusqlite::Result<()>,
    ) -> Result<Result<(), FileError>, RebuildError> {
        let file = db.file.clone();
        let dir = file.parent().expect("a file in a directory");
        let (new, old) = (unfinished(&file), unencrypted(dir));
        let kept = |e| {
            let _ = self.fs.remove(&new);
            RebuildError::Kept(e)
        };
        // Not ours, or `recover` would have dealt with it.
        if old.symlink_metadata().is_ok() {
            let text = format!("{} is in the way", old.display());
            return Err(RebuildError::Kept(FileError::other(text)));
        }
        self.fs
            .create(&new, &file)
            .map_err(|e| RebuildError::Kept(FileError::io("create", &new, &e)))?;
        self.build(&new, |tx| fill(&db.conn, tx))
            .and_then(|()| {
                let was = StoredKeys::read(&db.conn).map_err(|e| FileError::sql("read", &e))?;
                match self.encrypted_keys(&self.connect_new(&new, false)?, &new)?.has_all_of(&was) {
                    true => self.sync_file(&new),
                    false => Err(FileError::other("The new file does not have all keys")),
                }
            })
            .map_err(kept)?;
        let sync = || self.fs.sync_dir(dir).map_err(|e| FileError::io("sync", dir, &e));
        // A drive that fails to flush the directory says so before anything is renamed.
        if cfg!(windows) {
            sync().map_err(kept)?;
        }
        // The wallet could not be opened again.
        check_logs(&file).map_err(kept)?;
        let closed = Connection::open_in_memory().map_err(|e| FileError::sql("close", &e));
        let closed = closed.map_err(kept)?;
        // It keeps the file that is wiped the one that was open, whatever gets its name. A link is
        // followed. Closing it ends SQLite's lock, so it is closed before the file is opened again,
        // and another wallet's file is not opened.
        let is_ours = |is: &dyn Fn(&OpenFile) -> bool| match db.open.as_ref().is_some_and(is) {
            true => Ok(()),
            false => Err(kept(FileError::other(format!(
                "'{}' can't be told from another file with its name: it was replaced, or its file \
                 system does not number the files",
                file.display()
            )))),
        };
        is_ours(&|open| open.has_name(&file))?;
        let was = File::options().read(true).write(true).open(&file);
        let was = was.map_err(|e| kept(FileError::io("open", &file, &e)))?;
        is_ours(&|open| open.is(&was))?;
        // Without SQLite's syncs a crash could leave it with a header and damaged pages, which
        // `open_old` refuses.
        let synced = self.fs.sync_file(&file, &was).map_err(|e| FileError::io("sync", &file, &e));
        // SQLite removes the journal when it closes the file, and leaves its bytes on the disk.
        let wiped = synced.and_then(|()| self.wipe_open_logs(&file));
        // Closing it is what writes nothing more to it, and frees its name.
        drop(std::mem::replace(&mut db.conn, closed));
        db.open = None;

        // `recover` goes by the names. From the second one on the new file is the wallet.
        let moved = wiped
            .and_then(|()| {
                let _unused = self.keep_unused(&file)?;
                if cfg!(windows) {
                    self.wipe_logs(&file)?;
                }
                self.rename(&file, &old)
            })
            .and_then(|()| self.rename(&new, &file))
            .and_then(|()| sync())
            .and_then(|()| self.open_file(&file));
        match moved {
            Ok((conn, open)) => {
                (db.conn, db.open) = (conn, Some(open));
                let wiped = self.wipe_unencrypted(dir, &was);
                db.old = wiped.is_err().then_some(was);
                Ok(wiped)
            }
            Err(e) => {
                drop(was);
                let back = match old.symlink_metadata() {
                    Ok(_) => self.rename(&old, &file).and_then(|()| sync()),
                    Err(_) => Ok(()),
                };
                let opened = back.and_then(|()| self.open_file(&file));
                let (conn, open) = opened.map_err(RebuildError::Lost)?;
                (db.conn, db.open) = (conn, Some(open));
                Err(kept(e))
            }
        }
    }

    /// Whether `file` is one that this program left: the crash may have torn its header.
    fn is_left(&self, file: &Path) -> Result<bool, FileError> {
        let format = self.format(file).map_err(|e| FileError::io("read", file, &e))?;
        Ok(matches!(format, Format::Ours | Format::Blank | Format::Unknown) && file.is_file())
    }

    /// The secret keys of `file`, which has to be a whole and encrypted wallet of ours.
    fn encrypted_keys(&self, conn: &Connection, file: &Path) -> Result<StoredKeys, FileError> {
        check_integrity(conn)?;
        let sql = |e| FileError::sql("read the keys", &e);
        let id = conn.pragma_query_value(None, "application_id", |row| row.get(0)).map_err(sql)?;
        let keys = StoredKeys::read(conn).map_err(sql)?;
        if i32::to_be_bytes(id) == self.ids.ours && keys.is_encrypted() {
            return Ok(keys);
        }
        Err(FileError::other(format!("{} is not an encrypted wallet", file.display())))
    }

    /// Opens `old` to wipe it. Refuses unless it is this wallet from before its encryption, or what a
    /// wipe of that leaves: whoever made the directory may have put anything there. A link is not
    /// followed, also when the encryption left it: `wallet.dat` was one then. `keys` are those of
    /// `wallet.dat`, and `len` is its length.
    fn open_old(&self, old: &Path, keys: &StoredKeys, len: u64) -> Result<File, FileError> {
        let read = |e: io::Error| FileError::io("read", old, &e);
        let refused = |why: &dyn std::fmt::Display| {
            FileError::other(format!(
                "{} {why}, and was not wiped. {OLD_FILE_ADVICE} Leave wallet.dat where it is: it \
                 was not changed.",
                old.display()
            ))
        };
        let foreign = |why: &dyn std::fmt::Display| {
            let what = "is not recognizably what this wallet was before its encryption";
            refused(&format_args!("{what} ({why})"))
        };
        if old.is_symlink() {
            let target = fs::canonicalize(old).map_err(read)?;
            return Err(FileError::other(format!(
                "{} is a link, and is not followed. The wallet's own file was not changed. {} may \
                 have keys in clear, and some that the wallet does not have. Remove the link, load \
                 the wallet and unlock it. Delete the file that the link leads to only when you know \
                 that you need none of its keys.",
                old.display(),
                target.display()
            )));
        }
        let file = unless_open(old, || open_regular(old)).map_err(read)?;
        if has_other_name(&file).map_err(read)? {
            return Err(refused(&"has another name too"));
        }
        // An encryption wipes them before the file gets this name, and what they have is not read.
        for log in LOGS.map(|end| beside(old, end)) {
            match log.symlink_metadata() {
                Ok(_) => return Err(foreign(&format_args!("{} is beside it", log.display()))),
                Err(e) if is_missing(&e) => {}
                Err(e) => return Err(FileError::io("read", &log, &e)),
            }
        }
        match file::format_of(&file, self.ids).map_err(read)? {
            Format::Ours => {}
            // A wipe has this sector's zeros on the disk before it writes any others.
            Format::Blank if is_header_wiped(&file).map_err(read)? => return Ok(file),
            _ => return Err(foreign(&"it is no wallet of this program")),
        }
        // It is read into memory. `wallet.dat` has the same rows, but this one may have had pages
        // that were free. SQLite takes no more than the second number.
        let most = len.saturating_mul(8).saturating_add(64 << 20).min(0x7fff_feff);
        if file.metadata().map_err(read)?.len() > most {
            return Err(refused(&"is far larger than the wallet"));
        }
        let conn = in_memory(&file).map_err(read)?;
        let was = known_versions(&conn, self.tables).and_then(|_| Ok(StoredKeys::read(&conn)?));
        match was {
            Ok(was) if !was.is_encrypted() && keys.has_all_of(&was) => match was.makes_master() {
                true => Ok(file),
                false => Err(foreign(&"its seed or phrase does not make its master key")),
            },
            Ok(_) => Err(foreign(&"it is encrypted or has other keys")),
            Err(e) => Err(foreign(&format_args!("it can't be read: {e}"))),
        }
    }

    /// Finishes an encryption that a crash interrupted, or takes it back, and removes a wallet that
    /// it left unfinished (WL2 design §17.3). A crash meanwhile leaves the same work for the next
    /// time.
    fn recover(&self, dir: &Path) -> Result<(), FileError> {
        let (file, old) = (data_file(dir), unencrypted(dir));
        let new = unfinished(&file);
        if self.is_left(&old)? {
            let format = self.format(&file).map_err(|e| FileError::io("read", &file, &e))?;
            if format == Format::Missing {
                // `encryptwallet` had not returned.
                tracing::info!("Renaming {} back", old.display());
                self.rename(&old, &file)?;
                self.sync_dir(dir).map_err(|e| FileError::io("sync", dir, &e))?;
            } else {
                FileError::recognized(&file, format)?;
                // The new file was checked before it got the name. The old one may be half wiped.
                let (conn, open) = self.open_file(&file)?;
                let keys = self.encrypted_keys(&conn, &file).map_err(|e| {
                    let old = old.display();
                    FileError::other(format!(
                        "{e}. Keep {old}: it may be this wallet from before its encryption. If \
                         wallet.dat is the one that you want, move that file out of the directory \
                         and load the wallet again"
                    ))
                })?;
                drop((conn, open));
                let len = fs::metadata(&file).map_err(|e| FileError::io("read", &file, &e))?.len();
                let was = self.open_old(&old, &keys, len)?;
                tracing::info!("Wiping {}", old.display());
                self.wipe_unencrypted(dir, &was)?;
            }
        }
        if !self.is_left(&new)? {
            return Ok(());
        }
        tracing::info!("Removing {}", new.display());
        self.discard(&new)
            .and_then(|()| self.sync_dir(dir))
            .map_err(|e| FileError::io("remove", &new, &e))
    }

    /// Whether the wallet in `dir` can be made from the file `backup`.
    // Core: wallet/wallet.cpp:520-541
    pub fn check_restore(&self, backup: &Path, dir: &Path) -> Result<(), FileError> {
        let exists = |path: &Path| match fs::metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if is_missing(&e) => Ok(false),
            Err(e) => Err(FileError::filesystem("status", &e, path).unexpected()),
        };
        if !exists(backup)? {
            return Err(FileError::new(Status::NoBackup, "Backup file does not exist"));
        }
        let source = fs::canonicalize(backup).map_err(|e| FileError::io("read", backup, &e))?;
        if is_reserved(backup) || is_reserved(&source) {
            let text = "The name of the backup file is reserved. Copy it to another one first.";
            return Err(FileError::new(Status::NoBackup, text));
        }
        let taken = |path: &Path, how| {
            let path = path.display();
            let text = format!("Failed to restore wallet. Database file exists {how}'{path}'.");
            Err(FileError::new(Status::Exists, text))
        };
        if exists(dir)? && !dir.is_dir() {
            return taken(dir, "");
        }
        if exists(&data_file(dir))? {
            return taken(&data_file(dir), "in ");
        }
        Ok(())
    }

    /// Makes the wallet in `dir` of the file `backup`. Core copies what is no wallet too, and
    /// removes the copy when it does not load.
    // Core: wallet/wallet.cpp:541-553
    pub fn restore(&self, backup: &Path, dir: &Path) -> Result<Restored, FileError> {
        let file = data_file(dir);
        unless_open(backup, || match backup.is_file() {
            true => File::open(backup).map(drop),
            false => Err(io::Error::other("Operation not supported")),
        })
        .map_err(|e| FileError::copy(&e, backup, &file).unexpected())?;
        let format = self.format(backup).map_err(|e| FileError::io("read", backup, &e))?;
        FileError::recognized(dir, format)?;
        let made_dir = self.create_dirs(dir).map_err(FileError::unexpected)?;
        // When somebody else has it, the directory is theirs now.
        let lock = DirLock::take(dir)?;
        let made =
            self.recover(dir).and_then(|()| self.check_restore(backup, dir)).and_then(|()| {
                self.make_wallet(dir, |new| self.copy_closed(backup, new, &file))
                    .map_err(FileError::unexpected)
            });
        let lock = self.keep_made(dir, lock, made_dir, made)?;
        Ok(Restored {
            lock,
            file: file_id(&file),
            made_dir,
        })
    }

    /// Fills `new` from `backup`, which no loaded wallet uses. `file` is what the copy will be.
    fn copy_closed(&self, backup: &Path, new: &Path, file: &Path) -> Result<(), FileError> {
        unless_open(backup, || self.fs.copy(backup, new))
            .map_err(|e| FileError::copy(&e, backup, file))
    }

    /// Removes the wallet that [`restore`](Self::restore) made and that did not load.
    pub fn remove_restored(&self, dir: &Path, made: Option<FileId>, made_dir: bool) {
        // Another process that has it by now has found a wallet.
        let Ok(lock) = DirLock::take(dir) else {
            return;
        };
        let file = data_file(dir);
        // A backup may have replaced it.
        if file_id(&file) == made && (made.is_some() || !file.exists()) {
            let _ = self.fs.remove(&file).and_then(|()| self.sync_dir(dir));
            self.remove_made(dir, lock, made_dir);
        }
    }

    /// The lock on `dir` again when `done` is right. Otherwise [`remove_made`](Self::remove_made).
    fn keep_made(
        &self,
        dir: &Path,
        lock: DirLock,
        made_dir: bool,
        done: Result<(), FileError>,
    ) -> Result<DirLock, FileError> {
        match done {
            Ok(()) => Ok(lock),
            Err(e) => {
                self.remove_made(dir, lock, made_dir);
                Err(e)
            }
        }
    }

    /// Removes `dir` if the caller made it and nothing is in it.
    fn remove_made(&self, dir: &Path, lock: DirLock, made_dir: bool) {
        if made_dir {
            lock.remove(dir);
            let _ = self.fs.remove_dir(dir);
        }
    }

    /// Whether this program knows the tables of `db`.
    pub fn check_versions(&self, db: &Db) -> Result<(), MigrateError> {
        known_versions(&db.conn, self.tables).map(drop)
    }

    /// Brings the tables of `db` up to date.
    pub fn migrate(&self, db: &mut Db) -> Result<(), MigrateError> {
        migrate(&mut db.conn, self.tables)
    }
}

fn file_id(file: &Path) -> Option<FileId> {
    fs::metadata(file).ok().and_then(|meta| file::file_id(file, &meta))
}

/// Copies the rows of every table but those in `except` between two files with the same tables,
/// into empty ones.
pub(crate) fn copy_rows(
    from: &Connection,
    to: &Transaction<'_>,
    except: &[&str],
) -> rusqlite::Result<()> {
    let mut tables = to.prepare(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let tables: Vec<String> =
        tables.query_map((), |row| row.get(0))?.collect::<rusqlite::Result<_>>()?;
    for table in tables.iter().filter(|table| !except.contains(&table.as_str())) {
        let mut select = from.prepare(&format!("SELECT * FROM {table}"))?;
        let columns = select.column_count();
        let places = vec!["?"; columns].join(", ");
        let mut insert = to.prepare(&format!("INSERT INTO {table} VALUES ({places})"))?;
        let mut rows = select.query(())?;
        while let Some(row) = rows.next()? {
            for n in 0..columns {
                insert.raw_bind_parameter(n + 1, ToSqlOutput::Borrowed(row.get_ref(n)?))?;
            }
            insert.raw_execute()?;
        }
    }
    Ok(())
}

/// The database in `file`, read-only: by itself, without a journal that has its name.
fn in_memory(mut file: &File) -> io::Result<Connection> {
    let len = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
    file.rewind()?;
    let mut conn = Connection::open_in_memory().map_err(io::Error::other)?;
    conn.deserialize_read_exact("main", file, len, true).map_err(io::Error::other)?;
    Ok(conn)
}

fn is_header_wiped(mut file: &File) -> io::Result<bool> {
    let mut sector = Vec::new();
    file.rewind()?;
    file.take(HEADER_SECTOR).read_to_end(&mut sector)?;
    Ok(sector.iter().all(|byte| *byte == 0))
}

// Core: wallet/sqlite.cpp:210-240
fn check_integrity(conn: &Connection) -> Result<(), FileError> {
    let failed = |e: rusqlite::Error| {
        FileError::other(format!(
            "SQLiteDatabase: Failed to execute statement to verify database: {e}"
        ))
    };
    let mut statement = conn.prepare("PRAGMA integrity_check").map_err(failed)?;
    let rows = statement.query_map((), |row| row.get::<_, String>(0)).map_err(failed)?;
    let mut error = String::new();
    for row in rows {
        let row = row.map_err(failed)?;
        if row != "ok" {
            error += &row;
            error.push('\n');
        }
    }
    if error.is_empty() {
        return Ok(());
    }
    Err(FileError::other(format!("Failed to verify database\n{error}")))
}
