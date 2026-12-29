use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Seek as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::Path;

#[cfg(windows)]
use dashd_store::flatfile::{AccessList, rename_through};

#[cfg(not(windows))]
use super::file::file_id;
#[cfg(windows)]
use super::file::is_missing;
#[cfg(unix)]
use super::file::unless_open;

/// What the wallet does to its files without SQLite. The crash tests record it in SQLite's log.
pub(crate) trait WalletFs: Send + Sync {
    /// Makes the empty file `path`, which only its owner may read, and on Windows those who may use
    /// `file`: it is going to replace that one if there is one. Fails when there is a file `path`.
    fn create(&self, path: &Path, file: &Path) -> io::Result<()>;
    /// Gives the empty file `to` what `from` has.
    fn copy(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn remove(&self, path: &Path) -> io::Result<()>;
    fn create_dir(&self, path: &Path) -> io::Result<()>;
    /// Removes an empty directory.
    fn remove_dir(&self, path: &Path) -> io::Result<()>;
    /// Writes zeros over the first `most` bytes of `file`, which was opened as `path`, and no more
    /// than it has.
    fn overwrite_zero(&self, path: &Path, file: &File, most: u64) -> io::Result<()>;
    /// Syncs `file`, which was opened as `path`.
    fn sync_file(&self, path: &Path, file: &File) -> io::Result<()>;
    fn sync_dir(&self, path: &Path) -> io::Result<()>;
}

#[cfg(windows)]
const FILE_SHARE_READ: u32 = 1;
#[cfg(windows)]
const FILE_SHARE_WRITE: u32 = 2;
/// The right to remove or rename a file.
#[cfg(windows)]
const DELETE: u32 = 0x0001_0000;
/// The rights to read a file's access list, and to set it.
#[cfg(windows)]
const READ_CONTROL: u32 = 0x0002_0000;
#[cfg(windows)]
const WRITE_DAC: u32 = 0x0004_0000;
#[cfg(windows)]
const FILE_WRITE_DATA: u32 = 2;
#[cfg(windows)]
const FILE_READ_ATTRIBUTES: u32 = 0x80;
/// The rights to add a file to a directory, and a directory.
#[cfg(windows)]
const FILE_ADD_FILE: u32 = 2;
#[cfg(windows)]
const FILE_ADD_SUBDIRECTORY: u32 = 4;
/// What a network share says when a directory is to be flushed.
#[cfg(windows)]
const NO_FLUSH: [i32; 2] = [
    1,  // ERROR_INVALID_FUNCTION
    50, // ERROR_NOT_SUPPORTED
];
#[cfg(windows)]
pub(super) const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
/// Opens a link itself.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Locks the file `path`, and makes it first when there is none. A lock on a file that was removed
/// meanwhile is not given, so whoever removes a wallet's directory may remove the file first. A link
/// is not followed: it could have a file made anywhere. A FIFO does not block.
pub(super) fn lock_file(path: &Path) -> Result<File, TryLockError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    // Without FILE_SHARE_DELETE nobody removes or renames the file while it is open.
    #[cfg(windows)]
    options
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    // Closing any other name of a database that is open would drop its locks.
    #[cfg(unix)]
    if fs::metadata(path).is_ok() {
        unless_open(path, || Ok(())).map_err(TryLockError::Error)?;
    }
    let file = options.open(path).map_err(TryLockError::Error)?;
    #[cfg(unix)]
    if !file.metadata().map_err(TryLockError::Error)?.is_file() {
        return Err(TryLockError::Error(io::Error::other("not a regular file")));
    }
    file.try_lock()?;
    #[cfg(windows)]
    {
        Ok(file)
    }
    #[cfg(not(windows))]
    {
        match (fs::metadata(path), file.metadata()) {
            (Ok(there), Ok(locked)) if file_id(path, &there) == file_id(path, &locked) => Ok(file),
            _ => Err(TryLockError::WouldBlock),
        }
    }
}

pub(crate) struct OsFs;

impl WalletFs for OsFs {
    #[cfg(unix)]
    fn create(&self, path: &Path, _file: &Path) -> io::Result<()> {
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map(drop)
    }

    #[cfg(windows)]
    fn create(&self, path: &Path, file: &Path) -> io::Result<()> {
        let own =
            match OpenOptions::new().access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES).open(file) {
                Err(e) if is_missing(&e) => None,
                file => AccessList::own_of(&file?)?,
            };
        let mut options = OpenOptions::new();
        // Nobody opens it before it has its list: a handle keeps the rights that it was opened with.
        options.write(true).create_new(true).share_mode(0);
        let Some(own) = own else {
            return options.open(path).map(drop);
        };
        let rights = FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC;
        let new = options.access_mode(rights).open(path)?;
        own.set(&new).map_err(|e| {
            drop(new);
            let left = match fs::remove_file(path) {
                Ok(()) => String::new(),
                Err(e) => format!(", and the empty file is left: {e}"),
            };
            io::Error::new(e.kind(), format!("cannot set its access list: {e}{left}"))
        })
    }

    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut to = open_sole(to, false)?;
        if to.metadata()?.len() != 0 {
            return Err(replaced());
        }
        io::copy(&mut File::open(from)?, &mut to).map(drop)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        #[cfg(windows)]
        return rename_through(from, to);
        #[cfg(not(windows))]
        fs::rename(from, to)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn create_dir(&self, path: &Path) -> io::Result<()> {
        fs::create_dir(path)
    }

    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        fs::remove_dir(path)
    }

    fn overwrite_zero(&self, _path: &Path, mut file: &File, most: u64) -> io::Result<()> {
        let len = file.metadata()?.len().min(most);
        file.rewind()?;
        io::copy(&mut io::repeat(0).take(len), &mut file)?;
        file.flush()
    }

    fn sync_file(&self, _path: &Path, file: &File) -> io::Result<()> {
        file.sync_all()
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        #[cfg(not(windows))]
        {
            File::open(path)?.sync_all()
        }
        // An old wallet's secret keys are wiped once the names of the new one are on the disk.
        #[cfg(windows)]
        {
            // A directory opens with this flag alone, and is flushed only through a handle that may
            // add to it. A user may have one of the rights: in C:\ it is the second.
            let open = |right| {
                let mut options = OpenOptions::new();
                options.access_mode(right).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)
            };
            let dir = match open(FILE_ADD_FILE) {
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    open(FILE_ADD_SUBDIRECTORY)
                }
                dir => dir,
            };
            match dir?.sync_all() {
                // [`rename_through`] has written a new name. One that was removed may come back when
                // the server crashes.
                Err(e) if e.raw_os_error().is_some_and(|code| NO_FLUSH.contains(&code)) => Ok(()),
                done => done,
            }
        }
    }
}

/// Whether another program has a file open that does not let us write to it meanwhile.
pub(super) fn is_in_use(e: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    cfg!(windows) && e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
}

/// Opens the regular file `path` to read and write it. Somebody else may have put anything under the
/// name: a link is not followed, and a FIFO does not block.
pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    open_regular_by(OpenOptions::new().read(true).write(true), path)
}

fn open_regular_by(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// [`open_regular`] for a file that has no other name, under which it may be somebody else's. On
/// Windows that stays so for as long as the result is open, and unless `shared`, a file that is open
/// to be written is refused: it is in use.
pub(crate) fn open_sole(path: &Path, shared: bool) -> io::Result<File> {
    let other = || Err(io::Error::other("it is a link, has another name too or is no file"));
    // Closing any other name of a database that is open would drop its locks.
    if !is_sole(path)? {
        return other();
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    // Else the name that was checked could be removed before the check, and another one be left.
    #[cfg(windows)]
    options.share_mode(match shared {
        true => FILE_SHARE_READ | FILE_SHARE_WRITE,
        false => FILE_SHARE_READ,
    });
    #[cfg(not(windows))]
    let _ = shared;
    let file = open_regular_by(&mut options, path)?;
    if has_other_name(&file)? {
        return other();
    }
    Ok(file)
}

/// Whether `path` is a regular file and has no other name. It is not opened to write.
pub(super) fn is_sole(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    {
        Ok(meta.is_file() && meta.nlink() <= 1)
    }
    // Opened without any access, which a file that SQLite has open allows too.
    #[cfg(windows)]
    {
        Ok(meta.is_file() && !has_other_name(&OpenOptions::new().access_mode(0).open(path)?)?)
    }
}

/// Fails when somebody has `file` open who does not let it be replaced, as SQLite does not. While the
/// result is open, SQLite does not open it, and [`WalletFs::rename`] can replace it.
#[cfg(windows)]
pub(crate) fn keep_unused(file: &Path) -> io::Result<Option<File>> {
    match OpenOptions::new().access_mode(DELETE).open(file) {
        Err(e) if is_missing(&e) => Ok(None),
        // A link is replaced itself, which takes no right to the file that it names. Without that
        // right it stays unknown whether somebody has that file open.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && file.is_symlink() => Ok(None),
        file => file.map(Some),
    }
}

#[cfg(not(windows))]
pub(super) fn keep_unused(_: &Path) -> io::Result<Option<File>> {
    Ok(None)
}

fn replaced() -> io::Error {
    io::Error::other("another file has taken its place")
}

/// Fails unless `path` is a file with no other name, and with `empty` nothing in it: somebody else
/// may have put another one there since it was made. On Windows the name stays its own for as long
/// as the result is open. Elsewhere closing it would drop SQLite's locks, so it is not opened.
pub(super) fn keep_sole(path: &Path, empty: bool) -> io::Result<Option<File>> {
    #[cfg(windows)]
    let (sole, len, file) = {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        (meta.is_file() && !has_other_name(&file)?, meta.len(), Some(file))
    };
    #[cfg(unix)]
    let (sole, len, file) = (is_sole(path)?, fs::symlink_metadata(path)?.len(), None);
    match sole && (!empty || len == 0) {
        true => Ok(file),
        false => Err(replaced()),
    }
}

#[cfg(unix)]
pub(super) fn has_other_name(file: &File) -> io::Result<bool> {
    Ok(file.metadata()?.nlink() > 1)
}

#[cfg(windows)]
pub(super) fn has_other_name(file: &File) -> io::Result<bool> {
    Ok(dashd_store::flatfile::link_count(file)? > 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::db::file::OpenFile;
    use crate::tests::symlink;

    #[test]
    fn a_directory_flushes() {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        fs::write(dir.path().join("file"), "content").expect("writes");
        OsFs.sync_dir(dir.path()).expect("flushes");
        OsFs.sync_dir(&dir.path().join("none")).expect_err("there is none");
    }

    #[test]
    fn a_lock_makes_no_file_elsewhere() {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let [file, link] = ["file", "link"].map(|name| dir.path().join(name));
        symlink(&file, &link).expect("links");
        let lock = lock_file(&link);
        // Windows locks the link itself.
        assert_eq!(lock.is_err(), cfg!(unix));
        assert!(!file.exists());
        drop(lock_file(&file).expect("locks"));
        assert!(file.exists());
    }

    /// Nobody reads the FIFO.
    #[cfg(unix)]
    #[test]
    fn a_lock_waits_for_no_fifo_and_opens_no_database() {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let [fifo, file, name] = ["fifo", "file", "name"].map(|name| dir.path().join(name));
        let made = std::process::Command::new("mkfifo").arg(&fifo).status().expect("runs");
        assert!(made.success());
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(lock_file(&fifo).is_err()));
        assert_eq!(receiver.recv_timeout(std::time::Duration::from_secs(60)), Ok(true));

        fs::write(&file, "content").expect("writes");
        fs::hard_link(&file, &name).expect("links");
        let open = OpenFile::new(&file).expect("reads");
        lock_file(&name).map(drop).expect_err("is open as a database");
        drop(open);
        lock_file(&name).map(drop).expect("locks");
    }

    #[test]
    fn only_a_regular_file_with_one_name_is_opened() {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let [file, link, name] = ["file", "link", "name"].map(|name| dir.path().join(name));
        fs::write(&file, "content").expect("writes");
        symlink(&file, &link).expect("links");
        let mut others = vec![link];
        #[cfg(unix)]
        let _reader = {
            let fifo = dir.path().join("fifo");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status().expect("runs");
            assert!(made.success());
            // A FIFO that somebody reads opens at once.
            let reader = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&fifo);
            others.push(fifo);
            reader
        };
        #[cfg(windows)]
        others.push(dir.path().to_owned());
        for name in &others {
            open_regular(name).expect_err("is no regular file");
            open_sole(name, false).expect_err("is no regular file");
            assert!(!is_sole(name).expect("reads"));
            #[cfg(unix)]
            lock_file(name).map(drop).expect_err("is no regular file");
        }
        fs::hard_link(&file, &name).expect("links");
        open_regular(&name).expect("opens");
        for name in [&file, &name] {
            open_sole(name, false).expect_err("has two names");
        }
        fs::remove_file(&name).expect("removes");
        let opened = open_sole(&file, false).expect("opens");
        io::read_to_string(&opened).expect("reads");
        OsFs.overwrite_zero(&file, &opened, 3).expect("writes");
        assert_eq!(fs::read(&file).expect("reads"), b"\0\0\0tent");
        OsFs.overwrite_zero(&file, &opened, u64::MAX).expect("writes");
        assert_eq!(fs::read(&file).expect("reads"), [0; 7]);
    }

    #[test]
    fn an_unfinished_file_keeps_its_name() {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let [file, link, name] = ["file", "link", "name"].map(|name| dir.path().join(name));
        for content in ["", "content"] {
            fs::write(&file, content).expect("writes");
            symlink(&file, &link).expect("links");
            keep_sole(&link, false).map(drop).expect_err("is a link");
            fs::hard_link(&file, &name).expect("links");
            keep_sole(&file, false).map(drop).expect_err("has two names");
            fs::remove_file(&name).expect("removes");
            fs::remove_file(&link).expect("removes");
            assert_eq!(keep_sole(&file, true).is_ok(), content.is_empty());
            let kept = keep_sole(&file, false).expect("is a file of its own");
            assert_eq!(fs::rename(&file, &name).is_err(), cfg!(windows));
            drop(kept);
            let _ = fs::rename(&name, &file);
            assert_eq!(fs::read_to_string(&file).expect("reads"), content);
        }
    }
}
