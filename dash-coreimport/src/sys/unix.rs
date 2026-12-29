//! The calls of a Unix.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::datadir_import::FileMetadata;

/// What a file system without reflinks says.
#[cfg(any(not(target_os = "linux"), feature = "test-hooks"))]
pub(crate) const NO_REFLINK: i32 = libc::EOPNOTSUPP;

/// The FICLONE errors that fall back to a hardlink or copy (§2.2); any other
/// error stops P1.
pub(crate) const REFLINK_FALLBACK: [i32; 3] = [libc::EOPNOTSUPP, libc::EXDEV, libc::EINVAL];

pub(crate) fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// The path that [`path_bytes`] gave `bytes` of.
pub(crate) fn path_from_bytes(bytes: &[u8]) -> Option<PathBuf> {
    Some(OsStr::from_bytes(bytes).into())
}

/// `options` for a file that may be a symlink, which is not followed, or a FIFO, whose writer is not
/// waited for. The caller checks what it opened.
pub(crate) fn no_follow_or_wait(options: &mut OpenOptions) -> &mut OpenOptions {
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
}

/// Opens `path`, but not a symlink.
pub(crate) fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    options.custom_flags(libc::O_NOFOLLOW).open(path)
}

/// `open` opens the file for reading.
pub(crate) fn sync_file(path: &Path, open: fn(&Path) -> io::Result<File>) -> io::Result<()> {
    open(path)?.sync_data()
}

pub(crate) fn rename(src: &Path, dst: &Path) -> io::Result<()> {
    fs::rename(src, dst)
}

pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Of a symlink itself, not of what it leads to.
pub(crate) fn metadata(path: &Path) -> io::Result<FileMetadata> {
    let m = fs::symlink_metadata(path)?;
    Ok(FileMetadata {
        len: m.len(),
        modified: (m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128) as u128,
        dev: m.dev(),
        ino: m.ino(),
        nlink: m.nlink(),
        is_dir: m.is_dir(),
        is_symlink: m.file_type().is_symlink(),
    })
}
