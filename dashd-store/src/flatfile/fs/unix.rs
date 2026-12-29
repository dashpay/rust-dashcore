//! The calls of a Unix.

use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};

/// The path `path` leads to, as Core writes it.
pub fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(path)
}

pub fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    file.read_exact_at(buf, offset)
}

pub(crate) fn write_all_at(file: &File, data: &[u8], offset: u64) -> io::Result<()> {
    file.write_all_at(data, offset)
}

pub(crate) fn link_count(file: &File) -> io::Result<u64> {
    file.metadata().map(|m| m.nlink())
}

pub(crate) fn path_link_count(path: &Path) -> io::Result<u64> {
    std::fs::metadata(path).map(|m| m.nlink())
}

/// Whether `code` says that the disk or the user's share of it is full.
pub(crate) fn is_no_space(code: i32) -> bool {
    matches!(code, libc::ENOSPC | libc::EDQUOT)
}

/// Error codes for tests.
#[cfg(test)]
pub(crate) use libc::{EIO, ENOENT, ENOSPC};

/// `fsync` works through any descriptor.
pub(crate) const SYNC_WRITES: bool = false;

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    dir_einval_is_ok(File::open(dir)?.sync_all())
}

pub fn available_space(dir: &Path) -> io::Result<u64> {
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c` is a valid NUL-terminated path and `st` points to writable memory of the
    // right type; statvfs initialises it on success.
    if unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statvfs returned 0, so it filled the struct.
    let st = unsafe { st.assume_init() };
    // The field types differ between platforms (u64 on Linux).
    #[allow(clippy::unnecessary_cast)]
    Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Core's macOS branch, which takes `offset` to be the file's size: reserve `len` bytes past the
/// physical end of the file, contiguous if it can, then set its size to `offset + len`. Failures
/// are ignored, as Core ignores them.
// Core: util/fs_helpers.cpp:249-263
#[cfg(target_os = "macos")]
pub(crate) fn allocate_file_range(file: &File, offset: u64, len: u64) {
    use std::os::unix::io::AsRawFd;
    // Core's length is an `unsigned int`, which always fits.
    let Ok(length) = libc::off_t::try_from(len) else {
        return;
    };
    let mut fst = libc::fstore_t {
        fst_flags: libc::F_ALLOCATECONTIG,
        fst_posmode: libc::F_PEOFPOSMODE,
        fst_offset: 0,
        fst_length: length,
        fst_bytesalloc: 0,
    };
    // SAFETY: `file` is an open descriptor for the duration of the call, and `fst` is a valid
    // `fstore_t` that F_PREALLOCATE reads and writes.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut fst) } == -1 {
        fst.fst_flags = libc::F_ALLOCATEALL;
        // SAFETY: as above.
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut fst) };
    }
    let _ = file.set_len(offset.saturating_add(len));
}

/// Core's `HAVE_POSIX_FALLOCATE` branch: reserve the file from its start to `offset + len`, else
/// fall back to writing zeros.
// Core: util/fs_helpers.cpp:265-269
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "illumos",
    target_os = "solaris"
))]
pub(crate) fn allocate_file_range(file: &File, offset: u64, len: u64) {
    use std::os::unix::io::AsRawFd;
    if let Ok(end) = libc::off_t::try_from(offset.saturating_add(len)) {
        // SAFETY: `file` is an open descriptor for the duration of the call; posix_fallocate
        // only reads its integer arguments.
        if unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, end) } == 0 {
            return;
        }
    }
    zero_fill(file, offset, len);
}

/// Any other Unix has only Core's fallback. Core builds its `MAC_OSX` branch for macOS alone, so
/// other Apple OSes get the fallback too.
#[cfg(not(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "illumos",
    target_os = "solaris"
)))]
pub(crate) fn allocate_file_range(file: &File, offset: u64, len: u64) {
    zero_fill(file, offset, len);
}

/// Core's fallback: write `len` zeros from `offset`, 64 KiB at a time. Failures are ignored, as
/// Core ignores `fwrite`'s. A range that ends past `u64::MAX` writes nothing: the offset would
/// wrap into live data.
// Core: util/fs_helpers.cpp:270-282
#[cfg(not(target_os = "macos"))]
pub(crate) fn zero_fill(file: &File, mut offset: u64, mut len: u64) {
    if offset.checked_add(len).is_none() {
        return;
    }
    let zeros = [0u8; 65536];
    while len > 0 {
        let now = len.min(zeros.len() as u64);
        let _ = file.write_all_at(&zeros[..now as usize], offset);
        offset += now;
        len -= now;
    }
}

/// Core's `FileCommit` sync-error rule for file data: on Unix other than Apple, where
/// `sync_data` calls `fdatasync` or `fsync`, OS `EINVAL` counts as synced; Apple's `F_FULLFSYNC`
/// fails on any error.
// Core: v24.0.2 src/flatfile.cpp:94 -> src/util/fs_helpers.cpp:134-146
pub(crate) fn einval_is_ok(r: io::Result<()>) -> io::Result<()> {
    #[cfg(all(unix, not(target_vendor = "apple")))]
    if let Err(ref e) = r
        && e.raw_os_error() == Some(libc::EINVAL)
    {
        return Ok(());
    }
    r
}

/// The directory sync accepts OS `EINVAL` on every Unix, Apple included. Core's
/// `DirectoryCommit` is a plain `fsync` whose result it ignores, not `FileCommit`.
// Core: v24.0.2 src/flatfile.cpp:99 -> src/util/fs_helpers.cpp:153-162
pub(crate) fn dir_einval_is_ok(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        r => r,
    }
}
