//! The calls of Windows.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use dashd_store::flatfile::{file_id, link_count};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
};

use crate::datadir_import::FileMetadata;

/// What a file system without reflinks says.
pub(crate) const NO_REFLINK: i32 = ERROR_NOT_SUPPORTED as i32;

/// The reflink errors that fall back to a hardlink or copy (§2.2); any other
/// error stops P1.
pub(crate) const REFLINK_FALLBACK: [i32; 3] =
    [NO_REFLINK, ERROR_NOT_SAME_DEVICE as i32, ERROR_INVALID_FUNCTION as i32];

/// UTF-8, but for a path that is not Unicode, which [`path_from_bytes`] does not take back.
pub(crate) fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_encoded_bytes()
}

/// The path that [`path_bytes`] gave `bytes` of.
pub(crate) fn path_from_bytes(bytes: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(bytes).ok().map(PathBuf::from)
}

/// `options` for a file that may be a symlink, which is opened itself, not followed. The caller
/// checks what it opened.
pub(crate) fn no_follow_or_wait(options: &mut OpenOptions) -> &mut OpenOptions {
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
}

/// Opens `path`, but not a symlink.
pub(crate) fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    let file = no_follow_or_wait(options).open(path)?;
    if file.metadata()?.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a symbolic link"));
    }
    Ok(file)
}

/// `FlushFileBuffers` asks for a handle that may write.
pub(crate) fn sync_file(path: &Path, _: fn(&Path) -> io::Result<File>) -> io::Result<()> {
    open_no_follow(OpenOptions::new().write(true), path)?.sync_data()
}

/// A directory also takes the place of an empty one, as on Unix. One that holds something gives
/// `DirectoryNotEmpty`.
pub(crate) fn rename(src: &Path, dst: &Path) -> io::Result<()> {
    let is_dir = |path| std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    if is_dir(src) && is_dir(dst) {
        std::fs::remove_dir(dst)?;
    }
    std::fs::rename(src, dst)
}

/// Windows has no way to flush a directory.
pub(crate) fn sync_dir(_: &Path) -> io::Result<()> {
    Ok(())
}

/// Whether two open files are one.
#[cfg(feature = "wallet")]
pub(crate) fn same_file(a: &File, b: &File) -> io::Result<bool> {
    Ok(file_id(a)? == file_id(b)?)
}

/// Of a symlink itself, not of what it leads to. A path that is not Unicode is refused, as the
/// journal could not be read back with it.
pub(crate) fn metadata(path: &Path) -> io::Result<FileMetadata> {
    if path.to_str().is_none() {
        let text = format!("{}: the name is not Unicode", path.display());
        return Err(io::Error::new(io::ErrorKind::InvalidInput, text));
    }
    let file = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let (dev, number) = file_id(&file)?;
    // The journal has room for the numbers of NTFS, and not for the larger ones of ReFS.
    let ino = u64::try_from(number).map_err(|_| {
        io::Error::new(io::ErrorKind::Unsupported, "the file's number has more than 64 bits")
    })?;
    let m = file.metadata()?;
    let modified = m.modified()?.duration_since(UNIX_EPOCH).map_or(0, |time| time.as_nanos());
    Ok(FileMetadata {
        len: m.len(),
        modified,
        dev,
        ino,
        nlink: link_count(&file)?,
        is_dir: m.is_dir(),
        is_symlink: m.file_type().is_symlink(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::windows::ffi::OsStringExt as _;
    use std::os::windows::fs::symlink_file;

    use super::*;

    #[test]
    fn a_directory_takes_the_place_of_an_empty_one_only() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        for path in [&from, &to] {
            fs::create_dir(path).unwrap();
        }
        fs::write(from.join("blk"), b"new").unwrap();
        fs::write(to.join("blk"), b"old").unwrap();
        assert_eq!(rename(&from, &to).unwrap_err().kind(), io::ErrorKind::DirectoryNotEmpty);
        assert_eq!(fs::read(from.join("blk")).unwrap(), b"new");
        assert_eq!(fs::read(to.join("blk")).unwrap(), b"old");
        fs::remove_file(to.join("blk")).unwrap();
        rename(&from, &to).unwrap();
        assert!(!from.exists());
        assert_eq!(fs::read(to.join("blk")).unwrap(), b"new");
        // A file replaces a file.
        fs::write(&from, b"file").unwrap();
        rename(&from, &to.join("blk")).unwrap();
        assert_eq!(fs::read(to.join("blk")).unwrap(), b"file");
    }

    #[test]
    fn a_file_is_known_by_its_number() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b, link) = (dir.path().join("a"), dir.path().join("b"), dir.path().join("link"));
        fs::write(&a, b"same").unwrap();
        fs::write(&b, b"same").unwrap();
        fs::hard_link(&a, dir.path().join("hard")).unwrap();
        symlink_file(&a, &link).unwrap();
        let of = |path: &Path| metadata(path).unwrap();
        assert_eq!((of(&a).len, of(&a).nlink), (4, 2));
        assert_eq!(of(&a).id(), of(&dir.path().join("hard")).id());
        assert_ne!(of(&a).id(), of(&b).id());
        assert_ne!(of(&a).id(), of(&link).id());
        assert!(of(&link).is_symlink && !of(&a).is_symlink && of(dir.path()).is_dir);
    }

    #[test]
    fn a_link_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let (file, link) = (dir.path().join("file"), dir.path().join("link"));
        fs::write(&file, b"kept").unwrap();
        symlink_file(&file, &link).unwrap();
        assert!(open_no_follow(File::options().write(true), &link).is_err());
        assert!(sync_file(&link, |path| File::open(path)).is_err());
        sync_file(&file, |path| File::open(path)).unwrap();
        let missing = dir.path().join("missing");
        assert!(sync_file(&missing, |path| File::open(path)).is_err());
        assert!(!missing.exists());
        assert_eq!(fs::read(&file).unwrap(), b"kept");
    }

    #[test]
    fn a_path_that_is_not_unicode_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(std::ffi::OsString::from_wide(&[0x61, 0xd800]));
        fs::write(&path, b"x").unwrap();
        assert_eq!(metadata(&path).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(path_from_bytes(path_bytes(&path)), None);
        let path = dir.path().join("\u{e4}\u{1f600}");
        assert_eq!(path_from_bytes(path_bytes(&path)), Some(path));
    }
}
