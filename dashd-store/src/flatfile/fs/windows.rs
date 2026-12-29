//! The calls of Windows, where Core's own differ from a Unix's.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{
    ERROR_DISK_FULL, ERROR_DISK_QUOTA_EXCEEDED, ERROR_HANDLE_DISK_FULL, ERROR_INVALID_FUNCTION,
    ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_SUCCESS, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl,
    INHERITED_ACE, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_WRITE_THROUGH, FILE_ID_INFO, FILE_RENAME_INFO, FileIdInfo, FileRenameInfoEx,
    GetDiskFreeSpaceExW, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetVolumeInformationByHandleW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    SetFileInformationByHandle,
};

/// The path `path` leads to, as Core writes it: Windows puts `\\?\` before it, which Core's does
/// not have. It stays on a path that would lead elsewhere without it.
pub fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    let real = fs::canonicalize(path)?;
    let plain = real.to_str().and_then(|text| {
        let on_a_server = text.strip_prefix(r"\\?\UNC\").map(|rest| format!(r"\\{rest}"));
        on_a_server.or_else(|| text.strip_prefix(r"\\?\").map(str::to_owned))
    });
    Ok(match plain {
        Some(plain) if fs::canonicalize(&plain).is_ok_and(|again| again == real) => plain.into(),
        _ => real,
    })
}

/// Moves the handle's file pointer, unlike on Unix.
pub fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Moves the handle's file pointer, unlike on Unix.
pub(crate) fn write_all_at(file: &File, mut data: &[u8], mut offset: u64) -> io::Result<()> {
    while !data.is_empty() {
        match file.seek_write(data, offset) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                data = &data[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` is an open handle for the call, and `info` a valid out-pointer.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

pub fn link_count(file: &File) -> io::Result<u64> {
    Ok(information(file)?.nNumberOfLinks.into())
}

/// What `file` is on its system: the volume and the number there. A file system without numbers
/// is refused, as two files would seem to be one.
pub fn file_id(file: &File) -> io::Result<(u64, u128)> {
    let mut id = FILE_ID_INFO::default();
    // SAFETY: `file` is an open handle for the call, and `id` a valid out-pointer of that size.
    let done = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut id).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    let (volume, number) = if done != 0 {
        (id.VolumeSerialNumber, u128::from_le_bytes(id.FileId.Identifier))
    } else {
        let error = io::Error::last_os_error();
        let unknown = [ERROR_INVALID_PARAMETER, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED];
        if !error.raw_os_error().is_some_and(|code| unknown.contains(&(code as u32))) {
            return Err(error);
        }
        // FAT has only this one.
        let info = information(file)?;
        let number = u128::from(info.nFileIndexHigh) << 32 | u128::from(info.nFileIndexLow);
        (info.dwVolumeSerialNumber.into(), number)
    };
    if number == 0 {
        let text = "the file system does not number its files";
        return Err(io::Error::new(io::ErrorKind::Unsupported, text));
    }
    Ok((volume, number))
}

/// The entry of a drive's description that says that its files have access lists.
const FILE_PERSISTENT_ACLS: u32 = 8;

fn has_access_lists(file: &File) -> io::Result<bool> {
    let mut flags = 0;
    // SAFETY: `file` is an open handle for the call and `flags` a valid out-pointer; the others may
    // be null, with a length of 0.
    let done = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            std::ptr::null_mut(),
            0,
        )
    };
    match done {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(flags & FILE_PERSISTENT_ACLS != 0),
    }
}

/// The access list that somebody has set for a file itself.
pub struct AccessList {
    /// Within `descriptor`, and not null.
    list: *mut ACL,
    descriptor: PSECURITY_DESCRIPTOR,
    /// Whether it takes nothing from the directory's list.
    is_protected: bool,
}

impl Drop for AccessList {
    fn drop(&mut self) {
        // SAFETY: `GetSecurityInfo` allocated it, and nothing else frees it.
        unsafe { LocalFree(self.descriptor) };
    }
}

impl AccessList {
    /// The list of `file`, which is open with READ_CONTROL and FILE_READ_ATTRIBUTES. None when it has
    /// only what its directory gives to every file, when everybody may do everything with it, and on a
    /// drive without lists.
    pub fn own_of(file: &File) -> io::Result<Option<AccessList>> {
        if !has_access_lists(file)? {
            return Ok(None);
        }
        let (mut list, mut descriptor) = (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: `file` is an open handle for the call, the two out-pointers are valid, and the
        // others may be null.
        let error = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut list,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if error != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        let mut own = AccessList {
            list,
            descriptor,
            is_protected: false,
        };
        if list.is_null() {
            return Ok(None);
        }
        let (mut control, mut revision) = (0, 0);
        // SAFETY: the descriptor is valid until the drop, and so are both out-pointers.
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        own.is_protected = control & SE_DACL_PROTECTED != 0;
        Ok((own.is_protected || own.has_own_entry()?).then_some(own))
    }

    /// Whether it has an entry that is not the directory's.
    fn has_own_entry(&self) -> io::Result<bool> {
        // SAFETY: the list is valid until the drop.
        let count = unsafe { (*self.list).AceCount };
        for n in 0..count.into() {
            let mut entry = std::ptr::null_mut();
            // SAFETY: as above, and `entry` is a valid out-pointer.
            if unsafe { GetAce(self.list, n, &mut entry) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: each entry of a list starts with this header.
            let flags = unsafe { (*entry.cast::<ACE_HEADER>()).AceFlags };
            if u32::from(flags) & INHERITED_ACE == 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Makes it the list of `file`, which is open with READ_CONTROL, WRITE_DAC and
    /// FILE_READ_ATTRIBUTES, unless its drive has no lists. What it had from the directory of its own file, `file` has from its directory.
    pub fn set(&self, file: &File) -> io::Result<()> {
        if !has_access_lists(file)? {
            return Ok(());
        }
        let inherits = match self.is_protected {
            true => PROTECTED_DACL_SECURITY_INFORMATION,
            false => UNPROTECTED_DACL_SECURITY_INFORMATION,
        };
        // SAFETY: `file` is an open handle for the call, the list is valid until the drop, and the
        // others may be null.
        let error = unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | inherits,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                self.list,
                std::ptr::null(),
            )
        };
        match error {
            ERROR_SUCCESS => Ok(()),
            _ => Err(io::Error::from_raw_os_error(error as i32)),
        }
    }
}

/// Opened without any access, which a file that others write or have locked allows too.
pub(crate) fn path_link_count(path: &Path) -> io::Result<u64> {
    link_count(&OpenOptions::new().access_mode(0).open(path)?)
}

/// Whether `code` says that the disk or the user's share of it is full.
pub(crate) fn is_no_space(code: i32) -> bool {
    matches!(code as u32, ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL | ERROR_DISK_QUOTA_EXCEEDED)
}

/// Error codes for tests.
#[cfg(test)]
pub(crate) const EIO: i32 = windows_sys::Win32::Foundation::ERROR_WRITE_FAULT as i32;
#[cfg(test)]
pub(crate) const ENOENT: i32 = windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND as i32;
#[cfg(test)]
pub(crate) const ENOSPC: i32 = ERROR_DISK_FULL as i32;

/// `FlushFileBuffers` refuses a handle that may not write.
pub(crate) const SYNC_WRITES: bool = true;

/// Nothing, as Core: Windows has no way to flush a directory.
// Core: util/fs_helpers.cpp:153-162 DirectoryCommit
pub(crate) fn sync_dir(_: &Path) -> io::Result<()> {
    Ok(())
}

/// `path` with a NUL at its end.
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut path: Vec<u16> = path.as_os_str().encode_wide().collect();
    if path.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a path with a NUL"));
    }
    path.push(0);
    Ok(path)
}

/// [`std::fs::rename`] that returns once the new name is on the disk, also on a network share, where
/// no directory can be flushed.
pub fn rename_through(from: &Path, to: &Path) -> io::Result<()> {
    // The real path of a directory may be longer than 260 characters.
    let long = |path: &Path| match (path.parent().map(fs::canonicalize), path.file_name()) {
        (Some(Ok(dir)), Some(name)) => dir.join(name),
        _ => path.to_owned(),
    };
    let (from, to) = (long(from), wide(&long(to))?);
    let old = wide(&from)?;
    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    // SAFETY: both paths end in a NUL.
    if unsafe { MoveFileExW(old.as_ptr(), to.as_ptr(), flags) } != 0 {
        return Ok(());
    }
    match io::Error::last_os_error() {
        e if e.kind() == io::ErrorKind::PermissionDenied => {
            replace_open_through(&from, &to).map_err(|_| e)
        }
        e => Err(e),
    }
}

/// [`rename_through`] over a file that is open, as [`std::fs::rename`] does it. `to` ends in a NUL.
fn replace_open_through(from: &Path, to: &[u16]) -> io::Result<()> {
    const REPLACE_IF_EXISTS: u32 = 1;
    const POSIX_SEMANTICS: u32 = 2;
    let flags = FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
    let file = OpenOptions::new().access_mode(DELETE).custom_flags(flags).open(from)?;
    let start = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let len = size_of_val(to);
    let mut info = vec![0_u64; (start + len).div_ceil(8).max(size_of::<FILE_RENAME_INFO>() / 8)];
    let too_long = |_| io::Error::from(io::ErrorKind::InvalidFilename);
    let size = u32::try_from(size_of_val(&info[..])).map_err(too_long)?;
    let name = info.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `info` is aligned for a FILE_RENAME_INFO and as long as one with the name `to`.
    unsafe {
        (*name).Anonymous.Flags = REPLACE_IF_EXISTS | POSIX_SEMANTICS;
        (*name).FileNameLength = (len - size_of::<u16>()) as u32;
        let to_name = name.cast::<u8>().add(start).cast::<u16>();
        std::ptr::copy_nonoverlapping(to.as_ptr(), to_name, to.len());
    }
    // SAFETY: `file` is an open handle for the call, and `info` is `size` bytes long.
    let done = unsafe {
        SetFileInformationByHandle(file.as_raw_handle(), FileRenameInfoEx, name.cast(), size)
    };
    match done {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// What the user may still write, as `std::filesystem::space(dir).available`.
pub fn available_space(dir: &Path) -> io::Result<u64> {
    let dir = wide(dir)?;
    let mut available = 0;
    // SAFETY: `dir` ends in a NUL, `available` is a valid out-pointer, and the other two may be
    // null.
    let done = unsafe {
        GetDiskFreeSpaceExW(
            dir.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(available)
}

/// Core sets the file's end to `offset + len`. Failures are ignored, as Core ignores them.
// Core: util/fs_helpers.cpp:240-248
pub(crate) fn allocate_file_range(file: &File, offset: u64, len: u64) {
    let _ = file.set_len(offset.saturating_add(len));
}

/// `FlushFileBuffers` fails on any error.
// Core: util/fs_helpers.cpp:128-133 FileCommit
pub(crate) fn einval_is_ok(r: io::Result<()>) -> io::Result<()> {
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_replaced_while_it_is_open() {
        let dir = tempfile::tempdir().expect("a directory");
        let (new, file) = (dir.path().join("new"), dir.path().join("file"));
        let to =
            wide(&fs::canonicalize(dir.path()).expect("is there").join("file")).expect("no NUL");
        let by_handle = || replace_open_through(&new, &to);
        let by_name = || rename_through(&new, &file);
        fs::write(&file, "0").expect("writes");
        for (text, rename) in [("1", &by_handle as &dyn Fn() -> io::Result<()>), ("22", &by_name)] {
            fs::write(&new, text).expect("writes");
            let open = OpenOptions::new().access_mode(DELETE).open(&file).expect("opens");
            rename().expect("renames");
            drop(open);
            assert_eq!(fs::read_to_string(&file).expect("reads"), text);
            assert!(!new.exists());
        }
        by_handle().expect_err("there is none");
        by_name().expect_err("there is none");
    }
}
