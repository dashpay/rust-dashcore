//! A recording VFS over SQLite's `unix` VFS. While recording, it logs every creation, write,
//! truncate, sync and delete of the files SQLite opens through it, with offsets and bytes. A sync
//! (of a directory too) is logged and not performed, recording or not: the image model decides
//! what it made durable, and the disk is not waited on. [`fail`] makes the same calls fail.
//!
//! It copies the `unix` VFS and replaces `xOpen` (to wrap each file) and `xDelete` (to log it);
//! the copied methods see the same `pAppData`, so they behave as `unix`'s own. The `-shm` file is
//! opened by `unix` itself, not through `xOpen`, so it is never logged: an image never has one.
//!
//! A program that also moves files itself logs that with [`record`], and asks [`fault`] whether to
//! fail. A log can be about several directories: [`stop_with_dirs`] tells which event is of which.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::ffi::{CStr, OsStr, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, Once, OnceLock, PoisonError};

use rusqlite::ffi;

/// The name to open a database through.
pub const NAME: &str = "dash-recording";

/// One logged operation. `file` is the file's name in its directory.
#[derive(Debug, Clone)]
pub enum Event {
    /// The file's name appeared in the directory, for an empty file.
    Create {
        file: String,
    },
    Write {
        file: String,
        offset: u64,
        data: Vec<u8>,
    },
    Truncate {
        file: String,
        size: u64,
    },
    Sync {
        file: String,
    },
    Delete {
        file: String,
    },
    Rename {
        from: String,
        to: String,
    },
    /// Every creation, rename and delete so far is durable. Logged only after one.
    SyncDir,
    /// The directory itself was made, in a parent that is durable.
    CreateDir,
    /// The directory itself was removed.
    RemoveDir,
    /// Whether there is a directory is durable: its parent was synced.
    SyncParent,
    /// The test's marker: the call that made commit `commit` returned; with `durable`, a crash
    /// from here on keeps every commit up to it.
    Acked {
        commit: usize,
        durable: bool,
    },
}

struct Recorder {
    on: bool,
    /// Each with its directory.
    events: Vec<(PathBuf, Event)>,
    /// The directories with a creation, rename or delete after their last [`Event::SyncDir`].
    dirty: BTreeSet<PathBuf>,
}

static LOG: Mutex<Recorder> = Mutex::new(Recorder {
    on: false,
    events: Vec::new(),
    dirty: BTreeSet::new(),
});

/// What [`fail`] asked for.
struct Fault {
    /// Calls to let through first.
    skip: usize,
    /// Calls to fail then.
    times: usize,
    failed: usize,
}

static FAULT: Mutex<Fault> = Mutex::new(Fault {
    skip: 0,
    times: 0,
    failed: 0,
});

/// One recording at a time: every test of the binary takes this first.
pub fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn recorder() -> MutexGuard<'static, Recorder> {
    LOG.lock().unwrap_or_else(PoisonError::into_inner)
}

fn log(dir: &Path, event: impl FnOnce() -> Event) {
    let mut r = recorder();
    if r.on {
        let event = event();
        match event {
            Event::Create {
                ..
            }
            | Event::Rename {
                ..
            }
            | Event::Delete {
                ..
            } => {
                r.dirty.insert(dir.to_owned());
            }
            Event::SyncDir if !r.dirty.remove(dir) => return,
            _ => {}
        }
        r.events.push((dir.to_owned(), event));
    }
}

/// Logs what the program did in the directory `dir` itself.
pub fn record(dir: &Path, event: Event) {
    log(dir, || event);
}

/// Lets `skip` calls that change a file or the directory through, then fails the next `times`.
pub fn fail(skip: usize, times: usize) {
    *FAULT.lock().unwrap_or_else(PoisonError::into_inner) = Fault {
        skip,
        times,
        failed: 0,
    };
}

/// Ends [`fail`]; the number of calls it failed.
pub fn heal() -> usize {
    let failed = FAULT.lock().unwrap_or_else(PoisonError::into_inner).failed;
    fail(0, 0);
    failed
}

/// Counts one call that changes a file or the directory, and says whether it has to fail.
pub fn fault() -> bool {
    let mut fault = FAULT.lock().unwrap_or_else(PoisonError::into_inner);
    if fault.times == 0 {
        return false;
    }
    if fault.skip > 0 {
        fault.skip -= 1;
        return false;
    }
    fault.times -= 1;
    fault.failed += 1;
    true
}

/// Starts a recording with an empty log.
pub fn start() {
    let mut r = recorder();
    r.on = true;
    r.events.clear();
    r.dirty.clear();
}

/// Ends the recording and returns its log.
pub fn stop() -> Vec<Event> {
    stop_with_dirs().into_iter().map(|(_, event)| event).collect()
}

/// Ends the recording and returns its log, with the directory of each event; that of
/// [`Event::Acked`] is empty.
pub fn stop_with_dirs() -> Vec<(PathBuf, Event)> {
    let mut r = recorder();
    r.on = false;
    std::mem::take(&mut r.events)
}

pub fn acked(commit: usize, durable: bool) {
    log(Path::new(""), || Event::Acked {
        commit,
        durable,
    });
}

/// `unix`, which every file operation is forwarded to.
static INNER: OnceLock<usize> = OnceLock::new();

fn inner_vfs() -> *mut ffi::sqlite3_vfs {
    *INNER.get().expect("registered") as *mut ffi::sqlite3_vfs
}

/// Registers the VFS (once per process).
pub fn register() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: `unix` is a static VFS that lives for the process; the copy is leaked, as a
        // registered VFS must outlive every connection.
        unsafe {
            let unix = ffi::sqlite3_vfs_find(c"unix".as_ptr());
            assert!(!unix.is_null(), "SQLite has the unix VFS");
            INNER.set(unix as usize).expect("registered once");
            let mut vfs = *unix;
            vfs.zName = c"dash-recording".as_ptr();
            vfs.pNext = std::ptr::null_mut();
            vfs.szOsFile = (size_of::<File>() + (*unix).szOsFile as usize) as c_int;
            vfs.xOpen = Some(x_open);
            vfs.xDelete = Some(x_delete);
            let rc = ffi::sqlite3_vfs_register(Box::leak(Box::new(vfs)), 0);
            assert_eq!(rc, ffi::SQLITE_OK);
        }
    });
}

/// Our file: SQLite's base struct, then `unix`'s file, which lives right after it in the same
/// allocation (`szOsFile` covers both).
#[repr(C)]
struct File {
    base: ffi::sqlite3_file,
    inner: *mut ffi::sqlite3_file,
    /// The file's directory and its name there; null for a temporary file, which is not logged.
    place: *mut (PathBuf, String),
    /// The first sync also syncs the directory, as `unix` does for a journal it may have created.
    sync_dir: Cell<bool>,
}

fn place_of(path: &CStr) -> (PathBuf, String) {
    let path = Path::new(OsStr::from_bytes(path.to_bytes()));
    let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned();
    (path.parent().unwrap_or(Path::new("")).to_owned(), name)
}

unsafe fn file<'a>(f: *mut ffi::sqlite3_file) -> &'a File {
    // SAFETY: SQLite passes back the file our `x_open` filled.
    unsafe { &*f.cast::<File>() }
}

unsafe fn inner(
    f: *mut ffi::sqlite3_file,
) -> (*mut ffi::sqlite3_file, &'static ffi::sqlite3_io_methods) {
    // SAFETY: an open file's inner file has its methods set by `unix`'s `xOpen`.
    unsafe {
        let inner = file(f).inner;
        (inner, &*(*inner).pMethods)
    }
}

unsafe fn place(f: *mut ffi::sqlite3_file) -> Option<(PathBuf, String)> {
    // SAFETY: `place` is null or a leaked box, freed only by `x_close`.
    unsafe { file(f).place.as_ref().cloned() }
}

unsafe extern "C" fn x_open(
    _vfs: *mut ffi::sqlite3_vfs,
    z_name: ffi::sqlite3_filename,
    f: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> c_int {
    // SAFETY: `f` has room for our `File` and `unix`'s file after it (`szOsFile`).
    unsafe {
        let inner = f.cast::<u8>().add(size_of::<File>()).cast::<ffi::sqlite3_file>();
        (*inner).pMethods = std::ptr::null();
        let vfs = inner_vfs();
        let path = (!z_name.is_null()).then(|| CStr::from_ptr(z_name));
        let creates = flags & ffi::SQLITE_OPEN_CREATE != 0
            && path.is_some_and(|p| {
                !Path::new(OsStr::from_bytes(p.to_bytes())).try_exists().unwrap_or(true)
            });
        if creates && fault() {
            (*f).pMethods = std::ptr::null();
            return ffi::SQLITE_CANTOPEN;
        }
        let rc = ((*vfs).xOpen.expect("unix opens"))(vfs, z_name, inner, flags, out_flags);
        if rc != ffi::SQLITE_OK {
            if !(*inner).pMethods.is_null() {
                ((*(*inner).pMethods).xClose.expect("closes"))(inner);
            }
            (*f).pMethods = std::ptr::null();
            return rc;
        }
        if let Some((dir, file)) = path.filter(|_| creates).map(place_of) {
            record(
                &dir,
                Event::Create {
                    file,
                },
            );
        }
        let place = path.map_or(std::ptr::null_mut(), |p| Box::into_raw(Box::new(place_of(p))));
        let journal =
            ffi::SQLITE_OPEN_MAIN_JOURNAL | ffi::SQLITE_OPEN_SUPER_JOURNAL | ffi::SQLITE_OPEN_WAL;
        let sync_dir = flags & ffi::SQLITE_OPEN_CREATE != 0 && flags & journal != 0;
        f.cast::<File>().write(File {
            base: ffi::sqlite3_file {
                pMethods: &METHODS,
            },
            inner,
            place,
            sync_dir: Cell::new(sync_dir),
        });
        ffi::SQLITE_OK
    }
}

unsafe extern "C" fn x_delete(
    _vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    sync_dir: c_int,
) -> c_int {
    // SAFETY: SQLite passes a path. Forwarded to `unix` without its directory sync, as a sync is
    // logged and not performed.
    unsafe {
        if fault() {
            return ffi::SQLITE_IOERR_DELETE;
        }
        let vfs = inner_vfs();
        let rc = ((*vfs).xDelete.expect("unix deletes"))(vfs, z_name, 0);
        if rc == ffi::SQLITE_OK {
            let (dir, file) = place_of(CStr::from_ptr(z_name));
            record(
                &dir,
                Event::Delete {
                    file,
                },
            );
            if sync_dir & 1 != 0 {
                record(&dir, Event::SyncDir);
            }
        }
        rc
    }
}

static METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    // Version 2: shared memory, but no memory-mapped I/O (`mmap_size` is 0 anyway).
    iVersion: 2,
    xClose: Some(x_close),
    xRead: Some(x_read),
    xWrite: Some(x_write),
    xTruncate: Some(x_truncate),
    xSync: Some(x_sync),
    xFileSize: Some(x_file_size),
    xLock: Some(x_lock),
    xUnlock: Some(x_unlock),
    xCheckReservedLock: Some(x_check_reserved_lock),
    xFileControl: Some(x_file_control),
    xSectorSize: Some(x_sector_size),
    xDeviceCharacteristics: Some(x_device_characteristics),
    xShmMap: Some(x_shm_map),
    xShmLock: Some(x_shm_lock),
    xShmBarrier: Some(x_shm_barrier),
    xShmUnmap: Some(x_shm_unmap),
    xFetch: None,
    xUnfetch: None,
};

unsafe extern "C" fn x_close(f: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: the last call on the file: close `unix`'s, then free the name.
    unsafe {
        let (inner, m) = inner(f);
        let rc = (m.xClose.expect("closes"))(inner);
        let place = file(f).place;
        if !place.is_null() {
            drop(Box::from_raw(place));
        }
        rc
    }
}

unsafe extern "C" fn x_read(
    f: *mut ffi::sqlite3_file,
    buf: *mut c_void,
    amt: c_int,
    off: i64,
) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xRead.expect("reads"))(inner, buf, amt, off)
    }
}

unsafe extern "C" fn x_write(
    f: *mut ffi::sqlite3_file,
    buf: *const c_void,
    amt: c_int,
    off: i64,
) -> c_int {
    // SAFETY: `buf` holds `amt` bytes; forwarded unchanged.
    unsafe {
        if let Some((dir, file)) = place(f) {
            if fault() {
                return ffi::SQLITE_IOERR_WRITE;
            }
            log(&dir, || Event::Write {
                file,
                offset: off as u64,
                data: std::slice::from_raw_parts(buf.cast::<u8>(), amt as usize).to_vec(),
            });
        }
        let (inner, m) = inner(f);
        (m.xWrite.expect("writes"))(inner, buf, amt, off)
    }
}

unsafe extern "C" fn x_truncate(f: *mut ffi::sqlite3_file, size: i64) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        if let Some((dir, file)) = place(f) {
            if fault() {
                return ffi::SQLITE_IOERR_TRUNCATE;
            }
            log(&dir, || Event::Truncate {
                file,
                size: size as u64,
            });
        }
        let (inner, m) = inner(f);
        (m.xTruncate.expect("truncates"))(inner, size)
    }
}

unsafe extern "C" fn x_sync(f: *mut ffi::sqlite3_file, _flags: c_int) -> c_int {
    // SAFETY: only uses our own fields.
    let (place, sync_dir) = unsafe { (place(f), &file(f).sync_dir) };
    if let Some((dir, file)) = place {
        if fault() {
            return ffi::SQLITE_IOERR_FSYNC;
        }
        record(
            &dir,
            Event::Sync {
                file,
            },
        );
        if sync_dir.replace(false) {
            record(&dir, Event::SyncDir);
        }
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_file_size(f: *mut ffi::sqlite3_file, size: *mut i64) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xFileSize.expect("sizes"))(inner, size)
    }
}

unsafe extern "C" fn x_lock(f: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xLock.expect("locks"))(inner, level)
    }
}

unsafe extern "C" fn x_unlock(f: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xUnlock.expect("unlocks"))(inner, level)
    }
}

unsafe extern "C" fn x_check_reserved_lock(f: *mut ffi::sqlite3_file, out: *mut c_int) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xCheckReservedLock.expect("checks"))(inner, out)
    }
}

unsafe extern "C" fn x_file_control(
    f: *mut ffi::sqlite3_file,
    op: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xFileControl.expect("controls"))(inner, op, arg)
    }
}

unsafe extern "C" fn x_sector_size(f: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xSectorSize.expect("sector size"))(inner)
    }
}

unsafe extern "C" fn x_device_characteristics(f: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xDeviceCharacteristics.expect("characteristics"))(inner)
    }
}

unsafe extern "C" fn x_shm_map(
    f: *mut ffi::sqlite3_file,
    page: c_int,
    size: c_int,
    extend: c_int,
    out: *mut *mut c_void,
) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xShmMap.expect("unix has shared memory"))(inner, page, size, extend, out)
    }
}

unsafe extern "C" fn x_shm_lock(
    f: *mut ffi::sqlite3_file,
    offset: c_int,
    n: c_int,
    flags: c_int,
) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xShmLock.expect("unix has shared memory"))(inner, offset, n, flags)
    }
}

unsafe extern "C" fn x_shm_barrier(f: *mut ffi::sqlite3_file) {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xShmBarrier.expect("unix has shared memory"))(inner);
    }
}

unsafe extern "C" fn x_shm_unmap(f: *mut ffi::sqlite3_file, delete: c_int) -> c_int {
    // SAFETY: forwarded unchanged.
    unsafe {
        let (inner, m) = inner(f);
        (m.xShmUnmap.expect("unix has shared memory"))(inner, delete)
    }
}
