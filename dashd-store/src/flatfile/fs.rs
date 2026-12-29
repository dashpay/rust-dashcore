//! The filesystem operations block files need, behind [`FlatFs`].
//!
//! [`OsFs`] is the real implementation. The trait is narrow and path-based so that the power-loss
//! model of A1 §3.5.8 (task ST3a, `FaultyFlatFiles`) can stand in for the OS: every write, size
//! change, data sync and directory sync goes through it, and nothing else touches block files.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::flatfile::{FlatFs, FlatRead, OpenFailed};

/// What differs by operating system.
#[cfg(unix)]
#[path = "fs/unix.rs"]
pub(super) mod sys;
#[cfg(windows)]
#[path = "fs/windows.rs"]
pub(super) mod sys;

/// How many open file handles [`OsFs`] keeps. Core opens and closes a `FILE*` per operation; we
/// keep the recently used ones open instead. A handle written through since its last
/// `fdatasync` is never closed (so the cache can exceed this): if writeback of its pages failed
/// and the inode were evicted, an `fdatasync` on a fresh descriptor would report success for data
/// that is gone. The barrier syncs through the descriptor that wrote.
const HANDLE_CACHE: usize = 64;

struct Handle {
    file: Arc<File>,
    writable: bool,
    /// Written, allocated or truncated since the last successful `fdatasync`.
    dirty: bool,
    last_use: u64,
}

#[derive(Default)]
struct Handles {
    map: HashMap<PathBuf, Handle>,
    tick: u64,
}

/// The operating system's filesystem.
///
/// A read-only instance opens every file `O_RDONLY` and fails every mutating call with
/// `PermissionDenied`, which makes it safe to point at another node's datadir.
pub struct OsFs {
    read_only: bool,
    handles: Mutex<Handles>,
    /// On `fdatasync` (tests only).
    #[cfg(test)]
    pub(crate) sync_seam: crate::seam::CallSeam,
}

impl OsFs {
    pub fn new() -> Self {
        Self {
            read_only: false,
            handles: Mutex::default(),
            #[cfg(test)]
            sync_seam: Default::default(),
        }
    }

    pub fn read_only() -> Self {
        Self {
            read_only: true,
            handles: Mutex::default(),
            #[cfg(test)]
            sync_seam: Default::default(),
        }
    }

    fn deny(&self) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "read-only block files"));
        }
        Ok(())
    }

    /// A cached handle for `path`; `writable` opens (and creates) it read-write.
    fn handle(&self, path: &Path, writable: bool) -> io::Result<Arc<File>> {
        self.handle_inner(path, writable, false)
    }

    /// A writable handle that is about to modify the file: pinned until it is synced.
    fn dirty_handle(&self, path: &Path) -> io::Result<Arc<File>> {
        self.handle_inner(path, true, true)
    }

    /// A handle that [`FlatFs::sync_data`] may flush through; the file must exist.
    fn sync_handle(&self, path: &Path) -> io::Result<Arc<File>> {
        self.cached_or_open(path, sys::SYNC_WRITES, false, || {
            OpenOptions::new().read(true).write(sys::SYNC_WRITES).open(path)
        })
    }

    fn handle_inner(&self, path: &Path, writable: bool, dirty: bool) -> io::Result<Arc<File>> {
        self.cached_or_open(path, writable, dirty, || {
            if writable {
                OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)
            } else {
                File::open(path)
            }
        })
    }

    fn cached_or_open(
        &self,
        path: &Path,
        writable: bool,
        dirty: bool,
        open: impl FnOnce() -> io::Result<File>,
    ) -> io::Result<Arc<File>> {
        if writable {
            self.deny()?;
        }
        let mut h = self.handles.lock().expect("handle cache poisoned");
        h.tick += 1;
        let tick = h.tick;
        if let Some(e) = h.map.get_mut(path)
            && (e.writable || !writable)
        {
            e.last_use = tick;
            e.dirty |= dirty;
            return Ok(Arc::clone(&e.file));
        }
        let file = Arc::new(open()?);
        if h.map.len() >= HANDLE_CACHE
            && !h.map.contains_key(path)
            && let Some(oldest) = h
                .map
                .iter()
                .filter(|(_, e)| !e.dirty)
                .min_by_key(|(_, e)| e.last_use)
                .map(|(p, _)| p.clone())
        {
            h.map.remove(&oldest);
        }
        // A writable open replaces a read-only handle, which is never dirty.
        h.map.insert(
            path.to_path_buf(),
            Handle {
                file: Arc::clone(&file),
                writable,
                dirty,
                last_use: tick,
            },
        );
        Ok(file)
    }

    /// `fdatasync(2)`: the one place [`FlatFs::sync_data`] reaches the kernel, where a test's seam
    /// fails it in place of the call (ST3b S6 plan §3c). Nothing but the call may follow the seam:
    /// the tests can't see it.
    fn fdatasync(&self, file: &File) -> io::Result<()> {
        #[cfg(test)]
        if self.sync_seam.enter() {
            return Err(io::Error::from_raw_os_error(sys::EIO));
        }
        file.sync_data()
    }

    fn mark_synced(&self, path: &Path, file: &Arc<File>) {
        let mut h = self.handles.lock().expect("handle cache poisoned");
        if let Some(e) = h.map.get_mut(path)
            && Arc::ptr_eq(&e.file, file)
        {
            e.dirty = false;
        }
    }

    #[cfg(test)]
    pub(crate) fn open_handles(&self) -> (usize, usize) {
        let h = self.handles.lock().expect("handle cache poisoned");
        (h.map.len(), h.map.values().filter(|e| e.dirty).count())
    }

    fn forget(&self, path: &Path) {
        self.handles.lock().expect("handle cache poisoned").map.remove(path);
    }

    fn cached(&self, path: &Path) -> Option<Arc<File>> {
        let h = self.handles.lock().expect("handle cache poisoned");
        h.map.get(path).map(|e| Arc::clone(&e.file))
    }
}

/// A file [`OsFs::open_read`] opened.
struct OpenedFile(File);

impl FlatRead for OpenedFile {
    fn len(&self) -> io::Result<u64> {
        self.0.metadata().map(|m| m.len())
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        sys::read_exact_at(&self.0, buf, offset)
    }
}

impl Default for OsFs {
    fn default() -> Self {
        Self::new()
    }
}

fn not_found_as_none<T>(r: io::Result<T>) -> io::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl FlatFs for OsFs {
    fn link_count(&self, path: &Path) -> io::Result<Option<u64>> {
        // fstat on an open handle sees the inode we would write through, even if the path was
        // replaced underneath us.
        if let Some(file) = self.cached(path) {
            let nlink = sys::link_count(&file)?;
            if nlink > 0 {
                return Ok(Some(nlink));
            }
            // Unlinked under us: the path no longer names this inode.
            self.forget(path);
        }
        not_found_as_none(sys::path_link_count(path))
    }

    fn len(&self, path: &Path) -> io::Result<Option<u64>> {
        if let Some(file) = self.cached(path) {
            return file.metadata().map(|m| Some(m.len()));
        }
        not_found_as_none(std::fs::metadata(path)).map(|m| m.map(|m| m.len()))
    }

    fn create(&self, path: &Path) -> io::Result<()> {
        self.handle(path, true).map(|_| ())
    }

    fn read_exact_at(&self, path: &Path, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        sys::read_exact_at(&*self.handle(path, false).map_err(OpenFailed::wrap)?, buf, offset)
    }

    fn write_all_at(&self, path: &Path, offset: u64, data: &[u8]) -> io::Result<()> {
        sys::write_all_at(&*self.dirty_handle(path)?, data, offset)
    }

    // Core: flatfile.cpp:39-52 FlatFileSeq::Open (read_only)
    /// A descriptor of its own, closed when the reader drops: never one from the handle cache,
    /// which may hold a file since unlinked (CH3 D46).
    fn open_read(&self, path: &Path) -> io::Result<Box<dyn FlatRead + '_>> {
        let file = File::open(path).map_err(OpenFailed::wrap)?;
        Ok(Box::new(OpenedFile(file)))
    }

    // Core: util/fs_helpers.cpp:238 AllocateFileRange
    fn allocate(&self, path: &Path, offset: u64, len: u64) {
        let Ok(file) = self.dirty_handle(path) else {
            return;
        };
        sys::allocate_file_range(&file, offset, len);
    }

    fn truncate(&self, path: &Path, len: u64) -> io::Result<()> {
        self.dirty_handle(path)?.set_len(len)
    }

    fn sync_data(&self, path: &Path) -> io::Result<()> {
        let file = self.sync_handle(path)?;
        sys::einval_is_ok(self.fdatasync(&file))?;
        self.mark_synced(path, &file);
        Ok(())
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        sys::sync_dir(dir)
    }

    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.deny()?;
        self.forget(to);
        // Written through the cached, pinned handle, so the caller's sync_data syncs the
        // descriptor that wrote (see HANDLE_CACHE). It goes on from the file pointer, which on
        // Windows a read or write of `to` by another thread would move: `to` is this caller's.
        let out = self.dirty_handle(to)?;
        out.set_len(0)?;
        let mut src = File::open(from)?;
        io::copy(&mut src, &mut &*out)?;
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.deny()?;
        self.forget(from);
        self.forget(to);
        let r = std::fs::rename(from, to);
        // A concurrent reader may have cached the old file in between.
        self.forget(from);
        self.forget(to);
        r
    }

    fn remove(&self, path: &Path) -> io::Result<bool> {
        self.deny()?;
        self.forget(path);
        let r = not_found_as_none(std::fs::remove_file(path)).map(|r| r.is_some());
        // A concurrent reader may have cached the old file in between.
        self.forget(path);
        r
    }

    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        self.deny()?;
        std::fs::create_dir_all(dir)
    }

    fn available_space(&self, dir: &Path) -> io::Result<u64> {
        sys::available_space(dir)
    }
}
