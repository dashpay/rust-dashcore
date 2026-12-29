//! Data directories that take rdashd long to make: made once per binary, then copied per test.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// The directory `name` for the rdashd binary `binary` in the cache directory `cache`, locked
/// until [`Self::unlock`]: callers in other threads and processes wait for the one that makes it.
pub(super) struct Template {
    path: PathBuf,
    partial: PathBuf,
    _lock: fs::File,
}

impl Template {
    /// Each binary has templates of its own, told apart by its size and modification time, so a
    /// new build never starts on an older one's files.
    pub(super) fn lock(cache: &Path, binary: &Path, name: &str) -> Self {
        let cache = cache.join(version_id(binary));
        fs::create_dir_all(&cache).expect("create the cache of rdashd data directories");
        let lock = fs::File::create(cache.join(format!("{name}.lock"))).expect("the lock file");
        lock.lock().expect("lock the template");
        Self {
            path: cache.join(name),
            partial: cache.join(format!("{name}.partial")),
            _lock: lock,
        }
    }

    /// Where to make the template, if there is none yet: a path at which nothing exists.
    pub(super) fn missing(&self) -> Option<&Path> {
        if self.path.exists() {
            return None;
        }
        if self.partial.exists() {
            fs::remove_dir_all(&self.partial).expect("remove an unfinished template");
        }
        Some(&self.partial)
    }

    /// Keeps what was made at [`Self::missing`]'s path.
    pub(super) fn keep(&self) {
        fs::rename(&self.partial, &self.path).expect("keep the template");
    }

    /// The path of the finished template, to copy.
    pub(super) fn unlock(self) -> PathBuf {
        self.path
    }
}

/// Tells the versions of the file at `path` apart, by size and modification time.
pub(super) fn version_id(path: &Path) -> String {
    let file =
        fs::metadata(path).unwrap_or_else(|e| panic!("the metadata of {}: {e}", path.display()));
    let modified = file.modified().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok());
    let modified = modified.expect("the file's modification time").as_nanos();
    format!("{}-{modified}", file.len())
}
