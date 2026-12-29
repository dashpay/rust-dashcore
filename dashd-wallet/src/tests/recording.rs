use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use dash_sqlite_crash::vfs::{self, Event};

use crate::db::fs::{OsFs, WalletFs};

/// The real files, in the same recording and with the same faults as SQLite's. Like the recording
/// VFS it logs a sync and does not perform it.
pub(super) struct RecordingFs {
    /// Where the wallets' directories are, which the recording is about.
    root: PathBuf,
}

fn name(path: &Path) -> String {
    path.file_name().expect("a file name").to_string_lossy().into_owned()
}

/// `event` is one of the directory `dir`.
fn step(dir: &Path, event: Event, run: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    if vfs::fault() {
        return Err(io::Error::other("injected"));
    }
    run()?;
    vfs::record(dir, event);
    Ok(())
}

/// [`step`] for a file, which is in its directory.
fn on_file(path: &Path, event: Event, run: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    step(path.parent().expect("a directory"), event, run)
}

impl RecordingFs {
    pub fn new(root: PathBuf) -> RecordingFs {
        RecordingFs {
            root,
        }
    }
}

impl WalletFs for RecordingFs {
    fn create(&self, path: &Path, file: &Path) -> io::Result<()> {
        let event = Event::Create {
            file: name(path),
        };
        on_file(path, event, || OsFs.create(path, file))
    }

    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        let event = Event::Write {
            file: name(to),
            offset: 0,
            data: fs::read(from)?,
        };
        on_file(to, event, || OsFs.copy(from, to))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let event = Event::Rename {
            from: name(from),
            to: name(to),
        };
        on_file(to, event, || OsFs.rename(from, to))
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        if !path.exists() {
            return OsFs.remove(path);
        }
        let event = Event::Delete {
            file: name(path),
        };
        on_file(path, event, || OsFs.remove(path))
    }

    fn create_dir(&self, path: &Path) -> io::Result<()> {
        step(path, Event::CreateDir, || OsFs.create_dir(path))
    }

    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        step(path, Event::RemoveDir, || OsFs.remove_dir(path))
    }

    fn overwrite_zero(&self, path: &Path, open: &File, most: u64) -> io::Result<()> {
        let event = Event::Write {
            file: name(path),
            offset: 0,
            data: vec![0; usize::try_from(open.metadata()?.len().min(most)).expect("a small file")],
        };
        on_file(path, event, || OsFs.overwrite_zero(path, open, most))
    }

    fn sync_file(&self, path: &Path, _open: &File) -> io::Result<()> {
        let event = Event::Sync {
            file: name(path),
        };
        on_file(path, event, || Ok(()))
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        let event = match path == self.root {
            true => Event::SyncParent,
            false => Event::SyncDir,
        };
        step(path, event, || Ok(()))
    }
}
