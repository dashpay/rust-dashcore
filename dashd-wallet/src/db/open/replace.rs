//! What a migration does with files: it makes wallets beside one and replaces that one's own file.

use super::*;

/// A new wallet beside the one that is migrated.
pub(crate) struct Beside {
    dir: PathBuf,
    /// None while the wallet is open.
    lock: Option<DirLock>,
    file: Option<FileId>,
    made_dir: bool,
}

impl Beside {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// For [`Storage::open_locked`].
    pub fn take_lock(&mut self) -> Option<DirLock> {
        self.lock.take()
    }
}

impl Db {
    /// Closes the file and keeps its directory's lock.
    pub fn into_lock(self) -> Option<DirLock> {
        self.lock
    }
}

impl Storage {
    /// Writes a new wallet into `dir`, whole and synced, that no load finds until
    /// [`name_beside`](Self::name_beside). When it fails, nothing is left.
    pub fn write_beside(
        &self,
        dir: &Path,
        fill: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<()>,
        check: impl FnOnce(Db) -> Result<(), FileError>,
    ) -> Result<Beside, FileError> {
        let (lock, made_dir) = self.new_dir(dir)?;
        let file = data_file(dir);
        let new = unfinished(&file);
        let done = self.write_new(&new, &file, |new| self.build_checked(new, fill, check));
        let lock = self.keep_made(dir, lock, made_dir, done)?;
        Ok(Beside {
            dir: dir.to_owned(),
            lock: Some(lock),
            file: file_id(&new),
            made_dir,
        })
    }

    /// Writes the wallet that the one in `dir` becomes with [`replace`](Self::replace), whole and
    /// synced.
    pub fn write_successor(
        &self,
        dir: &Path,
        _lock: &DirLock,
        fill: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<()>,
        check: impl FnOnce(Db) -> Result<(), FileError>,
    ) -> Result<(), FileError> {
        let file = data_file(dir);
        self.write_new(&unfinished(&file), &file, |new| self.build_checked(new, fill, check))
    }

    /// Removes what [`write_successor`](Self::write_successor) wrote, if it is there.
    pub fn drop_successor(&self, dir: &Path, _lock: &DirLock) {
        let _ = self.discard_any(&unfinished(&data_file(dir)));
    }

    /// Gives a wallet that [`write_beside`](Self::write_beside) wrote its name, which is durable
    /// then.
    pub fn name_beside(&self, made: &Beside) -> Result<(), FileError> {
        let file = data_file(&made.dir);
        self.check_sync(&made.dir)?;
        self.give_name(&unfinished(&file), &file)?;
        self.sync_name(&made.dir)
    }

    /// Puts the successor in the place of the wallet in `dir`. When this fails, the old wallet is
    /// there. The name is durable after [`sync_name`](Self::sync_name).
    pub fn replace(&self, dir: &Path, _lock: &DirLock) -> Result<(), FileError> {
        let file = data_file(dir);
        self.check_sync(dir)?;
        self.give_name(&unfinished(&file), &file)
    }

    /// A drive that fails to flush the directory says so before anything is replaced.
    fn check_sync(&self, dir: &Path) -> Result<(), FileError> {
        match cfg!(windows) {
            true => self.sync_names(dir),
            false => Ok(()),
        }
    }

    fn sync_names(&self, dir: &Path) -> Result<(), FileError> {
        self.sync_dir(dir).map_err(|e| FileError::io("sync", dir, &e))
    }

    /// Makes the name of the wallet's file in `dir` durable.
    pub fn sync_name(&self, dir: &Path) -> Result<(), FileError> {
        self.sync_named(&data_file(dir)).map_err(|e| FileError::io("sync", dir, &e))
    }

    /// Makes the wallet in `dir` the one in `backup` again. When this fails, the one that is there
    /// stays. The name is durable after [`sync_name`](Self::sync_name).
    pub fn put_back(&self, backup: &Path, dir: &Path, _lock: &DirLock) -> Result<(), FileError> {
        let file = data_file(dir);
        let new = unfinished(&file);
        self.discard_any(&new)?;
        self.make(&new, &file, |new| self.copy_closed(backup, new, &file))
    }

    /// Removes a wallet that [`write_beside`](Self::write_beside) wrote, with its name or without,
    /// and that is not open any more.
    pub fn remove_beside(&self, mut made: Beside) -> Result<(), FileError> {
        let dir = &made.dir;
        let lock = match made.lock.take() {
            Some(lock) => lock,
            None => DirLock::take(dir)?,
        };
        self.discard_any(&unfinished(&data_file(dir)))?;
        let file = data_file(dir);
        // A backup may have replaced it.
        if made.file.is_some() && file_id(&file) == made.file {
            self.fs.remove(&file).map_err(|e| FileError::io("remove", &file, &e))?;
        }
        self.sync_names(dir)?;
        self.remove_made(dir, lock, made.made_dir);
        Ok(())
    }
}
