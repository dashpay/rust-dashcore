//! A wallet's file: where it is, what is in it and how it is opened.

mod file;
pub(crate) mod fs;
mod migrate;
mod open;
pub(crate) mod tables;

pub(crate) use file::{Format, is_missing};
pub(crate) use fs::OsFs;
pub(crate) use migrate::MigrateError;
pub(crate) use open::{
    Beside, Db, DirLock, FileError, RebuildError, Status, Storage, UNFINISHED_BACKUP, copy_rows,
    data_file,
};
