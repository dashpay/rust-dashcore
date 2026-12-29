//! Power loss and I/O errors for the crates that store in SQLite.
//!
//! [`vfs`] records what SQLite writes, syncs, creates and deletes, and can make those calls fail.
//! [`image`] turns a recording into the files a crash at any point may leave. A test opens each
//! image and checks what it finds.
#![cfg(unix)]

pub mod image;
pub mod vfs;
