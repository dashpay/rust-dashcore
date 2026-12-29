//! P1 file placement (§2.2).
use super::fs::ImportFs;
use super::journal::{FileMethod, Method};
use super::manifest::{ManifestEntry, SourceManifest};
use super::{
    CORE_DATABASES, ImportError, ImportKind, ImportOptions, PlacementPolicy, STAGING, SourceMode,
    staged_dirs,
};
use crate::sys::REFLINK_FALLBACK;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

/// rdashd's rev files, as a share of the blk bytes (§2.2: about 12 %).
const REV_HEADROOM_PERCENT: u64 = 12;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Placement {
    pub methods: Vec<FileMethod>,
    /// The M0 paths (`blocks/blk…`) the import hardlinked.
    pub linked: BTreeSet<PathBuf>,
}

/// The blk files to place: `(n, source path)`, in order.
pub type BlkFiles<'a> = &'a [(u32, PathBuf)];

fn errno(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(-1)
}

/// The bytes of what a fast import places besides the blk files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FastSizes {
    pub rev: u64,
    pub databases: u64,
}

/// The free space P1 needs: every blk byte (any FICLONE may fail), minus
/// the files below `'l'` under `Hardlink`, plus rev headroom on every blk
/// byte and dashd-store's `MIN_DISK_SPACE`. A fast import places the rev files
/// themselves, and the databases beside the store it makes from them.
pub fn required_space(
    sizes: &[(u32, u64)],
    fast: Option<FastSizes>,
    options: ImportOptions,
    last_file: Option<u32>,
) -> u64 {
    let sum = |total: u64, (_, size): &(u32, u64)| total.saturating_add(*size);
    let total = sizes.iter().fold(0, sum);
    let placed = sizes.iter().filter(|(n, _)| !linkable(*n, options, last_file)).fold(0, sum);
    let rest = match fast {
        None => total / 100 * REV_HEADROOM_PERCENT,
        Some(fast) => fast.rev.saturating_add(fast.databases.saturating_mul(2)),
    };
    placed.saturating_add(rest).saturating_add(dashd_store::flatfile::MIN_DISK_SPACE)
}

fn linkable(n: u32, options: ImportOptions, last_file: Option<u32>) -> bool {
    options.mode == SourceMode::Lock
        && options.placement == PlacementPolicy::Hardlink
        && last_file.is_some_and(|l| n < l)
}

/// Whether `e` is one of Core's rev files.
fn is_rev(e: &ManifestEntry) -> bool {
    let name = e.path.file_name().and_then(OsStr::to_str).unwrap_or_default();
    e.path.parent() == Some(Path::new("blocks"))
        && name.starts_with("rev")
        && name.ends_with(".dat")
}

/// Whether `e` is a file of one of [`CORE_DATABASES`] that holds its data.
// Core: leveldb/db/filename.cc ParseFileName
fn is_database(e: &ManifestEntry) -> bool {
    let name = e.path.file_name().and_then(OsStr::to_str).unwrap_or_default();
    e.path.parent().is_some_and(|dir| CORE_DATABASES.iter().any(|db| dir == Path::new(db)))
        && (name == "CURRENT"
            || name.starts_with("MANIFEST-")
            || [".ldb", ".sst", ".log"].iter().any(|end| name.ends_with(end)))
}

/// Removes `d` if it exists, refusing first if it is the source's inode.
fn clear_destination(src: &Path, d: &Path, fs: &dyn ImportFs) -> Result<(), ImportError> {
    let Some(dm) = fs.metadata(d)? else {
        return Ok(());
    };
    if fs.metadata(src)?.is_some_and(|sm| sm.id() == dm.id()) {
        return Err(ImportError::StagingAliasesSource(d.to_owned()));
    }
    fs.remove(d)?;
    Ok(())
}

/// Places each blk file of the source `net_dir` in `<dest>/import-staging/blocks` and `fdatasync`s
/// it; every copy is re-read and compared with M0. A FICLONE failure other
/// than `EOPNOTSUPP`, `EXDEV` or `EINVAL` is returned, with no fallback. No path that exists is
/// ever opened for writing: each staged file is created new. A fast import places the rev files and
/// the databases after them, by reflink or copy.
pub fn place(
    net_dir: &Path,
    files: BlkFiles<'_>,
    last_file: Option<u32>,
    options: ImportOptions,
    m0: &SourceManifest,
    dest: &Path,
    fs: &dyn ImportFs,
) -> Result<Placement, ImportError> {
    options.validate()?;
    let staging = dest.join(STAGING);
    let mut sizes = Vec::with_capacity(files.len());
    for (n, p) in files {
        let m = fs.metadata(p)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("{} vanished", p.display()))
        })?;
        sizes.push((*n, m.len));
    }
    let (rev, databases): (Vec<_>, Vec<_>) = match options.kind {
        ImportKind::Safe => Default::default(),
        ImportKind::Fast => {
            let of = |keep: fn(&ManifestEntry) -> bool| m0.entries.iter().filter(move |e| keep(e));
            (of(is_rev).collect(), of(is_database).collect())
        }
    };
    let bytes =
        |files: &[&ManifestEntry]| files.iter().fold(0_u64, |n, e| n.saturating_add(e.size));
    let fast = (options.kind == ImportKind::Fast).then(|| FastSizes {
        rev: bytes(&rev),
        databases: bytes(&databases),
    });
    let required = required_space(&sizes, fast, options, last_file);
    let available = fs.available_space(dest)?;
    if available < required {
        return Err(ImportError::InsufficientSpace {
            required,
            available,
        });
    }
    for dir in staged_dirs(&staging, options.kind) {
        fs.create_dir_all(&dir)?;
    }
    let mut out = Placement::default();
    // Each file with its name in the method table, and whether it may be linked.
    let mut all = Vec::with_capacity(files.len() + rev.len() + databases.len());
    for (n, p) in files {
        let name = p.file_name().ok_or_else(|| ImportError::StagedCopyMismatch {
            path: p.clone(),
        })?;
        all.push((p.clone(), PathBuf::from(name), linkable(*n, options, last_file)));
    }
    for e in rev {
        let name = e.path.file_name().expect("a rev file's name");
        all.push((net_dir.join(&e.path), PathBuf::from(name), false));
    }
    for e in databases {
        all.push((net_dir.join(&e.path), e.path.clone(), false));
    }
    for (p, name, linkable) in &all {
        let mut row = FileMethod {
            name: name.clone(),
            method: Method::Reflink,
            reflink_errno: 0,
            link_errno: 0,
        };
        let rel = row.source();
        let entry = m0.get(&rel).ok_or_else(|| ImportError::StagedCopyMismatch {
            path: rel.clone(),
        })?;
        let d = staging.join(row.staged());
        clear_destination(p, &d, fs)?;
        if let Err(e) = fs.reflink(p, &d) {
            if !REFLINK_FALLBACK.contains(&errno(&e)) {
                return Err(ImportError::Io(e));
            }
            row.reflink_errno = errno(&e);
            clear_destination(p, &d, fs)?;
            row.method = Method::Copy;
            if *linkable {
                match fs.hard_link(p, &d) {
                    Ok(()) => row.method = Method::Hardlink,
                    Err(e) => {
                        row.link_errno = errno(&e);
                        clear_destination(p, &d, fs)?;
                    }
                }
            }
            if row.method == Method::Copy {
                fs.copy(p, &d)?;
            }
        }
        match row.method {
            Method::Hardlink => {
                out.linked.insert(rel.clone());
            }
            Method::Reflink | Method::Copy => fs.sync_data(&d)?,
        }
        if row.method == Method::Copy && fs.sha256(&d)? != entry.hash {
            return Err(ImportError::StagedCopyMismatch {
                path: rel,
            });
        }
        out.methods.push(row);
    }
    Ok(out)
}
