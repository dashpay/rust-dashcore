mod v1;
mod v2;
mod v3;
mod v4;
mod v5;
mod v6;

use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::thread;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::error::{StorageError, StorageResult};
use crate::storage::io::{atomic_write, ChecksummedFile};
use crate::storage::segments::{Persistable, SegmentCache};
use crate::storage::PersistentFilterStorage;
use crate::types::{HashedBlock, HashedBlockHeader};
use dashcore::consensus;
use dashcore::hash_types::FilterHeader;
use v1::V1Migrator;
use v2::V2Migrator;
use v3::V3Migrator;
use v4::V4Migrator;
use v5::V5Migrator;
use v6::V6Migrator;

pub const CURRENT_VERSION: u32 = 6;

#[async_trait]
trait Migrator {
    async fn apply_migration(&self, storage_path: &Path) -> Result<(), MigratorError>;
}

#[derive(Debug, thiserror::Error)]
enum MigratorError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Serde(#[from] serde_json::Error),
    #[error("{0}")]
    Corruption(String),
    // We cannot recover from this, errors in the storage system itself
    // E.g. atommic_write failing
    #[error(transparent)]
    Storage(StorageError),
}

impl From<StorageError> for MigratorError {
    fn from(e: StorageError) -> Self {
        match e {
            StorageError::Corruption(e) => MigratorError::Corruption(e),
            e => MigratorError::Storage(e),
        }
    }
}

impl From<MigratorError> for StorageError {
    fn from(e: MigratorError) -> Self {
        match e {
            MigratorError::Io(e) => StorageError::Io(e),
            MigratorError::Serde(e) => StorageError::Corruption(format!(
                "Storage is corrupted and cannot be recovered: {}",
                e
            )),
            MigratorError::Corruption(e) => StorageError::Corruption(e),
            MigratorError::Storage(e) => e,
        }
    }
}

pub struct StorageMigrator;

impl StorageMigrator {
    pub async fn migrate(storage_path: &PathBuf) -> StorageResult<()> {
        // First try, retry if corruption is detected, by clearing the storage and starting over
        let Err(e) = migration_loop(storage_path).await else {
            return Ok(());
        };

        match e {
            MigratorError::Io(error) => {
                return Err(StorageError::Io(error));
            }
            MigratorError::Storage(error) => {
                return Err(error);
            }
            MigratorError::Serde(_) | MigratorError::Corruption(_) => {
                // Corrupted storage, clear and start over
            }
        }

        tracing::warn!("Storage migration failed, clearing storage and starting over: {}", e);

        // From the highest down, as a gap in the filters is not found at the next start.
        let filters = storage_path.join(PersistentFilterStorage::FOLDER_NAME);
        SegmentCache::<Vec<u8>>::unread(filters).clear().await?;

        let mut entries = tokio::fs::read_dir(storage_path).await?;
        while let Some(entry) = entries.next_entry().await? {
            let file_type = entry.file_type().await?;

            // Skip logs directory, first storage versions persist logs
            // in the storage directory, but they are independent of our
            // storage system
            if file_type.is_dir() && entry.file_name() != "logs" {
                tokio::fs::remove_dir_all(entry.path()).await?;
            } else if file_type.is_file() {
                tokio::fs::remove_file(entry.path()).await?;
            }
        }

        // Now try again, this time it should succeed
        let Err(e) = migration_loop(storage_path).await else {
            return Ok(());
        };

        Err(e.into())
    }
}

async fn migration_loop(storage_path: &Path) -> Result<(), MigratorError> {
    #[derive(Deserialize, Serialize)]
    struct Version {
        version: u32,
    }

    let version_path = storage_path.join("version.json");
    let marker_path = storage_path.join("migration_in_progress");

    // Migrators skip `sync_all`, so files of an interrupted migration may be truncated.
    if marker_path.exists() {
        return Err(MigratorError::Corruption("A storage migration was interrupted".into()));
    }

    let mut version = if version_path.exists() && version_path.is_file() {
        let bytes = tokio::fs::read(&version_path).await?;
        serde_json::from_slice::<Version>(&bytes)?.version
    } else {
        0
    };

    if version > CURRENT_VERSION {
        return Err(MigratorError::Corruption(format!(
            "Storage version {} is newer than current version {}",
            version, CURRENT_VERSION
        )));
    }

    let migrating = version < CURRENT_VERSION;
    if migrating {
        atomic_write(&marker_path, &[]).await?;
    }

    while version < CURRENT_VERSION {
        tracing::info!("Migrating storage from version {} to {}", version, version + 1);

        const MIGRATORS: &[&dyn Migrator; CURRENT_VERSION as usize] =
            &[&V1Migrator, &V2Migrator, &V3Migrator, &V4Migrator, &V5Migrator, &V6Migrator];

        MIGRATORS[version as usize].apply_migration(storage_path).await?;

        version += 1;

        let version = serde_json::to_string_pretty(&Version {
            version,
        })?;

        atomic_write(&version_path, version.as_bytes()).await?;
    }

    if migrating {
        tokio::fs::remove_file(&marker_path).await?;
    }

    verify_segments(storage_path).await
}

async fn verify_segments(storage_path: &Path) -> Result<(), MigratorError> {
    verify_folder::<HashedBlockHeader>(&storage_path.join("block_headers")).await?;
    verify_folder::<FilterHeader>(&storage_path.join("filter_headers")).await?;
    verify_folder::<Vec<u8>>(&storage_path.join(PersistentFilterStorage::FOLDER_NAME)).await?;
    verify_folder::<HashedBlock>(&storage_path.join("blocks")).await
}

async fn verify_folder<I: Persistable>(folder: &Path) -> Result<(), MigratorError> {
    let mut entries = match tokio::fs::read_dir(folder).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    let mut segments = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        if let Some(id) = entry.file_name().to_str().and_then(SegmentCache::<I>::parse_segment_id) {
            segments.push((id, entry.path()));
        }
    }

    segments.sort_by_key(|(id, _)| *id);

    let (Some(&(lowest, _)), Some(&(highest, _))) = (segments.first(), segments.last()) else {
        return Ok(());
    };

    if I::CONTIGUOUS && highest - lowest != segments.len() as u32 - 1 {
        return Err(MigratorError::Corruption(format!(
            "{folder:?}: a segment between {lowest} and {highest} is missing"
        )));
    }

    for_each_file_blocking(segments, move |(id, path)| {
        let data = ChecksummedFile::<I>::new(path.clone()).verify_blocking()?;
        check_no_gaps::<I>(&path, id, &data, id == lowest, id == highest)
    })
    .await
}

/// Returns `MigratorError::Corruption` if `data`, the encoded segment `segment_id` read from
/// `path`, has an empty slot where an item must be
fn check_no_gaps<I: Persistable>(
    path: &Path,
    segment_id: u32,
    data: &[u8],
    lowest: bool,
    highest: bool,
) -> Result<(), MigratorError> {
    let (true, Some(size)) = (I::CONTIGUOUS, I::ENCODED_SIZE.map(|size| size as usize)) else {
        return Ok(());
    };

    let sentinel = consensus::serialize(I::sentinel());

    let corruption = |reason: String| MigratorError::Corruption(format!("{path:?}: {reason}"));

    let mut item_found = false;
    let mut sentinel_found = false;

    for offset in 0..I::ITEMS_PER_SEGMENT as usize {
        let slot = data.get(offset * size..(offset + 1) * size);
        if slot.is_none_or(|slot| slot == sentinel) {
            // Only the lowest segment may start with empty slots.
            if item_found || !lowest {
                sentinel_found = true;
            }
        } else if sentinel_found {
            let Some(height) = segment_id
                .checked_mul(I::ITEMS_PER_SEGMENT)
                .and_then(|start| start.checked_add(offset as u32))
            else {
                return Err(corruption(format!(
                    "segment {segment_id} lies past the highest height"
                )));
            };

            return Err(corruption(format!("an empty slot below the item at height {height}")));
        } else {
            item_found = true;
        }
    }

    if sentinel_found && !highest {
        return Err(corruption(format!("segment {segment_id} ends with an empty slot")));
    }

    Ok(())
}

/// Runs `f` on every path in `spawn_blocking`, with at most one task per core.
/// The limit bounds memory, since each task holds a whole file.
async fn for_each_file_blocking<P, F>(paths: Vec<P>, f: F) -> Result<(), MigratorError>
where
    P: Send + 'static,
    F: Fn(P) -> Result<(), MigratorError> + Clone + Send + 'static,
{
    let limit = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let mut tasks = JoinSet::new();

    for path in paths {
        if tasks.len() >= limit {
            join_one(&mut tasks).await?;
        }
        let f = f.clone();
        tasks.spawn_blocking(move || f(path));
    }

    while !tasks.is_empty() {
        join_one(&mut tasks).await?;
    }

    Ok(())
}

async fn join_one(tasks: &mut JoinSet<Result<(), MigratorError>>) -> Result<(), MigratorError> {
    match tasks.join_next().await {
        Some(result) => result.map_err(io::Error::other)?,
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use dashcore::block::Header as BlockHeader;
    use tempfile::TempDir;
    use test_case::test_case;

    use super::*;

    #[tokio::test]
    async fn test_interrupted_migration_wipes_storage() {
        let temp_dir = TempDir::new().unwrap();
        let storage_path = temp_dir.path().to_path_buf();
        let marker_path = storage_path.join("migration_in_progress");
        let snapshot_path = storage_path.join("masternodes").join("engine.dat");

        StorageMigrator::migrate(&storage_path).await.unwrap();
        assert!(!marker_path.exists());

        fs::create_dir_all(snapshot_path.parent().unwrap()).unwrap();
        fs::write(&snapshot_path, b"snapshot").unwrap();
        fs::write(&marker_path, []).unwrap();
        StorageMigrator::migrate(&storage_path).await.unwrap();

        assert!(!snapshot_path.exists());
        assert!(!marker_path.exists());
    }

    /// A wipe that stops half way leaves the lower filters, as a gap in them is not found.
    #[tokio::test]
    async fn test_wipe_deletes_the_filters_from_the_highest_down() {
        let temp_dir = TempDir::new().unwrap();
        let storage_path = temp_dir.path().to_path_buf();
        let filters = storage_path.join(PersistentFilterStorage::FOLDER_NAME);
        let file = |id| filters.join(Vec::<u8>::segment_file_name(id));
        StorageMigrator::migrate(&storage_path).await.unwrap();
        fs::write(storage_path.join("migration_in_progress"), []).unwrap();
        fs::create_dir(&filters).unwrap();
        fs::write(file(0), []).unwrap();
        // It is no file, so it cannot be deleted as one.
        fs::create_dir(file(1)).unwrap();
        fs::write(file(2), []).unwrap();

        assert!(StorageMigrator::migrate(&storage_path).await.is_err());

        assert!(file(0).exists());
        assert!(!file(2).exists());
    }

    /// A filter header segment left stale below a newer one is a gap, so the storage is wiped.
    #[tokio::test]
    async fn test_filter_header_gap_wipes_storage() {
        let temp_dir = TempDir::new().unwrap();
        let storage_path = temp_dir.path().to_path_buf();
        let folder = storage_path.join("filter_headers");
        StorageMigrator::migrate(&storage_path).await.unwrap();

        let items = FilterHeader::dummy_batch(0..FilterHeader::ITEMS_PER_SEGMENT + 10);
        SegmentCache::<FilterHeader>::store_with_stale_first_segment(&folder, &items).await;

        StorageMigrator::migrate(&storage_path).await.unwrap();

        assert!(!folder.join(FilterHeader::segment_file_name(1)).exists());
    }

    /// A stale copy of segment 0 below a newer segment 1 leaves a hole.
    #[test_case(FilterHeader::dummy_batch(0..FilterHeader::ITEMS_PER_SEGMENT + 10) ; "filter headers")]
    #[test_case(
        BlockHeader::dummy_batch(0..HashedBlockHeader::ITEMS_PER_SEGMENT + 10)
            .iter()
            .map(HashedBlockHeader::from)
            .collect()
        ; "block headers"
    )]
    #[tokio::test]
    async fn test_verify_folder_rejects_stale_segment_hole<I: Persistable>(items: Vec<I>) {
        let tmp_dir = TempDir::new().unwrap();
        SegmentCache::<I>::store_with_stale_first_segment(tmp_dir.path(), &items).await;

        let result = verify_folder::<I>(tmp_dir.path()).await;
        assert!(matches!(result, Err(MigratorError::Corruption(_))));
    }

    #[test]
    fn test_check_no_gaps_rejects_hole_in_segment() {
        let mut items = FilterHeader::dummy_batch(0..10);
        items[5] = *FilterHeader::sentinel();
        let data: Vec<u8> = items.iter().flat_map(consensus::serialize).collect();

        let result = check_no_gaps::<FilterHeader>(Path::new("segment"), 0, &data, true, true);
        assert!(matches!(result, Err(MigratorError::Corruption(_))));
    }

    #[test]
    fn test_check_no_gaps_rejects_segment_past_the_highest_height() {
        let mut items = FilterHeader::dummy_batch(0..10);
        items[5] = *FilterHeader::sentinel();
        let data: Vec<u8> = items.iter().flat_map(consensus::serialize).collect();

        let result =
            check_no_gaps::<FilterHeader>(Path::new("segment"), u32::MAX, &data, true, true);
        assert!(matches!(result, Err(MigratorError::Corruption(_))));
    }

    #[test_case(None ; "missing segment")]
    #[test_case(Some(u32::MAX) ; "segment at the highest id")]
    #[tokio::test]
    async fn test_verify_folder_rejects_missing_segment(moved_to: Option<u32>) {
        let tmp_dir = TempDir::new().unwrap();
        let items = FilterHeader::dummy_batch(0..3 * FilterHeader::ITEMS_PER_SEGMENT);
        let mut cache = SegmentCache::<FilterHeader>::load_or_new(tmp_dir.path()).await.unwrap();
        cache.store_items_at_height(&items, 0).await.unwrap();
        cache.persist(tmp_dir.path()).await;
        let segment = tmp_dir.path().join(FilterHeader::segment_file_name(1));
        match moved_to {
            Some(id) => {
                fs::rename(&segment, tmp_dir.path().join(FilterHeader::segment_file_name(id)))
            }
            None => fs::remove_file(&segment),
        }
        .unwrap();

        let result = verify_folder::<FilterHeader>(tmp_dir.path()).await;
        assert!(matches!(result, Err(MigratorError::Corruption(_))));
    }
}
