//! Low-level I/O utilities for reading and writing segment files.

use std::fs::{self, File};
use std::io::{BufReader, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use crate::error::{StorageError, StorageResult};
use dashcore::consensus::{Decodable, Encodable};
use tokio::io::{AsyncWriteExt, BufWriter};

/// Get the temporary file path for atomic writes.
/// Uses process ID and a counter to ensure uniqueness even with concurrent writes.
fn get_temp_path(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let mut temp_path = path.to_path_buf();
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("temp");
    let unique_id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    temp_path.set_file_name(format!(".{}.{}.{}.tmp", file_name, pid, unique_id));
    temp_path
}

/// A file of encoded items followed by the blake3 hash of those items.
pub(crate) struct ChecksummedFile<I> {
    path: PathBuf,
    _items: PhantomData<I>,
}

impl<I> ChecksummedFile<I> {
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            _items: PhantomData,
        }
    }

    /// Returns the encoded items after checking them against the checksum, without decoding them.
    pub(crate) fn verify_blocking(&self) -> StorageResult<Vec<u8>> {
        let mut bytes = fs::read(&self.path)?;
        let len = self.verified(&bytes)?.len();

        bytes.truncate(len);

        Ok(bytes)
    }

    fn verified<'a>(&self, bytes: &'a [u8]) -> StorageResult<&'a [u8]> {
        let corruption =
            || StorageError::Corruption(format!("Checksum mismatch in {:?}", self.path));

        let split = bytes.len().checked_sub(blake3::OUT_LEN).ok_or_else(corruption)?;

        let (data, checksum) = bytes.split_at(split);

        if blake3::hash(data).as_bytes() != checksum {
            return Err(corruption());
        }

        Ok(data)
    }
}

impl<I: Encodable + Decodable> ChecksummedFile<I> {
    /// Atomically writes `items` and their checksum
    pub(crate) async fn write(&self, items: &[I]) -> StorageResult<()> {
        atomic_write_with(&self.path, |file| async move {
            let mut writer = BufWriter::with_capacity(1 << 20, file);
            let mut hasher = blake3::Hasher::new();
            let mut encoded = Vec::new();

            for item in items {
                encoded.clear();
                item.consensus_encode(&mut encoded)?;
                hasher.update(&encoded);
                writer.write_all(&encoded).await?;
            }

            writer.write_all(hasher.finalize().as_bytes()).await?;
            writer.flush().await?;
            writer.into_inner().sync_all().await
        })
        .await
    }

    /// Returns the items after verifying the checksum
    pub(crate) async fn read(&self) -> StorageResult<Vec<I>> {
        let bytes = tokio::fs::read(&self.path).await?;
        let mut data = self.verified(&bytes)?;
        let mut items = Vec::new();

        while !data.is_empty() {
            items.push(I::consensus_decode(&mut data)?);
        }

        Ok(items)
    }

    /// Returns the item at byte `offset` without reading the rest
    /// of the file and without checking the checksum.
    pub(crate) fn read_unverified_at(&self, offset: u64) -> StorageResult<I> {
        let mut file = File::open(&self.path)?;

        file.seek(SeekFrom::Start(offset))?;

        Ok(I::consensus_decode(&mut BufReader::new(file))?)
    }
}

impl ChecksummedFile<u8> {
    /// Atomically writes `data` and its checksum.
    pub(crate) async fn write_bytes(&self, data: &[u8]) -> StorageResult<()> {
        atomic_write_with(&self.path, |mut file| async move {
            file.write_all(data).await?;
            file.write_all(blake3::hash(data).as_bytes()).await?;
            file.sync_all().await
        })
        .await
    }

    /// Returns the bytes after verifying the checksum.
    pub(crate) async fn read_bytes(&self) -> StorageResult<Vec<u8>> {
        let mut bytes = tokio::fs::read(&self.path).await?;
        let len = self.verified(&bytes)?.len();

        bytes.truncate(len);

        Ok(bytes)
    }
}

/// Atomically write data to a file.
/// Uses temporary file + sync + rename pattern for crash resilience.
pub(crate) async fn atomic_write(path: &Path, data: &[u8]) -> StorageResult<()> {
    atomic_write_with(path, |mut file| async move {
        file.write_all(data).await?;
        file.sync_all().await
    })
    .await
}

/// Blocking version of `atomic_write` without `sync_all`, for use inside `spawn_blocking`.
/// Skipping the sync makes the migration several times faster
pub(crate) fn atomic_write_blocking(path: &Path, data: &[u8]) -> StorageResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| StorageError::WriteFailed(format!("Failed to create directory: {}", e)))?;
    }

    let temp_path = get_temp_path(path);

    let write_result = File::create(&temp_path).and_then(|mut file| file.write_all(data));

    if let Err(e) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(StorageError::WriteFailed(format!("Failed to write temp file: {}", e)));
    }

    if let Err(e) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(StorageError::WriteFailed(format!("Failed to rename temp file: {}", e)));
    }

    Ok(())
}

async fn atomic_write_with<F, Fut>(path: &Path, write: F) -> StorageResult<()>
where
    F: FnOnce(tokio::fs::File) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<()>>,
{
    // Ensure parent directory exists
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| StorageError::WriteFailed(format!("Failed to create directory: {}", e)))?;
    }

    let temp_path = get_temp_path(path);

    // Write to temporary file
    let write_result = async { write(tokio::fs::File::create(&temp_path).await?).await }.await;

    // Clean up temp file on error
    if let Err(e) = write_result {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(StorageError::WriteFailed(format!("Failed to write temp file: {}", e)));
    }

    // Atomic rename
    if let Err(e) = tokio::fs::rename(&temp_path, path).await {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(StorageError::WriteFailed(format!("Failed to rename temp file: {}", e)));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;
    use test_case::test_case;

    #[tokio::test]
    async fn test_checksummed_file_write_read_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let file = ChecksummedFile::new(temp_dir.path().join("items.dat"));
        let items = vec![vec![1, 2, 3], vec![], vec![4; 300]];

        file.write(&items).await.unwrap();

        assert_eq!(file.read().await.unwrap(), items);
        assert_eq!(file.read_unverified_at(0).unwrap(), items[0]);
        file.verify_blocking().unwrap();

        let bytes_file = ChecksummedFile::<u8>::new(temp_dir.path().join("bytes.dat"));
        bytes_file.write_bytes(b"snapshot").await.unwrap();
        assert_eq!(bytes_file.read_bytes().await.unwrap(), b"snapshot");
    }

    #[test_case(|bytes| bytes[0] ^= 1 ; "flipped data byte")]
    #[test_case(|bytes| *bytes.last_mut().unwrap() ^= 1 ; "flipped checksum byte")]
    #[test_case(|bytes| { bytes.pop(); } ; "truncated")]
    #[test_case(|bytes| bytes.push(0) ; "extra byte")]
    #[test_case(|bytes| bytes.truncate(blake3::OUT_LEN - 1) ; "shorter than the checksum")]
    #[tokio::test]
    async fn test_checksummed_file_detects_corruption(corrupt: fn(&mut Vec<u8>)) {
        let temp_dir = TempDir::new().unwrap();
        let items_path = temp_dir.path().join("items.dat");
        let bytes_path = temp_dir.path().join("bytes.dat");
        let file = ChecksummedFile::new(&items_path);
        let bytes_file = ChecksummedFile::<u8>::new(&bytes_path);

        file.write(&[vec![1, 2, 3], vec![4; 300]]).await.unwrap();
        bytes_file.write_bytes(b"snapshot").await.unwrap();

        for path in [&items_path, &bytes_path] {
            let mut bytes = fs::read(path).unwrap();
            corrupt(&mut bytes);
            fs::write(path, bytes).unwrap();
        }

        assert!(matches!(file.read().await, Err(StorageError::Corruption(_))));
        assert!(matches!(file.verify_blocking(), Err(StorageError::Corruption(_))));
        assert!(matches!(bytes_file.read_bytes().await, Err(StorageError::Corruption(_))));
    }

    /// A failed read says nothing about the data, so only a file that ends early is corrupted.
    #[test]
    fn test_read_unverified_at_tells_a_failed_read_from_corruption() {
        let temp_dir = TempDir::new().unwrap();
        let folder = ChecksummedFile::<Vec<u8>>::new(temp_dir.path());
        assert!(matches!(folder.read_unverified_at(0), Err(StorageError::Io(_))));

        let path = temp_dir.path().join("items.dat");
        // The length prefix announces three bytes, only one follows.
        fs::write(&path, [3, 1]).unwrap();
        let file = ChecksummedFile::<Vec<u8>>::new(path);
        assert!(matches!(file.read_unverified_at(0), Err(StorageError::Corruption(_))));
    }

    #[test]
    fn test_get_temp_path_uniqueness() {
        let path = Path::new("some").join("path").join("file.dat");

        let temp1 = get_temp_path(&path);
        let temp2 = get_temp_path(&path);

        assert_ne!(temp1, temp2, "Each call should produce a unique temp path");

        // Check temp file is in same directory as original
        assert_eq!(temp1.parent(), path.parent());

        // Check temp file name starts with dot and ends with .tmp
        let file_name = temp1.file_name().unwrap().to_string_lossy();
        assert!(file_name.starts_with(".file.dat."));
        assert!(file_name.ends_with(".tmp"));
    }

    #[tokio::test]
    async fn test_atomic_write_creates_file() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("test.dat");

        let content = b"hello world";
        atomic_write(&path, content).await.unwrap();

        assert!(path.exists());
        let read_content = tokio::fs::read(&path).await.unwrap();
        assert_eq!(read_content, content);
    }

    #[tokio::test]
    async fn test_atomic_write_creates_parent_directories() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("nested").join("dirs").join("test.dat");

        let content = b"nested content";
        atomic_write(&path, content).await.unwrap();

        assert!(path.exists());
        let read_content = tokio::fs::read(&path).await.unwrap();
        assert_eq!(read_content, content);
    }

    #[tokio::test]
    async fn test_atomic_write_overwrites_existing() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("test.dat");

        // Write initial content
        tokio::fs::write(&path, b"initial").await.unwrap();

        // Overwrite with atomic write
        let new_content = b"new content";
        atomic_write(&path, new_content).await.unwrap();

        let read_content = tokio::fs::read(&path).await.unwrap();
        assert_eq!(read_content, new_content);
    }

    #[tokio::test]
    async fn test_atomic_write_no_temp_file_on_success() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("test.dat");

        atomic_write(&path, b"data").await.unwrap();

        // Check no .tmp files remain
        let mut entries = tokio::fs::read_dir(temp_dir.path()).await.unwrap();
        let mut tmp_files = Vec::new();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            if entry.file_name().to_string_lossy().ends_with(".tmp") {
                tmp_files.push(entry.file_name());
            }
        }

        assert!(tmp_files.is_empty(), "No temp files should remain after successful write");
    }

    #[tokio::test]
    async fn test_atomic_write_preserves_original_on_error() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("test.dat");

        // Write initial content
        let original = b"original content";
        tokio::fs::write(&path, original).await.unwrap();

        // Try to write to an invalid path (directory instead of file)
        let invalid_path = temp_dir.path().join("test.dat").join("invalid");

        let result = atomic_write(&invalid_path, b"new content").await;
        assert!(result.is_err());

        // Original file should still have original content
        let read_content = tokio::fs::read(&path).await.unwrap();
        assert_eq!(read_content, original);
    }

    #[tokio::test]
    async fn test_atomic_write_cleans_up_temp_on_error() {
        let temp_dir = TempDir::new().unwrap();

        // Create a file that will block directory creation
        let blocker_path = temp_dir.path().join("blocker");
        tokio::fs::write(&blocker_path, b"I am a file").await.unwrap();

        // Try to write to a path where parent "directory" is actually a file
        let invalid_path = blocker_path.join("subdir").join("file.dat");

        let result = atomic_write(&invalid_path, b"data").await;
        assert!(result.is_err());

        // No temp files should remain in the base temp dir
        let entries: Vec<_> = fs::read_dir(temp_dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();

        assert!(entries.is_empty(), "No temp files should remain after failed write");
    }

    #[tokio::test]
    async fn test_atomic_write_binary_data() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("binary.dat");

        // Write binary data with null bytes and various byte values
        let binary_data: Vec<u8> = (0u8..=255).collect();
        atomic_write(&path, &binary_data).await.unwrap();

        let read_content = tokio::fs::read(&path).await.unwrap();
        assert_eq!(read_content, binary_data);
    }

    #[tokio::test]
    async fn test_atomic_write_large_data() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("large.dat");

        // Write 1MB of data
        let large_data: Vec<u8> = (0..1_000_000).map(|i| (i % 256) as u8).collect();
        atomic_write(&path, &large_data).await.unwrap();

        let read_content = tokio::fs::read(&path).await.unwrap();
        assert_eq!(read_content.len(), large_data.len());
        assert_eq!(read_content, large_data);
    }

    #[tokio::test]
    async fn test_atomic_write_cleans_up_temp_on_rename_failure() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("target.dat");

        // Create a directory at the target path - rename will fail because
        // you cannot rename a file over an existing directory
        tokio::fs::create_dir(&path).await.unwrap();

        let result = atomic_write(&path, b"data").await;
        assert!(result.is_err());

        // The target directory should still exist
        assert!(path.exists());
        assert!(path.is_dir());

        // No temp files should remain
        let entries: Vec<_> = fs::read_dir(temp_dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();

        assert!(
            entries.is_empty(),
            "No temp files should remain after rename failure, found: {:?}",
            entries.iter().map(|e| e.file_name()).collect::<Vec<_>>()
        );
    }
}
