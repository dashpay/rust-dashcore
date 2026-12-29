use crate::{error::StorageResult, storage::handle::SpvStore, StorageError};
use async_trait::async_trait;
use dashcore::prelude::CoreBlockHeight;
use serde::de::DeserializeOwned;

/// Metadata key for persisting the best known peer height.
const LAST_TARGET_HEIGHT_KEY: &str = "last_target_height";

#[async_trait]
pub trait MetadataStorage: Send + Sync + 'static {
    async fn store_metadata(&mut self, key: &str, value: &[u8]) -> StorageResult<()>;

    /// The JSON value stored under `key`, `None` when nothing is.
    async fn load_metadata<T: DeserializeOwned + Send>(
        &self,
        key: &str,
    ) -> StorageResult<Option<T>>;
    /// Persist the last target height to metadata storage.
    async fn store_last_target_height(&mut self, height: CoreBlockHeight) -> StorageResult<()>;
    /// Load the last target height from metadata storage, if one is stored.
    async fn load_last_target_height(&self) -> StorageResult<Option<CoreBlockHeight>>;
}

/// The legacy metadata values, in the SPV store's `meta` table (SB13 D6).
pub struct PersistentMetadataStorage {
    store: SpvStore,
}

impl PersistentMetadataStorage {
    pub(crate) fn new(store: SpvStore) -> Self {
        Self {
            store,
        }
    }
}

#[async_trait]
impl MetadataStorage for PersistentMetadataStorage {
    async fn store_metadata(&mut self, key: &str, value: &[u8]) -> StorageResult<()> {
        let (key, value) = (key.to_owned(), value.to_vec());
        self.store.run(move |s| s.put_metadata(&key, &value)).await
    }

    async fn load_metadata<T: DeserializeOwned + Send>(
        &self,
        key: &str,
    ) -> StorageResult<Option<T>> {
        let owned = key.to_owned();
        let Some(data) = self.store.run(move |s| s.metadata(&owned)).await? else {
            return Ok(None);
        };
        serde_json::from_slice(&data).map(Some).map_err(|e| {
            StorageError::Corruption(format!("Failed to deserialize metadata {key}: {e}"))
        })
    }

    /// Persist the last target height to metadata storage.
    async fn store_last_target_height(&mut self, height: CoreBlockHeight) -> StorageResult<()> {
        #[cfg(feature = "__fault-hooks")]
        crate::fault_hooks::reach_store_write(crate::fault_hooks::Fault::TargetWrite);
        match serde_json::to_vec(&height) {
            Ok(converted) => self.store_metadata(LAST_TARGET_HEIGHT_KEY, &converted).await,
            Err(e) => {
                let error = format!("Failed to serialize last target height: {}", e);
                tracing::warn!(error);
                Err(StorageError::WriteFailed(error))
            }
        }
    }

    /// Load the last target height from metadata storage. Used by the block headers manager to
    /// restore progress after restart.
    async fn load_last_target_height(&self) -> StorageResult<Option<CoreBlockHeight>> {
        self.load_metadata::<CoreBlockHeight>(LAST_TARGET_HEIGHT_KEY).await
    }
}
