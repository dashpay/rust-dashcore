//! The masternode engine over the header chain and the store: one pinned publication as
//! dash-mnlist's [`MnChain`] (SB15 §2.3), and the engine opened from the store's rows (§2.2).

use dash_chain::{AncestryError, AnchoredAncestry, BlockId, BlockRef, StoreError};
use dash_kv::{ErrorKind, KvEngine};
use dash_mnlist::{MasternodeListEngine, MnChain, MnLoadError, MnViewError, Mode};
use dash_primitives::{BlockHash, MerkleRoot};

use super::{ChainGen, PinnedChain};
use crate::storage::store::hdr::io::HdrIo;
use crate::storage::store::{self as spv_store, Store, Subscriber};

/// One publication of the header chain as the engine reads it, for one engine call. Its tip is
/// the publication's, fixed for the view's life. Every read goes through the pin's guarded reads:
/// a pin whose generation was replaced answers [`AncestryError::Retired`], and the caller pins
/// again and retries. Every other failed read is [`AncestryError::Storage`].
#[derive(Clone, Debug)]
pub struct PinnedMnChain {
    pin: PinnedChain,
    anchor: u32,
}

impl PinnedMnChain {
    /// The engine's view of `pin`, whose chain is anchored at height `anchor` (the store's
    /// `meta.anchor`, read under `pin`'s generation).
    pub fn new(pin: PinnedChain, anchor: u32) -> Self {
        Self {
            pin,
            anchor,
        }
    }

    /// The generation of the chain the view reads.
    pub fn gen(&self) -> ChainGen {
        self.pin.gen
    }

    /// The pin the view reads.
    pub fn pin(&self) -> &PinnedChain {
        &self.pin
    }
}

impl MnChain for PinnedMnChain {
    fn ancestry(&self) -> &dyn AnchoredAncestry {
        &self.pin
    }

    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, AncestryError> {
        self.pin.lookup(hash).map_err(read_error)
    }

    fn active_tip(&self) -> Result<BlockRef, AncestryError> {
        self.pin.active_tip().map_err(read_error)
    }

    fn merkle_root(&self, id: BlockId) -> Result<Option<MerkleRoot>, AncestryError> {
        let entry = self.pin.entry(id).map_err(read_error)?;
        Ok(Some(entry.header.merkle_root()))
    }

    fn anchor(&self) -> u32 {
        self.anchor
    }
}

/// A pinned read's error as the engine takes it: `Retired` as it is, anything else `Storage`.
fn read_error(e: AncestryError) -> AncestryError {
    match e {
        AncestryError::Retired => AncestryError::Retired,
        AncestryError::Storage(s) => AncestryError::Storage(s),
        other => AncestryError::Storage(StoreError::Corrupt(other.to_string())),
    }
}

/// How [`open_mn_engine`] opened the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MnOpened {
    /// From the store's rows.
    Loaded,
    /// Empty: the store holds no masternode locator.
    New,
    /// Empty, after one Durable write deleted the store's rows and their locator.
    Reset(MnResetReason),
}

/// Why the store's masternode rows were reset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MnResetReason {
    /// The block the rows reach is not on the chain.
    UnknownLocator {
        height: u32,
        hash: BlockHash,
    },
    /// A row does not decode, fails a check, or names a block at another height than the
    /// chain's.
    Corrupt {
        table: &'static str,
        reason: String,
    },
    /// The storage engine refuses a row as damaged ([`ErrorKind::Corruption`]).
    Damaged(String),
}

/// Why [`open_mn_engine`] opened nothing.
#[derive(Debug, thiserror::Error)]
pub enum MnOpenError {
    /// A store call failed, the reset's write included.
    #[error("masternode store: {0}")]
    Store(#[from] spv_store::Error),
    /// A read by `load` failed: a row read ([`MnLoadError::Store`], other than of a damaged row)
    /// or a chain read ([`MnLoadError::View`]). Never a reason to reset.
    #[error("masternode rows: {0}")]
    Load(MnLoadError),
}

impl MnOpenError {
    /// The chain's generation was replaced: pin again and open again. Nothing tripped.
    pub fn is_retired(&self) -> bool {
        matches!(self, Self::Load(MnLoadError::View(MnViewError::Retired)))
    }
}

/// The masternode engine as the store's rows leave it on `chain`: an empty engine with no
/// masternode locator; else the engine `load` rebuilds. Rows `load` refuses, for their locator
/// or as corrupt, and rows the storage engine refuses as damaged, the locator's included, are
/// deleted unread with the locator in one Durable write, and the engine starts empty. Nothing runs
/// on the engine: the caller calls `tip_changed` on it next.
pub fn open_mn_engine<E: KvEngine, F: HdrIo>(
    store: &Store<E, F>,
    chain: &dyn MnChain,
) -> Result<(MasternodeListEngine, MnOpened), MnOpenError> {
    let loaded = match store.locator(Subscriber::Masternodes) {
        Ok(None) => return Ok((MasternodeListEngine::new(Mode::Client), MnOpened::New)),
        Ok(Some(_)) => {
            MasternodeListEngine::load(&store.mn_read(), Subscriber::MN_CFS, Mode::Client, chain)
        }
        Err(spv_store::Error::Kv(e)) if e.kind() == Some(ErrorKind::Corruption) => {
            Err(MnLoadError::Store(e))
        }
        Err(e) => return Err(e.into()),
    };
    let reason = match loaded {
        Ok(engine) => return Ok((engine, MnOpened::Loaded)),
        Err(MnLoadError::UnknownLocator {
            height,
            hash,
        }) => MnResetReason::UnknownLocator {
            height,
            hash,
        },
        Err(MnLoadError::Corrupt {
            table,
            reason,
        }) => MnResetReason::Corrupt {
            table,
            reason,
        },
        Err(MnLoadError::Store(e)) if e.kind() == Some(ErrorKind::Corruption) => {
            MnResetReason::Damaged(e.to_string())
        }
        Err(e) => return Err(MnOpenError::Load(e)),
    };
    store.reset_mn()?;
    Ok((MasternodeListEngine::new(Mode::Client), MnOpened::Reset(reason)))
}
