//! Validation functionality for the Dash SPV client.

mod block;
mod block_filter;
mod chainlock;
mod filter;
mod header;
mod instantlock;
mod masternode_list;

pub(crate) use block::has_its_transactions;
pub use block::BlockValidator;
pub(crate) use block_filter::BlockElements;
pub use chainlock::{ChainLockValidationError, ChainLockValidator};
pub use filter::{FilterValidationInput, FilterValidator};
pub(crate) use header::MAX_FUTURE_BLOCK_TIME;
pub use header::{BlockHeaderValidationError, BlockHeaderValidator};
pub use instantlock::{
    InstantLockCycleValidator, InstantLockStructureValidator, InstantLockValidationError,
    InstantLockValidator,
};
pub use masternode_list::MasternodeListValidator;

pub trait Validator<T> {
    /// Why `validate` refuses the data.
    type Error;

    fn validate(&self, data: T) -> Result<(), Self::Error>;
}
