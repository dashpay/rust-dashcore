//! Validation functionality for the Dash SPV client.

mod block;
mod chainlock;
mod filter;
mod header;
mod instantlock;
mod masternode_list;

pub use block::BlockValidator;
pub use chainlock::{ChainLockValidationError, ChainLockValidator};
pub use filter::{FilterValidationInput, FilterValidator};
pub use header::BlockHeaderValidator;
pub use instantlock::{
    InstantLockCycleValidator, InstantLockStructureValidationError, InstantLockStructureValidator,
    InstantLockValidationError, InstantLockValidator,
};
pub use masternode_list::MasternodeListValidator;

pub trait Validator<T> {
    /// Why `validate` refuses the data.
    type Error;

    fn validate(&self, data: T) -> Result<(), Self::Error>;
}
