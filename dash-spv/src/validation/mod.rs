//! Validation functionality for the Dash SPV client.

mod block;
mod filter;
#[cfg(test)]
mod header;

pub use block::BlockValidator;
pub use filter::{FilterValidationError, FilterValidationInput, FilterValidator};
#[cfg(test)]
pub use header::BlockHeaderValidator;

pub trait Validator<T> {
    /// Why `validate` refuses the data.
    type Error;

    fn validate(&self, data: T) -> Result<(), Self::Error>;
}
