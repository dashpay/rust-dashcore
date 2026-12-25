//! Filter validation functionality.
//!
//! Provides verification of a compact block filter against its filter header.

use dashcore::bip158::BlockFilter;
use dashcore::hash_types::FilterHeader;
use thiserror::Error;

use crate::validation::Validator;

/// Why [`FilterValidator`] refuses a filter.
#[derive(Debug, Error)]
pub enum FilterValidationError {
    #[error("Invalid filter header chain: {0}")]
    InvalidFilterHeaderChain(String),
}

/// A filter and the stored filter headers it must chain.
pub struct FilterValidationInput<'a> {
    /// Height of the filter's block.
    pub height: u32,
    pub filter: &'a BlockFilter,
    /// Filter header at `height - 1`.
    pub prev_filter_header: FilterHeader,
    /// Filter header at `height`.
    pub expected_header: FilterHeader,
}

/// Validates a compact block filter against its expected header: the filter hashed onto the
/// previous filter header must give it.
#[derive(Default)]
pub struct FilterValidator;

impl FilterValidator {
    pub fn new() -> Self {
        Self
    }
}

impl Validator<FilterValidationInput<'_>> for FilterValidator {
    type Error = FilterValidationError;

    fn validate(&self, input: FilterValidationInput<'_>) -> Result<(), FilterValidationError> {
        let computed = input.filter.filter_header(&input.prev_filter_header);
        if computed != input.expected_header {
            return Err(FilterValidationError::InvalidFilterHeaderChain(format!(
                "filter at height {} hashes to {}, expected {}",
                input.height, computed, input.expected_header
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;

    #[test_case(true; "matching header")]
    #[test_case(false; "other header")]
    fn test_filter_validation(matching: bool) {
        let filter = BlockFilter::new(&[1; 10]);
        let prev_filter_header = FilterHeader::from_byte_array([2; 32]);
        let expected_header = if matching {
            filter.filter_header(&prev_filter_header)
        } else {
            FilterHeader::from_byte_array([3; 32])
        };

        let result = FilterValidator::new().validate(FilterValidationInput {
            height: 5,
            filter: &filter,
            prev_filter_header,
            expected_header,
        });

        assert_eq!(result.is_ok(), matching, "{result:?}");
    }
}
