use std::time::Instant;

use dashcore::block::Header;
use dashcore::pow::{bits_meet_required, next_work_required};
use dashcore::Network;

use thiserror::Error;

use crate::types::HashedBlockHeader;
use crate::validation::Validator;

/// Seconds a header's time may be ahead of now, Dash Core's `MAX_FUTURE_BLOCK_TIME`.
pub(crate) const MAX_FUTURE_BLOCK_TIME: u32 = 2 * 60 * 60;

/// Headers whose median time the next one's must exceed, Dash Core's `nMedianTimeSpan`.
const MEDIAN_TIME_SPAN: usize = 11;

/// Why [`BlockHeaderValidator`] refuses a batch of headers.
#[derive(Debug, Error)]
pub enum BlockHeaderValidationError {
    #[error("Invalid proof of work")]
    ProofOfWork,

    #[error(
        "Invalid difficulty at height {height}: bits {actual:#010x}, required {required:#010x}"
    )]
    Difficulty {
        height: u32,
        actual: u32,
        required: u32,
    },

    #[error("Header at height {height} has time {time}, not after the median time {median}")]
    TimeTooOld {
        height: u32,
        time: u32,
        median: u32,
    },

    /// The header can be valid later, or now if our clock is slow.
    #[error("Header at height {height} has time {time}, after the latest accepted {latest}")]
    TimeTooNew {
        height: u32,
        time: u32,
        latest: u32,
    },

    #[error("Invalid header chain: {0}")]
    HeaderChain(String),
}

/// Checks a batch of headers for continuity, proof of work, and the difficulty and time Dash
/// Core requires. A header without enough history before it is not checked for the difficulty
/// or for the median time.
pub struct BlockHeaderValidator {
    network: Network,
    /// The stored headers the batch extends, oldest first.
    ancestors: Vec<Header>,
    /// Height of the last of `ancestors`.
    tip_height: u32,
    /// Latest time a header may have.
    latest_time: u32,
}

impl BlockHeaderValidator {
    /// A validator for a batch on `network` extending `ancestors`, the last of which is at
    /// `tip_height`, that accepts header times up to `latest_time`.
    pub fn new(
        network: Network,
        ancestors: Vec<Header>,
        tip_height: u32,
        latest_time: u32,
    ) -> Self {
        Self {
            network,
            ancestors,
            tip_height,
            latest_time,
        }
    }
}

/// The median time of the last [`MEDIAN_TIME_SPAN`] of `before`, the headers below `height`.
///
/// `None` when it is not known: `before` holds fewer and does not reach down to genesis.
fn median_time_past(before: &[Header], height: u32) -> Option<u32> {
    if before.is_empty() || (before.len() < MEDIAN_TIME_SPAN && before.len() as u32 != height) {
        return None;
    }
    let span = &before[before.len().saturating_sub(MEDIAN_TIME_SPAN)..];
    let mut times: Vec<u32> = span.iter().map(|header| header.time).collect();
    times.sort_unstable();
    Some(times[times.len() / 2])
}

impl Validator<&[HashedBlockHeader]> for BlockHeaderValidator {
    type Error = BlockHeaderValidationError;

    fn validate(
        &self,
        hashed_headers: &[HashedBlockHeader],
    ) -> Result<(), BlockHeaderValidationError> {
        let start = Instant::now();

        // The headers each one's difficulty is computed from: the ancestors, then the batch
        let chain: Vec<Header> = self
            .ancestors
            .iter()
            .copied()
            .chain(hashed_headers.iter().map(|h| *h.header()))
            .collect();

        // Check PoW of i and continuity of i-1 to i
        hashed_headers.iter().enumerate().try_for_each(|(i, header)| {
            // For the first header, skip chain continuity check since we don't have i-1 here
            if i > 0 && header.header().prev_blockhash != *hashed_headers[i - 1].hash() {
                return Err(BlockHeaderValidationError::HeaderChain(format!(
                    "Header {:?} does not connect to {:?}",
                    hashed_headers[i - 1],
                    header
                )));
            }
            // Check if PoW target is met
            if !header.header().target().is_met_by(*header.hash()) {
                return Err(BlockHeaderValidationError::ProofOfWork);
            }

            // Check the bits against the difficulty required at its height
            let height = self.tip_height + 1 + i as u32;
            let window = &chain[..self.ancestors.len() + i];
            let bits = header.header().bits;
            let required =
                next_work_required(self.network, window, height - 1, header.header().time);

            if let Some(required) = required
                .filter(|required| !bits_meet_required(self.network, height, bits, *required))
            {
                return Err(BlockHeaderValidationError::Difficulty {
                    height,
                    actual: bits.to_consensus(),
                    required: required.to_consensus(),
                });
            }

            let time = header.header().time;
            if let Some(median) = median_time_past(window, height).filter(|&median| time <= median)
            {
                return Err(BlockHeaderValidationError::TimeTooOld {
                    height,
                    time,
                    median,
                });
            }

            // Last, as a header that fails only this can be valid later.
            if time > self.latest_time {
                return Err(BlockHeaderValidationError::TimeTooNew {
                    height,
                    time,
                    latest: self.latest_time,
                });
            }
            Ok(())
        })?;

        tracing::trace!(
            "Header chain validation passed for {} headers, duration: {:?}",
            hashed_headers.len(),
            start.elapsed(),
        );

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use dashcore::{constants::genesis_block, BlockHash, Header, Network};
    use test_case::test_case;

    use super::*;

    fn hashed(headers: Vec<Header>) -> Vec<HashedBlockHeader> {
        headers.into_iter().map(HashedBlockHeader::from).collect()
    }

    #[test]
    fn test_empty_headers() {
        let validator = BlockHeaderValidator::new(Network::Regtest, vec![], 0, u32::MAX);

        assert!(validator.validate(&[]).is_ok());
    }

    #[test]
    fn test_single_header() {
        let validator = BlockHeaderValidator::new(Network::Regtest, vec![], 0, u32::MAX);

        let headers = hashed(Header::dummy_chain(1, BlockHash::all_zeros()));
        assert!(validator.validate(&headers).is_ok());
    }

    #[test]
    fn test_valid_chain() {
        let validator = BlockHeaderValidator::new(Network::Regtest, vec![], 0, u32::MAX);

        let headers = hashed(Header::dummy_chain(10, BlockHash::all_zeros()));
        assert!(validator.validate(&headers).is_ok());
    }

    #[test]
    fn test_broken_chain() {
        let validator = BlockHeaderValidator::new(Network::Regtest, vec![], 0, u32::MAX);

        let mut headers = Header::dummy_chain(3, BlockHash::all_zeros());
        // The third header doesn't connect to the second
        headers[2].prev_blockhash = BlockHash::all_zeros();

        let result = validator.validate(&hashed(headers));
        assert!(matches!(result, Err(BlockHeaderValidationError::HeaderChain(_))));
    }

    #[test]
    fn test_invalid_pow() {
        let validator = BlockHeaderValidator::new(Network::Regtest, vec![], 0, u32::MAX);

        // `Header::dummy` has a hard target its hash doesn't meet
        let result = validator.validate(&hashed(vec![Header::dummy(0)]));
        assert!(matches!(result, Err(BlockHeaderValidationError::ProofOfWork)));
    }

    #[test]
    fn test_genesis_blocks() {
        let validator = BlockHeaderValidator::new(Network::Regtest, vec![], 0, u32::MAX);

        for network in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            let genesis = HashedBlockHeader::from(genesis_block(network).header);
            assert!(
                validator.validate(&[genesis]).is_ok(),
                "Genesis block for {:?} should validate",
                network
            );
        }
    }

    #[test]
    fn test_invalid_pow_mid_chain() {
        let validator = BlockHeaderValidator::new(Network::Regtest, vec![], 0, u32::MAX);

        // The third header has valid continuity but a hard target its hash doesn't meet
        let mut headers = Header::dummy_chain(2, BlockHash::all_zeros());
        let hard = Header {
            prev_blockhash: headers[1].block_hash(),
            ..Header::dummy(2)
        };
        headers.push(hard);
        headers.extend(Header::dummy_chain(1, hard.block_hash()));

        let result = validator.validate(&hashed(headers));
        assert!(matches!(result, Err(BlockHeaderValidationError::ProofOfWork)));
    }

    #[test]
    fn test_easier_difficulty() {
        let headers = Header::mainnet_fixture();
        let mut batch = headers[24..].to_vec();
        // The easy target of the dummy chain, which the header's hash still meets
        batch.last_mut().unwrap().bits = Header::dummy_chain(1, BlockHash::all_zeros())[0].bits;

        let validator =
            BlockHeaderValidator::new(Network::Mainnet, headers[..24].to_vec(), 1999999, u32::MAX);
        let result = validator.validate(&hashed(batch));
        assert!(matches!(
            result,
            Err(BlockHeaderValidationError::Difficulty {
                height: 2000005,
                ..
            })
        ));
    }

    /// Twelve dummy headers with times 1 to 12 and one more with `time`.
    fn chain_ending_at(time: u32) -> Vec<Header> {
        let mut headers = Header::dummy_chain(13, BlockHash::all_zeros());
        headers[12].time = time;
        headers
    }

    /// The median of the times 2 to 12 is 7.
    #[test_case(7, false; "at the median")]
    #[test_case(8, true; "after the median")]
    fn a_time_must_be_after_the_median(time: u32, valid: bool) {
        let headers = chain_ending_at(time);

        // As one batch, and on top of stored ancestors.
        for split in [0, 1, 6, 12] {
            let (ancestors, batch) = headers.split_at(split);
            let tip_height = 99 + split as u32;
            let validator = BlockHeaderValidator::new(
                Network::Regtest,
                ancestors.to_vec(),
                tip_height,
                u32::MAX,
            );

            let result = validator.validate(&hashed(batch.to_vec()));

            assert_eq!(result.is_ok(), valid, "{split} ancestors: {result:?}");
            if let Err(e) = result {
                assert!(matches!(
                    e,
                    BlockHeaderValidationError::TimeTooOld {
                        height: 112,
                        time: 7,
                        median: 7,
                    }
                ));
            }
        }
    }

    /// With fewer than eleven headers before it, the median of a header is known only when
    /// they reach down to genesis.
    #[test_case(0, false; "from genesis")]
    #[test_case(500, true; "from a later height")]
    fn the_median_of_a_short_history(start: u32, valid: bool) {
        let mut headers = Header::dummy_chain(6, BlockHash::all_zeros());
        headers[5].time = 3;
        let batch = headers.split_off(5);

        let validator = BlockHeaderValidator::new(Network::Regtest, headers, start + 4, u32::MAX);

        assert_eq!(validator.validate(&hashed(batch)).is_ok(), valid);
    }

    #[test]
    fn a_time_can_be_up_to_the_latest() {
        let headers = hashed(chain_ending_at(500));
        let validate = |latest| {
            BlockHeaderValidator::new(Network::Regtest, vec![], 99, latest).validate(&headers)
        };

        assert!(validate(500).is_ok());
        assert!(matches!(
            validate(499),
            Err(BlockHeaderValidationError::TimeTooNew {
                height: 112,
                time: 500,
                latest: 499,
            })
        ));
    }
}
