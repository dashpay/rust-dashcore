use crate::bridge::headers::block_hash_from_base;
use crate::error::{SyncError, SyncResult};
use crate::network::ledger::RequestRoute;
use crate::network::PeerRef;
use crate::network::{HeadersRequest, Priority, Request, RequestKey};
use crate::sync::requests::ManagerRequests;
use dash_consensus::Header;
use dashcore::BlockHash;
use std::iter;

/// State for a single download segment between two checkpoints.
#[derive(Debug)]
pub(super) struct SegmentState {
    /// Unique segment identifier (index in segments array).
    pub(super) segment_id: usize,
    /// Starting height of this segment.
    pub(super) start_height: u32,
    /// Target height (None for tip segment).
    pub(super) target_height: Option<u32>,
    /// Target hash (next checkpoint hash for validation).
    target_hash: Option<BlockHash>,
    /// Current tip hash for GetHeaders locator.
    pub(super) current_tip_hash: BlockHash,
    /// Locator of the last declared GetHeaders that is still unanswered.
    pub(super) declared: Option<BlockHash>,
    /// Stored hashes sent after `current_tip_hash` in the locator, which let a peer that does
    /// not know that tip answer from the block where a fork starts.
    pub(super) catchup_locator: Option<Vec<BlockHash>>,
    /// The connection and buffered header count of each nonempty reply, in order.
    pub(super) runs: Vec<(PeerRef, usize)>,
    /// Current height reached in this segment.
    pub(super) current_height: u32,
    /// Buffered headers waiting to be stored.
    pub(super) buffered_headers: Vec<Header>,
    /// Whether this segment has completed downloading.
    pub(super) complete: bool,
}

impl SegmentState {
    /// Create a new segment state.
    pub(super) fn new(
        segment_id: usize,
        start_height: u32,
        start_hash: BlockHash,
        target_height: Option<u32>,
        target_hash: Option<BlockHash>,
    ) -> Self {
        Self {
            segment_id,
            start_height,
            target_height,
            target_hash,
            current_tip_hash: start_hash,
            declared: None,
            catchup_locator: None,
            runs: Vec::new(),
            current_height: start_height,
            buffered_headers: Vec::new(),
            complete: false,
        }
    }

    /// Only incomplete segments need headers.
    pub(super) fn can_send(&self) -> bool {
        !self.complete
    }

    pub(super) fn send_request(&mut self, requests: &mut ManagerRequests) -> SyncResult<bool> {
        let key = RequestKey::Headers(self.current_tip_hash);
        if self.declared == Some(self.current_tip_hash) && requests.id(&key).is_some() {
            return Ok(false);
        }
        let (ancestors, route) = match &self.catchup_locator {
            Some(locator) => (locator.as_slice(), RequestRoute::TipLocator),
            None => (&[][..], RequestRoute::Any),
        };
        let ask = HeadersRequest {
            height: self.current_height,
            locator: iter::once(self.current_tip_hash)
                .chain(ancestors.iter().copied().filter(|hash| *hash != self.current_tip_hash))
                .collect(),
        };
        let msg = ask.into_message();
        if requests.send(key, self.current_height, msg, Priority::Headers, route)?.is_none() {
            return Ok(false);
        }
        self.declared = Some(self.current_tip_hash);
        tracing::debug!(
            "Segment {}: declared GetHeaders from height {} hash {}",
            self.segment_id,
            self.current_height,
            self.current_tip_hash
        );
        Ok(true)
    }

    pub(super) fn forget_declared(&mut self) {
        self.declared = None;
        self.catchup_locator = None;
    }

    /// Try to match incoming headers to this segment.
    /// Returns true if the headers belong to this segment.
    pub(super) fn matches(&self, prev_blockhash: &BlockHash) -> bool {
        // Match if prev_blockhash equals our current tip hash
        &self.current_tip_hash == prev_blockhash
    }

    /// Process received headers for this segment.
    /// Returns the number of headers processed, or an error if checkpoint validation fails.
    pub(super) fn receive_headers(&mut self, headers: &[Header]) -> SyncResult<usize> {
        // Any reply answers the declared request. An empty one leaves the locator
        // unchanged, so the next request from it is new.
        self.declared = None;
        if headers.is_empty() {
            self.catchup_locator = None;
            // Empty response means we've reached the peer's tip for this segment
            self.complete = true;
            tracing::info!(
                "Segment {}: complete (empty response at height {})",
                self.segment_id,
                self.current_height
            );
            return Ok(0);
        }

        // Reject headers on a segment that already reached its checkpoint
        if self.complete {
            return Err(SyncError::InvalidState(format!(
                "Segment {}: received {} headers on completed segment (height {})",
                self.segment_id,
                headers.len(),
                self.current_height
            )));
        }

        // Buffer nothing until the whole reply passes its checkpoint
        let mut accepted = Vec::new();
        let mut processed = 0;
        for header in headers {
            let hash = block_hash_from_base(&header.hash());
            let height = self.current_height + processed as u32 + 1;

            // Check if we've reached the target (next checkpoint)
            if let (Some(target_height), Some(target_hash)) = (self.target_height, self.target_hash)
            {
                if height == target_height {
                    if hash == target_hash {
                        tracing::info!(
                            "Segment {}: reached target checkpoint at height {}",
                            self.segment_id,
                            target_height
                        );
                        accepted.push(*header);
                        processed += 1;
                        self.complete = true;
                        break;
                    } else {
                        tracing::error!(
                            "Segment {}: checkpoint mismatch at height {}! expected {}, got {}",
                            self.segment_id,
                            target_height,
                            target_hash,
                            hash
                        );
                        return Err(SyncError::Network(format!(
                            "Block at height {} does not match checkpoint: expected {}, got {}",
                            target_height, target_hash, hash
                        )));
                    }
                }
            }

            accepted.push(*header);
            processed += 1;
        }
        self.buffered_headers.extend(accepted);

        // Update current tip for next request
        if processed > 0 {
            self.current_tip_hash = block_hash_from_base(&headers[processed - 1].hash());
            self.current_height += processed as u32;
        }

        tracing::debug!(
            "Segment {}: received {} headers, now at height {}, buffered {}",
            self.segment_id,
            processed,
            self.current_height,
            self.buffered_headers.len()
        );

        Ok(processed)
    }

    /// Take buffered headers from this segment.
    pub(super) fn take_buffered(&mut self) -> Vec<Header> {
        std::mem::take(&mut self.buffered_headers)
    }
}

#[cfg(test)]
mod tests {
    use crate::bridge::headers::{header_to_consensus, headers_to_consensus};
    use crate::error::SyncError;
    use crate::sync::block_headers::segment_state::SegmentState;
    use dashcore::{BlockHash, Header};

    #[test]
    fn test_segment_state_new() {
        let hash = BlockHash::dummy(0);
        let segment = SegmentState::new(0, 0, hash, Some(500_000), None);

        assert_eq!(segment.segment_id, 0);
        assert_eq!(segment.current_height, 0);
        assert!(!segment.complete);
        assert!(segment.buffered_headers.is_empty());
    }

    #[test]
    fn test_segment_can_send() {
        let hash = BlockHash::dummy(0);
        let segment = SegmentState::new(0, 0, hash, Some(1000), None);

        assert!(segment.can_send());
    }

    #[test]
    fn test_segment_matches() {
        let hash = BlockHash::dummy(0);
        let segment = SegmentState::new(0, 0, hash, Some(1000), None);

        assert!(segment.matches(&hash));
        assert!(!segment.matches(&BlockHash::dummy(1)));
    }

    #[test]
    fn test_segment_receive_empty() {
        let hash = BlockHash::dummy(1);
        let mut segment = SegmentState::new(0, 0, hash, Some(1000), None);

        let processed = segment.receive_headers(&[]).unwrap();

        assert_eq!(processed, 0);
        assert!(segment.complete);
        assert!(!segment.can_send());
    }

    /// A reply that fails its checkpoint leaves none of its headers buffered, not even those
    /// below the checkpoint.
    #[test]
    fn a_reply_failing_a_checkpoint_buffers_none_of_its_headers() {
        let start = BlockHash::dummy(1);
        let headers = headers_to_consensus(&Header::dummy_chain(5, start));
        let mut segment = SegmentState::new(0, 0, start, Some(3), Some(BlockHash::dummy(9)));

        assert!(matches!(segment.receive_headers(&headers), Err(SyncError::Network(_))));

        assert!(segment.buffered_headers.is_empty());
        assert_eq!(segment.current_tip_hash, start);
    }

    #[test]
    fn test_segment_receive_headers() {
        let hash = BlockHash::dummy(1);
        let mut segment = SegmentState::new(0, 0, hash, None, None);

        // Create dummy headers that chain from all-zeros
        let headers: Vec<Header> = (1..=10).map(Header::dummy).collect();

        // Manually fix the prev_blockhash of first header
        let mut first = headers[0];
        first.prev_blockhash = hash;

        let processed = segment.receive_headers(&[header_to_consensus(&first)]).unwrap();

        assert_eq!(processed, 1);
        assert_eq!(segment.buffered_headers.len(), 1);
        assert_eq!(segment.current_height, 1);
        assert!(!segment.complete);
        assert_eq!(segment.current_tip_hash, first.block_hash());
    }

    #[test]
    fn test_segment_checkpoint_mismatch_returns_error() {
        let start_hash = BlockHash::dummy(0);
        // Segment with checkpoint at height 1 expecting a specific hash
        let expected_checkpoint_hash = BlockHash::dummy(99);
        let mut segment =
            SegmentState::new(0, 0, start_hash, Some(1), Some(expected_checkpoint_hash));

        // Create a header that will be at height 1 but with a different hash
        let mut header = Header::dummy(1);
        header.prev_blockhash = start_hash;

        // The header's hash won't match the expected checkpoint hash
        assert_ne!(header.block_hash(), expected_checkpoint_hash);

        // Receiving this header should fail with a validation error
        let result = segment.receive_headers(&[header_to_consensus(&header)]);
        assert!(result.is_err());

        let err = result.unwrap_err();
        match err {
            SyncError::Network(msg) => {
                assert!(msg.contains("does not match checkpoint"));
                assert!(msg.contains("height 1"));
            }
            _ => panic!("Expected SyncError::Network, got {:?}", err),
        }

        // Segment should not be complete and no headers should be buffered
        assert!(!segment.complete);
        assert!(segment.buffered_headers.is_empty());
    }

    #[test]
    fn test_segment_checkpoint_match_completes_segment() {
        let start_hash = BlockHash::dummy(0);
        // Create a header first to get its hash for the checkpoint
        let mut header = Header::dummy(1);
        header.prev_blockhash = start_hash;
        let header_hash = header.block_hash();

        // Create segment with checkpoint matching the header's hash
        let mut segment = SegmentState::new(0, 0, start_hash, Some(1), Some(header_hash));

        // Receiving this header should succeed and complete the segment
        let result = segment.receive_headers(&[header_to_consensus(&header)]);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 1);

        // Segment should be complete with the header buffered
        assert!(segment.complete);
        assert_eq!(segment.buffered_headers.len(), 1);
    }

    #[test]
    fn test_completed_segment_rejects_new_headers() {
        let start_hash = BlockHash::dummy(0);
        let mut segment = SegmentState::new(0, 0, start_hash, Some(100), None);

        // Mark segment as complete (simulating checkpoint reached)
        segment.complete = true;
        segment.current_height = 100;

        // Create a header that would match
        let mut header = Header::dummy(1);
        header.prev_blockhash = start_hash;

        // Completed segment should return an invalid state error
        let result = segment.receive_headers(&[header_to_consensus(&header)]);
        assert!(result.is_err());
        match result.unwrap_err() {
            SyncError::InvalidState(msg) => {
                assert!(msg.contains("completed segment"));
            }
            other => panic!("Expected SyncError::InvalidState, got {:?}", other),
        }
        assert!(segment.buffered_headers.is_empty());
    }
}
