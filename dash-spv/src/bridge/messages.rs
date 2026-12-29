//! The P2P messages dash-spv hands to the shared crates, between dashcore's types and base-sdk's.
//!
//! `headers` maps field by field ([`super::headers`]). `headers2` crosses to base-sdk by
//! base-sdk's decoder, checked against what dash-spv's decompressor computed, and into
//! `dash-consensus` by a decompression that hashes each header there once. The rest cross as
//! Core's serialization, decoded whole by the other side; a `mnlistdiff` and the diffs inside a
//! `qrinfo` take the current layout (protocol 70230 and later, `MnListFormat::CURRENT`), the one
//! dashcore reads and writes.

use dash_consensus::Header;
use dash_p2p_core::{CFHeaders, CFilter, Headers, Headers2, ProtocolVersion};
use dash_primitives::{BlockHash, BlockHeader};
use dash_types::codec::BaseCodec as _;
use dash_types::Numeric as _;
use dashcore::block::Header as CoreHeader;
/// The messages `dashcore::bridge` converts, under their P2P names.
pub use dashcore::bridge::{
    chain_lock_from_base as clsig_from_base, chain_lock_to_base as clsig_to_base,
    instant_lock_from_base as isdlock_from_base, instant_lock_to_base as isdlock_to_base,
    mn_list_diff_from_base as mnlistdiff_from_base, mn_list_diff_to_base as mnlistdiff_to_base,
    qr_info_from_base as qrinfo_from_base, qr_info_to_base as qrinfo_to_base,
};
use dashcore::consensus::serialize;
use dashcore::network::message_filter;
use dashcore::network::message_headers2::Headers2Message;

use super::headers::{block_hash_to_base, header_from_base, header_to_base};
use super::uncompress::{read_headers2, PREV_HASH};
use super::{decode_all, from_base, to_base, BridgeError};

/// A `headers` message as base-sdk's [`Headers`], field for field.
pub fn headers_to_base(headers: &[CoreHeader]) -> Headers {
    Headers::new(headers.iter().map(header_to_base).collect())
}

/// A `headers` message as dashcore's header list, field for field.
pub fn headers_from_base(headers: &Headers) -> Vec<CoreHeader> {
    headers.headers().iter().map(header_from_base).collect()
}

/// A `headers2` message as base-sdk's [`Headers2`], given the headers dash-spv decompressed from
/// it with their hashes, in order (`CompressionState::process_headers_with_hashes`). base-sdk's
/// decoder restores each previous hash the message leaves off by hashing the header before, so
/// the headers it restores must equal `decompressed`'s, and the hash given for each header so
/// hashed must equal the one it restored.
///
/// # Errors
///
/// [`BridgeError::HashCount`] if `decompressed` does not hold one entry per header,
/// [`BridgeError::ToBase`] if base-sdk refuses the message, and
/// [`BridgeError::Headers2Mismatch`] if the headers it restores are not `decompressed`'s, or if
/// the hash given for a header whose successor leaves its previous hash off is not the one
/// restored. No other given hash is checked.
pub fn headers2_to_base(
    message: &Headers2Message,
    decompressed: &[(CoreHeader, dashcore::BlockHash)],
) -> Result<Headers2, BridgeError> {
    if message.headers.len() != decompressed.len() {
        return Err(BridgeError::HashCount {
            headers: message.headers.len(),
            hashes: decompressed.len(),
        });
    }
    let base: Vec<(BlockHeader, BlockHash)> = decompressed
        .iter()
        .map(|(header, hash)| (header_to_base(header), block_hash_to_base(hash)))
        .collect();
    headers2_bytes_to_base(&serialize(message), &base)
}

/// [`headers2_to_base`] of a serialized message.
pub(super) fn headers2_bytes_to_base(
    bytes: &[u8],
    base: &[(BlockHeader, BlockHash)],
) -> Result<Headers2, BridgeError> {
    // When base-sdk's decoder refuses the bytes, report the error `read_headers2` gives for them
    // (it hashes nothing), which is the text the bridge gave before.
    let headers2 = decode_all("headers2", bytes, Headers2::decode).map_err(|err| {
        decode_all("headers2", bytes, |cursor| {
            read_headers2(cursor, headers2_max(), |_| BlockHash::from_lendian([0; 32]))
        })
        .err()
        .unwrap_or(err)
    })?;
    let entries = headers2.headers();
    let differs = |index: usize| {
        let restored = entries[index].header();
        let derived = index > 0 && entries[index].flags() & PREV_HASH == 0;
        *restored != base[index].0 || (derived && restored.prev_hash() != base[index - 1].1)
    };
    if let Some(index) = (0..entries.len().min(base.len())).find(|&index| differs(index)) {
        return Err(BridgeError::Headers2Mismatch {
            index,
        });
    }
    Ok(headers2)
}

/// A `headers2` message's headers in `dash-consensus`, each hashed there once (DEC-224).
/// `read_headers2` decompresses the message; where it needs a header's hash to restore the next
/// header's previous hash, the header is hashed by `dash-consensus` and that header kept, and
/// every other header is hashed after. dash-spv's headers and hashes are
/// [`super::headers::header_from_consensus`] of the result.
///
/// # Errors
///
/// [`BridgeError::ToBase`] if the message does not read.
pub fn headers2_to_consensus(message: &Headers2Message) -> Result<Vec<Header>, BridgeError> {
    headers2_bytes_to_consensus(&serialize(message))
}

/// [`headers2_to_consensus`] of a serialized message.
pub(super) fn headers2_bytes_to_consensus(bytes: &[u8]) -> Result<Vec<Header>, BridgeError> {
    let mut hashed = Vec::new();
    let headers = decode_all("headers2", bytes, |cursor| {
        read_headers2(cursor, headers2_max(), |header: &BlockHeader| {
            let header = Header::new(*header);
            hashed.push(header);
            header.hash()
        })
    })?;
    // `read_headers2` asks for hashes in order, each header's at most once.
    let mut hashed = hashed.into_iter().peekable();
    Ok(headers
        .into_iter()
        .map(|raw| {
            hashed.next_if(|header| *header.raw() == raw).unwrap_or_else(|| Header::new(raw))
        })
        .collect())
}

/// Whether every field an entry leaves off is one an earlier entry gives: dashcore's
/// decompressor refuses any other message.
pub(super) fn is_self_contained(message: &Headers2Message) -> bool {
    let Some(first) = message.headers.first() else {
        return true;
    };
    let mut versions = 0;
    first.prev_blockhash.is_some()
        && first.time_full.is_some()
        && first.bits.is_some()
        && message.headers.iter().all(|h| match usize::from(h.flags.version_offset()) {
            0 => {
                versions += 1;
                true
            }
            offset => offset <= versions,
        })
}

/// The largest `headers2` batch the bridge accepts: the newest protocol's (8,000, as dashcore's
/// decoder takes), since a peer's reply is never larger than what it negotiated.
pub(super) fn headers2_max() -> usize {
    Headers2::max_count(ProtocolVersion::CURRENT)
}

/// A `headers2` message as dashcore's [`Headers2Message`].
///
/// # Errors
///
/// [`BridgeError::FromBase`] if dashcore refuses the message base-sdk wrote.
pub fn headers2_from_base(headers2: &Headers2) -> Result<Headers2Message, BridgeError> {
    from_base("headers2", headers2)
}

/// A `cfilter` message as base-sdk's [`CFilter`].
///
/// # Errors
///
/// [`BridgeError::ToBase`] if base-sdk refuses it.
pub fn cfilter_to_base(cfilter: &message_filter::CFilter) -> Result<CFilter, BridgeError> {
    to_base("cfilter", cfilter)
}

/// A `cfilter` message as dashcore's [`message_filter::CFilter`].
///
/// # Errors
///
/// [`BridgeError::FromBase`] if dashcore refuses it.
pub fn cfilter_from_base(cfilter: &CFilter) -> Result<message_filter::CFilter, BridgeError> {
    from_base("cfilter", cfilter)
}

/// A `cfheaders` message as base-sdk's [`CFHeaders`].
///
/// # Errors
///
/// [`BridgeError::ToBase`] if base-sdk refuses it.
pub fn cfheaders_to_base(cfheaders: &message_filter::CFHeaders) -> Result<CFHeaders, BridgeError> {
    to_base("cfheaders", cfheaders)
}

/// A `cfheaders` message as dashcore's [`message_filter::CFHeaders`].
///
/// # Errors
///
/// [`BridgeError::FromBase`] if dashcore refuses it.
pub fn cfheaders_from_base(
    cfheaders: &CFHeaders,
) -> Result<message_filter::CFHeaders, BridgeError> {
    from_base("cfheaders", cfheaders)
}

#[cfg(test)]
pub(super) mod tests {
    use dashcore::block::Version;
    use dashcore::consensus::deserialize;
    use dashcore::network::message_headers2::{
        CompressedHeader, CompressionFlags, CompressionState,
    };
    use dashcore::{CompactTarget, TxMerkleNode};

    use super::*;
    use crate::bridge::headers::{block_hash_from_base, BridgedHeaders};

    /// Core's mainnet `headers2` reply and dash-spv's decompression of it, with its hashes.
    fn mainnet_headers2() -> (Headers2Message, Vec<(CoreHeader, dashcore::BlockHash)>) {
        let message: Headers2Message =
            deserialize(include_bytes!("../../tests/data/bridge/mainnet/headers2-2080001.bin"))
                .expect("dashcore decodes the capture");
        let decompressed = CompressionState::new()
            .process_headers_with_hashes(&message.headers)
            .expect("dashcore decompresses Core's headers2");
        assert!(message.headers[1].prev_blockhash.is_none(), "header 1 leaves its prev hash off");
        (message, decompressed)
    }

    /// base-sdk's decoder hashes header 0 itself: a stand-in hash, with header 1 naming it, is
    /// told apart from the real one and fails.
    #[test]
    fn headers2_checks_the_given_hashes() {
        let (message, mut decompressed) = mainnet_headers2();
        let stand_in = dashcore::BlockHash::from_byte_array([7; 32]);
        decompressed[0].1 = stand_in;
        decompressed[1].0.prev_blockhash = stand_in;
        assert_eq!(
            headers2_to_base(&message, &decompressed),
            Err(BridgeError::Headers2Mismatch {
                index: 1
            })
        );
    }

    /// A restored header that differs from dash-spv's fails at its index, even where no hash is
    /// checked: the last header's nonce changed.
    #[test]
    fn headers2_refuses_a_header_that_differs() {
        let (message, mut decompressed) = mainnet_headers2();
        let last = decompressed.len() - 1;
        decompressed[last].0.nonce ^= 1;
        assert_eq!(
            headers2_to_base(&message, &decompressed),
            Err(BridgeError::Headers2Mismatch {
                index: last
            })
        );
    }

    /// A hash list that disagrees with the message fails instead of crossing.
    #[test]
    fn headers2_refuses_hashes_that_disagree() {
        let (message, mut decompressed) = mainnet_headers2();
        decompressed[0].1 = dashcore::BlockHash::from_byte_array([7; 32]);
        assert_eq!(
            headers2_to_base(&message, &decompressed),
            Err(BridgeError::Headers2Mismatch {
                index: 1
            })
        );
        decompressed.pop();
        assert_eq!(
            headers2_to_base(&message, &decompressed),
            Err(BridgeError::HashCount {
                headers: 8000,
                hashes: 7999
            })
        );
    }

    /// Every header a `headers2` crossing into `dash-consensus` returns is the decompressed one,
    /// with its X11.
    #[test]
    fn headers2_into_consensus_restores_each_header_with_its_hash() {
        let (message, decompressed) = mainnet_headers2();
        let consensus = headers2_to_consensus(&message).expect("crosses");
        assert_eq!(consensus.len(), decompressed.len());
        for (header, (core, hash)) in consensus.iter().zip(&decompressed) {
            assert_eq!(*header.raw(), header_to_base(core));
            assert_eq!(header.hash(), block_hash_to_base(hash));
        }
    }

    /// A chain of synthetic headers, linked by their real X11 hashes, whose `headers2` encoding
    /// holds what the captured replies do not: the cached versions at offsets 6 and 7 (the
    /// version list's last two positions) and a negative time offset, with a full timestamp and a
    /// changed `nBits` after them, and a header in the middle that carries its previous hash
    /// although it follows its parent. dashcore's encoder writes it: Core's never writes a
    /// negative offset (it subtracts in `uint32_t`, so a step back takes a full timestamp), but
    /// Core's decoder reads one (`int16_t`), as it reads a prev hash it could have restored, so a
    /// peer may send either.
    fn synthetic_headers2() -> (Vec<CoreHeader>, Vec<u8>) {
        let version = |n: i32| Version::from_consensus(0x2000_0000 | n);
        let mut header = CoreHeader {
            version: version(0),
            prev_blockhash: dashcore::BlockHash::from_byte_array([1; 32]),
            merkle_root: TxMerkleNode::from_byte_array([2; 32]),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1b04_864c),
            nonce: 0,
        };
        let mut headers = vec![header];
        // Seven new versions fill the list (newest first: 7..1); 2 is then at position 5
        // (offset 6), and after it 1 is at position 6 (offset 7), its last.
        let steps: [(i32, i64, Option<u32>); 11] = [
            (1, 150, None),
            (2, 150, None),
            (3, 150, None),
            (4, 150, None),
            (5, 150, None),
            (6, 150, None),
            (7, 150, None),
            (2, 150, None),
            (1, -600, None),
            (1, 40_000, None),
            (1, 150, Some(0x1b04_8000)),
        ];
        for (n, (v, dt, bits)) in steps.into_iter().enumerate() {
            header = CoreHeader {
                version: version(v),
                prev_blockhash: header.block_hash(),
                merkle_root: TxMerkleNode::from_byte_array([n as u8 + 3; 32]),
                time: u32::try_from(i64::from(header.time) + dt).expect("in range"),
                bits: bits.map_or(header.bits, CompactTarget::from_consensus),
                nonce: n as u32 + 1,
            };
            headers.push(header);
        }
        let mut state = CompressionState::new();
        let mut message = Headers2Message {
            headers: headers.iter().map(|header| state.compress(header)).collect(),
        };
        with_prev_hash(&mut message, &headers, 5);
        (headers, serialize(&message))
    }

    /// Header `index` of `message` carries its previous hash, which the decoder could restore.
    pub(in crate::bridge) fn with_prev_hash(
        message: &mut Headers2Message,
        headers: &[CoreHeader],
        index: usize,
    ) {
        let compressed = &mut message.headers[index];
        assert!(compressed.prev_blockhash.is_none());
        compressed.prev_blockhash = Some(headers[index].prev_blockhash);
        compressed.flags.0 |= CompressionFlags::PREV_BLOCK_HASH;
    }

    /// The live path's reader accepts the messages dashcore's decompressor accepts, no other, with
    /// the same headers and hashes.
    #[test]
    fn the_live_reader_refuses_what_dashcores_decompressor_refuses() {
        let (mut accepted, mut only_core) = (0, 0);
        let mut check = |message: &Headers2Message| {
            let theirs = CompressionState::new().process_headers_with_hashes(&message.headers).ok();
            let ours = BridgedHeaders::from_headers2(message).ok().map(|headers| {
                let hashes = headers.as_slice().iter().map(|h| block_hash_from_base(&h.hash()));
                headers.to_core().into_iter().zip(hashes).collect::<Vec<_>>()
            });
            assert_eq!(ours, theirs, "{message:?}");
            accepted += usize::from(theirs.is_some());
            only_core += usize::from(theirs.is_none() && headers2_to_consensus(message).is_ok());
        };
        for bytes in crate::bridge::uncompress::tests::cases() {
            if let Ok(message) = deserialize::<Headers2Message>(&bytes) {
                check(&message);
            }
        }
        let message: Headers2Message = deserialize(&synthetic_headers2().1).expect("it decodes");
        for start in 0..message.headers.len() {
            check(&Headers2Message::new(message.headers[start..].to_vec()));
        }
        let whole = &message.headers[..1];
        let without: [fn(&mut CompressedHeader); 4] = [
            |h| {
                h.prev_blockhash = None;
                h.flags.0 &= !CompressionFlags::PREV_BLOCK_HASH;
            },
            |h| {
                (h.time_full, h.time_offset) = (None, Some(1));
                h.flags.0 &= !CompressionFlags::TIMESTAMP;
            },
            |h| {
                h.bits = None;
                h.flags.0 &= !CompressionFlags::NBITS;
            },
            |h| {
                h.version = None;
                h.flags.0 |= 1;
            },
        ];
        for take_away in without {
            let mut headers = whole.to_vec();
            take_away(&mut headers[0]);
            let message = Headers2Message::new(headers);
            assert_eq!(deserialize::<Headers2Message>(&serialize(&message)).unwrap(), message);
            assert!(BridgedHeaders::from_headers2(&message).is_err(), "{message:?}");
            assert!(headers2_to_consensus(&message).is_ok(), "Core reads {message:?}");
            check(&message);
        }
        assert!(accepted > 0 && only_core > 0, "{accepted} accepted, {only_core} only by Core");
    }

    /// The synthetic vector, byte-exact through dashcore and base-sdk, and into `dash-consensus`
    /// with every header's real X11.
    #[test]
    fn a_synthetic_headers2_vector_crosses_byte_exact() {
        let (headers, bytes) = synthetic_headers2();
        let message: Headers2Message = deserialize(&bytes).expect("dashcore decodes it");
        assert_eq!(serialize(&message), bytes, "dashcore writes other bytes");
        let offsets: Vec<u8> = message.headers.iter().map(|h| h.flags.version_offset()).collect();
        assert_eq!(offsets[8..10], [6, 7], "cached versions at the list's last two positions");
        assert_eq!(message.headers[9].time_offset, Some(-600), "a negative time offset");
        assert!(message.headers[10].time_full.is_some() && message.headers[11].bits.is_some());
        assert!(message.headers[5].prev_blockhash.is_some(), "a prev hash it could restore");

        let decompressed = CompressionState::new()
            .process_headers_with_hashes(&message.headers)
            .expect("dashcore decompresses it");
        let expected: Vec<_> = headers.iter().map(|h| (*h, h.block_hash())).collect();
        assert_eq!(decompressed, expected);

        let base = headers2_to_base(&message, &decompressed).expect("crosses to base-sdk");
        let mut written = Vec::new();
        base.encode(&mut written);
        assert_eq!(written, bytes, "base-sdk writes other bytes");
        let back = headers2_from_base(&base).expect("crosses back");
        assert_eq!(serialize(&back), bytes);

        let consensus = headers2_to_consensus(&message).expect("crosses to dash-consensus");
        assert_eq!(consensus.len(), headers.len());
        for (header, (core, hash)) in consensus.iter().zip(&expected) {
            assert_eq!(*header.raw(), header_to_base(core));
            assert_eq!(header.hash(), block_hash_to_base(hash));
        }
    }
}
