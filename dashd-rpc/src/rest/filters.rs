//! `rest.cpp`'s block filter endpoints: `/rest/blockfilter` and `/rest/blockfilterheaders`, read
//! from the filter index through [`TxLookup`](crate::indexes::TxLookup): the encoded filter and
//! the filter headers as stored.

use dash_consensus::primitives::write_compact_size;
use dash_primitives::BlockHash;

use super::blocks::{format_not_found, header_count, invalid_hash, no_chainman, parse_hash_str};
use super::{
    RestContext, RestError, RestReply, RestRequest, RestResult, RetFormat, parse_data_format,
};
use crate::UniValue;
use crate::blockchain::get_hex;
use crate::descriptor::hex;
use crate::indexes::BlockFilterRead;
use crate::protocol::{HTTP_BAD_REQUEST, HTTP_NOT_FOUND};

/// `BlockFilterType::BASIC_FILTER`, the one type `BlockFilterTypeByName` knows.
// Core: v24.0.3 src/blockfilter.h:89-93
const BASIC_FILTER: u8 = 0;

/// An index read: `BlockFilterTypeByName` and `GetBlockFilterIndex` refuse with Core's `400`s;
/// otherwise the readiness after the wait and the stored filter, if found.
// Core: v24.0.3 src/rest.cpp:537-545
fn filter_read(read: BlockFilterRead, name: &str) -> Result<(bool, Option<Vec<u8>>), RestError> {
    match read {
        BlockFilterRead::Enabled => Ok((true, None)),
        BlockFilterRead::Looked {
            ready,
            filter,
            ..
        } => Ok((ready, filter)),
        refused => Err(refusal(&refused, name)),
    }
}

/// The `400` for an unknown type, or for any other refusal, the index being off.
// Core: v24.0.3 src/rest.cpp:432-440, 537-545
fn refusal(read: &BlockFilterRead, name: &str) -> RestError {
    let text = match read {
        BlockFilterRead::Unknown => "Unknown filtertype",
        _ => "Index is not enabled for filtertype",
    };
    RestError::new(HTTP_BAD_REQUEST, format!("{text} {name}"))
}

/// A missed filter or header, with the suffix that says why.
// Core: v24.0.3 src/rest.cpp:463-477, 563-576
fn filter_not_found(connected: bool, ready: bool) -> RestError {
    let detail = if !connected {
        " Block was not connected to active chain."
    } else if !ready {
        " Block filters are still in the process of being indexed."
    } else {
        " This error is unexpected and indicates index corruption."
    };
    RestError::new(HTTP_NOT_FOUND, format!("Filter not found.{detail}"))
}

/// `ssResp << filter`: `BlockFilter`'s serialization, its type, block hash and encoded filter.
/// The hash is the requested one, where Core writes the one stored with the filter; they differ
/// only in a corrupt index.
// Core: v24.0.3 src/blockfilter.h:146-151
fn serialize_filter(hash: &BlockHash, encoded: &[u8]) -> Vec<u8> {
    let mut out = vec![BASIC_FILTER];
    out.extend_from_slice(hash.as_bytes());
    write_compact_size(encoded.len() as u64, &mut out);
    out.extend_from_slice(encoded);
    out
}

/// `rest_block_filter`: `/<filtertype>/<blockhash>`, any block the index has, then the index's
/// filter once it has caught up. The JSON is `{"filter": HexStr(GetEncodedFilter())}`.
// Core: v24.0.3 src/rest.cpp:519-609
pub(super) fn rest_block_filter(ctx: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, param) = parse_data_format(&req.part);
    let parts: Vec<&str> = param.split('/').collect();
    let [name, hash_str] = parts[..] else {
        return Err(RestError::new(
            HTTP_BAD_REQUEST,
            "Invalid URI format. Expected /rest/blockfilter/<filtertype>/<blockhash>",
        ));
    };
    let hash: BlockHash = parse_hash_str(hash_str).ok_or_else(|| invalid_hash(hash_str))?;
    filter_read(ctx.lookup.block_filter(Some(name), None), name)?;
    let status = ctx.chain.chainman().ok_or_else(no_chainman)?.lookup_block_index(&hash);
    let status =
        status.ok_or_else(|| RestError::new(HTTP_NOT_FOUND, format!("{hash_str} not found")))?;
    let (ready, filter) = filter_read(ctx.lookup.block_filter(Some(name), Some(&hash)), name)?;
    let filter = filter.ok_or_else(|| filter_not_found(status.valid_scripts, ready))?;
    match rf {
        RetFormat::Binary => Ok(RestReply::binary(serialize_filter(&hash, &filter))),
        RetFormat::Hex => Ok(RestReply::hex(&serialize_filter(&hash, &filter))),
        RetFormat::Json => {
            let mut json = UniValue::new_object();
            json.push_kv_end("filter", hex(&filter).into());
            Ok(RestReply::json(&json))
        }
        RetFormat::Undef => Err(format_not_found()),
    }
}

/// `rest_filter_header`: `/<filtertype>/<blockhash>?count=<count>` (default 5) or the deprecated
/// `/<filtertype>/<count>/<blockhash>`, then the active chain from `blockhash` forward and each
/// block's filter header as stored, after one wait on the index. `.bin` is the headers in their
/// internal order, the JSON an array of `GetHex()`.
// Core: v24.0.3 src/rest.cpp:396-517
pub(super) fn rest_filter_header(ctx: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, param) = parse_data_format(&req.part);
    let parts: Vec<&str> = param.split('/').collect();
    let (name, raw_count, hash_str) = match parts[..] {
        [name, count, hash] => (name, count.as_bytes().to_vec(), hash),
        [name, hash] => {
            (name, req.query_parameter("count")?.unwrap_or_else(|| b"5".to_vec()), hash)
        }
        _ => {
            return Err(RestError::new(
                HTTP_BAD_REQUEST,
                "Invalid URI format. Expected /rest/blockfilterheaders/<filtertype>/<blockhash>.<ext>?count=<count>",
            ));
        }
    };
    let count = header_count(&raw_count)?;
    let hash: BlockHash = parse_hash_str(hash_str).ok_or_else(|| invalid_hash(hash_str))?;
    filter_read(ctx.lookup.block_filter(Some(name), None), name)?;
    let blocks = ctx.chain.chainman().ok_or_else(no_chainman)?.active_headers(&hash, count);
    let hashes: Vec<BlockHash> = blocks.iter().map(|block| block.hash).collect();
    let (ready, stored) =
        ctx.lookup.filter_headers(name, &hashes).map_err(|read| refusal(&read, name))?;
    let headers = stored
        .into_iter()
        .map(|header| header.ok_or_else(|| filter_not_found(true, ready)))
        .collect::<Result<Vec<[u8; 32]>, _>>()?;
    match rf {
        RetFormat::Binary => Ok(RestReply::binary(headers.concat())),
        RetFormat::Hex => Ok(RestReply::hex(&headers.concat())),
        RetFormat::Json => {
            Ok(RestReply::json(&UniValue::Arr(headers.iter().map(|h| get_hex(h).into()).collect())))
        }
        RetFormat::Undef => Err(format_not_found()),
    }
}

#[cfg(test)]
mod tests;
