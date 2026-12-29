//! `rest.cpp`'s block and transaction endpoints: `/rest/tx`, `/rest/block`,
//! `/rest/block/notxdetails`, `/rest/headers` and `/rest/blockhashbyheight`.
//!
//! Each `.bin` body is Core's serialization from the node's Core-serialization path: the stored
//! bytes a block decoded from, otherwise the object's `core_serialize`. Each `.hex` body
//! is that body's hex, except `/rest/blockhashbyheight`'s, which is `GetHex()` as Core's.

use dash_consensus::{CoreSerialize as _, Tx};
use dash_primitives::{BlockHash, TxHash};

use super::{
    MAX_REST_HEADERS_RESULTS, RestContext, RestError, RestReply, RestRequest, RestResult,
    RetFormat, available_data_formats_string, parse_data_format,
};
use crate::UniValue;
use crate::blockchain::{
    BlockReadError, HeaderFacts, block_to_json, blockheader_to_json, process_bls,
};
use crate::core_write::{TxVerbosity, tx_to_univ};
use crate::protocol::{HTTP_BAD_REQUEST, HTTP_INTERNAL_SERVER_ERROR, HTTP_NOT_FOUND, RpcError};
use crate::request::sanitize_string;

/// `ParseHashStr`: 64 hex digits, read as `SetHex` reads them.
// Core: v24.0.3 src/core_read.cpp:161-168
pub(super) fn parse_hash_str<H: std::str::FromStr>(s: &str) -> Option<H> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    s.parse().ok()
}

pub(super) fn invalid_hash(s: &str) -> RestError {
    RestError::new(HTTP_BAD_REQUEST, format!("Invalid hash: {s}"))
}

fn not_found(s: &str) -> RestError {
    RestError::new(HTTP_NOT_FOUND, format!("{s} not found"))
}

pub(super) fn format_not_found() -> RestError {
    RestError::format_not_found(&available_data_formats_string())
}

/// `GetChainman`'s reply for a node with no chainstate manager.
// Core: v24.0.3 src/rest.cpp:127-138
pub(super) fn no_chainman() -> RestError {
    RestError::new(
        HTTP_INTERNAL_SERVER_ERROR,
        format!(
            "{}:{} (GetChainman)\nInternal bug detected: Chainman disabled or instance not found!\n\
             You may report this issue here: {}\n",
            file!(),
            line!(),
            crate::BUG_REPORT_URL
        ),
    )
}

/// An error a producer throws. Core's handlers do not catch it, so the exception ends Core's
/// process; here it is a `500` with the error's message.
pub(super) fn thrown(e: RpcError) -> RestError {
    let (RpcError::Json {
        message,
        ..
    }
    | RpcError::Type(message)
    | RpcError::Runtime(message)) = e;
    RestError::new(HTTP_INTERNAL_SERVER_ERROR, message)
}

/// `rest_tx`: `GetTransaction` without a block (the mempool, then the txindex, once the txindex
/// has caught up), then `ssTx << tx` or `TxToUniv(*tx, hashBlock, objTx)`.
// Core: v24.0.3 src/rest.cpp:745-802
pub(super) fn rest_tx(ctx: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, hash_str) = parse_data_format(&req.part);
    let txid: TxHash = parse_hash_str(hash_str).ok_or_else(|| invalid_hash(hash_str))?;
    let _ = ctx.lookup.txindex_ready();
    let (tx, block) = ctx.lookup.get_transaction(None, &txid).ok_or_else(|| not_found(hash_str))?;
    match rf {
        RetFormat::Binary => Ok(RestReply::binary(tx.core_serialize())),
        RetFormat::Hex => Ok(RestReply::hex(&tx.core_serialize())),
        RetFormat::Json => {
            let bls = process_bls(&*ctx.chain);
            let tx = Tx::new((*tx).clone());
            let json = tx_to_univ(
                &tx,
                block.as_ref(),
                true,
                None,
                TxVerbosity::Details,
                None,
                &ctx.tx_json,
                bls,
            )
            .map_err(|e| thrown(e.into_rpc_error(&**ctx.server.control())))?;
            Ok(RestReply::json(&json))
        }
        RetFormat::Undef => Err(format_not_found()),
    }
}

/// `rest_block_extended`: `blockToJSON` at `SHOW_DETAILS_AND_PREVOUT`.
// Core: v24.0.3 src/rest.cpp:386-389
pub(super) fn rest_block_extended(ctx: &RestContext, req: &RestRequest) -> RestResult {
    rest_block(ctx, req, Some(TxVerbosity::DetailsAndPrevout))
}

/// `rest_block_notxdetails`: `blockToJSON` with txids.
// Core: v24.0.3 src/rest.cpp:391-394
pub(super) fn rest_block_notxdetails(ctx: &RestContext, req: &RestRequest) -> RestResult {
    rest_block(ctx, req, None)
}

/// `rest_block`: any block the index has, active or not. `.bin` and `.hex` are the stored bytes
/// it decoded from; the JSON and a format Core does not serve read the decoded block, as Core's
/// `ReadBlockFromDisk` precedes its format switch.
// Core: v24.0.3 src/rest.cpp:311-384
fn rest_block(ctx: &RestContext, req: &RestRequest, verbosity: Option<TxVerbosity>) -> RestResult {
    let (rf, hash_str) = parse_data_format(&req.part);
    let hash: BlockHash = parse_hash_str(hash_str).ok_or_else(|| invalid_hash(hash_str))?;
    let chainman = ctx.chain.chainman().ok_or_else(no_chainman)?;
    let read_error = |e| match e {
        BlockReadError::Pruned => {
            RestError::new(HTTP_NOT_FOUND, format!("{hash_str} not available (pruned data)"))
        }
        BlockReadError::NotFound | BlockReadError::NotOnDisk => not_found(hash_str),
    };
    if matches!(rf, RetFormat::Binary | RetFormat::Hex) {
        let bytes = chainman.read_block_bytes(&hash).map_err(read_error)?;
        return Ok(match rf {
            RetFormat::Binary => RestReply::binary(bytes),
            _ => RestReply::hex(&bytes),
        });
    }
    let (facts, block) = chainman.read_block(&hash).map_err(read_error)?;
    if rf != RetFormat::Json {
        return Err(format_not_found());
    }
    let control = &**ctx.server.control();
    let bls = process_bls(&*ctx.chain);
    let json = block_to_json(
        &*chainman,
        control,
        &*ctx.islocks,
        &facts,
        &block,
        verbosity,
        &ctx.tx_json,
        bls,
    )
    .map_err(thrown)?;
    Ok(RestReply::json(&json))
}

/// `ToIntegral<size_t>`: the whole text in decimal digits, no sign, in range.
// Core: v24.0.3 src/util/strencodings.h:180-191
fn to_integral_size(s: &[u8]) -> Option<usize> {
    if s.first() == Some(&b'+') {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

/// A header or filter header count: `ToIntegral<size_t>` in `1..=2000`, else Core's `400`.
// Core: v24.0.3 src/rest.cpp:239-242, 422-425
pub(super) fn header_count(raw: &[u8]) -> Result<u32, RestError> {
    to_integral_size(raw)
        .filter(|c| (1..=MAX_REST_HEADERS_RESULTS).contains(c))
        .and_then(|c| u32::try_from(c).ok())
        .ok_or_else(|| {
            let text = format!(
                "Header count is invalid or out of acceptable range (1-{MAX_REST_HEADERS_RESULTS}): "
            );
            RestError::new(HTTP_BAD_REQUEST, [text.as_bytes(), raw].concat())
        })
}

/// `rest_headers`: `/<hash>?count=<count>` (default 5) or the deprecated `/<count>/<hash>`, the
/// count in `1..=2000`, then the active chain from `hash` forward. Each header is
/// `ssHeader << pindex->GetBlockHeader()`, or `blockheaderToJSON` in a JSON array.
// Core: v24.0.3 src/rest.cpp:211-309
pub(super) fn rest_headers(ctx: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, param) = parse_data_format(&req.part);
    let path: Vec<&str> = param.split('/').collect();
    let (raw_count, hash_str) = match path[..] {
        [count, hash] => (count.as_bytes().to_vec(), hash),
        [hash] => (req.query_parameter("count")?.unwrap_or_else(|| b"5".to_vec()), hash),
        _ => {
            return Err(RestError::new(
                HTTP_BAD_REQUEST,
                "Invalid URI format. Expected /rest/headers/<hash>.<ext>?count=<count>",
            ));
        }
    };
    let count = header_count(&raw_count)?;
    let hash: BlockHash = parse_hash_str(hash_str).ok_or_else(|| invalid_hash(hash_str))?;
    let chainman = ctx.chain.chainman().ok_or_else(no_chainman)?;
    let headers = chainman.active_headers(&hash, count);
    let bytes = |headers: &[HeaderFacts]| -> Vec<u8> {
        headers.iter().flat_map(|f| f.header.core_serialize()).collect()
    };
    match rf {
        RetFormat::Binary => Ok(RestReply::binary(bytes(&headers))),
        RetFormat::Hex => Ok(RestReply::hex(&bytes(&headers))),
        RetFormat::Json => {
            let mut json = UniValue::new_array();
            for facts in &headers {
                json.push_back(blockheader_to_json(facts));
            }
            Ok(RestReply::json(&json))
        }
        RetFormat::Undef => Err(format_not_found()),
    }
}

/// `rest_blockhash_by_height`: `ParseInt32` of a height at least 0, then the active chain's
/// block there, as `getblockhash` reads it. `.bin` is the hash in its internal order, `.hex` and
/// the JSON `GetHex()`.
// Core: v24.0.3 src/rest.cpp:998-1046
pub(super) fn rest_blockhash_by_height(ctx: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, height_str) = parse_data_format(&req.part);
    let height = height_str.parse::<i32>().ok().filter(|h| *h >= 0).ok_or_else(|| {
        RestError::new(HTTP_BAD_REQUEST, format!("Invalid height: {}", sanitize_string(height_str)))
    })?;
    let active = ctx.chain.published().ok_or_else(no_chainman)?;
    if height > active.height() {
        return Err(RestError::new(HTTP_NOT_FOUND, "Block height out of range"));
    }
    let hash = active.block_hash(height);
    match rf {
        RetFormat::Binary => Ok(RestReply::binary(hash.as_bytes().to_vec())),
        RetFormat::Hex => Ok(RestReply::new("text/plain", format!("{hash}\n"))),
        RetFormat::Json => {
            let mut json = UniValue::new_object();
            json.push_kv_end("blockhash", hash.to_string().into());
            Ok(RestReply::json(&json))
        }
        RetFormat::Undef => Err(format_not_found()),
    }
}

#[cfg(test)]
pub(super) mod tests;
