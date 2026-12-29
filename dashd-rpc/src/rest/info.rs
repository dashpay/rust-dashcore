//! `rest.cpp`'s JSON-only endpoints: `/rest/chaininfo`, `/rest/deploymentinfo` and
//! `/rest/mempool`. Each JSON is its RPC's: `getblockchaininfo` and `getdeploymentinfo` through
//! the command table, `MempoolInfoToJSON` and `MempoolToJSON` from the mempool commands'
//! producers.

use dash_primitives::BlockHash;

use super::blocks::{invalid_hash, no_chainman, parse_hash_str, thrown};
use super::{
    RestContext, RestError, RestReply, RestRequest, RestResult, RetFormat, parse_data_format,
};
use crate::UniValue;
use crate::mempool::{mempool_info_to_json, mempool_to_json};
use crate::protocol::{HTTP_BAD_REQUEST, HTTP_NOT_FOUND};

fn json_only() -> RestError {
    RestError::format_not_found("json")
}

/// `rest_chaininfo`: `getblockchaininfo`'s result.
// Core: v24.0.3 src/rest.cpp:614-636
pub(super) fn rest_chaininfo(ctx: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, _) = parse_data_format(&req.part);
    if rf != RetFormat::Json {
        return Err(json_only());
    }
    let json =
        ctx.server.handle_request("getblockchaininfo", UniValue::new_array()).map_err(thrown)?;
    Ok(RestReply::json(&json))
}

/// `rest_deploymentinfo`: `getdeploymentinfo`'s result, at the tip or at a block the index has.
/// The command's errors are `500`s with their message.
// Core: v24.0.3 src/rest.cpp:640-684
pub(super) fn rest_deploymentinfo(ctx: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, hash_str) = parse_data_format(&req.part);
    if rf != RetFormat::Json {
        return Err(json_only());
    }
    let mut params = UniValue::new_array();
    if !hash_str.is_empty() {
        let hash: BlockHash = parse_hash_str(hash_str).ok_or_else(|| invalid_hash(hash_str))?;
        let chainman = ctx.chain.chainman().ok_or_else(no_chainman)?;
        if chainman.lookup_block_index(&hash).is_none() {
            return Err(RestError::new(HTTP_BAD_REQUEST, "Block not found"));
        }
        params.push_back(hash_str.into());
    }
    let json = ctx.server.handle_request("getdeploymentinfo", params).map_err(thrown)?;
    Ok(RestReply::json(&json))
}

/// A `true` or `false` query parameter, `default` when absent.
fn bool_parameter(req: &RestRequest, key: &str, default: bool) -> Result<bool, RestError> {
    match req.query_parameter(key)?.as_deref() {
        None => Ok(default),
        Some(b"true") => Ok(true),
        Some(b"false") => Ok(false),
        Some(_) => Err(RestError::new(
            HTTP_BAD_REQUEST,
            format!("The \"{key}\" query parameter must be either \"true\" or \"false\"."),
        )),
    }
}

/// `rest_mempool`: `/info` is `MempoolInfoToJSON`, `/contents` `MempoolToJSON` with `verbose`
/// (default true) and `mempool_sequence` (default false).
// Core: v24.0.3 src/rest.cpp:686-743
pub(super) fn rest_mempool(ctx: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, param) = parse_data_format(&req.part);
    if param != "contents" && param != "info" {
        return Err(RestError::new(
            HTTP_BAD_REQUEST,
            "Invalid URI format. Expected /rest/mempool/<info|contents>.json",
        ));
    }
    // Core: v24.0.3 src/rest.cpp:109-117
    let pool = ctx
        .mempool
        .as_ref()
        .ok_or_else(|| RestError::new(HTTP_NOT_FOUND, "Mempool disabled or instance not found"))?;
    if rf != RetFormat::Json {
        return Err(json_only());
    }
    let json = if param == "contents" {
        let verbose = bool_parameter(req, "verbose", true)?;
        let mempool_sequence = bool_parameter(req, "mempool_sequence", false)?;
        if verbose && mempool_sequence {
            return Err(RestError::new(
                HTTP_BAD_REQUEST,
                "Verbose results cannot contain mempool sequence values. (hint: set \"verbose=false\")",
            ));
        }
        mempool_to_json(&**pool, &*ctx.islocks, verbose, mempool_sequence).map_err(thrown)?
    } else {
        mempool_info_to_json(pool.info(), &*ctx.islocks)
    };
    Ok(RestReply::json(&json))
}

#[cfg(test)]
mod tests;
