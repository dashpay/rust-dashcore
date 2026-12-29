//! `rest.cpp`'s `/rest/getutxos` and `/rest/getutxos/checkmempool`: outpoints from the URI or
//! from a binary body, at most [`MAX_GETUTXOS_OUTPOINTS`], read in one chain state.
//!
//! The `.bin` body is Core's `height ‖ tip ‖ bitmap ‖ vector<CCoin>` from the Core-serialization
//! writers, each `CTxOut` through the writer `core_serialize` uses for a transaction's outputs.

use dash_consensus::coins::Coin;
use dash_consensus::primitives::canonical::write_output;
use dash_consensus::primitives::{OutPoint, read_compact_size, write_compact_size};
use dash_primitives::{BlockHash, TxHash};

use super::blocks::{format_not_found, no_chainman, thrown};
use super::{
    MAX_GETUTXOS_OUTPOINTS, RestContext, RestError, RestReply, RestRequest, RestResult, RetFormat,
    parse_data_format,
};
use crate::UniValue;
use crate::core_write::script_to_univ;
use crate::protocol::{HTTP_BAD_REQUEST, HTTP_NOT_FOUND, RpcError};
use crate::request::uint256_s;

/// `rest_getutxos`' reads, as Core makes them under `cs_main`: `ActiveHeight()`,
/// `ActiveTip()->GetBlockHash()`, and per outpoint the coin `process_utxos` found, `None` for a
/// miss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoRead {
    pub height: i32,
    pub hash: BlockHash,
    pub coins: Vec<Option<Coin>>,
}

fn bad_request(message: &str) -> RestError {
    RestError::new(HTTP_BAD_REQUEST, message)
}

fn empty_request() -> RestError {
    bad_request("Error: empty request")
}

fn parse_error() -> RestError {
    bad_request("Parse error")
}

/// `IsHex`: a non-empty, even run of hex digits.
// Core: v24.0.3 src/util/strencodings.cpp:62-68
fn is_hex(s: &[u8]) -> bool {
    !s.is_empty() && s.len().is_multiple_of(2) && s.iter().all(u8::is_ascii_hexdigit)
}

/// `ParseHex`: `TryParseHex`, which skips `IsSpace` between digit pairs, or nothing when it fails.
// Core: v24.0.3 src/util/strencodings.cpp:81-97; src/util/strencodings.h:64-68
fn parse_hex(s: &[u8]) -> Vec<u8> {
    let digit = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
    let mut out = Vec::new();
    let mut it = s.iter().copied();
    while let Some(c) = it.next() {
        if matches!(c, b' ' | b'\t'..=b'\r') {
            continue;
        }
        match (digit(c), it.next().and_then(digit)) {
            (Some(hi), Some(lo)) => out.push(hi << 4 | lo),
            _ => return Vec::new(),
        }
    }
    out
}

/// The URI's outpoints (`/[checkmempool/]<txid>-<n>/…`): `SplitString` of `param` after its
/// first character, each part's txid before its first `-` and output after it (the whole part
/// for both without one), `ParseInt32` of the output and `IsHex` of the txid, then `SetHex`.
// Core: v24.0.3 src/rest.cpp:812-853
fn uri_outpoints(param: &[u8]) -> Result<(bool, Vec<OutPoint>), RestError> {
    let Some(rest) = param.get(1..).filter(|r| !r.is_empty()) else {
        return Ok((false, Vec::new()));
    };
    let parts: Vec<&[u8]> = rest.split(|c| *c == b'/').collect();
    let check_mempool = parts[0] == b"checkmempool";
    let mut outs = Vec::new();
    for part in &parts[usize::from(check_mempool)..] {
        let (txid, output) = match part.iter().position(|c| *c == b'-') {
            Some(dash) => (&part[..dash], &part[dash + 1..]),
            None => (*part, *part),
        };
        let n = std::str::from_utf8(output).ok().and_then(|s| s.parse::<i32>().ok());
        let (Some(n), true) = (n, is_hex(txid)) else {
            return Err(parse_error());
        };
        let txid = uint256_s(std::str::from_utf8(txid).expect("hex digits"));
        outs.push(OutPoint::new(TxHash::from(txid), n as u32));
    }
    if outs.is_empty() {
        return Err(empty_request());
    }
    Ok((check_mempool, outs))
}

/// `DataStream oss; oss << strRequestMutable; oss >> fCheckMemPool >> vOutPoints`: the body goes
/// in as a serialized string, so its compact-size length is read first, as the `bool`. Bytes past
/// the outpoints are ignored; a short or non-canonical read is `None`.
// Core: v24.0.3 src/rest.cpp:868-875; src/serialize.h:1038-1044
fn decode_body(body: &[u8]) -> Option<(bool, Vec<OutPoint>)> {
    let mut stream = Vec::with_capacity(body.len() + 9);
    write_compact_size(body.len() as u64, &mut stream);
    stream.extend_from_slice(body);
    let (&check_mempool, mut input) = stream.split_first()?;
    let count = read_compact_size(&mut input, true).ok()?;
    let mut outs = Vec::new();
    for _ in 0..count {
        let (txid, rest) = input.split_first_chunk::<32>()?;
        let (n, rest) = rest.split_first_chunk::<4>()?;
        outs.push(OutPoint::new(TxHash::from(*txid), u32::from_le_bytes(*n)));
        input = rest;
    }
    Some((check_mempool != 0, outs))
}

/// `ss << active_height << active_hash << bitmap << outs`, each `CCoin` as
/// `nTxVerDummy = 0 ‖ nHeight ‖ CTxOut`.
// Core: v24.0.3 src/rest.cpp:60-72, :943-946
fn utxo_bytes(read: &UtxoRead, bitmap: &[u8]) -> Vec<u8> {
    let mut w = read.height.to_le_bytes().to_vec();
    w.extend_from_slice(read.hash.as_bytes());
    write_compact_size(bitmap.len() as u64, &mut w);
    w.extend_from_slice(bitmap);
    let outs: Vec<&Coin> = read.coins.iter().flatten().collect();
    write_compact_size(outs.len() as u64, &mut w);
    for coin in outs {
        w.extend_from_slice(&0u32.to_le_bytes());
        w.extend_from_slice(&coin.height().to_le_bytes());
        write_output(coin.value(), coin.script_pubkey(), &mut w);
    }
    w
}

/// `rest_getutxos`: the URI's outpoints, or a `.bin` (or `.hex`) body's, never both; the cap;
/// then `GetChainman`, with `checkmempool` `GetMemPool`, and the reads in one chain state.
// Core: v24.0.3 src/rest.cpp:804-996
pub(super) fn rest_getutxos(ctx: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, param) = parse_data_format(&req.part);
    let has_uri_parts = param.len() > 1;
    if req.body.is_empty() && !has_uri_parts {
        return Err(empty_request());
    }
    let (mut check_mempool, mut outs) = uri_outpoints(param.as_bytes())?;
    let input_parsed = !outs.is_empty();
    match rf {
        RetFormat::Binary | RetFormat::Hex => {
            let body = match rf {
                RetFormat::Hex => parse_hex(&req.body),
                _ => req.body.clone(),
            };
            if !body.is_empty() {
                if input_parsed {
                    return Err(bad_request(
                        "Combination of URI scheme inputs and raw post data is not allowed",
                    ));
                }
                (check_mempool, outs) = decode_body(&body).ok_or_else(parse_error)?;
            }
        }
        RetFormat::Json if !input_parsed => return Err(empty_request()),
        RetFormat::Json => {}
        RetFormat::Undef => return Err(format_not_found()),
    }
    if outs.len() > MAX_GETUTXOS_OUTPOINTS {
        return Err(bad_request(&format!(
            "Error: max outpoints exceeded (max: {MAX_GETUTXOS_OUTPOINTS}, tried: {})",
            outs.len()
        )));
    }
    ctx.chain.chainman().ok_or_else(no_chainman)?;
    // Core: v24.0.3 src/rest.cpp:109-117
    if check_mempool && ctx.mempool.is_none() {
        return Err(RestError::new(HTTP_NOT_FOUND, "Mempool disabled or instance not found"));
    }
    let read = ctx.chain.utxos(&outs, check_mempool).map_err(|e| thrown(RpcError::from(e)))?;
    let mut bitmap = vec![0u8; outs.len().div_ceil(8)];
    let mut bits = String::with_capacity(outs.len());
    for (i, coin) in read.coins.iter().enumerate() {
        bits.push(if coin.is_some() {
            '1'
        } else {
            '0'
        });
        bitmap[i / 8] |= u8::from(coin.is_some()) << (i % 8);
    }
    match rf {
        RetFormat::Binary => Ok(RestReply::binary(utxo_bytes(&read, &bitmap))),
        RetFormat::Hex => Ok(RestReply::hex(&utxo_bytes(&read, &bitmap))),
        _ => {
            let mut utxos = UniValue::new_array();
            for coin in read.coins.iter().flatten() {
                let mut utxo = UniValue::new_object();
                utxo.push_kv_end("height", (coin.height() as i32).into());
                utxo.push_kv_end("value", crate::peers::amount(coin.value()));
                let script = script_to_univ(coin.script_pubkey(), true, true, &ctx.tx_json.key_io);
                utxo.push_kv_end("scriptPubKey", script);
                utxos.push_back(utxo);
            }
            let mut json = UniValue::new_object();
            json.push_kv_end("chainHeight", read.height.into());
            json.push_kv_end("chaintipHash", read.hash.to_string().into());
            json.push_kv_end("bitmap", bits.into());
            json.push_kv_end("utxos", utxos);
            Ok(RestReply::json(&json))
        }
    }
}

#[cfg(test)]
mod tests;
