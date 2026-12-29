//! `getchainlockbyheight` (BL-689a): a ChainLock a later coinbase on the active chain embeds,
//! read from the block files (Core's `CoinbaseChainLockReader`).

use std::sync::Arc;

use dash_primitives::{BlockHash, TxHash};

use super::{NodeChain, ensure_chain, ensure_chainman, parse_hash_v};
use crate::UniValue;
use crate::descriptor::hex;
use crate::indexes::TxLookup;
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RpcError,
};
use crate::request::{get_int_i32, param, parse_hex};
use crate::server::{Command, RpcServer};

/// The certificate `Find(height, height)` found, as the reply prints it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalChainLock {
    /// The signed block's hash.
    pub block_hash: BlockHash,
    /// `Signed().getSig()`'s serialization under the process flag.
    pub signature: [u8; 96],
    /// The carrier's height.
    pub carrier_height: u32,
}

/// Why `getchainlockbyheight` has no certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClLookupError {
    /// `Find` completed without one.
    NotFound,
    /// The carrier left the active chain during the lookup.
    ChainChanged,
    /// What the reader or `Signed()` threw, by its `what()`.
    Failed(String),
}

/// Core's `getchainlockbyheight`: the height, which must be non-negative, before the chainman;
/// then the reader's lookup on the tip as one read.
// Core: rpc/quorums.cpp:1404-1459
pub(super) fn getchainlockbyheight(
    chain: &dyn NodeChain,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let height = get_int_i32(param(params, 0))?;
    if height < 0 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "height must be non-negative"));
    }
    let found = ensure_chainman(chain)?.chainlock_by_height(height).map_err(|e| match e {
        ClLookupError::NotFound => {
            RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Chainlock not found for height")
        }
        ClLookupError::ChainChanged => {
            RpcError::new(RPC_MISC_ERROR, "Chain changed during ChainLock lookup; retry")
        }
        ClLookupError::Failed(what) => RpcError::Runtime(what),
    })?;
    let mut result = UniValue::new_object();
    result.push_kv_end("height", height.into());
    result.push_kv_end("blockhash", found.block_hash.to_string().into());
    result.push_kv_end("signature", hex(&found.signature).into());
    result.push_kv_end("cbtx_height", i64::from(found.carrier_height).into());
    Ok(result)
}

/// Why `verifychainlock` gave no verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClVerifyError {
    /// `SetHexStr` failed under the block's scheme, or under both without a block.
    BadSignature,
    /// `EnsureLLMQContext` found no context.
    NoLlmq,
    /// What a read threw, by its text.
    Failed(String),
}

fn parse_sig96(v: &UniValue) -> Result<[u8; 96], RpcError> {
    parse_hex(v.get_str()?)
        .and_then(|bytes| <[u8; 96]>::try_from(bytes).ok())
        .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "invalid signature format"))
}

fn map_verify_err(e: ClVerifyError) -> RpcError {
    match e {
        ClVerifyError::BadSignature => {
            RpcError::new(RPC_INVALID_PARAMETER, "invalid signature format")
        }
        ClVerifyError::NoLlmq => RpcError::new(RPC_INTERNAL_ERROR, "Node LLMQ context not found"),
        ClVerifyError::Failed(what) => RpcError::Runtime(what),
    }
}

// Core: rpc/quorums.cpp:1207-1265
pub(super) fn verifychainlock(
    chain: &dyn NodeChain,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let block_hash: BlockHash = parse_hash_v(param(params, 0), "blockHash")?;
    let chainman = ensure_chainman(chain)?;
    let (height, block_height) = if param(params, 2).is_null() {
        let index = chainman
            .lookup_block_index(&block_hash)
            .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "blockHash not found"))?;
        let height = i32::try_from(index.height)
            .map_err(|_| RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range"))?;
        (height, Some(index.height))
    } else {
        let height = get_int_i32(param(params, 2))?;
        if height < 0 {
            return Err(RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range"));
        }
        let tip = ensure_chain(chain)?.height();
        (height, (height <= tip).then(|| u32::try_from(height).expect("height >= 0")))
    };
    let sig = parse_sig96(param(params, 1))?;
    let valid = chainman
        .verify_chainlock(height, &block_hash, &sig, block_height)
        .map_err(map_verify_err)?;
    Ok(valid.into())
}

/// Why `submitchainlock` did not answer a height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClSubmitError {
    /// `EnsureLLMQContext` found no context.
    NoLlmq,
    /// `SetHexStr` failed under both schemes.
    BadSignatureFormat,
    /// `VerifyChainLock` found no quorum, with the active tip at the call.
    NoQuorum {
        tip_height: i32,
        tip_hash: BlockHash,
    },
    /// `VerifyChainLock` answered neither `Valid` nor `NoQuorum`.
    InvalidSignature,
    /// `EnsurePeerman` found no peer manager.
    P2pDisabled,
    /// What a read threw, by its text.
    Failed(String),
}

/// Submit a ChainLock signature if needed.
// Core: v24.0.7 src/rpc/quorums.cpp:1345-1394
pub(super) fn submitchainlock(c: &dyn NodeChain, p: &UniValue) -> Result<UniValue, RpcError> {
    use ClSubmitError as E;
    let (block_hash, height) = (parse_hash_v(param(p, 0), "blockHash")?, get_int_i32(param(p, 2))?);
    if height <= 0 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "invalid block height"));
    }
    let sig = param(p, 1).get_str().ok().and_then(parse_hex).and_then(|b| b.try_into().ok());
    let err = RpcError::new;
    c.chainman()
        .ok_or(E::NoLlmq)
        .and_then(|cm| cm.submit_chainlock(height, &block_hash, sig.as_ref()))
        .map(UniValue::from)
        .map_err(|e| match e {
            E::NoLlmq => err(RPC_INTERNAL_ERROR, "Node LLMQ context not found"),
            E::BadSignatureFormat => err(RPC_INVALID_PARAMETER, "invalid signature format"),
            E::NoQuorum {
                tip_height,
                tip_hash,
            } => RpcError::new(
                RPC_MISC_ERROR,
                format!("No quorum found. Current tip height: {tip_height} hash: {tip_hash}\n"),
            ),
            E::InvalidSignature => err(RPC_INVALID_PARAMETER, "invalid signature"),
            E::P2pDisabled => crate::peers::p2p_disabled(),
            E::Failed(what) => RpcError::Runtime(what),
        })
}

/// Registers `verifyislock` on `server`.
pub fn register_verifyislock_command(
    server: &RpcServer,
    chain: Arc<dyn NodeChain>,
    lookup: Arc<dyn TxLookup>,
) {
    server.append_command(Command::new("verifyislock", move |r| {
        verifyislock(&*chain, &*lookup, &r.params)
    }));
}

// Core: rpc/quorums.cpp:1267-1343
pub(super) fn verifyislock(
    chain: &dyn NodeChain,
    lookup: &dyn TxLookup,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let id: BlockHash = parse_hash_v(param(params, 0), "id")?;
    let txid: TxHash = parse_hash_v(param(params, 1), "txid")?;
    let chainman = ensure_chainman(chain)?;
    let _ = lookup.txindex_ready();
    let mined = lookup
        .try_find_tx(&txid)
        .map_err(|text| RpcError::new(RPC_MISC_ERROR, text))?
        .and_then(|(_, hash)| (hash != BlockHash::from([0; 32])).then_some(hash))
        .and_then(|hash| chainman.lookup_block_index(&hash))
        .and_then(|idx| i32::try_from(idx.height).ok());
    let max_h = match param(params, 3) {
        v if v.is_null() => -1,
        v => get_int_i32(v)?,
    };
    let sign_height = mined.filter(|&h| h <= max_h).unwrap_or(max_h);
    let tip = ensure_chain(chain)?.height();
    let block_height = match sign_height {
        -1 => u32::try_from(tip).ok(),
        h if (0..=tip).contains(&h) => u32::try_from(h).ok(),
        _ => None,
    }
    .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range"))?;
    let sig = parse_sig96(param(params, 2))?;
    chainman
        .verify_islock(sign_height, id.as_bytes(), &txid, &sig, block_height)
        .map(UniValue::from)
        .map_err(map_verify_err)
}

#[cfg(test)]
mod tests;
