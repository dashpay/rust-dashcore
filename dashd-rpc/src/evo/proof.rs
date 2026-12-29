//! `verifyquorumproofchain` and `ProofState` JSON conversion.

use std::sync::Arc;

use dash_evo::proof::{MAX_PROOF_BYTES, ProofMemos, ProofState, QuorumProofChain};
use dash_primitives::{BlockHash, QuorumHash};

use crate::UniValue;
use crate::blockchain::{get_hex, no_chainman, parse_hash_v};
use crate::descriptor::hex;
use crate::protocol::{RPC_INTERNAL_ERROR, RPC_INVALID_PARAMETER, RpcError};
use crate::request::{
    JsonRpcRequest, get_int_i32, get_int_u8, get_int_u32, param, parse_hex, uint256_s,
};
use crate::server::{Command, RpcServer};

fn err_text(err: RpcError) -> String {
    match err {
        RpcError::Json {
            message,
            ..
        }
        | RpcError::Type(message)
        | RpcError::Runtime(message) => message,
    }
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:449-458
fn to_json(state: &ProofState) -> UniValue {
    let mut value = UniValue::new_object();
    value.push_kv_end("network", u64::from(state.network).into());
    value.push_kv_end("height", u64::from(state.height).into());
    value.push_kv_end("block_hash", get_hex(&state.block_hash).into());
    value.push_kv_end("masternode_root", get_hex(&state.masternode_root).into());
    value.push_kv_end("quorum_root", get_hex(&state.quorum_root).into());
    value
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:460-477
fn from_json(value: &UniValue) -> Result<ProofState, String> {
    let UniValue::Obj(entries) = value else {
        return Err("snapshot fields missing".into());
    };
    let field = |name: &str| entries.iter().find(|(k, _)| k == name).map(|(_, v)| v);
    let (Some(net), Some(height), Some(block_hash), Some(masternode_root), Some(quorum_root)) = (
        field("network"),
        field("height"),
        field("block_hash"),
        field("masternode_root"),
        field("quorum_root"),
    ) else {
        return Err("snapshot fields missing".into());
    };
    let network = get_int_u8(net).map_err(err_text)?;
    let height = get_int_u32(height).map_err(err_text)?;
    let parse_hash = |v: &UniValue| -> Result<[u8; 32], String> {
        let text = v.get_str().map_err(|e| e.0)?;
        if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("snapshot hash encoding".into());
        }
        Ok(uint256_s(text))
    };
    Ok(ProofState {
        network,
        height,
        block_hash: parse_hash(block_hash)?,
        masternode_root: parse_hash(masternode_root)?,
        quorum_root: parse_hash(quorum_root)?,
    })
}

// Core: v24.0.7 src/rpc/quorums.cpp:1621-1632
fn parse_args(params: &UniValue) -> Result<(ProofState, &str, u32), String> {
    let trusted = from_json(param(params, 0))?;
    let text = param(params, 1).get_str().map_err(|e| e.0)?;
    let min_arg = param(params, 2);
    let minimum = if min_arg.is_null() {
        0
    } else {
        get_int_u32(min_arg).map_err(err_text)?
    };
    Ok((trusted, text, minimum))
}

// Core: v24.0.7 src/rpc/quorums.cpp:1637-1647
fn verify_chain(
    bytes: &[u8],
    trusted: &ProofState,
    minimum: u32,
    memos: &ProofMemos,
) -> Result<ProofState, String> {
    let proof = QuorumProofChain::decode(bytes).map_err(|e| e.to_string())?;
    let target = proof.verify_with(trusted, Some(memos)).map_err(|e| e.to_string())?;
    if target.height < minimum {
        return Err("Stale proof target".into());
    }
    Ok(target)
}

// Core: v24.0.7 src/rpc/quorums.cpp:1599-1648
fn verify_quorum_proof_chain(
    request: &JsonRpcRequest,
    memos: &ProofMemos,
) -> Result<UniValue, RpcError> {
    let (trusted, text, minimum) =
        parse_args(&request.params).map_err(|msg| RpcError::new(RPC_INVALID_PARAMETER, msg))?;
    let bytes = (text.len() <= MAX_PROOF_BYTES * 2)
        .then(|| parse_hex(text))
        .flatten()
        .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Proof hex size/encoding"))?;
    let mut result = UniValue::new_object();
    match verify_chain(&bytes, &trusted, minimum, memos) {
        Ok(target) => {
            result.push_kv_end("valid", true.into());
            result.push_kv_end("target", to_json(&target));
        }
        Err(error) => {
            result.push_kv_end("valid", false.into());
            result.push_kv_end("error", error.into());
        }
    }
    Ok(result)
}

/// Registers `verifyquorumproofchain` on `server`; `memos` are the ones `getquorumproofchain` uses.
// Core: v24.0.7 src/rpc/quorums.cpp:1675
pub fn register_proof_commands(server: &RpcServer, memos: Arc<ProofMemos>) {
    server.append_command(Command::new("verifyquorumproofchain", move |request| {
        verify_quorum_proof_chain(request, &memos)
    }));
}

pub struct ProofRequest {
    pub checkpoint_hash: BlockHash,
    pub minimum: i32,
    pub quorum: Option<(QuorumHash, u8)>,
    pub node_count: u8,
}

pub struct ProofReply {
    pub proof_bytes: Vec<u8>,
    pub bootstrap: Vec<u8>,
    pub target: ProofState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofRpcError {
    NoLlmq,
    NoChainman,
    CheckpointNotActive,
    Runtime(String),
}

pub trait NodeProof: Send + Sync {
    fn ensure_contexts(&self) -> Result<(), ProofRpcError>;

    fn quorum_proof_chain(&self, req: ProofRequest) -> Result<ProofReply, ProofRpcError>;
}

fn map_proof_err(err: ProofRpcError) -> RpcError {
    match err {
        ProofRpcError::NoLlmq => RpcError::new(RPC_INTERNAL_ERROR, "Node LLMQ context not found"),
        ProofRpcError::NoChainman => no_chainman(),
        ProofRpcError::CheckpointNotActive => {
            RpcError::new(RPC_INVALID_PARAMETER, "Checkpoint is not on the active chain")
        }
        ProofRpcError::Runtime(msg) => RpcError::Runtime(msg),
    }
}

// Core: v24.0.7 src/rpc/quorums.cpp:1454-1597
fn get_quorum_proof_chain(
    node: &dyn NodeProof,
    request: &JsonRpcRequest,
) -> Result<UniValue, RpcError> {
    node.ensure_contexts().map_err(map_proof_err)?;
    let checkpoint_hash: BlockHash = parse_hash_v(param(&request.params, 0), "checkpoint_hash")?;
    let p = |i| param(&request.params, i);
    let minimum = if p(1).is_null() {
        0
    } else {
        get_int_i32(p(1))?
    };
    let quorum_hash = if p(2).is_null() {
        ""
    } else {
        p(2).get_str()?
    };
    let llmq_type = if p(3).is_null() {
        0
    } else {
        get_int_i32(p(3))?
    };
    let node_count = if p(4).is_null() {
        0
    } else {
        get_int_i32(p(4))?
    };
    if minimum < 0
        || !(0..=255).contains(&llmq_type)
        || !(0..=15).contains(&node_count)
        || (quorum_hash.is_empty() != (llmq_type == 0))
        || (!quorum_hash.is_empty()
            && (quorum_hash.len() != 64 || !quorum_hash.bytes().all(|b| b.is_ascii_hexdigit())))
    {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Invalid proof request"));
    }
    let quorum = (!quorum_hash.is_empty())
        .then(|| (QuorumHash::from(uint256_s(quorum_hash)), llmq_type as u8));
    let reply = node
        .quorum_proof_chain(ProofRequest {
            checkpoint_hash,
            minimum,
            quorum,
            node_count: node_count as u8,
        })
        .map_err(map_proof_err)?;
    let mut result = UniValue::new_object();
    result.push_kv_end("proof_hex", hex(&reply.proof_bytes).into());
    result.push_kv_end(
        "bootstrap_hex",
        if reply.bootstrap.is_empty() {
            "".into()
        } else {
            hex(&reply.bootstrap).into()
        },
    );
    result.push_kv_end("target", to_json(&reply.target));
    Ok(result)
}

/// Registers `getquorumproofchain` on `server`.
// Core: v24.0.7 src/rpc/quorums.cpp:1674
pub fn register_proof_build_commands(server: &RpcServer, node: Arc<dyn NodeProof>) {
    server.append_command(Command::new("getquorumproofchain", move |request| {
        get_quorum_proof_chain(node.as_ref(), request)
    }));
}

#[cfg(test)]
mod tests;
