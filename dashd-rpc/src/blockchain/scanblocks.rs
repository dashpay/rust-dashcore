// SPDX-License-Identifier: MIT

//! `scanblocks`: the blocks of the active chain whose basic filter matches any script of the scan
//! objects, read from the block filter index in ranges.
//!
//! Core's `g_scanfilter_*` flags are process globals; here they are the command's own state, one
//! per server, which is one per process.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Weak};

use dash_primitives::BlockHash;

use super::no_chainman;
use crate::UniValue;
use crate::descriptor::SigningProvider;
use crate::indexes::{TxLookup, filter_refused, store_err};
use crate::key_io::KeyIoParams;
use crate::protocol::{RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RpcError};
use crate::request::{get_array, get_int_i32, param};
use crate::server::{Command, RpcServer};
use crate::util::eval_descriptor_string_or_object;

/// `amount_per_chunk`: the heights between the ends of a `LookupFilterRange`.
const BLOCKS_PER_CHUNK: u32 = 10_000;

/// A block-index entry the scan walks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanBlock {
    pub height: u32,
    pub hash: BlockHash,
}

/// `active_chain[start]` and `active_chain[stop]`, each `None` for a height the active chain does
/// not have.
pub type ScanBounds = (Option<ScanBlock>, Option<ScanBlock>);

/// The chain and filter index reads of `scanblocks`.
pub trait FilterScan: Send + Sync {
    /// `start` (the genesis block without one) and `stop` (the tip) on the active chain, in one
    /// `cs_main` scope. `None` before the chain is loaded.
    fn scan_bounds(&self, start: Option<i32>, stop: Option<i32>) -> Option<ScanBounds>;

    /// `CChain::Next` from `from` until `stop`, the height `limit` or the end of the active chain:
    /// the block it ends at, and the one after it unless it is `stop` or the last. A `from` off the
    /// active chain has no next block.
    fn scan_walk(
        &self,
        from: ScanBlock,
        limit: u32,
        stop: ScanBlock,
    ) -> (ScanBlock, Option<ScanBlock>);

    /// `LookupFilterRange(start, end)`, then the blocks whose filter matches any of `needles`,
    /// by height; none when the index does not have the whole range.
    ///
    /// # Errors
    ///
    /// What the index's store throws.
    fn scan_filters(
        &self,
        start: u32,
        end: ScanBlock,
        needles: &[Vec<u8>],
    ) -> Result<Vec<BlockHash>, String>;
}

/// `g_scanfilter_in_progress`, `_progress`, `_progress_height` and `_should_abort_scan`.
#[derive(Default)]
struct State {
    in_progress: AtomicBool,
    progress: AtomicI32,
    height: AtomicI32,
    should_abort: AtomicBool,
}

/// `BlockFiltersScanReserver`.
// Core: v24.0.7 src/rpc/blockchain.cpp BlockFiltersScanReserver
struct Reserver<'a>(&'a State);

impl<'a> Reserver<'a> {
    fn reserve(state: &'a State) -> Option<Reserver<'a>> {
        (!state.in_progress.swap(true, Ordering::SeqCst)).then(|| Reserver(state))
    }
}

impl Drop for Reserver<'_> {
    fn drop(&mut self) {
        self.0.in_progress.store(false, Ordering::SeqCst);
    }
}

struct Scan {
    state: State,
    chain: Arc<dyn FilterScan>,
    lookup: Arc<dyn TxLookup>,
    key_io: KeyIoParams,
    server: Weak<RpcServer>,
}

/// Registers `scanblocks` on `server`, with its own scan state.
pub fn register_scanblocks_command(
    server: &Arc<RpcServer>,
    chain: Arc<dyn FilterScan>,
    lookup: Arc<dyn TxLookup>,
    key_io: KeyIoParams,
) {
    let scan = Scan {
        state: State::default(),
        chain,
        lookup,
        key_io,
        server: Arc::downgrade(server),
    };
    server.append_command(Command::new("scanblocks", move |r| scan.run(&r.params)));
}

impl Scan {
    // Core: v24.0.7 src/rpc/blockchain.cpp:2833-3001 scanblocks
    fn run(&self, params: &UniValue) -> Result<UniValue, RpcError> {
        let state = &self.state;
        match param(params, 0).get_str()? {
            "status" => Ok(match Reserver::reserve(state) {
                Some(_) => UniValue::Null,
                None => {
                    let mut ret = UniValue::new_object();
                    let read = |v: &AtomicI32| UniValue::from(i64::from(v.load(Ordering::SeqCst)));
                    ret.push_kv_end("progress", read(&state.progress));
                    ret.push_kv_end("current_height", read(&state.height));
                    ret
                }
            }),
            "abort" => Ok(match Reserver::reserve(state) {
                Some(_) => false.into(),
                None => {
                    state.should_abort.store(true, Ordering::SeqCst);
                    true.into()
                }
            }),
            "start" => {
                let _reserver = Reserver::reserve(state).ok_or_else(|| {
                    RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Scan already in progress, use action \"abort\" or \"status\"",
                    )
                })?;
                self.start(params)
            }
            action => {
                Err(RpcError::new(RPC_INVALID_PARAMETER, format!("Invalid action '{action}'")))
            }
        }
    }

    fn start(&self, params: &UniValue) -> Result<UniValue, RpcError> {
        let filter_type = match param(params, 4) {
            UniValue::Null => "basic",
            v => v.get_str()?,
        };
        if let Some(refused) = filter_refused(self.lookup.block_filter(Some(filter_type), None)) {
            return Err(refused);
        }
        let (start, stop) = self.bounds(param(params, 2), param(params, 3))?;

        let mut needles = Vec::new();
        for object in get_array(param(params, 1))? {
            let mut provider = SigningProvider::default();
            needles.extend(eval_descriptor_string_or_object(object, &mut provider, &self.key_io)?);
        }

        let state = &self.state;
        let blocks = f64::from(stop.height - start.height);
        state.should_abort.store(false, Ordering::SeqCst);
        state.progress.store(0, Ordering::SeqCst);
        state.height.store(start.height as i32, Ordering::SeqCst);
        let mut relevant = UniValue::new_array();
        // A range starts at the block the one before it ended at, so Core reads that block twice.
        let mut range_start = start.height;
        let mut from = Some(start);
        while let Some(block) = from {
            self.server
                .upgrade()
                .expect("the server outlives its commands")
                .interruption_point()?;
            if state.should_abort.load(Ordering::SeqCst) {
                tracing::info!("scanblocks RPC aborted at height {}.", block.height);
                break;
            }
            let (end, next) = self.chain.scan_walk(block, range_start + BLOCKS_PER_CHUNK, stop);
            tracing::debug!(
                target: "rpc",
                "Fetching blockfilters from height {range_start} to height {}.",
                end.height
            );
            for hash in self.chain.scan_filters(range_start, end, &needles).map_err(store_err)? {
                tracing::debug!(target: "rpc", "scanblocks: found match in {hash}");
                relevant.push_back(hash.to_string().into());
            }
            range_start = end.height;
            let progress = if blocks > 0.0 {
                (100.0 / blocks * f64::from(end.height - start.height)) as i32
            } else {
                100
            };
            state.progress.store(progress, Ordering::SeqCst);
            state.height.store(end.height as i32, Ordering::SeqCst);
            from = next;
        }
        let mut ret = UniValue::new_object();
        ret.push_kv_end("from_height", i64::from(start.height).into());
        ret.push_kv_end("to_height", i64::from(state.height.load(Ordering::SeqCst)).into());
        ret.push_kv_end("relevant_blocks", relevant);
        Ok(ret)
    }

    /// The first and last block, both from one read of the active chain; the errors keep Core's
    /// order: `start_height`'s, then `stop_height`'s.
    fn bounds(
        &self,
        start: &UniValue,
        stop: &UniValue,
    ) -> Result<(ScanBlock, ScanBlock), RpcError> {
        let height = |v: &UniValue| (!v.is_null()).then(|| get_int_i32(v)).transpose();
        let (start, stop) = (height(start), height(stop));
        let at = |h: &Result<Option<i32>, RpcError>| h.as_ref().ok().copied().flatten();
        let (first, last) =
            self.chain.scan_bounds(at(&start), at(&stop)).ok_or_else(no_chainman)?;
        start?;
        let first = first.ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Invalid start_height"))?;
        stop?;
        let last = last
            .filter(|last| last.height >= first.height)
            .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Invalid stop_height"))?;
        Ok((first, last))
    }
}

#[cfg(test)]
mod tests;
