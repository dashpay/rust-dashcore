use std::path::Path;
use std::sync::{Arc, Mutex};

use dash_consensus::coins::BlockUndo;
use dash_consensus::coins::stats::{CoinStatsHashType, UtxoSetStats};
use dash_consensus::{Block, Header};
use dash_primitives::{BlockHash, BlockHeader};

use super::{
    BlockCommandError, BlockReadError, BloomFilterData, ChainTipInfo, Chainman, CoinStatsSnapshot,
    CoinStatsView, HeaderFacts, IndexStatus, NodeChain, ProcessedBlock, PublishedChain, TxOutBlock,
    TxOutSetDump, TxOutSetError, TxOutSetInfo, UndoReadError, register_blockchain_commands,
};
use crate::UniValue;
use crate::core_write::TxJsonParams;
use crate::mining::{StateCatcher, ValidationState};
use crate::protocol::{
    RPC_CLIENT_NOT_CONNECTED, RPC_DATABASE_ERROR, RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY,
    RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RPC_TYPE_ERROR, RpcError,
};
use crate::rawtransaction::{IsLockView, IsReadFailed, PoolsError, UnlockPools};
use crate::request::JsonRpcRequest;
use crate::server::RpcServer;
use crate::testutil::FakeControl;

pub(crate) use super::state::tests::{EHF_UNREADABLE, register_fake_state};

/// A chain of `len` blocks, block `h`'s hash `h` in its first byte; `None` before it loads.
#[derive(Default)]
struct FakeChain {
    len: Mutex<Option<i32>>,
}

/// Block `h`'s hash: `h` in its first byte.
pub(crate) fn hash(h: u8) -> BlockHash {
    let mut b = [0; 32];
    b[0] = h;
    BlockHash::from(b)
}

/// A published chain of `.0` blocks whose process flag is `.1`.
struct Active(i32, dash_consensus::BlsCtx);

impl PublishedChain for Active {
    fn height(&self) -> i32 {
        self.0 - 1
    }
    fn block_hash(&self, height: i32) -> BlockHash {
        assert!((0..self.0).contains(&height), "read inside the chain");
        hash(height as u8)
    }
    fn bls(&self) -> dash_consensus::BlsCtx {
        self.1
    }
}

impl NodeChain for FakeChain {
    fn published(&self) -> Option<Box<dyn PublishedChain>> {
        self.len.lock().unwrap().map(|n| Box::new(Active(n, dash_consensus::BlsCtx::BASIC)) as _)
    }

    fn chainman(&self) -> Option<Box<dyn super::Chainman>> {
        unreachable!("getblockhash reads the published chain")
    }
}

/// No lock reads: `getblockhash`'s chain has no blocks to read.
struct NoLocks;

impl IsLockView for NoLocks {
    fn is_locked(&self, _: &dash_primitives::TxHash) -> Result<bool, IsReadFailed> {
        unreachable!("getblockhash reads no lock")
    }
    fn lock_count(&self) -> usize {
        unreachable!("getblockhash reads no lock")
    }
    fn has_manager(&self) -> bool {
        unreachable!("getblockhash reads no lock")
    }
    fn lock_by_txid(
        &self,
        _: &dash_primitives::TxHash,
    ) -> Result<Option<dash_evo::locks::IsdLock>, IsReadFailed> {
        unreachable!("getblockhash reads no lock")
    }
}

fn server(chain: &Arc<FakeChain>) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    crate::commands::register_control_commands(&server);
    register_blockchain_commands(&server, Arc::clone(chain) as _, tx_json(), Arc::new(NoLocks));
    server.start();
    server.set_warmup_finished();
    server
}

fn call(server: &RpcServer, params: &str) -> Result<UniValue, RpcError> {
    call_method(server, "getblockhash", params)
}

pub(crate) fn call_method(
    server: &RpcServer,
    method: &str,
    params: &str,
) -> Result<UniValue, RpcError> {
    server.execute(&JsonRpcRequest {
        method: method.into(),
        params: UniValue::read(params.as_bytes()).unwrap(),
        ..Default::default()
    })
}

/// The error's code and message, as the reply writes them.
fn err(server: &RpcServer, params: &str) -> (i32, String) {
    let e = call(server, params).unwrap_err();
    (e.code(), e.to_object().write())
}

pub(crate) fn reply(code: i32, message: &str) -> (i32, String) {
    (code, format!(r#"{{"code":{code},"message":"{message}"}}"#))
}

#[test]
fn getblockhash_reads_the_active_chain_at_a_height() {
    let chain = Arc::new(FakeChain::default());
    *chain.len.lock().unwrap() = Some(3);
    let server = server(&chain);
    let hex = |h: u8| hash(h).to_string();
    for (params, h) in [("[0]", 0), ("[2]", 2), (r#"{"height":1}"#, 1)] {
        assert_eq!(call(&server, params).unwrap(), UniValue::from(hex(h)), "{params}");
    }
    // Core's `GetHex`: the hash's bytes reversed.
    assert!(hex(1).ends_with("01"), "{}", hex(1));
    let out_of_range = reply(RPC_INVALID_PARAMETER, "Block height out of range");
    for params in ["[3]", "[-1]", "[2147483647]", "[-2147483648]"] {
        assert_eq!(err(&server, params), out_of_range, "{params}");
    }
    // `getInt<int>`: a number that is not an int.
    let not_int = reply(RPC_MISC_ERROR, "JSON integer out of range");
    for params in ["[2147483648]", "[1.5]", "[1e0]"] {
        assert_eq!(err(&server, params), not_int, "{params}");
    }
}

#[test]
fn getblockhash_without_a_chain_is_cores_missing_chainman() {
    let chain = Arc::new(FakeChain::default());
    let server = server(&chain);
    // The chainman check comes before the height is read.
    for params in ["[0]", "[1.5]", "[-1]"] {
        assert_eq!(
            err(&server, params),
            reply(RPC_INTERNAL_ERROR, "Node chainman not found"),
            "{params}"
        );
    }
    // `Height()` of an empty chain is −1: no height is in range.
    *chain.len.lock().unwrap() = Some(0);
    assert_eq!(err(&server, "[0]"), reply(RPC_INVALID_PARAMETER, "Block height out of range"));
    *chain.len.lock().unwrap() = Some(1);
    assert!(call(&server, "[0]").is_ok());
}

#[test]
fn getblockcount_is_the_active_chains_height() {
    let chain = Arc::new(FakeChain::default());
    let server = server(&chain);
    let count = |params| call_method(&server, "getblockcount", params);
    let e = count("[]").unwrap_err();
    assert_eq!(
        (e.code(), e.to_object().write()),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
    // `Height()` of an empty chain is −1.
    for (len, height) in [(0, -1), (1, 0), (3, 2)] {
        *chain.len.lock().unwrap() = Some(len);
        assert_eq!(count("[]").unwrap(), UniValue::from(height), "{len} blocks");
    }
    // `IsValidNumArgs`: no argument; one is the help text, a runtime error.
    let e = count("[1]").unwrap_err();
    assert!(e.to_object().write().contains("getblockcount"), "{}", e.to_object().write());
}

/// A gate a test opens (`true`) with the condvar's notify.
pub(super) type Gate = (Mutex<bool>, std::sync::Condvar);

/// What the chainman answers, and what the commands asked of it.
#[derive(Default)]
pub(crate) struct Live {
    pub(super) tips: Vec<ChainTipInfo>,
    pub(crate) facts: Option<HeaderFacts>,
    pub(crate) facts_by_hash: std::collections::HashMap<BlockHash, HeaderFacts>,
    /// The block commands' answer.
    pub(super) answer: Option<Result<(), BlockCommandError>>,
    /// Each call: the command and its arguments.
    pub(crate) calls: Vec<String>,
    /// `gettxoutsetinfo`'s scan; `None` is an unreadable set.
    pub(super) utxo: Option<Result<TxOutSetInfo, TxOutSetError>>,
    /// `getblock`'s read.
    pub(crate) block: Option<Result<(HeaderFacts, Arc<Block>), BlockReadError>>,
    /// The raw block read; `None` answers [`block`](Self::block)'s `core_serialize`.
    pub(crate) raw: Option<Result<Vec<u8>, BlockReadError>>,
    /// The active chain from the walk's block forward.
    pub(crate) walk: Vec<HeaderFacts>,
    /// The undo read; `None` is an unreadable record.
    pub(crate) undo: Option<BlockUndo>,
    /// `block_subsidy`'s answer.
    pub(super) subsidy: Option<i64>,
    /// Whether `LookupBlockIndex` finds a block.
    pub(crate) indexed: bool,
    /// The found block never reached `BLOCK_VALID_SCRIPTS`.
    pub(crate) scripts_invalid: bool,
    /// The found entry's data bit and height.
    pub(crate) have_data: bool,
    pub(super) height: u32,
    /// `IsPruneMode()` with the active tip's height, when pruning.
    pub(super) prune_tip: Option<i32>,
    /// `IsPruneMode()`.
    pub(super) prune_mode: bool,
    /// `pruneblockchain`'s reads before its prune; `None` is a stopped V.
    pub(super) prune_window: Option<super::PruneWindow>,
    /// The first stored block's height after the prune; `None` is a stopped V.
    pub(super) first_stored: Option<u32>,
    /// The undo read finds the block pruned.
    pub(crate) undo_pruned: bool,
    /// `getmerkleblocks`' walk.
    pub(super) merkle: Option<Result<Vec<Vec<u8>>, BlockReadError>>,
    /// `dumptxoutset`'s snapshot, and the bytes it writes to the file first; `None` is an
    /// unreadable set.
    pub(super) dump: Option<(Vec<u8>, Result<TxOutSetDump, TxOutSetError>)>,
    /// The dump puts a directory at its path, which the rename then fails on.
    pub(super) dump_blocks_path: bool,
    /// `gettxoutproof`'s proof.
    pub(super) proof: Option<Result<Vec<u8>, super::TxOutProofError>>,
    /// `gettxoutproof`'s proof when a block hash is passed; falls back to `proof` when `None`.
    pub(super) proof_by_block: Option<Result<Vec<u8>, super::TxOutProofError>>,
    /// `scantxoutset`'s walk; `None` is an unreadable set.
    pub(super) scan: Option<Result<super::TxOutSetScan, TxOutSetError>>,
    /// The walk sets this progress, then waits until the gate opens (`true`), reading the abort
    /// flag into [`scan_aborted`](Self::scan_aborted).
    pub(super) scan_gate: Option<(i32, Arc<Gate>)>,
    /// The abort flag the walk read when it ended.
    pub(super) scan_aborted: Option<bool>,
    /// `verify_db`'s answer.
    pub(super) verified: Option<bool>,
    /// `getcreditpoolinfo`'s reads.
    pub(super) credit: Option<Result<super::CreditPoolFacts, super::CreditPoolReadError>>,
    /// `getchainlockbyheight`'s lookup.
    pub(super) chainlock: Option<Result<super::HistoricalChainLock, super::ClLookupError>>,
    /// `verifychainlock`'s verification.
    pub(super) verify_cl: Option<Result<bool, super::ClVerifyError>>,
    /// `submitchainlock`'s result.
    pub(super) submit_cl: Option<Result<i32, super::ClSubmitError>>,
    /// `verifyislock`'s verification.
    pub(super) verify_is: Option<Result<bool, super::ClVerifyError>>,
    /// `getassetunlockstatuses`' pools: each pool's indexes, or none.
    pub(crate) unlock: Option<Result<UnlockIndexes, PoolsError>>,
    /// The InstantSend-locked txids, and the text every `IsLocked` read throws, if it does.
    pub(crate) locked: Vec<dash_primitives::TxHash>,
    pub(crate) lock_fault: Option<String>,
    /// The published process flag; `None` is basic.
    pub(super) bls: Option<dash_consensus::BlsCtx>,
    /// `CChain::Height()` for `ParseHashOrHeight`.
    pub(super) tip_height: i32,
    /// `active_height` then drops the tip, so a later `active_block` misses.
    pub(super) slip_tip: bool,
    /// Blocks `lookup_block` finds. `active` ones are on `ActiveChain()`.
    pub(super) blocks: Vec<(TxOutBlock, bool)>,
    /// The coinstats index, when it is running.
    pub(super) stats: Option<StatsIndex>,
}

/// A fake coinstats index: `rows` are `LookUpStats` hits.
pub(super) struct StatsIndex {
    synced: bool,
    best_height: u32,
    rows: Vec<(BlockHash, u32, CoinStatsSnapshot)>,
}

struct LiveStats(Arc<Mutex<Live>>);

impl CoinStatsView for LiveStats {
    fn block_until_synced(&self) -> bool {
        let mut live = self.0.lock().unwrap();
        live.calls.push("sync".into());
        live.stats.as_ref().expect("the index").synced
    }

    fn best_height(&self) -> u32 {
        self.0.lock().unwrap().stats.as_ref().expect("the index").best_height
    }

    fn look_up(&self, hash: &BlockHash, height: u32) -> Option<CoinStatsSnapshot> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("lookup {hash} {height}"));
        live.stats
            .as_ref()
            .expect("the index")
            .rows
            .iter()
            .find(|(block, at, _)| block == hash && *at == height)
            .map(|(_, _, stats)| stats.clone())
    }
}

/// `poolCL`'s and `poolOnTip`'s indexes.
pub(crate) type UnlockIndexes = (Option<Vec<u64>>, Option<Vec<u64>>);

/// A loaded chain of `len` blocks, as [`FakeChain`], whose chainman is [`Live`]; `None` for
/// the chain before it loads.
struct LiveChain {
    len: i32,
    live: Option<Arc<Mutex<Live>>>,
}

struct LiveChainman(Arc<Mutex<Live>>);

impl IsLockView for LiveChain {
    fn is_locked(&self, txid: &dash_primitives::TxHash) -> Result<bool, IsReadFailed> {
        let Some(live) = &self.live else {
            return Ok(false);
        };
        let live = live.lock().unwrap();
        match &live.lock_fault {
            Some(what) => Err(IsReadFailed(what.clone())),
            None => Ok(live.locked.contains(txid)),
        }
    }
    fn lock_count(&self) -> usize {
        unreachable!("no block command reads the count")
    }
    fn has_manager(&self) -> bool {
        unreachable!("no block command reads a lock by txid")
    }
    fn lock_by_txid(
        &self,
        _: &dash_primitives::TxHash,
    ) -> Result<Option<dash_evo::locks::IsdLock>, IsReadFailed> {
        unreachable!("no block command reads a lock by txid")
    }
}

impl NodeChain for LiveChain {
    fn published(&self) -> Option<Box<dyn PublishedChain>> {
        let bls =
            |l: &Arc<Mutex<Live>>| l.lock().unwrap().bls.unwrap_or(dash_consensus::BlsCtx::BASIC);
        self.live.as_ref().map(|l| Box::new(Active(self.len, bls(l))) as _)
    }

    fn chainman(&self) -> Option<Box<dyn Chainman>> {
        self.live.as_ref().map(|l| Box::new(LiveChainman(Arc::clone(l))) as _)
    }

    fn coinstats(&self) -> Option<Box<dyn CoinStatsView>> {
        let live = self.live.as_ref()?;
        live.lock().unwrap().stats.is_some().then(|| Box::new(LiveStats(Arc::clone(live))) as _)
    }
}

impl LiveChainman {
    fn answer(&self, call: String) -> Result<(), BlockCommandError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(call);
        live.answer.clone().expect("an answer set by the test")
    }
}

impl Chainman for LiveChainman {
    fn lookup_block_index(&self, hash: &BlockHash) -> Option<IndexStatus> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("lookup {hash}"));
        live.indexed.then_some(IndexStatus {
            valid_scripts: !live.scripts_invalid,
            failed: false,
            have_data: live.have_data,
            height: live.height,
        })
    }

    fn prune_tip(&self) -> Option<i32> {
        self.0.lock().unwrap().prune_tip
    }

    fn prune_mode(&self) -> bool {
        self.0.lock().unwrap().prune_mode
    }

    fn prune_window(&self, time: Option<i64>) -> Option<super::PruneWindow> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("window {time:?}"));
        live.prune_window
    }

    fn prune_block_files_manual(&self, height: u32) -> Option<u32> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("prune {height}"));
        live.first_stored
    }

    fn blocks_imported(&self) -> bool {
        false
    }

    fn process_new_block(&self, _: Arc<Block>, _: bool, _: &Arc<StateCatcher>) -> ProcessedBlock {
        unreachable!("no blockchain command processes a block")
    }

    fn chain_tips(&self) -> Vec<ChainTipInfo> {
        self.0.lock().unwrap().tips.clone()
    }

    fn header_facts(&self, hash: &BlockHash) -> Option<HeaderFacts> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("header {hash}"));
        live.facts_by_hash.get(hash).cloned().or_else(|| live.facts.clone())
    }

    fn read_block(&self, hash: &BlockHash) -> Result<(HeaderFacts, Arc<Block>), BlockReadError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("block {hash}"));
        live.block.clone().expect("a block read set by the test")
    }

    fn read_block_bytes(&self, hash: &BlockHash) -> Result<Vec<u8>, BlockReadError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("raw {hash}"));
        if let Some(raw) = &live.raw {
            return raw.clone();
        }
        let read = live.block.clone().expect("a block read set by the test");
        read.map(|(_, block)| dash_consensus::CoreSerialize::core_serialize(&*block))
    }

    fn active_headers(&self, hash: &BlockHash, count: u32) -> Vec<HeaderFacts> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("headers {hash} {count}"));
        let start = live.walk.iter().position(|f| f.hash == *hash);
        start.map_or_else(Vec::new, |i| {
            live.walk[i..].iter().take(count as usize).cloned().collect()
        })
    }

    fn read_undo(&self, hash: &BlockHash) -> Result<BlockUndo, UndoReadError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("undo {hash}"));
        if live.undo_pruned {
            return Err(UndoReadError::Pruned);
        }
        live.undo.clone().ok_or(UndoReadError::Unreadable)
    }

    fn block_subsidy(&self, hash: &BlockHash) -> Option<i64> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("subsidy {hash}"));
        live.subsidy
    }

    fn verify_db(&self, level: i32, depth: i32) -> Option<bool> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("verify {level} {depth}"));
        live.verified
    }

    fn invalidate_block(&self, hash: BlockHash) -> Result<(), BlockCommandError> {
        self.answer(format!("invalidate {hash}"))
    }

    fn reconsider_block(&self, hash: BlockHash, ignore: bool) -> Result<(), BlockCommandError> {
        self.answer(format!("reconsider {hash} {ignore}"))
    }

    fn precious_block(&self, hash: BlockHash) -> Result<(), BlockCommandError> {
        self.answer(format!("precious {hash}"))
    }

    fn sync_validation_queue(&self) {
        self.0.lock().unwrap().calls.push("sync".into());
    }

    fn process_new_block_header(&self, _: Header) -> ValidationState {
        unreachable!("no blockchain command processes a header")
    }

    fn credit_pool_info(
        &self,
        height: Option<i32>,
    ) -> Result<super::CreditPoolFacts, super::CreditPoolReadError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("credit {height:?}"));
        live.credit.clone().expect("credit facts set by the test")
    }

    fn merkle_blocks(
        &self,
        filter: BloomFilterData,
        hash: &BlockHash,
        count: u32,
    ) -> Result<Vec<Vec<u8>>, BlockReadError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("merkle {hash} {count} {filter:?}"));
        live.merkle.clone().expect("a walk set by the test")
    }

    fn active_height(&self) -> i32 {
        let mut live = self.0.lock().unwrap();
        let tip = live.tip_height;
        if live.slip_tip {
            live.tip_height = -1;
            for (_, active) in &mut live.blocks {
                *active = false;
            }
        }
        tip
    }

    fn block_at_height(&self, height: u32) -> super::ActiveAtHeight {
        let live = self.0.lock().unwrap();
        if i64::from(height) > i64::from(live.tip_height) {
            return super::ActiveAtHeight::AfterTip {
                tip: live.tip_height,
            };
        }
        live.blocks
            .iter()
            .find(|(block, active)| *active && block.height == height)
            .map(|(block, _)| super::ActiveAtHeight::Block(block.clone()))
            .unwrap_or(super::ActiveAtHeight::AfterTip {
                tip: live.tip_height,
            })
    }

    fn active_block(&self, height: u32) -> Option<TxOutBlock> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("height {height}"));
        live.blocks
            .iter()
            .find(|(block, active)| *active && block.height == height)
            .map(|(block, _)| block.clone())
    }

    fn lookup_block(&self, hash: &BlockHash) -> Option<TxOutBlock> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("hash {hash}"));
        live.blocks.iter().find(|(block, _)| block.hash == *hash).map(|(block, _)| block.clone())
    }

    fn force_flush(&self) -> Result<(), super::state::Aborted> {
        self.0.lock().unwrap().calls.push("flush".into());
        Ok(())
    }

    fn txout_set_info(&self, hash_type: CoinStatsHashType) -> Result<TxOutSetInfo, TxOutSetError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("utxo {hash_type:?}"));
        live.utxo.clone().unwrap_or(Err(TxOutSetError::Unreadable))
    }

    fn dump_txout_set(
        &self,
        mut file: std::fs::File,
        path: &Path,
        temppath: &Path,
    ) -> Result<TxOutSetDump, TxOutSetError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("dump {} via {}", path.display(), temppath.display()));
        let (bytes, dump) =
            live.dump.clone().unwrap_or((Vec::new(), Err(TxOutSetError::Unreadable)));
        std::io::Write::write_all(&mut file, &bytes).unwrap();
        if live.dump_blocks_path {
            std::fs::create_dir_all(path.join("x")).unwrap();
        }
        dump
    }

    fn txout_proof(
        &self,
        txids: &[dash_primitives::TxHash],
        block: Option<BlockHash>,
    ) -> Result<Vec<u8>, super::TxOutProofError> {
        let mut live = self.0.lock().unwrap();
        let txids: Vec<String> = txids.iter().map(ToString::to_string).collect();
        let label = block.map_or("none".into(), |b| b.to_string());
        live.calls.push(format!("proof {label} {}", txids.join(",")));
        if block.is_some()
            && let Some(res) = live.proof_by_block.clone()
        {
            return res;
        }
        live.proof.clone().expect("a proof set by the test")
    }

    fn chainlock_by_height(
        &self,
        height: i32,
    ) -> Result<super::HistoricalChainLock, super::ClLookupError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("chainlock {height}"));
        live.chainlock.clone().expect("a lookup set by the test")
    }

    fn verify_chainlock(
        &self,
        height: i32,
        block_hash: &BlockHash,
        sig: &[u8; 96],
        block_height: Option<u32>,
    ) -> Result<bool, super::ClVerifyError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!(
            "verify_cl {height} {block_hash} {} {block_height:?}",
            crate::descriptor::hex(&sig[..2])
        ));
        live.verify_cl.clone().expect("a verifychainlock answer set by the test")
    }

    fn submit_chainlock(
        &self,
        height: i32,
        block_hash: &BlockHash,
        sig: Option<&[u8; 96]>,
    ) -> Result<i32, super::ClSubmitError> {
        let mut live = self.0.lock().unwrap();
        let sig = sig.map_or_else(
            || "None".into(),
            |s| format!("Some({})", crate::descriptor::hex(&s[..2])),
        );
        live.calls.push(format!("submit_cl {height} {block_hash} {sig}"));
        live.submit_cl.clone().expect("a submitchainlock answer set by the test")
    }

    fn verify_islock(
        &self,
        sign_height: i32,
        id: &[u8; 32],
        txid: &dash_primitives::TxHash,
        sig: &[u8; 96],
        block_height: u32,
    ) -> Result<bool, super::ClVerifyError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!(
            "verify_is {sign_height} {} {txid} {} {block_height}",
            BlockHash::from(*id),
            crate::descriptor::hex(&sig[..2])
        ));
        live.verify_is.clone().expect("a verifyislock answer set by the test")
    }

    fn asset_unlock_pools(&self, height: Option<i32>) -> Result<UnlockPools, PoolsError> {
        let mut live = self.0.lock().unwrap();
        live.calls.push(format!("unlock pools {height:?}"));
        let (cl, tip) = live.unlock.clone().expect("pools set by the test")?;
        let set = |indexes: Option<Vec<u64>>| {
            indexes.map(|v| Box::new(move |i| v.contains(&i)) as crate::rawtransaction::IndexSet)
        };
        Ok(UnlockPools {
            cl: set(cl),
            tip: set(tip),
        })
    }

    fn scan_txout_set(
        &self,
        needles: std::collections::HashSet<Vec<u8>>,
        control: super::ScanControl,
    ) -> Result<super::TxOutSetScan, TxOutSetError> {
        use std::sync::atomic::Ordering;
        let gate = {
            let mut live = self.0.lock().unwrap();
            let mut needles: Vec<String> =
                needles.iter().map(|n| crate::descriptor::hex(n)).collect();
            needles.sort();
            let aborting = control.should_abort.load(Ordering::SeqCst);
            live.calls.push(format!("scan {} abort={aborting}", needles.join(",")));
            live.scan_gate.clone()
        };
        if let Some((progress, gate)) = gate {
            control.progress.store(progress, Ordering::SeqCst);
            let (open, cv) = &*gate;
            let mut open = open.lock().unwrap();
            while !*open {
                open = cv.wait(open).unwrap();
            }
        }
        let mut live = self.0.lock().unwrap();
        live.scan_aborted = Some(control.should_abort.load(Ordering::SeqCst));
        live.scan.clone().unwrap_or(Err(TxOutSetError::Unreadable))
    }
}

/// [`live_server`]'s chain with `dumptxoutset` registered over `data_dir_net`.
pub(super) fn dump_server(data_dir_net: &Path) -> (Arc<RpcServer>, Arc<Mutex<Live>>) {
    let live = Arc::new(Mutex::new(Live::default()));
    let chain = Arc::new(LiveChain {
        len: 1,
        live: Some(Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    super::register_dump_commands(&server, chain as _, data_dir_net.to_owned());
    server.start();
    server.set_warmup_finished();
    (server, live)
}

/// `getblockfrompeer` over `net` and a chain of three blocks whose chainman is [`Live`], or over
/// no chain when `loaded` is false.
pub(super) fn fetch_server(
    net: Arc<dyn crate::peers::NodeNet>,
    loaded: bool,
) -> (Arc<RpcServer>, Arc<Mutex<Live>>) {
    let live = Arc::new(Mutex::new(Live::default()));
    let chain = Arc::new(LiveChain {
        len: 3,
        live: loaded.then(|| Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    super::register_fetch_commands(&server, chain as _, net);
    server.start();
    server.set_warmup_finished();
    (server, live)
}

impl crate::blockchain::NodeChainState for LiveChain {
    fn chain_state(&self) -> Option<Box<dyn crate::blockchain::ChainState>> {
        None
    }
}

/// A loaded chain of three blocks whose chainman is [`Live`], with the raw-transaction commands
/// over it and `seams`.
pub(crate) fn unlock_server(
    seams: crate::rawtransaction::UnlockSeams,
) -> (Arc<RpcServer>, Arc<Mutex<Live>>) {
    let live = Arc::new(Mutex::new(Live::default()));
    let chain = Arc::new(LiveChain {
        len: 3,
        live: Some(Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    crate::rawtransaction::register_rawtransaction_commands(
        &server,
        Arc::clone(&chain) as _,
        chain as _,
        tx_json(),
        seams,
    );
    server.start();
    server.set_warmup_finished();
    (server, live)
}

/// A loaded chain of three blocks whose chainman is [`Live`], with the index commands over it
/// and `seams`.
pub(crate) fn index_server(
    seams: crate::indexes::IndexSeams,
) -> (Arc<RpcServer>, Arc<Mutex<Live>>) {
    let live = Arc::new(Mutex::new(Live::default()));
    let chain = Arc::new(LiveChain {
        len: 3,
        live: Some(Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    crate::indexes::register_index_commands(&server, chain as _, seams, tx_json());
    server.start();
    server.set_warmup_finished();
    (server, live)
}

/// A chain that has not loaded, for direct handler calls in unit tests.
pub(crate) fn unloaded_chain() -> Arc<dyn NodeChain> {
    Arc::new(LiveChain {
        len: 0,
        live: None,
    })
}

/// The index commands over `lookup` and a chain that has not loaded.
pub(crate) fn unloaded_index_server<L>(lookup: Arc<L>) -> Arc<RpcServer>
where
    L: crate::indexes::TxLookup + crate::rawtransaction::IsLockView + 'static,
{
    let chain = Arc::new(LiveChain {
        len: 0,
        live: None,
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    let seams = crate::indexes::IndexSeams {
        lookup: Arc::clone(&lookup) as _,
        islocks: Arc::clone(&lookup) as _,
        genesis_coinbase: Default::default(),
        spent: super::no_spent(),
    };
    crate::indexes::register_index_commands(&server, chain as _, seams, tx_json());
    server.start();
    server.set_warmup_finished();
    server
}

pub(super) fn live_server(len: i32) -> (Arc<RpcServer>, Arc<Mutex<Live>>) {
    let live = Arc::new(Mutex::new(Live::default()));
    let chain = Arc::new(LiveChain {
        len,
        live: Some(Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_blockchain_commands(&server, Arc::clone(&chain) as _, tx_json(), chain);
    server.start();
    server.set_warmup_finished();
    (server, live)
}

/// A chain of `len` blocks whose chainman is [`Live`] (`None` before it loads), the blockchain
/// and index commands over it and `lookup`, and the REST context over the same objects.
pub(crate) fn rest_server(
    len: i32,
    loaded: bool,
    lookup: Arc<dyn crate::indexes::TxLookup>,
) -> (Arc<RpcServer>, Arc<Mutex<Live>>, crate::rest::RestContext) {
    let live = Arc::new(Mutex::new(Live::default()));
    let chain = Arc::new(LiveChain {
        len,
        live: loaded.then(|| Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_blockchain_commands(
        &server,
        Arc::clone(&chain) as _,
        tx_json(),
        Arc::clone(&chain) as _,
    );
    let seams = crate::indexes::IndexSeams {
        lookup: Arc::clone(&lookup),
        islocks: Arc::clone(&chain) as _,
        genesis_coinbase: Default::default(),
        spent: super::no_spent(),
    };
    crate::indexes::register_index_commands(&server, Arc::clone(&chain) as _, seams, tx_json());
    server.start();
    server.set_warmup_finished();
    let ctx = crate::rest::RestContext {
        server: Arc::clone(&server),
        chain: Arc::clone(&chain) as _,
        lookup,
        islocks: chain,
        mempool: None,
        tx_json: tx_json(),
    };
    (server, live, ctx)
}

/// Regtest's addresses, without `-deprecatedrpc=service`.
pub(crate) fn tx_json() -> TxJsonParams {
    TxJsonParams {
        key_io: crate::testutil::regtest(),
        service: false,
    }
}

pub(super) fn unloaded_server() -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    let chain = Arc::new(LiveChain {
        len: 0,
        live: None,
    });
    register_blockchain_commands(&server, Arc::clone(&chain) as _, tx_json(), chain);
    server.start();
    server.set_warmup_finished();
    server
}

/// The error's code and reply object.
pub(crate) fn method_err(server: &RpcServer, method: &str, params: &str) -> (i32, String) {
    let e = call_method(server, method, params).unwrap_err();
    (e.code(), e.to_object().write())
}

/// The help text as the reply's message writes it.
pub(super) fn help_reply(help: &str) -> String {
    let mut o = crate::UniValue::new_object();
    o.push_kv_end("code", RPC_MISC_ERROR.into());
    o.push_kv_end("message", help.into());
    o.write()
}

pub(crate) const HASH_7: &str = "0000000000000000000000000000000000000000000000000000000000000007";

#[test]
fn getbestblockhash_is_the_active_tip() {
    let (server, _) = live_server(3);
    assert_eq!(call_method(&server, "getbestblockhash", "[]").unwrap(), hash(2).to_string().into());
    assert_eq!(
        method_err(&unloaded_server(), "getbestblockhash", "[]"),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
}

#[test]
fn a_block_hash_argument_is_cores_parse_hash_v() {
    let (server, live) = live_server(1);
    live.lock().unwrap().answer = Some(Ok(()));
    let short = r#"["00ff"]"#;
    assert_eq!(
        method_err(&server, "invalidateblock", short),
        reply(RPC_INVALID_PARAMETER, "blockhash must be of length 64 (not 4, for '00ff')")
    );
    let not_hex = format!(r#"["{}"]"#, "g".repeat(64));
    assert_eq!(
        method_err(&server, "preciousblock", &not_hex),
        reply(
            RPC_INVALID_PARAMETER,
            &format!("blockhash must be hexadecimal string (not '{}')", "g".repeat(64))
        )
    );
    // `getblockheader` names its argument `hash`.
    assert_eq!(
        method_err(&server, "getblockheader", short),
        reply(RPC_INVALID_PARAMETER, "hash must be of length 64 (not 4, for '00ff')")
    );
    // A hash is read as Core's `uint256S`: the hex is the reversed bytes.
    call_method(&server, "invalidateblock", &format!(r#"["{HASH_7}"]"#)).unwrap();
    assert_eq!(live.lock().unwrap().calls, [format!("invalidate {}", hash_with_last(7))]);
}

/// The hash whose `GetHex` ends in `b`.
fn hash_with_last(b: u8) -> BlockHash {
    hash(b)
}

#[test]
fn the_block_commands_map_the_lookup_and_the_abort_to_cores_errors() {
    let (server, live) = live_server(1);
    let arg = format!(r#"["{HASH_7}"]"#);
    for method in ["invalidateblock", "reconsiderblock", "preciousblock"] {
        live.lock().unwrap().answer = Some(Ok(()));
        assert_eq!(call_method(&server, method, &arg).unwrap(), UniValue::Null, "{method}");
        live.lock().unwrap().answer = Some(Err(BlockCommandError::NotFound));
        assert_eq!(
            method_err(&server, method, &arg),
            reply(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"),
            "{method}"
        );
        live.lock().unwrap().answer = Some(Err(BlockCommandError::Aborted));
        assert_eq!(method_err(&server, method, &arg).0, RPC_DATABASE_ERROR, "{method}");
    }
    // `ignore_chainlocks` defaults to false.
    live.lock().unwrap().calls.clear();
    live.lock().unwrap().answer = Some(Ok(()));
    call_method(&server, "reconsiderblock", &format!(r#"["{HASH_7}", true]"#)).unwrap();
    call_method(&server, "reconsiderblock", &arg).unwrap();
    let h = hash_with_last(7);
    assert_eq!(
        live.lock().unwrap().calls,
        [format!("reconsider {h} true"), format!("reconsider {h} false")]
    );
}

/// `invalidateblock`, `reconsiderblock` and `preciousblock` answer their `ActivateBestChain`'s
/// failure: a `false` is `RPC_DATABASE_ERROR` with the state's text, and no success reply.
// Core: rpc/blockchain.cpp:1972-1976, :2014-2019, :2059-2063 at v24.0.3
#[test]
fn the_block_commands_answer_abcs_false_as_a_database_error() {
    let (server, live) = live_server(1);
    let arg = format!(r#"["{HASH_7}"]"#);
    for method in ["invalidateblock", "reconsiderblock", "preciousblock"] {
        let state = "a failed connect";
        live.lock().unwrap().answer = Some(Err(BlockCommandError::AbcFailed(state.into())));
        assert_eq!(method_err(&server, method, &arg), reply(RPC_DATABASE_ERROR, state), "{method}");
    }
}

/// `invalidateblock`, `reconsiderblock` and `preciousblock` answer an exception out of their
/// `ActivateBestChain` as the server's catch does: `RPC_MISC_ERROR` with its text, and no
/// success reply.
// Core: rpc/server.cpp:540-541 at v24.0.3
#[test]
fn the_block_commands_answer_abcs_throw_as_a_misc_error() {
    let (server, live) = live_server(1);
    let arg = format!(r#"["{HASH_7}"]"#);
    for method in ["invalidateblock", "reconsiderblock", "preciousblock"] {
        let what = "a failed connect";
        live.lock().unwrap().answer = Some(Err(BlockCommandError::AbcThrown(what.into())));
        assert_eq!(method_err(&server, method, &arg), reply(RPC_MISC_ERROR, what), "{method}");
    }
}

#[test]
fn reconsiderblock_reaches_the_chainman_before_it_parses() {
    let server = unloaded_server();
    let chainman = reply(RPC_INTERNAL_ERROR, "Node chainman not found");
    assert_eq!(method_err(&server, "reconsiderblock", r#"["00"]"#), chainman);
    // The others parse first.
    for method in ["invalidateblock", "preciousblock"] {
        assert_eq!(method_err(&server, method, r#"["00"]"#).0, RPC_INVALID_PARAMETER, "{method}");
        assert_eq!(method_err(&server, method, &format!(r#"["{HASH_7}"]"#)), chainman);
    }
}

/// `verifychain` reads its arguments as `getInt<int>` (defaults 3 and 6) before `EnsureChainman`,
/// passes them unclamped to VerifyDB, and is true only for `SUCCESS`.
// Core: rpc/blockchain.cpp:1428-1441
#[test]
fn verifychain_reads_its_arguments_then_runs_verifydb() {
    let (server, live) = live_server(1);
    live.lock().unwrap().verified = Some(true);
    let verify = |params: &str| call_method(&server, "verifychain", params).unwrap().write();
    assert_eq!(verify("[]"), "true");
    assert_eq!(verify("[null, null]"), "true");
    assert_eq!(verify("[4, 0]"), "true");
    assert_eq!(verify("[-1, 2147483647]"), "true");
    assert_eq!(
        live.lock().unwrap().calls,
        ["verify 3 6", "verify 3 6", "verify 4 0", "verify -1 2147483647"]
    );
    live.lock().unwrap().verified = Some(false);
    assert_eq!(verify("[1]"), "false");
    live.lock().unwrap().verified = None;
    assert_eq!(
        method_err(&server, "verifychain", "[]"),
        reply(RPC_DATABASE_ERROR, "Error: A fatal internal error occurred")
    );

    let unloaded = unloaded_server();
    assert_eq!(
        method_err(&unloaded, "verifychain", "[1.5]"),
        reply(RPC_MISC_ERROR, "JSON integer out of range")
    );
    assert_eq!(
        method_err(&unloaded, "verifychain", "[3, 2147483648]"),
        reply(RPC_MISC_ERROR, "JSON integer out of range")
    );
    assert_eq!(
        method_err(&unloaded, "verifychain", "[]"),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
}

#[test]
fn syncwithvalidationinterfacequeue_syncs_when_the_chain_is_loaded() {
    let (server, live) = live_server(1);
    let sync = |s: &RpcServer| call_method(s, "syncwithvalidationinterfacequeue", "[]").unwrap();
    assert_eq!(sync(&server), UniValue::Null);
    assert_eq!(live.lock().unwrap().calls, ["sync"]);
    assert_eq!(sync(&unloaded_server()), UniValue::Null);
}

fn tip(height: u32, branchlen: u32, status: &'static str) -> ChainTipInfo {
    ChainTipInfo {
        height,
        hash: hash(height as u8),
        bits: 0x207f_ffff,
        chain_work: format!("{:064x}", 2 * (height + 1)),
        branchlen,
        fork_point: hash((height - branchlen) as u8),
        status,
    }
}

#[test]
fn getchaintips_filters_by_branch_length_before_it_counts() {
    let (server, live) = live_server(1);
    live.lock().unwrap().tips = vec![
        tip(5, 0, "active"),
        tip(4, 2, "valid-fork"),
        tip(3, 1, "invalid"),
        tip(2, 2, "headers-only"),
    ];
    let heights = |params: &str| -> Vec<String> {
        let res = call_method(&server, "getchaintips", params).unwrap();
        res.get_values()
            .unwrap()
            .iter()
            .map(|t| t.write())
            .map(|t| t.split(r#""height":"#).nth(1).unwrap().split(',').next().unwrap().to_owned())
            .collect()
    };
    assert_eq!(heights("[]"), ["5", "4", "3", "2"]);
    assert_eq!(heights("[2]"), ["5", "4"]);
    // Core's `branchLen < nBranchMin` skips before `nCountMax-- < 1` counts.
    assert_eq!(heights("[1, 2]"), ["4"]);
    assert_eq!(heights("[0]"), Vec::<String>::new());
    assert_eq!(heights("[-5, 1]"), Vec::<String>::new());
    let one = call_method(&server, "getchaintips", "[1]").unwrap().write();
    assert_eq!(
        one,
        format!(
            r#"[{{"height":5,"hash":"{}","difficulty":4.656542373906925e-10,"chainwork":"{:064x}","branchlen":0,"forkpoint":"{}","status":"active"}}]"#,
            hash(5),
            12,
            hash(5)
        )
    );
}

pub(crate) fn facts(height: u32) -> HeaderFacts {
    HeaderFacts {
        hash: hash(height as u8),
        header: BlockHeader::new(
            0x2000_0000,
            hash(height.wrapping_sub(1) as u8),
            Default::default(),
            1_296_688_602,
            0x207f_ffff,
            2,
        ),
        height,
        confirmations: 1,
        median_time_past: 1_296_688_601,
        chain_work: format!("{:064x}", 2),
        n_tx: 1,
        next: None,
        chainlock: false,
    }
}

#[test]
fn getblockheader_is_cores_blockheader_to_json() {
    let (server, live) = live_server(1);
    let arg = format!(r#"["{HASH_7}"]"#);
    assert_eq!(
        method_err(&server, "getblockheader", &arg),
        reply(RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
    );
    let mut f = facts(1);
    f.next = Some(hash(2));
    f.confirmations = 2;
    f.chainlock = true;
    live.lock().unwrap().facts = Some(f.clone());
    let json = call_method(&server, "getblockheader", &arg).unwrap().write();
    assert_eq!(
        json,
        format!(
            concat!(
                r#"{{"hash":"{}","confirmations":2,"height":1,"version":536870912,"versionHex":"20000000","#,
                r#""merkleroot":"{}","time":1296688602,"mediantime":1296688601,"nonce":2,"bits":"207fffff","#,
                r#""difficulty":4.656542373906925e-10,"chainwork":"{:064x}","nTx":1,"previousblockhash":"{}","#,
                r#""nextblockhash":"{}","chainlock":true}}"#
            ),
            hash(1),
            f.header.merkle_root(),
            2,
            hash(0),
            hash(2)
        )
    );
    // Genesis has no previous block; the tip no next one.
    live.lock().unwrap().facts = Some(facts(0));
    let json = call_method(&server, "getblockheader", &arg).unwrap().write();
    assert!(!json.contains("previousblockhash") && !json.contains("nextblockhash"), "{json}");
    // `verbose = false`: the 80 serialized bytes.
    let hex = call_method(&server, "getblockheader", &format!(r#"["{HASH_7}", false]"#)).unwrap();
    let hex = hex.get_str().unwrap();
    assert_eq!(hex.len(), 160);
    assert!(hex.starts_with("00000020"), "{hex}");
    // A non-bool `verbose` is the argument check's type error.
    assert_eq!(
        method_err(&server, "getblockheader", &format!(r#"["{HASH_7}", 1]"#)).0,
        RPC_TYPE_ERROR
    );
}

fn utxo(hashed: bool) -> TxOutSetInfo {
    let mut h = [0; 32];
    h[0] = 0xab;
    TxOutSetInfo {
        best_block: hash(9),
        height: 9,
        stats: UtxoSetStats {
            transactions: 9,
            txouts: 10,
            bogosize: 750,
            total_amount: Some(450_000_000_001),
            hash: hashed.then_some(h),
        },
        disk_size: 1234,
        #[cfg(feature = "test-hooks")]
        livecopy_counters: None,
    }
}

/// Core's `gettxoutsetinfo` without coinstatsindex: the hash type's field (printed as
/// `GetHex`), `transactions` and `disk_size`, and the index-only arguments refused.
// Core: rpc/blockchain.cpp:1229-1326
#[test]
fn gettxoutsetinfo_reports_the_coins_at_their_best_block() {
    let (server, live) = live_server(10);
    live.lock().unwrap().utxo = Some(Ok(utxo(true)));
    let json = call_method(&server, "gettxoutsetinfo", "[]").unwrap().write();
    assert_eq!(
        json,
        format!(
            concat!(
                r#"{{"height":9,"bestblock":"{}","txouts":10,"bogosize":750,"#,
                r#""hash_serialized_2":"{}ab","total_amount":4500.00000001,"transactions":9,"#,
                r#""disk_size":1234}}"#
            ),
            hash(9),
            "00".repeat(31)
        )
    );
    let muhash = call_method(&server, "gettxoutsetinfo", r#"["muhash"]"#).unwrap().write();
    assert!(muhash.contains(r#""muhash":""#) && !muhash.contains("hash_serialized_2"), "{muhash}");
    live.lock().unwrap().utxo = Some(Ok(utxo(false)));
    let none = call_method(&server, "gettxoutsetinfo", r#"["none", null, false]"#).unwrap().write();
    assert!(!none.contains("muhash") && !none.contains("hash_serialized"), "{none}");
    assert_eq!(live.lock().unwrap().calls, ["utxo HashSerialized", "utxo MuHash", "utxo None"]);

    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["sha256"]"#),
        reply(RPC_INVALID_PARAMETER, "'sha256' is not a valid hash_type")
    );
    for params in [r#"["muhash", 5]"#, r#"["none", "00"]"#, r#"[null, 0]"#] {
        assert_eq!(
            method_err(&server, "gettxoutsetinfo", params),
            reply(RPC_INVALID_PARAMETER, "Querying specific block heights requires coinstatsindex"),
            "{params}"
        );
    }
    live.lock().unwrap().utxo = None;
    assert_eq!(
        method_err(&server, "gettxoutsetinfo", "[]"),
        reply(RPC_INTERNAL_ERROR, "Unable to read UTXO set")
    );
    // An interrupted scan is Core's `RpcInterruptionPoint` throw.
    live.lock().unwrap().utxo = Some(Err(TxOutSetError::Interrupted));
    assert_eq!(
        method_err(&server, "gettxoutsetinfo", "[]"),
        reply(RPC_CLIENT_NOT_CONNECTED, "Shutting down")
    );
    let scans = live.lock().unwrap().calls.iter().filter(|c| c.starts_with("utxo")).count();
    assert_eq!(scans, 5, "no scan for a refused argument");
    // The hash type is parsed before the chainman is reached.
    let unloaded = unloaded_server();
    assert_eq!(method_err(&unloaded, "gettxoutsetinfo", r#"["x"]"#).0, RPC_INVALID_PARAMETER);
    assert_eq!(
        method_err(&unloaded, "gettxoutsetinfo", "[]"),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
}

fn block_at(n: u8, height: u32, prev: Option<u8>, active: bool) -> (TxOutBlock, bool) {
    (
        TxOutBlock {
            hash: hash(n),
            height,
            prev: prev.map(hash),
        },
        active,
    )
}

/// Cumulative stats marked by `mark`, so a later block's deltas are `mark` minus the previous.
fn marked(mark: i64) -> CoinStatsSnapshot {
    let mut muhash = [0; 32];
    muhash[0] = u8::try_from(mark).unwrap_or(0);
    CoinStatsSnapshot {
        muhash,
        txouts: u64::try_from(mark).unwrap_or(0),
        bogo_size: u64::try_from(mark).unwrap_or(0) * 75,
        total_amount: mark * 100_000_000,
        total_unspendable: mark * 1_000_000,
        prevout_spent: mark * 100,
        coinbase: mark * 500_000_000,
        new_outputs_ex_coinbase: mark * 200,
        unspendables_genesis: 5_000_000_000,
        unspendables_scripts: mark * 10,
        unspendables_unclaimed_rewards: mark * 7,
    }
}

fn index_of(rows: Vec<(u8, u32, i64)>, synced: bool, best: u32) -> StatsIndex {
    StatsIndex {
        synced,
        best_height: best,
        rows: rows.into_iter().map(|(n, height, mark)| (hash(n), height, marked(mark))).collect(),
    }
}

fn dash(duffs: i64) -> String {
    crate::peers::amount(duffs).write()
}

/// Every call flushes once: before the index answers, before each `hash_or_height` `-8`, before
/// the syncing error, and, on a call that scans, in the scan's own flush and nowhere else.
// Core: v24.0.2 src/rpc/blockchain.cpp:1238 ForceFlushStateToDisk
#[test]
fn gettxoutsetinfo_flushes_before_the_answer_and_the_rejections() {
    let (server, live) = live_server(3);
    {
        let mut g = live.lock().unwrap();
        g.tip_height = 2;
        g.blocks = vec![
            block_at(0, 0, None, true),
            block_at(1, 1, Some(0), true),
            block_at(2, 2, Some(1), true),
        ];
        g.utxo = Some(Ok(utxo(true)));
    }
    let take = || std::mem::take(&mut live.lock().unwrap().calls);

    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["muhash", 1]"#),
        reply(RPC_INVALID_PARAMETER, "Querying specific block heights requires coinstatsindex")
    );
    assert_eq!(take(), ["flush"]);

    live.lock().unwrap().stats = Some(index_of(vec![(0, 0, 0), (1, 1, 3), (2, 2, 5)], true, 2));
    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["hash_serialized_2", 1]"#),
        reply(
            RPC_INVALID_PARAMETER,
            "hash_serialized_2 hash type cannot be queried for a specific block"
        )
    );
    assert_eq!(take(), ["flush"]);
    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["muhash", 1, false]"#),
        reply(
            RPC_INVALID_PARAMETER,
            "Cannot set use_index to false when querying for a specific block"
        )
    );
    assert_eq!(take(), ["flush"]);

    assert!(call_method(&server, "gettxoutsetinfo", r#"["muhash"]"#).is_ok());
    let indexed = take();
    assert_eq!(indexed.first().map(String::as_str), Some("flush"), "{indexed:?}");
    assert_eq!(indexed.iter().filter(|c| *c == "flush").count(), 1, "{indexed:?}");
    assert!(indexed.iter().all(|c| !c.starts_with("utxo")), "{indexed:?}");

    assert!(call_method(&server, "gettxoutsetinfo", "[]").is_ok());
    assert_eq!(take(), ["height 2", "sync", "utxo HashSerialized"]);
    assert!(call_method(&server, "gettxoutsetinfo", r#"["muhash", null, false]"#).is_ok());
    assert_eq!(take(), ["utxo MuHash"]);

    live.lock().unwrap().stats = Some(index_of(vec![(0, 0, 0), (1, 1, 3)], false, 1));
    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["muhash"]"#),
        reply(
            RPC_INTERNAL_ERROR,
            "Unable to get data because coinstatsindex is still syncing. Current height: 1"
        )
    );
    let syncing_indexed = take();
    assert_eq!(syncing_indexed.first().map(String::as_str), Some("flush"), "{syncing_indexed:?}");
    assert_eq!(syncing_indexed.iter().filter(|c| *c == "flush").count(), 1, "{syncing_indexed:?}");
    assert!(syncing_indexed.iter().all(|c| !c.starts_with("utxo")), "{syncing_indexed:?}");

    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["hash_serialized_2"]"#),
        reply(
            RPC_INTERNAL_ERROR,
            "Unable to get data because coinstatsindex is still syncing. Current height: 1"
        )
    );
    let syncing_scan = take();
    assert_eq!(syncing_scan.iter().filter(|c| *c == "flush").count(), 1, "{syncing_scan:?}");
    assert!(syncing_scan.iter().all(|c| !c.starts_with("utxo")), "{syncing_scan:?}");

    // Syncing, but the tip is at or below the index's best height: falls through to the scan.
    for best in [2, 3] {
        live.lock().unwrap().stats =
            Some(index_of(vec![(0, 0, 0), (1, 1, 3), (2, 2, 5)], false, best));
        assert!(call_method(&server, "gettxoutsetinfo", r#"["hash_serialized_2"]"#).is_ok());
        assert_eq!(take(), ["height 2", "sync", "utxo HashSerialized"], "best {best}");
    }

    live.lock().unwrap().stats = None;
    assert!(call_method(&server, "gettxoutsetinfo", "[]").is_ok());
    assert_eq!(take(), ["utxo HashSerialized"]);
}

/// Core's `-8`s when `hash_or_height` is set, in Core's order, then `ParseHashOrHeight`.
// Core: v24.0.2 src/rpc/blockchain.cpp:1238, :1249-1262, :108-134
#[test]
fn gettxoutsetinfo_rejects_a_specific_block_in_cores_order() {
    let (server, live) = live_server(3);
    let err = |params| method_err(&server, "gettxoutsetinfo", params);
    let assert_flushed_once = |what: &str| {
        let calls = std::mem::take(&mut live.lock().unwrap().calls);
        assert_eq!(calls.first().map(String::as_str), Some("flush"), "{what}: {calls:?}");
        assert_eq!(calls.iter().filter(|c| *c == "flush").count(), 1, "{what}: {calls:?}");
        assert!(
            calls.iter().all(|c| !c.starts_with("utxo") && c != "sync"),
            "{what}: a refused argument scans nothing: {calls:?}"
        );
    };
    // The hash-type check precedes `use_index`, which precedes the parse.
    {
        let mut g = live.lock().unwrap();
        g.stats = Some(index_of(vec![], true, 2));
        g.tip_height = 2;
    }
    assert_eq!(
        err(r#"["hash_serialized_2", 1, false]"#),
        reply(
            RPC_INVALID_PARAMETER,
            "hash_serialized_2 hash type cannot be queried for a specific block"
        )
    );
    assert_flushed_once("hash_serialized_2");
    assert_eq!(
        err(r#"["muhash", -1, false]"#),
        reply(
            RPC_INVALID_PARAMETER,
            "Cannot set use_index to false when querying for a specific block"
        )
    );
    assert_flushed_once("use_index=false");
    assert_eq!(
        err(r#"["none", -3]"#),
        reply(RPC_INVALID_PARAMETER, "Target block height -3 is negative")
    );
    assert_flushed_once("negative height");
    assert_eq!(
        err(r#"["muhash", 9]"#),
        reply(RPC_INVALID_PARAMETER, "Target block height 9 after current tip 2")
    );
    assert_flushed_once("height after tip");
    assert_eq!(
        err(r#"["muhash", "00"]"#),
        reply(RPC_INVALID_PARAMETER, "hash_or_height must be of length 64 (not 2, for '00')")
    );
    assert_flushed_once("short hash");
    let unknown = "11".repeat(32);
    assert_eq!(
        err(&format!(r#"["muhash", "{unknown}"]"#)),
        reply(RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
    );
    assert_flushed_once("unknown block");
}

/// The index answer, the syncing error (including `hash_serialized_2` at the tip), and the scan
/// that remains when the index is not used.
// Core: v24.0.2 src/rpc/blockchain.cpp:1156-1163, :1264-1318
#[test]
fn gettxoutsetinfo_answers_from_the_coinstats_index() {
    let (server, live) = live_server(3);
    let chain = [
        block_at(0, 0, None, true),
        block_at(1, 1, Some(0), true),
        block_at(2, 2, Some(1), true),
        block_at(4, 2, Some(3), false),
    ];
    {
        let mut g = live.lock().unwrap();
        g.tip_height = 2;
        g.blocks = chain.to_vec();
        g.stats =
            Some(index_of(vec![(0, 0, 0), (1, 1, 3), (2, 2, 5), (3, 1, 1), (4, 2, 8)], true, 2));
        g.utxo = Some(Ok(utxo(true)));
    }
    let call = |params: &str| call_method(&server, "gettxoutsetinfo", params).unwrap().write();
    let tip = call(r#"["muhash"]"#);
    let by_height = call(r#"["muhash", 2]"#);
    assert_eq!(tip, by_height, "the omitted target is the tip");
    let amount = |mark: i64| dash(mark * 100_000_000);
    let unspendable = |mark: i64| dash(mark * 1_000_000);
    let delta = |mark: i64, scale: i64| dash((5 - mark) * scale);
    let muhash = "00".repeat(31) + "05";
    let want = format!(
        concat!(
            r#"{{"height":2,"bestblock":"{}","txouts":5,"bogosize":375,"muhash":"{}"#,
            r#"","total_amount":{},"total_unspendable_amount":{},"block_info":{{"prevout_spent":{},"#,
            r#""coinbase":{},"new_outputs_ex_coinbase":{},"unspendable":{},"unspendables":{{"#,
            r#""genesis_block":{},"scripts":{},"unclaimed_rewards":{}}}}}}}"#
        ),
        hash(2),
        muhash,
        amount(5),
        unspendable(5),
        delta(3, 100),
        delta(3, 500_000_000),
        delta(3, 200),
        delta(3, 1_000_000),
        dash(0),
        delta(3, 10),
        delta(3, 7),
    );
    assert_eq!(tip, want);
    assert!(!tip.contains("transactions") && !tip.contains("disk_size"), "{tip}");

    let none = call(r#"["none", 2]"#);
    assert!(
        none.starts_with(&format!(
            r#"{{"height":2,"bestblock":"{}","txouts":5,"bogosize":375,"total_amount":"#,
            hash(2)
        )),
        "{none}"
    );
    assert!(!none.contains("muhash") && !none.contains("hash_serialized"), "{none}");

    let genesis = call(r#"["muhash", 0]"#);
    assert!(
        genesis.contains(r#""height":0,"#)
            && genesis.contains(&format!(
                r#""unspendable":{},"unspendables":{{"genesis_block":{},"scripts":0.00000000,"unclaimed_rewards":0.00000000"#,
                dash(0),
                dash(5_000_000_000)
            )),
        "height 0 deltas are the entry itself: {genesis}"
    );

    let stale = call(&format!(r#"["muhash", "{}"]"#, hash(4)));
    assert!(stale.contains(&format!(r#""bestblock":"{}","txouts":8"#, hash(4))), "{stale}");
    let parent = |scale: i64| dash((8 - 1) * scale);
    assert!(
        stale.contains(&format!(
            concat!(
                r#""block_info":{{"prevout_spent":{},"coinbase":{},"new_outputs_ex_coinbase":{},"#,
                r#""unspendable":{},"unspendables":{{"genesis_block":{},"scripts":{},"unclaimed_rewards":{}}}}}"#
            ),
            parent(100),
            parent(500_000_000),
            parent(200),
            parent(1_000_000),
            dash(0),
            parent(10),
            parent(7),
        )),
        "deltas against the block's own parent: {stale}"
    );
    assert_ne!(call(r#"["muhash", 2]"#), stale, "a height is the active block");

    // A miss, then a hit whose previous entry misses.
    {
        let mut g = live.lock().unwrap();
        g.calls.clear();
        g.stats = Some(index_of(vec![(2, 2, 5)], true, 2));
    }
    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["muhash", 1]"#),
        reply(RPC_INTERNAL_ERROR, "Unable to read UTXO set")
    );
    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["muhash", 2]"#),
        reply(RPC_INTERNAL_ERROR, "Unable to read UTXO set")
    );
    let lookups: Vec<String> =
        live.lock().unwrap().calls.iter().filter(|c| c.starts_with("lookup")).cloned().collect();
    assert_eq!(
        lookups,
        vec![
            format!("lookup {} 1", hash(1)),
            format!("lookup {} 2", hash(2)),
            format!("lookup {} 1", hash(1)),
        ],
        "the height miss, then the tip hit whose previous entry misses"
    );

    // A reorg between `active_height` and `active_block` used to turn a live height into
    // "Unable to read UTXO set". One read keeps the block.
    live.lock().unwrap().slip_tip = true;
    live.lock().unwrap().stats = Some(index_of(vec![(0, 0, 0), (1, 1, 3), (2, 2, 5)], true, 2));
    live.lock().unwrap().tip_height = 2;
    live.lock().unwrap().blocks = chain.to_vec();
    let held = call(r#"["muhash", 1]"#);
    assert!(
        held.contains(&format!(r#""height":1,"bestblock":"{}""#, hash(1))),
        "the height and the tip are one read: {held}"
    );
    live.lock().unwrap().slip_tip = false;

    // Still syncing: above the index errors, at or below it answers, and `hash_serialized_2`
    // at the tip is checked too.
    live.lock().unwrap().calls.clear();
    live.lock().unwrap().stats = Some(index_of(vec![(0, 0, 0), (1, 1, 3)], false, 1));
    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["muhash"]"#),
        reply(
            RPC_INTERNAL_ERROR,
            "Unable to get data because coinstatsindex is still syncing. Current height: 1"
        )
    );
    assert_eq!(
        method_err(&server, "gettxoutsetinfo", r#"["hash_serialized_2"]"#),
        reply(
            RPC_INTERNAL_ERROR,
            "Unable to get data because coinstatsindex is still syncing. Current height: 1"
        )
    );
    assert!(
        !live.lock().unwrap().calls.iter().any(|c| c.starts_with("utxo")),
        "no scan while behind"
    );
    let early = call(r#"["none", 1]"#);
    assert!(early.contains(r#""height":1,"#), "{early}");

    // `use_index` false, and `hash_serialized_2` once the index has caught up, scan as before.
    live.lock().unwrap().calls.clear();
    live.lock().unwrap().stats = Some(index_of(vec![], true, 2));
    let scanned = call(r#"["muhash", null, false]"#);
    assert!(
        scanned.contains(r#""transactions":9"#) && scanned.contains(r#""disk_size":1234"#),
        "{scanned}"
    );
    assert!(
        !live.lock().unwrap().calls.iter().any(|c| c == "sync"),
        "use_index false waits for nothing"
    );
    let serialized = call(r#"["hash_serialized_2"]"#);
    assert!(
        serialized.contains("hash_serialized_2") && serialized.contains(r#""transactions":9"#),
        "{serialized}"
    );
    assert!(live.lock().unwrap().calls.iter().any(|c| c == "sync"));
}

/// A block of one coinbase on `facts(1)`'s header; with `payload`, the coinbase is a version 3
/// `TRANSACTION_COINBASE` carrying it.
pub(super) fn block(payload: Option<&str>) -> Arc<Block> {
    let mut header = dash_consensus::CoreSerialize::core_serialize(&facts(1).header);
    let mut hex: String = header.drain(..).map(|b| format!("{b:02x}")).collect();
    hex.push_str("01");
    hex.push_str(if payload.is_some() {
        "03000500"
    } else {
        "01000000"
    });
    hex.push_str(&format!("01{}ffffffff0151ffffffff01{}0151", "00".repeat(32), "00".repeat(8)));
    hex.push_str("00000000");
    if let Some(p) = payload {
        hex.push_str(&format!("{:02x}{p}", p.len() / 2));
    }
    Arc::new(crate::mining::decode_hex_blk(&hex).expect("a block"))
}

#[test]
fn getblock_is_cores_block_to_json_over_get_block_checked() {
    let (server, live) = live_server(1);
    let arg = |rest: &str| format!(r#"["{HASH_7}"{rest}]"#);
    for (read, code, message) in [
        (BlockReadError::NotFound, RPC_INVALID_ADDRESS_OR_KEY, "Block not found"),
        (BlockReadError::Pruned, RPC_MISC_ERROR, "Block not available (pruned data)"),
        (BlockReadError::NotOnDisk, RPC_MISC_ERROR, "Block not found on disk"),
    ] {
        live.lock().unwrap().block = Some(Err(read));
        assert_eq!(method_err(&server, "getblock", &arg("")), reply(code, message));
    }
    let b = block(None);
    live.lock().unwrap().block = Some(Ok((facts(1), Arc::clone(&b))));
    // Verbosity 1 (the default, or `true`): the header's JSON, then `size` and the txids.
    let json = call_method(&server, "getblock", &arg("")).unwrap().write();
    assert_eq!(call_method(&server, "getblock", &arg(", true")).unwrap().write(), json);
    assert_eq!(call_method(&server, "getblock", &arg(", 1")).unwrap().write(), json);
    let tail = format!(r#","size":{},"tx":["{}"]}}"#, b.size(), b.txs()[0].txid());
    assert!(json.ends_with(&tail), "{json}");
    let mut want = blockheader_json(&facts(1));
    want.truncate(want.len() - 1);
    assert_eq!(json, format!("{want}{tail}"));
    // Verbosity 0 (or below, or `false`): the block's bytes.
    let bytes: String = dash_consensus::CoreSerialize::core_serialize(&*b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    for v in [", 0", ", -5", ", false"] {
        assert_eq!(call_method(&server, "getblock", &arg(v)).unwrap(), bytes.clone().into(), "{v}");
    }
    // A string verbosity is getInt's type error, as the argument check skips it.
    assert_eq!(
        method_err(&server, "getblock", &arg(r#", "1""#)),
        reply(RPC_TYPE_ERROR, "JSON value of type string is not of expected type number")
    );
    // Verbosity 1 reads no undo data.
    assert!(!live.lock().unwrap().calls.iter().any(|c| c.starts_with("undo")));
    // The hash is parsed first, then the chainman is ensured.
    assert_eq!(
        method_err(&unloaded_server(), "getblock", r#"["00"]"#),
        reply(RPC_INVALID_PARAMETER, "blockhash must be of length 64 (not 2, for '00')")
    );
    assert_eq!(
        method_err(&unloaded_server(), "getblock", &arg("")),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
}

/// The value at `path` (object keys, or array indices as numbers); `Null` where there is none.
pub(crate) fn at(v: &UniValue, path: &str) -> UniValue {
    let mut cur = v.clone();
    for part in path.split('.') {
        cur = match (&cur, part.parse::<usize>()) {
            (UniValue::Arr(items), Ok(i)) => items.get(i).cloned(),
            (UniValue::Obj(entries), _) => {
                entries.iter().find(|(k, _)| k == part).map(|(_, v)| v.clone())
            }
            _ => None,
        }
        .unwrap_or(UniValue::Null);
    }
    cur
}

/// An object's keys, in order.
pub(crate) fn keys(v: &UniValue) -> Vec<String> {
    match v {
        UniValue::Obj(entries) => entries.iter().map(|(k, _)| k.clone()).collect(),
        _ => panic!("not an object: {}", v.write()),
    }
}

/// A spend of a coin with value `in_value`: one input of the vectors' signature and key, one
/// output of `out_value` to a P2PKH script.
pub(super) const SPEND_IN: i64 = 5_000_000_000;
pub(super) const SPEND_OUT: i64 = 4_999_990_000;

pub(crate) fn spend_hex() -> String {
    let sig = "304502207fa7a6d1e0ee81132a269ad84e68d695483745cde8b541e3bf630749894e342a022100c1f7ab20e13e22fb95281a870f3dcf38d782e53023ee313d741ad0cfbc0c509001";
    let key = "03b0da749730dc9b4b1f4a14d6902877a92541f5368778853d9c4a0cb7802dcfb2";
    let script_sig = format!("{:02x}{sig}{:02x}{key}", sig.len() / 2, key.len() / 2);
    format!(
        "0100000001{}00000000{:02x}{script_sig}feffffff01{}1976a914{}88ac00000000",
        "11".repeat(32),
        script_sig.len() / 2,
        hex_le(SPEND_OUT),
        "22".repeat(20),
    )
}

fn hex_le(v: i64) -> String {
    v.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// [`block`]'s coinbase, then `txs` (hex).
pub(crate) fn block_with(txs: &[String]) -> Arc<Block> {
    let base = dash_consensus::CoreSerialize::core_serialize(&*block(None));
    let mut hex: String = base[..80].iter().map(|b| format!("{b:02x}")).collect();
    hex.push_str(&format!("{:02x}", txs.len() + 1));
    hex.extend(base[81..].iter().map(|b| format!("{b:02x}")));
    for tx in txs {
        hex.push_str(tx);
    }
    Arc::new(crate::mining::decode_hex_blk(&hex).expect("a block"))
}

/// One coin per input of the spend.
pub(crate) fn spend_undo(height: u32) -> BlockUndo {
    let script = crate::request::parse_hex(&format!("76a914{}88ac", "33".repeat(20))).unwrap();
    BlockUndo {
        txs: vec![dash_consensus::coins::TxUndo {
            coins: vec![dash_consensus::coins::Coin::new(SPEND_IN, &script, height, true)],
        }],
    }
}

/// Verbosity 2 and 3 read each transaction's `IsLocked` after its `TxToUniv`: `instantlock` is
/// that or the block's chainlock. A read that throws answers as the dispatcher answers Core's
/// `dbwrapper_error`, the coinbase's read before the spend's undo entry; verbosity 0 and 1 read
/// no lock.
// Core: v24.0.2 src/rpc/blockchain.cpp:186-194, src/rpc/server.cpp:540-541
#[test]
fn getblock_reads_each_transactions_lock_after_its_fields() {
    let (server, live) = live_server(1);
    let arg = |v: u8| format!(r#"["{HASH_7}", {v}]"#);
    let b = block_with(&[spend_hex()]);
    let mut f = facts(1);
    live.lock().unwrap().block = Some(Ok((f.clone(), Arc::clone(&b))));
    live.lock().unwrap().undo = Some(spend_undo(7));
    live.lock().unwrap().locked = vec![b.txs()[1].txid()];
    let locks = |json: &UniValue| {
        [0, 1].map(|i| {
            [
                at(json, &format!("tx.{i}.instantlock")),
                at(json, &format!("tx.{i}.instantlock_internal")),
            ]
            .map(|v| v.write())
        })
    };
    for v in [2, 3] {
        let json = call_method(&server, "getblock", &arg(v)).unwrap();
        assert_eq!(locks(&json), [["false", "false"], ["true", "true"]], "{v}");
    }
    f.chainlock = true;
    live.lock().unwrap().block = Some(Ok((f, Arc::clone(&b))));
    let json = call_method(&server, "getblock", &arg(2)).unwrap();
    assert_eq!(locks(&json), [["true", "false"], ["true", "true"]]);

    const THROWN: &str = "Fatal LevelDB error: Corruption: bad block";
    live.lock().unwrap().lock_fault = Some(THROWN.into());
    let thrown = Err(RpcError::new(RPC_MISC_ERROR, THROWN));
    for v in [2, 3] {
        assert_eq!(call_method(&server, "getblock", &arg(v)), thrown, "{v}");
    }
    for v in [0, 1] {
        assert!(call_method(&server, "getblock", &arg(v)).is_ok(), "{v}");
    }
    live.lock().unwrap().undo = Some(BlockUndo {
        txs: vec![],
    });
    assert_eq!(call_method(&server, "getblock", &arg(2)), thrown);
}

#[test]
fn getblock_verbosity_2_and_3_print_each_tx_with_its_undo() {
    let (server, live) = live_server(1);
    let arg = |rest: &str| format!(r#"["{HASH_7}"{rest}]"#);
    let b = block_with(&[spend_hex()]);
    let mut f = facts(1);
    f.chainlock = true;
    live.lock().unwrap().block = Some(Ok((f.clone(), Arc::clone(&b))));
    live.lock().unwrap().undo = Some(spend_undo(7));
    let p = tx_json();
    let tx_obj = |i: usize, verbosity, undo: Option<&dash_consensus::coins::TxUndo>| {
        let mut o = crate::core_write::tx_to_univ(
            &b.txs()[i],
            None,
            true,
            undo,
            verbosity,
            None,
            &p,
            dash_consensus::BlsCtx::BASIC,
        )
        .unwrap();
        // Not `IsLocked`: `instantlock` is the block's ChainLock.
        o.push_kv_end("instantlock", true.into());
        o.push_kv_end("instantlock_internal", false.into());
        o
    };
    let undo = spend_undo(7);
    for (v, verbosity) in [
        (", 2", crate::core_write::TxVerbosity::Details),
        (", 3", crate::core_write::TxVerbosity::DetailsAndPrevout),
        (", 9", crate::core_write::TxVerbosity::DetailsAndPrevout),
    ] {
        live.lock().unwrap().calls.clear();
        let json = call_method(&server, "getblock", &arg(v)).unwrap();
        let mut txs = UniValue::new_array();
        // The coinbase has no undo data; the spend reads the block's first `TxUndo`.
        txs.push_back(tx_obj(0, verbosity, None));
        txs.push_back(tx_obj(1, verbosity, Some(&undo.txs[0])));
        let mut want = super::blockheader_to_json(&f);
        want.push_kv_end("size", i64::from(b.size()).into());
        want.push_kv_end("tx", txs);
        assert_eq!(json.write(), want.write(), "{v}");
        assert_eq!(
            live.lock().unwrap().calls,
            [format!("block {HASH_7}"), format!("undo {}", f.hash)]
        );
        assert_eq!(at(&json, "tx.1.fee").write(), "0.00010000", "{v}");
        assert_eq!(!at(&json, "tx.1.vin.0.prevout").is_null(), v != ", 2", "{v}");
    }
    let prevout =
        at(&call_method(&server, "getblock", &arg(", 3")).unwrap(), "tx.1.vin.0.prevout").write();
    assert_eq!(
        prevout,
        format!(
            r#"{{"generated":true,"height":7,"value":50.00000000,"scriptPubKey":{}}}"#,
            crate::core_write::script_to_univ(
                &crate::request::parse_hex(&format!("76a914{}88ac", "33".repeat(20))).unwrap(),
                true,
                true,
                &p.key_io
            )
            .write()
        )
    );
    // TxToUniv's key order, then blockToJSON's two InstantSend keys.
    let json = call_method(&server, "getblock", &arg(", 3")).unwrap();
    assert_eq!(
        keys(&at(&json, "tx.1")),
        [
            "txid",
            "version",
            "type",
            "size",
            "locktime",
            "vin",
            "vout",
            "fee",
            "hex",
            "instantlock",
            "instantlock_internal"
        ]
    );
    // Without an InstantSend view (SPV mode), verbosity 2 omits both InstantSend keys.
    let no_is = super::format_getblock_result(
        server.control().as_ref(),
        None,
        &f,
        &b,
        2,
        None,
        &p,
        dash_consensus::BlsCtx::BASIC,
    )
    .unwrap();
    assert_eq!(
        keys(&at(&no_is, "tx.1")),
        ["txid", "version", "type", "size", "locktime", "vin", "vout", "hex"]
    );
    assert_eq!(
        keys(&at(&json, "tx.1.vin.0")),
        ["txid", "vout", "scriptSig", "prevout", "sequence"]
    );
    // Undo data short of a spending transaction is `vtxundo.at(i - 1)`'s out_of_range; an entry
    // short of an input fails the same way (D41).
    live.lock().unwrap().undo = Some(BlockUndo {
        txs: vec![],
    });
    assert_eq!(
        method_err(&server, "getblock", &arg(", 2")),
        reply(
            RPC_MISC_ERROR,
            "vector::_M_range_check: __n (which is 0) >= this->size() (which is 0)"
        )
    );
    live.lock().unwrap().undo = Some(BlockUndo {
        txs: vec![dash_consensus::coins::TxUndo {
            coins: vec![],
        }],
    });
    assert_eq!(
        method_err(&server, "getblock", &arg(", 3")),
        reply(
            RPC_MISC_ERROR,
            "vector::_M_range_check: __n (which is 0) >= this->size() (which is 0)"
        )
    );
    // Verbosity 1 reads no undo, so short undo data cannot fail it.
    assert!(call_method(&server, "getblock", &arg("")).is_ok());
    // Without undo data (pruned, or an unreadable record) the block prints without `prevout` and
    // `fee`.
    live.lock().unwrap().undo = None;
    let json = call_method(&server, "getblock", &arg(", 3")).unwrap();
    assert_eq!(
        at(&json, "tx.1").write(),
        tx_obj(1, crate::core_write::TxVerbosity::DetailsAndPrevout, None).write()
    );
    assert!(at(&json, "tx.1.fee").is_null());
    // A coinbase payload `GetTxPayload<CCbTx>` reads whole adds `cbTx`, at every verbosity
    // above 0, after `tx`; the coinbase's own object carries it too.
    let cbtx = format!("0100{}{}", hex_le(7)[..8].to_owned(), "44".repeat(32));
    live.lock().unwrap().block = Some(Ok((facts(1), block(Some(&cbtx)))));
    let want_cbtx =
        format!(r#""cbTx":{{"version":1,"height":7,"merkleRootMNList":"{}"}}}}"#, "44".repeat(32));
    for v in ["", ", 2"] {
        let json = call_method(&server, "getblock", &arg(v)).unwrap().write();
        assert!(json.ends_with(&want_cbtx), "{v}: {json}");
    }
    let json = call_method(&server, "getblock", &arg(", 2")).unwrap();
    assert_eq!(at(&json, "tx.0.cbTx").write(), at(&json, "cbTx").write());
    // A payload with a byte left over is not read: no `cbTx`.
    live.lock().unwrap().block = Some(Ok((facts(1), block(Some(&format!("{cbtx}00"))))));
    let json = call_method(&server, "getblock", &arg("")).unwrap();
    assert!(at(&json, "cbTx").is_null());
    // Each captured CbTx with a ChainLock signature prints the same `cbTx`, `bestCLSignature`
    // included, from the block's own read as from the coinbase's cached payload.
    let captured = captured_cbtx_payloads_with_chainlock();
    assert!(!captured.is_empty(), "the capture holds a CbTx with a ChainLock signature");
    for payload in captured {
        live.lock().unwrap().block = Some(Ok((facts(1), block(Some(&payload)))));
        let json = call_method(&server, "getblock", &arg(", 2")).unwrap();
        assert!(!at(&json, "cbTx.bestCLSignature").is_null(), "{payload}");
        assert_eq!(at(&json, "cbTx").write(), at(&json, "tx.0.cbTx").write(), "{payload}");
    }
}

/// The extra payloads of the CbTxs with a ChainLock signature in the `decoderawtransaction`
/// capture (`tests/data/txtouniv`), as hex.
fn captured_cbtx_payloads_with_chainlock() -> Vec<String> {
    use std::io::BufRead as _;
    let path = format!(
        "{}/tests/data/txtouniv/decoderawtransaction-v24.0.0-rc.4.jsonl.gz",
        env!("CARGO_MANIFEST_DIR")
    );
    let file = std::fs::File::open(path).expect("the capture");
    let mut payloads = Vec::new();
    for line in std::io::BufReader::new(flate2::read::GzDecoder::new(file)).lines() {
        let row = UniValue::read(line.unwrap().as_bytes()).expect("a JSON line");
        let UniValue::Obj(fields) = &row else {
            panic!("an object")
        };
        let hex = fields.iter().find(|(k, _)| k == "hex").unwrap().1.get_str().unwrap().to_owned();
        let tx = crate::mining::decode_hex_tx(&hex).expect("a captured transaction");
        let Some(Ok(decoded)) = tx.payload() else {
            continue;
        };
        if decoded.is_complete() && decoded.best_cl_signature().is_some() {
            payloads.push(tx.raw().extra_payload().iter().map(|b| format!("{b:02x}")).collect());
        }
    }
    payloads
}

/// [`blockheader_to_json`]'s text for `f`.
fn blockheader_json(f: &HeaderFacts) -> String {
    super::blockheader_to_json(f).write()
}

/// [`live_server`] with `scantxoutset` registered on regtest's key parameters; with `loaded`
/// false, before the chain loads.
pub(super) fn scan_server(loaded: bool) -> (Arc<RpcServer>, Arc<Mutex<Live>>) {
    let live = Arc::new(Mutex::new(Live::default()));
    let chain = Arc::new(LiveChain {
        len: 1,
        live: loaded.then(|| Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    super::register_scan_commands(&server, chain as _, crate::testutil::regtest());
    server.start();
    server.set_warmup_finished();
    (server, live)
}

/// A version-3 asset unlock with no inputs or outputs whose `quorumSig` is `sig` (hex).
fn unlock_hex(sig: &str) -> String {
    let payload =
        format!("01{}{}{}{}{sig}", "07".repeat(8), "08".repeat(4), "09".repeat(4), "11".repeat(32));
    format!("03000900000000000000{:02x}{payload}", payload.len() / 2)
}

/// The basic encoding of one BLS signature, then its legacy encoding, as hex.
fn basic_and_legacy_sig() -> (String, String) {
    use dash_pkc::bls::{BlsCtx, BlsGlobalSig, BlsScIetf, BlsSchemeKind, BlsSecretKey};
    let key = BlsSecretKey::<BlsScIetf>::from_ikm(&[7; 32]).expect("a key");
    let basic = key.sign_message(b"bl-701").to_bytes();
    let legacy =
        BlsGlobalSig::decode(&basic).unwrap().get(BlsCtx::BASIC).to_bytes(BlsSchemeKind::Legacy);
    (crate::descriptor::hex(&basic), crate::descriptor::hex(&legacy))
}

/// RP1a D68 (BL-701): getblock 2 and 3 and getspecialtxes 2 print the process-flag BLS fields
/// under the published flag, never the queried block's own rule: a block at height 20 (V19
/// active at 1, so its own rule is basic) prints an asset unlock's basic `quorumSig` as zeros
/// and its legacy one as itself while the flag is legacy, and the reverse while it is basic.
/// Zeros print as zeros under both; bytes canonical in neither scheme print no payload.
// Core: rpc/blockchain.cpp:180-195, :2540-2552; evo/core_write.cpp:130
#[test]
fn the_block_commands_print_bls_fields_under_the_published_flag() {
    let (basic, legacy) = basic_and_legacy_sig();
    let zeros = "0".repeat(192);
    let neither = "ff".repeat(96);
    let b = block_with(&[
        unlock_hex(&basic),
        unlock_hex(&legacy),
        unlock_hex(&zeros),
        unlock_hex(&neither),
    ]);
    let undo = BlockUndo {
        txs: vec![
            dash_consensus::coins::TxUndo {
                coins: Vec::new()
            };
            4
        ],
    };
    let arg = |rest: &str| format!(r#"["{HASH_7}"{rest}]"#);
    let sig = |v: &UniValue, path: &str| at(v, path).get_str().unwrap().to_owned();
    for (flag, printed) in [
        (dash_consensus::BlsCtx::LEGACY, [&zeros, &legacy]),
        (dash_consensus::BlsCtx::BASIC, [&basic, &zeros]),
    ] {
        let (server, live) = live_server(21);
        let (specialtx, special) = rp1b_1c_server(true);
        for l in [&live, &special] {
            let mut l = l.lock().unwrap();
            l.bls = Some(flag);
            l.block = Some(Ok((facts(20), Arc::clone(&b))));
            l.undo = Some(undo.clone());
        }
        for v in [", 2", ", 3"] {
            let json = call_method(&server, "getblock", &arg(v)).unwrap();
            for (i, want) in [(1, printed[0]), (2, printed[1]), (3, &zeros)] {
                let path = format!("tx.{i}.assetUnlockTx.quorumSig");
                assert_eq!(&sig(&json, &path), want, "{flag:?} getblock{v} {path}");
            }
            assert!(at(&json, "tx.4.assetUnlockTx").is_null(), "{flag:?} getblock{v}");
        }
        let json = call_method(&specialtx, "getspecialtxes", &arg(", -1, 10, 0, 2")).unwrap();
        for (i, want) in [(0, printed[0]), (1, printed[1]), (2, &zeros)] {
            let path = format!("{i}.assetUnlockTx.quorumSig");
            assert_eq!(&sig(&json, &path), want, "{flag:?} getspecialtxes {path}");
        }
        assert!(at(&json, "3.assetUnlockTx").is_null(), "{flag:?} getspecialtxes");
    }
}

/// [`live_server`] with RP1b-1c's commands: `getspecialtxes`, `gettxoutproof` and
/// `verifytxoutproof`; with `loaded` false, before the chain loads.
pub(super) fn rp1b_1c_server(loaded: bool) -> (Arc<RpcServer>, Arc<Mutex<Live>>) {
    specialtx_server(loaded, super::no_spent())
}

struct NoTxLookup;

impl crate::indexes::TxLookup for NoTxLookup {
    fn txindex_ready(&self) -> Option<bool> {
        None
    }
    fn get_transaction(
        &self,
        _: Option<&BlockHash>,
        _: &dash_primitives::TxHash,
    ) -> Option<crate::indexes::RetrievedTx> {
        unreachable!("no txindex lookup without txindex")
    }
    fn find_tx(
        &self,
        _: &dash_primitives::TxHash,
    ) -> Option<(Arc<dash_primitives::Transaction>, BlockHash)> {
        unreachable!("no txindex lookup without txindex")
    }
    fn summaries(&self) -> Vec<crate::indexes::IndexSummary> {
        Vec::new()
    }
    fn block_filter(
        &self,
        _: Option<&str>,
        _: Option<&BlockHash>,
    ) -> crate::indexes::BlockFilterRead {
        unreachable!("no block filter here")
    }
    fn filter_headers(
        &self,
        _: &str,
        _: &[BlockHash],
    ) -> Result<crate::indexes::FilterHeaders, crate::indexes::BlockFilterRead> {
        unreachable!("no REST here")
    }
}

/// [`rp1b_1c_server`] over `spent`.
pub(super) fn specialtx_server(
    loaded: bool,
    spent: super::SpentSeams,
) -> (Arc<RpcServer>, Arc<Mutex<Live>>) {
    let live = Arc::new(Mutex::new(Live::default()));
    let chain = Arc::new(LiveChain {
        len: 1,
        live: loaded.then(|| Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    super::register_specialtx_commands(
        &server,
        Arc::clone(&chain) as _,
        tx_json(),
        Arc::clone(&chain) as _,
        spent,
    );
    super::register_txoutproof_commands(&server, chain, Arc::new(NoTxLookup));
    server.start();
    server.set_warmup_finished();
    (server, live)
}

/// A `gettxoutproof`/`verifytxoutproof` server with a caller-supplied [`TxLookup`].
pub(super) fn txoutproof_server(
    loaded: bool,
    live: Arc<Mutex<Live>>,
    lookup: Arc<dyn crate::indexes::TxLookup>,
) -> Arc<RpcServer> {
    let chain = Arc::new(LiveChain {
        len: 1,
        live: loaded.then(|| Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    super::register_txoutproof_commands(&server, chain, lookup);
    server.start();
    server.set_warmup_finished();
    server
}

/// A `verifyislock` server on a chain of `len` blocks (0 = no tip) and a caller-supplied
/// [`TxLookup`].
pub(super) fn verifyislock_server(
    len: i32,
    loaded: bool,
    live: Arc<Mutex<Live>>,
    lookup: Arc<dyn crate::indexes::TxLookup>,
) -> Arc<RpcServer> {
    let chain = Arc::new(LiveChain {
        len,
        live: loaded.then(|| Arc::clone(&live)),
    });
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    super::register_verifyislock_command(&server, chain, lookup);
    server.start();
    server.set_warmup_finished();
    server
}
