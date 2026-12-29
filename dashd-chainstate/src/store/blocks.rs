//! V's block files over ST2's (CH2b b4 M2, D-CH1-3): Core's `SaveBlockToDisk`,
//! `ReadBlockFromDisk` and `LoadBlockIndexDB`'s file check on the node's one [`GuardedFiles`],
//! which the flush and the connector's undo writes share. A stored block index then names blk
//! files that exist, and a restart that finds them loads (BL-127).

use std::sync::Arc;

use dash_chain::FlatFilePos as IndexPos;
use dash_consensus::coins::BlockUndo;
use dash_consensus::pow::{PowParams, check_proof_of_work};
use dash_consensus::primitives::{Block, BlockHash, core_bytes, decode_block};
use dash_num::CompactTarget;
use dashd_store::flatfile::{BlockFileReader, BlockFiles, FlatFileError, FlatFilePos, FlatFs};

use super::{AbortSink, GuardedFiles};
use crate::flush::{Kept, kept, latched_fatal};
use crate::recovery::{block_decode_line, block_read_line};

// Core: node/blockstorage.cpp:872 at v24.0.0 (SaveBlockToDisk's AbortNode for WriteBlockToDisk)
const WRITE_BLOCK_FAILED: &str = "Failed to write block";
// Core: node/blockstorage.cpp:718 at v24.0.0 (FindBlockPos)
const DISK_SPACE_LOW: &str = "Disk space is too low!";

/// The node's block files as V reads and writes them ([`chain::BlockFiles`]).
///
/// [`chain::BlockFiles`]: crate::chain::BlockFiles
pub struct NodeBlockFiles<F: FlatFs> {
    files: Arc<GuardedFiles<F>>,
    /// V's reads, which its read-ahead shares (CH4-4).
    read: Arc<BlockRead<F>>,
    /// The node's `AbortNode`, for a failed write: the guard latches it and leaves the report
    /// to its caller.
    abort: Arc<dyn AbortSink>,
}

/// The block files' reads: `ReadBlockFromDisk` on V or on its read-ahead's thread (CH4-4).
struct BlockRead<F: FlatFs> {
    reader: BlockFileReader<F>,
    /// `ReadBlockFromDisk`'s `CheckProofOfWork`.
    pow: PowParams,
}

impl<F: FlatFs> NodeBlockFiles<F> {
    pub fn new(files: Arc<GuardedFiles<F>>, pow: PowParams, abort: Arc<dyn AbortSink>) -> Self {
        let reader = files.read(BlockFiles::reader);
        Self {
            files,
            read: Arc::new(BlockRead {
                reader,
                pow,
            }),
            abort,
        }
    }

    // Core: v24.0.0 node/blockstorage.cpp:662-727 FindBlockPos, :580-608 FlushUndoFile and
    // FlushBlockFile, :751-774 WriteBlockToDisk; flatfile.cpp:56-80 FlatFileSeq::Allocate
    /// Core's report of a failed `SaveBlockToDisk`, whose null position it then returns (D62);
    /// for Core's exception, `AcceptBlock`'s "System error" (`v:4854-4855` at v24.0.0), the
    /// exception's text instead. Its text is [`save_abort_text`]'s, which the guard latched. A
    /// failure the latch held already was reported by whoever tripped it.
    fn save_failed(&self, e: &FlatFileError) -> Option<String> {
        let text = save_abort_text(e);
        match e {
            FlatFileError::Failed => {}
            // node/blockstorage.cpp:716-719, then :867 at v24.0.0
            FlatFileError::NoSpace => {
                self.abort.abort_node(&text, Some(DISK_SPACE_LOW));
                tracing::error!("SaveBlockToDisk: FindBlockPos failed");
            }
            // The write's open, and a failed write ST2 cannot tell from it (Core's `AutoFile`
            // exception, which `AcceptBlock` reports as a "System error").
            FlatFileError::Io {
                context: WRITE_BLOCK_FAILED,
                ..
            } => self.write_failed(e, &text),
            // `Allocate`'s own I/O, under its space check's context. An `Open` that fails there
            // logs its line and allocates nothing, and the write's open then fails as above;
            // anything else (the space query, the directory) is an exception, `AcceptBlock`'s
            // "System error" (`validation.cpp:4854-4855` at v24.0.0). The latch holds it, so V's
            // stop would not report it: the report is here, and V's `Err` path takes it from there.
            FlatFileError::Io {
                context: DISK_SPACE_LOW,
                source,
                ..
            } => {
                if e.open_failed().is_some() {
                    log_open_failed(e);
                    self.write_failed(e, &text);
                } else {
                    self.abort.abort_node(&text, None);
                    return Some(source.to_string());
                }
            }
            // FlushBlockFile's node/blockstorage.cpp:602-604 and FlushUndoFile's :583-585 at
            // v24.0.0, at a rollover: their `AbortNode`, whose text is the failure's context. Core
            // goes on to write the block.
            FlatFileError::Io {
                ..
            }
            | FlatFileError::Corrupt {
                ..
            } => self.abort.abort_node(&text, None),
        }
        None
    }

    // Core: node/blockstorage.cpp:754-757, then :872 at v24.0.0
    fn write_failed(&self, e: &FlatFileError, text: &str) {
        log_open_failed(e);
        tracing::error!("WriteBlockToDisk: OpenBlockFile failed");
        self.abort.abort_node(text, None);
    }
}

/// The `AbortNode` text of a failed `SaveBlockToDisk` (`e`), as `save_failed` reports it and the
/// guard latches it (CH3b D221): the space check's, "Failed to write block" for the write and a
/// failed open on its way, `AcceptBlock`'s "System error: …" for `Allocate`'s other I/O, a
/// rollover flush's context, and a corrupt position's error. A refusal latches nothing.
fn save_abort_text(e: &FlatFileError) -> String {
    match e {
        FlatFileError::NoSpace => DISK_SPACE_LOW.to_owned(),
        FlatFileError::Io {
            context: DISK_SPACE_LOW,
            source,
            ..
        } if e.open_failed().is_none() => format!("System error: {source}"),
        FlatFileError::Io {
            context: WRITE_BLOCK_FAILED | DISK_SPACE_LOW,
            ..
        } => WRITE_BLOCK_FAILED.to_owned(),
        FlatFileError::Io {
            context,
            ..
        } => (*context).to_owned(),
        FlatFileError::Failed
        | FlatFileError::Corrupt {
            ..
        } => e.to_string(),
    }
}

// Core (375c64d2317): validation.cpp:5473, node/blockstorage.cpp:429-444
// (ScanAndUnlinkAlreadyPrunedFiles)
/// The startup scan on the node's block files, through their guard: with `have_pruned`, ST2's
/// [`BlockFiles::scan_and_unlink_already_pruned_files`]; without it nothing, as Core's early
/// return. The node's load ([`NodeBlockFiles`]) and the crash model's recovery both run it.
///
/// # Errors
///
/// [`FlatFileError::Failed`] when the guard has latched an earlier failure.
pub fn scan_already_pruned_files<F: FlatFs>(
    files: &GuardedFiles<F>,
    have_pruned: bool,
) -> Result<(), FlatFileError> {
    if !have_pruned {
        return Ok(());
    }
    files.mutate(|f| f.scan_and_unlink_already_pruned_files(true))
}

// Core: v24.0.0 flatfile.cpp:45 FlatFileSeq::Open
/// `FlatFileSeq::Open`'s line for a file that did not open.
fn log_open_failed(e: &FlatFileError) {
    if let Some(path) = e.open_failed() {
        tracing::info!("Unable to open file {}", path.display());
    }
}

fn store_pos(p: IndexPos) -> Option<FlatFilePos> {
    Some(FlatFilePos::new(u32::try_from(p.file).ok()?, p.pos))
}

/// `ReadBlockFromDisk`'s hash check: the entry by its hash, as recovery's (DEC-165(3)).
fn hash_mismatch(hash: &BlockHash, pos: IndexPos) -> String {
    format!(
        "ReadBlockFromDisk(CBlock&, CBlockIndex*): GetHash() doesn't match index for {hash} at {}",
        core_pos(pos)
    )
}

/// Core's `FlatFilePos::ToString`, for a position ST2 has none for.
fn core_pos(p: IndexPos) -> String {
    format!("FlatFilePos(nFile={}, nPos={})", p.file, p.pos)
}

impl<F: FlatFs + 'static> crate::chain::BlockFiles for NodeBlockFiles<F> {
    // Core: node/blockstorage.cpp:853-877 at v24.0.0 SaveBlockToDisk
    fn save_block(
        &mut self,
        block: &Arc<Block>,
        height: u32,
        known: Option<IndexPos>,
    ) -> Result<Option<IndexPos>, String> {
        let known = known
            .map(|p| {
                store_pos(p).ok_or_else(|| format!("a known position in no file: {}", core_pos(p)))
            })
            .transpose()?;
        let bytes = core_bytes(&**block);
        let time = u64::from(block.header().time());
        match self.files.mutate_as(|f| f.save_block(&bytes, height, time, known), save_abort_text) {
            Ok(pos) => Ok(Some(IndexPos {
                file: i32::try_from(pos.file).expect("blk file numbers fit Core's int"),
                pos: pos.pos,
            })),
            Err(e) => self.save_failed(&e).map_or(Ok(None), Err),
        }
    }

    fn refused_by_assert(&self) -> Option<crate::chain::Fatal> {
        // The refusal settled the latch (`GuardedFiles::mutate_as`): its first failure is
        // reported, so this read waits for nothing.
        let first = self.files.latch().tripped_now()?;
        (kept(first) == Kept::Assert).then(|| latched_fatal(first.clone()))
    }

    // Core: node/blockstorage.cpp:808-851 at v24.0.0 ReadBlockFromDisk
    fn read_block(&self, pos: IndexPos, hash: &BlockHash) -> Result<Arc<Block>, String> {
        self.read.read_block(pos, hash, true)
    }

    // Core: node/blockstorage.cpp:808-851 at v24.0.0 ReadBlockFromDisk
    fn read_block_bytes(&self, pos: IndexPos, hash: &BlockHash) -> Result<Vec<u8>, String> {
        let (block, got, stored) = self.read.read_stored(pos, true)?;
        if got != *hash {
            return Err(hash_mismatch(hash, pos));
        }
        Ok(stored.unwrap_or_else(|| dash_consensus::CoreSerialize::core_serialize(&block)))
    }

    // Core: v24.0.0 node/blockstorage.cpp:389-392, flatfile.cpp:35-46
    fn open_block_file(&self, file: i32) -> bool {
        // Core's null position opens nothing, silently.
        let Ok(file) = u32::try_from(file) else {
            return false;
        };
        self.read.reader.open_block_file(file).inspect_err(log_open_failed).is_ok()
    }

    fn current_usage(&self) -> u64 {
        self.files.read(BlockFiles::calculate_current_usage)
    }

    fn scan_already_pruned_files(&mut self, have_pruned: bool) -> Result<(), String> {
        scan_already_pruned_files(&self.files, have_pruned).map_err(|e| e.to_string())
    }

    // Core: node/blockstorage.cpp:543-578 at v24.0.0 UndoReadFromDisk
    fn read_undo(&self, pos: IndexPos, parent: &BlockHash) -> Result<BlockUndo, String> {
        let at = store_pos(pos).ok_or("UndoReadFromDisk: OpenUndoFile failed")?;
        let mut buf = Vec::new();
        self.read
            .reader
            .read_undo_record(at, parent.as_bytes(), &mut buf, |u| u.to_block_undo())
            .map_err(|e| {
                if let Some(path) = e.open_failed() {
                    // Core: v24.0.0 flatfile.cpp:45 FlatFileSeq::Open
                    tracing::info!("Unable to open file {}", path.display());
                }
                format!("UndoReadFromDisk: {e}")
            })
    }

    fn read_ahead(&self) -> Option<Arc<dyn crate::chain::BlockSource>> {
        Some(self.read.clone())
    }
}

impl<F: FlatFs + 'static> NodeBlockFiles<F> {
    /// These files' `ReadBlockFromDisk(block, pos)` for another thread: the block import's read
    /// of an out-of-order child.
    pub fn block_at_pos(&self) -> Arc<dyn crate::chain::BlockAtPos> {
        self.read.clone()
    }
}

impl<F: FlatFs> BlockRead<F> {
    // Core: node/blockstorage.cpp:808-851 at v24.0.0 ReadBlockFromDisk
    /// `ReadBlockFromDisk(block, pos)`, then its check of the entry's hash. `log` logs
    /// `FlatFileSeq::Open`'s line for a file that does not open.
    fn read_block(&self, pos: IndexPos, hash: &BlockHash, log: bool) -> Result<Arc<Block>, String> {
        let (block, got) = self.read_at(pos, log)?;
        if got != *hash {
            return Err(hash_mismatch(hash, pos));
        }
        Ok(Arc::new(block))
    }

    // Core: node/blockstorage.cpp:808-835 at v24.0.0 ReadBlockFromDisk(block, pos)
    /// The block at `pos` and its hash, which passes its own proof of work.
    fn read_at(&self, pos: IndexPos, log: bool) -> Result<(Block, BlockHash), String> {
        self.read_stored(pos, log).map(|(block, got, _)| (block, got))
    }

    /// [`Self::read_at`], with the stored bytes the block decoded from when the decoder matched
    /// them to Core's serialization ([`Decoded::core_bytes`]'s rule): the record up to the
    /// block's end, as Core's deserialization ignores the rest.
    ///
    /// [`Decoded::core_bytes`]: dash_consensus::Decoded::core_bytes
    fn read_stored(
        &self,
        pos: IndexPos,
        log: bool,
    ) -> Result<(Block, BlockHash, Option<Vec<u8>>), String> {
        let at = store_pos(pos).ok_or_else(|| {
            format!("ReadBlockFromDisk: OpenBlockFile failed for {}", core_pos(pos))
        })?;
        let mut bytes = Vec::new();
        self.reader.read_block(at, &mut bytes).map_err(|e| {
            if log {
                log_open_failed(&e);
            }
            block_read_line(at, &e)
        })?;
        let mut rest = &bytes[..];
        let decoded = decode_block(&mut rest).map_err(|e| block_decode_line(at, &e))?;
        let canonical = decoded.wire_is_canonical();
        let block = decoded.into_value();
        let used = bytes.len() - rest.len();
        let got = block.hash();
        if !check_proof_of_work(
            got.as_bytes(),
            CompactTarget::new(block.header().bits()),
            &self.pow,
        ) {
            return Err(format!("ReadBlockFromDisk: Errors in block header at {at}"));
        }
        bytes.truncate(used);
        Ok((block, got, canonical.then_some(bytes)))
    }
}

impl<F: FlatFs> crate::chain::BlockAtPos for BlockRead<F> {
    fn read_block_at(&self, pos: IndexPos) -> Result<Arc<Block>, String> {
        self.read_at(pos, true).map(|(block, _)| Arc::new(block))
    }
}

/// The read-ahead's reads log nothing: V's own read of a block they failed logs Core's lines.
impl<F: FlatFs> crate::chain::BlockSource for BlockRead<F> {
    fn read_block(&self, pos: IndexPos, hash: &BlockHash) -> Result<Arc<Block>, String> {
        BlockRead::read_block(self, pos, hash, false)
    }
}

#[cfg(test)]
mod tests {
    use dash_consensus::header::HeaderParams;
    use dash_params::{ChainParamsBuilder, Network, Release};
    use dashd_store::flatfile::{BlockFilesConfig, BlockFilesState, OsFs};

    use super::*;
    use crate::chain::RecordingAbort;
    use crate::store::GlobalFailStop;

    /// D62 (Opus r1 m-5): a `Corrupt` from ST2's save path, as for a damaged stored size, is
    /// reported as an `AbortNode` with ST2's text, and the save is Core's null position.
    #[test]
    fn a_corrupt_save_is_an_abort_node_with_its_text() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = BlockFilesConfig::new(dir.path().join("blocks"), [0; 4]);
        let files = BlockFiles::with_fs(Arc::new(OsFs::new()), cfg, BlockFilesState::default());
        let sink = Arc::new(RecordingAbort::default());
        let files = Arc::new(GuardedFiles::new(files, GlobalFailStop::new()));
        let params = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build();
        let params = params.expect("regtest");
        let pow = *HeaderParams::from_chain_params(&params).expect("regtest").pow();
        let node = NodeBlockFiles::new(files, pow, sink.clone());
        let e = FlatFileError::Corrupt {
            what: "block",
            pos: FlatFilePos::new(0, 8),
            detail: "a test's corruption".into(),
        };
        assert_eq!(node.save_failed(&e), None);
        assert_eq!(sink.reports(), [(e.to_string(), None)]);
    }

    /// dashd v24.0.0-rc.4 regtest fixtures (`dashd-rpc/tests/data/txtouniv`): a coinbase with a
    /// version 3 CbTx, which carries a BLS `bestCLSignature`.
    const CBTX_COINBASE: &str = "03000500010000000000000000000000000000000000000000000000000000000000000000ffffffff01\
         6affffffff010065cd1d000000001976a9148708dff2bf8b31363cb4201d179b4714aa7b54a088ac0000\
         0000af030064000000000000000000000000000000000000000000000000000000000000000000000000\
         000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
         000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
         000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
         00000000000000000000";

    /// A ProRegTx version 1: a legacy BLS operator key.
    const PROREG_LEGACY: &str = "03000100013118ec8dedecc1df85567ba6ffae8627dee61109e2ce108a5eff313f4336acd2000000006a\
         47304402202bffee63e2616a64ab4ed80a803f12441f08b87ec132cac65b5f0b2ad4c475ed022071300a\
         baf15f3fcb3771524c6870d1b4d1c12e854cb8c31d6a52ca529864c1e101210274164758f3273c97c631\
         642c6b628a6570aefd47b79e160f79200869a3095452feffffff0122dff505000000001976a914a0a3a7\
         0e79820c4a0b218758d80f0c0e535f65df88ac00000000fd12010100000000003118ec8dedecc1df8556\
         7ba6ffae8627dee61109e2ce108a5eff313f4336acd20200000000000000000000000000ffff7f000001\
         317ed0c0d5104d7e7c7273432d1ed3d7adbadb4ad230806365544526006eae3eb7be11e75788c93401a6\
         37a31e637946dde8f16fccf46840bae5ff7dcf03cb458120abba731885ca010975bbda0991dea4b1280d\
         a8026ee620e2c8001976a9148d3c9fb9eba9d6b81edbfef05b3e04bdf901c63f88ac557e74264f8f1a7f\
         60897807d50e40c9e58ed078d83a1021af566d9cc812c378411fb78289376d0a301137a857c90c1311d7\
         71f4f185c1140f7f0709420498bdc2795d04178b3471207e7ae93add8fc108a3b3ef4730844d902098a4\
         fd2155f52423";

    /// A ProRegTx version 2: a basic BLS operator key.
    const PROREG_BASIC: &str = "030001000115983b6c55854d33c3c26d80c580e8a72445b8af8e8479da2ca68fa699a76ac6010000006a\
         473044022035b4d7c0d43d2e75ffffea3c4038dc8e41312d1e2e9b8155bec1c43f4962c63b02202b9d99\
         956d8b8f997081e22c64d43cf8bdbb1763c3d20fc2405ed8e582ab2f280121036ecb743947fe9de2cbb6\
         1f805df2f8008e59a9e99470fd0eaa9b73f55218e684feffffff0122dff505000000001976a914e82fe1\
         ff9e699615a86daa027734e816803ca85b88ac00000000fd120102000000000015983b6c55854d33c3c2\
         6d80c580e8a72445b8af8e8479da2ca68fa699a76ac60200000000000000000000000000ffff7f000001\
         31839c528acdd2faefe61c4c72fbd77268ef82a45efea57d714f42d37cf35c21462f15490645e6b17871\
         ba7552fba0c184d72a7c7aaff12f4c790b90203f4c2e6c0f01972256a6a7c2bb81f3bc1c2d946e3781ed\
         c643434319a9bc021976a9141c5d1a517cf778cafd5925486d7b7007664d994688acee71808c0f800274\
         7ebe73d44a232d9953c3e5ef5b169905d3225057618406274120cd33c5cc6279fc8042701952abc9622a\
         94a5b349cda2edcb07803441f73371d27410295048cb5a8c710b6d30a4bdc2a798fff1158a7e0d8143db\
         6552c967b651";

    /// A quorum commitment with BLS keys and signatures.
    const QC_FULL: &str = "03000600000000000000fd3d010100b3000000030064c446f3bd442dd2b74ed9ff54dc13984136869a77\
         2611bf3707825e2acd75230c030303038612b6f0633063d1387bead476db263c79fb2ef069f2fb17f44d\
         484eee5dae816076c2a1a1468865a66504c277063aef4e4bb7c6824bb33f4999a89b29732fa73afb5089\
         cc2819f421978a0e7d2c674e9607b870a8ce2b47696a47f70c6063cbf4a56581b7904ef7f8c29d0de3ff\
         fbd2d5b4096dd1614230f31d744a9ed9624f0752f192ee485f53ef06e3dfdb4275ab27d14346544bda5d\
         f54c46f02aa925b7fffea15a246c8f35779e4851a23ffc5082ee4cfb80deb4064b8740fb0abfb477c8e9\
         3338ee0d583ac1f4796794a934bd52cdce7111d8f96638f4e6e25b6995a809f64dfe8148ec626aed69e8\
         828e1ed7ea2daf63379f59d008651b4a551c48de478b934fb08e7544dd15938cce7e0855";

    fn files(dir: &std::path::Path) -> NodeBlockFiles<OsFs> {
        let cfg = BlockFilesConfig::new(dir.join("blocks"), [0; 4]);
        let files = BlockFiles::with_fs(Arc::new(OsFs::new()), cfg, BlockFilesState::default());
        let files = Arc::new(GuardedFiles::new(files, GlobalFailStop::new()));
        NodeBlockFiles::new(files, regtest_pow(), Arc::new(RecordingAbort::default()))
    }

    fn regtest_pow() -> PowParams {
        let params = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build();
        *HeaderParams::from_chain_params(&params.expect("regtest")).expect("pow").pow()
    }

    /// A block of `txs` (hex) whose header passes regtest's proof of work.
    fn block_of(txs: &[&str]) -> Arc<Block> {
        use dash_primitives::BlockHeader;

        let txs: Vec<dash_consensus::TxRef> = txs
            .iter()
            .map(|hex| {
                let bytes: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                let tx = dash_consensus::primitives::decode_tx_exact(&bytes).expect("a tx");
                Arc::new(tx.into_value())
            })
            .collect();
        let header = |merkle, nonce| {
            let base = BlockHeader::default();
            let time = 1_700_000_000;
            dash_consensus::Header::new(BlockHeader::new(
                0x2000_0000,
                base.prev_hash(),
                merkle,
                time,
                0x207f_ffff,
                nonce,
            ))
        };
        let unrooted = Block::new(header(BlockHeader::default().merkle_root(), 0), txs.clone());
        let pow = regtest_pow();
        let header = (0..)
            .map(|nonce| header(unrooted.merkle().0, nonce))
            .find(|h| check_proof_of_work(h.hash().as_bytes(), CompactTarget::new(h.bits()), &pow))
            .expect("a nonce");
        Arc::new(Block::new(header, txs))
    }

    /// The raw read is the stored bytes: on blocks with a CbTx coinbase and BLS-carrying special
    /// transactions it equals `core_serialize` of the decode path's block, and its first 80 bytes
    /// hash to the entry. Another entry's hash gets the decode path's mismatch line, and a
    /// position with no record the reader's error.
    // Core: v24.0.3 src/node/blockstorage.cpp ReadBlockFromDisk
    #[test]
    fn the_raw_read_is_the_stored_bytes_checked_by_its_hash() {
        use dash_consensus::CoreSerialize as _;

        use crate::chain::BlockFiles as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut node = files(dir.path());
        let blocks = [
            block_of(&[CBTX_COINBASE, PROREG_LEGACY, QC_FULL]),
            block_of(&[CBTX_COINBASE, PROREG_BASIC]),
        ];
        let stored: Vec<IndexPos> = (1..)
            .zip(&blocks)
            .map(|(height, block)| node.save_block(block, height, None).unwrap().expect("a pos"))
            .collect();
        for (block, &pos) in blocks.iter().zip(&stored) {
            let raw = node.read_block_bytes(pos, &block.hash()).expect("the bytes");
            let decoded = node.read_block(pos, &block.hash()).expect("the block");
            assert_eq!(raw, decoded.core_serialize());
            assert_eq!(raw, block.core_serialize());
            let hashed = BlockHash::from(dash_consensus::hash::x11(&raw[..80]));
            assert_eq!(hashed, block.hash());
        }
        let other = blocks[1].hash();
        let mismatch = node.read_block_bytes(stored[0], &other).expect_err("another block");
        assert_eq!(
            mismatch,
            format!(
                "ReadBlockFromDisk(CBlock&, CBlockIndex*): GetHash() doesn't match index for \
                 {other} at FlatFilePos(nFile={}, nPos={})",
                stored[0].file, stored[0].pos
            )
        );
        assert_eq!(node.read_block(stored[0], &other).err(), Some(mismatch));
        for pos in [
            IndexPos {
                file: 7,
                pos: 8,
            },
            IndexPos {
                file: -1,
                pos: 0,
            },
        ] {
            let e = node.read_block_bytes(pos, &other).expect_err("no record");
            assert_eq!(node.read_block(pos, &other).err(), Some(e), "{pos:?}");
        }
    }

    /// DEC-2259: a record whose size field runs past its block (Core's `-reindex` accepts one)
    /// reads as the block's bytes alone, as Core's deserialization ignores the rest; a body that
    /// does not decode behind a valid header fails as the decode path does.
    // Core: v24.0.3 src/node/blockstorage.cpp ReadBlockFromDisk, src/validation.cpp:5493-5511
    #[test]
    fn the_raw_read_stops_at_the_block_and_fails_on_a_corrupt_body() {
        use std::io::{Seek as _, SeekFrom, Write as _};

        use dash_consensus::CoreSerialize as _;

        use crate::chain::BlockFiles as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut node = files(dir.path());
        let blocks = [block_of(&[CBTX_COINBASE, PROREG_BASIC]), block_of(&[CBTX_COINBASE])];
        let stored: Vec<IndexPos> = (1..)
            .zip(&blocks)
            .map(|(height, block)| node.save_block(block, height, None).unwrap().expect("a pos"))
            .collect();
        let path = dir.path().join("blocks").join("blk00000.dat");
        let mut file = std::fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
        let size = u32::try_from(blocks[0].core_serialize().len()).unwrap() + 80;
        file.seek(SeekFrom::Start(stored[0].pos - 4)).unwrap();
        file.write_all(&size.to_le_bytes()).unwrap();
        file.seek(SeekFrom::Start(stored[1].pos + 80)).unwrap();
        file.write_all(&[0xff; 9]).unwrap();
        file.sync_all().unwrap();

        let raw = node.read_block_bytes(stored[0], &blocks[0].hash()).expect("the block");
        assert_eq!(raw, blocks[0].core_serialize());
        let decoded = node.read_block(stored[0], &blocks[0].hash()).expect("the block");
        assert_eq!(raw, decoded.core_serialize());

        let corrupt = node.read_block_bytes(stored[1], &blocks[1].hash()).expect_err("corrupt");
        assert!(corrupt.starts_with("ReadBlockFromDisk: Deserialize or I/O error"), "{corrupt}");
        assert_eq!(node.read_block(stored[1], &blocks[1].hash()).err(), Some(corrupt));
    }
}
