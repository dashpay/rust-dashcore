//! The importer and the comparison on a synthetic chain over the probe engine: what a whole import
//! leaves, each refusal, and a crash at each write.

use std::sync::Arc;

use dash_consensus::coins::Coin;
use dash_consensus::primitives::{BlockHeader, Header, MerkleRoot, OutPoint, TxHash};
use dash_dml::codec::{ContextFreeNetInfo, encode_diff_record};
use dash_dml::{MnList, MnListDiffRecord};
use dash_params::{ChainOption, ChainParamsBuilder, Network, Release};
use dashd_store::flatfile::{BlockFilesConfig, OsFs};

use super::compare::{EVO, StateDiff, block_tree, evo, exact, recounted};
use super::evo::counted_from;
use super::*;
use crate::coins::DB_KEY_MAX;
use crate::evo::node::{node_codec, node_net_info};
use crate::flush::NullObserver;
use crate::recovery::ChainstateOpen;
use crate::store::{GlobalFailStop, ProbeEngine, RecordingSink};

type Db = GuardedEngine<ProbeEngine>;
type Rows = Vec<(Vec<u8>, Vec<u8>)>;

const VALID: u32 = Status::VALID_SCRIPTS | Status::HAVE_MASK;
const DUST: i64 = 5_000;

fn db() -> Db {
    GuardedEngine::probe(Arc::new(RecordingSink::default()))
}

/// `db` after a power loss and a restart.
fn restart(db: &Db) -> Db {
    restart_keeping(db, 0)
}

/// [`restart`] when the first `kept` batches written after the markers are on disk too.
fn restart_keeping(db: &Db, kept: usize) -> Db {
    let sink = Arc::new(RecordingSink::default());
    GuardedEngine::new(db.inner().restart_keeping(kept), GlobalFailStop::new(), sink)
}

/// A source: a chain of `TIP + 1` blocks in two files with a stale block at height 2, and coins.
#[derive(Clone)]
struct Source {
    blocks: Vec<(BlockHash, BlockIndexRecord)>,
    files: Vec<(u32, BlockFileInfo)>,
    last_file: Option<u32>,
    tip: BlockHash,
    coins: Rows,
}

const TIP: u32 = 5;
const STALE: usize = TIP as usize + 1;

/// The header of the time `n`, with its proof of work.
fn header(prev: BlockHash, n: u32) -> BlockHeader {
    mined(prev, n, true)
}

fn mined(prev: BlockHash, n: u32, proof: bool) -> BlockHeader {
    let root = MerkleRoot::from([7; 32]);
    (0..)
        .map(|nonce| BlockHeader::new(1, prev, root, 1_400_000_000 + n, 0x207f_ffff, nonce))
        .find(|header| {
            let highest = Header::new(*header).hash().as_bytes()[31];
            if proof {
                highest < 0x7f
            } else {
                highest > 0x7f
            }
        })
        .unwrap()
}

fn record(header: BlockHeader, height: u32, status: u32, file: i32) -> BlockIndexRecord {
    let status = Status(status);
    BlockIndexRecord {
        height,
        status,
        n_tx: 1,
        file: status.has(Status::HAVE_MASK).then_some(file),
        data_pos: status.has(Status::HAVE_DATA).then_some(8 + u64::from(height) * 100),
        undo_pos: status.has(Status::HAVE_UNDO).then_some(8 + u64::from(height) * 50),
        header,
    }
}

fn coin_row(txid: u8, vout: u32, coin: &Coin) -> (Vec<u8>, Vec<u8>) {
    let mut key = [0; DB_KEY_MAX];
    let len = OutPointKey::new(&OutPoint::new(TxHash::from([txid; 32]), vout)).db_key(&mut key);
    (key[..len].to_vec(), coin.serialize())
}

fn source() -> Source {
    let genesis = record(
        header(BlockHash::from([0; 32]), 0),
        0,
        Status::VALID_TRANSACTIONS | Status::HAVE_DATA,
        0,
    );
    let mut blocks = vec![(Header::new(genesis.header).hash(), genesis)];
    for height in 1..=TIP {
        let prev = blocks[height as usize - 1].0;
        let block = record(header(prev, height), height, VALID, i32::from(height > 3));
        blocks.push((Header::new(block.header).hash(), block));
    }
    let stale = record(header(blocks[1].0, 99), 2, Status::VALID_TREE | Status::HAVE_DATA, 0);
    let tip = blocks[TIP as usize].0;
    blocks.push((Header::new(stale.header).hash(), stale));
    let info = |blocks, first, last| BlockFileInfo {
        blocks,
        size: 1_000,
        undo_size: 500,
        height_first: first,
        height_last: last,
        time_first: 1_400_000_000,
        time_last: 1_400_000_099,
    };
    let script = [0x51];
    Source {
        blocks,
        files: vec![(0, info(5, 0, 3)), (1, info(2, 4, 5))],
        last_file: Some(1),
        tip,
        coins: vec![
            coin_row(1, 0, &Coin::new(50 * DUST, &script, 1, true)),
            coin_row(1, 200, &Coin::new(DUST, &script, 3, false)),
            coin_row(2, 1, &Coin::new(0, &script, TIP, false)),
        ],
    }
}

fn import(db: &Db, source: &Source) -> Result<UtxoSetStats> {
    import_with(db, source, BATCH_BYTES)
}

fn import_with(db: &Db, source: &Source, batch_bytes: usize) -> Result<UtxoSetStats> {
    let params = params();
    let mut import = ChainstateImport::begin_with(db, &params, batch_bytes)?;
    for (hash, record) in &source.blocks {
        import.put_block(hash, &record.to_bytes())?;
    }
    for (number, info) in &source.files {
        import.put_file(*number, &encode(info))?;
    }
    if let Some(number) = source.last_file {
        import.set_last_file(number);
    }
    let mut coins = no_evo(import, &source.tip, &source.blocks[0].0)?;
    for (key, value) in &source.coins {
        coins.put_coin(key, value)?;
    }
    let checked = coins.finish();
    assert_eq!((checked.tip(), checked.height()), (&source.tip, TIP));
    let stats = checked.stats().clone();
    checked.commit()?;
    Ok(stats)
}

fn params() -> ChainSetup {
    ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap()
}

/// The evo state of a chain that ends below DIP0003: none.
fn no_evo<'a, E: KvEngine>(
    import: ChainstateImport<'a, E>,
    tip: &BlockHash,
    genesis: &BlockHash,
) -> Result<CoinsImport<'a, E>> {
    let codec = node_codec(node_net_info(import.params, false).unwrap());
    import.evo(tip, genesis, codec)?.finish(&mut NoSource::default())
}

/// A source with no evo rows, and the undo records it was asked to check.
#[derive(Default)]
struct NoSource {
    undo: Vec<(Option<u64>, BlockHash)>,
}

impl EvoSource for NoSource {
    type Error = ImportError;

    fn list_snapshot(&mut self, block: &BlockHash) -> Result<Option<Vec<u8>>> {
        panic!("asked for the list after {block}")
    }

    fn block(&mut self, place: &StoredBlock) -> Result<Vec<u8>> {
        panic!("asked for {place:?}")
    }

    fn check_undo(&mut self, place: &StoredBlock, prev: &BlockHash) -> Result<()> {
        self.undo.push((place.undo_pos, *prev));
        Ok(())
    }
}

fn encode(info: &BlockFileInfo) -> Vec<u8> {
    let mut out = Vec::new();
    info.encode_value(&mut out);
    out
}

fn rows(db: &Db, name: &str) -> Rows {
    db.iter_prefix(cf(name), &[]).map(Result::unwrap).collect()
}

/// The import of `source` stops with an error naming `needle`, and a start then wipes what it
/// wrote and reindexes.
fn refuses(source: &Source, needle: &str) {
    let db = db();
    let err = import(&db, source).unwrap_err().to_string();
    assert!(err.contains(needle), "{err:?} does not name {needle:?}");
    starts_over(&restart(&db), needle);
}

/// A start on `db` empties it and keeps `reindexing`.
fn starts_over(db: &Db, case: &str) {
    let dir = tempfile::tempdir().unwrap();
    let blocks = BlockFilesConfig::new(dir.path(), [0; 4]);
    let opened =
        ChainstateOpen::open(db, Arc::new(OsFs::default()), blocks, &NullObserver).expect(case);
    let want = Meta {
        reindexing: true,
        ..Meta::default()
    };
    assert_eq!(*opened.meta(), want, "{case}");
    for spec in CHAINSTATE_SCHEMA.cfs.iter().filter(|spec| spec.name != "meta") {
        assert!(rows(db, spec.name).is_empty(), "{case}: {}", spec.name);
    }
}

#[test]
fn a_whole_import_is_the_rows_the_tip_and_no_marker() {
    let (db, source) = (db(), source());
    let stats = import(&db, &source).unwrap();
    let db = restart(&db);
    let want = Meta {
        tip: Some(source.tip),
        evo_tip: Some(source.tip),
        last_file: 1,
        ..Meta::default()
    };
    assert_eq!(Meta::read(&db).unwrap(), want);
    assert_eq!(rows(&db, "coins"), source.coins);
    let mut blocks: Rows =
        source.blocks.iter().map(|(h, r)| (h.as_bytes().to_vec(), r.to_bytes())).collect();
    blocks.sort();
    assert_eq!(rows(&db, "block_index"), blocks);
    let files: Rows =
        source.files.iter().map(|(n, i)| (n.to_be_bytes().to_vec(), encode(i))).collect();
    assert_eq!(rows(&db, "block_files"), files);
    assert_eq!((stats.transactions, stats.txouts), (2, 3));
    assert_eq!(stats.total_amount, Some(51 * DUST));
    let mut scan = UtxoSetScan::new(CoinStatsHashType::MuHash, &source.tip);
    for (key, value) in &source.coins {
        let coin = Coin::decode(&mut value.as_slice()).unwrap();
        scan.push(&OutPointKey::from_db_key(key).unwrap().outpoint(), &coin.as_ref());
    }
    assert_eq!(stats, scan.finish());
}

/// The caller checks the files of every block with data, one of a stale branch too.
#[test]
fn every_stored_block_is_listed_with_its_place() {
    let (db, mut source) = (db(), source());
    // Its header alone.
    source.blocks[STALE].1 = record(source.blocks[STALE].1.header, 2, Status::VALID_TREE, 0);
    source.blocks.push({
        let r =
            record(header(source.blocks[1].0, 98), 2, Status::VALID_TREE | Status::HAVE_DATA, 0);
        (Header::new(r.header).hash(), r)
    });
    let params = params();
    let mut import = ChainstateImport::begin(&db, &params).unwrap();
    for (hash, record) in &source.blocks {
        import.put_block(hash, &record.to_bytes()).unwrap();
    }
    let mut stored = import.stored();
    stored.sort_by_key(|b| (b.file, b.data_pos, b.undo_pos));
    let place = |file, height: u64, undo: bool| StoredBlock {
        file,
        data_pos: 8 + height * 100,
        undo_pos: undo.then_some(8 + height * 50),
        merkle: [7; 8],
    };
    let want = [
        place(0, 0, false),
        place(0, 1, true),
        place(0, 2, false),
        place(0, 2, true),
        place(0, 3, true),
        place(1, 4, true),
        place(1, 5, true),
    ];
    assert_eq!(stored, want);
}

#[test]
fn a_used_store_is_refused_and_left_alone() {
    let used = db();
    import(&used, &source()).unwrap();
    let before = (Meta::read(&used).unwrap(), rows(&used, "coins"));
    assert!(matches!(import(&used, &source()), Err(ImportError::NotEmpty)));
    assert_eq!((Meta::read(&used).unwrap(), rows(&used, "coins")), before);
    // One record outside `meta`, in any column family, is enough.
    for spec in CHAINSTATE_SCHEMA.cfs.iter().filter(|spec| spec.name != "meta") {
        let used = db();
        let mut b = used.batch();
        b.put(cf(spec.name), b"k", b"v");
        used.write(b, Commit::Durable).unwrap();
        assert!(matches!(ChainstateImport::begin(&used, &params()), Err(ImportError::NotEmpty)));
        assert_eq!(Meta::read(&used).unwrap(), Meta::default(), "{}", spec.name);
    }
}

/// An import begins again after a crash of an earlier one at any write, its own emptying of the
/// store included, and ends as the first would have.
#[test]
fn an_import_begins_again_after_a_crash_at_any_write() {
    let source = source();
    let whole = db();
    import(&whole, &source).unwrap();
    let state = |db: &Db| -> (Meta, Vec<Rows>) {
        let names = CHAINSTATE_SCHEMA.cfs.iter().map(|spec| spec.name);
        (
            Meta::read(db).unwrap(),
            names.filter(|name| *name != "meta").map(|n| rows(db, n)).collect(),
        )
    };
    let want = state(&whole);
    assert!(is_whole(&whole, &source.tip).unwrap());
    assert!(!is_whole(&whole, &source.blocks[1].0).unwrap(), "another tip");
    for kept in [0, usize::MAX] {
        for (first, second) in (2..=15).flat_map(|n| (1..=17).map(move |m| (n, m))) {
            let case = format!("writes {first} and {second}, {kept} kept");
            let db = db();
            db.inner().crash_at_write(first);
            import_with(&db, &source, 1).unwrap_err();
            let db = restart_keeping(&db, kept);
            assert!(!is_whole(&db, &source.tip).unwrap(), "{case}");
            db.inner().crash_at_write(second);
            import_with(&db, &source, 1).unwrap_err();
            let db = restart_keeping(&db, kept);
            assert!(!is_whole(&db, &source.tip).unwrap(), "{case}");
            import(&db, &source).expect(&case);
            assert_eq!(state(&restart(&db)), want, "{case}");
        }
    }
}

#[test]
fn a_crash_at_any_write_leaves_a_store_the_next_start_empties() {
    // Begin's markers, the rows and the tip; then a batch for each of the twelve rows too.
    for (batch_bytes, writes, kept) in
        [(BATCH_BYTES, 3, 0), (BATCH_BYTES, 3, usize::MAX), (1, 15, 0), (1, 15, usize::MAX)]
    {
        for n in 1..=writes {
            let (db, case) = (db(), format!("write {n} of {writes}, {kept} kept"));
            db.inner().crash_at_write(n);
            let err = import_with(&db, &source(), batch_bytes).unwrap_err();
            assert!(matches!(err, ImportError::Store(_)), "{case}: {err}");
            let db = restart_keeping(&db, kept);
            assert_eq!(Meta::read(&db).unwrap().tip, None, "{case}");
            assert_eq!(!rows(&db, "block_index").is_empty(), kept > 0 && n > 2, "{case}");
            if n == 1 {
                assert_eq!(Meta::read(&db).unwrap(), Meta::default());
            } else {
                starts_over(&db, &case);
            }
        }
        let db = db();
        db.inner().crash_at_write(writes + 1);
        import_with(&db, &source(), batch_bytes).expect("no more writes than those");
    }
}

#[test]
fn a_block_that_disagrees_is_refused() {
    let with = |change: &dyn Fn(&mut Source)| {
        let mut source = source();
        change(&mut source);
        source
    };
    let status = |at: usize, status: u32| {
        with(&move |s| {
            let old = &s.blocks[at].1;
            s.blocks[at].1 = record(old.header, old.height, status, old.file.unwrap());
        })
    };
    refuses(&with(&|s| s.blocks[2].0 = BlockHash::from([9; 32])), "hash is another");
    refuses(&with(&|s| s.blocks.push(s.blocks[2].clone())), "given twice");
    let unproven = with(&|s| {
        let header = mined(s.blocks[1].0, 99, false);
        s.blocks[STALE] = (Header::new(header).hash(), record(header, 2, Status::VALID_TREE, 0));
    });
    refuses(&unproven, "has not the proof of work it claims");
    for at in [3, STALE] {
        refuses(&with(&|s| s.blocks[at].1.n_tx = 0), "has no transaction count");
    }
    let header_only = with(&|s| {
        let header = s.blocks[STALE].1.header;
        s.blocks[STALE].1 = record(header, 2, Status::VALID_TREE, 0);
        s.blocks[STALE].1.n_tx = 0;
    });
    import(&db(), &header_only).unwrap();
    for unknown in [512, 1 << 31, 6, 7] {
        refuses(&status(STALE, Status::HAVE_MASK | unknown), "none Core writes");
    }
    refuses(&with(&|s| _ = s.blocks.remove(2)), "which is not in the block index");
    refuses(&with(&|s| s.tip = BlockHash::from([9; 32])), "tip");
    refuses(&with(&|s| s.blocks[2].1.height = 3), "its parent makes it");
    refuses(&with(&|s| s.blocks[STALE].1.height = 3), "its parent makes it 2");
    let genesis_at_1 = with(&|s| {
        s.blocks.truncate(1);
        s.blocks[0].1.height = 1;
    });
    refuses(&genesis_at_1, "its parent makes it 0");
    // The first block given is the genesis `import` asks for.
    refuses(&with(&|s| _ = s.blocks.remove(0)), "its parent makes it 0");
    refuses(&with(&|s| s.blocks[3].1.data_pos = Some(1_000)), "in no block file");
    refuses(&with(&|s| s.blocks[3].1.undo_pos = Some(500)), "in no undo file");
    refuses(&with(&|s| s.blocks[3].1.file = Some(2)), "in no block file");
    refuses(&status(3, VALID & !Status::HAVE_DATA), "in no block file");
    refuses(&status(3, VALID & !Status::HAVE_UNDO), "in no undo file");
    for bad in [
        VALID | Status::FAILED_VALID,
        VALID | Status::FAILED_CHILD,
        VALID | Status::CONFLICT_CHAINLOCK,
        VALID | Status::ASSUMED_VALID,
        Status::VALID_CHAIN | Status::HAVE_MASK,
    ] {
        refuses(&status(3, bad), "not fully valid");
    }
    refuses(&status(0, Status::VALID_TREE | Status::HAVE_DATA), "not fully valid");
    // Off the best chain a block may have failed.
    import(&db(), &status(STALE, Status::VALID_TREE | Status::HAVE_DATA | Status::FAILED_VALID))
        .unwrap();
}

/// The undo records of the last 576 blocks are checked, each with its parent, and the genesis
/// block, which has none, never is.
#[test]
fn the_last_576_blocks_have_their_undo_records_checked() {
    let params = ChainParamsBuilder::new(Network::Regtest, Release::V24_0)
        .arg(ChainOption::Dip3Params, "700:700")
        .arg(ChainOption::TestActivationHeight, "v20@700")
        .arg(ChainOption::TestActivationHeight, "mn_rr@700")
        .build()
        .unwrap();
    for (tip, lowest) in [(TIP, 1), (576, 1), (577, 2), (600, 25)] {
        let genesis = record(header([0; 32].into(), 0), 0, VALID, 0);
        let mut blocks = vec![(Header::new(genesis.header).hash(), genesis)];
        for height in 1..=tip {
            let block = record(header(blocks[height as usize - 1].0, height), height, VALID, 0);
            blocks.push((Header::new(block.header).hash(), block));
        }
        let db = db();
        let mut import = ChainstateImport::begin(&db, &params).unwrap();
        for (hash, record) in &blocks {
            import.put_block(hash, &record.to_bytes()).unwrap();
        }
        let file = BlockFileInfo {
            size: 100_000,
            undo_size: 50_000,
            ..source().files[0].1
        };
        import.put_file(0, &encode(&file)).unwrap();
        import.set_last_file(0);
        let codec = node_codec(node_net_info(&params, false).unwrap());
        let mut asked = NoSource::default();
        let evo = import.evo(&blocks[tip as usize].0, &blocks[0].0, codec).unwrap();
        evo.finish(&mut asked).unwrap();
        let want: Vec<_> = (lowest..=tip as usize)
            .rev()
            .map(|height| (blocks[height].1.undo_pos, blocks[height - 1].0))
            .collect();
        assert_eq!(asked.undo, want, "{tip}");
    }
}

#[test]
fn a_block_record_must_be_one_whole_encoding() {
    let source = source();
    let (hash, record) = &source.blocks[1];
    let whole = record.to_bytes();
    let long = [&whole[..], &[0]].concat();
    for bytes in [&long[..], &whole[..whole.len() - 1], &[]] {
        let (db, params) = (db(), params());
        let mut import = ChainstateImport::begin(&db, &params).unwrap();
        assert!(matches!(import.put_block(hash, bytes), Err(ImportError::Row { .. })));
    }
}

#[test]
fn the_file_records_must_be_those_up_to_the_last() {
    let with = |change: &dyn Fn(&mut Source)| {
        let mut source = source();
        change(&mut source);
        source
    };
    refuses(&with(&|s| s.last_file = None), "no last block file record");
    refuses(&with(&|s| s.last_file = Some(2)), "files 0 to 2");
    refuses(&with(&|s| _ = s.files.remove(0)), "files 0 to 1");
    refuses(&with(&|s| s.files[0].0 = 2), "files 0 to 2");
    refuses(&with(&|s| s.files[1].0 = 0), "given twice");
    let set_back = db();
    import(&set_back, &with(&|s| s.last_file = Some(0))).unwrap();
    assert_eq!(Meta::read(&set_back).unwrap().last_file, 0);
    let (db, params) = (db(), params());
    let mut import = ChainstateImport::begin(&db, &params).unwrap();
    let mut long = encode(&source().files[0].1);
    long.push(0);
    assert!(matches!(import.put_file(0, &long), Err(ImportError::Row { .. })));
}

#[test]
fn a_coin_the_chain_cannot_have_is_refused() {
    let with = |row: (Vec<u8>, Vec<u8>)| {
        let mut source = source();
        source.coins.push(row);
        source
    };
    let coin =
        |value, script: &[u8], height| coin_row(3, 0, &Coin::new(value, script, height, false));
    import(&db(), &with(coin(1, &[0x51], TIP))).unwrap();
    refuses(&with(coin(1, &[0x51], TIP + 1)), "above the tip");
    refuses(&with(coin(1, &[0x6a], 1)), "unspendable");
    refuses(&with(coin(dash_consensus::MAX_MONEY + 1, &[0x51], 1)), "money range");
    let (key, value) = coin(1, &[0x51], 1);
    let mut long = value.clone();
    long.push(0);
    refuses(&with((key.clone(), long)), "trailing bytes");
    refuses(&with((key.clone(), value[..value.len() - 1].to_vec())), "coin");
    refuses(&with((key[..32].to_vec(), value.clone())), "not an outpoint");
    let mut long = key.clone();
    long.push(0);
    refuses(&with((long, value.clone())), "not an outpoint");
    // A row twice, and one out of order.
    let mut twice = with((key, value));
    twice.coins.push(twice.coins[3].clone());
    refuses(&twice, "not after the coin before it");
    let mut order = source();
    order.coins.swap(0, 1);
    refuses(&order, "not after the coin before it");
}

fn compared(change: impl Fn(&mut Source)) -> (StateDiff, StateDiff) {
    let (a, b) = (db(), db());
    let mut other = source();
    import(&a, &other).unwrap();
    change(&mut other);
    import(&b, &other).unwrap();
    let both = (exact(&a, &b, &["coins"]).unwrap(), block_tree(&a, &b).unwrap());
    // Either way round.
    let flipped = (exact(&b, &a, &["coins"]).unwrap(), block_tree(&b, &a).unwrap());
    assert_eq!(both.0.differences, flipped.0.differences);
    assert_eq!(both.1.differences, flipped.1.differences);
    both
}

/// What a stale block may be found to be.
const VERDICTS: [u32; 3] = [Status::FAILED_VALID, Status::FAILED_CHILD, Status::CONFLICT_CHAINLOCK];

#[test]
fn the_comparison_counts_each_difference_of_state() {
    let (coins, tree) = compared(|_| {});
    assert!(coins.is_equal() && tree.is_equal(), "{coins:?} {tree:?}");
    // Three coins; meta, seven blocks and two files.
    assert_eq!((coins.compared, tree.compared), (3, 10));

    let (coins, tree) = compared(|s| drop(s.coins.remove(1)));
    assert_eq!((coins.compared, coins.differences, tree.differences), (3, 1, 0));
    let (coins, _) = compared(|s| s.coins[1] = coin_row(1, 201, &Coin::new(1, &[0x51], 1, false)));
    assert_eq!((coins.compared, coins.differences), (4, 2));
    let (coins, _) = compared(|s| s.coins[1].1 = Coin::new(1, &[0x51], 1, false).serialize());
    assert_eq!((coins.compared, coins.differences), (3, 1));

    let tree = |change: &dyn Fn(&mut Source)| compared(change).1.differences;
    assert_eq!(tree(&|s| s.blocks[2].1.n_tx = 2), 1);
    assert_eq!(tree(&|s| s.blocks[2].1.data_pos = Some(9)), 1);
    assert_eq!(
        tree(&|s| s.blocks[0].1.status = Status(Status::VALID_CHAIN | Status::HAVE_DATA)),
        1
    );
    assert_eq!(tree(&|s| s.blocks[STALE].1.n_tx = 2), 1);
    assert_eq!(tree(&|s| s.blocks[STALE].1.status.0 |= Status::ASSUMED_VALID), 1);
    for verdict in VERDICTS {
        let changed = |s: &mut Source| {
            s.blocks[STALE].1.status.0 |= verdict;
            s.blocks[STALE].1.n_tx = 2;
        };
        assert_eq!(tree(&changed), 1, "{verdict}, and another field");
    }
    assert_eq!(tree(&|s| _ = s.blocks.remove(STALE)), 1, "it has data");
    assert_eq!(tree(&|s| s.files[0].1.size += 1), 1);
    // Another tip: `meta` alone, as its block is in both indexes.
    let db_at = |at: u32| {
        let mut other = source();
        other.coins.clear();
        other.tip = other.blocks[at as usize].0;
        let (db, params) = (db(), params());
        let mut import = ChainstateImport::begin(&db, &params).unwrap();
        for (hash, record) in &other.blocks {
            import.put_block(hash, &record.to_bytes()).unwrap();
        }
        for (number, info) in &other.files {
            import.put_file(*number, &encode(info)).unwrap();
        }
        import.set_last_file(1);
        let coins = no_evo(import, &other.tip, &other.blocks[0].0).unwrap();
        coins.finish().commit().unwrap();
        db
    };
    assert_eq!(block_tree(&db_at(TIP), &db_at(TIP - 1)).unwrap().differences, 1);

    // A block of the best chain is gone from both.
    let (a, b) = (db_at(TIP), db_at(TIP));
    for db in [&a, &b] {
        let mut batch = db.batch();
        batch.delete(cf("block_index"), source().blocks[2].0.as_bytes());
        db.write(batch, Commit::Durable).unwrap();
    }
    let ends = |e: StoreError| assert!(e.to_string().contains("best chain ends"), "{e}");
    ends(block_tree(&a, &b).unwrap_err());
    ends(evo(&a, &b, &params()).unwrap_err());
}

#[test]
fn the_comparison_allows_what_is_not_state() {
    let tree = |change: &dyn Fn(&mut Source)| compared(change).1;
    for diff in [
        tree(&|s| s.blocks[2].1.undo_pos = Some(9)),
        tree(&|s| s.files[0].1.undo_size += 9),
        tree(&|s| s.blocks[STALE].1.status = Status(Status::VALID_CHAIN | Status::HAVE_DATA)),
        // A header one node never saw.
        tree(&|s| {
            let header = header(s.blocks[1].0, 100);
            s.blocks.push((Header::new(header).hash(), record(header, 2, Status::VALID_TREE, 0)));
        }),
    ]
    .into_iter()
    .chain(VERDICTS.map(|verdict| tree(&|s| s.blocks[STALE].1.status.0 |= verdict)))
    {
        assert!(diff.is_equal(), "{diff:?}");
    }
}

/// The count of registered masternodes in a list diff, below the blocks the import reads and in
/// one of them, and another field below them.
#[test]
fn the_comparison_allows_a_lower_count_below_the_blocks_read() {
    let v20_at = |height: u32| {
        ChainParamsBuilder::new(Network::Regtest, Release::V24_0)
            .arg(ChainOption::Dip3Params, "2:2")
            .arg(ChainOption::TestActivationHeight, format!("v20@{height}"))
            .arg(ChainOption::TestActivationHeight, format!("mn_rr@{height}"))
            .build()
            .unwrap()
    };
    let (early, late) = (v20_at(2), v20_at(5_000));
    assert_eq!((counted_from(&early, 9_000), counted_from(&late, 9_000)), (0, 4_608));
    assert_eq!((counted_from(&late, 1_000), counted_from(&late, 1_152)), (576, 1_152));

    let source = source();
    let row = |height, total, removed: &[u64]| {
        let mut record = MnListDiffRecord::build(
            &MnList::default_pre_dip3(),
            &MnList::new(source.tip, height, total),
        );
        record.diff.removed = removed.to_vec();
        encode_diff_record(&record, &ContextFreeNetInfo).unwrap().as_bytes().to_vec()
    };
    let differ = |x: &[u8], y: &[u8], counted| {
        assert_eq!(recounted(x, y, counted), recounted(y, x, counted));
        !recounted(x, y, counted)
    };
    assert!(!differ(&row(575, 5, &[]), &row(575, 6, &[]), 576));
    assert!(differ(&row(576, 5, &[]), &row(576, 6, &[]), 576));
    assert!(differ(&row(575, 5, &[]), &row(575, 6, &[1]), 576));
    assert!(differ(&row(575, 5, &[]), &row(574, 5, &[]), 576));

    let with_row = |name, at, total| {
        let db = db();
        import(&db, &source).unwrap();
        let mut batch = db.batch();
        let (mut tip, mut key) = (source.tip, source.tip);
        for height in TIP + 1..=576 {
            let block = record(header(tip, height), height, VALID, 1);
            tip = Header::new(block.header).hash();
            batch.put(cf("block_index"), tip.as_bytes(), &block.to_bytes());
            if height == at {
                key = tip;
            }
        }
        Meta::put_tip(&mut batch, &tip);
        batch.put(cf(name), key.as_bytes(), &row(at as i32, total, &[]));
        db.write(batch, Commit::Durable).unwrap();
        db
    };
    for (name, at, n) in [("mn_diff", 575, 0), ("mn_diff", 576, 1), ("mn_snapshot", 575, 1)] {
        let diff = evo(&with_row(name, at, 5), &with_row(name, at, 6), &late).unwrap();
        assert_eq!((diff.compared, diff.differences), (1, n), "{name} {at}");
    }
}

/// A row of the best chain's tip, and one of a stale block, which only the tables a disconnect
/// erases may not differ in.
#[test]
fn the_comparison_covers_the_evo_state() {
    let source = source();
    let of = |at: usize| *source.blocks[at].0.as_bytes();
    for (name, block) in EVO {
        for (at, state) in [(TIP as usize, true), (STALE, block.is_none())] {
            let (a, b) = (db(), db());
            import(&a, &source).unwrap();
            import(&b, &source).unwrap();
            assert_eq!(evo(&a, &b, &params()).unwrap(), StateDiff::default());
            let key = [&vec![7; block.unwrap_or(0)][..], &of(at)].concat();
            let mut batch = b.batch();
            batch.put(cf(name), &key, b"v");
            b.write(batch, Commit::Durable).unwrap();
            for diff in [evo(&a, &b, &params()).unwrap(), evo(&b, &a, &params()).unwrap()] {
                let n = u64::from(state);
                assert_eq!((diff.compared, diff.differences), (n, n), "{name} {at}");
            }
        }
    }
    let named: Vec<_> = CHAINSTATE_SCHEMA
        .cfs
        .iter()
        .map(|spec| spec.name)
        .filter(|name| !["meta", "block_index", "block_files", "coins"].contains(name))
        .collect();
    assert_eq!(named, EVO.map(|(name, _)| name), "every other column family is evo state");
}
