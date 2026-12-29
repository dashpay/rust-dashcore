//! CH6b against the pinned dashd: the chainstate transcoded from a stopped dashd's databases is
//! what the safe `-importcoredatadir` rebuilds from the same source's block files, and its coins
//! are what the source reported (`dash-coreimport/scripts/source-report.py`).
//!
//! The sources are CH6a-4's fixtures and setup-dashd's regtest chains (`DASHD_TEST_DATA`, else its
//! cache). The latter are of an older dashd, which the pinned one opens and closes for the report.
#![cfg(target_os = "linux")]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::datadir_import::*;
use common::net::NODE_ADDRESSES;
use common::*;
use dash_args::ArgsManager;
use dash_coreimport::chainstate::CoreChainstate;
use dash_coreimport::evo_rows::{CoreEvoDb, EvoRow};
use dash_coreimport::leveldb::LevelDbReader;
use dash_coreimport::source_report::SourceReport;
use dash_dml::MnStateDiff;
use dash_dml::codec::core_disk::decode_diff_d4;
use dash_params::{BuriedDeployment, ChainParamsBuilder, ChainSetup, Network, Release};
use dashd_chainstate::chain::RecordingAbort;
use dashd_chainstate::evo::node::{node_codec, node_net_info};
use dashd_chainstate::flush::NullObserver;
use dashd_chainstate::import::CheckedImport;
use dashd_chainstate::import::compare::{block_tree, evo, exact};
use dashd_chainstate::recovery::ChainstateOpen;
use dashd_chainstate::store::{CHAINSTATE_SCHEMA, GlobalFailStop, GuardedEngine, Meta};
use dashd_node::fast_import::{FastImportError, Watch, transcode};
use dashd_node::init::params::select_params;
use dashd_node::init::setup_server_args;
use dashd_store::flatfile::{BlockFilesConfig, OsFs};
use dashd_store::{Commit, KvBatch as _, RocksConfig, RocksEngine};
use serde_json::{Value, json};

type Db = GuardedEngine<RocksEngine>;

fn chainstate(datadir: &Path) -> PathBuf {
    net(datadir).join("chainstate")
}

fn open(path: &Path) -> Db {
    let (engine, _) = RocksEngine::open(path, &CHAINSTATE_SCHEMA, &RocksConfig::default()).unwrap();
    GuardedEngine::new(engine, GlobalFailStop::default(), Arc::new(RecordingAbort::default()))
}

/// The chain's parameters under the arguments of `fx`'s source.
fn params(fx: &Fixture) -> ChainSetup {
    let args = ArgsManager::new();
    setup_server_args(&args);
    let argv = [vec!["dashd".to_owned(), "-regtest".to_owned()], fx.our_args()].concat();
    args.parse_parameters(&argv).unwrap();
    select_params(&args, "regtest").unwrap().chain
}

impl ReportedSource {
    /// The fast import of the source into `db`.
    fn transcode<'a>(
        &self,
        report: &SourceReport,
        params: &'a ChainSetup,
        db: &'a Db,
    ) -> Result<CheckedImport<'a, RocksEngine>, FastImportError> {
        let codec = node_codec(node_net_info(params, false).unwrap());
        let watch = Watch {
            stop: &|| false,
            walked: &|_, _| {},
        };
        transcode(&self.net, &self.net.join("blocks"), report, params, codec, db, &watch)
    }

    /// The fast import stops naming `needle`, and leaves nothing a start would use: what it began,
    /// a start empties.
    fn refuses(&self, case: &str, report: &Value, params: &ChainSetup, begun: bool, needle: &str) {
        let fast = open(&self.home.path().join(format!("fast-{case}")));
        let report = SourceReport::parse(&serde_json::to_vec(report).unwrap()).unwrap();
        let err = self.transcode(&report, params, &fast).err().expect(case).to_string();
        assert!(err.contains(needle), "{case}: {err}");
        let meta = Meta::read(&fast).unwrap();
        assert_eq!(meta.tip, None, "{case}");
        assert_eq!(meta.wiping_tree && meta.reindexing, begun, "{case}");
        assert_eq!(meta == Meta::default(), !begun, "{case}");
    }
}

/// The coins, the block tree and the evo state of a fast import of `fx`'s source and a safe one's.
fn assert_same(fx: &Fixture, case: &str) {
    let source = reported_source(fx, case);
    let safe = open(&chainstate(&source.safe(fx)));
    let fast = open(&source.home.path().join("fast"));
    let report = SourceReport::parse(&source.report).unwrap();
    assert_eq!((report.chain.as_str(), report.subversion.as_str()), ("regtest", SUBVERSION));
    let params = params(fx);
    let import = source.transcode(&report, &params, &fast).unwrap();
    assert_eq!(import.tip().to_string(), fx.tip, "{case}");
    import.commit().unwrap();
    let coins = exact(&fast, &safe, &["coins"]).unwrap();
    let tree = block_tree(&fast, &safe).unwrap();
    let evo = evo(&fast, &safe, &params).unwrap();
    assert!(
        coins.is_equal() && tree.is_equal() && evo.is_equal(),
        "{case}: {coins:#?} {tree:#?} {evo:#?}"
    );
    // The comparison is over rows, not two empty stores.
    assert_eq!(coins.compared, report.coins.txouts, "{case}");
    assert!(tree.compared > u64::from(report.coins.height), "{case}: {}", tree.compared);
    // Each DIP0003 block has a list diff and a credit data row, and each V20 one a pool and signals.
    let blocks = |deployment| {
        let from = params.consensus.deployment_height(deployment).to_u32().max(1);
        (u64::from(report.coins.height) + 1).saturating_sub(from.into())
    };
    let rows = 2 * (blocks(BuriedDeployment::Dip0003) + blocks(BuriedDeployment::V20));
    assert!(evo.compared >= rows, "{case}: {} of {rows}", evo.compared);
    eprintln!(
        "{case}: {} coins, {} block tree rows and {} evo rows equal",
        coins.compared, tree.compared, evo.compared
    );
}

const SUBVERSION: &str = "/Dash Core:24.0.7/";

#[test]
fn a_chain_with_stale_forks_is_what_the_safe_import_rebuilds() {
    assert_same(stale_forks(), "stale-forks");
}

#[test]
fn an_evo_chain_is_what_the_safe_import_rebuilds() {
    assert_same(mnehf(), "mnehf");
}

#[test]
fn a_rotation_chain_is_what_the_safe_import_rebuilds() {
    assert_same(rotation(), "rotation");
}

/// setup-dashd's regtest chains.
fn setup_dashd() -> PathBuf {
    let data = std::env::var_os("DASHD_TEST_DATA").map(PathBuf::from).unwrap_or_else(|| {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        home.join(".rust-dashcore-test/regtest-blockchain-v0.0.4")
    });
    assert!(data.is_dir(), "no {} (contrib/setup-dashd.py)", data.display());
    data
}

#[test]
fn setup_dashds_short_chain_is_what_the_safe_import_rebuilds() {
    assert_same(
        &opened("regtest-200", &setup_dashd().join("regtest-200"), Vec::new()),
        "regtest-200",
    );
}

/// By default regtest's first DIP0003 block, 432, also begins a rotated quorum cycle.
#[test]
fn a_cycle_from_the_first_dip3_block_is_what_the_safe_import_rebuilds() {
    let mut fx = opened("regtest-460", &setup_dashd().join("regtest-200"), Vec::new());
    let node = core(fx.base.parent().unwrap(), &fx.base, &fx.core_args());
    generate(&node, 130, NODE_ADDRESSES[0]);
    generate(&node, 130, NODE_ADDRESSES[0]);
    assert_eq!(height(&node), 460);
    fx.tip = best(&node);
    stop(node);
    assert_same(&fx, "regtest-460");
}

/// The masternode takes a number and is in no list, so the source's rows show the count only at
/// the next list it stores, which this chain has not reached. V20 is far off, so nothing but the
/// count has the block read.
#[test]
fn a_masternode_registered_and_spent_in_one_block_is_counted() {
    let mut fx = empty(
        "register-and-spend",
        ["-dip3params=2:2", "-testactivationheight=v20@1000", "-testactivationheight=mn_rr@1000"]
            .map(str::to_owned)
            .to_vec(),
    );
    let args = [fx.core_args(), vec!["-disablewallet=0".to_owned()]].concat();
    let node = core(fx.base.parent().unwrap(), &fx.base, &args);
    call(&node, "createwallet", r#"["owner"]"#);
    let string = |v: Value| v.as_str().unwrap().to_owned();
    let address = || string(call(&node, "getnewaddress", "[]"));
    let coins = address();
    generate(&node, 20, &coins);
    generate(&node, 110, NODE_ADDRESSES[0]);
    let operator = string(call(&node, "bls", r#"["generate"]"#)["public"].take());
    let [collateral, owner, voting, payout] = [(); 4].map(|()| address());
    let register = json!([
        "register_fund",
        collateral,
        "127.0.0.1:20001",
        owner,
        operator,
        voting,
        0,
        payout,
        coins
    ]);
    let pro_tx = string(call(&node, "protx", &register.to_string()));
    let outputs =
        call(&node, "getrawtransaction", &json!([pro_tx, true]).to_string())["vout"].take();
    let pays = |o: &&Value| o["scriptPubKey"]["address"] == json!(collateral);
    let vout = outputs.as_array().unwrap().iter().find(pays).unwrap()["n"].clone();
    let spend = json!([[{"txid": pro_tx, "vout": vout}], {(coins): 999.99}]);
    let spend = string(call(&node, "createrawtransaction", &spend.to_string()));
    let signed = call(&node, "signrawtransactionwithwallet", &json!([spend]).to_string());
    assert_eq!(signed["complete"], json!(true), "{signed}");
    let spend = call(&node, "sendrawtransaction", &json!([signed["hex"]]).to_string());
    let block = generate(&node, 1, NODE_ADDRESSES[0]).remove(0);
    let mined = call(&node, "getblock", &json!([block]).to_string())["tx"].take();
    assert!(
        [json!(pro_tx), spend].iter().all(|tx| mined.as_array().unwrap().contains(tx)),
        "{mined}"
    );
    let listed = call(&node, "protx", r#"["list","registered"]"#);
    assert!(!listed.as_array().unwrap().contains(&json!(pro_tx)), "{listed}");
    generate(&node, 5, NODE_ADDRESSES[0]);
    fx.tip = best(&node);
    stop(node);
    assert_same(&fx, "register-and-spend");
}

#[test]
fn setup_dashds_masternode_chain_is_what_the_safe_import_rebuilds() {
    let dir = setup_dashd().join("regtest-mn");
    let network: Value = serde_json::from_str(&read(&dir.join("network.json"))).unwrap();
    let args = network["dashd_extra_args"].as_array().unwrap();
    let args = args.iter().map(|a| a.as_str().unwrap().to_owned()).collect();
    assert_same(&opened("regtest-mn", &dir.join("controller"), args), "regtest-mn");
}

/// `[fast, safe]` imports of one source, running beside the source.
struct Alike<'a> {
    core: &'a RpcNode,
    imports: [RpcNode; 2],
}

impl Alike<'_> {
    /// `method` on all three.
    fn each(&self, method: &str, params: &str) {
        for node in self.imports.iter().chain([self.core]) {
            call(node, method, params);
        }
    }

    /// Both imports report the source's tip state, and the same other branches. A live node knows
    /// more of a branch it once connected than one that found it in the block files.
    fn check(&self, at: &str) {
        let want = tip_state(self.core);
        let tips = self.imports.each_ref().map(|node| {
            let differs = json_diff(&tip_state(node), &want);
            assert!(differs.is_empty(), "{at}: {}: {differs:#?}", node.datadir.display());
            let mut tips = as_reindexed(&chain_tips(node)).as_array().unwrap().clone();
            tips.sort_by_key(|tip| tip["hash"].as_str().unwrap().to_owned());
            tips
        });
        assert_eq!(tips[0], tips[1], "{at}: the chain tips");
    }

    /// The source's blocks above `height`, given to both imports.
    fn follow(&self, above: u64) {
        for height in above + 1..=height(self.core) {
            let hash = call(self.core, "getblockhash", &format!("[{height}]"));
            let raw = raw_block(self.core, hash.as_str().unwrap());
            self.imports.iter().for_each(|node| submit(node, &raw));
        }
    }
}

/// The same new blocks, disconnects, reconnects, reorganization and restarts leave a fast import
/// and a safe one of `fx`'s source in the source's own state, and in the same one on disk. `back`
/// blocks of the source's are disconnected: a fast import reads the source's undo records there.
fn assert_goes_on(fx: &Fixture, case: &str, back: u64) {
    const NEW: u32 = 10;
    const FORK: u64 = 4;
    let source = reported_source(fx, case);
    let home = source.home.path();
    let dests = [source.fast(fx), source.safe(fx)];
    let args = [fx.our_args(), vec!["-checkblockindex=0".to_owned()]].concat();
    let start = || dests.each_ref().map(|dest| launch(Path::new(RDASHD), home, dest, &args, &[]));
    let core = core(home, &source.base, &fx.core_args());
    let mut nodes = Alike {
        core: &core,
        imports: start(),
    };
    nodes.check("after the import");
    for node in &nodes.imports {
        assert_eq!(call(node, "verifychain", "[4,100]"), json!(true), "{case}: verifychain");
    }

    let imported = height(&core);
    generate(&core, NEW, NODE_ADDRESSES[0]);
    nodes.follow(imported);
    nodes.check("after new blocks");

    let first = call(&core, "getblockhash", &format!("[{}]", imported - back + 1)).to_string();
    nodes.each("invalidateblock", &format!("[{first}]"));
    assert_eq!(height(&core), imported - back);
    nodes.check("after the disconnects");
    nodes.each("reconsiderblock", &format!("[{first}]"));
    assert_eq!(height(&core), imported + u64::from(NEW));
    nodes.check("after the reconnects");

    // A longer branch of the source's own.
    let fork = imported + u64::from(NEW) - FORK;
    let first = call(&core, "getblockhash", &format!("[{}]", fork + 1)).to_string();
    call(&core, "invalidateblock", &format!("[{first}]"));
    generate(&core, FORK as u32 + 2, NODE_ADDRESSES[1]);
    nodes.follow(fork);
    nodes.check("after the reorganization");

    nodes.imports.into_iter().for_each(stop);
    nodes.imports = start();
    nodes.check("after a restart");
    nodes.imports.into_iter().for_each(stop);
    stop(core);
    assert!(assert_same_stores(&dests, &params(fx), case) > fork, "{case}");
}

/// The stores of a fast import and a safe one are in the same state: the block tree's rows.
fn assert_same_stores(dests: &[PathBuf; 2], params: &ChainSetup, case: &str) -> u64 {
    let [fast, safe] = dests.each_ref().map(|dest| open(&chainstate(dest)));
    let coins = exact(&fast, &safe, &["coins"]).unwrap();
    let tree = block_tree(&fast, &safe).unwrap();
    let evo = evo(&fast, &safe, params).unwrap();
    assert!(
        coins.is_equal() && tree.is_equal() && evo.is_equal(),
        "{case}: {coins:#?} {tree:#?} {evo:#?}"
    );
    tree.compared
}

#[test]
fn an_imported_chain_with_stale_forks_goes_on() {
    assert_goes_on(stale_forks(), "forks-on", 150);
}

/// Back to the imported tip.
#[test]
fn an_imported_evo_chain_goes_on() {
    assert_goes_on(mnehf(), "mnehf-on", 0);
}

/// The two imports alone, back below V20 and its hard-fork signals, at 100 of 256, and again to
/// the tip.
#[test]
fn imported_signals_are_disconnected_and_connected() {
    let fx = mnehf();
    let source = reported_source(fx, "mnehf-back");
    let dests = [source.fast(fx), source.safe(fx)];
    let args = [fx.our_args(), vec!["-checkblockindex=0".to_owned()]].concat();
    let nodes = dests
        .each_ref()
        .map(|dest| launch(Path::new(RDASHD), source.home.path(), dest, &args, &[]));
    let first = call(&nodes[0], "getblockhash", "[87]");
    for (method, tip) in [("invalidateblock", 86), ("reconsiderblock", 256)] {
        let [fast, safe] = nodes.each_ref().map(|node| {
            call(node, method, &format!("[{first}]"));
            assert_eq!(height(node), tip, "{method}");
            tip_state(node)
        });
        let differs = json_diff(&fast, &safe);
        assert!(differs.is_empty(), "{method}: {differs:#?}");
    }
    assert_eq!(best(&nodes[0]), fx.tip);
    nodes.into_iter().for_each(stop);
    assert!(assert_same_stores(&dests, &params(fx), "mnehf-back") > 256);
}

/// Back over rotated quorums and below V20, at 300 of 452.
#[test]
fn an_imported_rotation_chain_goes_on() {
    assert_goes_on(rotation(), "rotation-on", 200);
}

/// V's own checks go over the block index after each block in a debug build, so this one is for
/// `cargo test --release -p rdashd --test fast_import -- --ignored`.
#[test]
#[ignore = "quadratic in a debug build"]
fn setup_dashds_long_chain_is_what_the_safe_import_rebuilds() {
    assert_same(
        &opened("regtest-40000", &setup_dashd().join("regtest-40000"), Vec::new()),
        "regtest-40000",
    );
}

/// A start on `db` reads the block files' records: the last file, and the blocks each file counts.
fn files_at_a_start(db: &Db, blocks: &Path) -> (u32, Vec<u32>) {
    let config = BlockFilesConfig::new(blocks, MAGIC);
    let opened = ChainstateOpen::open(db, Arc::new(OsFs::new()), config, &NullObserver).unwrap();
    opened.files().read(|files| {
        let last = files.last_file();
        (last, (0..=last).map(|n| files.file_info(n).unwrap().blocks).collect())
    })
}

/// BL-1297: a start refuses a last block file above 0 without a record, and no dashd that stopped
/// cleanly leaves one: `FindBlockPos` moves the last file and marks its record in one step, and
/// pruning rewrites a record as empty. A fast import of a chain of several files, and the block
/// file rows of the same node once it has pruned some, which an import refuses.
// Core: node/blockstorage.cpp:132-164, :698-724, txdb.cpp:276-288 at v24.0.7
#[test]
fn a_start_takes_the_block_files_of_a_clean_core_stop() {
    let fx = stale_forks();
    let source = reported_source(fx, "files");
    let imported = open(&source.home.path().join("fast"));
    let report = SourceReport::parse(&source.report).unwrap();
    source.transcode(&report, &params(fx), &imported).unwrap().commit().unwrap();
    let (last, counts) = files_at_a_start(&imported, &source.net.join("blocks"));
    assert!(last >= 2 && counts.iter().all(|&blocks| blocks > 0), "{last}: {counts:?}");

    let args = [&fx.core_args()[..], &["-prune=1".to_owned(), "-txindex=0".to_owned()]].concat();
    let node = core(source.home.path(), &source.base, &args);
    assert!(call(&node, "pruneblockchain", "[600]").as_u64().unwrap() > 0);
    // dashd warns on stderr that a pruned node does not validate governance.
    call(&node, "stop", "[]");
    assert_eq!(node.node.wait().status.code(), Some(0));

    let pruned = open(&source.home.path().join("pruned"));
    let index = LevelDbReader::open(&source.net.join("blocks/index")).unwrap();
    let (mut rows, mut batch) = (index.scan().unwrap(), pruned.batch());
    let number = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap());
    let mut flag = None;
    while let Some((key, value)) = rows.next_record().unwrap() {
        match key {
            [b'f', file @ ..] => {
                let files = CHAINSTATE_SCHEMA.cf("block_files").unwrap();
                batch.put(files, &number(file).to_be_bytes(), value);
            }
            b"l" => Meta::put_last_file(&mut batch, number(value)),
            b"F\x10prunedblockfiles" => flag = Some(value.to_owned()),
            _ => {}
        }
    }
    assert_eq!(flag.as_deref(), Some(&b"1"[..]));
    pruned.write(batch, Commit::Durable).unwrap();
    let (pruned_last, pruned_counts) = files_at_a_start(&pruned, &source.net.join("blocks"));
    assert_eq!(pruned_last, last);
    assert_eq!((pruned_counts[0], pruned_counts.last()), (0, counts.last()), "{pruned_counts:?}");
}

/// A report that does not describe the source, or that was collected a block too early, and
/// another network's parameters: each refuses, and leaves nothing a start would use.
#[test]
fn a_source_its_report_does_not_describe_is_refused() {
    let fx = stale_forks();
    let source = reported_source(fx, "refusals");
    let good: Value = serde_json::from_slice(&source.report).unwrap();
    let regtest = params(fx);
    let testnet = ChainParamsBuilder::new(Network::Testnet3, Release::V24_0).build().unwrap();
    let refuses = |case: &str, report: &Value, params: &ChainSetup, begun: bool, needle: &str| {
        source.refuses(case, report, params, begun, needle);
    };
    let mut coins = good.clone();
    let txouts = &mut coins["gettxoutsetinfo"]["txouts"];
    *txouts = json!(txouts.as_u64().unwrap() + 1);
    refuses("txouts", &coins, &regtest, true, "differ from the source report in txouts");
    let mut early = good.clone();
    for (section, field) in
        [("gettxoutsetinfo", "bestblock"), ("getblockchaininfo", "bestblockhash")]
    {
        early[section][field] = json!(fx.hash_at(5));
    }
    refuses("early", &early, &regtest, false, "collect the report again");
    let mut newer = good.clone();
    newer["getnetworkinfo"]["subversion"] = json!("/Dash Core:24.1.0/");
    refuses("release", &newer, &regtest, false, "is from /Dash Core:24.1.0/, not from");
    refuses("network", &good, &testnet, true, "has not the proof of work it claims");
    let (index, away) = (source.net.join("blocks/index"), source.net.join("blocks/away"));
    std::fs::rename(&index, &away).unwrap();
    refuses("index", &good, &regtest, false, "blocks/index");
    std::fs::rename(&away, &index).unwrap();
    let (evodb, away) = (source.net.join("evodb"), source.net.join("away"));
    std::fs::rename(&evodb, &away).unwrap();
    refuses("evodb", &good, &regtest, false, "evodb");
    std::fs::rename(&away, &evodb).unwrap();
    let snapshot = source.net.join("chainstate_snapshot");
    std::fs::create_dir(&snapshot).unwrap();
    refuses("snapshot", &good, &regtest, false, "a loaded UTXO snapshot");
    std::fs::remove_dir(&snapshot).unwrap();
    // The last block or undo file ends inside its last record.
    for undo in [false, true] {
        let name = if undo {
            "rev"
        } else {
            "blk"
        };
        let mut files: Vec<_> = std::fs::read_dir(source.net.join("blocks"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with(name))
            .collect();
        files.sort();
        let path = files.last().unwrap();
        let whole = std::fs::read(path).unwrap();
        let end = records(&whole, undo).last().unwrap().end;
        std::fs::write(path, &whole[..end - 1]).unwrap();
        refuses(name, &good, &regtest, true, "a record cut short");
        if undo {
            let mut changed = whole.clone();
            records(&whole, undo).iter().for_each(|record| changed[record.end - 1] ^= 1);
            std::fs::write(path, changed).unwrap();
            refuses("undo", &good, &regtest, true, "a record with another checksum");
        }
        std::fs::write(path, &whole).unwrap();
    }
}

/// Writes `edits` to the closed LevelDB database `dir` as a later write batch: each key with its
/// new value, or deleted.
fn edit(dir: &Path, edits: &[(Vec<u8>, Option<Vec<u8>>)]) -> PathBuf {
    let mut batch = (1_u64 << 40).to_le_bytes().to_vec();
    batch.extend(u32::try_from(edits.len()).unwrap().to_le_bytes());
    let string = |bytes: &[u8]| {
        let (mut out, mut len) = (Vec::new(), bytes.len());
        while len >= 0x80 {
            out.push(len as u8 | 0x80);
            len >>= 7;
        }
        out.push(len as u8);
        [&out[..], bytes].concat()
    };
    for (key, value) in edits {
        batch.push(u8::from(value.is_some()));
        batch.extend(string(key));
        batch.extend(value.iter().flat_map(|value| string(value)));
    }
    // One whole record: CRC-32C over the kind and the payload, masked, then the length.
    let len = u16::try_from(batch.len()).unwrap();
    assert!(len <= 32_768 - 7, "a record within its block");
    let crc = [&[1], &batch[..]].concat().iter().fold(!0_u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| (crc >> 1) ^ (0x82f6_3b78 * (crc & 1)))
    });
    let masked = (!crc).rotate_right(15).wrapping_add(0xa282_ead8);
    let record = [&masked.to_le_bytes()[..], &len.to_le_bytes(), &[1], &batch].concat();
    let log = dir.join("999999.log");
    std::fs::write(&log, record).unwrap();
    log
}

/// The key of a row of the evo database.
fn evo_key(name: &str, rest: &[u8]) -> Vec<u8> {
    [&[name.len() as u8], name.as_bytes(), rest].concat()
}

/// A row missing from one of the source's three databases, or another's in its place.
#[test]
fn a_source_with_a_missing_or_changed_row_is_refused() {
    let fx = rotation();
    let source = reported_source(fx, "rows");
    let good: Value = serde_json::from_slice(&source.report).unwrap();
    let params = params(fx);
    let hash = |height: usize| {
        let mut hash = parse_hex(fx.hash_at(height));
        hash.reverse();
        hash
    };
    let tip = hash(fx.blocks.len() - 1);
    let refuses = |db: &str, case: &str, edits: &[(Vec<u8>, Option<Vec<u8>>)], needle: &str| {
        let log = edit(&source.net.join(db), edits);
        source.refuses(&case.replace(' ', "-"), &good, &params, case != "best block", needle);
        std::fs::remove_file(log).unwrap();
    };

    // The evo rows, by kind.
    let evodb = CoreEvoDb::open(&source.net.join("evodb")).unwrap();
    let (mut diffs, mut mined, mut mined_at, mut snapshots) = (vec![], vec![], vec![], vec![]);
    let mut signals = None;
    let mut rows = evodb.rows().unwrap();
    while let Some(row) = rows.next_row().unwrap() {
        match row {
            EvoRow::ListDiff {
                block,
                value,
            } => diffs.push((evo_key("dmn_D4", &block), value.to_vec())),
            EvoRow::Mined {
                llmq_type,
                quorum,
                value,
            } => {
                mined.push((evo_key("q_mc", &[&[llmq_type], &quorum[..]].concat()), value.to_vec()))
            }
            EvoRow::MinedAt {
                llmq_type,
                index,
                mined_height,
                base_height,
            } => {
                let mut rest = vec![llmq_type];
                rest.extend(index.iter().flat_map(|index| index.to_le_bytes()));
                rest.extend((!mined_height).to_be_bytes());
                let name = index.map_or("q_mcih", |_| "q_mcihi");
                mined_at.push((evo_key(name, &rest), base_height, hash(mined_height as usize)));
            }
            EvoRow::QuorumSnapshot {
                key,
                value,
            } => snapshots.push((evo_key("llmq_S", &key), value.to_vec())),
            EvoRow::Signals {
                block,
                legacy: false,
                value,
            } if block[..] == tip => signals = Some(value.to_vec()),
            _ => {}
        }
    }
    let diff = evo_key("dmn_D4", &hash(300));
    refuses("evodb", "diff", &[(diff, None)], "evodb has no masternode list diff");
    // The largest diff registers masternodes that later ones change; the smallest says nothing.
    let largest = diffs.iter().max_by_key(|(_, value)| value.len()).unwrap();
    let empty = diffs.iter().min_by_key(|(_, value)| value.len()).unwrap().1.clone();
    let edits = [(largest.0.clone(), Some(empty.clone()))];
    refuses("evodb", "empty diff", &edits, "its list diff does not apply");
    let early = [(evo_key("dmn_D4", &hash(1)), Some(empty))];
    refuses("evodb", "early diff", &early, "evodb has 1 masternode list diffs the best chain has");
    // A voting key that no later diff changes: only the merkle root tells.
    let added = decode_diff_d4(&mut &largest.1[..]).unwrap().added;
    let key = added[0].cold.key_id_voting;
    let at = largest.1.windows(20).rposition(|bytes| *bytes == key.as_bytes()[..]).unwrap();
    let mut voting = largest.1.clone();
    voting[at] ^= 1;
    let voting = [(largest.0.clone(), Some(voting))];
    refuses("evodb", "voting key", &voting, "has not the merkle root of its coinbase");
    // A payout script, which the merkle root leaves out: only the report tells.
    let script = &added[0].cold.script_payout;
    let at = largest.1.windows(script.len()).rposition(|bytes| bytes == &script[..]).unwrap();
    let mut payout = largest.1.clone();
    payout[at + script.len() / 2] ^= 1;
    let payout = [(largest.0.clone(), Some(payout))];
    refuses("evodb", "payout script", &payout, "differs from the source report in payoutAddress");
    // Scripts the report cannot tell apart: a key's own, printed as its hash's address, and an
    // operator's that has no address, where there was none.
    let mut key = vec![35, 33, 2];
    key.extend([7; 32]);
    key.push(0xac);
    let operator = at + script.len();
    assert!(added[0].cold.script_operator_payout.is_empty() && largest.1[operator] == 0);
    let scripts =
        [("owner", at - 1..operator, key), ("operator", operator..operator + 1, vec![1, 0x6a])];
    for (name, at, script) in scripts {
        let mut diff = largest.1.clone();
        diff.splice(at, script);
        let edits = [(largest.0.clone(), Some(diff))];
        let needle =
            format!("{} has an {name} payout script that is neither", added[0].pro_tx_hash);
        refuses("evodb", name, &edits, &needle);
    }
    // The hash that quorum members are scored by, which neither has.
    let confirmed = diffs.iter().find_map(|(key, value)| {
        let diff = decode_diff_d4(&mut &value[..]).unwrap();
        let (_, state) =
            diff.updated.iter().find(|(_, s)| s.fields & MnStateDiff::CONFIRMED_HASH != 0)?;
        Some((key.clone(), value.clone(), state.state().1.confirmed_hash_with_pro_tx))
    });
    let (key, mut value, scored) = confirmed.unwrap();
    let at = value.windows(32).position(|bytes| *bytes == scored.as_bytes()[..]).unwrap();
    value[at] ^= 1;
    refuses("evodb", "confirmed", &[(key, Some(value))], "that its confirmedHash does not make");
    // A new masternode has neither hash, and this one lies before its owner key.
    let owner = added[0].cold.key_id_owner;
    let at = largest.1.windows(20).position(|bytes| *bytes == owner.as_bytes()[..]).unwrap();
    let mut early = largest.1.clone();
    early[at - 1] ^= 1;
    let early = [(largest.0.clone(), Some(early))];
    refuses("evodb", "early hash", &early, "that its confirmedHash does not make");
    let mut paid = good.clone();
    let height = &mut paid["protx list"][0]["state"]["lastPaidHeight"];
    *height = json!(height.as_i64().unwrap() + 1);
    source.refuses(
        "paid",
        &paid,
        &params,
        true,
        "differs from the source report in lastPaidHeight",
    );
    let mut fewer = good.clone();
    fewer["protx list"].as_array_mut().unwrap().pop().unwrap();
    source.refuses("fewer", &fewer, &params, true, "is not in the source report");
    let list = evo_key("dmn_S3", &hash(2));
    refuses("evodb", "list", &[(list.clone(), Some(vec![0; 9]))], "at height 2: its list");
    // An empty list, as it should be, but of height 3.
    let other = [&hash(2)[..], &[3, 0, 0, 0], &[0; 4], &[0]].concat();
    refuses("evodb", "other list", &[(list, Some(other))], "is not the one its diffs make");

    let (row, base, block) = mined_at.last().unwrap().clone();
    let (commitment, value) = mined.iter().find(|(_, value)| value.ends_with(&block)).unwrap();
    refuses("evodb", "commitment", &[(commitment.clone(), None)], "rows with no commitment");
    refuses("evodb", "height row", &[(row.clone(), None)], "has the height row None");
    let other = Some((base + 1).to_le_bytes().to_vec());
    refuses("evodb", "other base", &[(row.clone(), other)], "has the height row Some(");
    let moved = [&value[..value.len() - 32], &hash(1)].concat();
    refuses("evodb", "moved", &[(commitment.clone(), Some(moved))], "its base is not in the best");
    // Every commitment of a block, with its height rows: only the block tells.
    let of_block = mined.iter().filter(|(_, value)| value.ends_with(&block)).map(|(key, _)| key);
    let at_block = mined_at.iter().filter(|(.., at)| *at == block).map(|(key, ..)| key);
    let both: Vec<_> = of_block.chain(at_block).map(|key| (key.clone(), None)).collect();
    refuses("evodb", "commitment and row", &both, "evodb has no commitment for its quorum");

    // One mined below the blocks that the credit pool is made from, once the period is 1.
    let below: Vec<_> = (1..299).map(hash).collect();
    let is_below = |value: &[u8]| below.iter().any(|block| value.ends_with(block));
    let (commitment, value) = mined.iter().find(|(_, value)| is_below(value)).unwrap();
    // The last byte of the hash of its verification vector, before two signatures and the block.
    let mut vector = value.clone();
    let at = vector.len() - 2 * 96 - 32 - 1;
    vector[at] ^= 1;
    let vector = [(commitment.clone(), Some(vector))];
    let mut late = params.clone();
    late.credit_pool_period_blocks = 1;
    for (case, params) in [("vector", &params), ("old vector", &late)] {
        let log = edit(&source.net.join("evodb"), &vector);
        source.refuses(
            &case.replace(' ', "-"),
            &good,
            params,
            true,
            "evodb has no commitment for its quorum",
        );
        std::fs::remove_file(log).unwrap();
    }

    // The first member's bit, after the mode and the count.
    let member = |value: &[u8]| [&value[..5], &[value[5] ^ 1], &value[6..]].concat();
    let members: Vec<_> =
        snapshots.iter().map(|(key, value)| (key.clone(), Some(member(value)))).collect();
    refuses("evodb", "members", &members, "quorum snapshot is not the one its lists make");
    let pool = evo_key("cpm_S", &tip);
    refuses("evodb", "pool", &[(pool, Some(vec![0; 9]))], "credit pool is not the blocks'");
    let early = [(evo_key("cpm_S", &hash(5)), Some(vec![0; 9]))];
    refuses("evodb", "early pool", &early, "evodb has 1 credit pools the best chain has");
    let at_tip = evo_key("mnhf_s2", &tip);
    refuses("evodb", "signals", &[(at_tip.clone(), None)], "evodb has no hard-fork signals");
    // One signal, whose bit's deployment has begun. No deployment has bit 20.
    let signals = signals.unwrap();
    assert_eq!((signals[0], signals.len()), (1, 6), "{signals:?}");
    let more = [&[2][..], &signals[1..], &[20, 200, 0, 0, 0]].concat();
    let above = [&[2][..], &signals[1..], &[20, 0, 0, 1, 0]].concat();
    for (case, row) in [("no signal", vec![0]), ("more signals", more), ("signal above", above)] {
        let edits = [(at_tip.clone(), Some(row))];
        refuses("evodb", case, &edits, "hard-fork signals are not the blocks'");
    }
    refuses("evodb", "unknown", &[(evo_key("dmn_S9", &tip), Some(vec![]))], "unknown record");
    let best = (evo_key("b_b4", &[]), Some(hash(5)));
    refuses("evodb", "best block", &[best], "at different blocks");
    refuses("evodb", "marker", &[(evo_key("b_dcs", &[]), Some(tip.clone()))], "UTXO snapshot");

    let chainstate = CoreChainstate::open(&source.net.join("chainstate")).unwrap();
    let mut coins = chainstate.coins().unwrap();
    let coin = [b"C", coins.next_coin().unwrap().unwrap().0].concat();
    refuses("chainstate", "coin", &[(coin, None)], "differ from the source report in");

    let block = |height: usize| [b"b", &hash(height)[..]].concat();
    refuses("blocks/index", "block", &[(block(9), None)], "which is not in the block index");
    refuses("blocks/index", "tip", &[([b"b", &tip[..]].concat(), None)], "the coins' tip");
    // The transaction count follows three numbers whose last bytes have no high bit.
    let index = LevelDbReader::open(&source.net.join("blocks/index")).unwrap();
    // A block below the tip that is read, for the commitment it mined.
    let key = [b"b", &mined_at[0].2[..]].concat();
    assert_ne!(mined_at[0].2, tip);
    let mut row = index.get(&key).unwrap().unwrap();
    let count = 1 + row.iter().enumerate().filter(|(_, byte)| **byte < 0x80).nth(2).unwrap().0;
    row[count] += 1;
    refuses("blocks/index", "count", &[(key, Some(row))], "the block index counts");
    let file = [b"f", &0_u32.to_le_bytes()[..]].concat();
    refuses("blocks/index", "file", &[(file, None)], "the block file records are not those of");
    refuses("blocks/index", "last file", &[(b"l".to_vec(), None)], "no last block file record");

    // The last byte of every block, which its header does not have.
    let flip = || {
        let files = std::fs::read_dir(source.net.join("blocks")).unwrap();
        for path in files.map(|file| file.unwrap().path()) {
            if path.file_name().unwrap().to_str().unwrap().starts_with("blk") {
                let mut bytes = std::fs::read(&path).unwrap();
                for record in records(&bytes, false) {
                    bytes[record.end - 1] ^= 1;
                }
                std::fs::write(&path, bytes).unwrap();
            }
        }
    };
    flip();
    let needle = "its transactions are not those of its merkle root";
    source.refuses("transactions", &good, &params, true, needle);
    flip();

    // With no edit it imports. So does it with no quorum snapshot, as the import makes them, and
    // with signals in a former release's order, of which one has expired.
    let report = SourceReport::parse(&source.report).unwrap();
    let import = |case: &str| {
        let fast = open(&source.home.path().join(case));
        source.transcode(&report, &params, &fast).unwrap().commit().unwrap();
        fast
    };
    let whole = import("whole");
    let mut edits: Vec<_> = snapshots.iter().map(|(key, _)| (key.clone(), None)).collect();
    let row = [&[2][..], &[28, 200, 0, 0, 0], &signals[1..]].concat();
    edits.push((at_tip, Some(row)));
    edit(&source.net.join("evodb"), &edits);
    let made = exact(&whole, &import("remade"), &["llmq_snapshot", "mnhf"]).unwrap();
    assert!(made.is_equal(), "{made:#?}");
}
