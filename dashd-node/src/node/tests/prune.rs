//! CH8-3: step 10's `NODE_NETWORK` and `GETBLOCKS`' prune stop on the node's own network.
//! The prune start sets the prune mode after step 3, on the store's `fastprune` sizes, as
//! regtest's `-prune` takes no target this small. Every history here is clean.

use std::collections::BTreeSet;
use std::net::TcpListener;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dash_p2p::CommandString;
use dash_p2p_core::{GetBlocks, Inv, InvType, ProtocolVersion};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec as _;
use dashd_chainstate::chain::genesis_block;
use dashd_p2p::processing::serve_blocks::BLOCKS_NEAR_TIP;
use dashd_p2p::processing::sync::block_hash;

use super::*;
use crate::init::flags::Prune;
use crate::p2p::amb::{Peer, branch, regtest};

const NODE_NETWORK_LINE: &str = "Setting NODE_NETWORK on non-prune mode\n";

/// A node on `dir` dialling `listener`, in prune mode (`-prune=1`) when `pruned`.
fn start_dialling(dir: &Path, listener: &TcpListener, pruned: bool) -> (Node, Lines) {
    let connect = format!("-connect={}", listener.local_addr().unwrap());
    let (mut node, log, _) =
        start(dir, &[&connect, "-dnsseed=0", "-fixedseeds=0", "-v2transport=0"]);
    assert!(node.app_init_early());
    if pruned {
        let interaction = node.interaction.as_mut().expect("step 3 ran");
        interaction.flags.prune = Prune::Manual;
        interaction.net.pruned = true;
    }
    assert!(node.app_init_main());
    (node, log)
}

/// The frames `peer` gets until `done` holds of them all, then for a quiet moment more.
fn frames_until(
    peer: &mut Peer,
    done: impl Fn(&[(CommandString, Vec<u8>)]) -> bool,
) -> Vec<(CommandString, Vec<u8>)> {
    let mut frames = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(600);
    while !done(&frames) {
        assert!(Instant::now() < deadline, "never came");
        frames.extend(peer.poll());
    }
    let quiet = Instant::now() + Duration::from_millis(300);
    while Instant::now() < quiet {
        frames.extend(peer.poll());
    }
    frames
}

/// The block hashes the `inv` frames name.
fn block_invs(frames: &[(CommandString, Vec<u8>)]) -> BTreeSet<dash_primitives::BlockHash> {
    frames
        .iter()
        .filter(|(c, _)| c.as_str() == "inv")
        .flat_map(|(_, p)| Inv::decode(&mut &p[..]).expect("an inv").inventory().to_vec())
        .filter(|i| i.inv_type() == InvType::Block)
        .map(|i| block_hash(&i))
        .collect()
}

fn getblocks(peer: &mut Peer, from: dash_primitives::BlockHash) {
    let mut buf = Vec::new();
    GetBlocks::new(ProtocolVersion::new(70242), vec![from], dash_primitives::BlockHash::ZERO)
        .encode(&mut buf);
    peer.send("getblocks", &buf);
}

/// With `-prune` off, step 10 logs Core's line and the node signals `NODE_NETWORK`; in prune
/// mode neither, and `GETBLOCKS` stops at the first block no later than the tip less the blocks
/// a pruned node likely keeps, that block included, while a locator at it is served to the tip.
// Core: v24.0.2 src/init.cpp:1131, :2338-2351; src/net_processing.cpp:4683-4710
#[test]
fn prune_mode_drops_node_network_and_stops_getblocks_at_old_blocks() {
    let p = regtest();
    let genesis = genesis_block(&p);
    let likely = BLOCKS_NEAR_TIP - 3600 / p.consensus.pow_target_spacing;
    let boundary = 6;
    let n = usize::try_from(likely).unwrap() + boundary;
    let blocks = branch(&p, *genesis.header(), 0, &vec![1; n], 0x3c);
    let tip = blocks.last().unwrap().hash();
    for pruned in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (mut node, log) = start_dialling(dir.path(), &listener, pruned);
        assert_eq!(has(&log, NODE_NETWORK_LINE), !pruned, "pruned {pruned}");
        let v = node.chain().expect("V runs").handle().clone();
        for b in &blocks {
            v.process_block(Arc::clone(b), true, None, true).recv().expect("V");
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let mut peer = Peer::dialled(&listener, &p, blocks.len() as i32, now);
        let greeted =
            frames_until(&mut peer, |f| f.iter().any(|(c, _)| c.as_str() == "getheaders"));
        let (_, version) = greeted.iter().find(|(c, _)| c.as_str() == "version").expect("version");
        let services = u64::from_le_bytes(version[4..12].try_into().unwrap());
        assert_eq!(services & 1 != 0, !pruned, "NODE_NETWORK, pruned {pruned}");
        assert_ne!(services & (1 << 10), 0, "NODE_NETWORK_LIMITED");

        getblocks(&mut peer, genesis.hash());
        getblocks(&mut peer, blocks[boundary - 2].hash());
        getblocks(&mut peer, blocks[boundary - 1].hash());
        let announced = block_invs(&frames_until(&mut peer, |f| block_invs(f).contains(&tip)));
        assert_eq!(announced.contains(&blocks[0].hash()), !pruned, "pruned {pruned}");
        let at_boundary = announced.contains(&blocks[boundary - 1].hash());
        assert_eq!(at_boundary, !pruned, "height {boundary}, pruned {pruned}");
        assert!(
            blocks[boundary..].iter().all(|b| announced.contains(&b.hash())),
            "pruned {pruned}"
        );
        node.shutdown();
    }
}

/// Step 10's initial prune and `-reindex`'s cleanup, on small block files (the store's
/// `fastprune` sizes; each start sets the prune mode after step 3, as regtest's `-prune` takes no
/// target this small). Every history here is clean.
#[cfg(feature = "test-support")]
mod startup {
    use std::collections::BTreeMap;

    use dash_chain::ChainPolicy;
    use dash_clock::Clock;
    use dashd_mining::{BlockTemplateSource as _, ChainTemplateSource, Grind, TemplateTxs, grind};

    use super::*;

    const PRUNING: &str = "init message: Pruning blockstore…";
    const REMOVING: &str =
        "Removing unusable blk?????.dat and rev?????.dat files for -reindex with -prune";
    /// Below the usage the next allocation brings, so every file `MinBlocksToKeep()` allows goes.
    const TARGET: Prune = Prune::Target(1 << 20);

    /// What step 11 starts on: `blk00000.dat` and `rev00000.dat` there, and block 1's data.
    type AtImport = Arc<Mutex<Option<(bool, bool, bool)>>>;

    fn file(dir: &Path, kind: &str, n: u32) -> PathBuf {
        dir.join("regtest").join("blocks").join(format!("{kind}{n:05}.dat"))
    }

    /// The `blk?????.dat` files in `dir`'s blocks directory.
    fn blk_files(dir: &Path) -> BTreeSet<String> {
        let blocks = dir.join("regtest").join("blocks");
        (std::fs::read_dir(blocks).unwrap())
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.starts_with("blk") && f.ends_with(".dat"))
            .collect()
    }

    /// The databases a refused start opens before its refusal, compared by their entries: a
    /// RocksDB open and close rewrites their record files (WAL, SST, MANIFEST, CURRENT).
    fn opened_stores() -> [(&'static str, &'static dashd_store::DbSchema); 4] {
        [
            ("chainstate", &dashd_chainstate::store::CHAINSTATE_SCHEMA),
            (crate::instantsend::ISDB_DIR, &dashd_locks::is::db::SCHEMA),
            (crate::init::quorums::QUORUM_DB_DIR, &dashd_quorums::store::QUORUMDB_SCHEMA),
            (crate::init::recsigs::RECSIG_DB_DIR, &dashd_quorums::recsig_store::RECSIGDB_SCHEMA),
        ]
    }

    /// A file that holds no records: the debug log, and a database's lock, info logs and
    /// options file.
    fn record_less(path: &Path) -> bool {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        path == Path::new("debug.log")
            || name == "LOCK"
            || name == "LOG"
            || name.starts_with("LOG.old.")
            || name.starts_with("OPTIONS-")
    }

    /// Every entry of each of [`opened_stores`] under `dir`'s network directory, read only.
    fn opened_store_rows(dir: &Path) -> Vec<(&'static str, u16, Vec<u8>, Vec<u8>)> {
        use dashd_store::KvRead as _;
        let net = dir.join("regtest");
        (opened_stores().into_iter())
            .flat_map(|(name, schema)| {
                let db = (dashd_store::RocksEngine::open_read_only(&net.join(name), schema))
                    .unwrap()
                    .expect("the store exists");
                let rows: Vec<_> = (schema.all_cfs())
                    .flat_map(|cf| {
                        let rows: Vec<_> = db.iter_prefix(cf, &[]).map(Result::unwrap).collect();
                        rows.into_iter().map(move |(k, v)| (name, cf.index() as u16, k, v))
                    })
                    .collect();
                rows
            })
            .collect()
    }

    /// Every file under `dir`'s network directory, by its path there, with its bytes.
    fn datadir_bytes(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(root: &Path, at: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for e in std::fs::read_dir(at).unwrap() {
                let path = e.unwrap().path();
                if path.is_dir() {
                    walk(root, &path, out);
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    out.insert(path.strip_prefix(root).unwrap().to_path_buf(), bytes);
                }
            }
        }
        let root = dir.join("regtest");
        let mut out = BTreeMap::new();
        walk(&root, &root, &mut out);
        out
    }

    /// A node on `dir` through step 3 with `argv`, in prune mode `prune`, on small block files.
    fn small(dir: &Path, argv: &[&str], prune: Prune) -> (Node, Lines) {
        let (mut node, log, _) = start(dir, argv);
        assert!(node.app_init_early());
        let interaction = node.interaction.as_mut().expect("step 3 ran");
        interaction.flags.prune = prune;
        interaction.net.pruned = prune.enabled();
        node.steps.before_open = Some(Box::new(|opening| opening.blocks_config().fastprune = true));
        (node, log)
    }

    /// A node on `dir` through step 13 with `argv`, in prune mode `prune`, on small block files,
    /// recording [`AtImport`] for block `first` as step 11 starts.
    fn start_small(
        dir: &Path,
        argv: &[&str],
        prune: Prune,
        first: Option<dash_primitives::BlockHash>,
    ) -> (Node, Lines, AtImport) {
        let (mut node, log) = small(dir, argv, prune);
        let at = AtImport::default();
        let (seen, root) = (Arc::clone(&at), dir.to_path_buf());
        node.steps.before_import = Some(Box::new(move |v, _, _| {
            assert!(!v.holds_for_startup_abc());
            let r = v.reader();
            let data = first
                .and_then(|h| r.lookup(&h))
                .and_then(|id| r.entry(id))
                .is_some_and(|e| e.status.has(dash_chain::Status::HAVE_DATA));
            let there = |kind| file(&root, kind, 0).exists();
            *seen.lock().unwrap() = Some((there("blk"), there("rev"), data));
        }));
        assert!(node.app_init_main(), "init");
        (node, log, at)
    }

    /// Mines `n` blocks on `node`'s tip from its own templates; the first one's hash.
    fn mine(node: &Node, n: u32) -> dash_primitives::BlockHash {
        let chain = node.chain().expect("V runs").handle().clone();
        let clock: Arc<dyn Clock> = node.clock.clone();
        let params = Arc::new(node.params.chain.clone());
        let source = ChainTemplateSource::new(chain.clone(), params, clock, None);
        let pow = *source.pow().expect("regtest's PoW");
        let mut first = None;
        for _ in 0..n {
            let mut block = source.create_new_block(&[0x51], TemplateTxs::None).expect("template");
            let mut tries = u64::MAX;
            assert_eq!(grind(&mut block.block, &pow, &mut tries, &|| false), Grind::Found);
            first.get_or_insert(block.block.hash());
            let r = chain.process_block(Arc::new(block.block), true, None, true).recv();
            assert!(r.is_ok_and(|r| r.accepted), "accepted");
        }
        first.expect("a block")
    }

    fn stop(mut node: Node) {
        assert!(node.steps.join_import(), "loadblk ends");
        node.shutdown();
    }

    /// A clean history on `dir` with `-prune` off, long enough that `MinBlocksToKeep()` lets
    /// whole files go: its height and block 1's hash.
    fn history(dir: &Path) -> (u32, dash_primitives::BlockHash) {
        let (node, log, at) = start_small(dir, &[], Prune::Off, None);
        let policy = ChainPolicy::for_setup(&node.params.chain, false);
        let n = u32::try_from(policy.prune_after_height).unwrap() + policy.min_blocks_to_keep + 112;
        let first = mine(&node, n);
        assert!(!has(&log, PRUNING) && !has(&log, REMOVING));
        assert!(at.lock().unwrap().is_some());
        stop(node);
        (n, first)
    }

    /// Step 10 in prune mode prunes before step 11 starts (Core's `PruneAndFlush`): the files
    /// `MinBlocksToKeep()` allows are gone and block 1 has no data as step 11 starts, after Core's
    /// init message. With `-prune` off nothing of it runs, and `-reindex` alone removes no file.
    /// Under `-reindex` in prune mode step 10 does not run, and the load runs Core's cleanup:
    /// `blk00000.dat` was pruned, so no run from it is left and every blk file goes, with every
    /// rev file.
    // Core: v24.0.2 src/init.cpp:2338-2347; src/node/chainstate.cpp:168-175;
    // src/node/blockstorage.cpp:460-500
    #[test]
    fn step_10_prunes_before_step_11_unless_reindexing_and_reindex_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let (n, first) = history(dir.path());

        let (node, log, at) = start_small(dir.path(), &["-reindex"], Prune::Off, Some(first));
        assert!(!has(&log, PRUNING) && !has(&log, REMOVING));
        assert_eq!(*at.lock().unwrap(), Some((true, true, false)), "wiped, files kept");
        stop(node);

        let (node, log, at) = start_small(dir.path(), &[], TARGET, Some(first));
        assert!(has(&log, PRUNING) && !has(&log, REMOVING));
        assert_eq!(*at.lock().unwrap(), Some((false, false, false)), "pruned before step 11");
        let v = node.chain().expect("V runs").handle().clone();
        assert_eq!(v.query(|q| q.have_pruned).recv(), Ok(true));
        assert_eq!(v.view().snap.tip.tip_height, n);
        stop(node);

        let (node, log, at) = start_small(dir.path(), &["-reindex"], TARGET, Some(first));
        assert!(!has(&log, PRUNING) && has(&log, REMOVING));
        assert_eq!(*at.lock().unwrap(), Some((false, false, false)));
        let blocks = dir.path().join("regtest").join("blocks");
        let left: Vec<_> = std::fs::read_dir(&blocks)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".dat") && (f.starts_with("blk") || f.starts_with("rev")))
            .collect();
        assert!(left.iter().all(|f| f == "blk00000.dat" || f == "rev00000.dat"), "{left:?}");
        stop(node);
    }

    /// The wallets of a pruned node see which blocks it no longer has.
    // Core: v24.0.7 src/node/interfaces.cpp WalletChain's haveBlockOnDisk, hasBlocks, havePruned
    #[test]
    fn the_wallets_see_what_was_pruned() {
        use dashd_wallet_api::WalletChain as _;

        let dir = tempfile::tempdir().unwrap();
        let (n, first) = history(dir.path());
        let (node, _, _) = start_small(dir.path(), &[], TARGET, None);
        let chain = node.wallet_chain();
        let tip = chain.tip().expect("a tip");
        assert_eq!(u32::try_from(tip.height), Ok(n));
        assert!(chain.have_pruned() && chain.have_block_on_disk(tip.height));

        let kept = (1..tip.height).find(|h| chain.have_block_on_disk(*h)).expect("some are left");
        assert!(kept > 1, "block 1 was pruned");
        assert!(chain.has_blocks(&tip.hash, kept, None));
        assert!(!chain.has_blocks(&tip.hash, kept - 1, None));
        assert!(!chain.has_blocks(&tip.hash, 0, Some(kept - 1)));

        let gone = chain.find_block(&first).expect("still indexed");
        assert!(gone.key.height == 1 && gone.in_active_chain && !gone.has_data);
        assert!(chain.read_block(&first).expect("nothing to read").is_none());
        let kept = chain.block_hash(kept).expect("on the chain");
        assert!(chain.read_block(&kept).expect("the files read").is_some());
        stop(node);
    }

    /// Step 10's prune whose write fails: Core's `AbortNode` line, then `PruneAndFlush`'s failure
    /// line, then init's shutdown check after step 10 exits. Step 10a's line and step 11 never
    /// come.
    // Core: v24.0.2 src/init.cpp:2338-2359; src/validation.cpp:3152-3159
    #[test]
    fn a_failed_write_in_step_10s_prune_exits_init_before_step_11() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().unwrap();
        history(dir.path());
        let (mut node, log) = small(dir.path(), &[], TARGET);
        let faults = Arc::new(Mutex::new(None));
        let (opened, arm) = (Arc::clone(&faults), faults);
        node.steps.before_open = Some(Box::new(move |opening| {
            opening.blocks_config().fastprune = true;
            *opened.lock().unwrap() = Some(opening.faults());
        }));
        node.steps.before_pool_attach = Some(Box::new(move |_, _| {
            let faults = arm.lock().unwrap().take().expect("opened");
            faults.durable_write.store(true, Ordering::SeqCst);
        }));
        let imported = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&imported);
        node.steps.before_import =
            Some(Box::new(move |_, _, _| seen.store(true, Ordering::SeqCst)));
        assert!(!node.app_init_main());
        let system =
            "System error while flushing: rocksdb error (Io): injected durable write failure";
        let order = [
            PRUNING.to_owned(),
            format!("*** {system}"),
            format!("PruneAndFlush: failed to flush state ({system})"),
            "Shutdown requested. Exiting.".to_owned(),
        ];
        let at: Vec<usize> = order.iter().map(|l| position(&log, l)).collect();
        assert!(at.is_sorted(), "{at:?}");
        assert!(!has(&log, NODE_NETWORK_LINE));
        assert!(!imported.load(Ordering::SeqCst), "step 11 never started");
        node.shutdown();
    }

    /// A `-reindex` start in prune mode that stops before its scan ends leaves the reindex flag
    /// stored. The next start in prune mode resumes it without the argument: step 10 does not run,
    /// Core's `fReindex` being the stored flag too, nor does the cleanup, which runs on the
    /// argument alone, so every blk file the first start kept is there as step 11 starts.
    // Core: v24.0.2 src/init.cpp:2340-2341; src/node/chainstate.cpp:168-175;
    // src/node/blockstorage.cpp:401-404
    #[test]
    fn a_resumed_reindex_in_prune_mode_neither_prunes_at_step_10_nor_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let (n, _) = history(dir.path());
        let (mut node, log) = small(dir.path(), &["-reindex"], TARGET);
        let kept = Arc::new(Mutex::new(None));
        let (seen, root) = (Arc::clone(&kept), dir.path().to_path_buf());
        let shutdown = Arc::clone(&node.shutdown);
        node.steps.before_import = Some(Box::new(move |v, _, _| {
            assert!(!v.holds_for_startup_abc());
            *seen.lock().unwrap() = Some(blk_files(&root));
            shutdown.start_shutdown();
        }));
        assert!(!node.app_init_main(), "stopped before the scan");
        assert!(has(&log, REMOVING) && !has(&log, PRUNING));
        stop(node);
        let kept = kept.lock().unwrap().take().expect("step 11 started");
        assert!(kept.contains("blk00000.dat"), "{kept:?}");

        let (mut node, log) = small(dir.path(), &[], TARGET);
        let at = Arc::new(Mutex::new(None));
        let (seen, root) = (Arc::clone(&at), dir.path().to_path_buf());
        node.steps.before_import = Some(Box::new(move |v, _, _| {
            assert!(!v.holds_for_startup_abc());
            *seen.lock().unwrap() = Some(blk_files(&root));
        }));
        assert!(node.app_init_main(), "init");
        assert!(!has(&log, PRUNING) && !has(&log, REMOVING));
        assert_eq!(*at.lock().unwrap(), Some(kept), "every kept blk file at step 11");
        assert!(node.steps.join_import(), "loadblk ends");
        let v = node.chain().expect("V runs").handle().clone();
        assert_eq!(v.view().snap.tip.tip_height, n, "the resumed reindex");
        node.shutdown();
    }

    /// Under `-prune`, step 8 has opened each index before step 10's `PruneAndFlush` starts, so
    /// the prune lock of every index that allows pruning is in the hub there, none above the
    /// loaded tip. `-prune` turns the txindex off, which has no lock.
    // Core: v24.0.2 src/init.cpp:1092-1096, :2305-2310, :2338-2347; src/index/base.cpp:542-548
    #[test]
    fn each_index_prune_lock_is_in_the_hub_as_step_10_starts() {
        let dir = tempfile::tempdir().unwrap();
        let (n, _) = history(dir.path());
        let argv = ["-prune=1", "-coinstatsindex", "-blockfilterindex", "-timestampindex"];
        let (mut node, log) = small(dir.path(), &argv, Prune::Manual);
        let seen = Arc::new(Mutex::new(None));
        let at = Arc::clone(&seen);
        node.steps.before_prune = Some(Box::new(move |hub, chain| {
            let r = chain.handle().reader();
            let tip = r.entry(chain.handle().view().snap.tip.tip).expect("the loaded tip");
            let new = dash_chain::BlockRef {
                id: tip.id,
                hash: tip.hash,
                height: tip.height,
            };
            let mut locks = hub.actual_locks(&new);
            locks.sort_unstable();
            *at.lock().unwrap() = Some(locks);
        }));
        assert!(node.app_init_main(), "init");
        assert!(has(&log, PRUNING));
        let locks = seen.lock().unwrap().take().expect("step 10 ran");
        let names: Vec<_> = locks.iter().map(|l| l.0).collect();
        assert_eq!(names, ["basic block filter index", "coinstatsindex", "timestampindex"]);
        assert!(locks.iter().all(|l| l.1 <= n), "{locks:?}");
        stop(node);
    }

    /// A chainstate wipe an earlier start left unfinished resumes as `-reindex-chainstate` does,
    /// with the indexes opened only at the end of step 11's import. In prune mode that start is
    /// refused with Core's `-reindex-chainstate` refusal, from the stored markers before the
    /// chainstate open writes anything: no prune runs and no wipe resumes. Every file keeps its
    /// bytes but the databases opened before the refusal, which keep their entries, and files
    /// that hold no records. Without prune mode the wipe resumes.
    // Core: v24.0.2 src/init.cpp:1261-1262, :2279
    #[test]
    fn prune_mode_refuses_a_resumed_chainstate_wipe() {
        const RESUMING: &str = "Resuming the interrupted wipe of the chainstate";
        let dir = tempfile::tempdir().unwrap();
        let (n, _) = history(dir.path());
        let net = dir.path().join("regtest");
        chainstate_put(&net, |put| dashd_chainstate::store::Meta::put_wiping(put, true));
        let tree = datadir_bytes(dir.path());
        let rows = opened_store_rows(dir.path());

        let argv = ["-prune=1", "-coinstatsindex", "-blockfilterindex"];
        let (mut node, log, stderr) = start(dir.path(), &argv);
        assert!(node.app_init_early() && !node.app_init_main());
        let refusal = crate::init::checks::PRUNE_REINDEX_CHAINSTATE;
        let last = stderr.lock().unwrap().last().cloned();
        assert_eq!(last, Some(format!("Error: {refusal}\n")));
        assert!(!has(&log, RESUMING) && !has(&log, PRUNING));
        node.shutdown();
        let after = datadir_bytes(dir.path());
        let in_store = |p: &Path| opened_stores().iter().any(|(name, _)| p.starts_with(name));
        let changed: Vec<_> = (tree.keys().chain(after.keys()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|p| tree.get(*p) != after.get(*p) && !record_less(p) && !in_store(p))
            .collect();
        assert!(changed.is_empty(), "{changed:?}");
        assert!(opened_store_rows(dir.path()) == rows, "an opened store's entries changed");

        let (mut node, log, _) = start_small(dir.path(), &[], Prune::Off, None);
        assert!(has(&log, RESUMING));
        assert!(node.steps.join_import(), "loadblk ends");
        let v = node.chain().expect("V runs").handle().clone();
        assert_eq!(v.view().snap.tip.tip_height, n, "rebuilt over the kept block index");
        node.shutdown();
    }
}
