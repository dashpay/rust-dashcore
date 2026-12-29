//! Indexes under `-prune` (feature_index_prune's lock sequence) on `-fastprune` block files: a toy
//! mandatory subscriber over V's own feeds, its prune lock against Core's `height_first`, the
//! `DisconnectTip` moveback and `BaseIndex::Init`'s prune check, under the FT's deployment
//! arguments. Every history here is clean.

use dash_params::{ChainOption, ChainParamsBuilder, Network, Release};

use super::super::support::regtest_keep;
use super::liveness::{LateFeeds, LateIndex, Subscriber, toy_cfg, toy_db};
use super::*;
use crate::flush::{LogCat, PRUNE_LOCK_BUFFER};
use crate::subscriber::{ChainFeedTable, NoBlocks, PRUNE_VIOLATION, SubscriberDriver, ToyIndex};

/// The padded blocks: several files, the lowest more than `MinBlocksToKeep()` below the tip.
const BLOCKS: u32 = 400;
/// The blocks a reorg disconnects.
const DEPTH: u32 = 20;

/// feature_index_prune's `DEPLOYMENT_ARGS`, which keep its padded blocks below DIP3.
fn ft_params() -> Arc<ChainSetup> {
    let setup = ChainParamsBuilder::new(Network::Regtest, Release::V24_0)
        .arg(ChainOption::Dip3Params, "3000:3000")
        .arg(ChainOption::TestActivationHeight, "v20@3000")
        .arg(ChainOption::TestActivationHeight, "mn_rr@3000")
        .build();
    Arc::new(setup.expect("the FT's regtest"))
}

/// A pruned node under [`ft_params`], its automatic check off, with `data` Synced at the tip of [`BLOCKS`] padded
/// blocks on its own thread over V's feeds, and its durable locator at the tip.
struct Indexed {
    st: Stores,
    rig: Rig,
    chain: Vec<Mined>,
    obs: Arc<RecordingObserver>,
    sub: Option<Subscriber>,
    db: Arc<GuardedEngine<ProbeEngine>>,
    _feeds: Arc<LateFeeds>,
}

impl Indexed {
    fn new(data: ToyIndex) -> Indexed {
        let (mut st, feeds, idx): (Stores, Arc<LateFeeds>, Arc<LateIndex>) =
            Stores::pruned_with_subscriber();
        st.p = ft_params();
        let off = Arc::new(AtomicBool::new(false));
        let (rig, chain, obs) = pruned_node(&st, BLOCKS, 0, &off);
        let chain_feeds = rig.v.query(|q| q.chain.feeds()).recv().expect("V");
        feeds.fill(ChainFeedTable::new(chain_feeds));
        assert!(idx.0.set(rig.v.reader().clone()).is_ok(), "set once");
        let db = toy_db();
        let sub = Subscriber::start_with(st.hub.clone(), data, Arc::clone(&db));
        sub.wait_live();
        let me = Indexed {
            st,
            rig,
            chain,
            obs,
            sub: Some(sub),
            db,
            _feeds: feeds,
        };
        me.durable_at_tip();
        me
    }

    fn tip(&self) -> &Mined {
        self.chain.last().expect("a tip")
    }

    /// An ALWAYS, then the subscriber's durable locator at V's tip.
    fn durable_at_tip(&self) {
        assert_eq!(self.rig.v.flush(FlushStateMode::Always).recv(), Ok(()));
        let id = self.sub.as_ref().expect("running").id;
        let tip = self.tip().hash();
        let at_tip = || self.st.hub.durable_locator(id).is_some_and(|l| l.hash == tip);
        assert!(until(at_tip), "the subscriber's locator at the tip");
    }

    /// Each file's size and last height, the current file last.
    fn files(&self) -> Vec<(u64, u32)> {
        self.st.files.read(|f| {
            (0..=f.last_file())
                .map(|n| f.file_info(n).map_or((0, 0), |i| (i.size, i.height_last)))
                .collect()
        })
    }

    /// `pruneblockchain`'s manual prune at `height`: the prune lines it logged with `what` in
    /// them, and the files it selected.
    fn prune(&self, height: u32, what: &str) -> (Vec<String>, Vec<u32>) {
        let (lines, picks) = (self.obs.lines(LogCat::Prune).len(), selected(&self.obs.marks()));
        assert_eq!(self.rig.v.prune_block_files_manual(height).recv(), Ok(()));
        let logged = self.obs.lines(LogCat::Prune).split_off(lines);
        let picked = selected(&self.obs.marks()).split_off(picks.len());
        (logged.into_iter().filter(|l| l.contains(what)).collect(), picked.concat())
    }

    /// A heavier branch of `DEPTH + 1` blocks from `DEPTH` below the tip: the reorg disconnects
    /// `DEPTH` blocks. The prune lines it logged with `what` in them.
    fn reorg(&mut self, what: &str) -> Vec<String> {
        let fork = self.chain[self.chain.len() - 1 - DEPTH as usize].clone();
        let side = branch(&self.rig.p, &fork, DEPTH + 1, 11);
        let lines = self.obs.lines(LogCat::Prune).len();
        for m in &side {
            self.accept(m);
        }
        assert_eq!(super::super::failure::tip(&self.rig), self.rig.id(side.last().expect("tip")));
        let logged = self.obs.lines(LogCat::Prune).split_off(lines);
        self.chain.truncate(fork.height as usize);
        self.chain.extend(side);
        self.durable_at_tip();
        logged.into_iter().filter(|l| l.contains(what)).collect()
    }

    /// `m`, with V's clock moved up to its time first, as the FT's nodes run on the wall clock.
    fn accept(&self, m: &Mined) {
        let now = self.rig.clock.mocktime().max(i64::from(m.time()));
        self.rig.clock.set_mocktime(now);
        self.rig.accept(m);
    }

    /// `n` more padded blocks on the tip.
    fn mine(&mut self, n: u32) {
        let more = padded_branch(&self.rig.p, self.tip(), n);
        for m in &more {
            self.accept(m);
        }
        self.chain.extend(more);
    }

    /// `GetFirstStoredBlock(tip)`'s height.
    fn first_stored(&self) -> u32 {
        let tip = self.tip().hash();
        let read = self.rig.v.query(move |q| {
            let id = q.chain.reader().lookup(&tip).expect("indexed");
            q.first_stored_block(id).expect("a stored block").height
        });
        read.recv().expect("V answers")
    }

    /// The toy's open on its database: Core's `BaseIndex::Init` on a restart with the index.
    fn reopen(&self, data: ToyIndex) -> Result<SubscriberDriver<ToyIndex>, String> {
        let open = SubscriberDriver::open(
            data,
            Arc::clone(&self.db),
            self.st.hub.clone(),
            Arc::new(NoBlocks),
            toy_cfg(),
        );
        open.map_err(|e| e.to_string())
    }

    fn finish(mut self) {
        self.rig.assert_no_abort();
        let exit = self.rig.stop();
        assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
        drop(exit);
        if let Some(sub) = self.sub.take() {
            sub.finish();
        }
        assert!(self.st.latch.tripped().is_none());
    }
}

// Core: v24.0.2 src/node/blockstorage.cpp:167-189 (FindFilesToPruneManual);
// src/validation.cpp:3003-3024
/// Core's manual selection at `tip` for `height` under the prune locks `height_first`: every
/// file but the current one, with data, whose last block is at most `min(height, last_prune,
/// tip − MinBlocksToKeep())`, `last_prune` being `max(1, min(tip, height_first − 11))` over the
/// locks.
fn core_manual(files: &[(u64, u32)], height: u32, tip: u32, locks: &[u32]) -> Vec<u32> {
    let last_prune = locks.iter().fold(i64::from(tip), |p, &first| {
        p.min(i64::from(first) - i64::from(PRUNE_LOCK_BUFFER) - 1).max(1)
    });
    let bound = i64::from(height).min(last_prune).min(i64::from(tip - regtest_keep()));
    let current = u32::try_from(files.len() - 1).expect("a file count");
    (0..current)
        .filter(|&n| {
            let (size, last) = files[n as usize];
            size != 0 && i64::from(last) <= bound
        })
        .collect()
}

/// Core's "%s limited pruning to height %d" for a lock at `height_first`.
fn limited(name: &str, height_first: u32) -> String {
    format!("{name} limited pruning to height {}", height_first - PRUNE_LOCK_BUFFER - 1)
}

/// Core's "%s prune lock moved back to %d" at each disconnect of a reorg from `tip` down to the
/// block above `fork`.
fn moved_back(name: &str, tip: u32, fork: u32) -> Vec<String> {
    (fork..tip).rev().map(|h| format!("{name} prune lock moved back to {h}")).collect()
}

/// feature_index_prune's lock sequence on `-fastprune` files, with heights from the chain's
/// `MinBlocksToKeep()`:
/// - a manual prune below the tip with the index Synced at the tip T logs Core's limited line at
///   T − 11 (Core's `height_first` T) and takes Core's selection;
/// - a reorg of `DEPTH` blocks logs Core's moveback at each disconnect, down to the fork;
/// - with the index stopped at L, a prune below L leaves it to open again at L, and its lock is
///   then L, as Core's `Init` sets it: a prune at the tip logs the limited line at L − 11, takes
///   Core's selection under it, and every block from L − 10 up keeps its data, the index's
///   unprocessed ones included;
/// - stopped again, a prune past L makes its open fail with Core's init error.
// Core: v24.0.2 src/index/base.cpp:123-162, :540-552; src/validation.cpp:3003-3018, :3303-3312
#[test]
fn an_index_prune_lock_replays_feature_index_prunes_values() {
    let mut ix = Indexed::new(ToyIndex::mandatory());
    let t = ix.tip().height;
    let files = ix.files();
    let height = files[0].1;
    assert!(height < t - regtest_keep(), "the manual height binds");
    let (lines, picked) = ix.prune(height, "limited pruning");
    assert_eq!(lines, [limited("toyindex", t)]);
    assert_eq!(picked, core_manual(&files, height, t, &[t]));
    assert_eq!(picked, [0]);

    let moved = ix.reorg("moved back");
    assert_eq!(moved, moved_back("toyindex", t, t - DEPTH));

    let l = ix.tip().clone();
    ix.sub.take().expect("running").finish();
    ix.mine(regtest_keep() + 100);
    let files = ix.files();
    let below = files[1].1;
    assert!(below + PRUNE_LOCK_BUFFER < l.height, "well below L");
    let (lines, picked) = ix.prune(below, "limited pruning");
    assert!(lines.is_empty(), "no lock");
    assert_eq!(picked, core_manual(&files, below, ix.tip().height, &[]));
    assert!(ix.first_stored() <= l.height, "L keeps its data");

    let reopened = ix.reopen(ToyIndex::mandatory()).expect("opens at L");
    assert_eq!(reopened.durable().map(|d| d.hash), Some(l.hash()));
    let (tip, files) = (ix.tip().height, ix.files());
    let (lines, picked) = ix.prune(tip, "limited pruning");
    assert_eq!(lines, [limited("toyindex", l.height)]);
    assert_eq!(picked, core_manual(&files, tip, tip, &[l.height]));
    assert!(!picked.is_empty(), "the lock leaves files to take");
    let kept = ix.chain.iter().filter(|m| m.height + PRUNE_LOCK_BUFFER >= l.height);
    for m in kept {
        assert!(ix.rig.status(m).has(Status::HAVE_DATA), "{} keeps its data", m.height);
    }
    drop(reopened);

    let files = ix.files();
    let (lines, picked) = ix.prune(tip, "limited pruning");
    assert!(lines.is_empty(), "no lock");
    assert_eq!(picked, core_manual(&files, tip, tip, &[]));
    assert!(ix.first_stored() > l.height, "L's data is pruned");
    let refused = ix.reopen(ToyIndex::mandatory()).map(|_| ()).expect_err("refused");
    assert_eq!(refused, format!("toyindex{PRUNE_VIOLATION}"));
    assert!(ix.st.hub.actual_locks(&block_ref_of(&ix, ix.tip())).is_empty(), "the lock left");
    ix.finish();
}

/// Core's `AllowPrune()` false, as txindex's: Synced at the tip, the subscriber logs no limited
/// line at a manual prune, which takes Core's selection with no lock, and no moveback line at a
/// reorg. Stopped at L and opened again there, it doesn't bound a prune at the tip either, which
/// takes files past L − 11, where a lock would have stopped it.
// Core: v24.0.2 src/index/txindex.h:25; src/index/base.cpp:542-548; src/validation.cpp:3303-3312
#[test]
fn a_subscriber_without_a_prune_lock_neither_bounds_a_prune_nor_logs_a_moveback() {
    let mut no_lock = ToyIndex::mandatory();
    no_lock.allow_prune = false;
    let mut ix = Indexed::new(no_lock.clone());
    let (t, files) = (ix.tip().height, ix.files());
    let (lines, picked) = ix.prune(t, "toyindex");
    assert!(lines.is_empty(), "{lines:?}");
    assert_eq!(picked, core_manual(&files, t, t, &[]));
    assert!(!picked.is_empty());

    let moved = ix.reorg("toyindex");
    assert!(moved.is_empty(), "{moved:?}");

    let l = ix.tip().height;
    ix.sub.take().expect("running").finish();
    ix.mine(regtest_keep() + 100);
    let reopened = ix.reopen(no_lock).expect("opens at L");
    let (tip, files) = (ix.tip().height, ix.files());
    let (lines, picked) = ix.prune(tip, "toyindex");
    assert!(lines.is_empty(), "{lines:?}");
    assert_eq!(picked, core_manual(&files, tip, tip, &[]));
    let top = picked.iter().map(|&n| files[n as usize].1).max().expect("a selection");
    assert!(top + PRUNE_LOCK_BUFFER + 1 > l, "past where a lock at L stops: {top}");
    drop(reopened);
    ix.finish();
}

fn block_ref_of(ix: &Indexed, m: &Mined) -> dash_chain::BlockRef {
    dash_chain::BlockRef {
        id: ix.rig.id(m),
        hash: m.hash(),
        height: m.height,
    }
}
