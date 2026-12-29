//! The block files' side of the prune (CH2 §2.7, §4.2, §4.5): step 0's decision on V, the node's
//! host over ST2's block files, and Core's prune-lock bound. Step 7's selection, clears and apply
//! run on W ([`FlushMachine`](super::FlushMachine)); step 12 unlinks.

use std::cell::Cell;
use std::sync::Arc;

use dashd_store::flatfile::{BlockFiles, FlatFs, PrunePlan, last_prunable, last_prunable_manual};

use super::observer::{BenchTimer, FlushObserver, LogCat, log};
use crate::store::GuardedFiles;

/// The block files, as step 0 sees them.
pub trait PruneHost {
    /// Takes an armed automatic check (Core's `m_check_for_pruning`, cleared at
    /// `validation.cpp:3028` at v24.0.0), at the Core call that runs it (CH3b D244).
    fn check_due(&mut self) -> bool;

    /// Whether an automatic check is armed, taking nothing: read before the peek at a Core call
    /// made with a job in flight (CH3b D244).
    fn check_armed(&self) -> bool;

    /// Whether the automatic dry run at `tip_height` and `bound` would select a file: the
    /// emptiness of [`dry_run`](Self::dry_run) with no manual height, taking nothing and logging
    /// nothing (CH3b D244). V peeks with it at a Core call made with a job in flight, to know
    /// whether the call waits for the release.
    fn would_select(&self, tip_height: u32, bound: u32, is_ibd: bool) -> bool;

    /// The files a prune to `bound` would select, with no side effects on the files (ST3a §5.6
    /// item 7). `manual` is `pruneblockchain`'s height: Core's
    /// `FindFilesToPruneManual(min(bound, manual), tip)`; without it, Core's automatic
    /// `FindFilesToPrune`. A host logs the selection here, once, as Core's selector does at the
    /// call site.
    fn dry_run(
        &self,
        tip_height: u32,
        bound: u32,
        manual: Option<u32>,
        is_ibd: bool,
    ) -> PruneDryRun;

    // Core (v24.0.0): validation.cpp:3016-3018
    /// Core's "%s limited pruning to height %d", before the dry run: the lock `name` lowered
    /// the bound to `height`.
    fn limited(&self, _name: &str, _height: u32) {}

    // Core (v24.0.0): validation.cpp:3155 (PruneAndFlush's `m_check_for_pruning = true`)
    /// Arms the automatic check, for `PruneAndFlush` (b4 D57).
    fn arm(&mut self) {}
}

/// A dry run's result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PruneDryRun {
    pub files: Vec<u32>,
    /// The target is met after pruning `files` (step 7's re-arm rule, T40).
    pub met_target: bool,
    /// The automatic target the run was made against, in bytes; 0 for a manual run.
    pub target: u64,
    /// The automatic run's `nPruneAfterHeight`; 0 for a manual run.
    pub prune_after_height: u64,
    /// The retention the run was made with, manual or automatic: Core's `MinBlocksToKeep()`.
    pub min_blocks_to_keep: u32,
}

/// Step 0's decision, retained in the packet for step 7.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneDecision {
    /// D: the dry run's files.
    pub files: Vec<u32>,
    pub met_target: bool,
    /// `pruneblockchain`'s height; `None` for an automatic check.
    pub manual: Option<u32>,
    /// Core's `m_chain.Height()` at the decision: the selectors' tip, at step 0 and at step 7.
    pub tip_height: u32,
    /// [`PruneDryRun::target`].
    pub target: u64,
    /// [`PruneDryRun::prune_after_height`].
    pub prune_after_height: u64,
    /// [`PruneDryRun::min_blocks_to_keep`].
    pub min_blocks_to_keep: u32,
}

impl PruneDecision {
    /// The rule step 7 selects under.
    pub fn rule(&self) -> PruneRule {
        let keep = self.min_blocks_to_keep;
        match self.manual {
            Some(height) => PruneRule::Manual {
                height,
                keep,
            },
            None => PruneRule::Automatic {
                after: self.prune_after_height,
                keep,
            },
        }
    }
}

/// The rule a selection is chosen under: Core's `nLastBlockWeCanPrune` at a tip (DEC-211). `keep`
/// is the network's retention, Core's `MinBlocksToKeep()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PruneRule {
    /// The automatic check: `tip − keep`, at a tip above `after`, Core's `nPruneAfterHeight`.
    Automatic {
        after: u64,
        keep: u32,
    },
    /// `pruneblockchain`'s height: `min(height, tip − keep)`.
    Manual {
        height: u32,
        keep: u32,
    },
}

impl PruneRule {
    /// The highest block the rule lets a prune remove with the chain at `tip` and no prune lock:
    /// Core's `last_prune` is then the chain's height.
    pub fn bound(self, tip: u32) -> u32 {
        self.bound_at(tip, tip)
    }

    /// [`bound`](Self::bound) with Core's `last_prune` lowered to `last_prune` by the prune locks
    /// ([`prune_lock_bound`]).
    pub fn bound_at(self, tip: u32, last_prune: u32) -> u32 {
        match self {
            // Core (v24.0.0): validation.cpp:3023 FindFilesToPruneManual(min(last_prune, manual), tip)
            Self::Manual {
                height,
                keep,
            } => last_prunable_manual(height.min(last_prune).min(tip), tip, keep),
            // Core (v24.0.0): validation.cpp:3027 FindFilesToPrune(…, tip, last_prune, …)
            Self::Automatic {
                keep,
                ..
            } => last_prunable(i32::try_from(last_prune).unwrap_or(i32::MAX), tip, keep),
        }
    }

    // Core: node/blockstorage.cpp BlockManager::FindFilesToPrune (`chain_tip_height <=
    // nPruneAfterHeight` returns before the bound)
    /// Whether a selection whose highest block is `highest`, chosen under this rule, may still be
    /// pruned with V's chain at `tip` (DEC-211): the rule's selector, run there, gets past its
    /// gate and finds every selected file at or below its [`bound`](Self::bound). The automatic
    /// gate is what keeps a tip rewound below the retention from allowing every height,
    /// where the bound wraps as Core's does: Core never selects at a tip at or below
    /// `nPruneAfterHeight`.
    pub fn allows(self, highest: u32, tip: u32) -> bool {
        let gate = match self {
            Self::Automatic {
                after,
                ..
            } => u64::from(tip) > after,
            Self::Manual {
                ..
            } => true,
        };
        gate && highest <= self.bound(tip)
    }
}

/// A node that does not prune.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPrune;

impl PruneHost for NoPrune {
    fn check_due(&mut self) -> bool {
        false
    }

    fn check_armed(&self) -> bool {
        false
    }

    fn would_select(&self, _: u32, _: u32, _: bool) -> bool {
        false
    }

    fn dry_run(&self, _: u32, _: u32, _: Option<u32>, _: bool) -> PruneDryRun {
        PruneDryRun::default()
    }
}

/// The node's host over ST2's block files (CH2 §2.7), with CH8's configuration: `-prune`'s
/// target and the network's `nPruneAfterHeight` and retention.
pub struct FilesPruneHost<F: FlatFs> {
    pub files: Arc<GuardedFiles<F>>,
    /// `-prune` in bytes; 0 for manual pruning only (`-prune=1`).
    pub target: u64,
    /// Core's `CChainParams::PruneAfterHeight()`.
    pub prune_after_height: u64,
    /// Core's `CChainParams::MinBlocksToKeep()`.
    pub min_blocks_to_keep: u32,
}

impl<F: FlatFs> PruneHost for FilesPruneHost<F> {
    fn check_due(&mut self) -> bool {
        // A latched failure refuses the take: nothing is pruned after it.
        self.files.mutate(|f| Ok(f.take_check_for_pruning())).unwrap_or(false)
    }

    fn check_armed(&self) -> bool {
        self.files.read(|f| f.check_for_pruning())
    }

    fn arm(&mut self) {
        // After a latched failure nothing is pruned, armed or not.
        let _ = self.files.mutate(|f| {
            f.rearm_check_for_pruning();
            Ok(())
        });
    }

    fn would_select(&self, tip_height: u32, bound: u32, is_ibd: bool) -> bool {
        !self.files.read(|f| self.automatic_plan(f, tip_height, bound, is_ibd)).files.is_empty()
    }

    // Core (v24.0.0): validation.cpp:3020-3028
    fn dry_run(
        &self,
        tip_height: u32,
        bound: u32,
        manual: Option<u32>,
        is_ibd: bool,
    ) -> PruneDryRun {
        let keep = self.min_blocks_to_keep;
        let plan = self.files.read(|f| match manual {
            Some(m) => f.plan_files_to_prune_manual(m.min(bound), Some(tip_height), keep),
            None => self.automatic_plan(f, tip_height, bound, is_ibd),
        });
        plan.log();
        let (target, prune_after_height) = match manual {
            Some(_) => (0, 0),
            None => (self.target, self.prune_after_height),
        };
        PruneDryRun {
            files: plan.files,
            met_target: plan.met_target,
            target,
            prune_after_height,
            min_blocks_to_keep: keep,
        }
    }
}

impl<F: FlatFs> FilesPruneHost<F> {
    // Core (v24.0.0): validation.cpp:3027 FindFilesToPrune
    fn automatic_plan(
        &self,
        f: &BlockFiles<F>,
        tip_height: u32,
        bound: u32,
        is_ibd: bool,
    ) -> PrunePlan {
        f.plan_files_to_prune(
            self.target,
            self.prune_after_height,
            self.min_blocks_to_keep,
            Some(tip_height),
            i32::try_from(bound).unwrap_or(i32::MAX),
            is_ibd,
        )
    }
}

/// Step 7's selection (CH2 §4.2): the files of D still eligible under the actual `bound`. It
/// never runs the selector again, so it is a subset of D whatever the files did since step 0
/// (T39).
pub(crate) fn final_selection<F: FlatFs>(files: &BlockFiles<F>, d: &[u32], bound: u32) -> Vec<u32> {
    d.iter().copied().filter(|&file| files.eligible(file, bound)).collect()
}

// Core (v24.0.0): validation.cpp:3021, 3025 (LOG_TIME_MILLIS_WITH_CATEGORY around the selectors)
/// A host whose dry runs carry Core's timer: step 0's selection is Core's selector call. It keeps
/// the run, with its manual height, for step 0's mark.
pub(crate) struct TimedPrune<'a> {
    pub(crate) host: &'a mut dyn PruneHost,
    pub(crate) obs: &'a dyn FlushObserver,
    pub(crate) ran: Cell<Option<(PruneDryRun, Option<u32>)>>,
}

impl PruneHost for TimedPrune<'_> {
    fn check_due(&mut self) -> bool {
        self.host.check_due()
    }

    fn check_armed(&self) -> bool {
        self.host.check_armed()
    }

    /// The peek carries no timer and leaves [`ran`](Self::ran) unset: Core's selector runs once,
    /// at the decision that takes the check.
    fn would_select(&self, tip_height: u32, bound: u32, is_ibd: bool) -> bool {
        self.host.would_select(tip_height, bound, is_ibd)
    }

    fn arm(&mut self) {
        self.host.arm();
    }

    fn dry_run(
        &self,
        tip_height: u32,
        bound: u32,
        manual: Option<u32>,
        is_ibd: bool,
    ) -> PruneDryRun {
        let title = match manual {
            Some(_) => "find files to prune (manual)",
            None => "find files to prune",
        };
        let timer = BenchTimer::start(self.obs, title.into());
        let run = self.host.dry_run(tip_height, bound, manual, is_ibd);
        timer.done(self.obs);
        self.ran.set(Some((run.clone(), manual)));
        run
    }

    fn limited(&self, name: &str, height: u32) {
        log(self.obs, LogCat::Prune, format!("{name} limited pruning to height {height}"));
        self.host.limited(name, height);
    }
}

// Core (v24.0.0): validation.cpp:122
/// Core's `PRUNE_LOCK_BUFFER`: the blocks a prune lock keeps below its height.
pub const PRUNE_LOCK_BUFFER: u32 = 10;

/// A prune lock's `height_first` that locks nothing: Core's `std::numeric_limits<int>::max()`.
pub const NO_PRUNE_LOCK: u32 = i32::MAX as u32;

// Core (v24.0.0): validation.cpp:3003-3018 (the prune-lock loop of FlushStateToDisk)
/// Core's `last_prune` (CH2 §4.5): the chain's height, lowered by each prune lock
/// `(name, height_first)` to `height_first − PRUNE_LOCK_BUFFER − 1`, computed in i64 and clamped
/// to at least 1 as Core's `std::max(1, std::min(last_prune, lock_height))`; and the lock Core
/// names in "%s limited pruning to height %d", the last one whose lock height `last_prune` equals
/// after its clamp, so with equal heights the name follows `locks`' order, which for Core is its
/// `unordered_map`'s. A lock at Core's `int` maximum, [`NO_PRUNE_LOCK`], is skipped. Step 0 calls
/// it with the hub's predicted locks, step 7 with its actual ones.
pub fn prune_lock_bound<'a>(
    chain_height: u32,
    locks: impl IntoIterator<Item = (&'a str, u32)>,
) -> (u32, Option<&'a str>) {
    let mut last_prune = i64::from(chain_height);
    let mut limiting = None;
    for (name, height_first) in locks {
        if height_first == NO_PRUNE_LOCK {
            continue;
        }
        let lock_height = i64::from(height_first) - i64::from(PRUNE_LOCK_BUFFER) - 1;
        last_prune = last_prune.min(lock_height).max(1);
        if last_prune == lock_height {
            limiting = Some(name);
        }
    }
    (u32::try_from(last_prune).expect("the chain's height, or at least 1"), limiting)
}

#[cfg(test)]
mod tests {
    use dash_chain::ChainPolicy;
    use dash_params::Network;
    use dashd_store::ErrorKind;
    use dashd_store::flatfile::{
        BlockFileInfo, BlockFiles, BlockFilesConfig, BlockFilesState, OsFs,
    };

    use super::*;
    use crate::flush::test_files::{KEEP, equal_files};
    use crate::store::{Failure, GlobalFailStop};

    /// The node's prune policy for `kind`, without `-fastprune`.
    fn policy(kind: Network) -> ChainPolicy {
        ChainPolicy::new(kind, false)
    }

    /// Mainnet's retention.
    const MAIN: u32 = 2304;

    /// CE5-05: the retention the node reads from its policy, Core's `MinBlocksToKeep()`, is four
    /// days of blocks on every network but regtest, which keeps the 288 the prune tests' heights
    /// are set against ([`KEEP`]); and each network's `nPruneAfterHeight` beside it.
    // Core (v24.0.0): chainparams.cpp:246-247, 453-454, 638-639, 884-885
    #[test]
    fn the_retention_and_prune_height_are_cores() {
        assert_eq!(policy(Network::Regtest).min_blocks_to_keep, KEEP);
        let rows = Network::ALL.map(|kind| {
            let p = policy(kind);
            (kind, p.min_blocks_to_keep, p.prune_after_height)
        });
        assert_eq!(
            rows,
            [
                (Network::Main, MAIN, 100_000),
                (Network::Testnet3, 2304, 3000),
                (Network::Devnet, 2304, 3000),
                (Network::Regtest, 288, 1000),
            ]
        );
    }

    /// The automatic check starts only above `nPruneAfterHeight`, so a node that prunes has always
    /// at least the retention's blocks: on every network, regtest's default included, the bound
    /// cannot wrap below the retention when the check first runs. Only regtest under `-fastprune`
    /// (100 < 288, chainparams.cpp:884-885 at v24.0.0) lets it.
    #[test]
    fn the_prune_height_covers_the_retention() {
        for kind in Network::ALL {
            let p = policy(kind);
            assert!(
                p.prune_after_height >= u64::from(p.min_blocks_to_keep),
                "{kind:?}: {} < {}",
                p.prune_after_height,
                p.min_blocks_to_keep
            );
        }
    }

    /// DEC-211: a selection is allowed at a tip whose rule's bound covers its highest block, and
    /// declined at one rewound below it. The automatic bound wraps below the retention as Core's
    /// does, allowed only past `nPruneAfterHeight`, where Core's selector would run; a manual one
    /// is `min(height, tip − retention)`. Both at regtest's retention (288) and mainnet's (2304).
    #[test]
    fn a_rule_allows_a_selection_at_a_tip_its_bound_covers() {
        let k = KEEP;
        let auto = |after| PruneRule::Automatic {
            after,
            keep: k,
        };
        let manual = |height, keep| PruneRule::Manual {
            height,
            keep,
        };
        let main = MAIN;
        // Mainnet's `nPruneAfterHeight`, past which a selection is checked against 2304.
        let main_auto = PruneRule::Automatic {
            after: 100_000,
            keep: main,
        };
        let h = 100_000;
        // (rule, highest, V's tip, allowed)
        let cases = [
            (auto(0), 19, 19 + k, true),
            (auto(0), 19, 18 + k, false),
            // -fastprune's 100: Core's wrap at 101 allows every height; at 100, no selector runs.
            (auto(100), 400, 101, true),
            (auto(100), 19, 100, false),
            (auto(1000), 19, 150, false),
            (manual(15, k), 15, 15 + k, true),
            (manual(15, k), 9, 8 + k, false),
            (manual(15, k), 16, 400, false),
            // Mainnet keeps 2304: a tip regtest's 288 would allow is declined.
            (main_auto, h, h + main, true),
            (main_auto, h, h - 1 + main, false),
            (main_auto, h, h + k, false),
            (manual(h, main), h, h + main, true),
            (manual(h, main), h, h - 1 + main, false),
            (manual(h, main), h, h + k, false),
        ];
        for (rule, highest, tip, allowed) in cases {
            assert_eq!(
                rule.allows(highest, tip),
                allowed,
                "{rule:?}, highest {highest}, tip {tip}"
            );
        }
    }

    #[test]
    fn the_files_host_plans_without_pruning_and_takes_the_check() {
        let dir = tempfile::tempdir().unwrap();
        // Four 16 MiB files, each of ten blocks; the last is the current one.
        let state = equal_files(4, 12 << 20, 4 << 20);
        let cfg = BlockFilesConfig::new(dir.path(), [0xfc, 0xc1, 0xb7, 0xdc]);
        let files = BlockFiles::with_fs(Arc::new(OsFs::new()), cfg, state.clone());
        let latch = GlobalFailStop::new();
        let keep = KEEP;
        let mut host = FilesPruneHost {
            files: Arc::new(GuardedFiles::new(files, latch.clone())),
            target: 40 << 20,
            prune_after_height: 100,
            min_blocks_to_keep: keep,
        };
        // Core's tip − MinBlocksToKeep() is 19.
        let tip = 19 + keep;
        let manual = host.dry_run(tip, 500, Some(9), false);
        let want = PruneDryRun {
            files: vec![0],
            met_target: true,
            target: 0,
            prune_after_height: 0,
            min_blocks_to_keep: keep,
        };
        assert_eq!(manual, want, "pruneblockchain prunes to min(bound, height)");
        // The automatic selector takes both files at or below 19: 64 − 32 MiB plus the 17 MiB
        // buffer leaves its 40 MiB target unmet.
        let automatic = host.dry_run(tip, u32::MAX, None, false);
        let want = PruneDryRun {
            files: vec![0, 1],
            met_target: false,
            target: 40 << 20,
            prune_after_height: 100,
            min_blocks_to_keep: keep,
        };
        assert_eq!(automatic, want);
        assert_eq!(host.dry_run(tip, 9, None, false).files, vec![0], "the bound is prune_height");
        assert_eq!(
            host.files.read(|f| f.infos().to_vec()),
            state.infos,
            "a dry run prunes nothing"
        );

        let rearm = |host: &FilesPruneHost<OsFs>| {
            host.files
                .mutate(|f| {
                    f.rearm_check_for_pruning();
                    Ok(())
                })
                .unwrap();
        };
        assert!(!host.check_due());
        rearm(&host);
        assert!(host.check_due());
        assert!(!host.check_due(), "the check is taken");
        rearm(&host);
        latch.trip(Failure {
            kind: ErrorKind::Other,
            site: "test",
            message: "a failure".into(),
        });
        assert!(!host.check_due(), "nothing is pruned after a latched failure");
    }

    /// BL-819 (CH3b D244): the files host's peek is its automatic dry run's emptiness, and logs
    /// nothing: below the target, about at it, at and above `nPruneAfterHeight`, with a bound a
    /// lock lowered below every file, and in IBD.
    #[test]
    fn would_select_is_the_dry_runs_emptiness_and_logs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        // Four 16 MiB files, each of ten blocks; the last is the current one.
        let cfg = BlockFilesConfig::new(dir.path(), [0xfc, 0xc1, 0xb7, 0xdc]);
        let state = equal_files(4, 12 << 20, 4 << 20);
        let files = BlockFiles::with_fs(Arc::new(OsFs::new()), cfg, state);
        let mut host = FilesPruneHost {
            files: Arc::new(GuardedFiles::new(files, GlobalFailStop::new())),
            target: 0,
            prune_after_height: 100,
            min_blocks_to_keep: KEEP,
        };
        let tip = 19 + KEEP;
        // (target, tip, bound, in IBD)
        let cases = [
            (1 << 40, tip, u32::MAX, false),
            (40 << 20, tip, u32::MAX, false),
            (64 << 20, tip, u32::MAX, false),
            (81 << 20, tip, u32::MAX, false),
            (82 << 20, tip, u32::MAX, false),
            (40 << 20, 100, u32::MAX, false),
            (40 << 20, 101, u32::MAX, false),
            (40 << 20, tip, 5, false),
            (40 << 20, tip, 9, false),
            (40 << 20, tip, u32::MAX, true),
        ];
        let mut answers = Vec::new();
        for (target, tip, bound, is_ibd) in cases {
            host.target = target;
            let case = format!("target {target}, tip {tip}, bound {bound}, IBD {is_ibd}");
            let (peek, lines) = crate::flush::test_files::logged(
                |_| true,
                || host.would_select(tip, bound, is_ibd),
            );
            assert!(lines.is_empty(), "{case}: {lines:?}");
            let (run, run_lines) = crate::flush::test_files::logged(
                |_| true,
                || host.dry_run(tip, bound, None, is_ibd),
            );
            assert_eq!(peek, !run.files.is_empty(), "{case}: {run:?}");
            answers.push((peek, !run_lines.is_empty()));
        }
        let peeks: Vec<_> = answers.iter().map(|&(peek, _)| peek).collect();
        assert!(peeks.contains(&true) && peeks.contains(&false), "{peeks:?}");
        assert!(answers.iter().any(|&(_, logged)| logged), "the capture sees the dry run's lines");
        assert!(!host.check_armed(), "a peek arms nothing");
    }

    /// BL-818 (CH3b D243): the files host's peek reads the check and takes nothing.
    #[test]
    fn a_peek_takes_no_check() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = BlockFilesConfig::new(dir.path(), [0xfc, 0xc1, 0xb7, 0xdc]);
        let files =
            BlockFiles::with_fs(Arc::new(OsFs::new()), cfg, equal_files(4, 12 << 20, 4 << 20));
        let mut host = FilesPruneHost {
            files: Arc::new(GuardedFiles::new(files, GlobalFailStop::new())),
            target: 40 << 20,
            prune_after_height: 100,
            min_blocks_to_keep: KEEP,
        };
        assert!(!host.check_armed());
        host.files
            .mutate(|f| {
                f.rearm_check_for_pruning();
                Ok(())
            })
            .unwrap();
        assert!(host.check_armed() && host.check_armed(), "a peek takes nothing");
        assert!(host.check_due(), "the take");
        assert!(!host.check_due() && !host.check_armed(), "taken once");
    }

    /// CE5-05 through the files host: with a network's parameters, a prune keeps that network's
    /// retention (mainnet 2304 blocks, regtest 288), manual and automatic, and the decision's rule,
    /// which step 7 and V's recheck select under, carries it. 120 closed files of 1000 blocks
    /// (file `f` holds heights `1000f..=1000f + 999`) and a current one; the tip, 110 000, is past
    /// either network's `nPruneAfterHeight`.
    #[test]
    fn the_files_host_keeps_the_networks_retention() {
        let infos = (0..=120)
            .map(|f| BlockFileInfo {
                blocks: 1000,
                size: 1 << 20,
                undo_size: 1 << 18,
                height_first: f * 1000,
                height_last: f * 1000 + 999,
                time_first: 0,
                time_last: 0,
            })
            .collect();
        let state = BlockFilesState {
            infos,
            last_file: 120,
        };
        let tip = 110_000;
        // (network, its retention, the last file at or below tip − retention): 107 696 ends in
        // file 106 (file 107 ends at 107 999); 109 712 in file 108.
        for (kind, keep, last) in [(Network::Main, MAIN, 106), (Network::Regtest, KEEP, 108)] {
            let p = policy(kind);
            let dir = tempfile::tempdir().unwrap();
            let cfg = BlockFilesConfig::new(dir.path(), [0xfc, 0xc1, 0xb7, 0xdc]);
            let files = BlockFiles::with_fs(Arc::new(OsFs::new()), cfg, state.clone());
            let host = FilesPruneHost {
                files: Arc::new(GuardedFiles::new(files, GlobalFailStop::new())),
                // A one-byte target is never met: every eligible file is selected.
                target: 1,
                prune_after_height: p.prune_after_height,
                min_blocks_to_keep: p.min_blocks_to_keep,
            };
            let want: Vec<u32> = (0..=last).collect();
            for manual in [None, Some(u32::MAX)] {
                let run = host.dry_run(tip, tip, manual, false);
                assert_eq!(
                    (&run.files, run.min_blocks_to_keep),
                    (&want, keep),
                    "{kind:?} {manual:?}"
                );
                let decision = PruneDecision {
                    files: run.files,
                    met_target: run.met_target,
                    manual,
                    tip_height: tip,
                    target: run.target,
                    prune_after_height: run.prune_after_height,
                    min_blocks_to_keep: run.min_blocks_to_keep,
                };
                let rule = decision.rule();
                assert_eq!(rule.bound(tip), tip - keep, "{kind:?} {manual:?}");
                assert!(rule.allows(tip - keep, tip) && !rule.allows(tip - keep + 1, tip));
                let step7 =
                    host.files.read(|f| final_selection(f, &decision.files, rule.bound(tip)));
                assert_eq!(step7, want, "{kind:?} {manual:?}");
            }
        }
    }

    #[test]
    fn locks_lower_the_bound_and_clamp_it_to_one() {
        assert_eq!(prune_lock_bound(500, []), (500, None));
        // 300 − 10 − 1.
        assert_eq!(prune_lock_bound(500, [("txindex", 300)]), (289, Some("txindex")));
        // The lowest lock limits; one above the chain's height does not.
        let locks = [("a", 400), ("b", 120), ("c", 9_000)];
        assert_eq!(prune_lock_bound(500, locks), (109, Some("b")));
        // A lock near genesis would underflow a u32: Core's int clamps it to 1, and the clamped
        // value is no lock's height, so none is named.
        assert_eq!(prune_lock_bound(500, [("a", 0)]), (1, None));
        assert_eq!(prune_lock_bound(500, [("a", 5), ("b", 3)]), (1, None));
        // A lock exactly at 1 after the buffer names itself.
        assert_eq!(prune_lock_bound(500, [("a", 12)]), (1, Some("a")));
        // Equal lock heights: the last one is named, as Core's loop assigns on equality.
        assert_eq!(prune_lock_bound(500, [("a", 200), ("b", 200)]), (189, Some("b")));
        // A later, higher lock leaves the bound and the name.
        assert_eq!(prune_lock_bound(500, [("a", 200), ("b", 300)]), (189, Some("a")));
        // A chain below the buffer with a lock: clamped to 1, as Core's `max(1, …)`.
        assert_eq!(prune_lock_bound(0, [("a", 0)]), (1, None));
        // A lock at Core's `int` maximum is skipped, and so never clamps a chain at 0 either.
        assert_eq!(prune_lock_bound(500, [("a", NO_PRUNE_LOCK), ("b", 300)]), (289, Some("b")));
        assert_eq!(prune_lock_bound(0, [("a", NO_PRUNE_LOCK)]), (0, None));
        assert_eq!(prune_lock_bound(500, [("a", NO_PRUNE_LOCK - 1)]), (500, None));
    }

    /// `prune_selection_protocol` (CH2 §4.2; ST3a §6.2's fixtures from GPT r4, at regtest's
    /// retention): step 0's D from the files host, then step 7's `D ∩ eligible(actual)`
    /// ([`final_selection`]) and its re-arm, against T39's re-run selector.
    mod prune_selection_protocol {
        use dashd_store::flatfile::{BlockFileInfo, BlockFilesState};

        use super::*;

        const K: u32 = KEEP;
        /// ST2's room under the target: a 16 MiB blk chunk and a 1 MiB rev chunk.
        const BUFFER: u64 = (16 << 20) + (1 << 20);

        fn info(blocks: u32, first: u32, last: u32) -> BlockFileInfo {
            BlockFileInfo {
                blocks,
                size: u64::from(blocks) * 1032,
                undo_size: u64::from(blocks) * 280,
                height_first: first,
                height_last: last,
                time_first: u64::from(first),
                time_last: u64::from(last),
            }
        }

        fn usage(infos: &[BlockFileInfo]) -> u64 {
            infos.iter().map(|i| i.size + i.undo_size).sum()
        }

        /// A host over `infos`, the last file current.
        fn host(
            dir: &std::path::Path,
            infos: &[BlockFileInfo],
            target: u64,
        ) -> FilesPruneHost<OsFs> {
            let state = BlockFilesState {
                infos: infos.to_vec(),
                last_file: infos.len() as u32 - 1,
            };
            let mut cfg = BlockFilesConfig::new(dir, [0xfc, 0xc1, 0xb7, 0xdc]);
            cfg.prune_mode = true;
            let files = BlockFiles::with_fs(Arc::new(OsFs::new()), cfg, state);
            FilesPruneHost {
                files: Arc::new(GuardedFiles::new(files, GlobalFailStop::new())),
                target,
                prune_after_height: 100,
                min_blocks_to_keep: K,
            }
        }

        fn step7(host: &FilesPruneHost<OsFs>, d: &[u32], bound: u32) -> Vec<u32> {
            host.files.read(|f| final_selection(f, d, bound))
        }

        fn target_met(host: &FilesPruneHost<OsFs>) -> bool {
            host.files.read(|f| f.prune_target_met(host.target))
        }

        /// A side branch: closed files with last heights 62 and 40, then the current file; the
        /// target is met by removing one closed file.
        #[test]
        fn side_branch() {
            let dir = tempfile::tempdir().unwrap();
            let infos = [info(63, 0, 62), info(11, 30, 40), info(1, 63, 600)];
            let target = usage(&infos) - usage(&infos[..1]) + BUFFER + 1000;
            let host = host(dir.path(), &infos, target);
            let tip = 597 + K;
            // Step 0 with no lock (bound 597): D = {0}, met.
            let d = host.dry_run(tip, u32::MAX, None, false);
            assert_eq!((d.files.as_slice(), d.met_target), (&[0][..], true));
            // Step 7 under an actual bound of 47 (a lock, CH2b b3): nothing in D is eligible, the
            // target stays unmet where D had met it, so the check re-arms.
            assert!(step7(&host, &d.files, 47).is_empty());
            assert!(!target_met(&host), "re-armed");
            // T39: the selector re-run under the actual bound picks {1}, outside D.
            let t39 = host.dry_run(tip, 47, None, false);
            assert_eq!(t39.files, vec![1]);
            // The next check, under the same bound, selects {1}.
            assert_eq!(step7(&host, &t39.files, 47), vec![1]);
            // The manual control: {0, 1}, then {1} under the bound; a subset either way.
            let manual = host.dry_run(tip, u32::MAX, Some(597), false);
            assert_eq!(manual.files, vec![0, 1]);
            assert_eq!(step7(&host, &manual.files, 47), vec![1]);
        }

        /// V ahead: files with last heights 62, 125, 188 and the current one; the target is 516
        /// bytes above the usage left once file 0 goes; V appends one 1,032-byte block between
        /// step 0 and step 7.
        #[test]
        fn v_ahead() {
            let dir = tempfile::tempdir().unwrap();
            let mut infos =
                vec![info(63, 0, 62), info(63, 63, 125), info(63, 126, 188), info(12, 189, 200)];
            let target = usage(&infos) - usage(&infos[..1]) + BUFFER + 516;
            let tip = 192 + K;
            let d = host(dir.path(), &infos, target).dry_run(tip, u32::MAX, None, false);
            assert_eq!((d.files.as_slice(), d.met_target), (&[0][..], true));
            infos[3].size += 1032;
            let ahead = host(dir.path(), &infos, target);
            assert_eq!(step7(&ahead, &d.files, tip - K), vec![0]);
            ahead
                .files
                .mutate(|f| {
                    f.prune_one_block_file(0);
                    Ok(())
                })
                .unwrap();
            assert!(!target_met(&ahead), "short by 516 bytes: re-armed");
            // T39: the re-run selector picks {0, 1}, outside D.
            let ahead = host(dir.path(), &infos, target);
            assert_eq!(ahead.dry_run(tip, u32::MAX, None, false).files, vec![0, 1]);
        }
    }
}
