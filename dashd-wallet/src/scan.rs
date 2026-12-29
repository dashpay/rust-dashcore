//! The scan of the chain's blocks for the wallet's transactions: what a load missed, and the
//! rescans a user asks for.
//!
//! The wallet's lock is taken for each block and never while one is read. The writes of many
//! blocks are one transaction, which whoever takes the lock in between commits first.

use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use dash_consensus::Block;
use dash_consensus::primitives::BlockHash;
use dashd_wallet_api::{
    BlockInfo, BlockKey, ChainError, InfoOps as _, RescanRequest, RescanReservation, RescanResult,
    ScanProgress, ScanStatus, Wallet as _, WalletError,
};

use self::ahead::Ahead;
use self::filter::ScanFilter;
use crate::ledger::{Entry, Seen, is_unconfirmed};
use crate::ops::Ops;
use crate::state::{WalletState, tag};
use crate::wallet::LoadedWallet;
use crate::{Result, lock};

mod ahead;
mod filter;
mod light;

/// How far a block's time may be from the time its transactions were made.
// Core: chain.h:32
const TIMESTAMP_WINDOW: i64 = 2 * 60 * 60;

// Core: wallet/wallet.cpp:2043
const INTERVAL: Duration = Duration::from_secs(60);

/// How often a load goes back to where a reorg left its scan.
const RESTARTS: u32 = 3;

pub(crate) const FAILED: &str = "Failed to rescan the wallet during initialization";

const PRUNED: &str = "Prune: last wallet synchronisation goes beyond pruned data. You need to \
                      -reindex (download the whole blockchain again in case of pruned node)";

/// The one scan a wallet makes at a time. Its lock is a leaf.
#[derive(Default)]
pub(crate) struct ScanSlot {
    scan: Mutex<Option<Scan>>,
    ended: Condvar,
    looked: Mutex<Option<Looked>>,
}

/// How far a light client has looked for the wallet.
#[derive(Clone, Copy)]
struct Looked {
    height: i32,
    /// While that is below the tip: since when, and from which height on.
    behind: Option<(Instant, i32)>,
}

/// A reservation, and the scans made with it.
struct Scan {
    with_passphrase: bool,
    aborting: bool,
    reserved: Instant,
    progress: f64,
    /// The imports made while it lives.
    imports: u32,
    /// The owed mark before the first of them lowered it.
    owed_before: Option<Option<i64>>,
    /// The relock timer that fired while it needed the passphrase, by its time.
    relock_due: Option<i64>,
}

impl ScanSlot {
    /// False when there is a scan already.
    pub fn reserve(&self, with_passphrase: bool) -> bool {
        let mut scan = lock(&self.scan);
        if scan.is_some() {
            return false;
        }
        *scan = Some(Scan {
            with_passphrase,
            aborting: false,
            reserved: now(),
            progress: 0.0,
            imports: 0,
            owed_before: None,
            relock_due: None,
        });
        true
    }

    /// Ends the reservation; the relock that waited for it.
    pub fn release(&self) -> Option<i64> {
        let scan = lock(&self.scan).take();
        self.ended.notify_all();
        scan?.relock_due
    }

    /// False when no scan needs the passphrase. Otherwise the relock waits for its end.
    pub fn defer_relock(&self, relock_time: i64) -> bool {
        self.with(|scan| {
            if scan.with_passphrase {
                scan.relock_due = Some(relock_time);
            }
            scan.with_passphrase
        })
        .unwrap_or(false)
    }

    /// `IsScanningWithPassphrase`.
    pub fn needs_passphrase(&self) -> bool {
        self.with(|scan| scan.with_passphrase).unwrap_or(false)
    }

    pub fn wait_until_passphrase_is_free(&self) {
        let scan = lock(&self.scan);
        let needs =
            |scan: &mut Option<Scan>| scan.as_ref().is_some_and(|scan| scan.with_passphrase);
        drop(self.ended.wait_while(scan, needs).unwrap_or_else(PoisonError::into_inner));
    }

    pub fn wait_until_free(&self) {
        let scan = lock(&self.scan);
        drop(
            self.ended
                .wait_while(scan, |scan| scan.is_some())
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    // Core: wallet/rpc/backup.cpp:199
    pub fn abort(&self) -> bool {
        match &mut *lock(&self.scan) {
            Some(scan) => !std::mem::replace(&mut scan.aborting, true),
            None => false,
        }
    }

    pub fn progress(&self) -> Option<ScanProgress> {
        lock(&self.scan).as_ref().map(|scan| ScanProgress {
            duration_secs: now().saturating_duration_since(scan.reserved).as_secs(),
            progress: scan.progress,
            aborting: scan.aborting,
            with_passphrase: scan.with_passphrase,
        })
    }

    fn looked_up_to(&self, height: i32, tip: i32) {
        let mut looked = lock(&self.looked);
        let behind = (height < tip).then(|| {
            let (since, from) = looked.and_then(|looked| looked.behind).unwrap_or((now(), height));
            (since, from.min(height))
        });
        *looked = Some(Looked {
            height,
            behind,
        });
    }

    /// The light client's scan up to `tip`; `None` once it is there.
    fn behind(&self, tip: i32) -> Option<ScanProgress> {
        let mut looked = lock(&self.looked);
        let looked = looked.as_mut().filter(|looked| looked.height < tip)?;
        let (since, from) = *looked.behind.get_or_insert_with(|| (now(), looked.height));
        Some(ScanProgress {
            duration_secs: now().saturating_duration_since(since).as_secs(),
            progress: f64::from(looked.height - from) / f64::from(tip - from),
            aborting: false,
            with_passphrase: false,
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Scan) -> T) -> Option<T> {
        lock(&self.scan).as_mut().map(f)
    }
}

pub(crate) struct Reservation(pub Weak<LoadedWallet>);

impl RescanReservation for Reservation {}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(wallet) = self.0.upgrade()
            && let Some(relock_time) = wallet.scan.release()
        {
            // Not here: the caller may have the wallet's lock.
            wallet.relock_after_scan(relock_time);
        }
    }
}

/// Core's `WalletRescanReserver::now`, which its tests replace too.
pub(crate) fn now() -> Instant {
    #[cfg(test)]
    if let Some(now) = test_clock::tick() {
        return now;
    }
    Instant::now()
}

#[cfg(test)]
pub(crate) mod test_clock {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    thread_local! {
        static CLOCK: Cell<Option<(Instant, Duration)>> = const { Cell::new(None) };
    }

    /// Each look at the clock of this thread's scans moves it by `step`.
    pub fn set(step: Option<Duration>) {
        CLOCK.set(step.map(|step| (Instant::now(), step)));
    }

    pub fn tick() -> Option<Instant> {
        let (now, step) = CLOCK.get()?;
        CLOCK.set(Some((now + step, step)));
        Some(now + step)
    }
}

/// Why a scan stops before its end.
#[derive(Clone, Copy, PartialEq)]
enum Stop {
    Aborted,
    Shutdown,
}

struct Job {
    start: BlockKey,
    /// The tip when `None`; the mempool is asked for at the end.
    stop_height: Option<i32>,
    update: bool,
    /// Store how far it is, every [`INTERVAL`].
    save_progress: bool,
}

/// Core's `ScanResult`.
// Core: wallet/wallet.h:785
struct Scanned {
    status: ScanStatus,
    last: Option<BlockKey>,
    /// The last block without data, or the one that had left the active chain.
    failed: Option<BlockHash>,
    /// `failed` had left the active chain.
    reorged: bool,
    /// The height of the first block of the active chain without data.
    unread: Option<i32>,
}

impl Ops<'_> {
    /// Records that a scan from `time` on is owed, for an import with a reservation: when a crash
    /// or a failure comes before the scan has ended, the next load makes up for it. An import
    /// without a reservation owes nothing, as in Core. Any reservation counts: with that of another
    /// caller the mark only makes the next load read more.
    pub fn owe_scan(&mut self, time: i64) -> Result<()> {
        let owed = self.state.scan_owed();
        let reserved = self.wallet.scan.with(|scan| {
            scan.imports += 1;
            scan.owed_before.get_or_insert(owed);
        });
        if reserved.is_none() || owed.is_some_and(|owed| owed <= time) {
            return Ok(());
        }
        self.state.write(|state| state.put_scan_owed(Some(time)))
    }

    /// Records that a load reads the blocks after `fork` again, whatever the birth time is, for the
    /// next load when this one does not end.
    fn owe_from(&mut self, fork: &BlockKey) -> Result<()> {
        let owed = self.state.scan_owed();
        // The next load looks for the first block from up to that much earlier.
        let time = self.wallet.chain.find_block(&fork.hash);
        let time = time.map(|block| block.time + TIMESTAMP_WINDOW);
        if time.is_some_and(|time| owed.is_none_or(|owed| time < owed)) {
            self.state.write(|state| state.put_scan_owed(time))?;
        }
        Ok(())
    }

    fn owe_nothing(&mut self) -> Result<()> {
        match self.state.scan_owed() {
            Some(_) => self.state.write(|state| state.put_scan_owed(None)),
            None => Ok(()),
        }
    }

    /// The first block that a scan owed since `time` has to read.
    fn first_owed(&self, time: i64) -> Option<BlockKey> {
        let time = time.saturating_sub(TIMESTAMP_WINDOW);
        self.wallet.chain.find_first_block_with_time_and_height(time, 0)
    }

    /// The mark goes when every block it stands for was read for every key, or when the user
    /// ended the scan, who then has what was there before the import.
    fn settle_owed(&mut self, ending: Ending) -> Result<()> {
        let Some(owed) = self.state.scan_owed() else {
            return Ok(());
        };
        let left = match ending {
            Ending::Complete {
                covered_from,
                imports,
            } => {
                let first = self.first_owed(owed);
                let covered = first.is_none_or(|first| covered_from <= first.height)
                    && self.wallet.scan.with(|scan| scan.imports) == Some(imports);
                if covered {
                    self.wallet.scan.with(|scan| scan.owed_before = None);
                    None
                } else {
                    Some(owed)
                }
            }
            Ending::Aborted => self
                .wallet
                .scan
                .with(|scan| scan.owed_before.take())
                .flatten()
                .unwrap_or(Some(owed)),
        };
        if left == Some(owed) {
            return Ok(());
        }
        self.state.write(|state| state.put_scan_owed(left))
    }

    /// Asks the mempool for each transaction that is in no block.
    fn refresh_unconfirmed(&mut self) {
        let unconfirmed = self.state.ledger().ordered().filter(|e| is_unconfirmed(&e.tx.state));
        let unconfirmed: Vec<_> = unconfirmed.map(Entry::txid).collect();
        for txid in unconfirmed {
            self.state.refresh(&txid);
        }
    }

    /// False when the block has something for the wallet and has left the active chain, which the
    /// wallet may have heard already. While it is active, the wallet hears of its end after this.
    // Core: wallet/wallet.cpp:2121-2123
    fn scan_block(&mut self, block: &BlockInfo, update: bool) -> Result<bool> {
        self.state.check()?;
        // Most blocks have nothing for this wallet, and cost no write.
        if !block.data.txs().iter().any(|tx| self.state.touches(tx)) {
            return Ok(true);
        }
        let found = self.wallet.chain.find_block(&block.key.hash);
        if !found.is_some_and(|found| found.in_active_chain) {
            return Ok(false);
        }
        self.state.write(|state| {
            for (pos, tx) in (0..).zip(block.data.txs()) {
                state.sync(tx, Seen::block(block, pos, true), update)?;
            }
            Ok(true)
        })
    }
}

/// How a scan ended that says something of the owed mark. The others leave it.
enum Ending {
    /// It read every block from `covered_from` to the tip, with `imports` made before.
    Complete {
        covered_from: i32,
        imports: u32,
    },
    Aborted,
}

impl LoadedWallet {
    /// `WalletLogPrintf`.
    // Core: wallet/wallet.h:1148
    fn log(&self, text: std::fmt::Arguments<'_>) {
        tracing::info!("{} {text}", tag(self.name()));
    }

    fn stop_asked(&self) -> Option<Stop> {
        if self.scan.with(|scan| scan.aborting) == Some(true) {
            return Some(Stop::Aborted);
        }
        (self.is_stopping() || self.chain.shutdown_requested()).then_some(Stop::Shutdown)
    }

    fn save_progress(&self, ops: &mut Ops<'_>, block: &BlockKey) -> Result<()> {
        if ops.write_best_block_at(&block.hash)? {
            self.log(format_args!("Saving scan progress {}.", block.height));
        }
        Ok(())
    }

    /// `None` for a block without data.
    fn read(&self, block: &BlockKey, ahead: Option<&Ahead>) -> Result<Option<Arc<Block>>> {
        // What a reader could not read may be there now.
        if let Some(data) = ahead.and_then(|ahead| ahead.take(block)) {
            return Ok(Some(data));
        }
        match self.chain.read_block(&block.hash) {
            Err(ChainError::Io(e)) => {
                tracing::error!("Block {} cannot be read: {e}", block.hash);
                Ok(None)
            }
            data => Ok(data?),
        }
    }

    // Core: wallet/wallet.cpp:2041 ScanForWalletTransactions
    fn scan(&self, job: &Job) -> Result<Scanned> {
        let scanned = self.scan_blocks(job);
        // Also after a chain error, which leaves the blocks before it done.
        self.end_group();
        scanned
    }

    fn scan_blocks(&self, job: &Job) -> Result<Scanned> {
        let chain = &*self.chain;
        let started = now();
        let mut interval = started;
        let mut out = Scanned {
            status: ScanStatus::Success,
            last: None,
            failed: None,
            reorged: false,
            unread: None,
        };
        let mut block = job.start;
        let (mut tip, imports, mut filter) = self.grouped(|ops| {
            let imports = ops.wallet.scan.with(|scan| scan.imports).unwrap_or_default();
            Ok((ops.state.last_block(), imports, ScanFilter::new(ops.state)))
        })?;
        match filter {
            Some(_) => self.log(format_args!(
                "Rescan started from block {}... (fast variant using block filters)",
                block.hash
            )),
            None => self.log(format_args!(
                "Rescan started from block {}... (slow variant inspecting all blocks)",
                block.hash
            )),
        }
        // The filters tell which blocks need no reading.
        let ahead = match filter {
            Some(_) => None,
            None => Ahead::new(&self.chain, block, job.stop_height),
        };
        self.tell_progress(0.0);
        let progress_of = |block: Option<BlockKey>| {
            block.map_or(0.0, |b| chain.guess_verification_progress(&b.hash))
        };
        let end = job.stop_height.and_then(|stop| chain.find_ancestor_by_height(&tip?.hash, stop));
        let mut end = progress_of(end.or(tip));
        let begin = progress_of(Some(block));
        let mut current = begin;

        while self.stop_asked().is_none() {
            let has_range = end - begin > 0.0;
            let progress = if has_range {
                (current - begin) / (end - begin)
            } else {
                0.0
            };
            self.scan.with(|scan| scan.progress = progress);
            if block.height % 100 == 0 && has_range {
                self.tell_progress(progress.clamp(0.01, 0.99));
            }
            let time = now();
            let save = time >= interval + INTERVAL;
            if save {
                interval = time;
                self.log(format_args!(
                    "Still rescanning. At block {}. Progress={current:.6}",
                    block.height
                ));
            }

            let may_concern = match &mut filter {
                Some(filter) => {
                    self.grouped(|ops| {
                        filter.update(ops.state.registry());
                        Ok(())
                    })?;
                    filter.may_concern(chain, &block)
                }
                None => true,
            };
            // Before the block is read, which is slow: there may be a reorg meanwhile.
            let found = chain.find_block(&block.hash);
            let active = found.is_some_and(|found| found.in_active_chain);
            let passed_over = active && !may_concern;
            let data = if passed_over {
                None
            } else {
                self.read(&block, ahead.as_ref())?
            };
            let last_block = match (data, found) {
                _ if passed_over => {
                    out.last = Some(block);
                    self.grouped(|ops| {
                        ops.state.check()?;
                        if save && job.save_progress {
                            self.save_progress(ops, &block)?;
                        }
                        Ok(ops.state.last_block())
                    })?
                }
                (Some(data), Some(found)) if active => {
                    let info = BlockInfo {
                        key: block,
                        prev: data.header().prev_hash(),
                        time: found.time,
                        max_time: found.max_time,
                        data,
                    };
                    let (still_active, last_block) = self.grouped(|ops| {
                        let still_active = ops.scan_block(&info, job.update)?;
                        if still_active && save && job.save_progress {
                            self.save_progress(ops, &block)?;
                        }
                        Ok((still_active, ops.state.last_block()))
                    })?;
                    if !still_active {
                        out.failed = Some(block.hash);
                        out.status = ScanStatus::Failure;
                        out.reorged = true;
                        break;
                    }
                    out.last = Some(block);
                    last_block
                }
                (data, _) => {
                    out.failed = Some(block.hash);
                    out.status = ScanStatus::Failure;
                    out.reorged = !active;
                    if data.is_some() {
                        break;
                    }
                    if active {
                        out.unread.get_or_insert(block.height);
                    }
                    self.grouped(|ops| Ok(ops.state.last_block()))?
                }
            };

            if job.stop_height.is_some_and(|stop| block.height >= stop) {
                break;
            }
            // The tip, or a block that left the chain.
            let Some(next) = found.and_then(|found| found.next) else {
                break;
            };
            block = BlockKey {
                hash: next,
                height: block.height + 1,
            };
            if let Some(ahead) = &ahead {
                ahead.go_on_at(block);
            }
            current = progress_of(Some(block));
            if last_block != tip {
                tip = last_block;
                if job.stop_height.is_none() {
                    end = progress_of(tip);
                }
            }
        }

        if job.stop_height.is_none() {
            self.log(format_args!("Scanning current mempool transactions."));
            self.grouped(|ops| ops.meet_mempool())?;
        }
        self.tell_progress(1.0);
        let stopped = self.stop_asked();
        // Core tells the abort of a scan at block 0 as its success. The owed mark stays then.
        match stopped.filter(|_| block.height != 0) {
            Some(Stop::Aborted) => self.log(format_args!(
                "Rescan aborted at block {}. Progress={current:.6}",
                block.height
            )),
            Some(Stop::Shutdown) => self.log(format_args!(
                "Rescan interrupted by shutdown request at block {}. Progress={current:.6}",
                block.height
            )),
            None => self.log(format_args!(
                "Rescan completed in {:15}ms",
                now().saturating_duration_since(started).as_millis()
            )),
        }
        let ending = match stopped {
            Some(Stop::Aborted) if block.height != 0 => Some(Ending::Aborted),
            None if out.status == ScanStatus::Success && job.stop_height.is_none() => {
                Some(Ending::Complete {
                    covered_from: job.start.height,
                    imports,
                })
            }
            _ => None,
        };
        if let Some(ending) = ending {
            self.grouped(|ops| ops.settle_owed(ending))?;
        }
        if stopped.is_some() && block.height != 0 {
            out.status = ScanStatus::UserAbort;
        }
        Ok(out)
    }
}

/// The rescans a user asks for.
impl LoadedWallet {
    // Core: wallet/rpc/transactions.cpp:930 finds the first block so.
    pub(crate) fn rescan_blocks(&self, request: RescanRequest) -> Result<RescanResult> {
        let RescanRequest {
            start_height,
            stop_height,
            update,
        } = request;
        let last = self.locked(|ops| Ok(ops.state.last_block()))?;
        let start =
            last.and_then(|last| self.chain.find_ancestor_by_height(&last.hash, start_height));
        let is_light = self.chain.scans_for_wallets();
        if is_light && start.is_none() && start_height == 0 {
            // The chain starts later, and goes back for it.
            self.request_since(1)?;
            return Ok(RescanResult {
                status: ScanStatus::Requested,
                start_height,
                stop_height: None,
            });
        }
        let start =
            start.ok_or_else(|| WalletError::Misc(format!("There is no block {start_height}.")))?;
        if is_light {
            // A light client can find a block after `start` for its latest time, but not for its
            // median time past.
            let block = self.chain.find_block(&start.hash);
            let times = block.map(|block| [block.max_time, block.mtp]).into_iter().flatten();
            let mut times = times.map(|time| time + TIMESTAMP_WINDOW);
            let time = self.locked(|ops| {
                let is_early = |first: BlockKey| first.height <= start_height;
                Ok(times.find(|time| ops.first_owed(*time).is_some_and(is_early)))
            })?;
            self.request_since(time.unwrap_or(1))?;
            return Ok(RescanResult {
                status: ScanStatus::Requested,
                start_height,
                stop_height: None,
            });
        }
        let scanned = self.scan(&Job {
            start,
            stop_height,
            update,
            save_progress: false,
        })?;
        Ok(RescanResult {
            status: scanned.status,
            start_height,
            stop_height: scanned.last.map(|last| last.height),
        })
    }

    // Core: wallet/wallet.cpp:1997
    pub(crate) fn rescan_since(&self, time: i64, update: bool) -> Result<i64> {
        if self.chain.scans_for_wallets() {
            return self.request_since(time).map(|()| time);
        }
        let start = self
            .chain
            .find_first_block_with_time_and_height(time.saturating_sub(TIMESTAMP_WINDOW), 0);
        let last = self.locked(|ops| Ok(ops.state.last_block()))?.map_or(-1, |last| last.height);
        self.log(format_args!(
            "RescanFromTime: Rescanning last {} blocks",
            start.map_or(0, |start| last - start.height + 1)
        ));
        let Some(start) = start else {
            // No block is as late as the keys: the scan has ended.
            let imports = self.scan.with(|scan| scan.imports).unwrap_or_default();
            self.locked(|ops| {
                ops.settle_owed(Ending::Complete {
                    covered_from: i32::MAX,
                    imports,
                })
            })?;
            return Ok(time);
        };
        let scanned = self.scan(&Job {
            start,
            stop_height: None,
            update,
            save_progress: false,
        })?;
        if scanned.status != ScanStatus::Failure {
            return Ok(time);
        }
        let failed = scanned.failed.and_then(|failed| self.chain.find_block(&failed));
        failed
            .map(|failed| failed.max_time + TIMESTAMP_WINDOW + 1)
            .ok_or_else(|| WalletError::Misc("The block that the rescan failed at is gone.".into()))
    }
}

impl WalletState {
    /// Why its file is not of this chain, whose genesis block is another one.
    pub fn genesis_conflict(&self) -> Option<&'static str> {
        let genesis = self.chain().block_hash(0)?;
        (*self.locator().last()? != genesis).then_some(
            "Wallet files should not be reused across chains. Restart dashd with \
             -walletcrosschain to override.",
        )
    }
}

/// The scans of a load. No one else has the wallet yet.
impl LoadedWallet {
    /// Refuses the file of a wallet from a chain with another genesis block.
    // Core: wallet/wallet.cpp:3578-3591
    pub(crate) fn check_genesis(&self) -> std::result::Result<(), String> {
        let conflict = self.locked(|ops| Ok(ops.state.genesis_conflict()));
        conflict.map_err(|e| e.to_string())?.map_or(Ok(()), |text| Err(text.into()))
    }

    /// Reads the blocks since the last one the file knows of, and earlier ones when an import
    /// still waits for its rescan. `known` was the tip when the file was not read yet. Returns the
    /// warnings.
    // Core: wallet/wallet.cpp:3602-3690
    pub(crate) fn catch_up(
        &self,
        known: Option<BlockKey>,
    ) -> std::result::Result<Vec<String>, String> {
        let chain = &*self.chain;
        if chain.scans_for_wallets() {
            return self.place().map(|()| Vec::new()).map_err(|e| e.to_string());
        }
        let Some(tip) = chain.tip() else {
            return Ok(Vec::new());
        };
        let common =
            |a: BlockKey, b: BlockKey| chain.find_common_ancestor(&a.hash, &b.hash).ok_or(FAILED);
        let first_after = |time: i64, height| {
            chain.find_first_block_with_time_and_height(
                time.saturating_sub(TIMESTAMP_WINDOW),
                height,
            )
        };
        let (last, birth, owed) = self
            .locked(|ops| Ok((ops.state.last_block(), ops.birth_time(), ops.state.scan_owed())))
            .map_err(|e| e.to_string())?;
        // No event tells of a block that left the chain before the events were kept, nor of one
        // that came back to it, so the blocks after `fork` are read. When it is before `last`, that
        // includes those from before the birth time, which a rescan may have found something in.
        let kept = known.map_or(Ok(tip), |known| common(known, tip))?;
        let fork = last.map(|last| common(last, kept)).transpose()?;
        let still = last.map(|last| common(last, tip)).transpose()?;
        let is_behind = fork != last;
        self.locked(|ops| {
            if let Some(fork) = fork {
                if is_behind {
                    ops.owe_from(&fork)?;
                }
                ops.write_best_block_at(&fork.hash)?;
            }
            still.filter(|_| still != last).map_or(Ok(()), |still| ops.state.rewind(&still))
        })
        .map_err(|e| e.to_string())?;
        let mut start = fork.map_or(0, |fork| fork.height);
        // The birth time does not change it: a wallet younger than the tip still reads the tip.
        let mut scan = start != tip.height;
        if scan
            && !is_behind
            && let Some(birth) = birth
        {
            start = first_after(birth, start).map_or(tip.height, |first| first.height);
        }
        let mut warnings = Vec::new();
        if let Some(owed) = owed {
            let from = first_after(owed, 0).map(|first| first.height.min(start));
            if let Some(from) = from.filter(|from| self.has_data(*from, tip.height)) {
                (start, scan) = (from, true);
            } else {
                // Without a block as late as the import there is nothing to read.
                warnings.extend(from.map(|from| {
                    format!(
                        "Wallet \"{}\" was closed before the rescan for an import had ended, and \
                         the node has pruned blocks from block {from} on, where that rescan has to \
                         start. Transactions of the imported keys may be missing.",
                        self.name()
                    )
                }));
            }
        }
        self.follow(tip).map_err(|e| e.to_string())?;
        if scan {
            let start = chain.block_hash(start).map(|hash| BlockKey {
                hash,
                height: start,
            });
            self.scan_to_tip(start.ok_or(FAILED)?)?;
        }
        // Every block that the mark stands for was read, also when the scan went on from a fork, or
        // is gone for good. A load that fails leaves the mark.
        self.locked(|ops| ops.owe_nothing()).map_err(|e| e.to_string())?;
        Ok(warnings)
    }

    /// Reads again what the events told that were dropped. All events until now are about blocks
    /// after the last one of the active chain that `known` comes from, or about the mempool.
    pub(crate) fn catch_up_again(
        &self,
        known: Option<BlockKey>,
    ) -> std::result::Result<(), String> {
        let last = self.locked(|ops| Ok(ops.state.last_block())).map_err(|e| e.to_string())?;
        // Some of the events may have been applied, which moves the last block and the states of
        // transactions, also back from what the scan had read.
        let from: Vec<_> = known.into_iter().chain(last).map(|block| block.hash).collect();
        if from.is_empty() {
            return Ok(());
        }
        let (fork, tip) = self.back_to_fork(&from)?;
        if fork != tip {
            self.scan_to_tip(fork)?;
        }
        self.locked(|ops| {
            ops.refresh_unconfirmed();
            // A light client's scan goes on, and it takes the mark away itself.
            if ops.is_light() {
                return Ok(());
            }
            ops.owe_nothing()
        })
        .map_err(|e| e.to_string())
    }

    /// Undoes what the wallet has of the blocks after the last one that the chain has in common
    /// with each of `blocks`. Returns that block and the tip. The next load goes on from that
    /// block too, when this one is stopped before it has read the blocks again.
    fn back_to_fork(
        &self,
        blocks: &[BlockHash],
    ) -> std::result::Result<(BlockKey, BlockKey), String> {
        let tip = self.chain.tip().ok_or(FAILED)?;
        let mut fork = tip;
        for block in blocks {
            fork = self.chain.find_common_ancestor(block, &fork.hash).ok_or(FAILED)?;
        }
        self.locked(|ops| {
            if fork != tip {
                ops.owe_from(&fork)?;
            }
            ops.write_best_block_at(&fork.hash)?;
            ops.state.rewind(&fork)
        })
        .map_err(|e| e.to_string())?;
        self.follow(tip).map_err(|e| e.to_string())?;
        Ok((fork, tip))
    }

    /// Sets the last block to the tip before a scan has reached it, so that the scan can tell
    /// which transactions a block conflicts with.
    // Core: wallet/wallet.cpp:3614-3619
    fn follow(&self, tip: BlockKey) -> Result<()> {
        self.locked(|ops| {
            ops.state.set_last_block(tip);
            Ok(())
        })
    }

    // Core: wallet/wallet.cpp:3645-3649
    fn has_data(&self, start: i32, tip: i32) -> bool {
        let on_disk = |height| self.chain.have_block_on_disk(height);
        !self.chain.have_pruned() || (start..tip).rev().all(on_disk)
    }

    fn scan_to_tip(&self, mut start: BlockKey) -> std::result::Result<(), String> {
        let chain = &*self.chain;
        for restart in 0..=RESTARTS {
            let tip = chain.tip().map_or(start.height, |tip| tip.height);
            if !self.has_data(start.height, tip) {
                return Err(PRUNED.into());
            }
            chain.init_message("Rescanning…");
            self.log(format_args!(
                "Rescanning last {} blocks (from block {})...",
                tip - start.height,
                start.height
            ));
            let _reservation = self
                .reserve_rescan(false)
                .ok_or("Failed to acquire rescan reserver during wallet initialization")?;
            let scanned = self
                .scan(&Job {
                    start,
                    stop_height: None,
                    update: true,
                    save_progress: true,
                })
                .map_err(|e| e.to_string())?;
            match (scanned.status, scanned.last, scanned.failed) {
                (ScanStatus::Success, Some(last), _) => {
                    // The scan may have ended on another block than the tip it began with.
                    return self
                        .locked(|ops| {
                            ops.state.set_last_block(last);
                            ops.write_best_block()
                        })
                        .map_err(|e| e.to_string());
                }
                (ScanStatus::Failure, _, Some(failed)) if scanned.reorged && restart < RESTARTS => {
                    start = self.back_to_fork(&[failed])?.0;
                    if scanned.unread.is_some_and(|height| height < start.height) {
                        break;
                    }
                }
                _ => break,
            }
        }
        Err(FAILED.into())
    }
}
