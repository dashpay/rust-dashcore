//! The VM scenarios (PLAN-ST3b-S7 §2.3): kill cycles on one guest disk.
//!
//! A run is laps. A lap starts from a fresh copy of an empty formatted disk and a fresh peer (the
//! fixture's dashd on the host: a peer that saw a lap's submitted blocks would serve them to the
//! next), and runs the fixture's schedule to its tip. Each kill cycle in it:
//!
//! 1. boots the guest (no peers) and waits for RPC;
//! 2. after a kill, checks the recovered node: C1 on this boot's console, C2 through the guest's
//!    RPC, C3 against the floor (the last acknowledgement that returned before the kill), C4;
//! 3. adds the peer while the node is still in the schedule's P2P part, and continues the
//!    schedule with a kill planned (at a position or triggered); the kill is recorded, then
//!    carried out;
//! 4. on a kill, goes back to 1.
//!
//! A lap whose schedule reaches the tip ends with `stop`, the guest's `rdashd exited 0`, a last
//! boot with C1–C4 at the stopped tip (no replay) and a clean stop again, then a read-only fsck of
//! the disk. Without `--to-tip` (see [`lap_ends`]), a lap that has made the scenario's
//! counted kills, or can plan no more, ends at the boot that checked the last one instead (VMW6):
//! that boot's C1–C4 at the recovered state, a clean `stop` (`rdashd exited 0`), the same last
//! boot at the position it stopped at (its console's last `UpdateTip`, else the tip read before
//! the stop) and clean stop again, and the read-only fsck, with no sync of the rest of the
//! schedule. Laps go on until the scenario's kills are made. V-RECOVERY's kills are double
//! crashes: a first kill on a split flush's partial batch, then on the next boot's replay lines,
//! before RPC answers.
//!
//! A triggered kill lands some time after its line (the console's lag, the jitter, the signal),
//! so it counts only when the evidence shows it landed in its window (S7 r1 M1): V-FLUSH's and
//! V-RECOVERY's when the next boot replays blocks (the flush, or the replay, never committed);
//! V-REORG's when the `submitblock` that set the reorg off had not returned when the kill was
//! armed and the killed boot's console shows the reorg cut mid-way (see [`cut_mid_reorg`];
//! nothing is flushed inside a reorg here, so the node comes back at the last flushed state, and
//! the test is that it does so with no half-applied reorg; S7 r1 ruling 1, r2 N3). Each V-REORG
//! boot aims at one reorg still ahead of it whose quota (its even share of the kills) is not met,
//! drawn from the seed (S7 r2 N6, r3); with none ahead the lap stops killing and runs to its
//! end, and the next lap starts before every reorg again. C3 finding the node
//! strictly inside a reorg's positions is reported apart, the stronger case, not required, and
//! holds only with a flush inside that reorg on the killed boot's console (S7 r2 N4). V-IBD's
//! kills are aimed at positions drawn from the seed over the P2P part (see [`ibd_range`]), sorted
//! within the lap, each armed once an acknowledgement reaches its position and cut a seeded delay
//! later; one counts when its floor is past the lap's previous counted floor (VMW6, see
//! [`past_counted_floor`]). A kill out of its window still gets every check (C1–C4 at its floor);
//! it is reported, not counted.
//!
//! V-REINDEX syncs the fixture once, with no kill. Each lap starts `-reindex` on a copy of that
//! disk, cuts the power in the scan, in a flush or at a tip drawn from the seed, boots again
//! without `-reindex` (the stored flag resumes it), up to [`REINDEX_KILLS`] times in a row, then
//! lets it finish with no peer: the reindex must end with the node back at the synced tip, where
//! C1–C4 run, and a clean stop, a last boot, which may not reindex, and the fsck follow as in the
//! other laps. The harness polls `gettxoutsetinfo`, which flushes before it answers, so a boot
//! after a kill may not find its tip below such an answer. A kill counts when it landed in the
//! scan or while the blocks were connected again, short of the synced tip.
//!
//! V-IMPORT is the same over the fast import: the disk starts with the fixture's stopped dashd
//! directory and its source report, every boot of a lap but the last has the import's arguments,
//! and the cuts come on the import's lines, every second one from where it takes the databases
//! over. A kill counts when it landed in the import's lines and the next boot does not find the
//! import complete. A lap fails if a boot reindexed or logged an import error, or if none took the
//! databases over; `protx diff` over the whole chain and the fields of every registered masternode
//! must be the source's.
//!
//! V-WALLET has no fixture chain to sync: see the module `wallet`. V-PRUNE's cuts come while old
//! block files are deleted: see the module `prune`.

mod prune;
mod wallet;

use std::cell::Cell;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::time::{Duration, Instant};

use dashcore_rpc::Client;
use serde_json::{Value, json};
use tokio::runtime::Runtime;

use super::{
    Booted, Disk, Guest, IMPORTED, Kill, Killer, LOADED, LOADING, Matcher, Plan, REINDEXING,
    REPLAYING, TRANSCODING, Tail, Trigger, VM_BOOT_PATIENCE, Vm, add_peer, already_imported,
    cut_mid_reorg, exit_code, floor_after, flushed_inside_reorg, height_at, import_progress,
    loaded_height, reorg_at, reorg_trigger, reorg_windows, update_tip_height, vm_c1_lines,
};
use crate::NodeRpc;
use crate::crash::baseline::{Peer, UntilDeath, resume_until_death};
use crate::crash::checks::{Floor, c2, c3, c4, c4_read};
use crate::crash::devices::{Fs, Run, private_dir};
use crate::crash::fixture::Fixture;
use crate::crash::logwrites::Rng;

/// How long a stopped guest may take to power off.
const STOP_PATIENCE: Duration = Duration::from_secs(300);
/// How long a reindex or an import of W-small may take to be at the tip, once RPC answers.
const REINDEX_PATIENCE: Duration = Duration::from_secs(300);
/// Laps in a row without a kill end the run: a trigger that never fires would loop forever.
const IDLE_LAPS: usize = 3;
/// Kills in a row that neither counted nor left the node past where their workload started end
/// the lap's kills: each boot would redo the same stretch and be killed in it again, and the lap
/// would never end (V-REORG: a reorg cut before any flush comes back before it, every time). The
/// lap then ends at that boot (with `--to-tip`, runs to its end), and [`IDLE_LAPS`] decides.
const STUCK_KILLS: usize = 5;
/// The most kills in a row on one reindex or import.
pub const REINDEX_KILLS: u64 = 3;

/// The count of stuck kills (see [`STUCK_KILLS`]) after one is checked: whether it `counted`, where
/// the next boot found the node (`at`), and where its workload had started (`from`).
fn stuck_after(stuck: usize, counted: bool, at: Option<usize>, from: usize) -> usize {
    if counted || at.is_some_and(|p| p > from) {
        0
    } else {
        stuck + 1
    }
}

/// Whether a lap ends at the boot that checked a kill, with `counted` of the scenario's `kills`
/// made and kills still `planned` for the lap (not stuck, and for V-IBD positions left), rather
/// than syncing the rest of the schedule to the tip (VMW6).
pub fn lap_ends(to_tip: bool, counted: usize, kills: usize, planned: bool) -> bool {
    !to_tip && (counted >= kills || !planned)
}

/// Whether a lap can still plan a kill: it is not stuck (see [`STUCK_KILLS`]), and V-IBD has
/// positions left (`positions_left`; `None` for the other scenarios).
fn kills_planned(positions_left: Option<usize>, stuck: usize) -> bool {
    positions_left.is_none_or(|n| n > 0) && stuck < STUCK_KILLS
}

/// The node's tip over RPC.
fn best_hash(rpc: &dyn NodeRpc) -> Result<String, String> {
    let got = rpc.call("getbestblockhash", &[]).map_err(|e| format!("getbestblockhash: {e}"))?;
    got.as_str().map(str::to_owned).ok_or_else(|| format!("getbestblockhash: {got}"))
}

/// The block hash of a console's last `UpdateTip` line.
fn last_update_tip(console: &str) -> Option<&str> {
    const UPDATE_TIP: &str = "UpdateTip: new best=";
    console.lines().rev().find_map(|l| {
        let (hash, rest) = l[l.find(UPDATE_TIP)? + UPDATE_TIP.len()..].split_once(' ')?;
        rest.starts_with("height=").then_some(hash)
    })
}

/// The trajectory position, at or after `from`, that a boot which ended with a clean stop stopped
/// at. A recovered node may still connect blocks it stored before the kill after the checks, up
/// to the `stop`, so this is the boot's last `UpdateTip` on its `console`, whole once the guest
/// logged `rdashd exited 0`. A boot with none never moved off the tip it loaded (rdashd logs no
/// `UpdateTip` for it), so then it is `read`, the tip read over RPC before the stop.
fn stopped_position(
    console: &str,
    read: Result<String, String>,
    fixture: &Fixture,
    from: usize,
) -> Result<usize, String> {
    let tip = match last_update_tip(console) {
        Some(hash) => hash.to_owned(),
        None => read.map_err(|e| format!("no UpdateTip on the console, and {e}"))?,
    };
    fixture
        .on_trajectory(&tip, from)
        .ok_or_else(|| format!("the stopped tip {tip} is not on the trajectory at or after {from}"))
}

/// The first position a V-IBD kill aims at. The harness sees no flush before it draws a lap's
/// positions, so this is fixed: at `-dbcache=4`, V-FLUSH's first flush on 11-08 came at
/// positions 94–129, and before it a boot is still syncing headers (VMW6).
pub const IBD_FIRST_FLUSH: usize = 120;
/// The end of V-IBD's positions (`--ibd-span`'s default), on a to-tip lap too: kills spread to
/// the tip each redo a deep sync, and a V-IBD week took over 6 h that way (VMW6 measurement).
pub const IBD_SPAN: usize = 5000;
/// How far short of the P2P tip V-IBD's positions stop: a kill's 0–30 s delay must not outlast
/// the P2P part, which is W-40k's whole schedule (a dropped kill costs a lap). About 2 min of
/// sync at low heights; to be checked against the VMW6 measurement.
pub const IBD_TIP_MARGIN: usize = 1000;

/// The end of V-IBD's kill positions: `span`, and no further than [`IBD_TIP_MARGIN`] short of the
/// P2P tip at `p2p_pos`.
pub fn ibd_end(span: usize, p2p_pos: usize) -> usize {
    span.min(p2p_pos.saturating_sub(IBD_TIP_MARGIN))
}

/// V-IBD's kill positions: from [`IBD_FIRST_FLUSH`] to [`ibd_end`]; `None` when that is empty.
pub fn ibd_range(span: usize, p2p_pos: usize) -> Option<Range<usize>> {
    let end = ibd_end(span, p2p_pos);
    (end > IBD_FIRST_FLUSH).then_some(IBD_FIRST_FLUSH..end)
}

/// A lap's `n` V-IBD kill positions, drawn from the seed in `range` and sorted.
pub fn draw_positions(rng: &mut Rng, n: usize, range: &Range<usize>) -> Vec<usize> {
    let width = (range.end - range.start) as u64;
    let mut positions: Vec<usize> =
        (0..n).map(|_| range.start + rng.below(width) as usize).collect();
    positions.sort_unstable();
    positions
}

/// The position a V-IBD kill waits for: its drawn one, or just past the lap's last counted floor
/// (so the kill can count) or past the boot's `start` (so the boot has connected and flushed a
/// block past its start) if either is further.
pub fn aim(drawn: usize, last_counted: Option<usize>, start: usize) -> usize {
    drawn.max(last_counted.map_or(0, |p| p + 1)).max(start + 1)
}

/// Whether a V-IBD kill counts: its floor is an acknowledged position strictly past the lap's
/// previous counted kill's floor (VMW6).
pub fn past_counted_floor(floor: Floor, last_counted: Option<usize>) -> bool {
    match floor {
        Floor::Ack(p) => last_counted.is_none_or(|q| p > q),
        Floor::Start | Floor::Stopped(_) => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    Ibd,
    Reorg,
    Flush,
    Recovery,
    Reindex,
    Import,
    Wallet,
    Prune,
}

impl Scenario {
    pub fn parse(s: &str) -> Option<Scenario> {
        Some(match s {
            "V-IBD" => Scenario::Ibd,
            "V-REORG" => Scenario::Reorg,
            "V-FLUSH" => Scenario::Flush,
            "V-RECOVERY" => Scenario::Recovery,
            "V-REINDEX" => Scenario::Reindex,
            "V-IMPORT" => Scenario::Import,
            "V-WALLET" => Scenario::Wallet,
            "V-PRUNE" => Scenario::Prune,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Scenario::Ibd => "V-IBD",
            Scenario::Reorg => "V-REORG",
            Scenario::Flush => "V-FLUSH",
            Scenario::Recovery => "V-RECOVERY",
            Scenario::Reindex => "V-REINDEX",
            Scenario::Import => "V-IMPORT",
            Scenario::Wallet => "V-WALLET",
            Scenario::Prune => "V-PRUNE",
        }
    }

    /// The kind of kill that counts toward the scenario's kills.
    pub fn kind(self) -> &'static str {
        match self {
            Scenario::Ibd => "position",
            Scenario::Reorg => "reorg",
            Scenario::Flush => "flush",
            Scenario::Recovery => "recovery",
            Scenario::Reindex => "reindex",
            Scenario::Import => "import",
            Scenario::Wallet => "wallet",
            Scenario::Prune => "prune",
        }
    }

    /// The kind of a workload's kill: V-RECOVERY's is the first crash of a pair.
    fn workload_kind(self) -> &'static str {
        match self {
            Scenario::Recovery => "partial",
            s => s.kind(),
        }
    }

    /// The plan of a workload's kill (V-RECOVERY's: the first crash of a pair); V-IBD's at its
    /// `position`, V-REORG's on its target reorg's trigger (see [`reorg_trigger`]), none without
    /// one.
    fn plan(self, rng: &mut Rng, reorg: Option<Trigger>, position: Option<usize>) -> Option<Plan> {
        Some(match self {
            Scenario::Ibd => Plan::at_position(position?, rng),
            Scenario::Reorg => Plan::on(reorg?, rng),
            Scenario::Flush => Plan::on(Trigger::Flush, rng),
            Scenario::Recovery => Plan::on(Trigger::Partial, rng),
            Scenario::Reindex | Scenario::Import | Scenario::Wallet | Scenario::Prune => {
                unreachable!("its laps plan their own")
            }
        })
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub scenario: Scenario,
    pub fs: Fs,
    /// The scenario's own kills to make (V-RECOVERY: double crashes).
    pub kills: usize,
    pub seed: u64,
    /// The fixture's dashd, the peer.
    pub dashd: PathBuf,
    /// `mkguest.sh`'s out dir.
    pub guest: PathBuf,
    /// rdashd's arguments beyond the fixture's chain (weekly-vm.sh: `-dbcache=4`, with
    /// `-dbbatchsize=20000` for V-IBD and V-REORG, 2000 for V-FLUSH and V-RECOVERY, S7 r4).
    pub extra: Vec<String>,
    /// An acknowledgement every this many submitted blocks.
    pub every: usize,
    /// Every lap syncs the schedule to its tip; without it, the lap that makes the last counted
    /// kill ends at the boot that checks it (see [`lap_ends`]).
    pub to_tip: bool,
    /// V-IBD without `to_tip`: the end of its kill positions (see [`ibd_range`]).
    pub ibd_span: usize,
}

/// One kill.
#[derive(Clone, Debug)]
pub struct KillRecord {
    pub lap: usize,
    pub boot: usize,
    /// `position`, or the trigger's name; V-RECOVERY's first crash is `partial`, its second
    /// `recovery`.
    pub kind: &'static str,
    /// Whether the evidence shows the kill landed in its window (see [`in_window`]); `None`
    /// until the next boot's evidence is in.
    pub in_window: Option<bool>,
    /// A reorg kill: its boot's target, an index into the trajectory's reorgs (see
    /// [`reorg_windows`]).
    pub reorg: Option<usize>,
    /// A position kill: the trajectory position it waited for (see [`aim`]).
    pub target: Option<usize>,
    /// A reorg kill: whether the `submitblock` of the block that sets the target reorg off had
    /// not returned when the kill was armed (S7 r2 N3): the host's bound, which no console lag
    /// can stretch.
    pub pending: Option<bool>,
    /// A reorg kill: whether the killed boot's console shows the reorg cut mid-way (see
    /// [`cut_mid_reorg`]).
    pub mid_reorg: Option<bool>,
    /// A reorg kill: whether C3 found the node strictly inside a reorg's positions (the stronger
    /// case: a durable state inside the reorg), once the next boot's checks ran.
    pub inside: Option<bool>,
    /// Counted toward the scenario's kills: the scenario's own kind, in its window.
    pub counted: bool,
    pub kill: Kill,
    /// The floor the next boot's C3 holds the node to.
    pub floor: Floor,
    /// The trajectory position the killed boot's workload started from, and that boot's console
    /// (a double crash: the first kill's), which C3 reads for a flush inside a reorg (S7 r2 N4).
    pub from: usize,
    pub console: PathBuf,
    /// Where the next boot's checks found the node (C3's position), once they ran.
    pub recovered: Option<usize>,
    /// From the start of the killed boot to the end of the next boot's checks (a double crash:
    /// of the boot after the second kill).
    pub cycle: Option<Duration>,
}

impl KillRecord {
    /// A kill not yet checked: no window, no recovery position, no cycle time; it came on a boot
    /// that started at position `from`, with its console at `console`.
    fn new(
        lap: usize,
        boot: usize,
        kind: &'static str,
        kill: Kill,
        floor: Floor,
        (from, console): (usize, PathBuf),
    ) -> KillRecord {
        KillRecord {
            lap,
            boot,
            kind,
            in_window: None,
            reorg: None,
            target: None,
            pending: None,
            mid_reorg: None,
            inside: None,
            counted: false,
            kill,
            floor,
            from,
            console,
            recovered: None,
            cycle: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct Report {
    /// The scenario's own kind of kill (see [`Scenario::kind`]).
    pub kind: &'static str,
    pub kills: Vec<KillRecord>,
    /// The scenario's own kills in their window.
    pub counted: usize,
    pub laps: usize,
    pub boots: usize,
    /// From `docker run` to the first RPC answer, per boot that answered.
    pub boot_times: Vec<Duration>,
    /// The trajectory's reorgs (see [`reorg_windows`]): [`KillRecord::reorg`] indexes it.
    pub windows: Vec<(usize, usize)>,
    /// V-REORG: each reorg's quota of counted kills (see [`reorg_quotas`]); empty otherwise.
    pub quotas: Vec<usize>,
    /// V-IMPORT: the counted kills after the import had started to take the databases over.
    pub in_databases: usize,
    /// V-PRUNE: the counted kills after which the next boot found files left to delete.
    pub left_over: usize,
    pub failures: Vec<String>,
}

impl Report {
    /// Records a kill; returns its index.
    fn record(&mut self, kill: KillRecord) -> usize {
        self.kills.push(kill);
        self.kills.len() - 1
    }

    /// Settles kill `k`'s window, counting it if it is the scenario's own kind and in it, and
    /// prints the totals so far (see [`Report::so_far`]).
    fn classify(&mut self, k: usize, in_window: bool) {
        let kill = &mut self.kills[k];
        kill.in_window = Some(in_window);
        kill.counted = in_window && kill.kind == self.kind;
        self.counted += usize::from(kill.counted);
        println!("{}", self.so_far());
    }

    /// The running totals after a checked kill, which a weekly component cut by its timeout
    /// records (S7 r2 N-c): all kills, the scenario's own, those counted, and those C3 found
    /// strictly inside a reorg.
    pub fn so_far(&self) -> String {
        format!(
            "so far: kills {}, own {}, counted {}, inside {}",
            self.kills.len(),
            self.own(),
            self.counted,
            self.inside()
        )
    }

    /// The counted kills aimed at reorg `w`.
    pub fn counted_on(&self, w: usize) -> usize {
        self.kills.iter().filter(|k| k.counted && k.reorg == Some(w)).count()
    }

    /// The scenario's own kills, in their window or not.
    pub fn own(&self) -> usize {
        self.kills.iter().filter(|k| k.kind == self.kind).count()
    }

    /// The reorg kills C3 found strictly inside a reorg's positions.
    pub fn inside(&self) -> usize {
        self.kills.iter().filter(|k| k.inside == Some(true)).count()
    }
}

/// Whether a kill of `kind` landed in its window (S7 r1 M1, ruling 1, r2 N3): whether the next
/// boot's console `replayed` blocks, and whether the power went mid-reorg (`mid_reorg`: the
/// submit that set the reorg off had not returned when the kill was armed, and the killed boot's
/// console shows the reorg cut mid-way, see [`cut_mid_reorg`]).
/// - `flush` and `partial`: the next boot replays, so the flush's last batch never committed.
/// - `recovery`: the next boot replays again, so the first replay's result never committed.
/// - `reorg`: the power went mid-reorg. Nothing is flushed inside a reorg at W-small's heights
///   and `-dbcache=4` (Core's minimum), so the recovery is to the last flushed state, which
///   C1–C4 check: no half-applied reorg. A durable state inside a reorg is the device level's
///   (D-REORG-S); C3 finding one is reported apart (`KillRecord::inside`), not required, and
///   needs a flush inside the reorg (S7 r2 N4).
/// - `position` (V-IBD): see [`past_counted_floor`], which needs the lap's counted floors; here,
///   always.
pub fn in_window(kind: &str, replayed: bool, mid_reorg: bool) -> bool {
    match kind {
        "flush" | "partial" | "recovery" => replayed,
        "reorg" => mid_reorg,
        _ => true,
    }
}

/// V-REORG's per-reorg quotas (S7 r3): `kills` split evenly over `reorgs`, the remainder to the
/// last, so a run that makes its kills has cut every reorg (a counted kill past a reorg recovers
/// past it, so without quotas the later reorgs take every kill after a lap's first boot).
pub fn reorg_quotas(kills: usize, reorgs: usize) -> Vec<usize> {
    if reorgs == 0 {
        return Vec::new();
    }
    let mut quotas = vec![kills / reorgs; reorgs];
    quotas[reorgs - 1] += kills % reorgs;
    quotas
}

/// A V-REORG boot's target (S7 r2 N6, r3): drawn from the seed among the reorgs still ahead of
/// position `pos` (their top at or after it) whose `counted` kills are below their `quotas`; none
/// when no such reorg is left.
pub fn draw_reorg(
    rng: &mut Rng,
    windows: &[(usize, usize)],
    pos: usize,
    counted: impl Fn(usize) -> usize,
    quotas: &[usize],
) -> Option<usize> {
    let open: Vec<usize> = (0..windows.len())
        .filter(|&w| windows[w].0 >= pos && counted(w) < quotas.get(w).copied().unwrap_or(0))
        .collect();
    (!open.is_empty()).then(|| open[rng.below(open.len() as u64) as usize])
}

/// A run's fixed parts.
struct Ctx<'a> {
    rt: &'a Runtime,
    fixture: &'a Fixture,
    cfg: &'a Config,
    vm: Vm,
    args: Vec<String>,
    p2p_pos: usize,
    /// The trajectory's reorgs (see [`reorg_windows`]).
    windows: Vec<(usize, usize)>,
    /// V-IBD's kill positions (see [`ibd_range`]).
    ibd: Option<Range<usize>>,
}

/// The kill cycles of one scenario in `run`'s directory.
pub fn run(rt: &Runtime, run: &Run, fixture: &Fixture, cfg: &Config) -> io::Result<Report> {
    let vm = Vm::new(&cfg.guest, run.id())?;
    let mut args =
        super::guest_args(fixture, &cfg.extra, &vm.rpcauth()).map_err(io::Error::other)?;
    if cfg.scenario == Scenario::Prune {
        args.extend(prune::ARGS.map(str::to_owned));
    }
    super::cmdline(cfg.fs, &args).map_err(io::Error::other)?;
    let p2p_pos = fixture.on_trajectory(&fixture.p2p_tip, 0).ok_or_else(|| {
        io::Error::other(format!("the P2P tip {} is not on the trajectory", fixture.p2p_tip))
    })?;
    println!(
        "image {} aio={} kernel {} initramfs {}\nrdashd args {args:?}",
        vm.image,
        super::AIO,
        vm.kernel.display(),
        vm.initramfs.display(),
    );
    for line in vm.manifest.lines().filter(|l| !l.starts_with(|c: char| c.is_ascii_hexdigit())) {
        println!("manifest {line}");
    }
    let ibd = match cfg.scenario {
        Scenario::Ibd => {
            let range = ibd_range(cfg.ibd_span, p2p_pos).ok_or_else(|| {
                let end = ibd_end(cfg.ibd_span, p2p_pos);
                io::Error::other(format!(
                    "no V-IBD kill positions: from {IBD_FIRST_FLUSH} to {end} (span {}, P2P tip \
                     at {p2p_pos}, margin {IBD_TIP_MARGIN})",
                    cfg.ibd_span
                ))
            })?;
            println!("V-IBD kill positions {range:?} (P2P tip at {p2p_pos})");
            Some(range)
        }
        _ => None,
    };
    let ctx = Ctx {
        rt,
        fixture,
        cfg,
        vm,
        args,
        p2p_pos,
        windows: reorg_windows(fixture),
        ibd,
    };
    let empty = Disk::create(&run.dir().join("empty.raw"), cfg.fs)?;
    let mut rng = Rng::new(cfg.seed);
    let mut report = Report {
        kind: cfg.scenario.kind(),
        windows: ctx.windows.clone(),
        quotas: if cfg.scenario == Scenario::Reorg {
            reorg_quotas(cfg.kills, ctx.windows.len())
        } else {
            Vec::new()
        },
        ..Report::default()
    };
    let start = match cfg.scenario {
        Scenario::Reindex | Scenario::Prune => {
            synced_disk(&ctx, &mut report, &empty, run.dir())?.map(Start::Rebuild)
        }
        Scenario::Import => Some(Start::Rebuild(core_disk(&ctx, run.dir())?)),
        Scenario::Wallet => wallet::base(&ctx, &mut report, &empty, run.dir())?.map(Start::Wallets),
        _ => None,
    };
    let mut idle = 0;
    while report.failures.is_empty() && (report.laps == 0 || report.counted < cfg.kills) {
        let lap = report.laps;
        let (before, counted_before) = (report.kills.len(), report.counted);
        let dir = run.dir().join(format!("lap{lap}"));
        private_dir(&dir)?;
        // An I/O error ends the run but keeps what the report holds (S7 r1 #6).
        let result = match &start {
            Some(Start::Rebuild(start)) if cfg.scenario == Scenario::Prune => {
                prune::lap(&ctx, &mut rng, &mut report, lap, start, &dir)
            }
            Some(Start::Rebuild(start)) => {
                rebuild_lap(&ctx, &mut rng, &mut report, lap, start, &dir)
            }
            Some(Start::Wallets(base)) => wallet::lap(&ctx, &mut rng, &mut report, lap, base, &dir),
            None => run_lap(&ctx, &mut rng, &mut report, lap, &empty, &dir),
        };
        let passed = match result {
            Ok(passed) => passed,
            Err(e) => {
                report.failures.push(format!("lap {lap}: {e}"));
                false
            }
        };
        report.laps += 1;
        println!(
            "lap {lap}: {} kills ({} counted so far), {}",
            report.kills.len() - before,
            report.counted,
            if passed {
                "passed"
            } else {
                "FAILED"
            }
        );
        // The lap directory is the harness's own (`remove_dir_all` follows no symlink).
        if passed && std::env::var_os("ST3B_KEEP_RUNS").is_none() {
            fs::remove_dir_all(&dir)?;
        }
        // Counted kills: V-RECOVERY's first crashes come every lap even when no replay follows.
        idle = if report.counted == counted_before {
            idle + 1
        } else {
            0
        };
        if idle >= IDLE_LAPS && report.counted < cfg.kills {
            report.failures.push(format!("{IDLE_LAPS} laps in a row made no counted kill"));
        }
    }
    // V-REORG passes only with every reorg's quota met (S7 r3).
    for (w, &quota) in report.quotas.iter().enumerate() {
        let counted = report.counted_on(w);
        if counted < quota {
            report
                .failures
                .push(format!("reorg {}: {counted} of its quota {quota} counted", w + 1));
        }
    }
    if cfg.scenario == Scenario::Import {
        println!("cut in the databases: {} of {}", report.in_databases, report.counted);
        if report.in_databases == 0 {
            report.failures.push("no counted kill reached the import's databases".to_owned());
        }
    }
    if cfg.scenario == Scenario::Prune {
        println!("files left to delete after a cut: {} of {}", report.left_over, report.counted);
    }
    match start {
        Some(Start::Rebuild(Rebuild {
            disk,
            ..
        }))
        | Some(Start::Wallets(wallet::Base {
            disk,
            ..
        })) => disk.remove()?,
        None => {}
    }
    empty.remove()?;
    Ok(report)
}

/// The checks after a kill (C2–C4; C1 reads the console when the boot ends): the node's
/// position on the trajectory, if C3 found one.
/// - C3 also holds the node to the floor's block: at `Floor::Ack(p)`, the acknowledged tip's
///   block must still be stored with the fixture's bytes (the device level's C0 does this). A tip
///   inside a reorg's positions must come with the block that set the reorg off: W-small's
///   trajectory repeats the disconnected hashes, so a node that lost its last flush could resolve
///   to a disconnect position after its floor (S7 r1 m1). After a kill (`killed`), it must also
///   come with a flush inside that reorg on the killed boot's console, unless the node is where
///   that boot started (S7 r2 N4, see [`flushed_inside_reorg`]).
/// - C4 reads, beside the active chain, every trajectory block up to the node's position that is
///   off it (the reorged-out branch), and F01's side blocks once the node knows their headers
///   (S7 r1 m7, r2 N5).
fn checks(
    ctx: &Ctx,
    rpc: &Client,
    console: &str,
    floor: Floor,
    seed: u64,
    killed: Option<&KillRecord>,
) -> (Option<usize>, Vec<String>) {
    let mut failures = Vec::new();
    let tip = match c2(rpc, ctx.fixture, &mut failures) {
        Ok(tip) => tip,
        Err(e) => {
            failures.push(format!("C2: gettxoutsetinfo: {e}"));
            return (None, failures);
        }
    };
    let pos = match c3(ctx.fixture, &tip, floor, console) {
        Ok(p) => Some(p),
        Err(e) => {
            failures.push(e);
            None
        }
    };
    if let Floor::Ack(p) = floor {
        let acked = &ctx.fixture.trajectory[p];
        if let Err(e) = c4_read(rpc, ctx.fixture, acked) {
            failures.push(format!("C3: the acknowledged tip {acked} (position {p}): {e}"));
        }
    }
    if let Some((p, (top, end))) = pos.and_then(|p| Some((p, reorg_at(&ctx.windows, p)?))) {
        let trigger = ctx.fixture.trajectory.get(end).map_or("-", String::as_str);
        if let Err(e) = rpc.call("getblockheader", &[json!(trigger)]) {
            failures.push(format!(
                "C3: tip {tip} is inside the reorg that {trigger} (position {end}) sets off, \
                 but the node does not know that block: {e}"
            ));
        }
        if let Some(k) = killed {
            let started_inside = top < k.from && k.from < end;
            let flushed = match fs::read(&k.console) {
                Ok(bytes) => height_at(ctx.fixture, top).is_some_and(|t| {
                    let console = String::from_utf8_lossy(&bytes);
                    flushed_inside_reorg(
                        &console,
                        height_at(ctx.fixture, k.from),
                        t,
                        started_inside,
                    )
                }),
                Err(e) => {
                    failures.push(format!("C3: reading {}: {e}", k.console.display()));
                    false
                }
            };
            if !flushed && !(started_inside && p == k.from) {
                failures.push(format!(
                    "C3: tip {tip} (position {p}) is strictly inside the reorg at positions \
                     {top}..{end}, but the killed boot's console shows no flush inside it: \
                     acknowledged state was lost, or appeared without a flush"
                ));
            }
        }
    }
    let mut stored = super::active_chain(ctx.fixture, &tip);
    let active = stored.len();
    let mut seen: HashSet<String> = stored.iter().cloned().collect();
    if let Some(p) = pos {
        for hash in &ctx.fixture.trajectory[..=p] {
            if seen.insert(hash.clone()) {
                stored.push(hash.clone());
            }
        }
    }
    c4(rpc, ctx.fixture, &tip, &stored, seed, &mut failures);
    for hash in &stored[active..] {
        if let Err(e) = c4_read(rpc, ctx.fixture, hash) {
            failures.push(format!("C4: off the active chain: {e}"));
        }
    }
    // F01's F and C: only once the node knows them (C may come after the point). F and C come by
    // `submitblock`, so a known header means their data was submitted, and it must read back
    // (S7 r2 N5, the device level's C0 rule).
    if let Some(f) = &ctx.fixture.f01 {
        for hash in [&f.f_hash, &f.c_hash] {
            if rpc.call("getblockheader", &[json!(hash)]).is_err() {
                continue;
            }
            match rpc.call("getblock", &[json!(hash), json!(0)]) {
                Ok(got) if got.as_str() == ctx.fixture.block_hex(hash) => {}
                Ok(_) => failures.push(format!("C4: getblock {hash} differs from the fixture")),
                Err(e) => failures.push(format!(
                    "C4: the node knows {hash}'s header but cannot read the block: {e}"
                )),
            }
        }
    }
    (pos, failures)
}

/// Ends a boot's guest (its container killed and removed, if it still runs) and runs C1 on its
/// whole console. A boot the harness `killed` must not have seen rdashd exit first: that is a
/// crash of rdashd's own, not the power cut (S7 r1 #7).
fn end_boot(guest: &mut Guest, boot: usize, killed: bool, report: &mut Report) -> io::Result<()> {
    guest.kill()?;
    let console = guest.console();
    report.failures.extend(vm_c1_lines(&console).into_iter().map(|l| format!("boot {boot}: {l}")));
    // A boot killed before rdashd's init logged its profile has no line; one that got through
    // init must show the profile it was asked for (BL-634).
    let started = console.contains("init message: Done loading");
    if let Some(why) = crate::crash::baseline::profile_failure(&console, guest.args(), started) {
        report.failures.push(format!("boot {boot}: C1: {why}"));
    }
    if let Some(code) = exit_code(&console).filter(|_| killed) {
        report.failures.push(format!("boot {boot}: rdashd exited {code} before the kill"));
    }
    Ok(())
}

/// The failures of a kill itself (S7 r1 m3): the guest had stopped before the signal, or the
/// workload had ended (`ended`, at `ended_at`) before the kill was armed: rdashd died, or stopped
/// answering, of its own accord.
fn kill_failures(boot: usize, kill: &Kill, ended: Option<(&io::Error, Instant)>) -> Vec<String> {
    let mut failures = Vec::new();
    if !kill.landed {
        failures.push(format!("boot {boot}: the guest had stopped before the kill"));
    }
    if let Some((e, at)) = ended.filter(|&(_, at)| at < kill.armed_at) {
        let early = kill.armed_at - at;
        failures.push(format!(
            "boot {boot}: the workload ended {:.2} s before the kill: {e}",
            early.as_secs_f64()
        ));
    }
    failures
}

/// One lap; whether it passed (its failures are in the report).
fn run_lap(
    ctx: &Ctx,
    rng: &mut Rng,
    report: &mut Report,
    lap: usize,
    empty: &Disk,
    dir: &Path,
) -> io::Result<bool> {
    let failed_before = report.failures.len();
    let peer = Peer::start(&ctx.cfg.dashd, ctx.fixture, dir)?;
    let disk = empty.copy_to(&dir.join("data.raw"))?;
    let (mut floor, mut pos) = (Floor::Start, 0);
    // A kill made and not yet checked: its record's index.
    let mut unchecked: Option<usize> = None;
    // C's expected status after F01's pair, from the last boot that ran the pair.
    let mut c_expected = None;
    // V-RECOVERY: the next boot's init is watched for its replay.
    let mut watch_init = false;
    let mut cycle = Instant::now();
    let mut clean = false;
    // Where the last killed workload started, and the kills in a row that got nowhere.
    let (mut kill_from, mut stuck) = (0, 0);
    // V-IBD: the lap's positions still to aim at, and its last counted kill's floor.
    let mut positions = VecDeque::new();
    if let Some(range) = &ctx.ibd {
        let n = ctx.cfg.kills.saturating_sub(report.counted);
        positions.extend(draw_positions(rng, n, range));
        println!("lap {lap}: V-IBD positions {positions:?}");
    }
    let mut last_counted = None;
    loop {
        let boot = report.boots;
        report.boots += 1;
        let init = watch_init.then(|| Plan::on(Trigger::Recovery, rng));
        watch_init = false;
        let Booted {
            mut guest,
            kill: init_kill,
            ready,
        } = ctx.vm.boot_ready(boot, dir, &disk, ctx.cfg.fs, &ctx.args, init)?;
        if let Some(kill) = init_kill {
            // The partial kill before it left blocks to replay: its window's evidence. Its boot
            // ran the workload, so its console is the one C3 reads after the pair.
            let mut workload = (pos, guest.console_path().to_owned());
            if let Some(k) = unchecked.take() {
                let replayed = guest.console().contains(REPLAYING);
                report.classify(k, in_window(report.kills[k].kind, replayed, false));
                workload = (report.kills[k].from, report.kills[k].console.clone());
            }
            report.failures.extend(kill_failures(boot, &kill, None));
            end_boot(&mut guest, boot, true, report)?;
            let record = KillRecord::new(lap, boot, "recovery", kill, floor, workload);
            unchecked = Some(report.record(record));
            if report.failures.len() > failed_before {
                break;
            }
            continue;
        }
        match ready {
            Ok(t) => report.boot_times.push(t),
            Err(e) => {
                report.failures.push(format!("C1: boot {boot}: {e}"));
                end_boot(&mut guest, boot, false, report)?;
                break;
            }
        }
        let rpc = guest.rpc().map_err(io::Error::other)?;
        if let Some(k) = unchecked.take() {
            let console = guest.console();
            let seed = ctx.cfg.seed ^ boot as u64;
            let (at, failed) = checks(ctx, &rpc, &console, floor, seed, Some(&report.kills[k]));
            let record = &mut report.kills[k];
            if record.kind == "reorg" {
                record.inside = Some(at.is_some_and(|p| reorg_at(&ctx.windows, p).is_some()));
            }
            let mid = record.mid_reorg.unwrap_or(false) && record.pending.unwrap_or(false);
            let window = in_window(record.kind, console.contains(REPLAYING), mid)
                && (record.kind != "position" || past_counted_floor(record.floor, last_counted));
            report.classify(k, window);
            if let (true, "position", Floor::Ack(p)) =
                (report.kills[k].counted, report.kills[k].kind, report.kills[k].floor)
            {
                last_counted = Some(p);
            }
            stuck = stuck_after(stuck, report.kills[k].counted, at, kill_from);
            if stuck == STUCK_KILLS {
                println!(
                    "lap {lap}: {STUCK_KILLS} kills in a row neither counted nor got past \
                     position {kill_from}; no more kills this lap"
                );
            }
            let record = &mut report.kills[k];
            record.recovered = at;
            record.cycle = Some(cycle.elapsed());
            if !failed.is_empty() {
                report.failures.extend(failed.into_iter().map(|f| format!("boot {boot}: {f}")));
                end_boot(&mut guest, boot, false, report)?;
                break;
            }
            if let Some(p) = at {
                (floor, pos) = (Floor::Ack(p), p);
            }
            let planned = kills_planned(ctx.ibd.as_ref().map(|_| positions.len()), stuck);
            if lap_ends(ctx.cfg.to_tip, report.counted, ctx.cfg.kills, planned) {
                println!(
                    "lap {lap}: {} counted kills made, {} V-IBD positions left, {stuck} stuck; the \
                     lap ends at position {pos} (no --to-tip)",
                    report.counted,
                    positions.len()
                );
                let read = best_hash(&rpc);
                stop(&rpc, &mut guest, boot, report)?;
                match stopped_position(&guest.console(), read, ctx.fixture, pos) {
                    Ok(p) => {
                        if p != pos {
                            println!("lap {lap}: the node stopped at position {p}");
                        }
                        clean = stopped_boot(ctx, report, dir, &disk, p, None)?;
                    }
                    Err(e) => report.failures.push(format!("boot {boot}: {e}")),
                }
                break;
            }
        }
        cycle = Instant::now();
        // Past the P2P part the peer stays away: it would serve back blocks the node lost.
        if pos < ctx.p2p_pos {
            add_peer(&rpc, peer.p2p.port()).map_err(io::Error::other)?;
        }
        let armed = Arc::new(AtomicBool::new(false));
        let reached = Arc::new(AtomicUsize::new(0));
        kill_from = pos;
        let start = height_at(ctx.fixture, pos);
        // V-REORG: this boot's target, one of the reorgs still ahead with quota left, drawn from
        // the seed (S7 r2 N6, r3). None left: no kill, and the lap runs to its end.
        let mut target = None;
        let mut aimed = None;
        let killer = (report.counted < ctx.cfg.kills && stuck < STUCK_KILLS).then(|| {
            if ctx.ibd.is_some() {
                aimed = positions.pop_front().map(|drawn| (drawn, aim(drawn, last_counted, pos)));
                if aimed.is_none() {
                    println!("lap {lap}: no V-IBD position left; no more kills this lap");
                }
            }
            if ctx.cfg.scenario == Scenario::Reorg {
                let counted = |w| report.counted_on(w);
                target = draw_reorg(rng, &ctx.windows, pos, counted, &report.quotas);
                if target.is_none() {
                    println!(
                        "lap {lap}: no reorg at or after position {pos} has quota left; no more \
                         kills this lap"
                    );
                }
            }
            let trigger = target.and_then(|w| reorg_trigger(ctx.fixture, ctx.windows[w]));
            let plan = ctx.cfg.scenario.plan(rng, trigger, aimed.map(|(_, at)| at))?;
            if let Some((drawn, at)) = aimed {
                println!("boot {boot}: aiming at position {at} (drawn {drawn}), {plan:?}");
            }
            if let Some(w) = target {
                let (top, end) = ctx.windows[w];
                println!(
                    "boot {boot}: aiming at reorg {} (positions {top}..{end}), {plan:?}",
                    w + 1
                );
            }
            Some(Tail::at_end(guest.console_path()).map(|t| {
                let reached = Arc::clone(&reached);
                Killer::spawn(&guest, t, plan, start, reached, Arc::clone(&armed))
            }))
        });
        let killer = killer.flatten().transpose()?;
        let (done, ended) = ctx.rt.block_on(resume_until_death(
            &rpc,
            ctx.fixture,
            pos,
            ctx.cfg.every,
            &mut |_| Ok(()),
            UntilDeath {
                armed: &armed,
                hook: &mut |_| Ok(()),
                reached: Some(&reached),
            },
            &mut c_expected,
        ));
        let ended_at = Instant::now();
        let kill = killer.map(Killer::finish).transpose()?.flatten();
        report.failures.extend(done.failures.iter().map(|f| format!("boot {boot}: {f}")));
        floor = floor_after(floor, &done.acks);
        pos = done.acks.last().copied().unwrap_or(pos);
        if let Some(kill) = kill {
            report.failures.extend(kill_failures(
                boot,
                &kill,
                ended.as_ref().map(|e| (e, ended_at)),
            ));
            end_boot(&mut guest, boot, true, report)?;
            let kind = ctx.cfg.scenario.workload_kind();
            let workload = (kill_from, guest.console_path().to_owned());
            let k = report.record(KillRecord::new(lap, boot, kind, kill, floor, workload));
            report.kills[k].target = aimed.map(|(_, at)| at);
            if kind == "reorg" {
                let record = &mut report.kills[k];
                record.reorg = target;
                // The host's bound (S7 r2 N3): the block that sets the reorg off is delivered by
                // one `submitblock`, inside which the reorg runs; once that call returned, the
                // reorg was over, whatever the console had shown yet.
                let trigger = target.and_then(|w| ctx.fixture.trajectory.get(ctx.windows[w].1));
                record.pending = Some(trigger.is_some_and(|hash| {
                    done.returned.get(hash).is_none_or(|&t| t > record.kill.armed_at)
                }));
                record.mid_reorg = Some(cut_mid_reorg(&guest.console(), start));
            }
            unchecked = Some(k);
            watch_init = ctx.cfg.scenario == Scenario::Recovery;
            if report.failures.len() > failed_before {
                break;
            }
            continue;
        }
        if let Some(e) = ended {
            report.failures.push(format!("boot {boot}: the workload ended: {e}"));
            end_boot(&mut guest, boot, false, report)?;
            break;
        }
        if report.failures.len() > failed_before {
            end_boot(&mut guest, boot, false, report)?;
            break;
        }
        // The tip: a clean stop, then a last boot on the stopped disk.
        stop(&rpc, &mut guest, boot, report)?;
        clean = stopped_boot(ctx, report, dir, &disk, pos, None)?;
        break;
    }
    let passed = finish_disk(ctx, report, lap, disk, clean, failed_before)?;
    peer.stop()?;
    Ok(passed)
}

/// The end of a lap's disk: the guest's own filesystem check, if the last boot left it cleanly
/// unmounted (S7 r1 m2), and its removal if the lap passed; whether it did.
fn finish_disk(
    ctx: &Ctx,
    report: &mut Report,
    lap: usize,
    disk: Disk,
    clean: bool,
    failed_before: usize,
) -> io::Result<bool> {
    if clean
        && report.failures.len() == failed_before
        && let Some(damage) = disk.fsck(ctx.cfg.fs)?
    {
        report.failures.push(format!("lap {lap}: fsck: {damage}"));
    }
    let passed = report.failures.len() == failed_before;
    if passed {
        disk.remove()?;
    }
    Ok(passed)
}

/// The disk a run's laps copy, unless they start on an empty one.
enum Start {
    Rebuild(Rebuild),
    Wallets(wallet::Base),
}

/// What V-REINDEX's and V-IMPORT's laps start from: a disk whose node, `first` and then `again`
/// after a kill beside its usual arguments, rebuilds the chain up to position `pos`. V-PRUNE's
/// laps start from the synced disk alone.
struct Rebuild {
    disk: Disk,
    pos: usize,
    height: u64,
    first: Vec<String>,
    again: Vec<String>,
    /// Calls and the source's answers, which the rebuilt node must give too.
    answers: Vec<(&'static str, Vec<Value>, Value)>,
}

impl Rebuild {
    /// What `rpc` answers differently from the source.
    fn differences(&self, rpc: &Client) -> Vec<String> {
        self.answers
            .iter()
            .filter_map(|(method, params, want)| match rpc.call(method, params).map(without_meta) {
                Ok(got) if got == *want => None,
                Ok(_) => Some(format!("{method} {params:?} differs from the source's answer")),
                Err(e) => Some(format!("{method} {params:?}: {e}")),
            })
            .collect()
    }
}

/// `reply` without what a masternode list says of a node's own connections.
fn without_meta(mut reply: Value) -> Value {
    for masternode in reply.as_array_mut().into_iter().flatten() {
        if let Some(fields) = masternode.as_object_mut() {
            fields.remove("metaInfo");
        }
    }
    reply
}

/// V-REINDEX's and V-PRUNE's start: the schedule run to its tip on a copy of `empty`, with no
/// kill. `None` with the failures in the report.
fn synced_disk(
    ctx: &Ctx,
    report: &mut Report,
    empty: &Disk,
    run_dir: &Path,
) -> io::Result<Option<Rebuild>> {
    let dir = run_dir.join("synced");
    private_dir(&dir)?;
    let peer = Peer::start(&ctx.cfg.dashd, ctx.fixture, &dir)?;
    let disk = empty.copy_to(&dir.join("data.raw"))?;
    let boot = report.boots;
    report.boots += 1;
    let Booted {
        mut guest,
        ready,
        ..
    } = ctx.vm.boot_ready(boot, &dir, &disk, ctx.cfg.fs, &ctx.args, None)?;
    report.boot_times.push(ready.map_err(io::Error::other)?);
    let rpc = guest.rpc().map_err(io::Error::other)?;
    add_peer(&rpc, peer.p2p.port()).map_err(io::Error::other)?;
    let (done, ended) = ctx.rt.block_on(resume_until_death(
        &rpc,
        ctx.fixture,
        0,
        ctx.cfg.every,
        &mut |_| Ok(()),
        UntilDeath {
            armed: &AtomicBool::new(false),
            hook: &mut |_| Ok(()),
            reached: None,
        },
        &mut None,
    ));
    report.failures.extend(done.failures.iter().map(|f| format!("boot {boot}: {f}")));
    if let Some(e) = ended {
        report.failures.push(format!("boot {boot}: the workload ended: {e}"));
        end_boot(&mut guest, boot, false, report)?;
    } else {
        stop(&rpc, &mut guest, boot, report)?;
    }
    peer.stop()?;
    if !report.failures.is_empty() {
        return Ok(None);
    }
    let pos = done.acks.last().copied().unwrap_or(0);
    let height = height_at(ctx.fixture, pos)
        .filter(|&h| h > 1)
        .ok_or_else(|| io::Error::other(format!("no chain to reindex at position {pos}")))?;
    println!("synced: position {pos}, height {height}");
    Ok(Some(Rebuild {
        disk,
        pos,
        height,
        first: vec!["-reindex".to_owned()],
        again: Vec::new(),
        answers: Vec::new(),
    }))
}

/// V-IMPORT's start: a disk with the fixture's whole-chain dashd directory at `core`, stopped
/// after `source-report.py` asked it.
fn core_disk(ctx: &Ctx, run_dir: &Path) -> io::Result<Rebuild> {
    let root = run_dir.join("source");
    private_dir(&root)?;
    let pos = ctx.fixture.trajectory.len() - 1;
    let height = height_at(ctx.fixture, pos)
        .ok_or_else(|| io::Error::other("the fixture's last block has no height"))?;
    let dashd = Peer::start_from(
        &ctx.cfg.dashd,
        &ctx.fixture.dir.join("serve-final"),
        &ctx.fixture.trajectory[pos],
        ctx.fixture.mocktime,
        &ctx.fixture.chain_args,
        &root,
        "core",
        &[],
    )?;
    let script =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../dash-coreimport/scripts/source-report.py");
    // The quorums at the source's tip and the masternodes with their Merkle roots, then every field
    // of the masternodes.
    let answers = [
        vec![json!("diff"), json!(1), json!(height)],
        vec![json!("list"), json!("registered"), json!(true), json!(height)],
    ]
    .into_iter()
    .map(|params| Ok(("protx", params.clone(), without_meta(dashd.call("protx", &params)?))))
    .collect::<io::Result<_>>()?;
    let made = Command::new("timeout")
        .args(["-k", "10", "300", "python3"])
        .arg(script)
        .arg("--out")
        .arg(root.join("report.json"))
        .arg("--")
        .arg(ctx.cfg.dashd.with_file_name("dash-cli"))
        .arg("-regtest")
        .arg(format!("-datadir={}", root.join("core").display()))
        .arg(format!("-rpcport={}", dashd.rpc_port()))
        .status()?;
    if !made.success() {
        return Err(io::Error::other(format!("{script}: {made}")));
    }
    dashd.stop()?;
    let disk = Disk::create_with(&run_dir.join("core.raw"), ctx.cfg.fs, Some(&root))?;
    // The directory is the harness's own (`remove_dir_all` follows no symlink).
    fs::remove_dir_all(&root)?;
    let args = [
        "-importcoredatadir=/data/core",
        "-importmode=fast",
        "-importsourcereport=/data/report.json",
    ]
    .map(str::to_owned)
    .to_vec();
    Ok(Rebuild {
        disk,
        pos,
        height,
        first: args.clone(),
        again: args,
        answers,
    })
}

/// Where a V-REINDEX kill lands on a chain of `height`: in the scan or in a flush one time in four
/// each, else at a tip below the last.
fn draw_reindex(rng: &mut Rng, height: u64) -> Trigger {
    let at = 1 + rng.below(height - 1);
    match rng.below(4) {
        0 => Trigger::Reindex {
            height: 0,
        },
        1 => Trigger::Flush,
        _ => Trigger::Reindex {
            height: at,
        },
    }
}

/// The height of the tip a boot found on its disk, if it is below `flushed`, the height an earlier
/// boot's flush was answered at: that flush was lost. Nothing is flushed inside a reorg here, so
/// no lower tip can be a later one. A boot that got to its blocks with no tip loaded found none.
fn lost_flush(console: &str, flushed: u64) -> Option<u64> {
    let loaded = console.lines().find_map(loaded_height);
    loaded.or_else(|| console.contains(LOADING).then_some(0)).filter(|&h| h < flushed)
}

/// Whether a killed boot's `console` shows a reindex at work, short of the tip at `height`. The
/// scan of the block files ends within a moment and its flag is cleared; the thread then connects
/// the blocks, also on a boot that found the flag cleared.
fn cut_mid_reindex(console: &str, height: u64) -> bool {
    let tip = |l: &str| update_tip_height(l).or_else(|| loaded_height(l));
    console.contains(LOADING)
        && !console.contains(LOADED)
        && !console.lines().filter_map(tip).any(|h| h >= height)
}

/// One lap of V-REINDEX or V-IMPORT (see the module's documentation); whether it passed.
fn rebuild_lap(
    ctx: &Ctx,
    rng: &mut Rng,
    report: &mut Report,
    lap: usize,
    start: &Rebuild,
    dir: &Path,
) -> io::Result<bool> {
    let failed_before = report.failures.len();
    let disk = start.disk.copy_to(&dir.join("data.raw"))?;
    let floor = Floor::Ack(start.pos);
    let tip = &ctx.fixture.trajectory[start.pos];
    let import = ctx.cfg.scenario == Scenario::Import;
    let mut args = [&ctx.args[..], &start.first].concat();
    let mut kills_left = 1 + rng.below(REINDEX_KILLS);
    let mut unchecked = Vec::new();
    let mut clean = false;
    let answered_at = Cell::new(0);
    // V-IMPORT: whether a boot took the databases over, and the last kill, whether it landed in
    // the import and in the databases, until the next boot shows that the import had not ended.
    let mut transcoded = false;
    let mut last_cut = None;
    loop {
        let boot = report.boots;
        report.boots += 1;
        let flushed = answered_at.get();
        let plan = (kills_left > 0).then(|| {
            let trigger = if import {
                Trigger::Import {
                    databases: report.kills.len().is_multiple_of(2),
                }
            } else {
                draw_reindex(rng, start.height)
            };
            Plan::on(trigger, rng)
        });
        kills_left = kills_left.saturating_sub(1);
        let started = Instant::now();
        let Booted {
            mut guest,
            kill,
            ready,
        } = ctx.vm.boot_until(boot, dir, &disk, ctx.cfg.fs, &args, plan, |g| {
            let answered = g.wait_rpc(VM_BOOT_PATIENCE)?;
            g.wait_for("the synced tip and the end of the work", REINDEX_PATIENCE, |rpc| {
                let Ok(stats) = rpc.call("gettxoutsetinfo", &[json!("none")]) else {
                    return false;
                };
                answered_at.set(stats["height"].as_u64().unwrap_or(0).max(answered_at.get()));
                if stats["bestblock"].as_str() != Some(tip) {
                    return false;
                }
                let console = g.console();
                console.contains(LOADED)
                    && (!import || console.contains(IMPORTED) || already_imported(&console))
            })?;
            Ok(answered)
        })?;
        if let Some(h) = lost_flush(&guest.console(), flushed) {
            report.failures.push(format!(
                "boot {boot}: found its tip at {h}, after a flush at {flushed} was answered"
            ));
        }
        args = [&ctx.args[..], &start.again].concat();
        if import {
            let console = guest.console();
            transcoded |= console.contains(TRANSCODING);
            if let Some((k, cut, in_databases)) = last_cut.take() {
                let cut = cut && !already_imported(&console);
                report.in_databases += usize::from(cut && in_databases);
                report.classify(k, cut);
            }
            if console.contains(REINDEXING) {
                report.failures.push(format!("boot {boot}: the fast import reindexed"));
            }
            if let Some(e) = console.lines().find(|l| l.contains("Error: Core datadir import")) {
                report.failures.push(format!("boot {boot}: {e}"));
            }
        }
        if let Some(kill) = kill {
            report.failures.extend(kill_failures(boot, &kill, None));
            end_boot(&mut guest, boot, true, report)?;
            let workload = (0, guest.console_path().to_owned());
            let k = report.record(KillRecord::new(lap, boot, report.kind, kill, floor, workload));
            let console = guest.console();
            if import {
                let cut = console.lines().any(import_progress) && !console.contains(IMPORTED);
                last_cut = Some((k, cut, console.contains(TRANSCODING)));
            } else {
                report.classify(k, cut_mid_reindex(&console, start.height));
            }
            unchecked.push((k, started));
            if report.failures.len() > failed_before {
                break;
            }
            continue;
        }
        match ready {
            Ok(t) => report.boot_times.push(t),
            Err(e) => {
                report.failures.push(format!("C1: boot {boot}: {e}"));
                end_boot(&mut guest, boot, false, report)?;
                break;
            }
        }
        let rpc = guest.rpc().map_err(io::Error::other)?;
        let seed = ctx.cfg.seed ^ boot as u64;
        let (at, mut failed) = checks(ctx, &rpc, &guest.console(), floor, seed, None);
        failed.extend(start.differences(&rpc));
        if import && !transcoded {
            failed.push("no boot of this lap took the source's databases over".to_owned());
        }
        for (k, started) in unchecked {
            report.kills[k].recovered = at;
            report.kills[k].cycle = Some(started.elapsed());
        }
        if !failed.is_empty() {
            report.failures.extend(failed.into_iter().map(|f| format!("boot {boot}: {f}")));
            end_boot(&mut guest, boot, false, report)?;
            break;
        }
        stop(&rpc, &mut guest, boot, report)?;
        clean = stopped_boot(ctx, report, dir, &disk, start.pos, Some(start))?;
        break;
    }
    finish_disk(ctx, report, lap, disk, clean, failed_before)
}

/// The last boot of a lap, on the disk a clean stop at trajectory position `pos` left: C1–C4 at
/// `Floor::Stopped(pos)` (the node exactly there, nothing replayed), then a clean stop again;
/// whether it got that far (the fsck's disk is clean).
fn stopped_boot(
    ctx: &Ctx,
    report: &mut Report,
    dir: &Path,
    disk: &Disk,
    pos: usize,
    rebuilt: Option<&Rebuild>,
) -> io::Result<bool> {
    let last = report.boots;
    report.boots += 1;
    let Booted {
        mut guest,
        ready,
        ..
    } = ctx.vm.boot_ready(last, dir, disk, ctx.cfg.fs, &ctx.args, None)?;
    match ready {
        Ok(t) => {
            report.boot_times.push(t);
            let rpc = guest.rpc().map_err(io::Error::other)?;
            let stopped = Floor::Stopped(pos);
            let seed = ctx.cfg.seed ^ last as u64;
            let (_, mut failed) = checks(ctx, &rpc, &guest.console(), stopped, seed, None);
            failed.extend(rebuilt.map_or(Vec::new(), |r| r.differences(&rpc)));
            report.failures.extend(failed.into_iter().map(|f| format!("boot {last}: {f}")));
            stop(&rpc, &mut guest, last, report)?;
            if guest.console().contains(REINDEXING) {
                report.failures.push(format!("boot {last}: reindexes again after a clean stop"));
            }
            Ok(true)
        }
        Err(e) => {
            report.failures.push(format!("C1: boot {last}: {e}"));
            end_boot(&mut guest, last, false, report)?;
            Ok(false)
        }
    }
}

/// `stop`, then the guest's own power-off with `rdashd exited 0`, and C1 on its console.
fn stop(rpc: &Client, guest: &mut Guest, boot: usize, report: &mut Report) -> io::Result<()> {
    if let Err(e) = rpc.call("stop", &[]) {
        report.failures.push(format!("boot {boot}: stop: {e}"));
    }
    match guest.wait_exit(STOP_PATIENCE) {
        Ok(Some(0)) => {}
        Ok(code) => report.failures.push(format!("boot {boot}: rdashd exited {code:?}, not 0")),
        Err(e) => report.failures.push(format!("boot {boot}: {e}")),
    }
    end_boot(guest, boot, false, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenarios_parse_by_name() {
        for s in [
            Scenario::Ibd,
            Scenario::Reorg,
            Scenario::Flush,
            Scenario::Recovery,
            Scenario::Reindex,
            Scenario::Import,
            Scenario::Wallet,
            Scenario::Prune,
        ] {
            assert_eq!(Scenario::parse(s.name()), Some(s));
        }
        assert_eq!(Scenario::parse("V-X"), None);
    }

    #[test]
    fn each_scenario_plans_its_own_kill() {
        let mut rng = Rng::new(3);
        assert!(matches!(
            Scenario::Ibd.plan(&mut rng, None, Some(500)),
            Some(Plan::AtPosition {
                target: 500,
                ..
            })
        ));
        // No position left: no kill.
        assert_eq!(Scenario::Ibd.plan(&mut rng, None, None), None);
        let reorg = Trigger::Reorg {
            top: 1100,
            lines: 5,
        };
        let on = |s: Scenario, rng: &mut Rng, r| match s.plan(rng, r, None) {
            Some(Plan::OnMatch {
                trigger,
                ..
            }) => Some(trigger),
            _ => None,
        };
        assert_eq!(on(Scenario::Reorg, &mut rng, Some(reorg)), Some(reorg));
        // No reorg ahead: no kill.
        assert_eq!(Scenario::Reorg.plan(&mut rng, None, None), None);
        assert_eq!(on(Scenario::Flush, &mut rng, Some(reorg)), Some(Trigger::Flush));
        assert_eq!(on(Scenario::Recovery, &mut rng, None), Some(Trigger::Partial));
        assert_eq!(Scenario::Recovery.workload_kind(), "partial");
        assert_eq!(Scenario::Flush.workload_kind(), Scenario::Flush.kind());
    }

    #[test]
    fn reindex_kills_fall_in_the_scan_in_a_flush_or_below_the_tip() {
        let mut rng = Rng::new(5);
        let (mut scans, mut flushes) = (0, 0);
        for _ in 0..400 {
            match draw_reindex(&mut rng, 10) {
                Trigger::Flush => flushes += 1,
                Trigger::Reindex {
                    height: 0,
                } => scans += 1,
                Trigger::Reindex {
                    height,
                } => assert!((1..10).contains(&height)),
                t => panic!("{t:?}"),
            }
        }
        assert!((60..140).contains(&scans) && (60..140).contains(&flushes), "{scans} {flushes}");
    }

    #[test]
    fn a_reindex_is_cut_from_its_scan_until_its_tip_is_back() {
        let tip = |h: u64| format!("{LOADING}\nUpdateTip: new best=ab height={h} version=1");
        assert!(!cut_mid_reindex("init message: Loading block index", 5));
        assert!(cut_mid_reindex(&format!("{LOADING}\n{REINDEXING} blk00000.dat..."), 5));
        // The scan is over, or an earlier boot's was: the blocks are still being connected.
        assert!(cut_mid_reindex(&format!("{LOADING}\nReindexing finished"), 5));
        assert!(cut_mid_reindex(&tip(4), 5));
        assert!(!cut_mid_reindex(&tip(5), 5));
        assert!(!cut_mid_reindex(&format!("{}\n{LOADED}", tip(4)), 5));
        let back = "Loaded best chain: hashBestChain=ab height=5 date=x";
        assert!(!cut_mid_reindex(&format!("{back}\n{LOADING}"), 5));
    }

    #[test]
    fn a_boot_below_an_answered_flush_lost_it() {
        let scan = LOADING;
        let at = |h: u64| format!("Loaded best chain: hashBestChain=ab height={h} date=x\n{scan}");
        assert_eq!(lost_flush(&at(5), 5), None);
        assert_eq!(lost_flush(&at(4), 5), Some(4));
        // The first boot, whose reindex starts with no tip.
        assert_eq!(lost_flush(&format!("{scan}\nUpdateTip: new best=ab height=0"), 0), None);
        assert_eq!(lost_flush(scan, 5), Some(0));
        // A reorg the reindex repeats goes below the answer after the boot.
        let reorg = format!("{}\nUpdateTip: new best=ab height=1098 version=1", at(1100));
        assert_eq!(lost_flush(&reorg, 1100), None);
        let cut_in_the_line = "Loaded best chain: hashBestChain=ab height=10";
        assert_eq!(lost_flush(cut_in_the_line, 1000), None);
        // Killed before it had loaded anything.
        assert_eq!(lost_flush("", 3), None);
    }

    #[test]
    fn kills_that_get_nowhere_stop_the_laps_kills() {
        let mut stuck = 0;
        for _ in 0..STUCK_KILLS {
            stuck = stuck_after(stuck, false, Some(1100), 1100);
        }
        assert_eq!(stuck, STUCK_KILLS);
        // A counted kill, or one the node got past its start from, starts the count again.
        assert_eq!(stuck_after(3, true, Some(1100), 1100), 0);
        assert_eq!(stuck_after(3, false, Some(1101), 1100), 0);
        assert_eq!(stuck_after(3, false, None, 1100), 4);
    }

    #[test]
    fn a_lap_ends_at_its_last_counted_kill_unless_to_tip() {
        assert!(!lap_ends(false, 19, 20, true));
        assert!(lap_ends(false, 20, 20, true));
        assert!(lap_ends(false, 21, 20, true));
        // V-IBD: no position left for the lap, whatever is counted.
        assert!(lap_ends(false, 3, 20, kills_planned(Some(0), 0)));
        assert!(!lap_ends(false, 3, 20, kills_planned(Some(4), 0)));
        // A stuck lap plans no more kills, so it ends too (IDLE_LAPS decides the run).
        assert!(lap_ends(false, 3, 20, kills_planned(None, STUCK_KILLS)));
        assert!(lap_ends(false, 3, 20, kills_planned(Some(4), STUCK_KILLS)));
        assert!(!lap_ends(false, 3, 20, kills_planned(None, STUCK_KILLS - 1)));
        assert!(!lap_ends(true, 3, 20, kills_planned(None, STUCK_KILLS)));
        for counted in [0, 19, 20, 21] {
            for planned in [false, true] {
                assert!(!lap_ends(true, counted, 20, planned));
            }
        }
    }

    #[test]
    fn the_stopped_tip_is_the_consoles_last_update_tip_else_the_read() {
        let fixture = Fixture {
            trajectory: ["g", "a", "b", "c"].map(str::to_owned).to_vec(),
            ..Fixture::default()
        };
        let line = |h: &str, n: u32| {
            format!(
                "2026-11-26T00:00:0{n}Z (mocktime: 1) UpdateTip: new best={h} height={n} \
                 version=0x20000000 log2_work=2.0\n"
            )
        };
        let read = |h: &str| Ok::<_, String>(h.to_owned());
        let at = |console: &str, read, from| stopped_position(console, read, &fixture, from);
        // The node connected stored blocks up to the stop, after the read: the console wins.
        let moved = format!("{}{}ST3B-GUEST: rdashd exited 0\n", line("b", 2), line("c", 3));
        assert_eq!(at(&moved, read("b"), 1), Ok(3));
        assert_eq!(at(&moved, Err("getbestblockhash: down".into()), 1), Ok(3));
        // No UpdateTip on the boot: the tip it loaded, read before the stop.
        assert_eq!(at("init message: Done loading\n", read("a"), 1), Ok(1));
        assert!(
            at("", Err("getbestblockhash: down".into()), 1)
                .unwrap_err()
                .contains("no UpdateTip on the console, and getbestblockhash: down")
        );
        // A line cut before its height is not a tip.
        assert_eq!(at(&format!("{}UpdateTip: new best=c", line("b", 2)), read("a"), 1), Ok(2));
        assert!(at(&line("a", 1), read("c"), 2).unwrap_err().contains("not on the trajectory"));
        assert!(at(&line("x", 9), read("a"), 0).unwrap_err().contains("stopped tip x"));
    }

    #[test]
    fn ibd_positions_span_the_prefix_and_stop_short_of_the_p2p_tip() {
        // W-40k: the P2P part is the whole schedule, 40,000 positions.
        let short = 40_000 - IBD_TIP_MARGIN;
        assert_eq!(ibd_range(IBD_SPAN, 40_000), Some(IBD_FIRST_FLUSH..IBD_SPAN));
        // The span stops the margin short of the P2P tip too, and an empty range is none.
        assert_eq!(ibd_range(50_000, 40_000), Some(IBD_FIRST_FLUSH..short));
        assert_eq!(ibd_range(IBD_FIRST_FLUSH, 40_000), None);
        assert_eq!(ibd_range(IBD_SPAN, IBD_FIRST_FLUSH + IBD_TIP_MARGIN), None);
        assert_eq!(ibd_range(IBD_SPAN, 10), None);
    }

    #[test]
    fn ibd_positions_are_drawn_from_the_seed_in_range_and_sorted() {
        let range = IBD_FIRST_FLUSH..IBD_SPAN;
        let draw = |seed, n| draw_positions(&mut Rng::new(seed), n, &range);
        let positions = draw(11, 20);
        assert_eq!(positions.len(), 20);
        assert!(positions.windows(2).all(|w| w[0] <= w[1]), "{positions:?}");
        assert!(positions.iter().all(|p| range.contains(p)), "{positions:?}");
        assert_eq!(positions, draw(11, 20));
        assert_ne!(positions, draw(12, 20));
        assert!(draw(11, 0).is_empty());
        // Spread over the range, not bunched at its start.
        let many = draw(5, 1000);
        let mid = (range.start + range.end) / 2;
        let low = many.iter().filter(|&&p| p < mid).count();
        assert!((400..600).contains(&low), "{low} of 1000 below {mid}");
        assert_eq!(draw_positions(&mut Rng::new(1), 3, &(7..8)), [7, 7, 7]);
    }

    #[test]
    fn an_ibd_kill_counts_only_past_the_laps_last_counted_floor() {
        assert!(past_counted_floor(Floor::Ack(130), None));
        assert!(past_counted_floor(Floor::Ack(901), Some(900)));
        assert!(!past_counted_floor(Floor::Ack(900), Some(900)));
        assert!(!past_counted_floor(Floor::Ack(850), Some(900)));
        assert!(!past_counted_floor(Floor::Start, None));
        assert!(!past_counted_floor(Floor::Stopped(1000), Some(900)));
        // A kill aims past the last counted floor, so one armed there counts, and past where its
        // boot started, so it lands after the boot connected a block.
        assert_eq!(aim(500, None, 0), 500);
        assert_eq!(aim(500, Some(400), 300), 500);
        assert_eq!(aim(500, Some(500), 300), 501);
        assert_eq!(aim(500, Some(700), 650), 701);
        assert_eq!(aim(500, Some(700), 760), 761);
        assert_eq!(aim(500, None, 500), 501);
        let last = Some(700);
        assert!(past_counted_floor(Floor::Ack(aim(500, last, 760)), last));
    }

    #[test]
    fn a_kill_counts_only_in_its_window() {
        for kind in ["flush", "partial", "recovery"] {
            assert!(in_window(kind, true, false));
            assert!(!in_window(kind, false, true));
        }
        // A reorg kill: by the killed boot's console, whatever the next boot replays.
        assert!(in_window("reorg", false, true));
        assert!(!in_window("reorg", true, false));
        assert!(in_window("position", false, false));
    }

    fn a_kill(landed: bool) -> Kill {
        Kill {
            after: Duration::from_secs(1),
            line: None,
            armed_at: Instant::now(),
            landed,
        }
    }

    #[test]
    fn reorg_kills_are_drawn_within_each_reorgs_quota() {
        // An even split, the remainder to the last.
        assert_eq!(reorg_quotas(4, 2), [2, 2]);
        assert_eq!(reorg_quotas(5, 2), [2, 3]);
        assert_eq!(reorg_quotas(50, 2), [25, 25]);
        assert_eq!(reorg_quotas(1, 2), [0, 1]);
        assert_eq!(reorg_quotas(3, 0), Vec::<usize>::new());
        // W-small's reorgs.
        let windows = [(1100, 1107), (1356, 1373)];
        let quotas = reorg_quotas(4, 2);
        let mut rng = Rng::new(9);
        let mut seen = [0; 2];
        for _ in 0..200 {
            let w = draw_reorg(&mut rng, &windows, 0, |_| 0, &quotas).expect("both open");
            seen[w] += 1;
        }
        assert!(seen.iter().all(|&n| n > 0), "both drawn: {seen:?}");
        // A reorg whose quota is met is never drawn; at its top, reorg 1 is still ahead.
        for _ in 0..50 {
            let met_1 = |w| [2, 0][w];
            assert_eq!(draw_reorg(&mut rng, &windows, 1100, met_1, &quotas), Some(1));
            let met_2 = |w| [1, 2][w];
            assert_eq!(draw_reorg(&mut rng, &windows, 0, met_2, &quotas), Some(0));
        }
        // Past reorg 1 with reorg 2's quota met, or a quota of 0: nothing left, no kill.
        assert_eq!(draw_reorg(&mut rng, &windows, 1303, |w| [0, 2][w], &quotas), None);
        assert_eq!(draw_reorg(&mut rng, &windows, 0, |_| 0, &reorg_quotas(1, 2)), Some(1));
        assert_eq!(draw_reorg(&mut rng, &windows, 1400, |_| 0, &quotas), None);
        // The same seed draws the same targets.
        let draws = |seed| {
            let mut rng = Rng::new(seed);
            (0..20).map(|_| draw_reorg(&mut rng, &windows, 0, |_| 0, &quotas)).collect::<Vec<_>>()
        };
        assert_eq!(draws(4), draws(4));
    }

    #[test]
    fn only_the_scenarios_own_kills_in_their_window_count() {
        let mut report = Report {
            kind: "recovery",
            ..Report::default()
        };
        let mut record = |boot, kind| {
            let workload = (0, PathBuf::from("console-0.log"));
            report.record(KillRecord::new(0, boot, kind, a_kill(true), Floor::Start, workload))
        };
        let partial = record(0, "partial");
        let first = record(1, "recovery");
        let second = record(3, "recovery");
        report.classify(partial, true);
        report.classify(first, false);
        report.classify(second, true);
        assert_eq!((report.counted, report.own()), (1, 2));
        assert_eq!(report.so_far(), "so far: kills 3, own 2, counted 1, inside 0");
        assert!(!report.kills[partial].counted && report.kills[partial].in_window == Some(true));
        assert!(!report.kills[first].counted && report.kills[second].counted);
    }

    #[test]
    fn a_kill_after_the_guest_or_the_workload_died_fails() {
        assert!(kill_failures(3, &a_kill(true), None).is_empty());
        let gone = kill_failures(3, &a_kill(false), None);
        assert_eq!(gone, ["boot 3: the guest had stopped before the kill"]);
        let kill = a_kill(true);
        let e = io::Error::other("connection refused");
        // The workload's death after the kill (the kill's own effect) is no failure; before, it is.
        assert!(
            kill_failures(3, &kill, Some((&e, kill.armed_at + Duration::from_millis(5))))
                .is_empty()
        );
        let early = kill_failures(3, &kill, Some((&e, kill.armed_at - Duration::from_millis(500))));
        assert_eq!(early.len(), 1);
        assert!(early[0].contains("ended 0.50 s before the kill: connection refused"), "{early:?}");
    }
}
