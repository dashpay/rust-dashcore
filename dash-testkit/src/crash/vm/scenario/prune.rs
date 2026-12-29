//! V-PRUNE: the power cut while the node deletes old block files.
//!
//! The fixture is synced once in manual prune mode with small block files. A lap works on a copy of
//! that disk: `pruneblockchain` to rising heights drawn from the seed, cut in turn on the line of
//! a prune that selected files, before the block index is written, and on the line of a file just
//! deleted. After each cut the node must be at the synced tip, every block from `pruneheight` up
//! must read back, a block below it must read back or be known as pruned (never as stored with its
//! file gone), `verifychain` must pass down to `pruneheight`, no answered prune may be undone
//! and no block above an asked height may be gone, beside the active chain either. A cut counts
//! when its boot had selected files. A lap's last boot, after a clean stop, may find no deleted
//! file left over.

use serde_json::json;

use super::*;
use crate::crash::vm::{PRUNED, PRUNING, active_chain};

/// The node's arguments beside the fixture's: manual pruning, 64 KiB block files, and what
/// pruning cannot go with switched off.
pub(super) const ARGS: [&str; 5] =
    ["-prune=1", "-fastprune", "-txindex=0", "-disablegovernance", "-debug=blockstorage"];
/// How far above the last one a prune may ask: about three files.
const STEP: u64 = 200;
/// The blocks below the tip that no prune takes.
const KEPT: u64 = 288;
/// The most cuts in a lap.
const CUTS: u64 = 3;
/// `getblock`'s answer for a block whose file was pruned.
const NO_DATA: &str = "Block not available (pruned data)";

/// What the node was asked to prune, and answered.
#[derive(Clone, Copy, Debug, Default)]
struct Asked {
    /// The highest height asked for, answered or not.
    height: u64,
    /// The last block an answered prune, or a boot, showed to be pruned; -1 for none.
    pruned: i64,
}

impl Asked {
    /// What is wrong with a first stored block at `first`.
    fn wrong(self, first: i64) -> Option<String> {
        if first <= self.pruned {
            Some(format!("pruneheight {first}, but block {} was pruned", self.pruned))
        } else if first > self.height as i64 + 1 {
            Some(format!("pruneheight {first}, but no prune asked for more than {}", self.height))
        } else {
            None
        }
    }
}

/// The height of the first stored block.
fn first_stored(rpc: &dyn NodeRpc) -> Result<i64, String> {
    let info = rpc.call("getblockchaininfo", &[]).map_err(|e| format!("getblockchaininfo: {e}"))?;
    info["pruneheight"].as_i64().ok_or_else(|| format!("getblockchaininfo: no pruneheight: {info}"))
}

/// The files a boot's console shows it deleting before any prune was asked: a cut had left them.
fn left_over(console: &str) -> usize {
    console.lines().take_while(|l| !l.contains(PRUNING)).filter(|l| l.contains(PRUNED)).count()
}

/// Whether a killed boot's console shows a prune that selected files.
fn pruned_files(console: &str) -> bool {
    let mut matcher = Matcher::new(Trigger::Prune {
        deleted: false,
    });
    console.lines().any(|l| matcher.matches(l))
}

/// The blocks beside the active `chain` that the node knows, with their heights: the reorged-out
/// ones, and F01's once their headers are there.
fn side_blocks(
    rpc: &dyn NodeRpc,
    fixture: &Fixture,
    chain: &[String],
) -> Result<Vec<(String, i64)>, String> {
    let mut seen: HashSet<&String> = chain.iter().collect();
    let f01 = fixture.f01.iter().flat_map(|f| [&f.f_hash, &f.c_hash]);
    let mut side = Vec::new();
    for hash in fixture.trajectory.iter().chain(f01).filter(|h| seen.insert(h)) {
        match rpc.call("getblockheader", &[json!(hash)]) {
            Ok(header) => {
                let height = header["height"].as_i64();
                let height = height.ok_or_else(|| format!("getblockheader {hash}: {header}"))?;
                side.push((hash.clone(), height));
            }
            Err(_) if !fixture.trajectory.contains(hash) => {}
            Err(e) => return Err(format!("getblockheader {hash}: {e}")),
        }
    }
    Ok(side)
}

/// The blocks that do not `read` back as they should: of the active `chain`, tip first, those
/// below the `first` stored height may be pruned, and of the `side` blocks those up to the highest
/// height `asked` for, whose file may hold no later block.
fn check_blocks(
    read: impl Fn(&str) -> Result<(), String>,
    chain: &[String],
    side: &[(String, i64)],
    first: i64,
    asked: u64,
) -> Vec<String> {
    let tip = chain.len() as i64 - 1;
    let active = chain.iter().zip((0..=tip).rev()).map(|(hash, h)| (hash, h, h < first));
    let side = side.iter().map(|(hash, h)| (hash, *h, *h <= asked as i64));
    active
        .chain(side)
        .filter_map(|(hash, height, may_be_pruned)| {
            let why = read(hash).err()?;
            (!(may_be_pruned && why.contains(NO_DATA)))
                .then(|| format!("C4: height {height}, first stored {first}: {why}"))
        })
        .collect()
}

/// The checks of a boot at the synced tip; the first stored height, if the node told it.
fn check(
    ctx: &Ctx,
    rpc: &Client,
    console: &str,
    floor: Floor,
    asked: Asked,
) -> (Option<i64>, Vec<String>) {
    let mut failures = Vec::new();
    let tip = match c2(rpc, ctx.fixture, &mut failures) {
        Ok(tip) => tip,
        Err(e) => return (None, vec![format!("C2: gettxoutsetinfo: {e}")]),
    };
    failures.extend(c3(ctx.fixture, &tip, floor, console).err());
    let first = match first_stored(rpc) {
        Ok(first) => first,
        Err(e) => {
            failures.push(e);
            return (None, failures);
        }
    };
    failures.extend(asked.wrong(first));
    let chain = active_chain(ctx.fixture, &tip);
    let bad = match side_blocks(rpc, ctx.fixture, &chain) {
        Ok(side) => {
            check_blocks(|hash| c4_read(rpc, ctx.fixture, hash), &chain, &side, first, asked.height)
        }
        Err(e) => vec![e],
    };
    if let Some(one) = bad.first() {
        failures.push(format!("{} blocks do not read back, such as {one}", bad.len()));
    }
    // Level 3 needs a larger -dbcache; 2 reads every block and undo record left. A run into the
    // pruned blocks would answer false.
    let depth = chain.len() as i64 - first;
    match rpc.call("verifychain", &[json!(2), json!(depth)]) {
        Ok(Value::Bool(true)) => {}
        Ok(got) => failures.push(format!("verifychain 2 {depth}: {got}")),
        Err(e) => failures.push(format!("verifychain 2 {depth}: {e}")),
    }
    (Some(first), failures)
}

/// Prunes to rising heights up to `height`, until a call fails.
fn work(rpc: &dyn NodeRpc, rng: &mut Rng, height: u64, asked: &mut Asked) -> io::Result<()> {
    while asked.height < height {
        asked.height = height.min(asked.height + 1 + rng.below(STEP));
        let got = rpc
            .call("pruneblockchain", &[json!(asked.height)])
            .map_err(|e| io::Error::other(format!("pruneblockchain {}: {e}", asked.height)))?;
        let last = got
            .as_i64()
            .ok_or_else(|| io::Error::other(format!("pruneblockchain {}: {got}", asked.height)))?;
        asked.pruned = asked.pruned.max(last);
    }
    Ok(())
}

/// Prunes until the power goes; no kill if every height was asked for first, or a call failed.
fn cut(
    guest: &Guest,
    rpc: &dyn NodeRpc,
    rng: &mut Rng,
    report: &mut Report,
    boot: usize,
    height: u64,
    asked: &mut Asked,
) -> io::Result<Option<Kill>> {
    let trigger = Trigger::Prune {
        deleted: report.kills.len() % 2 == 1,
    };
    let plan = Plan::on(trigger, rng);
    let tail = Tail::at_end(guest.console_path())?;
    let killer = Killer::spawn(guest, tail, plan, None, Arc::default(), Arc::default());
    let failed = work(rpc, rng, height, asked).err();
    let ended_at = Instant::now();
    let kill = killer.finish()?;
    let ended = failed.as_ref().map(|e| (e, ended_at));
    match (&kill, &failed) {
        (Some(kill), _) => report.failures.extend(kill_failures(boot, kill, ended)),
        (None, Some(e)) => report.failures.push(format!("boot {boot}: {e}")),
        (None, None) => println!("boot {boot}: all pruned before the cut, {plan:?}"),
    }
    Ok(kill)
}

/// One lap (see the module's documentation); whether it passed.
pub(super) fn lap(
    ctx: &Ctx,
    rng: &mut Rng,
    report: &mut Report,
    lap: usize,
    start: &Rebuild,
    dir: &Path,
) -> io::Result<bool> {
    let failed_before = report.failures.len();
    let disk = start.disk.copy_to(&dir.join("data.raw"))?;
    let mut asked = Asked {
        height: 0,
        pruned: -1,
    };
    let mut cuts_left = 1 + rng.below(CUTS);
    let mut unchecked: Option<(usize, Instant, bool)> = None;
    // The boot before this one stopped cleanly: this is the lap's last.
    let mut stopped = false;
    let mut clean = false;
    loop {
        let boot = report.boots;
        report.boots += 1;
        let started = Instant::now();
        let Booted {
            mut guest,
            ready,
            ..
        } = ctx.vm.boot_ready(boot, dir, &disk, ctx.cfg.fs, &ctx.args, None)?;
        match ready {
            Ok(t) => report.boot_times.push(t),
            Err(e) => {
                report.failures.push(format!("C1: boot {boot}: {e}"));
                end_boot(&mut guest, boot, false, report)?;
                break;
            }
        }
        let rpc = guest.rpc().map_err(io::Error::other)?;
        let console = guest.console();
        let floor = match unchecked {
            Some(_) => Floor::Ack(start.pos),
            None => Floor::Stopped(start.pos),
        };
        let (first, failed) = check(ctx, &rpc, &console, floor, asked);
        report.failures.extend(failed.into_iter().map(|f| format!("boot {boot}: {f}")));
        let left = left_over(&console);
        if stopped && left > 0 {
            report.failures.push(format!("boot {boot}: {left} pruned files after a clean stop"));
        }
        if report.failures.len() > failed_before {
            end_boot(&mut guest, boot, false, report)?;
            break;
        }
        let first = first.unwrap_or(0);
        println!("boot {boot}: first stored block {first}, {left} pruned files left over");
        asked.pruned = asked.pruned.max(first - 1);
        if let Some((k, since, selected)) = unchecked.take() {
            report.kills[k].recovered = Some(start.pos);
            report.kills[k].cycle = Some(since.elapsed());
            report.classify(k, selected);
            report.left_over += usize::from(left > 0 && report.kills[k].counted);
        }
        if stopped {
            stop(&rpc, &mut guest, boot, report)?;
            clean = true;
            break;
        }
        let kill = if cuts_left > 0 && report.counted < ctx.cfg.kills {
            cuts_left -= 1;
            cut(&guest, &rpc, rng, report, boot, start.height.saturating_sub(KEPT), &mut asked)?
        } else {
            None
        };
        let Some(kill) = kill else {
            stop(&rpc, &mut guest, boot, report)?;
            stopped = true;
            continue;
        };
        end_boot(&mut guest, boot, true, report)?;
        let selected = pruned_files(&guest.console());
        let workload = (start.pos, guest.console_path().to_owned());
        let floor = Floor::Ack(start.pos);
        let k = report.record(KillRecord::new(lap, boot, report.kind, kill, floor, workload));
        unchecked = Some((k, started, selected));
        if report.failures.len() > failed_before {
            break;
        }
    }
    finish_disk(ctx, report, lap, disk, clean, failed_before)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(height: u64, pruned: i64) -> Asked {
        Asked {
            height,
            pruned,
        }
    }

    #[test]
    fn an_answered_prune_stands_and_no_more_is_gone_than_was_asked() {
        assert_eq!(asked(0, -1).wrong(0), None);
        assert_eq!(asked(300, 250).wrong(251), None);
        assert_eq!(asked(300, 250).wrong(301), None);
        assert!(asked(300, 250).wrong(250).is_some());
        assert!(asked(300, 250).wrong(302).is_some());
    }

    #[test]
    fn a_boot_deletes_left_over_files_before_its_first_prune() {
        let removed = |n: u32| format!("{PRUNING}100 removed {n} blk/rev pairs\n");
        let deleted = format!("{PRUNED}00001)\n");
        assert_eq!(left_over(&format!("{deleted}{deleted}{}{deleted}", removed(1))), 2);
        assert_eq!(left_over(&format!("{}{deleted}", removed(1))), 0);
        assert!(pruned_files(&format!("{}{}", removed(0), removed(10))));
        assert!(!pruned_files(&format!("{deleted}{}", removed(0))));
    }

    #[test]
    fn only_blocks_a_prune_could_take_may_be_gone() {
        let chain = ["b3", "b2", "b1", "b0"].map(str::to_owned);
        let side = [("s1".to_owned(), 1), ("s3".to_owned(), 3)];
        // Asked for height 2; its file holds block 2 too, so block 2 is the first stored one.
        let bad = |gone: &[&str], why: &str| {
            let read = |hash: &str| {
                if gone.contains(&hash) {
                    Err(why.to_owned())
                } else {
                    Ok(())
                }
            };
            check_blocks(read, &chain, &side, 2, 2).len()
        };
        assert_eq!(bad(&[], ""), 0);
        assert_eq!(bad(&["b0", "b1", "s1"], NO_DATA), 0);
        assert_eq!(bad(&["b0", "b1", "b2"], NO_DATA), 1);
        assert_eq!(bad(&["b0", "s1", "s3"], NO_DATA), 1);
        // Known as stored, but its file is gone.
        assert_eq!(bad(&["b0", "s1"], "Block not found on disk"), 2);
    }
}
