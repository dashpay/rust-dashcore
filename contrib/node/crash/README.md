# ST3b power-loss harness: runbook

This directory and `dash-testkit/src/crash/` (the `st3b-crash` binary, feature `crash`) test
whether rdashd recovers from power loss and kills. The design and its decisions are in
`designs/ST3b-notes.md` of the node-program docs. This file covers running it, reading its
results and cleaning up after it.

Everything it writes lives under `/work/scratch/st3b/`: `run/`, `mnt/`, `vm/`, `fixtures/`,
`nightly/`, `device-40k/`, `weekly-vm/` and `tmp/`. It never writes to `/tmp` or `/dev/shm`.
Set `TMPDIR=/work/scratch/st3b/tmp` for anything you run by hand.

## The checks

Each point (a replayed crash image) or kill is checked with the following:

| check | what it asserts |
|---|---|
| C0 | Offline, with no node running. The image mounts, and the chainstate and block index open. Every stored block is the fixture's block (I1). The phase is classified as `pre`, `mid`, `one` or `post`. |
| C1 | rdashd starts on the image with `-connect=0`, and its log has no forbidden lines. |
| C2 | `gettxoutsetinfo` (muhash, hash_serialized_2) equals the fixture's oracle row for the recovered tip. |
| C3 | Freshness: the recovered tip is at or after the floor, that is the last acknowledgement whose flush the state holds (`Start`, `Ack(p)` or `Stopped(p)`). |
| C4 | `getblock` bytes for the tip, 10 ancestors and 32 sampled blocks, plus every acknowledged block. |
| C5 | Recovery continues: the node syncs from the fixture's dashd to the final tip, then C2. |
| C6 | Double crash: rdashd's recovery is itself recorded and replayed at its flush points, and each of those points passes C0–C4 at the first crash's floor. |
| CX | Index check (`kill-smoke --indexes`, and `check --indexes --dashd`). Waits for `txindex`, `coinstatsindex` and `basic block filter index` to sync at the tip, then compares `getindexinfo`, `getblockfilter`, `gettxoutsetinfo muhash` and `getrawtransaction` against the fixture's whole-chain `chain` dashd (`serve-final/`) for the highest shared block, 4 of its ancestors and 4 sampled earlier blocks. |

## Tools

| file | what it does |
|---|---|
| `st3b-crash` (bin) | The harness. Run it without arguments for usage. Subcommands: `selftest`, `campaign`, `c6`, `check`, `inspect`, `fault`, `vm`, `kill-smoke`, `baseline`, `sweep`, `leaks`. |
| `st3b-priv` | The only privileged entry point, run as `sudo -n st3b-priv <verb>`. It handles loop devices on files under `run/`, `st3b-*` device-mapper devices, mounts under `mnt/`, and the guest kernel copy. Its read-only `holders <mnt>` reports who holds a mount: fuser, lsof, the processes and threads (pid/tid and comm only) whose cwd, root, exe, fds or maps are on its device, or whose fds are on one of its mounts by mount ID (which still works on a shut-down xfs; cwd and root match by device only), loop devices and swap files on it, and its copies in every mount namespace, busiest first. It takes about 120 s at most, and a scan cut short or failing says so in its section. It guards against harness bugs; it is not a privilege boundary (ST3b-D5). |
| `st3b-priv-tests.sh` | Checks that the `kernel` verb refuses what it must, with nothing written, and that `umount` takes a mountpoint directly under `mnt/` (a parent under `mnt/` and a plain name; narrower than `mount`, which resolves the whole path). It also checks `holders`: it refuses what `umount` refuses; it says `none` for a clean mount, outside the namespace section; it counts a mount on top; it names a process's cwd and fd, a thread's own cwd, a loop device backed in the mount, and an fd on a shut-down xfs; and a sweep that cannot unmount prints the report. The xfs shutdown runs only after a guard confirms the mount is that xfs on a loop device backed under `run/`; the test also checks that the guard refuses `/work` and its other mounts. It mounts three filesystems of its own under `mnt/` (ext4, a second ext4 on top of the first, and xfs) on loop devices backed under `run/`, which `sweep` handles. It also makes a fourth loop device with raw `losetup`, backed by a file in the first mount and detached by the test itself; `sweep` and `leaks` don't see that one, but `holders`' loop section names it if it is left behind. |
| `weekly-vm-tests.sh` | Checks the VM weekly's run-to-tip rotation (`weekly-vm.sh --to-tip-pick`) and its `--units` driver on stubs: a whole week, and a TERM mid-week (NOT-RUN rows, INCOMPLETE). Runs no build, guest, unit or sudo. |
| `leak-tests.sh <st3b-crash>` | Checks that the device stack leaves nothing behind on panic, SIGKILL, a pause, or a namespace holding a mount. It checks the whole box, so run it only when no other ST3b run is up. |
| `mkfixture.py` | Builds a fixture with the pinned dashd: the chain, the oracle rows (`rows.jsonl`) and the schedule. |
| `nightly-device.sh OUT [COMPONENT...]` | The device nightly. It builds, sweeps stale runs, runs each component, and writes `summary.txt`, the ledger and the failure-dir prune. Its header documents every variable. |
| `weekly-vm.sh` | The VM weekly. `--prepare` builds the binaries, guest and image; `--component` runs one scenario; `--finish` runs the leak check and writes DONE; `--units` drives all of it as units; `--to-tip-pick [DATE]` prints the week's run-to-tip component. Its header documents every variable. |
| `vm/mkguest.sh`, `vm/init`, `vm/Dockerfile` | The guest: a busybox initramfs with stripped rdashd, and the `st3b-qemu` image (QEMU in Docker, run with `--user`). |
| `install-units.sh [--enable]` | Copies `units/` to `~/.config/systemd/user/` and reloads systemd. With `--enable` it also enables the timers. |

## Components

**Device nightly** (`nightly-device.sh`, `st3b-device-nightly.timer`, daily 04:10 UTC). Its
default list, in order:

- `kill-smoke`, labelled smoke. rdashd is SIGKILLed `$ST3B_SMOKE_KILLS` times (default 10) at
  seeded points during W-small's IBD, on plain disk, with no devices and no sudo. Each restart
  gets C1–C4 at the last acknowledgement's floor, and the end gets C2 at the tip. A process kill
  keeps the page cache, so this is a cheap check of the restart path, not of power loss.
  With `--indexes`, rdashd also runs `-txindex=1 -blockfilterindex=1 -coinstatsindex=1`, C2 and
  acknowledgements pass `use_index=false` so `gettxoutsetinfo` still scans and flushes the coins,
  and each lap starts a separate reference `chain` dashd on the fixture's whole-chain
  `serve-final/` datadir with the same three index flags (the lap's P2P `peer` dashd runs without
  them). After each passing C1–C4 and at the final tip, CX compares the indexes against that
  `chain` dashd and the lap line reports the count of compared `Ok` answers.
- `selftest:ext4`, `selftest:xfs`: the log-writes stack on a known file workload, every point.
- `d-ibd-s:ext4`, `d-ibd-s:xfs`: W-small recorded once per filesystem, covering D-IBD-S,
  D-REORG-S and D-F01 (ST3b-D18). The night checks its shard `(UTC day mod 24)/24` (DEC-718), so
  every point index is checked once in 24 nights, with C0–C4 on every point and C5 on every
  marker (`mid`) point and one in 10 others. C6 on a marker point is drawn, one in
  `ST3B_DIBD_C6_MID_EVERY` (default 20, `campaign --c6-mid-every`, from the nightly seed), and
  capped at `ST3B_DIBD_C6_MAX` runs a filesystem (default 2, `--c6-max`); the summary's
  `c6=RUNS/SKIPPED` shows both. Points are checked in recording order, so a binding cap favours
  the early ones; at one in 20 it rarely binds. That is the production profile's
  cost: there, a flush covers up to 100 submitted blocks and spans batches, so most of the shard
  is marker points, and each C6 checks about 350 recovery points (0.12–0.17 CPU-h; 17–29 min
  wall, 35 min in a nightly-shaped run, on 11-04); livecopy, which flushes every block, had no
  marker point in the same range. A full hand rerun of a shard:
  `ST3B_DIBD_C6_MID_EVERY=1 ST3B_DIBD_C6_MAX=999999`.
- `fl-ibd`, `fl-flush`, `fl-wal`, `df-pre`, `df-mid`, each on ext4 and xfs: the S6 fault cases.
  These are fsync errors through dm-flakey and a full disk, one `st3b-crash fault` each with up
  to 3 seeded attempts.

**Device 40k weekly** (`st3b-device-40k.timer`, Saturdays 04:10 UTC). The service waits 5 min,
then until the nightly is done, up to 6 h.
`d-ibd-40k:ext4`: W-40k recorded once. C0 runs on the week's shard, 1 point in
`$ST3B_40K_C0_EVERY` (default 4), and C1–C6 on 1 in `$ST3B_40K_SAMPLE` of those (default 10,
via `campaign --sample`). Both defaults are provisional until the owner's first measured run.
Its summary row gives `recorded=` (the recording's point count) and `c0=` (C0's CPU-s a point)
to size them from.

**VM weekly** (`weekly-vm.sh`, `st3b-vm-weekly.timer`, Sundays 08:00 UTC). Each scenario runs
in a KVM guest in Docker and is killed with QEMU SIGKILL, so the page cache is lost (a power
cut). Each kill gets C1–C4.

- `v-ibd`, `v-flush` and `v-recovery` run on W-40k; `v-reorg` runs on W-small's branch B, and
  `v-reindex` and `v-prune` on W-small. `v-import` takes `regtest-v19v24` over on ext4 (9 masternodes, 4
  quorums; its dashd is rc.5) and W-small on xfs (two side branches). `v-wallet` mines its own chain.
- All run at `-dbcache=4`. `v-ibd` and `v-reorg` use `-dbbatchsize=20000`; `v-flush` and `v-recovery` use 2000, so a flush splits into 15–27 partial batches, a window longer than a triggered kill's latency. Their partial-batch triggers jitter by at most 5 ms, while replay and reorg triggers jitter by up to 50 ms (S7 r4, ST3b-D26).
- The routine week (owner ruling, S8; VMW6) runs v-flush and v-recovery at 20 kills on ext4 and
  10 on xfs, v-ibd at 10 and 5 (its position kills cost about 297 s each), v-reindex, v-import and
  v-wallet at 8 and 4 (about 65 to 165 s each), v-prune at 4 and 2 (about 152 and 204 s each), and
  v-reorg at 50 and 20. 50 a scenario on ext4 and 20 on xfs was S7's one-time acceptance bar.
- A lap ends at its last counted kill (PLAN-ST3b-VMW6): the boot that checks that kill runs
  C1–C4 at the recovered state, stops cleanly (`rdashd exited 0`), boots once more for C1–C4 at
  the position it stopped at (no replay), stops again and runs the read-only fsck, with no sync
  of the rest of the schedule. The stopped position is the hash of that boot's last `UpdateTip`
  on its console (the node may connect stored blocks until the stop), or, with none, the tip
  read over RPC before the stop. A lap that can plan no more kills (a V-IBD lap with no positions
  left, or a stuck lap) ends at the boot that checked its last kill in the same way.
  `st3b-crash vm --to-tip` keeps the old ending: the lap syncs the schedule to its tip, then
  makes the same clean stop, last boot, stop and fsck there.
- V-IBD's kills are aimed at positions, not random times (VMW6: on 11-08 all 30 random kills
  landed in the boot's header sync, before any block connected). Each lap draws its positions
  from the seed and sorts them, in [120, 5000) (`st3b-crash vm --ibd-span`, default 5000, and at
  most 1000 short of the P2P tip, so a kill's delay cannot outlast W-40k's schedule, which is all
  P2P). A `--to-tip` lap draws from the same range and syncs to the tip after its kills: spread
  to the tip, each kill redoes a deep sync, and a V-IBD week took over 6 h (VMW6 measurement). 120 is fixed: the harness sees no flush before it draws, and
  V-FLUSH's first flush came at positions 94–129. A kill is armed once an acknowledgement shows
  the node at its position, or just past the lap's last counted floor or the boot's start if
  either is further (so the boot has connected and flushed a block past its start), and cut
  0–30 s later (seeded). It counts when its floor is past the lap's previous counted floor. Each
  kill line shows its position (`position at N`).
- Each week one W-40k component runs `--to-tip`: v-ibd-ext4, v-ibd-xfs, v-flush-ext4,
  v-flush-xfs, v-recovery-ext4, v-recovery-xfs in turn, by the scheduled Sunday's week mod 6
  (the latest Sunday at or before the run, so a Monday catch-up keeps the missed Sunday's pick),
  so each comes every 6 weeks across year ends too (`ST3B_VM_TO_TIP` overrides it). The summary
  records `to_tip=<component>`, and that component's ledger status gets ` to_tip=1`. v-reorg,
  whose W-small tail is short, always runs `--to-tip`.
- `v-reindex` runs on W-small at `-dbbatchsize=2000`. The fixture is synced once, with no kill.
  Each lap starts `-reindex` on a copy of that disk and cuts the power in the scan (one time in
  four), in a flush (the same) or at a tip drawn from the seed. The next boot has no `-reindex`:
  the stored flag resumes it. After up to three kills in a row, the reindex runs to its end with
  no peer, and the node must be back at the synced tip, where C1–C4 run. The lap's last boot may
  not reindex again. While it waits, the harness asks for `gettxoutsetinfo` again and again, which
  flushes before it answers; the next boot may not find its tip below such an answer. A kill counts
  when it landed in the scan or while the blocks were connected again, short of the synced tip.
- `v-import` makes the same laps with `-importcoredatadir` and `-importmode=fast`. The disk starts
  with the fixture's whole-chain dashd directory and the report of `source-report.py`, both made on
  the host at the start of the component, and every boot after a kill has the same arguments. The
  cuts come on the import's own lines, every second one from where it takes the databases over, and
  a kill counts when the next boot does not find the import complete. A lap fails if a boot
  reindexed or logged an import error, and the node must answer `protx diff` over the whole chain
  and `protx list registered` with all fields but `metaInfo` as the source did, before and after its
  last clean stop. The run prints `cut in the databases: N of M` and fails if N is 0.
- `v-wallet` works on four wallets: with descriptors, a legacy one, an encrypted one, and one that
  is encrypted during the lap. The cuts take turns: straight after an address was handed out, after
  a send, after the encryption, and at a random moment. After each, every address and change address
  the node ever answered with or used in a send must sign and be what it was; every send must still
  be in its wallet, not abandoned, with its inputs spent; no address may be used twice; and an
  encrypted wallet must open with its passphrase. A cut counts once the next boot passed.
- `v-prune` syncs W-small once with `-prune=1 -fastprune` (64 KiB block files). Each lap calls
  `pruneblockchain` with rising heights drawn from the seed. The cuts take turns: on the line of a
  prune that has selected files, before the block index is written, and on the line of a deleted
  file. After each, the node must be at the synced tip and every block from `pruneheight` up must
  read back. A block below it must read back or be known as pruned, never as stored with its file
  gone. A block beside the active chain may be pruned only up to the highest height asked for.
  `verifychain 2` must pass down to `pruneheight`, an answered prune must stand, and no block above
  an asked height may be gone. After the lap's clean stop, the last boot may find no deleted file
  left over. A cut counts when its boot had selected files. The run prints how many cuts left files
  for the next start to delete.
- Each component is its own `st3b-vm-weekly@<component>.service`. Its drop-in
  (`units/st3b-vm-weekly@<component>.service.d/timeout.conf`) sets its timeout, and for all
  but v-reorg its kill count (`ST3B_VM_KILLS_EXT4`/`_XFS`). `weekly-vm.sh` by hand defaults to 50 and 20; set
  those variables to run the routine counts.
- A driver stopped mid-week (its 6 h cap, or a stop) stops the running component, which writes
  its TIMEOUT row, and writes a `NOT-RUN <component>` row to the summary and the ledger for each
  component it had not started, then `INCOMPLETE` where DONE would be. While a component runs,
  the driver records its unit in `weekly-vm/running`; after an abnormal end of the driver (not
  success, not the DEFERRED exit 75), its ExecStopPost (`weekly-vm.sh --stop-started`) stops
  that unit and no other, so a component started by hand is left alone. The record carries the
  driver's systemd `$INVOCATION_ID`, so ExecStopPost acts only on its own invocation's record and
  clears an older one. A SIGKILLed driver runs no handler: ExecStopPost still stops its running
  component, but no NOT-RUN rows or INCOMPLETE are written.

## Running by hand

Setup, once:

```sh
export TMPDIR=/work/scratch/st3b/tmp
eval "$(python3 contrib/setup-dashd.py)"     # the pinned dashd under ~/.rust-dashcore-test
# Fixtures (about 10 min for W-small, longer for W-40k); see each provenance.json for its args:
contrib/node/crash/mkfixture.py /work/scratch/st3b/fixtures/w-small --blocks 1500 --seed 1 \
  --reorgs 1100:3,1350:8 --serve 1000 --f01 1210
contrib/node/crash/mkfixture.py /work/scratch/st3b/fixtures/w-40k --blocks 40000 --seed 2
nice -n 19 cargo build --release -p rdashd -p dash-testkit --features dash-testkit/crash \
  --bin rdashd --bin st3b-crash
```

First do the heavy-start check, in a command of its own. See [Budgets](#budgets-and-heavy-start-rules).

```sh
D=$HOME/.rust-dashcore-test/dashcore-24.0.0-rc.4/bin/dashd
B=target/release F=/work/scratch/st3b/fixtures
# One nightly component, or several, against already-built binaries:
ST3B_BIN_DIR=$B contrib/node/crash/nightly-device.sh /work/scratch/st3b/s<N>/out kill-smoke d-ibd-s:ext4
# The whole nightly (devices; about 2 CPU-h):
contrib/node/crash/nightly-device.sh /work/scratch/st3b/nightly/out/manual
# The runner's own test: no devices, no sudo; campaigns run --dry-run, the rest are skipped.
# Never a night's evidence.
ST3B_DRY_RUN=1 ST3B_BIN_DIR=$B contrib/node/crash/nightly-device.sh /work/scratch/st3b/s<N>/dry
# The VM weekly by hand, all in one process, or one component on a prepared week:
contrib/node/crash/weekly-vm.sh /work/scratch/st3b/weekly-vm/out/manual v-reorg-ext4
contrib/node/crash/weekly-vm.sh --component v-reorg-xfs /work/scratch/st3b/weekly-vm/out/manual
```

Test runs by hand should use their own `ST3B_LEDGER`, so they stay out of the real ledgers.

Single `st3b-crash` runs:

```sh
st3b-crash kill-smoke $F/w-small --rdashd $B/rdashd --dashd $D --kills 4 --seed 5 -- -dbcache=4 -dbbatchsize=20000
st3b-crash kill-smoke $F/w-small --rdashd $B/rdashd --dashd $D --kills 4 --seed 5 --indexes -- -dbcache=4 -dbbatchsize=20000
st3b-crash selftest --fs xfs --seed 7
st3b-crash campaign $F/w-small --rdashd $B/rdashd --dashd $D --fs ext4 --seed 20261101 --shard 3/24 \
  --c6-mid-every 20 --c6-max 2 -- -dbcache=4 -dbbatchsize=20000    # as the nightly
st3b-crash campaign $F/w-40k ... --shard 0/4 --sample 10      # the 40k set
st3b-crash campaign ... --points 400-480                      # one window again (ST3b-D16)
st3b-crash campaign ... --c0-only                             # C0 alone at every point
st3b-crash fault $F/w-small --case DF-MID --rdashd $B/rdashd --dashd $D --fs ext4 --seed 1 \
  -- -dbcache=4 -dbbatchsize=20000
st3b-crash vm $F/w-small --scenario V-REORG --fs ext4 --kills 4 --seed 5 --dashd $D \
  --guest /work/scratch/st3b/vm/guest-<id> --to-tip -- -dbcache=4 -dbbatchsize=20000   # as weekly-vm.sh
st3b-crash vm $F/w-40k --scenario V-FLUSH --fs ext4 --kills 4 --seed 5 --dashd $D \
  --guest /work/scratch/st3b/vm/guest-<id> -- -dbcache=4 -dbbatchsize=2000   # as weekly-vm.sh (S7 r4)
# The same, syncing the schedule to the tip after the last kill (the weekly's rotating lap):
st3b-crash vm $F/w-40k --scenario V-FLUSH --fs ext4 --kills 4 --seed 5 --dashd $D \
  --guest /work/scratch/st3b/vm/guest-<id> --to-tip -- -dbcache=4 -dbbatchsize=2000
st3b-crash baseline $F/w-40k --rdashd $B/rdashd --dashd $D -- -dbcache=4 -dbbatchsize=20000
```

A run prints `run <id>` first. Its directory is `/work/scratch/st3b/run/<id>`.

**The storage profile (BL-634).** A regtest rdashd defaults to the live-copy RocksDB profile, not the one the node ships. So every rdashd start in a crash run (baseline, C1–C6, fault runs, VM guests) gets `-storageprofile=production`, unless the arguments after `--` name a profile themselves. The label is what rdashd says, not what it was asked: a run with a baseline start (baseline, campaign recording, C5) prints `storage profile: <profile> (observed)` from rdashd's start-up line. Every validated start (a C1 start, a baseline start, a fault run's start, a VM boot that got through init) fails if that line shows another profile, or is missing where one was asked for. A binary without BL-634 refuses the flag, so it cannot start under the harness.

## Reading results

- `summary.txt` has the seed and shard, then one row per component: user, system and wall
  seconds, the component, `exit`, `points`, `failures` and `status`. Campaign rows also carry
  `recorded=` and `c0=`, and the file ends with `DONE failed=N`. A component that checks no
  point fails (`NO-POINTS`). Other statuses:
  - `TIMEOUT`: the unit's timeout, a stop or Ctrl-C. The row has the points the component had
    checked and its CPU-s (under a unit), or says no component had started.
  - `CPU-CAP`: the 40k unit's 4 CPU-h.
  - `DEFERRED`: the heavy-start check failed. Exit 75; the 40k unit retries every 2 h.
  - `BUSY`: the device lock stayed held. Exit 75; the nightly retries hourly and the 40k unit
    every 2 h.
  - `BUILD-FAILED`, `NO BINARY`, and `BAD-ENV` for a bad `ST3B_40K_*`.
- The ledgers are TSV, one row per component, in `nightly/ledger.tsv`,
  `device-40k/ledger.tsv` and `weekly-vm/ledger.tsv`. The VM ledger adds counted kills, wall
  seconds and the per-reorg quota lines.
- `FAIL ...` lines in a component's log name the point or kill and the check.
- `CAPTURE-MISS` (campaign): the capture can log a 4 KiB block's older copy after its newer
  one when two flush groups complete out of order (OD-ST3b-8, BL-902), so a point's state may
  hold a stale copy the device never had. Every point is judged on its state as recorded. Only a
  point that fails C0 while inside an open inversion window is judged again with the window's
  fresh copy put back over each stale one (`pt<i>.fix.img`), with at least the checks its own
  state ran (C5 if it ran or the new phase asks for it, C6 if it ran or a passing point there
  would get it; such a C6 counts against `--c6-max`). A failure only in C1–C6, which run rdashd
  and can fail by timing alone, stays FAILED without a second judgement:
  - **A window:** a block whose logged content strictly truncates the content logged before it,
    with a FLUSH entry strictly between the two, or the earlier one a FUA write, and the later one
    not a FUA write (that one is logged when it completes, in the device's order). It is open until
    the block is next logged with anything that is not such a truncation, and it counts only if
    that write holds the earlier copy whole.
  - **Verdicts:** passing again makes the point `CAPTURE-MISS`, failing again makes it `FAILED`
    (its `undone:` lines are the second judgement's). A capture miss is neither ok nor failed. Its
    point line names the inversions; it keeps its images, `pt<i>.repro.txt` and the log; and it
    is listed as `CAPTURE-MISS points: <i>, <j> (<n>)` with one `CAPTURE-MISS point ...` line
    each. It never changes the exit status, and a passing run with one prints its `kept` line.
  - Each inversion found, counted or not, is printed once as `capture inversion: ...` after the
    recording. Its entry numbers are log indices, as a point's prefix counts them.
  - A run that judged no point fails.
  - The nightly's summary row gives `capture_miss=<n>` for a campaign, and its ledger row notes
    `capture_miss=<n>` after the status when it is not 0. A capture miss does not fail the
    component.

## Repro of a failure

A failed run keeps its directory and prints `kept <dir> for the repro`. The nightly records
it in `kept.txt` (see [Cleanup](#cleanup)). A campaign prints `FAILED points so far: <i>, <j>`
(or `none`) and `CAPTURE-MISS points so far: ...` on every way out after its recording, an
error, a panic or a TERM, INT or HUP included; a signal prints its `kept` line too, since the
run directory stays. A point being judged again with the stale copies undone is on the FAILED
line as `<i> (judging again)` until its verdict, and a `judging again: point <i> ...` line before
it gives its first failures.

- **A failed point** (campaign). `run/<id>/pt<i>.repro.txt` gives the log's sha256, the point,
  floor, filesystem, draw and rdashd arguments, and the failures. Beside it are `pt<i>.img`,
  `pt<i>.c0.img` and the pristine `pt<i>.c6.img`, plus the recording's log.
  - C1–C4 on a new binary: make a reflinked copy under `run/<id>/`
    (`cp --reflink=always pt<i>.img pt<i>.try.img`). Attach and mount it through the wrapper
    (`sudo -n st3b-priv losetup-attach <copy>`, then `mount <loop> <dir> ext4|xfs`, then
    `chown-mnt <dir>`), where `<dir>` is a new directory under `/work/scratch/st3b/mnt/`. Run
    `st3b-crash check $F/w-small <dir>/rdashd --rdashd <new> --floor ack:<p>` (add `--dashd $D`
    for C5), then `umount <dir>` and `losetup-detach <loop>`. `check` itself works on reflinked
    copies of the datadir.
  - C6 again: `st3b-crash c6 $F/w-small run/<id>/pt<i>.c6.img --rdashd <new> --dashd $D --point <i> --floor ack:<p>`.
  - Near the same place on a fresh recording: `campaign --seed <same> --points <i>-<i>`. This
    draws from a new log, so the point is of the same kind near the same place, not the same
    state (ST3b-D16).
  - A point number is reproduced with the head that produced it (ST3b-D24 (3)).
- **A failed kill** (kill smoke). Use `run/<id>/lap<k>/killed`, the datadir as the last kill
  left it, copied before the restart recovered it. Run `st3b-crash check $F/w-small
  run/<id>/lap<k>/killed --rdashd <bin> --floor ack:<p>`, with `<p>` from the kill's floor. For an
  `--indexes` lap, add `--indexes` so `check` starts rdashd with the three index flags and runs C2
  (and C5) with `use_index=false` to match the smoke; with `--dashd $D` it also runs CX against
  `serve-final/`. That
  replays the recovery the failing check saw. `lap<k>/node` is the state after that recovery, its
  checks and the harness's final kill, so it does not replay the recovery.
  With `--dashd`, its C5 starts with no memory of the lap's boots: if an earlier boot saw F01's C
  refused (its F already failed) and the tip has moved past F01's parent, C5 reports
  `F01: C ends null, dashd's "invalid"`, which that lap's own boots would not.
  `ST3B_KEEP_RUNS=1` keeps passing laps too.
- **A failed VM kill.** The run keeps the failed lap's directory, `run/<id>/lap<k>/`: its disk
  `data.raw` and each boot's `console-<boot>.log`. Rerun with the same `--seed`. The seed fixes the sequence of kill plans, not where the kills
  land, so a VM kill is reproduced statistically: rerun the scenario with more kills
  (PLAN-ST3b-S7 §2.3).
- **A fault case** keeps the failing attempt's files in its run directory (`<case>.img`,
  `<case>.c0.img`, the trace). `ST3B_KEEP_RUNS=1` keeps a passing
  attempt too.

## Cleanup

- After every run by hand: `st3b-crash leaks <id>` must print nothing, and so must
  `docker ps --filter label=st3b.run` (VM runs).
- **Stale runs.** These are runs killed before their teardown; their lock is free.
  `st3b-crash sweep --stale-devices` removes their devices and mounts, and `--stale-vm` their
  containers. Both units sweep at start. The stop paths (TIMEOUT, CPU-CAP) first stop the
  component's whole session (TERM, up to 60 s, then KILL), then sweep the run they stopped and
  add its directory to `kept.txt` for the prune. Sweep exits 3 on a run that is alive, and 4 on an orphan: devices whose
  directory is gone. A person decides what to do with an orphan (ST3b-D24 (5)).
- **A failed teardown stops the run.** An unmount that exits 32 ("target is busy") is retried
  for about a minute, and a retried one is logged; if it still fails, or a device will not
  detach, the campaign (or selftest) stops with an error naming the image instead of checking
  later points against a mount still in place (BL-721). An unmount still busy carries
  `st3b-priv holders`' report of who held the mount at that moment (BL-762), in the error the
  journal shows. The run is kept with that point's
  images, and points checked before it stand: sweep the run, then rerun from that point with
  `--points`.
- **Directories.** Remove them only with `/work/scratch/mgr/rm-if-idle.sh <exact path>`, one per
  call, after an `ls` of the path. Never `sudo rm`. Remove a single file with plain `rm`.
- **The failure-dir prune.** At the end of each run, the nightly keeps the newest failure dirs
  listed in `kept.txt` while there are at most 3 and they total at most 10G. It removes older
  ones through rm-if-idle. A dir that still has devices stays listed until it sweeps. The newest
  always stays, and if it alone is over 10G the summary says `KEPT OVER CAP`. The 40k unit
  shares the nightly's `kept.txt`, so the cap covers both.
- **Containers.** Kill them by name, `docker rm -f <name>` (names start `st3b-`). Never use
  `pkill -f`.
- `/work/scratch/st3b/dryrun/<id>` (dry runs) and `baseline/<id>` stay until removed by hand.

## Budgets and heavy-start rules

| unit | budget |
|---|---|
| device nightly | ≤ 2 CPU-h (PLAN-ST3b §9). d-ibd-s's 1/24 shard is most of it (ST3b-D16): under the production profile up to 36 of its 45 points a filesystem are marker points, each with C5, and a C6 costs 0.12–0.17 CPU-h and 17–35 min wall, so C6 is capped at `ST3B_DIBD_C6_MAX=2` a filesystem: C6's share is ≤ 4 runs a night, ≤ 0.7 CPU-h and ≤ 2.4 h wall. C1–C5 on a marker point took about 10 s (11-04), so a filesystem's 45 points add about 8 min; the rest of the night (the lock wait, build, two recordings, the selftests and fault cases) is not bounded by the cap; the night's total against 2 CPU-h and the unit's 6 h timeout is PROVISIONAL until the first nightly's summary (`c6=`, `cpu=`). |
| device 40k weekly | ≤ 4 CPU-h, enforced on the unit's cgroup (`ST3B_CPU_CAP_S=14400`, a CPU-CAP row). W-40k's IBD alone is about 40 min of rdashd CPU (S8). |
| VM weekly | ≤ 6 h wall from the start to DONE, prepare included, Sundays from 08:00 UTC (PLAN-ST3b-VMW6, MGR 11-25). The driver's cap is the same 6 h (`TimeoutStartSec=6h`: it is `Type=oneshot`, which `RuntimeMaxSec` does not cover), and its TERM handler stops a component still running (its ExecStopPost is the backstop). On 11-08 the week took about 10.5 h, and each W-40k component spent 80–90% of its wall after its last kill, syncing the rest of the schedule to the tip (about 1.6–1.8 h each, whatever the kill count). Now a lap ends at its last counted kill, and only the week's one `--to-tip` W-40k component (and v-reorg, whose tail was 560 s) pays that tail. The per-component drop-ins are sized from the VMW6 measurement (11-26 at 2e5be4a21a, `/work/scratch/st3b/vmw6-measure/{m1b,m2-ibd,m2-reorg}`, all passing): walls without the tip v-ibd 2,725 s (10 kills) and 1,713 s (5), v-flush 850 s and 406 s, v-recovery 743 s and 377 s, v-reorg 802 s and 405 s; v-ibd-ext4 to the tip took 12,683 s at 20 kills, a tail of about 6,800 s. A week is then about 900 s of prepare + 8,021 s + one 6,800 s tail, about 4.4 h. Each W-40k drop-in's timeout covers its to-tip week: 1.5 × (its wall + 6,800 s) + 600 s for the guest-lock wait (`ST3B_VM_LOCK_WAIT`, which runs inside the component's unit), with the arithmetic in the drop-in; v-reorg's is its whole wall × 1.5 + 600, which the measurement leaves standing. If a week no longer fits, lower kill counts before dropping a pair (PLAN-ST3b-VMW6 §3.4; the S8 ruling's order of cuts is v-recovery first, then v-flush, never v-reorg or v-ibd). Size from wall per counted kill, not the p95 kill cycle: a cycle leaves out the boot, the checks and the kills outside the window. |
| disk | Each run ≤ 10G, kept failure dirs ≤ 10G, the VM image and kernel ≤ 1G. Each unit's checkout and release target is about 10G. |

Heavy-start rules:

- **Before any live run by hand**, check `df -BG /work` (at least 200G free) and `uptime`
  (5-minute load under 300) in a command of their own, and run it under `nice -n 10`
  (DEC-1798/1803, as the VM weekly's units). Run one guest at a time.
- **The units check for themselves.** The VM weekly's `--prepare` (`ST3B_VM_MIN_FREE_G=200`,
  `ST3B_VM_MAX_LOAD=300`, DEC-1798/1803) starts only with at least 200G free and a load under 300,
  and the 40k unit (`ST3B_MIN_FREE_G=260`, `ST3B_MAX_LOAD=80`) only with at least 260G free and
  a load under 80. Otherwise they record DEFERRED and exit 75, and the unit retries every 2 h, at
  most 6 times a day. The 40k unit checks once before its build and again once it holds the device
  lock.
- **One device run at a time.** `nightly-device.sh` holds `/work/scratch/st3b/device.lock` from
  after its build to the end. It waits up to `ST3B_LOCK_WAIT` (4 h by default, 1 h in the nightly
  unit), then records BUSY and exits 75. No component inherits the lock's fd, so nothing a run
  leaves behind holds it. One guest at a time: `weekly-vm/guest.lock`.
- **The CPU cap** counts only on a systemd service's own cgroup. Run a capped component by
  hand as `systemd-run --user --unit=<name> --same-dir --collect -E ST3B_CPU_CAP_S=…
  contrib/node/crash/nightly-device.sh …`.
- **Privileges.** Only `sudo -n st3b-priv`; Docker runs with `--user $(id -u):$(id -g)`. Builds
  run at `nice -n 19` with `CARGO_BUILD_JOBS=8`, each in its own target.

## Units and timers

`units/` holds:

- `st3b-device-nightly.{service,timer}`;
- `st3b-device-40k.{service,timer}`;
- `st3b-vm-weekly.{service,timer}`, plus `st3b-vm-weekly@.service` and its per-component
  drop-ins.

Each unit runs from its own checkout and target, which you set up once: a worktree of the
primary repository that the unit detaches at the `node/integration` tip (a local branch;
nothing is fetched).

```sh
git -C ~/workspace/rust-dashcore worktree add --detach /work/scratch/st3b/nightly/checkout node/integration
git -C ~/workspace/rust-dashcore worktree add --detach /work/scratch/st3b/device-40k/checkout node/integration
git -C ~/workspace/rust-dashcore worktree add --detach /work/scratch/st3b/weekly-vm/checkout node/integration
contrib/node/crash/install-units.sh             # copies and reloads; schedules nothing
systemctl --user start st3b-device-nightly.service    # one run by hand, as a manual unit
journalctl --user -u st3b-device-nightly.service -f
contrib/node/crash/install-units.sh --enable    # the timers (Q13: the owner, after merge)
```

READY evidence is one nightly and one weekly run, each started by hand as a unit. Per Q13 the
owner installs the timers after merge. A T3 restart kills a thread's child processes but not a
`systemd --user` unit. Use `systemd-run --user --unit=<name> --same-dir --collect <cmd>` for
any long run by hand.

## Follow-ups

- **Fixture peer pin (S8, later):** ST3b's fixture-peer defaults still name Dash Core v24.0.0-rc.4, while the program pin is rc.5. They are `ST3B_DASHD`'s default in `nightly-device.sh` and `weekly-vm.sh`, `PIN` and the default dashd in `mkfixture.py`, and `D=` above. Moving them needs a re-check of the fixtures (W-small, W-40k) against rc.5, so they stay at rc.4 until then. An import (`mkfixture.py --import`) has its own pin, `IMPORT_PIN`, rc.5: BL-506's V19/V24/DIP24 datasets come from rc.5 functional tests, so a run on such a fixture passes the rc.5 dashd as `--dashd` (its provenance names it). `regtest-40000-lit`, BL-506's 40k fixture, was imported at rc.4 before that pin.
- **Spread the V-FLUSH and V-RECOVERY kills over heights (S8, later):** since S7 r4, almost every boot's first flush is killed, and a boot gets about 8 blocks further, so the counted kills sit at heights of about 100–900 of W-40k's 40,000. A seeded skip over a boot's first flushes would spread them over the chain. This changes the VM path, so it waits for its own round.
