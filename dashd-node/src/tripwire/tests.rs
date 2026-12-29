use std::os::unix::fs::PermissionsExt as _;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use dash_clock::MockClock;
use dashd_chainstate::chain::Tripwire;

use super::*;
use crate::init::test_logger;

fn hash(byte: u8) -> BlockHash {
    BlockHash::from([byte; 32])
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A T1 event: a rejection at `stage` of block `block` at height `height`.
fn t1(episode: &str, stage: RejectionStage, height: u32, block: u8) -> DivergenceInfo {
    DivergenceInfo {
        episode: episode.to_owned(),
        kind: DivergenceKind::T1,
        stage: Some(stage),
        height,
        hash: hash(block),
        cl_hash: hash(block.wrapping_add(100)),
        floor_hash: Some(hash(block.wrapping_add(100))),
        onset_cl: None,
        clsig: [7; 96],
        reason: format!("stage: {stage}, bad-planted"),
        h_obs: height - 1,
        restored: false,
        first_event_unix: 0,
        seq: 0,
    }
}

/// A T2 event with no rejection on its path, its onset ChainLock on `onset`.
fn t2(episode: &str, height: u32, cl: u8, onset: u8) -> DivergenceInfo {
    DivergenceInfo {
        episode: episode.to_owned(),
        kind: DivergenceKind::T2,
        stage: None,
        height,
        hash: hash(cl),
        cl_hash: hash(cl),
        floor_hash: None,
        onset_cl: Some(hash(onset)),
        clsig: [9; 96],
        reason: "no block on the ChainLocked path connected within 60 min".to_owned(),
        h_obs: height - 3,
        restored: false,
        first_event_unix: 0,
        seq: 0,
    }
}

/// One marker operation, as the seam saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    /// The created file's mode, read before any write.
    Create(String, u32),
    Write(usize),
    SyncFile,
    Rename(String, String),
    SyncDir(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    SyncDatadir,
    Write,
    SyncFile,
    Rename,
    SyncDir,
}

/// A held step: the seam says it arrived, then waits for the release.
struct Hold {
    step: Step,
    arrived: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

/// [`OsMarkerFs`], recorded, with one injected failure, a hold, or a delay at a step. At each
/// directory sync it records the warnings the node showed then.
#[derive(Default)]
struct Seam {
    ops: Mutex<Vec<Op>>,
    fail_once: Mutex<Option<Step>>,
    hold: Mutex<Option<Hold>>,
    delay: Mutex<Option<(Step, Duration)>>,
    warnings: Mutex<Option<Arc<Warnings>>>,
    warnings_at_sync_dir: Mutex<Vec<String>>,
}

fn name(path: &Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
}

impl Seam {
    fn ops(&self) -> Vec<Op> {
        self.ops.lock().unwrap().clone()
    }

    fn step(&self, step: Step, op: Op) -> io::Result<()> {
        self.ops.lock().unwrap().push(op);
        if let Some((at, delay)) = *self.delay.lock().unwrap()
            && at == step
        {
            std::thread::sleep(delay);
        }
        let hold = self.hold.lock().unwrap().take_if(|h| h.step == step);
        if let Some(hold) = hold {
            hold.arrived.send(()).unwrap();
            hold.release.lock().unwrap().recv().unwrap();
        }
        if self.fail_once.lock().unwrap().take_if(|s| *s == step).is_some() {
            return Err(io::Error::other(format!("injected at {step:?}")));
        }
        Ok(())
    }

    /// Holds `step`'s next call: returns the arrival and the release.
    fn hold_at(&self, step: Step) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (arrived, at) = mpsc::channel();
        let (release, held) = mpsc::channel();
        *self.hold.lock().unwrap() = Some(Hold {
            step,
            arrived,
            release: Mutex::new(held),
        });
        (at, release)
    }
}

impl MarkerFs for Seam {
    fn create_new(&self, path: &Path) -> io::Result<File> {
        let file = OsMarkerFs.create_new(path)?;
        self.ops.lock().unwrap().push(Op::Create(name(path), mode(path)));
        Ok(file)
    }

    fn write(&self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        self.step(Step::Write, Op::Write(bytes.len()))?;
        OsMarkerFs.write(file, bytes)
    }

    fn sync_file(&self, file: &File) -> io::Result<()> {
        self.step(Step::SyncFile, Op::SyncFile)?;
        OsMarkerFs.sync_file(file)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.step(Step::Rename, Op::Rename(name(from), name(to)))?;
        OsMarkerFs.rename(from, to)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        if let Some(w) = &*self.warnings.lock().unwrap() {
            self.warnings_at_sync_dir.lock().unwrap().push(w.get_warnings(false));
        }
        let step = if name(dir) == DIVERGENCE_DIR {
            Step::SyncDir
        } else {
            Step::SyncDatadir
        };
        self.step(step, Op::SyncDir(name(dir)))?;
        OsMarkerFs.sync_dir(dir)
    }
}

/// [`OsBundleFs`] with a set free space, an injected write failure, a failure of the rename
/// into `latest` (a crash between the swap's renames), and a hold at the directory's creation.
#[derive(Default)]
struct BundleSeam {
    free: Mutex<Option<u64>>,
    fail_writes: Mutex<bool>,
    fail_rename_to_latest: Mutex<bool>,
    hold: Mutex<Option<Hold>>,
}

impl BundleFs for BundleSeam {
    fn free_bytes(&self, dir: &Path) -> io::Result<u64> {
        self.free.lock().unwrap().map_or_else(|| OsBundleFs.free_bytes(dir), Ok)
    }

    fn create_dir(&self, path: &Path) -> io::Result<()> {
        OsBundleFs.create_dir(path)?;
        let hold = self.hold.lock().unwrap().take();
        if let Some(hold) = hold {
            hold.arrived.send(()).unwrap();
            hold.release.lock().unwrap().recv().unwrap();
        }
        Ok(())
    }

    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        if *self.fail_writes.lock().unwrap() {
            return Err(io::Error::other("injected bundle write failure"));
        }
        OsBundleFs.write(path, bytes)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if name(to) == "latest" && std::mem::take(&mut *self.fail_rename_to_latest.lock().unwrap())
        {
            return Err(io::Error::other("crashed between the renames"));
        }
        OsBundleFs.rename(from, to)
    }
}

/// A chain whose every block and undo record is stored.
struct StoredChain;

impl BundleChain for StoredChain {
    fn chain_tips(&self) -> String {
        r#"[{"height":5,"hash":"00","branchlen":0,"status":"active"}]"#.to_owned()
    }

    fn block(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        Some(hash.to_string().into_bytes())
    }

    fn undo(&self, _: &BlockHash) -> Option<Vec<u8>> {
        Some(b"undo".to_vec())
    }
}

/// One node's tripwire over a datadir, and what it logged and alerted.
struct Node {
    tripwire: Arc<NodeTripwire>,
    warnings: Arc<Warnings>,
    lines: Arc<Mutex<Vec<String>>>,
    alerts: Arc<Mutex<Vec<String>>>,
}

struct Rig {
    datadir: tempfile::TempDir,
    seam: Arc<Seam>,
    bundles: Arc<BundleSeam>,
    clock: Arc<MockClock>,
    masternode: bool,
}

impl Rig {
    fn new() -> Rig {
        Rig {
            datadir: tempfile::tempdir().unwrap(),
            seam: Arc::default(),
            bundles: Arc::default(),
            clock: Arc::new(MockClock::at(1_700_000_000)),
            masternode: false,
        }
    }

    /// A rig whose datadir has the directory, as a first event or an operator leaves it.
    fn with_dir() -> Rig {
        let rig = Rig::new();
        private_dir().create(rig.dir()).unwrap();
        rig
    }

    fn dir(&self) -> PathBuf {
        self.datadir.path().join(DIVERGENCE_DIR)
    }

    /// A start: init over the datadir.
    fn start(&self) -> Node {
        let (logger, lines) = test_logger();
        let warnings = Arc::new(Warnings::new());
        *self.seam.warnings.lock().unwrap() = Some(Arc::clone(&warnings));
        let tripwire = NodeTripwire::init(TripwireSetup {
            datadir: self.datadir.path().to_owned(),
            logger,
            warnings: Arc::clone(&warnings),
            masternode: self.masternode,
            clock: Arc::clone(&self.clock) as _,
            digest_log: None,
            chain: Some(Arc::new(StoredChain)),
            marker_fs: Arc::clone(&self.seam) as _,
            bundle_fs: Arc::clone(&self.bundles) as _,
        });
        Node {
            tripwire,
            warnings,
            lines,
            alerts: Arc::default(),
        }
    }

    /// The divergence directory's entries, sorted.
    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> =
            fs::read_dir(self.dir()).unwrap().map(|e| name(&e.unwrap().path())).collect();
        names.sort();
        names
    }

    fn markers(&self) -> Vec<String> {
        self.entries()
            .into_iter()
            .filter(|n| n.starts_with("latch-") && n.ends_with(".json"))
            .collect()
    }

    fn bundles(&self) -> Vec<String> {
        self.entries().into_iter().filter(|n| self.dir().join(n).is_dir()).collect()
    }
}

impl Node {
    fn send(&self, event: DivergenceEvent) {
        let alerts = Arc::clone(&self.alerts);
        self.tripwire.divergence(&event, &move |m| alerts.lock().unwrap().push(m.to_owned()));
    }

    fn first(&self, info: DivergenceInfo) {
        self.send(DivergenceEvent::First(info));
        self.tripwire.join_bundles();
    }

    fn realert(&self, info: DivergenceInfo) {
        self.send(DivergenceEvent::Realert(info));
        self.tripwire.join_bundles();
    }

    fn halted(&self) -> bool {
        self.tripwire.signing_halt().halted()
    }

    fn concise(&self) -> String {
        self.warnings.get_warnings(false)
    }

    fn alerts(&self) -> Vec<String> {
        self.alerts.lock().unwrap().clone()
    }

    fn lines_with(&self, text: &str) -> Vec<String> {
        self.lines.lock().unwrap().iter().filter(|l| l.contains(text)).cloned().collect()
    }

    /// V's tripwire as it spawns over this start's restored episodes.
    fn v(&self) -> Tripwire {
        let mut v = Tripwire::armed();
        for info in self.tripwire.restored() {
            v.restore(info);
        }
        v
    }

    /// V's redelivery of a ChainLock on `cl` at monotonic `now`, through this node.
    fn redeliver(&self, v: &mut Tripwire, cl: BlockHash, now: u64) {
        for event in v.redelivery(cl, now) {
            self.send(event);
        }
    }
}

const WARNING: &str = "Warning: This node disagrees with the ChainLocked chain at height";

// ---- the warning slot ----

#[test]
fn a_failed_marker_write_ends_the_warning_not_persisted() {
    let rig = Rig {
        masternode: true,
        ..Rig::new()
    };
    let node = rig.start();
    *rig.seam.fail_once.lock().unwrap() = Some(Step::SyncFile);
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    let text = node.concise();
    assert!(text.starts_with(WARNING), "{text}");
    assert!(text.contains(" governance vote until it restarts; see "), "{text}");
    assert!(text.ends_with(" (latch not persisted)"), "{text}");
    assert!(node.halted());
    assert!(!rig.start().halted(), "nothing on disk to latch from");
}

#[test]
fn only_a_masternodes_warning_says_that_it_signs_nothing_also_after_a_restart() {
    for masternode in [false, true] {
        let rig = Rig {
            masternode,
            ..Rig::new()
        };
        let node = rig.start();
        node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
        let restarted = rig.start();
        for text in [node.concise(), restarted.concise()] {
            assert!(text.starts_with(WARNING), "{text}");
            let halt = "so this masternode signs for no quorum and casts no automatic governance \
                        vote until you acknowledge it; see ";
            assert_eq!(text.contains(halt), masternode, "{text}");
        }
    }
}

// ---- markers ----

/// The marker's file is created 0600 before its first write, then written, synced, renamed and
/// its directory synced, in that order, after the directory is made and the datadir synced.
#[test]
fn a_marker_is_created_0600_written_synced_renamed_then_its_dir_synced() {
    let rig = Rig::new();
    let node = rig.start();
    let datadir = name(rig.datadir.path());
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    let ops = rig.seam.ops();
    let tmp = ".tmp-latch-0-T1-10-aaaaaaaaaaaa".to_owned();
    let marker = "latch-0-T1-10-aaaaaaaaaaaa.json".to_owned();
    assert_eq!(ops[0], Op::SyncDir(datadir));
    assert!(matches!(&ops[1], Op::Create(n, 0o600) if *n == tmp), "{ops:?}");
    assert!(matches!(ops[2], Op::Write(n) if n > 100), "{ops:?}");
    assert_eq!(
        ops[3..],
        [Op::SyncFile, Op::Rename(tmp, marker.clone()), Op::SyncDir(DIVERGENCE_DIR.to_owned())]
    );
    assert_eq!(mode(&rig.dir().join(&marker)), 0o600);
    assert_eq!(mode(&rig.dir()), 0o700);
    assert!(!node.concise().contains("not persisted"));
}

/// A temp name that already exists is a write failure: the file is left as it was.
#[test]
fn an_existing_temp_name_fails_the_marker_write() {
    let rig = Rig::with_dir();
    let node = rig.start();
    let tmp = rig.dir().join(".tmp-latch-0-T1-10-aaaaaaaaaaaa");
    fs::write(&tmp, "someone else's").unwrap();
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    assert!(node.concise().ends_with(" (latch not persisted)"));
    assert_eq!(fs::read_to_string(&tmp).unwrap(), "someone else's");
    assert!(rig.markers().is_empty());
    assert!(!rig.seam.ops().iter().any(|op| matches!(op, Op::Write(_))), "nothing written");
}

/// A failure at the datadir's sync, or after the create, at the write, the sync or the rename,
/// leaves no temp file, and the next episode's marker in the same process is written.
#[test]
fn a_failed_marker_write_removes_its_temp_file_and_the_next_marker_is_written() {
    for step in [Step::SyncDatadir, Step::Write, Step::SyncFile, Step::Rename] {
        let rig = Rig::new();
        let node = rig.start();
        *rig.seam.fail_once.lock().unwrap() = Some(step);
        node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
        assert!(!rig.entries().iter().any(|n| n.starts_with(".tmp-latch-")), "{step:?}");
        assert!(rig.markers().is_empty(), "{step:?}");
        node.first(t1("T1-20-bbbbbbbbbbbb", RejectionStage::Accept, 20, 2));
        assert_eq!(rig.markers(), ["latch-1-T1-20-bbbbbbbbbbbb.json"], "{step:?}");
        let datadir = Op::SyncDir(name(rig.datadir.path()));
        let synced = rig.seam.ops().iter().filter(|op| **op == datadir).count();
        assert_eq!(synced, 2, "{step:?}: the datadir is synced before each marker");
        assert_eq!(
            node.lines_with("was not written").len(),
            1,
            "{step:?}: one error line per process"
        );
    }
}

/// A failed write keeps the latch in memory: the warning, not persisted, after one error line;
/// the episode's later events are its own (bundled), with no further marker I/O.
#[test]
fn a_marker_write_failure_holds_the_latch_in_memory() {
    let rig = Rig::new();
    let node = rig.start();
    *rig.seam.fail_once.lock().unwrap() = Some(Step::Rename);
    let info = t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1);
    node.first(info.clone());
    let ops = rig.seam.ops().len();
    node.realert(info);
    assert_eq!(rig.seam.ops().len(), ops, "no marker I/O after the first event");
    assert_eq!(node.lines_with("ERROR: ChainLock divergence: the latch marker").len(), 1);
    assert!(node.concise().ends_with(" (latch not persisted)"));
    assert_eq!(rig.bundles(), ["10-010101010101-0-1", "10-010101010101-0-2"]);
}

#[test]
fn the_scan_skips_temp_entries() {
    let rig = Rig::new();
    let node = rig.start();
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    let marker = rig.dir().join("latch-0-T1-10-aaaaaaaaaaaa.json");
    fs::rename(&marker, rig.dir().join(".tmp-0-T1-10-aaaaaaaaaaaa.json")).unwrap();
    fs::create_dir(rig.dir().join(".tmp-10-010101010101-0-2")).unwrap();
    let node = rig.start();
    assert_eq!(node.concise(), "");
    assert!(node.tripwire.restored().is_empty());
}

#[test]
fn a_malformed_marker_latches_as_unreadable() {
    let rig = Rig::with_dir();
    fs::write(rig.dir().join("latch-4-T1-10-aaaaaaaaaaaa.json"), "{\"version\":1,").unwrap();
    let node = rig.start();
    assert_eq!(
        node.lines_with("restored, reason unreadable").len(),
        2,
        "the marker's line and the latch's: {:?}",
        node.lines.lock().unwrap()
    );
    assert!(node.concise().contains("(unreadable)"), "{}", node.concise());
    let restored = node.tripwire.restored();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].reason, "unreadable");
    assert!(node.v().tripped().is_some(), "V's latch too");
    assert!(node.halted(), "signing too");
    assert_eq!(rig.markers().len(), 1);
    node.first(t1("T1-20-bbbbbbbbbbbb", RejectionStage::Accept, 20, 2));
    assert!(rig.markers().contains(&"latch-5-T1-20-bbbbbbbbbbbb.json".to_owned()));
}

/// RO-4: a `latch-*.json` name that does not parse is a malformed marker: alone it latches as
/// unreadable; next to a readable marker that one re-arms, and the bad name is logged.
#[test]
fn a_malformed_marker_name_latches_as_unreadable() {
    let rig = Rig::with_dir();
    fs::write(rig.dir().join("latch-5.json"), "").unwrap();
    let node = rig.start();
    assert_eq!(node.lines_with("latch-5.json restored, reason unreadable").len(), 1);
    assert_eq!(node.lines_with("latched from latch-5.json, restored, reason unreadable").len(), 1);
    assert!(node.concise().contains("(unreadable)"), "{}", node.concise());
    let restored = node.tripwire.restored();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].reason, "unreadable");
    assert!(node.v().tripped().is_some(), "V's latch too");
    assert!(node.halted(), "signing too");

    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    fs::write(rig.dir().join("latch-x-T1-20-bbbbbbbbbbbb.json"), "").unwrap();
    let node = rig.start();
    assert_eq!(node.lines_with("latch-x-T1-20-bbbbbbbbbbbb.json restored").len(), 1);
    assert_eq!(node.lines_with("latched from latch-0-T1-10-aaaaaaaaaaaa.json").len(), 1);
    assert!(node.concise().contains("at height 10"), "{}", node.concise());
    let restored = node.tripwire.restored();
    assert_eq!(restored.iter().map(|i| i.height).collect::<Vec<_>>(), [10]);
}

/// Puts a directory's mode back on drop, so its tempdir can be removed.
struct Mode(PathBuf, u32);

impl Drop for Mode {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
    }
}

/// RO-1: a divergence directory that cannot be listed latches as unreadable, with one ERROR
/// line naming it.
#[test]
fn an_unlistable_divergence_dir_latches_as_unreadable() {
    let rig = Rig::new();
    rig.start().first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    let _mode = Mode(rig.dir(), 0o700);
    fs::set_permissions(rig.dir(), fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(rig.dir()).is_ok() {
        eprintln!("skipped: {} is still listable (root?)", rig.dir().display());
        return;
    }
    let node = rig.start();
    let cannot = format!("ERROR: ChainLock divergence: cannot list {}: ", rig.dir().display());
    assert_eq!(node.lines_with(&cannot).len(), 1, "{:?}", node.lines.lock().unwrap());
    let latched = format!("latched from {}, restored, reason unreadable", rig.dir().display());
    assert_eq!(node.lines_with(&latched).len(), 1);
    assert!(node.concise().contains("(unreadable)"), "{}", node.concise());
    let restored = node.tripwire.restored();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].reason, "unreadable");
    assert!(node.v().tripped().is_some(), "V's latch too");
    assert!(node.halted(), "signing too");
}

/// A link whose target is missing, as with a volume that isn't mounted, latches as unreadable: the
/// markers may be there. No marker is written through it, and the target's return clears the latch.
#[test]
fn a_link_without_its_target_latches_as_unreadable() {
    let rig = Rig::new();
    let volume = tempfile::tempdir().unwrap();
    let target = volume.path().join("markers");
    std::os::unix::fs::symlink(&target, rig.dir()).unwrap();
    let node = rig.start();
    assert_eq!(node.lines_with("cannot list").len(), 1);
    assert!(node.concise().contains("(unreadable)"), "{}", node.concise());
    assert!(node.v().tripped().is_some(), "V's latch too");
    assert!(node.halted(), "signing too");
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    assert_eq!(node.lines_with("was not written").len(), 1);
    assert!(!target.exists());

    private_dir().create(&target).unwrap();
    let node = rig.start();
    assert!(!node.halted());
    node.first(t1("T1-20-bbbbbbbbbbbb", RejectionStage::Accept, 20, 2));
    assert_eq!(rig.markers(), ["latch-0-T1-20-bbbbbbbbbbbb.json"]);
}

/// A directory listed only in part writes no marker: its next `seq` could name an acked one, which
/// a rename would replace and its `.ack` then hide.
#[test]
fn a_failed_listing_writes_no_marker() {
    let rig = Rig::new();
    let info = t2("T2-8-dddddddddddd", 12, 5, 4);
    rig.start().first(info.clone());
    let acked = rig.dir().join("latch-0-T2-8-dddddddddddd.json");
    fs::write(rig.dir().join("latch-0-T2-8-dddddddddddd.ack"), "").unwrap();
    let before = fs::read(&acked).unwrap();
    let mode = Mode(rig.dir(), 0o700);
    fs::set_permissions(rig.dir(), fs::Permissions::from_mode(0o300)).unwrap();
    if fs::read_dir(rig.dir()).is_ok() {
        eprintln!("skipped: {} is still listable (root?)", rig.dir().display());
        return;
    }
    let node = rig.start();
    node.first(info);
    drop(mode);
    assert_eq!(fs::read(&acked).unwrap(), before, "the acked marker is not replaced");
    assert_eq!(node.lines_with("was not listed").len(), 1);
    assert_eq!(rig.markers(), ["latch-0-T2-8-dddddddddddd.json"]);
}

/// RO-1 at the listing: a failed listing other than NotFound, or a failed entry, is unreadable
/// and logged; a missing directory has no markers.
#[test]
fn a_failed_listing_or_entry_is_unreadable() {
    let dir = Path::new("/divergence");
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let marker = "latch-3-T1-10-aaaaaaaaaaaa.json".to_owned();
    for (listing, next_seq) in [
        (Err(denied()), 0),
        (Ok(vec![Err(denied())]), 0),
        (Ok(vec![Ok(marker.clone()), Err(denied())]), 4),
    ] {
        let (logger, lines) = test_logger();
        let scan = scan_listing(dir, listing, &logger);
        let lines = lines.lock().unwrap().clone();
        let cannot = lines.iter().filter(|l| l.contains("cannot list /divergence: ")).count();
        assert_eq!(cannot, 1, "{lines:?}");
        assert_eq!(scan.rearm, Some(("/divergence".to_owned(), None, "unreadable".to_owned())));
        assert_eq!(scan.restored.len(), 1);
        assert_eq!(scan.restored[0].reason, "unreadable");
        assert_eq!(scan.next_seq, next_seq);
        assert!(!scan.listed);
    }
    let (logger, lines) = test_logger();
    let scan = scan_listing(dir, Err(io::Error::from(io::ErrorKind::NotFound)), &logger);
    assert_eq!((scan.rearm, scan.restored.len(), scan.next_seq), (None, 0, 0));
    assert!(scan.listed);
    assert!(lines.lock().unwrap().is_empty());
}

/// A readable marker in a listing with a failed entry re-arms, and the failure is still logged.
#[test]
fn a_readable_marker_wins_over_a_failed_entry() {
    let rig = Rig::new();
    rig.start().first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    let (logger, lines) = test_logger();
    let listing = Ok(vec![
        Ok("latch-0-T1-10-aaaaaaaaaaaa.json".to_owned()),
        Err(io::Error::from(io::ErrorKind::PermissionDenied)),
    ]);
    let scan = scan_listing(&rig.dir(), listing, &logger);
    let rearm = scan.rearm.unwrap();
    assert_eq!((rearm.0.as_str(), rearm.1), ("latch-0-T1-10-aaaaaaaaaaaa.json", Some(10)));
    assert_eq!(scan.restored.iter().map(|i| i.height).collect::<Vec<_>>(), [10]);
    assert!(!scan.listed);
    let cannot = lines.lock().unwrap().iter().filter(|l| l.contains("cannot list")).count();
    assert_eq!(cannot, 1);
}

/// Starts without an event leave no directory: Core's test framework removes a copied datadir's
/// entries as files. The first trip makes it 0700, its marker is complete on disk, and a restart is
/// latched from it.
#[test]
fn a_fresh_datadir_gets_its_directory_with_the_first_event_and_a_restart_is_latched() {
    let rig = Rig::new();
    for _ in 0..2 {
        let node = rig.start();
        assert!(!node.halted());
        assert!(node.lines.lock().unwrap().is_empty());
        assert_eq!(fs::read_dir(rig.datadir.path()).unwrap().count(), 0);
    }
    assert!(rig.seam.ops().is_empty());
    let node = rig.start();
    let info = t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1);
    node.first(info.clone());
    assert_eq!(mode(&rig.dir()), 0o700);
    let ops = rig.seam.ops();
    let renamed =
        ops.iter().position(|op| matches!(op, Op::Rename(_, to) if to.starts_with("latch-")));
    let synced = ops.iter().rposition(|op| *op == Op::SyncDir(DIVERGENCE_DIR.to_owned()));
    assert!(renamed.is_some() && renamed < synced, "{ops:?}");
    let warning = node.concise();
    drop(node);
    let node = rig.start();
    assert_eq!(node.concise(), warning, "the warning at startup");
    assert!(node.halted(), "a restart does not resume signing");
    let restored = node.tripwire.restored();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].cl_hash, info.cl_hash);
    assert!(restored[0].restored);
    assert_eq!(node.lines_with("latched from latch-0-T1-10-aaaaaaaaaaaa.json").len(), 1);
}

/// A directory that can't be made leaves the latch in memory, and the next event tries again.
#[test]
fn a_directory_that_cannot_be_made_is_tried_again_at_the_next_event() {
    let rig = Rig::new();
    let node = rig.start();
    fs::write(rig.dir(), "a file").unwrap();
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    assert!(node.halted());
    assert!(node.concise().ends_with(" (latch not persisted)"));
    assert_eq!(node.lines_with("was not written").len(), 1);
    assert!(rig.seam.ops().is_empty(), "{:?}", rig.seam.ops());
    fs::remove_file(rig.dir()).unwrap();
    node.first(t1("T1-20-bbbbbbbbbbbb", RejectionStage::Accept, 20, 2));
    assert_eq!(rig.markers(), ["latch-1-T1-20-bbbbbbbbbbbb.json"]);
}

/// Rev 3.1 ruling 6: a slow fsync holds V's thread once per episode, and later events, re-alerts
/// and joined events do no marker I/O.
#[test]
fn a_slow_fsync_is_one_marker_write_per_episode() {
    let rig = Rig::new();
    let node = Arc::new(rig.start());
    let delay = Duration::from_millis(300);
    *rig.seam.delay.lock().unwrap() = Some((Step::SyncFile, delay));
    let info = t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1);
    let started = Instant::now();
    node.first(info.clone());
    assert!(started.elapsed() >= delay);
    let ops = rig.seam.ops().len();
    *rig.seam.delay.lock().unwrap() = None;
    let (arrived, release) = rig.seam.hold_at(Step::SyncFile);
    let (done, finished) = mpsc::channel();
    let later = {
        let node = Arc::clone(&node);
        std::thread::spawn(move || {
            for _ in 0..3 {
                node.realert(info.clone());
            }
            node.realert(t2("T1-10-aaaaaaaaaaaa", 12, 3, 3));
            node.send(DivergenceEvent::Redelivered(info));
            done.send(()).unwrap();
        })
    };
    loop {
        match finished.recv_timeout(Duration::from_millis(10)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if arrived.try_recv().is_ok() {
                    release.send(()).unwrap();
                    later.join().unwrap();
                    panic!("an event after the first reached the file sync: {:?}", rig.seam.ops());
                }
            }
        }
    }
    later.join().unwrap();
    assert_eq!(
        arrived.try_recv(),
        Err(mpsc::TryRecvError::Empty),
        "no event after the first waits on the fsync"
    );
    assert_eq!(rig.seam.ops().len(), ops, "one marker write");
    assert_eq!(rig.markers().len(), 1);
}

/// Rev 3.2 S4-3: while the sync of the datadir, of the marker's file or of its directory waits,
/// nothing else of the first event has happened; the marker is renamed and its directory synced
/// before the slot is set, and the slot, the alert and the bundle follow.
#[test]
fn the_marker_is_durable_before_the_slot_the_alert_and_the_bundle() {
    for step in [Step::SyncDatadir, Step::SyncFile, Step::SyncDir] {
        let rig = Rig::new();
        let node = Arc::new(rig.start());
        let (arrived, release) = rig.seam.hold_at(step);
        let first = {
            let node = Arc::clone(&node);
            std::thread::spawn(move || {
                node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
            })
        };
        arrived.recv().unwrap();
        assert!(rig.dir().is_dir(), "{step:?}: made before the datadir's sync");
        assert!(node.halted(), "{step:?}: signing has stopped");
        assert_eq!(node.concise(), "", "{step:?}: the slot");
        assert!(node.alerts().is_empty(), "{step:?}: the alert");
        assert!(!rig.entries().iter().any(|n| n.starts_with(".tmp-1")), "{step:?}");
        assert!(rig.bundles().is_empty(), "{step:?}: no bundle writer");
        release.send(()).unwrap();
        first.join().unwrap();
        let ops = rig.seam.ops();
        assert!(matches!(&ops[ops.len() - 2], Op::Rename(_, to) if to.starts_with("latch-")));
        assert_eq!(ops.last(), Some(&Op::SyncDir(DIVERGENCE_DIR.to_owned())));
        assert_eq!(*rig.seam.warnings_at_sync_dir.lock().unwrap().last().unwrap(), "");
        assert!(node.concise().starts_with(WARNING));
        assert_eq!(node.alerts().len(), 1);
        assert_eq!(rig.bundles(), ["10-010101010101-0-1"]);
    }
}

/// Rev 3.2 S4-4: leftover `.tmp-latch-*` files, a planted one and one a process stopped at the
/// fsync barrier left, are gone after the next init, which still re-arms from the complete
/// marker beside them.
#[test]
fn init_removes_leftover_temp_markers_and_still_rearms() {
    let rig = Rig::new();
    let node = Arc::new(rig.start());
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    fs::write(rig.dir().join(".tmp-latch-7-T1-30-cccccccccccc"), "planted").unwrap();
    let (arrived, release) = rig.seam.hold_at(Step::SyncFile);
    let held = {
        let node = Arc::clone(&node);
        std::thread::spawn(move || {
            node.first(t1("T1-20-bbbbbbbbbbbb", RejectionStage::Accept, 20, 2));
        })
    };
    arrived.recv().unwrap();
    assert!(rig.entries().contains(&".tmp-latch-1-T1-20-bbbbbbbbbbbb".to_owned()));
    let restarted = rig.start();
    assert!(!rig.entries().iter().any(|n| n.starts_with(".tmp-latch-")), "{:?}", rig.entries());
    assert_eq!(rig.markers(), ["latch-0-T1-10-aaaaaaaaaaaa.json"]);
    assert!(restarted.concise().starts_with(WARNING));
    assert_eq!(restarted.tripwire.restored().len(), 1);
    release.send(()).unwrap();
    held.join().unwrap();
}

/// BL-1286: init removes the directory of a bundle a stop cut short.
#[test]
fn init_removes_leftover_temp_bundles() {
    let rig = Rig::with_dir();
    for name in [".tmp-10-010101010101-0-1", ".tmp-latest-3"] {
        fs::create_dir(rig.dir().join(name)).unwrap();
        fs::write(rig.dir().join(name).join("info.json"), "cut").unwrap();
    }
    let node = rig.start();
    assert_eq!(rig.entries(), Vec::<String>::new());
    assert_eq!(node.concise(), "");
}

/// BL-1286: a marker name on a FIFO or on a file too large for a marker is an unreadable marker:
/// init returns, logs it and re-arms.
#[test]
fn a_fifo_or_an_oversized_marker_is_unreadable() {
    let name = "latch-0-T1-10-aaaaaaaaaaaa.json";
    for fifo in [true, false] {
        let rig = Arc::new(Rig::new());
        let node = rig.start();
        node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
        let path = rig.dir().join(name);
        if fifo {
            fs::remove_file(&path).unwrap();
            assert!(std::process::Command::new("mkfifo").arg(&path).status().unwrap().success());
        } else {
            let mut marker = fs::read(&path).unwrap();
            marker.resize(usize::try_from(MARKER_MAX_BYTES).unwrap() + 1, b' ');
            fs::write(&path, marker).unwrap();
        }
        let (done, started) = mpsc::channel();
        let starting = Arc::clone(&rig);
        std::thread::spawn(move || {
            let node = starting.start();
            let unreadable = node.lines_with(&format!("{name} restored, reason unreadable")).len();
            let _ = done.send((unreadable, node.concise()));
        });
        let (unreadable, warning) =
            started.recv_timeout(Duration::from_secs(20)).expect("the start returned");
        assert_eq!(unreadable, 1, "fifo: {fifo}");
        assert!(warning.contains("(unreadable)"), "fifo: {fifo}: {warning}");
    }
}

/// Rev 3.1 ruling 8: the scan re-arms from the smallest (first_event_unix, seq, file name), and
/// the next seq is past the largest found.
#[test]
fn two_markers_rearm_from_the_oldest() {
    for (early_seq, late_seq, same_time) in [(5, 2, false), (2, 5, true)] {
        let rig = Rig::new();
        let node = rig.start();
        let late = t1("T1-20-bbbbbbbbbbbb", RejectionStage::Accept, 20, 2);
        let early = t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1);
        node.tripwire.next_seq.store(late_seq, Ordering::SeqCst);
        rig.clock.set_mocktime(if same_time {
            1_700_000_000
        } else {
            1_700_000_500
        });
        node.first(late);
        node.tripwire.next_seq.store(early_seq, Ordering::SeqCst);
        rig.clock.set_mocktime(1_700_000_000);
        node.first(early.clone());
        let node = rig.start();
        let restored = node.tripwire.restored();
        assert_eq!(restored[0].episode, early.episode, "same time: {same_time}");
        assert_eq!(restored.len(), 2);
        assert!(node.concise().contains("at height 10"), "{}", node.concise());
        node.first(t1("T1-30-cccccccccccc", RejectionStage::Accept, 30, 3));
        let next = format!("latch-{}-T1-30-cccccccccccc.json", early_seq.max(late_seq) + 1);
        assert!(rig.markers().contains(&next), "{:?}", rig.markers());
    }
}

// ---- bundles ----

#[test]
fn bundles_are_0700_and_rewrites_are_idempotent() {
    let rig = Rig::new();
    let node = rig.start();
    let info = t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1);
    node.first(info.clone());
    let dir = rig.dir().join("10-010101010101-0-1");
    assert_eq!(mode(&dir), 0o700);
    let before = fs::read(dir.join("info.json")).unwrap();
    let mut other = info;
    other.reason = "another".to_owned();
    node.tripwire.bundles.write(&other, Slot::Numbered(1));
    assert_eq!(fs::read(dir.join("info.json")).unwrap(), before, "the complete one is kept");
    assert_eq!(rig.bundles(), ["10-010101010101-0-1"]);
    assert_eq!(node.lines_with("bundle 10-010101010101-0-1 for T1-10-aaaaaaaaaaaa kept").len(), 1);
}

/// Below the floor no bundle is written, and logged; the marker ignores the floor, and a
/// restart is latched (r4).
#[test]
fn the_disk_floor_skips_the_bundle_not_the_marker() {
    let rig = Rig::new();
    *rig.bundles.free.lock().unwrap() = Some(BUNDLE_FLOOR - 1);
    let node = rig.start();
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    assert!(rig.bundles().is_empty());
    assert_eq!(node.lines_with("under the floor").len(), 1);
    assert_eq!(rig.markers().len(), 1);
    assert!(rig.start().concise().starts_with(WARNING), "r4: still latched");
}

#[test]
fn an_episode_keeps_three_bundles_and_a_latest() {
    let rig = Rig::new();
    let node = rig.start();
    let info = t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1);
    node.first(info.clone());
    for n in 0..5 {
        let mut later = info.clone();
        later.reason = format!("event {n}");
        node.realert(later);
    }
    let names = ["10-010101010101-0-1", "10-010101010101-0-2", "10-010101010101-0-3", "latest"];
    assert_eq!(rig.bundles(), names);
    let reason = fs::read_to_string(rig.dir().join("latest/reason.txt")).unwrap();
    assert_eq!(reason, "event 4\n");
}

/// A crash between `latest/`'s renames leaves `latest/` missing at most; the next swap clears
/// the leftover and writes it.
#[test]
fn a_crash_between_the_latest_renames_leaves_at_most_a_missing_latest() {
    let rig = Rig::new();
    let node = rig.start();
    let info = t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1);
    node.first(info.clone());
    for _ in 0..3 {
        node.realert(info.clone());
    }
    assert!(rig.dir().join("latest").is_dir());
    *rig.bundles.fail_rename_to_latest.lock().unwrap() = true;
    node.realert(info.clone());
    assert!(!rig.dir().join("latest").exists());
    assert!(rig.entries().iter().any(|n| n.starts_with(".old-latest-")), "{:?}", rig.entries());
    let mut last = info;
    last.reason = "after the crash".to_owned();
    node.realert(last);
    assert!(!rig.entries().iter().any(|n| n.starts_with(".old-latest-")), "{:?}", rig.entries());
    let reason = fs::read_to_string(rig.dir().join("latest/reason.txt")).unwrap();
    assert_eq!(reason, "after the crash\n");
}

/// Ruling 11: Connect and a stored T2 block keep `block.dat` and `undo.dat`; Accept and Check
/// keep neither, as Core stores no data for them.
#[test]
fn bundles_keep_block_data_per_stage() {
    let rig = Rig::new();
    let node = rig.start();
    let stages = [
        (Some(RejectionStage::Connect), true),
        (Some(RejectionStage::Accept), false),
        (Some(RejectionStage::Check), false),
        (None, true),
    ];
    for (n, (stage, data)) in stages.into_iter().enumerate() {
        let n = u8::try_from(n).unwrap();
        let mut info = match stage {
            Some(stage) => t1(&format!("T1-1{n}-x"), stage, 10 + u32::from(n), n + 1),
            None => t2(&format!("T2-1{n}-x"), 10 + u32::from(n), n + 1, n + 1),
        };
        info.reason = format!("{stage:?}");
        node.first(info.clone());
        info.seq = u64::from(n);
        let dir = rig.dir().join(bundle_name(&info, 1));
        for file in ["info.json", "clsig.hex", "reason.txt", "chaintips.json"] {
            assert!(dir.join(file).is_file(), "{stage:?}: {file}");
        }
        assert_eq!(dir.join("block.dat").exists(), data, "{stage:?}");
        assert_eq!(dir.join("undo.dat").exists(), data, "{stage:?}");
        let json = fs::read_to_string(dir.join("info.json")).unwrap();
        let stage_field = stage.map_or("null".to_owned(), |s| format!("\"{s}\""));
        assert!(json.contains(&format!("\"stage\":{stage_field}")), "{json}");
        assert_eq!(fs::read_to_string(dir.join("clsig.hex")).unwrap(), hex(&info.clsig));
    }
}

#[test]
fn a_bundle_holds_the_digest_logs_tail() {
    let rig = Rig::new();
    let log = rig.datadir.path().join("digest.jsonl");
    let lines: String = (0..250).map(|n| format!("{{\"n\":{n}}}\n")).collect();
    fs::write(&log, lines).unwrap();
    let (logger, _) = test_logger();
    let tripwire = NodeTripwire::init(TripwireSetup {
        datadir: rig.datadir.path().to_owned(),
        logger,
        warnings: Arc::default(),
        masternode: false,
        clock: Arc::clone(&rig.clock) as _,
        digest_log: Some(log),
        chain: None,
        marker_fs: Arc::new(OsMarkerFs),
        bundle_fs: Arc::new(OsBundleFs),
    });
    let info = t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1);
    tripwire.divergence(&DivergenceEvent::First(info.clone()), &|_| {});
    tripwire.join_bundles();
    let tail = fs::read_to_string(rig.dir().join(bundle_name(&info, 1)).join("digest-tail.jsonl"));
    let tail = tail.unwrap();
    assert_eq!(tail.lines().count(), 200);
    assert_eq!(tail.lines().next(), Some("{\"n\":50}"));
}

// ---- restarts ----

/// (r1) A restart without redelivery is latched from the marker, the warning shown at startup.
#[test]
fn r1_a_restart_without_redelivery_is_latched() {
    let rig = Rig::new();
    let node = rig.start();
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Accept, 10, 1));
    let warning = node.concise();
    drop(node);
    let node = rig.start();
    assert_eq!(node.concise(), warning);
    assert!(node.v().tripped().is_some_and(|i| i.restored));
}

/// (r2) For the Accept and the Connect plant: the ChainLock redelivered after a restart alerts
/// exactly once, long before T2's deadline, with no new marker and no new bundle.
#[test]
fn r2_a_redelivery_after_a_restart_alerts_once() {
    for stage in [RejectionStage::Accept, RejectionStage::Connect] {
        let rig = Rig::new();
        let node = rig.start();
        let info = t1("T1-10-aaaaaaaaaaaa", stage, 10, 1);
        node.first(info.clone());
        let (markers, bundles) = (rig.markers(), rig.bundles());
        drop(node);
        let node = rig.start();
        let mut v = node.v();
        node.redeliver(&mut v, info.cl_hash, 5);
        node.redeliver(&mut v, info.cl_hash, 6);
        node.tripwire.join_bundles();
        assert_eq!(node.alerts().len(), 1, "{stage:?}: {:?}", node.alerts());
        assert_eq!(node.lines_with("seen again").len(), 1, "{stage:?}");
        assert_eq!((rig.markers(), rig.bundles()), (markers, bundles), "{stage:?}");
    }
}

/// (r8) A T2 trip whose onset ChainLock is not its best's: the marker keeps `onset_cl`, the
/// restart restores it, and a ChainLock on the onset block alone alerts once, no new marker.
#[test]
fn r8_the_onset_chainlock_round_trips() {
    let rig = Rig::new();
    let node = rig.start();
    let info = t2("T2-8-dddddddddddd", 12, 5, 4);
    assert_ne!(info.onset_cl, Some(info.cl_hash));
    node.first(info.clone());
    let marker = fs::read_to_string(rig.dir().join(&rig.markers()[0])).unwrap();
    assert!(marker.contains(&format!("\"onset_cl\":\"{}\"", hash(4))), "{marker}");
    drop(node);
    let node = rig.start();
    assert_eq!(node.tripwire.restored()[0].onset_cl, info.onset_cl);
    let markers = rig.markers();
    let mut v = node.v();
    node.redeliver(&mut v, hash(4), 1);
    assert_eq!(node.alerts().len(), 1);
    assert_eq!(rig.markers(), markers);
}

/// (r3) An acknowledged marker is not re-armed.
#[test]
fn r3_an_acked_marker_is_not_rearmed() {
    let rig = Rig::new();
    let node = rig.start();
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    fs::write(rig.dir().join("latch-0-T1-10-aaaaaaaaaaaa.ack"), "").unwrap();
    let node = rig.start();
    assert_eq!(node.concise(), "");
    assert!(node.tripwire.restored().is_empty());
    assert!(!node.halted(), "signing resumes");
}

/// (r7) After an ack, the same stuck tip re-trips with the same episode text: a new marker with
/// a larger seq, from which the next restart is latched while the acked one stays skipped.
#[test]
fn r7_an_acked_episode_re_trips_into_a_new_marker() {
    let rig = Rig::new();
    let info = t2("T2-8-dddddddddddd", 12, 5, 4);
    rig.start().first(info.clone());
    fs::write(rig.dir().join("latch-0-T2-8-dddddddddddd.ack"), "").unwrap();
    let node = rig.start();
    assert_eq!(node.concise(), "");
    node.first(info.clone());
    assert_eq!(rig.markers(), ["latch-0-T2-8-dddddddddddd.json", "latch-1-T2-8-dddddddddddd.json"]);
    let node = rig.start();
    assert!(node.concise().starts_with(WARNING));
    let restored = node.tripwire.restored();
    assert_eq!(restored.iter().map(|i| i.seq).collect::<Vec<_>>(), [1]);
}

/// RO-2 in r7's flow: the acked episode's bundles stay as they are, and the re-trip writes its
/// own under its new seq, its re-alert's bundle too.
#[test]
fn r7_a_re_trip_writes_its_own_bundles_under_its_seq() {
    let rig = Rig::new();
    let info = t2("T2-8-dddddddddddd", 12, 5, 4);
    let node = rig.start();
    node.first(info.clone());
    node.realert(info.clone());
    node.realert(info.clone());
    drop(node);
    let acked = ["12-050505050505-0-1", "12-050505050505-0-2", "12-050505050505-0-3"];
    assert_eq!(rig.bundles(), acked);
    let before: Vec<Vec<u8>> =
        acked.iter().map(|b| fs::read(rig.dir().join(b).join("info.json")).unwrap()).collect();
    fs::write(rig.dir().join("latch-0-T2-8-dddddddddddd.ack"), "").unwrap();
    rig.clock.set_mocktime(1_700_003_600);
    let node = rig.start();
    node.first(info.clone());
    node.realert(info);
    assert!(node.lines_with("kept").is_empty(), "{:?}", node.lines.lock().unwrap());
    let own = ["12-050505050505-1-1", "12-050505050505-1-2"];
    assert_eq!(rig.bundles(), [&acked[..], &own[..]].concat());
    let after: Vec<Vec<u8>> =
        acked.iter().map(|b| fs::read(rig.dir().join(b).join("info.json")).unwrap()).collect();
    assert_eq!(after, before, "the acked episode's bundles are untouched");
    for bundle in own {
        let info = parse_marker(&fs::read(rig.dir().join(bundle).join("info.json")).unwrap());
        let info = info.unwrap();
        assert_eq!((info.seq, info.first_event_unix), (1, 1_700_003_600), "{bundle}");
    }
}

/// (r5) A failed bundle writer leaves the restart latched.
#[test]
fn r5_a_failed_bundle_leaves_the_restart_latched() {
    let rig = Rig::new();
    *rig.bundles.fail_writes.lock().unwrap() = true;
    let node = rig.start();
    node.first(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1));
    assert!(rig.bundles().is_empty(), "{:?}", rig.entries());
    assert_eq!(node.lines_with("not written: injected bundle write failure").len(), 1);
    assert!(rig.start().concise().starts_with(WARNING));
}

/// (r6) A shutdown while the bundle writer is held leaves the restart latched, its `.tmp-*`
/// directory ignored.
#[test]
fn r6_a_held_bundle_writer_at_shutdown_leaves_the_restart_latched() {
    let rig = Rig::new();
    let (arrived, release) = {
        let (arrived, at) = mpsc::channel();
        let (release, held) = mpsc::channel();
        *rig.bundles.hold.lock().unwrap() = Some(Hold {
            step: Step::Write,
            arrived,
            release: Mutex::new(held),
        });
        (at, release)
    };
    let node = rig.start();
    node.send(DivergenceEvent::First(t1("T1-10-aaaaaaaaaaaa", RejectionStage::Connect, 10, 1)));
    arrived.recv().unwrap();
    let spawned = std::mem::take(&mut *node.tripwire.spawned.lock().unwrap());
    drop(node);
    assert!(rig.entries().contains(&".tmp-10-010101010101-0-1".to_owned()));
    let restarted = rig.start();
    assert!(restarted.concise().starts_with(WARNING));
    assert_eq!(restarted.tripwire.restored().len(), 1);
    release.send(()).unwrap();
    for handle in spawned {
        handle.join().unwrap();
    }
}
