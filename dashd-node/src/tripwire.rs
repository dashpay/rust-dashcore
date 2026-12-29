//! The node's half of V's ChainLock divergence tripwire (US-NODE-22): each
//! [`DivergenceEvent`] V emits becomes a durable latch marker, the warning slot, `-alertnotify`
//! and evidence bundles under `<datadir>/divergence/`; the markers left there re-arm the latch at
//! the next start.
//!
//! - **Marker.** An episode's first event writes `latch-<seq>-<episode>.json` synchronously on
//!   V's thread, before the slot, the alert or the bundle: a `.tmp-latch-*` file created
//!   exclusively with mode 0600, written, synced, renamed, then the directory synced. The
//!   directory itself is made 0700, and the datadir synced, just before: a node without an event
//!   has none. A failed step keeps the latch in memory and ends the warning with
//!   ` (latch not persisted)`.
//! - **Bundles.** Off V, on a detached thread: the first three of an episode in
//!   `<h>-<hash12>-<seq>-<n>/` under the episode's marker seq, later ones in `latest/`, each built
//!   in a `.tmp-*` directory and renamed. None below [`BUNDLE_FLOOR`] free on the datadir.
//! - **Signing.** An active masternode signs as a quorum member (ChainLocks, InstantSend, EHF and
//!   Platform's requests) until the first event or a re-armed marker sets [`SigningHalt`], before
//!   the marker is written. It also stops the superblock triggers and funding votes the masternode
//!   makes by itself. Nothing in the process clears it. DKG, mnauth and CoinJoin signatures go on,
//!   and so do votes the operator orders and the sending of a share made before the event.
//! - **Restart.** Before V starts, [`NodeTripwire::init`] drops leftover `.tmp-*` files and
//!   directories and scans the markers: the oldest un-acked one sets the warning, and every
//!   readable one reaches V's tripwire through
//!   [`UiNotifications::restored_divergences`](dashd_chainstate::chain::UiNotifications::restored_divergences).
//!   An operator clears a marker with a sibling `latch-<seq>-<episode>.ack` and a restart.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use dash_args::univalue::SettingsValue as UniValue;
use dash_clock::Clock;
use dash_primitives::BlockHash;
use dashd_chainstate::chain::{DivergenceEvent, DivergenceInfo, DivergenceKind, RejectionStage};
use dashd_rpc::blockchain::NodeChain;

use crate::logging::Logger;
use crate::warnings::Warnings;

/// `<datadir>/divergence`.
pub const DIVERGENCE_DIR: &str = "divergence";
/// No bundle is written with less than this free on the datadir's filesystem.
pub const BUNDLE_FLOOR: u64 = 2 << 30;
/// An episode's numbered bundles; later events replace `latest/`.
const NUMBERED_BUNDLES: u64 = 3;
const DIGEST_TAIL_LINES: usize = 200;
/// The most of `-statedigestlog`'s end read for its tail.
const DIGEST_TAIL_BYTES: u64 = 4 << 20;
const MARKER_VERSION: i64 = 1;
/// A marker is a few hundred bytes; a larger file is not read.
const MARKER_MAX_BYTES: u64 = 64 << 10;
const NOT_PERSISTED: &str = " (latch not persisted)";
const SIGNS_NOTHING: &str =
    ", so this masternode signs for no quorum and casts no automatic governance vote until ";
const UNREADABLE: &str = "unreadable";

/// The marker's file operations, which tests fault, delay and record.
pub trait MarkerFs: Send + Sync {
    /// `O_CREAT|O_EXCL` with mode 0600, before any byte is written.
    fn create_new(&self, path: &Path) -> io::Result<File>;
    fn write(&self, file: &mut File, bytes: &[u8]) -> io::Result<()>;
    fn sync_file(&self, file: &File) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;
}

/// [`MarkerFs`] on the OS's files.
pub struct OsMarkerFs;

impl MarkerFs for OsMarkerFs {
    fn create_new(&self, path: &Path) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path)
    }

    fn write(&self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)
    }

    fn sync_file(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        sync_dir(dir)
    }
}

/// The bundle writer's file operations and free-space read, which tests fault and hold.
pub trait BundleFs: Send + Sync {
    fn free_bytes(&self, dir: &Path) -> io::Result<u64>;
    /// A directory with mode 0700.
    fn create_dir(&self, path: &Path) -> io::Result<()>;
    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
}

/// [`BundleFs`] on the OS's files.
pub struct OsBundleFs;

impl BundleFs for OsBundleFs {
    fn free_bytes(&self, dir: &Path) -> io::Result<u64> {
        dashd_store::flatfile::available_space(dir)
    }

    fn create_dir(&self, path: &Path) -> io::Result<()> {
        private_dir().create(path)
    }

    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        fs::write(path, bytes)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }
}

/// What a bundle reads of the chain, off V's thread.
pub trait BundleChain: Send + Sync {
    /// `getchaintips`' tips as a JSON array.
    fn chain_tips(&self) -> String;
    /// The stored block's serialization, if its data is stored.
    fn block(&self, hash: &BlockHash) -> Option<Vec<u8>>;
    /// The block's undo record, if one is stored.
    fn undo(&self, hash: &BlockHash) -> Option<Vec<u8>>;
}

/// The RPC commands' chain: no reads before the chainstate loads or after shutdown.
impl<T: NodeChain + ?Sized> BundleChain for T {
    fn chain_tips(&self) -> String {
        let mut tips = UniValue::new_array();
        for tip in self.chainman().map(|c| c.chain_tips()).unwrap_or_default() {
            let mut o = UniValue::new_object();
            o.push_kv_end("height", i64::from(tip.height).into());
            o.push_kv_end("hash", tip.hash.to_string().into());
            o.push_kv_end("branchlen", i64::from(tip.branchlen).into());
            o.push_kv_end("status", tip.status.into());
            tips.push_back(o);
        }
        tips.write()
    }

    fn block(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        let (_, block) = self.chainman()?.read_block(hash).ok()?;
        Some(dash_consensus::CoreSerialize::core_serialize(&*block))
    }

    fn undo(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        let undo = self.chainman()?.read_undo(hash).ok()?;
        let mut bytes = Vec::with_capacity(undo.serialized_size());
        undo.write(&mut bytes);
        Some(bytes)
    }
}

/// [`NodeTripwire::init`]'s inputs.
pub struct TripwireSetup {
    /// The network's data directory, which holds [`DIVERGENCE_DIR`].
    pub datadir: PathBuf,
    pub logger: Arc<Logger>,
    pub warnings: Arc<Warnings>,
    /// Whether the node has an operator key, so its warning tells of the signing halt.
    pub masternode: bool,
    /// The node clock: a marker's `first_event_unix`.
    pub clock: Arc<dyn Clock>,
    /// `-statedigestlog`, whose tail a bundle keeps.
    pub digest_log: Option<PathBuf>,
    pub chain: Option<Arc<dyn BundleChain>>,
    pub marker_fs: Arc<dyn MarkerFs>,
    pub bundle_fs: Arc<dyn BundleFs>,
}

/// The bundles an episode of this process has written.
#[derive(Debug)]
struct EpisodeBundles {
    kind: DivergenceKind,
    seq: u64,
    first_event_unix: i64,
    written: u64,
}

#[derive(Default)]
struct State {
    episodes: HashMap<String, EpisodeBundles>,
    marker_failure_logged: bool,
}

/// Where a bundle goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Numbered(u64),
    Latest,
}

/// Whether the tripwire has stopped this node's quorum signing and its own governance votes.
/// Clones share the state.
#[derive(Clone, Debug, Default)]
pub struct SigningHalt(Arc<AtomicBool>);

impl SigningHalt {
    pub fn halted(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub(crate) fn halt(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// The node's divergence sink: V's thread calls [`NodeTripwire::divergence`].
pub struct NodeTripwire {
    dir: PathBuf,
    /// Whether the scan saw every entry: else the next `seq` is unknown and no marker is written.
    listed: bool,
    logger: Arc<Logger>,
    warnings: Arc<Warnings>,
    masternode: bool,
    clock: Arc<dyn Clock>,
    marker_fs: Arc<dyn MarkerFs>,
    bundles: Arc<Bundles>,
    next_seq: AtomicU64,
    restored: Vec<DivergenceInfo>,
    signing: SigningHalt,
    state: Mutex<State>,
    #[cfg(test)]
    spawned: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

/// The bundle writer's side, shared with its threads.
struct Bundles {
    dir: PathBuf,
    datadir: PathBuf,
    logger: Arc<Logger>,
    fs: Arc<dyn BundleFs>,
    chain: Option<Arc<dyn BundleChain>>,
    digest_log: Option<PathBuf>,
    /// One `latest/` swap at a time; its value numbers the `.old-latest-<n>` and `.tmp-latest-<n>`
    /// directories.
    latest: Mutex<u64>,
}

impl NodeTripwire {
    /// At init, before V starts: leftover `.tmp-*` entries of `<datadir>/divergence` removed, then
    /// the marker scan. A missing directory has no markers and is not made here.
    pub fn init(setup: TripwireSetup) -> Arc<NodeTripwire> {
        let dir = setup.datadir.join(DIVERGENCE_DIR);
        let logger = setup.logger;
        let scan = scan(&dir, &logger);
        let tripwire = NodeTripwire {
            bundles: Arc::new(Bundles {
                dir: dir.clone(),
                datadir: setup.datadir,
                logger: Arc::clone(&logger),
                fs: setup.bundle_fs,
                chain: setup.chain,
                digest_log: setup.digest_log,
                latest: Mutex::new(0),
            }),
            dir,
            listed: scan.listed,
            logger,
            warnings: setup.warnings,
            masternode: setup.masternode,
            clock: setup.clock,
            marker_fs: setup.marker_fs,
            next_seq: AtomicU64::new(scan.next_seq),
            restored: scan.restored,
            signing: SigningHalt::default(),
            state: Mutex::default(),
            #[cfg(test)]
            spawned: Mutex::default(),
        };
        tripwire.rearm(scan.rearm);
        Arc::new(tripwire)
    }

    /// The restored episodes for V's tripwire, oldest first.
    pub fn restored(&self) -> Vec<DivergenceInfo> {
        self.restored.clone()
    }

    /// The hold on quorum signing, set from the first event or a re-armed marker on.
    pub fn signing_halt(&self) -> SigningHalt {
        self.signing.clone()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The scan's latch: the warning and one error line.
    fn rearm(&self, rearm: Option<(String, Option<u32>, String)>) {
        let Some((file, height, reason)) = rearm else {
            return;
        };
        self.signing.halt();
        self.logger.log_printf(&format!(
            "ERROR: ChainLock divergence: latched from {file}, restored, reason {reason}\n"
        ));
        self.warnings.set_tripwire(&self.warning_text(height, &reason, true));
    }

    /// The warning: the event's height and reason, a masternode's halt, and where the evidence is.
    fn warning_text(&self, height: Option<u32>, reason: &str, persisted: bool) -> String {
        let at = height.map_or_else(String::new, |h| format!(" at height {h}"));
        format!(
            "Warning: This node disagrees with the ChainLocked chain{at} ({reason}). Its chain may \
             be wrong{}; see {}/.{}",
            match (self.masternode, persisted) {
                (true, true) => format!("{SIGNS_NOTHING}you acknowledge it"),
                (true, false) => format!("{SIGNS_NOTHING}it restarts"),
                (false, _) => String::new(),
            },
            self.dir.display(),
            if persisted {
                ""
            } else {
                NOT_PERSISTED
            }
        )
    }

    /// V's event, on V's thread. `alert` is `-alertnotify`'s detached command.
    pub fn divergence(&self, event: &DivergenceEvent, alert: &dyn Fn(&str)) {
        match event {
            DivergenceEvent::First(info) => self.first(info.clone(), alert),
            DivergenceEvent::Realert(info) => {
                let text = describe(info);
                self.logger.log_printf(&format!("ERROR: ChainLock divergence continues: {text}\n"));
                alert(&format!("ChainLock divergence continues: {text}"));
                if let Some((info, slot)) = self.next_bundle(info) {
                    self.spawn_bundle(info, slot);
                }
            }
            DivergenceEvent::Redelivered(info) => {
                let text = describe(info);
                self.logger.log_printf(&format!(
                    "ERROR: ChainLock divergence: a restored episode's ChainLock was seen again: \
                     {text}\n"
                ));
                alert(&format!("ChainLock divergence redelivered: {text}"));
            }
        }
    }

    /// An episode's first event: signing stops, then the marker, the warning, the alert and the
    /// bundle.
    fn first(&self, mut info: DivergenceInfo, alert: &dyn Fn(&str)) {
        self.signing.halt();
        let persisted = self.write_marker(&mut info);
        self.state().episodes.insert(
            info.episode.clone(),
            EpisodeBundles {
                kind: info.kind,
                seq: info.seq,
                first_event_unix: info.first_event_unix,
                written: 1,
            },
        );
        self.logger.log_printf(&format!("ERROR: ChainLock divergence: {}\n", describe(&info)));
        let text = self.warning_text(Some(info.height), &info.reason, persisted);
        self.warnings.set_tripwire(&text);
        alert(&text);
        self.spawn_bundle(info, Slot::Numbered(1));
    }

    /// A later event's bundle, under the episode's `seq` and `first_event_unix`: none for a
    /// restored episode (not in the map) or a joined event of another kind, the next numbered
    /// one, then `latest/`.
    fn next_bundle(&self, info: &DivergenceInfo) -> Option<(DivergenceInfo, Slot)> {
        let mut state = self.state();
        let episode = state.episodes.get_mut(&info.episode)?;
        if episode.kind != info.kind {
            return None;
        }
        episode.written += 1;
        let slot = match episode.written {
            n if n <= NUMBERED_BUNDLES => Slot::Numbered(n),
            _ => Slot::Latest,
        };
        let info = DivergenceInfo {
            seq: episode.seq,
            first_event_unix: episode.first_event_unix,
            ..info.clone()
        };
        Some((info, slot))
    }

    /// The marker, synchronously: whether it is durable. Every attempt takes a `seq`.
    fn write_marker(&self, info: &mut DivergenceInfo) -> bool {
        info.seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        info.first_event_unix = self.clock.node_now().0;
        let written = if self.listed {
            self.prepare_dir().and_then(|()| self.try_write_marker(info))
        } else {
            Err(io::Error::other(format!("{} was not listed", self.dir.display())))
        };
        let Err(e) = written else {
            return true;
        };
        let mut state = self.state();
        if !std::mem::replace(&mut state.marker_failure_logged, true) {
            self.logger.log_printf(&format!(
                "ERROR: ChainLock divergence: the latch marker for {} was not written: {e}\n",
                info.episode
            ));
        }
        false
    }

    /// `<datadir>/divergence`, made 0700 unless it exists, and `<datadir>` synced.
    fn prepare_dir(&self) -> io::Result<()> {
        match private_dir().create(&self.dir) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && self.dir.is_dir() => {}
            made => made?,
        }
        self.marker_fs.sync_dir(&self.bundles.datadir)
    }

    fn try_write_marker(&self, info: &DivergenceInfo) -> io::Result<()> {
        let marker = &*self.marker_fs;
        let tmp = self.dir.join(format!(".tmp-latch-{}-{}", info.seq, info.episode));
        let path = self.dir.join(marker_name(info.seq, &info.episode));
        let mut file = marker.create_new(&tmp)?;
        let written = marker
            .write(&mut file, marker_json(info).as_bytes())
            .and_then(|()| marker.sync_file(&file))
            .and_then(|()| {
                drop(file);
                marker.rename(&tmp, &path)
            });
        if let Err(e) = written {
            if let Err(removed) = fs::remove_file(&tmp) {
                self.logger.log_printf(&format!(
                    "ChainLock divergence: cannot remove {}: {removed}\n",
                    tmp.display()
                ));
            }
            return Err(e);
        }
        marker.sync_dir(&self.dir)
    }

    fn spawn_bundle(&self, info: DivergenceInfo, slot: Slot) {
        let bundles = Arc::clone(&self.bundles);
        let spawned = std::thread::Builder::new()
            .name("divergence".to_owned())
            .spawn(move || bundles.write(&info, slot));
        match spawned {
            #[cfg(test)]
            Ok(handle) => self.spawned.lock().unwrap_or_else(PoisonError::into_inner).push(handle),
            #[cfg(not(test))]
            Ok(_) => {}
            Err(e) => self.logger.log_printf(&format!(
                "ChainLock divergence: the bundle writer did not start: {e}\n"
            )),
        }
    }

    /// Waits for every bundle writer started so far.
    #[cfg(all(test, unix))]
    fn join_bundles(&self) {
        let handles = std::mem::take(&mut *self.spawned.lock().unwrap());
        for handle in handles {
            handle.join().unwrap();
        }
    }
}

impl Bundles {
    /// One bundle; a failure logs and leaves no complete directory.
    fn write(&self, info: &DivergenceInfo, slot: Slot) {
        let name = match slot {
            Slot::Numbered(n) => bundle_name(info, n),
            Slot::Latest => "latest".to_owned(),
        };
        match self.fs.free_bytes(&self.datadir) {
            Ok(free) if free < BUNDLE_FLOOR => {
                self.logger.log_printf(&format!(
                    "ChainLock divergence: no bundle {name} for {}: {free} bytes free on the \
                     datadir, under the floor of {BUNDLE_FLOOR}\n",
                    info.episode
                ));
                return;
            }
            Ok(_) => {}
            Err(e) => {
                self.logger.log_printf(&format!(
                    "ChainLock divergence: no bundle {name}: the free space is unknown: {e}\n"
                ));
                return;
            }
        }
        let written = match slot {
            Slot::Numbered(_) if self.dir.join(&name).is_dir() => {
                self.logger.log_printf(&format!(
                    "ChainLock divergence: bundle {name} for {} kept: it exists\n",
                    info.episode
                ));
                Ok(())
            }
            Slot::Numbered(_) => {
                let tmp = self.dir.join(format!(".tmp-{name}"));
                self.fill(&tmp, info).and_then(|()| self.fs.rename(&tmp, &self.dir.join(&name)))
            }
            Slot::Latest => self.write_latest(info),
        };
        if let Err(e) = written {
            self.logger.log_printf(&format!(
                "ERROR: ChainLock divergence: bundle {name} for {} not written: {e}\n",
                info.episode
            ));
        }
    }

    /// `latest/`, replaced without renaming onto a non-empty directory: leftover `.old-latest-*`
    /// removed, `latest` to `.old-latest-<n>`, the new one to `latest`, the old one removed. A
    /// crash between the renames leaves at most a missing `latest/`.
    fn write_latest(&self, info: &DivergenceInfo) -> io::Result<()> {
        let mut n = self.latest.lock().unwrap_or_else(PoisonError::into_inner);
        *n += 1;
        let tmp = self.dir.join(format!(".tmp-latest-{n}"));
        self.fill(&tmp, info)?;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with(".old-latest-") {
                fs::remove_dir_all(entry.path())?;
            }
        }
        let (latest, old) = (self.dir.join("latest"), self.dir.join(format!(".old-latest-{n}")));
        let replaced = latest.is_dir();
        if replaced {
            self.fs.rename(&latest, &old)?;
        }
        self.fs.rename(&tmp, &latest)?;
        if replaced {
            fs::remove_dir_all(&old)?;
        }
        Ok(())
    }

    /// The bundle's files in a fresh `tmp`, removed again on a failure.
    fn fill(&self, tmp: &Path, info: &DivergenceInfo) -> io::Result<()> {
        if tmp.exists() {
            fs::remove_dir_all(tmp)?;
        }
        self.fs.create_dir(tmp)?;
        let filled = self
            .files(info)
            .into_iter()
            .try_for_each(|(name, bytes)| self.fs.write(&tmp.join(name), &bytes));
        if filled.is_err() {
            let _ = fs::remove_dir_all(tmp);
        }
        filled
    }

    /// `info.json`, `clsig.hex`, `reason.txt`, `digest-tail.jsonl` with `-statedigestlog`,
    /// `chaintips.json`, and the block's `block.dat` and `undo.dat` where its data is stored: a
    /// Connect rejection's or a T2 event's, never an Accept or Check one's (Core stores none).
    fn files(&self, info: &DivergenceInfo) -> Vec<(&'static str, Vec<u8>)> {
        let mut files = vec![
            ("info.json", marker_json(info).into_bytes()),
            ("clsig.hex", hex(&info.clsig).into_bytes()),
            ("reason.txt", format!("{}\n", info.reason).into_bytes()),
        ];
        if let Some(tail) = self.digest_log.as_deref().and_then(digest_tail) {
            files.push(("digest-tail.jsonl", tail));
        }
        let Some(chain) = &self.chain else {
            return files;
        };
        files.push(("chaintips.json", chain.chain_tips().into_bytes()));
        if !matches!(info.stage, Some(RejectionStage::Accept | RejectionStage::Check)) {
            if let Some(block) = chain.block(&info.hash) {
                files.push(("block.dat", block));
            }
            if let Some(undo) = chain.undo(&info.hash) {
                files.push(("undo.dat", undo));
            }
        }
        files
    }
}

/// `-statedigestlog`'s last [`DIGEST_TAIL_LINES`] lines, read from its last
/// [`DIGEST_TAIL_BYTES`].
fn digest_tail(path: &Path) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(DIGEST_TAIL_BYTES))).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let tail = &lines[lines.len().saturating_sub(DIGEST_TAIL_LINES)..];
    Some(tail.iter().flat_map(|l| [*l, "\n"]).collect::<String>().into_bytes())
}

/// What the startup scan found.
struct Scan {
    restored: Vec<DivergenceInfo>,
    /// The re-arming marker's file name, height and reason.
    rearm: Option<(String, Option<u32>, String)>,
    next_seq: u64,
    /// Whether every entry was listed: else `next_seq` may name an existing marker.
    listed: bool,
}

/// `latch-<seq>-<episode>` and its suffix, from a file name.
fn parse_marker_name(name: &str) -> Option<(u64, &str, &str)> {
    let rest = name.strip_prefix("latch-")?;
    let (seq, rest) = rest.split_once('-')?;
    let (episode, suffix) = rest.rsplit_once('.')?;
    Some((seq.parse().ok()?, episode, suffix))
}

fn marker_name(seq: u64, episode: &str) -> String {
    format!("latch-{seq}-{episode}.json")
}

/// The scan of `dir`, as [`scan_listing`] over its listing. A link without its target is not a
/// missing directory: the volume with the markers may not be mounted.
fn scan(dir: &Path, logger: &Logger) -> Scan {
    let listing = match fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && dir.is_symlink() => {
            Err(io::Error::other("the link's target is missing"))
        }
        listing => listing.map(|entries| {
            entries.map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned())).collect()
        }),
    };
    scan_listing(dir, listing, logger)
}

/// The scan of `dir`'s listing: every un-acked marker, readable or not; the oldest readable one,
/// else the first unreadable one, re-arms. A listing or entry that fails, or a `latch-*.json` name
/// that does not parse, is unreadable; a missing `dir` has no markers. The next `seq` is past every
/// one named or stored.
fn scan_listing(dir: &Path, listing: io::Result<Vec<io::Result<String>>>, logger: &Logger) -> Scan {
    let mut unreadable = None::<(String, String)>;
    let mut listed = true;
    let mut unlisted = |e: io::Error| {
        listed = false;
        let dir = dir.display().to_string();
        logger.log_printf(&format!("ERROR: ChainLock divergence: cannot list {dir}: {e}\n"));
        unreadable.get_or_insert_with(|| (dir.clone(), dir));
    };
    let mut names = Vec::new();
    match listing {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(name) => names.push(name),
                    Err(e) => unlisted(e),
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => unlisted(e),
    }
    names.sort();
    for name in names.iter().filter(|n| n.starts_with(".tmp-")) {
        let path = dir.join(name);
        let removed = if name.starts_with(".tmp-latch-") {
            fs::remove_file(&path)
        } else {
            fs::remove_dir_all(&path)
        };
        if let Err(e) = removed {
            logger.log_printf(&format!(
                "ChainLock divergence: cannot remove {}: {e}\n",
                path.display()
            ));
        }
    }
    let mut max_seq = None::<u64>;
    let mut readable = Vec::new();
    for name in &names {
        let Some((seq, episode, suffix)) = parse_marker_name(name) else {
            if name.starts_with("latch-") && name.ends_with(".json") {
                logger.log_printf(&format!(
                    "ERROR: ChainLock divergence: {name} restored, reason {UNREADABLE}\n"
                ));
                unreadable.get_or_insert_with(|| (name.clone(), name.clone()));
            }
            continue;
        };
        max_seq = max_seq.max(Some(seq));
        if suffix != "json" {
            continue;
        }
        if names.contains(&format!("latch-{seq}-{episode}.ack")) {
            continue;
        }
        match read_marker(&dir.join(name)).and_then(|bytes| parse_marker(&bytes)) {
            Some(info) => {
                max_seq = max_seq.max(Some(info.seq));
                readable.push((name.clone(), info));
            }
            None => {
                logger.log_printf(&format!(
                    "ERROR: ChainLock divergence: {name} restored, reason {UNREADABLE}\n"
                ));
                unreadable.get_or_insert_with(|| (name.clone(), episode.to_owned()));
            }
        }
    }
    readable.sort_by(|(a_name, a), (b_name, b)| {
        (a.first_event_unix, a.seq, a_name).cmp(&(b.first_event_unix, b.seq, b_name))
    });
    let rearm = match (readable.first(), &unreadable) {
        (Some((name, info)), _) => Some((name.clone(), Some(info.height), info.reason.clone())),
        (None, Some((name, _))) => Some((name.clone(), None, UNREADABLE.to_owned())),
        (None, None) => None,
    };
    let mut restored: Vec<DivergenceInfo> = readable.into_iter().map(|(_, info)| info).collect();
    if restored.is_empty()
        && let Some((_, episode)) = unreadable
    {
        restored.push(unreadable_info(episode));
    }
    Scan {
        restored,
        rearm,
        next_seq: max_seq.map_or(0, |seq| seq.saturating_add(1)),
        listed,
    }
}

/// A marker file's bytes; `None` unless it is a regular file of at most [`MARKER_MAX_BYTES`], so
/// that no file there stops or fills the start. The checks are on the opened file.
fn read_marker(path: &Path) -> Option<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    // Opening a FIFO does not wait for its writer.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MARKER_MAX_BYTES + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MARKER_MAX_BYTES).then_some(bytes)
}

/// The latch an unreadable marker arms in V: no hash of its own to join on.
fn unreadable_info(episode: String) -> DivergenceInfo {
    DivergenceInfo {
        episode,
        kind: DivergenceKind::T1,
        stage: None,
        height: 0,
        hash: BlockHash::from([0; 32]),
        cl_hash: BlockHash::from([0; 32]),
        floor_hash: None,
        onset_cl: None,
        clsig: [0; 96],
        reason: UNREADABLE.to_owned(),
        h_obs: 0,
        restored: true,
        first_event_unix: 0,
        seq: 0,
    }
}

/// `<h>-<hash12>-<seq>-<n>`.
fn bundle_name(info: &DivergenceInfo, n: u64) -> String {
    let hash = info.hash.to_string();
    format!("{}-{}-{}-{n}", info.height, hash.get(..12).unwrap_or(&hash), info.seq)
}

/// One line for the log and the alert.
fn describe(info: &DivergenceInfo) -> String {
    let stage = info.stage.map_or_else(String::new, |s| format!(", stage {s}"));
    format!(
        "{:?} at height {} (block {}{stage}), ChainLock on {}, episode {}: {}",
        info.kind, info.height, info.hash, info.cl_hash, info.episode, info.reason
    )
}

fn hash_or_null(hash: Option<BlockHash>) -> UniValue {
    hash.map_or(UniValue::Null, |h| h.to_string().into())
}

/// The marker and `info.json`: the version and every [`DivergenceInfo`] field.
fn marker_json(info: &DivergenceInfo) -> String {
    let mut o = UniValue::new_object();
    o.push_kv_end("version", MARKER_VERSION.into());
    o.push_kv_end("episode", info.episode.as_str().into());
    o.push_kv_end("kind", format!("{:?}", info.kind).into());
    o.push_kv_end("stage", info.stage.map_or(UniValue::Null, |s| s.to_string().into()));
    o.push_kv_end("height", i64::from(info.height).into());
    o.push_kv_end("hash", info.hash.to_string().into());
    o.push_kv_end("cl_hash", info.cl_hash.to_string().into());
    o.push_kv_end("floor_hash", hash_or_null(info.floor_hash));
    o.push_kv_end("onset_cl", hash_or_null(info.onset_cl));
    o.push_kv_end("clsig", hex(&info.clsig).into());
    o.push_kv_end("reason", info.reason.as_str().into());
    o.push_kv_end("h_obs", i64::from(info.h_obs).into());
    o.push_kv_end("restored", info.restored.into());
    o.push_kv_end("first_event_unix", info.first_event_unix.into());
    o.push_kv_end("seq", info.seq.into());
    o.write()
}

/// A marker's [`DivergenceInfo`], restored; `None` for anything malformed. An absent `onset_cl`
/// is none.
fn parse_marker(bytes: &[u8]) -> Option<DivergenceInfo> {
    let UniValue::Obj(fields) = UniValue::read(bytes)? else {
        return None;
    };
    let get = |key: &str| fields.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let text = |key: &str| get(key)?.get_str().ok();
    let int = |key: &str| get(key)?.get_int64().ok();
    let hash = |key: &str| text(key)?.parse::<BlockHash>().ok();
    let opt_hash = |key: &str| match get(key) {
        None | Some(UniValue::Null) => Some(None),
        Some(v) => v.get_str().ok()?.parse::<BlockHash>().ok().map(Some),
    };
    if int("version")? != MARKER_VERSION {
        return None;
    }
    let stage = match get("stage")? {
        UniValue::Null => None,
        v => Some(match v.get_str().ok()? {
            "Check" => RejectionStage::Check,
            "Accept" => RejectionStage::Accept,
            "Connect" => RejectionStage::Connect,
            _ => return None,
        }),
    };
    Some(DivergenceInfo {
        episode: text("episode")?.to_owned(),
        kind: match text("kind")? {
            "T1" => DivergenceKind::T1,
            "T2" => DivergenceKind::T2,
            _ => return None,
        },
        stage,
        height: u32::try_from(int("height")?).ok()?,
        hash: hash("hash")?,
        cl_hash: hash("cl_hash")?,
        floor_hash: opt_hash("floor_hash")?,
        onset_cl: opt_hash("onset_cl")?,
        clsig: unhex(text("clsig")?)?.try_into().ok()?,
        reason: text("reason")?.to_owned(),
        h_obs: u32::try_from(int("h_obs")?).ok()?,
        restored: true,
        first_event_unix: int("first_event_unix")?,
        seq: u64::try_from(int("seq")?).ok()?,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

fn private_dir() -> DirBuilder {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Directories cannot be opened as files here.
#[cfg(not(unix))]
fn sync_dir(_: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
