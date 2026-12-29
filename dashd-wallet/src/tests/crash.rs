//! Power loss at every point, and I/O errors (WL2 design §17.3). A scenario is recorded once.
//! Then, for a crash after each event, the files it may leave are loaded by a new service, which
//! has to find the state after some prefix of the commits, with every one that was acknowledged.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::hash::Hash;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use dash_consensus::TxRef;
use dash_consensus::primitives::OutPoint;
use dash_sqlite_crash::image::{Files, Point, fingerprint, prefix_of, required};
use dash_sqlite_crash::vfs::{self, Event};
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    AddressPurpose, Birth, ImportOutcome, MempoolRemovalReason, Pool, Script, SecretBytes, Wallet,
    WalletChain as _, WalletError, WalletKey, WalletLoader as _, WalletOps, flags, with_ops,
};
use tempfile::TempDir;

use super::imports::{dashd, request, requests};
use super::ledger::{CHANGE, OURS, THEIRS, pay, spend};
use super::recording::RecordingFs;
use super::scan::{logged, ours, pays};
use super::{
    KEYPOOL, NEXT, REQUEST, State, TABLE, ahead, blank, config, create, create_keyed,
    create_legacy, hd, label, load, open, params, set_label, state,
};
use crate::auto_backup::AutoBackups;
use crate::db::Storage;
use crate::db::tables::{ALL, TableSet};
use crate::keys::Kdf;
use crate::scan::test_clock;
use crate::wallet::LoadedWallet;
use crate::{HdDefaults, ServiceConfig, WalletService, inbox, lock};

/// The images of one point up to which all are tried; above it, a sample.
const EXHAUSTIVE: u64 = 64;

/// The unsynced writes that a sample keeps alone and loses alone, per point at most.
const ALONE: usize = 32;

/// The images that are loaded at a time.
const LOADS: usize = 8;

/// A directory with the wallet `w`, whose files go through the recording.
pub(super) struct Lab {
    pub root: TempDir,
    fs: Arc<RecordingFs>,
    chain: Arc<FakeChain>,
    tables: &'static [TableSet],
    pub kdf: fn() -> Kdf,
}

impl Lab {
    pub fn new(tables: &'static [TableSet]) -> Lab {
        vfs::register();
        let root = tempfile::tempdir().expect("a directory under TMPDIR");
        let fs = Arc::new(RecordingFs::new(root.path().to_owned()));
        Lab {
            root,
            fs,
            chain: FakeChain::new(),
            tables,
            kdf: || Kdf::new(&params()),
        }
    }

    /// The wallet's directory as an image has it, or none.
    pub fn of(files: Option<&Files>, tables: &'static [TableSet]) -> Lab {
        let lab = Lab::new(tables);
        if let Some(files) = files {
            fs::create_dir(lab.dir()).expect("creates");
            for (name, bytes) in files {
                fs::write(lab.dir().join(name), bytes).expect("writes");
            }
        }
        lab
    }

    fn dir(&self) -> PathBuf {
        self.root.path().join("w")
    }

    pub fn service(&self) -> Arc<WalletService> {
        self.service_with(hd(), AutoBackups::default())
    }

    fn service_with(&self, hd: HdDefaults, backups: AutoBackups) -> Arc<WalletService> {
        let mut storage = Storage::new(&params(), self.fs.clone(), self.tables, false);
        storage.vfs = Some(vfs::NAME);
        let config = ServiceConfig {
            hd,
            backups: Arc::new(backups),
            ..config(self.root.path())
        };
        WalletService::with_storage(config, (storage, (self.kdf)()), self.chain.clone())
    }

    /// The files but the lock's, which is empty and no part of a recording.
    pub fn files(&self) -> Files {
        let entries = fs::read_dir(self.dir()).expect("lists");
        entries
            .map(|entry| entry.expect("an entry"))
            .filter(|entry| entry.file_name() != "wallet.dat.rdashd-lock")
            .map(|entry| {
                let bytes = fs::read(entry.path()).expect("reads");
                (entry.file_name().to_string_lossy().into_owned(), bytes)
            })
            .collect()
    }

    /// Loads the wallet, or finds none; anything else is a failure.
    fn state(&self) -> Result<Option<State>, String> {
        let service = self.service();
        match service.load("w", None) {
            Ok(loaded) => {
                let state = state(&*loaded.wallet);
                service.unload(loaded.wallet, None).map_err(|e| e.to_string())?;
                Ok(Some(state))
            }
            Err(WalletError::NotFound(_)) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// The commits of a scenario, and what the wallet has after each.
pub(super) struct Scenario {
    pub base: Files,
    pub states: Vec<State>,
}

impl Scenario {
    pub fn start(base: Files, first: State) -> Scenario {
        vfs::start();
        Scenario {
            base,
            states: vec![first],
        }
    }

    /// The call that made this state has returned.
    pub fn acked(&mut self, state: State) {
        self.states.push(state);
        vfs::acked(self.states.len() - 1, true);
    }

    /// Crashes after every event. `recover` gives what is found in the wallet's directory of an
    /// image, which may be missing.
    pub fn crash(
        self,
        name: &str,
        recover: impl Fn(Option<&Files>) -> Result<State, String> + Sync,
    ) {
        let log = vfs::stop();
        self.crash_log(name, log, recover);
    }

    pub fn crash_log(
        self,
        name: &str,
        log: Vec<Event>,
        recover: impl Fn(Option<&Files>) -> Result<State, String> + Sync,
    ) {
        let (mut lost_dirs, mut alone, mut unsynced) = (0, 0, 0);
        let images = (0..=log.len()).flat_map(|at| {
            let point = Point::new(&self.base, &log, at);
            let choices = if point.choices() <= EXHAUSTIVE {
                point.all()
            } else {
                alone += point.unsynced().min(ALONE);
                unsynced += point.unsynced();
                point.sampled(24, 24, ALONE, at as u64)
            };
            let image = |choice| point.has_dir(&choice).then(|| point.image(&choice));
            let images: Vec<_> = choices.into_iter().map(|choice| (at, image(choice))).collect();
            lost_dirs += images.iter().filter(|(_, image)| image.is_none()).count();
            images
        });
        let judge = |at: usize, commit: &Result<usize, String>| {
            let after = at.checked_sub(1).map(|last| event_name(&log[last]));
            match commit {
                Ok(commit) => assert!(
                    *commit >= required(&log, at),
                    "{name}, a crash after event {at} ({after:?}): only {commit} commits"
                ),
                Err(e) => panic!("{name}, a crash after event {at} ({after:?}): {e}"),
            }
        };
        let (count, distinct) =
            check_images(&self.states, images, |files| recover(files.as_ref()), judge);
        println!(
            "{name}: {} events, {count} images, {distinct} distinct, {lost_dirs} without the \
             directory; the samples have {alone} of {unsynced} unsynced writes alone",
            log.len()
        );
    }
}

/// Runs `recover` for each distinct one of `images`, which come with the number of events before the
/// crash, and tells `judge` how many commits of `states` each has. The number of images, and of
/// those that are distinct.
pub(super) fn check_images<I: Hash + Send>(
    states: &[State],
    images: impl Iterator<Item = (usize, I)>,
    recover: impl Fn(&I) -> Result<State, String> + Sync,
    judge: impl Fn(usize, &Result<usize, String>),
) -> (usize, usize) {
    let found = Mutex::new(HashMap::new());
    let (mut known, mut all) = (HashSet::new(), Vec::new());
    let (queue, jobs) = mpsc::sync_channel::<(u64, I)>(LOADS);
    let jobs = Arc::new(Mutex::new(jobs));
    thread::scope(|scope| {
        for _ in 0..LOADS {
            let (jobs, found, recover) = (Arc::clone(&jobs), &found, &recover);
            scope.spawn(move || {
                loop {
                    let job = lock(&jobs).recv();
                    let Ok((id, image)) = job else {
                        return;
                    };
                    let commit = recover(&image).and_then(|state| prefix_of(states, 0, &state));
                    lock(found).insert(id, commit);
                }
            });
        }
        // Only the threads hold it, so that the queue ends when each of them has failed.
        drop(jobs);
        for (at, image) in images {
            let id = fingerprint(&image);
            all.push((at, id));
            if known.insert(id) && queue.send((id, image)).is_err() {
                return;
            }
        }
        drop(queue);
    });
    let found = found.into_inner().expect("no panic");
    for (at, id) in &all {
        judge(*at, &found[id]);
    }
    (all.len(), found.len())
}

pub(super) fn event_name(event: &Event) -> String {
    match event {
        Event::Write {
            file,
            offset,
            data,
        } => format!("write {file} {offset}+{}", data.len()),
        other => format!("{other:?}"),
    }
}

#[test]
fn crash_create() {
    crash_create_with("create", create);
}

#[test]
fn crash_create_with_a_seed() {
    crash_create_with("create with a seed", create_keyed);
}

#[test]
fn crash_create_legacy() {
    crash_create_with("create a legacy wallet", create_legacy);
}

fn crash_create_with(name: &str, create: fn(&WalletService, &str) -> Arc<dyn Wallet>) {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let mut scenario = Scenario::start(Files::new(), State::new());
    let wallet = create(&service, "w");
    scenario.acked(state(&*wallet));
    service.unload(wallet, None).expect("unloads");
    assert_eq!(lab.files().into_keys().collect::<Vec<_>>(), ["wallet.dat"]);

    scenario.crash(name, |files| {
        let lab = Lab::of(files, ALL);
        let found = lab.state()?;
        if found.is_none() {
            // The name is free again.
            let service = lab.service();
            service.unload(create(&service, "w"), None).map_err(|e| e.to_string())?;
        }
        let mut left = lab.files();
        // The journal of a commit that is complete has no header, and the next write removes it.
        if found.is_some()
            && left.get("wallet.dat-journal").is_some_and(|b| b.starts_with(&[0; 28]))
        {
            left.remove("wallet.dat-journal");
        }
        match left.len() {
            1 => Ok(found.unwrap_or_default()),
            _ => Err(format!("files left: {:?}", left.keys())),
        }
    });
}

/// The state of the wallet in the file `copy` of an image.
fn in_copy(files: Option<&Files>, copy: &str) -> Result<State, String> {
    let files = files.ok_or("the directory is gone")?;
    if Lab::of(Some(files), ALL).state()?.is_none() {
        return Err("the wallet itself is gone".into());
    }
    let Some(copy) = files.get(copy) else {
        return Ok(State::new());
    };
    let files = Files::from([("wallet.dat".to_owned(), copy.clone())]);
    Ok(Lab::of(Some(&files), ALL).state()?.expect("a wallet"))
}

#[test]
fn crash_backup() {
    let _serial = vfs::serial();
    for replaces in [false, true] {
        let lab = Lab::new(ALL);
        let service = lab.service();
        let wallet = create(&service, "w");
        // Beside the wallet, since the recording is about one directory.
        let copy = lab.dir().join("copy");
        let mut before = State::new();
        if replaces {
            wallet.backup(&copy).expect("backs up");
            before = state(&*wallet);
        }
        set_label(&*wallet, b"a", "one").expect("writes");
        let mut scenario = Scenario::start(lab.files(), before);
        wallet.backup(&copy).expect("backs up");
        scenario.acked(state(&*wallet));
        scenario.crash("backup", |files| in_copy(files, "copy"));
    }
}

/// The backup a load makes, beside the wallet, since the recording is about one directory.
#[test]
fn crash_load_with_a_backup() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service_with(hd(), AutoBackups::new(1, Ok(lab.dir())));
    lab.chain.set_time(1_700_000_000);
    let wallet = create_legacy(&service, "w");
    set_label(&*wallet, b"a", "one").expect("writes");
    service.unload(wallet, None).expect("unloads");
    lab.chain.set_time(1_700_000_060);
    let mut scenario = Scenario::start(lab.files(), State::new());
    let wallet = load(&service, "w");
    scenario.acked(state(&*wallet));
    scenario.crash("load with a backup", |files| in_copy(files, "w.2023-11-14-22-14"));
}

/// A call that fails leaves the old backup or the whole new one, and the wallet as it was.
#[test]
fn io_error_in_backup() {
    let _serial = vfs::serial();
    for skip in 0.. {
        let lab = Lab::new(ALL);
        let service = lab.service();
        let wallet = create(&service, "w");
        wallet.backup(&lab.dir().join("copy")).expect("backs up");
        let old = state(&*wallet);
        set_label(&*wallet, b"a", "one").expect("writes");
        let before = state(&*wallet);
        vfs::fail(skip, 1);
        let done = wallet.backup(&lab.dir().join("copy"));
        let failed = vfs::heal();
        service.unload(wallet, None).expect("unloads");
        let files = lab.files();
        assert!(files.keys().all(|name| ["copy", "wallet.dat"].contains(&&**name)), "{files:?}");
        assert_eq!(state(&*load(&service, "w")), before);
        let found = in_copy(Some(&files), "copy").expect("loads");
        if failed == 0 {
            done.expect("backs up");
            assert_eq!(found, before);
            assert!(skip > 10, "{skip} calls");
            break;
        }
        assert!(found == old || found == before);
        assert!(done.is_err() || found == before);
    }
}

/// A wallet `w` that was backed up, with a label, and is gone; the backup and what it has.
fn backed_up(lab: &Lab) -> (PathBuf, State) {
    let service = lab.service();
    let wallet = create(&service, "w");
    set_label(&*wallet, b"a", "one").expect("writes");
    let backup = lab.root.path().join("backup");
    wallet.backup(&backup).expect("backs up");
    let has = state(&*wallet);
    service.unload(wallet, None).expect("unloads");
    fs::remove_dir_all(lab.dir()).expect("removes");
    (backup, has)
}

#[test]
fn crash_restore() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let (backup, has) = backed_up(&lab);
    let service = lab.service();
    let mut scenario = Scenario::start(Files::new(), State::new());
    let wallet = service.restore(&backup, "w", None).expect("restores").wallet;
    scenario.acked(state(&*wallet));
    assert_eq!(scenario.states[1], has);
    service.unload(wallet, None).expect("unloads");
    scenario.crash("restore", |files| {
        let lab = Lab::of(files, ALL);
        let found = lab.state()?;
        if found.is_none() {
            // The name is free again.
            let service = lab.service();
            let restored = service.restore(&backup, "w", None).map_err(|e| e.to_string())?;
            service.unload(restored.wallet, None).map_err(|e| e.to_string())?;
        }
        let left = lab.files();
        match left.len() {
            1 => Ok(found.unwrap_or_default()),
            _ => Err(format!("files left: {:?}", left.keys())),
        }
    });
}

/// A restore that fails leaves nothing.
#[test]
fn io_error_in_restore() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let (backup, has) = backed_up(&lab);
    for skip in 0.. {
        let service = lab.service();
        vfs::fail(skip, 1);
        let restored = service.restore(&backup, "w", None).map(|restored| restored.wallet);
        let failed = vfs::heal();
        if restored.is_err() {
            assert!(!lab.dir().exists(), "{skip} calls");
        }
        let wallet = restored
            .unwrap_or_else(|_| service.restore(&backup, "w", None).expect("restores").wallet);
        assert_eq!(state(&*wallet), has);
        service.unload(wallet, None).expect("unloads");
        fs::remove_dir_all(lab.dir()).expect("removes");
        if failed == 0 {
            assert!(skip > 5, "{skip} calls");
            break;
        }
    }
}

#[test]
fn crash_small_writes() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create(&service, "w");
    set_label(&*wallet, b"old", "before").expect("writes");
    with_ops(&*wallet, |ops| ops.set_dest_data(b"old", "rr0", Some(REQUEST))).expect("writes");
    let first = state(&*wallet);
    service.unload(wallet, None).expect("unloads");
    let mut scenario = Scenario::start(lab.files(), first);

    let wallet = load(&service, "w");
    set_label(&*wallet, b"a", "one").expect("writes");
    scenario.acked(state(&*wallet));
    with_ops(&*wallet, |ops| {
        ops.set_address_book(b"a", "two", Some(AddressPurpose::Send))?;
        ops.set_flag(flags::AVOID_REUSE, true)?;
        ops.set_dest_data(b"a", "rr0", Some(REQUEST))?;
        // More than one page.
        ops.ext_put(TABLE, b"k", &[7; 10_000])
    })
    .expect("writes");
    scenario.acked(state(&*wallet));
    let failed = with_ops(&*wallet, |ops| {
        ops.set_address_book(b"never", "", None)?;
        Err::<(), _>(WalletError::Misc("the closure's own error".into()))
    });
    assert!(failed.is_err());
    with_ops(&*wallet, |ops| ops.del_address_book(b"old")).expect("writes");
    scenario.acked(state(&*wallet));
    with_ops(&*wallet, |ops| ops.ext_delete(TABLE, b"k")).expect("writes");
    scenario.acked(state(&*wallet));
    with_ops(&*wallet, |ops| ops.set_flag(flags::AVOID_REUSE, false)).expect("writes");
    scenario.acked(state(&*wallet));
    service.unload(wallet, None).expect("unloads");
    assert_eq!(lab.files().into_keys().collect::<Vec<_>>(), ["wallet.dat"]);

    scenario.crash("small writes", |files| {
        Lab::of(files, ALL).state()?.ok_or_else(|| "the wallet is gone".to_owned())
    });
}

/// An address that a call returned is not returned again, whatever the crash.
#[test]
fn crash_address_handout() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create_keyed(&service, "w");
    let first = state(&*wallet);
    service.unload(wallet, None).expect("unloads");
    let mut scenario = Scenario::start(lab.files(), first.clone());
    // Each state, with what was returned by then.
    let mut returned: Vec<(State, Vec<Script>)> = vec![(first, Vec::new())];
    let mut acked = |wallet: &dyn Wallet, script: Option<&Script>| {
        let mut all = returned.last().expect("the first").1.clone();
        all.extend(script.cloned());
        returned.push((state(wallet), all));
        scenario.acked(state(wallet));
    };

    // Loading tops up nothing: the pools are full.
    let wallet = load(&service, "w");
    let wallet = &*wallet;
    for label in ["", "a"] {
        let script = with_ops(wallet, |ops| ops.new_destination(label, None)).expect("an address");
        acked(wallet, Some(&script));
    }
    let change = with_ops(wallet, |ops| ops.new_change_destination()).expect("an address");
    acked(wallet, Some(&change));
    let failed = with_ops(wallet, |ops| {
        ops.new_destination("never", None)?;
        Err::<(), _>(WalletError::Misc("the closure's own error".into()))
    });
    assert!(failed.is_err());
    let (kept, given_back) = with_ops(wallet, |ops| {
        Ok((ops.reserve_destination(Pool::CoinJoin)?, ops.reserve_destination(Pool::Internal)?))
    })
    .expect("two addresses");
    // The other one is given back, and may be given out again.
    acked(wallet, Some(&kept.script));
    with_ops(wallet, |ops| {
        ops.return_destination(given_back);
        ops.keep_destination(kept)
    })
    .expect("writes");
    acked(wallet, None);
    let refill = with_ops(wallet, |ops| ops.top_up(Some(KEYPOOL + 2)));
    refill.expect("writes");
    let last = with_ops(wallet, |ops| ops.new_destination("last", None)).expect("an address");
    acked(wallet, Some(&last));

    scenario.crash("address hand-out", |files| {
        let lab = Lab::of(files, ALL);
        let service = lab.service();
        let wallet = service.load("w", None).map_err(|e| e.to_string())?.wallet;
        let found = state(&*wallet);
        // What the wallet gives next, from each pool.
        let next: Vec<Script> = with_ops(&*wallet, |ops| {
            let pools = [Pool::External, Pool::Internal, Pool::CoinJoin];
            pools.map(|pool| Ok(ops.reserve_destination(pool)?.script)).into_iter().collect()
        })
        .map_err(|e| e.to_string())?;
        let before = returned.iter().rfind(|(state, _)| *state == found);
        match before.and_then(|(_, before)| before.iter().find(|script| next.contains(script))) {
            Some(script) => Err(format!("{script:?} is handed out again")),
            None => Ok(found),
        }
    });
}

/// A descriptor is there with all of its secret keys, or not at all: a load refuses it without
/// them.
#[test]
fn crash_import_descriptor_secret() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create(&service, "w");
    let first = state(&*wallet);
    service.unload(wallet, None).expect("unloads");
    let mut scenario = Scenario::start(lab.files(), first);

    let wallet = load(&service, "w");
    // One with an address, one of the same address, a receiving pool and one for change.
    for json in &requests(&dashd(), "keys")[..4] {
        with_ops(&*wallet, |ops| ops.import_descriptor(&request(json))).expect("imports");
        scenario.acked(state(&*wallet));
    }
    scenario.crash("descriptor import", |files| {
        Lab::of(files, ALL).state()?.ok_or_else(|| "the wallet is gone".to_owned())
    });
}

/// Tells of a write that has returned: the scripts it gave are not given again.
type Acked<'a> = &'a mut dyn FnMut(&dyn Wallet, &[Script]);

/// Runs `writes` on a legacy wallet made with `hd`. Each of them leaves the pool full: loading
/// tops it up.
fn crash_legacy(name: &str, hd: HdDefaults, writes: impl FnOnce(&dyn Wallet, Acked<'_>)) {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service_with(hd, AutoBackups::default());
    let wallet = create_legacy(&service, "w");
    let first = state(&*wallet);
    service.unload(wallet, None).expect("unloads");
    let mut scenario = Scenario::start(lab.files(), first.clone());
    let mut returned: Vec<(State, Vec<Script>)> = vec![(first, Vec::new())];
    let wallet = load(&service, "w");
    writes(&*wallet, &mut |wallet, scripts| {
        let mut all = returned.last().expect("the first").1.clone();
        all.extend_from_slice(scripts);
        returned.push((state(wallet), all));
        scenario.acked(state(wallet));
    });

    scenario.crash(name, |files| {
        let lab = Lab::of(files, ALL);
        let service = lab.service();
        let wallet = service.load("w", None).map_err(|e| e.to_string())?.wallet;
        let found = state(&*wallet);
        let next = with_ops(&*wallet, |ops| {
            let pools = [Pool::External, Pool::Internal];
            pools.map(|pool| Ok(ops.reserve_destination(pool)?.script)).into_iter().collect()
        });
        let next: Vec<Script> = next.map_err(|e: WalletError| e.to_string())?;
        let before = returned.iter().rfind(|(state, _)| *state == found);
        match before.and_then(|(_, before)| before.iter().find(|script| next.contains(script))) {
            Some(script) => Err(format!("{script:?} is handed out again")),
            None => Ok(found),
        }
    });
}

fn no_chain() -> HdDefaults {
    HdDefaults {
        use_hd: Some(false),
        ..HdDefaults::default()
    }
}

#[test]
fn crash_legacy_address_handout() {
    for (name, options) in [("legacy addresses", hd()), ("random addresses", no_chain())] {
        crash_legacy(name, options, |wallet, acked| {
            let given = with_ops(wallet, |ops| {
                let given = [ops.new_destination("a", None)?, ops.new_change_destination()?];
                ops.top_up(None)?;
                Ok(given)
            });
            acked(wallet, &given.expect("two addresses"));
            let failed = with_ops(wallet, |ops| {
                ops.new_destination("never", None)?;
                Err::<(), _>(WalletError::Misc("the closure's own error".into()))
            });
            assert!(failed.is_err());
            let kept = with_ops(wallet, |ops| {
                let kept = ops.reserve_destination(Pool::Internal)?;
                let given_back = ops.reserve_destination(Pool::External)?;
                let script = kept.script.clone();
                ops.keep_destination(kept)?;
                ops.return_destination(given_back);
                ops.top_up(None)?;
                Ok(script)
            });
            acked(wallet, &[kept.expect("an address")]);
            with_ops(wallet, |ops| ops.new_keypool()).expect("writes");
            acked(wallet, &[]);
        });
    }
}

#[test]
fn crash_legacy_import() {
    crash_legacy("legacy imports", no_chain(), |wallet, acked| {
        let key = |byte| WalletKey::new(Secure::from_slice(&[byte; 32]), true).expect("a key");
        with_ops(wallet, |ops| {
            ops.import_scripts(&[&[0x51]], 5)?;
            ops.import_script_pubkeys(Some("watched"), &[&[0x51], &[0x52]], false, 5)
        })
        .expect("writes");
        acked(wallet, &[]);
        with_ops(wallet, |ops| {
            let keys = [1, 2, 3].map(|byte| (key(byte), Birth::Time(7)));
            ops.import_keys(&mut keys.into_iter()).map(drop)
        })
        .expect("writes");
        acked(wallet, &[]);
        with_ops(wallet, |ops| ops.set_hd_seed(Some(&SecretBytes::new(vec![9; 32])), true))
            .expect("writes");
        acked(wallet, &[]);
    });
}

const NEWER: &str = "Wallet loading failed. Wallet file was written by a newer version (owner ext, \
                     version 2)";

#[test]
fn crash_migrate() {
    let _serial = vfs::serial();
    let mut lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create(&service, "w");
    with_ops(&*wallet, |ops| {
        (0..200u8).try_for_each(|key| ops.ext_put(TABLE, &[key], &[key; 100]))
    })
    .expect("writes");
    let old = state(&*wallet);
    service.unload(wallet, None).expect("unloads");

    lab.tables = NEXT;
    let service = lab.service();
    let mut scenario = Scenario::start(lab.files(), old.clone());
    let wallet = load(&service, "w");
    let new = state(&*wallet);
    assert_eq!(
        new.get("platform_data [1]").map(String::as_str),
        Some(&*format!("{:?}", [&[1; 100][..], &[0xff]].concat())),
    );
    scenario.acked(new.clone());
    service.unload(wallet, None).expect("unloads");

    scenario.crash("migrate", |files| {
        // The version before tells whether the crash came first; the new one loads either way.
        let found = match Lab::of(files, ALL).state() {
            Err(e) if e == NEWER => new.clone(),
            found => found?.ok_or("the wallet is gone")?,
        };
        match Lab::of(files, NEXT).state()? {
            Some(state) if state == new => Ok(found),
            other => Err(format!("not migrated: {other:?}")),
        }
    });
}

/// What a load finds in `files` when the chain is `chain`.
fn caught_up(files: Option<&Files>, chain: &Arc<FakeChain>) -> Result<State, String> {
    let mut lab = Lab::of(files, ALL);
    lab.chain = chain.clone();
    let service = lab.service();
    let loaded = service.load("w", None).map_err(|e| e.to_string())?;
    let state = scanned(&service);
    service.unload(loaded.wallet, None).map_err(|e| e.to_string())?;
    Ok(state)
}

fn scanned(service: &WalletService) -> State {
    let wallet = service.loaded("w");
    let mut state = state(&*wallet);
    let owed = wallet.locked(|ops| Ok(ops.state.scan_owed())).expect("reads");
    state.insert("owed".into(), format!("{owed:?}"));
    state
}

/// A wallet `w` that has read two blocks and was closed.
fn with_blocks() -> (Lab, Arc<WalletService>) {
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create_keyed(&service, "w");
    mine(&lab.chain, 1..=2);
    service.unload(wallet, None).expect("unloads");
    (lab, service)
}

fn mine(chain: &FakeChain, ids: RangeInclusive<u32>) {
    for id in ids {
        chain.mine(vec![ours(id)]);
    }
}

/// A crash in a load's scan. Each further load ends where one without a crash does.
#[test]
fn crash_catchup() {
    let _serial = vfs::serial();
    let (lab, service) = with_blocks();
    mine(&lab.chain, 3..=8);
    let base = lab.files();
    let whole = caught_up(Some(&base), &lab.chain).expect("loads");
    let scenario = Scenario::start(base, whole);
    // It writes how far it is at every second block, and each block is a commit.
    test_clock::set(Some(Duration::from_secs(20)));
    load(&service, "w");
    test_clock::set(None);

    let from = Mutex::new(BTreeSet::new());
    let chain = lab.chain.clone();
    scenario.crash("catch-up", |files| {
        let mut state = Err(String::new());
        let lines = logged(|| state = caught_up(files, &chain));
        lock(&from).insert(lines.first().cloned());
        state
    });
    let from = from.into_inner().expect("no panic");
    assert!(from.len() >= 4, "{from:?}");
}

/// The locator is that of a flush, and the wallet has later blocks.
#[test]
fn crash_locator_behind() {
    let _serial = vfs::serial();
    let (lab, service) = with_blocks();
    let chain = lab.chain.clone();
    let base = lab.files();
    vfs::start();
    let _wallet = load(&service, "w");
    let sink = service.notifications_for("w").expect("is loaded");
    for ids in [3..=3, 4..=5] {
        mine(&chain, ids);
        sink.chain_state_flushed(&chain.tip_locator());
    }
    mine(&chain, 6..=6);
    service.drain().expect("drains");
    crash_and_load("locator behind", base, &chain);
}

/// An unload takes in every block that came before it writes the locator.
#[test]
fn crash_unload() {
    let _serial = vfs::serial();
    let (lab, service) = with_blocks();
    let chain = lab.chain.clone();
    let base = lab.files();
    vfs::start();
    let wallet = load(&service, "w");
    mine(&chain, 3..=8);
    service.unload(wallet, None).expect("unloads");
    crash_and_load("unload", base, &chain);
}

/// The node lost blocks that the wallet has. What they had is unconfirmed until they come again,
/// and then the wallet is as one that never had them.
#[test]
fn crash_locator_ahead() {
    let _serial = vfs::serial();
    let first = pay(1, &[(OURS, 100)]);
    let sent = spend(&[(&first, 0)], &[(OURS, 90)]);
    let double = spend(&[(&first, 0)], &[(OURS, 80)]);
    let later = [vec![ours(3)], vec![ours(4)], vec![double, ours(5)], vec![ours(6)]];
    let chain_with = |blocks: usize| {
        let chain = FakeChain::new();
        chain.mine(vec![first.clone()]);
        chain.add_to_mempool(sent.clone());
        for txs in &later[..blocks] {
            chain.mine(txs.clone());
        }
        chain
    };
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create_keyed(&service, "w");
    lab.chain.mine(vec![first.clone()]);
    lab.chain.add_to_mempool(sent.clone());
    service.unload(wallet, None).expect("unloads");
    let base = lab.files();
    let sent = format!("tx {}", sent.txid());
    let recover = |files: Option<&Files>| {
        let mut copy = Lab::of(files, ALL);
        copy.chain = chain_with(2);
        let service = copy.service();
        let wallet = service.load("w", None).map_err(|e| e.to_string())?.wallet;
        let now = state(&*wallet);
        let confirmed = now.values().filter(|tx| tx.contains("Confirmed")).count();
        if confirmed != 3 || !now[&sent].contains("InMempool") {
            return Err(format!("on the shorter chain: {now:?}"));
        }
        for txs in &later[2..] {
            copy.chain.mine(txs.clone());
        }
        service.unload(wallet, None).map_err(|e| e.to_string())?;
        caught_up(Some(&copy.files()), &copy.chain)
    };

    let whole = recover(Some(&base)).expect("loads");
    assert!(whole[&sent].contains("Conflicted"), "{whole:?}");
    let scenario = Scenario::start(base, whole);
    let wallet = load(&service, "w");
    for txs in &later {
        lab.chain.mine(txs.clone());
    }
    service.unload(wallet, None).expect("unloads");
    assert_eq!(lab.chain.tip(), chain_with(4).tip());
    scenario.crash("locator ahead", recover);
}

/// Crashes at each event since `base`. Every load ends where one without a crash does.
fn crash_and_load(name: &str, base: Files, chain: &Arc<FakeChain>) {
    let log = vfs::stop();
    let scenario = Scenario {
        states: vec![caught_up(Some(&base), chain).expect("loads")],
        base,
    };
    scenario.crash_log(name, log, |files| caught_up(files, chain));
}

/// An import with its rescan: a load after a crash has neither, or both.
#[test]
fn crash_import_rescan() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let time = 1_700_000_000 + 4 * 3600;
    let mut import = request(&requests(&dashd(), "keys")[0]);
    import.timestamp = Birth::Time(time);
    let import = |wallet: &dyn Wallet| {
        with_ops(wallet, |ops| ops.import_descriptor(&import)).expect("imports")
    };
    let ImportOutcome::Added(scripts) = import(&*create(&service, "other")) else {
        panic!("it is new");
    };
    let wallet = create(&service, "w");
    for id in 1..=6 {
        lab.chain.set_time(lab.chain.now() + 3600);
        lab.chain.mine(vec![pays(&scripts[0], id)]);
    }
    service.unload(wallet, None).expect("unloads");
    let base = lab.files();
    let chain = lab.chain.clone();
    let mut scenario =
        Scenario::start(base.clone(), caught_up(Some(&base), &chain).expect("loads"));

    let _wallet = load(&service, "w");
    let wallet = service.loaded("w");
    let reservation = wallet.reserve_rescan(false).expect("is free");
    import(&*wallet);
    let imported = scenario.states.len();
    vfs::acked(imported, true);
    test_clock::set(Some(Duration::from_secs(20)));
    wallet.rescan_from_time(&*reservation, time, true).expect("scans");
    test_clock::set(None);
    let whole = scanned(&service);
    assert_ne!(scenario.states[0], whole);
    scenario.states.push(whole);
    scenario.crash("import and rescan", |files| caught_up(files, &chain));
}

/// Every call that changes the disk fails in turn, once or from there on.
#[test]
fn io_error_marks_failed() {
    let _serial = vfs::serial();
    let salt = format!("platform_data {:?}", b"k");
    for times in [1, usize::MAX] {
        let mut outcomes = BTreeMap::new();
        for skip in 0.. {
            let lab = Lab::new(ALL);
            let service = lab.service();
            let wallet = create_keyed(&service, "w");
            let write = |value: &str| {
                with_ops(&*wallet, |ops| {
                    ops.new_change_destination()?;
                    ops.set_address_book(b"a", value, None)?;
                    ops.ext_put(TABLE, b"k", value.as_bytes())
                })
            };
            write("old").expect("writes");
            let old = state(&*wallet);

            vfs::fail(skip, times);
            let error = write("new").err();
            if let Some(error) = &error {
                assert!(matches!(error, WalletError::Database(_)), "{error}");
                assert_eq!(label(&*wallet, b"a").as_deref(), Some("old"), "memory can be read");
                let again = with_ops(&*wallet, |ops| ops.ext_put(TABLE, b"k", b"v"));
                assert_eq!(again.as_ref(), Err(error), "writes fail until it is loaded again");
            }
            // The disk works again before the wallet closes.
            let failed = vfs::heal();
            let mut seen = state(&*wallet);
            let stored = seen.insert(salt.clone(), old[&salt].clone());
            if error.is_some() {
                assert_eq!(seen, old, "memory has nothing of the write");
            }
            service.unload(wallet, None).expect("unloads");
            if failed == 0 {
                break;
            }
            let wallet = load(&service, "w");
            let found = label(&*wallet, b"a").expect("a label");
            assert!(error.is_some() || found == "new", "a write that returned is there");
            let now = state(&*wallet);
            assert_eq!(now[&salt], format!("{:?}", found.as_bytes()), "all of the write or none");
            assert_eq!(stored.as_ref(), Some(&now[&salt]), "a read of the file told the same");
            *outcomes.entry((error.is_some(), found)).or_insert(0) += 1;
            with_ops(&*wallet, |ops| ops.ext_put(TABLE, b"k", b"v")).expect("writes again");
        }
        println!("{times} faults: {outcomes:?}");
        assert!(outcomes.contains_key(&(true, "old".to_owned())));
    }
}

/// A wallet is not made in part when a call fails, and the name stays free.
#[test]
fn io_error_in_create() {
    let _serial = vfs::serial();
    for skip in 0.. {
        let lab = Lab::new(ALL);
        let service = lab.service();
        vfs::start();
        vfs::fail(skip, 1);
        let created = service.create("w", blank()).map(|created| created.wallet);
        if vfs::heal() == 0 {
            vfs::stop();
            created.expect("creates");
            assert!(skip > 10, "{skip} calls");
            break;
        }
        assert!(created.is_ok() || !lab.dir().exists(), "{skip} calls: nothing is left");
        let wallet = created.unwrap_or_else(|_| create(&service, "w"));
        service.unload(wallet, None).expect("unloads");
        let log = vfs::stop();
        let point = Point::new(&Files::new(), &log, log.len());
        for choice in point.sampled(8, 8, ALONE, 0) {
            assert!(point.has_dir(&choice), "{skip} calls: the directory is durable");
            assert_eq!(point.image(&choice), lab.files(), "{skip} calls: so is the wallet");
        }
        set_label(&*load(&service, "w"), b"a", "one").expect("writes");
    }
}

/// A wallet whose file fails while it applies an event gets no more of them. Waiting for it gives
/// its error, and the next load goes on from what is stored.
#[test]
fn a_file_that_fails_ends_the_events() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create(&service, "w");
    let events = service.notifications_for("w").expect("is loaded");
    lab.chain.mine(Vec::new());
    service.drain().expect("drains");
    let before = state(&*wallet);
    vfs::fail(0, usize::MAX);
    events.chain_state_flushed(&lab.chain.tip_locator());
    let error = wallet.sync_with_chain().expect_err("its own error");
    assert!(matches!(error, WalletError::Database(_)), "{error}");
    service.drain().expect("waits for nobody");
    assert_ne!(vfs::heal(), 0);
    assert_eq!(state(&*wallet), before);
    service.unload(wallet, None).expect("unloads");
    assert_eq!(state(&*load(&service, "w"))["last block"], before["last block"]);
}

/// A crash while the chain does `then`: once it has caught up, the wallet is as one that did not
/// crash. It had what `before` does.
fn crash_chain(name: &str, before: impl FnOnce(&FakeChain), then: impl FnOnce(&FakeChain)) {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create_keyed(&service, "w");
    before(&lab.chain);
    service.unload(wallet, None).expect("unloads");

    let mut scenario = Scenario::start(lab.files(), State::new());
    let wallet = load(&service, "w");
    then(&lab.chain);
    wallet.sync_with_chain().expect("syncs");
    let mut live = scanned(&service);
    service.unload(wallet, None).expect("unloads");
    scenario.states = vec![caught_up(Some(&lab.files()), &lab.chain).expect("loads")];
    // A load writes how far it has read, and an event does not.
    live.insert("locator".into(), scenario.states[0]["locator"].clone());
    assert_eq!(scenario.states, [live]);
    // What a crash has undone would be broadcast.
    lab.chain.refuse_broadcasts(Some("not now"));
    scenario.crash(name, |files| caught_up(files, &lab.chain));
}

#[test]
fn crash_block_connect() {
    let first = pay(1, &[(OURS, 100)]);
    let before = |chain: &FakeChain| {
        chain.mine(vec![first.clone()]);
    };
    crash_chain("connected blocks", before, |chain| {
        let paid = pay(2, &[(OURS, 7), (THEIRS, 1)]);
        let sent = spend(&[(&first, 0), (&paid, 0)], &[(CHANGE, 90)]);
        chain.add_to_mempool(paid.clone());
        chain.mine(vec![pay(3, &[(THEIRS, 1)]), paid]);
        chain.mine(vec![sent.clone(), spend(&[(&sent, 0)], &[(THEIRS, 80)])]);
    });
}

#[test]
fn crash_reorg() {
    let first = pay(1, &[(OURS, 100), (OURS, 50)]);
    let sent = spend(&[(&first, 0)], &[(CHANGE, 90)]);
    let next = spend(&[(&sent, 0), (&first, 1)], &[(CHANGE, 80)]);
    let double = spend(&[(&first, 0), (&first, 1)], &[(THEIRS, 95), (CHANGE, 1)]);
    let kept = pay(2, &[(OURS, 7)]);
    let before = |chain: &FakeChain| {
        chain.mine(vec![first.clone()]);
        chain.mine(vec![sent, kept.clone()]);
        chain.mine(vec![next]);
    };
    crash_chain("a reorg", before, |chain| {
        chain.reorg(2, vec![vec![kept.clone()], vec![double], vec![]]);
    });
}

/// What the mempool has got is on disk.
#[test]
fn crash_commit_broadcast() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create_keyed(&service, "w");
    let paid = pay(1, &[(OURS, 100)]);
    lab.chain.mine(vec![paid.clone()]);
    service.unload(wallet, None).expect("unloads");
    let wallet = load(&service, "w");
    let mut scenario = Scenario::start(lab.files(), scanned(&service));

    let accepted = |event| {
        if matches!(event, inbox::Event::AddedToMempool(_)) {
            vfs::acked(1, true);
        }
    };
    let handler = lab.chain.handle_notifications(Arc::new(inbox::Sink(accepted)));
    // An address used before: a new one would move a pool, in a write of its own.
    let sent = spend(&[(&paid, 0)], &[(THEIRS, 50), (OURS, 40)]);
    with_ops(&*wallet, |ops| ops.commit_transaction(sent.clone(), BTreeMap::new(), vec![]))
        .expect("commits");
    assert_eq!(lab.chain.broadcasts().len(), 1);
    handler.disconnect();
    lab.chain.remove_from_mempool(&sent.txid(), MempoolRemovalReason::Expiry);
    wallet.sync_with_chain().expect("syncs");
    scenario.states.push(scanned(&service));
    service.unload(wallet, None).expect("unloads");
    // The load would broadcast it again.
    lab.chain.refuse_broadcasts(Some("not now"));
    scenario.crash("a payment", |files| caught_up(files, &lab.chain));
}

/// Calls of a user after each other, each of which returns before the next.
type Call<'a> = &'a dyn Fn(&mut dyn WalletOps) -> crate::Result<()>;

fn crash_calls(name: &str, calls: &[Call<'_>]) {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create_keyed(&service, "w");
    lab.chain.mine(vec![pay(1, &[(OURS, 100), (OURS, 50)])]);
    lab.chain.mine(Vec::new());
    wallet.sync_with_chain().expect("syncs");
    service.unload(wallet, None).expect("unloads");

    let mut scenario = Scenario::start(lab.files(), lab.state().expect("loads").expect("a wallet"));
    let wallet = load(&service, "w");
    for call in calls {
        with_ops(&*wallet, |ops| call(ops)).expect("works");
        scenario.acked(state(&*wallet));
    }
    service.unload(wallet, None).expect("unloads");
    scenario.crash(name, |files| {
        let mut copy = Lab::of(files, ALL);
        copy.chain = lab.chain.clone();
        copy.state()?.ok_or_else(|| "the wallet is gone".to_owned())
    });
}

#[test]
fn crash_lock_coin() {
    let paid = pay(1, &[(OURS, 100), (OURS, 50)]).txid();
    let [first, second] = [0, 1].map(|n| OutPoint::new(paid, n));
    crash_calls(
        "locked coins",
        &[
            &|ops| ops.lock_coin(&first, true).map(drop),
            &|ops| ops.lock_coin(&second, true).map(drop),
            &|ops| ops.unlock_coin(&first, true).map(drop),
            &|ops| ops.unlock_all_coins(),
        ],
    );
}

#[test]
fn crash_import_pruned() {
    let imported = pay(2, &[(OURS, 7)]);
    crash_calls(
        "imported transactions",
        &[&|ops| {
            let block = ops.last_block().expect("a block");
            ops.import_pruned_funds(imported.clone(), block, 0)
        }],
    );
}

#[test]
fn crash_remove_txs() {
    let paid = pay(1, &[(OURS, 100), (OURS, 50)]);
    let sent = spend(&[(&paid, 0)], &[(CHANGE, 90)]);
    crash_calls(
        "removed transactions",
        &[
            &|ops| {
                let block = ops.last_block().expect("a block");
                ops.import_pruned_funds(sent.clone(), block, 0)
            },
            &|ops| ops.remove_txs(&[paid.txid(), sent.txid()]).map(drop),
        ],
    );
}

/// A payment whose commit fails is not sent, and a wallet whose file failed sends nothing more.
#[test]
fn a_file_that_fails_sends_nothing() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create_keyed(&service, "w");
    let commit = |tx: TxRef| {
        with_ops(&*wallet, |ops| ops.commit_transaction(tx.clone(), BTreeMap::new(), vec![]))
    };
    lab.chain.refuse_broadcasts(Some("not now"));
    commit(pay(1, &[(OURS, 1)])).expect("commits");
    lab.chain.refuse_broadcasts(None);
    let before = lab.chain.broadcasts().len();
    vfs::fail(0, usize::MAX);
    commit(pay(2, &[(OURS, 2)])).expect_err("is not stored");
    assert_ne!(vfs::heal(), 0);
    let resent = with_ops(&*wallet, |ops| Ok(ops.resubmit(true, true))).expect("reads");
    assert_eq!((resent.len(), lab.chain.broadcasts().len()), (0, before));
}

/// What a payment changes, but for the state of the transactions and the sums, which depend on the
/// chain.
fn kept(wallet: &LoadedWallet) -> State {
    let mut kept = state(wallet);
    kept.retain(|name, _| !matches!(name.as_str(), "last block" | "locator" | "balances"));
    for (name, value) in &mut kept {
        if name.starts_with("tx ") {
            value.clear();
        }
    }
    let scripts = wallet.monitor_set().scripts.len();
    kept.insert("scripts".to_owned(), scripts.to_string());
    kept
}

/// A payment to an address that was not given out: the transaction, the moved pool, its new scripts
/// and the address book entries are there together or not at all.
#[test]
fn crash_a_block_that_moves_a_pool() {
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    let service = lab.service();
    let wallet = create_keyed(&service, "w");
    let receive = ahead(&*wallet, Pool::External, KEYPOOL as usize);
    let change = ahead(&*wallet, Pool::Internal, KEYPOOL as usize);
    let first = kept(&service.loaded("w"));
    service.unload(wallet, None).expect("unloads");

    let mut scenario = Scenario::start(lab.files(), first);
    let wallet = load(&service, "w");
    for paid in [pay(1, &[(&receive[1], 7), (&change[2], 1)]), pay(2, &[(&receive[2], 8)])] {
        lab.chain.mine(vec![paid]);
        wallet.sync_with_chain().expect("syncs");
        scenario.acked(kept(&service.loaded("w")));
    }
    service.unload(wallet, None).expect("unloads");
    assert_eq!(
        scenario.states.iter().map(|state| &state["scripts"]).collect::<Vec<_>>(),
        ["9", "14", "15"]
    );

    scenario.crash("a block that moves a pool", |files| {
        let lab = Lab::of(files, ALL);
        // Without a service, whose load would top up.
        Ok(kept(&open(lab.root.path(), "w", KEYPOOL)))
    });
}
