//! A power loss and an I/O error at every point of a migration (WL2 design §17.3), also of one that
//! takes back its new wallets. There is the whole legacy wallet or all of the new ones, and no file
//! ever has a secret of an encrypted wallet in clear.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use dash_sqlite_crash::image::{Choice, Files, Point, required};
use dash_sqlite_crash::vfs::{self, Event};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{WalletError, WalletKind, WalletLoader as _};
use tempfile::TempDir;

use super::crash::{check_images, event_name};
use super::encrypt::{FIRST, opened, unlock};
use super::encrypt_crash::leak;
use super::export::START;
use super::import_plan::{assert_same, needles};
use super::migrate::{SOLVABLE, WATCHED, make_old, migrate};
use super::recording::RecordingFs;
use super::{State, config, load, params, service_with};
use crate::db::Storage;
use crate::db::tables::ALL;
use crate::keys::Kdf;
use crate::{Options, ServiceConfig, WalletService};

/// The images of one point up to which every combination of the directories is tried; above it, each
/// of one directory with the least and the most of the others.
const EXHAUSTIVE: usize = 32;

/// The wallets' directories by their names, but those without one.
type Dirs = BTreeMap<String, Files>;

const EXTRA: [&str; 2] = [WATCHED, SOLVABLE];

/// Wallet directories whose files go through the recording, on a chain that stays.
struct Lab {
    root: TempDir,
    chain: Arc<FakeChain>,
}

impl Lab {
    fn of(dirs: &Dirs, chain: &Arc<FakeChain>) -> Lab {
        vfs::register();
        let root = tempfile::tempdir().expect("a directory under TMPDIR");
        for (dir, files) in dirs {
            let dir = root.path().join(dir);
            fs::create_dir(&dir).expect("creates");
            for (name, bytes) in files {
                fs::write(dir.join(name), bytes).expect("writes");
            }
        }
        Lab {
            root,
            chain: Arc::clone(chain),
        }
    }

    /// A service whose load number `fails` fails, counted from 0.
    fn service(&self, fails: Option<usize>) -> Arc<WalletService> {
        let fs = Arc::new(RecordingFs::new(self.root.path().to_owned()));
        let mut storage = Storage::new(&params(), fs, ALL, false);
        storage.vfs = Some(vfs::NAME);
        let loads = AtomicUsize::new(0);
        let config = ServiceConfig {
            options: Arc::new(move |_| match Some(loads.fetch_add(1, Ordering::SeqCst)) == fails {
                true => Err("on purpose".into()),
                false => Ok(Options::default()),
            }),
            ..config(self.root.path())
        };
        WalletService::with_storage(config, (storage, Kdf::new(&params())), self.chain.clone())
    }

    /// The files but the locks', which are empty and no part of a recording.
    fn dirs(&self) -> Dirs {
        let list = |path: PathBuf| {
            let entries = fs::read_dir(path).expect("lists").map(|entry| entry.expect("an entry"));
            entries.map(|entry| (entry.file_name().to_string_lossy().into_owned(), entry.path()))
        };
        list(self.root.path().to_owned())
            .map(|(dir, path)| {
                let files = list(path).filter(|(name, _)| name != "wallet.dat.rdashd-lock");
                (dir, files.map(|(name, path)| (name, fs::read(path).expect("reads"))).collect())
            })
            .collect()
    }
}

/// The legacy wallet `w` before its migration.
struct Old {
    base: Dirs,
    chain: Arc<FakeChain>,
    state: State,
    passphrase: Option<&'static str>,
    needles: Vec<Vec<u8>>,
    /// That of the new wallets, by [`found`].
    new: State,
}

fn put(all: &mut State, name: &str, state: State) {
    all.extend(state.into_iter().map(|(key, value)| (format!("{name} {key}"), value)));
}

/// The state of `w`, and of the wallets beside it when it is not the legacy one any more.
fn found(service: &WalletService) -> Result<State, String> {
    let mut all = State::new();
    let mut names = vec!["w".to_owned()];
    while let Some(name) = names.pop() {
        let wallet = match service.get(&name) {
            Some(wallet) => wallet,
            None => service.load(&name, None).map_err(|e| e.to_string())?.wallet,
        };
        if name == "w" && wallet.kind() == WalletKind::Descriptor {
            names.extend(EXTRA.map(|end| format!("w{end}")));
        }
        put(&mut all, &name, opened(&*wallet)?);
    }
    Ok(all)
}

/// Those of the main wallet that the migration of `w` in `base` makes, its descriptors' texts too.
fn new_secrets(base: &Dirs, chain: &Arc<FakeChain>, passphrase: Option<&str>) -> Vec<Vec<u8>> {
    let lab = Lab::of(base, chain);
    let service = lab.service(None);
    let migrated = migrate(&service, "w", passphrase).expect("migrates");
    if let Some(passphrase) = passphrase {
        unlock(&*migrated.wallet.wallet, passphrase).expect("unlocks");
    }
    let plan = service.export("w").expect("exports");
    let texts = plan.descriptors.iter().filter(|(one, _)| one.descriptor.contains("tprv"));
    assert!(texts.count() > 1, "the new wallet has secret keys");
    needles(&plan)
}

impl Old {
    fn new(passphrase: Option<&'static str>) -> Old {
        let chain = FakeChain::new();
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let service = service_with(dir.path(), chain.clone());
        let wallet = make_old(&service, &chain, "w", passphrase);
        chain.set_time(START);
        wallet.sync_with_chain().expect("syncs");
        let mut needles = needles(&service.export("w").expect("exports"));
        needles.extend(passphrase.map(|text| text.as_bytes().to_vec()));
        service.unload(wallet, None).expect("unloads");
        let files = Files::from([(
            "wallet.dat".to_owned(),
            fs::read(dir.path().join("w/wallet.dat")).expect("reads"),
        )]);
        let base = Dirs::from([("w".to_owned(), files)]);

        let lab = Lab::of(&base, &chain);
        let service = lab.service(None);
        let state = found(&service).expect("loads");
        needles.extend(new_secrets(&base, &chain, passphrase));
        drop(migrate(&service, "w", passphrase).expect("migrates"));
        let new = found(&service).expect("loads");
        service.shutdown().expect("shuts down");
        assert_same("loaded again", &new, &found(&lab.service(None)).expect("loads"));
        assert_ne!(state, new);
        Old {
            base,
            chain,
            state,
            passphrase,
            needles,
            new,
        }
    }

    /// The state that is found in `dirs`, once all of it is found to be right.
    fn check(&self, dirs: &Dirs) -> Result<State, String> {
        let leaking = |files| self.passphrase.and_then(|_| leak(files, &self.needles));
        if let Some(name) = dirs.values().find_map(leaking) {
            return Err(format!("{name} has a secret"));
        }
        let lab = Lab::of(dirs, &self.chain);
        let service = lab.service(None);
        let state = found(&service)?;
        let is_old = service.get("w").is_some_and(|wallet| wallet.kind() == WalletKind::Legacy);
        for name in EXTRA.map(|end| format!("w{end}")).iter().filter(|_| is_old) {
            // It is whole when it is there at all.
            let beside = match service.load(name, None) {
                Ok(loaded) => loaded.wallet,
                Err(WalletError::NotFound(_)) => continue,
                Err(e) => return Err(format!("{name}: {e}")),
            };
            let mut one = State::new();
            put(&mut one, name, opened(&*beside)?);
            if !one.iter().all(|(key, value)| self.new.get(key) == Some(value)) {
                return Err(format!("{name} is another one"));
            }
        }
        service.shutdown().map_err(|e| e.to_string())?;
        let left = lab.dirs();
        let left: Vec<_> = left.values().flat_map(Files::keys).collect();
        if left.iter().any(|name| name.contains("rdashd-new")) {
            return Err(format!("files left: {left:?}"));
        }
        if !is_old {
            let files = &dirs["w"];
            let backup = files.iter().find(|(name, _)| name.ends_with(".legacy.bak"));
            let (_, backup) = backup.ok_or("the backup is gone")?;
            let files = Files::from([("wallet.dat".to_owned(), backup.clone())]);
            let lab = Lab::of(&Dirs::from([("w".to_owned(), files)]), &self.chain);
            if found(&lab.service(None))? != self.state {
                return Err("the backup is not the legacy wallet".into());
            }
        }
        Ok(state)
    }

    /// Migrates `w`, with a load that fails or without, and gives the log and the end of it.
    fn record(&self, fails: Option<usize>) -> (Vec<(PathBuf, Event)>, PathBuf, Dirs) {
        let lab = Lab::of(&self.base, &self.chain);
        // Its load is not the migration's.
        let service = lab.service(fails.map(|fails| fails + 1));
        drop(load(&service, "w"));
        let base = lab.dirs();
        assert_eq!(base, self.base, "a load writes nothing");
        vfs::start();
        let migrated = migrate(&service, "w", self.passphrase).map(drop);
        assert_eq!(migrated.is_err(), fails.is_some(), "{migrated:?}");
        vfs::acked(1, true);
        let log = vfs::stop_with_dirs();
        service.shutdown().expect("shuts down");
        (log, lab.root.path().to_owned(), lab.dirs())
    }
}

/// The events of one directory, and where each is in the whole log.
struct OneDir {
    name: String,
    base: Files,
    log: Vec<Event>,
    places: Vec<usize>,
}

impl OneDir {
    fn all(log: &[(PathBuf, Event)], root: &PathBuf, base: &Dirs) -> Vec<OneDir> {
        let mut names: Vec<_> = log
            .iter()
            .filter(|(dir, _)| dir.parent() == Some(root))
            .map(|(dir, _)| dir.file_name().expect("a name").to_string_lossy().into_owned())
            .collect();
        names.sort();
        names.dedup();
        names
            .into_iter()
            .map(|name| {
                let dir = root.join(&name);
                // A sync of the root is one of what each directory is in.
                let its = log.iter().enumerate().filter(|(_, (of, _))| *of == dir || of == root);
                let (places, log) = its.map(|(place, (_, event))| (place, event.clone())).unzip();
                OneDir {
                    base: base.get(&name).cloned().unwrap_or_default(),
                    name,
                    log,
                    places,
                }
            })
            .collect()
    }

    /// The crash after the first `at` events of the whole log, and how many of them are its own.
    fn point(&self, at: usize) -> (usize, Point) {
        let its = self.places.partition_point(|place| *place < at);
        (its, Point::new(&self.base, &self.log, its))
    }

    fn image(&self, (_, point): &(usize, Point), choice: &Choice) -> Option<(String, Files)> {
        point.has_dir(choice).then(|| (self.name.clone(), point.image(choice)))
    }
}

/// What a crash after the first `at` events may leave.
fn images(dirs: &[OneDir], at: usize) -> Vec<Dirs> {
    let points: Vec<_> = dirs.iter().map(|dir| dir.point(at)).collect();
    let choices: Vec<_> = points
        .iter()
        .map(|(its, point)| match point.choices() <= EXHAUSTIVE as u64 {
            true => point.all(),
            false => point.sampled(4, 4, 4, *its as u64),
        })
        .collect();
    let image = |chosen: &[&Choice]| -> Dirs {
        let parts = dirs.iter().zip(&points).zip(chosen);
        parts.filter_map(|((dir, point), choice)| dir.image(point, choice)).collect()
    };
    let mut images = Vec::new();
    if choices.iter().map(Vec::len).product::<usize>() <= EXHAUSTIVE {
        let mut all = vec![Vec::new()];
        for its in &choices {
            let with = |chosen: &Vec<_>, choice| chosen.iter().copied().chain([choice]).collect();
            all = all
                .iter()
                .flat_map(|chosen| its.iter().map(move |one| with(chosen, one)))
                .collect();
        }
        images.extend(all.iter().map(|chosen: &Vec<&Choice>| image(chosen)));
        return images;
    }
    for keeps in [false, true] {
        let others: Vec<_> =
            points.iter().map(|(_, point)| point.choice_where(|_, _| keeps)).collect();
        for (n, its) in choices.iter().enumerate() {
            let mut chosen: Vec<_> = others.iter().collect();
            for choice in its {
                chosen[n] = choice;
                images.push(image(&chosen));
            }
        }
    }
    images
}

fn crash_migrate(name: &str, passphrase: Option<&'static str>, fails: Option<usize>) {
    let _serial = vfs::serial();
    let old = Old::new(passphrase);
    let (log, root, end) = old.record(fails);
    let (expected, files) = match fails {
        // The last of both is the one that the log acknowledges.
        Some(_) => (vec![old.new.clone(), old.state.clone()], 1),
        None => (vec![old.state.clone(), old.new.clone()], 3),
    };
    assert_eq!(end.len(), files, "{:?}", end.keys());
    let has_secret = log.iter().any(|(_, event)| match event {
        Event::Write {
            data,
            ..
        } => old.needles.iter().any(|needle| super::encrypt::has(data, needle)),
        _ => false,
    });
    assert_eq!(has_secret, passphrase.is_none(), "{name}");

    let dirs = OneDir::all(&log, &root, &old.base);
    let events: Vec<_> = log.into_iter().map(|(_, event)| event).collect();
    // Before the first new wallet has its name, a load that will fail makes no difference.
    let is_named = |event: &Event| matches!(event, Event::Rename { to, .. } if to == "wallet.dat");
    let first = match fails {
        Some(_) => events.iter().position(is_named).expect("a new wallet"),
        None => 0,
    };
    let images =
        (first..=events.len()).flat_map(|at| images(&dirs, at).into_iter().map(move |i| (at, i)));
    let saw = [AtomicBool::new(false), AtomicBool::new(false)];
    let (count, distinct) = check_images(
        &expected,
        images,
        |dirs| {
            let state = old.check(dirs)?;
            saw[usize::from(state == old.new)].store(true, Ordering::SeqCst);
            Ok(state)
        },
        |at, commit| {
            let after = at.checked_sub(1).map(|last| event_name(&events[last]));
            match commit {
                Ok(commit) if *commit >= required(&events, at) => {}
                other => panic!("{name}, a crash after event {at} ({after:?}): {other:?}"),
            }
        },
    );
    assert!(saw.iter().all(|saw| saw.load(Ordering::SeqCst)), "{name}: both wallets are found");
    println!("{name}: {} events, {count} images, {distinct} distinct", events.len());
}

#[test]
fn crash_migrate_wallet() {
    crash_migrate("migrate", None, None);
}

#[test]
fn crash_migrate_wallet_with_a_passphrase() {
    crash_migrate("migrate encrypted", Some(FIRST), None);
}

/// The load of the main wallet, which is the last, fails.
#[test]
fn crash_migrate_wallet_and_take_it_back() {
    crash_migrate("migrate and take back", None, Some(2));
}

#[test]
fn crash_migrate_wallet_with_a_passphrase_and_take_it_back() {
    crash_migrate("migrate encrypted and take back", Some(FIRST), Some(2));
}

/// One call of all that change a file fails, each in its turn.
fn io_error_migrate(passphrase: Option<&'static str>, fails: Option<usize>) {
    let _serial = vfs::serial();
    let old = Old::new(passphrase);
    let (mut seen, mut kept_out) = ([0; 3], 0);
    for skip in 0.. {
        let lab = Lab::of(&old.base, &old.chain);
        let service = lab.service(fails.map(|fails| fails + 1));
        drop(load(&service, "w"));
        vfs::fail(skip, 1);
        let migrated = migrate(&service, "w", passphrase).map(drop).map_err(|e| e.to_string());
        let failed = vfs::heal();
        let what = format!("call {skip}: {migrated:?}");
        let is_loaded = service.get("w").is_some();
        service.shutdown().expect("shuts down");
        let dirs = lab.dirs();
        let state = old.check(&dirs).unwrap_or_else(|e| panic!("{what}: {e}"));
        let lost = |text: &str| migrated.as_ref().is_err_and(|e| e.contains(text));
        // With an error of the load on a line of its own, the old wallet is back and does not load.
        let is_new = lost("Unable to restore backup") && !lost("\nWallet ");
        if migrated.is_ok() || is_new {
            assert_same(&what, &old.new, &state);
            assert!(fails.is_none() || migrated.is_err(), "{what}");
            seen[if migrated.is_ok() {
                0
            } else {
                1
            }] += 1;
        } else {
            assert_same(&what, &old.state, &state);
            // One failure is the migration's. When its load fails too, there are two.
            assert!(is_loaded || fails.is_some(), "{what}");
            let not_durable = lost("\nThe wallet is not loaded again.");
            assert!(!(is_loaded && not_durable), "{what}");
            kept_out += usize::from(not_durable);
            // An empty directory is nobody's wallet.
            let left = dirs.values().filter(|files| !files.is_empty()).count();
            assert!(left == 1 || lost("Unable to cleanup"), "{what}: {:?}", dirs.keys());
            seen[2] += 1;
        }
        if failed == 0 {
            assert_eq!(migrated.is_err(), fails.is_some());
            break;
        }
    }
    println!("migrated {}, not restored {}, as before {}", seen[0], seen[1], seen[2]);
    assert!(seen[2] > 30 && (seen[1] > 0) == fails.is_some(), "{seen:?}");
    assert_eq!(kept_out, usize::from(fails.is_some()), "one sync makes the old name durable");
}

#[test]
fn io_error_migrate_wallet_crash() {
    io_error_migrate(None, None);
}

#[test]
fn io_error_migrate_wallet_with_a_passphrase_crash() {
    io_error_migrate(Some(FIRST), None);
}

#[test]
fn io_error_migrate_wallet_and_take_it_back_crash() {
    io_error_migrate(None, Some(2));
}
