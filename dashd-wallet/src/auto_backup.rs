//! Automatic backups of legacy wallets (`-createwalletbackups`, `AutoBackupWallet`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, SystemTime};

use dash_clock::format_iso8601_date_time;

use crate::db::UNFINISHED_BACKUP;

const LOCKED: &str = "Wallet is locked, can't replenish keypool! Automatic backups and mixing are \
                      disabled, please unlock your wallet to replenish keypool.";

const NOT_SUPPORTED: &str = "Automatic wallet backups are not supported!\n";
const EXISTS: &str = "Failed to create backup, file already exists! This could happen if you \
                      restarted wallet in less than 60 seconds. You can continue if you are ok \
                      with this.";

/// After this long nobody writes to an unfinished backup any more.
const CUT_OFF: Duration = Duration::from_secs(60 * 60);

/// The process's backup setting and state, for all its wallets (`nWalletBackups`), and where the
/// backups go.
#[derive(Debug)]
pub struct AutoBackups {
    dir: Result<PathBuf, String>,
    /// Without the limit of 10.
    setting: i32,
    state: AtomicI32,
}

/// Off, as with `-createwalletbackups=0`.
impl Default for AutoBackups {
    fn default() -> Self {
        AutoBackups::new(0, Ok(PathBuf::new()))
    }
}

/// The open wallet a backup is made of.
#[derive(Debug)]
pub struct Source<'a> {
    pub name: &'a str,
    pub descriptors: bool,
    pub blank: bool,
    /// `IsLocked(true)`: locked for mixing too.
    pub locked: bool,
}

/// What `AutoBackupWallet` returns and fills in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub done: bool,
    /// Loading or creating the wallet fails with it.
    pub error: Option<String>,
    pub warnings: Vec<String>,
}

/// The name of a wallet's backups without the time.
fn stem(name: &str) -> &str {
    match name {
        "" => "wallet.dat",
        name => name,
    }
}

/// Whether `file` has the name of a backup of that wallet.
fn is_backup(file: &str, stem: &str) -> bool {
    let time = file.strip_prefix(stem).and_then(|file| file.strip_prefix('.'));
    time.is_some_and(|time| {
        time.len() == "YYYY-MM-DD-HH-MM".len()
            && time.bytes().enumerate().all(|(i, byte)| match i {
                4 | 7 | 10 | 13 => byte == b'-',
                _ => byte.is_ascii_digit(),
            })
    })
}

/// Whether `file` has the name of such a backup while it is being made.
fn is_unfinished(file: &str, stem: &str) -> bool {
    let named = file.strip_suffix(UNFINISHED_BACKUP).and_then(|file| file.rsplit_once('.'));
    named.is_some_and(|(file, id)| {
        id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()) && is_backup(file, stem)
    })
}

/// Makes `dir`. The names of new directories are durable where the system can do that.
fn make_dirs(dir: &Path) -> io::Result<()> {
    let missing = dir.ancestors().take_while(|dir| !dir.exists()).count();
    fs::create_dir_all(dir)?;
    for parent in dir.ancestors().skip(1).take(missing) {
        let _ = fs::File::open(parent).and_then(|parent| parent.sync_all());
    }
    Ok(())
}

/// Also by a link to nothing, which a copy would follow.
fn is_taken(file: &Path) -> bool {
    fs::symlink_metadata(file).is_ok()
}

fn warning(text: String, log: &impl Fn(&str)) -> Outcome {
    log(&format!("{text}\n"));
    Outcome {
        warnings: vec![text],
        ..Outcome::default()
    }
}

impl AutoBackups {
    /// `InitAutoBackup`: `setting` is `-createwalletbackups`, `dir` is `-walletbackupsdir`, whose
    /// error counts once a backup is made.
    // Core: wallet/wallet.cpp:3740
    pub fn new(setting: i64, dir: Result<PathBuf, String>) -> AutoBackups {
        let setting = setting as i32;
        AutoBackups {
            dir,
            setting,
            state: AtomicI32::new(setting.clamp(0, 10)),
        }
    }

    /// How many backups to keep; 0 for off, -1 after a failure, and -2 when the last wallet was
    /// locked, so that its key pool was not filled.
    pub fn state(&self) -> i32 {
        self.state.load(Ordering::Relaxed)
    }

    /// Turns them on again when a locked wallet has turned them off, once an unlocked one has
    /// filled its key pool. The limit of 10 is for the start only.
    // Core: wallet/wallet.cpp:4257
    pub fn key_pool_filled(&self) {
        let _ = self.state.compare_exchange(-2, self.setting, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// `AutoBackupWallet` of an open wallet. `backup` writes it to a file and notes how many keys
    /// are left; `log` takes the wallet's log lines. A directory that cannot be made is an error
    /// here, where Core lets the exception pass.
    // Core: wallet/wallet.cpp:3759
    pub fn create(
        &self,
        source: &Source<'_>,
        now: i64,
        backup: impl FnOnce(&Path) -> Result<(), String>,
        log: impl Fn(&str),
    ) -> Outcome {
        let refused = if source.descriptors {
            Some(NOT_SUPPORTED)
        } else if source.blank {
            Some("Wallet is blank, won't create new backup for it!\n")
        } else {
            None
        };
        let (file, keep) = match self.place(refused, source.name, now, &log) {
            Ok(place) => place,
            Err(outcome) => return outcome,
        };
        if backup(&file).is_err() {
            return self.failed(format!("Failed to create backup {}!", file.display()), &log);
        }
        if source.locked {
            // A failure of another wallet's backup stays.
            let (on, off) = (keep as i32, -2);
            let _ = self.state.compare_exchange(on, off, Ordering::Relaxed, Ordering::Relaxed);
            return warning(LOCKED.into(), &log);
        }
        self.remove_old(source.name, keep, &log)
    }

    /// `AutoBackupWallet` of the file `wallet`, before the wallet `name` is read from it. `copy`
    /// writes a copy of it. One that is there already stays: it is of the same minute.
    // Core: wallet/wallet.cpp:3248, :3842-3863
    pub fn before_load(
        &self,
        name: &str,
        descriptors: bool,
        wallet: &Path,
        now: i64,
        copy: impl FnOnce(&Path) -> Result<(), String>,
        log: impl Fn(&str),
    ) -> Outcome {
        let refused = descriptors.then_some(NOT_SUPPORTED);
        let (file, keep) = match self.place(refused, name, now, &log) {
            Ok(place) => place,
            Err(outcome) => return outcome,
        };
        if is_taken(&file) {
            return warning(EXISTS.into(), &log);
        }
        if let Err(e) = copy(&file) {
            return self.failed(format!("Failed to create backup, error: {e}"), &log);
        }
        log(&format!("Creating backup of {} -> {}\n", wallet.display(), file.display()));
        self.remove_old(name, keep, &log)
    }

    /// The file of the next backup and how many to keep, or what comes of making none.
    fn place(
        &self,
        refused: Option<&str>,
        name: &str,
        now: i64,
        log: &impl Fn(&str),
    ) -> Result<(PathBuf, usize), Outcome> {
        let keep = usize::try_from(self.state()).unwrap_or(0);
        let off = (keep == 0).then_some("Automatic wallet backups are disabled!\n");
        if let Some(line) = refused.or(off) {
            log(line);
            return Err(Outcome::default());
        }
        let dir = self.dir(log).map_err(|error| {
            log(&format!("{error}\n"));
            self.state.store(-1, Ordering::Relaxed);
            Outcome {
                error: Some(error),
                ..Outcome::default()
            }
        })?;
        let minute = format_iso8601_date_time(now)[..16].replace(['T', ':'], "-");
        Ok((dir.join(format!("{}.{minute}", stem(name))), keep))
    }

    /// The directory, made when it is not there.
    fn dir(&self, log: &impl Fn(&str)) -> Result<&Path, String> {
        let dir = self.dir.as_ref().map_err(String::clone)?;
        let name = dir.display();
        if dir.exists() {
            let error = || format!("{name} is not a valid backup folder!");
            return dir.is_dir().then_some(&**dir).ok_or_else(error);
        }
        log(&format!("Creating backup folder {name}\n"));
        match make_dirs(dir) {
            Ok(()) => Ok(dir),
            Err(_) => Err(format!("Wasn't able to create wallet backup folder {name}!")),
        }
    }

    fn failed(&self, text: String, log: &impl Fn(&str)) -> Outcome {
        self.state.store(-1, Ordering::Relaxed);
        warning(text, log)
    }

    fn remove_old(&self, name: &str, keep: usize, log: &impl Fn(&str)) -> Outcome {
        match self.try_remove_old(stem(name), keep, log) {
            Ok(()) => Outcome {
                done: true,
                ..Outcome::default()
            },
            Err(e) => warning(format!("Failed to delete backup, error: {e}"), log),
        }
    }

    /// Keeps the `keep` newest backups of the wallet, none that a crash cut off, and every file
    /// with another name.
    fn try_remove_old(&self, stem: &str, keep: usize, log: &impl Fn(&str)) -> io::Result<()> {
        let mut backups: Vec<(SystemTime, PathBuf)> = Vec::new();
        for entry in fs::read_dir(self.dir.as_ref().map_err(|e| io::Error::other(&**e))?)? {
            let entry = entry?;
            let (name, path) = (entry.file_name(), entry.path());
            let name = name.to_str().unwrap_or_default();
            if !path.is_file() {
                continue;
            }
            if is_backup(name, stem) {
                backups.push((path.metadata()?.modified()?, path));
            } else if is_unfinished(name, stem)
                && path.metadata()?.modified()?.elapsed().is_ok_and(|age| age > CUT_OFF)
            {
                fs::remove_file(path)?;
            }
        }
        backups.sort();
        let old = backups.len().saturating_sub(keep);
        for (_, path) in backups.iter().take(old).rev() {
            fs::remove_file(path)?;
            log(&format!("Old backup deleted: {}\n", path.display()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use super::*;

    const NOW: i64 = 1_700_000_000;
    const MAIN: Source<'_> = Source {
        name: "",
        descriptors: false,
        blank: false,
        locked: false,
    };

    /// A backup of `source` at `now`, by a wallet that writes a file or fails, and the log.
    fn create(backups: &AutoBackups, source: &Source<'_>, now: i64, ok: bool) -> (Outcome, String) {
        let lines = RefCell::new(String::new());
        let write = |file: &Path| match ok {
            true => fs::write(file, "wallet").map_err(|e| e.to_string()),
            false => Err("no".to_owned()),
        };
        let outcome = backups.create(source, now, write, |line| lines.borrow_mut().push_str(line));
        let dir = backups.dir.as_ref().map_or("-".into(), |dir| dir.display().to_string());
        let lines = lines.into_inner().replace(&dir, "DIR").replace('\\', "/");
        (outcome, lines)
    }

    fn files(backups: &AutoBackups) -> Vec<String> {
        let entries = fs::read_dir(backups.dir.as_ref().expect("a path")).expect("a directory");
        let mut names: Vec<_> =
            entries.map(|e| e.expect("read").file_name().into_string().expect("UTF-8")).collect();
        names.sort();
        names
    }

    fn done() -> Outcome {
        Outcome {
            done: true,
            ..Outcome::default()
        }
    }

    #[test]
    fn a_backup_is_named_by_wallet_and_minute() {
        let root = tempfile::tempdir().expect("a directory");
        let backups = AutoBackups::new(99, Ok(root.path().join("a/backups")));
        assert_eq!(backups.state(), 10);
        assert_eq!(
            create(&backups, &MAIN, NOW, true),
            (done(), "Creating backup folder DIR\n".into())
        );
        let named = Source {
            name: "w.1",
            ..MAIN
        };
        assert_eq!(create(&backups, &named, NOW + 60, true), (done(), String::new()));
        assert_eq!(files(&backups), ["w.1.2023-11-14-22-14", "wallet.dat.2023-11-14-22-13"]);
    }

    #[test]
    fn only_the_newest_backups_of_the_wallet_stay() {
        let root = tempfile::tempdir().expect("a directory");
        let backups = AutoBackups::new(2, Ok(root.path().to_owned()));
        let age = |name: &str, minutes: u64| {
            let file = fs::File::create(root.path().join(name)).expect("created");
            let then = SystemTime::now() - Duration::from_secs(60 * minutes);
            file.set_modified(then).expect("set");
        };
        age("wallet.dat.2023-11-14-21-01", 3);
        age("wallet.dat.2023-11-14-21-02", 1);
        age("wallet.dat.2023-11-14-21-03", 2);
        age("wallet.dat.2023-11-14-21-05.0123456789abcdef.rdashd-backup", 61);
        let others = [
            "wallet",
            "wallet.2023-11-14-21-01",
            "wallet.dat",
            "wallet.dat.1",
            "wallet.dat.1.2023-11-14-21-01",
            "wallet.dat.2023-11-14",
            "wallet.dat.2023-11-14-21-05.rdashd-backup",
            "wallet.dat.2023-11-14-21-05.mine.rdashd-backup",
            "wallet.dat.mine.rdashd-backup",
            "wallet.dat.txt",
            "other.2023-11-14-21-05.0123456789abcdef.rdashd-backup",
        ];
        others.iter().for_each(|name| age(name, 99));
        // Another node may be writing it.
        age("wallet.dat.2023-11-14-21-06.0123456789abcdef.rdashd-backup", 59);
        fs::create_dir(root.path().join("wallet.dat.2023-11-14-21-04")).expect("created");
        let (outcome, log) = create(&backups, &MAIN, NOW, true);
        assert_eq!(outcome, done());
        assert_eq!(
            log,
            "Old backup deleted: DIR/wallet.dat.2023-11-14-21-03\n\
             Old backup deleted: DIR/wallet.dat.2023-11-14-21-01\n"
        );
        let mut expected = others.to_vec();
        expected.extend([
            "wallet.dat.2023-11-14-21-02",
            "wallet.dat.2023-11-14-21-04",
            "wallet.dat.2023-11-14-21-06.0123456789abcdef.rdashd-backup",
            "wallet.dat.2023-11-14-22-13",
        ]);
        expected.sort_unstable();
        assert_eq!(files(&backups), expected);
    }

    #[test]
    fn some_wallets_get_none() {
        let root = tempfile::tempdir().expect("a directory");
        let dir = root.path().join("backups");
        let backups = |setting| AutoBackups::new(setting, Ok(dir.clone()));
        let descriptors = Source {
            descriptors: true,
            ..MAIN
        };
        let blank = Source {
            blank: true,
            ..MAIN
        };
        for (setting, source, line) in [
            (1, &descriptors, "Automatic wallet backups are not supported!\n"),
            (1, &blank, "Wallet is blank, won't create new backup for it!\n"),
            (0, &MAIN, "Automatic wallet backups are disabled!\n"),
            (-5, &MAIN, "Automatic wallet backups are disabled!\n"),
        ] {
            let backups = backups(setting);
            assert_eq!(create(&backups, source, NOW, true), (Outcome::default(), line.into()));
            assert_eq!(backups.state(), i32::from(setting == 1));
        }
        assert!(!dir.exists());
    }

    /// `-walletbackupsdir=` has no path, which matters to a wallet that gets a backup only.
    #[test]
    fn a_directory_without_a_path_fails_the_backup() {
        let backups = |setting| AutoBackups::new(setting, Err("no path".into()));
        let descriptors = Source {
            descriptors: true,
            ..MAIN
        };
        for (setting, source, state) in [(0, &MAIN, 0), (1, &descriptors, 1)] {
            let backups = backups(setting);
            assert_eq!(create(&backups, source, NOW, true).0, Outcome::default());
            assert_eq!(backups.state(), state);
        }
        let backups = backups(1);
        let (outcome, log) = create(&backups, &MAIN, NOW, true);
        assert_eq!((outcome.error.as_deref(), &*log), (Some("no path"), "no path\n"));
        assert_eq!(backups.state(), -1);
    }

    #[test]
    fn a_failure_turns_them_off() {
        let root = tempfile::tempdir().expect("a directory");
        let file = root.path().join("file");
        fs::write(&file, "").expect("written");
        for (dir, text) in [
            (file.clone(), "DIR is not a valid backup folder!"),
            (file.join("under"), "Wasn't able to create wallet backup folder DIR!"),
        ] {
            let backups = AutoBackups::new(1, Ok(dir.clone()));
            let (outcome, log) = create(&backups, &MAIN, NOW, true);
            let error = outcome.error.expect("an error");
            assert_eq!(error.replace(&dir.display().to_string(), "DIR"), text);
            assert!(!outcome.done && log.ends_with(&format!("{text}\n")), "{log}");
            assert_eq!(backups.state(), -1);
        }

        let backups = AutoBackups::new(1, Ok(root.path().join("backups")));
        let (outcome, log) = create(&backups, &MAIN, NOW, false);
        assert_eq!((outcome.done, &outcome.error, outcome.warnings.len()), (false, &None, 1));
        assert!(log.ends_with("Failed to create backup DIR/wallet.dat.2023-11-14-22-13!\n"));
        assert_eq!(backups.state(), -1);

        let backups = AutoBackups::new(1, Ok(root.path().join("backups")));
        let locked = Source {
            locked: true,
            ..MAIN
        };
        let (outcome, log) = create(&backups, &locked, NOW, true);
        assert_eq!(outcome.warnings, [LOCKED]);
        assert_eq!(log, format!("{LOCKED}\n"));
        assert_eq!(backups.state(), -2);
        assert_eq!(files(&backups).len(), 1, "the backup is made all the same");
    }

    #[test]
    fn a_locked_wallet_leaves_a_failure() {
        let root = tempfile::tempdir().expect("a directory");
        let backups = AutoBackups::new(1, Ok(root.path().to_owned()));
        let locked = Source {
            locked: true,
            ..MAIN
        };
        let other_fails = |file: &Path| {
            backups.state.store(-1, Ordering::Relaxed);
            fs::write(file, "wallet").map_err(|e| e.to_string())
        };
        let outcome = backups.create(&locked, NOW, other_fails, |_| {});
        assert_eq!((outcome.done, outcome.warnings), (false, vec![LOCKED.to_owned()]));
        assert_eq!(backups.state(), -1);
    }

    /// A backup of the wallet's file before a load, as [`create`] gives it.
    fn load(backups: &AutoBackups, descriptors: bool, now: i64, ok: bool) -> (Outcome, String) {
        let lines = RefCell::new(String::new());
        let copy = |file: &Path| match ok {
            true => fs::write(file, "copy").map_err(|e| e.to_string()),
            false => Err("no".to_owned()),
        };
        let log = |line: &str| lines.borrow_mut().push_str(line);
        let outcome = backups.before_load("w", descriptors, Path::new("W"), now, copy, log);
        let dir = backups.dir.as_ref().map_or("-".into(), |dir| dir.display().to_string());
        (outcome, lines.into_inner().replace(&dir, "DIR").replace('\\', "/"))
    }

    #[test]
    fn a_load_copies_the_file_once_a_minute() {
        let root = tempfile::tempdir().expect("a directory");
        let backups = AutoBackups::new(1, Ok(root.path().to_owned()));
        assert_eq!(load(&backups, true, NOW, true), (Outcome::default(), NOT_SUPPORTED.into()));
        let line = "Creating backup of W -> DIR/w.2023-11-14-22-13\n".to_owned();
        assert_eq!(load(&backups, false, NOW, true), (done(), line));

        let (outcome, log) = load(&backups, false, NOW, false);
        assert_eq!(outcome.warnings, [EXISTS]);
        assert_eq!((outcome.done, outcome.error, log), (false, None, format!("{EXISTS}\n")));
        assert_eq!(backups.state(), 1, "the next load makes one");

        let file = root.path().join("w.2023-11-14-22-13");
        let file = fs::File::options().write(true).open(file).expect("opened");
        file.set_modified(SystemTime::UNIX_EPOCH).expect("set");
        let (outcome, log) = load(&backups, false, NOW + 60, true);
        assert_eq!(outcome, done());
        assert!(log.ends_with("Old backup deleted: DIR/w.2023-11-14-22-13\n"), "{log}");
        assert_eq!(files(&backups), ["w.2023-11-14-22-14"]);

        let (outcome, _) = load(&backups, false, NOW + 120, false);
        assert_eq!(outcome.warnings, ["Failed to create backup, error: no"]);
        assert_eq!(backups.state(), -1);
        let off = "Automatic wallet backups are disabled!\n".to_owned();
        assert_eq!(load(&backups, false, NOW + 180, true), (Outcome::default(), off));
    }

    #[test]
    fn a_filled_key_pool_turns_them_on_again() {
        let root = tempfile::tempdir().expect("a directory");
        for (state, then) in [(-2, 3), (-1, -1), (0, 0), (3, 3)] {
            let backups = AutoBackups::new(3, Ok(root.path().to_owned()));
            backups.state.store(state, Ordering::Relaxed);
            backups.key_pool_filled();
            assert_eq!(backups.state(), then);
        }
        // Then more than 10 files stay.
        let backups = AutoBackups::new(12, Ok(root.path().to_owned()));
        assert_eq!(backups.state(), 10);
        backups.state.store(-2, Ordering::Relaxed);
        backups.key_pool_filled();
        assert_eq!(backups.state(), 12);
        for minute in 0..14 {
            assert!(load(&backups, false, NOW + 60 * minute, true).0.done);
        }
        assert_eq!(files(&backups).len(), 12);
    }
}
