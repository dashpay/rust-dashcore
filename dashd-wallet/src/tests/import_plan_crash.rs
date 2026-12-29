//! A power loss and an I/O error at every point of the import of a whole wallet (WL2 design §17.3).
//! The wallet is there as a whole or not at all, and no file of an encrypted one ever has a secret
//! in clear.

use dash_sqlite_crash::image::Files;
use dash_sqlite_crash::vfs::{self, Event};
use dashd_wallet_api::{ImportReport, WalletError, WalletImport, WalletLoader as _};

use super::State;
use super::crash::{Lab, Scenario};
use super::encrypt::{FIRST, has, opened, secret};
use super::encrypt_crash::leak;
use super::import_plan::{kinds, needles, plan_of, source};
use crate::Result;
use crate::db::tables::ALL;

/// What a load finds of the wallet: nothing when there is none.
fn found(lab: &Lab) -> std::result::Result<State, String> {
    let service = lab.service();
    let wallet = match service.load("w", None) {
        Ok(loaded) => loaded.wallet,
        Err(WalletError::NotFound(_)) => return Ok(State::new()),
        Err(e) => return Err(e.to_string()),
    };
    let state = opened(&*wallet)?;
    service.unload(wallet, None).map_err(|e| e.to_string())?;
    Ok(state)
}

fn import(lab: &Lab, plan: WalletImport) -> Result<ImportReport> {
    lab.service().import("w", plan)
}

fn crash_import(name: &str, kind: usize, with_passphrase: bool) {
    let (_dir, _chain, service, _wallet) = source(kinds().swap_remove(kind));
    let plan = || {
        let mut plan = plan_of(&service.loaded("w"));
        plan.encrypt_with = with_passphrase.then(|| secret(FIRST));
        plan
    };
    let mut needles = needles(&plan());
    needles.extend(with_passphrase.then(|| FIRST.into()));
    let leaks = |files: &Files| with_passphrase && leak(files, &needles).is_some();
    let _serial = vfs::serial();
    let whole = Lab::new(ALL);
    import(&whole, plan()).expect("imports");
    let whole = found(&whole).expect("loads");
    assert!(!whole.is_empty());

    let lab = Lab::new(ALL);
    let first = plan();
    let mut scenario = Scenario::start(Files::new(), State::new());
    import(&lab, first).expect("imports");
    scenario.acked(whole);
    let log = vfs::stop();
    assert_eq!(lab.files().into_keys().collect::<Vec<_>>(), ["wallet.dat"]);
    let has_secret = |event: &Event| match event {
        Event::Write {
            data,
            ..
        } => needles.iter().any(|needle| has(data, needle)),
        _ => false,
    };
    assert_eq!(log.iter().any(has_secret), !with_passphrase, "{name}");

    scenario.crash_log(name, log, |files| {
        if files.is_some_and(leaks) {
            return Err("a secret in clear".into());
        }
        let lab = Lab::of(files, ALL);
        let state = found(&lab)?;
        if state.is_empty() {
            // The name is free again.
            import(&lab, plan()).map_err(|e| e.to_string())?;
        }
        let mut left = lab.files();
        // The journal of a commit that is complete has no header, and the next write removes it.
        if left.get("wallet.dat-journal").is_some_and(|b| b.starts_with(&[0; 28])) {
            left.remove("wallet.dat-journal");
        }
        match left.len() {
            1 => Ok(state),
            _ => Err(format!("files left: {:?}", left.keys())),
        }
    });
}

#[test]
fn crash_import_plan() {
    crash_import("import", 1, false);
    crash_import("import legacy", 3, false);
}

#[test]
fn crash_import_plan_with_a_passphrase() {
    crash_import("import encrypted", 1, true);
    crash_import("import legacy encrypted", 3, true);
}

/// A file that is not to be a wallet can have secret keys in clear.
#[test]
fn a_refused_import_wipes_its_file() {
    let (_dir, _chain, service, _wallet) = source(kinds().swap_remove(1));
    let mut plan = plan_of(&service.loaded("w"));
    let needles = needles(&plan);
    // The load of the finished file says it.
    plan.flags |= 1 << 62;
    let _serial = vfs::serial();
    let lab = Lab::new(ALL);
    vfs::start();
    import(&lab, plan).expect_err("a flag that is not known");
    let log = vfs::stop();
    let has_secret = |event: &Event| match event {
        Event::Write {
            data,
            ..
        } => needles.iter().any(|needle| has(data, needle)),
        _ => false,
    };
    assert!(log.iter().any(has_secret));
    let name = "wallet.dat.rdashd-new";
    let deleted = log.iter().position(|event| match event {
        Event::Delete {
            file,
        } => file == name,
        _ => false,
    });
    let deleted = deleted.expect("it is deleted");
    let [.., overwritten, synced] = &log[..deleted] else {
        panic!("{log:?}");
    };
    assert!(matches!(overwritten, Event::Write { file, offset: 0, data }
        if file == name && !data.is_empty() && data.iter().all(|byte| *byte == 0)));
    assert!(matches!(synced, Event::Sync { file } if file == name));
}

/// An import that fails leaves the name free, whichever write or sync it was.
#[test]
fn io_error_import_plan() {
    io_error_import(1, false);
    io_error_import(3, true);
}

fn io_error_import(kind: usize, with_passphrase: bool) {
    let (_dir, _chain, service, _wallet) = source(kinds().swap_remove(kind));
    let plan = || {
        let mut plan = plan_of(&service.loaded("w"));
        plan.encrypt_with = with_passphrase.then(|| secret(FIRST));
        plan
    };
    let _serial = vfs::serial();
    let mut failed = 0;
    for skip in 0.. {
        let plan_now = plan();
        let lab = Lab::new(ALL);
        let importer = lab.service();
        vfs::fail(skip, 1);
        let result = importer.import("w", plan_now);
        if vfs::heal() == 0 {
            result.expect("imports");
            break;
        }
        failed += 1;
        if result.is_err() {
            assert_eq!(found(&lab), Ok(State::new()), "{skip}");
            import(&lab, plan()).expect("the name is free");
        }
        assert!(!found(&lab).expect("loads").is_empty(), "{skip}");
    }
    assert!(failed > 10, "{failed}");
}
