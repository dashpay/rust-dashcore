//! The wallet of a light client: the best block it stores, and the scans it asks for.

use super::super::import_plan::plan_of;
use super::*;

/// Sends one wallet's events, as the adapter of a light client does.
struct Light {
    rig: Rig,
    wallet: Arc<LoadedWallet>,
    sink: Arc<dyn ChainNotifications>,
}

impl Light {
    /// The wallet `w` after `blocks` blocks, of which it has looked at all.
    fn new(blocks: u32) -> Light {
        let rig = Rig::new();
        rig.mine_ours(blocks);
        rig.unload();
        rig.chain.set_scans_for_wallets(true);
        Light::load(rig)
    }

    fn load(rig: Rig) -> Light {
        let wallet = rig.load();
        let sink = rig.service.notifications_for("w").expect("is loaded");
        Light {
            rig,
            wallet,
            sink,
        }
    }

    /// The unload waits for the wallet's last handle.
    fn unload(self) -> Rig {
        let Light {
            rig,
            wallet,
            sink,
        } = self;
        drop((wallet, sink));
        rig.unload();
        rig
    }

    fn reload(self) -> Light {
        Light::load(self.unload())
    }

    fn key(&self, height: i32) -> BlockKey {
        let hash = self.rig.chain.block_hash(height).expect("is active");
        BlockKey {
            hash,
            height,
        }
    }

    fn looked_up_to(&self, height: i32) {
        let locator = self.rig.chain.active_chain_locator(&self.key(height).hash);
        self.sink.chain_state_flushed(&locator);
    }

    /// The heights of the best block and of the last one, and whether a scan is owed.
    fn state(&self) -> (i32, i32, bool) {
        self.rig.service.drain().expect("drains");
        let found = found(&self.wallet);
        let best = self.rig.chain.find_locator_fork(&found.locator).expect("is known");
        (best, found.last.expect("a last block").height, found.owed.is_some())
    }

    fn rescan(&self, start: i32) -> Result<RescanResult, WalletError> {
        rescan(&self.wallet, start, None)
    }
}

/// A block that has something for the wallet is applied before the ones below it were looked at.
#[test]
fn the_best_block_is_as_far_as_was_looked() {
    let light = Light::new(120);
    light.sink.rewound(&light.key(90));
    light.looked_up_to(100);
    light.sink.advanced(&light.key(110));
    assert_eq!(light.state(), (100, 110, false));
    light.sink.rewound(&light.key(105));
    assert_eq!(light.state(), (100, 105, false), "101 to 105 were not looked at");
    light.sink.chain_state_flushed(&[]);
    assert_eq!(light.state(), (100, 105, false));

    light.wallet.backup(&light.rig.dir.path().join("copy")).expect("backs up");
    light.wallet.auto_backup().expect("backs up");
    assert_eq!(light.state(), (100, 105, false));
    let light = light.reload();
    // The light client has the headers, so confirmations count from the tip.
    assert_eq!(light.state(), (100, 120, false));
    light.sink.rewound(&light.key(95));
    assert_eq!(light.state(), (95, 95, false));
}

/// The ledger lost what the old branch had, so its return needs a new look.
#[test]
fn a_rewind_forgets_the_branch() {
    let light = Light::new(10);
    let old = found(&light.wallet).locator;
    light.rig.chain.reorg(3, vec![vec![]; 4]);
    assert_eq!(light.state().0, 7);
    light.sink.rewound(&light.key(7));
    light.rig.service.drain().expect("drains");
    let now = found(&light.wallet).locator;
    assert_eq!((now[0], now.contains(&old[0])), (light.key(7).hash, false));
}

/// A rescan leaves the transactions and the last block as they are, like that of a node.
#[test]
fn a_rescan_is_a_request() {
    let light = Light::new(20);
    let before = found(&light.wallet);
    assert_eq!(light.state(), (20, 20, false));
    assert_eq!(light.rescan(12), Ok(result(ScanStatus::Requested, 12, None)));
    assert_eq!(light.rig.chain.take_scan_requests(), [("w".to_owned(), 12)]);
    assert_eq!(light.state(), (20, 20, true));
    light.looked_up_to(19);
    assert_eq!(light.state(), (19, 20, true), "it was on its way before the request");
    light.looked_up_to(11);
    assert_eq!(light.state(), (11, 20, false));
    let after = found(&light.wallet);
    assert_eq!((after.txs, after.last), (before.txs, before.last));

    // The light client may be further than the wallet has heard, so it is asked anyway. What it
    // looked at before that is no answer.
    assert_eq!(light.rescan(15), Ok(result(ScanStatus::Requested, 15, None)));
    assert_eq!(light.rig.chain.take_scan_requests(), [("w".to_owned(), 15)]);
    assert_eq!(light.state(), (11, 20, true));
    light.looked_up_to(13);
    assert_eq!(light.state(), (13, 20, true));
    light.looked_up_to(13);
    assert_eq!(light.state(), (13, 20, false));
}

/// Of two rescans in a row the mark says what the lower one needs, and one from the first block on
/// goes back to the genesis block.
#[test]
fn a_second_rescan_adds_to_the_first() {
    let light = Light::new(20);
    for (starts, before) in [([12, 7], 6), ([7, 12], 6), ([3, 0], 0)] {
        light.looked_up_to(20);
        for start in starts {
            assert_eq!(light.rescan(start), Ok(result(ScanStatus::Requested, start, None)));
        }
        light.looked_up_to(starts.into_iter().max().unwrap() - 1);
        assert!(light.state().2, "{starts:?}: only the higher one has its answer");
        light.looked_up_to(before);
        assert_eq!(light.state(), (before, 20, false), "{starts:?}");
    }
    assert_eq!(found(&light.wallet).locator.len(), 1);
    assert_eq!(light.rig.chain.take_scan_requests().last(), Some(&("w".to_owned(), 1)));
}

/// `getwalletinfo` tells of the scan from the request until the light client is at the tip.
#[test]
fn a_wallet_that_is_behind_is_scanning() {
    let light = Light::new(20);
    let progress = |light: &Light| {
        light.rig.service.drain().expect("drains");
        let scan = light.wallet.scanning()?;
        assert!(!scan.aborting && !scan.with_passphrase);
        Some(scan.progress)
    };
    assert_eq!(progress(&light), None);
    light.rescan(11).expect("is asked");
    assert_eq!(progress(&light), Some(0.0));
    light.looked_up_to(20);
    assert_eq!(progress(&light), Some(0.0), "it was on its way before the request");
    assert!(!light.wallet.abort_rescan());
    let reservation = reserve(&light.wallet);
    assert!(!light.wallet.abort_rescan());
    drop(reservation);
    light.looked_up_to(10);
    light.looked_up_to(15);
    assert_eq!(progress(&light), Some(0.5));
    light.looked_up_to(20);
    assert_eq!(progress(&light), None);

    light.rig.chain.mine(vec![]);
    assert_eq!(progress(&light), Some(0.0));
    light.looked_up_to(21);
    assert_eq!(progress(&light), None);
    light.looked_up_to(7);
    let light = light.reload();
    assert_eq!(progress(&light), Some(0.0), "a load goes on from there");
}

/// An import asks from two hours before the key's time on, and a load makes up for a lost request.
#[test]
fn a_lost_request_is_made_up_for() {
    let light = Light::new(20);
    let reservation = reserve(&light.wallet);
    owe(&light.wallet, START + 9 * HOUR);
    let time = START + 9 * HOUR;
    assert_eq!(light.wallet.rescan_from_time(&*reservation, time, true), Ok(time));
    drop(reservation);
    assert_eq!(light.rig.chain.take_scan_requests(), [("w".to_owned(), 7)]);
    assert_eq!(light.state(), (20, 20, true));
    let light = light.reload();
    assert_eq!(light.state(), (6, 20, false));
    assert_eq!(light.rig.chain.take_scan_requests(), []);
}

/// An imported wallet has a time and no best block. A new one has the tip: its keys are in no block.
#[test]
fn a_wallet_without_a_best_block_gets_one() {
    let light = Light::new(20);
    let service = &light.rig.service;
    let best = |name: &str| {
        let found = found(&light.rig.wallet_of(name));
        assert_eq!((found.last, found.owed), (light.rig.chain.tip(), None));
        light.rig.chain.find_locator_fork(&found.locator)
    };
    create_keyed(service, "new");
    assert_eq!(best("new"), Some(20));

    let mut plan = plan_of(&light.wallet);
    (plan.txs, plan.best_block) = (Vec::new(), Vec::new());
    plan.birth_time = Some(START + 6 * HOUR);
    for (descriptor, _) in &mut plan.descriptors {
        descriptor.timestamp = Birth::Time(START + 6 * HOUR);
    }
    service.import("imported", plan).expect("imports");
    load(service, "imported");
    assert_eq!(best("imported"), Some(3));
    assert_eq!(light.rig.chain.take_scan_requests(), []);
}

/// A light client reads the birth before its chain has a block, and looks from there on. An
/// imported wallet may owe a scan from before its first key.
#[test]
fn an_owed_scan_is_part_of_the_birth() {
    let light = Light::new(20);
    let (service, chain) = (&light.rig.service, &light.rig.chain);
    let import = |name: &str, since: i64| {
        let mut plan = plan_of(&light.wallet);
        (plan.txs, plan.best_block) = (Vec::new(), Vec::new());
        plan.birth_time = Some(since);
        for (descriptor, _) in &mut plan.descriptors {
            descriptor.timestamp = Birth::Time(START + 15 * HOUR);
        }
        service.import(name, plan).expect("imports");
    };
    let birth = |name: &str| with_ops(&*light.rig.wallet_of(name), |ops| Ok(ops.birth_time()));
    import("early", START + 6 * HOUR);
    import("late", START + 15 * HOUR);

    chain.start_at(30);
    load(service, "early");
    assert_eq!(birth("early"), Ok(Some(START + 6 * HOUR)));
    assert!(found(&light.rig.wallet_of("early")).owed.is_some());

    chain.start_at(10);
    load(service, "late");

    chain.start_at(0);
    let sink = service.notifications_for("early").expect("is loaded");
    sink.updated_block_tip();
    service.drain().expect("drains");
    let placed = found(&light.rig.wallet_of("early"));
    assert_eq!((chain.find_locator_fork(&placed.locator), placed.owed), (Some(3), None));
}

/// Before the first headers a wallet has nothing to start from.
#[test]
fn a_wallet_waits_for_the_chain() {
    let light = Light::new(3);
    let chain = &light.rig.chain;
    chain.start_at(5);
    chain.set_time(START + 30 * HOUR);
    create_keyed(&light.rig.service, "new");
    let mut locators = Vec::new();
    for height in [4, 5] {
        chain.set_time(START + height * HOUR);
        chain.mine(vec![]);
        locators.push(found(&light.rig.wallet_of("new")).locator);
    }
    assert_eq!(locators, [vec![], chain.tip_locator()]);
}

/// A chain that starts at a checkpoint writes the genesis block too, which a full node looks for.
#[test]
fn a_full_node_takes_the_wallet_of_a_later_chain() {
    let light = Light::new(20);
    light.rig.chain.start_at(10);
    light.looked_up_to(18);
    assert_eq!(light.state(), (18, 20, false));
    let locator = found(&light.wallet).locator;
    assert_eq!(locator[8..], [light.key(10).hash, light.key(0).hash]);
    let rig = light.unload();
    rig.chain.start_at(0);
    rig.chain.set_scans_for_wallets(false);
    assert_eq!(rig.service.load("w", None).expect("loads").warnings, [""; 0]);
}

/// A chain that starts at a checkpoint has to go back for older keys. Until it has, the wallet stays
/// at its place, goes on with new blocks and says that it scans; then it takes its new place.
#[test]
fn a_wallet_older_than_the_chain_asks_for_an_earlier_start() {
    let light = Light::new(20);
    let chain = Arc::clone(&light.rig.chain);
    chain.start_at(10);
    let reservation = reserve(&light.wallet);
    let (old, older) = (START + 5 * HOUR, START + 4 * HOUR);
    owe(&light.wallet, old);
    assert_eq!(light.wallet.rescan_from_time(&*reservation, old, true), Ok(old));
    drop(reservation);
    let asked = |time: i64| {
        assert_eq!(chain.take_older_scan_requests(), [("w".to_owned(), time)]);
        assert_eq!(chain.take_scan_requests(), []);
    };
    asked(old);
    assert_eq!(light.state(), (20, 20, true));
    light.looked_up_to(15);
    light.looked_up_to(20);
    assert_eq!(light.state(), (20, 20, true), "that is no answer");
    assert!(light.wallet.scanning().is_some());
    light.rescan(15).expect("is asked");
    asked(old);
    let reservation = reserve(&light.wallet);
    assert_eq!(light.wallet.rescan_from_time(&*reservation, older, true), Ok(older));
    drop(reservation);
    asked(older);

    // A lost request is made up for: the light client reads the mark when the wallet is loaded.
    let light = light.reload();
    assert_eq!(light.state(), (20, 20, true));
    assert!(light.wallet.scanning().is_some());
    chain.start_at(0);
    light.looked_up_to(1);
    assert_eq!(light.state(), (1, 20, false));
    light.looked_up_to(20);
    assert_eq!(light.state(), (20, 20, false));
    assert_eq!(light.wallet.scanning(), None);

    chain.start_at(10);
    assert_eq!(light.rescan(0), Ok(result(ScanStatus::Requested, 0, None)));
    asked(1);
}

/// A wallet that has no place on the chain, and is older than it, loads and waits.
#[test]
fn a_wallet_without_a_place_waits_for_an_earlier_start() {
    let light = Light::new(20);
    light.rig.chain.start_at(10);
    let mut plan = plan_of(&light.wallet);
    (plan.txs, plan.best_block) = (Vec::new(), Vec::new());
    plan.birth_time = Some(START + 6 * HOUR);
    for (descriptor, _) in &mut plan.descriptors {
        descriptor.timestamp = Birth::Time(START + 6 * HOUR);
    }
    let (service, chain) = (&light.rig.service, &light.rig.chain);
    service.import("old", plan).expect("imports");
    assert_eq!(service.load("old", None).expect("loads").warnings, [""; 0]);
    let place = || {
        let found = found(&light.rig.wallet_of("old"));
        (chain.find_locator_fork(&found.locator), found.last)
    };
    assert_eq!(place(), (None, chain.tip()));
    assert!(light.rig.wallet_of("old").scanning().is_some());
    let sink = service.notifications_for("old").expect("is loaded");
    sink.updated_block_tip();
    service.drain().expect("drains");
    assert_eq!(place().0, None);
    chain.start_at(0);
    sink.updated_block_tip();
    service.drain().expect("drains");
    assert_eq!(place().0, Some(3));
}

/// A wallet that owes a scan and is loaded before there is a chain takes its place on the first
/// tip, although the chain knows its genesis block.
#[test]
fn a_wallet_loaded_before_the_chain_takes_its_place_at_the_first_tip() {
    let light = Light::new(20);
    let chain = Arc::clone(&light.rig.chain);
    let reservation = reserve(&light.wallet);
    owe(&light.wallet, START + 5 * HOUR);
    drop(reservation);
    let rig = light.unload();
    chain.start_at(30);
    let light = Light::load(rig);
    assert_eq!((found(&light.wallet).last, light.wallet.scanning()), (None, None));
    chain.start_at(0);
    light.sink.updated_block_tip();
    assert_eq!(light.state(), (2, 20, false));
    assert!(light.wallet.scanning().is_some());
    light.looked_up_to(20);
    light.sink.updated_block_tip();
    assert_eq!(light.state(), (20, 20, false));
    assert_eq!(light.wallet.scanning(), None);
}

/// The node stops while the chain has only its first blocks back, and once more when it has them
/// all, but the light client has not looked at any.
#[test]
fn a_stop_before_the_headers_are_back_loses_no_scan() {
    let light = Light::new(20);
    let tip = light.key(20);
    let reservation = reserve(&light.wallet);
    owe(&light.wallet, START + 5 * HOUR);
    drop(reservation);
    let rig = light.unload();
    rig.chain.reorg(19, vec![]);
    let light = Light::load(rig);
    assert_eq!(light.state(), (1, 1, false));
    let rig = light.unload();
    rig.chain.return_to(&tip.hash);
    assert_eq!(Light::load(rig).state(), (1, 20, false), "the scan is owed from block 3 on");
}
