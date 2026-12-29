//! SB16's `NetStore` commit under the store harness: cut at each point next to a header raise and
//! next to a lowering, the header store recovers as it does without it, and the net rows reopen
//! as the old image or the new one, never torn.

use dash_kv::faulty::MarkKind;
use dash_p2p::NetBlob;

use super::*;
use crate::storage::store::net::NetWrite;

const OLD: &[u8] = b"old image";
const NEW: &[u8] = b"new image";

/// Picks the `n`-th option of every crash decision, or the last one.
struct Pick(u32);

impl Decider for Pick {
    fn choose(&mut self, var: &Var) -> u32 {
        self.0.min(var.domain - 1)
    }
}

const CRASHES: [(CrashKind, u32); 3] =
    [(CrashKind::ProcessKill, 0), (CrashKind::PowerLoss, 0), (CrashKind::PowerLoss, u32::MAX)];

/// The process dies once armed, after `n` more events of any store.
#[derive(Clone, Default)]
struct Cut(Arc<std::sync::Mutex<(Option<u32>, bool)>>);

impl Cut {
    fn world(&self) -> World {
        let c = self.clone();
        World::new(WorldConfig {
            on_event: Some(Box::new(move |w: &World, _| c.after(w))),
            ..WorldConfig::default()
        })
    }

    fn arm(&self, n: u32) {
        *self.0.lock().unwrap() = (Some(n), false);
    }

    fn after(&self, w: &World) {
        let mut armed = self.0.lock().unwrap();
        if let Some(n) = armed.0.as_mut() {
            match n.checked_sub(1) {
                Some(left) => *n = left,
                None => {
                    w.freeze();
                    *armed = (None, true);
                }
            }
        }
    }

    fn fired(&self) -> bool {
        self.0.lock().unwrap().1
    }
}

/// The `peers.dat` image and its backup.
type Rows = (Option<Vec<u8>>, Option<Vec<u8>>);

fn rows(store: &Store<FaultyEngine, FaultyIo>) -> Rows {
    let read = |backup| store.net_read(NetBlob::Peers, backup).unwrap();
    (read(false), read(true))
}

fn image(old: bool, write: &NetWrite) -> Rows {
    match (old, write) {
        (true, _) => (Some(OLD.to_vec()), None),
        (false, NetWrite::Save(_, bytes)) => (Some(bytes.to_vec()), None),
        (false, _) => (None, Some(OLD.to_vec())),
    }
}

#[derive(Clone, Copy, Debug)]
enum Next {
    /// The net commit, then the raise of three appended headers.
    NetThenRaise,
    RaiseThenNet,
    /// The net commit, then a lowering of six headers (two batches).
    NetThenLower,
    LowerThenNet,
}

/// A legacy store at A6, its net image `OLD` committed, then three headers appended for a raise.
fn set_up(world: &World, cfg: &Config) -> System {
    let sys = reopen(world, cfg);
    sys.header_step(u32::MAX, 6, 0).unwrap();
    sys.boundary().unwrap();
    sys.store.commit_net(&NetWrite::Save(NetBlob::Peers, OLD.into())).unwrap();
    sys.header_step(u32::MAX, 3, 0).unwrap();
    sys
}

/// Runs `next` up to its first failure; returns whether the net commit returned `Ok`.
fn run(sys: &System, next: Next, write: &NetWrite) -> bool {
    let net = || sys.store.commit_net(write).is_ok();
    let raise = || sys.store.raise().is_ok();
    let lower = || sys.store.truncate_headers(B + 3).is_ok();
    let acked = match next {
        Next::RaiseThenNet => raise() && net(),
        Next::LowerThenNet => lower() && net(),
        Next::NetThenRaise | Next::NetThenLower => net(),
    };
    let _ = match next {
        Next::NetThenRaise if acked => raise(),
        Next::NetThenLower if acked => lower(),
        _ => false,
    };
    acked
}

/// After the crash, the harness's checks pass and the net rows are one image or the other; an
/// acknowledged (Durable) commit is never lost.
fn assert_reopens(world: &World, cfg: &Config, write: &NetWrite, acked: bool, what: &str) {
    assert_eq!(StoreSut::store_check(world, cfg), Vec::new(), "{what}");
    let sys = reopen(world, cfg);
    let got = rows(&sys.store);
    let (old, new) = (image(true, write), image(false, write));
    assert!(got == new || (!acked && got == old), "{what}: {got:?}");
}

/// A cut after each event of a net commit next to a raise or a lowering, as a kill and as power
/// losses deciding each pending write either way.
#[test]
fn a_net_commit_cut_next_to_a_raise_or_a_lowering_reopens_whole() {
    let cfg = legacy();
    let next = [Next::NetThenRaise, Next::RaiseThenNet, Next::NetThenLower, Next::LowerThenNet];
    let writes = [NetWrite::Save(NetBlob::Peers, NEW.into()), NetWrite::Backup(NetBlob::Peers)];
    let mut cuts = 0;
    for next in next {
        for write in &writes {
            for (crash, pick) in CRASHES {
                for n in 0.. {
                    let cut = Cut::default();
                    let world = cut.world();
                    let sys = set_up(&world, &cfg);
                    cut.arm(n);
                    let acked = run(&sys, next, write);
                    drop(sys);
                    if !cut.fired() {
                        assert!(acked, "{next:?} {write:?}: ran to its end");
                        break;
                    }
                    cuts += 1;
                    world.crash_in_place(crash, Box::new(Pick(pick)));
                    let what = format!("{next:?} {write:?}, cut after event {n}, {crash:?} {pick}");
                    assert_reopens(&world, &cfg, write, acked, &what);
                }
            }
        }
    }
    assert!(cuts > 24, "{cuts} cuts");
}

/// The net commit's write failing not applied, applied or torn, after a raise and after a
/// lowering, then a crash: the backup moved whole or not at all.
#[test]
fn a_failed_net_write_next_to_a_raise_or_a_lowering_keeps_one_image() {
    let cfg = legacy();
    let write = NetWrite::Backup(NetBlob::Peers);
    for next in [Next::RaiseThenNet, Next::LowerThenNet] {
        for outcome in [FaultOutcome::NotApplied, FaultOutcome::Applied, FaultOutcome::Partial(1)] {
            for (crash, pick) in CRASHES {
                let world = World::new(WorldConfig {
                    faults: vec![Fault {
                        at: EventSel::AfterMark {
                            mark: MarkKind::BestEffortBegin,
                            occurrence: 0,
                            n: 0,
                        },
                        kind: FaultKind::Io,
                        outcome,
                    }],
                    ..WorldConfig::default()
                });
                let sys = set_up(&world, &cfg);
                match next {
                    Next::RaiseThenNet => sys.store.raise().unwrap(),
                    _ => sys.store.truncate_headers(B + 3).unwrap(),
                }
                world.mark(Mark::BestEffortBegin);
                let r = sys.store.commit_net(&write);
                assert!(world.fault_fired() && r.is_err(), "the net write failed: {r:?}");
                assert!(sys.store.raise().is_err(), "the writer is poisoned");
                drop(sys);
                world.crash_in_place(crash, Box::new(Pick(pick)));
                let what = format!("{next:?} {outcome:?}, {crash:?} {pick}");
                assert_reopens(&world, &cfg, &write, false, &what);
            }
        }
    }
}

/// D4 (DEC-3065 Q2 (a)): the first net commit creates the database and syncs the storage
/// directory, so a power cut keeps it. With that sync removed, the cut loses it.
#[test]
fn first_net_commit_creates_the_database() {
    for storage_sync in [false, true] {
        let cfg = Config {
            skip: Skip {
                storage_sync,
                ..Skip::default()
            },
            ..legacy()
        };
        let world = World::new(WorldConfig::default());
        let store = open_store(&world, &cfg).unwrap();
        assert!(!store.has_db());
        store.commit_net(&NetWrite::Save(NetBlob::Bans, NEW.into())).unwrap();
        assert!(store.has_db());
        drop(store);
        world.crash_in_place(CrashKind::PowerLoss, Box::new(LoseAll));
        let store = open_store(&world, &cfg).unwrap();
        let kept = store.net_read(NetBlob::Bans, false).unwrap();
        match storage_sync {
            false => assert_eq!(kept.as_deref(), Some(NEW), "the dir was synced"),
            true => assert_eq!(kept, None, "the negative control lost the database"),
        }
    }
}
