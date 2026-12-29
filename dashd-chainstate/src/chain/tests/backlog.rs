//! BL-1400: V waits for a listener's own worker as Core's chain waits for its queue.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dash_consensus::BlockId;

use super::support::Rig;
use crate::chain::backlog::TipBacklog;
use crate::chain::signals::{Barrier, Blocking, ServiceWait};
use crate::chain::{ChainCommand, ChainHandle, ValidationInterface, WaitError, reply};

const SOON: Duration = Duration::from_secs(20);

/// A V that is stopping, or that must not be asked to wait.
struct Refuses;

impl ServiceWait for Refuses {
    fn wait(&mut self, _: &Barrier) -> Result<(), WaitError> {
        Err(WaitError::Disconnected)
    }

    #[expect(clippy::disallowed_types, reason = "the trait's own")]
    fn wait_until(
        &mut self,
        _: &crossbeam_channel::Receiver<()>,
        _: &mut dyn FnMut() -> bool,
    ) -> Result<(), WaitError> {
        Err(WaitError::Disconnected)
    }
}

/// V, saying when it starts to wait.
struct Waits(Sender<()>);

impl ServiceWait for Waits {
    fn wait(&mut self, barrier: &Barrier) -> Result<(), WaitError> {
        Blocking.wait(barrier)
    }

    #[expect(clippy::disallowed_types, reason = "the trait's own")]
    fn wait_until(
        &mut self,
        wake: &crossbeam_channel::Receiver<()>,
        done: &mut dyn FnMut() -> bool,
    ) -> Result<(), WaitError> {
        self.0.send(()).expect("the test listens");
        Blocking.wait_until(wake, done)
    }
}

fn posted(tips: u32) -> Arc<TipBacklog> {
    let backlog = Arc::new(TipBacklog::default());
    for tip in 1..=tips {
        backlog.post(Some(BlockId(tip)));
    }
    backlog
}

/// Five open tips are ten of Core's callbacks: V goes on. With a sixth it waits until the worker
/// has finished all of them, not only the sixth, and a V that stops ends its wait.
#[test]
fn v_waits_for_the_whole_backlog_once_it_is_too_long() {
    let backlog = posted(5);
    let run = backlog.run();
    assert_eq!(backlog.limit(&mut Refuses), Ok(()));
    backlog.post(None);
    assert_eq!(backlog.limit(&mut Refuses), Err(WaitError::Disconnected));

    let (done, passed) = channel();
    let (waits, waiting) = channel();
    let v = {
        let backlog = Arc::clone(&backlog);
        std::thread::spawn(move || done.send(backlog.limit(&mut Waits(waits))))
    };
    waiting.recv_timeout(SOON).expect("V waits");
    for _ in 0..5 {
        drop(run.take());
    }
    assert!(passed.recv_timeout(Duration::from_millis(200)).is_err(), "one tip is still open");
    drop(run.take());
    assert_eq!(passed.recv_timeout(SOON), Ok(Ok(())));
    v.join().expect("joined").expect("sent");
    assert_eq!(backlog.limit(&mut Refuses), Ok(()));
}

/// A worker that has ended keeps neither V nor another worker waiting.
#[test]
fn nothing_waits_for_a_worker_that_has_ended() {
    assert!(!reply::no_wait_marked());
    let backlog = posted(6);
    let run = backlog.run();
    let (done, passed) = channel();
    let waiters = [
        std::thread::spawn({
            let (backlog, done) = (Arc::clone(&backlog), done.clone());
            move || done.send(backlog.limit(&mut Blocking))
        }),
        std::thread::spawn({
            let backlog = Arc::clone(&backlog);
            move || {
                backlog.wait_for_tip(BlockId(6));
                done.send(Ok(()))
            }
        }),
    ];
    assert!(passed.recv_timeout(Duration::from_millis(200)).is_err(), "both wait");
    drop(run);
    for waiter in waiters {
        assert_eq!(passed.recv_timeout(SOON), Ok(Ok(())));
        waiter.join().expect("joined").expect("sent");
    }
    assert_eq!(backlog.limit(&mut Refuses), Ok(()));
}

/// A listener with a worker that asks V for the tip's entry before it finishes a tip, as the
/// node's do, once its gate lets it.
struct Asking {
    backlog: Arc<TipBacklog>,
    tx: Mutex<Option<Sender<BlockId>>>,
    waits: Mutex<Sender<()>>,
}

impl Asking {
    fn attach(rig: &Rig) -> (Arc<Asking>, Sender<()>, Receiver<()>, std::thread::JoinHandle<u32>) {
        let (tx, rx) = channel();
        let (open, gate) = channel();
        let (waits, waiting) = channel();
        let backlog = Arc::new(TipBacklog::default());
        let run = backlog.run();
        let v: ChainHandle = rig.v.clone();
        let worker = std::thread::spawn(move || {
            let mut answered = 0;
            for tip in rx {
                let _open = run.take();
                if gate.recv().is_err() {
                    continue;
                }
                let known = v.query(move |q| q.chain.reader().entry(tip).is_some());
                answered += u32::from(known.recv_timeout(SOON).is_some_and(|r| r == Ok(true)));
            }
            answered
        });
        let listener = Arc::new(Asking {
            backlog,
            tx: Mutex::new(Some(tx)),
            waits: Mutex::new(waits),
        });
        rig.signals.register(listener.clone());
        (listener, open, waiting, worker)
    }

    fn post(&self, tip: BlockId, times: usize) {
        for _ in 0..times {
            self.backlog.post(Some(tip));
            let tx = self.tx.lock().expect("tx");
            tx.as_ref().expect("open").send(tip).expect("the worker runs");
        }
    }

    fn close(&self) {
        self.tx.lock().expect("tx").take();
    }
}

impl ValidationInterface for Asking {
    fn release_point(&self, wait: &mut dyn ServiceWait) -> Result<(), WaitError> {
        if self.backlog.open_tips() > 5 {
            let _ = self.waits.lock().expect("waits").send(());
        }
        self.backlog.limit(wait)
    }
}

/// V itself, at its idle point and inside an `ActivateBestChain`: it answers the worker's reads
/// while it waits for it, takes no other chain command, and goes on once the worker is done.
#[test]
fn v_serves_the_worker_it_waits_for() {
    let rig = Rig::new();
    let (listener, open, waiting, worker) = Asking::attach(&rig);
    let genesis = rig.id(&rig.genesis);

    listener.post(genesis, 6);
    let served = rig.v.query(|_| ()).recv_timeout(SOON);
    assert_eq!(served, Some(Ok(())));
    waiting.recv_timeout(SOON).expect("V waits at its idle point");
    let abc = rig.v.activate_best_chain();
    assert!(abc.recv_timeout(Duration::from_millis(200)).is_none(), "the ABC is deferred");
    for _ in 0..6 {
        open.send(()).expect("the worker runs");
    }
    assert_eq!(abc.recv_timeout(SOON), Some(Ok(Ok(()))));
    assert_eq!(listener.backlog.open_tips(), 0);

    let (done, waited) = channel();
    let l = Arc::clone(&listener);
    rig.v
        .send(ChainCommand::TestUnderV(Box::new(move |v| {
            l.post(genesis, 6);
            let r = v.activate_best_chain(None);
            let _ = done.send(l.backlog.open_tips());
            r
        })))
        .expect("sent");
    waiting.recv_timeout(SOON).expect("V waits inside the ABC");
    assert!(waited.try_recv().is_err(), "the ABC waits");
    for _ in 0..6 {
        open.send(()).expect("the worker runs");
    }
    assert_eq!(waited.recv_timeout(SOON), Ok(0));
    listener.close();
    assert_eq!(worker.join().expect("the worker ends"), 12, "V answered every read");
    rig.assert_no_abort();
}

/// V's stop ends the wait for a worker that never finishes.
#[test]
fn a_stop_ends_vs_wait_for_a_worker() {
    let mut rig = Rig::new();
    let (listener, open, waiting, worker) = Asking::attach(&rig);
    listener.post(rig.id(&rig.genesis), 6);
    assert_eq!(rig.v.query(|_| ()).recv_timeout(SOON), Some(Ok(())));
    waiting.recv_timeout(SOON).expect("V waits");
    let (done, stopped) = channel();
    std::thread::spawn(move || done.send(rig.stop().fatal.is_none()));
    assert_eq!(stopped.recv_timeout(SOON), Ok(true), "V stops");
    assert_eq!(listener.backlog.open_tips(), 6);
    drop(open);
    listener.close();
    assert_eq!(worker.join().expect("the worker ends"), 0);
}
