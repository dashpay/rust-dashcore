use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use dash_consensus::Block;
use dash_consensus::primitives::{Header, Transaction, Tx, TxOut, TxType};
use dashd_wallet_api::WalletError;

use super::*;

/// Notes the events it applies, each once the test lets it when it has a gate.
struct Wallet {
    applied: Mutex<Vec<String>>,
    gate: Option<Mutex<Receiver<Result<()>>>>,
}

impl Wallet {
    fn free() -> Arc<Wallet> {
        Arc::new(Wallet {
            applied: Mutex::default(),
            gate: None,
        })
    }

    fn gated() -> (Arc<Wallet>, Sender<Result<()>>) {
        let (open, gate) = channel();
        let wallet = Wallet {
            applied: Mutex::default(),
            gate: Some(Mutex::new(gate)),
        };
        (Arc::new(wallet), open)
    }

    fn applied(&self) -> Vec<String> {
        std::mem::take(&mut lock(&self.applied))
    }
}

fn text(event: &Event) -> String {
    match event {
        Event::Connected(block) => format!("+{}", block.key.height),
        Event::Disconnected(block) => format!("-{}", block.key.height),
        Event::ChainLocked(key) => format!("lock {}", key.height),
        Event::TipUpdated => "tip".into(),
        _ => "other".into(),
    }
}

impl Apply for Wallet {
    fn apply(&self, event: Event) -> Result<()> {
        if let Some(gate) = &self.gate {
            // A test that ends drops its end.
            lock(gate).recv().unwrap_or(Ok(()))?;
        }
        lock(&self.applied).push(text(&event));
        Ok(())
    }

    fn poison(&self) {
        panic!("it did not panic");
    }
}

/// The inboxes with their thread, which ends with this.
struct Rig {
    inboxes: Arc<Inboxes>,
    sink: Arc<dyn ChainNotifications>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Rig {
    fn new() -> Rig {
        let inboxes = Arc::new(Inboxes::default());
        let running = Arc::clone(&inboxes);
        Rig {
            sink: inboxes.sink(None),
            inboxes,
            thread: Some(thread::spawn(move || running.run())),
        }
    }

    fn live(&self, wallet: &Arc<Wallet>) -> InboxId {
        let id = self.inboxes.attach(Arc::clone(wallet) as _);
        assert!(self.inboxes.go_live(id));
        id
    }

    fn connect(&self, heights: std::ops::RangeInclusive<i32>) {
        heights.for_each(|height| self.sink.block_connected(&block(height, 0)));
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.inboxes.stop();
        self.thread.take().unwrap().join().unwrap();
    }
}

/// A block with a transaction of at least `size` bytes.
fn block(height: i32, size: usize) -> BlockInfo {
    let output = TxOut::from_duffs(0, vec![0; size].into());
    let tx = Transaction::new(1, TxType::Spend, vec![], vec![output], 0, vec![]);
    let data = Block::new(Header::new(Default::default()), vec![Arc::new(Tx::new(tx))]);
    BlockInfo {
        key: BlockKey {
            hash: BlockHash::from([height as u8; 32]),
            height,
        },
        prev: BlockHash::default(),
        time: 0,
        max_time: 0,
        data: Arc::new(data),
    }
}

fn soon(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// Runs `wait`, which must not return before `release` was called.
fn waits<T: Send>(wait: impl FnOnce() -> T + Send, release: impl FnOnce()) -> T {
    thread::scope(|scope| {
        let waiting = scope.spawn(wait);
        thread::sleep(Duration::from_millis(100));
        assert!(!waiting.is_finished(), "it did not wait");
        release();
        waiting.join().unwrap()
    })
}

#[test]
fn each_wallet_applies_the_events_in_their_order() {
    let rig = Rig::new();
    let (a, b) = (Wallet::free(), Wallet::free());
    let first = rig.live(&a);
    rig.connect(1..=3);
    assert!(rig.inboxes.sync(first));
    let second = rig.live(&b);
    rig.sink.updated_block_tip();
    rig.sink.block_disconnected(&block(3, 0));
    let only = rig.inboxes.sink(Some(second));
    only.notify_chain_lock(&block(2, 0).key);
    rig.inboxes.drain();
    assert_eq!(a.applied(), ["+1", "+2", "+3", "tip", "-3"]);
    assert_eq!(b.applied(), ["tip", "-3", "lock 2"]);
}

/// Nothing is applied while a wallet loads. The load applies what came, and the thread goes on
/// from there.
#[test]
fn a_loading_wallet_keeps_its_events_for_the_load() {
    let rig = Rig::new();
    let wallet = Wallet::free();
    let id = rig.inboxes.attach(Arc::clone(&wallet) as _);
    rig.connect(1..=40);
    assert_eq!(rig.inboxes.backlog(), 0, "a load holds nobody up");
    rig.inboxes.drain();
    assert_eq!(wallet.applied(), [""; 0]);

    let mut taken = Vec::new();
    let mut take = || {
        while let Buffered::Event(event) = rig.inboxes.next_buffered(id) {
            taken.push(text(&event));
        }
    };
    take();
    rig.connect(41..=41);
    assert!(!rig.inboxes.go_live(id), "one more came");
    take();
    assert!(rig.inboxes.go_live(id));
    let all: Vec<String> = (1..=41).map(|height| format!("+{height}")).collect();
    assert_eq!(taken, all);
    rig.connect(42..=42);
    assert!(rig.inboxes.sync(id));
    assert_eq!(wallet.applied(), ["+42"]);
}

/// `sync` on a wallet that loads waits until the load has applied what it took.
#[test]
fn a_load_ends_the_waits_for_its_wallet() {
    let rig = Rig::new();
    let id = rig.inboxes.attach(Wallet::free());
    let take = || rig.inboxes.next_buffered(id);
    rig.connect(1..=1);
    assert!(matches!(take(), Buffered::Event(_)));
    assert!(waits(|| rig.inboxes.sync(id), || assert!(matches!(take(), Buffered::Empty))));

    rig.sink.block_connected(&block(2, 65 << 20));
    assert!(matches!(take(), Buffered::Overflowed));
    rig.inboxes.keep_again(id);
    assert!(waits(|| rig.inboxes.sync(id), || assert!(matches!(take(), Buffered::Empty))));
}

/// More than 64 MiB: every event is dropped, and what follows, until the load knows.
#[test]
fn a_full_buffer_is_dropped_whole() {
    let rig = Rig::new();
    let wallet = Wallet::free();
    let id = rig.inboxes.attach(Arc::clone(&wallet) as _);
    let mib = block(1, 1 << 20);
    (0..63).for_each(|_| rig.sink.block_connected(&mib));
    for _ in 0..3 {
        // What was taken out makes room.
        assert!(matches!(rig.inboxes.next_buffered(id), Buffered::Event(_)));
        rig.sink.block_connected(&mib);
    }
    (0..2).for_each(|_| rig.sink.block_connected(&mib));
    rig.sink.updated_block_tip();
    assert!(!rig.inboxes.go_live(id), "the load does not know yet");
    assert!(matches!(rig.inboxes.next_buffered(id), Buffered::Overflowed));
    rig.connect(6..=6);
    assert!(matches!(rig.inboxes.next_buffered(id), Buffered::Overflowed), "nor does it want them");
    rig.inboxes.keep_again(id);
    rig.connect(7..=7);
    let Buffered::Event(event) = rig.inboxes.next_buffered(id) else {
        panic!("the events since then are there");
    };
    assert_eq!(text(&event), "+7");
    assert!(matches!(rig.inboxes.next_buffered(id), Buffered::Empty));
    assert!(rig.inboxes.go_live(id));
    assert_eq!(rig.inboxes.backlog(), 0);
    // A live wallet has no such limit.
    (0..70).for_each(|_| rig.sink.block_connected(&mib));
    assert!(rig.inboxes.sync(id));
    assert_eq!(wallet.applied().len(), 70);
}

/// `sync` waits for its own wallet's events up to now, `drain` for every live wallet's.
#[test]
fn the_waits_end_when_the_events_are_applied() {
    let rig = Rig::new();
    let (slow, gate) = Wallet::gated();
    let (free, loading) = (Wallet::free(), Wallet::free());
    let (slow_id, free_id) = (rig.live(&slow), rig.live(&free));
    let _loading = rig.inboxes.attach(loading);
    rig.connect(1..=1);
    let release = || gate.send(Ok(())).unwrap();
    assert!(waits(|| rig.inboxes.sync(slow_id), release));
    assert!(rig.inboxes.sync(free_id));
    rig.connect(2..=2);
    waits(|| rig.inboxes.drain(), release);
    assert_eq!(slow.applied(), ["+1", "+2"]);
}

/// A detached wallet keeps nobody waiting, also while the thread is busy with it.
#[test]
fn a_detached_wallet_ends_every_wait_for_it() {
    let rig = Rig::new();
    let (slow, _gate) = Wallet::gated();
    let id = rig.live(&slow);
    rig.connect(1..=3);
    assert!(!waits(|| rig.inboxes.sync(id), || rig.inboxes.detach(id)));
    assert!(!rig.inboxes.sync(id));
    assert_eq!(rig.inboxes.backlog(), 0);

    let id = rig.live(&slow);
    rig.connect(4..=4);
    waits(|| rig.inboxes.drain(), || rig.inboxes.detach(id));
}

#[derive(Default)]
struct Panics(AtomicBool);

impl Apply for Panics {
    fn apply(&self, _: Event) -> Result<()> {
        panic!("a bug");
    }

    fn poison(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A wallet that fails or panics gets no more events, and the others go on.
#[test]
fn a_failed_wallet_is_detached() {
    let rig = Rig::new();
    let (failing, gate) = Wallet::gated();
    let (panics, other) = (Arc::new(Panics::default()), Wallet::free());
    let ids = [rig.live(&failing), rig.inboxes.attach(panics.clone()), rig.live(&other)];
    assert!(rig.inboxes.go_live(ids[1]));
    gate.send(Err(WalletError::Misc("full".into()))).unwrap();
    rig.connect(1..=2);
    assert_eq!(ids.map(|id| rig.inboxes.sync(id)), [false, false, true]);
    assert_eq!((failing.applied(), other.applied().len()), (vec![], 2));
    assert!(panics.0.load(Ordering::SeqCst));
}

/// What waited for the backlog and panics harms neither the thread nor what waited behind it.
#[test]
fn a_panic_of_what_waited_ends_nothing() {
    let rig = Rig::new();
    let (slow, gate) = Wallet::gated();
    let id = rig.live(&slow);
    rig.connect(1..=1);
    let told = Arc::new(AtomicBool::new(false));
    let tell = Arc::clone(&told);
    rig.inboxes.on_backlog_below(0, Box::new(|| panic!("a bug")));
    rig.inboxes.on_backlog_below(0, Box::new(move || tell.store(true, Ordering::SeqCst)));
    gate.send(Ok(())).unwrap();
    soon("the second runs", || told.load(Ordering::SeqCst));
    rig.sink.updated_block_tip();
    gate.send(Ok(())).unwrap();
    assert!(rig.inboxes.sync(id));
}

/// The backlog is the slowest live wallet's blocks, the one it is at included, and nothing else it
/// was sent.
#[test]
fn the_backlog_counts_blocks_until_they_are_applied() {
    let rig = Rig::new();
    let (slow, gate) = Wallet::gated();
    let id = rig.live(&slow);
    rig.connect(1..=5);
    rig.sink.updated_block_tip();
    rig.sink.block_disconnected(&block(5, 0));
    assert_eq!(rig.inboxes.backlog(), 6);
    let told = |n| {
        let told = Arc::new(AtomicBool::new(false));
        let tell = Arc::clone(&told);
        rig.inboxes.on_backlog_below(n, Box::new(move || tell.store(true, Ordering::SeqCst)));
        told
    };
    let (at_once, later, third) = (told(6), told(4), told(3));
    let is = |told: &AtomicBool| told.load(Ordering::SeqCst);
    assert!(is(&at_once) && !is(&later));
    gate.send(Ok(())).unwrap();
    soon("the first block is applied", || rig.inboxes.backlog() == 5);
    assert!(!is(&later));
    gate.send(Ok(())).unwrap();
    soon("the second is what one waited for", || is(&later));
    assert!(!is(&third));
    rig.inboxes.detach(id);
    assert!(is(&third), "a detached wallet has no backlog");
}

/// The thread takes one event of each wallet in turn.
#[test]
fn a_long_queue_does_not_keep_the_other_wallets_waiting() {
    let rig = Rig::new();
    let (slow, gate) = Wallet::gated();
    let free = Wallet::free();
    rig.live(&slow);
    rig.connect(1..=50);
    let id = rig.live(&free);
    rig.sink.updated_block_tip();
    (0..2).for_each(|_| gate.send(Ok(())).unwrap());
    assert!(rig.inboxes.sync(id));
    assert_eq!(free.applied(), ["tip"]);
    assert!(rig.inboxes.backlog() >= 48);
}
