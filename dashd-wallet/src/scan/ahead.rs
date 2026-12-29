//! Reads the next blocks of a scan on threads of their own: reading and decoding the blocks takes
//! most of a scan's time.

use std::collections::VecDeque;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use dash_consensus::Block;
use dashd_wallet_api::{BlockKey, WalletChain};

use crate::lock;

/// How many blocks are read before the scan asks for them.
const DEPTH: usize = 8;

/// One reader alone gains nothing: the scan would wait for it for most of the time.
const MOST_READERS: usize = 4;

/// Shorter scans read every block themselves.
const SHORTEST: i32 = 32;

/// The blocks from the one that the scan is at. Whether a block is still in the active chain is
/// for the scan to ask, when it has the data.
pub(super) struct Ahead {
    shared: Arc<Shared>,
    readers: Vec<JoinHandle<()>>,
}

struct Shared {
    chain: Arc<dyn WalletChain>,
    stop_height: i32,
    queue: Mutex<Queue>,
    changed: Condvar,
}

struct Queue {
    next: Next,
    /// What is read or being read, in the order of the chain.
    blocks: VecDeque<Slot>,
    /// Counts the starts: a reader's block belongs to the one it was taken in.
    start: u64,
    closed: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Next {
    Block(BlockKey),
    /// A reader looks for it.
    Sought,
    /// The end of the scan's range, or of the chain.
    End,
}

struct Slot {
    block: BlockKey,
    state: State,
}

enum State {
    Reading,
    /// `None` when the reader got no data.
    Read(Option<Arc<Block>>),
}

impl Ahead {
    /// Starts to read at `first`. `None` for a short scan, and when no thread is to be had.
    pub fn new(
        chain: &Arc<dyn WalletChain>,
        first: BlockKey,
        stop_height: Option<i32>,
    ) -> Option<Ahead> {
        let stop_height = stop_height.unwrap_or(i32::MAX);
        let last = chain.tip()?.height.min(stop_height);
        if last.saturating_sub(first.height) < SHORTEST {
            return None;
        }
        let shared = Arc::new(Shared {
            chain: chain.clone(),
            stop_height,
            queue: Mutex::new(Queue {
                next: Next::Block(first),
                blocks: VecDeque::new(),
                start: 0,
                closed: false,
            }),
            changed: Condvar::new(),
        });
        // Half of the machine is left to the node by one scan.
        let cores = thread::available_parallelism().map_or(1, usize::from);
        let readers = (0..cores.div_ceil(2).min(MOST_READERS)).map_while(|_| {
            let shared = shared.clone();
            thread::Builder::new().name("walletscan".into()).spawn(move || shared.read()).ok()
        });
        let readers: Vec<_> = readers.collect();
        (!readers.is_empty()).then_some(Ahead {
            shared,
            readers,
        })
    }

    /// The data of `block`. `None` when nobody reads it, since the chain went another way, or when
    /// the reader got none: the scan reads the block itself, and [the readers
    /// go on](Self::go_on_at) at the next one.
    pub fn take(&self, block: &BlockKey) -> Option<Arc<Block>> {
        let mut queue = lock(&self.shared.queue);
        loop {
            let comes = match queue.blocks.front() {
                Some(slot) if slot.block != *block => false,
                Some(slot) if matches!(slot.state, State::Reading) => true,
                Some(_) => break,
                None => queue.next == Next::Block(*block) || queue.next == Next::Sought,
            };
            if !comes {
                queue.start += 1;
                queue.blocks.clear();
                queue.next = Next::End;
                self.shared.changed.notify_all();
                return None;
            }
            queue = self.shared.wait(queue);
        }
        let slot = queue.blocks.pop_front()?;
        self.shared.changed.notify_all();
        match slot.state {
            State::Read(data) => data,
            State::Reading => None,
        }
    }

    /// The scan comes to `block`: the readers go on there when they have come to an end.
    pub fn go_on_at(&self, block: BlockKey) {
        let mut queue = lock(&self.shared.queue);
        if queue.blocks.is_empty() && queue.next == Next::End {
            queue.next = Next::Block(block);
            self.shared.changed.notify_all();
        }
    }
}

impl Drop for Ahead {
    /// Waits for the reads that are under way.
    fn drop(&mut self) {
        lock(&self.shared.queue).closed = true;
        self.shared.changed.notify_all();
        for reader in self.readers.drain(..) {
            // It catches its panics.
            let _ = reader.join();
        }
    }
}

impl Shared {
    fn wait<'a>(&self, queue: MutexGuard<'a, Queue>) -> MutexGuard<'a, Queue> {
        self.changed.wait(queue).unwrap_or_else(PoisonError::into_inner)
    }

    /// The block to read, and the start it belongs to. `None` at the end.
    fn begin(&self) -> Option<(BlockKey, u64)> {
        let mut queue = lock(&self.queue);
        loop {
            if queue.closed {
                return None;
            }
            match queue.next {
                Next::Block(block) if queue.blocks.len() < DEPTH => {
                    queue.next = Next::Sought;
                    queue.blocks.push_back(Slot {
                        block,
                        state: State::Reading,
                    });
                    return Some((block, queue.start));
                }
                _ => queue = self.wait(queue),
            }
        }
    }

    /// Changes the queue, unless the scan has gone elsewhere since `start`.
    fn put(&self, start: u64, f: impl FnOnce(&mut Queue)) {
        let mut queue = lock(&self.queue);
        if queue.start == start {
            f(&mut queue);
            self.changed.notify_all();
        }
    }

    /// The block after `block`, for another reader to begin with.
    fn after(&self, block: &BlockKey) -> Next {
        let next = self.chain.find_block(&block.hash).and_then(|found| found.next);
        match next {
            Some(hash) if block.height < self.stop_height => Next::Block(BlockKey {
                hash,
                height: block.height + 1,
            }),
            _ => Next::End,
        }
    }

    fn read(&self) {
        while let Some((block, start)) = self.begin() {
            let next = panic::catch_unwind(AssertUnwindSafe(|| self.after(&block)));
            self.put(start, |queue| queue.next = next.unwrap_or(Next::End));
            let data = panic::catch_unwind(AssertUnwindSafe(|| self.chain.read_block(&block.hash)));
            let data = data.ok().and_then(|data| data.ok()).flatten();
            self.put(start, |queue| {
                // Absent when the scan has given it up.
                if let Some(slot) = queue.blocks.iter_mut().find(|slot| slot.block == block) {
                    slot.state = State::Read(data);
                }
            });
        }
    }
}
