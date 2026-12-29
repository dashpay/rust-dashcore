use std::sync::Mutex;

use dash_consensus::primitives::BlockHash;

use crate::inbox::{Event, Sink};
use crate::ops::Ops;
use crate::{Result, lock};

impl Ops<'_> {
    /// Applies one of the chain's events. Applying it again changes nothing.
    pub fn apply(&mut self, event: Event) -> Result<()> {
        self.state.check()?;
        match event {
            Event::Connected(block) => self.state.block_connected(&block)?,
            Event::Disconnected(block) => self.state.block_disconnected(&block)?,
            Event::AddedToMempool(tx) => self.state.added_to_mempool(&tx)?,
            Event::RemovedFromMempool(tx, why) => self.state.removed_from_mempool(&tx, why)?,
            Event::TipUpdated => {
                self.state.tip_updated();
                if self.is_light() {
                    self.place_when_lost()?;
                }
            }
            Event::Minute => self.state.maybe_resend(),
            // Core: wallet/wallet.cpp:678
            // The chain may have flushed blocks that the wallet has yet to hear of.
            Event::Flushed(locator) if self.is_light() => self.found_up_to(&locator)?,
            Event::Flushed(_) => self.write_best_block()?,
            Event::ChainLocked(block) => {
                self.state.notify(move |name, listener| {
                    listener.chain_lock_received(name, block.height);
                });
            }
            Event::Locked(tx) => self.state.transaction_locked(&tx),
            Event::Advanced(to) => self.state.move_forward(to),
            Event::Rewound(to) => {
                if self.is_light() {
                    self.rewind_best_block(&to)?;
                }
                self.state.rewind(&to)?;
            }
        }
        Ok(())
    }

    /// Takes in what is in the mempool, under one lock, so that no later event is applied before it.
    /// An event that waits may tell of an earlier time. If it takes a transaction out that is in
    /// the mempool again by now, the event of its return waits too.
    pub fn meet_mempool(&mut self) -> Result<()> {
        let found = Mutex::default();
        self.wallet
            .chain
            .request_mempool_transactions(&Sink(|event| lock::<Vec<_>>(&found).push(event)));
        let found = std::mem::take(&mut *lock(&found));
        found.into_iter().try_for_each(|event| self.apply(event))
    }

    /// Writes where the next load goes on from: the last block, on the chain as it is now. Under a
    /// light client it writes nothing: see [`found_up_to`](Self::found_up_to).
    pub fn write_best_block(&mut self) -> Result<()> {
        match self.state.last_block().filter(|_| !self.is_light()) {
            Some(last) => self.write_best_block_at(&last.hash).map(drop),
            None => Ok(()),
        }
    }

    /// False when the chain does not know the block.
    pub fn write_best_block_at(&mut self, block: &BlockHash) -> Result<bool> {
        let locator = self.wallet.chain.active_chain_locator(block);
        if locator.is_empty() {
            return Ok(false);
        }
        self.state.write(|state| state.put_locator(&locator))?;
        Ok(true)
    }
}
