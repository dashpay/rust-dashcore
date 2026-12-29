//! The wallet of a light client, which looks for the wallet's blocks itself.
//!
//! The stored best block is the last one up to which it has looked at every block. The last block
//! says nothing of that: a block that has something for the wallet is applied as soon as it is
//! found, and a block below it may be found later.

use dash_consensus::primitives::BlockHash;
use dashd_wallet_api::{BlockKey, InfoOps as _, ScanProgress, Wallet as _};

use crate::Result;
use crate::ops::Ops;
use crate::wallet::LoadedWallet;

/// The last block that has nothing for keys made at some time.
enum Before {
    Block(BlockKey),
    /// The chain starts after it, and has to go back first.
    TooOld,
    NoChain,
}

impl Ops<'_> {
    pub fn is_light(&self) -> bool {
        self.wallet.chain.scans_for_wallets()
    }

    /// The height of the stored best block, or of its last ancestor on the active chain.
    fn best_height(&self) -> Option<i32> {
        let locator = self.state.locator();
        let chain = &self.wallet.chain;
        (!locator.is_empty()).then(|| chain.find_locator_fork(locator)).flatten()
    }

    fn last_before(&self, time: i64) -> Before {
        let chain = &self.wallet.chain;
        let Some(first) = self.first_owed(time) else {
            return chain.tip().map_or(Before::NoChain, Before::Block);
        };
        let height = (first.height - 1).max(0);
        chain.block_hash(height).map_or(Before::TooOld, |hash| {
            Before::Block(BlockKey {
                hash,
                height,
            })
        })
    }

    /// The light client has looked at every block up to the locator's first. As its answer to a
    /// request that is no later block than the stored one, and then the mark goes in the same
    /// write once the best block says what the mark does.
    pub fn found_up_to(&mut self, locator: &[BlockHash]) -> Result<()> {
        if locator.is_empty() {
            return Ok(());
        }
        let owed = self.state.scan_owed().map(|owed| self.last_before(owed));
        let is_answer = matches!(owed, Some(Before::Block(before)) if {
            let found = self.wallet.chain.find_locator_fork(locator);
            let most = self.best_height().map_or(before.height, |best| best.min(before.height));
            found.is_some_and(|found| found <= most)
        });
        self.state.write(|state| {
            state.put_locator(locator)?;
            if is_answer {
                state.put_scan_owed(None)?;
            }
            Ok(())
        })?;
        if is_answer || matches!(owed, None | Some(Before::NoChain)) {
            self.note_place();
        }
        Ok(())
    }

    /// Notes for [`scanning`](dashd_wallet_api::Wallet::scanning) how far the light client is.
    fn note_place(&self) {
        if let (Some(best), Some(tip)) = (self.best_height(), self.wallet.chain.tip()) {
            self.wallet.scan.looked_up_to(best, tip.height);
        }
    }

    /// Notes that the light client has yet to look at every block.
    fn note_nothing(&self) {
        if let Some(tip) = self.wallet.chain.tip() {
            self.wallet.scan.looked_up_to(0, tip.height);
        }
    }

    /// The chain goes back to `to`. The best block does not go forward, where blocks may be left
    /// to look at. What the stored locator has above `to` goes too: that branch may come back.
    pub fn rewind_best_block(&mut self, to: &BlockKey) -> Result<()> {
        let best = self.best_height().map(|best| best.min(to.height));
        match best.and_then(|best| self.wallet.chain.block_hash(best)) {
            Some(best) => self.write_best_block_at(&best).map(drop),
            None => Ok(()),
        }
    }

    /// Stores the best block of a wallet that has none on this chain, and goes back for a rescan
    /// that is owed. Nothing happens before the chain has a block, and the best block stays as it
    /// is while the chain starts too late. The mark never goes without a new best block: the stored
    /// locator may have blocks that the chain has yet to get back.
    fn place(&mut self) -> Result<()> {
        let Some(tip) = self.wallet.chain.tip() else {
            return Ok(());
        };
        let owed = self.state.scan_owed();
        let best = self.best_height();
        let since = match best {
            Some(_) => owed,
            None => self.birth_time(),
        };
        let before = match since.map(|time| self.last_before(time)) {
            Some(Before::Block(before)) => Some(before),
            Some(Before::TooOld) => {
                self.state.set_last_block(tip);
                self.note_nothing();
                return Ok(());
            }
            Some(Before::NoChain) => None,
            None => best.is_none().then_some(tip),
        };
        let place = before.map(|before| best.map_or(before.height, |best| best.min(before.height)));
        if let Some(hash) = place.and_then(|height| self.wallet.chain.block_hash(height)) {
            self.found_up_to(&self.wallet.chain.active_chain_locator(&hash))?;
        }
        self.state.set_last_block(tip);
        self.note_place();
        Ok(())
    }

    /// [`place`](Self::place) as soon as there is a chain, also when the load was before that.
    pub fn place_when_lost(&mut self) -> Result<()> {
        match self.best_height().and(self.state.last_block()) {
            Some(_) => Ok(()),
            None => self.place(),
        }
    }
}

impl LoadedWallet {
    /// What a load does instead of reading blocks. The light client sees for itself what the wallet
    /// still needs.
    pub(super) fn place(&self) -> Result<()> {
        self.locked(|ops| ops.place())
    }

    /// Asks the light client for the blocks that may have something for keys made at `time`. The
    /// mark is written first, so that the next load makes up for a request that got lost. The
    /// light client also answers when it has yet to come to these blocks.
    pub(super) fn request_since(&self, time: i64) -> Result<()> {
        let (since, before) = self.locked(|ops| {
            let owed = ops.state.scan_owed();
            let since = owed.map_or(time, |owed| owed.min(time));
            if owed != Some(since) {
                ops.state.write(|state| state.put_scan_owed(Some(since)))?;
            }
            let before = ops.last_before(since);
            match (&before, ops.wallet.chain.tip()) {
                (Before::Block(before), Some(tip)) => {
                    let best = ops.best_height();
                    let best = best.map_or(before.height, |best| best.min(before.height));
                    ops.wallet.scan.looked_up_to(best, tip.height);
                }
                (Before::TooOld, _) => ops.note_nothing(),
                _ => {}
            }
            Ok((since, before))
        })?;
        match before {
            Before::Block(before) => self.chain.request_scan(self.name(), before.height + 1),
            Before::TooOld => self.chain.request_older_scan(self.name(), since),
            Before::NoChain => {}
        }
        Ok(())
    }

    /// The scan of a light client, which goes on in the background.
    pub(crate) fn light_scan(&self) -> Option<ScanProgress> {
        let tip = self.chain.scans_for_wallets().then(|| self.chain.tip()).flatten()?;
        self.scan.behind(tip.height)
    }
}
