//! The key pools: hand-out, return and top-up.

use dashd_wallet_api::{Pool, Script, WalletError};

use crate::Result;
use crate::spk::descriptor::{AddressError, TopUpError};
use crate::state::{Notice, Place, Transaction, WalletState};

impl WalletState {
    /// `TopUpKeyPool`, to `-keypool` keys when `size` is `None` or 0. As in Core, a descriptor
    /// that could not be topped up keeps what it has.
    // Core: wallet/wallet.cpp:2719
    pub fn top_up(&mut self, size: Option<u32>) -> Result<()> {
        let size = size.filter(|size| *size > 0).unwrap_or(self.params.keypool);
        if self.legacy().is_some() {
            return self.legacy_top_up(size).map(drop);
        }
        let active: Vec<_> = self.registry().active().map(|s| *s.descriptor.id()).collect();
        self.write(|state| {
            for id in active {
                let done = state.change_descriptor(&id, |descriptor, find| {
                    descriptor.top_up(size, find).map(|change| ((), change))
                })?;
                match done {
                    Ok(()) | Err(TopUpError::NoKey) => {}
                    Err(TopUpError::Changed(text)) => return Err(WalletError::Misc(text.into())),
                }
            }
            Ok(())
        })
    }

    /// `GetReservedDestination`: the script of the next address of `pool`, which nobody gets
    /// again unless [`give_back`](Self::give_back) follows.
    // Core: wallet/wallet.cpp:2822, wallet/scriptpubkeyman.cpp:2206, :2329
    pub fn hand_out(&mut self, pool: Pool) -> Result<(Place, Script)> {
        let ran_out = |text: String| WalletError::KeypoolRanOut(text);
        if self.legacy().is_some() {
            return self.legacy_hand_out(pool == Pool::Internal);
        }
        let Some(source) = self.registry().pool(pool) else {
            return Err(ran_out("Error: No addresses available.".into()));
        };
        let id = *source.descriptor.id();
        let (size, has_keys) = (self.params.keypool, self.keys().has_keys(source));
        self.write(|state| {
            let (index, script) = state
                .change_descriptor(&id, |descriptor, find| {
                    descriptor
                        .new_destination(size, has_keys, find)
                        .map(|(index, script, change)| ((index, script), change))
                })?
                .map_err(|e| match e {
                    AddressError::Changed(text) => WalletError::Misc(text.into()),
                    e => ran_out(e.to_string()),
                })?;
            Ok((Place::Descriptor(id, index), script))
        })
    }

    /// In Core a payment that fails returns its change address, and the pool stays topped up as it
    /// was for that. Here the failure undid both, so this does both again.
    // Core: wallet/wallet.cpp:2822-2857
    pub fn top_up_after_failure(&mut self) -> Result<Vec<Notice>> {
        let Some(pool) = self.reserved_from.take() else {
            return Ok(Vec::new());
        };
        let mut transaction = Transaction::new(self);
        let state = transaction.state();
        let (place, _) = state.hand_out(pool)?;
        state.give_back(place)?;
        transaction.commit()
    }

    /// `KeepDestination`: nobody gets the address again.
    pub fn keep(&mut self, place: Place) -> Result<()> {
        match place {
            Place::Descriptor(..) => Ok(()),
            Place::Legacy(index) => self.write(|state| {
                state.change_legacy(Vec::new(), |keys, _| ((), keys.keep(index)))?;
                state.count_kept_key();
                Ok(())
            }),
        }
    }

    /// `ReturnDestination`: a legacy wallet hands the address out again, and a descriptor only the
    /// last one that it handed out.
    // Core: wallet/scriptpubkeyman.cpp:1578, :2337
    pub fn give_back(&mut self, place: Place) -> Result<()> {
        self.write(|state| match place {
            Place::Descriptor(id, index) => {
                // Err: it is not the last one.
                let _ = state.change_descriptor(&id, |descriptor, _| {
                    descriptor.return_destination(index).map(|change| ((), change)).ok_or(())
                })?;
                Ok(())
            }
            Place::Legacy(index) => {
                state.change_legacy(Vec::new(), |keys, _| ((), keys.return_key(index)))
            }
        })
    }
}
