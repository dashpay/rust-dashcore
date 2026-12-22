//! Which blocks the wallets must scan again because their filters were wrong.
//!
//! What a host persisted can still say a wallet scanned those blocks, so the record outlives
//! the scan: every wallet that shows up is checked against it once, also one loaded later.

use std::collections::HashMap;
#[cfg(test)]
use std::collections::HashSet;

use key_wallet_manager::{WalletId, WalletInterface};
use serde::{Deserialize, Serialize};

/// The part of one wallet, done once `next` is above `to`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct WalletRescan {
    wallet: WalletId,
    /// Lowest height left to scan.
    next: u32,
    /// Highest height the wallet can have scanned with the wrong filters.
    to: u32,
}

impl WalletRescan {
    fn is_done(&self) -> bool {
        self.next > self.to
    }
}

/// The rescans of all wallets that were ever found wrong.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Rescans {
    /// Lowest and highest height with a filter that may be wrong, which a wallet not in `wallets`
    /// scans again.
    from: u32,
    to: u32,
    wallets: Vec<WalletRescan>,
}

/// The wallets as they were at the last [`Rescans::update`].
pub(super) type Seen = HashMap<WalletId, (u64, u32)>;

impl Rescans {
    /// Every wallet from its first block, for when the record is lost.
    pub(super) fn of_everything() -> Self {
        Self {
            from: 1,
            to: u32::MAX,
            wallets: Vec::new(),
        }
    }

    /// Adds the filters found wrong from `from` to `to`, the highest ones, to `earlier`.
    pub(super) fn with_wrong_filters(earlier: Option<Self>, from: u32, to: u32) -> Self {
        // A wallet at 0 scans its first block too.
        let from = from.max(1);
        let mut rescans = earlier.unwrap_or(Self {
            from,
            to,
            wallets: Vec::new(),
        });
        rescans.from = rescans.from.min(from);
        rescans.to = rescans.to.max(to);
        for wallet in &mut rescans.wallets {
            wallet.next = wallet.next.min(from);
            wallet.to = wallet.to.max(to);
        }
        rescans
    }

    /// Rewinds the wallets that are new since the last call, as `seen` tells, and records how far
    /// the others have come. Only blocks scanned by the last call count, so the host had time to
    /// persist the wallets.
    pub(super) fn update(&mut self, wallets: &mut impl WalletInterface, seen: &mut Seen) {
        let ids = wallets.wallets_behind(u32::MAX);
        seen.retain(|id, _| ids.contains(id));
        for id in ids {
            let generation = wallets.wallet_account_generation(&id);
            // A wallet loaded again has another generation. So has one with a new account, which
            // at most scans the blocks since the last call again.
            let known = seen.get(&id).filter(|(earlier, _)| *earlier == generation).copied();
            let i = self.wallets.iter().position(|wallet| wallet.wallet == id);
            let i = i.unwrap_or_else(|| {
                self.wallets.push(WalletRescan {
                    wallet: id,
                    next: self.from,
                    to: self.to,
                });
                self.wallets.len() - 1
            });
            let wallet = &mut self.wallets[i];
            match known {
                _ if wallet.is_done() => {}
                Some((_, scanned)) => wallet.next = wallet.next.max(scanned.saturating_add(1)),
                None => {
                    let synced = wallets.wallet_synced_height(&id);
                    // One below was rewound already or has not come this far. What the host
                    // persisted can be higher, so that does not end it.
                    if synced >= wallet.next {
                        tracing::info!("Scanning again from {} up to {}", wallet.next, synced);
                        wallets.rewind_wallet_synced_height(&id, wallet.next - 1);
                    }
                }
            }
            let now = (wallets.wallet_account_generation(&id), wallets.wallet_synced_height(&id));
            seen.insert(id, now);
        }
    }

    /// The wallets with blocks left to scan.
    #[cfg(test)]
    pub(super) fn unfinished(&self) -> HashSet<WalletId> {
        self.wallets.iter().filter(|w| !w.is_done()).map(|w| w.wallet).collect()
    }
}
