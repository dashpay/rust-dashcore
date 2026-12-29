//! Where a manager's chain input leaves the state it built (PLAN-r0 §2.5, PLAN-r1 §2.6).

use dash_chain::AncestryError;

use crate::client::chain::{ChainNotice, Departure, PinnedChain, ResyncWhy, SubItem};

/// What a notice means for state whose newest effect was built on a manager's frontier block.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Cut {
    Keep,
    /// The chain left the state above this height.
    At(u32),
    /// A `Resync` with no frontier on its chain: the caller falls back to its locator.
    Unplaced,
}

/// The cut `item` makes, with the pin to read it on; `None` for an item that is no notice.
///
/// The lower of the notice's fork and the frontier's ([`PinnedChain::fork_below`]), on every
/// notice: a manager driven by the SyncEvent bus builds above the tip of the last notice it
/// handled, so a reorg can arrive folded into `Advanced`, or be undone during a lag. A
/// `Generation` resync clears the frontier first, as does a frontier the store does not hold:
/// its hash names no block of this generation.
pub(crate) fn cut<'a>(
    item: &'a SubItem,
    frontier: &mut Option<dashcore::BlockHash>,
) -> Result<Option<(Cut, &'a PinnedChain)>, AncestryError> {
    let (pin, fork, resync) = match item {
        SubItem::Notice(ChainNotice::Advanced {
            pin,
            ..
        }) => (pin, None, false),
        SubItem::Notice(ChainNotice::Reorg {
            pin,
            fork,
            ..
        }) => (pin, Some(fork.height), false),
        SubItem::Notice(ChainNotice::Resync {
            pin,
            why,
            ..
        }) => {
            if *why == ResyncWhy::Generation {
                *frontier = None;
            }
            (pin, None, true)
        }
        SubItem::Sync(_) | SubItem::Stop => return Ok(None),
    };
    let left = match frontier {
        Some(hash) => pin.fork_below(&hash.to_byte_array().into())?,
        None => Departure::Unknown,
    };
    if left == Departure::Unknown {
        *frontier = None;
    }
    let cut = match (left, fork) {
        (Departure::Forks(at), fork) => Cut::At(fork.map_or(at, |fork| fork.min(at))),
        (_, Some(fork)) => Cut::At(fork),
        (Departure::Unknown, None) if resync => Cut::Unplaced,
        (_, None) => Cut::Keep,
    };
    Ok(Some((cut, pin)))
}

/// The frontier of state rewound to `height`: the pinned chain's block there.
pub(crate) fn frontier_at(
    pin: &PinnedChain,
    height: u32,
) -> Result<Option<dashcore::BlockHash>, AncestryError> {
    Ok(pin.hash_at(height)?.map(|h| dashcore::BlockHash::from_byte_array(*h.as_bytes())))
}

/// The locator of the pinned chain's block at `height`, when that block is `matched`; `None`
/// when the pin holds another block there, or none.
pub(crate) fn checkpoint_locator(
    pin: &PinnedChain,
    height: u32,
    matched: &dashcore::BlockHash,
) -> Result<Option<Vec<dashcore::BlockHash>>, AncestryError> {
    let Some(id) = pin.at_height(height)? else {
        return Ok(None);
    };
    if pin.entry(id)?.hash.as_bytes() != matched.as_byte_array() {
        return Ok(None);
    }
    let locator = pin.locator(id)?;
    Ok(Some(locator.iter().map(|h| dashcore::BlockHash::from_byte_array(*h.as_bytes())).collect()))
}

/// Where `hash`, a locator, leaves the pinned chain: `None` when on it, the floor when unknown.
pub(crate) fn locator_fork(
    pin: &PinnedChain,
    hash: &dashcore::BlockHash,
) -> Result<Option<u32>, AncestryError> {
    use dash_chain::AnchoredAncestry;
    Ok(match pin.fork_below(&hash.to_byte_array().into())? {
        Departure::OnChain => None,
        Departure::Forks(at) => Some(at),
        Departure::Unknown => Some(pin.floor()),
    })
}
