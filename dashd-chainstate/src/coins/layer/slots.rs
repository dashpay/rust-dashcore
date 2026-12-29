//! [`Slots`]: one shard's entries, side by side in the order they came (BL-395).
//!
//! The array is reserved at its full size and takes memory page by page as entries fill it, so it
//! never moves below its capacity and holds no room it does not use. A table of slots would double
//! instead, holding between 83 and 167 bytes an entry; an entry here is its 72 bytes, plus its
//! share of the shard's index of `u32` positions.
//!
//! A removed entry's slot is reused first. Freed slots form a list through their own bytes, so
//! freeing one allocates nothing.
//!
//! Reserving needs pages mapped from the kernel ([`Pages::reserve`]). Where [`Pages`] does not map
//! (an array under its smallest mapping, a block overlay's child, Miri, off Unix, other page sizes)
//! the whole array comes from the global allocator, and is counted whole. A reservation counts here by
//! the page, but a host that does not overcommit commits all of it, and a refusal aborts the
//! process, as for any allocation.

use std::alloc::Layout;
use std::ptr::NonNull;

use super::pages::{PAGE, Pages};
use super::{Flags, Slot};

/// The end of the list of freed slots.
const NONE: u32 = u32::MAX;
/// A freed slot's flags: neither DIRTY nor SPENT, which every reader of an entry tests first.
const FREED: Flags = Flags(0x80);

pub(super) struct Slots {
    base: NonNull<Slot>,
    /// The slots ever used: all of them initialized, some freed.
    len: u32,
    /// The slots the counted bytes ([`Self::counted`]) cover.
    limit: u32,
    cap: u32,
    /// The first freed slot, or [`NONE`]. Each names the next in its key's first bytes.
    freed: u32,
    /// The bytes counted: the pages in use of a mapped array, else the whole array.
    counted: usize,
    pages: Pages,
}

// SAFETY: `Slots` owns its block and hands out references under its own borrow only, as a
// `Vec<Slot>` does; `Slot` is plain bytes.
unsafe impl Send for Slots {}
// SAFETY: as for `Send`: a shared `Slots` gives shared slots only.
unsafe impl Sync for Slots {}

impl Slots {
    /// An empty array with room for `cap` slots (at least one).
    pub(super) fn new(cap: usize, pages: Pages) -> Self {
        let cap = u32::try_from(cap).expect("a shard under 2^32 slots").max(1);
        let layout = Self::layout(cap);
        let base = pages.reserve(layout).cast();
        let mapped = pages.maps(layout.size());
        Self {
            base,
            len: 0,
            limit: if mapped {
                0
            } else {
                cap
            },
            cap,
            freed: NONE,
            counted: if mapped {
                0
            } else {
                layout.size()
            },
            pages,
        }
    }

    fn layout(cap: u32) -> Layout {
        Layout::array::<Slot>(cap as usize).expect("a shard under isize::MAX bytes")
    }

    /// The bytes counted for the array.
    pub(super) fn counted(&self) -> usize {
        self.counted
    }

    pub(super) fn capacity(&self) -> usize {
        self.cap as usize
    }

    /// Whether the array comes from the global allocator whatever its size, and is counted whole.
    #[cfg(test)]
    pub(super) fn is_heap(&self) -> bool {
        self.pages.is_heap() && self.counted == Self::layout(self.cap).size()
    }

    /// Every slot used so far, the freed ones ([`Self::is_live`]) among them.
    #[inline(always)]
    pub(super) fn as_slice(&self) -> &[Slot] {
        // SAFETY: the first `len` slots of the block are initialized (`push`), and `&self` keeps
        // them unchanged.
        unsafe { std::slice::from_raw_parts(self.base.as_ptr(), self.len as usize) }
    }

    #[inline(always)]
    fn as_mut_slice(&mut self) -> &mut [Slot] {
        // SAFETY: as in `as_slice`, through the only reference to the block.
        unsafe { std::slice::from_raw_parts_mut(self.base.as_ptr(), self.len as usize) }
    }

    #[inline(always)]
    pub(super) fn get(&self, id: u32) -> &Slot {
        &self.as_slice()[id as usize]
    }

    #[inline(always)]
    pub(super) fn get_mut(&mut self, id: u32) -> &mut Slot {
        &mut self.as_mut_slice()[id as usize]
    }

    /// Whether a slot of [`Self::as_slice`] holds an entry.
    #[inline(always)]
    pub(super) fn is_live(s: &Slot) -> bool {
        s.flags != FREED.0
    }

    /// Puts `s` into a freed slot, or the next one, and returns its position.
    #[inline]
    pub(super) fn push(&mut self, s: Slot) -> u32 {
        if self.freed != NONE {
            let id = self.freed;
            let slot = self.get_mut(id);
            let next = u32::from_le_bytes(slot.key.0[..4].try_into().unwrap());
            *slot = s;
            self.freed = next;
            return id;
        }
        if self.len == self.limit {
            self.make_room();
        }
        let id = self.len;
        // SAFETY: `len < limit <= cap` (`make_room`), so the slot is inside the block, which is
        // writable.
        unsafe { self.base.as_ptr().add(id as usize).write(s) };
        self.len += 1;
        id
    }

    /// Frees an entry's slot. Its long coin, if any, is the caller's.
    #[inline]
    pub(super) fn free(&mut self, id: u32) {
        let next = self.freed;
        let slot = self.get_mut(id);
        debug_assert!(Self::is_live(slot), "freed twice");
        slot.flags = FREED.0;
        slot.key.0[..4].copy_from_slice(&next.to_le_bytes());
        self.freed = id;
    }

    /// Takes every slot used, the freed ones among them, and keeps the block.
    pub(super) fn drain(&mut self) -> impl Iterator<Item = Slot> + '_ {
        let used = self.len as usize;
        self.clear();
        // SAFETY: the first `used` slots are initialized plain bytes, and `&mut self`, borrowed as
        // long as the iterator, lets nothing write them meanwhile.
        unsafe { std::slice::from_raw_parts(self.base.as_ptr(), used) }.iter().copied()
    }

    /// Forgets every entry and keeps the block.
    pub(super) fn clear(&mut self) {
        (self.len, self.freed) = (0, NONE);
    }

    /// Room for one more slot: the next page of a mapped array, after moving to an array of twice
    /// the size if this one is full.
    #[cold]
    #[inline(never)]
    fn make_room(&mut self) {
        if self.len == self.cap {
            let mut bigger = Self::new(self.cap as usize * 2, self.pages);
            while bigger.limit < self.len {
                bigger.use_page();
            }
            // SAFETY: both blocks hold at least `len` slots, and they are different blocks.
            unsafe {
                bigger.base.as_ptr().copy_from_nonoverlapping(self.base.as_ptr(), self.len as usize)
            };
            (bigger.len, bigger.freed) = (self.len, self.freed);
            *self = bigger;
        }
        while self.limit == self.len {
            self.use_page();
        }
    }

    /// Counts the next page of a mapped array.
    fn use_page(&mut self) {
        debug_assert!(self.limit < self.cap);
        self.counted += PAGE;
        self.pages.count(PAGE);
        self.limit =
            u32::try_from(self.counted / size_of::<Slot>()).unwrap_or(self.cap).min(self.cap);
    }
}

impl Drop for Slots {
    fn drop(&mut self) {
        // SAFETY: `new` reserved the block with this allocator and layout, and `counted` bytes of it
        // were counted if it is mapped; nothing uses it after.
        unsafe { self.pages.release(self.base.cast(), Self::layout(self.cap), self.counted) };
    }
}
