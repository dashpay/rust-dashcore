//! [`Secure`]: `N` bytes in the process's locked pool, as Core's `secure_allocator` and
//! `secure_unique_ptr` hold `CKey` data. [`SecureBytes`]: as many as it is given, as
//! `SecureString` and `SecureVector` hold a passphrase or a seed.

use std::alloc::{Layout, handle_alloc_error};
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

use zeroize::{Zeroize as _, ZeroizeOnDrop};

use crate::pool::{ARENA_SIZE, manager};

/// `N` bytes in one chunk of the process's locked pool. They are zeroed when made, and zeroed
/// before the chunk returns to the pool (`memory_cleanse` in `secure_allocator::deallocate`).
/// A clone takes a chunk of its own, as `CKey`'s copy does.
///
/// A pool that cannot give a chunk ends the process through [`handle_alloc_error`], as Core's
/// `secure_allocator::allocate` throws `std::bad_alloc` (RP1a D49, DEC-787 Q2).
// Core: support/allocators/secure.h:28-43, key.h:56-82
pub struct Secure<const N: usize> {
    ptr: NonNull<[u8; N]>,
}

// SAFETY: a `Secure` owns its chunk alone, and the pool it returns it to is shared behind a
// mutex, so it can move to and be read from another thread as an owned `[u8; N]` can.
unsafe impl<const N: usize> Send for Secure<N> {}
// SAFETY: as for `Send`: `&Secure` gives only `&[u8; N]`.
unsafe impl<const N: usize> Sync for Secure<N> {}

impl<const N: usize> Secure<N> {
    /// `N` zero bytes in a new chunk.
    pub fn zeroed() -> Self {
        const { assert!(N > 0 && N <= ARENA_SIZE, "a pool chunk holds 1 to ARENA_SIZE bytes") };
        let Some(addr) = manager().alloc(N) else {
            handle_alloc_error(Layout::new::<[u8; N]>())
        };
        let ptr = NonNull::new(addr as *mut [u8; N]).expect("the pool gives no null address");
        // SAFETY: the chunk at `addr` is at least `N` bytes of mapped, writable memory that
        // this `Secure` alone owns from here on; `[u8; N]` needs no alignment.
        unsafe { ptr.as_ptr().write_bytes(0, 1) };
        Secure {
            ptr,
        }
    }

    /// A new chunk holding `bytes`.
    ///
    /// # Panics
    ///
    /// When `bytes` is not `N` long.
    pub fn from_slice(bytes: &[u8]) -> Self {
        let mut s = Self::zeroed();
        s.copy_from_slice(bytes);
        s
    }
}

impl<const N: usize> Deref for Secure<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        // SAFETY: the chunk is live and initialized until `drop`, and `&self` excludes writes.
        unsafe { self.ptr.as_ref() }
    }
}

impl<const N: usize> DerefMut for Secure<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as for `deref`, and `&mut self` makes this the only reference.
        unsafe { self.ptr.as_mut() }
    }
}

impl<const N: usize> Drop for Secure<N> {
    // Core: support/allocators/secure.h:37-43
    fn drop(&mut self) {
        (**self).zeroize();
        #[cfg(any(test, feature = "test-support"))]
        note_drop(&self[..]);
        manager().free(self.ptr.as_ptr() as usize).expect("a live chunk of the pool");
    }
}

impl<const N: usize> ZeroizeOnDrop for Secure<N> {}

impl<const N: usize> Clone for Secure<N> {
    fn clone(&self) -> Self {
        Self::from_slice(&self[..])
    }
}

impl<const N: usize> PartialEq for Secure<N> {
    fn eq(&self, other: &Self) -> bool {
        self[..] == other[..]
    }
}

impl<const N: usize> Eq for Secure<N> {}

impl<const N: usize> fmt::Debug for Secure<N> {
    /// Never the bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secure<{N}>(..)")
    }
}

/// Bytes in one chunk of the process's locked pool, zeroed before the chunk returns to the pool.
/// No bytes take no chunk.
// Core: support/allocators/secure.h:28-43, :59, :61
pub struct SecureBytes {
    ptr: NonNull<[u8]>,
}

// SAFETY: as for `Secure`: a `SecureBytes` owns its chunk alone, and the pool is behind a mutex.
unsafe impl Send for SecureBytes {}
// SAFETY: as for `Send`: `&SecureBytes` gives only `&[u8]`.
unsafe impl Sync for SecureBytes {}

impl SecureBytes {
    /// A new chunk holding `bytes`; `None` when the pool cannot give one, as for more than
    /// [`ARENA_SIZE`] bytes, where Core's `secure_allocator` throws `std::bad_alloc`.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let ptr = if bytes.is_empty() {
            NonNull::dangling()
        } else {
            let addr = manager().alloc(bytes.len())?;
            let ptr = NonNull::new(addr as *mut u8).expect("the pool gives no null address");
            // SAFETY: the chunk at `addr` is at least `bytes.len()` bytes of mapped, writable
            // memory that this `SecureBytes` alone owns from here on, so `bytes` is not in it.
            unsafe { ptr.as_ptr().copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
            ptr
        };
        Some(SecureBytes {
            ptr: NonNull::slice_from_raw_parts(ptr, bytes.len()),
        })
    }
}

impl Deref for SecureBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: the chunk is live and initialized until `drop`, and `&self` excludes writes; a
        // dangling pointer is valid for no bytes.
        unsafe { self.ptr.as_ref() }
    }
}

impl Drop for SecureBytes {
    // Core: support/allocators/secure.h:37-43
    fn drop(&mut self) {
        if self.is_empty() {
            return;
        }
        // SAFETY: as for `deref`, and `&mut self` makes this the only reference.
        unsafe { self.ptr.as_mut() }.zeroize();
        #[cfg(any(test, feature = "test-support"))]
        note_drop(&self[..]);
        manager().free(self.ptr.as_ptr() as *mut u8 as usize).expect("a live chunk of the pool");
    }
}

impl fmt::Debug for SecureBytes {
    /// Never the bytes, nor how many.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecureBytes(..)")
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// The bytes the last chunk's owner dropped on this thread had in it when it freed the chunk.
    static LAST_DROP: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// Never in the way of the free: at a thread's end `LAST_DROP` may be gone before the chunk's owner.
#[cfg(any(test, feature = "test-support"))]
fn note_drop(chunk: &[u8]) {
    let _ = LAST_DROP.try_with(|last| *last.borrow_mut() = Some(chunk.to_vec()));
}

/// What the last `Secure` or `SecureBytes` dropped on this thread had in its chunk when it freed it.
#[cfg(any(test, feature = "test-support"))]
pub fn last_drop() -> Option<Vec<u8>> {
    LAST_DROP.with(|last| last.borrow_mut().take())
}
