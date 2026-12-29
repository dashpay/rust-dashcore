//! `LockedPageAllocator`: where the pool's arenas come from.

/// `LockedPageAllocator`: page-granular memory, locked against swapping where the OS allows.
// Core: support/lockedpool.h:19-45
pub(crate) trait PageAllocator: Send {
    /// `AllocateLocked`: `len` bytes, page-aligned and writable, with whether locking succeeded;
    /// `None` when nothing could be mapped.
    fn allocate_locked(&mut self, len: usize) -> Option<(usize, bool)>;

    /// `FreeLocked`: zeroes, unlocks and unmaps what [`allocate_locked`](Self::allocate_locked)
    /// returned at `addr` for `len`.
    ///
    /// # Safety
    ///
    /// `addr` and `len` are a region this allocator returned and has not freed, and nothing
    /// reads or writes it any more.
    unsafe fn free_locked(&mut self, addr: usize, len: usize);

    /// `GetLimit`: how much memory the process may lock.
    fn limit(&self) -> usize;
}

/// The allocator this platform's pool uses.
pub(crate) fn platform() -> Box<dyn PageAllocator> {
    #[cfg(unix)]
    {
        Box::new(posix::PosixLockedPageAllocator::new())
    }
    #[cfg(windows)]
    {
        Box::new(windows::Win32LockedPageAllocator::new())
    }
}

#[cfg(unix)]
mod posix {
    use super::PageAllocator;
    use crate::arena::align_up;

    /// `PosixLockedPageAllocator`.
    // Core: support/lockedpool.cpp:217-275
    pub(crate) struct PosixLockedPageAllocator {
        page_size: usize,
    }

    impl PosixLockedPageAllocator {
        // Core: support/lockedpool.cpp:228-236
        pub(crate) fn new() -> Self {
            // SAFETY: sysconf reads a constant of the system and has no preconditions.
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            PosixLockedPageAllocator {
                page_size: usize::try_from(page_size).expect("the page size is positive"),
            }
        }
    }

    impl PageAllocator for PosixLockedPageAllocator {
        // Core: support/lockedpool.cpp:238-255
        fn allocate_locked(&mut self, len: usize) -> Option<(usize, bool)> {
            let len = align_up(len, self.page_size);
            // SAFETY: an anonymous private mapping at an address the kernel picks touches no
            // existing memory; the result is checked against MAP_FAILED before any use.
            let addr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if addr == libc::MAP_FAILED || addr.is_null() {
                return None;
            }
            // SAFETY: `addr..addr + len` is the mapping just made, owned by this call.
            let locked = unsafe { libc::mlock(addr, len) } == 0;
            // Kept out of core dumps (Linux), or FreeBSD's equivalent; macOS has neither.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            // SAFETY: as for mlock; madvise only changes how the kernel treats the mapping.
            unsafe {
                libc::madvise(addr, len, libc::MADV_DONTDUMP);
            }
            #[cfg(target_os = "freebsd")]
            // SAFETY: as above.
            unsafe {
                libc::madvise(addr, len, libc::MADV_NOCORE);
            }
            Some((addr as usize, locked))
        }

        // Core: support/lockedpool.cpp:256-262
        unsafe fn free_locked(&mut self, addr: usize, len: usize) {
            let len = align_up(len, self.page_size);
            let ptr = addr as *mut u8;
            // SAFETY: the caller passes a live mapping of ours that nothing else uses
            // (`free_locked`'s contract), so it is valid for writes of `len` bytes.
            unsafe {
                zeroize::Zeroize::zeroize(std::slice::from_raw_parts_mut(ptr, len));
                libc::munlock(ptr.cast(), len);
                libc::munmap(ptr.cast(), len);
            }
        }

        // Core: support/lockedpool.cpp:263-275
        fn limit(&self) -> usize {
            let mut rlim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: getrlimit writes one `rlimit` through a pointer to a live local.
            if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) } == 0
                && rlim.rlim_cur != libc::RLIM_INFINITY
            {
                return usize::try_from(rlim.rlim_cur).unwrap_or(usize::MAX);
            }
            usize::MAX
        }
    }
}

#[cfg(windows)]
mod windows {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        VirtualLock, VirtualUnlock,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessWorkingSetSize};

    use super::PageAllocator;
    use crate::arena::align_up;

    /// `Win32LockedPageAllocator`.
    // Core: support/lockedpool.cpp:158-210
    pub(crate) struct Win32LockedPageAllocator {
        page_size: usize,
    }

    impl Win32LockedPageAllocator {
        pub(crate) fn new() -> Self {
            let mut info = SYSTEM_INFO::default();
            // SAFETY: `info` is a valid out-pointer.
            unsafe { GetSystemInfo(&mut info) };
            Self {
                page_size: info.dwPageSize as usize,
            }
        }
    }

    impl PageAllocator for Win32LockedPageAllocator {
        fn allocate_locked(&mut self, len: usize) -> Option<(usize, bool)> {
            let len = align_up(len, self.page_size);
            // SAFETY: new memory at an address that the system picks.
            let addr = unsafe {
                VirtualAlloc(std::ptr::null(), len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
            };
            if addr.is_null() {
                return None;
            }
            // SAFETY: `addr..addr + len` are the pages just made, owned by this call.
            let locked = unsafe { VirtualLock(addr, len) } != 0;
            Some((addr as usize, locked))
        }

        /// Core keeps the pages, cleansed and unlocked; they are returned here.
        unsafe fn free_locked(&mut self, addr: usize, len: usize) {
            let len = align_up(len, self.page_size);
            let ptr = addr as *mut u8;
            // SAFETY: the caller passes live pages of ours that nothing else uses
            // (`free_locked`'s contract), so they are valid for writes of `len` bytes; they are
            // released once, whole, from the address that `VirtualAlloc` gave.
            unsafe {
                zeroize::Zeroize::zeroize(std::slice::from_raw_parts_mut(ptr, len));
                VirtualUnlock(ptr.cast(), len);
                VirtualFree(ptr.cast(), 0, MEM_RELEASE);
            }
        }

        fn limit(&self) -> usize {
            let (mut min, mut max) = (0, 0);
            // SAFETY: the pseudo handle needs no closing, and both are valid out-pointers.
            if unsafe { GetProcessWorkingSetSize(GetCurrentProcess(), &mut min, &mut max) } != 0 {
                return min;
            }
            usize::MAX
        }
    }
}
