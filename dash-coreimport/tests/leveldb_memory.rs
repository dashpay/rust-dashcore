//! The memory a LevelDB point lookup takes for a table file (BL-1263). An index block's keys share
//! prefixes, so a few bytes of file name a 64 KiB separator: a lookup must not keep them.
//!
//! It is a single test in its own binary: the allocator counts the whole process.

mod leveldb_bytes;

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use dash_coreimport::leveldb::LevelDbReader;
use leveldb_bytes::*;

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: both methods forward to `System` with the arguments they were given; the default
// `realloc` and `alloc_zeroed` go through them.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
        PEAK.fetch_max(now, Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const SEPARATORS: u64 = 4_000;

#[test]
fn a_lookup_does_not_keep_the_index_blocks_separators() {
    let shared = vec![b'Z'; (64 << 10) - 8];
    let (low, high) = (key(b"A", 1, 1), key(b"ZZ", 1, 1));
    let mut bytes = Vec::new();
    let mut handles = vec![block(&entries(&[(low.clone(), vec![])]), &mut bytes)];
    // Empty blocks between the two real ones, which only `LevelDbReader::open` reads.
    for _ in 0..SEPARATORS {
        let mut handle = Vec::new();
        varint(bytes.len() as u64, &mut handle);
        varint(0, &mut handle);
        handles.push(handle);
        bytes.extend([0; 5]);
    }
    handles.push(block(&entries(&[(high.clone(), vec![])]), &mut bytes));
    // Each separator is the one before it at a lower sequence: its eight last bytes.
    let last = handles.len() as u64;
    let mut index = Vec::new();
    for (n, handle) in handles.iter().enumerate() {
        let tag = (((last - n as u64) << 8) | 1).to_le_bytes();
        let (prefix, rest) = match n {
            0 => (0, [&shared[..], &tag].concat()),
            _ => (shared.len(), tag.to_vec()),
        };
        varint(prefix as u64, &mut index);
        varint(rest.len() as u64, &mut index);
        varint(handle.len() as u64, &mut index);
        index.extend(rest);
        index.extend(handle);
    }
    index.extend([0, 0, 0, 0, 1, 0, 0, 0]);
    let meta = block(&entries(&[]), &mut bytes);
    let index = block(&index, &mut bytes);
    let footer = bytes.len();
    bytes.extend(meta);
    bytes.extend(index);
    bytes.resize(footer + 40, 0);
    bytes.extend(0xdb4775248b80fb57u64.to_le_bytes());

    let temp = tempfile::tempdir().unwrap();
    let mut edit = header(last);
    add_table(&mut edit, 0, 2, &bytes, &low, &high);
    db(temp.path(), &edit, &[]);
    let size = bytes.len();
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();

    let reader = LevelDbReader::open(temp.path()).unwrap();
    let base = LIVE.load(Relaxed);
    PEAK.store(base, Relaxed);
    let err = reader.get(b"B").unwrap_err().to_string();
    let peak = PEAK.load(Relaxed) - base;
    assert!(err.contains("checksum"), "the first empty block: {err}");
    assert!(peak < 8 * size, "a lookup in a {size}-byte table took {peak} bytes");
}
