//! The Berkeley DB 4.8 container of Core's legacy wallets.
//!
//! The file is a btree of databases with one entry, `main`, which names the meta page of the
//! wallet's own btree. Every page starts with the same 26 bytes; an item that does not fit in its
//! leaf is a chain of overflow pages. (Bitcoin Core's `BerkeleyRODatabase` reads the same subset;
//! Dash Core v24 links the library.)
//!
//! The input is untrusted. Every offset is checked; a page is visited once, so no chain or cycle
//! makes the work larger than the file; and the records together are no larger than it either.

use zeroize::Zeroizing;

use super::{MAX_RECORDS, RawWallet, SecretBytes, TOO_MANY_RECORDS, WalletError};

const PAGE_SIZES: std::ops::RangeInclusive<usize> = 512..=65_536;
/// The part of a page's header that is the same for every type of page.
const HEADER: usize = 26;
/// The part of a btree's meta page read here; the smallest page is larger.
const META_HEADER: usize = 92;

pub(super) const BTREE_MAGIC: u32 = 0x0005_3162;
/// The btree format of versions 4.8 to 5.3.
const BTREE_VERSION: u32 = 9;
/// The database holds other databases, or is one of them.
const FLAG_SUBDB: u32 = 0x20;

const PAGE_INTERNAL: u8 = 3;
const PAGE_LEAF: u8 = 5;
const PAGE_OVERFLOW: u8 = 7;
const PAGE_META: u8 = 9;

const ITEM_DATA: u8 = 1;
const ITEM_OVERFLOW: u8 = 3;
/// Set on the type of an item that was deleted while a cursor was on it.
const ITEM_DELETED: u8 = 0x80;

fn damaged(why: &str) -> WalletError {
    WalletError::Container(why.to_owned())
}

/// Bytes of the file with its byte order.
#[derive(Clone, Copy)]
struct Bytes<'a> {
    data: &'a [u8],
    big_endian: bool,
}

impl<'a> Bytes<'a> {
    fn slice(self, at: usize, len: usize) -> Result<&'a [u8], WalletError> {
        let end = at.checked_add(len).filter(|&end| end <= self.data.len());
        end.map(|end| &self.data[at..end]).ok_or_else(|| damaged("an item extends past its page"))
    }

    fn u8(self, at: usize) -> Result<u8, WalletError> {
        Ok(self.slice(at, 1)?[0])
    }

    fn u16(self, at: usize) -> Result<u16, WalletError> {
        let bytes = self.slice(at, 2)?.try_into().expect("two bytes");
        Ok(if self.big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    }

    fn u32(self, at: usize) -> Result<u32, WalletError> {
        let bytes = self.slice(at, 4)?.try_into().expect("four bytes");
        Ok(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }
}

/// The meta page of a btree.
struct Meta {
    big_endian: bool,
    page_size: usize,
    last_page: u32,
    root: u32,
}

impl Meta {
    /// `data` starts at the page, whose size is not known before it is read.
    fn read(data: &[u8], number: u32) -> Result<Self, WalletError> {
        let data = data.get(..META_HEADER).ok_or(WalletError::NotAWallet)?;
        let magic = data[12..].first_chunk().expect("four bytes");
        let big_endian = u32::from_be_bytes(*magic) == BTREE_MAGIC;
        if !big_endian && u32::from_le_bytes(*magic) != BTREE_MAGIC {
            return Err(damaged("a database is not a btree"));
        }
        let page = Bytes {
            data,
            big_endian,
        };
        let page_size = page.u32(20)? as usize;
        if page.u32(16)? != BTREE_VERSION {
            return Err(damaged("a Berkeley DB version Dash Core never used"));
        }
        if !PAGE_SIZES.contains(&page_size) || !page_size.is_power_of_two() {
            return Err(damaged("the page size is wrong"));
        }
        // The library's own encryption and page checksums, which Core does not turn on.
        if page.u8(24)? != 0 || page.u8(26)? != 0 {
            return Err(damaged("a Berkeley DB option Dash Core never used"));
        }
        if page.u32(8)? != number || page.u8(25)? != PAGE_META || page.u32(48)? != FLAG_SUBDB {
            return Err(damaged("a meta page is wrong"));
        }
        Ok(Self {
            big_endian,
            page_size,
            last_page: page.u32(32)?,
            root: page.u32(88)?,
        })
    }
}

enum Item<'a> {
    Data(&'a [u8]),
    Overflow {
        page: u32,
        len: u32,
    },
}

struct Page<'a> {
    bytes: Bytes<'a>,
    kind: u8,
    level: u8,
    /// Items; on an overflow page, how many records share it.
    entries: u16,
    /// Where the free space ends; on an overflow page, the length of its data.
    offset: u16,
    next: u32,
}

impl<'a> Page<'a> {
    fn item_at(&self, slot: usize) -> Result<usize, WalletError> {
        let at = usize::from(self.bytes.u16(HEADER + 2 * slot)?);
        if at < HEADER + 2 * usize::from(self.entries) {
            return Err(damaged("an item is inside its page's index"));
        }
        Ok(at)
    }

    /// An item of a leaf: its length, its type, its bytes. `None` for one that was deleted.
    fn item(&self, slot: usize) -> Result<Option<Item<'a>>, WalletError> {
        let at = self.item_at(slot)?;
        let kind = self.bytes.u8(at + 2)?;
        Ok(match kind {
            _ if kind & ITEM_DELETED != 0 => None,
            ITEM_DATA => Some(Item::Data(self.bytes.slice(at + 3, self.bytes.u16(at)?.into())?)),
            ITEM_OVERFLOW => Some(Item::Overflow {
                page: self.bytes.u32(at + 4)?,
                len: self.bytes.u32(at + 8)?,
            }),
            _ => return Err(damaged("an item has an unknown type")),
        })
    }

    /// The page an item of an internal page points to.
    fn child(&self, slot: usize) -> Result<u32, WalletError> {
        self.bytes.u32(self.item_at(slot)? + 4)
    }
}

struct Database<'a> {
    file: &'a [u8],
    meta: Meta,
    /// By page number: a page belongs to one place in one tree.
    seen: Vec<bool>,
}

impl<'a> Database<'a> {
    fn page_bytes(&self, number: u32) -> Result<Bytes<'a>, WalletError> {
        let size = self.meta.page_size;
        let data = (number as usize)
            .checked_mul(size)
            .and_then(|start| self.file.get(start..)?.get(..size))
            .ok_or_else(|| damaged("a page is past the end of the file"))?;
        Ok(Bytes {
            data,
            big_endian: self.meta.big_endian,
        })
    }

    /// Marks a page as used.
    fn take(&mut self, number: u32) -> Result<(), WalletError> {
        match self.seen.get_mut(number as usize) {
            Some(seen) if !*seen => {
                *seen = true;
                Ok(())
            }
            Some(_) => Err(damaged("a page is used twice")),
            None => Err(damaged("a page is past the end of the file")),
        }
    }

    fn page(&mut self, number: u32) -> Result<Page<'a>, WalletError> {
        self.take(number)?;
        let bytes = self.page_bytes(number)?;
        if bytes.u32(8)? != number {
            return Err(damaged("a page has another's number"));
        }
        Ok(Page {
            bytes,
            next: bytes.u32(16)?,
            entries: bytes.u16(20)?,
            offset: bytes.u16(22)?,
            level: bytes.u8(24)?,
            kind: bytes.u8(25)?,
        })
    }

    /// Core resets the log sequence number of every page to `[0, 1]` when it closes a wallet, so
    /// that the file needs no log beside it. A page with another number may need one. The reset
    /// does not show that the wallet is closed: Core also does it to one it has not written to for
    /// two seconds.
    // Core: wallet/bdb.cpp:404 BerkeleyDatabase::Rewrite, :639 PeriodicFlush
    fn check_flushed(&self) -> Result<(), WalletError> {
        for number in 0..=self.meta.last_page {
            let page = self.page_bytes(number)?;
            if (page.u32(0)?, page.u32(4)?) != (0, 1) {
                return Err(WalletError::UncleanShutdown);
            }
        }
        Ok(())
    }

    /// An item's bytes, at most `room` of them.
    fn read(&mut self, item: Item<'a>, room: usize) -> Result<SecretBytes, WalletError> {
        let too_large = || damaged("the records are larger than the file");
        let (mut next, len) = match item {
            Item::Data(data) if data.len() > room => return Err(too_large()),
            Item::Data(data) => return Ok(data.into()),
            Item::Overflow {
                page,
                len,
            } => (page, len as usize),
        };
        if len > room {
            return Err(too_large());
        }
        // Allocated once, so growing leaves no copy behind; cleared if the chain is broken.
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        while next != 0 {
            let page = self.page(next)?;
            if page.kind != PAGE_OVERFLOW {
                return Err(damaged("a long item continues on a page of another type"));
            }
            let part = page.bytes.slice(HEADER, page.offset.into())?;
            if part.len() > len - out.len() {
                return Err(damaged("a long item is longer than it says"));
            }
            out.extend_from_slice(part);
            next = page.next;
        }
        if out.len() != len {
            return Err(damaged("a long item is shorter than it says"));
        }
        Ok(SecretBytes::new(std::mem::take(&mut *out)))
    }

    /// The first page of the `main` database, from the outer tree.
    fn main_page(&mut self) -> Result<u32, WalletError> {
        let root = self.page(self.meta.root)?;
        if root.kind != PAGE_LEAF || root.entries != 2 {
            return Err(damaged("the file does not hold one database"));
        }
        match (root.item(0)?, root.item(1)?) {
            // The number is big-endian whatever the file is.
            (Some(Item::Data(b"main")), Some(Item::Data(&[a, b, c, d]))) => {
                Ok(u32::from_be_bytes([a, b, c, d]))
            }
            _ => Err(damaged("the file's database is not a wallet's")),
        }
    }
}

/// Reads every record, in the order of the tree.
pub(super) fn read(file: &[u8]) -> Result<RawWallet, WalletError> {
    let meta = Meta::read(file, 0)?;
    let pages = file.len() / meta.page_size;
    if !file.len().is_multiple_of(meta.page_size) || meta.last_page as usize != pages - 1 {
        return Err(damaged("the file is cut off, or longer than it says"));
    }
    let mut db = Database {
        file,
        meta,
        seen: vec![false; pages],
    };
    db.check_flushed()?;
    db.take(0)?;
    let main = db.main_page()?;
    db.take(main)?;
    // This page's own `last_page` is not kept up to date.
    let inner = Meta::read(db.page_bytes(main)?.data, main)?;
    if (inner.page_size, inner.big_endian) != (db.meta.page_size, db.meta.big_endian) {
        return Err(damaged("the databases have different pages"));
    }

    let mut records = Vec::new();
    let mut room = file.len();
    // Depth first, the leftmost child on top. The parent's level bounds the depth, and `seen` the
    // work.
    let mut stack = vec![(inner.root, None)];
    while let Some((number, level)) = stack.pop() {
        let page = db.page(number)?;
        if level.is_some_and(|level| page.level != level) {
            return Err(damaged("a page is at the wrong level of the tree"));
        }
        let entries = usize::from(page.entries);
        match (page.kind, page.level) {
            (PAGE_LEAF, 1) if entries.is_multiple_of(2) => {
                for slot in (0..entries).step_by(2) {
                    // Neither half of a deleted record is read: the pages of a long item
                    // may be in use again, and `room` would not count it.
                    let (Some(key), Some(value)) = (page.item(slot)?, page.item(slot + 1)?) else {
                        continue;
                    };
                    let key = db.read(key, room)?;
                    let value = db.read(value, room - key.len())?;
                    room -= key.len() + value.len();
                    if records.len() == MAX_RECORDS {
                        return Err(damaged(TOO_MANY_RECORDS));
                    }
                    records.push((key, value));
                }
            }
            (PAGE_INTERNAL, 2..) => {
                for slot in (0..entries).rev() {
                    stack.push((page.child(slot)?, Some(page.level - 1)));
                }
            }
            _ => return Err(damaged("a page of the tree is wrong")),
        }
    }
    Ok(RawWallet {
        network_magic: None,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 512;

    /// A page of a file under construction.
    struct Build {
        big_endian: bool,
        page: Vec<u8>,
    }

    impl Build {
        fn new(big_endian: bool, number: u32, kind: u8, level: u8) -> Self {
            let mut build = Self {
                big_endian,
                page: vec![0; PAGE],
            };
            build.u32(4, 1);
            build.u32(8, number);
            build.u16(22, PAGE as u16);
            build.page[24] = level;
            build.page[25] = kind;
            build
        }

        fn u16(&mut self, at: usize, n: u16) {
            let bytes = if self.big_endian {
                n.to_be_bytes()
            } else {
                n.to_le_bytes()
            };
            self.page[at..at + 2].copy_from_slice(&bytes);
        }

        fn u32(&mut self, at: usize, n: u32) {
            let bytes = if self.big_endian {
                n.to_be_bytes()
            } else {
                n.to_le_bytes()
            };
            self.page[at..at + 4].copy_from_slice(&bytes);
        }

        fn meta(big_endian: bool, number: u32, last: u32, root: u32) -> Vec<u8> {
            let mut build = Self::new(big_endian, number, PAGE_META, 0);
            let fields =
                [(12, BTREE_MAGIC), (16, BTREE_VERSION), (20, PAGE as u32), (32, last), (48, 0x20)];
            for (at, n) in fields {
                build.u32(at, n);
            }
            build.u32(88, root);
            build.page
        }

        /// Adds an item of `len` bytes whose content starts after its length and type.
        fn item(&mut self, kind: u8, len: u16, body: &[u8]) -> usize {
            let read = if self.big_endian {
                u16::from_be_bytes
            } else {
                u16::from_le_bytes
            };
            let field = |at: usize| read([self.page[at], self.page[at + 1]]);
            let (entries, end) = (field(20), usize::from(field(22)));
            let at = end - 3 - body.len();
            self.u16(at, len);
            self.page[at + 2] = kind;
            self.page[at + 3..end].copy_from_slice(body);
            self.u16(HEADER + 2 * usize::from(entries), at as u16);
            self.u16(20, entries + 1);
            self.u16(22, at as u16);
            at
        }

        fn data(&mut self, body: &[u8]) {
            self.item(ITEM_DATA, body.len() as u16, body);
        }

        /// An overflow item, or an internal one: both have a page number and a count.
        fn pointer(&mut self, kind: u8, page: u32, count: u32) {
            let at = self.item(kind, 0, &[0; 9]);
            self.u32(at + 4, page);
            self.u32(at + 8, count);
        }

        fn overflow(big_endian: bool, number: u32, data: &[u8], next: u32) -> Vec<u8> {
            let mut build = Self::new(big_endian, number, PAGE_OVERFLOW, 0);
            build.u16(22, data.len() as u16);
            build.u32(16, next);
            build.page[HEADER..HEADER + data.len()].copy_from_slice(data);
            build.page
        }
    }

    /// Pages 0 to 2 as every wallet has them, and `pages` from 3, the inner tree's root.
    fn file(big_endian: bool, pages: &[Vec<u8>]) -> Vec<u8> {
        let mut outer = Build::new(big_endian, 1, PAGE_LEAF, 1);
        outer.data(b"main");
        outer.data(&2u32.to_be_bytes());
        let last = 2 + pages.len() as u32;
        let head =
            [Build::meta(big_endian, 0, last, 1), outer.page, Build::meta(big_endian, 2, 0, 3)];
        [head.concat(), pages.concat()].concat()
    }

    fn pairs(file: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let records = read(file).unwrap().records;
        records.iter().map(|(k, v)| (k.expose().to_vec(), v.expose().to_vec())).collect()
    }

    fn pair(key: &[u8], value: &[u8]) -> (Vec<u8>, Vec<u8>) {
        (key.to_vec(), value.to_vec())
    }

    #[test]
    fn a_live_long_key_reads_below_two_internal_pages() {
        let mut root = Build::new(false, 3, PAGE_INTERNAL, 3);
        root.pointer(ITEM_DATA, 4, 1);
        let mut middle = Build::new(false, 4, PAGE_INTERNAL, 2);
        middle.pointer(ITEM_DATA, 5, 1);
        let mut leaf = Build::new(false, 5, PAGE_LEAF, 1);
        leaf.pointer(ITEM_OVERFLOW, 6, 400);
        leaf.data(b"1");
        let key = Build::overflow(false, 6, &[7; 400], 0);
        let pages = [root.page, middle.page, leaf.page, key];
        assert_eq!(pairs(&file(false, &pages)), [pair(&[7; 400], b"1")]);
    }

    /// An internal root over two leaves, one of which has a deleted record and a value on two
    /// overflow pages.
    fn tree(big_endian: bool) -> Vec<Vec<u8>> {
        let mut root = Build::new(big_endian, 3, PAGE_INTERNAL, 2);
        root.pointer(ITEM_DATA, 4, 1);
        root.pointer(ITEM_DATA, 5, 1);
        let mut left = Build::new(big_endian, 4, PAGE_LEAF, 1);
        left.data(b"a");
        left.data(b"1");
        left.data(b"gone");
        left.item(ITEM_DATA | ITEM_DELETED, 1, b"x");
        let mut right = Build::new(big_endian, 5, PAGE_LEAF, 1);
        right.data(b"b");
        right.pointer(ITEM_OVERFLOW, 6, 500);
        vec![
            root.page,
            left.page,
            right.page,
            Build::overflow(big_endian, 6, &[7; 486], 7),
            Build::overflow(big_endian, 7, &[7; 14], 0),
        ]
    }

    #[test]
    fn trees_read_in_order_in_either_byte_order() {
        for big_endian in [false, true] {
            let want = [pair(b"a", b"1"), pair(b"b", &[7; 500])];
            assert_eq!(pairs(&file(big_endian, &tree(big_endian))), want);
        }
        let empty = Build::new(false, 3, PAGE_LEAF, 1);
        assert_eq!(pairs(&file(false, &[empty.page])), []);
    }

    fn refusal(edit: impl Fn(&mut Vec<Vec<u8>>)) -> String {
        let mut pages = tree(false);
        edit(&mut pages);
        read(&file(false, &pages)).unwrap_err().to_string()
    }

    /// The library frees a deleted record's overflow pages, and the item goes on naming them.
    #[test]
    fn a_deleted_record_is_not_read() {
        let mut leaf = Build::new(false, 3, PAGE_LEAF, 1);
        for _ in 0..2 {
            leaf.pointer(ITEM_OVERFLOW, 4, 100);
            leaf.item(ITEM_DATA | ITEM_DELETED, 1, b"x");
        }
        leaf.data(b"a");
        leaf.data(b"1");
        let reused = Build::new(false, 4, PAGE_LEAF, 1);
        assert_eq!(pairs(&file(false, &[leaf.page, reused.page])), [pair(b"a", b"1")]);
    }

    #[test]
    fn a_page_belongs_to_one_place() {
        // The root as its own child, then one leaf twice.
        for child in [3u8, 5] {
            let why = refusal(|pages| {
                let mut root = Build::new(false, 3, PAGE_INTERNAL, 2);
                root.pointer(ITEM_DATA, child.into(), 1);
                root.pointer(ITEM_DATA, 5, 1);
                pages[0] = root.page;
            });
            assert!(why.contains("used twice"), "{why}");
        }
        // An overflow chain that comes back to itself.
        let why = refusal(|pages| {
            pages[2] = overflow_leaf(6, 1000);
            pages[4] = Build::overflow(false, 7, &[7; 14], 6);
        });
        assert!(why.contains("used twice"), "{why}");
    }

    #[test]
    fn damage_is_refused() {
        type Edit = fn(&mut Vec<Vec<u8>>);
        let cases: [(&str, Edit); 9] = [
            ("not closed cleanly", |pages| pages[4][4] = 2),
            ("past the end of the file", |pages| pages[2] = overflow_leaf(9, 500)),
            ("larger than the file", |pages| pages[2] = overflow_leaf(6, 1 << 30)),
            ("longer than it says", |pages| pages[2] = overflow_leaf(6, 499)),
            ("shorter than it says", |pages| pages[2] = overflow_leaf(6, 501)),
            ("page of another type", |pages| {
                // The leaf that page 4 names comes first, and would itself be a page used twice.
                let mut root = Build::new(false, 3, PAGE_INTERNAL, 2);
                root.pointer(ITEM_DATA, 5, 1);
                pages[0] = root.page;
                pages[2] = overflow_leaf(4, 500);
            }),
            ("inside its page's index", |pages| pages[1][HEADER..HEADER + 2].fill(0)),
            ("past its page", |pages| pages[1][HEADER..HEADER + 2].fill(0xff)),
            ("wrong level", |pages| pages[1][24] = 2),
        ];
        for (want, edit) in cases {
            let why = refusal(edit);
            assert!(why.contains(want), "{want}: {why}");
        }
        let odd = refusal(|pages| {
            let mut leaf = Build::new(false, 4, PAGE_LEAF, 1);
            leaf.data(b"a");
            pages[1] = leaf.page;
        });
        assert!(odd.contains("a page of the tree"), "{odd}");
    }

    #[test]
    fn the_inner_database_must_fit_the_file() {
        // Page 1's second item, the number of the meta page of `main`.
        const NUMBER: std::ops::Range<usize> = PAGE + 501..PAGE + 505;
        for (number, want) in [(0u32, "used twice"), (8, "past the end"), (3, "not a btree")] {
            let mut bytes = file(false, &tree(false));
            assert_eq!(bytes[NUMBER], 2u32.to_be_bytes());
            bytes[NUMBER].copy_from_slice(&number.to_be_bytes());
            let why = read(&bytes).unwrap_err().to_string();
            assert!(why.contains(want), "{number}: {why}");
        }
        let mut larger = Build::meta(false, 2, 0, 3);
        larger[20..24].copy_from_slice(&1024u32.to_le_bytes());
        // The other byte order, but for the sequence number every page is checked for.
        let mut swapped = Build::meta(true, 2, 0, 3);
        swapped[4..8].copy_from_slice(&1u32.to_le_bytes());
        for inner in [larger, swapped] {
            let mut bytes = file(false, &tree(false));
            bytes[2 * PAGE..3 * PAGE].copy_from_slice(&inner);
            let why = read(&bytes).unwrap_err().to_string();
            assert!(why.contains("different pages"), "{why}");
        }
    }

    fn overflow_leaf(page: u32, len: u32) -> Vec<u8> {
        let mut leaf = Build::new(false, 5, PAGE_LEAF, 1);
        leaf.data(b"b");
        leaf.pointer(ITEM_OVERFLOW, page, len);
        leaf.page
    }

    /// Items that share their bytes: the records would be far larger than the file.
    #[test]
    fn records_are_no_larger_than_the_file() {
        let mut leaf = Build::new(false, 3, PAGE_LEAF, 1);
        leaf.data(&[b'k'; 300]);
        let at = leaf.page[HEADER..HEADER + 2].to_vec();
        for slot in 1..60 {
            leaf.page[HEADER + 2 * slot..][..2].copy_from_slice(&at);
        }
        leaf.u16(20, 60);
        let why = read(&file(false, &[leaf.page])).unwrap_err().to_string();
        assert!(why.contains("larger than the file"), "{why}");
    }

    #[test]
    fn the_file_must_be_whole() {
        let good = file(false, &tree(false));
        assert!(read(&good).is_ok());
        for len in [good.len() - PAGE, good.len() - 1, PAGE + 1, PAGE - 1, META_HEADER] {
            let bytes = &good[..len];
            assert!(matches!(read(bytes), Err(WalletError::Container(_))));
        }
        assert!(matches!(read(&good[..40]), Err(WalletError::NotAWallet)));
        // Version, page size, encryption, page type, options, flags.
        for (at, value) in [(16, 10), (20, 1), (24, 1), (25, 5), (26, 1), (48, 0)] {
            let mut bytes = good.clone();
            bytes[at] = value;
            assert!(matches!(read(&bytes), Err(WalletError::Container(_))), "offset {at}");
        }
    }
}
