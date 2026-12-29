//! Whether the records a block index names are in the block files.
//!
//! The index and the files are separate databases, so a copy that is missing a file, or was cut
//! short, still has an index that reads well. A chainstate over it fails much later, at the first
//! block it reads back.

use std::fs::File;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use dashd_store::flatfile::read_exact_at;

use super::{
    BLOCK_SIZES, UNDO_CHECKSUM_LEN, UNDO_SIZES, is_compressed_record, record_len, undo_checksum,
};
use crate::Hash256;
use crate::error::{Error, Result};
use crate::leveldb::open_file;

/// A record's `magic ‖ u32 LE size`.
const RECORD_HEADER: usize = 8;
/// A place's merkle root bytes, in the record.
const MERKLE: std::ops::Range<usize> = RECORD_HEADER + 36..RECORD_HEADER + 44;

/// Where a block index puts a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub file: u32,
    pub data_pos: u64,
    pub undo_pos: Option<u64>,
    /// The first bytes of the indexed header's merkle root: whose block it is.
    pub merkle: [u8; 8],
}

/// Checks that the `blk` and `rev` files of `dir` hold a whole record at each place of `places`:
/// the network's magic and a possible size, and that many bytes after them, which for a block
/// are the indexed block's. Reads the files in order, and leaves `places` sorted. `go_on` is asked
/// before each record.
pub fn check_places<E: From<Error>>(
    dir: &Path,
    magic: [u8; 4],
    places: &mut [Place],
    go_on: impl Fn() -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    places.sort_unstable_by_key(|p| (p.file, p.data_pos));
    let mut blk = Files::new(dir, "blk", magic, BLOCK_SIZES, 0);
    for place in &*places {
        go_on()?;
        let mut start = [0; MERKLE.end];
        blk.record(place.file, place.data_pos, &mut start)?;
        if start[MERKLE] != place.merkle {
            return Err(blk.bad(place.data_pos, "another block's record").into());
        }
    }
    places.sort_unstable_by_key(|p| (p.file, p.undo_pos));
    let mut rev = Files::new(dir, "rev", magic, UNDO_SIZES, UNDO_CHECKSUM_LEN);
    for (file, pos) in places.iter().filter_map(|p| Some((p.file, p.undo_pos?))) {
        go_on()?;
        rev.record(file, pos, &mut [0; RECORD_HEADER])?;
    }
    Ok(())
}

/// Reads single records of the block files at the places an index gives them.
pub struct BlockReader<'a> {
    blk: Files<'a>,
    rev: Files<'a>,
}

impl<'a> BlockReader<'a> {
    pub fn new(dir: &'a Path, magic: [u8; 4]) -> Self {
        Self {
            blk: Files::new(dir, "blk", magic, BLOCK_SIZES, 0),
            rev: Files::new(dir, "rev", magic, UNDO_SIZES, UNDO_CHECKSUM_LEN),
        }
    }

    /// The block whose record is at `pos` of `blk` file `number`.
    pub fn read(&mut self, number: u32, pos: u64) -> Result<Vec<u8>> {
        self.blk.read(number, pos)
    }

    /// Checks that the undo record at `pos` of `rev` file `number` has the checksum of a block on
    /// `prev`.
    pub fn check_undo(&mut self, number: u32, pos: u64, prev: &Hash256) -> Result<()> {
        let record = self.rev.read(number, pos)?;
        let (undo, checksum) = record.split_at(record.len() - UNDO_CHECKSUM_LEN);
        if undo_checksum(prev, undo) != checksum {
            return Err(self.rev.bad(pos, "a record with another checksum"));
        }
        Ok(())
    }
}

/// The `blk` or the `rev` files, with the last one read open.
struct Files<'a> {
    dir: &'a Path,
    prefix: &'static str,
    magic: [u8; 4],
    sizes: RangeInclusive<usize>,
    /// The bytes that follow a payload.
    trailer: usize,
    open: Option<(u32, File, u64)>,
    path: PathBuf,
}

impl<'a> Files<'a> {
    fn new(
        dir: &'a Path,
        prefix: &'static str,
        magic: [u8; 4],
        sizes: RangeInclusive<usize>,
        trailer: usize,
    ) -> Self {
        Self {
            dir,
            prefix,
            magic,
            sizes,
            trailer,
            open: None,
            path: PathBuf::new(),
        }
    }

    /// Checks the record whose payload is at `pos` of file `number`, and reads its start: the
    /// payload's size.
    fn record(&mut self, number: u32, pos: u64, start: &mut [u8]) -> Result<usize> {
        if self.open.as_ref().is_none_or(|(open, ..)| *open != number) {
            self.path = self.dir.join(format!("{}{number:05}.dat", self.prefix));
            let file = open_file(&self.path)?;
            let len = file.metadata().map_err(|e| Error::io(&self.path, e))?.len();
            self.open = Some((number, file, len));
        }
        let (_, file, len) = self.open.as_ref().expect("opened above");
        let at = pos.checked_sub(RECORD_HEADER as u64);
        let Some(at) = at.filter(|at| at.saturating_add(start.len() as u64) <= *len) else {
            return Err(self.bad(pos, "no record"));
        };
        read_exact_at(file, start, at).map_err(|e| Error::io(&self.path, e))?;
        let size = record_len(start, 0);
        if start[..4] != self.magic || !self.sizes.contains(&size) {
            let mut head = [0; RECORD_HEADER + 4];
            let read = read_exact_at(file, &mut head, at);
            if read.is_ok() && is_compressed_record(&head, self.magic) {
                return Err(Error::CompressedRecord {
                    path: self.path.clone(),
                    offset: at,
                });
            }
            return Err(self.bad(pos, "no record"));
        }
        if pos + (size + self.trailer) as u64 > *len {
            return Err(self.bad(pos, "a record cut short"));
        }
        Ok(size)
    }

    /// The payload of the record at `pos` of file `number`, with what follows it.
    fn read(&mut self, number: u32, pos: u64) -> Result<Vec<u8>> {
        let size = self.record(number, pos, &mut [0; RECORD_HEADER])?;
        let mut bytes = vec![0; size + self.trailer];
        let (_, file, _) = self.open.as_ref().expect("the record's file");
        read_exact_at(file, &mut bytes, pos).map_err(|e| Error::io(&self.path, e))?;
        Ok(bytes)
    }

    fn bad(&self, pos: u64, found: &str) -> Error {
        Error::Inconsistent(format!(
            "the block index puts a record at {pos} of {}, which holds {found} there",
            self.path.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAGIC: [u8; 4] = [1, 2, 3, 4];

    fn record(payload: &[u8], trailer: usize) -> Vec<u8> {
        let size = (payload.len() as u32).to_le_bytes();
        [&MAGIC[..], &size, payload, &vec![7; trailer]].concat()
    }

    fn block(n: u8) -> Vec<u8> {
        [vec![0; 36], vec![n; 32], vec![0; 32]].concat()
    }

    fn place(n: u8, file: u32, data_pos: u64, undo_pos: Option<u64>) -> Place {
        Place {
            file,
            data_pos,
            undo_pos,
            merkle: [n; 8],
        }
    }

    /// Two blocks in file 0, the second without an undo record, and one in file 1.
    fn files() -> (tempfile::TempDir, Vec<Place>) {
        let dir = tempfile::tempdir().unwrap();
        let write =
            |name: &str, bytes: &[u8]| std::fs::write(dir.path().join(name), bytes).unwrap();
        write("blk00000.dat", &[record(&block(1), 0), record(&block(2), 0)].concat());
        write("blk00001.dat", &[record(&block(3), 0), vec![0; 50]].concat());
        write("rev00000.dat", &record(&[0], UNDO_CHECKSUM_LEN));
        write("rev00001.dat", &record(&[9; 5], UNDO_CHECKSUM_LEN));
        let places = vec![place(3, 1, 8, Some(8)), place(2, 0, 116, None), place(1, 0, 8, Some(8))];
        (dir, places)
    }

    fn check(dir: &Path, magic: [u8; 4], places: &mut [Place]) -> Result<()> {
        check_places(dir, magic, places, || Ok(()))
    }

    fn refuses(dir: &Path, places: &[Place], needle: &str) {
        let err = check(dir, MAGIC, &mut places.to_vec()).unwrap_err().to_string();
        assert!(err.contains(needle), "{err:?} does not name {needle:?}");
    }

    #[test]
    fn whole_records_pass() {
        let (dir, mut places) = files();
        check(dir.path(), MAGIC, &mut places).unwrap();
        check(dir.path(), MAGIC, &mut []).unwrap();
        let mut reader = BlockReader::new(dir.path(), MAGIC);
        assert_eq!(reader.read(1, 8).unwrap(), block(3));
        assert_eq!(reader.read(0, 116).unwrap(), block(2));
        assert!(reader.read(0, 9).is_err());
    }

    /// The checksum covers the block before and every byte of the record.
    #[test]
    fn an_undo_record_with_another_checksum_is_refused() {
        let (dir, _) = files();
        let (undo, prev) = ([5; 9], [6; 32]);
        let mut whole = record(&undo, 0);
        whole.extend(undo_checksum(&prev, &undo));
        let check = |bytes: &[u8], prev| {
            std::fs::write(dir.path().join("rev00000.dat"), bytes).unwrap();
            BlockReader::new(dir.path(), MAGIC).check_undo(0, 8, prev)
        };
        check(&whole, &prev).unwrap();
        assert!(check(&whole, &[7; 32]).is_err());
        for at in 8..whole.len() {
            let mut bytes = whole.clone();
            bytes[at] ^= 1;
            let err = check(&bytes, &prev).unwrap_err().to_string();
            assert!(err.contains("holds a record with another checksum"), "{at}: {err}");
        }
    }

    #[test]
    fn a_place_with_no_record_of_its_block_is_refused() {
        let (dir, places) = files();
        let with = |at: usize, change: &dyn Fn(&mut Place)| {
            let mut places = places.clone();
            change(&mut places[at]);
            places
        };
        refuses(dir.path(), &with(1, &|p| p.data_pos = 8), "holds another block's record");
        for pos in [0, 7, 9, 200, u64::MAX] {
            refuses(dir.path(), &with(1, &|p| p.data_pos = pos), "blk00000.dat, which holds no");
            refuses(dir.path(), &with(0, &|p| p.undo_pos = Some(pos)), "rev00001.dat, which holds");
        }
        refuses(dir.path(), &with(1, &|p| p.file = 2), "blk00002.dat");
        let other = check(dir.path(), [1, 2, 3, 5], &mut places.clone()).unwrap_err();
        assert!(other.to_string().contains("holds no record"), "{other}");
    }

    /// A file cut anywhere before its last record's end, or a missing one.
    #[test]
    fn a_file_cut_short_is_refused() {
        for (name, whole) in [("blk00000.dat", 216), ("rev00001.dat", 45)] {
            let (dir, places) = files();
            let path = dir.path().join(name);
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(bytes.len(), whole);
            for len in 0..whole {
                std::fs::write(&path, &bytes[..len]).unwrap();
                refuses(dir.path(), &places, name);
            }
            std::fs::remove_file(&path).unwrap();
            refuses(dir.path(), &places, name);
        }
    }

    /// dashd's `-blockcompression` can compress a block's record, its undo record or both.
    #[test]
    fn a_compressed_record_is_named() {
        for name in ["blk00001.dat", "rev00001.dat"] {
            let (dir, places) = files();
            let path = dir.path().join(name);
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[7] |= 0x80;
            std::fs::write(&path, &bytes).unwrap();
            refuses(dir.path(), &places, "holds no record");
            bytes[8..12].copy_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
            std::fs::write(&path, &bytes).unwrap();
            refuses(
                dir.path(),
                &places,
                &format!("{name} has a zstd-compressed record at offset 0"),
            );
        }
    }

    /// A size no record has.
    #[test]
    fn an_impossible_size_is_refused() {
        let (dir, places) = files();
        for (name, size) in
            [("blk00001.dat", 79_u32), ("blk00001.dat", 2_000_001), ("rev00001.dat", 0)]
        {
            let path = dir.path().join(name);
            let whole = std::fs::read(&path).unwrap();
            let mut bytes = whole.clone();
            bytes[4..8].copy_from_slice(&size.to_le_bytes());
            std::fs::write(&path, bytes).unwrap();
            refuses(dir.path(), &places, "holds no record");
            std::fs::write(&path, whole).unwrap();
        }
    }
}
