use std::cmp::Ordering;
use std::collections::{BTreeMap, btree_map};
use std::path::Path;

use super::table::{Extent, Table, TableScan};
use super::{LevelDbReader, Value, batch, invalid, log, newest};
use crate::Result;

/// The most memory a scan's WAL records take. LevelDB keeps its unflushed writes in memory the same
/// way, in buffers of a quarter of the database's cache.
const MAX_LOG_BYTES: usize = 1 << 30;
/// What a record costs over its key and value.
const RECORD_OVERHEAD: usize = 128;
/// The most level-0 tables a scan reads side by side. LevelDB stops its writes at 12.
// Core: leveldb/db/dbformat.h config::kL0_StopWritesTrigger
const MAX_LEVEL0: usize = 64;

/// Every live record of a [`LevelDbReader`] in key order, as LevelDB's own iterator yields them.
///
/// It reads every data block of every live table, so a finished scan has checked each checksum,
/// each block's order and the sources' precedence as [`LevelDbReader::get`] does. The Bloom filters
/// are not consulted, as LevelDB's iterator does not consult them. Memory is one data block per
/// level (per table at level 0) plus the WAL's records.
pub struct Scan<'a> {
    /// In lookup order: the WALs, level 0's tables from the newest, then each deeper level.
    sources: Vec<Source<'a>>,
    /// The sources at the current key; the first is the one that yields its value.
    at: Vec<usize>,
}

impl LevelDbReader {
    pub fn scan(&self) -> Result<Scan<'_>> {
        let level0 = self.tables.iter().take_while(|t| t.level() == 0).count();
        if level0 > MAX_LEVEL0 {
            let path = self.tables[0].path();
            return Err(invalid(path, 0, format!("one of {level0} level-0 tables")));
        }
        let mut sources = vec![Source::Log(LogRecords {
            records: self.log_records()?.into_iter(),
            at: None,
        })];
        let mut rest = self.tables.as_slice();
        while let Some(table) = rest.first() {
            let run = match table.level() {
                0 => 1,
                level => rest.iter().take_while(|t| t.level() == level).count(),
            };
            let (run, tail) = rest.split_at(run);
            rest = tail;
            sources.push(Source::Tables(Box::new(TableRun {
                tables: run,
                last_sequence: self.last_sequence,
                scan: None,
            })));
        }
        let at = (0..sources.len()).collect();
        Ok(Scan {
            sources,
            at,
        })
    }

    /// Point lookups of many keys. The WALs are read once, here, and a lookup reads one data block
    /// of each table that covers its key, as LevelDB's do: a [`scan`](Self::scan) checks the rest.
    pub fn lookups(&self) -> Result<Lookups<'_>> {
        Ok(Lookups {
            reader: self,
            logs: self.log_records()?,
        })
    }

    /// The newest record of each key in the WALs.
    fn log_records(&self) -> Result<BTreeMap<Vec<u8>, Value>> {
        let mut records: BTreeMap<Vec<u8>, Value> = BTreeMap::new();
        let mut bytes = 0;
        for path in &self.logs {
            log::visit(path, self.tail, |record, offset| {
                batch::visit(record, path, offset, |key, sequence, value| {
                    bytes += RECORD_OVERHEAD + key.len() + value.map_or(0, <[u8]>::len);
                    if bytes > MAX_LOG_BYTES {
                        return Err(invalid(path, offset, "WAL records exceed 1 GiB"));
                    }
                    let mut found = records.remove(key);
                    let value = Value {
                        sequence,
                        bytes: value.map(<[u8]>::to_vec),
                    };
                    newest(&mut found, value, path)?;
                    records.extend(found.map(|value| (key.to_vec(), value)));
                    Ok(())
                })
                .map(|_| ())
            })?;
        }
        Ok(records)
    }
}

/// The lookups of [`LevelDbReader::lookups`].
pub struct Lookups<'a> {
    reader: &'a LevelDbReader,
    logs: BTreeMap<Vec<u8>, Value>,
}

impl Lookups<'_> {
    pub fn get(&self, user_key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.reader.find(user_key, self.logs.get(user_key).cloned(), Extent::Block)
    }
}

impl Scan<'_> {
    /// The next live record, or `None` after the last. After an error the scan is not to be used
    /// again.
    pub fn next_record(&mut self) -> Result<Option<(&[u8], &[u8])>> {
        while self.next_key()? {
            let winner = self.at[0];
            if self.sources[winner].entry().is_some_and(|e| e.2.is_some()) {
                let (key, _, value) = self.sources[winner].entry().expect("a live record");
                return Ok(value.map(|value| (key, value)));
            }
        }
        Ok(None)
    }

    /// Moves to the next user key, deleted or not.
    fn next_key(&mut self) -> Result<bool> {
        for &n in &self.at {
            self.sources[n].advance()?;
        }
        self.at.clear();
        for (n, source) in self.sources.iter().enumerate() {
            let Some((key, sequence, value)) = source.entry() else {
                continue;
            };
            let Some(&first) = self.at.first() else {
                self.at.push(n);
                continue;
            };
            let (at, newest, winner) = self.sources[first].entry().expect("a source at a key");
            match key.cmp(at) {
                Ordering::Less => {
                    self.at.clear();
                    self.at.push(n);
                }
                Ordering::Greater => {}
                Ordering::Equal if sequence > newest => {
                    return Err(invalid(
                        source.path(),
                        0,
                        "lower-priority source has higher sequence",
                    ));
                }
                Ordering::Equal if sequence == newest && value != winner => {
                    return Err(invalid(
                        source.path(),
                        0,
                        "conflicting values at the same sequence",
                    ));
                }
                Ordering::Equal => self.at.push(n),
            }
        }
        Ok(!self.at.is_empty())
    }
}

enum Source<'a> {
    Log(LogRecords),
    Tables(Box<TableRun<'a>>),
}

type Entry<'a> = (&'a [u8], u64, Option<&'a [u8]>);

impl Source<'_> {
    /// Moves to the source's next user key, at its newest entry.
    fn advance(&mut self) -> Result<()> {
        match self {
            Self::Log(log) => {
                log.at = log.records.next();
                Ok(())
            }
            Self::Tables(run) => run.advance(),
        }
    }

    fn entry(&self) -> Option<Entry<'_>> {
        match self {
            Self::Log(log) => {
                log.at.as_ref().map(|(key, v)| (key.as_slice(), v.sequence, v.bytes.as_deref()))
            }
            Self::Tables(run) => run.scan.as_ref().map(TableScan::entry),
        }
    }

    fn path(&self) -> &Path {
        match self {
            Self::Log(_) => Path::new("WAL"),
            Self::Tables(run) => run.scan.as_ref().map_or(Path::new("table"), TableScan::path),
        }
    }
}

struct LogRecords {
    records: btree_map::IntoIter<Vec<u8>, Value>,
    at: Option<(Vec<u8>, Value)>,
}

/// One table of level 0, or a deeper level's tables, whose ranges the manifest keeps apart.
struct TableRun<'a> {
    /// The tables not begun yet.
    tables: &'a [Table],
    last_sequence: u64,
    /// The table the run is in, on an entry; `None` before the first and after the last.
    scan: Option<TableScan<'a>>,
}

impl TableRun<'_> {
    fn advance(&mut self) -> Result<()> {
        let mut previous = self.scan.as_ref().map(|scan| {
            let (key, sequence, _) = scan.entry();
            (key.to_vec(), sequence)
        });
        loop {
            if self.scan.is_none() {
                let Some((table, rest)) = self.tables.split_first() else {
                    return Ok(());
                };
                self.tables = rest;
                self.scan = Some(table.scan(self.last_sequence)?);
            }
            let scan = self.scan.as_mut().expect("begun above");
            if !scan.advance()? {
                self.scan = None;
                continue;
            }
            let (key, sequence, _) = scan.entry();
            match &mut previous {
                Some((at, newer)) if at == key => {
                    if sequence == *newer {
                        return Err(invalid(
                            scan.path(),
                            0,
                            "conflicting values at the same sequence",
                        ));
                    }
                    *newer = sequence;
                }
                _ => return Ok(()),
            }
        }
    }
}
