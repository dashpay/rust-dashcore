//! The append-only files beside `state.json`: each side's projected chain as ops and the
//! settled entries. `state.json` commits a byte length and an entry count for each; bytes past
//! the committed length are a save that never committed and are cut off on open.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use dash_statedigest::Hash256;
use dash_statedigest::compare::SnapshotSlot;
use dashcore::hashes::sha256;
use hex_conservative::DisplayHex;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use super::state::Settled;

pub const CHAIN: [&str; 2] = ["chain-L.jsonl", "chain-R.jsonl"];
pub const SETTLED: &str = "settled.jsonl";
const STAGED: &str = ".compact";

/// What `state.json` commits of one journal. `compacted`: the committed content is the staged
/// rewrite `<name>.compact`, which may not have been renamed over `<name>` yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mark {
    pub len: u64,
    pub entries: u64,
    pub compacted: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marks {
    pub chain: [Mark; 2],
    pub settled: Mark,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotLine {
    h: i64,
    b: String,
    at: usize,
    prev: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TruncateLine {
    n: usize,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ChainOp {
    Slot(SlotLine),
    Truncate(TruncateLine),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettledLine {
    h: i64,
    hash: String,
    fp: String,
}

#[derive(Serialize)]
struct SettledLineRef<'a> {
    h: i64,
    hash: &'a str,
    fp: String,
}

pub fn fp(fingerprint: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(fingerprint).to_byte_array()
}

pub fn fp_hex(fp: &[u8; 32]) -> String {
    fp.to_lower_hex_string()
}

fn hex_hash(b: &[u8; 32]) -> String {
    Hash256::from_display_bytes(*b).to_hex()
}

fn parse_hash(text: &str) -> Result<[u8; 32]> {
    Hash256::from_hex(text.as_bytes())
        .map(|h| *h.as_display_bytes())
        .ok_or_else(|| anyhow!("invalid block hash {text:?}"))
}

/// Writes a truncate op to `truncate`, when given, then one append op per slot. Returns their op
/// count.
pub fn write_chain_ops(
    mut out: impl Write,
    truncate: Option<usize>,
    slots: impl IntoIterator<Item = SnapshotSlot>,
) -> Result<u64> {
    let mut n = 0;
    if let Some(len) = truncate {
        serde_json::to_writer(
            &mut out,
            &TruncateLine {
                n: len,
            },
        )?;
        out.write_all(b"\n")?;
        n += 1;
    }
    for s in slots {
        serde_json::to_writer(
            &mut out,
            &SlotLine {
                h: s.h,
                b: hex_hash(&s.b),
                at: s.at,
                prev: s.prev.as_ref().map(hex_hash),
            },
        )?;
        out.write_all(b"\n")?;
        n += 1;
    }
    Ok(n)
}

/// A truncate op to `truncate`, when given, then one append op per slot. Returns the bytes and
/// their op count.
pub fn chain_ops(
    truncate: Option<usize>,
    slots: impl IntoIterator<Item = SnapshotSlot>,
) -> Result<(Vec<u8>, u64)> {
    let mut out = Vec::new();
    let n = write_chain_ops(&mut out, truncate, slots)?;
    Ok((out, n))
}

pub fn write_settled_lines<'a>(
    mut out: impl Write,
    entries: impl IntoIterator<Item = (&'a i64, &'a Settled)>,
) -> Result<u64> {
    let mut n = 0;
    for (h, s) in entries {
        serde_json::to_writer(
            &mut out,
            &SettledLineRef {
                h: *h,
                hash: &s.hash,
                fp: fp_hex(&s.fp),
            },
        )?;
        out.write_all(b"\n")?;
        n += 1;
    }
    Ok(n)
}

pub fn settled_lines<'a>(
    entries: impl IntoIterator<Item = (&'a i64, &'a Settled)>,
) -> Result<(Vec<u8>, u64)> {
    let mut out = Vec::new();
    let n = write_settled_lines(&mut out, entries)?;
    Ok((out, n))
}

pub fn apply_chain_op(line: &[u8], chain: &mut Vec<SnapshotSlot>) -> Result<()> {
    match serde_json::from_slice::<ChainOp>(line)? {
        ChainOp::Slot(s) => chain.push(SnapshotSlot {
            h: s.h,
            b: parse_hash(&s.b)?,
            at: s.at,
            prev: s.prev.as_deref().map(parse_hash).transpose()?,
        }),
        ChainOp::Truncate(t) => {
            ensure!(
                t.n <= chain.len(),
                "truncate op {} beyond the chain length {}",
                t.n,
                chain.len()
            );
            chain.truncate(t.n);
        }
    }
    Ok(())
}

pub fn apply_settled(line: &[u8], settled: &mut BTreeMap<i64, Settled>) -> Result<()> {
    let s: SettledLine = serde_json::from_slice(line)?;
    ensure!(
        settled.last_key_value().is_none_or(|(top, _)| *top < s.h),
        "settled height {} is not above the previous entry",
        s.h
    );
    parse_hash(&s.hash)?;
    let fp = hex_conservative::decode_to_array(&s.fp)
        .map_err(|e| anyhow!("invalid settled fp {:?}: {e}", s.fp))?;
    settled.insert(
        s.h,
        Settled {
            hash: s.hash,
            fp,
        },
    );
    Ok(())
}

pub fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Calls `line` with each committed line of `dir/name` (without its newline), after cutting off
/// an uncommitted tail. A file shorter than its mark, a partial last line or a line count other
/// than the mark's is an error. A compaction the mark commits but whose rename did not happen
/// is finished first, and the mark is then that of `dir/name`.
pub fn read_committed(
    dir: &Path,
    name: &str,
    mark: &mut Mark,
    mut line: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    if mark.compacted {
        finish_compaction(dir, name)?;
        mark.compacted = false;
    } else {
        let staged = dir.join(format!("{name}{STAGED}"));
        if staged.exists() {
            std::fs::remove_file(&staged)?;
        }
    }
    let file = match OpenOptions::new().read(true).write(true).open(dir.join(name)) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound && mark.len == 0 && mark.entries == 0 => {
            return Ok(());
        }
        Err(e) => return Err(e).with_context(|| format!("opening {name}")),
    };
    let len = file.metadata()?.len();
    ensure!(len >= mark.len, "{name} has {len} bytes, shorter than its committed {}", mark.len);
    if len > mark.len {
        file.set_len(mark.len)?;
        file.sync_all()?;
    }
    let mut reader = BufReader::new((&file).take(mark.len));
    let mut buf = Vec::new();
    let mut count = 0u64;
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        count += 1;
        let text = buf
            .strip_suffix(b"\n")
            .ok_or_else(|| anyhow!("{name}: committed line {count} is incomplete"))?;
        line(text).with_context(|| format!("{name}: line {count}"))?;
    }
    ensure!(
        count == mark.entries,
        "{name} has {count} committed entries, state.json counts {}",
        mark.entries
    );
    Ok(())
}

/// Appends `bytes` (`entries` lines) at `mark` and fsyncs; bytes past `mark` are dropped first.
pub fn append(dir: &Path, name: &str, mark: &Mark, bytes: &[u8], entries: u64) -> Result<Mark> {
    let path = dir.join(name);
    let created = !path.exists();
    let mut file =
        OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&path)?;
    file.set_len(mark.len)?;
    file.seek(SeekFrom::Start(mark.len))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    if created {
        sync_dir(dir)?;
    }
    Ok(Mark {
        len: mark.len + bytes.len() as u64,
        entries: mark.entries + entries,
        compacted: false,
    })
}

struct CountingWriter<W> {
    inner: W,
    len: u64,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn write_atomic_with(
    dir: &Path,
    target: &str,
    write: impl FnOnce(&mut dyn Write) -> Result<u64>,
) -> Result<(u64, u64)> {
    let file = NamedTempFile::new_in(dir)?;
    let (len, entries) = {
        let mut writer = CountingWriter {
            inner: BufWriter::new(file.as_file()),
            len: 0,
        };
        let entries = write(&mut writer)?;
        writer.flush()?;
        (writer.len, entries)
    };
    file.as_file().sync_all()?;
    file.persist(dir.join(target))?;
    sync_dir(dir)?;
    Ok((len, entries))
}

/// Replaces `dir/name` whole by streaming lines from `write`.
pub fn replace_with(
    dir: &Path,
    name: &str,
    write: impl FnOnce(&mut dyn Write) -> Result<u64>,
) -> Result<Mark> {
    let (len, entries) = write_atomic_with(dir, name, write)?;
    Ok(Mark {
        len,
        entries,
        compacted: false,
    })
}

/// Writes a rewrite of `dir/name` durably beside it, as `<name>.compact`; the save that commits
/// the returned mark then [`finish_compaction`]s it. Refuses while `mark` still names an
/// unfinished compaction, so an uncommitted rewrite cannot overwrite a committed one.
pub fn stage_compaction(
    dir: &Path,
    name: &str,
    mark: &Mark,
    write: impl FnOnce(&mut dyn Write) -> Result<u64>,
) -> Result<Mark> {
    ensure!(!mark.compacted, "{name}: committed mark still has an unfinished compaction");
    let (len, entries) = write_atomic_with(dir, &format!("{name}{STAGED}"), write)?;
    Ok(Mark {
        len,
        entries,
        compacted: true,
    })
}

/// Renames a staged rewrite over `dir/name`; a rename already done is not an error.
pub fn finish_compaction(dir: &Path, name: &str) -> Result<()> {
    let staged = dir.join(format!("{name}{STAGED}"));
    if staged.exists() {
        std::fs::rename(&staged, dir.join(name))?;
    }
    sync_dir(dir)
}
