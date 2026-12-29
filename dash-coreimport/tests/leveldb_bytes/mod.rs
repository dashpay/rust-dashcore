//! LevelDB files written byte by byte, for the tests that need ones LevelDB would not write.

// Each test binary uses part of it.
#![allow(dead_code)]

use std::fs;
use std::path::Path;

pub fn varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

pub fn slice(bytes: &[u8], out: &mut Vec<u8>) {
    varint(bytes.len() as u64, out);
    out.extend(bytes);
}

pub fn crc(bytes: &[u8]) -> [u8; 4] {
    let mut crc = !0;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f63b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    (!crc).rotate_right(15).wrapping_add(0xa282ead8).to_le_bytes()
}

pub fn append_record(record: &[u8], out: &mut Vec<u8>) {
    let mut pos = 0;
    let mut first = true;
    loop {
        let remaining = 32768 - out.len() % 32768;
        if remaining < 7 {
            out.extend(vec![0; remaining]);
        }
        let available = 32768 - out.len() % 32768 - 7;
        let len = available.min(record.len() - pos);
        let last = pos + len == record.len();
        let kind = match (first, last) {
            (true, true) => 1,
            (true, false) => 2,
            (false, false) => 3,
            (false, true) => 4,
        };
        let mut checked = vec![kind];
        checked.extend(&record[pos..pos + len]);
        out.extend(crc(&checked));
        out.extend((len as u16).to_le_bytes());
        out.push(kind);
        out.extend(&record[pos..pos + len]);
        pos += len;
        first = false;
        if last {
            break;
        }
    }
}

pub fn physical(record: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    append_record(record, &mut out);
    out
}

pub fn key(user: &[u8], seq: u64, kind: u8) -> Vec<u8> {
    let mut out = user.to_vec();
    out.extend(((seq << 8) | u64::from(kind)).to_le_bytes());
    out
}

pub fn entries(rows: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in rows {
        out.push(0);
        slice(key, &mut out);
        let key_start = out.len() - key.len();
        let mut len = Vec::new();
        varint(value.len() as u64, &mut len);
        out.splice(key_start..key_start, len);
        out.extend(value);
    }
    out.extend([0, 0, 0, 0, 1, 0, 0, 0]);
    out
}

pub fn block(bytes: &[u8], out: &mut Vec<u8>) -> Vec<u8> {
    let mut handle = Vec::new();
    varint(out.len() as u64, &mut handle);
    varint(bytes.len() as u64, &mut handle);
    let mut checked = bytes.to_vec();
    checked.push(0);
    out.extend(&checked);
    out.extend(crc(&checked));
    handle
}

pub fn table(
    rows: &[(Vec<u8>, Vec<u8>)],
    separator: Option<&[u8]>,
    empty_index: bool,
    filter: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let data = block(&entries(rows), &mut out);
    let meta_rows = filter
        .map(|(name, bytes)| {
            let handle = block(bytes, &mut out);
            vec![(name.to_vec(), handle)]
        })
        .unwrap_or_default();
    let meta = block(&entries(&meta_rows), &mut out);
    let index_rows = if empty_index {
        vec![]
    } else {
        vec![(separator.unwrap_or(&rows.last().unwrap().0).to_vec(), data)]
    };
    let index = block(&entries(&index_rows), &mut out);
    let footer = out.len();
    out.extend(meta);
    out.extend(index);
    out.resize(footer + 40, 0);
    out.extend(0xdb4775248b80fb57u64.to_le_bytes());
    out
}

pub fn header(last: u64) -> Vec<u8> {
    let mut out = vec![1];
    slice(b"leveldb.BytewiseComparator", &mut out);
    out.extend([2, 1, 4]);
    varint(last, &mut out);
    out
}

pub fn add_table(
    edit: &mut Vec<u8>,
    level: u8,
    number: u64,
    bytes: &[u8],
    smallest: &[u8],
    largest: &[u8],
) {
    edit.extend([7, level]);
    varint(number, edit);
    varint(bytes.len() as u64, edit);
    slice(smallest, edit);
    slice(largest, edit);
}

pub fn db(path: &Path, edit: &[u8], wal: &[u8]) {
    fs::create_dir_all(path).unwrap();
    fs::write(path.join("CURRENT"), b"MANIFEST-000003\n").unwrap();
    fs::write(path.join("MANIFEST-000003"), physical(edit)).unwrap();
    fs::write(path.join("000001.log"), wal).unwrap();
}

pub fn batch(seq: u64, user: &[u8], value: Option<&[u8]>) -> Vec<u8> {
    let mut out = seq.to_le_bytes().to_vec();
    out.extend(1u32.to_le_bytes());
    out.push(u8::from(value.is_some()));
    slice(user, &mut out);
    if let Some(value) = value {
        slice(value, &mut out);
    }
    out
}
