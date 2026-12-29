#![cfg(unix)]

mod leveldb_bytes;

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

use dash_coreimport::block_tree::{BlockTreeRow, CoreBlockTree};
use dash_coreimport::chainstate::CoreChainstate;
use dash_coreimport::leveldb::LevelDbReader;
use dash_coreimport::regtest_import::{ObfuscateKey, obfuscate_key};
use dash_coreimport::source::inspect;
use leveldb_bytes::*;
use proptest::prelude::Strategy as _;

/// A batch of two puts at `seq` and `seq + 1`.
fn batch2(seq: u64, first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut out = batch(seq, first, Some(b"v"));
    out[8..12].copy_from_slice(&2u32.to_le_bytes());
    out.push(1);
    slice(second, &mut out);
    slice(b"v", &mut out);
    out
}

fn refuses(path: &Path, needle: &str) {
    let err = LevelDbReader::open(path).and_then(|r| r.get(b"B")).unwrap_err();
    assert!(err.to_string().contains(needle), "{err}");
}

#[test]
fn contradictory_manifest_bounds_refuse() {
    let temp = tempfile::tempdir().unwrap();
    let actual = key(b"B", 10, 1);
    let bytes = table(&[(actual.clone(), b"new".to_vec())], None, false, None);
    let mut edit = header(10);
    let wrong = key(b"A", 10, 1);
    add_table(&mut edit, 0, 2, &bytes, &wrong, &wrong);
    db(temp.path(), &edit, &[]);
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
    refuses(temp.path(), "bounds");
}

#[test]
fn contradictory_index_separator_refuses() {
    let temp = tempfile::tempdir().unwrap();
    let actual = key(b"B", 10, 1);
    let bytes = table(&[(actual.clone(), b"new".to_vec())], Some(&key(b"A", 10, 1)), false, None);
    let mut edit = header(10);
    add_table(&mut edit, 0, 2, &bytes, &actual, &actual);
    db(temp.path(), &edit, &[]);
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
    refuses(temp.path(), "separator");
}

#[test]
fn empty_index_over_data_refuses() {
    let temp = tempfile::tempdir().unwrap();
    let actual = key(b"B", 10, 1);
    let bytes = table(&[(actual.clone(), b"new".to_vec())], None, true, None);
    let mut edit = header(10);
    add_table(&mut edit, 0, 2, &bytes, &actual, &actual);
    db(temp.path(), &edit, &[]);
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
    refuses(temp.path(), "empty index");
}

#[test]
fn lower_priority_higher_sequence_refuses() {
    for (wal, levels) in [(true, [0, 0]), (false, [0, 0]), (false, [0, 1])] {
        let temp = tempfile::tempdir().unwrap();
        let mut edit = header(30);
        for (number, level, seq) in [(4, levels[0], 20), (2, levels[1], 30)] {
            let k = key(b"B", seq, 1);
            let bytes = table(&[(k.clone(), vec![seq as u8])], None, false, None);
            add_table(&mut edit, level, number, &bytes, &k, &k);
            fs::write(temp.path().join(format!("{number:06}.ldb")), bytes).unwrap();
        }
        db(
            temp.path(),
            &edit,
            &if wal {
                physical(&batch(10, b"B", Some(b"wal")))
            } else {
                vec![]
            },
        );
        refuses(temp.path(), "priority");
    }
}

#[test]
fn above_last_sequence_refuses() {
    let temp = tempfile::tempdir().unwrap();
    let k = key(b"B", 30, 1);
    let bytes = table(&[(k.clone(), b"future".to_vec())], None, false, None);
    let mut edit = header(20);
    add_table(&mut edit, 0, 2, &bytes, &k, &k);
    db(temp.path(), &edit, &[]);
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
    refuses(temp.path(), "LastSequence");
}

#[test]
fn bloom_excluding_present_key_refuses() {
    let temp = tempfile::tempdir().unwrap();
    let k = key(b"B", 10, 1);
    let filter = [0, 1, 0, 0, 0, 0, 2, 0, 0, 0, 11];
    let bytes = table(
        &[(k.clone(), b"hidden".to_vec())],
        None,
        false,
        Some((b"filter.leveldb.BuiltinBloomFilter2", &filter)),
    );
    let mut edit = header(10);
    add_table(&mut edit, 0, 2, &bytes, &k, &k);
    db(temp.path(), &edit, &[]);
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
    refuses(temp.path(), "filter");
}

#[test]
fn source_special_files_refuse_without_a_writer() {
    for fifo in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        db(&temp.path().join("blocks/index"), &header(1), &[]);
        db(&temp.path().join("chainstate"), &header(1), &[]);
        let path = temp.path().join("blocks/blk00001.dat");
        if fifo {
            assert!(Command::new("mkfifo").arg(&path).status().unwrap().success());
        } else {
            fs::write(temp.path().join("outside"), []).unwrap();
            symlink(temp.path().join("outside"), &path).unwrap();
        }
        assert!(inspect(temp.path(), [0; 4], [0; 32]).is_err());
    }
}

#[test]
fn overlong_varint32_fields_refuse_with_valid_checksums() {
    for len in 6..=10 {
        let temp = tempfile::tempdir().unwrap();
        let mut overlong_one = vec![0x81];
        overlong_one.extend(vec![0x80; len - 2]);
        overlong_one.push(0);
        let mut edit = overlong_one.clone();
        edit.extend(&header(1)[1..]);
        db(temp.path(), &edit, &[]);
        refuses(temp.path(), "varint32");

        let mut wal = 1u64.to_le_bytes().to_vec();
        wal.extend(1u32.to_le_bytes());
        wal.push(1);
        wal.extend(&overlong_one);
        wal.extend(b"B\x01v");
        db(temp.path(), &header(1), &physical(&wal));
        refuses(temp.path(), "varint32");

        let k = key(b"B", 1, 1);
        let mut data = vec![0x80; len - 1];
        data.push(0);
        varint(k.len() as u64, &mut data);
        data.push(1);
        data.extend(&k);
        data.push(b'v');
        data.extend([0, 0, 0, 0, 1, 0, 0, 0]);
        let mut bytes = Vec::new();
        let data_handle = block(&data, &mut bytes);
        let meta = block(&entries(&[]), &mut bytes);
        let index = block(&entries(&[(k.clone(), data_handle)]), &mut bytes);
        let footer = bytes.len();
        bytes.extend(meta);
        bytes.extend(index);
        bytes.resize(footer + 40, 0);
        bytes.extend(0xdb4775248b80fb57u64.to_le_bytes());
        let mut edit = header(1);
        add_table(&mut edit, 0, 2, &bytes, &k, &k);
        db(temp.path(), &edit, &[]);
        fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
        refuses(temp.path(), "varint32");
    }
}

#[test]
fn manifest_live_metadata_limits_precede_missing_table_errors() {
    for (count, key_len, needle) in
        [(262_145, 9, "live table limit"), (4097, 8200, "retained manifest key limit")]
    {
        let temp = tempfile::tempdir().unwrap();
        db(temp.path(), &header(1), &[]);
        let mut writer = fs::File::create(temp.path().join("MANIFEST-000003")).unwrap();
        let mut pending = physical(&header(1));
        let k = key(&vec![b'B'; key_len - 8], 1, 1);
        for number in 1..=count {
            let mut edit = Vec::new();
            add_table(&mut edit, 0, number, &[0; 48], &k, &k);
            append_record(&edit, &mut pending);
            while pending.len() >= 32768 {
                writer.write_all(&pending[..32768]).unwrap();
                pending.drain(..32768);
            }
        }
        writer.write_all(&pending).unwrap();
        drop(writer);
        refuses(temp.path(), needle);
    }
}

#[test]
fn oversize_batch_and_manifest_internal_keys_refuse() {
    let temp = tempfile::tempdir().unwrap();
    let wal = batch(1, &vec![0; 65529], None);
    let physical_log = physical(&wal);
    db(temp.path(), &header(1), &physical_log);
    refuses(temp.path(), "64 KiB");
    let mut edit = header(1);
    let k = key(&vec![0; 65529], 1, 1);
    add_table(&mut edit, 0, 2, &[0; 48], &k, &k);
    db(temp.path(), &edit, &[]);
    refuses(temp.path(), "64 KiB");
}

#[test]
fn index_obfuscation_and_last_file_boundaries() {
    for obfuscation in [None, Some(vec![8, 0, 0, 0, 0, 0, 0, 0, 0]), Some(vec![8; 9])] {
        let temp = tempfile::tempdir().unwrap();
        let mut wal = physical(&batch(1, b"l", Some(&0u32.to_le_bytes())));
        if let Some(key) = &obfuscation {
            wal.extend(physical(&batch(2, b"\x0e\0obfuscate_key", Some(key))));
        }
        db(&temp.path().join("blocks/index"), &header(2), &wal);
        db(&temp.path().join("chainstate"), &header(2), &[]);
        fs::write(temp.path().join("blocks/blk00000.dat"), []).unwrap();
        let result = inspect(temp.path(), [0; 4], [0; 32]);
        if obfuscation.as_ref().is_some_and(|key| key[1] != 0) {
            assert!(result.unwrap_err().to_string().contains("index obfuscation"));
        } else {
            let equal = result.unwrap();
            assert_eq!(equal.last_file, Some(0));
            assert_eq!(equal.tail, 0);
            fs::write(temp.path().join("blocks/blk00001.dat"), []).unwrap();
            let below = inspect(temp.path(), [0; 4], [0; 32]).unwrap();
            assert_eq!(below.last_file, Some(0));
            assert_eq!(below.tail, 1);
        }
    }
}

#[test]
fn stale_manifest_and_obsolete_valid_log_are_ignored() {
    let temp = tempfile::tempdir().unwrap();
    let mut edit = header(10);
    // Makes 2 the log number.
    edit.extend([2, 2]);
    db(temp.path(), &edit, &physical(&batch(200, b"B", Some(b"obsolete log"))));
    fs::write(temp.path().join("000002.log"), physical(&batch(10, b"B", Some(b"current"))))
        .unwrap();
    let k = key(b"B", 100, 1);
    let bytes = table(&[(k.clone(), b"stale manifest".to_vec())], None, false, None);
    fs::write(temp.path().join("000009.ldb"), &bytes).unwrap();
    let mut stale = header(100);
    add_table(&mut stale, 0, 9, &bytes, &k, &k);
    fs::write(temp.path().join("MANIFEST-000008"), physical(&stale)).unwrap();
    assert_eq!(
        LevelDbReader::open(temp.path()).unwrap().get(b"B").unwrap(),
        Some(b"current".to_vec())
    );
}

#[test]
fn every_block_and_both_separator_boundaries_are_checked() {
    for mutation in 0..3 {
        let temp = tempfile::tempdir().unwrap();
        let mut bytes = Vec::new();
        let mut index = Vec::new();
        let mut middle = 0;
        for (n, user) in [b"A", b"B", b"C"].into_iter().enumerate() {
            let k = key(user, 10, 1);
            if n == 1 {
                middle = bytes.len();
            }
            let data = block(&entries(&[(k.clone(), vec![n as u8])]), &mut bytes);
            let separator = if mutation == 1 && n == 0 {
                key(b"B", 10, 1)
            } else if mutation == 1 && n == 1 {
                key(b"B", 0, 1)
            } else {
                k
            };
            index.push((separator, data));
        }
        let meta = block(&entries(&[]), &mut bytes);
        let index = block(&entries(&index), &mut bytes);
        let footer = bytes.len();
        bytes.extend(meta);
        bytes.extend(index);
        bytes.resize(footer + 40, 0);
        bytes.extend(0xdb4775248b80fb57u64.to_le_bytes());
        if mutation == 2 {
            bytes[middle] ^= 1;
        }
        let mut edit = header(10);
        add_table(&mut edit, 0, 2, &bytes, &key(b"A", 10, 1), &key(b"C", 10, 1));
        db(temp.path(), &edit, &[]);
        fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
        let reader = LevelDbReader::open(temp.path()).unwrap();
        if mutation == 0 {
            assert_eq!(reader.get(b"B").unwrap(), Some(vec![1]));
        } else {
            let error = reader.get(b"A").unwrap_err();
            assert!(error.to_string().contains(if mutation == 1 {
                "separator"
            } else {
                "checksum"
            }));
        }
    }
}

#[test]
fn replayed_sequence_raises_last_sequence_and_batches_must_increase() {
    let temp = tempfile::tempdir().unwrap();
    let k = key(b"B", 20, 1);
    let bytes = table(&[(k.clone(), b"table".to_vec())], None, false, None);
    let mut edit = header(1);
    add_table(&mut edit, 0, 2, &bytes, &k, &k);
    db(temp.path(), &edit, &physical(&batch(30, b"other", Some(b"replayed"))));
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
    assert_eq!(
        LevelDbReader::open(temp.path()).unwrap().get(b"B").unwrap(),
        Some(b"table".to_vec())
    );
    let mut log = physical(&batch(30, b"other", Some(b"replayed")));
    append_record(&batch(29, b"B", Some(b"older")), &mut log);
    fs::write(temp.path().join("000001.log"), log).unwrap();
    refuses(temp.path(), "strictly increasing");
}

#[test]
fn supported_bloom_accepts_and_other_filter_names_refuse() {
    for name in [b"filter.leveldb.BuiltinBloomFilter2".as_slice(), b"filter.other"] {
        let temp = tempfile::tempdir().unwrap();
        let k = key(b"B", 10, 1);
        let filter = [255, 1, 0, 0, 0, 0, 2, 0, 0, 0, 11];
        let bytes = table(&[(k.clone(), b"present".to_vec())], None, false, Some((name, &filter)));
        let mut edit = header(10);
        add_table(&mut edit, 0, 2, &bytes, &k, &k);
        db(temp.path(), &edit, &[]);
        fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
        if name == b"filter.other" {
            refuses(temp.path(), "filter name");
        } else {
            assert_eq!(
                LevelDbReader::open(temp.path()).unwrap().get(b"B").unwrap(),
                Some(b"present".to_vec())
            );
        }
    }
}

#[test]
fn adjacent_higher_level_files_follow_internal_key_order() {
    for numbers in [[2, 4], [4, 2]] {
        let temp = tempfile::tempdir().unwrap();
        let mut edit = header(30);
        for (number, sequence) in [(numbers[0], 30), (numbers[1], 20)] {
            let k = key(b"B", sequence, 1);
            let bytes = table(&[(k.clone(), vec![sequence as u8])], None, false, None);
            add_table(&mut edit, 1, number, &bytes, &k, &k);
            fs::write(temp.path().join(format!("{number:06}.ldb")), bytes).unwrap();
        }
        db(temp.path(), &edit, &[]);
        assert_eq!(LevelDbReader::open(temp.path()).unwrap().get(b"B").unwrap(), Some(vec![30]));
    }
}

#[test]
fn empty_batches_end_before_their_start_so_the_next_batch_may_share_it() {
    let temp = tempfile::tempdir().unwrap();
    let k = key(b"B", 30, 1);
    let bytes = table(&[(k.clone(), b"table".to_vec())], None, false, None);
    let mut edit = header(1);
    add_table(&mut edit, 0, 2, &bytes, &k, &k);
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
    let empty = |start: u64| [start.to_le_bytes().as_slice(), &0u32.to_le_bytes()].concat();
    db(temp.path(), &edit, &physical(&empty(30)));
    refuses(temp.path(), "LastSequence");
    let mut log = physical(&empty(31));
    for _ in 0..3 {
        append_record(&empty(31), &mut log);
    }
    db(temp.path(), &edit, &log);
    assert_eq!(
        LevelDbReader::open(temp.path()).unwrap().get(b"B").unwrap(),
        Some(b"table".to_vec())
    );
    append_record(&batch(31, b"B", Some(b"log")), &mut log);
    fs::write(temp.path().join("000001.log"), &log).unwrap();
    assert_eq!(LevelDbReader::open(temp.path()).unwrap().get(b"B").unwrap(), Some(b"log".to_vec()));
    append_record(&empty(31), &mut log);
    fs::write(temp.path().join("000001.log"), &log).unwrap();
    refuses(temp.path(), "strictly increasing");
    db(temp.path(), &edit, &physical(&[0; 12]));
    refuses(temp.path(), "range underflow");
}

#[test]
fn a_batch_starting_at_or_below_the_previous_end_refuses() {
    let temp = tempfile::tempdir().unwrap();
    let empty = |start: u64| [start.to_le_bytes().as_slice(), &0u32.to_le_bytes()].concat();
    for [first, second] in [
        [empty(31), batch(30, b"B", Some(b"older"))],
        [empty(31), empty(30)],
        [batch(31, b"B", Some(b"a")), batch(31, b"B", Some(b"b"))],
        [batch2(31, b"A", b"B"), batch(32, b"C", Some(b"c"))],
    ] {
        let mut log = physical(&first);
        append_record(&second, &mut log);
        db(temp.path(), &header(1), &log);
        refuses(temp.path(), "strictly increasing");
    }
}

const OBFUSCATE: &[u8] = b"\x0e\0obfuscate_key";

fn obfuscation_value(byte: u8) -> Vec<u8> {
    let mut value = vec![8];
    value.extend([byte; 8]);
    value
}

/// A chainstate whose table holds the key at sequence 1, with `wal` as its log.
fn table_key_db(path: &Path, wal: &[u8]) {
    let k = key(OBFUSCATE, 1, 1);
    let bytes = table(&[(k.clone(), obfuscation_value(0xaa))], None, false, None);
    let mut edit = header(1);
    add_table(&mut edit, 0, 2, &bytes, &k, &k);
    db(path, &edit, wal);
    fs::write(path.join("000002.ldb"), bytes).unwrap();
}

fn key_of(path: &Path) -> ObfuscateKey {
    obfuscate_key(path).unwrap()
}

fn tolerant_refuses(path: &Path, needle: &str) {
    let err = obfuscate_key(path).unwrap_err();
    assert!(err.to_string().contains(needle), "{err}");
}

fn strict_refuses(path: &Path, needle: &str) {
    let err = LevelDbReader::open(path).and_then(|r| r.get(OBFUSCATE)).unwrap_err();
    assert!(err.to_string().contains(needle), "{err}");
}

#[test]
fn key_in_a_table_only_is_found() {
    let temp = tempfile::tempdir().unwrap();
    table_key_db(temp.path(), &physical(&batch(2, b"B", Some(b"other"))));
    assert_eq!(key_of(temp.path()), ObfuscateKey::Present([0xaa; 8]));
}

#[test]
fn key_in_the_wal_only_is_found() {
    let temp = tempfile::tempdir().unwrap();
    db(temp.path(), &header(1), &physical(&batch(5, OBFUSCATE, Some(&obfuscation_value(0xbb)))));
    assert_eq!(key_of(temp.path()), ObfuscateKey::Present([0xbb; 8]));
}

#[test]
fn a_tombstoned_key_is_absent() {
    let temp = tempfile::tempdir().unwrap();
    table_key_db(temp.path(), &physical(&batch(2, OBFUSCATE, None)));
    assert_eq!(key_of(temp.path()), ObfuscateKey::Absent);
    let temp = tempfile::tempdir().unwrap();
    db(temp.path(), &header(1), &physical(&batch(2, b"B", Some(b"other"))));
    assert_eq!(key_of(temp.path()), ObfuscateKey::Absent);
}

#[test]
fn newest_sequence_wins_across_table_and_wal() {
    let temp = tempfile::tempdir().unwrap();
    let mut wal = physical(&batch(2, OBFUSCATE, Some(&obfuscation_value(0xbb))));
    append_record(&batch(3, OBFUSCATE, Some(&obfuscation_value(0xcc))), &mut wal);
    table_key_db(temp.path(), &wal);
    assert_eq!(key_of(temp.path()), ObfuscateKey::Present([0xcc; 8]));
}

#[test]
fn a_value_other_than_eight_bytes_is_malformed() {
    let mut short = obfuscation_value(1);
    short.pop();
    let mut long = obfuscation_value(1);
    long.push(1);
    let mut prefix = obfuscation_value(1);
    prefix[0] = 7;
    for value in [vec![], vec![8], short, long, prefix, vec![0xfd, 8, 0, 1, 1, 1, 1, 1, 1, 1, 1]] {
        let temp = tempfile::tempdir().unwrap();
        table_key_db(temp.path(), &physical(&batch(2, OBFUSCATE, Some(&value))));
        assert_eq!(key_of(temp.path()), ObfuscateKey::Malformed, "{value:02x?}");
    }
}

#[test]
fn a_truncated_final_wal_record_is_dropped_as_leveldb_does() {
    let mut wal = physical(&batch(2, OBFUSCATE, Some(&obfuscation_value(0xbb))));
    let first = wal.len();
    append_record(&batch(3, OBFUSCATE, Some(&obfuscation_value(0xcc))), &mut wal);
    for len in 1..wal.len() {
        let temp = tempfile::tempdir().unwrap();
        table_key_db(temp.path(), &wal[..len]);
        let want = if len < first {
            0xaa
        } else {
            0xbb
        };
        assert_eq!(key_of(temp.path()), ObfuscateKey::Present([want; 8]), "len {len}");
        if len == first {
            assert!(LevelDbReader::open(temp.path()).is_ok());
        } else {
            let header = if len < first {
                len
            } else {
                len - first
            };
            strict_refuses(
                temp.path(),
                if header < 7 {
                    "torn log header"
                } else {
                    "torn log payload"
                },
            );
        }
    }
}

#[test]
fn a_fragmented_record_torn_at_the_end_is_dropped() {
    let mut wal = physical(&batch(2, OBFUSCATE, Some(&obfuscation_value(0xbb))));
    append_record(&batch(3, OBFUSCATE, Some(&[0x77; 40_000])), &mut wal);
    assert!(wal.len() > 32768 + 7);
    for len in [32768 + 3, 32768 + 7, 32768 + 100, wal.len() - 1] {
        let temp = tempfile::tempdir().unwrap();
        table_key_db(temp.path(), &wal[..len]);
        assert_eq!(key_of(temp.path()), ObfuscateKey::Present([0xbb; 8]), "len {len}");
        strict_refuses(temp.path(), "torn log");
    }
    let temp = tempfile::tempdir().unwrap();
    table_key_db(temp.path(), &wal);
    assert_eq!(key_of(temp.path()), ObfuscateKey::Malformed);
}

#[test]
fn a_fragment_open_at_a_clean_end_still_refuses() {
    let mut wal = physical(&batch(2, OBFUSCATE, Some(&obfuscation_value(0xbb))));
    append_record(&batch(3, OBFUSCATE, Some(&[0x77; 40_000])), &mut wal);
    let temp = tempfile::tempdir().unwrap();
    table_key_db(temp.path(), &wal[..32768]);
    tolerant_refuses(temp.path(), "torn fragmented log record");
    strict_refuses(temp.path(), "torn fragmented log record");
}

#[test]
fn a_checksum_failure_in_a_complete_record_is_an_error() {
    let mut wal = physical(&batch(2, OBFUSCATE, Some(&obfuscation_value(0xbb))));
    let first = wal.len();
    append_record(&batch(3, OBFUSCATE, Some(&obfuscation_value(0xcc))), &mut wal);
    for at in [0, 4, 7, first - 1, first + 7, wal.len() - 1] {
        let mut bad = wal.clone();
        bad[at] ^= 0x01;
        let temp = tempfile::tempdir().unwrap();
        table_key_db(temp.path(), &bad);
        tolerant_refuses(temp.path(), "log");
        assert!(LevelDbReader::open(temp.path()).is_err());
    }
}

#[test]
fn a_zero_filled_tail_is_not_an_end_of_file_case() {
    let mut wal = physical(&batch(2, OBFUSCATE, Some(&obfuscation_value(0xbb))));
    wal.extend([0; 64]);
    let temp = tempfile::tempdir().unwrap();
    table_key_db(temp.path(), &wal);
    tolerant_refuses(temp.path(), "torn or nonzero log padding");
    strict_refuses(temp.path(), "torn or nonzero log padding");
}

#[test]
fn a_record_after_a_full_block_trailer_is_read() {
    let mut head = physical(&batch(2, OBFUSCATE, Some(&obfuscation_value(0xbb))));
    let filler = 32768 - 3 - 7 - head.len() - 18;
    append_record(&batch(3, b"F", Some(&vec![0x55; filler])), &mut head);
    assert_eq!(head.len(), 32768 - 3);
    for (newer, want) in [
        (Some(obfuscation_value(0xcc)), ObfuscateKey::Present([0xcc; 8])),
        (None, ObfuscateKey::Absent),
    ] {
        let mut wal = head.clone();
        append_record(&batch(4, OBFUSCATE, newer.as_deref()), &mut wal);
        assert_eq!(wal[32768 - 3..32768], [0; 3]);
        let temp = tempfile::tempdir().unwrap();
        table_key_db(temp.path(), &wal);
        assert_eq!(key_of(temp.path()), want);
        assert_eq!(
            LevelDbReader::open(temp.path()).unwrap().get(OBFUSCATE).unwrap().is_some(),
            newer.is_some()
        );
    }
}

#[test]
fn a_length_overrunning_a_full_block_refuses() {
    let mut wal = physical(&batch(2, OBFUSCATE, Some(&obfuscation_value(0xbb))));
    let first = wal.len();
    append_record(&batch(3, OBFUSCATE, Some(&[0x77; 40_000])), &mut wal);
    assert!(wal.len() > 32768 + 7);
    let size = u16::from_le_bytes([wal[first + 4], wal[first + 5]]);
    assert_eq!(first + 7 + usize::from(size), 32768);
    wal[first + 4..first + 6].copy_from_slice(&(size + 1).to_le_bytes());
    let temp = tempfile::tempdir().unwrap();
    table_key_db(temp.path(), &wal);
    tolerant_refuses(temp.path(), "torn log payload");
    strict_refuses(temp.path(), "torn log payload");
}

fn scanned(path: &Path) -> dash_coreimport::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let reader = LevelDbReader::open(path)?;
    let mut scan = reader.scan()?;
    let mut rows = Vec::new();
    while let Some((key, value)) = scan.next_record()? {
        rows.push((key.to_vec(), value.to_vec()));
    }
    Ok(rows)
}

fn scan_refuses(path: &Path, needle: &str) {
    let err = scanned(path).unwrap_err().to_string();
    assert!(err.contains(needle), "{err}");
}

/// Writes `history`'s operations, oldest first at sequences from 1, across level 2 (two tables),
/// level 1, two level-0 tables and the WAL, as LevelDB's compactions leave them: the newer the
/// operation, the higher its source.
fn layered(path: &Path, history: &[(Vec<u8>, Option<Vec<u8>>)]) {
    let part = history.len().div_ceil(5);
    let mut edit = header(history.len() as u64);
    let mut number = 2;
    let mut files = Vec::new();
    let mut wal = Vec::new();
    for (n, ops) in history.chunks(part).enumerate() {
        let first = (n * part) as u64 + 1;
        if n == 4 {
            for (i, (user, value)) in ops.iter().enumerate() {
                append_record(&batch(first + i as u64, user, value.as_deref()), &mut wal);
            }
            break;
        }
        let mut rows: Vec<_> = ops
            .iter()
            .enumerate()
            .map(|(i, (user, value))| {
                let kind = u8::from(value.is_some());
                (key(user, first + i as u64, kind), value.clone().unwrap_or_default())
            })
            .collect();
        rows.sort_by(|(a, _), (b, _)| {
            let (a, a_tag) = a.split_at(a.len() - 8);
            let (b, b_tag) = b.split_at(b.len() - 8);
            a.cmp(b).then_with(|| b_tag.iter().rev().cmp(a_tag.iter().rev()))
        });
        let level = [2, 1, 0, 0][n];
        // Level 2 is two tables; a key's versions may fall on both sides of the cut.
        let cut = if level == 2 {
            rows.len() / 2
        } else {
            rows.len()
        };
        for rows in [&rows[..cut], &rows[cut..]] {
            let (Some(low), Some(high)) = (rows.first(), rows.last()) else {
                continue;
            };
            let bytes = table(rows, None, false, None);
            add_table(&mut edit, level, number, &bytes, &low.0, &high.0);
            files.push((number, bytes));
            number += 1;
        }
    }
    db(path, &edit, &wal);
    for (number, bytes) in files {
        fs::write(path.join(format!("{number:06}.ldb")), bytes).unwrap();
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

    /// A scan yields exactly what a map holds after the same operations, and [`LevelDbReader::get`]
    /// agrees on every key.
    #[test]
    fn a_scan_is_the_map_the_history_builds(
        history in proptest::collection::vec(
            (
                proptest::collection::vec(proptest::num::u8::ANY, 1..3).prop_map(|mut key| {
                    key[0] %= 6;
                    key
                }),
                proptest::option::weighted(0.7, proptest::collection::vec(proptest::num::u8::ANY, 0..40)),
            ),
            5..120,
        ),
    ) {
        let temp = tempfile::tempdir().unwrap();
        layered(temp.path(), &history);
        let mut model = std::collections::BTreeMap::new();
        for (key, value) in &history {
            model.insert(key.clone(), value.clone());
        }
        let reader = LevelDbReader::open(temp.path()).unwrap();
        for (key, value) in &model {
            proptest::prop_assert_eq!(&reader.get(key).unwrap(), value);
        }
        let live: Vec<_> = model.into_iter().filter_map(|(k, v)| Some((k, v?))).collect();
        proptest::prop_assert_eq!(scanned(temp.path()).unwrap(), live);
    }
}

#[test]
fn a_scan_refuses_what_a_lookup_refuses() {
    // A lower-priority source with a newer version, across the WAL, level 0 and level 1.
    for (wal, levels) in [(true, [0, 0]), (false, [0, 0]), (false, [0, 1])] {
        let temp = tempfile::tempdir().unwrap();
        let mut edit = header(30);
        for (number, level, seq) in [(4, levels[0], 20), (2, levels[1], 30)] {
            let k = key(b"B", seq, 1);
            let bytes = table(&[(k.clone(), vec![seq as u8])], None, false, None);
            add_table(&mut edit, level, number, &bytes, &k, &k);
            fs::write(temp.path().join(format!("{number:06}.ldb")), bytes).unwrap();
        }
        let log = physical(&batch(10, b"B", Some(b"wal")));
        db(
            temp.path(),
            &edit,
            if wal {
                &log
            } else {
                &[]
            },
        );
        scan_refuses(temp.path(), "priority");
    }
    // One sequence with a value and a deletion in one table, and with two values in two tables.
    let temp = tempfile::tempdir().unwrap();
    let (put, delete) = (key(b"B", 5, 1), key(b"B", 5, 0));
    let bytes = table(&[(put.clone(), b"v".to_vec()), (delete.clone(), vec![])], None, false, None);
    let mut edit = header(10);
    add_table(&mut edit, 0, 2, &bytes, &put, &delete);
    db(temp.path(), &edit, &[]);
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
    scan_refuses(temp.path(), "same sequence");
    let temp = tempfile::tempdir().unwrap();
    let mut edit = header(10);
    for number in [2, 3] {
        let bytes = table(&[(put.clone(), vec![number as u8])], None, false, None);
        add_table(&mut edit, 0, number, &bytes, &put, &put);
        fs::write(temp.path().join(format!("{number:06}.ldb")), bytes).unwrap();
    }
    db(temp.path(), &edit, &[]);
    scan_refuses(temp.path(), "same sequence");
    // A sequence above the manifest's last, a deletion with a value, a separator below its block.
    for (k, separator, needle) in [
        (key(b"B", 30, 1), None, "LastSequence"),
        (key(b"B", 5, 0), None, "tombstone"),
        (key(b"B", 5, 1), Some(key(b"A", 5, 1)), "separator"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let bytes = table(&[(k.clone(), b"v".to_vec())], separator.as_deref(), false, None);
        let mut edit = header(20);
        add_table(&mut edit, 0, 2, &bytes, &k, &k);
        db(temp.path(), &edit, &[]);
        fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
        scan_refuses(temp.path(), needle);
    }
}

/// A scan copies keys, so one that a table names in a few bytes must not be long.
#[test]
fn a_scan_of_a_long_key_refuses() {
    for (len, refused) in [(1_016, false), (1_017, true)] {
        let long = key(&vec![b'k'; len], 5, 1);
        // The separator alone is long, both are, and the row alone, as LevelDB shortens separators.
        for (row, separator) in [
            (key(b"B", 5, 1), long.clone()),
            (long.clone(), long.clone()),
            (long.clone(), key(b"l", 5, 1)),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let bytes = table(&[(row.clone(), vec![1])], Some(&separator), false, None);
            let mut edit = header(20);
            add_table(&mut edit, 0, 2, &bytes, &row, &row);
            db(temp.path(), &edit, &[]);
            fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
            if refused {
                scan_refuses(temp.path(), "over 1 KiB");
            } else {
                assert_eq!(scanned(temp.path()).unwrap().len(), 1);
            }
        }
    }
}

#[test]
fn a_scan_of_an_empty_database_yields_nothing() {
    let temp = tempfile::tempdir().unwrap();
    db(temp.path(), &header(0), &[]);
    assert!(scanned(temp.path()).unwrap().is_empty());
}

/// LevelDB ignores a file whose name it would not give one: a copy from macOS leaves a
/// `._000003.log` beside each log.
#[test]
fn files_that_are_not_the_databases_are_ignored() {
    let temp = tempfile::tempdir().unwrap();
    let k = key(b"B", 5, 1);
    let bytes = table(&[(k.clone(), b"v".to_vec())], None, false, None);
    let mut edit = header(20);
    add_table(&mut edit, 0, 2, &bytes, &k, &k);
    db(temp.path(), &edit, &[]);
    fs::write(temp.path().join("000002.ldb"), bytes).unwrap();
    for name in ["._000003.log", ".log", "notes.log", "99999999999999999999.log", "+5.log"] {
        fs::write(temp.path().join(name), b"not a log").unwrap();
    }
    assert_eq!(scanned(temp.path()).unwrap(), [(b"B".to_vec(), b"v".to_vec())]);
}

/// A scan opens every level-0 table at once, so it takes no more than LevelDB could leave.
#[test]
fn a_scan_of_too_many_level_0_tables_refuses() {
    for (tables, refused) in [(64, false), (65, true)] {
        let temp = tempfile::tempdir().unwrap();
        let mut edit = header(100);
        for n in 0..tables {
            let k = key(&[n], 1 + u64::from(n), 1);
            let bytes = table(&[(k.clone(), vec![n])], None, false, None);
            let number = 2 + u64::from(n);
            add_table(&mut edit, 0, number, &bytes, &k, &k);
            fs::write(temp.path().join(format!("{number:06}.ldb")), bytes).unwrap();
        }
        db(temp.path(), &edit, &[]);
        if refused {
            scan_refuses(temp.path(), "65 level-0 tables");
        } else {
            assert_eq!(scanned(temp.path()).unwrap().len(), 64);
        }
    }
}

/// Every single-byte change of a table is refused, or changes nothing a scan yields: the filter
/// block and the padding are the only bytes a scan does not depend on.
#[test]
fn a_scan_never_yields_a_damaged_table() {
    let temp = tempfile::tempdir().unwrap();
    let rows: Vec<_> = (0..20u8).map(|n| (key(&[n], u64::from(n) + 1, 1), vec![n; 9])).collect();
    let bytes = table(&rows, None, false, None);
    let mut edit = header(20);
    add_table(&mut edit, 0, 2, &bytes, &rows[0].0, &rows[19].0);
    db(temp.path(), &edit, &[]);
    let path = temp.path().join("000002.ldb");
    fs::write(&path, &bytes).unwrap();
    let whole = scanned(temp.path()).unwrap();
    assert_eq!(whole.len(), 20);
    for at in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[at] ^= 0x10;
        fs::write(&path, damaged).unwrap();
        if let Ok(rows) = scanned(temp.path()) {
            assert_eq!(rows, whole, "byte {at}");
        }
    }
    fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    assert!(scanned(temp.path()).is_err());
    fs::remove_file(&path).unwrap();
    assert!(scanned(temp.path()).is_err());
}

/// A database of `rows` in its log.
fn rows_db(path: &Path, rows: &[(&[u8], &[u8])]) {
    let mut wal = Vec::new();
    for (n, (key, value)) in rows.iter().enumerate() {
        append_record(&batch(n as u64 + 1, key, Some(value)), &mut wal);
    }
    db(path, &header(0), &wal);
}

const XOR: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 0xff];

fn obfuscated(value: &[u8]) -> Vec<u8> {
    value.iter().zip(XOR.iter().cycle()).map(|(a, b)| a ^ b).collect()
}

/// The coins of a chainstate at block `[9; 32]` that holds `rows` too, obfuscated.
fn coins(rows: &[(&[u8], &[u8])]) -> dash_coreimport::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let temp = tempfile::tempdir().unwrap();
    let key = [&[8], &XOR[..]].concat();
    let rows: Vec<_> = rows.iter().map(|(k, v)| (*k, obfuscated(v))).collect();
    let best = obfuscated(&[9; 32]);
    let mut all: Vec<(&[u8], &[u8])> = vec![(b"\x0e\0obfuscate_key", &key), (b"B", &best)];
    all.extend(rows.iter().map(|(k, v)| (*k, v.as_slice())));
    rows_db(temp.path(), &all);
    let source = CoreChainstate::open(temp.path())?;
    assert_eq!(source.best_block(), &[9; 32]);
    let mut coins = source.coins()?;
    let mut out = Vec::new();
    while let Some((key, value)) = coins.next_coin()? {
        out.push((key.to_vec(), value.to_vec()));
    }
    Ok(out)
}

#[test]
fn coin_rows_are_the_coins_deobfuscated_in_key_order() {
    let rows = coins(&[(b"Cbb", b"a value past one key"), (b"Ca", b""), (b"C", b"x")]).unwrap();
    let want: [(&[u8], &[u8]); 3] = [(b"", b"x"), (b"a", b""), (b"bb", b"a value past one key")];
    assert!(rows.iter().map(|(k, v)| (&k[..], &v[..])).eq(want), "{rows:?}");
    assert_eq!(coins(&[]).unwrap(), []);
    for (key, needle) in [
        (&b"H"[..], "middle of a flush"),
        (b"cold", "before v0.15"),
        (b"X", "unknown record X"),
        (b"Bx", "unknown record Bx"),
        (b"", "unknown record"),
    ] {
        let err = coins(&[(b"Ca", b"v"), (key, b"v")]).unwrap_err().to_string();
        assert!(err.contains(needle), "{err}");
    }
    let temp = tempfile::tempdir().unwrap();
    rows_db(temp.path(), &[(b"Ca", b"v")]);
    let err = CoreChainstate::open(temp.path()).err().unwrap().to_string();
    assert!(err.contains("no best block"), "{err}");
}

/// The rows of a block index database, as text.
fn tree_rows(rows: &[(&[u8], &[u8])]) -> dash_coreimport::Result<Vec<String>> {
    let temp = tempfile::tempdir().unwrap();
    rows_db(temp.path(), rows);
    let source = CoreBlockTree::open(temp.path())?;
    let mut rows = source.rows()?;
    let mut out = Vec::new();
    while let Some(row) = rows.next_row()? {
        out.push(match row {
            BlockTreeRow::Block {
                hash,
                record,
            } => format!("{} {record:?}", hash[0]),
            BlockTreeRow::File {
                number,
                info,
            } => format!("file {number} {info:?}"),
            BlockTreeRow::LastFile(number) => format!("last {number}"),
        });
    }
    Ok(out)
}

#[test]
fn block_tree_rows_are_the_nodes_encodings() {
    let hash = [5; 32];
    let block_key = [&b"b"[..], &hash].concat();
    // CLIENT_VERSION 240007 as a VARINT, three fields, the hash, the header.
    let mut version = Vec::new();
    dashd_store::codec::write_varint(&mut version, 240_007);
    let value = |version: &[u8], hash: &[u8]| [version, b"abc", hash, &[6; 80]].concat();
    let good = value(&version, &hash);
    let rows = [
        (&block_key[..], &good[..]),
        (b"f\x02\0\0\0", b"info"),
        (b"l", b"\x02\0\0\0"),
        (b"F\x07txindex", b"1"),
        (b"F\x10prunedblockfiles", b"0"),
        (b"t old", b"x"),
        (b"\x0e\0obfuscate_key", b"\x08\0\0\0\0\0\0\0\0"),
    ];
    let record = [&b"abc"[..], &[6; 80]].concat();
    let want = [format!("5 {record:?}"), format!("file 2 {:?}", b"info"), "last 2".into()];
    assert_eq!(tree_rows(&rows).unwrap(), want);

    let short = [6; 111];
    let other = value(&version, &[4; 32]);
    let long_version = value(&[0xff; 5], &hash);
    let refusals: [(&[u8], &[u8], &str); 12] = [
        (b"R", b"1", "reindex"),
        (b"F\x10prunedblockfiles", b"1", "pruned"),
        (b"F\x10prunedblockfiles", b"", "pruned"),
        (&block_key, &short, "shorter"),
        (&block_key, &other, "another block"),
        (&block_key, &long_version, "block index record"),
        (&block_key[..32], &good, "unknown record"),
        (b"f\x02\0\0", b"info", "four bytes"),
        (b"f\xff\xff\xff\xff", b"info", "negative"),
        (b"l", b"\xff\xff\xff\xff", "negative"),
        (b"X", b"", "unknown record X"),
        (b"\x0e\0obfuscate_key", b"\x08\0\0\0\0\0\0\0\x01", "unknown record"),
    ];
    for (key, value, needle) in refusals {
        let err = tree_rows(&[(key, value)]).unwrap_err().to_string();
        assert!(err.contains(needle), "{err}");
    }
}
