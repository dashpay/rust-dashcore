//! rowdump against tiny LevelDB databases written here through the same C API.
use leveldb_sys::*;
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};

fn fresh_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rowdump-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn write_db(path: &Path, rows: &[(Vec<u8>, Vec<u8>)]) {
    let cpath = CString::new(path.to_str().unwrap()).unwrap();
    unsafe {
        let opts = leveldb_options_create();
        leveldb_options_set_create_if_missing(opts, 1);
        let mut err: *mut libc::c_char = std::ptr::null_mut();
        let db = leveldb_open(opts, cpath.as_ptr(), &mut err);
        assert!(err.is_null(), "open: {}", CStr::from_ptr(err).to_string_lossy());
        let wopts = leveldb_writeoptions_create();
        for (k, v) in rows {
            leveldb_put(
                db,
                wopts,
                k.as_ptr().cast(),
                k.len(),
                v.as_ptr().cast(),
                v.len(),
                &mut err,
            );
            assert!(err.is_null(), "put");
        }
        leveldb_writeoptions_destroy(wopts);
        leveldb_close(db);
        leveldb_options_destroy(opts);
    }
}

/// Sample rows shaped like Core's index rows (`a`, `u`, `p`, `s`) plus BaseIndex's `B` locator,
/// inserted out of LevelDB key order.
fn sample_rows() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![
        (b"u\x01\xaa\xbb".to_vec(), vec![0x10, 0x20]),
        (b"s\x65\x53\xf1\x01".to_vec(), vec![0x01]),
        (b"B".to_vec(), vec![0x00, 0x01]),
        (b"p\x11\x22".to_vec(), vec![0x33, 0x44]),
        (b"a\x02\x00".to_vec(), vec![0xff, 0xff]),
        (b"z-empty".to_vec(), vec![]),
    ]
}

#[test]
fn dumps_rows_in_key_order() {
    let dir = fresh_dir("plain");
    let rows = sample_rows();
    write_db(&dir, &rows);
    let dump = rowdump::dump(&dir).unwrap();
    assert_eq!(dump.obfuscate_key, None);
    let mut sorted = rows.clone();
    sorted.sort();
    assert_eq!(dump.rows, sorted);
    let json = dump.to_json();
    let expected = concat!(
        "[\n",
        "{\"key\": \"42\", \"value\": \"0001\"},\n",
        "{\"key\": \"610200\", \"value\": \"ffff\"},\n",
        "{\"key\": \"701122\", \"value\": \"3344\"},\n",
        "{\"key\": \"736553f101\", \"value\": \"01\"},\n",
        "{\"key\": \"7501aabb\", \"value\": \"1020\"},\n",
        "{\"key\": \"7a2d656d707479\", \"value\": \"\"}\n",
        "]\n",
    );
    assert_eq!(json, expected);
    // A second dump of the same copy renders the same bytes.
    assert_eq!(rowdump::dump(&dir).unwrap().to_json(), json);
}

#[test]
fn undoes_a_nonzero_obfuscation_key() {
    let dir = fresh_dir("xor");
    let key = [0xa5, 0x5a, 0x00, 0xff, 0x01, 0x02, 0x03, 0x04];
    let plain = sample_rows();
    let mut stored: Vec<_> = plain
        .iter()
        .map(|(k, v)| {
            (k.clone(), v.iter().enumerate().map(|(i, b)| b ^ key[i % key.len()]).collect())
        })
        .collect();
    stored.push((rowdump::OBFUSCATE_KEY_KEY.to_vec(), [&[8u8][..], &key].concat()));
    write_db(&dir, &stored);
    let dump = rowdump::dump(&dir).unwrap();
    assert_eq!(dump.obfuscate_key.as_deref(), Some(&key[..]));
    let mut sorted = plain;
    sorted.sort();
    assert_eq!(dump.rows, sorted);
}

#[test]
fn a_zero_obfuscation_key_is_no_obfuscation() {
    let dir = fresh_dir("zero");
    let mut rows = sample_rows();
    rows.push((rowdump::OBFUSCATE_KEY_KEY.to_vec(), [&[8u8][..], &[0u8; 8]].concat()));
    write_db(&dir, &rows);
    let dump = rowdump::dump(&dir).unwrap();
    assert_eq!(dump.obfuscate_key, None);
    assert_eq!(dump.rows.len(), sample_rows().len());
}

#[test]
fn an_empty_database_dumps_an_empty_array() {
    let dir = fresh_dir("empty");
    write_db(&dir, &[]);
    let json = rowdump::dump(&dir).unwrap().to_json();
    assert_eq!(json, "[]\n");
}

#[test]
fn a_missing_database_is_an_error() {
    let dir = fresh_dir("missing");
    let err = rowdump::dump(&dir).unwrap_err();
    assert!(err.starts_with("open "), "{err}");
}

#[test]
fn cli_exits_with_expected_codes() {
    let bin = env!("CARGO_BIN_EXE_rowdump");
    let usage = std::process::Command::new(bin).output().unwrap();
    assert_eq!(usage.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&usage.stderr).contains("usage: rowdump DB"));

    let missing_dir = fresh_dir("cli-missing");
    let missing = std::process::Command::new(bin).arg(&missing_dir).output().unwrap();
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("rowdump: open "));

    let dir = fresh_dir("cli-ok");
    write_db(&dir, &sample_rows());
    let ok = std::process::Command::new(bin).arg(&dir).output().unwrap();
    assert_eq!(ok.status.code(), Some(0));
    assert_eq!(String::from_utf8(ok.stdout).unwrap(), rowdump::dump(&dir).unwrap().to_json());
}
