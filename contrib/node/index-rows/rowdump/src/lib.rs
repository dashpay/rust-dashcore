//! Reads every row of a stopped LevelDB database through LevelDB's own C API (`leveldb-sys`
//! builds LevelDB from source) and renders the rows as a stable JSON array.
//!
//! Values are returned after undoing Core's `CDBWrapper` XOR obfuscation if the database holds a
//! non-zero obfuscation key row (`\x0e\x00obfuscate_key`). Core's index databases do not
//! obfuscate their rows (`BaseIndex::DB` defaults `f_obfuscate` to false), so the key row is
//! absent there.
use leveldb_sys::*;
use std::ffi::{CStr, CString};
use std::path::Path;

/// The key of `CDBWrapper`'s obfuscation key row: `ser("\0obfuscate_key")`.
pub const OBFUSCATE_KEY_KEY: &[u8] = b"\x0e\x00obfuscate_key";

/// Every row of one database, in LevelDB's key order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dump {
    /// The obfuscation key, when the database has a non-zero one.
    pub obfuscate_key: Option<Vec<u8>>,
    /// `(key, value)` pairs in key order, values de-obfuscated, the key row left out.
    pub rows: Vec<(Vec<u8>, Vec<u8>)>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The obfuscation key a stored key row holds: `CDBWrapper` writes it as a serialized
/// `std::vector<unsigned char>` (compact-size length, then the bytes).
fn parse_obfuscate_key(value: &[u8]) -> Result<Vec<u8>, String> {
    let (&len, rest) = value.split_first().ok_or("empty obfuscation key row")?;
    if usize::from(len) != rest.len() || len >= 0xfd {
        return Err(format!("obfuscation key row of unexpected shape: {}", hex(value)));
    }
    Ok(rest.to_vec())
}

fn xor(value: &mut [u8], key: &[u8]) {
    for (i, b) in value.iter_mut().enumerate() {
        *b ^= key[i % key.len()];
    }
}

/// Reads every row of the LevelDB database at `path`. Opening a database can write to it (a new
/// log and manifest), so `path` must be a copy, never a live node's directory.
pub fn dump(path: &Path) -> Result<Dump, String> {
    let cpath = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    // SAFETY: every handle is created, used and destroyed here, on one thread; key and value
    // slices are copied out before the iterator moves.
    unsafe {
        let opts = leveldb_options_create();
        leveldb_options_set_paranoid_checks(opts, 1);
        let mut err: *mut libc::c_char = std::ptr::null_mut();
        let db = leveldb_open(opts, cpath.as_ptr(), &mut err);
        leveldb_options_destroy(opts);
        if !err.is_null() {
            let msg = CStr::from_ptr(err).to_string_lossy().into_owned();
            leveldb_free(err.cast());
            return Err(format!("open {}: {msg}", path.display()));
        }
        let ropts = leveldb_readoptions_create();
        leveldb_readoptions_set_verify_checksums(ropts, 1);
        let it = leveldb_create_iterator(db, ropts);
        leveldb_iter_seek_to_first(it);
        while leveldb_iter_valid(it) != 0 {
            let (mut kl, mut vl) = (0usize, 0usize);
            let k = std::slice::from_raw_parts(
                leveldb_iter_key(it, std::ptr::addr_of_mut!(kl).cast_const()) as *const u8,
                kl,
            );
            let v = std::slice::from_raw_parts(
                leveldb_iter_value(it, std::ptr::addr_of_mut!(vl).cast_const()) as *const u8,
                vl,
            );
            raw.push((k.to_vec(), v.to_vec()));
            leveldb_iter_next(it);
        }
        let mut err: *const libc::c_char = std::ptr::null();
        leveldb_iter_get_error(
            it,
            &mut err as *mut *const libc::c_char as *const *const libc::c_char,
        );
        let iter_err = (!err.is_null()).then(|| {
            let msg = CStr::from_ptr(err).to_string_lossy().into_owned();
            leveldb_free(err as *mut libc::c_void);
            msg
        });
        leveldb_iter_destroy(it);
        leveldb_readoptions_destroy(ropts);
        leveldb_close(db);
        if let Some(msg) = iter_err {
            return Err(format!("iterate {}: {msg}", path.display()));
        }
    }
    let mut out = Dump::default();
    if let Some(pos) = raw.iter().position(|(k, _)| k == OBFUSCATE_KEY_KEY) {
        let key = parse_obfuscate_key(&raw.remove(pos).1)?;
        if key.iter().any(|&b| b != 0) {
            out.obfuscate_key = Some(key);
        }
    }
    if let Some(key) = &out.obfuscate_key {
        raw.iter_mut().for_each(|(_, v)| xor(v, key));
    }
    out.rows = raw;
    Ok(out)
}

impl Dump {
    /// Stable JSON: an array of `{"key": "<hex>", "value": "<hex>"}` in LevelDB key order,
    /// lowercase hex, followed by a newline.
    pub fn to_json(&self) -> String {
        if self.rows.is_empty() {
            return "[]\n".to_string();
        }
        let mut s = String::from("[\n");
        for (i, (k, v)) in self.rows.iter().enumerate() {
            if i > 0 {
                s.push_str(",\n");
            }
            s.push_str(&format!("{{\"key\": \"{}\", \"value\": \"{}\"}}", hex(k), hex(v)));
        }
        s.push_str("\n]\n");
        s
    }
}
