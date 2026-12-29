//! Integrity of the BL-875 evo images under `test-vectors/evo-v24` (plan §1.5); no dashd needed.
//!
//! For every cut: the manifest's format and `dev = false`; the prefix, keys and recording hashes;
//! every block of the prefix decodes and chains from regtest genesis to the manifest's tip; every
//! masternode's operator key re-derives with `derive_basic_bls_key(seed, index)` and equals both
//! `keys.json`'s `operator_pk` and its version-2 ProRegTx's key in the block stream; T is inside its
//! R2 window from `contrib/node/evo-images/cuts.toml`.
//!
//! With no images stored the tests pass and say so. `EVO_V24_DIR=<dir>` checks another tree with
//! the same layout (a `record.sh` work dir's `out/`), and `EVO_V24_ALLOW_DEV=1` accepts its
//! `"dev": true` manifests; `swapped_operator_pks_fail` is the §1.5 fail-first on that tree.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use dash_testkit::keys::derive_basic_bls_key;
use dashcore::blockdata::constants::genesis_block;
use dashcore::blockdata::transaction::special_transaction::TransactionPayload;
use dashcore::consensus::deserialize;
use dashcore::{Block, Network};
use dashcore_hashes::sha256;
use serde_json::Value;

const CUTS: [&str; 5] = ["S5a", "S5", "S4", "S3", "S3is"];

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn images_dir() -> PathBuf {
    std::env::var_os("EVO_V24_DIR")
        .map_or_else(|| workspace().join("test-vectors/evo-v24"), PathBuf::from)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    sha256::Hash::hash(bytes).to_string()
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn json(path: &Path) -> Value {
    serde_json::from_slice(&read(path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn cuts_toml() -> toml::Table {
    let path = workspace().join("contrib/node/evo-images/cuts.toml");
    String::from_utf8(read(&path)).unwrap().parse().unwrap()
}

/// The cuts present under the images dir; empty when no images are stored.
fn stored_cuts(dir: &Path) -> Vec<&'static str> {
    CUTS.into_iter().filter(|c| dir.join(c).join("manifest.json").is_file()).collect()
}

/// Blocks 1..=Tmax of a recording: `-loadblock` records (magic, LE size, block), zstd-compressed.
struct Recording {
    name: String,
    sha256: String,
    records: Vec<Vec<u8>>,
}

fn magic() -> [u8; 4] {
    Network::Regtest.magic().to_le_bytes()
}

fn load_recording(dir: &Path, name: &str) -> Recording {
    let magic = magic();
    let rec_dir = dir.join(name);
    let bytes = read(&rec_dir.join("recording.json"));
    let recording: Value = serde_json::from_slice(&bytes).unwrap();
    let zst = read(&rec_dir.join(recording["blocks"]["file"].as_str().unwrap()));
    let raw = zstd::decode_all(zst.as_slice()).unwrap();
    let mut rest = raw.as_slice();
    let mut records = Vec::new();
    while !rest.is_empty() {
        let (head, tail) = rest.split_at_checked(8).expect("truncated record header");
        assert_eq!(head[..4], magic, "record {} magic", records.len() + 1);
        let size = u32::from_le_bytes(head[4..].try_into().unwrap()) as usize;
        let (block, tail) = tail.split_at_checked(size).expect("truncated record");
        records.push(block.to_vec());
        rest = tail;
    }
    Recording {
        name: name.to_owned(),
        sha256: sha256_hex(&bytes),
        records,
    }
}

/// The recording the cuts under `dir` name (the S3 manifest's `recording`).
fn recording_of(dir: &Path) -> Recording {
    let manifest = json(&dir.join("S3/manifest.json"));
    load_recording(dir, manifest["recording"].as_str().expect("manifest recording"))
}

fn framed_prefix(records: &[Vec<u8>], magic: [u8; 4], count: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for r in &records[..count] {
        out.extend_from_slice(&magic);
        out.extend_from_slice(&u32::try_from(r.len()).unwrap().to_le_bytes());
        out.extend_from_slice(r);
    }
    out
}

/// R2: T inside the cut's window and T + input_cap < superblock_start (cuts.toml).
fn check_window(cfg: &toml::Table, cut: &str, t: u64) -> Result<(), String> {
    let window = cfg["cuts"][cut]["window"].as_array().unwrap();
    let (lo, hi) = (window[0].as_integer().unwrap(), window[1].as_integer().unwrap());
    let params = &cfg["params"];
    let cap = params["input_cap"].as_integer().unwrap();
    let superblock = params["superblock_start"].as_integer().unwrap();
    let t = i64::try_from(t).unwrap();
    if lo <= t && t <= hi && t + cap < superblock {
        Ok(())
    } else {
        Err(format!("{cut}: T {t} outside [{lo}, {hi}] or T + {cap} >= {superblock}"))
    }
}

/// Every §1.5 check of one cut of `rec`, with `keys` as its keys.json.
fn verify_cut(
    dir: &Path,
    cut: &str,
    rec: &Recording,
    keys: &Value,
    cfg: &toml::Table,
    allow_dev: bool,
) -> Result<(), String> {
    let manifest = json(&dir.join(cut).join("manifest.json"));
    if manifest["format"] != "bl875-evo-image/1" {
        return Err(format!("{cut}: format {}", manifest["format"]));
    }
    if manifest["dev"] != Value::Bool(false) && !(allow_dev && manifest["dev"] == Value::Bool(true))
    {
        return Err(format!("{cut}: dev = {}", manifest["dev"]));
    }
    let t = manifest["tip"]["height"].as_u64().ok_or("tip.height")?;
    check_window(cfg, cut, t)?;

    if manifest["recording"] != rec.name.as_str() {
        return Err(format!("{cut}: recording {} != {}", manifest["recording"], rec.name));
    }
    if manifest["recording_sha256"] != rec.sha256.as_str() {
        return Err(format!("{cut}: recording_sha256"));
    }
    let count = usize::try_from(t).unwrap();
    if count > rec.records.len() {
        return Err(format!("{cut}: T {t} beyond the {} recorded blocks", rec.records.len()));
    }
    if manifest["blocks"]["prefix_sha256"]
        != sha256_hex(&framed_prefix(&rec.records, magic(), count))
    {
        return Err(format!("{cut}: blocks.prefix_sha256"));
    }
    if manifest["keys"]["sha256"] != sha256_hex(&read(&dir.join(cut).join("keys.json"))) {
        return Err(format!("{cut}: keys.sha256"));
    }

    // Decode and chain the prefix; collect the ProRegTx operator keys and versions.
    let mut prev = genesis_block(Network::Regtest).block_hash();
    let mut proreg = HashMap::new();
    for (i, raw) in rec.records[..count].iter().enumerate() {
        let block: Block = deserialize(raw).map_err(|e| format!("{cut}: block {}: {e}", i + 1))?;
        if block.header.prev_blockhash != prev {
            return Err(format!("{cut}: block {} does not chain", i + 1));
        }
        prev = block.block_hash();
        for tx in &block.txdata {
            if let Some(TransactionPayload::ProviderRegistrationPayloadType(p)) =
                &tx.special_transaction_payload
            {
                proreg.insert(
                    tx.txid().to_string(),
                    (p.version, hex(p.operator_public_key.as_bytes())),
                );
            }
        }
    }
    if manifest["tip"]["hash"] != prev.to_string().as_str() {
        return Err(format!("{cut}: tip hash {prev} != manifest {}", manifest["tip"]["hash"]));
    }

    let seed_hex = keys["seed"].as_str().ok_or("keys.seed")?;
    if manifest["keys"]["seed"] != seed_hex {
        return Err(format!("{cut}: manifest keys.seed != keys.json seed"));
    }
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&seed_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let mns = keys["mns"].as_array().ok_or("keys.mns")?;
    if mns.is_empty() {
        return Err(format!("{cut}: no masternodes"));
    }
    for mn in mns {
        let index = u32::try_from(mn["index"].as_u64().ok_or("mn index")?).unwrap();
        let derived = hex(derive_basic_bls_key(&seed, index).pk.as_bytes());
        let protx = mn["protx"].as_str().ok_or("mn protx")?;
        let Some((version, on_chain)) = proreg.get(protx) else {
            return Err(format!("{cut}: MN {index}: ProRegTx {protx} not in the prefix"));
        };
        if *version != 2 {
            return Err(format!("{cut}: MN {index}: ProRegTx version {version}"));
        }
        if mn["operator_pk"] != derived.as_str() || *on_chain != derived {
            return Err(format!(
                "{cut}: MN {index}: operator pk != derive_basic_bls_key(seed, {index})"
            ));
        }
    }
    Ok(())
}

fn allow_dev() -> bool {
    std::env::var_os("EVO_V24_ALLOW_DEV").is_some_and(|v| v == "1")
}

#[test]
fn every_cut_passes_the_integrity_checks() {
    let dir = images_dir();
    let cuts = stored_cuts(&dir);
    if cuts.is_empty() {
        eprintln!("no evo images under {}: nothing to check", dir.display());
        return;
    }
    assert_eq!(cuts, CUTS, "a stored recording has all five cuts");
    let cfg = cuts_toml();
    let rec = recording_of(&dir);
    for cut in cuts {
        let keys = json(&dir.join(cut).join("keys.json"));
        verify_cut(&dir, cut, &rec, &keys, &cfg, allow_dev()).unwrap();
        eprintln!("{cut}: ok");
    }
}

/// §1.5 fail-first: S3's keys.json with two operator pks swapped fails the key check.
#[test]
fn swapped_operator_pks_fail() {
    let dir = images_dir();
    if !stored_cuts(&dir).contains(&"S3") {
        eprintln!("no S3 image under {}: nothing to check", dir.display());
        return;
    }
    let mut keys = json(&dir.join("S3/keys.json"));
    let mns = keys["mns"].as_array_mut().unwrap();
    let (a, b) = (mns[0]["operator_pk"].clone(), mns[1]["operator_pk"].clone());
    assert_ne!(a, b);
    mns[0]["operator_pk"] = b;
    mns[1]["operator_pk"] = a;
    let err =
        verify_cut(&dir, "S3", &recording_of(&dir), &keys, &cuts_toml(), allow_dev()).unwrap_err();
    assert!(err.contains("operator pk"), "{err}");
    eprintln!("swapped operator pks fail as expected: {err}");
}

#[test]
fn windows_come_from_cuts_toml() {
    let cfg = cuts_toml();
    for cut in CUTS {
        let t = u64::try_from(cfg["cuts"][cut]["T"].as_integer().unwrap()).unwrap();
        check_window(&cfg, cut, t).unwrap();
    }
    for cut in CUTS {
        let window = cfg["cuts"][cut]["window"].as_array().unwrap();
        let (lo, hi) = (window[0].as_integer().unwrap(), window[1].as_integer().unwrap());
        for t in [lo - 1, hi + 1] {
            assert!(check_window(&cfg, cut, u64::try_from(t).unwrap()).is_err(), "{cut} at {t}");
        }
    }
    let superblock = cfg["params"]["superblock_start"].as_integer().unwrap();
    let cap = cfg["params"]["input_cap"].as_integer().unwrap();
    let mut wide = cfg.clone();
    let window = wide
        .get_mut("cuts")
        .and_then(|c| c.get_mut("S3"))
        .and_then(|c| c.get_mut("window"))
        .unwrap();
    *window = toml::Value::Array(vec![0_i64.into(), superblock.into()]);
    assert!(check_window(&wide, "S3", u64::try_from(superblock - cap).unwrap()).is_err());
}
