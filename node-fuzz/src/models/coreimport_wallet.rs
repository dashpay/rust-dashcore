//! The `coreimport_wallet_*` targets (WL3): a legacy wallet's Berkeley DB file, and the texts of
//! `dumpwallet` and `dash-wallet dump`, on arbitrary bytes, under the runner. A reader is a total
//! function: a panic, an abort or an allocation beyond the process limit is libFuzzer's crash.
//! These checks add what a crash does not show: the records are no larger than the file, every one
//! is accounted for, and a wallet is unlocked whole or not at all.
//!
//! A mutation seldom keeps the page headers a Berkeley DB file needs, so that check also runs the
//! reader with those repaired. The records it finds go on to the decoder and the assembly of the
//! wallet, which are the same for SQLite wallets: two seeds are descriptor wallets that Core wrote
//! to a Berkeley DB file. SQLite's own file format is SQLite's to fuzz.

use dash_coreimport::wallet::record::decode;
use dash_coreimport::wallet::{
    CoreWallet, MasterKeyRecord, RawWallet, Reason, RecordDump, RecordDumpError, SecretBytes, dump,
    read_berkeley_db,
};
use node_l1::Divergence;

type Check = Result<(), &'static str>;

fn divergence(field: &'static str) -> Divergence {
    Divergence {
        field,
    }
}

/// The master keys of the encrypted seeds (`bdb-encrypted`, `bdb-nonhd-encrypted`,
/// `desc-encrypted`), each encrypted again under [`PASSPHRASE`] and [`SALT`] with one round: Core
/// takes 25,000 at least, which no input could afford.
const MASTER_KEYS: [[u8; 48]; 3] = [
    [
        0x71, 0x81, 0x09, 0x71, 0xfb, 0x55, 0xd6, 0x47, 0xc4, 0x80, 0xaa, 0x53, 0x3d, 0x81, 0xab,
        0xbb, 0xba, 0x58, 0xc2, 0x20, 0x85, 0xe3, 0x34, 0xd0, 0xf3, 0xb4, 0x02, 0x11, 0xc3, 0x28,
        0xdd, 0xea, 0x6c, 0x21, 0x6e, 0x0e, 0xbd, 0x4d, 0xe6, 0xb2, 0xcf, 0x25, 0x0e, 0x38, 0x72,
        0x63, 0x8c, 0xc2,
    ],
    [
        0x14, 0x81, 0x72, 0x88, 0xf8, 0xa2, 0xf0, 0x5e, 0x0c, 0xbb, 0x47, 0x5a, 0xac, 0xb5, 0x18,
        0x69, 0x07, 0x3f, 0xac, 0x72, 0x3d, 0x1f, 0xb9, 0xaa, 0xeb, 0xa4, 0x05, 0x2b, 0x86, 0x07,
        0x99, 0x62, 0x61, 0xc1, 0x72, 0xf1, 0xbc, 0x1a, 0x0d, 0x4c, 0x80, 0xdd, 0x61, 0x9e, 0xd1,
        0x76, 0xe5, 0x44,
    ],
    [
        0x33, 0xfe, 0xd6, 0xfc, 0x79, 0x32, 0x8c, 0x5e, 0x53, 0x21, 0x3b, 0xc6, 0x5a, 0xf9, 0x77,
        0x04, 0x55, 0x39, 0x14, 0x18, 0x35, 0xeb, 0x70, 0xca, 0x1a, 0xf5, 0xa1, 0x80, 0x05, 0xe0,
        0xf7, 0xd5, 0x94, 0xb5, 0x7d, 0x18, 0xed, 0xb1, 0xde, 0x44, 0x91, 0x63, 0xe2, 0x7f, 0x78,
        0xa0, 0xa4, 0x83,
    ],
];
const PASSPHRASE: &[u8] = b"fuzz";
const SALT: &[u8] = b"fuzzsalt";

/// The input with whole pages, each with its own number and a reset log sequence number, and a
/// last page that is the file's.
fn repaired(data: &[u8]) -> Option<Vec<u8>> {
    let size: [u8; 4] = data.get(20..24)?.try_into().ok()?;
    let size = u32::from_le_bytes(size) as usize;
    if !(512..=65_536).contains(&size) || !size.is_power_of_two() {
        return None;
    }
    let pages = data.len() / size;
    let last = u32::try_from(pages.checked_sub(1)?).ok()?;
    let mut out = data[..pages * size].to_vec();
    for (page, number) in out.chunks_exact_mut(size).zip(0u32..) {
        page[..4].fill(0);
        page[4..8].copy_from_slice(&1u32.to_le_bytes());
        page[8..12].copy_from_slice(&number.to_le_bytes());
    }
    out[32..36].copy_from_slice(&last.to_le_bytes());
    Some(out)
}

fn file_one(file: &[u8]) -> Check {
    let Ok(raw) = read_berkeley_db(file) else {
        return Ok(());
    };
    let size: usize = raw.records.iter().map(|(key, value)| key.len() + value.len()).sum();
    if size > file.len() {
        return Err("records larger than the file");
    }
    records(&raw)
}

fn master_key(crypted_key: [u8; 48]) -> MasterKeyRecord {
    MasterKeyRecord {
        crypted_key: SecretBytes::new(crypted_key.to_vec()),
        salt: SALT.to_vec(),
        method: 0,
        rounds: 1,
    }
}

fn records(raw: &RawWallet) -> Check {
    for (key, value) in &raw.records {
        if let Ok(decoded) = decode(key.expose(), value.expose())
            && decoded.trailing > key.len() + value.len()
        {
            return Err("trailing bytes");
        }
    }
    let Ok(mut wallet) = CoreWallet::load(raw) else {
        return Ok(());
    };
    let report = &wallet.report;
    let unread = |reason: &Reason| matches!(reason, Reason::Malformed(_) | Reason::LongKey);
    let unread = report.unmapped.iter().filter(|record| unread(&record.reason));
    if report.read.values().sum::<usize>() + unread.count() != raw.records.len() {
        return Err("records unaccounted for");
    }
    if report.unmapped.iter().any(|record| record.position >= raw.records.len()) {
        return Err("a report on no record");
    }
    if CoreWallet::load(raw).ok().as_ref() != Some(&wallet) {
        return Err("determinism");
    }
    if wallet.is_encrypted() {
        wallet.master_keys = (0..).zip(MASTER_KEYS.map(master_key)).collect();
        let before = wallet.clone();
        match wallet.unlock(PASSPHRASE) {
            Ok(()) if !wallet.is_unlocked() => return Err("unlocked with secrets still encrypted"),
            Err(_) if wallet != before => return Err("a failed unlock changed the wallet"),
            _ => {}
        }
    }
    Ok(())
}

pub fn bdb(data: &[u8]) -> Result<(), Divergence> {
    file_one(data).map_err(divergence)?;
    if let Some(file) = repaired(data) {
        file_one(&file).map_err(divergence)?;
    }
    Ok(())
}

fn dump_one(data: &[u8]) -> Check {
    let Ok(dump) = dump::parse(data) else {
        return Ok(());
    };
    let lines = data.split(|&b| b == b'\n').count();
    if dump.keys.len() + dump.scripts.len() + dump.skipped.len() > lines {
        return Err("more entries than lines");
    }
    if dump.skipped.iter().any(|skipped| !(1..=lines).contains(&skipped.line)) {
        return Err("a skipped line that is not there");
    }
    if !dump.keys.is_empty() && dump.network.is_none() {
        return Err("keys of no network");
    }
    // The seed made the extended key beside it, so it is one.
    if dump.hd.as_ref().is_some_and(|hd| hd.seed.is_empty()) {
        return Err("an empty seed");
    }
    Ok(())
}

fn read_records(text: &[u8]) -> Result<RawWallet, RecordDumpError> {
    RecordDump::new(text.to_vec().into())?.records()
}

/// The records in a text of `dash-wallet dump`, with the checksum it should have if that is all
/// that is wrong.
fn records_behind(data: &[u8]) -> Result<Result<RawWallet, RecordDumpError>, &'static str> {
    Ok(match read_records(data) {
        Err(RecordDumpError::Checksum {
            computed,
            expected,
        }) => {
            if computed == expected {
                return Err("a right checksum refused");
            }
            let checksum = b"checksum,";
            let ends = data.windows(checksum.len()).enumerate();
            // The word can also be in a line that is passed over, so the one that counts is where
            // the text reads.
            let mut read = ends.filter(|(_, part)| part == checksum).map(|(end, _)| {
                read_records(&[&data[..end], format!("checksum,{computed}\n").as_bytes()].concat())
            });
            let mut other = Err("its own checksum refused");
            let whole = read.find(|raw| match raw {
                Err(RecordDumpError::Checksum {
                    ..
                }) => false,
                Err(error) => {
                    other = Ok(Err(error.clone()));
                    false
                }
                Ok(_) => true,
            });
            whole.map_or(other, Ok)?
        }
        read => read,
    })
}

fn record_dump_one(data: &[u8]) -> Check {
    let Ok(raw) = records_behind(data)? else {
        return Ok(());
    };
    if 2 * raw.records.iter().map(|(key, value)| key.len() + value.len()).sum::<usize>()
        > data.len()
    {
        return Err("records larger than the text");
    }
    let mut text = Vec::new();
    raw.write_dump(&mut text).map_err(|_| "a dump that is not written")?;
    if read_records(&text) != Ok(raw) {
        return Err("a dump that reads otherwise");
    }
    Ok(())
}

pub fn dumpwallet(data: &[u8]) -> Result<(), Divergence> {
    dump_one(data).and_then(|()| record_dump_one(data)).map_err(divergence)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a failed read of a fixture is the failure
mod tests {
    use super::*;

    const SEED: &[u8] = include_bytes!("../../seeds/coreimport_wallet_bdb/desc-encrypted.bin");

    /// The repair undoes what stops the reader before the records.
    #[test]
    fn variants_repair_the_pages() {
        let whole = read_berkeley_db(SEED).unwrap();
        let mut broken = SEED.to_vec();
        for at in [4, 32, 4096 + 4, 2 * 4096 + 8] {
            broken[at] ^= 0x55;
        }
        broken.push(0);
        assert!(read_berkeley_db(&broken).is_err());
        assert_eq!(read_berkeley_db(&repaired(&broken).unwrap()).unwrap(), whole);
        assert!(bdb(SEED).is_ok() && bdb(&broken).is_ok());
        assert!(!CoreWallet::load(&whole).unwrap().descriptors.is_empty());
    }

    /// The checksum is repaired, so a mutation gets to the records.
    #[test]
    fn a_text_of_records_is_read_behind_its_checksum() {
        let mut text = Vec::new();
        let whole = read_berkeley_db(SEED).unwrap();
        whole.write_dump(&mut text).unwrap();
        assert_eq!(record_dump_one(&text), Ok(()));
        // A line without a key is passed over, whatever else is on it.
        let line = text.iter().position(|&byte| byte == b'\n').unwrap();
        let format = line + text[line + 1..].iter().position(|&byte| byte == b'\n').unwrap() + 2;
        let passed = [&text[..format], b",checksum,\n", &text[format..]].concat();
        assert_eq!(record_dump_one(&passed), Ok(()));
        assert!(records_behind(&passed).unwrap().unwrap().records == whole.records);
        assert_eq!(record_dump_one(&text[..line]), Ok(()));
        let at = text.len() / 2;
        text[at] = if text[at] == b'0' {
            b'1'
        } else {
            b'0'
        };
        assert_eq!(record_dump_one(&text), Ok(()));
    }

    /// A record Core does not read, because its key is longer than the name, is in the report.
    #[test]
    fn a_longer_key_is_accounted_for() {
        let mut raw = read_berkeley_db(SEED).unwrap();
        raw.records.push((SecretBytes::new(b"\x07version\0".to_vec()), SecretBytes::default()));
        assert_eq!(records(&raw), Ok(()));
        let report = CoreWallet::load(&raw).unwrap().report;
        assert!(report.unmapped.iter().any(|record| record.reason == Reason::LongKey));
    }

    /// The unlock check is on wallets that do unlock.
    #[test]
    fn the_encrypted_seeds_unlock() {
        let seeds: [&[u8]; 3] = [
            include_bytes!("../../seeds/coreimport_wallet_bdb/bdb-encrypted.bin"),
            include_bytes!("../../seeds/coreimport_wallet_bdb/bdb-nonhd-encrypted.bin"),
            SEED,
        ];
        for (seed, key) in seeds.into_iter().zip(MASTER_KEYS) {
            let mut wallet = CoreWallet::load(&read_berkeley_db(seed).unwrap()).unwrap();
            wallet.master_keys = [(0, master_key(key))].into();
            assert!(!wallet.is_unlocked());
            wallet.unlock(PASSPHRASE).unwrap();
            assert!(wallet.is_unlocked());
        }
    }
}
