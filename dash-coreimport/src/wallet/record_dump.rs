//! The text `dash-wallet dump` writes: every record of a wallet file of either kind.
//!
//! ```text
//! BITCOIN_CORE_WALLET_DUMP,1
//! format,<bdb|sqlite>
//! <key>,<value>                          in hex
//! checksum,<double SHA-256 of the lines above, in hex>
//! ```

use std::collections::HashSet;
use std::io::{self, Write};
use std::ops::Range;
use std::path::Path;

use bitcoin_hashes::{HashEngine as _, sha256d};
use zeroize::Zeroizing;

use super::crypter::hash256;
use super::dump::unhex;
use super::{MAX_RECORDS, RawRecord, RawWallet, TOO_MANY_RECORDS, WalletError};
use crate::netstate::open_regular_file;

pub(super) const MAGIC: &[u8] = b"BITCOIN_CORE_WALLET_DUMP";

/// Written once there is this much of it.
const CHUNK: usize = 64 << 10;
/// More than the first two lines and the last take.
const OTHER_LINES: usize = 128;

impl RawWallet {
    /// `bdb` or `sqlite`: Core's names for the two kinds of wallet file.
    pub fn format(&self) -> &'static str {
        match self.network_magic {
            Some(_) => "sqlite",
            None => "bdb",
        }
    }

    /// Writes the records, with their secrets, as `dash-wallet dump` writes them.
    // Core: wallet/dump.cpp DumpWallet
    pub fn write_dump(&self, out: &mut dyn Write) -> io::Result<()> {
        let line = |(key, value): &RawRecord| 2 * (key.len() + value.len()) + 2;
        let longest = self.records.iter().map(line).max().unwrap_or(0);
        // Never grows, so it leaves no copy behind.
        let mut text = Zeroizing::new(Vec::with_capacity(CHUNK + longest + OTHER_LINES));
        let mut hash = sha256d::Hash::engine();
        write!(text, "BITCOIN_CORE_WALLET_DUMP,1\nformat,{}\n", self.format())?;
        for (key, value) in &self.records {
            if text.len() >= CHUNK {
                hash.input(&text);
                out.write_all(&text)?;
                text.clear();
            }
            put_hex(&mut text, key.expose());
            text.push(b',');
            put_hex(&mut text, value.expose());
            text.push(b'\n');
        }
        hash.input(&text);
        text.extend_from_slice(b"checksum,");
        put_hex(&mut text, &sha256d::Hash::from_engine(hash).to_byte_array());
        text.push(b'\n');
        out.write_all(&text)
    }
}

fn put_hex(text: &mut Vec<u8>, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    text.extend(bytes.iter().flat_map(|b| [b >> 4, b & 15]).map(|d| DIGITS[usize::from(d)]));
}

/// Why a dump does not read, in Core's words where it has some.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordDumpError {
    #[error(
        "Error: Dumpfile identifier record is incorrect. Got \"{0}\", expected \
         \"BITCOIN_CORE_WALLET_DUMP\"."
    )]
    Identifier(String),
    #[error("Error: Unable to parse version {0} as a uint32_t")]
    NoVersion(String),
    #[error(
        "Error: Dumpfile version is not supported. This version of dash-wallet only supports \
         version 1 dumpfiles. Got dumpfile with version {0}"
    )]
    Version(String),
    #[error("Error: Dumpfile format record is incorrect. Got \"{0}\", expected \"format\".")]
    Format(String),
    #[error(
        "Unknown wallet file format \"{0}\" provided. Please provide one of \"bdb\" or \"sqlite\"."
    )]
    UnknownFormat(String),
    /// Core shows the text, which can be a secret.
    #[error("Error: Got a line that is not a record in hex")]
    NotHex,
    #[error("Error: {TOO_MANY_RECORDS}")]
    TooMany,
    #[error("Error: Checksum is not the correct size")]
    ChecksumSize,
    #[error("Error: Missing checksum")]
    NoChecksum,
    #[error("Error: Dumpfile checksum does not match. Computed {computed}, expected {expected}")]
    Checksum {
        computed: String,
        expected: String,
    },
}

/// The text of `dash-wallet dump`, with its first lines read.
pub struct RecordDump {
    text: Zeroizing<Vec<u8>>,
    /// Where the format is, and the end of its line.
    format: Range<usize>,
}

impl RecordDump {
    /// Reads the file, up to its records.
    pub fn open(path: &Path) -> Result<Self, WalletError> {
        let mut file = open_regular_file(path)?;
        Ok(Self::new(super::read_whole(&mut file, path)?)?)
    }

    /// Reads the text, up to its records.
    // Core: wallet/dump.cpp CreateFromDump
    pub fn new(text: Zeroizing<Vec<u8>>) -> Result<Self, RecordDumpError> {
        let mut lines = Lines {
            text: &text,
            at: 0,
        };
        let (magic, version) = lines.next();
        if magic != MAGIC {
            return Err(RecordDumpError::Identifier(shown(magic)));
        }
        let number = std::str::from_utf8(version).ok().and_then(|text| text.parse::<u32>().ok());
        match number {
            Some(1) => {}
            Some(_) => return Err(RecordDumpError::Version(shown(version))),
            None => return Err(RecordDumpError::NoVersion(shown(version))),
        }
        let (name, format) = lines.next();
        if name != b"format" {
            return Err(RecordDumpError::Format(shown(name)));
        }
        let format = lines.at - 1 - format.len()..lines.at - 1;
        Ok(Self {
            text,
            format,
        })
    }

    /// The kind of file it was made of, as the text says.
    pub fn format(&self) -> String {
        shown(&self.text[self.format.clone()])
    }

    /// Whether Core makes a wallet of that kind.
    pub fn check_format(format: &str) -> Result<(), RecordDumpError> {
        match format {
            "bdb" | "sqlite" => Ok(()),
            _ => Err(RecordDumpError::UnknownFormat(shown(format.as_bytes()))),
        }
    }

    /// The records. The network is not in the text, so [`RawWallet::network_magic`] is `None`.
    // Core: wallet/dump.cpp CreateFromDump
    pub fn records(&self) -> Result<RawWallet, RecordDumpError> {
        let mut lines = Lines {
            text: &self.text,
            at: self.format.end + 1,
        };
        let mut records: Vec<RawRecord> = Vec::new();
        while lines.at < self.text.len() {
            let start = lines.at;
            let (key, value) = lines.next();
            if key == b"checksum" {
                let expected = unhex(value).filter(|checksum| checksum.len() == 32);
                let expected = expected.ok_or(RecordDumpError::ChecksumSize)?;
                let computed = hash256(&self.text[..start]);
                if expected.expose() != computed {
                    return Err(RecordDumpError::Checksum {
                        computed: hex(&computed),
                        expected: hex(expected.expose()),
                    });
                }
                // Of those with one key Core keeps the last, as it writes each over the one before.
                let mut later = HashSet::with_capacity(records.len());
                let kept = records.iter().rev().map(|(key, _)| later.insert(key.expose()));
                let mut kept: Vec<bool> = kept.collect();
                records.retain(|_| kept.pop().unwrap_or(true));
                return Ok(RawWallet {
                    network_magic: None,
                    records,
                });
            }
            // Core passes over a record without a value too, and stores none that is empty.
            if key.is_empty() || value.is_empty() {
                continue;
            }
            let (Some(key), Some(value)) = (unhex(key), unhex(value)) else {
                return Err(RecordDumpError::NotHex);
            };
            if records.len() == MAX_RECORDS {
                return Err(RecordDumpError::TooMany);
            }
            records.push((key, value));
        }
        Err(RecordDumpError::NoChecksum)
    }
}

struct Lines<'t> {
    text: &'t [u8],
    at: usize,
}

impl<'t> Lines<'t> {
    /// What is before the next comma, and what is after it on the line.
    fn next(&mut self) -> (&'t [u8], &'t [u8]) {
        let mut until = |end: u8| {
            let rest = self.text.get(self.at..).unwrap_or_default();
            let part = rest.split(|&byte| byte == end).next().unwrap_or_default();
            // One past the end stands for an end of the line that is not there.
            self.at = (self.at + part.len() + 1).min(self.text.len() + 1);
            part
        };
        (until(b','), until(b'\n'))
    }
}

/// The start of a text that is no secret in a dump, and may be one in another file.
fn shown(text: &[u8]) -> String {
    const MOST: usize = 40;
    if text.len() > MOST || !text.iter().all(|byte| byte.is_ascii_graphic()) {
        return "(not shown)".to_owned();
    }
    String::from_utf8_lossy(text).into_owned()
}

pub(super) fn hex(bytes: &[u8]) -> String {
    let mut text = Vec::new();
    put_hex(&mut text, bytes);
    String::from_utf8(text).expect("digits")
}

#[cfg(test)]
mod tests {
    use super::super::SecretBytes;
    use super::*;

    /// More than one chunk, with a line that is longer than a chunk.
    #[test]
    fn a_long_dump_is_written_in_pieces() {
        let mut records: Vec<_> = (0..3000u32)
            .map(|i| (SecretBytes::new(i.to_be_bytes().to_vec()), SecretBytes::new(vec![0xa5; 40])))
            .collect();
        records.push((SecretBytes::new(vec![0x0f]), SecretBytes::new(vec![0x10; CHUNK])));
        let mut expected = String::from("BITCOIN_CORE_WALLET_DUMP,1\nformat,bdb\n");
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (key, value) in &records {
            expected += &format!("{},{}\n", hex(key.expose()), hex(value.expose()));
        }
        expected += &format!("checksum,{}\n", hex(&hash256(expected.as_bytes())));
        let raw = RawWallet {
            network_magic: None,
            records,
        };
        let mut text = Vec::new();
        raw.write_dump(&mut text).unwrap();
        assert!(text == expected.as_bytes());
    }
}
