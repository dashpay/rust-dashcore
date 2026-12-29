//! `dumpwallet`'s text: the keys and scripts `importwallet` reads, and the HD section above them,
//! which it skips.
//!
//! ```text
//! # Wallet dump created by Dash Core <version>
//! # * Created on <time>
//! # * Best block at time of backup was <height> (<hash>),
//! #   mined on <time>
//!
//! # mnemonic: <words>
//! # mnemonic passphrase: <passphrase>
//!
//! # HD seed: <hex>
//!
//! # extended private masterkey: <key>
//! # extended public masterkey: <key>
//!
//! # external chain counter: <n>            for each account
//! # internal chain counter: <n>
//!
//! <WIF> <time> label=<text>|reserve=1|change=1 # addr=<address>[ hdkeypath=<path>]
//!
//! <script> <time or 0> script=1 # addr=<address>
//!
//! # End of dump
//! ```
//!
//! A dump leaves out transactions, watched scripts and locked coins. Its lines are read by
//! `importwallet`'s rules, except that a line it passes over in silence is listed, and a file that
//! contradicts itself is refused.

use zeroize::Zeroizing;

use super::crypter::{ExtKey, KeyBytes, SecretBytes, hash160, mnemonic_to_seed};
use super::record::ChainCounters;
use super::{MAX_NOTES, MAX_RECORDS};
use crate::{Hash256, hash_from_hex};

/// The networks a dump's keys can name: Core's test networks share one prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpNetwork {
    Main,
    Test,
}

impl DumpNetwork {
    const ALL: [Self; 2] = [Self::Main, Self::Test];

    // Core: kernel/chainparams.cpp base58Prefixes[SECRET_KEY]
    pub(super) fn wif_prefix(self) -> u8 {
        match self {
            Self::Main => 204,
            Self::Test => 239,
        }
    }

    // Core: kernel/chainparams.cpp base58Prefixes[PUBKEY_ADDRESS]
    fn address_prefix(self) -> u8 {
        match self {
            Self::Main => 76,
            Self::Test => 140,
        }
    }
}

/// A `dumpwallet` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalletDump {
    /// `None` when there is no key to tell it from.
    pub network: Option<DumpNetwork>,
    /// Height and hash of the wallet's last block, from the header.
    pub best_block: Option<(i32, Hash256)>,
    pub hd: Option<DumpHd>,
    pub keys: Vec<DumpKey>,
    pub scripts: Vec<DumpScript>,
    /// The first 10,000.
    pub skipped: Vec<SkippedLine>,
    /// How many more there are.
    pub more_skipped: usize,
    /// Whether it has the line that Core writes last.
    pub complete: bool,
}

/// The HD section. Its seed was checked to make the extended key beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpHd {
    pub seed: SecretBytes,
    /// Empty for a wallet whose seed is not from a phrase.
    pub mnemonic: SecretBytes,
    pub mnemonic_passphrase: SecretBytes,
    /// By account; `None` for one Core found missing.
    pub accounts: Vec<Option<ChainCounters>>,
}

impl DumpHd {
    /// Whether the phrase makes the seed; `None` without a phrase. Core writes the passphrase as
    /// it is, so one with a line break in it does not survive a dump.
    pub fn phrase_matches(&self) -> Option<bool> {
        if self.mnemonic.is_empty() {
            return None;
        }
        let seed = mnemonic_to_seed(self.mnemonic.expose(), self.mnemonic_passphrase.expose());
        Some(seed == self.seed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpKey {
    pub key: KeyBytes,
    pub compressed: bool,
    /// Unix time; 1 for a key imported without one, 0 if it does not read.
    pub created: i64,
    pub role: KeyRole,
    /// `m/44'/…`, for a key of the HD chain.
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRole {
    /// Has an address book entry with this label, which may be empty.
    Labelled(Vec<u8>),
    /// Made ahead of use, and never handed out.
    Reserve,
    Change,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpScript {
    pub line: usize,
    pub script: Vec<u8>,
    /// Unix time, 0 if unknown.
    pub created: i64,
}

/// A line that is neither blank, a comment, a key nor a script. Its text may be a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkippedLine {
    /// From 1.
    pub line: usize,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DumpError {
    #[error("not a dumpwallet file: it has no key, script or HD seed")]
    NotADump,
    #[error("line {0}: a key of another network than the ones before")]
    MixedNetworks(usize),
    #[error("line {0}: the key is not the one of the address beside it")]
    WrongAddress(usize),
    #[error("it has more keys and scripts than are read from one file")]
    TooMany,
    #[error("the HD section is damaged: {0}")]
    HdSection(&'static str),
}

/// The HD section's lines, each taken where it first appears.
#[derive(Default)]
struct HdLines<'a> {
    mnemonic: Option<&'a [u8]>,
    passphrase: Option<&'a [u8]>,
    seed: Option<&'a [u8]>,
    master: Option<&'a [u8]>,
    external: Option<u32>,
    accounts: Vec<Option<ChainCounters>>,
}

/// Reads a dump.
// Core: wallet/rpc/backup.cpp importwallet and dumpwallet
pub fn parse(text: &[u8]) -> Result<WalletDump, DumpError> {
    let mut dump = WalletDump::default();
    let mut hd = HdLines::default();
    for (index, line) in text.split(|&b| b == b'\n').enumerate() {
        let number = index + 1;
        // A dump made on Windows.
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix(b"# ") {
            dump.complete |= comment == b"End of dump";
            if let Some(block) = best_block(comment) {
                dump.best_block.get_or_insert(block);
            }
            hd.read(comment)?;
            continue;
        }
        if line[0] == b'#' {
            continue;
        }
        dump.read_line(number, line)?;
    }
    dump.hd = hd.finish()?;
    if dump.keys.is_empty() && dump.scripts.is_empty() && dump.hd.is_none() {
        return Err(DumpError::NotADump);
    }
    Ok(dump)
}

impl WalletDump {
    fn read_line(&mut self, number: usize, line: &[u8]) -> Result<(), DumpError> {
        let mut skip = |reason| {
            if self.skipped.len() == MAX_NOTES {
                self.more_skipped += 1;
                return;
            }
            self.skipped.push(SkippedLine {
                line: number,
                reason,
            });
        };
        let mut tokens = line.split(|&b| b == b' ');
        let (Some(first), Some(time)) = (tokens.next(), tokens.next()) else {
            skip("a single word");
            return Ok(());
        };
        let created = parse_time(time).unwrap_or(0);
        let full = self.keys.len() + self.scripts.len() == MAX_RECORDS;
        if let Some((network, key, compressed)) = decode_wif(first) {
            if full {
                return Err(DumpError::TooMany);
            }
            if self.network.is_some_and(|seen| seen != network) {
                return Err(DumpError::MixedNetworks(number));
            }
            self.network = Some(network);
            let mut role = KeyRole::Labelled(Vec::new());
            let mut comment = false;
            let mut path = None;
            let id = hash160(&key.public_key(compressed));
            for token in tokens {
                comment |= token.starts_with(b"#");
                if comment {
                    if let Some(address) = token.strip_prefix(b"addr=") {
                        if decode_address(address, network) != Some(id) {
                            return Err(DumpError::WrongAddress(number));
                        }
                    } else if let Some(text) = token.strip_prefix(b"hdkeypath=") {
                        path = Some(String::from_utf8_lossy(text).into_owned());
                    }
                } else if token == b"change=1" {
                    role = KeyRole::Change;
                } else if token == b"reserve=1" {
                    role = KeyRole::Reserve;
                } else if let Some(label) = token.strip_prefix(b"label=") {
                    role = KeyRole::Labelled(decode_text(label));
                }
            }
            self.keys.push(DumpKey {
                key,
                compressed,
                created,
                role,
                path,
            });
        } else if let Some(script) = unhex(first) {
            if full {
                return Err(DumpError::TooMany);
            }
            self.scripts.push(DumpScript {
                line: number,
                script: script.expose().to_vec(),
                created,
            });
        } else {
            skip("neither a key nor a script");
        }
        Ok(())
    }
}

impl<'a> HdLines<'a> {
    fn read(&mut self, comment: &'a [u8]) -> Result<(), DumpError> {
        let damaged = Err(DumpError::HdSection("a chain counter is wrong"));
        for (prefix, field) in [
            (&b"mnemonic: "[..], &mut self.mnemonic),
            (b"mnemonic passphrase: ", &mut self.passphrase),
            (b"HD seed: ", &mut self.seed),
            (b"extended private masterkey: ", &mut self.master),
        ] {
            if let Some(value) = comment.strip_prefix(prefix) {
                field.get_or_insert(value);
                return Ok(());
            }
        }
        if let Some(value) = comment.strip_prefix(b"external chain counter: ") {
            let (None, Some(count)) = (self.external, number(value)) else {
                return damaged;
            };
            self.external = Some(count);
        } else if let Some(value) = comment.strip_prefix(b"internal chain counter: ") {
            let (Some(external), Some(internal)) = (self.external.take(), number(value)) else {
                return damaged;
            };
            self.accounts.push(Some(ChainCounters {
                external,
                internal,
            }));
        } else if comment.starts_with(b"WARNING: ACCOUNT ") && comment.ends_with(b" IS MISSING!") {
            self.accounts.push(None);
        }
        Ok(())
    }

    fn finish(self) -> Result<Option<DumpHd>, DumpError> {
        if self.external.is_some() {
            return Err(DumpError::HdSection("an account has one counter"));
        }
        let bare = self.mnemonic.is_none() && self.passphrase.is_none() && self.accounts.is_empty();
        let (seed, master) = match (self.seed, self.master) {
            (None, None) if bare => return Ok(None),
            (Some(seed), Some(master)) => (seed, master),
            _ => return Err(DumpError::HdSection("the seed or its extended key is missing")),
        };
        let seed = unhex(seed).ok_or(DumpError::HdSection("the seed is not hex"))?;
        let expected = ExtKey::master(seed.expose());
        let found = decode_check(master).filter(|key| key.len() == 78);
        let same = expected.zip(found).is_some_and(|(master, found)| {
            let found = found.expose();
            found[13..45] == *master.chain_code.expose()
                && found[45] == 0
                && found[46..] == *master.key.expose()
        });
        if !same {
            return Err(DumpError::HdSection("the seed does not make the extended key"));
        }
        Ok(Some(DumpHd {
            seed,
            mnemonic: self.mnemonic.unwrap_or_default().into(),
            mnemonic_passphrase: self.passphrase.unwrap_or_default().into(),
            accounts: self.accounts,
        }))
    }
}

/// Digits alone: Rust would take a sign.
fn number(text: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(text).ok()?;
    text.bytes().all(|b| b.is_ascii_digit()).then(|| text.parse().ok())?
}

/// `* Best block at time of backup was <height> (<hash>),`
fn best_block(comment: &[u8]) -> Option<(i32, Hash256)> {
    let rest = std::str::from_utf8(comment).ok()?;
    let rest = rest.strip_prefix("* Best block at time of backup was ")?.strip_suffix("),")?;
    let (height, hash) = rest.split_once(" (")?;
    Some((height.parse().ok()?, hash_from_hex(hash)?))
}

/// Base58Check. Decoding takes quadratic time, so nothing longer than an extended key is tried.
pub(super) fn decode_check(text: &[u8]) -> Option<SecretBytes> {
    const MAX: usize = 112;
    let text = std::str::from_utf8(text).ok().filter(|text| text.len() <= MAX)?;
    base58ck::decode_check(text).ok().map(SecretBytes::new)
}

// Core: key_io.cpp DecodeSecret
fn decode_wif(text: &[u8]) -> Option<(DumpNetwork, KeyBytes, bool)> {
    let data = decode_check(text)?;
    let (&prefix, data) = data.expose().split_first()?;
    let network = DumpNetwork::ALL.into_iter().find(|n| n.wif_prefix() == prefix)?;
    let (key, compressed) = match data {
        [key @ .., 1] if data.len() == 33 => (key, true),
        _ => (data, false),
    };
    Some((network, KeyBytes::new(key)?, compressed))
}

fn decode_address(text: &[u8], network: DumpNetwork) -> Option<[u8; 20]> {
    let data = decode_check(text)?;
    let (&prefix, id) = data.expose().split_first()?;
    (prefix == network.address_prefix()).then(|| id.try_into().ok())?
}

/// Core's `IsHex` and `ParseHex`.
pub(super) fn unhex(text: &[u8]) -> Option<SecretBytes> {
    let (pairs, rest) = text.as_chunks::<2>();
    if pairs.is_empty() || !rest.is_empty() {
        return None;
    }
    let digit = |b: u8| char::from(b).to_digit(16).map(|n| n as u8);
    let mut out = Zeroizing::new(Vec::with_capacity(pairs.len()));
    for [high, low] in pairs {
        out.push(digit(*high)? << 4 | digit(*low)?);
    }
    Some(out.as_slice().into())
}

/// Core's `DecodeDumpString`: `%xx` for a byte, and its arithmetic for digits that are not hex.
fn decode_text(text: &[u8]) -> Vec<u8> {
    // On a signed `char`, as in Core on every platform it is released for but ARM.
    let digit = |b: u8| {
        let c = i32::from(b as i8);
        (c >> 6) * 9 + ((c - i32::from(b'0')) & 15)
    };
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&first, tail)) = rest.split_first() {
        if let (b'%', [high, low, tail @ ..]) = (first, tail) {
            out.push((digit(*high) << 4 | digit(*low)) as u8);
            rest = tail;
        } else {
            out.push(first);
            rest = tail;
        }
    }
    out
}

/// Unix time of `YYYY-MM-DDThh:mm:ssZ`, if there is such a time since 1970.
// Core: wallet/rpc/util.cpp ParseISO8601DateTime, for what FormatISO8601DateTime writes. It too has
// no time for a date that does not exist or is before 1970; what else it takes is unknown here,
// which scans from further back.
pub fn parse_time(text: &[u8]) -> Option<i64> {
    let text: &[u8; 20] = text.try_into().ok()?;
    if [4, 7, 10, 13, 16, 19].map(|i| text[i]) != *b"--T::Z" {
        return None;
    }
    let field = |at: std::ops::Range<usize>| number(&text[at]).map(i64::from);
    let (year, month, day) = (field(0..4)?, field(5..7)?, field(8..10)?);
    let (hour, minute, second) = (field(11..13)?, field(14..16)?, field(17..19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 => 28 + i64::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if year < 1970 || !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 59
    {
        return None;
    }
    // Days since 1970 in the Gregorian calendar, with years that start in March.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    Some(((days * 24 + hour) * 60 + minute) * 60 + second)
}
