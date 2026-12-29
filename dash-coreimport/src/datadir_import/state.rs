//! The state files rdashd reads as Core writes them, carried from the source into the destination
//! (US-IMP-07, FR-IMP-04): `peers.dat`, `anchors.dat`, `banlist.json`, `mempool.dat`,
//! `fee_estimates.dat` and the onion service's key.
//!
//! They go the way of the block files: [`carry`] stages them once the source is accepted and
//! verified, before `SourceVerified`, and [`install`] moves them into place after `Placed`, which
//! no reset follows. So an import that is given up leaves none of them behind. A file its reader
//! refuses stays behind and is named in the report; it never stops the import. [`record`] keeps
//! the rows in [`STAGING`], since the start that reports can be a later one.

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use dash_network::Network;
use serde_json::{Value, json};

use super::{ImportError, ImportFs, STAGING};
use crate::keys::OnionV3Key;
use crate::netstate::{
    FormatResult, LoadError, MAX_JSON_FILE_SIZE, anchors, banlist, fee_estimates, mempool, peers,
    read_file_capped,
};
use crate::sys;

/// Where in [`STAGING`] the files wait for [`install`].
const STAGED: &str = "state-files";

/// The rows of a [`carry`], in [`STAGING`] for the report.
const STATE_FILES: &str = "state-files.json";

/// A file, its reader's size limit and what the report counts in it.
pub struct Kind {
    pub name: &'static str,
    pub limit: usize,
    pub counts: &'static str,
}

/// How many of [`Kind::counts`] a file holds, if its reader takes it.
type Count = fn(&[u8], Network) -> FormatResult<usize>;

/// The files this node reads as Core writes them.
const KINDS: [(Kind, Count); 5] = [
    (
        Kind {
            name: "peers.dat",
            limit: peers::MAX_PEERS_DAT_SIZE,
            counts: "addresses",
        },
        |bytes, network| peers::parse(bytes, network).map(|p| p.new.len() + p.tried.len()),
    ),
    (
        Kind {
            name: "anchors.dat",
            limit: anchors::MAX_ANCHORS_DAT_SIZE,
            counts: "anchors",
        },
        |bytes, network| anchors::parse(bytes, network).map(|a| a.addresses.len()),
    ),
    (
        Kind {
            name: "banlist.json",
            limit: MAX_JSON_FILE_SIZE,
            counts: "bans",
        },
        |bytes, _| banlist::parse(bytes).map(|b| b.entries.len()),
    ),
    (
        Kind {
            name: "mempool.dat",
            limit: mempool::MAX_MEMPOOL_DAT_SIZE,
            counts: "transactions",
        },
        |bytes, _| mempool::parse(bytes).map(|m| m.txs.len()),
    ),
    (
        Kind {
            name: "fee_estimates.dat",
            limit: fee_estimates::MAX_FEE_ESTIMATES_SIZE,
            counts: "blocks",
        },
        |bytes, _| {
            fee_estimates::parse(bytes)
                .map(|f| f.historical_best.saturating_sub(f.historical_first) as usize)
        },
    ),
];

/// One of the source's state files and what became of it, for the log and the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateFile {
    pub name: &'static str,
    pub outcome: Outcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Carried {
        /// How many of what the file holds; none is given for a key.
        holds: Option<(usize, &'static str)>,
    },
    /// The destination has its own onion key, which stays.
    Kept,
    /// The source's file is damaged, or the destination cannot take it.
    Failed(String),
}

impl std::fmt::Display for StateFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.outcome {
            Outcome::Carried {
                holds: Some((n, what)),
            } => write!(f, "{} carried over ({n} {what})", self.name),
            Outcome::Carried {
                holds: None,
            } => write!(f, "{} carried over", self.name),
            Outcome::Kept => write!(f, "{} not carried over: this node has its own", self.name),
            Outcome::Failed(e) => write!(f, "{} not carried over: {e}", self.name),
        }
    }
}

impl StateFile {
    fn json(&self) -> Value {
        let mut row = json!({ "file": self.name });
        match &self.outcome {
            Outcome::Carried {
                holds,
            } => {
                row["status"] = "carried".into();
                if let Some((n, what)) = holds {
                    row[*what] = json!(n);
                }
            }
            Outcome::Kept => row["status"] = "kept".into(),
            Outcome::Failed(e) => {
                row["status"] = "failed".into();
                row["reason"] = e.as_str().into();
            }
        }
        row
    }
}

pub(super) fn staged(dest: &Path) -> PathBuf {
    dest.join(STAGING).join(STAGED)
}

/// Stages the state files the network directory `source` has for `dest`, whose own they replace,
/// except for an onion key, which no import replaces. The caller holds the source's lock, if it
/// takes one. An error is a write that failed.
pub fn carry(source: &Path, dest: &Path, message_start: [u8; 4]) -> io::Result<Vec<StateFile>> {
    let to = staged(dest);
    match fs::remove_dir_all(&to) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => fs::create_dir(&to)?,
    }
    let mut files = Vec::new();
    for (kind, count) in &KINDS {
        files.extend(carry_file((source, dest), message_start, kind, |bytes, network| {
            let n = count(&bytes, network)?;
            Ok((bytes, n))
        })?);
    }
    files.extend(onion_key(source, dest)?);
    Ok(files)
}

/// Stages one more file after [`carry`]: `convert` makes the destination's bytes and their count
/// from the source's. None if the source has no such file.
pub fn carry_file(
    (source, dest): (&Path, &Path),
    message_start: [u8; 4],
    kind: &Kind,
    convert: impl FnOnce(Vec<u8>, Network) -> FormatResult<(Vec<u8>, usize)>,
) -> io::Result<Option<StateFile>> {
    let network = [Network::Mainnet, Network::Testnet, Network::Devnet, Network::Regtest]
        .into_iter()
        .find(|n| n.magic().to_le_bytes() == message_start)
        .ok_or_else(|| io::Error::other("no network has this message start"))?;
    let from = source.join(kind.name);
    let read = read_file_capped(&from, kind.limit, kind.name)
        .and_then(|bytes| Ok(convert(bytes, network)?));
    let outcome = match read {
        Err(e) if missing(&e) => return Ok(None),
        Err(e) => Outcome::Failed(e.to_string()),
        Ok((bytes, n)) => {
            write(&bytes, fs::metadata(&from)?.modified()?, &staged(dest), kind.name)?;
            Outcome::Carried {
                holds: Some((n, kind.counts)),
            }
        }
    };
    Ok(Some(StateFile {
        name: kind.name,
        outcome,
    }))
}

fn missing(e: &LoadError) -> bool {
    matches!(e, LoadError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound)
}

/// `dir/name` as `bytes`, with the source's time: fee estimates go stale by it.
fn write(bytes: &[u8], modified: SystemTime, dir: &Path, name: &str) -> io::Result<()> {
    let mut file = File::create_new(dir.join(name))?;
    file.write_all(bytes)?;
    file.set_modified(modified)?;
    file.sync_all()?;
    sys::sync_dir(dir)
}

fn onion_key(source: &Path, dest: &Path) -> io::Result<Option<StateFile>> {
    const NAME: &str = "onion_v3_private_key";
    let key = match OnionV3Key::read(&source.join(NAME)) {
        Ok(Some(key)) => key,
        Ok(None) => return Ok(None),
        Err(e) if missing(&e) => return Ok(None),
        Err(e) => {
            return Ok(Some(StateFile {
                name: NAME,
                outcome: Outcome::Failed(e.to_string()),
            }));
        }
    };
    let outcome = match OnionV3Key::read(&dest.join(NAME)) {
        Ok(Some(_)) => Outcome::Kept,
        Err(e) if !missing(&e) => Outcome::Failed(format!("this node's own is damaged: {e}")),
        // None, or an empty file, which asks for a new key.
        _ => {
            key.write(&staged(dest).join(NAME)).map_err(io::Error::other)?;
            Outcome::Carried {
                holds: None,
            }
        }
    };
    Ok(Some(StateFile {
        name: NAME,
        outcome,
    }))
}

/// Moves what [`carry`] staged into `dest`, at `Placed`; a start cut here moves the rest.
/// [`stage`](super::stage) ends with it; a start at `Placed` that stages nothing calls it itself.
pub fn install(dest: &Path, fs: &dyn ImportFs) -> Result<(), ImportError> {
    let from = staged(dest);
    if fs.metadata(&from)?.is_none() {
        return Ok(());
    }
    for file in fs.read_dir(&from)? {
        fs.rename(&file, &dest.join(file.file_name().expect("a directory's entry")))?;
    }
    fs.sync_dir(dest)?;
    fs.remove(&from)?;
    fs.sync_dir(&dest.join(STAGING))?;
    Ok(())
}

/// Writes `files` where the report reads them; the staging directory exists.
pub(super) fn record(
    dest: &Path,
    files: &[StateFile],
    fs: &dyn ImportFs,
) -> Result<(), ImportError> {
    let rows = files.iter().map(StateFile::json).collect();
    super::report::write(&dest.join(STAGING).join(STATE_FILES), &Value::Array(rows), fs)
}

/// The rows [`record`] kept, null if there are none.
pub(super) fn recorded(dest: &Path, fs: &dyn ImportFs) -> Value {
    fs.read(&dest.join(STAGING).join(STATE_FILES))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::datadir_import::OsImportFs;

    const REGTEST: [u8; 4] = [0xfc, 0xc1, 0xb7, 0xdc];
    const BANS: &[u8] = br#"{"banned_nets":[]}"#;

    fn key(fill: u8) -> Vec<u8> {
        [b"ED25519-V3:", &[fill; 85][..], b"A=="].concat()
    }

    /// A source with a ban list a minute old, a damaged `peers.dat` and an onion key, and an
    /// empty destination.
    fn dirs(home: &Path) -> [std::path::PathBuf; 2] {
        let [source, dest] = ["source", "dest"].map(|d| home.join(d));
        fs::create_dir(&source).unwrap();
        fs::create_dir(&dest).unwrap();
        fs::write(source.join("banlist.json"), BANS).unwrap();
        fs::write(source.join("peers.dat"), b"damaged").unwrap();
        fs::write(source.join("onion_v3_private_key"), key(b'A')).unwrap();
        let bans = File::options().write(true).open(source.join("banlist.json")).unwrap();
        bans.set_modified(SystemTime::now() - Duration::from_secs(60)).unwrap();
        [source, dest]
    }

    fn statuses(files: &[StateFile]) -> Vec<(&str, String)> {
        files.iter().map(|f| (f.name, f.json()["status"].as_str().unwrap().to_owned())).collect()
    }

    /// [`carry`] as `stage` runs it: into a staging directory that is there.
    fn carried(source: &Path, dest: &Path) -> Vec<StateFile> {
        fs::create_dir_all(dest.join(STAGING)).unwrap();
        carry(source, dest, REGTEST).unwrap()
    }

    #[test]
    fn a_readable_file_is_carried_with_its_time_and_a_damaged_one_is_not() {
        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        #[cfg(windows)]
        use std::os::windows::fs::symlink_file as symlink;

        let home = tempfile::tempdir().unwrap();
        let [source, dest] = dirs(home.path());
        let elsewhere = home.path().join("elsewhere");
        fs::write(&elsewhere, b"kept").unwrap();
        symlink(&elsewhere, dest.join("banlist.json")).unwrap();
        fs::write(dest.join("peers.dat"), b"the node's own").unwrap();
        let os = OsImportFs::new();
        // The second is a start after one cut before `SourceVerified`.
        for _ in 0..2 {
            let files = carried(&source, &dest);
            assert_eq!(
                statuses(&files),
                [
                    ("peers.dat", "failed".to_owned()),
                    ("banlist.json", "carried".to_owned()),
                    ("onion_v3_private_key", "carried".to_owned()),
                ]
            );
            record(&dest, &files, &os).unwrap();
            assert_eq!(recorded(&dest, &os)[1]["bans"], 0);
            assert!(!dest.join("onion_v3_private_key").exists(), "staged only");
        }
        install(&dest, &os).unwrap();
        let time = |dir: &Path| fs::metadata(dir.join("banlist.json")).unwrap().modified().unwrap();
        assert_eq!(time(&dest), time(&source));
        assert_eq!(fs::read(dest.join("banlist.json")).unwrap(), BANS);
        assert_eq!(fs::read(&elsewhere).unwrap(), b"kept", "a link is replaced, not followed");
        assert_eq!(fs::read(dest.join("peers.dat")).unwrap(), b"the node's own");
        assert_eq!(fs::read(dest.join("onion_v3_private_key")).unwrap(), key(b'A'));
        fs::write(dest.join("banlist.json"), b"written since").unwrap();
        install(&dest, &os).unwrap();
        assert_eq!(fs::read(dest.join("banlist.json")).unwrap(), b"written since");
    }

    /// A start cut between two files' moves: the next moves the other.
    #[test]
    fn a_cut_install_moves_the_rest() {
        let home = tempfile::tempdir().unwrap();
        let [source, dest] = dirs(home.path());
        carried(&source, &dest);
        fs::rename(staged(&dest).join("banlist.json"), dest.join("banlist.json")).unwrap();
        install(&dest, &OsImportFs::new()).unwrap();
        assert_eq!(fs::read(dest.join("banlist.json")).unwrap(), BANS);
        assert_eq!(fs::read(dest.join("onion_v3_private_key")).unwrap(), key(b'A'));
        assert!(!staged(&dest).exists());
    }

    #[test]
    fn the_destination_s_own_onion_key_stays() {
        let home = tempfile::tempdir().unwrap();
        let [source, dest] = dirs(home.path());
        let own = dest.join("onion_v3_private_key");
        for (bytes, status, after) in [
            (key(b'B'), "kept", key(b'B')),
            (b"damaged".to_vec(), "failed", b"damaged".to_vec()),
            // An empty file asks for a new key.
            (vec![], "carried", key(b'A')),
        ] {
            fs::write(&own, &bytes).unwrap();
            let files = carried(&source, &dest);
            assert_eq!(statuses(&files)[2], ("onion_v3_private_key", status.to_owned()));
            install(&dest, &OsImportFs::new()).unwrap();
            assert_eq!(fs::read(&own).unwrap(), after, "{status}");
        }
    }

    #[test]
    fn no_record_reads_as_null() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(recorded(home.path(), &OsImportFs::new()), Value::Null);
    }
}
