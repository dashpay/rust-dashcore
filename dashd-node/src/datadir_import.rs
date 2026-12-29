//! `-importcoredatadir` (CH6a): a Dash Core data directory's block files staged into an empty
//! destination under [`dash_coreimport::datadir_import`]'s journal, then rdashd's reindex of
//! them, or with `-importmode=fast` (CH6b) the source's databases transcoded in place of the
//! reindex. A start runs this or CH5-4b's in-place import ([`crate::core_import`]), never both
//! (DEC-1620): [`check_destination`] in `init_config`, [`prepare`] (P0 to P3) before step 6 reads
//! the state files it carries, [`ImportStart::arm`] (P4) at the load, P5 in the slot after
//! startup's ABC.

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use dash_args::args::check_data_dir_option;
use dash_args::init::init_error_text;
use dash_args::paths::{DASH_CONF_FILENAME, DASH_SETTINGS_FILENAME, is_absolute};
use dash_args::settings::parse_settings;
use dash_args::{ArgsManager, SettingsValue};
use dash_consensus::primitives::BlockHash;
#[cfg(any(test, feature = "test-hooks"))]
use dash_coreimport::datadir_import::FileMetadata;
use dash_coreimport::datadir_import::{
    self as driver, ImportError, ImportFs, ImportKind, ImportOptions, JOURNAL, Journal, Kind,
    OsImportFs, Phase, PlacementPolicy, ReindexArm, ReindexError, ReportedStatus, STAGING,
    SourceGuard, SourceMode, StageSource, StartOutcome, StateFile, TipRelation,
};
use dash_coreimport::netstate::{
    FormatError, LoadError, MAX_JSON_FILE_SIZE, read_file_capped, sporks,
};
use dash_coreimport::regtest_import;
use dash_coreimport::source::{self, Refusal, SourceInspection};
use dash_coreimport::source_report::SourceReport;
use dash_evo::spork::SporkStore;
use dash_p2p_core::Spork;
use dash_params::ChainSetup;
use dash_types::codec::BaseCodec as _;
use dashd_chainstate::chain::ChainHandle;
use dashd_chainstate::evo::node::{node_codec, node_net_info};
use dashd_chainstate::import;
use dashd_chainstate::recovery::RequestReindexError;
use dashd_masternode::sporks::file;
use dashd_store::KvEngine;
use dashd_store::flatfile::FlatFs;

use crate::chain::AfterAbc;
use crate::chainstate::{OpenError, Opening};
use crate::datadir::{self, DirLock};
use crate::error::InitFailure;
use crate::fast_import::{self, FastImportError, Watch};
use crate::init::support::{Support, support};
use crate::logging::Logger;
use crate::shutdown::ShutdownState;

/// The import's options as the arguments give them (h3: none of them without the directory).
pub(crate) struct Request {
    pub(crate) datadir: PathBuf,
    pub(crate) options: ImportOptions,
    /// The source report's file, given exactly with `-importmode=fast`.
    pub(crate) report: Option<PathBuf>,
}

const OPTIONS: [&str; 4] =
    ["-importmode", "-importsource", "-importplacement", "-importsourcereport"];

/// Whether `-importcoredatadir` is given (and not negated).
pub(crate) fn flag_set(args: &ArgsManager) -> bool {
    args.is_arg_set("-importcoredatadir") && !args.is_arg_negated("-importcoredatadir")
}

/// `-importcoredatadir` and its options, checked before anything is read or written: `None`
/// without it. `-importmode=fast` needs `-importsourcereport`, and `-importplacement=hardlink`
/// needs `-importsource=lock`.
pub(crate) fn request(args: &ArgsManager) -> Result<Option<Request>, InitFailure> {
    let set = |name: &str| args.is_arg_set(name) && !args.is_arg_negated(name);
    if !flag_set(args) {
        if let Some(name) = OPTIONS.iter().find(|name| set(name)) {
            return Err(InitFailure::Error(format!("{name} requires -importcoredatadir.")));
        }
        return Ok(None);
    }
    let dir = args.get_arg("-importcoredatadir", "")?;
    if dir.is_empty() {
        return Err(InitFailure::Error("-importcoredatadir requires a directory.".into()));
    }
    let kind =
        choose(args, "-importmode", [("safe", ImportKind::Safe), ("fast", ImportKind::Fast)])?;
    let report = match set("-importsourcereport") {
        true => Some(PathBuf::from(args.get_arg("-importsourcereport", "")?)),
        false => None,
    };
    if report.is_some() != (kind == ImportKind::Fast) {
        let text = "-importmode=fast and -importsourcereport=<file> require each other.";
        return Err(InitFailure::Error(text.into()));
    }
    let mode = choose(
        args,
        "-importsource",
        [("lock", SourceMode::Lock), ("snapshot", SourceMode::Snapshot)],
    )?;
    let placement = choose(
        args,
        "-importplacement",
        [("reflink", PlacementPolicy::Reflink), ("hardlink", PlacementPolicy::Hardlink)],
    )?;
    let options = ImportOptions {
        kind,
        mode,
        placement,
    };
    options.validate().map_err(|e| InitFailure::Error(failed(&e)))?;
    Ok(Some(Request {
        datadir: PathBuf::from(dir),
        options,
        report,
    }))
}

/// The value of `name` among `choices`, the first its default.
fn choose<T: Copy, const N: usize>(
    args: &ArgsManager,
    name: &str,
    choices: [(&str, T); N],
) -> Result<T, InitFailure> {
    let v = args.get_arg(name, choices[0].0)?;
    choices
        .iter()
        .find(|(n, _)| *n == v)
        .map(|(_, t)| *t)
        .ok_or_else(|| InitFailure::Error(format!("Unknown {name} value {v}.")))
}

fn failed(e: &dyn std::fmt::Display) -> String {
    format!("Core datadir import: {e}")
}

/// The size cap of a source report. A masternode's entry is below 4 KiB of it, so this holds
/// 16,000 of them, five times mainnet's.
const MAX_SOURCE_REPORT: usize = 64 << 20;

/// The source report a fast import checks its result against; `None` for a safe one.
fn source_report(request: &Request) -> Result<Option<SourceReport>, String> {
    let Some(path) = &request.report else {
        return Ok(None);
    };
    let named = |e: &dyn std::fmt::Display| failed(&format!("{}: {e}", path.display()));
    let bytes =
        read_file_capped(path, MAX_SOURCE_REPORT, "source report").map_err(|e| match e {
            LoadError::Io {
                source,
                ..
            } => named(&source),
            LoadError::Format(e) => named(&e),
        })?;
    let report = SourceReport::parse(&bytes).map_err(|e| named(&e))?;
    report.check_release().map_err(|e| named(&e))?;
    Ok(Some(report))
}

/// The network directory's name under the base data directory: none on mainnet.
fn subdir(args: &ArgsManager) -> Result<Option<String>, InitFailure> {
    let (base, net) = (args.get_data_dir_base()?, args.get_data_dir_net()?);
    let rel = net.strip_prefix(&base).map_err(|_| {
        InitFailure::Error(failed(&"the network directory is not under the data directory"))
    })?;
    Ok((!rel.as_os_str().is_empty()).then(|| rel.to_string_lossy().into_owned()))
}

/// The options of a journal whose import goes on without its source, unless it links to it: one at
/// `ReindexArmed`, or a fast import's at `Placed`, which has its own copies of the databases.
fn past_source(journal: &Journal) -> Option<ImportOptions> {
    let intent = journal.intent()?;
    let past = match journal.last()? {
        Phase::ReindexArmed => true,
        Phase::Placed => intent.kind == ImportKind::Fast,
        _ => false,
    };
    past.then_some(ImportOptions {
        kind: intent.kind,
        mode: intent.mode,
        placement: intent.placement,
    })
}

/// `path` made absolute, its longest existing prefix canonical and the rest appended, as the
/// library's `canonical_existing` resolves it; a dangling symlink on the way resolves through
/// its target.
fn resolve(path: &Path, fs: &dyn ImportFs) -> Result<PathBuf, ImportError> {
    let mut path = std::path::absolute(path)?;
    'start: for _ in 0..40 {
        let (mut cur, mut rest) = (path.clone(), Vec::new());
        loop {
            if fs.metadata(&cur)?.is_some() {
                match fs.canonicalize(&cur) {
                    Ok(mut out) => {
                        out.extend(rest.iter().rev());
                        return Ok(out);
                    }
                    Err(e) => {
                        let target = std::fs::read_link(&cur).map_err(|_| e)?;
                        path = cur.parent().unwrap_or(Path::new("/")).join(target);
                        path.extend(rest.iter().rev());
                        continue 'start;
                    }
                }
            }
            match (cur.parent(), cur.file_name()) {
                (Some(parent), Some(name)) => {
                    rest.push(name.to_owned());
                    cur = parent.to_owned();
                }
                _ => return Ok(path),
            }
        }
    }
    Err(std::io::Error::other("too many levels of symbolic links").into())
}

/// A flag-set start that [`past_source`] answers names the recorded `-importcoredatadir`, compared by path only
/// ([`resolve`]): the source itself is not read, so one that is gone still matches. Another path
/// is `ImportInProgress`.
fn same_datadir(given: &Path, journal: &Journal, fs: &dyn ImportFs) -> Result<(), ImportError> {
    let recorded = &journal.intent().expect("a later phase follows Intent").datadir;
    let given = resolve(given, fs)?;
    if given != *recorded {
        return Err(ImportError::ImportInProgress(recorded.clone()));
    }
    Ok(())
}

/// h4's answer at `Reported`: "already imported", or the stored mismatch's error line.
fn reported(journal: &Journal) -> ImportError {
    match journal.reported() {
        Some(ReportedStatus::Mismatch) => ImportError::TipMismatch {
            report: driver::report_path(journal),
        },
        status => ImportError::AlreadyImported {
            source_dir: journal.intent().map(|i| i.datadir.clone()).unwrap_or_default(),
            status: status.unwrap_or(ReportedStatus::Complete).as_str().into(),
        },
    }
}

/// Logs [`reported`]'s line.
fn log_reported(e: &ImportError, logger: &Logger) {
    let error = if matches!(e, ImportError::TipMismatch { .. }) {
        "Error: "
    } else {
        ""
    };
    logger.log_printf(&format!("{error}Core datadir import: {e}\n"));
}

/// Whether the destination's import is below `ReindexArmed`, or has no journal yet.
pub(crate) fn fresh(args: &ArgsManager) -> Result<bool, InitFailure> {
    let path = args.get_data_dir_net()?.join(STAGING).join(JOURNAL);
    let fs = OsImportFs::new();
    let journal = fs.metadata(&path).ok().flatten().and_then(|_| Journal::open(&path, &fs).ok());
    Ok(journal.and_then(|j| j.last()).is_none_or(|l| l < Phase::ReindexArmed))
}

/// The source's `dash.conf` while init reads it in place of the data directory's.
pub(crate) struct SourceConf {
    path: PathBuf,
    bytes: Vec<u8>,
    datadir: PathBuf,
}

/// The extension of a configuration file's copy until it is whole.
const TEMP: &str = "import";

/// Whether `name`, in lower case, is that of a file or directory that this node makes in a
/// network's directory, or for which it refuses one: at the import, or as Core's at each start.
fn is_node_entry(name: &str) -> bool {
    const PREFIXES: [&str; 6] = [
        DASH_SETTINGS_FILENAME,
        regtest_import::JOURNAL,
        regtest_import::BACKUP_PREFIX,
        "dkgdb",
        "quorumdb",
        "recsigdb",
    ];
    [STAGING, "blocks", "evodb", "llmq"].contains(&name)
        || driver::STORE_DIRS.contains(&name)
        || PREFIXES.iter().any(|own| name.starts_with(own))
}

/// Whether a source's `settings` may name `name`: a `.json` file right in the network's directory
/// that the node uses for nothing else, since each settings write replaces it. Only plain names,
/// so that no file system takes one for another.
fn is_settings_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let plain = |c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-');
    name.is_empty()
        || name == DASH_SETTINGS_FILENAME
        || name.strip_suffix(".json").is_some_and(|stem| {
            !stem.is_empty()
                && stem.bytes().all(plain)
                && !["banlist", "import-report"].contains(&stem)
                && !is_node_entry(&name)
        })
}

impl SourceConf {
    /// Has init read the source's `dash.conf` when the data directory has none, and the files it
    /// includes by a relative path that the data directory lacks; [`Self::copy`] then puts them
    /// there, so every later start reads the copies. Only `-importcoredatadir` on the
    /// command line counts, and a `-conf` of the user's wins.
    pub(crate) fn read(args: &ArgsManager) -> Result<Option<Self>, InitFailure> {
        let source = args.get_arg("-importcoredatadir", "")?;
        if !flag_set(args)
            || source.is_empty()
            || args.is_arg_set("-conf")
            || !check_data_dir_option(args)?
        {
            return Ok(None);
        }
        let datadir = args.get_data_dir_base()?;
        let from = Path::new(&source).join(DASH_CONF_FILENAME);
        let own = datadir.join(DASH_CONF_FILENAME);
        if own.symlink_metadata().is_ok() {
            if from.exists() {
                let line =
                    format!("{} is there, so {} stays unread", own.display(), from.display());
                args.log_printf(&format!("{}\n", failed(&line)));
            }
            return Ok(None);
        }
        match dashd_store::flatfile::canonicalize(&from).and_then(|path| {
            let bytes = read_config(&path, DASH_CONF_FILENAME)?;
            // An argument's path needs a drive on Windows, and a network drive's canonical path is
            // that of its share.
            match is_absolute(&path) {
                true => Ok((bytes, path)),
                false => Ok((bytes, std::path::absolute(&from)?)),
            }
        }) {
            Ok((bytes, path)) => {
                args.soft_set_arg("-conf", &path.to_string_lossy());
                let dir = std::path::absolute(&source)
                    .map_err(|e| InitFailure::Error(failed(&format!("{source}: {e}"))))?;
                args.set_include_source(&dir);
                Ok(Some(Self {
                    path,
                    bytes,
                    datadir,
                }))
            }
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                Ok(None)
            }
            Err(e) => Err(InitFailure::Error(failed(&format!("{}: {e}", from.display())))),
        }
    }

    /// Refuses a file that sets `datadir`, in itself or in one it includes: the node would run in
    /// that directory, and never read the copy. So with `settings` for a file that is not one
    /// ([`is_settings_name`]). Both whatever network they are for, since a later start can be on
    /// that one. And with an included file whose copy would have a place that [`is_node_entry`] keeps free,
    /// or that of the settings file.
    pub(crate) fn check(&self, args: &ArgsManager) -> Result<(), String> {
        let (path, datadir) = (self.path.display(), self.datadir.display());
        let without = |sets: &str| {
            let line = format!("{path} sets {sets}. Copy it to {datadir} without that line.");
            Err(failed(&line))
        };
        if args.get_data_dir_base().map_err(|e| e.0)? != self.datadir
            || args.lock_settings(|s| {
                !s.command_line_options.contains_key("datadir")
                    && s.ro_config.values().any(|c| c.contains_key("datadir"))
            })
        {
            return without("datadir");
        }
        let is_ok = |value: &SettingsValue| match value {
            SettingsValue::Str(name) => is_settings_name(name),
            value => *value == SettingsValue::Bool(false),
        };
        if !args.lock_settings(|s| {
            s.ro_config.values().filter_map(|c| c.get("settings")).flatten().all(is_ok)
        }) {
            return without("settings to a file that the node may not replace");
        }
        let settings = args.get_settings_path(false, false).map_err(|e| e.0)?;
        let temp = args.get_settings_path(true, false).map_err(|e| e.0)?;
        // On Windows and macOS two spellings are one file.
        let folded = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
        let files: Vec<_> = [settings, temp].iter().flatten().map(|path| folded(path)).collect();
        let taken = |name: &str| {
            let own = folded(&self.datadir.join(name));
            files.contains(&own)
                || own.extension().is_some_and(|e| e == TEMP)
                || folded(Path::new(name)).iter().any(|part| is_node_entry(&part.to_string_lossy()))
        };
        match args.source_includes().iter().find(|include| taken(&include.name)) {
            Some(include) => without(&format!("includeconf={}", include.name)),
            None => Ok(()),
        }
    }

    /// `dash.conf` last: without it, a start that was stopped here takes the source's again.
    pub(crate) fn copy(&self, args: &ArgsManager) -> Result<(), InitFailure> {
        let conf = self.datadir.join(DASH_CONF_FILENAME);
        for include in args.source_includes() {
            let own = self.datadir.join(&include.name);
            // It can include itself.
            if own == conf {
                continue;
            }
            if let Ok(there) = own.symlink_metadata() {
                // One file can be included twice.
                let is_copy = there.is_file()
                    && there.len() == include.bytes.len() as u64
                    && std::fs::read(&own).is_ok_and(|bytes| bytes == include.bytes);
                if is_copy {
                    continue;
                }
                let line = format!("{} is there already", own.display());
                return Err(InitFailure::Error(failed(&line)));
            }
            self.copy_file(args, &include.path, &include.bytes, Path::new(&include.name))?;
        }
        self.copy_file(args, &self.path, &self.bytes, Path::new(DASH_CONF_FILENAME))
    }

    /// Writes `bytes`, those of `from`, to `name` in the data directory. They can hold passwords,
    /// so only this user may read the copy, whatever the source's mode is.
    fn copy_file(
        &self,
        args: &ArgsManager,
        from: &Path,
        bytes: &[u8],
        name: &Path,
    ) -> Result<(), InitFailure> {
        let own = self.datadir.join(name);
        let write = || {
            let dir = own.parent().unwrap_or(&self.datadir);
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(dir)?;
            let mut temp = own.clone().into_os_string();
            temp.push(format!(".{TEMP}"));
            let temp = PathBuf::from(temp);
            match std::fs::remove_file(&temp) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut options = File::options();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&temp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&temp, &own)?;
            OsImportFs::new().sync_dir(dir)
        };
        write().map_err(|e| InitFailure::Error(failed(&format!("{}: {e}", own.display()))))?;
        let line = failed(&format!("copied {} to {}", from.display(), own.display()));
        args.log_printf(&format!("{line}\n"));
        Ok(())
    }
}

/// One of the source's configuration files: a regular one, of a bounded size.
fn read_config(path: &Path, what: &'static str) -> std::io::Result<Vec<u8>> {
    read_file_capped(path, MAX_JSON_FILE_SIZE, what).map_err(|e| match e {
        LoadError::Io {
            source,
            ..
        } => source,
        LoadError::Format(e) => std::io::Error::other(e),
    })
}

/// Takes the settings of the source's `settings.json` that this node implements into its own, at
/// the first start of an import: later ones find a journal. The others are logged by name, among
/// them the list of wallets to load, whose files the import does not copy, and `settings`, which
/// would have the write go to any file. A setting beats every config file, so with a config of the
/// node's own (`own_conf`) those it sets are left too.
pub(crate) fn take_settings(args: &ArgsManager, own_conf: bool) -> Result<(), InitFailure> {
    // Step 2 reports the import's options without their directory.
    if !flag_set(args) {
        return Ok(());
    }
    let Some(request) = request(args)? else {
        return Ok(());
    };
    let (Some(own), net) = (args.get_settings_path(false, false)?, args.get_data_dir_net()?) else {
        return Ok(());
    };
    let Ok(name) = own.strip_prefix(&net) else {
        return Ok(());
    };
    if net.join(STAGING).join(JOURNAL).exists() {
        return Ok(());
    }
    let from = source_dir(&request.datadir, subdir(args)?.as_deref(), &OsImportFs::new())
        .map_err(|e| InitFailure::Error(failed(&e)))?
        .join(name);
    let err =
        |e: &dyn std::fmt::Display| InitFailure::Error(failed(&format!("{}: {e}", from.display())));
    let bytes = match read_config(&from, "settings.json") {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(err(&e)),
        // Core removes an empty one and goes on.
        Ok(bytes) if bytes.is_empty() => return Ok(()),
        Ok(bytes) => bytes,
    };
    let entries = parse_settings(&bytes, &from).map_err(|details| {
        InitFailure::Error(init_error_text("Settings file could not be read", &details))
    })?;
    let chain = args.get_chain_name()?;
    let configured = |key: &str| {
        own_conf
            && args.lock_settings(|s| {
                let sections = ["", chain.as_str()];
                sections
                    .iter()
                    .any(|name| s.ro_config.get(*name).is_some_and(|c| c.contains_key(key)))
            })
    };
    let (taken, left): (Vec<_>, Vec<_>) =
        entries.into_iter().filter(|(key, _)| key != "_warning_").partition(|(key, _)| {
            !["wallet", "settings"].contains(&key.as_str())
                && support(args, &format!("-{key}")) == Some(Support::Implemented)
                && !configured(key)
        });
    let names = |entries: &[(String, SettingsValue)]| {
        let names: Vec<_> = entries.iter().map(|(key, _)| key.as_str()).collect();
        if names.is_empty() {
            "none".to_owned()
        } else {
            names.join(", ")
        }
    };
    let line =
        format!("settings of {}: took {}; left {}", from.display(), names(&taken), names(&left));
    // An entry this node already has stays.
    args.lock_settings(|s| {
        for (key, value) in taken {
            s.rw_settings.entry(key).or_insert(value);
        }
    });
    let mut errors = Vec::new();
    if !args.write_settings_file(Some(&mut errors), false)? {
        return Err(err(&errors.join("; ")));
    }
    args.log_printf(&format!("{}\n", failed(&line)));
    Ok(())
}

/// Core's `sporks.dat` in rdashd's own format. Core loads it on a `-reindex` start too, but none
/// of its other caches (`fLoadCacheFiles`), so the import leaves those behind.
// Core: init.cpp:1964, :2244-2263 at v24.0.7
fn carry_sporks(
    dirs: (&Path, &Path),
    message_start: [u8; 4],
) -> std::io::Result<Option<StateFile>> {
    const WHAT: Kind = Kind {
        name: file::FILE_NAME,
        limit: sporks::MAX_SPORKS_DAT_SIZE,
        counts: "sporks",
    };
    let spork = |m: &sporks::SporkMessage| {
        let mut bytes = Vec::new();
        bytes.extend(m.id.to_le_bytes());
        bytes.extend(m.value.to_le_bytes());
        bytes.extend(m.time_signed.to_le_bytes());
        // At most 65 bytes: one compact-size byte.
        bytes.push(m.signature.len() as u8);
        bytes.extend(&m.signature);
        Spork::decode(&mut &bytes[..]).map_err(|_| FormatError::Corrupt {
            what: WHAT.name,
            reason: "a spork does not decode",
        })
    };
    driver::carry_file(dirs, message_start, &WHAT, |bytes, network| {
        let loaded = sporks::parse(&bytes, network)?;
        if let Some(e) = loaded.discarded {
            return Err(e);
        }
        let by_hash = loaded.value.by_hash.values().map(spork).collect::<Result<_, _>>()?;
        let active = loaded.value.active.values().map(spork).collect::<Result<_, _>>()?;
        let store = SporkStore::restore(by_hash, active);
        Ok((file::encode(&store, message_start), store.active().count()))
    })
}

/// Whether the network directory `net` holds an import's journal below `Reported`, or one that
/// cannot be read. Nothing is written.
pub(crate) fn unfinished(net: &Path) -> bool {
    let path = net.join(STAGING).join(JOURNAL);
    let fs = OsImportFs::new();
    path.exists() && Journal::open(&path, &fs).ok().and_then(|j| j.last()) != Some(Phase::Reported)
}

/// `init_config`'s check with `-importcoredatadir` given, before anything is written to
/// `dest_net`: the options, then the destination, read only and with no lock. A destination
/// holding blocks, a store, a Core directory's sign, CH5-4b's journal or backup, or another
/// import is `DestinationNotEmpty`. A journal that is [`past_source`] outside hardlink mode needs
/// no source (§2.3).
pub(crate) fn check_destination(args: &ArgsManager, dest_net: &Path) -> Result<(), String> {
    let text = |e| match e {
        InitFailure::Error(e) | InitFailure::Exception(e) => e,
        InitFailure::Reported => String::new(),
    };
    let Some(request) = request(args).map_err(text)? else {
        return Ok(());
    };
    let not_empty = |path: PathBuf| failed(&ImportError::DestinationNotEmpty(path));
    if datadir::probe_core_data_dir(dest_net).is_some() {
        return Err(not_empty(dest_net.to_owned()));
    }
    if let Ok(entries) = std::fs::read_dir(dest_net) {
        for entry in entries {
            let path = entry.map_err(|e| failed(&e))?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name == regtest_import::JOURNAL || name.starts_with(regtest_import::BACKUP_PREFIX) {
                return Err(not_empty(path));
            }
        }
    }
    let fs = OsImportFs::new();
    let journal_path = dest_net.join(STAGING).join(JOURNAL);
    if fs.metadata(&journal_path).map_err(|e| failed(&e))?.is_some() {
        let journal = Journal::open(&journal_path, &fs).map_err(|e| failed(&e))?;
        let at_reported = journal.last() == Some(Phase::Reported)
            && same_datadir(&request.datadir, &journal, &fs).is_ok();
        if at_reported {
            return driver::check_destination_layout(dest_net, &fs).map_err(|e| failed(&e));
        }
        if past_source(&journal).is_some_and(|o| o.placement != PlacementPolicy::Hardlink) {
            same_datadir(&request.datadir, &journal, &fs).map_err(|e| failed(&e))?;
            if journal.last() == Some(Phase::Placed) {
                source_report(&request)?;
            }
            return driver::check_destination_layout(dest_net, &fs).map_err(|e| failed(&e));
        }
    }
    source_report(&request)?;
    let subdir = subdir(args).map_err(text)?;
    let source = source_dir(&request.datadir, subdir.as_deref(), &fs).map_err(|e| failed(&e))?;
    driver::preflight_destination(dest_net, &source, &fs).map(drop).map_err(|e| failed(&e))
}

/// The source network dir of `datadir` ([`driver::source_net_dir`]); one that does not exist is
/// refused by [`wrong_network`].
fn source_dir(
    datadir: &Path,
    subdir: Option<&str>,
    fs: &dyn ImportFs,
) -> Result<PathBuf, ImportError> {
    let net = driver::source_net_dir(datadir, subdir, fs)?;
    match fs.canonicalize(&net) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(wrong_network(datadir, subdir, &net, "does not exist", fs))
        }
        _ => Ok(net),
    }
}

/// The refusal of a source network dir `net` that is missing or holds no `blocks/`: the path
/// checked, the network dir expected, and the network dirs `datadir` holds, by name only.
fn wrong_network(
    datadir: &Path,
    subdir: Option<&str>,
    net: &Path,
    state: &str,
    fs: &dyn ImportFs,
) -> ImportError {
    let shown = |p: &Path| resolve(p, fs).unwrap_or_else(|_| p.to_owned());
    let expected =
        subdir.map_or("the directory itself (mainnet)".into(), |s| format!("its {s}/ subdir"));
    let label = |p: &PathBuf| {
        let name = p.file_name()?.to_str()?;
        let label = match name {
            "blocks" => "blocks/ (mainnet)".to_owned(),
            "testnet3" | "regtest" => format!("{name}/"),
            _ if name.starts_with("devnet-") => format!("{name}/"),
            _ => return None,
        };
        let m = fs.metadata(&fs.canonicalize(p).ok()?).ok()??;
        m.is_dir.then_some(label)
    };
    let found: Vec<String> =
        fs.read_dir(datadir).unwrap_or_default().iter().filter_map(label).collect();
    let found = if found.is_empty() {
        "none".to_owned()
    } else {
        found.join(", ")
    };
    ImportError::InvalidOptions(format!(
        "the source network dir {} {state}: -importcoredatadir={} needs blocks/ in {expected}; \
         network dirs found there: {found}",
        shown(net).display(),
        shown(datadir).display()
    ))
}

/// The source's lock, held from P0 until `SourceVerified` is durable, or in hardlink mode
/// until `Reported` is.
#[derive(Clone, Default)]
pub(crate) struct SourceLock(Arc<Mutex<Option<DirLock>>>);

impl SourceLock {
    fn take(dir: &Path) -> Result<SourceLock, ImportError> {
        match datadir::lock_existing(dir, datadir::LOCK_FILENAME) {
            Ok(Some(lock)) => Ok(SourceLock(Arc::new(Mutex::new(Some(lock))))),
            Ok(None) => Err(ImportError::LockUnavailable),
            Err(_) => Err(ImportError::InvalidOptions(format!(
                "Cannot obtain a lock on data directory {}. Dash Core is probably already running.",
                dir.to_string_lossy()
            ))),
        }
    }

    fn drop_lock(&self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
    }
}

impl SourceGuard for SourceLock {
    fn release(&self) -> Result<(), ImportError> {
        self.drop_lock();
        Ok(())
    }
}

/// The source of a start at P0, inspected under its lock when `stage` asks.
struct Inspect<'a> {
    logger: &'a Logger,
    shutdown: &'a ShutdownState,
    net_dir: PathBuf,
    dest: &'a Path,
    chain: &'a ChainSetup,
    /// A fast import's.
    report: Option<&'a SourceReport>,
    done: std::cell::OnceCell<SourceInspection>,
}

impl StageSource for Inspect<'_> {
    fn net_dir(&self) -> &Path {
        &self.net_dir
    }

    fn inspection(&self) -> Result<&SourceInspection, ImportError> {
        if let Some(done) = self.done.get() {
            return Ok(done);
        }
        let genesis = dashd_chainstate::chain::genesis_block(self.chain).hash();
        let magic = self.chain.message_start;
        let inspected =
            source::inspect_with(&self.net_dir, magic, *genesis.as_bytes(), |read, of| {
                if passed_a_tenth(read as u64, of as u64) {
                    self.logger.log_printf(&format!(
                        "Core datadir import: checked {read} of the source's {of} block files\n"
                    ));
                }
                !self.shutdown.shutdown_requested()
            })
            .map_err(|e| match e {
                dash_coreimport::Error::Io {
                    source,
                    ..
                } if source.kind() == std::io::ErrorKind::Interrupted => source.into(),
                e => ImportError::InvalidOptions(format!("cannot read the source: {e}")),
            })?;
        if let Some(refusal) = inspected.refusal() {
            return Err(ImportError::InvalidOptions(refusal_text(&refusal)));
        }
        if let Some(report) = self.report {
            fast_import::check_source(&self.net_dir, report, self.chain)
                .map_err(|e| ImportError::InvalidOptions(e.to_string()))?;
        }
        Ok(self.done.get_or_init(|| inspected))
    }

    fn carry(&self) -> Result<Option<Vec<StateFile>>, ImportError> {
        let dirs = (&*self.net_dir, self.dest);
        let mut files = driver::carry(dirs.0, dirs.1, self.chain.message_start)?;
        files.extend(carry_sporks(dirs, self.chain.message_start)?);
        for file in &files {
            self.logger.log_printf(&format!("Core datadir import: {file}\n"));
        }
        Ok(Some(files))
    }
}

/// Whether the `at`th of `of` steps completes a tenth of them.
fn passed_a_tenth(at: u64, of: u64) -> bool {
    at * 10 / of != (at - 1) * 10 / of
}

/// The text of a source CH6a refuses (plan §2.1).
fn refusal_text(refusal: &Refusal) -> String {
    match refusal {
        Refusal::Pruned => {
            "the source is pruned; a pruned data directory cannot be imported".into()
        }
        Refusal::Gap(n) => format!("the source's block files have a gap at blk{n:05}.dat"),
        Refusal::NoGenesisFile => "the source has no blk00000.dat".into(),
        Refusal::WrongGenesis => "the source's genesis block is not this network's".into(),
        Refusal::Reindexing => {
            "the source is reindexing; let dashd finish its reindex, then stop it".into()
        }
        Refusal::CorruptBlockFile {
            file,
            offset,
        } => format!(
            "the source's block file {} is corrupt at offset {offset}",
            file.to_string_lossy()
        ),
        Refusal::CompressedBlockFile {
            file,
            offset,
        } => format!(
            "the source's block file {} has a zstd-compressed record at offset {offset} (dashd's \
             -blockcompression), which this version cannot read",
            file.to_string_lossy()
        ),
        Refusal::MissingBestBlock => {
            "the source's chainstate records no best block; start and stop dashd once".into()
        }
        Refusal::BestBlockNotInFiles => "the source's best block is not in its block files".into(),
    }
}

/// An import at `Placed` or `ReindexArmed`: P4 at the open if `Placed`, then P5.
pub(crate) struct ImportStart {
    pub(crate) journal: Journal,
    pub(crate) fs: Arc<dyn ImportFs>,
    pub(crate) lock: SourceLock,
    /// A fast import's, which P4 needs.
    pub(crate) report: Option<SourceReport>,
}

/// Before step 6 reads the state files this carries over, and before any store opens. `None` when
/// there is nothing to import: no `-importcoredatadir` and no journal below `Reported`, or an import
/// already reported (logged). Where [`past_source`] answers, it reads no source outside hardlink
/// mode (§2.3).
pub(crate) fn prepare(
    args: &ArgsManager,
    chain: &ChainSetup,
    logger: &Logger,
    shutdown: &ShutdownState,
    fs: Arc<dyn ImportFs>,
) -> Result<Option<ImportStart>, InitFailure> {
    #[cfg(feature = "test-hooks")]
    hooks::arm_reflink_failure();
    let err = |e: ImportError| InitFailure::Error(failed(&e));
    let dest = args.get_data_dir_net()?;
    let requested = request(args)?;
    let journal_path = dest.join(STAGING).join(JOURNAL);
    let journal = match fs.metadata(&journal_path).map_err(|e| err(e.into()))? {
        Some(_) => Some(Journal::open(&journal_path, &*fs).map_err(err)?),
        None if requested.is_none() => return Ok(None),
        None => None,
    };
    let subdir = subdir(args)?;
    let recorded = journal.as_ref().and_then(past_source);
    let journal = match (journal, recorded) {
        (Some(mut journal), Some(recorded)) if recorded.placement != PlacementPolicy::Hardlink => {
            match &requested {
                Some(request) => same_datadir(&request.datadir, &journal, &*fs).map_err(err)?,
                None => drop(
                    driver::import_start(&journal, None, subdir.as_deref(), &*fs).map_err(err)?,
                ),
            }
            if requested.as_ref().is_some_and(|r| r.options != recorded) {
                return Err(err(ImportError::OptionsDiffer {
                    kind: recorded.kind.as_str(),
                    mode: recorded.mode.as_str(),
                    placement: recorded.placement.as_str(),
                }));
            }
            driver::check_destination_layout(&dest, &*fs).map_err(err)?;
            driver::check_placed(&journal, &dest, &*fs).map_err(err)?;
            let report = match &requested {
                Some(request) if journal.last() == Some(Phase::Placed) => {
                    source_report(request).map_err(InitFailure::Error)?
                }
                _ => None,
            };
            journal.repair(&*fs).map_err(err)?;
            if journal.last() == Some(Phase::Placed) {
                driver::install_state_files(&dest, &*fs).map_err(err)?;
            }
            return Ok(Some(ImportStart {
                journal,
                fs,
                lock: SourceLock::default(),
                report,
            }));
        }
        (Some(journal), _)
            if journal.last() == Some(Phase::Reported)
                && requested
                    .as_ref()
                    .is_some_and(|r| same_datadir(&r.datadir, &journal, &*fs).is_ok()) =>
        {
            log_reported(&reported(&journal), logger);
            return Ok(None);
        }
        (journal, _) => journal,
    };
    let (datadir, options) = match &requested {
        Some(request) => (request.datadir.clone(), request.options),
        None => {
            let journal = journal.as_ref().expect("a flagless start here has a journal");
            driver::import_start(journal, None, subdir.as_deref(), &*fs).map_err(err)?;
            match (recorded, journal.intent()) {
                (Some(options), Some(intent)) => (intent.datadir.clone(), options),
                _ => return Ok(None),
            }
        }
    };
    let report = match &requested {
        Some(request) => source_report(request).map_err(InitFailure::Error)?,
        None => None,
    };
    let source = source_dir(&datadir, subdir.as_deref(), &*fs).map_err(err)?;
    let journal = driver::preflight_destination(&dest, &source, &*fs).map_err(err)?;
    if let Some(journal) = &journal {
        driver::import_start(journal, Some(&datadir), subdir.as_deref(), &*fs).map_err(err)?;
    }
    let last = journal.as_ref().and_then(Journal::last);
    if last.is_none() && fs.metadata(&source.join("blocks")).map_err(|e| err(e.into()))?.is_none() {
        let state = "holds no blocks/";
        return Err(err(wrong_network(&datadir, subdir.as_deref(), &source, state, &*fs)));
    }
    let locked = options.mode == SourceMode::Lock
        && (last.is_none_or(|l| l < Phase::SourceVerified)
            || options.placement == PlacementPolicy::Hardlink);
    let lock = if locked && last != Some(Phase::Reported) {
        SourceLock::take(&source).map_err(err)?
    } else {
        SourceLock::default()
    };
    let src = Inspect {
        logger,
        shutdown,
        net_dir: source,
        dest: &dest,
        chain,
        report: report.as_ref(),
        done: std::cell::OnceCell::new(),
    };
    let staged = driver::stage(&src, options, &datadir, subdir.as_deref(), &dest, &*fs, &lock);
    match staged {
        Ok(Phase::Placed | Phase::ReindexArmed) => {}
        Ok(phase) => {
            return Err(err(ImportError::PhaseOrder {
                last: Some(phase),
                got: Phase::Placed,
            }));
        }
        Err(
            e @ (ImportError::AlreadyImported {
                ..
            }
            | ImportError::TipMismatch {
                ..
            }),
        ) => {
            log_reported(&e, logger);
            return Ok(None);
        }
        // The journal's last record stands, so a start with the same options goes on from it.
        Err(ImportError::Io(e))
            if e.kind() == std::io::ErrorKind::Interrupted && shutdown.shutdown_requested() =>
        {
            logger.log_printf(
                "Core datadir import: stopped; start again with the same options to go on\n",
            );
            logger.log_printf("Shutdown requested. Exiting.\n");
            return Err(InitFailure::Reported);
        }
        Err(e) => return Err(err(e)),
    }
    let journal = Journal::open(&journal_path, &*fs).map_err(err)?;
    if options.placement != PlacementPolicy::Hardlink {
        lock.drop_lock();
    }
    Ok(Some(ImportStart {
        journal,
        fs,
        lock,
        report,
    }))
}

/// P4's request on the chainstate opening, refused on a store that holds a chainstate.
struct ArmOn<'a, E: KvEngine, F: FlatFs>(RefCell<&'a mut Opening<E, F>>);

impl<E: KvEngine, F: FlatFs> ReindexArm for ArmOn<'_, E, F> {
    fn request_reindex(&self) -> Result<(), ReindexError> {
        let mut opening = self.0.borrow_mut();
        match opening.holds_chainstate() {
            Ok(true) => return Err(ReindexError::NotEmpty),
            Ok(false) => {}
            Err(e) => return Err(ReindexError::Other(e)),
        }
        opening.request_reindex().map_err(|e| match e {
            RequestReindexError::NotEmpty => ReindexError::NotEmpty,
            RequestReindexError::WipeInProgress => ReindexError::WipeInProgress,
            e => ReindexError::Other(e.to_string()),
        })
    }
}

/// What P4 of a fast import takes from the node besides the store.
pub(crate) struct ArmNode<'a> {
    pub(crate) params: &'a ChainSetup,
    pub(crate) cjdns_reachable: bool,
    pub(crate) shutdown: &'a ShutdownState,
    pub(crate) logger: &'a Logger,
}

/// P4 of a fast import: the staged databases in `core` transcoded into the chainstate opening.
struct TranscodeOn<'a, E: KvEngine, F: FlatFs> {
    opening: RefCell<&'a mut Opening<E, F>>,
    core: PathBuf,
    report: &'a SourceReport,
    node: &'a ArmNode<'a>,
    /// A shutdown was requested: no failure.
    stopped: Cell<bool>,
}

impl<E: KvEngine, F: FlatFs> ReindexArm for TranscodeOn<'_, E, F> {
    fn request_reindex(&self) -> Result<(), ReindexError> {
        let other = |e: &dyn std::fmt::Display| ReindexError::Other(e.to_string());
        let mut opening = self.opening.borrow_mut();
        let (db, blocks) = opening.store();
        let tip = BlockHash::from(self.report.coins.best_block);
        // A start after a crash between the commit and `ReindexArmed`.
        if import::is_whole(db, &tip).map_err(|e| other(&e))? {
            return Ok(());
        }
        let ArmNode {
            params,
            cjdns_reachable,
            shutdown,
            logger,
        } = *self.node;
        let codec = node_codec(node_net_info(params, cjdns_reachable).map_err(|e| other(&e.0))?);
        logger.log_printf(
            "Core datadir import: -importmode=fast takes the source's databases over without \
             checking the blocks again; -importmode=safe checks every block\n",
        );
        logger.log_printf("Core datadir import: transcoding the source's databases\n");
        #[cfg(feature = "test-hooks")]
        let at_row = hooks::transcode_row(shutdown, logger);
        let stop = || {
            #[cfg(feature = "test-hooks")]
            at_row();
            shutdown.shutdown_requested()
        };
        let walked = |height: u32, tip: u32| {
            if passed_a_tenth(height.into(), tip.into()) {
                logger.log_printf(&format!(
                    "Core datadir import: transcoded the evo state up to height {height} of {tip}\n"
                ));
            }
        };
        let watch = Watch {
            stop: &stop,
            walked: &walked,
        };
        let made =
            fast_import::transcode(&self.core, blocks, self.report, params, codec, db, &watch)
                .and_then(|import| {
                    let (height, coins) = (import.height(), import.stats().txouts);
                    import.commit()?;
                    logger.log_printf(&format!(
                        "Core datadir import: transcoded the chainstate at block {tip}, height \
                         {height}, with {coins} coins\n"
                    ));
                    Ok(())
                });
        made.map_err(|e| match e {
            FastImportError::Import(import::ImportError::NotEmpty) => ReindexError::NotEmpty,
            FastImportError::Stopped => {
                self.stopped.set(true);
                other(&e)
            }
            e => ReindexError::Transcode(e.to_string()),
        })
    }
}

impl ImportStart {
    /// P4, at `Placed` only: the store's reindex flag, or a fast import's chainstate, then
    /// `ReindexArmed`. A store holding a chainstate, a block index or a wipe stops a safe import
    /// with nothing written. A fast one starts over on what it left unfinished itself; a shutdown
    /// during it is `Interrupted`.
    pub(crate) fn arm<E: KvEngine, F: FlatFs>(
        &mut self,
        opening: &mut Opening<E, F>,
        node: &ArmNode<'_>,
    ) -> Result<(), OpenError> {
        if self.journal.last() != Some(Phase::Placed) {
            return Ok(());
        }
        let refused = |e: ImportError| OpenError::Incompatible(failed(&e));
        let Some(report) = &self.report else {
            let arm = ArmOn(RefCell::new(opening));
            return driver::arm_reindex(&mut self.journal, &arm, &*self.fs)
                .map(drop)
                .map_err(refused);
        };
        let arm = TranscodeOn {
            opening: RefCell::new(opening),
            core: driver::core_dir(&self.journal),
            report,
            node,
            stopped: Cell::new(false),
        };
        let armed = driver::arm_reindex(&mut self.journal, &arm, &*self.fs);
        if arm.stopped.get() {
            return Err(OpenError::Interrupted(String::new()));
        }
        armed.map(drop).map_err(refused)
    }

    /// P5 for the slot after startup's ABC: only a start with no shutdown or abort reports
    /// `complete` or `mismatch` (h6). A reindex scan this start did not finish reaches the slot
    /// only after an `AbortNode`, whose `abort` makes it incomplete.
    pub(crate) fn p5(
        self,
        v: &ChainHandle,
        shutdown: &Arc<ShutdownState>,
        logger: &Arc<Logger>,
    ) -> Box<dyn FnOnce() + Send> {
        #[cfg(feature = "test-hooks")]
        hooks::arm_block(v, shutdown, logger);
        let (v, shutdown, logger) = (v.clone(), Arc::clone(shutdown), Arc::clone(logger));
        Box::new(move || self.report(&v, v.view().snap.tip.tip_hash, &shutdown, &logger))
    }

    /// The source's lock, shared: a holder keeps it while the node runs, until `Reported`.
    pub(crate) fn lock(&self) -> SourceLock {
        self.lock.clone()
    }

    /// P5 on `tip`, at `ReindexArmed` only. Its line names an `ancestor` tip's height and the source's best block's; in hardlink mode
    /// the source's lock stays held until `Reported`.
    pub(crate) fn report(
        mut self,
        v: &ChainHandle,
        tip: BlockHash,
        shutdown: &ShutdownState,
        logger: &Logger,
    ) {
        if self.journal.last() != Some(Phase::ReindexArmed) {
            return;
        }
        let best = self.journal.intent().and_then(|i| i.best_block).map(BlockHash::from);
        let hardlink =
            self.journal.intent().is_some_and(|i| i.placement == PlacementPolicy::Hardlink);
        let trusted = self.journal.intent().map_or(&[][..], |i| driver::trusted(i.kind));
        let relation = relation(v, best, tip);
        let outcome = StartOutcome {
            abc_ok: true,
            shutdown: shutdown.shutdown_requested(),
            abort: shutdown.aborted(),
            relation,
            destination_tip: Some(*tip.as_bytes()),
        };
        match driver::report(&mut self.journal, outcome, &*self.fs) {
            Ok(report) => {
                let mut status = report.status.clone();
                if let Some(reason) = &report.reason {
                    status += &format!(" ({reason})");
                }
                if relation == TipRelation::Ancestor
                    && report.reason.is_some()
                    && let Some(best) = best
                {
                    let reader = v.reader();
                    let height = |h: BlockHash| {
                        reader.lookup(&h).and_then(|id| reader.entry(id)).map_or(0, |e| e.height)
                    };
                    status += &format!(
                        ", relation {}, tip height {}, best block height {}",
                        relation.as_str(),
                        height(tip),
                        height(best)
                    );
                }
                if hardlink && report.reason.is_some() {
                    status += ", the source's lock is held while the node runs";
                }
                logger.log_printf(&format!(
                    "Core datadir import: {status}, report {}\n",
                    report.path.to_string_lossy()
                ));
                if !trusted.is_empty() {
                    logger.log_printf(&format!(
                        "Core datadir import: taken from the source without a reindex's checks: \
                         {}\n",
                        trusted.join("; ")
                    ));
                }
            }
            Err(e) => logger.log_printf(&format!("Error: Core datadir import: {e}\n")),
        }
        if self.journal.last() == Some(Phase::Reported) {
            self.lock.drop_lock();
        }
    }
}

/// The destination tip's relation to the source's best block `best` (§2.3). A best block the
/// destination does not hold is `mismatch`.
fn relation(v: &ChainHandle, best: Option<BlockHash>, tip: BlockHash) -> TipRelation {
    let reader = v.reader();
    let (Some(best), Some(tip)) = (best.and_then(|b| reader.lookup(&b)), reader.lookup(&tip))
    else {
        return TipRelation::Mismatch;
    };
    let height = |id| reader.entry(id).map(|e| e.height);
    let (Some(best_height), Some(tip_height)) = (height(best), height(tip)) else {
        return TipRelation::Mismatch;
    };
    if best == tip {
        TipRelation::Equal
    } else if tip_height > best_height && reader.ancestor(tip, best_height) == Some(best) {
        TipRelation::Descendant
    } else if tip_height < best_height && reader.ancestor(best, tip_height) == Some(tip) {
        TipRelation::Ancestor
    } else {
        TipRelation::Mismatch
    }
}

/// The slot after startup's ABC: the import's P5 first, then `-stopafterblockimport`'s stop.
pub(crate) fn after_abc(
    p5: Option<Box<dyn FnOnce() + Send>>,
    stop: Option<Box<dyn FnOnce() -> AfterAbc + Send>>,
) -> Option<Box<dyn FnOnce() -> AfterAbc + Send>> {
    let Some(p5) = p5 else {
        return stop;
    };
    Some(Box::new(move || {
        p5();
        stop.map_or(AfterAbc::Continue, |stop| stop())
    }))
}

/// The OS's filesystem, which a shutdown stops between two parts of a file it reads through, with
/// the test hooks' kill point in a build with them.
pub(crate) fn import_fs(shutdown: &Arc<ShutdownState>) -> Arc<dyn ImportFs> {
    let shutdown = Arc::clone(shutdown);
    let stop = Arc::new(move || shutdown.shutdown_requested());
    let fs: Arc<dyn ImportFs> = Arc::new(OsImportFs::stoppable(stop));
    #[cfg(feature = "test-hooks")]
    let fs = hooks::wrap(fs);
    fs
}

/// A filesystem whose journal appends first pass the record's phase byte to `before`.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) struct OnAppend {
    pub(crate) inner: Arc<dyn ImportFs>,
    pub(crate) before: Box<dyn Fn(u8) -> std::io::Result<()> + Send + Sync>,
}

#[cfg(any(test, feature = "test-hooks"))]
impl ImportFs for OnAppend {
    fn reflink(&self, src: &Path, dst: &Path) -> std::io::Result<()> {
        self.inner.reflink(src, dst)
    }
    fn hard_link(&self, src: &Path, dst: &Path) -> std::io::Result<()> {
        self.inner.hard_link(src, dst)
    }
    fn copy(&self, src: &Path, dst: &Path) -> std::io::Result<u64> {
        self.inner.copy(src, dst)
    }
    fn sync_data(&self, path: &Path) -> std::io::Result<()> {
        self.inner.sync_data(path)
    }
    fn sync_dir(&self, path: &Path) -> std::io::Result<()> {
        self.inner.sync_dir(path)
    }
    fn rename(&self, src: &Path, dst: &Path) -> std::io::Result<()> {
        self.inner.rename(src, dst)
    }
    fn remove(&self, path: &Path) -> std::io::Result<()> {
        self.inner.remove(path)
    }
    fn truncate(&self, path: &Path, len: u64) -> std::io::Result<()> {
        self.inner.truncate(path, len)
    }
    fn append(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
        if path.file_name().is_some_and(|n| n == JOURNAL)
            && let Some(&phase) = data.get(8)
        {
            (self.before)(phase)?;
        }
        self.inner.append(path, data)
    }
    fn metadata(&self, path: &Path) -> std::io::Result<Option<FileMetadata>> {
        self.inner.metadata(path)
    }
    fn read_dir(&self, path: &Path) -> std::io::Result<Vec<PathBuf>> {
        self.inner.read_dir(path)
    }
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn available_space(&self, path: &Path) -> std::io::Result<u64> {
        self.inner.available_space(path)
    }
    fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
        self.inner.canonicalize(path)
    }
    fn mount_table(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.mount_table()
    }
    fn mount_id(&self, path: &Path) -> std::io::Result<Option<u64>> {
        self.inner.mount_id(path)
    }
    fn sha256(&self, path: &Path) -> std::io::Result<[u8; 32]> {
        self.inner.sha256(path)
    }
}

/// The process test hooks (CH6a-4 step 8), `RDASHD_TEST_HOOK=datadir-import` with
/// `RDASHD_TEST_HOOK_POINT`:
/// - `kill-in-scan:<n>`: the process exits with status 3 as the reindex scan opens `blk<n>`;
/// - `kill-in-transcode:<n>`: it exits before a fast import's row `n`, from 1;
/// - `hold-in-transcode:<n>`: a fast import waits there as at `hold-at-block`;
/// - `kill-before-armed`: it exits before the `ReindexArmed` record's append;
/// - `kill-at-block:<hash>`: it exits as V publishes the block `<hash>` (display hex) as its tip;
/// - `hold-at-block:<hash>`: V waits there until a shutdown is requested, at most two minutes,
///   and panics if none is;
/// - `kill-before-reported`: it exits in P5 once the report is durable, before the `Reported`
///   record's append.
///
/// `RDASHD_TEST_NO_REFLINK=1` makes every FICLONE fail, read once as the import starts.
#[cfg(feature = "test-hooks")]
pub(crate) mod hooks {
    use std::cell::Cell;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use dash_coreimport::datadir_import::{FORCE_REFLINK_FAILURE, ImportFs, Phase};
    use dashd_chainstate::chain::ChainHandle;

    use crate::chain::{BlkFiles, BlkOpen};
    use crate::logging::Logger;
    use crate::shutdown::ShutdownState;

    const HOLD_AT_MOST: Duration = Duration::from_secs(120);

    fn point() -> Option<String> {
        (std::env::var("RDASHD_TEST_HOOK").as_deref() == Ok("datadir-import"))
            .then(|| std::env::var("RDASHD_TEST_HOOK_POINT").expect("RDASHD_TEST_HOOK_POINT"))
    }

    fn at(prefix: &str) -> Option<String> {
        point()?.strip_prefix(prefix).map(str::to_owned)
    }

    pub(crate) fn arm_reflink_failure() {
        if std::env::var("RDASHD_TEST_NO_REFLINK").as_deref() == Ok("1") {
            FORCE_REFLINK_FAILURE.store(true, Ordering::SeqCst);
        }
    }

    struct ScanKill {
        inner: Box<dyn BlkFiles>,
        file: u32,
    }

    impl BlkFiles for ScanKill {
        fn open(&self, file: u32) -> BlkOpen {
            if file == self.file {
                crate::node::exit_now(3);
            }
            self.inner.open(file)
        }
        fn open_external(&self, path: &Path) -> Option<Box<dyn std::io::Read + Send>> {
            self.inner.open_external(path)
        }
    }

    pub(crate) fn scan_files(files: Box<dyn BlkFiles>) -> Box<dyn BlkFiles> {
        match at("kill-in-scan:").map(|n| n.parse().expect("kill-in-scan:<file>")) {
            Some(file) => Box::new(ScanKill {
                inner: files,
                file,
            }),
            None => files,
        }
    }

    pub(crate) fn arm_block(v: &ChainHandle, shutdown: &Arc<ShutdownState>, logger: &Arc<Logger>) {
        let (kill, hash) = match (at("kill-at-block:"), at("hold-at-block:")) {
            (Some(hash), _) => (true, hash),
            (None, Some(hash)) => (false, hash),
            (None, None) => return,
        };
        let (reader, shutdown, logger) =
            (v.reader().clone(), Arc::clone(shutdown), Arc::clone(logger));
        v.set_between_stores(Some(Arc::new(move || {
            if reader.snapshot().tip.tip_hash.to_string() != hash {
                return;
            }
            if kill {
                crate::node::exit_now(3);
            }
            logger.log_printf(&format!("test-hooks: datadir import held at block {hash}\n"));
            until_shutdown(&shutdown);
        })));
    }

    fn until_shutdown(shutdown: &ShutdownState) {
        let start = Instant::now();
        while !shutdown.shutdown_requested() {
            assert!(start.elapsed() < HOLD_AT_MOST, "the import waits: no shutdown requested");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// What a fast import runs before each row.
    pub(crate) fn transcode_row<'a>(
        shutdown: &'a ShutdownState,
        logger: &'a Logger,
    ) -> impl Fn() + 'a {
        let row = |name| at(name).map(|n| n.parse::<u64>().expect("a row number"));
        let (kill, hold) = (row("kill-in-transcode:"), row("hold-in-transcode:"));
        let rows = Cell::new(0_u64);
        move || {
            rows.set(rows.get() + 1);
            if kill == Some(rows.get()) {
                crate::node::exit_now(3);
            }
            if hold == Some(rows.get()) {
                logger.log_printf("test-hooks: datadir import waits at a row\n");
                until_shutdown(shutdown);
            }
        }
    }

    pub(crate) fn wrap(fs: Arc<dyn ImportFs>) -> Arc<dyn ImportFs> {
        let kill_before = match point().as_deref() {
            Some("kill-before-reported") => Phase::Reported,
            Some("kill-before-armed") => Phase::ReindexArmed,
            _ => return fs,
        };
        Arc::new(super::OnAppend {
            inner: fs,
            before: Box::new(move |phase| {
                if phase == kill_before as u8 {
                    crate::node::exit_now(3);
                }
                Ok(())
            }),
        })
    }
}
