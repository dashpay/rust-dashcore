//! `import-core` and `import-mnemonic`: the node's wallet from a Dash Core wallet, or from a
//! recovery phrase of any Dash wallet (FR-IMP-03, US-IMP-03 to 06).
//!
//! Secrets are typed, or read from standard input line by line. They are never arguments, which
//! other users of the machine can see.

use std::cell::OnceCell;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use dash_args::{ArgsManager, OptionsCategory};
use dash_consensus::format_money;
use dash_coreimport::wallet::phrase::from_phrase;
use dash_coreimport::wallet::plan::{Plan, from_dump, from_wallet};
use dash_coreimport::wallet::{
    self, CoreWallet, RawWallet, Source, WalletError as WalletReadError, dump, flags,
};
use dash_params::ChainSetup;
use dashd_node::datadir::{DirLock, lock_data_directory};
use dashd_wallet::{HdDefaults, WalletService};
use dashd_wallet_api::{
    Birth, IsMine, PhraseImport, SecretBytes, TxState, WalletError, WalletImport, WalletLoader,
    WalletTx,
};
use key_wallet::mnemonic::{MnemonicCompat, MnemonicError, WalletMnemonic, core_seed};
use key_wallet::secret::Passphrase;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::import_all::{self, shown, shown_path};
use crate::own::service;
use crate::terminal::{self, Hidden, Key, Stdin};

pub(crate) const CORE: &str = "import-core";
pub(crate) const MNEMONIC: &str = "import-mnemonic";

const ENCRYPT: &str = "-encrypt";
const BIRTH: &str = "-birth";
const RULES: &str = "-mnemonicrules";
const WEAK_CHECKSUM: &str = "-weakchecksum";
const MAX_ADDRESSES: &str = "-maxaddresses";
/// Deriving more takes minutes.
const DEFAULT_MAX_ADDRESSES: i64 = 1_000_000;

// Core: wallet/scriptpubkeyman.h:63, coinjoin/options.h:27. The node's options set its own.

/// The longest line taken as a secret.
const MAX_SECRET: usize = 4096;

/// What a phrase alone does not say.
#[derive(Default)]
pub struct PhraseOptions {
    /// Whose rules make its seed; asked for only where they differ.
    pub rules: Option<MnemonicCompat>,
    /// Takes a phrase with a wrong checksum, as Core before v24.0.6 did with some.
    pub weak_checksum: bool,
    /// Unix time before which the wallet was not used.
    pub birth: Option<i64>,
}

/// Hides what is typed from the first prompt on, until the last holder drops it.
pub(crate) type Screen = Rc<OnceCell<Hidden>>;

/// Where secrets are read from.
pub struct Secrets<R> {
    input: R,
    /// Standard input, if it is a terminal: prompts are shown, and typing is not.
    terminal: bool,
    /// From the first prompt to the last, so that nothing shows of what is typed ahead.
    hidden: Screen,
    /// Whether there was a prompt.
    asked: bool,
    /// The wallet they are of, for the prompts, if there is more than one.
    wallet: Option<String>,
}

/// What [`Secrets::line`] says when Ctrl-C ends it.
pub(crate) const INTERRUPTED: &str = "interrupted";

impl Secrets<Stdin> {
    pub fn stdin() -> Self {
        Self::new(Default::default(), terminal::is_terminal())
    }

    /// Those of one of several wallets, which have `hidden` together.
    pub(crate) fn of(wallet: &str, hidden: Screen) -> Self {
        Self {
            hidden,
            wallet: Some(wallet.to_owned()),
            ..Self::stdin()
        }
    }
}

impl<R: Read> Secrets<R> {
    fn new(input: R, terminal: bool) -> Self {
        Self {
            input,
            terminal,
            hidden: Screen::default(),
            asked: false,
            wallet: None,
        }
    }

    /// One line, without its end.
    pub(crate) fn line(&mut self, prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let of_wallet = self.wallet.as_ref().map(|name| format!("{prompt} (\"{name}\")"));
        let prompt = of_wallet.as_deref().unwrap_or(prompt);
        if self.terminal {
            match self.hidden.get() {
                None => {
                    let hidden = Hidden::start();
                    let hidden = hidden.map_err(|e| format!("cannot hide what you type: {e}"))?;
                    self.hidden.get_or_init(|| hidden);
                }
                // What was typed while this wallet was read is no answer. If it can't be dropped, the
                // next wallet must not have it either.
                Some(hidden) if !self.asked => {
                    hidden.resume().map_err(|_| INTERRUPTED.to_owned())?;
                }
                Some(_) => {}
            }
            self.asked = true;
            eprint!("{prompt}: ");
        }
        let line = self.typed(prompt);
        if self.terminal {
            eprintln!();
        }
        line
    }

    fn typed(&mut self, prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        // Never grows, so it leaves no copy behind.
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_SECRET));
        let mut byte = Zeroizing::new([0u8]);
        let mut too_long = false;
        loop {
            let key = match self.input.read(&mut *byte) {
                Ok(0) => Key::End,
                Ok(_) => match self.hidden.get() {
                    Some(hidden) => hidden.key(byte[0]),
                    None if byte[0] == b'\n' => Key::Enter,
                    None => Key::Other,
                },
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("cannot read standard input: {e}")),
            };
            match key {
                Key::End if line.is_empty() && !too_long => {
                    return Err(format!("no input for: {prompt}"));
                }
                Key::End | Key::Enter => break,
                Key::Stop => return Err(INTERRUPTED.to_owned()),
                #[cfg(unix)]
                Key::Control => {
                    return Err(
                        "a control key was typed. To paste, use the terminal's own key or \
                                menu"
                            .to_owned(),
                    );
                }
                Key::Erase => {
                    // In UTF-8 a character is one byte and those that go on with it.
                    let utf8 = self.hidden.get().is_some_and(Hidden::is_utf8);
                    while line.pop().is_some_and(|byte| utf8 && byte & 0xc0 == 0x80) {}
                }
                Key::EraseWord => {
                    while line.pop_if(|byte| *byte == b' ').is_some() {}
                    while line.pop_if(|byte| *byte != b' ').is_some() {}
                }
                Key::EraseLine => {
                    line.clear();
                    too_long = false;
                }
                // Its rest must not be the next secret.
                Key::Other if line.len() == MAX_SECRET => too_long = true,
                Key::Other => line.push(byte[0]),
            }
        }
        if too_long {
            return Err("the line is too long".to_owned());
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if cfg!(windows) && !as_typed(&line) {
            return Err(format!("not UTF-8 without a byte-order mark: {prompt}"));
        }
        Ok(line)
    }

    /// The new wallet's passphrase: the old wallet's, unless `encrypt` says otherwise. It is the
    /// last secret of an import.
    fn new_passphrase(
        mut self,
        encrypt: Option<bool>,
        old: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Option<SecretBytes>, String> {
        let passphrase = self.choose_passphrase(encrypt, old);
        if self.hidden.get().is_some_and(|hidden| hidden.pause().unwrap_or(true)) {
            return Err(INTERRUPTED.to_owned());
        }
        passphrase
    }

    fn choose_passphrase(
        &mut self,
        encrypt: Option<bool>,
        old: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Option<SecretBytes>, String> {
        let mut passphrase = match (encrypt, old) {
            (Some(false), _) | (None, None) => return Ok(None),
            (_, Some(old)) => old,
            // When a wallet before this one fails, the lines and the wallets no longer match. An old
            // passphrase is wrong then, but a new one would be taken.
            (Some(true), None) if self.wallet.is_some() && !self.terminal => {
                return Err("its new passphrase must be typed at a terminal, unless it is \
                            imported by itself"
                    .to_owned());
            }
            (Some(true), None) => {
                let new = self.line("Passphrase for the new wallet")?;
                if self.terminal && self.line("The same again")? != new {
                    return Err("the passphrases differ".to_owned());
                }
                new
            }
        };
        if passphrase.is_empty() {
            return Err("the passphrase is empty".to_owned());
        }
        Ok(Some(SecretBytes::new(std::mem::take(&mut *passphrase))))
    }
}

/// Whether a secret could have been typed. What Windows programs write to a file or a pipe can be in
/// a code page or UTF-16, or start with a mark, which would be part of the secret.
fn as_typed(line: &[u8]) -> bool {
    std::str::from_utf8(line)
        .is_ok_and(|line| !line.starts_with('\u{feff}') && !line.contains('\0'))
}

/// The import of a wallet of Dash Core's.
pub fn core_plan<R: Read>(
    source: Source,
    chain: &ChainSetup,
    encrypt: Option<bool>,
    secrets: Secrets<R>,
) -> Result<Plan, String> {
    match source {
        Source::Records(raw) => records_plan(raw, chain, encrypt, secrets),
        Source::Dump(dump) => {
            let plan = from_dump(dump, chain, secrets.new_passphrase(encrypt, None)?);
            encryptable(plan.map_err(|e| e.to_string())?)
        }
    }
}

/// The import of a wallet's records.
pub fn records_plan<R: Read>(
    raw: RawWallet,
    chain: &ChainSetup,
    encrypt: Option<bool>,
    mut secrets: Secrets<R>,
) -> Result<Plan, String> {
    let mut wallet = CoreWallet::load(&raw).map_err(|e| e.to_string())?;
    drop(raw);
    // The last block of a locator is the chain's first. The node would refuse the new wallet.
    let first = wallet.best_block.last();
    if first.is_some_and(|first| first != chain.consensus.hash_genesis_block.as_bytes()) {
        return Err("the wallet is of another chain".to_owned());
    }
    let mut old = None;
    if wallet.is_encrypted() {
        let passphrase = secrets.line("Passphrase of the wallet to import")?;
        wallet.unlock(&passphrase).map_err(|e| e.to_string())?;
        old = Some(passphrase);
    }
    let plan = from_wallet(wallet, chain, secrets.new_passphrase(encrypt, old)?);
    encryptable(plan.map_err(|e| e.to_string())?)
}

/// The writer would refuse it too, but not before a data directory is made for the wallet.
fn encryptable(plan: Plan) -> Result<Plan, String> {
    if plan.import.encrypt_with.is_some() && plan.import.flags & flags::DISABLE_PRIVATE_KEYS != 0 {
        return Err("the wallet has no secret keys to encrypt".to_owned());
    }
    Ok(plan)
}

/// The import of a phrase, which is asked for.
pub fn phrase_plan<R: Read>(
    options: &PhraseOptions,
    chain: &ChainSetup,
    encrypt: Option<bool>,
    mut secrets: Secrets<R>,
) -> Result<Plan, String> {
    if secrets.terminal && encrypt != Some(true) {
        eprintln!("The new wallet will not be encrypted. {ENCRYPT} asks for a passphrase for it.");
    }
    let typed = secrets.line("Recovery phrase")?;
    let typed = std::str::from_utf8(&typed).map_err(|_| "the phrase is not UTF-8")?;
    // One space between two words, which is what every wallet hashes.
    let mut words = Zeroizing::new(String::with_capacity(typed.len()));
    for word in typed.split_whitespace() {
        if !words.is_empty() {
            words.push(' ');
        }
        words.push_str(word);
    }
    let passphrase = secrets.line("Passphrase of the phrase (empty if it has none)")?;
    let (seed, phrase) = read_phrase(words, passphrase, options)?;
    let encrypt_with = secrets.new_passphrase(encrypt, None)?;
    let birth = options.birth.map_or(Birth::Genesis, Birth::Time);
    from_phrase(&*seed, phrase, birth, chain, encrypt_with)
        .ok_or_else(|| "the phrase makes no key".to_owned())
}

type Seed = Zeroizing<[u8; 64]>;

/// The seed of a phrase, and the phrase in the form that Core makes the same seed of. (But for a
/// passphrase of more than 248 bytes, which Core cuts and BIP39 does not.)
fn read_phrase(
    mut words: Zeroizing<String>,
    mut passphrase: Zeroizing<Vec<u8>>,
    options: &PhraseOptions,
) -> Result<(Seed, PhraseImport), String> {
    let core_error = || WalletMnemonic::parse(&words, MnemonicCompat::DashCore).err();
    let rules = match options.rules {
        Some(rules) => rules,
        None => {
            let both = WalletMnemonic::portability(words.as_bytes(), &passphrase);
            if both.core_accepts && !both.seeds_agree() {
                return Err("Dash Core and other wallets make different keys of this passphrase. \
                            Say whose the phrase is with -mnemonicrules=core or \
                            -mnemonicrules=bip39."
                    .to_owned());
            }
            // Only Core has made wallets of a phrase with a wrong checksum, and all its words are
            // English.
            if options.weak_checksum && core_error() == Some(MnemonicError::Checksum) {
                MnemonicCompat::DashCore
            } else {
                MnemonicCompat::Bip39
            }
        }
    };
    let seed = match WalletMnemonic::parse(&words, rules) {
        Ok(mnemonic) => {
            let seed = mnemonic
                .to_seed(&Passphrase::from_slice(&passphrase))
                .map_err(|error| error.to_string())?;
            if let WalletMnemonic::Bip39(mnemonic) = &mnemonic {
                words = mnemonic.phrase();
                let text = std::str::from_utf8(&passphrase).map_err(|e| e.to_string())?;
                let mut normal = Vec::with_capacity(text.nfkd().map(char::len_utf8).sum());
                for c in text.nfkd() {
                    let mut utf8 = Zeroizing::new([0; 4]);
                    normal.extend_from_slice(c.encode_utf8(&mut *utf8).as_bytes());
                }
                passphrase = Zeroizing::new(normal);
            }
            seed
        }
        Err(MnemonicError::Checksum)
            if options.weak_checksum && rules == MnemonicCompat::DashCore =>
        {
            core_seed(words.as_bytes(), &passphrase)
        }
        Err(MnemonicError::Checksum) => {
            let mut text =
                "the phrase's checksum is wrong: a word is not the right one, or not in \
                            its place."
                    .to_owned();
            if core_error() == Some(MnemonicError::Checksum) {
                text += " Dash Core before v24.0.6 made wallets of some such phrases; if this is \
                         one of them, use -weakchecksum, and not -mnemonicrules=bip39.";
            }
            return Err(text);
        }
        Err(error) => return Err(error.to_string()),
    };
    let phrase = PhraseImport {
        mnemonic: SecretBytes::new(std::mem::take(&mut *words).into_bytes()),
        passphrase: SecretBytes::new(std::mem::take(&mut *passphrase)),
    };
    Ok((seed, phrase))
}

/// `YYYY-MM-DD` as the Unix time a day before it starts, whatever the time zone it was meant in.
pub fn parse_birth(date: &str) -> Option<i64> {
    let start = dump::parse_time(format!("{date}T00:00:00Z").as_bytes())?;
    Some((start - 24 * 60 * 60).max(1))
}

pub(crate) fn setup_args(args: &ArgsManager) {
    let add = |name: &str, help: &str| {
        args.add_arg(name, help, ArgsManager::ALLOW_ANY, OptionsCategory::Options);
    };
    let piped = if cfg!(windows) {
        ". What is asked for can be piped in, as UTF-8 without a byte-order mark. Windows \
         PowerShell 5.1 does not write that unless told to"
    } else {
        ""
    };
    add(
        "-encrypt",
        &format!(
            "Whether an imported wallet is encrypted with a passphrase, which is asked for: 0 or \
             1 (default: as the wallet it comes from, with the same passphrase; one from a \
             phrase or from what dumpwallet wrote is not){piped}"
        ),
    );
    add(
        "-birth=<YYYY-MM-DD>",
        "When used with 'import-mnemonic', a day before the first use of the wallet. Older \
         blocks are not searched (default: every block is)",
    );
    add(
        "-mnemonicrules=<core|bip39>",
        "When used with 'import-mnemonic', whose rules make keys of the phrase. Only asked for \
         where they differ",
    );
    add(
        "-weakchecksum",
        "When used with 'import-mnemonic', takes a phrase with a wrong checksum, as Dash Core \
         before v24.0.6 took some (default: 0)",
    );
    add(
        "-maxaddresses=<n>",
        &format!(
            "When used with 'import-core' or 'createfromdump', refuses a wallet that has more \
             addresses to derive. Millions take many minutes and some GB of \
             memory (default: {DEFAULT_MAX_ADDRESSES})"
        ),
    );
    args.add_command(
        CORE,
        "Write a new wallet, named by -wallet, with all that is in a wallet of Dash Core's. \
         Argument: <file>, which is a wallet.dat or its directory, or what dumpwallet or \
         dash-wallet's dump wrote. Without -wallet, do that for every wallet of a data directory \
         of Dash Core's, each with the name it has there, or the name of its directory if it is \
         not in the wallet directory. Arguments: <datadir> [<dash.conf>], the second if that file \
         is not in the first. What is imported is only read. The new wallets \
         are written where a node without -walletdir looks for them. The node must be stopped.",
    );
    args.add_command(
        MNEMONIC,
        "Write a new wallet, named by -wallet, from the recovery phrase of any Dash wallet, \
         which is asked for. It is written where a node without -walletdir looks for it. The \
         node must be stopped.",
    );
}

pub(crate) fn run(
    command: &str,
    args: &ArgsManager,
    params: &ChainSetup,
    operands: &[String],
    out: &mut dyn Write,
) -> Result<(), String> {
    let every = command == CORE && !args.is_arg_set("-wallet");
    let file = match (command, operands) {
        (CORE, [file]) => Some(Path::new(file)),
        (CORE, [dir, _]) if every => Some(Path::new(dir)),
        (CORE, [_, ..]) if every => {
            return Err(format!(
                "{CORE} without -wallet takes the data directory, and a dash.conf that is elsewhere"
            ));
        }
        (CORE, _) => return Err(format!("{CORE} takes one argument: the wallet's file")),
        (_, []) => None,
        _ => {
            return Err(format!(
                "{MNEMONIC} takes no argument: the phrase is asked for, or read \
                                from standard input"
            ));
        }
    };
    if !args.is_arg_set("-wallet") && !file.is_some_and(Path::is_dir) {
        return Err("name the new wallet with -wallet=<name>".to_owned());
    }
    let name = args.get_arg("-wallet", "").map_err(|e| e.0)?;
    inside_and_free(&name)?;
    if let Some(option) = [BIRTH, RULES, WEAK_CHECKSUM].iter().find(|o| args.is_arg_set(o))
        && file.is_some()
    {
        return Err(format!("{option} can only be used with {MNEMONIC}"));
    }
    if let Some(dir) = file.filter(|_| every) {
        return import_all::run(dir, operands.get(1).map(Path::new), args, params, out);
    }
    let options = phrase_options(args)?;
    let mut importer = Importer::new(args, params)?;
    importer.check_free(&name)?;
    match file {
        Some(file) => importer.core(&name, file, wallet::read, Secrets::stdin(), out),
        None => {
            let plan = phrase_plan(&options, params, importer.encrypt, Secrets::stdin())?;
            importer.write(&name, plan, String::new(), out)
        }
    }
}

/// Writes new wallets into the node's data directory.
pub(crate) struct Importer<'a> {
    args: &'a ArgsManager,
    params: &'a ChainSetup,
    datadir: PathBuf,
    encrypt: Option<bool>,
    /// From the first use of the directory on.
    open: Option<Open>,
    written: bool,
}

/// The data directory, locked, and the directories that were made for it.
struct Open {
    _lock: Option<DirLock>,
    loader: Arc<WalletService>,
    dirs: NewDirs,
}

impl<'a> Importer<'a> {
    /// Before anything is typed the directory is opened, if there is something to look at. A new
    /// one waits until all of a wallet is read, so that a refusal leaves nothing.
    pub(crate) fn new(args: &'a ArgsManager, params: &'a ChainSetup) -> Result<Self, String> {
        let encrypt = match args.is_arg_set(ENCRYPT) {
            true => match args.get_arg(ENCRYPT, "").map_err(|e| e.0)?.as_str() {
                "" | "1" => Some(true),
                "0" => Some(false),
                // `yes` is 0 to Core.
                other => return Err(format!("{ENCRYPT}={other}: it is 0 or 1")),
            },
            false => None,
        };
        let mut new = Self {
            args,
            params,
            datadir: crate::own_data_dir(args)?,
            encrypt,
            open: None,
            written: false,
        };
        if new.datadir.try_exists().map_err(|e| format!("{}: {e}", new.datadir.display()))? {
            new.loader()?;
        }
        Ok(new)
    }

    fn loader(&mut self) -> Result<&WalletService, String> {
        if self.open.is_none() {
            let dirs = NewDirs::make(self.args)?;
            let lock = lock_data_directory(self.args, false)
                .inspect_err(|_| dirs.remove())
                .map_err(crate::refusal)?;
            self.open = Some(Open {
                _lock: lock,
                loader: service(self.params, self.datadir.clone(), HdDefaults::default()),
                dirs,
            });
        }
        Ok(&self.open.as_ref().expect("is there").loader)
    }

    /// Refuses the name of a wallet that is there. The import looks again.
    pub(crate) fn check_free(&self, name: &str) -> Result<(), String> {
        let Some(open) = &self.open else {
            return Ok(());
        };
        let names = open.loader.list_wallet_dir().map_err(|e| e.to_string())?;
        if names.iter().any(|there| there == name) {
            return Err(format!("there is a wallet \"{name}\" already"));
        }
        Ok(())
    }

    /// Imports the wallet in `file`, and tells `out` of it.
    pub(crate) fn core<R: Read>(
        &mut self,
        name: &str,
        file: &Path,
        read: fn(&Path) -> Result<Source, WalletReadError>,
        secrets: Secrets<R>,
        out: &mut dyn Write,
    ) -> Result<(), String> {
        let file = &wallet::file_of(file);
        let of_file = |e| format!("{}: {e}", file.display());
        if is_same_file(file, &self.datadir.join(".lock")) {
            return Err(format!("{} is a lock file", file.display()));
        }
        let hash = || wallet::sha256_of(file).map_err(of_file);
        let before = hash()?;
        let plan = core_plan(read(file).map_err(of_file)?, self.params, self.encrypt, secrets)?;
        if hash()? != before {
            return Err(format!("{} changed while it was read", file.display()));
        }
        let file = shown_path(file);
        let read = format!("Read {file} (SHA-256 {before}), and left it as it was.\n");
        self.write(name, plan, read, out)
    }

    /// Writes the wallet of `plan`, and tells `out` of it after `report`.
    fn write(
        &mut self,
        name: &str,
        plan: Plan,
        report: String,
        out: &mut dyn Write,
    ) -> Result<(), String> {
        check_addresses(&plan.import, self.args)?;
        let loader = self.loader()?;
        let report = report + &write(loader, name, plan)?;
        let coins = unspent(loader, name);
        self.written = true;
        let unsaid = |e| format!("the wallet is written, but the report of it is not: {e}");
        out.write_all(report.as_bytes()).map_err(unsaid)?;
        let coins =
            coins.map_err(|e| format!("the wallet is written, but reading it back failed: {e}"))?;
        let end = "The node finds what is newer once it loads the wallet.\n";
        out.write_all((coins + end).as_bytes()).map_err(unsaid)
    }
}

/// Refuses a wallet with more addresses to derive than the user takes, before one is derived.
pub(crate) fn check_addresses(import: &WalletImport, args: &ArgsManager) -> Result<(), String> {
    let most = args.get_int_arg(MAX_ADDRESSES, DEFAULT_MAX_ADDRESSES).map_err(|e| e.0)?;
    let ranges = import.descriptors.iter().filter_map(|(descriptor, _)| descriptor.range);
    let listed: i64 = ranges.map(|(start, end)| (i64::from(end) - i64::from(start)).max(0)).sum();
    let count = listed + import.hd_counters.iter().map(|of| i64::from(of.next_index)).sum::<i64>();
    if count > most {
        return Err(format!(
            "the wallet has {count} addresses to derive, which takes long. To do it, use {MAX_ADDRESSES}={count}"
        ));
    }
    Ok(())
}

/// Whether both paths lead to one file. Neither is opened: this process would lose its lock on the
/// file when it closes it.
#[cfg(unix)]
fn is_same_file(one: &Path, other: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let id = |path| std::fs::metadata(path).map(|of| (of.dev(), of.ino()));
    id(one).is_ok_and(|one| id(other).is_ok_and(|other| one == other))
}

#[cfg(not(unix))]
fn is_same_file(_: &Path, _: &Path) -> bool {
    false
}

impl Drop for Importer<'_> {
    fn drop(&mut self) {
        if let Some(open) = self.open.as_ref().filter(|_| !self.written) {
            open.dirs.remove();
        }
    }
}

/// Refuses a name that could lead into a directory of Core's, for the commands Core has not.
pub(crate) fn inside(name: &str) -> Result<(), String> {
    if Path::new(name).components().all(|part| matches!(part, Component::Normal(_))) {
        return Ok(());
    }
    Err(format!("the wallet's name \"{name}\" leads out of the wallets' directory"))
}

/// [`inside`] and [`free`] for a new wallet.
pub(crate) fn inside_and_free(name: &str) -> Result<(), String> {
    inside(name)?;
    free(name)
}

/// Refuses the names that a wallet needs for the files beside its own.
pub(crate) fn free(name: &str) -> Result<(), String> {
    let is_taken = |part: Component<'_>| {
        // As a filesystem may take it.
        let part = part.as_os_str().to_string_lossy().to_uppercase();
        let whole = part.trim_end_matches(['.', ' ']);
        part.starts_with("WALLET.DAT.RDASHD-")
            || ["WALLET.DAT-JOURNAL", "WALLET.DAT-WAL", "WALLET.DAT-SHM"].contains(&whole)
    };
    match Path::new(name).components().any(is_taken) {
        true => Err(format!("the wallet's name \"{name}\" is that of a file of the node's")),
        false => Ok(()),
    }
}

/// The data directories that were made for a command, each before those in it.
pub(crate) struct NewDirs(Vec<PathBuf>);

impl NewDirs {
    /// The node may not have started yet: a data directory that is not there is made as it makes
    /// one. The directory of the wallet is made with its file.
    // Core: common/init.cpp InitConfig
    pub(crate) fn make(args: &ArgsManager) -> Result<Self, String> {
        let mut made = Self(Vec::new());
        let dirs = [args.get_data_dir_base(), args.get_data_dir_net()];
        for dir in dirs {
            let dir = dir.map_err(|e| e.0)?;
            if let Err(e) = made.add(&dir) {
                made.remove();
                return Err(format!("{}: {e}", dir.display()));
            }
        }
        Ok(made)
    }

    fn add(&mut self, data_dir: &Path) -> std::io::Result<()> {
        if data_dir.try_exists()? {
            return Ok(());
        }
        #[cfg_attr(not(unix), expect(unused_mut))]
        let mut new = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut new, 0o700);
        let wallets = data_dir.join("wallets");
        let mut missing: Vec<_> = wallets.ancestors().take_while(|dir| !dir.is_dir()).collect();
        while let Some(dir) = missing.pop() {
            match new.create(dir) {
                Ok(()) => self.0.push(dir.to_owned()),
                // Another program was faster.
                Err(_) if dir.is_dir() => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Removes those that nothing is in, for a command that made no wallet. A data directory that
    /// stays, as with the file of its lock, keeps its `wallets`: without it the node would have
    /// new wallets beside the chain.
    pub(crate) fn remove(&self) {
        for dir in self.0.iter().rev() {
            let alone = |dir: &Path| std::fs::read_dir(dir).is_ok_and(|all| all.count() == 1);
            if !dir.ends_with("wallets") || dir.parent().is_some_and(alone) {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
}

fn phrase_options(args: &ArgsManager) -> Result<PhraseOptions, String> {
    let text = |name| args.get_arg(name, "").map_err(|e| e.0);
    let rules = match text(RULES)?.as_str() {
        _ if !args.is_arg_set(RULES) => None,
        "core" => Some(MnemonicCompat::DashCore),
        "bip39" => Some(MnemonicCompat::Bip39),
        other => return Err(format!("{RULES}={other}: it is core or bip39")),
    };
    let birth = match text(BIRTH)?.as_str() {
        _ if !args.is_arg_set(BIRTH) => None,
        date => {
            Some(parse_birth(date).ok_or_else(|| format!("{BIRTH}={date}: it is not YYYY-MM-DD"))?)
        }
    };
    Ok(PhraseOptions {
        rules,
        weak_checksum: args.get_bool_arg(WEAK_CHECKSUM, false).map_err(|e| e.0)?,
        birth,
    })
}

/// Writes the wallet `name`, and says what is in it and what is not.
fn write(loader: &dyn WalletLoader, name: &str, plan: Plan) -> Result<String, String> {
    let Plan {
        import,
        notes,
    } = plan;
    let has_keys =
        import.seed.is_some() || !import.keys.is_empty() || !import.descriptors.is_empty();
    let is_open = import.encrypt_with.is_none()
        && import.flags & flags::DISABLE_PRIVATE_KEYS == 0
        && has_keys;
    let report = loader.import(name, import).map_err(|e| e.to_string())?;
    let mut text = format!("Wallet \"{name}\" is written.\n");
    for (kind, count) in &report.counts {
        text += &format!("  {kind}: {count}\n");
    }
    if is_open {
        text += "It is not encrypted: who can read its file has its secret keys.\n";
    }
    for warning in &report.warnings {
        text += &format!("Warning: {}\n", shown(warning));
    }
    if !notes.is_empty() {
        text += "What is changed or left out (the wallet keeps this list):\n";
        for note in &notes {
            text += &format!("  {}\n", shown(&note.to_string()));
        }
    }
    Ok(text)
}

/// Whether the outputs of such a transaction are coins. One that is not in a block yet counts,
/// since the node sends it again.
fn has_coins(tx: &WalletTx) -> bool {
    match tx.state {
        TxState::Confirmed {
            ..
        }
        | TxState::InMempool => true,
        TxState::Conflicted {
            ..
        } => false,
        TxState::Inactive {
            abandoned,
        } => !abandoned && !tx.tx.is_coinbase(),
    }
}

/// The coins of the new wallet, read back from its file, as its own transactions tell them.
fn unspent(loader: &dyn WalletLoader, name: &str) -> Result<String, WalletError> {
    let loaded = loader.load(name, None)?;
    let mut text = String::new();
    let read = loaded.wallet.with(&mut |ops| {
        let mut sums = [(0, 0); 2];
        ops.unspent_outpoints(&mut |tx, index| {
            if ops.tx(&tx.txid()).is_some_and(|tx| has_coins(&tx)) {
                let output = &tx.outputs()[index as usize];
                let mine = ops.is_mine(output.script_pubkey().as_bytes());
                let sum = &mut sums[usize::from(!mine.contains(IsMine::SPENDABLE))];
                sum.0 += 1;
                sum.1 += output.value();
            }
        });
        let [(coins, amount), (watched, watched_amount)] = sums;
        text = format!("Unspent coins: {coins}, {} DASH\n", format_money(amount));
        if watched > 0 {
            let amount = format_money(watched_amount);
            text += &format!("Unspent coins that are only watched: {watched}, {amount} DASH\n");
        }
        if !ops.info().private_keys_enabled {
            text += "The wallet has no secret keys: it watches these coins, and can spend none.\n";
        }
        Ok(())
    });
    loader.unload(loaded.wallet, None)?;
    read.map(|()| text)
}

#[cfg(test)]
mod tests {
    use dash_params::{ChainParamsBuilder, Network, Release};
    use dashd_wallet_api::RootImport;
    use key_wallet::account::StandardAccountType::{BIP32Account, BIP44Account};
    use key_wallet::{AccountType, ChildIndex};

    use super::*;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                         abandon abandon about";

    /// In the form that is hashed: the accents are characters of their own.
    const FRENCH: &str = "abaisser agre\u{301}able inductif agre\u{301}able e\u{301}ligible achat \
                          bolide boucle amateur exister de\u{301}rober bloquer\n\n";

    fn regtest() -> ChainSetup {
        ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap()
    }

    fn fixture(file: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../dash-coreimport/tests/data/wallet")
            .join(file)
    }

    fn secrets(input: &[u8]) -> Secrets<&[u8]> {
        Secrets::new(input, false)
    }

    fn passphrase(plan: &Plan) -> Option<&[u8]> {
        plan.import.encrypt_with.as_ref().map(SecretBytes::as_bytes)
    }

    /// The master key a phrase makes, or why there is none.
    fn master(options: &PhraseOptions, input: &[u8]) -> Result<Vec<u8>, String> {
        let plan = phrase_plan(options, &regtest(), None, secrets(input))?;
        match plan.import.seed.unwrap().root {
            RootImport::MasterKey {
                secret,
                ..
            } => Ok(secret.to_vec()),
            RootImport::Seed(_) => panic!("a master key"),
        }
    }

    fn rules(rules: MnemonicCompat) -> PhraseOptions {
        PhraseOptions {
            rules: Some(rules),
            ..PhraseOptions::default()
        }
    }

    #[test]
    fn a_mark_or_another_encoding_is_not_typed() {
        for line in ["", "hunter2", "p\u{e4}ss \u{1f511}"] {
            assert!(as_typed(line.as_bytes()));
        }
        for line in [&b"\xef\xbb\xbfhunter2"[..], b"\xff\xfeh\0", b"h\0u\0", b"p\xe4ss"] {
            assert!(!as_typed(line));
            #[cfg(windows)]
            assert!(secrets(line).line("Passphrase").is_err());
        }
    }

    #[test]
    fn a_line_that_is_too_long_ends_with_its_end() {
        let input = [&[b'x'; MAX_SECRET + 1000][..], b"\nnext\n"].concat();
        let mut secrets = secrets(&input);
        assert_eq!(secrets.line("Passphrase").unwrap_err(), "the line is too long");
        assert_eq!(**secrets.line("Passphrase").unwrap(), *b"next");
    }

    #[test]
    fn a_wallet_keeps_its_passphrase_unless_told() {
        let plan = |file: &str, encrypt, input: &[u8]| {
            let source = wallet::read(&fixture(file)).map_err(|e| e.to_string())?;
            core_plan(source, &regtest(), encrypt, secrets(input))
        };
        let truth = std::fs::read(fixture("bdb-encrypted.json")).unwrap();
        let truth: serde_json::Value = serde_json::from_slice(&truth).unwrap();
        let old = truth["wallet_passphrase"].as_str().unwrap();
        let line = format!("{old}\r\n");
        assert_eq!(
            passphrase(&plan("bdb-encrypted.dat", None, line.as_bytes()).unwrap()),
            Some(old.as_bytes())
        );
        let plain = plan("bdb-encrypted.dat", Some(false), line.as_bytes()).unwrap();
        assert_eq!(passphrase(&plain), None);
        assert!(plan("bdb-encrypted.dat", None, b"wrong\n").is_err());
        assert!(plan("bdb-encrypted.dat", None, b"").err().unwrap().contains("no input"));

        for file in ["bdb-hd.dat", "bdb-hd.records", "bdb-hd.dump"] {
            assert_eq!(passphrase(&plan(file, None, b"").unwrap()), None);
            let encrypted = plan(file, Some(true), b"new").unwrap();
            assert_eq!(passphrase(&encrypted), Some(&b"new"[..]));
            assert_eq!(plan(file, Some(true), b"\n").err().unwrap(), "the passphrase is empty");
        }
        // The addresses of testnet are regtest's.
        let testnet = ChainParamsBuilder::new(Network::Testnet3, Release::V24_0).build().unwrap();
        let refusal =
            core_plan(wallet::read(&fixture("bdb-hd.dat")).unwrap(), &testnet, None, secrets(b""))
                .err();
        assert!(refusal.unwrap().ends_with("the wallet is of another chain"));
        assert!(plan("PROVENANCE.md", None, b"").err().unwrap().contains("not a Dash Core wallet"));
    }

    #[test]
    fn a_phrase_makes_the_seed_of_its_wallet() {
        let any = PhraseOptions::default();
        let plain = master(&any, format!("{WORDS}\n\n").as_bytes()).unwrap();
        let spaced = format!("  {}\n\n", WORDS.replace(' ', "\t  "));
        assert!(master(&any, spaced.as_bytes()).unwrap() == plain);
        assert!(master(&any, format!("{WORDS}\nTREZOR\n").as_bytes()).unwrap() != plain);

        // Unicode's two ways to write an e with an accent are one to BIP39, and two to Core.
        let typed = |e: &str| format!("{WORDS}\ncaf{e}\n");
        let (one, two) = (typed("\u{e9}"), typed("e\u{301}"));
        assert!(master(&any, one.as_bytes()).unwrap_err().contains("-mnemonicrules"));
        let (core, bip39) = (rules(MnemonicCompat::DashCore), rules(MnemonicCompat::Bip39));
        let of = |options, input: &str| master(options, input.as_bytes()).unwrap();
        assert!(of(&bip39, &one) == of(&bip39, &two));
        assert!(of(&core, &one) != of(&core, &two));
        assert!(of(&core, &two) == of(&bip39, &two));

        // The phrase is kept in the form that every wallet makes these keys of.
        let kept = |options, input: &str| {
            let plan = phrase_plan(options, &regtest(), None, secrets(input.as_bytes()));
            plan.unwrap().import.seed.unwrap().phrase.unwrap()
        };
        assert_eq!(kept(&bip39, &one).passphrase.as_bytes(), "cafe\u{301}".as_bytes());
        assert_eq!(kept(&core, &one).passphrase.as_bytes(), "caf\u{e9}".as_bytes());
        let composed = FRENCH.replace("e\u{301}", "\u{e9}");
        assert_ne!(composed, FRENCH);
        assert_eq!(kept(&any, &composed).mnemonic.as_bytes(), FRENCH.trim_end().as_bytes());
    }

    /// The chains are the ones `key-wallet` gives the accounts of the mobile wallets.
    #[test]
    fn a_phrase_finds_the_keys_of_the_mobile_wallets() {
        let standard = |standard_account_type| AccountType::Standard {
            index: ChildIndex::ZERO,
            standard_account_type,
        };
        let accounts: [(AccountType, &[&str]); 5] = [
            (standard(BIP44Account), &["/0", "/1"]),
            (standard(BIP32Account), &["/0", "/1"]),
            (
                AccountType::CoinJoin {
                    index: ChildIndex::ZERO,
                },
                &["/0", "/1"],
            ),
            (AccountType::ProviderVotingKeys, &[""]),
            (AccountType::ProviderOwnerKeys, &[""]),
        ];
        for (chain, network) in [
            (Network::Main, key_wallet::Network::Mainnet),
            (Network::Testnet3, key_wallet::Network::Testnet),
        ] {
            let chain = ChainParamsBuilder::new(chain, Release::V24_0).build().unwrap();
            let input = format!("{WORDS}\n\n");
            let options = PhraseOptions::default();
            let plan = phrase_plan(&options, &chain, None, secrets(input.as_bytes())).unwrap();
            let mut found: Vec<_> = plan
                .import
                .descriptors
                .iter()
                .map(|(d, _)| d.descriptor.split_once('/').unwrap().1.replace('h', "'"))
                .collect();
            let mut expected: Vec<_> = accounts
                .iter()
                .flat_map(|(account, chains)| {
                    let path = account.derivation_path(network).to_string();
                    let path = path.trim_start_matches("m/").to_owned();
                    chains.iter().map(move |chain| format!("{path}{chain}/*)"))
                })
                .collect();
            // dashj's masternodeHoldingsDerivationPath, which `key-wallet` has no account for.
            expected.push(format!("9'/{}'/3'/0'/*)", chain.addr_params.bip44_idx));
            found.sort();
            expected.sort();
            assert_eq!(found, expected);
        }
    }

    #[test]
    fn a_weak_checksum_is_taken_only_when_asked() {
        let truth = std::fs::read(fixture("desc-weak.json")).unwrap();
        let truth: serde_json::Value = serde_json::from_slice(&truth).unwrap();
        let input = format!("{}\n\n", truth["mnemonic"].as_str().unwrap());
        let refusal = master(&PhraseOptions::default(), input.as_bytes()).unwrap_err();
        assert!(refusal.contains("-weakchecksum"));
        let weak = PhraseOptions {
            weak_checksum: true,
            ..PhraseOptions::default()
        };
        let core = core_plan(
            wallet::read(&fixture("desc-weak.dat")).unwrap(),
            &regtest(),
            None,
            secrets(b""),
        );
        let RootImport::MasterKey {
            secret,
            ..
        } = core.unwrap().import.seed.unwrap().root
        else {
            panic!("a master key")
        };
        assert!(master(&weak, input.as_bytes()).unwrap() == secret.to_vec());
        // The option says nothing of a phrase that is right, or that Core never had.
        let good = format!("{WORDS}\n\n");
        assert!(
            master(&weak, good.as_bytes()) == master(&PhraseOptions::default(), good.as_bytes())
        );
        assert!(master(&weak, FRENCH.as_bytes()).is_ok());
        let bip39 = PhraseOptions {
            weak_checksum: true,
            ..rules(MnemonicCompat::Bip39)
        };
        assert!(master(&bip39, input.as_bytes()).unwrap_err().contains("-weakchecksum, and not"));
        let unknown = master(&weak, b"abandon abandon nonesuch\n\n").unwrap_err();
        assert!(!unknown.contains("nonesuch"), "an error quotes no word");
    }

    #[test]
    fn a_wallet_with_very_many_addresses_needs_an_option() {
        let source = wallet::read(&fixture("desc-mnemonic.dat")).unwrap();
        let mut import = core_plan(source, &regtest(), None, secrets(b"")).unwrap().import;
        let check = |import: &WalletImport, option: &[&str]| {
            let args = ArgsManager::new();
            setup_args(&args);
            let argv = [&["rdash-wallet"], option].concat();
            args.parse_parameters(&argv.into_iter().map(str::to_owned).collect::<Vec<_>>())
                .unwrap();
            check_addresses(import, &args)
        };
        assert_eq!(check(&import, &[]), Ok(()));
        for (descriptor, _) in &mut import.descriptors {
            descriptor.range = None;
        }
        import.descriptors[0].0.range = Some((0, 10_000_000));
        let refusal = check(&import, &[]).unwrap_err();
        assert!(refusal.ends_with("use -maxaddresses=10000000"), "{refusal}");
        assert_eq!(check(&import, &["-maxaddresses=10000000"]), Ok(()));

        let source = wallet::read(&fixture("bdb-hd.dat")).unwrap();
        let mut import = core_plan(source, &regtest(), None, secrets(b"")).unwrap().import;
        assert_eq!(check(&import, &[]), Ok(()));
        import.hd_counters[0].next_index = 2_000_000;
        assert!(check(&import, &[]).is_err());
    }

    #[test]
    fn a_birth_is_a_date() {
        assert_eq!(parse_birth("2020-01-02"), Some(1_577_836_800));
        assert_eq!(parse_birth("1970-01-01"), Some(1));
        for date in ["2020-02-30", "2020", "yesterday", ""] {
            assert_eq!(parse_birth(date), None);
        }
    }

    #[test]
    fn a_line_too_long_is_refused() {
        assert_eq!(secrets(&[b'a'; MAX_SECRET]).line("x").unwrap().len(), MAX_SECRET);
        assert!(secrets(&[b'a'; MAX_SECRET + 1]).line("x").is_err());
    }
}
