//! [`WalletService`]: the loaded wallets.

mod events;
mod migrate;
mod paths;
mod recover;
mod registry;
mod settings;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use dash_args::SettingsValue;
use dash_params::ChainSetup;
use dash_signing::script::parse_hex;
use dashd_wallet_api::{
    BlockKey, ChainError, ChainNotifications, Converted, CreateOptions, ImportReport, Loaded,
    LoaderListener, LockState, Migrated, NoChain, SecretBytes, Subscription, Wallet, WalletChain,
    WalletError, WalletImport, WalletKind, WalletLoader, flags,
};

use self::events::Events;
pub use self::recover::Recovered;
use self::registry::{Entry, Loading, Registry};
use crate::auto_backup::AutoBackups;
use crate::coins::CoinRules;
use crate::coins::mixing::create_salt;
use crate::db::{Db, FileError, Format, OsFs, Status, Storage, data_file, tables};
use crate::encrypt::{PASSPHRASE_WITHOUT_KEYS, encryption_failed};
use crate::export::export;
use crate::external_signer::{ExternalSigner, SIGNER_WITH_KEYS, SIGNER_WITHOUT_DESCRIPTORS};
use crate::import::Import;
use crate::inbox::{Apply as _, Buffered};
use crate::keys::{HdDefaults, Kdf, Keystore, invalid_mnemonic};
use crate::notify::{Listeners, may_wait};
use crate::options::ReadOptions;
use crate::spk::descriptor::WalletDescriptor;
use crate::spk::{SpkParams, legacy, rows};
use crate::state::{Transaction, WalletState, tag};
use crate::stored::{FEATURE_LATEST, LoadError, Stored, kind, kind_of};
use crate::wallet::LoadedWallet;
use crate::{Result, lock};

const NOT_ENCRYPTED: &str = "Make sure to encrypt your wallet and delete all non-encrypted backups \
                             after you have verified that the wallet works!";

pub struct ServiceConfig {
    pub params: Arc<ChainSetup>,
    /// The network's data directory, as an absolute path.
    pub datadir: PathBuf,
    /// `-walletdir`.
    pub wallet_dir: Option<PathBuf>,
    /// Whether `-wallet` is set at all, in the settings file or negated too.
    pub wallet_arg_set: bool,
    /// `-unsafesqlitesync`.
    pub unsafe_sync: bool,
    /// `-walletcrosschain`.
    pub cross_chain: bool,
    pub options: ReadOptions,
    /// `-createwalletbackups` and `-walletbackupsdir`.
    pub backups: Arc<AutoBackups>,
    /// `-keypool`.
    pub keypool: u32,
    pub hd: HdDefaults,
    /// What the next wallets get once one with keys and without a passphrase was made with `hd`;
    /// `None` for the same.
    pub hd_later: Option<HdDefaults>,
    /// `-signer`.
    pub signer: String,
    /// `-enablecoinjoin`.
    pub coinjoin_enabled: bool,
    /// `-coinjoinrounds`, which `setcoinjoinrounds` changes.
    pub coinjoin_rounds: Arc<AtomicI32>,
}

/// Core's `WalletContext`, for wallets of this program's own format.
// Core: wallet/context.h:42
pub struct WalletService {
    config: ServiceConfig,
    spk_params: Arc<SpkParams>,
    storage: Arc<Storage>,
    kdf: Arc<Kdf>,
    chain: Arc<dyn WalletChain>,
    events: Arc<Events>,
    registry: Registry,
    listeners: Listeners<dyn LoaderListener>,
    /// Taken to change the settings file's list of wallets.
    settings: Mutex<()>,
    /// Whether a load fills the wallet's key pool. That of a new wallet always is.
    fills_pools: bool,
    /// Whether a new wallet has used up [`ServiceConfig::hd`].
    hd_taken: AtomicBool,
}

impl WalletService {
    pub fn new(config: ServiceConfig, chain: Arc<dyn WalletChain>) -> Arc<WalletService> {
        let storage = Storage::new(&config.params, Arc::new(OsFs), tables::ALL, config.unsafe_sync);
        let kdf = Kdf::new(&config.params);
        Self::with_storage(config, (storage, kdf), chain)
    }

    /// A service without a node, as Core's wallet tool runs. It loads a wallet without filling
    /// its key pool.
    pub fn offline(config: ServiceConfig) -> Arc<WalletService> {
        let storage = Storage::new(&config.params, Arc::new(OsFs), tables::ALL, config.unsafe_sync);
        let kdf = Kdf::new(&config.params);
        let mut service = Self::unshared(config, (storage, kdf), Arc::new(NoChain));
        service.fills_pools = false;
        Arc::new(service)
    }

    pub(crate) fn with_storage(
        config: ServiceConfig,
        storage: (Storage, Kdf),
        chain: Arc<dyn WalletChain>,
    ) -> Arc<WalletService> {
        Arc::new(Self::unshared(config, storage, chain))
    }

    fn unshared(
        config: ServiceConfig,
        (storage, kdf): (Storage, Kdf),
        chain: Arc<dyn WalletChain>,
    ) -> WalletService {
        WalletService {
            spk_params: SpkParams::new(&config.params, config.keypool, &config.hd),
            kdf: Arc::new(kdf),
            config,
            storage: Arc::new(storage),
            events: Events::new(Arc::clone(&chain)),
            chain,
            registry: Registry::default(),
            listeners: Listeners::new(),
            hd_taken: AtomicBool::new(false),
            settings: Mutex::new(()),
            fills_pools: true,
        }
    }

    /// `VerifyWallets`: checks the wallet directory and the file of each wallet to load at startup.
    /// The chain has been told why when it fails.
    // Core: wallet/load.cpp:28
    pub fn verify_startup_wallets(&self) -> Result<()> {
        self.verify_startup().map_err(|text| self.init_error(text))
    }

    /// `LoadWallets`; the names of the wallets it loaded. It relies on
    /// [`verify_startup_wallets`](Self::verify_startup_wallets), which has warned of a repeated name
    /// and of a file it skips. The chain has been told why when it fails.
    // Core: wallet/load.cpp:108
    pub fn load_startup_wallets(&self) -> Result<Vec<String>> {
        may_wait()?;
        self.load_named(&self.chain.settings_list("wallet")).map_err(|text| self.init_error(text))
    }

    fn init_error(&self, text: String) -> WalletError {
        self.chain.init_error(&text);
        WalletError::Wallet(text)
    }

    fn verify_startup(&self) -> std::result::Result<(), String> {
        let dir = self.base().map_err(|e| e.text)?;
        tracing::info!("Using wallet directory {}", dir.display());
        self.chain.init_message("Verifying wallet(s)…");
        if !self.config.wallet_arg_set {
            match self.storage.open(&dir, false) {
                Ok(_) => {
                    let list = SettingsValue::Arr(vec![SettingsValue::Str(String::new())]);
                    self.chain.update_rw_setting("wallet", Some(list.write()), false);
                }
                Err(e) => tracing::info!("No unnamed wallet is loaded: {e}"),
            }
        }
        self.verify_named(&self.chain.settings_list("wallet"))
    }

    pub(crate) fn verify_named(&self, names: &[String]) -> std::result::Result<(), String> {
        let dir = self.base().map_err(|e| e.text)?;
        let mut seen = BTreeSet::new();
        for name in names {
            if !seen.insert(paths::compared(paths::join(&dir, name).into_os_string())) {
                self.chain.init_warning(&format!("Ignoring duplicate -wallet {name}."));
                continue;
            }
            match self.open_existing(&dir, name, true) {
                Ok(_) => {}
                Err(e) if e.status == Status::NotFound => {
                    let text = format!("Skipping -wallet path that doesn't exist. {e}");
                    self.chain.init_warning(&text);
                }
                Err(e) if e.status == Status::Core => {
                    self.chain.init_warning(&format!("Skipping -wallet {name}. {e}"));
                }
                Err(e) => return Err(e.text),
            }
        }
        Ok(())
    }

    /// `StartWallets`, for those loaded at start, once the node takes transactions.
    // Core: wallet/load.cpp:147
    pub fn start_wallets(&self) {
        for wallet in self.registry.list() {
            Self::meet_mempool(&wallet);
        }
    }

    pub(crate) fn load_named(&self, names: &[String]) -> std::result::Result<Vec<String>, String> {
        let dir = self.base().map_err(|e| e.text)?;
        let (mut seen, mut loaded) = (BTreeSet::new(), Vec::new());
        let warn = |warnings: &mut Vec<String>| {
            if !warnings.is_empty() {
                self.chain.init_warning(&std::mem::take(warnings).join("\n"));
            }
        };
        for name in names {
            if !seen.insert(paths::compared(name.into())) {
                continue;
            }
            let loading = self.registry.start_loading(name, false).map_err(|e| e.to_string())?;
            let db = match self.open_existing(&dir, name, false) {
                Ok(db) => db,
                Err(e) if matches!(e.status, Status::NotFound | Status::Core) => continue,
                Err(e) => return Err(e.text),
            };
            let mut warnings = Vec::new();
            let result = self
                .read(name, db, "", None, &mut warnings)
                .and_then(|entry| self.publish(entry, &mut Some(loading), &mut warnings, &warn));
            warn(&mut warnings);
            result?;
            loaded.push(name.clone());
        }
        Ok(loaded)
    }

    #[cfg(test)]
    pub(crate) fn loaded(&self, name: &str) -> Arc<LoadedWallet> {
        let wallet = self.registry.list().into_iter().find(|wallet| wallet.name() == name);
        wallet.expect("is loaded")
    }

    #[cfg(test)]
    pub(crate) fn is_stopping(&self) -> bool {
        self.registry.is_stopping()
    }

    #[cfg(test)]
    pub(crate) fn follows_chain(&self) -> bool {
        self.events.is_running()
    }

    /// The blocks queued and not applied, for the slowest loaded wallet. One that is still loading
    /// does not count.
    pub fn backlog(&self) -> usize {
        self.events.inboxes.backlog()
    }

    /// Runs `f` once the backlog is at or below `n`; at once if it already is.
    pub fn on_backlog_below(&self, n: usize, f: Box<dyn FnOnce() + Send>) {
        self.events.inboxes.on_backlog_below(n, f);
    }

    /// Refuses every new call, waits for the ones under way and closes every wallet's file, also
    /// under a caller that still has its handle, and that of a wallet being unloaded. Err, with
    /// nothing done, on a thread that is telling a listener something.
    // Core: wallet/load.cpp:160 FlushWallets, :172 UnloadWallets
    pub fn shutdown(&self) -> Result<()> {
        may_wait()?;
        while let Some((loaded, leaving)) = self.registry.close() {
            for entry in loaded.into_iter().rev() {
                self.listeners.each(|listener| listener.unloading(entry.wallet.name()));
                self.close(&entry.wallet);
            }
            for wallet in leaving.iter().filter_map(Weak::upgrade) {
                self.close(&wallet);
            }
            self.registry.wait_for_leaving(|one| leaving.iter().any(|wallet| wallet.ptr_eq(one)));
        }
        Ok(())
    }

    /// Whether the wallet `name` is one of this program's, wherever its name leads.
    pub fn is_ours(&self, name: &str) -> bool {
        self.base().is_ok_and(|dir| {
            let file = data_file(&paths::join(&dir, name));
            self.storage.format(&file).is_ok_and(|format| format == Format::Ours)
        })
    }

    fn base(&self) -> std::result::Result<PathBuf, FileError> {
        match &self.config.wallet_dir {
            Some(dir) => paths::check_wallet_dir(dir),
            None => Ok(paths::default_wallet_dir(&self.config.datadir)),
        }
    }

    fn open_existing(
        &self,
        dir: &Path,
        name: &str,
        verify: bool,
    ) -> std::result::Result<Db, FileError> {
        self.storage.open(&paths::existing(dir, name)?, verify)
    }

    /// The tip, once every event of the blocks up to it was told: what is told from here on is
    /// about later blocks.
    fn told_tip(&self) -> std::result::Result<Option<BlockKey>, String> {
        let tip = self.chain.tip();
        match self.chain.sync_notifications() {
            // A chain that has stopped has nothing left to tell.
            Ok(()) | Err(ChainError::Stopped) => Ok(tip),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Reads and publishes a wallet, and returns the warnings too. `new` as in [`Self::read`].
    fn start(
        &self,
        name: &str,
        db: Db,
        loading: &mut Option<Loading<'_>>,
        new: Option<Keystore>,
    ) -> std::result::Result<Loaded, String> {
        let failed = match new {
            Some(_) => "Wallet creation failed. ",
            None => "Wallet loading failed. ",
        };
        let mut warnings = Vec::new();
        let entry = self.read(name, db, failed, new, &mut warnings)?;
        let wallet = self
            .publish(entry, loading, &mut warnings, &|_| ())
            .map_err(|e| format!("{failed}{e}"))?;
        Self::meet_mempool(&wallet);
        Ok(Loaded {
            wallet,
            warnings,
        })
    }

    /// `AutoBackupWallet` of the file, before anything is written to it; its warnings. A file of an
    /// unknown version or kind is not written to, and needs no backup.
    // Core: wallet/wallet.cpp:3248
    fn back_up_file(
        &self,
        name: &str,
        db: &Db,
        failed: &str,
    ) -> std::result::Result<Vec<String>, String> {
        let kind = self
            .storage
            .check_versions(db)
            .map_err(LoadError::from)
            .and_then(|()| kind(&db.conn))
            .map_err(|e| load_error(&e, db.file(), failed))?;
        let outcome = self.config.backups.before_load(
            name,
            kind == WalletKind::Descriptor,
            db.file(),
            self.chain.now(),
            |dest| db.auto_backup(dest).map_err(|e| e.to_string()),
            |line| tracing::info!("{} {}", tag(name), line.trim_end()),
        );
        outcome.error.map_or(Ok(outcome.warnings), |e| Err(format!("{failed}{e}")))
    }

    /// `new` has the keys of a wallet that was just made: unlocked, so that they fill its pools.
    // Core: wallet/wallet.cpp:3236 CWallet::Create
    fn read(
        &self,
        name: &str,
        db: Db,
        failed: &str,
        new: Option<Keystore>,
        warnings: &mut Vec<String>,
    ) -> std::result::Result<Entry, String> {
        self.chain.init_message("Loading wallet…");
        let known = self.told_tip().map_err(|e| format!("{failed}{e}"))?;
        let created = new.is_some();
        if !created {
            warnings.extend(self.back_up_file(name, &db, failed)?);
        }
        let mut state = self.read_state(name, db, Arc::clone(&self.chain), failed)?;
        let fills = self.fills_pools || created;
        match new {
            Some(keys) => *state.keys_mut() = keys,
            None => {
                self.check_hd(&state, name, failed)?;
                self.warn_in_clear(is_in_clear(&state));
            }
        }
        let options = (self.config.options)(&*self.chain).map_err(|e| format!("{failed}{e}"))?;
        state.set_options(&options);
        state.set_backups(Arc::clone(&self.config.backups), created);
        // Core: wallet/wallet.cpp:3543
        if fills {
            let mut transaction = Transaction::new(&mut state);
            transaction
                .state()
                .top_up(None)
                .and_then(|_| transaction.commit())
                .map_err(|e| format!("{failed}{e}"))?;
        }
        let (open, closed) = channel();
        let files = (Arc::clone(&self.storage), Arc::clone(&self.kdf));
        let wallet = LoadedWallet::new(name, state, self.chain.clone(), files, open);
        if created {
            // Core: wallet/wallet.cpp:3389
            let outcome = wallet.back_up_new().map_err(|e| format!("{failed}{e}"))?;
            if let Some(error) = outcome.error {
                return Err(format!("{failed}{error}"));
            }
            warnings.extend(outcome.warnings);
            let in_clear = wallet.scope(|ops| Ok(is_in_clear(ops.state)));
            self.warn_in_clear(in_clear.map_err(|e| format!("{failed}{e}"))?);
        }
        warnings.extend(options.warnings);
        Ok(Entry {
            attached: self.events.attach(&wallet).map_err(|e| format!("{failed}{e}"))?,
            wallet,
            known,
            closed,
        })
    }

    // Core: wallet/wallet.cpp:3420
    fn warn_in_clear(&self, is_in_clear: bool) {
        if is_in_clear {
            self.chain.set_misc_warning(NOT_ENCRYPTED);
        }
    }

    fn read_state(
        &self,
        name: &str,
        mut db: Db,
        chain: Arc<dyn WalletChain>,
        failed: &str,
    ) -> std::result::Result<WalletState, String> {
        let file = db.file().to_owned();
        self.storage
            .migrate(&mut db)
            .map_err(LoadError::from)
            .and_then(|()| {
                WalletState::load(db, name, chain, self.spk_params.clone(), self.coin_rules())
            })
            .map_err(|e| load_error(&e, &file, failed))
    }

    fn check_hd(
        &self,
        state: &WalletState,
        name: &str,
        failed: &str,
    ) -> std::result::Result<(), String> {
        self.hd_conflict(state)
            .map_or(Ok(()), |conflict| Err(format!("{failed}Error loading {name}: {conflict}")))
    }

    /// Reads an imported wallet back, and refuses what a load would.
    fn check_import(&self, name: &str, db: Db, import: &Import) -> std::result::Result<(), String> {
        let (chain, params) = (Arc::clone(&self.chain), self.spk_params.clone());
        let state = WalletState::load(db, name, chain, params, self.coin_rules())
            .map_err(|e| e.to_string())?;
        let genesis = match self.config.cross_chain {
            true => None,
            false => state.genesis_conflict(),
        };
        if let Some(conflict) = self.hd_conflict(&state).or(genesis) {
            return Err(conflict.into());
        }
        match import.opens(&state) {
            Ok(true) => Ok(()),
            Ok(false) => Err("The secret keys are not those of the wallet's scripts".into()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// What `-usehd` says against a wallet that is there already.
    // Core: wallet/wallet.cpp:3405
    fn hd_conflict(&self, state: &WalletState) -> Option<&'static str> {
        let use_hd = self.config.hd.use_hd?;
        if state.flags() & flags::DISABLE_PRIVATE_KEYS != 0 || use_hd == state.hd_enabled() {
            return None;
        }
        Some(if use_hd {
            "You can't enable HD on an already existing non-HD wallet"
        } else {
            "You can't disable HD on an already existing HD wallet"
        })
    }

    /// Brings the wallet to the chain's tip, tells the listeners of it and lists it. The wallets'
    /// thread applies what comes later. It adds to `warnings`, also when it fails: then the name
    /// stays in `loading` and the file is closed. `warn` gets them before the listeners.
    // Core: wallet/wallet.cpp:496-498
    fn publish(
        &self,
        mut entry: Entry,
        loading: &mut Option<Loading<'_>>,
        warnings: &mut Vec<String>,
        warn: &dyn Fn(&mut Vec<String>),
    ) -> std::result::Result<Arc<LoadedWallet>, String> {
        if let Some(loading) = loading {
            loading.started(&entry.wallet);
        }
        let brought = self.bring_up(&mut entry, warnings);
        warn(warnings);
        if let Err(e) = brought {
            entry.fail();
            return Err(e);
        }
        let wallet: Arc<dyn Wallet> = entry.wallet.clone();
        self.listeners.each(|listener| listener.loaded(&wallet));
        entry.wallet.release_notices();
        while !self.events.inboxes.go_live(entry.attached.id()) {
            if let Err(e) = self.apply_buffered(&mut entry) {
                self.listeners.each(|listener| listener.unloading(entry.wallet.name()));
                drop(wallet);
                entry.fail();
                return Err(e);
            }
        }
        let loaded = Arc::clone(&entry.wallet);
        self.registry.add(entry);
        *loading = None;
        Ok(loaded)
    }

    /// `postInitProcess`: gives the mempool what the wallet has and it does not, and the wallet
    /// what is in the mempool. An error has been logged, and shows at the wallet's next use.
    // Core: wallet/wallet.cpp:3730
    fn meet_mempool(wallet: &LoadedWallet) {
        // The blocks that took their transactions out of the mempool are applied first.
        match wallet.sync_with_chain() {
            Ok(()) => {}
            Err(WalletError::Chain(ChainError::Stopped)) => return,
            Err(e) => {
                tracing::warn!("{} Did not read the mempool: {e}", tag(wallet.name()));
                return;
            }
        }
        let _ = wallet.locked(|ops| Ok(ops.state.resubmit(false, true)));
        let _ = wallet.locked(|ops| ops.meet_mempool());
    }

    /// The first part of `publish`: what the wallet has missed.
    fn bring_up(
        &self,
        entry: &mut Entry,
        warnings: &mut Vec<String>,
    ) -> std::result::Result<(), String> {
        if !self.config.cross_chain {
            entry.wallet.check_genesis()?;
        }
        warnings.extend(entry.wallet.catch_up(entry.known)?);
        self.apply_buffered(entry)?;
        // Core: wallet/wallet.cpp:134, :3559
        let locks = entry.wallet.locked(|ops| {
            ops.state.write(|state| {
                state.salt_at_load()?;
                state.lock_at_load()
            })
        });
        locks.map_err(|e| e.to_string())
    }

    fn finish_load(
        &self,
        name: &str,
        db: Db,
        loading: &mut Option<Loading<'_>>,
        load_on_startup: Option<bool>,
    ) -> Result<Loaded> {
        let mut loaded = self.start(name, db, loading, None).map_err(WalletError::Wallet)?;
        loaded.warnings.extend(self.update_setting(name, load_on_startup));
        Ok(loaded)
    }

    fn apply_buffered(&self, entry: &mut Entry) -> std::result::Result<(), String> {
        loop {
            match self.events.inboxes.next_buffered(entry.attached.id()) {
                Buffered::Event(event) => entry.wallet.apply(event).map_err(|e| e.to_string())?,
                Buffered::Overflowed => {
                    let tip = self.told_tip()?;
                    self.events.inboxes.keep_again(entry.attached.id());
                    entry.wallet.catch_up_again(entry.known)?;
                    entry.known = tip;
                }
                Buffered::Empty => return Ok(()),
            }
        }
    }

    /// The descriptors of the device that is connected, and whether each becomes the active one for
    /// change or for the other addresses. As in Core, the last one of the BIP44 purpose is.
    // Core: wallet/wallet.cpp:4482-4519
    fn device_descriptors(
        &self,
    ) -> std::result::Result<Vec<(WalletDescriptor, Option<bool>)>, String> {
        let chain = self.config.params.network.network_id();
        let device = ExternalSigner::connected(&self.config.signer, chain)?;
        let bip44 = format!("/44'/{}'", self.spk_params.coin_type);
        let mut found: Vec<(WalletDescriptor, Option<bool>)> = Vec::new();
        for (text, internal) in device.descriptors(0)? {
            let descriptor = WalletDescriptor::device(&text, self.chain.now(), &self.spk_params.io)
                .map_err(|e| {
                    format!("SetupDescriptorScriptPubKeyMans: Invalid descriptor \"{text}\" ({e})")
                })?;
            if !descriptor.has_output_type() {
                continue;
            }
            found.retain(|(known, _)| known.id() != descriptor.id());
            let active = text.contains(&bip44).then_some(internal);
            for (_, known) in &mut found {
                if *known == active {
                    *known = None;
                }
            }
            found.push((descriptor, active));
        }
        Ok(found)
    }

    fn coin_rules(&self) -> CoinRules {
        CoinRules {
            // `set_options` sets these two.
            spend_zero_conf_change: true,
            dust_protection_threshold: 0,
            coinjoin_enabled: self.config.coinjoin_enabled,
            coinjoin_rounds: Arc::clone(&self.config.coinjoin_rounds),
        }
    }

    fn close(&self, wallet: &LoadedWallet) {
        wallet.wait_for_scan();
        self.finish(wallet);
        wallet.close();
    }

    /// Ends an unload: waits until every other handle is gone and closes the file.
    fn take_down(&self, entry: Entry) {
        self.listeners.each(|listener| listener.unloading(entry.wallet.name()));
        self.finish(&entry.wallet);
        entry.close();
    }

    /// Takes in what the chain has told until now and writes how far the wallet has come.
    fn finish(&self, wallet: &LoadedWallet) {
        // A chain that has stopped has nothing left to tell.
        let _ = self.chain.sync_notifications();
        wallet.sync_inbox();
        if let Err(e) = wallet.locked(|ops| ops.write_best_block()) {
            // The next load goes on from an earlier block.
            tracing::warn!("Wallet {}: its last block is not written: {e}", wallet.name());
        }
        wallet.wipe_left();
    }

    fn update_setting(&self, name: &str, load_on_startup: Option<bool>) -> Vec<String> {
        let _changing = lock(&self.settings);
        settings::update(&*self.chain, name, load_on_startup).into_iter().collect()
    }
}

/// An empty one makes an unencrypted wallet.
fn passphrase_of(options: &CreateOptions) -> Option<&SecretBytes> {
    options.passphrase.as_ref().filter(|passphrase| !passphrase.as_bytes().is_empty())
}

/// The flags of a wallet made with `options`, unless Core or this program refuses to make it.
// Core: wallet/wallet.cpp:389-417, wallet/rpc/wallet.cpp:614
fn creation_flags(options: &CreateOptions, hd: &HdDefaults) -> Result<u64> {
    let refused = |text: &str| Err(WalletError::Wallet(text.into()));
    let has_passphrase = passphrase_of(options).is_some();
    if options.external_signer && !options.disable_private_keys {
        return refused(SIGNER_WITH_KEYS);
    }
    if has_passphrase && options.disable_private_keys {
        return refused(PASSPHRASE_WITHOUT_KEYS);
    }
    if options.external_signer && !options.descriptors {
        return refused(SIGNER_WITHOUT_DESCRIPTORS);
    }
    if !options.blank && !options.disable_private_keys {
        hd.check_passphrase()?;
    }
    let chosen = [
        (options.disable_private_keys, flags::DISABLE_PRIVATE_KEYS),
        (options.blank, flags::BLANK_WALLET),
        (options.external_signer, flags::EXTERNAL_SIGNER),
        (options.avoid_reuse, flags::AVOID_REUSE),
        (options.descriptors, flags::DESCRIPTORS),
    ];
    Ok(chosen.iter().filter(|(on, _)| *on).fold(0, |all, (_, flag)| all | flag))
}

/// An HD wallet that is not encrypted.
fn is_in_clear(state: &WalletState) -> bool {
    state.hd_enabled() && state.keys().lock_state() == LockState::Unencrypted
}

/// Core's `HandleWalletError` for a wallet that was not made of a backup.
// Core: wallet/rpc/util.cpp:154
fn load_error(error: &LoadError, file: &Path, failed: &str) -> String {
    match error {
        LoadError::Registry => error.to_string(),
        error => format!("{failed}{}", error.text(file)),
    }
}

fn restore_failed(error: &FileError) -> WalletError {
    let text = error.to_string();
    match error.status {
        Status::Exists => WalletError::AlreadyExists(text),
        Status::NoBackup => WalletError::InvalidParameter(text),
        Status::Unexpected => WalletError::Wallet(format!("Unexpected exception: {text}")),
        _ => verification_failed(error),
    }
}

/// The keys of a new wallet, and its seed when that did not come from a mnemonic.
// Core: wallet/wallet.cpp:3310-3371
fn new_keys(
    wallet_flags: u64,
    hd: &HdDefaults,
    params: &ChainSetup,
) -> Result<(Keystore, Option<SecretBytes>)> {
    let keys = Keystore::empty(wallet_flags & flags::DISABLE_PRIVATE_KEYS != 0, params);
    let legacy = kind_of(wallet_flags) == WalletKind::Legacy;
    if wallet_flags & (flags::BLANK_WALLET | flags::DISABLE_PRIVATE_KEYS) != 0
        || (legacy && hd.use_hd == Some(false))
    {
        return Ok((keys, None));
    }
    if let Some(given) = hd.seed.as_ref().filter(|_| hd.use_hd != Some(false)) {
        let failed = |text: &str| WalletError::Wallet(format!("Wallet creation failed. {text}"));
        let seed = std::str::from_utf8(given.as_bytes())
            .ok()
            .and_then(parse_hex)
            .filter(|seed| !seed.is_empty())
            .map(SecretBytes::new)
            .ok_or_else(|| failed("Create -- Incorrect seed, it should be a hex string"))?;
        // A descriptor wallet has no use for it, and still wants it to be hex.
        if legacy {
            let keys = keys.with_seed(seed.as_bytes()).ok_or_else(|| failed("SetSeed failed"))?;
            return Ok((keys, Some(seed)));
        }
    }
    let place = if legacy {
        "SetMnemonic"
    } else {
        "SetupDescriptorScriptPubKeyMans"
    };
    let (mnemonic, passphrase) = (hd.mnemonic.as_bytes(), hd.passphrase.as_bytes());
    keys.with_mnemonic(mnemonic, passphrase, hd.mnemonic_bits)
        .map(|keys| (keys, None))
        .ok_or_else(|| invalid_mnemonic(place))
}

/// Core's `HandleWalletError` for a file that did not open.
// Core: wallet/rpc/util.cpp:154
fn verification_failed(error: &FileError) -> WalletError {
    let text = format!("Wallet file verification failed. {error}");
    match error.status {
        // Core reports a directory without a data file as not found.
        Status::NotFound | Status::Core | Status::BadFormat => WalletError::NotFound(text),
        Status::Exists | Status::NoBackup | Status::Unexpected | Status::Other => {
            WalletError::Wallet(text)
        }
    }
}

impl WalletLoader for WalletService {
    fn wallet_dir(&self) -> PathBuf {
        self.base().unwrap_or_default()
    }

    fn list_wallet_dir(&self) -> Result<Vec<String>> {
        let dir = self.base().map_err(|e| WalletError::Wallet(e.text))?;
        Ok(paths::list(&self.storage, &dir))
    }

    fn wallets(&self) -> Vec<Arc<dyn Wallet>> {
        self.registry.list().into_iter().map(|wallet| wallet as Arc<dyn Wallet>).collect()
    }

    fn get(&self, name: &str) -> Option<Arc<dyn Wallet>> {
        let wallet = self.registry.list().into_iter().find(|wallet| wallet.name() == name)?;
        Some(wallet)
    }

    fn create(&self, name: &str, opts: CreateOptions) -> Result<Loaded> {
        may_wait()?;
        let hd = match &self.config.hd_later {
            Some(later) if self.hd_taken.load(Ordering::SeqCst) => later,
            _ => &self.config.hd,
        };
        let mut wallet_flags = creation_flags(&opts, hd)?;
        let mut loading = Some(self.registry.start_loading(name, true)?);
        let not_made = |e| WalletError::Wallet(format!("Wallet file verification failed. {e}"));
        let dir = self
            .base()
            .and_then(|dir| paths::check_path(&dir, name).map(|_| dir))
            .map_err(not_made)?;
        let (keys, seed) = new_keys(wallet_flags, hd, &self.config.params)?;
        // Core encrypts the file it has just made. Here the keys never are in one in clear.
        let encrypted = passphrase_of(&opts).map(|passphrase| {
            self.kdf.calibrate();
            keys.encrypted(passphrase, &self.kdf).ok_or_else(encryption_failed)
        });
        let encrypted = encrypted.transpose()?;
        let path = paths::join(&dir, name);
        let mut device = Vec::new();
        if opts.external_signer {
            // Before the device is asked, as in Core.
            self.storage.check_free(&path).map_err(not_made)?;
            // As in Core the text can quote a descriptor, which nobody typed: it is the device's.
            device = self.device_descriptors().map_err(WalletError::Misc)?;
            if !device.is_empty() {
                // Core: wallet/external_signer_scriptpubkeyman.cpp:38
                wallet_flags &= !flags::BLANK_WALLET;
            }
        }
        let locator = self.chain.tip_locator();
        let db = self
            .storage
            .create(&path, |tx| {
                Stored::create(tx, wallet_flags, FEATURE_LATEST, &locator)?;
                let keys = encrypted.as_ref().unwrap_or(&keys);
                create_salt(tx)?;
                keys.write(tx)?;
                match kind_of(wallet_flags) {
                    WalletKind::Descriptor => {
                        rows::create(tx, keys, &self.spk_params, self.chain.now())
                    }
                    WalletKind::Legacy => {
                        legacy::rows::create(tx, keys, seed.as_ref(), &self.spk_params)
                    }
                }?;
                rows::create_device(tx, device, &self.spk_params)
            })
            .map_err(not_made)?;
        // Core: wallet/wallet.cpp:3355-3357, where a wallet with a passphrase is still blank.
        if encrypted.is_none() && keys.master().is_some() {
            self.hd_taken.store(true, Ordering::SeqCst);
        }
        let mut loaded = self
            .start(name, db, &mut loading, Some(encrypted.unwrap_or(keys)))
            .map_err(WalletError::Wallet)?;
        loaded.warnings.extend(self.update_setting(name, opts.load_on_startup));
        Ok(loaded)
    }

    fn load(&self, name: &str, load_on_startup: Option<bool>) -> Result<Loaded> {
        may_wait()?;
        let mut loading = Some(self.registry.start_loading(name, false)?);
        let db = self
            .base()
            .and_then(|dir| self.open_existing(&dir, name, true))
            .map_err(|e| verification_failed(&e))?;
        self.finish_load(name, db, &mut loading, load_on_startup)
    }

    fn unload(
        &self,
        wallet: Arc<dyn Wallet>,
        load_on_startup: Option<bool>,
    ) -> Result<Vec<String>> {
        may_wait()?;
        // Core: wallet/rpc/wallet.cpp:777
        let Some((entry, _leaving)) = self.registry.remove(&wallet) else {
            return Err(WalletError::Misc("Requested wallet already unloaded".into()));
        };
        let warnings = self.update_setting(wallet.name(), load_on_startup);
        drop(wallet);
        self.take_down(entry);
        Ok(warnings)
    }

    fn restore(&self, backup: &Path, name: &str, load_on_startup: Option<bool>) -> Result<Loaded> {
        may_wait()?;
        let base = self.base().map_err(|e| WalletError::Wallet(e.text))?;
        let dir = paths::join(&base, name);
        self.storage.check_restore(backup, &dir).map_err(|e| restore_failed(&e))?;
        let mut loading = Some(self.registry.start_loading(name, false)?);
        let restored = self.storage.restore(backup, &dir).map_err(|e| restore_failed(&e))?;
        self.storage
            .open_locked(&dir, restored.lock, true)
            .map_err(|e| verification_failed(&e))
            .and_then(|db| self.finish_load(name, db, &mut loading, load_on_startup))
            .inspect_err(|_| self.storage.remove_restored(&dir, restored.file, restored.made_dir))
    }

    fn import(&self, name: &str, plan: WalletImport) -> Result<ImportReport> {
        may_wait()?;
        let _importing = self.registry.start_importing(name)?;
        let not_made = |e: FileError| match e.status {
            Status::Exists => WalletError::AlreadyExists(e.text),
            _ => WalletError::Wallet(format!("Wallet import failed. {e}")),
        };
        let path = self
            .base()
            .and_then(|dir| paths::check_path(&dir, name).map(|_| paths::join(&dir, name)))
            .and_then(|path| self.storage.check_free(&path).map(|()| path))
            .map_err(not_made)?;
        let (params, spk) = (&self.config.params, &self.spk_params);
        let import = Import::new(plan, params, spk, &*self.chain, &self.kdf)?;
        let check = |db| self.check_import(name, db, &import).map_err(FileError::other);
        self.storage.create_checked(&path, |tx| import.write(tx), check).map_err(not_made)?;
        Ok(import.report(name))
    }

    fn export(&self, name: &str) -> Result<WalletImport> {
        may_wait()?;
        let wallet = self.registry.list().into_iter().find(|wallet| wallet.name() == name);
        // Core: wallet/rpc/util.cpp:73
        let wallet = wallet.ok_or_else(|| {
            WalletError::NotFound("Requested wallet does not exist or is not loaded".into())
        })?;
        wallet.scope(|ops| export(ops.state, &*self.chain))
    }

    fn migrate(
        &self,
        name: &str,
        passphrase: Option<&SecretBytes>,
        convert: &mut dyn FnMut(WalletImport) -> Result<Converted>,
    ) -> Result<Migrated> {
        may_wait()?;
        self.migrate_legacy(name, passphrase, convert)
    }

    fn subscribe(&self, listener: Arc<dyn LoaderListener>) -> Subscription {
        self.listeners.add(listener)
    }

    fn notifications_for(&self, name: &str) -> Option<Arc<dyn ChainNotifications>> {
        Some(self.events.inboxes.sink(Some(self.registry.inbox(name)?)))
    }

    fn drain(&self) -> Result<()> {
        may_wait()?;
        self.events.inboxes.drain();
        Ok(())
    }

    fn mock_forward(&self, by: Duration) {
        self.events.inboxes.mock_forward(by);
    }
}
