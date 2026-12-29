//! [`WalletLoader::migrate`](dashd_wallet_api::WalletLoader::migrate): a legacy wallet is replaced
//! by a descriptor wallet, with others beside it (WL2 design §17.3).

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dashd_wallet_api::{
    ChainError, Converted, Loaded, LockState, Migrated, NoChain, SecretBytes, Wallet, WalletError,
    WalletImport, WalletKind, WalletLoader as _, flags,
};

use super::registry::Migrating;
use super::{WalletService, is_in_clear, paths};
use crate::Result;
use crate::db::{Beside, DirLock, FileError};
use crate::export::export;
use crate::import::Import;
use crate::spk::SpkParams;
use crate::state::{Transaction, WalletState};

const LOADING_FAILED: &str = "Wallet loading failed. ";
const NOT_RESTORED: &str = "\nUnable to restore backup of wallet.";

fn failed(text: impl Into<String>) -> WalletError {
    WalletError::Wallet(text.into())
}

fn not_verified(error: &FileError) -> WalletError {
    failed(format!("Wallet file verification failed. {error}"))
}

/// A migration under way: all that has to be taken back when it fails.
struct Migration<'a> {
    service: &'a WalletService,
    names: Migrating<'a>,
    name: &'a str,
    /// The old wallet is loaded when it stays: it was before, or the conversion had begun.
    loads_again: bool,
    /// The wallet's directory, once its file was opened.
    dir: PathBuf,
    /// Not there while the wallet is open.
    lock: Option<DirLock>,
    backup: PathBuf,
    /// The new wallet has the name of the old one.
    is_committed: bool,
    extra: Vec<Extra>,
}

struct Extra {
    name: String,
    files: Beside,
    /// It was put on the list of the wallets to load at startup.
    is_listed: bool,
    loaded: Option<Loaded>,
}

impl WalletService {
    pub(super) fn migrate_legacy(
        &self,
        name: &str,
        passphrase: Option<&SecretBytes>,
        convert: &mut dyn FnMut(WalletImport) -> Result<Converted>,
    ) -> Result<Migrated> {
        let (names, loaded) = self.registry.start_migrating(name)?;
        let loads_again = loaded.is_some();
        if let Some((entry, _leaving)) = loaded {
            self.take_down(entry);
        }
        let mut migration = Migration {
            service: self,
            names,
            name,
            loads_again,
            dir: PathBuf::new(),
            lock: None,
            backup: PathBuf::new(),
            is_committed: false,
            extra: Vec::new(),
        };
        // Ours refuses an empty one, which `Import` takes for none.
        let passphrase = passphrase.filter(|given| !given.as_bytes().is_empty());
        match migration.run(passphrase, convert) {
            Ok(migrated) => Ok(migrated),
            Err(e) => Err(migration.undo(e)),
        }
    }
}

impl Migration<'_> {
    fn run(
        &mut self,
        passphrase: Option<&SecretBytes>,
        convert: &mut dyn FnMut(WalletImport) -> Result<Converted>,
    ) -> Result<Migrated> {
        self.names.check()?;
        let (legacy, was_encrypted) = self.read(passphrase)?;
        // Core: wallet/wallet.cpp:5339-5346
        self.loads_again = true;
        let mut converted = catch_unwind(AssertUnwindSafe(|| convert(legacy)))
            .unwrap_or_else(|_| Err(WalletError::Misc("The migration has panicked".into())))?;
        converted.wallet.encrypt_with = passphrase
            .filter(|_| was_encrypted)
            .map(|given| SecretBytes::new(given.as_bytes().to_vec()));
        self.write(converted)?;
        self.names.check()?;
        let storage = &self.service.storage;
        let renamed = self.extra.iter().try_for_each(|extra| storage.name_beside(&extra.files));
        renamed.map_err(|e| failed(format!("Wallet file creation failed: {e}")))?;
        let not_replaced = |e| failed(format!("Wallet migration failed. {e}"));
        storage.replace(&self.dir, self.lock()).map_err(not_replaced)?;
        self.is_committed = true;
        storage.sync_name(&self.dir).map_err(not_replaced)?;
        self.load()
    }

    fn lock(&self) -> &DirLock {
        self.lock.as_ref().expect("the wallet is not open")
    }

    /// The plan of the legacy wallet, which is backed up first, and whether it is encrypted. Its
    /// file is closed then.
    fn read(&mut self, passphrase: Option<&SecretBytes>) -> Result<(WalletImport, bool)> {
        let service = self.service;
        let base = service.base().map_err(|e| not_verified(&e))?;
        let db = service.open_existing(&base, self.name, true).map_err(|e| not_verified(&e))?;
        self.dir = paths::join(&base, self.name);
        service.back_up_file(self.name, &db, LOADING_FAILED).map_err(failed)?;
        let mut state =
            service.read_state(self.name, db, Arc::new(NoChain), LOADING_FAILED).map_err(failed)?;
        let plan = service
            .check_hd(&state, self.name, LOADING_FAILED)
            .map_err(failed)
            .inspect(|()| service.warn_in_clear(is_in_clear(&state)))
            .and_then(|()| self.back_up_and_export(&mut state, passphrase));
        self.lock = state.into_lock();
        plan
    }

    fn back_up_and_export(
        &mut self,
        state: &mut WalletState,
        passphrase: Option<&SecretBytes>,
    ) -> Result<(WalletImport, bool)> {
        if state.legacy().is_none() {
            return Err(failed("Error: This wallet is already a descriptor wallet"));
        }
        let service = self.service;
        self.backup = self.dir.join(backup_name(self.name, &self.dir, service.chain.now()));
        state
            .backup(&self.backup)
            .map_err(|_| failed("Error: Unable to make a backup of your wallet"))?;
        let is_encrypted = state.keys().lock_state() != LockState::Unencrypted;
        if is_encrypted {
            state.unlock_to_migrate(passphrase, &service.kdf)?;
        }
        // Core fills the key pool when it loads the wallet, unless that is locked. The new wallet's
        // next addresses follow the pool, so they are the same here. The old file stays as it is.
        // Core: wallet/wallet.cpp:3543, :4257
        let mut undone = Transaction::new(state);
        if !is_encrypted || service.config.backups.state() == -2 {
            undone.state().top_up(None)?;
            if is_encrypted {
                // Also when the migration fails: this is part of Core's unlock.
                service.config.backups.key_pool_filled();
            }
        }
        Ok((export(undone.state(), &*service.chain)?, is_encrypted))
    }

    /// Writes every new wallet, whole and synced, where no load finds it.
    fn write(&mut self, converted: Converted) -> Result<()> {
        let service = self.service;
        let not_created = |e| failed(format!("Wallet file creation failed: {e}"));
        let base = service.base().map_err(|e| not_verified(&e))?;
        if converted.wallet.kind != WalletKind::Descriptor {
            return Err(failed("Wallet migration failed. The new wallet is a legacy one"));
        }
        let mut extra = Vec::new();
        for (name, plan) in converted.extra {
            let dir = paths::join(&base, &name);
            paths::check_path(&base, &name)
                .and_then(|_| service.storage.check_free(&dir))
                .map_err(not_created)?;
            self.names
                .take(&name)
                .map_err(|e| failed(format!("Wallet file creation failed: {e}")))?;
            extra.push((name, dir, plan));
        }
        let main = self.plan(converted.wallet)?;
        let mut plans = Vec::new();
        for (name, dir, plan) in extra {
            let is_watch_only = plan.kind == WalletKind::Descriptor
                && plan.flags & flags::DISABLE_PRIVATE_KEYS != 0
                && plan.encrypt_with.is_none();
            let plan = match is_watch_only {
                true => self.plan(plan).inspect_err(|e| tracing::error!("Wallet {name}: {e}")).ok(),
                false => None,
            };
            let refused = || failed("Error: Failed to create new watchonly wallet");
            plans.push((name, dir, plan.ok_or_else(refused)?));
        }
        for (name, dir, plan) in plans {
            let check = |db| service.check_import(&name, db, &plan).map_err(FileError::other);
            let files = service
                .storage
                .write_beside(&dir, |tx| plan.write(tx), check)
                .map_err(not_created)?;
            self.extra.push(Extra {
                name,
                files,
                is_listed: false,
                loaded: None,
            });
        }
        let check = |db| service.check_import(self.name, db, &main).map_err(FileError::other);
        service
            .storage
            .write_successor(&self.dir, self.lock(), |tx| main.write(tx), check)
            .map_err(|e| failed(format!("Wallet migration failed. {e}")))
    }

    fn plan(&self, plan: WalletImport) -> Result<Import> {
        let service = self.service;
        let params = &service.config.params;
        // The key pools are written as the plan has them: their load counts them, then fills them.
        let spk = SpkParams::new(params, 0, &service.config.hd);
        Import::new(plan, params, &spk, &*service.chain, &service.kdf)
    }

    /// Loads the new wallets. The one that somebody may use already comes last, so that it never has
    /// to go again.
    fn load(&mut self) -> Result<Migrated> {
        let service = self.service;
        let mut extra = std::mem::take(&mut self.extra);
        let loaded: Result<()> = extra.iter_mut().try_for_each(|extra| {
            extra.is_listed = true;
            let warning = service.update_setting(&extra.name, Some(true));
            let lock = extra.files.take_lock().expect("it was not open");
            let mut loaded = self.open(&extra.name, extra.files.dir(), lock)?;
            loaded.warnings.extend(warning);
            extra.loaded = Some(loaded);
            Ok(())
        });
        self.extra = extra;
        loaded?;
        let lock = self.lock.take().expect("the wallet is not open");
        let wallet = self.open(self.name, &self.dir, lock)?;
        Ok(Migrated {
            wallet,
            extra: self.extra.drain(..).filter_map(|extra| extra.loaded).collect(),
            backup: std::mem::take(&mut self.backup),
        })
    }

    fn open(&self, name: &str, dir: &Path, lock: DirLock) -> Result<Loaded> {
        let mut loading = Some(self.names.start_loading(name)?);
        let db = self.service.storage.open_locked(dir, lock, true).map_err(|e| not_verified(&e))?;
        self.service.start(name, db, &mut loading, None).map_err(failed)
    }

    /// Makes everything as it was, but for the backup, and says what `error` and this come to.
    // Core: wallet/wallet.cpp:5287-5351
    fn undo(mut self, error: WalletError) -> WalletError {
        let storage = &self.service.storage;
        tracing::error!("Wallet {}: it is not migrated: {error}", self.name);
        for extra in self.extra.iter_mut().rev() {
            if let Some(loaded) = extra.loaded.take() {
                self.service.unload_again(loaded.wallet);
            }
        }
        let not_cleaned = "\nUnable to cleanup failed migration";
        let mut more = String::new();
        let mut is_durable = true;
        if self.is_committed {
            let lock = self.lock.take().map_or_else(|| DirLock::take(&self.dir), Ok);
            let restored = lock.and_then(|lock| {
                let restored = storage.put_back(&self.backup, &self.dir, &lock);
                self.lock = Some(lock);
                restored
            });
            if let Err(e) = restored {
                // What there is of the new wallets is all that has the name.
                let backup = self.backup.display();
                tracing::error!("Wallet {}: {e}. Its backup is {backup}", self.name);
                return with_more(error, &format!("{e}{NOT_RESTORED}"));
            }
            // A crash may still bring the new wallet back. It needs those beside it, and has nothing
            // that is written to the old one from now on.
            if let Err(e) = storage.sync_name(&self.dir) {
                is_durable = false;
                more = format!("{not_cleaned}\n{e}\nThe wallet is not loaded again.");
            }
        } else if let Some(lock) = &self.lock {
            storage.drop_successor(&self.dir, lock);
        }
        for extra in std::mem::take(&mut self.extra) {
            if extra.is_listed {
                self.service.update_setting(&extra.name, Some(false));
            }
            if !is_durable {
                continue;
            }
            if let Err(e) = storage.remove_beside(extra.files) {
                tracing::error!("Wallet {}: it was not removed: {e}", extra.name);
                more = not_cleaned.into();
            }
        }
        if self.loads_again && is_durable {
            match self.load_old() {
                Ok(_) | Err(WalletError::Chain(ChainError::Stopped)) => {}
                Err(e) => {
                    tracing::error!("Wallet {}: it is not loaded again: {e}", self.name);
                    // Core's restore loads the wallet, too.
                    more += &format!("\n{e}{NOT_RESTORED}");
                }
            }
        }
        with_more(error, &more)
    }

    fn load_old(&mut self) -> Result<Loaded> {
        if let Some(lock) = self.lock.take() {
            return self.open(self.name, &self.dir, lock);
        }
        let mut loading = Some(self.names.start_loading(self.name)?);
        let service = self.service;
        let db = service
            .base()
            .and_then(|base| service.open_existing(&base, self.name, true))
            .map_err(|e| not_verified(&e))?;
        service.start(self.name, db, &mut loading, None).map_err(failed)
    }
}

impl WalletService {
    /// Unloads a wallet, or waits for whoever does.
    fn unload_again(&self, wallet: Arc<dyn Wallet>) {
        let meant = Arc::downgrade(&wallet);
        if self.unload(wallet, None).is_err() {
            let meant = meant.as_ptr().cast::<()>();
            self.registry.wait_for_leaving(|one| one.as_ptr().cast::<()>() == meant);
        }
    }
}

fn with_more(error: WalletError, more: &str) -> WalletError {
    match more {
        "" => error,
        more => failed(format!("{error}{more}")),
    }
}

/// The backup's name has the last part of the wallet's only, so that it stays in the wallet's
/// directory.
// Core: wallet/wallet.cpp:5184-5201
fn backup_name(name: &str, dir: &Path, now: i64) -> String {
    let real = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_owned());
    let last = real.file_name().filter(|_| !name.is_empty());
    let base = last.map_or("default_wallet".into(), |last| last.to_string_lossy());
    format!("{base}_{now}.legacy.bak")
}
