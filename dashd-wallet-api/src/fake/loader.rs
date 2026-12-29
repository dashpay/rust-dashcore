use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::chain::FakeChain;
use super::ops::not_modelled;
use super::wallet::*;
use super::{Listeners, lock, may_wait};
use crate::chain::{ChainNotifications, WalletChain as _};
use crate::error::WalletError;
use crate::events::{LoaderListener, Subscription};
use crate::import::{ImportReport, WalletImport};
use crate::keys::SecretBytes;
use crate::loader::*;
use crate::ops::flags;
use crate::wallet::Wallet;

/// Wallets in memory, over a [`FakeChain`]. A wallet stays in the loader's map when it is
/// unloaded, as a file stays on disk.
pub struct FakeLoader {
    chain: Arc<FakeChain>,
    files: Mutex<BTreeMap<String, File>>,
    /// In load order.
    loaded: Mutex<Vec<Arc<FakeWallet>>>,
    /// The `wallet` list of the settings file.
    startup: Mutex<Vec<String>>,
    listeners: Listeners<dyn LoaderListener>,
}

struct File {
    state: Arc<Mutex<State>>,
    in_use: bool,
}

impl FakeLoader {
    pub fn new(chain: Arc<FakeChain>) -> Arc<FakeLoader> {
        Arc::new(FakeLoader {
            chain,
            files: Mutex::default(),
            loaded: Mutex::default(),
            startup: Mutex::default(),
            listeners: Listeners::new(),
        })
    }

    /// The wallet behind [`get`](WalletLoader::get), to set what it says.
    pub fn fake(&self, name: &str) -> Option<Arc<FakeWallet>> {
        lock(&self.loaded).iter().find(|wallet| wallet.name() == name).cloned()
    }

    /// Changes the file of a wallet that is not loaded.
    pub fn edit_file(&self, name: &str, f: impl FnOnce(&mut FakeData)) {
        let file = lock(&self.files).get(name).map(|file| Arc::clone(&file.state));
        f(&mut lock(&file.expect("there is a file")).data);
    }

    fn path(&self, name: &str) -> PathBuf {
        self.wallet_dir().join(name)
    }

    fn open(&self, name: &str, load_on_startup: Option<bool>) -> Result<Loaded> {
        may_wait()?;
        let state = {
            let mut files = lock(&self.files);
            let Some(file) = files.get_mut(name) else {
                return Err(WalletError::NotFound(format!(
                    "Wallet file verification failed. Failed to load database path '{}'. Path \
                     does not exist.",
                    self.path(name).display()
                )));
            };
            if self.fake(name).is_some() {
                return Err(WalletError::AlreadyLoaded(format!(
                    "Wallet \"{name}\" is already loaded."
                )));
            }
            if std::mem::replace(&mut file.in_use, true) {
                return Err(WalletError::Wallet("Wallet already loading.".into()));
            }
            file.state.clone()
        };
        let wallet = FakeWallet::open(name, state, self.chain.clone());
        let handle: Arc<dyn Wallet> = wallet.clone();
        let kept_back = wallet.take_notices();
        self.listeners.each(|listener| listener.loaded(&handle));
        wallet.tell(kept_back);
        lock(&self.loaded).push(wallet);
        Ok(Loaded {
            wallet: handle,
            warnings: self.set_startup(name, load_on_startup),
        })
    }

    // Core: wallet/wallet.cpp:97 UpdateWalletSetting
    fn set_startup(&self, name: &str, load_on_startup: Option<bool>) -> Vec<String> {
        let Some(load) = load_on_startup else {
            return Vec::new();
        };
        let mut startup = lock(&self.startup);
        let mut names = startup.clone();
        names.retain(|other| other != name);
        if load {
            names.push(name.to_owned());
        }
        if self.chain.update_rw_setting("wallet", Some(format!("{names:?}")), true) {
            *startup = names;
            return Vec::new();
        }
        let outcome = match load {
            true => "may not be loaded",
            false => "may still be loaded",
        };
        vec![format!(
            "Wallet load on startup setting could not be updated, so wallet {outcome} next node \
             startup."
        )]
    }
}

impl WalletLoader for FakeLoader {
    fn wallet_dir(&self) -> PathBuf {
        "/fake/wallets".into()
    }

    fn list_wallet_dir(&self) -> Result<Vec<String>> {
        Ok(lock(&self.files).keys().cloned().collect())
    }

    fn wallets(&self) -> Vec<Arc<dyn Wallet>> {
        lock(&self.loaded).iter().map(|wallet| wallet.clone() as Arc<dyn Wallet>).collect()
    }

    fn get(&self, name: &str) -> Option<Arc<dyn Wallet>> {
        self.fake(name).map(|wallet| wallet as Arc<dyn Wallet>)
    }

    fn create(&self, name: &str, opts: CreateOptions) -> Result<Loaded> {
        may_wait()?;
        if opts.external_signer {
            return not_modelled("external_signer");
        }
        let passphrase = opts.passphrase.filter(|passphrase| !passphrase.as_bytes().is_empty());
        if passphrase.is_some() && opts.disable_private_keys {
            return Err(WalletError::Wallet(
                "Passphrase provided but private keys are disabled. A passphrase is only used to \
                 encrypt private keys, so cannot be used for wallets with private keys disabled."
                    .into(),
            ));
        }
        if lock(&self.files).contains_key(name) {
            return Err(WalletError::Wallet(format!(
                "Wallet file verification failed. Failed to create database path '{}'. Database \
                 already exists.",
                self.path(name).display()
            )));
        }
        let mut state = State::new(0);
        for (on, flag) in [
            (opts.disable_private_keys, flags::DISABLE_PRIVATE_KEYS),
            (opts.blank, flags::BLANK_WALLET),
            (opts.avoid_reuse, flags::AVOID_REUSE),
            (opts.descriptors, flags::DESCRIPTORS),
        ] {
            state.data.flags |= if on {
                flag
            } else {
                0
            };
        }
        state.data.birth_time = Some(self.chain.now());
        state.fill_pools(name, None, self.chain.now());
        if let Some(passphrase) = passphrase {
            state.encrypt(&passphrase);
        }
        let file = File {
            state: Arc::new(Mutex::new(state)),
            in_use: false,
        };
        lock(&self.files).insert(name.to_owned(), file);
        self.open(name, opts.load_on_startup)
    }

    fn load(&self, name: &str, load_on_startup: Option<bool>) -> Result<Loaded> {
        self.open(name, load_on_startup)
    }

    fn unload(
        &self,
        wallet: Arc<dyn Wallet>,
        load_on_startup: Option<bool>,
    ) -> Result<Vec<String>> {
        may_wait()?;
        let own = {
            let mut loaded = lock(&self.loaded);
            let handle = Arc::as_ptr(&wallet).cast::<()>();
            let at = loaded.iter().position(|own| Arc::as_ptr(own).cast::<()>() == handle);
            at.map(|at| loaded.remove(at))
                .ok_or_else(|| WalletError::Misc("Requested wallet already unloaded".into()))?
        };
        let name = own.name().to_owned();
        let closed = lock(&own.closed).take().expect("a wallet is unloaded once");
        own.disconnect();
        let warnings = self.set_startup(&name, load_on_startup);
        self.listeners.each(|listener| listener.unloading(&name));
        drop((own, wallet));
        // It fails once the last handle, and with it the sender, is gone.
        let _ = closed.recv();
        if let Some(file) = lock(&self.files).get_mut(&name) {
            file.in_use = false;
        }
        Ok(warnings)
    }

    fn restore(
        &self,
        _backup: &Path,
        _name: &str,
        _load_on_startup: Option<bool>,
    ) -> Result<Loaded> {
        not_modelled("restore")
    }

    fn import(&self, _name: &str, _plan: WalletImport) -> Result<ImportReport> {
        not_modelled("import")
    }

    fn export(&self, _name: &str) -> Result<WalletImport> {
        not_modelled("export")
    }

    fn migrate(
        &self,
        _name: &str,
        _passphrase: Option<&SecretBytes>,
        _convert: &mut dyn FnMut(WalletImport) -> Result<Converted>,
    ) -> Result<Migrated> {
        not_modelled("migrate")
    }

    fn subscribe(&self, listener: Arc<dyn LoaderListener>) -> Subscription {
        self.listeners.add(listener)
    }

    fn notifications_for(&self, name: &str) -> Option<Arc<dyn ChainNotifications>> {
        self.fake(name).map(|wallet| wallet.sink())
    }

    /// The chain delivers each event on the thread that makes it, so only another thread's can be
    /// under way.
    fn drain(&self) -> Result<()> {
        may_wait()?;
        Ok(self.chain.sync_notifications()?)
    }
}
