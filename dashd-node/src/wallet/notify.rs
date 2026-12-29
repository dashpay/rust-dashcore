//! `-walletnotify` and `-instantsendnotify`: each loaded wallet's transactions run a shell command.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use dash_args::ArgsManager;
use dash_consensus::primitives::TxHash;
use dashd_wallet_api::{
    BlockKey, LoaderListener, Subscription, Wallet, WalletListener, WalletLoader,
};

use crate::error::InitFailure;
use crate::logging::Logger;
use crate::notify::run_command_detached;

type Run = Box<dyn Fn(String) + Send + Sync>;

/// The commands of the two options; none for an option that is unset or empty.
struct Commands {
    wallet: Option<String>,
    instant_send: Option<String>,
    run: Run,
}

impl Commands {
    // Core: wallet/wallet.cpp:1160-1183
    fn transaction(&self, wallet: &str, txid: &TxHash, block: Option<&BlockKey>) -> Option<String> {
        let (hash, height) = match block {
            Some(block) => (block.hash.to_string(), block.height),
            None => ("unconfirmed".to_owned(), -1),
        };
        let command = self.wallet.as_ref()?.replace("%s", &txid.to_string());
        let command = command.replace("%b", &hash).replace("%h", &height.to_string());
        Some(with_wallet(&command, wallet))
    }

    // Core: wallet/wallet.cpp:3916-3931
    fn instant_lock(&self, wallet: &str, txid: &TxHash) -> Option<String> {
        let command = self.instant_send.as_ref()?.replace("%s", &txid.to_string());
        Some(with_wallet(&command, wallet))
    }
}

impl WalletListener for Commands {
    fn transaction_added(&self, wallet: &str, txid: &TxHash, block: Option<&BlockKey>) {
        if let Some(command) = self.transaction(wallet, txid, block) {
            (self.run)(command);
        }
    }

    fn instant_lock_received(&self, wallet: &str, txid: &TxHash) {
        if let Some(command) = self.instant_lock(wallet, txid) {
            (self.run)(command);
        }
    }
}

/// `%w` is the wallet's name, quoted for the shell; Core leaves it alone on Windows.
fn with_wallet(command: &str, wallet: &str) -> String {
    match cfg!(windows) {
        true => command.to_owned(),
        false => command.replace("%w", &shell_escape(wallet)),
    }
}

// Core: util/system.cpp:1100-1105
fn shell_escape(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\"'\"'"))
}

/// Listens to every wallet from its load to its unload.
struct Hooks {
    commands: Arc<Commands>,
    wallets: Mutex<HashMap<String, Subscription>>,
}

impl LoaderListener for Hooks {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        let subscription = wallet.subscribe(Arc::clone(&self.commands) as _);
        let mut wallets = self.wallets.lock().unwrap_or_else(PoisonError::into_inner);
        let old = wallets.insert(wallet.name().to_owned(), subscription);
        drop(wallets);
        drop(old);
    }

    fn unloading(&self, name: &str) {
        let old = self.wallets.lock().unwrap_or_else(PoisonError::into_inner).remove(name);
        drop(old);
    }
}

/// Connects the two options to `loader`'s wallets; `None` with neither set.
pub fn connect(
    args: &ArgsManager,
    logger: &Arc<Logger>,
    loader: &dyn WalletLoader,
) -> Result<Option<Subscription>, InitFailure> {
    let logger = Arc::clone(logger);
    // A thread that cannot start runs nothing; Core's `std::thread` would throw into the wallet.
    connect_to(args, loader, Box::new(move |cmd| drop(run_command_detached(&logger, cmd))))
}

fn connect_to(
    args: &ArgsManager,
    loader: &dyn WalletLoader,
    run: Run,
) -> Result<Option<Subscription>, InitFailure> {
    let option = |name| args.get_arg(name, "").map(|cmd| (!cmd.is_empty()).then_some(cmd));
    let commands = Commands {
        wallet: option("-walletnotify")?,
        instant_send: option("-instantsendnotify")?,
        run,
    };
    if commands.wallet.is_none() && commands.instant_send.is_none() {
        return Ok(None);
    }
    Ok(Some(loader.subscribe(Arc::new(Hooks {
        commands: Arc::new(commands),
        wallets: Mutex::default(),
    }))))
}

#[cfg(all(test, unix))]
mod tests {
    use dash_consensus::primitives::{Transaction, Tx, TxType};
    use dashd_wallet_api::fake::{FakeChain, FakeLoader};
    use dashd_wallet_api::{CreateOptions, TxState, WalletTx};

    use super::*;
    use crate::init::test_args;

    fn commands(wallet: &str) -> Commands {
        Commands {
            wallet: Some(wallet.to_owned()),
            instant_send: Some("lock %s %w %b".to_owned()),
            run: Box::new(|_| {}),
        }
    }

    #[test]
    fn commands_carry_what_core_substitutes() {
        let hex = format!("{:064x}", 7);
        let txid: TxHash = hex.parse().unwrap();
        let block = BlockKey {
            hash: format!("{:064x}", 9).parse().unwrap(),
            height: 12,
        };
        let hooks = commands("run %s %w %b %h %s");
        assert_eq!(
            hooks.transaction("w", &txid, None).unwrap(),
            format!("run {hex} 'w' unconfirmed -1 {hex}")
        );
        assert_eq!(
            hooks.transaction("w", &txid, Some(&block)).unwrap(),
            format!("run {hex} 'w' {:064x} 12 {hex}", 9)
        );
        assert_eq!(
            hooks.instant_lock("it's", &txid).unwrap(),
            format!("lock {hex} 'it'\"'\"'s' %b")
        );
    }

    /// The wallet's name can hold what the other fields use, so it goes in last.
    #[test]
    fn a_wallet_name_is_not_substituted_into() {
        let txid: TxHash = format!("{:064x}", 7).parse().unwrap();
        assert_eq!(commands("%w").transaction("%s%b%h", &txid, None).unwrap(), "'%s%b%h'");
    }

    /// A wallet's commands run from its load to its unload, once each, also after another load.
    #[test]
    fn each_loaded_wallet_runs_its_commands() {
        let chain = FakeChain::new();
        let loader = FakeLoader::new(Arc::clone(&chain));
        let ran = Arc::new(Mutex::new(Vec::new()));
        let connect = |argv: &[&str]| {
            let ran = Arc::clone(&ran);
            let run = Box::new(move |cmd| ran.lock().unwrap().push(cmd));
            connect_to(&test_args(argv), &*loader, run).unwrap()
        };
        assert!(connect(&["-walletnotify=", "-instantsendnotify="]).is_none());
        let hooks = connect(&["-walletnotify=tx %w %h", "-instantsendnotify=lock %w"]);
        assert!(hooks.is_some());

        let tx = Arc::new(Tx::new(Transaction::new(1, TxType::Spend, vec![], vec![], 0, vec![])));
        let put = |name: &str| {
            let wallet_tx = WalletTx {
                tx: tx.clone(),
                state: TxState::InMempool,
                order_pos: 0,
                time_received: 0,
                time_smart: 0,
                from_me: false,
                values: Default::default(),
                order_form: Vec::new(),
            };
            loader.fake(name).unwrap().put_tx(wallet_tx.into());
        };
        let ran = || std::mem::take(&mut *ran.lock().unwrap());
        for name in ["a", "b"] {
            loader.create(name, CreateOptions::default()).unwrap();
        }
        put("a");
        assert_eq!(ran(), ["tx 'a' -1"]);
        chain.lock_transaction(tx.clone());
        assert_eq!(ran(), ["lock 'a'"], "only the wallet that has it");

        loader.unload(loader.get("a").unwrap(), None).unwrap();
        loader.load("a", None).unwrap();
        put("a");
        put("b");
        assert_eq!(ran(), ["tx 'a' -1", "tx 'b' -1"]);
        drop(hooks);
        put("a");
        assert!(ran().is_empty());
    }
}
