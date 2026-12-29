//! The node's wallets: made with the node, or not with the wallet disabled; their commands, their
//! load at start, their mixing clients and their end.

use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Weak};

use dash_args::{ArgsManager, RuntimeError};
use dash_consensus::BlsCtx;
use dash_coreimport::wallet::migrate::convert;
use dash_params::ChainSetup;
use dashd_chainstate::evo::node::node_net_info;
use dashd_rpc::psbt::Psbt;
use dashd_rpc::server::{RpcServer, is_deprecated_rpc_enabled};
use dashd_rpc::wallet::{ExternalSigner, Migration, WalletRpc, register_wallet_commands};
use dashd_wallet::auto_backup::AutoBackups;
use dashd_wallet::external_signer::{self, SignError};
use dashd_wallet::{HdDefaults, ServiceConfig, WalletService, new_phrase};
use dashd_wallet_api::{SecretBytes, Subscription, WalletChain, WalletError};

use crate::coinjoin::clients::Mixing;
use crate::error::InitFailure;
use crate::init::wallet::{DEFAULT_MNEMONIC_BITS, enabled, options};
use crate::p2p::cjdns_reachable;
use crate::rpc::wallet::{Backlog, NodeWalletChain};
use crate::rpc::{
    ChainSlot, DeprecatedRpc, NetSlot, SyncSlot, key_io_params,
    register_governance_wallet_commands, register_protx_commands,
};
use crate::ui::Ui;

mod host;
mod notify;

pub use host::WalletHost;

// Core: wallet/scriptpubkeyman.h:35
const DEFAULT_KEYPOOL_SIZE: i64 = 1000;

// Core: wallet/wallet.cpp:3745
const DEFAULT_WALLET_BACKUPS: i64 = 10;

/// The wallets' service with what the options give it, over the chain of either kind of node.
pub struct Wallets {
    service: Arc<WalletService>,
    chain: Arc<dyn WalletChain>,
    mixing: Arc<Mixing>,
    /// `-walletnotify` and `-instantsendnotify`.
    _commands: Option<Subscription>,
}

/// Core's wallet loader among the node's chain clients. Without a loaded wallet the node has
/// only its commands and the thread of the timers: no listener on V's signals, no open file.
pub struct NodeWallets {
    wallets: Wallets,
    chain: Arc<NodeWalletChain>,
}

impl Backlog for WalletService {
    fn backlog(&self) -> usize {
        WalletService::backlog(self)
    }

    fn on_backlog_below(&self, n: usize, f: Box<dyn FnOnce() + Send>) {
        WalletService::on_backlog_below(self, n, f);
    }
}

fn keypool(args: &ArgsManager) -> Result<i64, RuntimeError> {
    args.get_int_arg("-keypool", DEFAULT_KEYPOOL_SIZE)
}

/// The size that a key pool is filled to.
fn pool_size(args: &ArgsManager) -> Result<u32, RuntimeError> {
    Ok(keypool(args)?.clamp(1, u32::MAX.into()) as u32)
}

/// `parameter_interaction` has checked it.
fn mnemonic_bits(args: &ArgsManager) -> Result<u32, RuntimeError> {
    Ok(args.get_int_arg("-mnemonicbits", DEFAULT_MNEMONIC_BITS)? as u32)
}

fn hd_defaults(args: &ArgsManager) -> Result<HdDefaults, RuntimeError> {
    let secret = |name| Ok(SecretBytes::new(args.get_arg(name, "")?.into_bytes()));
    let use_hd = args.is_arg_set("-usehd").then(|| args.get_bool_arg("-usehd", true));
    Ok(HdDefaults {
        use_hd: use_hd.transpose()?,
        seed: args.is_arg_set("-hdseed").then(|| secret("-hdseed")).transpose()?,
        mnemonic: secret("-mnemonic")?,
        passphrase: secret("-mnemonicpassphrase")?,
        mnemonic_bits: mnemonic_bits(args)?,
        allow_long_passphrase: args.get_bool_arg("-allow-deprecated-long-mnemonics", false)?,
    })
}

/// `MigrateLegacyToDescriptor`'s part that makes the plan of the new wallets.
fn migration(
    args: &ArgsManager,
    params: &ChainSetup,
    chain: Arc<dyn WalletChain>,
) -> Result<Box<Migration>, RuntimeError> {
    let bits = mnemonic_bits(args)?;
    let keypool = pool_size(args)?;
    let params = params.clone();
    let key_io = key_io_params(&params);
    Ok(Box::new(move |name, legacy| {
        let mut phrase = || new_phrase(bits).expect("a number of bits that a mnemonic has");
        convert(legacy, name, &params, &key_io, keypool, chain.now(), &mut phrase)
            .map_err(|e| WalletError::Wallet(e.to_string()))
    }))
}

/// The device behind `-signer`.
struct Signer {
    command: String,
    chain: &'static str,
}

impl ExternalSigner for Signer {
    fn display_address(&self, descriptor: &str) -> Result<(), String> {
        let device = external_signer::ExternalSigner::connected(&self.command, self.chain)?;
        device.display_address(descriptor).map(drop)
    }

    fn sign_transaction(&self, psbt: &Psbt) -> Result<Option<Psbt>, String> {
        let device = external_signer::ExternalSigner::connected(&self.command, self.chain)?;
        match device.sign_transaction(psbt) {
            Ok(signed) => Ok(Some(signed)),
            Err(SignError::Refused(reason)) => {
                // `eprintln!` panics when nobody reads it, under the wallet's lock (BL-722).
                let _ = writeln!(std::io::stderr(), "Failed to sign: {reason}");
                Ok(None)
            }
            Err(SignError::Command(error)) => Err(error),
        }
    }
}

impl Wallets {
    /// `WalletInit::Construct`: none with the wallet disabled. The service listens to `chain` from
    /// its first loaded wallet on.
    // Core: wallet/init.cpp:195-206
    pub fn construct(
        args: &Arc<ArgsManager>,
        params: &ChainSetup,
        ui: &Ui,
        chain: Arc<dyn WalletChain>,
    ) -> Result<Option<Wallets>, InitFailure> {
        if !enabled(args, params.network)? {
            ui.logger().log_printf("Wallet disabled!\n");
            return Ok(None);
        }
        let wallet_dir = match args.is_arg_set("-walletdir") {
            true => Some(args.get_path_arg("-walletdir", Path::new(""))?),
            false => None,
        };
        let mixing = Mixing::new(args, params.network, chain.scans_for_wallets())?;
        // The first wallet with keys and without a passphrase drops them from the file's network
        // sections.
        // Core: wallet/wallet.cpp:3355-3357
        let hd = hd_defaults(args)?;
        for name in ["hdseed", "mnemonic", "mnemonicpassphrase"] {
            args.force_remove_arg(name);
        }
        let config = ServiceConfig {
            params: Arc::new(params.clone()),
            datadir: args.get_data_dir_net()?,
            wallet_dir,
            wallet_arg_set: args.is_arg_set("-wallet"),
            cross_chain: args.get_bool_arg("-walletcrosschain", false)?,
            unsafe_sync: args.get_bool_arg("-unsafesqlitesync", false)?,
            options: {
                let args = Arc::clone(args);
                Arc::new(move |chain| options(&args, chain.relay_min_fee()))
            },
            backups: Arc::new(AutoBackups::new(
                args.get_int_arg("-createwalletbackups", DEFAULT_WALLET_BACKUPS)?,
                args.get_backups_dir_path().map_err(|e| e.to_string()),
            )),
            // Core: wallet/scriptpubkeyman.cpp:2375
            keypool: pool_size(args)?,
            hd,
            hd_later: Some(hd_defaults(args)?),
            signer: args.get_arg("-signer", "")?,
            coinjoin_enabled: mixing.is_enabled(),
            coinjoin_rounds: Arc::clone(mixing.rounds()),
        };
        let service = WalletService::new(config, Arc::clone(&chain));
        Ok(Some(Wallets {
            _commands: notify::connect(args, ui.logger(), &*service)?,
            service,
            chain,
            mixing,
        }))
    }

    pub fn service(&self) -> &Arc<WalletService> {
        &self.service
    }

    /// Adds the wallet's own commands to `table`; `bls` is Core's process flag for the scheme.
    pub fn register(
        &self,
        table: &RpcServer,
        args: &ArgsManager,
        params: &ChainSetup,
        bls: Box<dyn Fn() -> BlsCtx + Send + Sync>,
    ) -> Result<Arc<WalletRpc>, InitFailure> {
        let context = Arc::new(WalletRpc {
            control: Arc::clone(table.control()),
            loader: Arc::clone(&self.service) as _,
            chain: Arc::clone(&self.chain),
            key_io: key_io_params(params),
            warning_field: is_deprecated_rpc_enabled(args, "walletwarningfield"),
            keypool: keypool(args)?,
            service: is_deprecated_rpc_enabled(args, "service"),
            long_mnemonics: args.get_bool_arg("-allow-deprecated-long-mnemonics", false)?,
            avoid_partial_spends: args.get_bool_arg("-avoidpartialspends", false)?,
            bls,
            migration: migration(args, params, Arc::clone(&self.chain))?,
            mixing: Arc::clone(&self.mixing) as _,
            random_hash: Box::new(dashd_random::get_rand_hash),
            permissive_bool: is_deprecated_rpc_enabled(args, "permissive_bool"),
            signer: Arc::new(Signer {
                command: args.get_arg("-signer", "")?,
                chain: params.network.network_id(),
            }),
        });
        register_wallet_commands(table, Arc::clone(&context));
        Ok(context)
    }

    /// `VerifyWallets`. The user has been told why when it fails.
    // Core: init.cpp:1635-1640
    pub fn verify(&self, args: &ArgsManager) -> Result<(), InitFailure> {
        for name in args.get_settings_list("-wallet") {
            name.get_str()?;
        }
        self.service.verify_startup_wallets().map_err(|_| InitFailure::Reported)
    }

    /// `LoadWallets`, once [`verify`](Self::verify) has passed. The user has been told why when it
    /// fails.
    // Core: init.cpp:2324-2328
    pub fn load(&self) -> Result<(), InitFailure> {
        self.mixing.follow(&*self.service);
        self.service.load_startup_wallets().map(drop).map_err(|_| InitFailure::Reported)
    }

    /// `FlushWallets` and `UnloadWallets` in one: each wallet's file ends at the last block that
    /// wallet has seen, and its next load goes on from there. Call it with no command running and
    /// with the timers stopped.
    // Core: init.cpp:339-341, :466-468
    pub fn shutdown(&self) {
        self.mixing.flush();
        if let Err(e) = self.service.shutdown() {
            tracing::error!("the wallets did not close: {e}");
        }
        self.mixing.stop();
    }
}

impl NodeWallets {
    /// [`Wallets::construct`] over the full node.
    pub fn construct(
        args: &Arc<ArgsManager>,
        params: &ChainSetup,
        ui: &Ui,
        chain: NodeWalletChain,
    ) -> Result<Option<NodeWallets>, InitFailure> {
        let chain = Arc::new(chain);
        let Some(wallets) = Wallets::construct(args, params, ui, Arc::clone(&chain) as _)? else {
            return Ok(None);
        };
        let backlog: Weak<WalletService> = Arc::downgrade(&wallets.service);
        chain.wait_for(backlog);
        Ok(Some(NodeWallets {
            wallets,
            chain,
        }))
    }

    pub fn mixing(&self) -> &Arc<Mixing> {
        &self.wallets.mixing
    }

    /// `registerRpcs`: from here `help` lists the wallet's commands, among them those of `protx`,
    /// and `getcoinjoininfo` answers for a wallet.
    // Core: wallet/interfaces.cpp WalletLoaderImpl::registerRpcs
    pub fn register(
        &self,
        table: &RpcServer,
        args: &ArgsManager,
        params: &ChainSetup,
        (slot, net, sync): (&Arc<ChainSlot>, &Arc<NetSlot>, &Arc<SyncSlot>),
        deprecated: DeprecatedRpc,
    ) -> Result<(), InitFailure> {
        let bls_slot = Arc::clone(slot);
        // Core's flag starts legacy.
        let bls = Box::new(move || bls_slot.bls().unwrap_or(BlsCtx::LEGACY));
        let context = self.wallets.register(table, args, params, bls)?;
        sync.attach_wallet(Arc::clone(&context));
        register_governance_wallet_commands(table, &context, Arc::clone(slot), Arc::clone(sync));
        let net_info =
            node_net_info(params, cjdns_reachable(args)?).map_err(|e| InitFailure::Error(e.0))?;
        register_protx_commands(
            table,
            context,
            Arc::new(params.clone()),
            (Arc::clone(slot), Arc::clone(net)),
            net_info,
            deprecated,
        );
        Ok(())
    }

    /// From here `slot`'s node waits for the wallets where Core waits for its validation queue, and
    /// `protx list` and `protx info` see them.
    pub fn attach(&self, slot: &ChainSlot) {
        slot.attach_wallets(Arc::clone(&self.wallets.service) as _);
    }

    #[cfg(test)]
    pub(crate) fn service(&self) -> &Arc<WalletService> {
        &self.wallets.service
    }

    /// Tells whether anything still owns the wallets' chain, as each wallet command does.
    #[cfg(test)]
    pub(crate) fn chain_owners(&self) -> std::sync::Weak<NodeWalletChain> {
        Arc::downgrade(&self.chain)
    }

    /// [`Wallets::verify`].
    pub fn verify(&self, args: &ArgsManager) -> Result<(), InitFailure> {
        self.wallets.verify(args)
    }

    /// [`Wallets::load`], with the timers started.
    pub fn load(&self) -> Result<(), InitFailure> {
        self.chain.host().start_timers()?;
        self.wallets.load()
    }

    /// `StartWallets`, once the node is ready.
    // Core: init.cpp:2805-2807
    pub fn start(&self) {
        self.chain.started();
        self.wallets.service.start_wallets();
    }

    /// The timers' end, then [`Wallets::shutdown`].
    pub fn shutdown(&self) {
        // Core: rpc/server.cpp:332, in `StopRPC`
        self.chain.host().stop_timers();
        self.wallets.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn, TxType};
    use dash_types::Numeric as _;
    use dashd_rpc::descriptor::KeyOrigin;

    use super::*;
    use crate::init::test_args;

    #[test]
    fn hd_and_a_seed_reach_the_wallets_only_when_set() {
        for (argv, use_hd, seed) in [
            (&[][..], None, None),
            (&["-usehd"], Some(true), None),
            (&["-usehd=0"], Some(false), None),
            (&["-nousehd", "-hdseed=00"], Some(false), Some("00")),
            (&["-hdseed="], None, Some("")),
            (&["-nohdseed"], None, Some("0")),
        ] {
            let hd = hd_defaults(&test_args(argv)).expect("parses");
            let given = hd.seed.as_ref().map(SecretBytes::as_bytes);
            assert_eq!((hd.use_hd, given), (use_hd, seed.map(str::as_bytes)), "{argv:?}");
        }
    }

    /// A device that refuses has not signed; any other failure keeps its text.
    #[test]
    fn a_refusal_is_no_error() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("signer");
        let signer = Signer {
            command: format!("sh {}", script.display()),
            chain: "regtest",
        };
        let coin = OutPoint::new(TxHash::from_lendian([1; 32]), 0);
        let input = TxIn::new(coin, Vec::new().into(), 0);
        let tx = Transaction::new(2, TxType::Spend, vec![input], Vec::new(), 0, Vec::new());
        let mut psbt = Psbt::new(tx);
        let origin = KeyOrigin {
            fingerprint: [0, 0, 0, 1],
            path: Vec::new(),
        };
        psbt.inputs[0].hd_keypaths.insert(vec![2; 33], origin);
        let sign = |answer: &str| {
            let list = r#"[{"fingerprint":"00000001"}]"#;
            // `<cmd> --stdin --fingerprint 00000001 --chain regtest`, with the PSBT on the input.
            let text = format!(
                "[ \"$1\" = enumerate ] && echo '{list}' && exit\n\
                 [ \"$1 $5\" = '--stdin regtest' ] || exit 9\n{answer}\n"
            );
            std::fs::write(&script, text).unwrap();
            signer.sign_transaction(&psbt).map(|signed| signed.is_some())
        };
        assert_eq!(sign(r#"echo '{"error":"denied"}'"#), Ok(false));
        assert!(sign("exit 1").unwrap_err().contains("returned 1"));
        let same = r#"read -r c p; echo "{\"psbt\":\"$p\"}""#;
        assert_eq!(sign(same), Ok(true));
        let none = Signer {
            command: String::new(),
            chain: "regtest",
        };
        let unset = "GetExternalSigner: restart dashd with -signer=<cmd>";
        assert_eq!(none.sign_transaction(&psbt).map(drop), Err(unset.into()));
        assert_eq!(none.display_address("pkh(x)"), Err(unset.into()));
    }
}
