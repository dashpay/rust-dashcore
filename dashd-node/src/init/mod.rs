//! Core's init steps (`init.cpp`): chain selection, parameter interaction and the init errors.

pub mod caches;
pub mod checks;
pub mod consts;
pub(crate) mod disk;
#[cfg(feature = "dkg-runtime")]
pub mod dkg;
pub mod fds;
pub mod flags;
pub mod interaction;
pub mod mempool;
pub mod params;
pub mod parse;
pub mod quorums;
pub mod recsigs;
pub mod signing;
mod spv;
pub mod support;
pub mod wallet;

pub use checks::{NetSetup, parameter_interaction};
pub use flags::{Flags, Prune, internal_flags};
pub use interaction::init_parameter_interaction;
pub use params::{ChainArg, SelectedParams, select_params};
pub use spv::spv_preempt;
pub use support::{setup_server_args, unsupported_option};

use std::cell::RefCell;

use dash_args::{ArgsManager, RuntimeError};
use dash_clock::MockClock;
use dash_params::{ChainSetup, Network};

use crate::ui::Ui;
use crate::{InitFailure, datadir};

/// What `AppInitParameterInteraction` decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamInteraction {
    pub net: NetSetup,
    pub flags: Flags,
}

/// Core's `AppInitParameterInteraction`: step 2, then step 3.
// Core: init.cpp:1185-1453
pub fn app_init_parameter_interaction(
    ui: &Ui,
    args: &ArgsManager,
    chain: &ChainSetup,
    clock: &MockClock,
) -> Result<ParamInteraction, InitFailure> {
    let mut net = parameter_interaction(ui, args)?;
    let flags = internal_flags(ui, args, chain, clock)?;
    net.pruned = flags.prune.enabled();
    Ok(ParamInteraction {
        net,
        flags,
    })
}

/// The binary shows it before [`init_config`] reads an import's source, whose files may already
/// name other files to open.
pub fn import_notice(args: &ArgsManager) -> Option<&'static str> {
    crate::datadir_import::flag_set(args).then_some(
        "The first start with -importcoredatadir takes over the options of the old directory's \
         dash.conf and settings.json, those that run commands or open RPC too. Import only a \
         directory of your own.",
    )
}

/// Core's `InitConfig` for dashd (`bitcoind.cpp` `ParseArgs`), with `SelectParams`: reads the
/// config file, selects the chain and writes the settings file. A Dash Core data directory is
/// refused before anything is written to it (DEC-201 Q6): the base data directory before the
/// config file is read, and the network's (which the config file may move) and the base's
/// `regtest` before its directories and settings file are created. A LevelDB-shaped database
/// is confirmed under that directory's lock: one another process holds gets Core's lock error
/// instead (`datadir::refuse_core_dir`). On regtest a network directory proven Core's, or one
/// an import's journal names, is left for init to import instead (`datadir::regtest_core_dir`).
/// With `-importcoredatadir` the network directory is CH6a's destination instead: its options
/// are checked, then the directory, read only (`datadir_import::check_destination`); a Core
/// directory there is `DestinationNotEmpty`. Past those checks the source's `dash.conf` and
/// settings are copied in (`datadir_import::SourceConf`, `datadir_import::take_settings`).
/// Any moved LLMQ database (dkgdb, quorumdb, recsigdb) or its `.wipe` still at its pre-`llmq/`
/// path in the network directory is refused right after (`quorums::refuse_old_llmq_paths`),
/// before any store opens.
// Core: bitcoind.cpp:122-124, common/init.cpp:16-90
pub fn init_config(args: &ArgsManager) -> Result<SelectedParams, InitFailure> {
    datadir::refuse_core_base_dir(args)?;
    let conf = crate::datadir_import::SourceConf::read(args)?;
    let selected = RefCell::new(None);
    let select = |args: &ArgsManager, chain: &str| {
        let mut params = select_params(args, chain)?;
        let net_dir = args.get_data_dir_net()?;
        let regtest = Network::from_network_id(chain) == Some(Network::Regtest);
        if let Some(conf) = &conf {
            conf.check(args).map_err(RuntimeError)?;
        }
        if crate::datadir_import::flag_set(args) {
            crate::datadir_import::check_destination(args, &net_dir).map_err(RuntimeError)?;
        } else if regtest {
            params.core_import = datadir::regtest_core_dir(&net_dir).map_err(RuntimeError)?;
        } else {
            datadir::refuse_core_dir(&net_dir).map_err(RuntimeError)?;
        }
        if !regtest {
            datadir::refuse_core_dir(&args.get_data_dir_base()?.join("regtest"))
                .map_err(RuntimeError)?;
        }
        quorums::refuse_old_llmq_paths(&net_dir).map_err(|e| RuntimeError(e.to_string()))?;
        *selected.borrow_mut() = Some(params);
        Ok(())
    };
    dash_args::init::init_config(args, &select, None).map_err(|e| {
        InitFailure::Error(dash_args::init::init_error_text(&e.message, &e.details))
    })?;
    // The settings first: a start stopped between the two reads the source's file again.
    crate::datadir_import::take_settings(args, conf.is_none())?;
    if let Some(conf) = &conf {
        conf.copy(args)?;
    }
    Ok(selected.into_inner().expect("init_config selects the chain"))
}

#[cfg(test)]
pub(crate) use test_support::*;

#[cfg(test)]
mod test_support {
    use std::ops::Deref;
    use std::sync::{Arc, Mutex};

    use dash_args::ArgsManager;

    use super::setup_server_args;
    use crate::logging::{LogOptions, Logger};
    use crate::ui::Ui;

    /// Arguments parsed as `dashd` parses them, on a private data directory (regtest unless
    /// `argv` names another chain).
    pub(crate) struct TestArgs {
        args: ArgsManager,
        _dir: tempfile::TempDir,
    }

    impl Deref for TestArgs {
        type Target = ArgsManager;
        fn deref(&self) -> &ArgsManager {
            &self.args
        }
    }

    pub(crate) fn test_args(argv: &[&str]) -> TestArgs {
        test_args_with_conf(argv, None)
    }

    /// [`test_args`] with `conf` as the data directory's `dash.conf`.
    pub(crate) fn test_args_with_conf(argv: &[&str], conf: Option<&str>) -> TestArgs {
        let dir = tempfile::tempdir().unwrap();
        if let Some(conf) = conf {
            std::fs::write(dir.path().join("dash.conf"), conf).unwrap();
        }
        let args = ArgsManager::new();
        setup_server_args(&args);
        let datadir = format!("-datadir={}", dir.path().display());
        let mut full = vec!["dashd", datadir.as_str()];
        let conf_names_chain = conf.unwrap_or_default().lines().any(|l| {
            ["regtest=", "testnet=", "devnet=", "chain="].iter().any(|c| l.trim().starts_with(c))
        });
        let names_chain = conf_names_chain
            || argv.iter().any(|a| {
                ["-regtest", "-testnet", "-devnet", "-chain="].iter().any(|c| a.starts_with(c))
            });
        if !names_chain {
            full.push("-regtest");
        }
        full.extend_from_slice(argv);
        args.parse_parameters(&full).unwrap();
        // As `InitConfig` reads it: an unknown key is logged and ignored.
        args.read_config_files(true).unwrap();
        args.select_base_params(&args.get_chain_name().unwrap()).unwrap();
        // `InitConfig` creates it.
        std::fs::create_dir_all(args.get_data_dir_net().unwrap()).unwrap();
        TestArgs {
            args,
            _dir: dir,
        }
    }

    pub(crate) type Lines = Arc<Mutex<Vec<String>>>;

    /// The arguments an in-process test node adds to `argv`: no RPC server, and `-listen=0`
    /// unless `argv` names a listening option or one whose parameter interaction decides
    /// `-listen` (tests run in parallel, and Core's default binds fixed ports).
    pub(crate) fn quiet_node_args(argv: &[&str]) -> Vec<&'static str> {
        let decides_listen = argv.iter().any(|a| {
            let name = a.trim_start_matches('-').split('=').next().unwrap_or_default();
            matches!(name, "listen" | "nolisten" | "bind" | "whitebind" | "connect" | "noconnect")
        });
        let mut extra = vec!["-server=0"];
        if !decides_listen {
            extra.push("-listen=0");
        }
        extra
    }

    /// A started logger without timestamps whose lines collect in `Lines`.
    pub(crate) fn test_logger() -> (Arc<Logger>, Lines) {
        let logger = Logger::new();
        logger.set_options(LogOptions {
            log_timestamps: false,
            ..LogOptions::default()
        });
        let lines = Lines::default();
        let sink = Arc::clone(&lines);
        logger.push_back_callback(move |s| sink.lock().unwrap().push(s.to_owned()));
        assert!(logger.start_logging());
        (Arc::new(logger), lines)
    }

    /// A [`Ui`] on [`test_logger`] whose stderr text collects in `Lines`.
    pub(crate) fn test_ui() -> (Ui, Lines) {
        let (logger, _) = test_logger();
        let stderr = Lines::default();
        let sink = Arc::clone(&stderr);
        let ui =
            Ui::with_stderr(logger, Box::new(move |s| sink.lock().unwrap().push(s.to_owned())));
        (ui, stderr)
    }
}
