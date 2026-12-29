//! `rdash-wallet`: offline tools over the data directory of a stopped node.
//!
//! Like Core's `dash-wallet` it takes its data directory and chain from the command line and
//! reads no `dash.conf`. Commands:
//! - `info` and `dump`: Core's own, over Core's wallet files and the node's.
//! - `create`, `createfromdump` and `wipetxes`: Core's own, over the node's.
//! - `recover`: a new wallet of the node's with the keys of one that does not load or not unlock.
//! - `import-core` and `import-mnemonic`: a new wallet of the node's from one of Dash Core's, or
//!   from a recovery phrase (FR-IMP-03, US-IMP-03 to 06). `import-core` also takes all wallets of
//!   a data directory of Dash Core's (US-NODE-18).
//! - `masternodekeys`: the masternode keys of a wallet's seed (US-MN-21).
//! - `exportblocks`: the active chain as a linearized block file, which dashd and
//!   rdashd import with `-loadblock` (FR-IMP-05, US-IMP-09).

mod export;
mod import;
mod import_all;
mod masternode;
mod own;
mod terminal;
mod wallet;

use std::io::Write;
use std::path::PathBuf;

use dash_args::args::check_data_dir_option;
use dash_args::options::setup_chain_params_base_options;
use dash_args::paths::Product;
use dash_args::{ArgsManager, OptionsCategory, RuntimeError, help_requested, setup_help_options};
use dash_params::ChainSetup;
use dashd_chainstate::chain::{devnet_genesis_block, genesis_block};
use dashd_node::chainstate::CHAINSTATE_DIR;
use dashd_node::datadir::{lock_data_directory, refuse_core_base_dir, refuse_core_dir};
use dashd_node::{FULL_VERSION, InitFailure, PACKAGE_NAME as NODE};

use export::Export;

const PACKAGE_NAME: &str = "rdash-wallet";
const EXPORT_BLOCKS: &str = "exportblocks";
const SALVAGE: &str = "salvage";

/// What goes to standard error, for exit status 1.
#[derive(Debug)]
enum Failure {
    /// A line that starts with `Error: `.
    Error(String),
    /// All of it: some texts of Core's have no such start, or no end of the line.
    Text(String),
}

// Core reports what its functions throw as a crash of the program.
impl From<RuntimeError> for Failure {
    fn from(e: RuntimeError) -> Failure {
        Failure::Error(e.0)
    }
}

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Failure {
        Failure::Error(e.to_string())
    }
}

/// Runs the tool on `argv` (the program's name first), writing to `out` (`terminal`: that is
/// one): its exit status.
pub fn main_with(argv: &[String], out: &mut dyn Write, terminal: bool) -> i32 {
    let done = run(argv, out, terminal);
    match done.and_then(|()| Ok(out.flush()?)) {
        Ok(()) => return 0,
        Err(Failure::Error(text)) => eprintln!("Error: {text}"),
        Err(Failure::Text(text)) => eprint!("{text}"),
    }
    1
}

fn setup_args(args: &ArgsManager) {
    const ALLOW_ANY: u32 = ArgsManager::ALLOW_ANY;
    args.set_product(Product::RDashCore);
    setup_help_options(args);
    setup_chain_params_base_options(args);
    args.add_arg("-version", "Print version and exit", ALLOW_ANY, OptionsCategory::Options);
    args.add_arg("-datadir=<dir>", "Specify data directory", ALLOW_ANY, OptionsCategory::Options);
    args.add_arg(
        "-blocksdir=<dir>",
        "Specify the directory that holds the node's blocks subdirectory (default: <datadir>)",
        ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-wallet=<wallet-name>",
        "Specify wallet name",
        ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-dumpfile=<file name>",
        "When used with 'dump', writes out the records to this file. When used with \
         'createfromdump', loads the records into a new wallet.",
        ALLOW_ANY | ArgsManager::DISALLOW_NEGATION,
        OptionsCategory::Options,
    );
    for (name, help) in [
        ("-usehd", "Create HD (hierarchical deterministic) wallet (default: 1)"),
        ("-descriptors", "Create descriptors wallet. Only for 'create'"),
        ("-legacy", "Create legacy wallet. Only for 'create'"),
        (
            "-format=<format>",
            "The format of the wallet file the dump is of. Either \"bdb\" or \"sqlite\". Only used \
             with 'createfromdump'; a wallet of rdashd has one format",
        ),
    ] {
        args.add_arg(name, help, ALLOW_ANY, OptionsCategory::Options);
    }
    import::setup_args(args);
    masternode::setup_args(args);
    args.add_command(wallet::INFO, "Get wallet info. The wallet is rdashd's or Dash Core's");
    args.add_command(own::CREATE, "Create new wallet file, for rdashd");
    args.add_command(
        own::CREATE_FROM_DUMP,
        "Create new wallet file, for rdashd, from dumped records. The passphrase of an encrypted \
         wallet is asked for",
    );
    args.add_command(own::WIPE_TXES, "Wipe all transactions from a wallet of rdashd");
    args.add_command(
        own::RECOVER,
        "Create a wallet for rdashd with the keys of its wallet -wallet, for one that does not load \
         or not unlock. Argument: <new wallet's name>. The passphrase of -wallet is asked for, empty \
         if it has none, and is the new one's too",
    );
    args.add_command(SALVAGE, "Not available: a wallet of rdashd is not a Berkeley DB file");
    args.add_command(
        wallet::DUMP,
        "Print out all of the wallet key-value records. The wallet is rdashd's or Dash Core's; the \
         passphrase of an encrypted one of rdashd is asked for",
    );
    args.add_command(
        EXPORT_BLOCKS,
        "Write the active chain's blocks to standard output, as a file that dashd and rdashd \
         import with -loadblock. Arguments: [<first height> [<last height>]] (default: every \
         block). The node must be stopped.",
    );
}

/// Core's name for the program is in some of its texts: this one's, or what it was started as.
fn program(argv: &[String]) -> &str {
    let name = argv.first().and_then(|path| std::path::Path::new(path).file_name()?.to_str());
    name.unwrap_or(PACKAGE_NAME)
}

// Core: bitcoin-wallet.cpp WalletAppInit and main
fn run(argv: &[String], out: &mut dyn Write, terminal: bool) -> Result<(), Failure> {
    let args = ArgsManager::new();
    setup_args(&args);
    args.parse_parameters(argv)
        .map_err(|e| Failure::Text(format!("Error parsing command line arguments: {e}\n")))?;
    let version = format!("{PACKAGE_NAME} version {FULL_VERSION}\n");
    if args.is_arg_set("-version") {
        return Ok(out.write_all(version.as_bytes())?);
    }
    if argv.len() < 2 || help_requested(&args) {
        let usage = format!(
            "{version}\nUsage:  {PACKAGE_NAME} [options] <command> [arguments]\n\n{}",
            args.get_help_message()?
        );
        out.write_all(usage.as_bytes())?;
        return if argv.len() < 2 {
            Err(Failure::Error("too few parameters".to_owned()))
        } else {
            Ok(())
        };
    }
    if !check_data_dir_option(&args)? {
        let dir = args.get_arg("-datadir", "")?;
        return Err(Failure::Error(format!("Specified data directory \"{dir}\" does not exist.")));
    }
    let params = dashd_node::init::select_params(&args, &args.get_chain_name()?)?.chain;
    let Some(command) = args.get_command() else {
        let program = program(argv);
        return Err(Failure::Text(format!(
            "No method provided. Run `{program} -help` for valid methods.\n"
        )));
    };
    let name = command.command.as_str();
    let takes_arguments =
        [EXPORT_BLOCKS, import::CORE, import::MNEMONIC, masternode::COMMAND, own::RECOVER]
            .contains(&name);
    if !takes_arguments && !command.args.is_empty() {
        return Err(Failure::Error(format!(
            "Additional arguments provided ({}). Methods do not take arguments. Please refer to \
             `-help`.",
            command.args.join(", ")
        )));
    }
    // Core: wallet/wallettool.cpp ExecuteWalletToolFunc
    let only_for: [(&str, &[&str], &str); 5] = [
        ("-format", &[own::CREATE_FROM_DUMP], "the \"createfromdump\" command"),
        (
            "-dumpfile",
            &[wallet::DUMP, own::CREATE_FROM_DUMP],
            "the \"dump\" and \"createfromdump\" commands",
        ),
        ("-descriptors", &[own::CREATE], "the 'create' command"),
        ("-legacy", &[own::CREATE], "the 'create' command"),
        (masternode::SHOW_SECRETS, &[masternode::COMMAND], "the 'masternodekeys' command"),
    ];
    for (option, commands, text) in only_for {
        if args.is_arg_set(option) && !commands.contains(&name) {
            return Err(Failure::Text(format!(
                "The {option} option can only be used with {text}.\n"
            )));
        }
    }
    if name == own::CREATE && !args.is_arg_set("-wallet") {
        return Err(Failure::Text(
            "Wallet name must be provided when creating a new wallet.\n".to_owned(),
        ));
    }
    match name {
        EXPORT_BLOCKS if terminal => Err(Failure::Error(format!(
            "{EXPORT_BLOCKS} writes blocks to standard output; redirect it to a file"
        ))),
        EXPORT_BLOCKS => export_blocks(&args, &params, &command.args, out).map_err(Failure::Error),
        import::CORE | import::MNEMONIC => import::run(name, &args, &params, &command.args, out)
            .map_err(|e| Failure::Error(import_all::shown(&e))),
        masternode::COMMAND => masternode::run(&args, &params, &command.args, out),
        own::CREATE => own::create(&args, &params, out),
        own::WIPE_TXES => own::wipe_txes(&args, &params),
        own::RECOVER => own::recover(&args, &params, &command.args, out),
        // Core: wallet/wallettool.cpp, without USE_BDB
        SALVAGE => Err(Failure::Text(
            "Salvage command is not available as BDB support is not compiled".to_owned(),
        )),
        own::CREATE_FROM_DUMP => own::create_from_dump(&args, &params, out),
        _ => wallet::run(name, &args, &params, out),
    }
}

/// A block height argument.
fn height(arg: &str) -> Result<u32, String> {
    arg.parse().map_err(|_| format!("Invalid height '{arg}'"))
}

fn refusal(e: InitFailure) -> String {
    match e {
        InitFailure::Error(e) | InitFailure::Exception(e) => e,
        InitFailure::Reported => "Cannot use the data directory".to_owned(),
    }
}

/// The chain's data directory, which is not one of Dash Core's: as the node does, before the lock
/// file is written.
fn own_data_dir(args: &ArgsManager) -> Result<PathBuf, String> {
    let net = args.get_data_dir_net().map_err(|e| e.0)?;
    refuse_core_base_dir(args).map_err(refusal)?;
    refuse_core_dir(&net)?;
    refuse_core_dir(&args.get_data_dir_base().map_err(|e| e.0)?.join("regtest"))?;
    Ok(net)
}

fn export_blocks(
    args: &ArgsManager,
    params: &ChainSetup,
    operands: &[String],
    out: &mut dyn Write,
) -> Result<(), String> {
    let (first, last) = match operands {
        [] => (0, None),
        [first] => (height(first)?, None),
        [first, last] => (height(first)?, Some(height(last)?)),
        _ => return Err(format!("{EXPORT_BLOCKS} takes [<first height> [<last height>]]")),
    };
    let net = own_data_dir(args)?;
    let chainstate = net.join(CHAINSTATE_DIR);
    if !chainstate.join("CURRENT").is_file() {
        return Err(format!("{} holds no {NODE} chainstate", net.display()));
    }
    let _lock = lock_data_directory(args, false).map_err(refusal)?;
    // The node's own `get_blocks_dir_path` creates the directory.
    let base = args.get_data_dir_base().map_err(|e| e.0)?;
    let base = args.get_path_arg("-blocksdir", &base).map_err(|e| e.0)?;
    let blocks = base.join(args.base_params().data_dir()).join("blocks");
    if !blocks.is_dir() {
        return Err(format!("The blocks directory {} does not exist", blocks.display()));
    }
    let export = Export {
        chainstate,
        blocks,
        message_start: params.message_start,
        first_blocks: std::iter::once(genesis_block(params))
            .chain(devnet_genesis_block(params))
            .map(|block| block.hash())
            .collect(),
        first,
        last,
    };
    // Progress for the user: a closed standard error doesn't fail the export.
    let say = |text: String| drop(writeln!(std::io::stderr(), "{text}"));
    let done = export
        .write_to(out, &mut |height| say(format!("Exported blocks up to height {height}...")))
        .map_err(|e| e.to_string())?;
    say(format!(
        "Exported {} blocks, heights {} to {} ({}), {} bytes",
        done.last - done.first + 1,
        done.first,
        done.last,
        done.last_hash,
        done.bytes
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_export_without_a_chainstate_or_to_a_terminal_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let refusal = |net: &str, terminal| {
            let datadir = format!("-datadir={}", home.path().display());
            let argv = ["rdash-wallet", net, &datadir, "exportblocks"].map(str::to_owned);
            let mut out = Vec::new();
            let refusal = run(&argv, &mut out, terminal).unwrap_err();
            assert!(out.is_empty());
            match refusal {
                Failure::Error(text) => text,
                Failure::Text(text) => panic!("{text}"),
            }
        };
        assert!(refusal("-testnet", true).contains("redirect"));
        assert!(refusal("-testnet", false).ends_with("holds no rdashd chainstate"));
        // Core's regtest directory beside a chainstate of the chosen chain's: refused unlocked.
        std::fs::create_dir_all(home.path().join("testnet3/chainstate")).unwrap();
        std::fs::write(home.path().join("testnet3/chainstate/CURRENT"), b"").unwrap();
        std::fs::create_dir_all(home.path().join("regtest/evodb")).unwrap();
        for net in ["-testnet", "-regtest"] {
            assert!(refusal(net, false).contains("holds a Dash Core data directory"), "{net}");
        }
        assert!(!home.path().join("testnet3/.lock").exists());
    }
}
