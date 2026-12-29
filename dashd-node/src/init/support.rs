//! The option support table (DEC-201 Q12): what rdashd does with each option `dashd` takes.
//!
//! An option the table does not mark [`Support::Implemented`] is refused when the user sets it,
//! unless it is [`Support::Inert`]. The refusal is computed from the user's settings before any
//! soft-set, and reported after Core's own argument checks, so an argument error dashd reports is
//! reported the same way first.

use dash_args::{ArgsManager, OptionsCategory};

/// How rdashd treats an option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    Implemented,
    /// Accepted with any value: nothing in rdashd reads it yet, and no value changes what it does.
    Inert,
    /// Refused when set; the task that implements it.
    Unsupported(&'static str),
}

use Support::{Implemented, Unsupported};

const ANY: Support = Support::Inert;

/// Cap on [`Support::Inert`] entries: keep the list small (Q12). Raising it needs a reason on
/// each new entry.
pub const MAX_INERT: usize = 33; // 33: -unsafesqlitesync (plan Q12, the FT framework)

/// rdashd's own options, registered after Core's.
// `-consensusxcheck` is O9b's; `-storageprofile` is BL-634's; `-mnxcheck` is SB19's.
pub fn setup_server_args(args: &ArgsManager) {
    dash_args::Program::Dashd.setup_args(args);
    args.add_arg(
        "-spv",
        "Run as an SPV client: keep block headers, masternode lists and compact filters instead \
         of a full node's chain (default: 0)",
        ArgsManager::ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-importcoredatadir=<dir>",
        "Import the Dash Core data directory <dir> into an empty -datadir",
        ArgsManager::ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-importmode=<mode>",
        "How -importcoredatadir imports: safe (default) checks every block again; fast takes over \
         the databases of a Dash Core 24.0 source without checking the blocks again, and needs \
         -importsourcereport",
        ArgsManager::ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-importsource=<source>",
        "How -importcoredatadir holds its source: lock (default) or snapshot",
        ArgsManager::ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-importsourcereport=<file>",
        "What the source of -importmode=fast reported before it stopped",
        ArgsManager::ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_arg(
        "-importplacement=<placement>",
        "How -importcoredatadir places block files: reflink (default) or hardlink",
        ArgsManager::ALLOW_ANY,
        OptionsCategory::Options,
    );
    // Registered as Core registers its consistency checks (`-checkblockindex`, `-checkmempool`):
    // debug-only, so `-help` leaves it out and `-help-debug` lists it.
    // Core: init.cpp:801, :805
    args.add_arg(
        "-consensusxcheck",
        "Cross-check the connect loop's coin reads against direct reads while validating, and \
         stop the node on any difference (default: 0)",
        ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY,
        OptionsCategory::DebugTest,
    );
    args.add_arg(
        "-mnxcheck",
        "Ask peers for masternode list and quorum data as an SPV client does, and log any \
         difference from this node's own (default: 0 on mainnet, 1 elsewhere)",
        ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY,
        OptionsCategory::DebugTest,
    );
    args.add_arg(
        "-statedigestlog=<file>",
        "Append a StateDigest v1 record for every block connect and disconnect attempt to <file> (relative to the data directory)",
        ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY,
        OptionsCategory::DebugTest,
    );
    // Regtest-only and debug-only, as Core's `-acceptstalefeeestimates` (registered debug-only,
    // init.cpp:840; refused off regtest, init.cpp:1723-1725). DEC-1070 (BL-634).
    args.add_arg(
        "-storageprofile=<profile>",
        "Open the chainstate with this storage profile (regtest-only): livecopy keeps a copy of \
         the running data directory reopenable; production is the mainnet and testnet profile \
         and makes no such promise (default: livecopy)",
        ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY,
        OptionsCategory::DebugTest,
    );
    #[cfg(feature = "test-hooks")]
    args.add_arg(
        "-testquorumshares=<file>",
        "Load this node's own quorum key shares from <file> at startup (regtest-only; test builds only)",
        ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY,
        OptionsCategory::DebugTest,
    );
}

/// Every option `setup_server_args` registers.
#[rustfmt::skip]
pub const SUPPORT: &[(&str, Support)] = &[
    // Help, configuration and the data directory (dash-args, ND1).
    ("-?", Implemented), ("-h", Implemented), ("-help", Implemented), ("-help-debug", Implemented),
    ("-version", Implemented), ("-conf", Implemented), ("-datadir", Implemented),
    ("-includeconf", Implemented), ("-settings", Implemented), ("-allowignoredconf", Implemented),
    ("-pid", Implemented), ("-daemon", Implemented), ("-daemonwait", Implemented),
    ("-startupnotify", Implemented), ("-shutdownnotify", Implemented),
    ("-mocktime", Implemented),
    // Logging (DEC-200).
    ("-debug", Implemented), ("-debugexclude", Implemented), ("-debuglogfile", Implemented),
    ("-loglevel", Implemented), ("-loglevelalways", Implemented), ("-logips", Implemented),
    ("-logsourcelocations", Implemented), ("-logthreadnames", Implemented),
    ("-logtimemicros", Implemented), ("-logtimestamps", Implemented),
    ("-printtoconsole", Implemented), ("-shrinkdebugfile", Implemented),
    // Chain parameters (dash-params; -sporkaddr selects the signer there).
    ("-chain", Implemented), ("-regtest", Implemented), ("-testnet", Implemented),
    ("-devnet", Implemented), ("-budgetparams", Implemented), ("-dip3params", Implemented),
    ("-highsubsidyblocks", Implemented), ("-highsubsidyfactor", Implemented),
    ("-llmqchainlocks", Implemented), ("-llmqdevnetparams", Implemented),
    ("-llmqinstantsenddip0024", Implemented), ("-llmqmnhf", Implemented),
    ("-llmqplatform", Implemented), ("-llmqtestinstantsenddip0024", Implemented),
    ("-llmqtestinstantsendparams", Implemented), ("-llmqtestparams", Implemented),
    ("-llmqtestplatformparams", Implemented), ("-minimumdifficultyblocks", Implemented),
    ("-powtargetspacing", Implemented), ("-testactivationheight", Implemented),
    ("-vbparams", Implemented), ("-sporkaddr", Implemented),
    // IX1 e2 and d3, IX2-2, IX2-8, IX2-5: the txindex, the coinstats index, the timestamp index,
    // the address index and the spent index on the index host.
    ("-txindex", Implemented), ("-coinstatsindex", Implemented), ("-timestampindex", Implemented),
    ("-addressindex", Implemented), ("-spentindex", Implemented),
    // GV1b: governance, on by default as in Core (BL-423).
    ("-disablegovernance", Implemented),
    // The basic block filter index on the index host, and BIP157 serving from it.
    ("-blockfilterindex", Implemented), ("-peerblockfilters", Implemented),
    // The functional-test framework sets it on every node; no rdashd code reads it: the RPC help
    // check (help is AR2's verbatim text; nothing to check).
    ("-rpcdoccheck", ANY),
    // The wallet service (WL2a); the other wallet options wait for what reads them.
    ("-signer", Implemented),
    ("-disablewallet", Implemented), ("-wallet", Implemented), ("-walletdir", Implemented),
    ("-unsafesqlitesync", Implemented), ("-walletnotify", Implemented),
    ("-instantsendnotify", Implemented), ("-walletbroadcast", Implemented),
    ("-fallbackfee", Implemented), ("-mintxfee", Implemented), ("-maxtxfee", Implemented),
    ("-paytxfee", Implemented), ("-discardfee", Implemented), ("-maxapsfee", Implemented),
    ("-consolidatefeerate", Implemented), ("-txconfirmtarget", Implemented),
    ("-spendzeroconfchange", Implemented), ("-walletrejectlongchains", Implemented),
    ("-avoidpartialspends", Implemented), ("-keypool", Implemented),
    ("-mnemonic", Implemented), ("-mnemonicpassphrase", Implemented),
    ("-usehd", Implemented), ("-hdseed", Implemented),
    ("-mnemonicbits", Implemented), ("-allow-deprecated-long-mnemonics", Implemented),
    ("-dustprotectionthreshold", Implemented), ("-walletcrosschain", Implemented),
    ("-createwalletbackups", Implemented), ("-walletbackupsdir", Implemented),
    // A dashd without Berkeley DB ignores these too. Core: wallet/init.cpp:132
    ("-dblogsize", ANY), ("-flushwallet", ANY), ("-privdb", ANY),
    // GUI options, which dashd accepts and ignores too.
    ("-choosedatadir", ANY), ("-lang", ANY), ("-min", ANY),
    ("-resetguisettings", ANY), ("-splash", ANY), ("-uiplatform", ANY),
    // rdashd's own.
    ("-spv", Implemented),
    ("-importcoredatadir", Implemented), ("-importmode", Implemented),
    ("-importsource", Implemented), ("-importplacement", Implemented),
    ("-importsourcereport", Implemented),
    ("-consensusxcheck", Implemented), ("-storageprofile", Implemented),
    ("-statedigestlog", Implemented), ("-mnxcheck", Implemented),
    #[cfg(feature = "test-hooks")]
    ("-testquorumshares", Implemented),
    // Storage, chainstate and validation.
    ("-blocksdir", Implemented), ("-prune", Implemented), ("-fastprune", Implemented),
    ("-tinyblk", Implemented), ("-dbcache", Implemented),
    ("-dbbatchsize", Implemented), ("-dbcrashratio", Implemented),
    ("-forcecompactdb", Implemented), ("-assumevalid", Implemented),
    ("-maxsigcachesize", Implemented), ("-minimumchainwork", Implemented),
    ("-par", Implemented), ("-parbls", Implemented),
    ("-checkblockindex", Implemented), ("-checkpoints", Implemented),
    ("-maxtipage", Implemented), ("-stopatheight", Implemented),
    ("-blocknotify", Implemented), ("-alertnotify", Implemented),
    ("-reindex", Implemented), ("-reindex-chainstate", Implemented),
    ("-loadblock", Implemented), ("-stopafterblockimport", Implemented),
    ("-checkblocks", Implemented), ("-checklevel", Implemented),
    ("-forceevodbrepair", Implemented),
    // Network (P3 S6a outbound; BL-327 inbound over P2b's listener).
    ("-connect", Implemented), ("-dnsseed", Implemented), ("-fixedseeds", Implemented),
    ("-peertimeout", Implemented), ("-uacomment", Implemented), ("-v2transport", Implemented),
    ("-listen", Implemented), ("-discover", Implemented), ("-maxconnections", Implemented),
    ("-bind", Implemented), ("-whitebind", Implemented), ("-port", Implemented),
    ("-whitelist", Implemented), ("-whitelistrelay", Implemented),
    ("-whitelistforcerelay", Implemented),
    ("-addnode", Implemented), ("-seednode", Implemented),
    ("-forcednsseed", Implemented), ("-dns", Implemented),
    // Privacy networks (P8a), Tor control (P8b), I2P (P8c), and asmap (P8d).
    ("-externalip", Implemented), ("-onlynet", Implemented),
    ("-proxy", Implemented), ("-proxyrandomize", Implemented),
    ("-onion", Implemented), ("-torcontrol", Implemented),
    ("-torpassword", Implemented), ("-listenonion", Implemented),
    ("-i2psam", Implemented), ("-i2pacceptincoming", Implemented),
    ("-cjdnsreachable", Implemented), ("-asmap", Implemented),
    // Port mapping (P8e).
    ("-upnp", Implemented), ("-natpmp", Implemented),
    ("-networkactive", Implemented), ("-timeout", Implemented),
    // RFC1918 addresses count as routable for peers, relay and the address manager when set;
    // the masternode network-address checks do not read it.
    ("-allowprivatenet", Implemented), ("-socketevents", Implemented),
    ("-checkaddrman", Implemented),
    ("-maxreceivebuffer", Implemented), ("-maxsendbuffer", Implemented), ("-bantime", Implemented),
    ("-blocksonly", Implemented), ("-maxtimeadjustment", Implemented),
    ("-txreconciliation", Implemented), ("-capturemessages", Implemented),
    ("-pushversion", Implemented), ("-syncmempool", Implemented),
    ("-blockreconstructionextratxn", Implemented),
    // P4b serves BIP37 filters (D7); P4-5/P4-6 wire `-maxuploadtarget` upload-cycle accounting
    // and serving disconnects.
    ("-peerbloomfilters", Implemented), ("-maxuploadtarget", Implemented),
    // Mempool, relay policy and mining.
    // MP1b-G2: the pool's `LimitMempoolSize` enforces both.
    ("-maxmempool", Implemented), ("-mempoolexpiry", Implemented),
    // P5-4: the processor's orphan cap. The owner moves off MP1b.
    ("-maxorphantxsize", Implemented),
    ("-persistmempool", Implemented),
    // MP1a-9: the node's pool applies these (`MemPoolOptions`); BL-1041: `getnetworkinfo` reports
    // the pool's relay fees.
    ("-checkmempool", Implemented), ("-limitancestorcount", Implemented),
    ("-limitancestorsize", Implemented), ("-limitdescendantcount", Implemented),
    ("-limitdescendantsize", Implemented), ("-acceptnonstdtxn", Implemented),
    ("-bytespersigop", Implemented), ("-datacarrier", Implemented),
    ("-datacarriersize", Implemented), ("-dustrelayfee", Implemented),
    ("-incrementalrelayfee", Implemented), ("-minrelaytxfee", Implemented),
    ("-permitbaremultisig", Implemented), ("-acceptstalefeeestimates", Implemented),
    // v24.0.5's regtest lock-fee thresholds (BL-1101 V5-16): `apply_args_man_options` reads them.
    ("-instantsendfeestart", Implemented), ("-instantsendfeestep", Implemented),
    // MN1-7: the node's block assembler reads these (`dashd_mining::ApplyArgsManOptions`).
    ("-blockmaxsize", Implemented), ("-blockmintxfee", Implemented),
    // MN0-1: `CreateNewBlock`'s override (`dashd_mining::block_version_arg`, DEC-595 D3).
    ("-blockversion", Implemented), ("-printpriority", Implemented),
    // Masternodes, quorums, sporks and ChainLocks.
    ("-masternodeblsprivkey", Implemented), ("-llmq-data-recovery", Implemented),
    ("-llmq-qvvec-sync", Implemented), ("-watchquorums", Implemented),
    ("-maxrecsigsage", Implemented), ("-sporkkey", Implemented),
    ("-chainlocknotify", Implemented),
    // RPC.
    // The RPC server (dashd-rpc). `-deprecated-platform-user` is registered and read by nothing
    // in Core v24 either.
    ("-server", Implemented),
    ("-rpcallowip", Implemented), ("-rpcauth", Implemented),
    ("-rpcbind", Implemented), ("-rpccookiefile", Implemented),
    ("-rpcexternaluser", Implemented), ("-rpcexternalworkqueue", Implemented),
    ("-rpcpassword", Implemented), ("-rpcport", Implemented),
    ("-rpcservertimeout", Implemented), ("-rpcthreads", Implemented),
    ("-rpcuser", Implemented), ("-rpcwhitelist", Implemented),
    ("-rpcwhitelistdefault", Implemented), ("-rpcworkqueue", Implemented),
    ("-deprecatedrpc", Implemented), ("-deprecated-platform-user", Implemented),
    // ZQ1-4: Core's REST interface (`dashd_rpc::rest`), off by default.
    ("-rest", Implemented), ("-statsport", Implemented),
    // The binary's main answers it before the config file is read.
    ("-printcrashinfo", Implemented),
];

/// Options [`SUPPORT`] marks implemented that mainnet still refuses, with the task that lifts the
/// refusal there (DEC-1864: an active masternode without DKG is accepted on the test networks
/// only). A chain selection that does not parse refuses, as mainnet does.
const REFUSED_ON_MAINNET: &[(&str, &str)] = &[("-masternodeblsprivkey", "DK1")];

/// How rdashd treats a whole help group: the `-zmqpub*` options are served when built with `zmq`.
fn category_support(category: OptionsCategory) -> Option<Support> {
    let owner = match category {
        OptionsCategory::Zmq if cfg!(feature = "zmq") => return Some(Implemented),
        OptionsCategory::Statsd | OptionsCategory::WalletCoinjoin => return Some(Implemented),
        OptionsCategory::Zmq => "ZQ1",
        OptionsCategory::Wallet
        | OptionsCategory::WalletFee
        | OptionsCategory::WalletHd
        | OptionsCategory::WalletDebugTest => "WL2a",
        _ => return None,
    };
    Some(Unsupported(owner))
}

/// How rdashd treats `name` (with its dash). `None` for an option the table misses, which the
/// ratchet test forbids.
pub fn support(args: &ArgsManager, name: &str) -> Option<Support> {
    if let Some((_, owner)) = REFUSED_ON_MAINNET.iter().find(|(n, _)| *n == name) {
        let main = args.get_chain_name().map_or(true, |chain| chain == dash_args::chain::MAIN);
        return Some(if main {
            Unsupported(owner)
        } else {
            Implemented
        });
    }
    if let Some((_, s)) = SUPPORT.iter().find(|(n, _)| *n == name) {
        return Some(*s);
    }
    let arg = args.registered_args().into_iter().find(|a| a.name == name)?;
    category_support(arg.category)
}

/// Whether rdashd serves the option `name`: [`Implemented`] or [`Support::Inert`]. Code an
/// unserved option would drive runs only once it is served, so until then setting it gives
/// only its refusal (BL-679). A name with no support row is not served.
pub(crate) fn served(args: &ArgsManager, name: &str) -> bool {
    matches!(support(args, name), Some(Implemented | Support::Inert))
}

/// The refusal for the first option, in help order (by category, then name), that the user
/// set to a value rdashd does not support: `-<opt> is not supported by rdashd yet (<owner>).`
/// Call it before any soft-set.
pub fn unsupported_option(args: &ArgsManager) -> Option<String> {
    for arg in args.registered_args() {
        let name = arg.name.as_str();
        if !args.is_arg_set(name) {
            continue;
        }
        let owner = match support(args, name) {
            Some(Implemented | Support::Inert) => continue,
            Some(Unsupported(owner)) => owner,
            None => "unplanned",
        };
        return Some(not_supported(name, owner));
    }
    None
}

/// The refusal text for the option `name` (`-<opt>`), which `owner` will implement.
pub fn not_supported(name: &str, owner: &str) -> String {
    format!("{name} is not supported by rdashd yet ({owner}).")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::init::test_args;

    fn refusal(argv: &[&str]) -> Option<String> {
        unsupported_option(&test_args(argv))
    }

    #[test]
    fn every_registered_option_has_one_entry_and_every_entry_is_registered() {
        let args = test_args(&[]);
        let registered: BTreeSet<String> =
            args.registered_args().into_iter().map(|a| a.name).collect();
        let mut seen = BTreeSet::new();
        for (name, _) in SUPPORT {
            assert!(seen.insert(*name), "{name} is listed twice");
            // Core for Windows has no external signer.
            let here = !(cfg!(windows) && *name == "-signer");
            assert_eq!(registered.contains(*name), here, "{name} is an option");
        }
        let missing: Vec<_> = registered.iter().filter(|n| support(&args, n).is_none()).collect();
        assert!(missing.is_empty(), "options without a support entry: {missing:?}");
    }

    /// Whether `help` lists `name` under `heading`, up to the next unindented heading.
    fn in_help_group(help: &str, heading: &str, name: &str) -> bool {
        let start = help.find(heading).unwrap();
        let group = &help[start..];
        let end = group
            .lines()
            .skip(1)
            .find(|l| !l.is_empty() && !l.starts_with(' '))
            .map_or(group.len(), |next| group.find(next).unwrap());
        group[..end].contains(name)
    }

    /// Whether `-help-debug` lists `name` in its "Debugging/Testing options:" group.
    fn in_debug_group(name: &str) -> bool {
        let debug = test_args(&["-help-debug"]).get_help_message().unwrap();
        in_help_group(&debug, "Debugging/Testing options:", name)
    }

    /// `-consensusxcheck` is rdashd's own debug option (O9b): accepted, listed by `-help-debug`
    /// only, as Core's `-checkblockindex`.
    #[test]
    fn consensusxcheck_is_a_debug_only_option() {
        assert_eq!(refusal(&["-noconsensusxcheck"]), None);
        let plain = test_args(&[]).get_help_message().unwrap();
        assert!(!plain.contains("-consensusxcheck"));
        assert!(!plain.contains("-checkblockindex"), "Core's own: the control");
        let debug = test_args(&["-help-debug"]).get_help_message().unwrap();
        assert!(debug.contains("-checkblockindex"));
        assert!(in_debug_group("-consensusxcheck"), "in Core's group");
    }

    #[test]
    fn mnxcheck_is_a_debug_only_option() {
        assert_eq!(refusal(&["-nomnxcheck"]), None);
        assert_eq!(support(&test_args(&[]), "-mnxcheck"), Some(Implemented));
        assert!(!test_args(&[]).get_help_message().unwrap().contains("-mnxcheck"));
        assert!(in_debug_group("-mnxcheck"));
    }

    #[test]
    fn statedigestlog_is_a_debug_only_option() {
        assert_eq!(refusal(&["-statedigestlog=log.jsonl"]), None);
        assert_eq!(support(&test_args(&[]), "-statedigestlog"), Some(Implemented));
        assert!(!test_args(&[]).get_help_message().unwrap().contains("-statedigestlog"));
        assert!(in_debug_group("-statedigestlog=<file>"));
    }

    /// `-testquorumshares` is registered as a debug-only option in `DebugTest` under `test-hooks`.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn testquorumshares_is_a_debug_only_option() {
        assert_eq!(refusal(&["-testquorumshares=f"]), None);
        assert_eq!(support(&test_args(&[]), "-testquorumshares"), Some(Implemented));
        assert!(!test_args(&[]).get_help_message().unwrap().contains("-testquorumshares"));
        assert!(in_debug_group("-testquorumshares=<file>"));
    }

    /// Without `test-hooks`, `-testquorumshares` is not registered and has no support entry.
    #[cfg(not(feature = "test-hooks"))]
    #[test]
    fn testquorumshares_is_absent_without_test_hooks() {
        let args = test_args(&[]);
        assert!(!args.registered_args().iter().any(|a| a.name == "-testquorumshares"));
        assert_eq!(support(&args, "-testquorumshares"), None);
        assert!(
            !test_args(&["-help-debug"]).get_help_message().unwrap().contains("-testquorumshares")
        );
    }

    /// `-storageprofile` is rdashd's own regtest-only debug option (BL-634, DEC-1070): served,
    /// listed by `-help-debug` only, in Core's debug group.
    #[test]
    fn storageprofile_is_a_debug_only_option() {
        assert_eq!(refusal(&["-storageprofile=production"]), None);
        assert_eq!(support(&test_args(&[]), "-storageprofile"), Some(Implemented));
        let plain = test_args(&[]).get_help_message().unwrap();
        assert!(!plain.contains("-storageprofile"));
        assert!(in_debug_group("-storageprofile=<profile>"), "in Core's group");
    }

    /// MN1-7: the node's block assembler reads the three options (`ApplyArgsManOptions`).
    #[test]
    fn the_block_assembler_options_are_implemented() {
        let args = test_args(&[]);
        for name in ["-blockmaxsize", "-blockmintxfee", "-printpriority"] {
            assert_eq!(support(&args, name), Some(Implemented), "{name}");
        }
        assert_eq!(
            refusal(&["-blockmaxsize=1500", "-blockmintxfee=0.0001", "-printpriority"]),
            None
        );
    }

    /// `-spv` and `-importcoredatadir` with its options are listed in plain `-help` under
    /// `Options:`.
    #[test]
    fn spv_and_the_import_options_are_in_help() {
        let args = test_args(&[]);
        let plain = args.get_help_message().unwrap();
        for (name, shown) in [
            ("-spv", "-spv"),
            ("-importcoredatadir", "-importcoredatadir=<dir>"),
            ("-importmode", "-importmode=<mode>"),
            ("-importsource", "-importsource=<source>"),
            ("-importsourcereport", "-importsourcereport=<file>"),
            ("-importplacement", "-importplacement=<placement>"),
        ] {
            assert_eq!(support(&args, name), Some(Implemented), "{name}");
            let line = format!("  {shown}\n");
            assert!(in_help_group(&plain, "Options:", &line), "{name}: {plain}");
            assert!(!in_debug_group(&line), "{name}: not in debug group");
        }
    }

    /// `served` opens only for a served row: an unknown name (a typo at a call site) stays shut.
    #[test]
    fn only_implemented_and_inert_options_are_served() {
        let args = test_args(&[]);
        assert!(served(&args, "-consensusxcheck"));
        assert!(served(&args, "-txindex"), "implemented (IX1 e2)");
        assert!(served(&args, "-coinstatsindex"), "implemented (IX1 d3)");
        assert!(served(&args, "-spentindex"), "implemented (IX2-5)");
        assert!(served(&args, "-spv"), "implemented (SB18)");
        assert!(served(&args, "-tinyblk"));
        assert!(!served(&args, "-no-such-option"));
    }

    /// U1: `-dbcrashratio` is served (CH3b b4b): accepted at any value, and 0 reads as unset.
    #[test]
    fn dbcrashratio_is_implemented() {
        assert_eq!(support(&test_args(&[]), "-dbcrashratio"), Some(Implemented));
        for arg in ["-dbcrashratio=0", "-dbcrashratio=1", "-dbcrashratio=-1"] {
            assert_eq!(refusal(&[arg]), None, "{arg}");
        }
        let ratio = |argv: &[&str]| crate::init::caches::crash_ratio(&test_args(argv)).unwrap();
        assert_eq!(ratio(&["-dbcrashratio=0"]), ratio(&[]));
    }

    /// MP1b-G2: the pool's `LimitMempoolSize` enforces `-maxmempool` and `-mempoolexpiry`, so
    /// both are served at any value.
    #[test]
    fn maxmempool_and_mempoolexpiry_are_served() {
        for arg in ["-maxmempool=5", "-maxmempool=301", "-mempoolexpiry=1", "-mempoolexpiry=-1"] {
            assert_eq!(refusal(&[arg]), None, "{arg}");
        }
    }

    /// BL-1016: `-persistmempool` is served in both states.
    #[test]
    fn persistmempool_is_served_on_and_off() {
        assert_eq!(support(&test_args(&[]), "-persistmempool"), Some(Implemented));
        assert_eq!(refusal(&[]), None);
        for arg in [
            "-persistmempool=0",
            "-nopersistmempool",
            "-persistmempool=false",
            "-persistmempool=true",
            "-persistmempool",
            "-persistmempool=1",
            "-persistmempool=",
            "-nopersistmempool=0",
        ] {
            assert_eq!(refusal(&[arg]), None, "{arg}");
        }
    }

    /// The dash.conf dashmate writes for its Core service (rendered by
    /// contrib/node/dashmate/conf/capture.py), with its per-node markers filled in, passes the
    /// option table and `AppInitParameterInteraction` in `AppInit`'s order, the masternode
    /// checks included. dashmate configures ZMQ, which rdashd serves when built with `zmq`.
    // Core: init.cpp:1185-1453 at the pin
    #[cfg(feature = "zmq")]
    #[test]
    fn dashmate_configs_pass_init() {
        use dash_clock::MockClock;
        use dash_params::Network;

        use crate::init::{
            app_init_parameter_interaction, init_parameter_interaction, select_params,
            test_args_with_conf, test_ui,
        };

        for (preset, conf, network) in [
            (
                "testnet-evonode",
                include_str!("../../tests/fixtures/dashmate/testnet-evonode.conf"),
                Network::Testnet3,
            ),
            ("local", include_str!("../../tests/fixtures/dashmate/local.conf"), Network::Regtest),
        ] {
            let conf = conf
                .replace("@RPCAUTH@", &format!("{}${}", "ab".repeat(16), "cd".repeat(32)))
                .replace("@OPERATOR_KEY@", "00")
                .replace("@TOR_CONTROL@", "control");
            let args = test_args_with_conf(&[], Some(&conf));
            assert_eq!(unsupported_option(&args), None, "{preset}");
            let chain = select_params(&args, &args.get_chain_name().unwrap()).unwrap().chain;
            assert_eq!(chain.network, network, "{preset}");
            assert!(args.is_arg_set("-masternodeblsprivkey"), "{preset}");
            let (ui, _) = test_ui();
            args.soft_set_bool_arg("-server", true);
            init_parameter_interaction(&args, ui.logger()).unwrap();
            let interaction = app_init_parameter_interaction(&ui, &args, &chain, &MockClock::new())
                .unwrap_or_else(|e| panic!("{preset}: {e:?}"));
            assert!(!interaction.net.allow_private_net, "{preset}");
        }
    }

    #[test]
    fn the_inert_list_stays_small() {
        let inert = SUPPORT.iter().filter(|(_, s)| matches!(s, Support::Inert)).count();
        assert!(inert <= MAX_INERT, "{inert} inert options; the cap is {MAX_INERT}");
    }

    /// PF0-N's classifier for a refused node workload (BL-128), written out: the last stderr line
    /// must match `^Error: (-[a-z0-9-]+) is not supported by rdashd yet \(([A-Za-z0-9-]+)\)\.$`.
    /// node-bench reads this text, so it changes only with PF0-N and the manager told first.
    fn pf0n_refusal(line: &str) -> Option<(&str, &str)> {
        let rest = line.strip_prefix("Error: ")?;
        let (name, rest) = rest.split_once(" is not supported by rdashd yet (")?;
        let owner = rest.strip_suffix(").")?;
        let all = |s: &str, ok: fn(char) -> bool| {
            !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '-' || ok(c))
        };
        let name_ok = name.strip_prefix('-').is_some_and(|n| all(n, |c| c.is_ascii_lowercase()));
        (name_ok && all(owner, |c| c.is_ascii_alphabetic())).then_some((name, owner))
    }

    /// Every option rdashd can refuse, refused through init's error path, is one line PF0-N's
    /// classifier reads back as that option and its owner.
    #[test]
    fn every_refusal_matches_pf0_n_s_classifier() {
        assert_eq!(
            pf0n_refusal("Error: -a1 is not supported by rdashd yet (P2a-net)."),
            Some(("-a1", "P2a-net"))
        );
        for bad in [
            "Error: -A is not supported by rdashd yet (RP0).",
            "Error: -a is not supported by rdashd yet (R P0).",
            "Error: -a is not supported by rdashd yet (RP0)",
            "-a is not supported by rdashd yet (RP0).",
        ] {
            assert_eq!(pf0n_refusal(bad), None, "{bad}");
        }
        let args = test_args(&["-chain=main"]);
        let (logger, _) = crate::init::test_logger();
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&stderr);
        let ui =
            crate::ui::Ui::with_stderr(logger, Box::new(move |s| sink.lock().unwrap().push_str(s)));
        let mut refusable = Vec::new();
        for arg in args.registered_args() {
            let name = arg.name.as_str();
            let owner = match support(&args, name) {
                Some(Implemented | Support::Inert) => continue,
                Some(Unsupported(owner)) => owner,
                None => "unplanned",
            };
            stderr.lock().unwrap().clear();
            ui.init_error(&not_supported(name, owner));
            let text = stderr.lock().unwrap().clone();
            let last = text.strip_suffix('\n').and_then(|t| t.lines().last());
            assert_eq!(last.and_then(pf0n_refusal), Some((name, owner)), "{text:?}");
            refusable.push(arg.name);
        }
        if cfg!(feature = "zmq") {
            assert_eq!(refusable, ["-masternodeblsprivkey"], "the options mainnet refuses");
        }
    }

    /// DEC-1864: `-masternodeblsprivkey` runs on regtest, devnet and testnet, and mainnet still
    /// refuses it with its owner.
    #[test]
    fn the_masternode_key_is_refused_on_mainnet_only() {
        // `test_args` selects regtest when `argv` names no chain, so the default chain and a
        // selection that does not parse need arguments parsed without it.
        let key_on = |chain: &[&str]| {
            let args = ArgsManager::new();
            setup_server_args(&args);
            let mut argv = vec!["dashd", "-masternodeblsprivkey=00"];
            argv.extend_from_slice(chain);
            args.parse_parameters(&argv).unwrap();
            unsupported_option(&args)
        };
        let refused = "-masternodeblsprivkey is not supported by rdashd yet (DK1).";
        for chain in [&[][..], &["-chain=main"], &["-regtest", "-testnet"]] {
            assert_eq!(key_on(chain).as_deref(), Some(refused), "{chain:?}");
        }
        for net in ["-regtest", "-testnet", "-devnet=x", "-chain=regtest"] {
            assert_eq!(key_on(&[net]), None, "{net}");
        }
    }

    #[test]
    fn unsupported_options_are_refused_with_their_owner() {
        assert_eq!(refusal(&[]), None);
        assert_eq!(refusal(&["-debug=net", "-printtoconsole", "-mocktime=5"]), None);
        assert_eq!(refusal(&["-blocknotify=true %s"]), None);
        assert_eq!(refusal(&["-loadblock=x"]), None);
        assert_eq!(refusal(&["-blocksdir=/x"]), None);
        assert_eq!(refusal(&["-chainlocknotify=true %s"]), None);
        assert_eq!(refusal(&["-chainlocknotify="]), None);
        for arg in ["-blocksonly=0", "-blocksonly=1"] {
            assert_eq!(refusal(&[arg]), None, "{arg}");
        }
        assert_eq!(refusal(&["-stopatheight=-1"]), None);
        for arg in ["-checkblockindex", "-checkblockindex=0", "-checkblockindex=foo"] {
            assert_eq!(refusal(&[arg]), None, "BL-525: {arg}");
        }
        // `rpc_invalidateblock`'s restarts pass `-checkblocks=5` (CH5-1a).
        for arg in ["-checkblocks=5", "-checkblocks=0", "-checklevel=4", "-checklevel=2"] {
            assert_eq!(refusal(&[arg]), None, "CH5-1a: {arg}");
        }
        assert_eq!(refusal(&["-server", "-rpcport=1", "-rpcallowip=1.2.3.4", "-rpcauth=x"]), None);
        for arg in ["-rest", "-rest=0", "-rest=1", "-norest"] {
            assert_eq!(refusal(&[arg]), None, "ZQ1-4: {arg}");
        }
        assert_eq!(refusal(&["-spv"]), None);
        for arg in [
            "-importcoredatadir=/x",
            "-importmode=safe",
            "-importsource=lock",
            "-importplacement=reflink",
            "-importsourcereport=/x",
        ] {
            assert_eq!(refusal(&[arg]), None, "CH6a: {arg}");
        }
        let zmq = refusal(&["-zmqpubhashblock=tcp://x", "-zmqpubrawtxhwm=5"]);
        if cfg!(feature = "zmq") {
            assert_eq!(zmq, None);
        } else {
            assert_eq!(zmq.unwrap(), "-zmqpubhashblock is not supported by rdashd yet (ZQ1).");
        }
        assert_eq!(refusal(&["-statshost=x", "-statsport=1", "-statsperiod=5"]), None);
    }

    #[test]
    fn inert_values_pass_and_others_name_their_owner() {
        assert_eq!(
            refusal(&["-listen=0", "-nodnsseed", "-connect=0", "-prune=0", "-txindex=0"]),
            None
        );
        assert_eq!(
            refusal(&["-noconnect", "-server=0", "-disablewallet", "-par=4", "-uacomment=x"]),
            None
        );
        assert_eq!(refusal(&["-listen=1", "-bind=127.0.0.1", "-port=5", "-discover"]), None);
        assert_eq!(refusal(&["-listenonion=1", "-torcontrol=127.0.0.1:1", "-torpassword=x"]), None);
        assert_eq!(refusal(&["-upnp", "-natpmp"]), None);
    }

    /// IX2-2, IX2-8 and IX2-5: `-timestampindex`, `-addressindex` and `-spentindex` are
    /// implemented, so no value of any is refused.
    #[test]
    fn the_timestamp_address_and_spent_indexes_are_implemented() {
        for name in ["-timestampindex", "-addressindex", "-spentindex"] {
            assert_eq!(support(&test_args(&[]), name), Some(Implemented), "{name}");
            let no = format!("-no{}", &name[1..]);
            let values = [name.to_owned(), format!("{name}=1"), format!("{name}=0"), no];
            for arg in &values {
                assert_eq!(refusal(&[arg.as_str()]), None, "{arg}");
            }
        }
    }

    /// `-blockfilterindex` and `-peerblockfilters` are implemented: the table refuses no value of
    /// either; Core's own checks refuse what Core refuses.
    #[test]
    fn the_filter_options_are_implemented() {
        for name in ["-blockfilterindex", "-peerblockfilters"] {
            assert_eq!(support(&test_args(&[]), name), Some(Implemented), "{name}");
        }
        for argv in [
            &["-blockfilterindex"][..],
            &["-blockfilterindex=1"],
            &["-blockfilterindex=basic"],
            &["-blockfilterindex=0"],
            &["-noblockfilterindex"],
            &["-blockfilterindex=x"],
            &["-peerblockfilters"],
            &["-peerblockfilters=0"],
            &["-nopeerblockfilters"],
        ] {
            assert_eq!(refusal(argv), None, "{argv:?}");
        }
    }

    /// IX1 e2: `-txindex` is implemented, so no value of it is refused.
    #[test]
    fn txindex_is_implemented() {
        assert_eq!(support(&test_args(&[]), "-txindex"), Some(Implemented));
        for argv in [&["-txindex"][..], &["-txindex=1"], &["-txindex=0"], &["-notxindex"]] {
            assert_eq!(refusal(argv), None, "{argv:?}");
        }
    }

    /// P8 S2: `-asmap` and `-checkaddrman` are implemented; `-checkaddrman` stays `DEBUG_ONLY`.
    // Core: init.cpp:653, :807
    #[test]
    fn asmap_and_checkaddrman_are_implemented() {
        let args = test_args(&[]);
        assert_eq!(support(&args, "-asmap"), Some(Implemented));
        assert_eq!(support(&args, "-checkaddrman"), Some(Implemented));
        for arg in [
            "-asmap",
            "-asmap=",
            "-asmap=custom.map",
            "-noasmap",
            "-checkaddrman=0",
            "-checkaddrman=1",
            "-checkaddrman=-5",
            "-checkaddrman=2000000",
        ] {
            assert_eq!(refusal(&[arg]), None, "{arg}");
        }
        let plain = args.get_help_message().unwrap();
        assert!(plain.contains("-asmap=<file>"));
        assert!(!plain.contains("-checkaddrman"));
        assert!(in_debug_group("-checkaddrman=<n>"));
    }

    /// IX1 d3: `-coinstatsindex` is implemented, so no value of it is refused.
    #[test]
    fn coinstatsindex_is_implemented() {
        assert_eq!(support(&test_args(&[]), "-coinstatsindex"), Some(Implemented));
        for argv in [
            &["-coinstatsindex"][..],
            &["-coinstatsindex=1"],
            &["-coinstatsindex=0"],
            &["-nocoinstatsindex"],
        ] {
            assert_eq!(refusal(argv), None, "{argv:?}");
        }
    }

    /// P4-4: `-capturemessages` is implemented and stays `DEBUG_ONLY`.
    // Core: v24.0.2 init.cpp:819
    #[test]
    fn capturemessages_is_implemented_and_debug_only() {
        let args = test_args(&[]);
        assert_eq!(support(&args, "-capturemessages"), Some(Implemented));
        for arg in
            ["-capturemessages", "-capturemessages=1", "-capturemessages=0", "-nocapturemessages"]
        {
            assert_eq!(refusal(&[arg]), None, "{arg}");
        }
        assert!(!args.get_help_message().unwrap().contains("-capturemessages"));
        assert!(in_debug_group("  -capturemessages\n"));
    }

    /// CH8-6: `-fastprune` is implemented and stays `DEBUG_ONLY`.
    // Core: v24.0.2 src/init.cpp:601
    #[test]
    fn fastprune_is_implemented_and_debug_only() {
        let args = test_args(&[]);
        assert_eq!(support(&args, "-fastprune"), Some(Implemented));
        for arg in ["-fastprune", "-fastprune=1", "-fastprune=0", "-nofastprune"] {
            assert_eq!(refusal(&["-regtest", arg]), None, "{arg}");
        }
        assert!(!args.get_help_message().unwrap().contains("-fastprune"));
        assert!(in_debug_group("  -fastprune\n"));
        assert_eq!(refusal(&["-regtest", "-fastprune", "-prune=1"]), None);
    }

    /// CH8-7: `-prune` is implemented. The support table refuses no value of it: Core's own
    /// checks judge each (a negative value, a target below the minimum, the incompatible
    /// indexes).
    // Core: v24.0.2 src/init.cpp:630-632, :1254-1265, :1329-1348
    #[test]
    fn prune_is_implemented() {
        let args = test_args(&[]);
        assert_eq!(support(&args, "-prune"), Some(Implemented));
        for arg in ["-prune=0", "-noprune", "-prune=1", "-prune=2", "-prune=550", "-prune=-1"] {
            assert_eq!(refusal(&["-regtest", arg]), None, "{arg}");
        }
        assert!(args.get_help_message().unwrap().contains("  -prune=<n>\n"));
    }

    /// P4-6: `-maxuploadtarget` is implemented; Core's help lists it under Connection options.
    // Core: v24.0.2 src/init.cpp:673
    #[test]
    fn maxuploadtarget_is_implemented() {
        let args = test_args(&[]);
        assert_eq!(support(&args, "-maxuploadtarget"), Some(Implemented));
        for arg in [
            "-maxuploadtarget=0",
            "-maxuploadtarget=400M",
            "-maxuploadtarget=1",
            "-nomaxuploadtarget",
        ] {
            assert_eq!(refusal(&[arg]), None, "{arg}");
        }
        assert!(args.get_help_message().unwrap().contains("-maxuploadtarget=<n>"));
    }

    /// P5-4: `-maxorphantxsize` is implemented. The refusal floor drops by one (114 → 113).
    // Core: v24.0.2 src/init.cpp:620
    #[test]
    fn maxorphantxsize_is_implemented() {
        let args = test_args(&[]);
        assert_eq!(support(&args, "-maxorphantxsize"), Some(Implemented));
        for arg in [
            "-maxorphantxsize=0",
            "-maxorphantxsize=10",
            "-maxorphantxsize=-1",
            "-nomaxorphantxsize",
        ] {
            assert_eq!(refusal(&[arg]), None, "{arg}");
        }
        assert!(args.get_help_message().unwrap().contains("-maxorphantxsize=<n>"));
    }

    /// BL-1045: `-maxtipage` is implemented, any int64 as Core takes it. The refusal floor drops
    /// by one (111 → 110).
    // Core: v24.0.2 src/init.cpp:822-825
    #[test]
    fn maxtipage_is_implemented() {
        let args = test_args(&[]);
        assert_eq!(support(&args, "-maxtipage"), Some(Implemented));
        for arg in ["-maxtipage=0", "-maxtipage=60", "-maxtipage=-1", "-nomaxtipage"] {
            assert_eq!(refusal(&[arg]), None, "{arg}");
        }
    }
}
