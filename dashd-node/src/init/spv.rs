//! rdashd's `-spv` refusals, raised first in init: an SPV node keeps no blocks, chainstate or
//! index, takes no inbound connections and serves no data.

use dash_args::{ArgsManager, OptionsCategory};
use dash_netaddr::{lookup_host_numeric, split_host_port};
use dash_params::Network;

use super::checks::blockfilter_index_requested;
use super::consts::DEFAULT_MAX_PEER_CONNECTIONS;
use super::support::served;
use crate::InitFailure;

fn error(msg: impl Into<String>) -> InitFailure {
    InitFailure::Error(msg.into())
}

/// When a [`Row`] refuses: the user set the option, and
#[derive(Clone, Copy)]
enum When {
    /// to true;
    On,
    /// to false;
    Off,
    /// to a number other than 0;
    NonZero,
    /// to any value but a negation;
    Set,
    /// to any value but a negation or an empty one, which the full node reads as unset;
    NonEmpty,
    /// to a proxy: neither a negation, an empty value nor `0`.
    Proxy,
}

/// One refusal of [`SPV_PREEMPT_ROWS`]: `<option> cannot be used with -spv: <why>`.
struct Row {
    option: &'static str,
    when: When,
    why: &'static str,
}

const NO_CHAINSTATE: &str = "an SPV node keeps no blocks or chainstate.";
const NO_INBOUND: &str = "an SPV node takes no inbound connections.";
const SERVES_NOTHING: &str = "an SPV node serves no data.";
const CONNECTS_NOTHING: &str = "an SPV node connects no blocks.";
const NO_QUORUMS: &str = "an SPV node takes no part in quorums or sporks.";
const NOT_HONOURED: &str = "the SPV client does not honour it yet.";
const NAMES_PEERS: &str = "the SPV client's network log lines name peer addresses.";

/// The refusals after the masternode, governance and index checks, in the order they
/// are raised.
#[rustfmt::skip]
const SPV_PREEMPT_ROWS: &[Row] = &[
    Row { option: "-reindex", when: When::On, why: NO_CHAINSTATE },
    Row { option: "-reindex-chainstate", when: When::On, why: NO_CHAINSTATE },
    Row { option: "-forceevodbrepair", when: When::On, why: NO_CHAINSTATE },
    Row { option: "-prune", when: When::NonZero, why: NO_CHAINSTATE },
    Row { option: "-fastprune", when: When::On, why: NO_CHAINSTATE },
    Row { option: "-tinyblk", when: When::On, why: NO_CHAINSTATE },
    Row { option: "-forcecompactdb", when: When::On, why: NO_CHAINSTATE },
    Row { option: "-blocksdir", when: When::Set, why: NO_CHAINSTATE },
    Row { option: "-loadblock", when: When::Set, why: NO_CHAINSTATE },
    Row { option: "-stopafterblockimport", when: When::On, why: NO_CHAINSTATE },
    Row { option: "-importcoredatadir", when: When::Set, why: NO_CHAINSTATE },
    Row { option: "-statedigestlog", when: When::Set, why: NO_CHAINSTATE },
    Row { option: "-consensusxcheck", when: When::On, why: NO_CHAINSTATE },
    Row { option: "-mnxcheck", when: When::On, why: NO_CHAINSTATE },
    Row { option: "-storageprofile", when: When::Set, why: NO_CHAINSTATE },
    Row { option: "-dbcrashratio", when: When::NonZero, why: NO_CHAINSTATE },
    Row { option: "-stopatheight", when: When::NonZero, why: CONNECTS_NOTHING },
    Row { option: "-blocknotify", when: When::NonEmpty, why: CONNECTS_NOTHING },
    Row { option: "-listen", when: When::On, why: NO_INBOUND },
    Row { option: "-listenonion", when: When::On, why: NO_INBOUND },
    Row { option: "-bind", when: When::Set, why: NO_INBOUND },
    Row { option: "-whitebind", when: When::Set, why: NO_INBOUND },
    Row { option: "-externalip", when: When::Set, why: NO_INBOUND },
    Row { option: "-peerblockfilters", when: When::On, why: SERVES_NOTHING },
    Row { option: "-peerbloomfilters", when: When::On, why: SERVES_NOTHING },
    Row { option: "-rest", when: When::On, why: SERVES_NOTHING },
    Row { option: "-sporkkey", when: When::Set, why: NO_QUORUMS },
    Row { option: "-watchquorums", when: When::On, why: NO_QUORUMS },
    Row { option: "-chainlocknotify", when: When::NonEmpty, why: NOT_HONOURED },
    Row { option: "-alertnotify", when: When::NonEmpty, why: NOT_HONOURED },
    Row { option: "-statshost", when: When::NonEmpty, why: NOT_HONOURED },
    Row { option: "-logips", when: When::Off, why: NAMES_PEERS },
    Row { option: "-proxy", when: When::Proxy, why: NOT_HONOURED },
    Row { option: "-onion", when: When::Proxy, why: NOT_HONOURED },
    Row { option: "-i2psam", when: When::NonEmpty, why: NOT_HONOURED },
    Row { option: "-cjdnsreachable", when: When::On, why: NOT_HONOURED },
    Row { option: "-onlynet", when: When::Set, why: NOT_HONOURED },
    Row { option: "-asmap", when: When::Set, why: NOT_HONOURED },
    Row { option: "-allowprivatenet", when: When::On, why: NOT_HONOURED },
    Row { option: "-addnode", when: When::Set, why: NOT_HONOURED },
    Row { option: "-seednode", when: When::Set, why: NOT_HONOURED },
    Row { option: "-forcednsseed", when: When::On, why: NOT_HONOURED },
    Row { option: "-timeout", when: When::Set, why: NOT_HONOURED },
    Row { option: "-peertimeout", when: When::Set, why: NOT_HONOURED },
    Row { option: "-networkactive", when: When::Off, why: NOT_HONOURED },
    Row { option: "-socketevents", when: When::Set, why: NOT_HONOURED },
    Row { option: "-maxtimeadjustment", when: When::Set, why: NOT_HONOURED },
    Row { option: "-txreconciliation", when: When::On, why: NOT_HONOURED },
    Row { option: "-syncmempool", when: When::Off, why: NOT_HONOURED },
    Row { option: "-capturemessages", when: When::On, why: NOT_HONOURED },
    Row { option: "-pushversion", when: When::Set, why: NOT_HONOURED },
    Row { option: "-minimumchainwork", when: When::Set, why: NOT_HONOURED },
    Row { option: "-checkpoints", when: When::Off, why: "the SPV client always uses its built-in checkpoints." },
];

impl Row {
    fn check(&self, args: &ArgsManager) -> Result<(), InitFailure> {
        if !args.is_arg_set_by_user(self.option) {
            return Ok(());
        }
        let negated = args.is_arg_negated(self.option);
        let value = || args.get_arg(self.option, "");
        let hit = match self.when {
            When::On => args.get_bool_arg(self.option, false)?,
            When::Off => !args.get_bool_arg(self.option, true)?,
            When::NonZero => args.get_int_arg(self.option, 0)? != 0,
            When::Set => !negated,
            When::NonEmpty => !negated && !value()?.is_empty(),
            When::Proxy => !negated && !["", "0"].contains(&value()?.as_str()),
        };
        if hit {
            return Err(refused(self.option, self.why));
        }
        Ok(())
    }
}

fn refused(option: &str, why: &str) -> InitFailure {
    error(format!("{option} cannot be used with -spv: {why}"))
}

fn index_refusal(index: &str) -> InitFailure {
    error(format!("-{index} cannot be used with -spv: an SPV node keeps no blocks or undo data."))
}

/// The SPV refusals, raised before the support table's and every Core check, so none meets a
/// generic refusal or a Core text first. The first failing check wins. It runs before every
/// soft-set, so each check reads the user's own value, never a default a later soft-set changes.
pub fn spv_preempt(args: &ArgsManager) -> Result<(), InitFailure> {
    let user = |o: &str| args.is_arg_set_by_user(o) && !args.is_arg_negated(o);
    let on = |o: &str| -> Result<bool, InitFailure> {
        Ok(args.is_arg_set_by_user(o) && args.get_bool_arg(o, false)?)
    };
    if !args.get_bool_arg("-spv", false)? {
        return Ok(());
    }
    // A negation counts, as it does for the masternode soft-sets and checks that follow.
    if args.is_arg_set_by_user("-masternodeblsprivkey") {
        return Err(error(
            "-masternodeblsprivkey cannot be used with -spv: a masternode must run a full node.",
        ));
    }
    if args.is_arg_set_by_user("-disablegovernance")
        && !args.get_bool_arg("-disablegovernance", true)?
    {
        return Err(error(
            "-disablegovernance=0 cannot be used with -spv: governance needs a full node.",
        ));
    }
    // `-txindex` defaults to on, and `-spv` soft-sets it off later: only the user's value counts.
    for index in ["txindex", "addressindex", "spentindex", "timestampindex", "coinstatsindex"] {
        if on(&format!("-{index}"))? {
            return Err(index_refusal(index));
        }
    }
    if blockfilter_index_requested(args)? {
        return Err(index_refusal("blockfilterindex"));
    }
    for row in SPV_PREEMPT_ROWS {
        row.check(args)?;
    }
    if args.get_args("-deprecatedrpc")?.iter().any(|m| m == "softforks") {
        return Err(refused("-deprecatedrpc=softforks", "an SPV node tracks no deployments."));
    }
    for arg in args.registered_args() {
        if arg.category == OptionsCategory::Zmq && user(&arg.name) && served(args, &arg.name) {
            return Err(refused(&arg.name, NOT_HONOURED));
        }
    }
    seeds_and_dns(args)
}

/// The SPV client finds its peers through the built-in and DNS seeds unless `-connect` names
/// them or `-maxconnections=0` takes none, and resolves the names `-connect` gives itself.
/// Regtest and devnets have no seeds.
fn seeds_and_dns(args: &ArgsManager) -> Result<(), InitFailure> {
    let off = |o: &str| -> Result<bool, InitFailure> {
        Ok(args.is_arg_set_by_user(o) && !args.get_bool_arg(o, true)?)
    };
    let connect = args.is_arg_set("-connect");
    let no_peers = args.get_int_arg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS)? <= 0;
    let network = Network::from_network_id(&args.get_chain_name()?);
    let seedless = matches!(network, Some(Network::Regtest | Network::Devnet));
    if !connect && !no_peers && !seedless {
        for option in ["-dnsseed", "-fixedseeds"] {
            if off(option)? {
                return Err(refused(
                    &format!("{option}=0"),
                    "without -connect the SPV client always uses the built-in and DNS seeds.",
                ));
            }
        }
    }
    if connect && off("-dns")? && !args.is_arg_negated("-connect") {
        for peer in args.get_args("-connect")? {
            if peer != "0" && lookup_host_numeric(split_host_port(&peer, 0).0).is_none() {
                return Err(error(format!(
                    "Cannot resolve -connect address: {peer} (-dns=0 forbids name lookups)"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init::{TestArgs, test_args, test_args_with_conf};

    fn preempt(argv: &[&str]) -> Result<(), String> {
        preempt_args(&test_args(argv))
    }

    fn preempt_args(args: &TestArgs) -> Result<(), String> {
        match spv_preempt(args) {
            Ok(()) => Ok(()),
            Err(InitFailure::Error(e)) => Err(e),
            Err(other) => panic!("{other:?}"),
        }
    }

    fn refusal(option: &str, why: &str) -> String {
        format!("{option} cannot be used with -spv: {why}")
    }

    /// Each refused option with a value that refuses it, and the refusal, in raising order.
    fn ordered_cases() -> Vec<(String, String)> {
        let mut cases = vec![
            (
                "-masternodeblsprivkey=00".to_owned(),
                refusal("-masternodeblsprivkey", "a masternode must run a full node."),
            ),
            (
                "-disablegovernance=0".to_owned(),
                refusal("-disablegovernance=0", "governance needs a full node."),
            ),
        ];
        for index in [
            "txindex",
            "addressindex",
            "spentindex",
            "timestampindex",
            "coinstatsindex",
            "blockfilterindex",
        ] {
            let why = "an SPV node keeps no blocks or undo data.";
            cases.push((format!("-{index}=1"), refusal(&format!("-{index}"), why)));
        }
        for row in SPV_PREEMPT_ROWS {
            let value = match row.when {
                When::On => "1",
                When::Off => "0",
                When::NonZero => "550",
                When::Set | When::NonEmpty | When::Proxy => "127.0.0.1",
            };
            cases.push((format!("{}={value}", row.option), refusal(row.option, row.why)));
        }
        cases
    }

    /// Every row's exact text, on regtest and testnet.
    #[test]
    fn each_row_refuses_with_its_text() {
        for chain in ["-regtest", "-testnet"] {
            for (arg, text) in ordered_cases() {
                assert_eq!(preempt(&[chain, "-spv", &arg]), Err(text), "{chain} {arg}");
            }
        }
    }

    /// For each pair of rows the earlier one wins, whatever the order on the command line.
    #[test]
    fn the_earlier_row_wins() {
        let cases = ordered_cases();
        for (i, (first, text)) in cases.iter().enumerate() {
            for (later, _) in &cases[i + 1..] {
                for argv in [["-spv", first, later], ["-spv", later, first]] {
                    assert_eq!(preempt(&argv), Err(text.clone()), "{argv:?}");
                }
            }
        }
    }

    /// No row reads a default that a later soft-set changes: `-txindex` defaults to on, and a
    /// soft-set `-txindex=1` is not the user's.
    #[test]
    fn defaults_and_soft_sets_pass() {
        assert_eq!(preempt(&["-spv"]), Ok(()));
        assert_eq!(preempt(&["-testnet", "-spv"]), Ok(()));
        assert_eq!(preempt(&["-spv", "-txindex=0"]), Ok(()));
        let args = test_args(&["-spv"]);
        assert!(args.soft_set_arg("-txindex", "1"));
        assert!(args.soft_set_arg("-listen", "1"));
        assert_eq!(preempt_args(&args), Ok(()));
    }

    /// The value that turns an option off passes, and so does a negation.
    #[test]
    fn values_that_turn_an_option_off_pass() {
        let off = [
            "-disablegovernance=1",
            "-reindex=0",
            "-prune=0",
            "-listen=0",
            "-nolisten",
            "-listenonion=0",
            "-nobind",
            "-noexternalip",
            "-peerblockfilters=0",
            "-peerbloomfilters=0",
            "-blockfilterindex=0",
            "-stopatheight=0",
            "-dbcrashratio=0",
            "-noproxy",
            "-proxy=",
            "-proxy=0",
            "-onion=",
            "-onion=0",
            "-i2psam=",
            "-blocknotify=",
            "-chainlocknotify=",
            "-alertnotify=",
            "-logips=1",
            "-syncmempool=1",
            "-watchquorums=0",
            "-networkactive=1",
            "-rest=0",
            "-deprecatedrpc=banscore",
            "-dnsseed=1",
            "-checkpoints=1",
        ];
        for arg in off {
            assert_eq!(preempt(&["-spv", arg]), Ok(()), "{arg}");
        }
    }

    /// A negated masternode key is set, as every later masternode check reads it, so it gets
    /// row 2's text rather than Core's masternode checks.
    #[test]
    fn a_negated_masternode_key_is_refused() {
        let text = refusal("-masternodeblsprivkey", "a masternode must run a full node.");
        for chain in ["-regtest", "-testnet"] {
            let refused = preempt(&[chain, "-spv", "-nomasternodeblsprivkey"]);
            assert_eq!(refused, Err(text.clone()), "{chain}");
        }
    }

    /// A setting in the config file is the user's too.
    #[test]
    fn a_config_file_setting_is_refused() {
        let args = test_args_with_conf(&["-spv"], Some("txindex=1\n"));
        let text = refusal("-txindex", "an SPV node keeps no blocks or undo data.");
        assert_eq!(preempt_args(&args), Err(text));
    }

    #[test]
    fn without_spv_nothing_is_refused() {
        for (arg, _) in ordered_cases() {
            assert_eq!(preempt(&[&arg]), Ok(()), "{arg}");
            assert_eq!(preempt(&["-spv=0", &arg]), Ok(()), "{arg}");
        }
    }

    /// The seeds cannot be turned off where the client uses them: not with `-connect`,
    /// `-connect=0` included, not with `-maxconnections=0`, and not on a chain without seeds.
    #[test]
    fn seeds_stay_on_without_connect() {
        for option in ["-dnsseed", "-fixedseeds"] {
            let why = "without -connect the SPV client always uses the built-in and DNS seeds.";
            let off = format!("{option}=0");
            for chain in ["-chain=main", "-testnet"] {
                assert_eq!(preempt(&[chain, "-spv", &off]), Err(refusal(&off, why)), "{chain}");
                for unused in
                    ["-connect=127.0.0.1", "-connect=0", "-noconnect", "-maxconnections=0"]
                {
                    let argv = [chain, "-spv", unused, &off];
                    assert_eq!(preempt(&argv), Ok(()), "{argv:?}");
                }
            }
            for chain in ["-regtest", "-devnet=seeds"] {
                assert_eq!(preempt(&[chain, "-spv", &off]), Ok(()), "{chain} {off}");
            }
        }
    }

    /// `-dns=0` refuses a `-connect` name and passes numeric addresses, with and without a port.
    #[test]
    fn dns_off_refuses_connect_names() {
        for name in ["node.example", "node.example:19999"] {
            let connect = format!("-connect={name}");
            assert_eq!(
                preempt(&["-spv", "-dns=0", "-connect=127.0.0.1", &connect]),
                Err(format!(
                    "Cannot resolve -connect address: {name} (-dns=0 forbids name lookups)"
                ))
            );
            assert_eq!(preempt(&["-spv", &connect]), Ok(()));
        }
        for connect in ["127.0.0.1", "127.0.0.1:19999", "[::1]:19999", "0"] {
            let connect = format!("-connect={connect}");
            assert_eq!(preempt(&["-spv", "-dns=0", &connect]), Ok(()), "{connect}");
        }
    }

    #[test]
    fn the_softforks_reply_is_refused() {
        let text = refusal("-deprecatedrpc=softforks", "an SPV node tracks no deployments.");
        let argv = ["-spv", "-deprecatedrpc=banscore", "-deprecatedrpc=softforks"];
        assert_eq!(preempt(&argv), Err(text));
    }

    /// What `-spv` does with an option rdashd serves.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Sweep {
        /// The common start or the SPV client reads it.
        Map,
        /// It tunes a part of the full node that `-spv` does not run.
        Ignore,
        /// Refused when set to this value.
        Refuse(&'static str),
    }

    /// Every served option but the `-zmqpub*` group, which [`spv_preempt`] refuses as one.
    #[rustfmt::skip]
    const SPV_SWEEP: &[(Sweep, &[&str])] = &[
        (Map, &[
            "-?", "-h", "-help", "-help-debug", "-version", "-printcrashinfo", "-conf", "-datadir",
            "-includeconf", "-settings", "-allowignoredconf", "-pid", "-daemon", "-daemonwait",
            "-startupnotify", "-shutdownnotify", "-mocktime",
            "-debug", "-debugexclude", "-debuglogfile", "-loglevel", "-loglevelalways",
            "-logsourcelocations", "-logthreadnames", "-logtimemicros", "-logtimestamps",
            "-printtoconsole", "-shrinkdebugfile",
            "-chain", "-regtest", "-testnet", "-devnet", "-budgetparams", "-dip3params",
            "-highsubsidyblocks", "-highsubsidyfactor", "-llmqchainlocks", "-llmqdevnetparams",
            "-llmqinstantsenddip0024", "-llmqmnhf", "-llmqplatform",
            "-llmqtestinstantsenddip0024", "-llmqtestinstantsendparams", "-llmqtestparams",
            "-llmqtestplatformparams", "-minimumdifficultyblocks", "-powtargetspacing",
            "-testactivationheight", "-vbparams", "-sporkaddr",
            "-connect", "-dns", "-dnsseed", "-fixedseeds", "-uacomment", "-v2transport",
            "-maxconnections", "-blocksonly",
            "-server", "-rpcallowip", "-rpcauth", "-rpcbind", "-rpccookiefile",
            "-rpcexternaluser", "-rpcexternalworkqueue", "-rpcpassword", "-rpcport",
            "-rpcservertimeout", "-rpcthreads", "-rpcuser", "-rpcwhitelist",
            "-rpcwhitelistdefault", "-rpcworkqueue", "-deprecatedrpc",
            "-deprecated-platform-user", "-rpcdoccheck",
            // The wallets.
            "-disablewallet", "-wallet", "-walletdir", "-unsafesqlitesync", "-walletbroadcast",
            "-mintxfee", "-maxtxfee", "-paytxfee", "-discardfee", "-maxapsfee", "-fallbackfee",
            "-consolidatefeerate", "-txconfirmtarget", "-spendzeroconfchange",
            "-walletrejectlongchains", "-avoidpartialspends", "-walletnotify",
            "-instantsendnotify", "-keypool", "-usehd", "-hdseed", "-mnemonic",
            "-mnemonicpassphrase", "-mnemonicbits", "-allow-deprecated-long-mnemonics",
            "-dustprotectionthreshold", "-walletcrosschain", "-signer", "-createwalletbackups",
            "-walletbackupsdir",
        ]),
        (Ignore, &[
            // `-importcoredatadir`'s own options: alone, its request refuses them.
            "-importmode", "-importsource", "-importsourcereport", "-importplacement",
            // The chainstate, its caches and its checks.
            "-dbcache", "-dbbatchsize", "-assumevalid", "-maxsigcachesize", "-par", "-parbls",
            "-checkblockindex", "-maxtipage", "-checkblocks", "-checklevel",
            // The mempool, relay policy and mining.
            "-maxmempool", "-mempoolexpiry", "-maxorphantxsize", "-persistmempool",
            "-checkmempool", "-limitancestorcount", "-limitancestorsize",
            "-limitdescendantcount", "-limitdescendantsize", "-acceptnonstdtxn",
            "-bytespersigop", "-datacarrier", "-datacarriersize", "-dustrelayfee",
            "-incrementalrelayfee", "-minrelaytxfee", "-permitbaremultisig",
            "-acceptstalefeeestimates", "-instantsendfeestart", "-instantsendfeestep",
            "-blockmaxsize", "-blockmintxfee", "-blockversion", "-printpriority",
            // Inbound connections, serving and the full node's connection manager.
            "-port", "-discover", "-whitelist", "-whitelistrelay", "-whitelistforcerelay",
            "-torcontrol", "-torpassword", "-proxyrandomize", "-maxuploadtarget",
            "-maxreceivebuffer", "-maxsendbuffer", "-bantime", "-checkaddrman",
            "-blockreconstructionextratxn",
            // A masternode's and an observer's quorum work.
            "-llmq-data-recovery", "-llmq-qvvec-sync", "-maxrecsigsage",
            // `-statshost`'s own options.
            "-statsport", "-statsprefix", "-statssuffix", "-statsbatchsize", "-statsduration",
            "-statsperiod",
            // CoinJoin, which needs a full node.
            "-enablecoinjoin", "-coinjoinamount", "-coinjoinautostart", "-coinjoindenomsgoal",
            "-coinjoindenomshardcap", "-coinjoinmultisession", "-coinjoinrounds",
            "-coinjoinsessions",
            // Options rdashd accepts and reads nowhere, or serves only as what it does anyway.
            "-upnp", "-natpmp", "-i2pacceptincoming", "-choosedatadir", "-lang",
            "-min", "-resetguisettings", "-splash", "-uiplatform",
            "-dblogsize", "-flushwallet", "-privdb",
        ]),
        (Refuse("1"), &[
            "-txindex", "-addressindex", "-spentindex", "-timestampindex", "-coinstatsindex",
            "-blockfilterindex", "-reindex", "-reindex-chainstate", "-fastprune",
            "-stopafterblockimport", "-consensusxcheck", "-mnxcheck", "-listen", "-listenonion",
            "-peerblockfilters", "-peerbloomfilters", "-rest", "-watchquorums",
            "-cjdnsreachable", "-allowprivatenet", "-forcednsseed", "-capturemessages",
            "-forceevodbrepair", "-tinyblk", "-forcecompactdb", "-txreconciliation",
        ]),
        (Refuse("0"), &[
            "-disablegovernance", "-logips", "-networkactive", "-syncmempool", "-checkpoints",
        ]),
        (Refuse("7"), &[
            "-prune", "-blocksdir", "-dbcrashratio", "-stopatheight", "-masternodeblsprivkey",
            "-loadblock", "-importcoredatadir", "-statedigestlog", "-storageprofile",
            "-blocknotify", "-bind", "-whitebind", "-externalip", "-sporkkey",
            "-chainlocknotify", "-alertnotify",
            "-proxy", "-onion", "-i2psam", "-onlynet", "-asmap", "-addnode", "-seednode",
            "-timeout", "-peertimeout", "-pushversion", "-statshost", "-minimumchainwork",
            "-socketevents", "-maxtimeadjustment",
        ]),
        #[cfg(feature = "test-hooks")]
        (Ignore, &["-testquorumshares"]),
    ];

    use Sweep::{Ignore, Map, Refuse};

    /// Each option rdashd serves has one entry, so a newly served option needs a decision, and
    /// the preempt does what the entry says.
    #[test]
    fn every_served_option_has_a_disposition() {
        let args = test_args(&["-testnet"]);
        let mut swept = std::collections::BTreeMap::new();
        for (sweep, names) in SPV_SWEEP {
            for name in *names {
                assert!(swept.insert(*name, *sweep).is_none(), "{name} is listed twice");
            }
        }
        for arg in args.registered_args() {
            let name = arg.name.as_str();
            let entry = swept.remove(name);
            if name == "-spv" {
                continue;
            }
            if arg.category == OptionsCategory::Zmq {
                if served(&args, name) {
                    let set = format!("{name}=7");
                    assert_eq!(preempt(&["-spv", &set]), Err(refusal(name, NOT_HONOURED)));
                }
                continue;
            }
            // Served off mainnet only: refused under `-spv` on every chain.
            let served = served(&args, name);
            assert_eq!(entry.is_some(), served, "{name}: {entry:?}");
            match entry {
                Some(Refuse(value)) => {
                    let e = preempt(&["-spv", &format!("{name}={value}")]).unwrap_err();
                    assert!(e.starts_with(name) && e.contains("cannot be used with -spv"), "{e}");
                }
                // `test_args` cannot set these to 1.
                Some(Map | Ignore)
                    if ["-chain", "-conf", "-datadir", "-includeconf"].contains(&name) => {}
                Some(Map | Ignore) => {
                    assert_eq!(preempt(&["-spv", &format!("{name}=1")]), Ok(()), "{name}");
                }
                None => {}
            }
        }
        // Core for Windows has no external signer.
        assert_eq!(swept.remove("-signer").is_some(), cfg!(windows));
        assert!(swept.is_empty(), "not registered: {swept:?}");
    }

    /// The refusal table refuses nothing the sweep maps or ignores.
    #[test]
    fn refused_rows_are_swept_as_refused() {
        for row in SPV_PREEMPT_ROWS {
            let refused = SPV_SWEEP
                .iter()
                .any(|(s, names)| matches!(s, Refuse(_)) && names.contains(&row.option));
            assert!(refused, "{}", row.option);
        }
    }
}
