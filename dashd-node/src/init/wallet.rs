//! The wallet options: whether the node has wallets, Core's `WalletInit::ParameterInteraction`, and
//! the options every wallet reads as it is loaded or created.

use dash_args::{ArgsManager, RuntimeError};
use dash_params::Network;
use dashd_wallet::Options;
use dashd_wallet::spend::Settings;

use super::consts::DEFAULT_BLOCKSONLY;
use super::parse::{COIN, amount_err_msg, parse_money};
use crate::error::InitFailure;
use crate::ui::Ui;

/// Fees per kB above this are warned about.
// Core: wallet/wallet.h:125
const HIGH_TX_FEE_PER_KB: i64 = COIN / 100;
const HIGH_MAX_TX_FEE: i64 = 100 * HIGH_TX_FEE_PER_KB;
const HIGH_APS_FEE: i64 = COIN / 10_000;
const MAX_DUST_PROTECTION_THRESHOLD: i64 = 1_000_000;
// Core: coinjoin/options.h:29-30
const DEFAULT_COINJOIN_DENOMS_GOAL: i64 = 50;
const DEFAULT_COINJOIN_DENOMS_HARDCAP: i64 = 300;
pub const DEFAULT_MNEMONIC_BITS: i64 = 128;

fn error(msg: &str) -> InitFailure {
    InitFailure::Error(msg.into())
}

// Core: util/strencodings.cpp:63 IsHex
fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether the node has wallets. Core's default is yes; until the wallet's crash tests are in, only
/// regtest has it, and elsewhere `-disablewallet=0` turns them on (DEC-3531).
pub fn enabled(args: &ArgsManager, network: Network) -> Result<bool, RuntimeError> {
    Ok(!args.get_bool_arg("-disablewallet", network != Network::Regtest)?)
}

/// `WalletInit::ParameterInteraction`.
// Core: wallet/init.cpp:145-193
pub fn parameter_interaction(
    ui: &Ui,
    args: &ArgsManager,
    network: Network,
) -> Result<(), InitFailure> {
    let interaction = |text: &str| {
        ui.logger().log_printf(&format!("ParameterInteraction: parameter interaction: {text}\n"));
    };
    if !enabled(args, network)? {
        for wallet in args.get_args("-wallet")? {
            interaction(&format!("-disablewallet -> ignoring -wallet={wallet}"));
        }
        return Ok(());
    }
    if args.is_arg_set("-masternodeblsprivkey") {
        return Err(error("You can not start a masternode with wallet enabled."));
    }
    if args.get_bool_arg("-blocksonly", DEFAULT_BLOCKSONLY)?
        && args.soft_set_bool_arg("-walletbroadcast", false)
    {
        interaction("-blocksonly=1 -> setting -walletbroadcast=0");
    }
    if args.is_arg_set("-walletbackupsdir")
        && !std::path::Path::new(&args.get_arg("-walletbackupsdir", "")?).is_dir()
    {
        ui.init_warning(
            "Warning: incorrect parameter -walletbackupsdir, path must exist! Using default path.",
        );
        args.force_remove_arg("walletbackupsdir");
    }
    if args.is_arg_set("-hdseed")
        && is_hex(&args.get_arg("-hdseed", "not hex")?)
        && (args.is_arg_set("-mnemonic") || args.is_arg_set("-mnemonicpassphrase"))
    {
        ui.init_warning(
            "Warning: can't use -hdseed and -mnemonic/-mnemonicpassphrase together, will prefer -hdseed",
        );
        args.force_remove_arg("mnemonic");
        args.force_remove_arg("mnemonicpassphrase");
    }
    let hardcap = args.get_int_arg("-coinjoindenomshardcap", DEFAULT_COINJOIN_DENOMS_HARDCAP)?;
    if hardcap < args.get_int_arg("-coinjoindenomsgoal", DEFAULT_COINJOIN_DENOMS_GOAL)? {
        return Err(error("-coinjoindenomshardcap can't be lower than -coinjoindenomsgoal"));
    }
    // Core's `int`.
    let bits = args.get_int_arg("-mnemonicbits", DEFAULT_MNEMONIC_BITS)? as i32;
    if bits % 32 != 0 || !(128..=256).contains(&bits) {
        return Err(error("Invalid '-mnemonicbits'. Allowed values: 128, 160, 192, 224, 256."));
    }
    Ok(())
}

/// What `CWallet::Create` reads from the options, with its warnings. The error is Core's, or the
/// exception's text.
// Core: wallet/wallet.cpp:3425-3558
pub fn options(args: &ArgsManager, relay_min_fee: i64) -> Result<Options, String> {
    let mut warnings = Vec::new();
    // The amount the user set, with Core's warning above `high`.
    let mut amount = |name: &str, high: i64, warning: &str| -> Result<Option<i64>, String> {
        if !args.is_arg_set(name) {
            return Ok(None);
        }
        let text = args.get_arg(name, "").map_err(|e| e.0)?;
        let value = parse_money(&text).ok_or_else(|| amount_err_msg(&name[1..], &text))?;
        if value > high {
            warnings.push(format!("{name} is set very high! {warning}"));
        }
        Ok(Some(value))
    };
    let mut settings = Settings::default();

    let min_fee = amount(
        "-mintxfee",
        HIGH_TX_FEE_PER_KB,
        "This is the minimum transaction fee you pay on every transaction.",
    )?;
    settings.min_fee = min_fee.unwrap_or(settings.min_fee);
    settings.max_aps_fee = if args.get_arg("-maxapsfee", "").map_err(|e| e.0)? == "-1" {
        -1
    } else {
        amount(
            "-maxapsfee",
            HIGH_APS_FEE,
            "This is the maximum transaction fee you pay (in addition to the normal fee) to prioritize partial spend avoidance over regular coin selection.",
        )?
        .unwrap_or(settings.max_aps_fee)
    };
    let fallback_fee = amount(
        "-fallbackfee",
        HIGH_TX_FEE_PER_KB,
        "This is the transaction fee you may pay when fee estimates are not available.",
    )?;
    settings.fallback_fee = fallback_fee.unwrap_or(settings.fallback_fee);
    let discard_rate = amount(
        "-discardfee",
        HIGH_TX_FEE_PER_KB,
        "This is the transaction fee you may discard if change is smaller than dust at this level",
    )?;
    settings.discard_rate = discard_rate.unwrap_or(settings.discard_rate);

    // What `text` of the option is refused with, below the relay fee.
    let too_low = |name: &str, why: String| {
        let text = args.get_arg(name, "").map_err(|e| e.0)?;
        Err(format!("Invalid amount for {name}=<amount>: '{text}' ({why})"))
    };
    let floor = format!("{}.{:08} DASH/kB", relay_min_fee / COIN, relay_min_fee % COIN);
    if let Some(fee) = amount(
        "-paytxfee",
        HIGH_TX_FEE_PER_KB,
        "This is the transaction fee you will pay if you send a transaction.",
    )? {
        if fee < relay_min_fee {
            return too_low("-paytxfee", format!("must be at least {floor}"));
        }
        settings.pay_tx_fee = fee;
    }
    if let Some(fee) = amount(
        "-maxtxfee",
        HIGH_MAX_TX_FEE,
        "Fees this large could be paid on a single transaction.",
    )? {
        if fee < relay_min_fee {
            let why = "to prevent stuck transactions";
            let why = format!("must be at least the minrelay fee of {floor} {why}");
            return too_low("-maxtxfee", why);
        }
        settings.max_tx_fee = fee;
    }
    let consolidate_rate = amount("-consolidatefeerate", i64::MAX, "")?;
    settings.consolidate_rate = consolidate_rate.unwrap_or(settings.consolidate_rate);
    if relay_min_fee > HIGH_TX_FEE_PER_KB {
        warnings.push(
            "-minrelaytxfee is set very high! The wallet will avoid paying less than the minimum relay fee."
                .into(),
        );
    }

    let number = |name: &str, default| args.get_int_arg(name, default).map_err(|e| e.0);
    let flag = |name: &str, default| args.get_bool_arg(name, default).map_err(|e| e.0);
    // Core's `unsigned int`.
    settings.confirm_target = number("-txconfirmtarget", settings.confirm_target.into())? as u32;
    settings.spend_zero_conf_change =
        flag("-spendzeroconfchange", settings.spend_zero_conf_change)?;
    settings.reject_long_chains = flag("-walletrejectlongchains", settings.reject_long_chains)?;
    let broadcast = flag("-walletbroadcast", true)?;
    let dust_protection_threshold = number("-dustprotectionthreshold", 0)?;
    let refused = |why| Err(format!("Invalid value for -dustprotectionthreshold: {why}"));
    if dust_protection_threshold < 0 {
        return refused("must be >= 0".to_owned());
    }
    if dust_protection_threshold > MAX_DUST_PROTECTION_THRESHOLD {
        return refused(format!("exceeds maximum ({MAX_DUST_PROTECTION_THRESHOLD})"));
    }
    Ok(Options {
        settings,
        broadcast,
        dust_protection_threshold,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init::{test_args, test_logger};

    /// What the interaction gives on `network`: its lines, or its error.
    fn interact(argv: &[&str], network: Network) -> (Result<(), String>, Vec<String>) {
        let args = test_args(argv);
        let (logger, lines) = test_logger();
        let ui = Ui::with_stderr(logger, Box::new(|_| {}));
        let result = parameter_interaction(&ui, &args, network).map_err(|e| match e {
            InitFailure::Error(text) => text,
            _ => "not an InitError".into(),
        });
        let lines = lines.lock().unwrap().clone();
        (result, lines)
    }

    #[test]
    fn only_regtest_has_wallets_by_default() {
        let enabled = |argv: &[&str], network| enabled(&test_args(argv), network).unwrap();
        for network in [Network::Main, Network::Testnet3, Network::Devnet] {
            assert!(!enabled(&[], network) && enabled(&["-disablewallet=0"], network));
        }
        assert!(enabled(&[], Network::Regtest));
        assert!(!enabled(&["-disablewallet"], Network::Regtest));
    }

    // Core: wallet/init.cpp:145-193
    #[test]
    fn the_wallet_options_interact_as_in_core() {
        let p = "ParameterInteraction: parameter interaction: ";
        let regtest = |argv: &[&str]| interact(argv, Network::Regtest);
        assert_eq!(regtest(&[]), (Ok(()), vec![]));
        let ignored = |name: &str| format!("{p}-disablewallet -> ignoring -wallet={name}\n");
        let disabled = ["-disablewallet", "-wallet=a", "-wallet=b", "-mnemonicbits=1"];
        assert_eq!(regtest(&disabled), (Ok(()), vec![ignored("a"), ignored("b")]));
        let only_blocks = format!("{p}-blocksonly=1 -> setting -walletbroadcast=0\n");
        assert_eq!(regtest(&["-blocksonly"]), (Ok(()), vec![only_blocks]));

        let refused = |argv: &[&str], text: &str| {
            assert_eq!(regtest(argv).0, Err(text.to_owned()), "{argv:?}");
        };
        refused(
            &["-masternodeblsprivkey=00", "-disablewallet=0"],
            "You can not start a masternode with wallet enabled.",
        );
        refused(
            &["-coinjoindenomsgoal=301"],
            "-coinjoindenomshardcap can't be lower than -coinjoindenomsgoal",
        );
        for bits in ["127", "129", "96", "288"] {
            refused(
                &[&format!("-mnemonicbits={bits}")],
                "Invalid '-mnemonicbits'. Allowed values: 128, 160, 192, 224, 256.",
            );
        }
        assert_eq!(regtest(&["-mnemonicbits=256"]).0, Ok(()));

        let (result, lines) = regtest(&["-hdseed=00", "-mnemonic=x", "-walletbackupsdir=/nowhere"]);
        assert_eq!(result, Ok(()));
        let [backups, seed] = &lines[..] else {
            panic!("{lines:?}");
        };
        assert!(backups.contains("incorrect parameter -walletbackupsdir"), "{backups}");
        assert!(seed.contains("will prefer -hdseed"), "{seed}");
    }

    // Core: wallet/wallet.cpp:3425-3528
    #[test]
    fn the_fee_options_are_read_as_in_core() {
        let read = |argv: &[&str]| options(&test_args(argv), 1000);
        assert_eq!(read(&[]), Ok(Options::default()));
        let set = [
            "-mintxfee=0.00002",
            "-maxapsfee=-1",
            "-fallbackfee=0",
            "-discardfee=0.0003",
            "-paytxfee=0.00001",
            "-maxtxfee=0.5",
            "-consolidatefeerate=0.00004",
            "-txconfirmtarget=2",
            "-spendzeroconfchange=0",
            "-walletrejectlongchains=0",
            "-walletbroadcast=0",
            "-dustprotectionthreshold=1000000",
        ];
        let wanted = Settings {
            pay_tx_fee: 1000,
            confirm_target: 2,
            spend_zero_conf_change: false,
            reject_long_chains: false,
            min_fee: 2000,
            fallback_fee: 0,
            discard_rate: 30_000,
            consolidate_rate: 4000,
            max_aps_fee: -1,
            max_tx_fee: 50_000_000,
        };
        let wanted = Options {
            settings: wanted,
            broadcast: false,
            dust_protection_threshold: 1_000_000,
            warnings: vec![],
        };
        assert_eq!(read(&set), Ok(wanted));

        let amounts = [
            "mintxfee",
            "maxapsfee",
            "fallbackfee",
            "discardfee",
            "paytxfee",
            "maxtxfee",
            "consolidatefeerate",
        ];
        for name in amounts {
            let error = format!("Invalid amount for -{name}=<amount>: 'x'");
            assert_eq!(read(&[&format!("-{name}=x")]), Err(error));
        }
        assert_eq!(
            read(&["-paytxfee=0.00000999"]),
            Err("Invalid amount for -paytxfee=<amount>: '0.00000999' (must be at least 0.00001000 DASH/kB)".into())
        );
        assert_eq!(
            read(&["-maxtxfee=0"]),
            Err("Invalid amount for -maxtxfee=<amount>: '0' (must be at least the minrelay fee of 0.00001000 DASH/kB to prevent stuck transactions)".into())
        );
        for (value, why) in [("-1", "must be >= 0"), ("1000001", "exceeds maximum (1000000)")] {
            let error = format!("Invalid value for -dustprotectionthreshold: {why}");
            assert_eq!(read(&[&format!("-dustprotectionthreshold={value}")]), Err(error));
        }
        let Options {
            warnings,
            ..
        } = read(&["-mintxfee=0.01000001", "-maxtxfee=1.00000001"]).unwrap();
        assert_eq!(
            warnings,
            [
                "-mintxfee is set very high! This is the minimum transaction fee you pay on every transaction.",
                "-maxtxfee is set very high! Fees this large could be paid on a single transaction.",
            ]
        );
    }
}
