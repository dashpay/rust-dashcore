//! Core's `SelectParams`: the chain parameters with the command-line overrides applied.

use dash_args::{ArgsManager, RuntimeError};
use dash_params::{ChainOption, ChainParamsBuilder, ChainSetup, Network, ParamsError, Release};

use crate::InitFailure;

/// The Core release whose parameters rdashd runs.
pub const RELEASE: Release = Release::V24_0;

/// A chain option as [`ChainParamsBuilder`] takes it, `None` for a negation.
pub type ChainArg = (ChainOption, Option<String>);

/// The selected chain parameters.
#[derive(Clone, Debug)]
pub struct SelectedParams {
    pub chain: ChainSetup,
    /// The options `chain` was built from, for a light client that builds its own.
    pub chain_args: Vec<ChainArg>,
    /// `-sporkaddr`'s refusal. Core checks the spork address in `AppInitMain`, after every
    /// parameter-interaction error, so `chain` holds the default signer and the error waits for
    /// that step.
    pub spork_error: Option<String>,
    /// Whether the regtest network directory is Dash Core's to import, or an import's journal
    /// names it (`datadir::regtest_core_dir`); its flat files wait for the move
    /// (`core_import::HeldStore`).
    pub core_import: bool,
}

impl SelectedParams {
    /// Core's choice of the spork signer from `-sporkaddr`, its warning about several addresses
    /// and its refusal. Core makes it in `AppInitMain`, when `settings.json` counts too, so init
    /// repeats it there.
    // Core: init.cpp:1741-1747
    pub fn select_spork_signers(&mut self, args: &ArgsManager) -> Result<(), RuntimeError> {
        let network = self.chain.network;
        let addresses: Vec<ChainArg> =
            spork_addresses(args)?.into_iter().map(|v| (ChainOption::SporkAddr, v)).collect();
        let with_address = builder(network, &addresses).build();
        self.chain_args.retain(|(option, _)| *option != ChainOption::SporkAddr);
        self.chain_args.extend(addresses);
        match with_address {
            Ok(chain) => {
                self.chain.spork_signers = chain.spork_signers;
                self.spork_error = None;
            }
            Err(e @ ParamsError::SporkAddress) => {
                let default = ChainParamsBuilder::new(network, RELEASE).build();
                self.chain.spork_signers = default.map_err(params_error)?.spork_signers;
                // Core warns before it looks at the address.
                if args.get_args("-sporkaddr")?.len() > 1 {
                    let address = args.get_arg("-sporkaddr", "")?;
                    self.chain.spork_signers.warning =
                        Some(format!("More than one spork address is provided. Using {address}."));
                }
                self.spork_error = Some(e.to_string());
            }
            Err(e) => return Err(params_error(e)),
        }
        Ok(())
    }

    /// Core's check of the spork address, whose failure `AppInitMain` returns.
    // Core: spork.cpp:231-242, init.cpp:1745-1747
    pub fn check_spork_address(&self) -> Result<(), InitFailure> {
        let Some(error) = &self.spork_error else {
            return Ok(());
        };
        tracing::info!("CSporkManager::SetSporkAddress -- Failed to parse spork address");
        Err(InitFailure::Error(error.clone()))
    }
}

/// Core's `SelectParams(chain)`: selects the base parameters, then builds the chain's. The error
/// is the `what()` of Core's exception.
// Core: chainparams.cpp `SelectParams`, `CreateChainParams`
pub fn select_params(args: &ArgsManager, chain: &str) -> Result<SelectedParams, RuntimeError> {
    args.select_base_params(chain)?;
    let network = Network::from_network_id(chain)
        .ok_or_else(|| RuntimeError(format!("CreateChainParams: Unknown chain {chain}.")))?;
    let chain_args = chain_args(args)?;
    let mut params = SelectedParams {
        chain: builder(network, &chain_args).build().map_err(params_error)?,
        chain_args,
        spork_error: None,
        core_import: false,
    };
    params.select_spork_signers(args)?;
    Ok(params)
}

fn params_error(e: ParamsError) -> RuntimeError {
    RuntimeError(e.to_string())
}

fn builder(network: Network, options: &[ChainArg]) -> ChainParamsBuilder {
    options.iter().fold(ChainParamsBuilder::new(network, RELEASE), |b, (option, value)| match value
    {
        None => b.negate(*option),
        Some(value) => b.arg(*option, value.clone()),
    })
}

/// The chain options `args` sets but for `-sporkaddr`: one occurrence for a single-valued option,
/// the list for a repeatable one.
fn chain_args(args: &ArgsManager) -> Result<Vec<ChainArg>, RuntimeError> {
    let mut out = Vec::new();
    for option in ChainOption::ALL {
        let name = option.name();
        if option == ChainOption::SporkAddr || !args.is_arg_set(name) {
            continue;
        }
        if args.is_arg_negated(name) {
            out.push((option, None));
            continue;
        }
        match option {
            ChainOption::TestActivationHeight | ChainOption::VbParams => {
                out.extend(args.get_args(name)?.into_iter().map(|v| (option, Some(v))));
            }
            _ => {
                if let Some(value) = args.get_arg_opt(name)? {
                    out.push((option, Some(value)));
                }
            }
        }
    }
    Ok(out)
}

/// `-sporkaddr`'s values, `None` for a negation. v24 reads one address (`GetArg`) and warns when
/// `GetArgs` holds more: the others come first, so that the count holds and the last is
/// `GetArg`'s.
fn spork_addresses(args: &ArgsManager) -> Result<Vec<Option<String>>, RuntimeError> {
    let name = ChainOption::SporkAddr.name();
    // In Core's order: either refuses a value of `settings.json` that is no string.
    let chosen = args.get_arg_opt(name)?;
    let mut values = args.get_args(name)?;
    let Some(chosen) = chosen else {
        return Ok(Vec::new());
    };
    if args.is_arg_negated(name) {
        return Ok(vec![None]);
    }
    if let Some(i) = values.iter().position(|v| *v == chosen) {
        values.remove(i);
    }
    values.push(chosen);
    Ok(values.into_iter().map(Some).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init::test_args;

    #[test]
    fn regtest_overrides_reach_the_parameters() {
        let args =
            test_args(&["-regtest", "-dip3params=200:300", "-testactivationheight=dip0001@50"]);
        let p = select_params(&args, "regtest").unwrap();
        assert_eq!(p.chain.network, Network::Regtest);
        assert_eq!(p.chain.consensus.dip0003_height.to_u32(), 200);
        assert_eq!(p.chain.consensus.dip0001_height.to_u32(), 50);
        assert!(p.spork_error.is_none());
    }

    /// `-fastprune` reaches regtest's policy: Core's lower prune-after height, nothing else
    /// (Core: v24.0.2 src/chainparams.cpp:884).
    #[test]
    fn fastprune_reaches_regtests_prune_after_height() {
        use dash_params::ChainPolicy;
        let policy =
            |argv: &[&str]| select_params(&test_args(argv), "regtest").unwrap().chain.policy;
        let fast = ChainPolicy::new(Network::Regtest, true);
        assert_eq!(policy(&["-regtest", "-fastprune"]), fast);
        assert_eq!(policy(&["-regtest"]), ChainPolicy::new(Network::Regtest, false));
        assert_ne!(policy(&["-regtest"]), fast);
        assert_eq!(policy(&["-regtest", "-fastprune", "-nofastprune"]), policy(&["-regtest"]));
    }

    /// `-testactivationheight=ipv4_optional@<h>` (chainparams.cpp v24.0.0:1089-1090) on regtest:
    /// the last value wins, beside the other names.
    #[test]
    fn ipv4_optional_override_reaches_the_parameters() {
        let height = |p: SelectedParams| p.chain.consensus.ipv4_optional_height.to_u32();
        let not_scheduled = i32::MAX as u32;
        let p = select_params(&test_args(&["-regtest"]), "regtest").unwrap();
        assert_eq!(height(p), not_scheduled);
        let args = test_args(&[
            "-regtest",
            "-testactivationheight=ipv4_optional@7",
            "-testactivationheight=dip0001@50",
            "-testactivationheight=ipv4_optional@300",
        ]);
        let p = select_params(&args, "regtest").unwrap();
        assert_eq!(p.chain.consensus.dip0001_height.to_u32(), 50);
        assert_eq!(height(p), 300);
        for zero in ["ipv4_optional@0", "ipv4_optional@+0"] {
            let args = test_args(&["-regtest", &format!("-testactivationheight={zero}")]);
            assert_eq!(height(select_params(&args, "regtest").unwrap()), 0, "{zero}");
        }
        // Only CRegTestParams reads it (chainparams.cpp v24.0.0:1051-1095).
        let args = test_args(&["-testnet", "-testactivationheight=ipv4_optional@7"]);
        assert_eq!(height(select_params(&args, "test").unwrap()), 0);
    }

    /// A value Core refuses is refused with Core's text, in argument order.
    #[test]
    fn ipv4_optional_override_refusals_are_core_s() {
        let refusal = |value: &str| {
            let arg = format!("-testactivationheight={value}");
            select_params(&test_args(&["-regtest", &arg]), "regtest").unwrap_err().0
        };
        let value_error = |value: &str| {
            format!("Invalid height value ({value}) for -testactivationheight=name@height.")
        };
        for value in [
            "ipv4_optional@-1",
            "ipv4_optional@2147483647",
            "ipv4_optional@x",
            "ipv4_optional@",
            "ipv4_optional@+-1",
            "ipv4_optional@ 1",
            "ipv4_optional@1x",
        ] {
            assert_eq!(refusal(value), value_error(value));
        }
        // An earlier bad name is refused first; a later one after a valid override too.
        let args = test_args(&[
            "-regtest",
            "-testactivationheight=nope@1",
            "-testactivationheight=ipv4_optional@-1",
        ]);
        let e = select_params(&args, "regtest").unwrap_err().0;
        assert_eq!(e, "Invalid name (nope@1) for -testactivationheight=name@height.");
        let args = test_args(&[
            "-regtest",
            "-testactivationheight=ipv4_optional@5",
            "-testactivationheight=nope@1",
        ]);
        let e = select_params(&args, "regtest").unwrap_err().0;
        assert_eq!(e, "Invalid name (nope@1) for -testactivationheight=name@height.");
    }

    /// The occurrences the parameters are built from: a negation, every value of a repeatable
    /// option, and `GetArg`'s spork address last.
    #[test]
    fn chain_args_lists_each_occurrence() {
        let args = test_args(&[
            "-regtest",
            "-fastprune",
            "-nofastprune",
            "-dip3params=1:2",
            "-dip3params=200:300",
            "-testactivationheight=dip0001@50",
            "-testactivationheight=dip0008@60",
            "-sporkaddr=a",
            "-sporkaddr=b",
        ]);
        let value = |v: &str| Some(v.to_owned());
        let mut listed = select_params(&args, "regtest").unwrap().chain_args;
        listed.sort_by_key(|(option, _)| option.name());
        assert_eq!(
            listed,
            [
                (ChainOption::Dip3Params, value("200:300")),
                (ChainOption::FastPrune, None),
                (ChainOption::SporkAddr, value("a")),
                (ChainOption::SporkAddr, value("b")),
                (ChainOption::TestActivationHeight, value("dip0001@50")),
                (ChainOption::TestActivationHeight, value("dip0008@60")),
            ]
        );
    }

    #[test]
    fn a_chain_error_is_core_s_exception_text() {
        let args = test_args(&["-regtest", "-dip3params=1"]);
        let e = select_params(&args, "regtest").unwrap_err();
        assert_eq!(e.0, "DIP3 parameters malformed, expecting <activation>:<enforcement>");
    }

    #[test]
    fn the_spork_address_error_waits_for_app_init_main() {
        let default = select_params(&test_args(&["-regtest"]), "regtest").unwrap();
        for option in ["-sporkaddr=nonsense", "-nosporkaddr"] {
            let p = select_params(&test_args(&["-regtest", option]), "regtest").unwrap();
            assert_eq!(
                p.spork_error.as_deref(),
                Some("Invalid spork address specified with -sporkaddr"),
                "{option}"
            );
            assert_eq!(p.chain.spork_signers, default.chain.spork_signers, "{option}");
        }
        let two = format!("-sporkaddr={}", default.chain.spork_address);
        let args = test_args(&["-regtest", &two, "-sporkaddr=nonsense"]);
        let p = select_params(&args, "regtest").unwrap();
        assert!(p.spork_error.is_some());
        let warning = "More than one spork address is provided. Using nonsense.";
        assert_eq!(p.chain.spork_signers.warning.as_deref(), Some(warning));
    }

    #[test]
    fn an_address_that_comes_later_selects_the_signer_again() {
        let args = test_args(&["-regtest"]);
        let mut p = select_params(&args, "regtest").unwrap();
        let default = p.chain.spork_signers.clone();
        args.force_set_arg("-sporkaddr", "nonsense");
        p.select_spork_signers(&args).unwrap();
        assert!(p.spork_error.is_some());
        assert_eq!(p.chain.spork_signers, default);
        let testnet = select_params(&test_args(&["-testnet"]), "test").unwrap().chain;
        args.force_set_arg("-sporkaddr", testnet.spork_address);
        p.select_spork_signers(&args).unwrap();
        assert!(p.spork_error.is_none());
        assert_eq!(p.chain.spork_signers, testnet.spork_signers);
        assert_ne!(p.chain.spork_signers, default);
    }

    /// The light client's options follow the parameters: of the options that come later, only the
    /// spork address counts.
    #[test]
    fn later_options_change_only_the_spork_address_in_the_list() {
        let args = test_args(&["-regtest", "-dip3params=2:3"]);
        let mut p = select_params(&args, "regtest").unwrap();
        let dip3 = (ChainOption::Dip3Params, Some("2:3".to_owned()));
        assert_eq!(p.chain_args, std::slice::from_ref(&dip3));
        args.force_set_arg("-dip3params", "200:300");
        args.force_set_arg("-highsubsidyblocks", "7");
        let testnet = select_params(&test_args(&["-testnet"]), "test").unwrap().chain;
        for address in ["nonsense", testnet.spork_address] {
            args.force_set_arg("-sporkaddr", address);
            p.select_spork_signers(&args).unwrap();
            let spork = (ChainOption::SporkAddr, Some(address.to_owned()));
            assert_eq!(p.chain_args, [dip3.clone(), spork]);
        }
    }

    #[test]
    fn several_spork_addresses_warn_and_use_get_arg_s() {
        let default = select_params(&test_args(&["-regtest"]), "regtest").unwrap();
        let address = default.chain.spork_address;
        let args = test_args(&[
            "-regtest",
            &format!("-sporkaddr={address}"),
            &format!("-sporkaddr={address}"),
        ]);
        let p = select_params(&args, "regtest").unwrap();
        assert_eq!(
            p.chain.spork_signers.warning,
            Some(format!("More than one spork address is provided. Using {address}."))
        );
    }
}
