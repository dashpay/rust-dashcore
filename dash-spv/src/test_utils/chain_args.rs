use dash_params::ChainOption;

/// A test network's `dashd` arguments as `ClientConfig::chain_args`, so the client's chain
/// parameters match the nodes'. Panics on an argument that is not a `-name=value` chain option: one
/// the client skipped would give it other chain parameters than the nodes'.
pub fn chain_args(dashd_args: &[String]) -> Vec<(ChainOption, Option<String>)> {
    dashd_args
        .iter()
        .map(|arg| {
            let option = arg
                .split_once('=')
                .and_then(|(name, value)| Some((ChainOption::from_name(name)?, value)));
            let (option, value) =
                option.unwrap_or_else(|| panic!("{arg} is not a `-name=value` chain option"));
            (option, Some(value.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn the_networks_arguments_map_to_chain_options() {
        let parsed = chain_args(&args(&[
            "-dip3params=2:2",
            "-testactivationheight=v20@100",
            "-testactivationheight=mn_rr@100",
        ]));
        assert_eq!(
            parsed,
            [
                (ChainOption::Dip3Params, Some("2:2".to_string())),
                (ChainOption::TestActivationHeight, Some("v20@100".to_string())),
                (ChainOption::TestActivationHeight, Some("mn_rr@100".to_string())),
            ]
        );
    }

    #[test]
    #[should_panic(expected = "-txindex=1 is not a `-name=value` chain option")]
    fn an_unknown_argument_fails() {
        chain_args(&args(&["-dip3params=2:2", "-txindex=1"]));
    }

    #[test]
    #[should_panic(expected = "-fastprune is not a `-name=value` chain option")]
    fn an_argument_without_a_value_fails() {
        chain_args(&args(&["-fastprune"]));
    }
}
