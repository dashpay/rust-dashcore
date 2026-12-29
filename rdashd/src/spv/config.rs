//! The client's configuration from the node's arguments.

use std::fmt;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::Arc;

use dash_args::ArgsManager;
use dash_netaddr::split_host_port;
use dash_params::Network;
use dash_spv::network::TransportPreference;
use dash_spv::{ChainOption, ClientConfig, DevnetConfig};
use dashd_node::InitFailure;
use dashd_node::host::get_addr_info;
use dashd_node::init::ChainArg;
use dashd_node::init::consts::{
    DEFAULT_BLOCKSONLY, DEFAULT_MAX_PEER_CONNECTIONS, DEFAULT_V2_TRANSPORT,
};
use dashd_node::spv_mode::SpvStart;
use dashd_p2p::fingerprint::{IdentityOptions, local_identity};

use super::error;

/// The most peers the client keeps: Core's full-relay outbound connections.
const MAX_PEERS: i64 = 8;

/// Whom the client connects to.
#[derive(Debug, PartialEq, Eq)]
pub enum Peers {
    /// Peers found through DNS and the address manager, up to this many.
    Found(u32),
    /// `-connect`'s addresses only.
    Only(Vec<SocketAddr>),
}

impl fmt::Display for Peers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Peers::Found(max) => write!(f, "up to {max}"),
            Peers::Only(peers) if peers.is_empty() => f.write_str("none"),
            Peers::Only(peers) => write!(f, "{} from -connect", peers.len()),
        }
    }
}

pub fn client_config(ctx: &SpvStart<'_>) -> Result<(ClientConfig, Peers), InitFailure> {
    let (args, chain) = (ctx.args, ctx.chain);
    let v2 = args.get_bool_arg("-v2transport", DEFAULT_V2_TRANSPORT)?;
    let identity = IdentityOptions {
        ua_comments: args.get_args("-uacomment")?,
        v2_transport: v2,
        ..IdentityOptions::new()
    };
    let identity = local_identity(chain, &identity).map_err(|e| error(e.to_string()))?;

    let mut config = ClientConfig::new(client_network(chain.network))
        .with_storage_path(&ctx.spv_dir)
        .with_user_agent(identity.user_agent.as_str().expect("its rules allow only ASCII"))
        .with_transport_preference(if v2 {
            TransportPreference::V2Preferred
        } else {
            TransportPreference::V1Only
        });
    config.clock = Arc::clone(&ctx.clock) as _;
    config.enable_mempool_tracking = !args.get_bool_arg("-blocksonly", DEFAULT_BLOCKSONLY)?;
    config.chain_args = client_chain_args(ctx.chain_args, chain.network);
    config.chainlocks_enabled = chainlocks_enabled(chain.network);
    // Core's wallets can hold keys from any time, and the birth heights here are real ones.
    config.start_floor = Some(0);
    if let Some(name) = &chain.devnet_name {
        let name = name.strip_prefix("devnet-").unwrap_or_default();
        config = config.with_devnet(DevnetConfig::new(name));
    }

    let peers = peers(args, chain.default_port)?;
    config.max_peers = max_peers(args)?.max(1);
    if let Peers::Only(peers) = &peers {
        config.peers.clone_from(peers);
        config.restrict_to_configured_peers = true;
    }
    Ok((config, peers))
}

pub fn client_network(network: Network) -> dash_spv::Network {
    match network {
        Network::Main => dash_spv::Network::Mainnet,
        Network::Testnet3 => dash_spv::Network::Testnet,
        Network::Devnet => dash_spv::Network::Devnet,
        Network::Regtest => dash_spv::Network::Regtest,
    }
}

/// The client's ChainLock setting. It reads no sporks and takes ChainLocks as on by default,
/// except on regtest.
fn chainlocks_enabled(network: Network) -> Option<bool> {
    (network == Network::Regtest).then_some(true)
}

/// The chain options for the client's own setup. It refuses them on mainnet and testnet, where
/// none changes the rules, and takes the devnet's name apart from them.
fn client_chain_args(options: &[ChainArg], network: Network) -> Vec<ChainArg> {
    if matches!(network, Network::Main | Network::Testnet3) {
        return Vec::new();
    }
    options.iter().filter(|(option, _)| *option != ChainOption::Devnet).cloned().collect()
}

/// `-maxconnections` up to [`MAX_PEERS`].
fn max_peers(args: &ArgsManager) -> Result<u32, InitFailure> {
    let max = args.get_int_arg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS)?;
    Ok(max.clamp(0, MAX_PEERS) as u32)
}

/// `-connect`, resolved once: unlike Core, the client follows no later change of a name's
/// addresses. `-connect=0` and `-maxconnections=0` leave no peer.
fn peers(args: &ArgsManager, default_port: u16) -> Result<Peers, InitFailure> {
    let max = max_peers(args)?;
    if max == 0 {
        return Ok(Peers::Only(Vec::new()));
    }
    if !args.is_arg_set("-connect") {
        return Ok(Peers::Found(max));
    }
    let names = args.get_args("-connect")?;
    let mut peers = Vec::new();
    if names.len() != 1 || names[0] != "0" {
        for name in &names {
            for peer in resolve(name, default_port)? {
                if !peers.contains(&peer) {
                    peers.push(peer);
                }
            }
        }
    }
    Ok(Peers::Only(peers))
}

/// The addresses of a `-connect` value: a number as it is, else all that its name resolves to.
/// An .onion or I2P name never reaches the system's resolver.
fn resolve(dest: &str, default_port: u16) -> Result<Vec<SocketAddr>, InitFailure> {
    let (host, port) = split_host_port(dest, default_port);
    if needs_proxy(host) {
        return Err(error(format!(
            "Cannot connect to -connect address: {dest} (the SPV client has no proxy for .onion \
             and I2P names)"
        )));
    }
    let mut found = get_addr_info(host, false);
    if found.is_empty() && !host.is_empty() {
        found = get_addr_info(host, true);
    }
    if found.is_empty() || port == 0 {
        return Err(error(format!("Cannot resolve -connect address: {dest}")));
    }
    let socket = |(ip, scope): (IpAddr, u32)| match ip {
        IpAddr::V4(ip) => SocketAddr::from((ip, port)),
        IpAddr::V6(ip) => SocketAddrV6::new(ip, port, 0, scope).into(),
    };
    Ok(found.into_iter().map(socket).collect())
}

/// Whether `host` is an .onion or I2P name, also with the bad port `split_host_port` left on it.
fn needs_proxy(host: &str) -> bool {
    let name = host.trim_start_matches('[').split([':', ']']).next().unwrap_or_default();
    let host = name.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(host.rsplit('.').next(), Some("onion" | "i2p"))
}

#[cfg(test)]
mod tests {
    use dashd_node::init::setup_server_args;

    use super::*;

    fn args(argv: &[&str]) -> ArgsManager {
        let args = ArgsManager::new();
        setup_server_args(&args);
        let argv: Vec<String> = ["rdashd"].iter().chain(argv).map(|a| (*a).to_owned()).collect();
        args.parse_parameters(&argv).unwrap();
        args
    }

    fn policy(argv: &[&str]) -> Peers {
        peers(&args(argv), 19899).unwrap()
    }

    #[test]
    fn connect_and_maxconnections_pick_the_peers() {
        assert_eq!(policy(&[]), Peers::Found(8));
        assert_eq!(policy(&["-maxconnections=3"]), Peers::Found(3));
        for none in [
            &["-connect=0"][..],
            &["-noconnect"],
            &["-maxconnections=0"],
            &["-maxconnections=-1"],
            &["-maxconnections=0", "-connect=127.0.0.1"],
        ] {
            assert_eq!(policy(none), Peers::Only(Vec::new()), "{none:?}");
        }
        let two = ["-connect=127.0.0.1", "-connect=[::1]:5", "-connect=127.0.0.1:19899"];
        let expected = ["127.0.0.1:19899", "[::1]:5"].map(|a| a.parse().unwrap());
        assert_eq!(policy(&two), Peers::Only(expected.to_vec()));
    }

    /// Every address a name resolves to becomes a peer; a name with none stops init.
    #[test]
    fn a_name_gives_all_its_addresses_or_an_error() {
        let all: Vec<SocketAddr> = get_addr_info("localhost", true)
            .into_iter()
            .map(|(ip, _)| SocketAddr::new(ip, 7))
            .collect();
        assert!(!all.is_empty());
        let mut got = resolve("localhost:7", 19899).unwrap();
        got.sort();
        let mut expected = all;
        expected.sort();
        assert_eq!(got, expected);
        for bad in ["nope.invalid", "127.0.0.1:0", "127.0.0.1:x", ""] {
            let Err(InitFailure::Error(text)) = resolve(bad, 19899) else {
                panic!("{bad}");
            };
            assert_eq!(text, format!("Cannot resolve -connect address: {bad}"));
        }
    }

    /// Names only a proxy can reach are refused with their own text, valid or not, however written.
    #[test]
    fn onion_and_i2p_names_are_refused_before_a_lookup() {
        for name in [
            "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion",
            "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:9999",
            "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p",
            "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p:0",
            "short.onion",
            "short.onion:bad",
            "[short.onion]:70000",
            "Name.I2P",
            "NAME.ONION.",
        ] {
            let argv = ["-connect=127.0.0.1", &format!("-connect={name}")];
            let Err(InitFailure::Error(text)) = peers(&args(&argv), 19899) else {
                panic!("{name}");
            };
            let why = "the SPV client has no proxy for .onion and I2P names";
            assert_eq!(text, format!("Cannot connect to -connect address: {name} ({why})"));
        }
        assert!(!needs_proxy("onion.example") && !needs_proxy("myonion") && !needs_proxy(""));
    }

    #[test]
    fn the_client_verifies_chainlocks_on_every_network() {
        for network in [Network::Main, Network::Testnet3, Network::Devnet, Network::Regtest] {
            let on = chainlocks_enabled(network)
                .or(dash_spv::client::default_chainlocks_enabled(client_network(network)));
            // The client has them on for mainnet whatever the setting.
            assert_eq!(on, (network != Network::Main).then_some(true), "{network:?}");
        }
    }

    /// Condition (d): the chain options reach the client on the networks they change, and none is
    /// passed where Core accepts and ignores them.
    #[test]
    fn chain_options_go_to_the_client_on_regtest_and_devnet_only() {
        let expected = [
            (ChainOption::HighSubsidyBlocks, Some("7".to_owned())),
            (ChainOption::SporkAddr, None),
        ];
        let mut options = expected.to_vec();
        options.insert(1, (ChainOption::Devnet, Some("x".to_owned())));
        for network in [Network::Main, Network::Testnet3] {
            assert!(client_chain_args(&options, network).is_empty());
        }
        for network in [Network::Regtest, Network::Devnet] {
            assert_eq!(client_chain_args(&options, network), expected);
        }
    }
}
