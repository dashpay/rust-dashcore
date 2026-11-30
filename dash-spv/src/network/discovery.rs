//! Peer discovery for Dash network.
//!
//! Peer discovery is seeded from two sources, in priority order:
//!
//! 1. A hardcoded masternode IP list for the network, embedded at compile time
//!    from `dash-spv/seeds/<network>.txt`. This file is regenerated weekly by
//!    CI from a live Dash Core node (see `masternode-seeds-fetcher`).
//! 2. DNS seed queries as a backup. DNS resolution failures are logged but are
//!    not fatal — as long as the embedded list yields at least one peer, the
//!    client can bootstrap.
//!
//! Results from both sources are merged and deduplicated. Addresses gossiped by
//! connected peers are folded in later via [`PeerDiscoverer::learn`], and only fill
//! what the seeds cannot.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use dashcore::Network;
use rand::seq::{IteratorRandom, SliceRandom};

use crate::network::peer::DisconnectedPeer;
use crate::ClientConfig;

const DNS_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_LEARNED: usize = 2000;
const MAX_ADDR_AGE: u32 = 7 * 24 * 60 * 60;
const MAX_ADDR_FUTURE: u32 = 10 * 60;
const MAX_PROBED: usize = 32;

/// The handshake ping of a peer probed but not kept, and whether that ping turned it away.
/// Ordered backups first, then by ping.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Probe {
    turned_away: bool,
    lag_ms: u32,
}

pub struct PeerDiscoverer {
    network: Network,
    // Empty means "discover" from the compiled-in seeds, then DNS.
    fixed: Vec<SocketAddr>,
    restrict_to_configured_peers: bool,
    /// Resolved once and kept. Not consumed as handed out: the reconnector comes back
    /// on every drop, and a drained pool would leave the client nothing to reconnect to.
    discovered: Option<Vec<SocketAddr>>,
    learned: HashMap<SocketAddr, u32>,
    /// Peers probed but not kept. Backups are tried first next time, those turned away last.
    probed: HashMap<SocketAddr, Probe>,
}

impl PeerDiscoverer {
    pub fn new(config: &ClientConfig) -> PeerDiscoverer {
        let mut fixed = config.peers.clone();
        fixed.sort();
        fixed.dedup();
        PeerDiscoverer {
            network: config.network,
            fixed,
            restrict_to_configured_peers: config.restrict_to_configured_peers,
            discovered: None,
            learned: HashMap::new(),
            probed: HashMap::new(),
        }
    }

    pub fn learn(&mut self, addresses: impl IntoIterator<Item = (SocketAddr, u32)>) -> usize {
        if !self.fixed.is_empty() || self.restrict_to_configured_peers {
            return 0;
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as u32);
        let mut added = 0;
        for (addr, time) in addresses {
            if time < now.saturating_sub(MAX_ADDR_AGE) || time > now + MAX_ADDR_FUTURE {
                continue;
            }
            match self.learned.insert(addr, time) {
                None => added += 1,
                Some(old) if old > time => {
                    self.learned.insert(addr, old);
                }
                Some(_) => {}
            }
        }
        if self.learned.len() > MAX_LEARNED {
            let mut learned: Vec<_> = self.learned.drain().collect();
            learned.sort_by_key(|(_, time)| std::cmp::Reverse(*time));
            learned.truncate(MAX_LEARNED);
            self.learned.extend(learned);
        }
        added
    }

    /// Records the handshake ping of a peer probed but not kept, and whether it was turned away.
    pub fn probed(&mut self, addr: SocketAddr, lag_ms: u32, turned_away: bool) {
        let lag_ms = if lag_ms == 0 {
            u32::MAX
        } else {
            lag_ms
        };
        self.probed.insert(
            addr,
            Probe {
                turned_away,
                lag_ms,
            },
        );
        if self.probed.len() > MAX_PROBED {
            // Evicts the slowest turned away first. Forgotten, it counts as untried again.
            let worst = self.probed.iter().max_by_key(|(_, probe)| **probe).map(|(addr, _)| *addr);
            worst.map(|addr| self.probed.remove(&addr));
        }
    }

    /// Up to `count` distinct addresses to try, none of them in `skip`: the fastest backups
    /// first, then a random sample of the untried seeds, then of the untried gossiped
    /// addresses, then those turned away. Seeds are masternodes with collateral behind them,
    /// while one peer can gossip any number of addresses for free. Those turned away go last,
    /// or they would fill every batch. `skip` is applied before sampling, so excluded addresses
    /// never take a slot an eligible one could have had.
    pub async fn get(&mut self, count: usize, skip: &HashSet<SocketAddr>) -> Vec<DisconnectedPeer> {
        let mut probed: Vec<(SocketAddr, Probe)> = self
            .probed
            .iter()
            .filter(|(addr, _)| !skip.contains(addr))
            .map(|(addr, probe)| (*addr, *probe))
            .collect();
        probed.sort_by_key(|(_, probe)| *probe);
        let turned_away = probed.split_off(probed.partition_point(|(_, p)| !p.turned_away));
        let mut picked: Vec<SocketAddr> =
            probed.into_iter().take(count).map(|(addr, _)| addr).collect();

        let gossiped: Vec<SocketAddr>;
        let (seeds, gossiped): (&[SocketAddr], &[SocketAddr]) = if !self.fixed.is_empty() {
            (&self.fixed, &[])
        } else if self.restrict_to_configured_peers {
            return Vec::new();
        } else {
            let discovered = match self.discovered.take() {
                Some(found) => found,
                None => Self::discover(self.network).await,
            };
            gossiped = self.learned.keys().copied().collect();
            (self.discovered.insert(discovered), &gossiped)
        };

        for pool in [seeds, gossiped] {
            let untried = pool
                .iter()
                .filter(|addr| {
                    !skip.contains(*addr)
                        && !self.probed.contains_key(*addr)
                        && !picked.contains(*addr)
                })
                .copied()
                .choose_multiple(&mut rand::rng(), count - picked.len());
            picked.extend(untried);
        }
        let missing = count - picked.len();
        picked.extend(turned_away.into_iter().take(missing).map(|(addr, _)| addr));
        for addr in &picked {
            self.probed.remove(addr);
        }
        picked.into_iter().map(|addr| DisconnectedPeer::new(addr, self.network)).collect()
    }

    async fn discover(network: Network) -> Vec<SocketAddr> {
        let mut addresses = dash_network_seeds::addresses(network);

        let port = network.default_p2p_port();
        for seed in network.dns_seeds() {
            match tokio::time::timeout(DNS_LOOKUP_TIMEOUT, tokio::net::lookup_host((*seed, port)))
                .await
            {
                Ok(Ok(iter)) => {
                    let resolved: Vec<SocketAddr> = iter.collect();
                    tracing::info!("DNS seed {} returned {} addresses", seed, resolved.len());
                    addresses.extend(resolved);
                }
                Ok(Err(e)) => {
                    tracing::warn!("Failed to resolve DNS seed {} (backup source): {}", seed, e);
                }
                Err(_) => {
                    tracing::warn!(
                        "DNS seed {} did not resolve within {:?} (backup source)",
                        seed,
                        DNS_LOOKUP_TIMEOUT
                    );
                }
            }
        }

        addresses.sort();
        addresses.dedup();
        // Dedup needs the sort above, but a sorted list makes every client pick
        // the same lowest-address peers via `take`/`truncate`, herding testers
        // onto a handful of nodes. Shuffle so clients fan out across the set.
        addresses.shuffle(&mut rand::rng());

        addresses
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::test_socket_address;

    #[tokio::test]
    async fn test_dns_discovery_testnet_returns_embedded_when_dns_fails() {
        // This test does not require network access: even if DNS resolution
        // fails, the embedded seed file must yield peers.
        let peers = PeerDiscoverer::discover(Network::Testnet).await;

        assert!(
            peers.len() >= 29,
            "expected at least the 29 embedded testnet HP-MN seeds, got {}",
            peers.len()
        );
        for peer in &peers {
            assert_eq!(peer.port(), Network::Testnet.default_p2p_port());
        }
    }

    /// Skipped addresses are left out before sampling, so the one eligible address in a
    /// mostly banned pool is still handed out, once even if configured twice. A skipped
    /// probed peer keeps its rank. Those turned away go after every untried address.
    #[tokio::test]
    async fn get_samples_only_addresses_not_skipped() {
        let mut config = ClientConfig::regtest();
        let addrs: Vec<SocketAddr> = (1..=10).map(test_socket_address).collect();
        for addr in &addrs {
            config.add_peer(*addr);
        }
        config.add_peer(addrs[0]);
        let mut discoverer = PeerDiscoverer::new(&config);
        let (eligible, skip) = (addrs[0], addrs[1..].iter().copied().collect());

        for _ in 0..20 {
            let got: Vec<SocketAddr> =
                discoverer.get(3, &skip).await.iter().map(|p| p.addr()).collect();
            assert_eq!(got, [eligible]);
        }

        discoverer.probed(addrs[1], 10, false);
        discoverer.probed(addrs[2], 20, false);
        let got = discoverer.get(1, &HashSet::from([addrs[1]])).await;
        assert_eq!(got.iter().map(|p| p.addr()).collect::<Vec<_>>(), [addrs[2]]);
        let got = discoverer.get(1, &HashSet::new()).await;
        assert_eq!(got.iter().map(|p| p.addr()).collect::<Vec<_>>(), [addrs[1]]);

        for (addr, lag) in [(addrs[3], 30), (addrs[4], 0), (addrs[5], 20)] {
            discoverer.probed(addr, lag, true);
        }
        for _ in 0..20 {
            let got: Vec<SocketAddr> =
                discoverer.get(3, &HashSet::new()).await.iter().map(|p| p.addr()).collect();
            assert!(got.iter().all(|addr| !addrs[3..6].contains(addr)), "got {got:?}");
        }
        let skip = addrs[1..3].iter().chain(&addrs[6..]).copied().collect();
        let got = discoverer.get(3, &skip).await;
        assert_eq!(
            got.iter().map(|p| p.addr()).collect::<Vec<_>>(),
            [addrs[0], addrs[5], addrs[3]]
        );
    }

    /// A peer that gossips many addresses gets no dial while a seed is left.
    #[tokio::test]
    async fn gossip_only_fills_what_the_seeds_cannot() {
        let mut discoverer = PeerDiscoverer::new(&ClientConfig::regtest());
        let seeds: Vec<SocketAddr> = (1..=10).map(test_socket_address).collect();
        discoverer.discovered = Some(seeds.clone());
        let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
        let gossiped: Vec<SocketAddr> = (11..=250).map(test_socket_address).collect();
        assert_eq!(discoverer.learn(gossiped.iter().map(|addr| (*addr, now as u32))), 240);

        for _ in 0..20 {
            let got: Vec<SocketAddr> =
                discoverer.get(5, &HashSet::new()).await.iter().map(|p| p.addr()).collect();
            assert!(got.iter().all(|addr| seeds.contains(addr)), "got {got:?}");
        }

        let skip = seeds[1..].iter().copied().collect();
        let got: Vec<SocketAddr> =
            discoverer.get(3, &skip).await.iter().map(|p| p.addr()).collect();
        assert_eq!(got[0], seeds[0]);
        assert_eq!(got.len(), 3);
        assert!(got[1..].iter().all(|addr| gossiped.contains(addr)), "got {got:?}");
    }

    #[tokio::test]
    async fn test_dns_discovery_regtest() {
        let peers = PeerDiscoverer::discover(Network::Regtest).await;

        // Should return empty for regtest (no DNS seeds and no embedded list)
        assert!(peers.is_empty());
    }
}
