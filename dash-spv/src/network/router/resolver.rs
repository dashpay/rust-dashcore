//! The router's DNS resolver (C12): the client runtime's `lookup_host`, given up after legacy's
//! 5 s, as the legacy discoverer resolves its DNS seeds.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;

use dash_p2p::{NetAddr, Resolver};

use crate::network::limits::DNS_LOOKUP_TIMEOUT;

/// dash-p2p's [`Resolver`] on the client's Tokio runtime.
pub(crate) struct SpvResolver;

impl Resolver for SpvResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        max: usize,
        allow_lookup: bool,
    ) -> Pin<Box<dyn Future<Output = Vec<NetAddr>> + Send + 'a>> {
        Box::pin(resolve(host, max, allow_lookup, |host| tokio::net::lookup_host((host, 0))))
    }
}

/// A numeric `host` without `lookup`; otherwise `lookup`'s answers, at most `max` of them
/// (0: no limit, as Core's), or none once [`DNS_LOOKUP_TIMEOUT`] passes.
pub(super) async fn resolve<'a, F, I>(
    host: &'a str,
    max: usize,
    allow_lookup: bool,
    lookup: impl FnOnce(&'a str) -> F,
) -> Vec<NetAddr>
where
    F: Future<Output = io::Result<I>>,
    I: Iterator<Item = SocketAddr>,
{
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![NetAddr::from_ip(ip)];
    }
    if !allow_lookup {
        return Vec::new();
    }
    let max = if max == 0 {
        usize::MAX
    } else {
        max
    };
    match tokio::time::timeout(DNS_LOOKUP_TIMEOUT, lookup(host)).await {
        Ok(Ok(found)) => found.map(|addr| NetAddr::from_ip(addr.ip())).take(max).collect(),
        Ok(Err(e)) => {
            tracing::warn!(target: "dash_spv::network", "Failed to resolve {host}: {e}");
            Vec::new()
        }
        Err(_) => {
            tracing::warn!(target: "dash_spv::network", "{host} did not resolve within {DNS_LOOKUP_TIMEOUT:?}");
            Vec::new()
        }
    }
}
