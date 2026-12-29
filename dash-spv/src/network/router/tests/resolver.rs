//! The router's DNS resolver (SB16 S6b, C12).

use std::io;
use std::net::SocketAddr;

use super::super::resolver::{resolve, SpvResolver};
use super::*;

/// A numeric host is its own answer: the lookup is never asked, even with lookups allowed.
#[tokio::test(start_paused = true)]
async fn numeric_host_resolves_without_lookup() {
    let v6 = NetAddr::from_ip([0u16, 0, 0, 0, 0, 0, 0, 1].into());
    for (host, ip) in [("1.2.3.4", NetAddr::ipv4(IP)), ("::1", v6)] {
        for allow_lookup in [false, true] {
            let asked = AtomicBool::new(false);
            let lookup = |_| {
                asked.store(true, Ordering::Relaxed);
                std::future::ready(io::Result::Ok(std::iter::empty::<SocketAddr>()))
            };
            let found = resolve(host, 0, allow_lookup, lookup).await;
            assert_eq!(found, std::slice::from_ref(&ip), "{host}");
            assert!(!asked.load(Ordering::Relaxed), "{host} was looked up");
        }
    }
    assert_eq!(SpvResolver.resolve("1.2.3.4", 1, false).await, [NetAddr::ipv4(IP)]);
    assert!(SpvResolver.resolve("seed.invalid", 1, false).await.is_empty(), "looked up");
}

/// A lookup that never answers is given up after legacy's 5 s, with nothing found; one that
/// answers within it gives at most `max` addresses.
#[tokio::test(start_paused = true)]
async fn lookup_gives_up_after_five_seconds() {
    let start = tokio::time::Instant::now();
    let never = |_| std::future::pending::<io::Result<std::vec::IntoIter<SocketAddr>>>();
    assert!(resolve("seed.example", 0, true, never).await.is_empty());
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    let start = tokio::time::Instant::now();
    let slow = |_| async {
        tokio::time::sleep(Duration::from_millis(4_999)).await;
        io::Result::Ok(vec![SocketAddr::from((IP, 1)), SocketAddr::from((IP2, 1))].into_iter())
    };
    assert_eq!(resolve("seed.example", 1, true, slow).await, [NetAddr::ipv4(IP)]);
    assert_eq!(start.elapsed(), Duration::from_millis(4_999));
}
