//! Read-only readers for a Dash Core datadir (A1 §2.21).
//!
//! This first slice covers what the ST1 storage bake-off needs:
//! - [`blockfiles`]: `blk?????.dat` / `rev?????.dat` record scanning with Core's `-reindex`
//!   semantics, a header index over the block files, and the best chain to an anchor hash;
//! - [`tx`]: a zero-copy block and transaction reader (Core's wire layout, DIP2 payloads);
//! - [`chainstate`], [`block_tree`] and [`evo_rows`]: every row of Core's coins, block index and
//!   evo databases, for the fast import (CH6b), with [`source_report`]'s evidence to check them
//!   against;
//! - [`coin`]: Core's `Coin` serialization (amount and script compression) and `CBlockUndo`;
//! - `evodb`: masternode lists rebuilt from Core's evodb rows, as `GetListForBlock` does;
//! - [`netstate`]: detection and parsing of Core's net-state files (`peers.dat`, `anchors.dat`,
//!   `banlist.json`, `mempool.dat`, `fee_estimates.dat`, `settings.json`);
//! - [`trace`]: the UTXO churn trace format and its [`extract`](trace::extract)or, which replays
//!   the chain against an in-memory UTXO set and checks every spent coin against Core's undo data;
//! - `wallet`: Core's wallets, the SQLite files and `dumpwallet`'s text (the `wallet` feature);
//! - [`regtest_import`]: regtest's in-place import, which moves a Core network directory's
//!   databases into a backup so the node reindexes from Core's block files.
//!
//! Everything here except [`regtest_import`] only reads the source datadir.

pub mod block_tree;
pub mod blockfiles;
pub mod chainstate;
pub mod coin;
pub mod config;
pub mod datadir_import;
mod error;
pub mod evo_rows;
#[cfg(feature = "full")]
pub mod evodb;
pub mod keys;
pub mod leveldb;
pub mod netstate;
pub mod regtest_import;
pub mod source;
pub mod source_report;
#[cfg(unix)]
#[path = "sys/unix.rs"]
mod sys;
#[cfg(windows)]
#[path = "sys/windows.rs"]
mod sys;
pub mod trace;
pub mod tx;
#[cfg(feature = "wallet")]
pub mod wallet;

pub use error::{Error, Result};

/// A 32-byte hash in internal (little-endian) byte order.
pub type Hash256 = [u8; 32];

/// The display (RPC) form of a hash: byte-reversed hex.
pub fn hash_to_hex(hash: &Hash256) -> String {
    hash.iter().rev().map(|b| format!("{b:02x}")).collect()
}

/// Parses the display (RPC) form of a hash.
pub fn hash_from_hex(hex: &str) -> Option<Hash256> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().rev().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_hex_round_trip() {
        // Dash mainnet genesis.
        let hex = "00000ffd590b1485b3caadc19b22e6379c733355108f107a430458cdf3407ab6";
        let hash = hash_from_hex(hex).unwrap();
        assert_eq!(hash[31], 0x00);
        assert_eq!(hash[0], 0xb6);
        assert_eq!(hash_to_hex(&hash), hex);
        assert_eq!(hash_from_hex("00"), None);
    }
}
