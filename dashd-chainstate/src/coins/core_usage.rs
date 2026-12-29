//! Core's `CCoinsViewCache::DynamicMemoryUsage` (`coins.cpp:40-42` at v24.0.7), computed by formula
//! from a cache's coins: the figure VerifyDB's level-3 gate compares with the coins share
//! (AD-CH5-1). The figures are those of the reference platform, x86_64 with libstdc++, on every
//! platform rdashd runs on, as [`crate::reorg::memusage`]'s are.

use dash_cxx_compat::table::Buckets;

use super::packed::decode_trusted;
use crate::reorg::memusage::{malloc_usage, script_usage};

/// The bytes `PoolResource` allocates at a time (`support/allocators/pool.h:187`).
pub(crate) const POOL_CHUNK_BYTES: usize = 262_144;

/// One node of `CCoinsMap`: a pointer, the outpoint (36 bytes, padded to 40) and the entry, a
/// 48-byte `Coin` and its flags. The hasher is `noexcept`, so libstdc++ keeps no hash code in it.
const NODE_BYTES: usize = 104;

/// The nodes one chunk holds. The map's own bucket array never moves this: only its first, of 13
/// buckets, is small enough for the pool, and the 14th coin gives its place back.
const NODES_PER_CHUNK: usize = POOL_CHUNK_BYTES / NODE_BYTES;

/// `DynamicUsage` of a `CCoinsMap` that had `entries` coins at its fullest (`memusage.h:186-203`):
/// its pool's chunks, a `std::list` node of three pointers for each, and its buckets. The first
/// chunk is there from the start.
pub(crate) fn map_usage(entries: usize) -> u64 {
    let chunks = entries.div_ceil(NODES_PER_CHUNK).max(1);
    let mut buckets = Buckets::default();
    if entries > 0 {
        buckets.insert(0);
    }
    while buckets.count() < entries as u64 {
        buckets.insert(buckets.count());
    }
    let chunk = malloc_usage(POOL_CHUNK_BYTES) + malloc_usage(3 * 8);
    (chunk * chunks + malloc_usage(8 * buckets.count() as usize)) as u64
}

/// `Coin::DynamicMemoryUsage` (`coins.h:84-86`) of a cached coin: its script's heap part, 0 for a
/// spent coin, which has no bytes here and an empty script in Core.
pub(crate) fn coin_usage(coin: &[u8]) -> u64 {
    if coin.is_empty() {
        return 0;
    }
    let script = decode_trusted(coin).script_pubkey();
    let len = match script.as_special() {
        // `ScriptCompression::GetSpecialScriptSize`'s forms, expanded: P2PKH, P2SH, P2PK.
        Some((0, _)) => 25,
        Some((1, _)) => 23,
        Some((2 | 3, _)) => 35,
        // A key off the curve would expand to nothing; `CompressScript` never writes one.
        Some(_) => 67,
        None => script.as_script().map_or(0, <[u8]>::len),
    };
    script_usage(len) as u64
}

#[cfg(test)]
mod tests {
    use dash_consensus::primitives::TxOut;

    use super::*;
    use crate::coins::PackedCoin;

    /// The entry counts at which Core's figure steps, printed by a program that fills v24.0.7's
    /// `CCoinsMap` with one coin at a time (GCC 15.2.0, x86_64), and the figure at each.
    const STEPS: [(usize, u64); 22] = [
        (0, 262_240),
        (1, 262_336),
        (14, 262_464),
        (30, 262_704),
        (60, 263_248),
        (128, 264_288),
        (258, 266_560),
        (542, 271_104),
        (1_110, 281_088),
        (2_358, 302_928),
        (2_521, 565_136),
        (5_041, 827_344),
        (5_088, 868_832),
        (7_561, 1_131_040),
        (10_081, 1_393_248),
        (10_274, 1_477_088),
        (12_601, 1_739_296),
        (15_121, 2_001_504),
        (17_641, 2_263_712),
        (20_161, 2_525_920),
        (20_754, 2_696_240),
        (22_681, 2_958_448),
    ];

    #[test]
    fn the_map_s_figure_steps_where_core_s_does() {
        for (i, &(at, figure)) in STEPS.iter().enumerate() {
            assert_eq!(map_usage(at), figure, "{at}");
            if let Some(&(next, _)) = STEPS.get(i + 1) {
                assert_eq!(map_usage(next - 1), figure, "{}", next - 1);
            }
        }
    }

    #[test]
    fn a_coin_s_figure_is_its_script_s_heap_part() {
        // The generator, a point on the curve: `CompressScript` leaves any other key raw.
        let generator = [
            "79be667ef9dcbbac55a06295ce870b07",
            "029bfcdb2dce28d959f2815b16f81798",
            "483ada7726a3c4655da4fbfc0e1108a8",
            "fd17b448a68554199c47d08ffb10d4b8",
        ]
        .concat();
        let point: Vec<u8> = (0..64)
            .map(|i| u8::from_str_radix(&generator[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let p2pkh = [&[0x76, 0xa9, 20][..], &[1; 20], &[0x88, 0xac]].concat();
        let p2sh = [&[0xa9, 20][..], &[2; 20], &[0x87]].concat();
        let p2pk = [&[33, 0x02][..], &point[..32], &[0xac]].concat();
        let p2pk_full = [&[65, 0x04][..], &point, &[0xac]].concat();
        for (script, figure) in [
            (vec![], 0),
            (p2pkh, 0),
            (p2sh, 0),
            (vec![0x51; 28], 0),
            (vec![0x51; 29], 48),
            (p2pk, 64),
            (p2pk_full, 96),
            (vec![0x51; 105], 128),
            (vec![0x51; 520], 544),
        ] {
            let out = TxOut::from_duffs(1, script.clone().into());
            let coin = PackedCoin::from_output(&out, 1, false).unwrap();
            assert_eq!(coin_usage(coin.as_bytes()), figure, "{} bytes", script.len());
        }
        assert_eq!(coin_usage(&[]), 0, "a spent coin");
    }
}
