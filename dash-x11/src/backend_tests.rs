//! The check every backend's unit test runs: its functions against the portable ones.

extern crate std;

use crate::Use;

/// SplitMix64.
fn inputs(seed: u64, n: usize) -> impl Iterator<Item = [u8; 64]> {
    let mut s = seed;
    (0..n).map(move |_| {
        core::array::from_fn::<u8, 64, _>(|_| {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) as u8
        })
    })
}

type Fn64 = unsafe fn(&[u8; 64]) -> [u8; 64];

/// A name, what the function needs, the function and its portable twin.
pub(crate) type Backend = (&'static str, Use, Fn64, Fn64);

/// `DASH_X11_BACKEND_CASES`, default 20000.
fn cases() -> usize {
    std::env::var("DASH_X11_BACKEND_CASES").map_or(20_000, |v| v.parse().unwrap())
}

/// Compares the `backends` a CPU with the features `has` can run, or of those the ones whose name
/// starts with `DASH_X11_BACKEND`.
pub(crate) fn match_portable(has: Use, backends: &[Backend]) {
    let only = std::env::var("DASH_X11_BACKEND").ok();
    for &(name, need, fast, slow) in backends {
        if !has.contains(need) || only.as_deref().is_some_and(|o| !name.starts_with(o)) {
            continue;
        }
        for (i, input) in inputs(name.len() as u64, cases()).enumerate() {
            // SAFETY: the CPU has the features `fast` needs.
            assert_eq!(unsafe { fast(&input) }, unsafe { slow(&input) }, "{name} case {i}");
        }
    }
}
