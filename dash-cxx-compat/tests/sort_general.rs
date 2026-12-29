//! What holds for every input, and comparisons that are no strict weak ordering.

use std::panic::{AssertUnwindSafe, catch_unwind};

use dash_cxx_compat::sort::sort_by;

struct NoClone(u32);

fn numbers(seed: u32, n: usize) -> Vec<u32> {
    let mut x = seed;
    std::iter::repeat_with(|| {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        x >> 16
    })
    .take(n)
    .collect()
}

#[test]
fn sorts_and_keeps_every_element() {
    for n in 0..300 {
        for kinds in [1, 2, 7, 60_000] {
            let mut want: Vec<u32> = numbers(n as u32, n).iter().map(|x| x % kinds).collect();
            let mut v: Vec<NoClone> = want.iter().map(|&x| NoClone(x)).collect();
            sort_by(&mut v, |a, b| a.0 < b.0);
            want.sort_unstable();
            assert!(v.iter().map(|x| x.0).eq(want));
        }
    }
}

#[test]
fn a_bad_comparison_ends_and_loses_nothing() {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut odd = Vec::new();
    for n in [2, 16, 17, 40, 1000, 5000] {
        for kind in 0..5 {
            let mut v: Vec<u32> = (0..n).collect();
            let mut calls = 0u64;
            let mut coins = numbers(kind, 4096).into_iter().cycle();
            let _ = catch_unwind(AssertUnwindSafe(|| {
                sort_by(&mut v, |a, b| {
                    calls += 1;
                    match kind {
                        0 => true,
                        1 => a <= b,
                        2 => a != b,
                        3 => (b + n - a) % n < n / 2,
                        _ => coins.next().unwrap() > 32_767,
                    }
                });
            }));
            let bound = u64::from(n) * u64::from(n) + 100;
            v.sort_unstable();
            if calls > bound || !v.into_iter().eq(0..n) {
                odd.push((n, kind, calls));
            }
        }
    }
    std::panic::set_hook(hook);
    assert_eq!(odd, [], "(n, kind, comparisons)");
}
