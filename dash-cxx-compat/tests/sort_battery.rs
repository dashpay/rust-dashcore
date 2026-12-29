//! Compares `sort_by` with checksums that compiled C++ programs wrote (`observe/sort/golden.cpp`).

use dash_cxx_compat::sort::sort_by;

fn mix(z: u64) -> u64 {
    let z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let r = mix(self.0);
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        r
    }
}

#[derive(Default)]
struct Sum(u64);

impl Sum {
    fn add(&mut self, word: u64) {
        self.0 = mix(self.0.wrapping_add(word));
    }
}

#[derive(Default)]
struct Totals {
    keys: Sum,
    comparisons: Sum,
    order: Sum,
    count: u64,
}

impl Totals {
    fn run(&mut self, keys: &[u64]) {
        let mut v: Vec<(u64, u64)> = keys.iter().copied().zip(0..).collect();
        keys.iter().for_each(|&k| self.keys.add(k));
        sort_by(&mut v, |a, b| {
            self.count += 1;
            self.comparisons.add(a.1);
            self.comparisons.add(b.1);
            a.0 < b.0
        });
        v.iter().for_each(|e| self.order.add(e.1));
    }
}

fn shaped(n: u64, shape: u64, div: u64) -> Vec<u64> {
    let key = |i: u64| match shape {
        0 => i,
        1 => n - i,
        2 => i.min(n - i),
        _ => n - i.min(n - i),
    };
    (0..n).map(|i| key(i) / div).collect()
}

fn adversary(n: u64, side: u64, ties: bool, cap: u64, kinds: u64, rng: &mut Rng) -> Vec<u64> {
    let mut val: Vec<u64> = (0..n).map(|_| 2 * n + rng.next() % kinds).collect();
    let mut open = vec![true; val.len()];
    let mut ids: Vec<usize> = (0..val.len()).collect();
    let (mut low, mut high, mut made, mut target) = (0, 4 * n, 0, usize::MAX);
    sort_by(&mut ids, |&x, &y| {
        if open[x] && open[y] && made < cap {
            let t = if x == target {
                x
            } else {
                y
            };
            let coin = rng.next();
            let same = ties && coin & 2 != 0;
            if side == 1 || (side == 2 && coin & 1 != 0) {
                high -= u64::from(!same || high == 4 * n);
                val[t] = high;
            } else {
                low += u64::from(!same || low == 0);
                val[t] = low - 1;
            }
            open[t] = false;
            made += 1;
        }
        if open[x] {
            target = x;
        } else if open[y] {
            target = y;
        }
        val[x] < val[y]
    });
    val
}

fn totals(name: &str, [n, a, b, _, seed, inputs]: [u64; 6]) -> Totals {
    let mut rng = Rng(seed);
    let mut t = Totals::default();
    for input in 0..inputs {
        let keys = match name {
            "random" => (0..n).map(|_| rng.next() % a).collect(),
            "shaped" => shaped(n, a, b),
            "all" => (0..n)
                .scan(input, |rest, _| {
                    let key = *rest % a;
                    *rest /= a;
                    Some(key)
                })
                .collect(),
            "adversary" => {
                let cap = if b < 2 {
                    u64::MAX
                } else {
                    4 * u64::from(n.ilog2()) + 1
                };
                let kinds = [1, 1, 1, 3, 5][b as usize];
                adversary(n, a, b == 1 || b == 4, cap, kinds, &mut rng)
            }
            _ => panic!("unknown line {name}"),
        };
        t.run(&keys);
    }
    t
}

fn check(golden: &str, lines: usize) {
    check_part(golden, lines, 0, 1);
}

fn check_part(golden: &str, lines: usize, part: usize, parts: usize) {
    assert_eq!(golden.lines().count(), lines);
    for line in golden.lines().skip(part).step_by(parts) {
        let f: Vec<&str> = line.split(' ').collect();
        let numbers: [u64; 6] = std::array::from_fn(|i| f[i + 1].parse().unwrap());
        let t = totals(f[0], numbers);
        let hex = |s: &Sum| format!("{:016x}", s.0);
        assert_eq!(hex(&t.order), f[10], "final order: {line}");
        assert_eq!(hex(&t.keys), f[7], "keys: {line}");
        assert_eq!(t.count.to_string(), f[8], "number of comparisons: {line}");
        assert_eq!(hex(&t.comparisons), f[9], "comparisons: {line}");
    }
}

#[test]
fn random_keys() {
    check(include_str!("golden/random.txt"), 1070);
}

#[test]
fn shaped_keys() {
    check(include_str!("golden/shaped.txt"), 2568);
}

#[test]
fn all_orders_of_few_keys() {
    check(include_str!("golden/all.txt"), 7);
}

#[test]
fn keys_that_reach_the_fallback_1_of_4() {
    check_part(include_str!("golden/adversary.txt"), 2955, 0, 4);
}

#[test]
fn keys_that_reach_the_fallback_2_of_4() {
    check_part(include_str!("golden/adversary.txt"), 2955, 1, 4);
}

#[test]
fn keys_that_reach_the_fallback_3_of_4() {
    check_part(include_str!("golden/adversary.txt"), 2955, 2, 4);
}

#[test]
fn keys_that_reach_the_fallback_4_of_4() {
    check_part(include_str!("golden/adversary.txt"), 2955, 3, 4);
}
