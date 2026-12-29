//! Plays the scripts of `observe/map/uses.cpp` and compares the checksums that the C++ map gave.
//!
//! The checksum is that of `table_replay.rs`.

use dash_cxx_compat::table::{Buckets, IntMap};

const RECORDED: &str = include_str!("../observe/map/uses.txt");

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
}

fn sum(map: &IntMap<u64>) -> u32 {
    let mut h = 0u64;
    let mut mix = |w: u64| {
        h = (h ^ w).wrapping_mul(0x9E3779B97F4A7C15);
        h ^= h >> 32;
    };
    mix(map.bucket_count());
    mix(map.len() as u64);
    for (key, &value) in map.iter() {
        mix(u64::from(key as u32));
        mix(value);
    }
    h as u32
}

fn set(map: &mut IntMap<u64>, key: i32, value: u64) {
    match map.get_mut(key) {
        Some(slot) => *slot = value,
        None => map.insert_new(key, value),
    }
}

fn insert_if_new(map: &mut IntMap<u64>, key: i32, value: u64) {
    if !map.contains(key) {
        map.insert_new(key, value);
    }
}

fn play(seed: u64, ops: u64) -> Vec<String> {
    let mut r = Rng(seed);
    let mut map: IntMap<u64> = IntMap::default();
    let mut stamp = 0u64;
    let mut out = Vec::new();
    for op_number in 1..=ops {
        let count = map.bucket_count();
        let shape = r.below(4);
        let key: i32 = match shape {
            0 => r.below(60) as i32 - 30,
            1 => {
                let a = (r.below(9) * count) as u32;
                let b = r.below(2) as u32;
                (a.wrapping_add(b) as i32).wrapping_sub((4 * count) as i32)
            }
            2 => -(r.below(2000) as i32) - 1,
            _ => r.next() as u32 as i32,
        };
        let op = r.below(100);
        if op < 40 {
            stamp += 1;
            set(&mut map, key, stamp);
        } else if op < 50 {
            for k in 0..3 {
                stamp += 1;
                insert_if_new(&mut map, key.wrapping_add(k * count as i32), stamp);
            }
        } else if op < 75 {
            map.remove(key);
        } else if op < 82 {
            let modulus = 2 + r.below(5);
            let rest = r.below(modulus);
            let ids: Vec<i32> = map
                .iter()
                .map(|(key, _)| key)
                .filter(|&key| u64::from(key as u32) % modulus == rest)
                .collect();
            for id in ids {
                map.remove(id);
            }
        } else if op < 84 {
            map.clear();
        } else if op < 92 {
            let n = if r.below(3) == 0 {
                r.below(4)
            } else {
                r.below(3 * map.len() as u64 + 40)
            };
            map.reserve(n);
        } else if op < 96 {
            let mut saved: Vec<(i32, u64)> = map.iter().map(|(k, &v)| (k, v)).collect();
            if r.below(2) != 0 {
                let half = saved[..saved.len() / 2].to_vec();
                saved.extend(half);
            }
            map.clear();
            for (k, v) in saved {
                insert_if_new(&mut map, k, v);
            }
        } else if op < 99 {
            let saved: Vec<(i32, u64)> = map.iter().map(|(k, &v)| (k, v)).collect();
            map = IntMap::default();
            for (k, v) in saved {
                insert_if_new(&mut map, k, v);
            }
        } else {
            map = IntMap::with_hint(if r.below(2) != 0 {
                0
            } else {
                r.below(100)
            });
        }
        if op_number % 100 == 0 {
            out.push(format!("script {seed} {op_number} {:08x}", sum(&map)));
        }
    }
    out
}

#[test]
fn hints_erasing_while_walking_and_reading_back() {
    for seed in 1..=3 {
        let prefix = format!("script {seed} ");
        let recorded: Vec<&str> = RECORDED.lines().filter(|l| l.starts_with(&prefix)).collect();
        assert_eq!(recorded.len(), 1000);
        for (ours, theirs) in play(seed, 100_000).iter().zip(recorded) {
            assert_eq!(ours, theirs);
        }
    }
}

#[test]
fn enum_and_unsigned_keys() {
    let mut enums = 0;
    for line in RECORDED.lines().filter(|l| l.starts_with("enum ")) {
        let words: Vec<&str> = line.split(' ').collect();
        let (key, count): (i64, u64) = (words[1].parse().unwrap(), words[5].parse().unwrap());
        assert_eq!(words[7], (key as u64).to_string());
        let buckets = Buckets::with_hint(1000);
        assert_eq!(buckets.count(), count);
        assert_eq!(words[3], buckets.index(key as u64).to_string());
        enums += 1;
    }
    assert_eq!(enums, 8);
    assert!(RECORDED.contains("u64 checked 266565 odd 0\n"));
    assert!(RECORDED.contains("known key, insert with hint: 13 buckets, returned key 5\n"));
}
