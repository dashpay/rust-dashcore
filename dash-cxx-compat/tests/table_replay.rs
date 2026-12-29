//! Plays the scripts of `observe/map/replay.cpp` and compares the checksums that the C++ map gave.
//!
//! The checksum of a state starts at 0 and takes in these words: the bucket count, the number of
//! elements, then for each element in order its key (as an unsigned 32-bit number) and its value.
//! For each word it is xored with the word, multiplied by 0x9E3779B97F4A7C15 (modulo 2^64), and
//! xored with itself shifted right by 32. The low 32 bits are recorded, after every 100 operations.

use dash_cxx_compat::table::IntMap;

const RECORDED: &str = include_str!("../observe/map/replay.txt");

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn draw_key(random: &mut Random, seed: u64) -> i32 {
    match seed % 5 {
        shape @ 0..3 => {
            let range = [40, 600, 20000][shape as usize];
            random.below(2 * range) as i32 - range as i32
        }
        3 => {
            let high = (random.next() as u32) << 1;
            (high ^ random.next() as u32) as i32
        }
        _ => {
            let step = [13, 29, 59, 127, 257, 541, 1109][(seed / 5 % 7) as usize];
            let key = (random.below(400) as i32 - 200) * step;
            key + random.below(3) as i32
        }
    }
}

fn checksum(map: &IntMap<u64>) -> u32 {
    let mut sum = 0u64;
    let mut mix = |word: u64| {
        sum = (sum ^ word).wrapping_mul(0x9E3779B97F4A7C15);
        sum ^= sum >> 32;
    };
    mix(map.bucket_count());
    mix(map.len() as u64);
    for (key, &value) in map.iter() {
        mix(u64::from(key as u32));
        mix(value);
    }
    sum as u32
}

fn play(seed: u64, recorded: &[&str]) {
    let mut random = Random(seed);
    random.next();
    let mut map = IntMap::default();
    let mut live = Vec::new();
    let phase_length = if seed % 2 == 1 {
        1000
    } else {
        5000
    };
    let rarity = if seed.is_multiple_of(4) {
        40000
    } else {
        2000
    };
    let mut percent = 80;
    let mut op = 0;
    while op < 20000 {
        if op % phase_length == 0 {
            percent = [90, 70, 50, 15][random.below(4) as usize];
        }
        match random.below(rarity) {
            0 => {
                map.clear();
                live.clear();
            }
            1 | 2 => map.reserve(random.below(5000)),
            3 => {
                map = IntMap::with_hint(random.below(3000));
                live.clear();
            }
            _ => {
                let mut insert = live.is_empty() || random.below(100) < percent;
                if insert {
                    let key = draw_key(&mut random, seed);
                    if !map.contains(key) {
                        map.insert_new(key, op);
                        live.push(key);
                    } else if random.below(4) == 0 {
                        insert = false;
                    } else {
                        continue;
                    }
                }
                if !insert {
                    let at = random.below(live.len() as u64) as usize;
                    assert!(map.remove(live.swap_remove(at)).is_some());
                }
            }
        }
        op += 1;
        if op % 100 == 0 {
            let expected = recorded[(op / 100 - 1) as usize];
            assert_eq!(format!("{:08x}", checksum(&map)), expected, "seed {seed}, operation {op}");
        }
    }
}

fn play_all(seeds: std::ops::RangeInclusive<u64>) {
    let mut left = seeds.clone().count();
    for line in RECORDED.lines().filter(|line| !line.starts_with('#')) {
        let mut words = line.split(' ');
        let seed = words.next().unwrap().parse().unwrap();
        if seeds.contains(&seed) {
            let recorded: Vec<_> = words.collect();
            assert_eq!(recorded.len(), 200);
            play(seed, &recorded);
            left -= 1;
        }
    }
    assert_eq!(left, 0);
}

#[test]
fn seeds_1_to_50() {
    play_all(1..=50);
}

#[test]
fn seeds_51_to_100() {
    play_all(51..=100);
}

#[test]
fn seeds_101_to_150() {
    play_all(101..=150);
}

#[test]
fn seeds_151_to_200() {
    play_all(151..=200);
}
