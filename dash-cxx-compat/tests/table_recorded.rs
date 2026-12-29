//! Compares the crate with what the probes in `observe/map/` recorded.

use dash_cxx_compat::table::{Buckets, IntMap};

const COUNTS: &str = include_str!("../observe/map/counts.txt");
const GROWTH: &str = include_str!("../observe/map/growth.txt");
const ORDER: &str = include_str!("../observe/map/order.txt");
const KINDS: &str = include_str!("../observe/map/kinds.txt");

fn numbers(text: &str) -> Vec<u64> {
    text.split_whitespace().map(|word| word.parse().unwrap()).collect()
}

/// The lines that start with `kind`, without it; fails if there are fewer than `at_least`.
fn lines<'a>(text: &'a str, kind: &str, at_least: usize) -> Vec<&'a str> {
    let start = format!("{kind} ");
    let found: Vec<_> = text.lines().filter_map(|line| line.strip_prefix(&start)).collect();
    assert!(found.len() >= at_least, "only {} lines of {kind}", found.len());
    found
}

fn reserved(before: Buckets, len: u64, n: u64) -> Buckets {
    let mut buckets = before;
    buckets.reserve(len, n);
    buckets
}

/// Inserts from `len` elements on and compares each change with the recorded `len>count` pairs.
fn check_growth(mut buckets: Buckets, mut len: u64, steps: &str, line: &str) {
    for step in steps.split_whitespace() {
        let (at, count) = step.split_once('>').unwrap();
        let (at, count): (u64, u64) = (at.parse().unwrap(), count.parse().unwrap());
        while len < at {
            let before = buckets;
            buckets.insert(len);
            assert_eq!(buckets, before, "too early at {len}: {line}");
            len += 1;
        }
        buckets.insert(len);
        assert_eq!(buckets.count(), count, "at {len}: {line}");
        len += 1;
    }
}

#[test]
fn every_count() {
    let walk = lines(COUNTS, "walk", 300);
    let mut checked = 0;
    for (kind, at_least) in [("small", 301), ("walk", 300), ("side", 3000), ("random", 2000)] {
        for line in lines(COUNTS, kind, at_least) {
            let [n, rehash, reserve, hint] = numbers(line)[..] else {
                panic!("{line}")
            };
            assert_eq!(Buckets::with_hint(n).count(), hint, "m({n})");
            assert_eq!(reserved(Buckets::default(), 0, n).count(), reserve, "reserve({n})");
            if n > 0 {
                assert_eq!(rehash, hint, "{n}");
            }
            checked += 1;
        }
    }
    assert!(checked > 5000);
    // Between two counts the next one is right: the first and the last n of every gap.
    for pair in walk.windows(2) {
        let (low, high) = (numbers(pair[0])[1], numbers(pair[1])[1]);
        assert_eq!(Buckets::with_hint(low).count(), low);
        assert_eq!(Buckets::with_hint(low + 1).count(), high);
        assert_eq!(Buckets::with_hint(high).count(), high);
    }
    for line in lines(COUNTS, "sweep", 2) {
        assert!(line.ends_with(" odd 0"), "{line}");
    }
    assert_eq!(Buckets::default().count(), 1);
}

#[test]
fn growth_from_an_empty_map() {
    let [line] = lines(GROWTH, "empty", 1)[..] else {
        panic!()
    };
    let (count, steps) = line.split_once(':').unwrap();
    assert_eq!(count, "1");
    assert!(steps.split_whitespace().count() > 20);
    check_growth(Buckets::default(), 0, steps, line);
}

#[test]
fn growth_after_hint_and_reserve() {
    for (kind, at_least) in [("hint", 601), ("reserve", 601)] {
        for line in lines(GROWTH, kind, at_least) {
            let (head, steps) = line.split_once(':').unwrap();
            let [n, count] = numbers(head)[..] else {
                panic!("{line}")
            };
            let buckets = if kind == "hint" {
                Buckets::with_hint(n)
            } else {
                reserved(Buckets::default(), 0, n)
            };
            assert_eq!(buckets.count(), count, "{line}");
            check_growth(buckets, 0, steps, line);
        }
    }
}

#[test]
fn reserve_with_elements() {
    let (mut shrunk, mut grown) = (0, 0);
    for line in lines(GROWTH, "on", 5000) {
        let (head, steps) = line.split_once(':').unwrap();
        let [before, len, n, after] = numbers(head)[..] else {
            panic!("{line}")
        };
        let old = if before == 1 {
            Buckets::default()
        } else {
            Buckets::with_hint(before)
        };
        assert_eq!(old.count(), before);
        let buckets = reserved(old, len, n);
        assert_eq!(buckets.count(), after, "{line}");
        check_growth(buckets, len, steps, line);
        shrunk += u32::from(after < before);
        grown += u32::from(after > before);
    }
    assert!(shrunk > 100 && grown > 100);
}

#[test]
fn growth_after_erase_and_clear() {
    for (kind, clear) in [("erased", false), ("cleared", true)] {
        for line in lines(GROWTH, kind, 201) {
            let (head, steps) = line.split_once(':').unwrap();
            let [len, full, after] = numbers(head)[..] else {
                panic!("{line}")
            };
            let mut map = IntMap::default();
            for key in 0..len as i32 {
                map.insert_new(key, ());
            }
            assert_eq!(map.bucket_count(), full, "{line}");
            if clear {
                map.clear();
            } else {
                (0..len as i32).for_each(|key| assert_eq!(map.remove(key), Some(())));
            }
            assert!(map.is_empty());
            assert_eq!(map.bucket_count(), after, "{line}");
            let buckets = if after == 1 {
                Buckets::default()
            } else {
                Buckets::with_hint(after)
            };
            check_growth(buckets, 0, steps, line);
        }
    }
    assert!(!GROWTH.contains("erase changed"));
}

#[test]
fn growth_of_very_large_counts() {
    for line in lines(GROWTH, "wide", 200) {
        let [before, after] = numbers(line)[..] else {
            panic!("{line}")
        };
        let mut buckets = Buckets::with_hint(before);
        assert_eq!(buckets.count(), before);
        buckets.insert(before - 1);
        assert_eq!(buckets.count(), before, "{line}");
        buckets.insert(before);
        assert_eq!(buckets.count(), after, "{line}");
    }
}

#[test]
fn nothing_hidden_and_no_kind_differs() {
    assert!(lines(GROWTH, "state", 1).iter().all(|line| line.ends_with(" odd 0")));
    let counts: Vec<_> = KINDS.lines().filter_map(|line| line.split_once(" counts ")).collect();
    assert_eq!(counts.len(), 14);
    for (kind, sums) in &counts {
        assert_eq!(sums[..16], counts[0].1[..16], "{kind}");
        assert!(sums.ends_with(": 0"), "{kind}");
        if kind.starts_with("int,") {
            assert_eq!(*sums, counts[0].1, "{kind}");
        }
    }
    assert_eq!(
        lines(KINDS, "known", 6).iter().filter(|line| line.ends_with(": 13 buckets")).count(),
        6
    );
}

#[test]
fn reserve_wraps_at_the_top() {
    for line in lines(KINDS, "huge", 30) {
        let [before, len, n, after] = numbers(line)[..] else {
            panic!("{line}")
        };
        let old = if before == 1 {
            Buckets::default()
        } else {
            Buckets::with_hint(before)
        };
        assert_eq!(reserved(old, len, n).count(), after, "{line}");
    }
}

/// Reads `[count: key key ...]`.
fn state(text: &str) -> (u64, Vec<i32>) {
    let (count, keys) = text.trim().trim_matches(['[', ']']).split_once(':').unwrap();
    (count.parse().unwrap(), keys.split_whitespace().map(|key| key.parse().unwrap()).collect())
}

fn state_of(map: &IntMap<i32>) -> (u64, Vec<i32>) {
    assert_eq!(map.iter().count(), map.len());
    (map.bucket_count(), map.iter().map(|(key, _)| key).collect())
}

#[test]
fn order_of_the_scripts_by_hand() {
    let mut map = IntMap::default();
    let mut steps = 0;
    for line in ORDER.lines().filter(|line| line.starts_with("hand ") || line.starts_with("  ")) {
        let (step, after) = line.split_once(" [").unwrap();
        if let Some(hint) = step.strip_prefix("hand ") {
            map = IntMap::with_hint(hint.parse().unwrap());
        } else {
            let (kind, number) = step.trim().split_at(1);
            let number: i32 = number.parse().unwrap();
            match kind {
                "+" => map.insert_new(number, number),
                "-" => assert_eq!(map.remove(number), Some(number)),
                "r" => map.reserve(number as u64),
                _ => panic!("{line}"),
            }
        }
        assert_eq!(state_of(&map), state(after), "{line}");
        steps += 1;
    }
    assert!(steps > 50);
}

#[test]
fn order_of_the_random_steps() {
    let mut map = IntMap::default();
    let mut steps = 0;
    for line in ORDER.lines() {
        let Some((kind, rest)) = line.split_once(' ') else {
            continue;
        };
        if !["insert", "erase", "reserve", "clear"].contains(&kind) {
            continue;
        }
        let parts: Vec<_> = rest.split('[').collect();
        let [key, before, after] = parts[..] else {
            panic!("{line}")
        };
        let key: i32 = key.trim().parse().unwrap();
        let (before, reserve_zero) = match before.split_once("=reserve0") {
            Some((before, _)) => (before, true),
            None => (before, false),
        };
        let (count, keys) = state(before);
        if state_of(&map) != (count, keys.clone()) {
            assert!(keys.is_empty(), "only a new script starts afresh: {line}");
            map = IntMap::with_hint(if count == 1 {
                0
            } else {
                count
            });
        }
        match kind {
            "insert" => map.insert_new(key, key),
            "erase" => assert_eq!(map.remove(key), Some(key)),
            "reserve" => map.reserve(key as u64),
            _ if reserve_zero => map.reserve(0),
            _ => map.clear(),
        }
        assert_eq!(state_of(&map), state(after), "{line}");
        steps += 1;
    }
    assert!(steps > 2000);
}

#[test]
fn buckets_of_negative_keys() {
    for line in lines(ORDER, "bucket", 7) {
        let words: Vec<_> = line.split([' ', ',']).filter(|word| !word.is_empty()).collect();
        let [key, bucket, "of", count, "hash", hash] = words[..] else {
            panic!("{line}")
        };
        let key: i32 = key.parse().unwrap();
        assert_eq!((i64::from(key) as u64).to_string(), hash);
        let index = Buckets::with_hint(count.parse().unwrap()).index(hash.parse().unwrap());
        assert_eq!(index.to_string(), bucket, "{line}");
    }
}
