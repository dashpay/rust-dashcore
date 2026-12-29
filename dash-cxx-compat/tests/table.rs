//! `IntMap` as a map: values, sizes and large maps, without the C++ side.

use dash_cxx_compat::table::{Buckets, IntMap};
use std::collections::HashMap;

#[test]
fn agrees_with_a_plain_map() {
    let mut map = IntMap::default();
    let mut plain = HashMap::new();
    let mut x = 1u64;
    for step in 0..30_000u64 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let key = (x >> 40) as i32 % 500 - 250;
        match (x >> 34) % 8 {
            0..=2 if !plain.contains_key(&key) => {
                map.insert_new(key, step.to_string());
                plain.insert(key, step.to_string());
            }
            3 | 4 => assert_eq!(map.remove(key), plain.remove(&key)),
            5 => {
                if let Some(value) = map.get_mut(key) {
                    value.push('!');
                    plain.get_mut(&key).unwrap().push('!');
                }
            }
            6 if step % 500 == 0 => {
                map.clear();
                plain.clear();
            }
            7 if step % 50 == 0 => map.reserve((x >> 34) % 700),
            _ => {}
        }
        assert_eq!(map.get(key), plain.get(&key));
        assert_eq!(map.contains(key), plain.contains_key(&key));
        assert_eq!((map.len(), map.is_empty()), (plain.len(), plain.is_empty()));
        if step % 100 == 0 {
            assert_eq!(map.iter().count(), plain.len());
            assert!(map.iter().all(|(key, value)| plain.get(&key) == Some(value)));
        }
    }
}

#[test]
fn fills_and_empties_a_large_map() {
    let keys = || (0..100_000i32).map(|n| n.wrapping_mul(1_000_003));
    let mut map = IntMap::default();
    for round in 0..3 {
        keys().for_each(|key| map.insert_new(key, round));
        assert_eq!((map.len(), map.bucket_count()), (100_000, 172_933));
        assert_eq!(map.iter().count(), 100_000);
        keys().for_each(|key| assert_eq!(map.remove(key), Some(round)));
        assert!(map.is_empty() && map.iter().next().is_none());
    }
}

#[test]
fn the_extreme_keys() {
    let mut map = IntMap::default();
    for key in [i32::MIN, -1, 0, 1, i32::MAX] {
        map.insert_new(key, i64::from(key));
    }
    for key in [i32::MIN, -1, 0, 1, i32::MAX] {
        assert_eq!(map.get(key), Some(&i64::from(key)));
    }
    assert_eq!(map.get(2), None);
}

#[test]
#[should_panic(expected = "key 7 is in the map already")]
fn refuses_a_known_key() {
    let mut map = IntMap::default();
    map.insert_new(7, ());
    map.insert_new(7, ());
}

#[test]
fn saturates() {
    let largest = Buckets::with_hint(u64::MAX);
    let mut buckets = largest;
    buckets.insert(u64::MAX);
    assert_eq!(buckets, largest);
    buckets.reserve(u64::MAX, 0);
    assert_eq!(buckets, largest);
    assert_eq!(largest.index(u64::MAX), u64::MAX - largest.count());
}
