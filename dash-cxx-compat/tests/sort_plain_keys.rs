//! Inputs written out as plain keys, with the order C++ leaves them in: 17 that reach the fallback,
//! then for each length from 17 to 33 one that takes the most cuts to get there.

use dash_cxx_compat::sort::sort_by;

fn numbers(s: &str) -> Vec<usize> {
    s.split(' ').map(|x| x.parse().unwrap()).collect()
}

#[test]
fn final_order_and_number_of_comparisons() {
    let golden = include_str!("golden/plain_keys.txt");
    assert_eq!(golden.lines().count(), 34);
    for line in golden.lines() {
        let fields: Vec<&str> = line.split('|').collect();
        let keys = numbers(fields[0]);
        let mut order: Vec<usize> = (0..keys.len()).collect();
        let mut comparisons = 0;
        sort_by(&mut order, |&a, &b| {
            comparisons += 1;
            keys[a] < keys[b]
        });
        assert_eq!(order, numbers(fields[1]), "{line}");
        assert_eq!(comparisons.to_string(), fields[2], "{line}");
    }
}
