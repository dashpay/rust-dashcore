//! No input of 17 to 28 elements reaches the fallback (M6).
//!
//! A cut takes at least one element off the longer part, and no two cuts in a row take off just
//! one each. So 8 cuts take off at least 12, and of 28 elements at most 16 are left. The inputs of
//! 29 in `golden/plain_keys.txt` reach the fallback.
//!
//! The sort only compares, so the search walks the tree of answers. An answer is allowed if the
//! answers so far can still come from keys: `a < b` adds a strict edge, "not a < b" adds
//! `b <= a`, and a set of answers comes from keys exactly when no cycle has a strict edge.

use dash_cxx_compat::sort::sort_by;

#[derive(Clone)]
struct Graph {
    /// `le[i]` bit j: `i <= j` follows. `lt[i]` bit j: `i < j` follows.
    le: Vec<u64>,
    lt: Vec<u64>,
}

impl Graph {
    fn new(n: usize) -> Self {
        Self {
            le: (0..n).map(|i| 1u64 << i).collect(),
            lt: vec![0; n],
        }
    }

    fn can_less(&self, a: usize, b: usize) -> bool {
        self.le[b] >> a & 1 == 0
    }

    fn can_not_less(&self, a: usize, b: usize) -> bool {
        self.lt[a] >> b & 1 == 0
    }

    /// Adds `a <= b`, or `a < b` if `strict`.
    fn add(&mut self, a: usize, b: usize, strict: bool) {
        let (le_b, lt_b) = (self.le[b], self.lt[b]);
        for i in 0..self.le.len() {
            if self.le[i] >> a & 1 == 1 {
                let s = strict || self.lt[i] >> a & 1 == 1;
                self.le[i] |= le_b;
                self.lt[i] |= lt_b
                    | if s {
                        le_b
                    } else {
                        0
                    };
            }
        }
    }
}

struct Walk {
    /// (answer, the other answer is still to be tried)
    decisions: Vec<(bool, bool)>,
    at: usize,
    graph: Graph,
    dead: bool,
    reached: bool,
    short: usize,
    /// Off for the comparison with the crate's sort: nothing is cut short.
    prune: bool,
    asked: Vec<(usize, usize)>,
}

impl Walk {
    fn less(&mut self, a: usize, b: usize) -> bool {
        self.asked.push((a, b));
        let answer = if self.at < self.decisions.len() {
            self.decisions[self.at].0
        } else {
            let (yes, no) = (a != b && self.graph.can_less(a, b), self.graph.can_not_less(a, b));
            assert!(yes || no);
            let answer = !no;
            self.decisions.push((answer, yes && no && !self.dead));
            answer
        };
        self.at += 1;
        if self.prune {
            let (low, high) = if answer {
                (a, b)
            } else {
                (b, a)
            };
            self.graph.add(low, high, answer);
        }
        answer
    }

    /// A part must have this length after the current round to be longer than `short` at the end:
    /// each round takes off an element or more.
    fn need(&self, rounds_after: u32) -> usize {
        if self.prune {
            self.short + 1 + rounds_after as usize
        } else {
            0
        }
    }
}

fn split(mut v: &mut [usize], mut rounds: u32, w: &mut Walk) {
    while v.len() > w.short && !w.dead {
        if rounds == 0 {
            w.reached = true;
            w.dead = true;
            return;
        }
        if v.len() < w.need(rounds) {
            w.dead = true;
            return;
        }
        rounds -= 1;
        if v.len() - 1 < w.need(rounds) {
            w.dead = true;
            return;
        }
        let pivot = choose_pivot(v, w);
        v.swap(0, pivot);
        let cut = partition(v, rounds, w);
        if w.dead {
            return;
        }
        let (left, right) = v.split_at_mut(cut);
        split(right, rounds, w);
        v = left;
    }
}

fn choose_pivot(v: &[usize], w: &mut Walk) -> usize {
    let (second, centre, last) = (1, v.len() / 2, v.len() - 1);
    let (low, high) = if w.less(v[second], v[centre]) {
        (second, centre)
    } else {
        (centre, second)
    };
    if w.less(v[high], v[last]) {
        high
    } else if w.less(v[low], v[last]) {
        last
    } else {
        low
    }
}

fn partition(v: &mut [usize], rounds_after: u32, w: &mut Walk) -> usize {
    let need = w.need(rounds_after);
    let (mut left, mut right) = (1, v.len() - 1);
    loop {
        while w.less(v[left], v[0]) {
            left += 1;
        }
        // The cut is at `left` or later.
        if v.len() - left < need && v.len() - 1 < need {
            w.dead = true;
            return 1;
        }
        while w.less(v[0], v[right]) {
            right -= 1;
        }
        if left >= right {
            if left < need && v.len() - left < need {
                w.dead = true;
            }
            return left;
        }
        // The cut is in left + 1 ..= right.
        if right < need && v.len() - left - 1 < need {
            w.dead = true;
            return 1;
        }
        v.swap(left, right);
        left += 1;
        right -= 1;
    }
}

/// Walks the whole tree: is there an input that has a part longer than `short` after `limit` rounds?
fn reach(n: usize, limit: u32, short: usize) -> bool {
    // The pruning follows one part.
    assert!(n < 2 * short + 2);
    let mut decisions: Vec<(bool, bool)> = Vec::new();
    loop {
        let mut w = Walk {
            decisions,
            at: 0,
            graph: Graph::new(n),
            dead: false,
            reached: false,
            short,
            prune: true,
            asked: Vec::new(),
        };
        let mut v: Vec<usize> = (0..n).collect();
        split(&mut v, limit, &mut w);
        if w.reached {
            return true;
        }
        decisions = w.decisions;
        loop {
            match decisions.pop() {
                None => return false,
                Some((answer, true)) => {
                    decisions.push((!answer, false));
                    break;
                }
                Some(_) => {}
            }
        }
    }
}

/// The copy of the rules above asks what the crate's sort asks.
#[test]
fn the_copy_is_the_sort() {
    let mut x = 7u64;
    let mut next = move || {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        x >> 33
    };
    let mut fallbacks = 0;
    for n in 17..=200usize {
        for kinds in [2u64, 3, 5, n as u64, 1 << 20] {
            for _ in 0..40 {
                let keys: Vec<u64> = (0..n).map(|_| next() % kinds).collect();
                let mut real = Vec::new();
                let mut order: Vec<usize> = (0..n).collect();
                sort_by(&mut order, |&a, &b| {
                    real.push((a, b, keys[a] < keys[b]));
                    keys[a] < keys[b]
                });
                // The same answers given to the copy: it must ask the same questions.
                let mut w = Walk {
                    decisions: real.iter().map(|&(_, _, answer)| (answer, false)).collect(),
                    at: 0,
                    graph: Graph::new(0),
                    dead: false,
                    reached: false,
                    short: 16,
                    prune: false,
                    asked: Vec::new(),
                };
                let mut v: Vec<usize> = (0..n).collect();
                split(&mut v, 2 * n.ilog2(), &mut w);
                if w.reached {
                    fallbacks += 1;
                    continue;
                }
                assert!(w.asked.len() >= 3);
                for (i, &(a, b)) in w.asked.iter().enumerate() {
                    assert_eq!((a, b), (real[i].0, real[i].1), "n {n} question {i}");
                }
            }
        }
    }
    assert!(fallbacks < 100);
}

#[test]
fn no_two_cuts_in_a_row_take_off_one_element_each() {
    for n in 18..=33 {
        assert!(!reach(n, 2, n - 3), "{n}");
        assert!(reach(n, 1, n - 2), "{n}");
        assert!(reach(n, 2, n - 4), "{n}");
    }
}
