//! A sort that leaves equal elements in the same order as C++ `std::sort`.
//!
//! The rules come from measurements of compiled programs; `observe/sort/NOTES.md` lists them as M1 to M9.

/// Ranges up to this length are left for the closing insertion pass (M1, M4).
const SHORT: usize = 16;

/// Sorts `v` as `std::sort(v.begin(), v.end(), less)` does, equal elements included.
///
/// `less` is a strict weak ordering. With any other comparison the result is some order of the
/// elements, or a panic. No panic was seen as long as `less` always gives the same answer for a
/// pair and never says both `a < b` and `b < a`, as with floats that are NaN.
pub fn sort_by<T, F>(v: &mut [T], mut less: F)
where
    F: FnMut(&T, &T) -> bool,
{
    if v.len() > SHORT {
        let rounds = 2 * v.len().ilog2();
        split(v, rounds, &mut less);
    }
    insert_all(v, &mut less);
}

/// Splits `v` until every part is short, the right part of each cut first (M4). A part
/// that is still long after `rounds` cuts is sorted as a heap (M6).
fn split<T>(mut v: &mut [T], mut rounds: u32, less: &mut impl FnMut(&T, &T) -> bool) {
    while v.len() > SHORT {
        if rounds == 0 {
            return heap_sort(v, less);
        }
        rounds -= 1;
        let pivot = choose_pivot(v, less);
        v.swap(0, pivot);
        let cut = partition(v, less);
        let (left, right) = v.split_at_mut(cut);
        split(right, rounds, less);
        v = left;
    }
}

/// The middle one of the second, the central and the last element (M2).
fn choose_pivot<T>(v: &[T], less: &mut impl FnMut(&T, &T) -> bool) -> usize {
    let (second, centre, last) = (1, v.len() / 2, v.len() - 1);
    let (low, high) = if less(&v[second], &v[centre]) {
        (second, centre)
    } else {
        (centre, second)
    };
    if less(&v[high], &v[last]) {
        high
    } else if less(&v[low], &v[last]) {
        last
    } else {
        low
    }
}

/// Moves small elements to the left and large ones to the right of the returned cut; the pivot is
/// `v[0]` and stays there. Both scans stop at an element equal to the pivot (M3).
fn partition<T>(v: &mut [T], less: &mut impl FnMut(&T, &T) -> bool) -> usize {
    let (mut left, mut right) = (1, v.len() - 1);
    loop {
        while less(&v[left], &v[0]) {
            left += 1;
        }
        while less(&v[0], &v[right]) {
            right -= 1;
        }
        if left >= right {
            return left;
        }
        v.swap(left, right);
        left += 1;
        right -= 1;
    }
}

/// Sorts `v` as a heap with its largest element in front (M7, M8).
fn heap_sort<T>(v: &mut [T], less: &mut impl FnMut(&T, &T) -> bool) {
    for start in (0..v.len() / 2).rev() {
        sink(v, start, less);
    }
    for end in (1..v.len()).rev() {
        v.swap(0, end);
        sink(&mut v[..end], 0, less);
    }
}

/// Takes the element at `start` down to a leaf along the larger children, without looking at it,
/// and then up again to its place (M7).
fn sink<T>(v: &mut [T], start: usize, less: &mut impl FnMut(&T, &T) -> bool) {
    let mut at = start;
    loop {
        let (left, right) = (2 * at + 1, 2 * at + 2);
        let child = if right < v.len() {
            if less(&v[right], &v[left]) {
                left
            } else {
                right
            }
        } else if left < v.len() {
            left
        } else {
            break;
        };
        v.swap(at, child);
        at = child;
    }
    while at > start {
        let parent = (at - 1) / 2;
        if !less(&v[parent], &v[at]) {
            break;
        }
        v.swap(at, parent);
        at = parent;
    }
}

/// Insertion sort over everything. Only the first [`SHORT`] elements are compared with the front
/// element before anything else (M1, M5).
fn insert_all<T>(v: &mut [T], less: &mut impl FnMut(&T, &T) -> bool) {
    for i in 1..v.len() {
        let mut to = i;
        if i < SHORT && less(&v[i], &v[0]) {
            to = 0;
        } else {
            while to > 0 && less(&v[i], &v[to - 1]) {
                to -= 1;
            }
        }
        v[to..=i].rotate_right(1);
    }
}
