//! The bucket count and the iteration order of a `std::unordered_map`.

use crate::counts::COUNTS;

/// The smallest existing count that is at least `n`, or the largest count there is.
fn count_for(n: u64) -> u64 {
    let at = COUNTS.partition_point(|&count| count < n);
    COUNTS[at.min(COUNTS.len() - 1)]
}

/// How many buckets an `unordered_map` with the default load factor has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Buckets {
    count: u64,
}

impl Default for Buckets {
    /// The buckets of a default-constructed map.
    fn default() -> Self {
        Self {
            count: 1,
        }
    }
}

impl Buckets {
    /// The buckets of `std::unordered_map<K, V> m(n)`.
    ///
    /// Where C++ throws because `n` is too large, this is the count it tried to get, at most the
    /// largest count there is.
    pub fn with_hint(n: u64) -> Self {
        // Zero gives one bucket here, but two in `reserve`.
        if n == 0 {
            Self::default()
        } else {
            Self {
                count: count_for(n),
            }
        }
    }

    /// `m.bucket_count()`.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The bucket of an element with this hash.
    pub fn index(&self, hash: u64) -> u64 {
        hash % self.count
    }

    /// One new key goes in while the map holds `len` elements.
    ///
    /// The largest count stays as it is. A map never holds more elements than buckets; for such a
    /// `len` the new count has room for all of them.
    pub fn insert(&mut self, len: u64) {
        let wanted = match self.count {
            1 => 12,
            count if len >= count => count.saturating_mul(2),
            _ => return,
        };
        self.count = count_for(wanted.max(len.saturating_add(1)));
    }

    /// `m.reserve(n)` while the map holds `len` elements; it may also shrink.
    ///
    /// Where C++ throws because `n` is too large, this is the count it tried to get, at most the
    /// largest count there is. For the topmost 1024 values of `n` C++ does not throw but acts as
    /// for `reserve(0)`, and so does this.
    pub fn reserve(&mut self, len: u64, n: u64) {
        // C++ behaves as if `n` were rounded to a `double`, and as for 0 if that is 2^64, which is
        // what `u64::MAX` rounds to.
        let rounded = n as f64;
        let n = if rounded < u64::MAX as f64 {
            rounded as u64
        } else {
            0
        };
        self.count = count_for(n.max(len.saturating_add(1)));
    }
}

/// Marks the end of the sequence and an empty bucket.
const NONE: usize = usize::MAX;

#[derive(Clone, Debug)]
struct Slot<V> {
    key: i32,
    /// `None` while the slot waits to be used again.
    value: Option<V>,
    previous: usize,
    next: usize,
}

/// The order of a `std::unordered_map<int, V>`, whose hash is the standard one for `int`.
#[derive(Clone, Debug)]
pub struct IntMap<V> {
    buckets: Buckets,
    /// The first element of each bucket. The elements of a bucket follow one another.
    first: Vec<usize>,
    slots: Vec<Slot<V>>,
    unused: Vec<usize>,
    head: usize,
}

impl<V> Default for IntMap<V> {
    /// A default-constructed map.
    fn default() -> Self {
        Self::with_buckets(Buckets::default())
    }
}

impl<V> IntMap<V> {
    fn with_buckets(buckets: Buckets) -> Self {
        Self {
            buckets,
            first: vec![NONE; buckets.count() as usize],
            slots: Vec::new(),
            unused: Vec::new(),
            head: NONE,
        }
    }

    /// `std::unordered_map<int, V> m(n)`. Panics or aborts if the buckets don't fit in memory.
    pub fn with_hint(n: u64) -> Self {
        Self::with_buckets(Buckets::with_hint(n))
    }

    /// The number of elements.
    pub fn len(&self) -> usize {
        self.slots.len() - self.unused.len()
    }

    /// Whether the map holds no elements.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `m.bucket_count()`.
    pub fn bucket_count(&self) -> u64 {
        self.buckets.count()
    }

    /// Whether the key is in the map.
    pub fn contains(&self, key: i32) -> bool {
        self.find(key).is_some()
    }

    /// The value of the key.
    pub fn get(&self, key: i32) -> Option<&V> {
        self.slots[self.find(key)?].value.as_ref()
    }

    /// The value of the key, to be changed.
    pub fn get_mut(&mut self, key: i32) -> Option<&mut V> {
        let slot = self.find(key)?;
        self.slots[slot].value.as_mut()
    }

    /// Puts in a key that is not in the map; panics if it is.
    pub fn insert_new(&mut self, key: i32, value: V) {
        assert!(!self.contains(key), "key {key} is in the map already");
        let mut buckets = self.buckets;
        buckets.insert(self.len() as u64);
        self.change_buckets(buckets);
        let slot = Slot {
            key,
            value: Some(value),
            previous: NONE,
            next: NONE,
        };
        let at = match self.unused.pop() {
            Some(at) => {
                self.slots[at] = slot;
                at
            }
            None => {
                self.slots.push(slot);
                self.slots.len() - 1
            }
        };
        self.link(at);
    }

    /// `m.erase(key)`: takes the key out and gives its value back.
    pub fn remove(&mut self, key: i32) -> Option<V> {
        let at = self.find(key)?;
        let Slot {
            previous,
            next,
            ..
        } = self.slots[at];
        let bucket = self.bucket(key);
        if self.first[bucket] == at {
            let stays = next != NONE && self.bucket(self.slots[next].key) == bucket;
            self.first[bucket] = if stays {
                next
            } else {
                NONE
            };
        }
        self.join(previous, next);
        self.unused.push(at);
        self.slots[at].value.take()
    }

    /// `m.clear()`: the bucket count stays.
    pub fn clear(&mut self) {
        *self = Self::with_buckets(self.buckets);
    }

    /// `m.reserve(n)`. Panics or aborts if the buckets don't fit in memory.
    pub fn reserve(&mut self, n: u64) {
        let mut buckets = self.buckets;
        buckets.reserve(self.len() as u64, n);
        self.change_buckets(buckets);
    }

    /// The elements in the C++ map's order.
    pub fn iter(&self) -> impl Iterator<Item = (i32, &V)> {
        let mut at = self.head;
        std::iter::from_fn(move || {
            let slot = self.slots.get(at)?;
            at = slot.next;
            Some((slot.key, slot.value.as_ref()?))
        })
    }

    fn bucket(&self, key: i32) -> usize {
        self.buckets.index(i64::from(key) as u64) as usize
    }

    fn find(&self, key: i32) -> Option<usize> {
        let bucket = self.bucket(key);
        let mut at = self.first[bucket];
        while let Some(slot) = self.slots.get(at) {
            if slot.key == key {
                return Some(at);
            }
            if self.bucket(slot.key) != bucket {
                return None;
            }
            at = slot.next;
        }
        None
    }

    /// Makes `next` follow `previous`; `NONE` stands for the two ends of the sequence.
    fn join(&mut self, previous: usize, next: usize) {
        match self.slots.get_mut(previous) {
            Some(slot) => slot.next = next,
            None => self.head = next,
        }
        if let Some(slot) = self.slots.get_mut(next) {
            slot.previous = previous;
        }
    }

    /// Puts a slot before the first element of its bucket, or, if the bucket is empty, before all.
    fn link(&mut self, at: usize) {
        let bucket = self.bucket(self.slots[at].key);
        let next = match self.first[bucket] {
            NONE => self.head,
            first => first,
        };
        let previous = self.slots.get(next).map_or(NONE, |slot| slot.previous);
        self.join(previous, at);
        self.join(at, next);
        self.first[bucket] = at;
    }

    /// A new count puts all elements in again, one by one in their old order.
    fn change_buckets(&mut self, buckets: Buckets) {
        if buckets == self.buckets {
            return;
        }
        self.buckets = buckets;
        self.first = vec![NONE; buckets.count() as usize];
        let mut at = std::mem::replace(&mut self.head, NONE);
        while at != NONE {
            let next = self.slots[at].next;
            self.link(at);
            at = next;
        }
    }
}
