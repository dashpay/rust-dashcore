# From the measurements to the code

The subject is what a program sees of `std::unordered_map`: `bucket_count()` after each operation,
and the order of iteration. The compiler observed is GCC 13.3.0 on x86_64 (`gcc:13.3.0`, `-std=c++20 -O2`). Files without a
path are in this directory; the code is in `src/table.rs`.

## Where this comes from

The brief had three rules: (1) open no source or header of the C++ library and no other program with this
logic; (2) read and write only in the work directory; (3) use nothing remembered about the library's inside,
name none of it, and tie every rule of the code to a measurement.

- Rule 1 was kept. No source or header of the C++ library, no debug info, no preprocessor output, no
  disassembly, no web page and no other implementation was opened or searched. The probes include the
  standard headers; nobody looked into them.
- Rule 3 was kept as far as the author can: no internal name is used, and every rule in the code was
  fitted to a measurement named below, with other rules tried and ruled out. **But the author is a
  language model. Its training may well have included this library or texts about it, so it cannot
  claim to know nothing of it.** That may have influenced which probes and which possible rules came
  to mind. What can be checked is that each rule follows from the recorded output.
- Rule 2: only this directory was read and written, apart from the tools themselves, the logs that
  the agent's own shell writes, and process and load listings of the box. The agent's start-up put project
  instructions and an index of notes into its view unasked; no file listed there was opened.

## How to repeat it

`record.sh <dir>` builds and runs all probes and writes `counts.txt`, `growth.txt`, `order.txt`,
`kinds.txt`, `replay.txt` and `uses.txt` (one to two minutes). `make-table.py` makes `src/counts.rs` from
`counts.txt`. `run.sh <probe> [arguments]` runs one probe.

## 1. Which counts exist (`counts.cpp`, `counts.txt`)

The map gets an allocator that notes the size of the array and throws, so any count can be asked for.

| Tried | Seen | Rule |
|---|---|---|
| a default-constructed map | 1 bucket | `Buckets::default` |
| `walk`: `rehash(n)` with n one above the last answer, from 0 | 304 counts, 2, 3, 5, 7, 11, 13 ... 18446744073709551557, then the last one again | the table `COUNTS` |
| `sweep`: every n from 0 to 3,000,000; `side`: around each count and each power of two; `random`: 2000 n | always the smallest count that is at least n; above the last count, the last count | `count_for` |
| `m(n)` in the same lines | the same, but `m(0)` has 1 bucket while `rehash(0)` gives 2 | `with_hint` |
| `reserve(n)` on an empty map in the same lines | the same up to 2^54, above it sometimes the count below n | next paragraph |

`reserve` for large n: `reserve(36028797018963914)` asks for 36028797018963913 buckets, fewer than n.
Three rules were compared over all 5,843 lines. Taking n exactly fails 245 times, dropping the low bits
fails 265 times, and rounding n to the nearest `double` never fails. What rounds to 2^64 (the topmost
1024 values) gives 2 buckets, as `reserve(0)` does. `huge` in `kinds.txt` shows the same with the normal
allocator and with elements in the map: nothing is thrown, and the map even shrinks. The conversion in
question is one the C++ language leaves open, so another compiler or processor may differ; `-O0`, `-O2` and
g++-15 on this processor agree.

## 2. Growth (`growth.cpp`, `growth.txt`)

`a>b` means that the insertion into a map with `a` elements led to `b` buckets.

| Tried | Seen | Rule |
|---|---|---|
| `empty`: one by one up to 30 million | `0>13 13>29 29>59 59>127 127>257` ... `24607243>49969847` | grows when `len == count` |
| `hint`, `reserve`: from `m(n)` and after `reserve(n)`, n = 0 to 600, and from each further count up to a million | `2>5`, `3>7`, `5>11`, `7>17`, `11>23` | the new count is the first one that is at least 2 * count |
| `m(0)` and the default map | `0>13`, not `0>2` | one bucket is a case of its own: it asks for 12 (13 would fit as well) |
| `erased`, `cleared`: 0 to 200 elements out again | the count stays, and growth goes on from it | erase and clear don't touch the count |
| `wide`: every count from 2 to 42691603, those from 101473717 to 162723577, then 919334987 and 4101556399 | first count that is at least 2 * count, for all 206 | the step holds beyond what can be filled |
| `state`: 4 million random operations | the same (operation, count, len, n) always led to the same count | `Buckets` needs nothing but the count |

For the step, 2 * count + 1 can't be told from 2 * count, because no existing count makes a difference
between them; 2 * count + 2 is wrong (`29>59`).

`wide` needed three tries. A count of a thousand million can't be filled, so a lowered load factor makes an
early insertion grow the map, and the array is one small file mapped over and over. First, the growth came with
the first element, and the answers were about 12 times the count. Second, with one element in before the load
factor was lowered, they were about 6 times the count. Both times the lowered load factor met the same extra room that makes
an empty map start with 13 buckets. With the load factor lowered *before* the array is made, the small counts
gave what filling them gives (`hint` lines), and so the large ones were taken from that. No growth step from a count
above 4101556399 was measured; the code uses the same rule there. Other load factors than 1 are not covered.

`reserve` with elements (`on count len n after`, 5,712 cases): "the first count that is at least max(n, len)" fails
in 1,040 of them (`on 13 2 0 3`: two elements, `reserve(0)`, three buckets). "At least max(n, len + 1)" fits all, growing and
shrinking alike.

## 3. Order (`order.cpp`, `order.txt`)

Seen in the scripts by hand, 11 buckets:

- `3 2 1`, then +12 (the bucket of 1) gives `3 2 12 1`, then +23 gives `3 2 23 12 1`: a key whose bucket is
  filled goes directly before the first element of the bucket. A key whose bucket is empty goes before all.
- Erasing the last, a middle or the first element of a bucket, or the first or last of the map, leaves the others in place.
  After -5, which empties its bucket, +5 goes to the front of all.
- `0 4 3 2 1` with 5 buckets, then +9 gives 11 buckets and `9 1 2 3 4 0`: the change of the count turns the order round,
  and the new key goes in afterwards.
- r7 with 7 buckets leaves the order alone.
- A negative key's hash is the key widened to 64 bits with its sign (`bucket` lines); the bucket is hash % count.

For the rebuild, one rule fits: all elements go in again, one by one in the old order, by the same insertion rule. To
be sure, 2,405 random steps (60 scripts with small, colliding and negative keys) were compared with all 144
combinations of these: a new key goes first or last if its bucket is empty; before the first, after the first or after the last of
a filled bucket; the same six for the rebuild; the rebuild walks forwards or backwards; the new key goes in before or after the rebuild.
143 of them fail in 60 steps or more, and the one above fails in none. The steps contain 143 growths and 212 changes by `reserve`.

## 4. What does not matter (`kinds.cpp`, `kinds.txt`)

`emplace`, `insert`, `operator[]`, `try_emplace`, `insert_or_assign` and `emplace_hint` give the same counts and
order over 60,000 operations. So do values of 1, 4 and 500 bytes, strings and shared pointers. The counts are also the same
for `int64_t` and string keys. A key that is in the map already does not make a full map grow.

## 4a. What else the node uses (`uses.cpp`, `uses.txt`, `tests/table_uses.rs`)

- A key of an enum type hashes as its integer: 8 keys, negative ones and both ends included.
- With `uint64_t` keys the bucket is key % count and `bucket_size` is the number of keys in it: 266,565 insertions into 7
  maps, with one crowded bucket each.
- `insert` with the iterator of the last insertion as the hint gives what `insert` gives, with keys that are there already too.
- Erasing through the iterator while walking the map leaves what erasing the same keys afterwards leaves.
- A map written out and read back, into itself after `clear` or into a new one, has the order that inserting one by one gives.

The last three are in 3 scripts of 100,000 operations, among insertions, erases, `reserve` and new maps, with crowded buckets;
the checksum is that of section 5. A reviewer wrote this probe.

## 5. The random run (`replay.cpp`, `replay.txt`, `tests/table_replay.rs`)

200 scripts of 20,000 operations: insert, erase, `clear`, `m(n)` and `reserve`, in phases that grow and shrink, with
five kinds of keys (three ranges, all 32-bit keys, and multiples of a bucket count). `replay.txt` has one line per seed with a
checksum after every 100 operations, 40,000 in all, and the totals in the `#` lines. An operation counts only if it was
carried out: 2,359,004 inserts (310,816 of them into a filled bucket), 1,634,407 erases, 1,585 clears, 1,679 `m(n)` and 3,325
`reserve`, with 5,931 changes of the count. The largest map had 11,064 elements. The checksum starts at 0 and takes in the count, the number of elements, and each key and value in order: xor with the word,
times 0x9E3779B97F4A7C15 modulo 2^64, xor with itself shifted right by 32. The low 32 bits are recorded.

The map in `src/table.rs` keeps its elements in one vector, linked in both directions by position, and each bucket knows its
first element. `with_hint` and `reserve` were added to `IntMap` because the scripts need them.

## 6. Other compilers

The box's g++ 15.2.0 gives the first five files byte for byte (`uses.txt` was not tried). So does GCC 13.3.0 with `-O0` for `counts.txt` (without
the sweeps), `order.txt` and `kinds.txt`.

## 7. Rules changed one by one

Each line is one change to the code, and the tests that failed with it.

| Change | Failed |
|---|---|
| in a filled bucket the new key goes after the first element | order_of_the_random_steps, order_of_the_scripts_by_hand, all four replay tests |
| in an empty bucket the new key goes to the end | order_of_the_random_steps, order_of_the_scripts_by_hand, seeds_1_to_50 (the other replay tests were not run) |
| a rebuild walks the old order backwards | order_of_the_random_steps, order_of_the_scripts_by_hand, all four replay tests |
| reserve() rebuilds although the count stays | order_of_the_random_steps, order_of_the_scripts_by_hand, all four replay tests |
| the new key goes in before the rebuild | order_of_the_random_steps, order_of_the_scripts_by_hand, all four replay tests |
| growth to 2 * count + 2 | growth_after_erase_and_clear, growth_after_hint_and_reserve, growth_from_an_empty_map, growth_of_very_large_counts, order_of_the_random_steps, order_of_the_scripts_by_hand, reserve_with_elements, all four replay tests |
| growth to 2 * count - 2 | growth_after_hint_and_reserve, growth_of_very_large_counts, order_of_the_random_steps, reserve_with_elements, all four replay tests |
| growth one insertion later | growth_after_erase_and_clear, growth_after_hint_and_reserve, growth_from_an_empty_map, growth_of_very_large_counts, order_of_the_random_steps, order_of_the_scripts_by_hand, reserve_with_elements, all four replay tests |
| growth one insertion earlier | growth_after_erase_and_clear, growth_after_hint_and_reserve, growth_from_an_empty_map, growth_of_very_large_counts, order_of_the_random_steps, order_of_the_scripts_by_hand, reserve_with_elements, saturates, all four replay tests |
| the first insertion asks for 11 buckets | fills_and_empties_a_large_map, growth_after_erase_and_clear, growth_after_hint_and_reserve, growth_from_an_empty_map, all four replay tests |
| the first insertion asks for 14 buckets | fills_and_empties_a_large_map, growth_after_erase_and_clear, growth_after_hint_and_reserve, growth_from_an_empty_map, all four replay tests |
| m(0) has two buckets | every_count, growth_after_hint_and_reserve |
| reserve() makes room for len, not len + 1 | order_of_the_random_steps, reserve_with_elements, reserve_wraps_at_the_top, seeds_101_to_150, seeds_1_to_50 |
| reserve() does not round | every_count |
| reserve() does not wrap at the top | every_count, reserve_wraps_at_the_top |
| reserve() never shrinks | order_of_the_random_steps, order_of_the_scripts_by_hand, reserve_with_elements, reserve_wraps_at_the_top, all four replay tests |
| clear() goes back to one bucket | growth_after_erase_and_clear, order_of_the_random_steps, all four replay tests |
| a negative key is taken as an unsigned 32-bit number | order_of_the_random_steps, order_of_the_scripts_by_hand, all four replay tests |
| erasing the first of a bucket leaves the bucket empty | agrees_with_a_plain_map, fills_and_empties_a_large_map, order_of_the_random_steps, all four replay tests |
| the count 4294967291 is missing | every_count |
| the count 3 is missing | every_count, growth_after_hint_and_reserve, growth_of_very_large_counts, order_of_the_random_steps, reserve_with_elements, seeds_101_to_150 |
