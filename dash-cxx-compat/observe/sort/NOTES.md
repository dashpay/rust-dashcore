# How the order of equal elements in C++ `std::sort` was measured

Compiler: GCC 13.3.0 on x86_64 (docker image `gcc:13.3.0`), `-std=c++20 -O2`. The probes are in this directory, their output in `out/`, the checksums in `tests/golden/`.

    CXX=g++ sh run.sh <build dir> <output dir>

builds and runs everything in about a minute and writes the same files again.

Words used here: a *slot* is a place in the vector, `#n` is the element that started in slot n, `T` is an object outside the vector. `a < b = 1` means that the program asked "is a less than b" and the answer was yes.

## Where the code comes from

The brief had three rules: (1) open no source or header of the C++ library and no other program with this
logic; (2) read and write only in the work directory; (3) use nothing remembered about the library's inside,
name none of it, and tie every rule of the code to a measurement.

- **Rule 1 (no library source): kept.** No header, library source, debug info, preprocessor output, web page, repository or copy in another language was opened, printed or searched. The probes only log what the compiled program does through the comparison, the element's move operations and the addresses of the elements.
- **Rule 3 (nothing from memory): cannot be certified.** The author is a language model (Claude Opus 5.6). Its training material very probably contained this library's source and texts about it, so it did not start without knowledge, and it knew the general family (quicksort with a heap fallback and an insertion pass) from the literature. What can be said: every rule below was written down after its measurement and points to it, no internal name of the library is used, and the code has its own structure. What cannot be said: that memory had no part in which probes were written first, or in how fast the rules were seen. The first Rust version already passed the checksums. Whoever needs an author without prior knowledge has to have the rules below implemented again by such a person; the notes are meant to be enough for that.
- **Rule 2 (only this directory): two small exceptions.** File names, no contents, were listed in two places under the home directory: the installed Rust toolchains, and the cargo cache, to see whether `proptest` is there. The agent's session had also loaded its general instruction and memory index files before the brief was read; nothing in them is about this sort.

## Measurements and rules

### M1. Up to 16 elements: insertion (probe 1, probe 2)

`probe1_events` logs every comparison and move. Keys `3 1 2` (`out/probe1_small.txt`):

    cmp 1 < 0 = 1     the new element against slot 0: smaller
    new T <- 1        taken out,
    mov 1 <- 0        everything before it moves up by one,
    mov 0 <- T        put in front
    cmp 2 < 0 = 0     the next one: not smaller than slot 0
    new T <- 2
    cmp T < 1 = 1     so against its left neighbours, from the right,
    mov 2 <- 1
    cmp T < 0 = 0     until one is not larger
    mov 1 <- T

Rule: for each element from slot 1 on, compare with slot 0 first; if smaller, it goes to the front. Else walk left while it is smaller than the neighbour. It stays behind elements equal to it.

`out/probe2.txt` has the first comparisons for every length from 0 to 40. Lengths 0 to 16 begin with `1<0`; from 17 on the first comparison is `1<n/2`. So 16 is the last length of this kind.

### M2. From 17 elements: the pivot (probe 3)

`out/probe2.txt`: the first two or three comparisons are between slots 1, n/2 (rounded down: 8 for 17, 9 for 18 and 19) and n-1. `probe3_pivot` puts all 27 combinations of three keys there and prints the comparisons and the slot that slot 0 then changes place with:

    keys 0 1 2: 1<8=1 8<16=1          slot 0 <- slot 8
    keys 0 1 1: 1<8=1 8<16=0 1<16=1   slot 0 <- slot 16
    keys 0 1 0: 1<8=1 8<16=0 1<16=0   slot 0 <- slot 1
    keys 1 0 2: 1<8=0 1<16=1          slot 0 <- slot 1
    keys 1 0 1: 1<8=0 1<16=0 8<16=1   slot 0 <- slot 16
    keys 1 1 1: 1<8=0 1<16=0 8<16=0   slot 0 <- slot 8

Both halves of the table are one rule. The first comparison names a low and a high one of slots 1 and n/2; on a tie, slot n/2 is the low one. If high < last, take high; else if low < last, take last; else take low. The chosen element changes place with slot 0.

### M3. The scan (probe 1 with 17 sorted keys, probe 4)

`out/probe1_17_sorted.txt` after the exchange: `1<0 2<0 ... 9<0=0`, then `0<16 0<15 ... 0<8=0`. So the left scan goes up from slot 1 while the element is smaller than slot 0, then the right scan goes down from the last slot while slot 0 is smaller than the element. Here they have passed each other (9 and 8) and nothing is exchanged.

`out/probe4.txt` shows the exchange. n=50, first range: `8<0=0`, `0<47=0`, changed slots 8 and 47, next `9<0`, next right side `0<46`. So after an exchange both sides go on one slot further. The "equal" rows of probe 2 (`1<0=0 0<16=0 2<0=0 0<15=0`) show that both scans stop at an equal element, and that equal elements are exchanged.

### M4. The parts (probe 4)

n=50, first example in `out/probe4.txt`: the first scan ends with left at 33 and right at 32. The next pivot comparisons are

    34<41 34<49 41<49     range 33..49, the right part, 17 elements
    1<16 16<32            range 0..32, the left part
    16<24 16<32 24<32     range 15..32, the right part of that

The first of these was cut at 47; its parts of 14 and 3 elements got no comparison at this point. The cut at 26 left 11 and 7, also untouched, and so did 0..14.

Rule: the cut is where the left scan stopped. The right part starts there and is worked on first, with everything inside it; then the left part, which still has the pivot in its first slot. A part of 16 or fewer is left alone. A part is treated like a whole vector: second, central and last slot of the part.

### M5. The closing pass (probe 1 with 17 sorted keys, probe 4)

After the last cut the insertion of M1 runs once over the whole vector. In `out/probe1_17_sorted.txt` slots 1 to 15 are first compared with slot 0 (`cmp 15 < 0`), slot 16 is not (`new T <- 16`, `cmp T < 15`). In probe 4 with n=50 slots 16 to 49 all start with their left neighbour. This changes only the comparisons.

### M6. The limit (probes 5, 6, 8, 10)

`probe5_adversary` uses McIlroy's adversary to find keys on which each cut takes off very little; `out/probe5.txt` has them as plain keys. With n=50 the sort does ten rounds of M2 and M3, down to the range 20..49, and then something else (M7).

`probe6_limit` counts the rounds for every length from 17 to 8300 and around powers of two up to 2^20 (`out/probe6.txt`):

    37 to 63: 10    64: 12    128: 14    256: 16    ...    8191: 24    8192: 26    1048575: 38    1048576: 40

Rule: 2 * floor(log2 n) rounds. floor(2 * log2 n) would change between the powers of two and does not fit.

Below 37 this adversary comes down to 16 elements before the limit. `probe8_short_fallback` searches for keys at random (`out/probe8.txt`) and finds the fallback after 8 rounds at lengths 29, 30 and 31, and after 10 at 34, 35 and 36. Earlier runs of the same search with other step counts found it after 10 at 32 and 33 too; those keys are in `tests/golden/plain_keys.txt`.

`probe10_paths`: with random keys and n=5000 there are 533 rounds in all and no fallback, so rounds are not counted over the whole sort. Adversary keys that always cut at the low end, always at the high end, or at either end all give 24. So each path of cuts has its own count, and going on with the left part costs a round just as the right part does.

The length is looked at before the limit: a part of 16 or fewer is left alone even when no round is left. The change `rounds-before-length` below tells the two apart.

### M7. The fallback, first half (probe 1 on the adversary's 50 keys)

`out/probe1_50_adversary.txt`, range 20..49, 30 elements, slots counted from 20:

    new 34; mov 34 <- 49; cmp 34 < T = 0; mov 49 <- T
    new 33; cmp 48 < 47 = 0; mov 33 <- 48; cmp 33 < T = 1; mov 48 <- 33; mov 33 <- T
    new 26; cmp 34 < 33 = 0; mov 26 <- 34; mov 34 <- 49; cmp 34 < T; ...

Place 14 (slot 34) has one child, place 29 (slot 49). Place 13 has children 27 and 28 (slots 47 and 48). This is a heap with children 2k+1 and 2k+2 and the largest element in front.

Rule: from the last place that has a child down to place 0, take the element out and go down to a leaf. At each step ask "right child < left child"; yes takes the left one, no takes the right one, so a tie goes right. A single child is taken without a comparison. The element itself is not looked at on the way down. Then it goes up again while its parent is smaller; an equal parent stops it.

### M8. The fallback, second half (same output)

    new 49; mov 49 <- 20; cmp 22 < 21; mov 20 <- 22; cmp 26 < 25; ...

Rule: the front element changes place with the last one, the heap gets one shorter, and the element that was last goes down from place 0 and up again as in M7. This goes on until one element is left. Then the remaining left parts follow (M4), and the closing pass (M5) goes over the sorted part too.

### M9. The element type (probe 7)

int, structs of 16 and 64 bytes, a move-only type, `std::string`; `std::vector`, `std::deque` and a plain array; a comparison object and the type's own `operator<`: ten lines in `out/probe7.txt`, 2,689 inputs each, with the same checksums of comparisons and order. No rule needed.

## Mistakes on the way

- The first round counter gave 11 instead of 10 for odd lengths, because the first comparison of the fallback, "slot k+1 < slot k", looks like the start of a scan. A round now also needs slot k+1 on the left of one of the three comparisons before, and a range of more than 16.
- The first two versions of probe 8 gave 7 and 9 rounds instead of 8 and 10: one read the end of the range from the wrong comparison, the other lost a round when two ranges had the same bounds. The counter in `rounds.h` disagreed. Now both agree.
- `tests/sort_plain_keys.rs` first expected 16 lines where there are 17. The first run of the rule changes showed it, since the unchanged code failed as well. The test was corrected and run again on every change.

## In the code

The code uses exchanges and rotations inside the slice where the C++ program holds an element outside it, so no `Clone` is needed. One insertion routine serves M1 and M5, one routine serves M7 and M8, and parts are slices of their own. With a comparison that is no strict weak ordering an index can run out of its part; that is a panic, never a read outside the slice, and the limit of M6 ends every other case. After a panic all elements are still in the slice.

## Proof

Random numbers: SplitMix64, `next() % kinds`, the seed is in each line. Checksum: h starts at 0, and for each 64-bit word w, h = mix(h + w), where mix(z) adds 0x9E3779B97F4A7C15 to z and applies SplitMix64's output function. There are three sums per line: the keys, the comparisons (the start slots of both arguments, in order) and the final order (start slots). A line of `tests/golden/{random,shaped,all,adversary}.txt` is

    name n a b c seed inputs keys-sum comparisons comparisons-sum order-sum

| file | inputs | comparisons | what |
|---|---|---|---|
| random | 100,990 | 113,264,580 | every length 0 to 200, 100 inputs for each of 1, 2, 3, 5 and 2^30 key values; 13 lengths from 255 to 100,000 |
| shaped | 2,568 | 100,316,574 | sorted, reversed, organ pipe, valley; keys also divided by 2 and 7 for ties; the same lengths |
| all | 1,212,638 | 75,772,305 | all 3^9 of length 9, all 3^11 of length 11, all 2^n for n = 15 to 19 |
| adversary | 55,395 | 244,576,523 | lengths 17 to 200 and the 13 large ones; cuts at the low end, the high end, either; with ties, and with 1, 3 or 5 key values left for the fallback. 29,773 of them reach it |
| plain_keys | 34 | in the file | plain keys with the whole order: 17 that reach the fallback, lengths 29 to 128, and for each length from 17 to 33 one with the most cuts before all parts are short |

For all 1,371,625 inputs the Rust code gives the same final order and asks the same comparisons in the same sequence (for `plain_keys` the test compares the order and the number of comparisons). The Rust test makes the adversary keys with its own sort; the keys-sum shows that they are the same keys.

`g++-15` (Ubuntu 15.2.0) writes the same bytes in all 17 files. With GCC 13.3.0, `-O0`, `-O3 -march=x86-64-v3` and `-std=c++17` give the same random, shaped and adversary checksums.

## Rules changed one by one

Each change was made alone in a copy of `src/sort.rs`, and all tests were run. The unchanged code passes all 10. "Tests" is how many of the 10 fail.

| change | tests |
|---|---|
| M1, M4: 15 or 17 instead of 16 (two changes); only the cutting starts at 16 | 8, 8, 7 |
| M2: slot 0 instead of 1; (n-1)/2 instead of n/2; n-2 instead of n-1 | 8, 8, 8 |
| M2: the other answer on a tie, for each of the three comparisons | 8, 8, 8 |
| M3: left scan, or right scan, goes past equal elements | 8, 8 |
| M3: exchange also when both scans stand on the same slot | 8 |
| M3: the right side does not move on after an exchange | 8 |
| M4: the cut one slot later | 8 |
| M4: left part first (changes only the comparisons, not the order) | 6 |
| M5: slot 0 first for no element; for every element | 8, 8 |
| M1, M5: an element goes in front of its equals | 8 |
| M6: one round more; one less; floor(2 * log2 n); no limit | 6, 6, 6, 6 |
| M6: going left costs no round; going right costs no round | 6, 6 |
| M6: the limit is looked at before the length | 5 |
| M7: the heap is built from the front | 6 |
| M7: a tie between children goes left | 6 |
| M7: an element goes up past an equal parent | 6 |
| M7: an element is compared on the way down and stops early | 6 |

## The limit at lengths 17 to 28

No input of these lengths reaches the fallback, so the limit makes no difference there. `tests/sort_limit.rs` shows it for the rules M2 to M4: it walks all answers a comparison can give that can still come from keys, and in none do two cuts in a row take off one element each. So 8 cuts take off at least 12 of 28 elements. At 29 the fallback is reached, as measured. The same search found the inputs with the most cuts for each length in `plain_keys`; C++ asks the same comparisons on them and does not fall back before 29 either. 1,200,000 random tries per length from 25 to 28 (`out/probe8.txt`) agree. A reviewer wrote the search.

## Not settled

- Only x86_64 Linux was measured, and not the exact compiler flags of a Dash Core release. dashd's Linux releases name GCC 13.3.0 in their `.comment` section.
