// Inputs and checksums shared by the probes and by tests/battery.rs.
// Random numbers: SplitMix64. Checksum: h starts at 0, and for every word w
// h = mix(h + w), where mix is the SplitMix64 output step on h + its constant.
#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
using u64 = uint64_t;
inline u64 mix(u64 z) { z += 0x9E3779B97F4A7C15ull; z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
struct Rng { u64 s; u64 next() { u64 r = mix(s); s += 0x9E3779B97F4A7C15ull; return r; } };
struct Sum { u64 h = 0; void add(u64 w) { h = mix(h + w); } };
struct Item { u64 key; u64 id; };

struct Totals { Sum keys, cmps, order; u64 count = 0; };
inline void run(const std::vector<u64>& keys, Totals& t) {
    std::vector<Item> v; for (size_t i = 0; i < keys.size(); i++) { v.push_back({keys[i], i}); t.keys.add(keys[i]); }
    std::sort(v.begin(), v.end(), [&](const Item& a, const Item& b) { t.count++; t.cmps.add(a.id); t.cmps.add(b.id); return a.key < b.key; });
    for (auto& e : v) t.order.add(e.id);
}
inline std::vector<u64> random_keys(int n, u64 kinds, Rng& r) { std::vector<u64> k(n); for (auto& x : k) x = r.next() % kinds; return k; }
// shape 0 sorted, 1 reversed, 2 organ pipe, 3 valley; every key is divided by `div`
inline std::vector<u64> shaped(int n, int shape, int div) {
    std::vector<u64> k(n);
    for (int i = 0; i < n; i++) k[i] = (shape == 0 ? i : shape == 1 ? n - i : shape == 2 ? std::min(i, n - i) : n - std::min(i, n - i)) / div;
    return k;
}
// McIlroy's adversary with coins. An undecided key is made the next smallest
// (side 0), the next largest (side 1) or either (side 2) when two undecided
// keys meet; with `ties` half of them repeat the last one. After `cap`
// decisions the rest keep hidden keys in the middle, of `kinds` values.
inline std::vector<u64> adversary(int n, int side, bool ties, u64 cap, u64 kinds, Rng& r) {
    const u64 N = n; std::vector<u64> val(n); std::vector<char> open(n, 1); std::vector<int> ids(n);
    for (int i = 0; i < n; i++) { val[i] = 2 * N + r.next() % kinds; ids[i] = i; }
    u64 low = 0, high = 4 * N, made = 0; int cand = -1;
    auto decide = [&](int t) {
        u64 c = r.next(); bool up = side == 1 || (side == 2 && (c & 1)), same = ties && (c & 2);
        if (up) { if (!same || high == 4 * N) high--; val[t] = high; }
        else { if (!same || low == 0) low++; val[t] = low - 1; }
        open[t] = 0; made++; };
    std::sort(ids.begin(), ids.end(), [&](int x, int y) {
        if (open[x] && open[y] && made < cap) decide(x == cand ? x : y);
        if (open[x]) cand = x; else if (open[y]) cand = y;
        return val[x] < val[y]; });
    return val;
}
