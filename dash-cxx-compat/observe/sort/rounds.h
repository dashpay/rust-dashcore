// Runs std::sort on keys and reports the scan rounds before the fallback.
// Two marks seen in probe 1: a round starts with "slot k+1 < slot k" right
// after slot k+1 was the left side of a pivot comparison, and only the
// fallback compares "slot < object outside the vector". The last pivot
// comparison has the last slot of the range on its right; 16 slots or fewer are
// no round.
#pragma once
#include <algorithm>
#include <cstdint>
#include <vector>
struct Rounds { int rounds = 0; bool fallback = false; long comparisons = 0; int first_slot = -1; };
inline Rounds rounds_of(const std::vector<int>& keys) {
    struct E { int key; int id; };
    int n = keys.size(); std::vector<E> v;
    for (int i = 0; i < n; i++) v.push_back({keys[i], i});
    const uintptr_t b = (uintptr_t)v.data(); Rounds r; bool seen_t = false; int fixed = -1, p1 = -1, p2 = -1, p3 = -1, last = -1;
    auto slot = [&](const E& e) -> int { uintptr_t a = (uintptr_t)&e; return a < b || a >= b + n * sizeof(E) ? -1 : int((a - b) / sizeof(E)); };
    std::sort(v.begin(), v.end(), [&](const E& x, const E& y) {
        int i = slot(x), j = slot(y); r.comparisons++;
        if (i < 0) seen_t = true;
        if (j < 0 && !r.fallback) { r.fallback = true; r.first_slot = fixed; }
        if (!seen_t && !r.fallback && i == j + 1 && (i == p1 || i == p2 || i == p3) && last - j >= 16) { r.rounds++; fixed = j; }
        p3 = p2; p2 = p1; p1 = i; last = j;
        return x.key < y.key; });
    return r;
}
