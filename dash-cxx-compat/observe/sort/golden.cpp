// Writes the checksums that tests/battery.rs compares with.
// Line: name n a b c seed inputs | keys-sum comparisons comparisons-sum order-sum
#include "battery.h"
#include "rounds.h"
#include <cstring>
static void line(const char* name, long n, long a, long b, long c, u64 seed, long inputs, const Totals& t) {
    printf("%s %ld %ld %ld %ld %llu %ld %016llx %llu %016llx %016llx\n", name, n, a, b, c, (unsigned long long)seed, inputs,
        (unsigned long long)t.keys.h, (unsigned long long)t.count, (unsigned long long)t.cmps.h, (unsigned long long)t.order.h);
}
static const long LARGE[] = {255, 256, 257, 1000, 1023, 1024, 4095, 4096, 10000, 32768, 65535, 65536, 100000};
int main(int, char** argv) {
    std::string part = argv[1]; u64 seed = 1;
    if (part == "random") {
        for (u64 kinds : {1ull, 2ull, 3ull, 5ull, 1ull << 30}) for (int n = 0; n <= 200; n++) {
            Rng r{++seed}; Totals t; for (int i = 0; i < 100; i++) run(random_keys(n, kinds, r), t);
            line("random", n, kinds, 0, 0, seed, 100, t); }
        for (long n : LARGE) for (u64 kinds : {2ull, 3ull, 5ull, 1000ull, 1ull << 30}) {
            Rng r{++seed}; Totals t; int c = n > 20000 ? 2 : 10; for (int i = 0; i < c; i++) run(random_keys(n, kinds, r), t);
            line("random", n, kinds, 0, 0, seed, c, t); }
    } else if (part == "shaped") {
        for (int s = 0; s < 4; s++) for (int d : {1, 2, 7}) {
            for (int n = 0; n <= 200; n++) { Totals t; run(shaped(n, s, d), t); line("shaped", n, s, d, 0, 0, 1, t); }
            for (long n : LARGE) { Totals t; run(shaped(n, s, d), t); line("shaped", n, s, d, 0, 0, 1, t); } }
    } else if (part == "all") {
        for (auto [n, kinds] : {std::pair{9, 3}, {11, 3}, {15, 2}, {16, 2}, {17, 2}, {18, 2}, {19, 2}}) {
            Totals t; long c = 1; for (int i = 0; i < n; i++) c *= kinds;
            for (long x = 0; x < c; x++) { std::vector<u64> k(n); long y = x; for (auto& e : k) { e = y % kinds; y /= kinds; } run(k, t); }
            line("all", n, kinds, 0, 0, 0, c, t); }
    } else if (part == "adversary") {
        long reached = 0, total = 0, small = 1 << 30; std::vector<int> least(3, 1 << 30);
        auto one = [&](long n, int side, int mode, int c) {
            // mode: 0 no ties, no cap; 1 ties, no cap; 2 cap, one middle key; 3 cap, three middle keys; 4 ties, cap, five middle keys
            int lg = 0; while ((n >> (lg + 1)) != 0) lg++;
            bool ties = mode == 1 || mode == 4; u64 cap = mode < 2 ? ~0ull : 4 * lg + 1, kinds = mode < 3 ? 1 : mode == 3 ? 3 : 5;
            Rng r{++seed}; Totals t;
            for (int i = 0; i < c; i++) { auto k = adversary(n, side, ties, cap, kinds, r); run(k, t);
                bool f = rounds_of(std::vector<int>(k.begin(), k.end())).fallback; total++; reached += f; if (f && n < least[side]) least[side] = n; }
            line("adversary", n, side, mode, 0, seed, c, t); };
        for (int side = 0; side < 3; side++) for (int mode = 0; mode < 5; mode++) {
            for (int n = 17; n <= 200; n++) one(n, side, mode, 20);
            for (long n : LARGE) one(n, side, mode, 1); }
        fprintf(stderr, "adversary inputs: %ld, fallback reached: %ld, least length per side: %d %d %d\n", total, reached, least[0], least[1], least[2]);
    }
}
