// Is the fallback reached at lengths 17 to 36? Random local search over keys.
// The score is the length of the longest range after the most rounds, worked
// out from the comparisons of the compiled sort itself: a round starts with
// slot lo+1 against the centre, and its last slot gives the length. A range of
// 16 or fewer is no round (probe 2): that is the fallback comparing two slots.
#include "battery.h"
#include <cstdlib>
#include <cstring>
struct Seen { int depth = 0, len = 0; bool fallback = false; int fallback_depth = 0; };
static Seen look(const std::vector<int>& keys) {
    static Item v[64]; int n = keys.size(); for (int i = 0; i < n; i++) v[i] = {(u64)keys[i], (u64)i};
    // ranges are known by their first slot and their end; depth is one more than the smallest range around it
    struct Range { int lo, hi, depth; }; static Range known[256]; int kn = 0; known[kn++] = {0, n, 0};
    Seen s; int p[4] = {-1, -1, -1, -1}, q[4] = {-1, -1, -1, -1}; int depth = 0; bool closing = false;
    auto slot = [&](const Item& e) -> int { uintptr_t a = (uintptr_t)&e, b = (uintptr_t)v; return a < b || a >= b + n * sizeof(Item) ? -1 : int((a - b) / sizeof(Item)); };
    std::sort(v, v + n, [&](const Item& x, const Item& y) {
        int i = slot(x), j = slot(y);
        if (i < 0) closing = true;
        if (j < 0 && !s.fallback) { s.fallback = true; s.fallback_depth = depth; }
        if (!closing && !s.fallback && i == j + 1 && (p[0] == i || p[1] == i || p[2] == i) && q[0] - j >= 16) {
            // the last pivot comparison has the last slot of the range on its right (probe 3)
            int lo = j, end = q[0] + 1, best = 0, blen = 1000;
            for (int t = 0; t < kn; t++) if (known[t].lo <= lo && known[t].hi >= end && (known[t].hi - known[t].lo) <= blen) { blen = known[t].hi - known[t].lo; best = known[t].depth; }
            depth = best + 1; if (kn < 256) known[kn++] = {lo, end, depth};
            if (depth > s.depth || (depth == s.depth && end - lo > s.len)) { s.depth = depth; s.len = end - lo; }
        }
        p[3] = p[2]; p[2] = p[1]; p[1] = p[0]; p[0] = i; q[3] = q[2]; q[2] = q[1]; q[1] = q[0]; q[0] = j;
        return x.key < y.key; });
    return s;
}
int main(int argc, char** argv) {
    int from = atoi(argv[1]), to = atoi(argv[2]); long steps = atol(argv[3]);
    for (int n = from; n <= to; n++) {
        Rng r{(u64)n * 1000 + 5}; long tries = 0; Seen top; std::vector<int> topk; bool found = false; int fd = 0;
        for (int start = 0; start < 40 && !found; start++) {
            auto a = adversary(n, start % 3, start % 2, ~0ull, 1, r); std::vector<int> k(a.begin(), a.end());
            std::vector<int> o(k); std::sort(o.begin(), o.end()); for (int& x : k) x = std::lower_bound(o.begin(), o.end(), x) - o.begin();
            Seen cur = look(k);
            for (long i = 0; i < steps / 40; i++) {
                auto c = k; int m = 1 + r.next() % 3;
                while (m--) { int x = r.next() % n, y = r.next() % n; switch (r.next() % 3) { case 0: std::swap(c[x], c[y]); break; case 1: c[x] = c[y]; break; default: c[x] = r.next() % n; } }
                Seen s = look(c); tries++;
                if (s.depth > cur.depth || (s.depth == cur.depth && s.len >= cur.len)) { k = c; cur = s; }
                if (s.fallback) { found = true; fd = s.fallback_depth; k = c; break; }
            }
            if (found || cur.depth > top.depth || (cur.depth == top.depth && cur.len > top.len)) { top = cur; topk = k; }
        }
        printf("n=%d tries=%ld most rounds=%d last round length=%d fallback=%d after %d rounds; keys:", n, tries, top.depth, top.len, found, fd);
        for (int x : topk) printf(" %d", x); printf("\n"); fflush(stdout);
    }
}
