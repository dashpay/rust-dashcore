// Which ranges are worked on, in which order. Every scan compares slots with
// one fixed slot; the first comparison of a range is between three slots
// around it. Prints the comparisons between two slots of the vector, grouped:
// "lo: ..." starts when the fixed slot changes. Keys: argument list or random.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <vector>
struct E { int key; int id; };
int main(int argc, char** argv) {
    int n = atoi(argv[1]), kinds = atoi(argv[2]); unsigned seed = atoi(argv[3]);
    std::mt19937 g(seed); std::vector<E> v;
    for (int i = 0; i < n; i++) v.push_back({(int)(g() % kinds), i});
    const E* b = v.data();
    printf("n=%d kinds=%d seed=%u keys:", n, kinds, seed); for (auto& e : v) printf(" %d", e.key); printf("\n");
    auto pl = [&](const E* p) { uintptr_t a = (uintptr_t)p, q = (uintptr_t)b;
        return a < q || a >= q + n * sizeof(E) ? std::string("T") : std::to_string((a - q) / sizeof(E)); };
    int col = 0;
    std::vector<E> before(v.begin(), v.end());
    std::sort(v.begin(), v.end(), [&](const E& x, const E& y) {
        std::string ch;
        for (int i = 0; i < n; i++) if (b[i].id != before[i].id) { ch += " " + std::to_string(i) + ":#" + std::to_string(b[i].id); before[i] = b[i]; }
        if (!ch.empty()) { printf("\n   changed%s\n", ch.c_str()); col = 0; }
        printf(" %s<%s=%d", pl(&x).c_str(), pl(&y).c_str(), x.key < y.key);
        if (++col % 14 == 0) printf("\n");
        return x.key < y.key; });
    printf("\norder:"); for (auto& e : v) printf(" %d", e.id); printf("\n");
}
