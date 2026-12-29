// For every length and several shapes: the number of comparisons and the
// places of the first comparisons. Shows where the behaviour changes.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
struct E { int key; int id; };
int main() {
    const char* names[] = {"sorted", "reversed", "equal"};
    for (int s = 0; s < 3; s++) for (int n = 0; n <= 40; n++) {
        std::vector<E> v;
        for (int i = 0; i < n; i++) v.push_back({s == 0 ? i : s == 1 ? n - i : 0, i});
        const E* b = v.data(); std::string head; long c = 0;
        auto pl = [&](const E* p) { uintptr_t a = (uintptr_t)p, q = (uintptr_t)b;
            return a < q || a >= q + n * sizeof(E) ? std::string("T") : std::to_string((a - q) / sizeof(E)); };
        std::sort(v.begin(), v.end(), [&](const E& x, const E& y) {
            if (c++ < 7) head += " " + pl(&x) + "<" + pl(&y) + "=" + (x.key < y.key ? "1" : "0");
            return x.key < y.key; });
        printf("%-8s n=%2d cmps=%4ld first:%s\n", names[s], n, c, head.c_str());
    }
}
