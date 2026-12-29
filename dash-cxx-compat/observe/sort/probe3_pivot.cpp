// The pivot choice. Slots 1, n/2 and n-1 get every weak order of three keys;
// prints the comparisons before the scan starts and the slot that slot 0
// changed place with.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <vector>
struct E { int key; int id; };
int main() {
    for (int n : {17, 18, 40}) for (int a = 0; a < 3; a++) for (int b = 0; b < 3; b++) for (int c = 0; c < 3; c++) {
        std::vector<E> v;
        for (int i = 0; i < n; i++) v.push_back({1, i});
        v[1].key = a; v[n / 2].key = b; v[n - 1].key = c;
        const E* base = v.data(); bool open = true; int zero = -1;
        printf("n=%d keys %d %d %d:", n, a, b, c);
        std::sort(v.begin(), v.end(), [&](const E& x, const E& y) {
            if (open && base[0].id != 0) { open = false; zero = base[0].id; }
            if (open) printf(" %ld<%ld=%d", (long)(&x - base), (long)(&y - base), x.key < y.key);
            return x.key < y.key; });
        printf("  slot 0 <- slot %d\n", zero);
    }
}
