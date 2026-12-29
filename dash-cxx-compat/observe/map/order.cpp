// The order in which a map gives its elements, before and after one operation.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <unordered_map>

using Map = std::unordered_map<int, int>;

static void show(const Map& m) {
    printf(" [%zu:", m.bucket_count());
    for (auto& [k, v] : m) printf(" %d", k);
    printf(" ]");
}

// Steps by hand: +k inserts, -k erases, c clears, r<n> reserves.
static void by_hand(size_t hint, const char* script) {
    Map m(hint);
    printf("hand %zu", hint);
    show(m);
    puts("");
    for (const char* p = script; *p;) {
        char* end;
        char op = *p++;
        long n = strtol(p, &end, 10);
        p = end;
        while (*p == ' ') p++;
        if (op == '+') m.emplace(int(n), 0);
        if (op == '-') m.erase(int(n));
        if (op == 'c') m.clear();
        if (op == 'r') m.reserve(size_t(n));
        printf("  %c%ld", op, n);
        show(m);
        puts("");
    }
}

static void random_steps(uint64_t seed) {
    std::mt19937_64 r(seed);
    Map m(r() % 30);
    int spread = int(5 + r() % 60);
    for (int i = 0; i < 60; i++) {
        int key = int(r() % uint64_t(2 * spread)) - spread;
        int kind = int(r() % 20);
        if (kind < 13 && m.count(key)) continue;
        if (kind >= 13 && kind < 18 && !m.count(key)) continue;
        printf(kind < 13 ? "insert %d" : kind < 18 ? "erase %d" : kind == 18 ? "reserve %d" : "clear 0", kind == 18 ? abs(key) : key);
        show(m);
        if (kind < 13) m.emplace(key, 0);
        else if (kind < 18) m.erase(key);
        else if (kind == 18) m.reserve(size_t(abs(key)));
        else if (i % 3 == 0) m.clear();
        else m.reserve(0);
        if (kind == 19 && i % 3) printf(" =reserve0");
        show(m);
        puts("");
    }
}

int main() {
    puts("# keys apart, then colliding, 11 buckets");
    by_hand(11, "+1 +2 +3 +12 +23 +34 +13 +0 +11");
    puts("# erase first, middle, last of a bucket; first and last of the map");
    by_hand(11, "+5 +1 +12 +23 +34 +7 -1 +1 -23 -12 +23 +45 -7 -5 +5");
    puts("# growth of small maps, keys apart and colliding");
    by_hand(5, "+1 +2 +3 +4 +0 +9 +8");
    by_hand(5, "+1 +6 +11 +16 +21 +2 +7");
    puts("# repeated change of the count");
    by_hand(7, "+1 +8 +15 +2 +9 +3 r11 r23 r7 r11 r7 r7 r13");
    puts("# negative keys");
    by_hand(7, "+-1 +-2 +-8 +1 +6 +-2147483648 +2147483647 r50");
    for (int k : {0, 1, -1, -2, -7, 2147483647, -2147483647 - 1}) {
        Map m(1000);
        printf("bucket %d %zu of %zu, hash %llu\n", k, m.bucket(k), m.bucket_count(), (unsigned long long)std::hash<int>()(k));
    }
    puts("# random steps: operation, order before, order after");
    for (uint64_t s = 1; s <= 60; s++) random_steps(s);
}
