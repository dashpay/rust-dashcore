// Which bucket counts exist. The allocator notes the size of the array that is asked for and throws.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <random>
#include <unordered_map>
#include <vector>

static uint64_t asked;

template <class T> struct Note {
    using value_type = T;
    Note() = default;
    template <class U> Note(const Note<U>&) {}
    T* allocate(std::size_t n) {
        asked = n;
        throw std::bad_alloc();
    }
    void deallocate(T*, std::size_t) {}
    template <class U> bool operator==(const Note<U>&) const { return true; }
};
using Map = std::unordered_map<int, int, std::hash<int>, std::equal_to<int>, Note<std::pair<const int, int>>>;

// 0 = no array was asked for.
static uint64_t by_rehash(uint64_t n) {
    Map m;
    asked = 0;
    try { m.rehash(n); } catch (const std::bad_alloc&) {}
    return asked ? asked : m.bucket_count();
}
static uint64_t by_reserve(uint64_t n) {
    Map m;
    asked = 0;
    try { m.reserve(n); } catch (const std::bad_alloc&) {}
    return asked ? asked : m.bucket_count();
}
static uint64_t by_hint(uint64_t n) {
    asked = 0;
    try { Map m(n); return m.bucket_count(); } catch (const std::bad_alloc&) {}
    return asked;
}
static void line(const char* what, uint64_t n) {
    printf("%s %llu %llu %llu %llu\n", what, (unsigned long long)n, (unsigned long long)by_rehash(n),
           (unsigned long long)by_reserve(n), (unsigned long long)by_hint(n));
}

// Every n in from..to: does the answer change only just above a count that the walk found?
static void sweep(uint64_t from, uint64_t to) {
    std::vector<uint64_t> counts;
    for (uint64_t n = 0; n <= to; n = counts.back() + 1) counts.push_back(by_rehash(n));
    uint64_t bad = 0;
    size_t k = 0;
    for (uint64_t i = from; i <= to; i++) {
        while (counts[k] < i) k++;
        if (by_rehash(i) != counts[k] && bad++ < 20) printf("odd %llu\n", (unsigned long long)i);
    }
    printf("sweep %llu %llu odd %llu\n", (unsigned long long)from, (unsigned long long)to, (unsigned long long)bad);
}

// No argument: the list. `sweep from to`: the check of every n in a range.
int main(int argc, char** argv) {
    if (argc == 4) return sweep(strtoull(argv[2], 0, 10), strtoull(argv[3], 0, 10)), 0;
    // columns: kind, n, rehash(n), reserve(n), m(n)
    printf("# default %llu\n", (unsigned long long)Map().bucket_count());
    for (uint64_t n = 0; n <= 300; n++) line("small", n);
    std::vector<uint64_t> counts;
    uint64_t n = 0;
    for (;;) {
        uint64_t c = by_rehash(n);
        line("walk", n);
        if (!counts.empty() && c <= counts.back()) break;
        counts.push_back(c);
        if (c == UINT64_MAX) break;
        n = c + 1;
    }
    std::vector<uint64_t> at = counts;
    at.push_back(UINT64_MAX);
    for (int b = 0; b < 64; b++) at.push_back(uint64_t(1) << b);
    for (uint64_t c : at)
        for (int64_t d = -2; d <= 2; d++) line("side", c + uint64_t(d));
    // Around the counts above 2^50 reserve() and rehash() part, so look there in finer steps.
    for (uint64_t c : counts)
        for (int e = 1; c >> 50 && e < 16; e++)
            for (uint64_t d : {(uint64_t(1) << e) - 1, uint64_t(1) << e, (uint64_t(1) << e) + 1}) line("side", c + d), line("side", c - d);
    for (uint64_t d = 0; d < 4200; d += d < 1000 ? 25 : d < 1060 ? 1 : 100) line("side", UINT64_MAX - d);
    std::mt19937_64 r(1);
    for (int i = 0; i < 2000; i++) line("random", r() >> (r() % 64));
}
