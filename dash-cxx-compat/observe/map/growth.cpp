// When does the bucket count change while elements go in, and to what?
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <new>
#include <random>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

using ull = unsigned long long;
using Map = std::unordered_map<int, char>;

// Inserts 0, 1, 2... (from `key` on) until the count has changed `times` times; prints "len>count":
// the insertion that made the map hold len+1 elements led to that count.
static void grow(Map& m, int key, int times, size_t stop = SIZE_MAX) {
    size_t c = m.bucket_count();
    while (times && m.size() < stop) {
        size_t len = m.size();
        m.emplace(key++, 0);
        if (m.bucket_count() != c) {
            c = m.bucket_count();
            printf(" %zu>%zu", len, c);
            times--;
        }
    }
    puts("");
}

static void fill(Map& m, size_t len) {
    for (int i = int(m.size()); m.size() < len; i++) m.emplace(i, 0);
}

static void one_by_one() {
    Map m;
    printf("empty %zu:", m.bucket_count());
    grow(m, 0, 1000, 30000000);
}

static void hints() {
    for (size_t n = 0; n <= 600; n++) {
        Map m(n);
        printf("hint %zu %zu:", n, m.bucket_count());
        grow(m, 0, 3);
    }
    for (size_t n = 0; n <= 600; n++) {
        Map m;
        m.reserve(n);
        printf("reserve %zu %zu:", n, m.bucket_count());
        grow(m, 0, 3);
    }
    for (size_t n = 600; n < 1000000;) {
        Map m(n);
        printf("hint %zu %zu:", n, m.bucket_count());
        n = m.bucket_count() + 1;
        grow(m, 0, 1);
    }
}

// reserve(n) on a map that was made with m(hint) and holds len elements.
static void reserves() {
    for (size_t hint : {0, 1, 2, 3, 7, 29, 100, 400})
        for (size_t len : {0, 1, 2, 3, 5, 7, 11, 12, 13, 14, 28, 29, 30, 58, 59, 60, 97, 126, 127, 128, 130})
            for (size_t n : {0, 1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14, 27, 28, 29, 30, 31, 58, 59, 60, 61, 96, 97, 98, 126, 127, 128, 129, 137, 138, 200, 300, 500}) {
                Map m(hint);
                fill(m, len);
                size_t before = m.bucket_count();
                m.reserve(n);
                printf("on %zu %zu %zu %zu:", before, len, n, m.bucket_count());
                grow(m, int(len), 2);
            }
}

static void clears() {
    for (size_t len = 0; len <= 200; len++) {
        Map m;
        fill(m, len);
        size_t a = m.bucket_count();
        for (size_t i = 0; i < len; i++) {
            m.erase(int(i));
            if (m.bucket_count() != a) puts("erase changed the count");
        }
        printf("erased %zu %zu %zu:", len, a, m.bucket_count());
        grow(m, 0, 2);
        Map k;
        fill(k, len);
        k.clear();
        printf("cleared %zu %zu %zu:", len, a, k.bucket_count());
        grow(k, 0, 2);
    }
}

// Does the count after an operation depend on anything but the count, len and n before it?
static void state(uint64_t seed) {
    std::mt19937_64 r(seed);
    std::map<std::tuple<int, size_t, size_t, size_t>, size_t> seen;
    ull ops = 0, again = 0, odd = 0;
    while (ops < 4000000) {
        Map m(r() % 2 ? r() % 200 : 0);
        for (int step = 0; step < 400; step++) {
            size_t c = m.bucket_count(), len = m.size(), n = 0;
            int kind = int(r() % 40);
            if (kind == 0) n = r() % 300, m.reserve(n);
            else if (kind == 1) m.clear();
            else if (kind < 16) kind = 2, m.erase(int(r() % 300));
            else {
                kind = 3;
                int key = int(r() % 300);
                if (m.count(key)) continue;
                m.emplace(key, 0);
            }
            ops++;
            auto [it, fresh] = seen.try_emplace({kind, c, len, n}, m.bucket_count());
            again += !fresh;
            if (it->second != m.bucket_count() && odd++ < 20)
                printf("odd kind %d count %zu len %zu n %zu: %zu, earlier %zu\n", kind, c, len, n, m.bucket_count(), it->second);
        }
    }
    printf("state %llu seen-again-often %d odd %llu\n", (ull)seed, again > ops / 2, odd);
}

// The growth step of counts too large to fill. A small load factor makes the second insertion grow.
// The bucket array is one small file mapped over and over, so it needs hardly any memory.
static uint64_t asked;
static uint64_t limit;
template <class T> struct Wide {
    using value_type = T;
    Wide() = default;
    template <class U> Wide(const Wide<U>&) {}
    static constexpr size_t piece = size_t(1) << 26;
    static size_t round(size_t n) { return (n * sizeof(T) + piece - 1) / piece * piece; }
    T* allocate(std::size_t n) {
        asked = n;
        if (n > limit) throw std::bad_alloc();
        static int fd = [] { int f = memfd_create("p", 0); if (f < 0 || ftruncate(f, piece)) abort(); return f; }();
        size_t size = round(n);
        char* p = (char*)mmap(nullptr, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p == MAP_FAILED) abort();
        for (size_t at = 0; at < size; at += piece)
            if (mmap(p + at, piece, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED) abort();
        return (T*)p;
    }
    void deallocate(T* p, std::size_t n) { munmap(p, round(n)); }
    template <class U> bool operator==(const Wide<U>&) const { return true; }
};
static void wide(uint64_t from, uint64_t to) {
    using W = std::unordered_map<int, char, std::hash<int>, std::equal_to<int>, Wide<std::pair<const int, char>>>;
    for (uint64_t n = from; n <= to;) {
        W m;
        limit = 0;
        try { m.rehash(n); } catch (const std::bad_alloc&) {}
        uint64_t c = asked;
        limit = UINT64_MAX;
        // Lowering the load factor after the array is there makes the next growth ask for more room
        // than a normal one does, so it is lowered before.
        m.max_load_factor(float(1.8 / double(c)));
        m.rehash(n);
        m.emplace(1, 0);
        if (m.bucket_count() != c) puts("grew too early");
        limit = c;
        try {
            m.emplace(2, 0);
            puts("no growth");
        } catch (const std::bad_alloc&) {}
        printf("wide %llu %llu\n", (ull)c, (ull)asked);
        fflush(stdout);
        n = c + 1;
    }
}

int main(int argc, char** argv) {
    std::string what = argc > 1 ? argv[1] : "";
    if (what == "one") one_by_one();
    if (what == "hints") hints();
    if (what == "reserves") reserves();
    if (what == "clears") clears();
    if (what == "state") state(strtoull(argv[2], 0, 10));
    if (what == "wide") wide(strtoull(argv[2], 0, 10), strtoull(argv[3], 0, 10));
}
