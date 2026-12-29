// Does the way of inserting, the value's type or the key's type matter?
#include <array>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <random>
#include <string>
#include <unordered_map>

using ull = unsigned long long;
static const char* ways[] = {"emplace", "insert", "operator[]", "try_emplace", "insert_or_assign", "emplace_hint"};

template <class K, class V, class Make> static void run(const char* type, int way, Make make) {
    std::mt19937_64 r(7);
    std::unordered_map<K, V> m;
    uint64_t counts = 0, order = 0, wrong_bucket = 0;
    for (int i = 0; i < 60000; i++) {
        int k = int(r() % 6000) - 3000;
        K key = make(k);
        switch (i / 5000 % 2 ? r() % 3 : 3) {
        case 0: case 1: m.erase(key); break;
        default:
            if (way == 0) m.emplace(key, V());
            if (way == 1) m.insert({key, V()});
            if (way == 2) m[key];
            if (way == 3) m.try_emplace(key);
            if (way == 4) m.insert_or_assign(key, V());
            if (way == 5) m.emplace_hint(m.begin(), key, V());
        }
        if (r() % 3000 == 0) m.reserve(r() % 4000);
        if (r() % 9000 == 0) m.clear();
        counts = counts * 1000003 + m.bucket_count();
        wrong_bucket += m.bucket(key) != std::hash<K>()(key) % m.bucket_count();
        if (i % 200 == 0)
            for (auto& [q, v] : m) order = order * 1000003 + std::hash<K>()(q);
    }
    printf("%-22s %-16s counts %016llx order %016llx bucket is not hash %% count: %llu\n", type, ways[way], (ull)counts, (ull)order, (ull)wrong_bucket);
}

// A key that is in the map already, given to a map that is full.
static void known_key(int way) {
    std::unordered_map<int, int> m;
    for (int i = 0; i < 13; i++) m.emplace(i, 0);
    if (way == 0) m.emplace(5, 0);
    if (way == 1) m.insert({5, 0});
    if (way == 2) m[5];
    if (way == 3) m.try_emplace(5);
    if (way == 4) m.insert_or_assign(5, 0);
    if (way == 5) m.emplace_hint(m.begin(), 5, 0);
    printf("known key into a full map, %s: %zu buckets\n", ways[way], m.bucket_count());
}

// reserve() with an n that is too large for the conversion inside, with the normal allocator.
static void huge_reserve() {
    for (int len : {0, 1, 5, 13, 14, 100})
        for (uint64_t d : {0, 1, 1000, 1022, 1023}) {
            std::unordered_map<int, int> m;
            for (int i = 0; i < len; i++) m.emplace(i, 0);
            volatile uint64_t n = UINT64_MAX - d;
            size_t before = m.bucket_count();
            try {
                m.reserve(n);
                printf("huge %zu %d %llu %zu\n", before, len, (ull)n, m.bucket_count());
            } catch (const std::exception& e) { printf("huge %zu %d %llu throws, %zu\n", before, len, (ull)n, m.bucket_count()); }
        }
}

int main() {
    auto id = [](int k) { return k; };
    for (int w = 0; w < 6; w++) run<int, int>("int, int", w, id);
    run<int, char>("int, char", 0, id);
    run<int, std::string>("int, string", 0, id);
    run<int, std::shared_ptr<int>>("int, shared_ptr", 0, id);
    run<int, std::array<char, 500>>("int, 500 bytes", 0, id);
    run<int, std::array<char, 500>>("int, 500 bytes", 2, id);
    run<int64_t, int>("int64, int", 0, [](int k) { return int64_t(k) << 33; });
    run<std::string, int>("string, int", 0, [](int k) { return std::to_string(k); });
    run<std::string, int>("string, int", 2, [](int k) { return std::to_string(k); });
    for (int w = 0; w < 6; w++) known_key(w);
    huge_reserve();
}
