// What the node uses beyond order.cpp and kinds.cpp.
//   uses keys             : an enum key, uint64_t keys, a known key inserted with a hint
//   uses script OPS SEED  : random operations, with a checksum after every 100 of them: insert with
//                           the last iterator as the hint, erase while walking, write out and read back
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

using u64 = uint64_t;
struct Rng {
    u64 s;
    u64 next() {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        return s * 0x2545F4914F6CDD1DULL;
    }
    u64 below(u64 n) { return (next() >> 11) % n; }
};

enum class Id : int32_t {};

using Map = std::unordered_map<int, u64>;

static uint32_t sum(const Map& m) {
    u64 h = 0;
    auto mix = [&](u64 w) { h = (h ^ w) * 0x9E3779B97F4A7C15ULL; h ^= h >> 32; };
    mix(m.bucket_count());
    mix(m.size());
    for (auto& [k, v] : m) { mix(u64(uint32_t(k))); mix(v); }
    return uint32_t(h);
}

static void keys() {
    // 1. an enum key hashes as its int
    std::unordered_map<Id, int> e(1000);
    for (int k : {10001, 10016, 0, 1, -1, -7, 2147483647, -2147483647 - 1}) {
        Id id = Id(k);
        printf("enum %d bucket %zu of %zu hash %llu\n", k, e.bucket(id), e.bucket_count(), (unsigned long long)std::hash<Id>()(id));
    }
    // 2. uint64_t keys: bucket is key % count, and bucket_size counts the keys of a bucket
    Rng r{12345};
    u64 odd = 0, checked = 0;
    for (size_t n : {size_t(1), size_t(2), size_t(13), size_t(14), size_t(1000), size_t(65535), size_t(200000)}) {
        std::unordered_map<u64, uint16_t> m(n);
        std::vector<uint32_t> counts(m.bucket_count());
        for (size_t i = 0; i < n; i++) {
            u64 id = r.next() >> 16;  // 48 bits
            if (i % 7 == 0) id = (r.below(50)) * m.bucket_count() + 3;  // crowd one bucket
            size_t before = m.size();
            m[id] = uint16_t(i);
            if (m.size() != before) counts[id % m.bucket_count()]++;
            odd += m.bucket(id) != id % m.bucket_count();
            odd += m.bucket_size(m.bucket(id)) != counts[id % m.bucket_count()];
            odd += std::hash<u64>()(id) != id;
            checked++;
        }
        printf("u64 n %zu buckets %zu size %zu\n", n, m.bucket_count(), m.size());
    }
    printf("u64 checked %llu odd %llu\n", (unsigned long long)checked, (unsigned long long)odd);
    // 3. a known key with insert(hint, pair) into a full map
    Map f;
    for (int i = 0; i < 13; i++) f.emplace(i, 0);
    auto it = f.insert(f.begin(), std::pair<int, u64>{5, 0});
    printf("known key, insert with hint: %zu buckets, returned key %d\n", f.bucket_count(), it->first);
}

static void script(long ops, u64 seed) {
    Rng r{seed};
    auto m = std::make_unique<Map>();
    u64 stamp = 0;
    for (long i = 0; i < ops; i++) {
        size_t count = m->bucket_count();
        u64 shape = r.below(4);
        // keys: small range, around multiples of the count (crowded buckets), negative, wide
        int key;
        if (shape == 0) key = int(r.below(60)) - 30;
        else if (shape == 1) {
            u64 a = r.below(9);
            u64 b = r.below(2);
            key = int(uint32_t(a * count) + uint32_t(b) - uint32_t(4 * count));
        }
        else if (shape == 2) key = -int(r.below(2000)) - 1;
        else key = int(uint32_t(r.next()));
        u64 op = r.below(100);
        if (op < 40) {  // operator[] with a new or a known key
            (*m)[key] = ++stamp;
        } else if (op < 50) {  // the hint is where the last one went
            auto mi = m->begin();
            for (int k = 0; k < 3; k++) {
                int at = int(uint32_t(key) + uint32_t(k) * uint32_t(count));
                ++stamp;
                mi = m->insert(mi, std::pair<int, u64>{at, stamp});
            }
        } else if (op < 75) {
            m->erase(key);
        } else if (op < 82) {  // erase through the iterator while walking
            u64 mod = 2 + r.below(5), rest = r.below(mod);
            for (auto it = m->begin(); it != m->end();) {
                if (u64(uint32_t(it->first)) % mod == rest) m->erase(it++);
                else ++it;
            }
        } else if (op < 84) {
            m->clear();
        } else if (op < 92) {
            m->reserve(r.below(3) == 0 ? r.below(4) : r.below(3 * m->size() + 40));
        } else if (op < 96) {  // written out and read back into the same map: clear, then insert with hints
            std::vector<std::pair<int, u64>> saved(m->begin(), m->end());
            if (r.below(2)) {  // repeated keys: the first stays
                std::vector<std::pair<int, u64>> half(saved.begin(), saved.begin() + saved.size() / 2);
                saved.insert(saved.end(), half.begin(), half.end());
            }
            m->clear();
            auto mi = m->begin();
            for (auto& item : saved) mi = m->insert(mi, item);
        } else if (op < 99) {  // read back into a new map
            std::vector<std::pair<int, u64>> saved(m->begin(), m->end());
            m = std::make_unique<Map>();
            auto mi = m->begin();
            for (auto& item : saved) mi = m->insert(mi, item);
        } else {
            m = std::make_unique<Map>(r.below(2) ? 0 : r.below(100));
        }
        if (i % 100 == 99) printf("script %llu %ld %08x\n", (unsigned long long)seed, i + 1, sum(*m));
    }
}

int main(int argc, char** argv) {
    std::string what = argc > 1 ? argv[1] : "";
    if (what == "keys") keys();
    if (what == "script") script(atol(argv[2]), strtoull(argv[3], 0, 10));
}
