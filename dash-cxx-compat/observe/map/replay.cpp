// Plays random scripts on a real map: replay <first seed> <last seed>.
// One line per seed: the seed, then a checksum after every 100 operations. tests/replay.rs plays the same scripts.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <unordered_map>
#include <vector>

struct Random {
    uint64_t x;
    uint64_t next() {
        x = x * 6364136223846793005u + 1442695040888963407u;
        return x >> 33;
    }
    uint64_t below(uint64_t n) { return next() % n; }
};

static int draw_key(Random& r, uint64_t seed) {
    static const int ranges[] = {40, 600, 20000};
    static const int steps[] = {13, 29, 59, 127, 257, 541, 1109};
    uint64_t shape = seed % 5;
    if (shape < 3) return int(r.below(2 * ranges[shape])) - ranges[shape];
    if (shape == 3) {
        uint32_t high = uint32_t(r.next()) << 1;
        return int(high ^ uint32_t(r.next()));
    }
    int key = (int(r.below(400)) - 200) * steps[seed / 5 % 7];
    return key + int(r.below(3));
}

static uint32_t checksum(const std::unordered_map<int, uint64_t>& m) {
    uint64_t h = 0;
    auto mix = [&](uint64_t word) {
        h = (h ^ word) * 0x9E3779B97F4A7C15u;
        h ^= h >> 32;
    };
    mix(m.bucket_count());
    mix(m.size());
    for (auto& [key, value] : m) mix(uint32_t(key)), mix(value);
    return uint32_t(h);
}

static uint64_t inserts, erases, clears, hints, reserves, changes, into_filled, largest;

static void play(uint64_t seed) {
    Random r{seed};
    r.next();
    std::unordered_map<int, uint64_t> m;
    std::vector<int> live;
    uint64_t phase_length = seed % 2 ? 1000 : 5000, percent = 80;
    printf("%llu", (unsigned long long)seed);
    for (uint64_t op = 0; op < 20000;) {
        if (op % phase_length == 0) {
            static const uint64_t percents[] = {90, 70, 50, 15};
            percent = percents[r.below(4)];
        }
        // Every fourth script hardly ever starts over, so its map gets large.
        uint64_t rare = r.below(seed % 4 ? 2000 : 40000), before = m.bucket_count();
        if (rare == 0) {
            m.clear();
            live.clear();
            clears++;
        } else if (rare <= 2) {
            m.reserve(r.below(5000));
            reserves++;
        } else if (rare == 3) {
            m = std::unordered_map<int, uint64_t>(r.below(3000));
            live.clear();
            hints++;
        } else {
            bool insert = live.empty() || r.below(100) < percent;
            if (insert) {
                int key = draw_key(r, seed);
                if (!m.count(key)) {
                    m.emplace(key, op);
                    live.push_back(key);
                    inserts++;
                    into_filled += m.bucket_size(m.bucket(key)) > 1;
                } else if (r.below(4) == 0) {
                    insert = false;
                } else {
                    continue;
                }
            }
            if (!insert) {
                uint64_t at = r.below(live.size());
                m.erase(live[at]);
                live[at] = live.back();
                live.pop_back();
                erases++;
            }
        }
        changes += m.bucket_count() != before;
        if (m.size() > largest) largest = m.size();
        if (++op % 100 == 0) printf(" %08x", checksum(m));
    }
    puts("");
}

int main(int argc, char** argv) {
    if (argc != 3) return 1;
    for (uint64_t seed = strtoull(argv[1], 0, 10), last = strtoull(argv[2], 0, 10); seed <= last; seed++) play(seed);
    printf("# %llu inserts (%llu into a filled bucket), %llu erases, %llu clears, %llu m(n), %llu reserves; %llu changes of the count, largest map %llu\n",
           (unsigned long long)inserts, (unsigned long long)into_filled, (unsigned long long)erases, (unsigned long long)clears,
           (unsigned long long)hints, (unsigned long long)reserves, (unsigned long long)changes, (unsigned long long)largest);
}
