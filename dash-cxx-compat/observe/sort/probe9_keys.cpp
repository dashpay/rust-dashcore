// Reads lines of plain keys, writes "keys | final order | number of
// comparisons | sum of comparisons | rounds, fallback" for each.
#include "battery.h"
#include "rounds.h"
#include <iostream>
#include <sstream>
int main() {
    std::string s;
    while (std::getline(std::cin, s)) {
        std::istringstream in(s); std::vector<u64> k; u64 x; while (in >> x) k.push_back(x);
        Totals t; run(k, t);
        std::vector<Item> v; for (size_t i = 0; i < k.size(); i++) v.push_back({k[i], i});
        std::sort(v.begin(), v.end(), [](const Item& a, const Item& b) { return a.key < b.key; });
        for (size_t i = 0; i < k.size(); i++) printf("%s%llu", i ? " " : "", (unsigned long long)k[i]);
        printf("|"); for (size_t i = 0; i < v.size(); i++) printf("%s%llu", i ? " " : "", (unsigned long long)v[i].id);
        Rounds r = rounds_of(std::vector<int>(k.begin(), k.end()));
        printf("|%llu|%016llx|%d %d\n", (unsigned long long)t.count, (unsigned long long)t.cmps.h, r.rounds, r.fallback);
    }
}
