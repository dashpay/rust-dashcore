// Does the element type or the iterator matter? The same inputs are sorted as
// five types and through three kinds of iterators. Each line has the sum over
// all comparisons and over the final order; all lines must be equal.
#include "battery.h"
#include <deque>
#include <memory>
#include <cstring>
struct Big { u64 key; u64 id; char rest[48]; };
static_assert(sizeof(Big) == 64);
struct MoveOnly { std::unique_ptr<u64> key; u64 id; };
struct Own { u64 key; u64 id; bool operator<(const Own& o) const; };
static Totals* now;
bool Own::operator<(const Own& o) const { now->count++; now->cmps.add(id); now->cmps.add(o.id); return key < o.key; }
template <class T> T make(u64 k, u64 id);
template <> int make<int>(u64 k, u64 id) { return int(k * 100000 + id); }
template <> Item make<Item>(u64 k, u64 id) { return {k, id}; }
template <> Big make<Big>(u64 k, u64 id) { return {k, id, {}}; }
template <> MoveOnly make<MoveOnly>(u64 k, u64 id) { return {std::make_unique<u64>(k), id}; }
template <> std::string make<std::string>(u64 k, u64 id) { char b[64]; snprintf(b, 64, "%020llu/%030llu", (unsigned long long)k, (unsigned long long)id); return b; }
static u64 key(int x) { return x / 100000; }       static u64 id(int x) { return x % 100000; }
static u64 key(const Item& x) { return x.key; }    static u64 id(const Item& x) { return x.id; }
static u64 key(const Big& x) { return x.key; }     static u64 id(const Big& x) { return x.id; }
static u64 key(const MoveOnly& x) { return *x.key; } static u64 id(const MoveOnly& x) { return x.id; }
static u64 key(const std::string& x) { return strtoull(x.c_str(), 0, 10); } static u64 id(const std::string& x) { return strtoull(x.c_str() + 21, 0, 10); }
static std::vector<std::vector<u64>> inputs() {
    std::vector<std::vector<u64>> all; Rng r{77};
    for (int n = 0; n <= 120; n++) for (u64 kinds : {1, 2, 3, 5, 20000}) for (int i = 0; i < 4; i++) all.push_back(random_keys(n, kinds, r));
    for (int n = 36; n <= 300; n += 3) for (int side = 0; side < 3; side++) all.push_back(adversary(n, side, n % 2, 41, 3, r));
    all.push_back(random_keys(20000, 50, r)); all.push_back(adversary(5000, 2, true, 60, 5, r));
    return all;
}
static void show(const char* name, const Totals& t) { printf("%-28s comparisons %llu %016llx order %016llx\n", name, (unsigned long long)t.count, (unsigned long long)t.cmps.h, (unsigned long long)t.order.h); }
template <class T, class C> void with(const char* name, const std::vector<std::vector<u64>>& all) {
    Totals t;
    for (auto& k : all) { C c; for (size_t i = 0; i < k.size(); i++) c.push_back(make<T>(k[i], i));
        std::sort(c.begin(), c.end(), [&](const T& a, const T& b) { t.count++; t.cmps.add(id(a)); t.cmps.add(id(b)); return key(a) < key(b); });
        for (auto& e : c) t.order.add(id(e)); }
    show(name, t);
}
int main() {
    auto all = inputs();
    with<int, std::vector<int>>("int, vector", all);
    with<Item, std::vector<Item>>("16 bytes, vector", all);
    with<Big, std::vector<Big>>("64 bytes, vector", all);
    with<MoveOnly, std::vector<MoveOnly>>("move-only, vector", all);
    with<std::string, std::vector<std::string>>("string, vector", all);
    with<int, std::deque<int>>("int, deque", all);
    with<Big, std::deque<Big>>("64 bytes, deque", all);
    with<MoveOnly, std::deque<MoveOnly>>("move-only, deque", all);
    { Totals t; static Item a[20000];
      for (auto& k : all) { for (size_t i = 0; i < k.size(); i++) a[i] = {k[i], i};
        std::sort(a, a + k.size(), [&](const Item& x, const Item& y) { t.count++; t.cmps.add(x.id); t.cmps.add(y.id); return x.key < y.key; });
        for (size_t i = 0; i < k.size(); i++) t.order.add(a[i].id); }
      show("16 bytes, plain array", t); }
    { Totals t; now = &t;
      for (auto& k : all) { std::vector<Own> v; for (size_t i = 0; i < k.size(); i++) v.push_back({k[i], i}); std::sort(v.begin(), v.end()); for (auto& e : v) t.order.add(e.id); }
      show("own operator<, no comparison", t); }
}
