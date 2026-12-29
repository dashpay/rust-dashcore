// Logs every comparison and every move of std::sort on small inputs.
// An element is named by its first position (#n). A place is a slot of the
// vector (0..n-1) or T for an object outside the vector.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include <cstdint>

struct E;
static const E* base; static size_t count; static bool logging;
static std::string place(const E* p);
struct E {
    int key; int id;
    E(int k, int i) : key(k), id(i) {}
    E(E&& o) : key(o.key), id(o.id) { note("new", &o); }
    E& operator=(E&& o) { key = o.key; id = o.id; note("mov", &o); return *this; }
    void note(const char* w, const E* from) const {
        if (logging) printf("  %s %s <- %s   #%d\n", w, place(this).c_str(), place(from).c_str(), id);
    }
};
static std::string place(const E* p) {
    uintptr_t a = (uintptr_t)p, b = (uintptr_t)base;
    if (a < b || a >= b + count * sizeof(E)) return "T";
    return std::to_string((a - b) / sizeof(E));
}
int main(int argc, char** argv) {
    // arguments: keys
    std::vector<E> v; v.reserve(argc);
    for (int i = 1; i < argc; i++) v.emplace_back(atoi(argv[i]), i - 1);
    base = v.data(); count = v.size(); logging = true;
    std::sort(v.begin(), v.end(), [](const E& a, const E& b) {
        bool r = a.key < b.key;
        printf("  cmp %s < %s = %d   #%d #%d\n", place(&a).c_str(), place(&b).c_str(), r, a.id, b.id);
        return r;
    });
    logging = false;
    printf("order:"); for (auto& e : v) printf(" %d", e.id); printf("\n");
}
