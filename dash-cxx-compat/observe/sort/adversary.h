// McIlroy's adversary: keys are decided while the sort runs. The result is a
// plain permutation of keys that makes this sort degrade.
#pragma once
#include <algorithm>
#include <vector>
inline std::vector<int> adversary(int n) {
    std::vector<int> ids(n), val(n, n + 1); int solid = 0, cand = 0; const int gas = n + 1;
    for (int i = 0; i < n; i++) ids[i] = i;
    std::sort(ids.begin(), ids.end(), [&](int x, int y) {
        if (val[x] == gas && val[y] == gas) { if (x == cand) val[x] = solid++; else val[y] = solid++; }
        if (val[x] == gas) cand = x; else if (val[y] == gas) cand = y;
        return val[x] < val[y]; });
    for (int& k : val) if (k == gas) k = solid++;
    return val;
}
