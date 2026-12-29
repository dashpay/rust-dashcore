// Are the rounds counted over the whole sort or along each path of cuts?
// Random keys: far more rounds in all than the limit and no fallback.
// Adversary keys that cut at the low end, the high end or either end: the same
// limit, so going on with the left part and with the right part both count.
#include "battery.h"
#include "rounds.h"
int main() {
    Rng r{4242};
    for (int n : {300, 1000, 5000}) {
        auto say = [&](const char* w, const std::vector<u64>& k) { Rounds x = rounds_of(std::vector<int>(k.begin(), k.end()));
            printf("n=%d %-28s rounds=%d fallback=%d\n", n, w, x.rounds, x.fallback); };
        say("random", random_keys(n, 1 << 30, r));
        say("adversary, low end", adversary(n, 0, false, ~0ull, 1, r));
        say("adversary, high end", adversary(n, 1, false, ~0ull, 1, r));
        for (int i = 0; i < 4; i++) say("adversary, either end", adversary(n, 2, false, ~0ull, 1, r));
    }
}
