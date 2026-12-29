// The number of rounds before the fallback, for every length in [from, to], on
// adversary keys. Prints a line where the answer changes. With "powers", the
// lengths around powers of two instead.
#include "adversary.h"
#include "rounds.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
int main(int argc, char** argv) {
    int last = -1; bool lastf = false;
    auto one = [&](int n, bool always) {
        Rounds r = rounds_of(adversary(n));
        if (always || r.rounds != last || r.fallback != lastf)
            printf("n=%d rounds=%d fallback=%d last fixed slot=%d\n", n, r.rounds, r.fallback, r.first_slot);
        last = r.rounds; lastf = r.fallback; };
    if (argc == 2) { for (int k = 13; k <= 20; k++) for (int d = -1; d <= 1; d++) one((1 << k) + d, true); }
    else for (int n = atoi(argv[1]); n <= atoi(argv[2]); n++) one(n, false);
}
