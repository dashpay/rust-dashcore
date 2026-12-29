// Finds adversary keys for the given length and prints them as plain keys.
#include "adversary.h"
#include <cstdio>
#include <cstdlib>
int main(int, char** argv) { for (int k : adversary(atoi(argv[1]))) printf("%d ", k); printf("\n"); }
