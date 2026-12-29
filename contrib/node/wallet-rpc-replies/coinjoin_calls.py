"""The mixing client's calls, for record.py. The wallets are those of calls.py."""

S = "ab" * 32
C = []


def c(ws, m, *ps):
    for w in ws.split(","):
        for p in ps:
            C.append((w, m, list(p)))


# A new wallet has a salt of its own: replace it by a known one.
c("d,l,b,e", "coinjoinsalt set", [S, True])
c("d,l,w,b,e,nope,", "coinjoinsalt get", [])
c("d", "coinjoinsalt get", [1])
c("d,w,nope", "coinjoinsalt", [], ["get"], ["now"], [1])
c("d,w,nope", "coinjoin", [], ["start"], ["now"], [1])
c(
    "d,w,nope",
    "coinjoinsalt set",
    [],
    [None],
    [1],
    ["ab"],
    ["zz" * 32],
    ["00" * 32],
    ["00" * 32, 1],
    [S, 1],
    [S, "true"],
    [S, None],
    [S, False],
    ["0123456789abcdef" * 4],
    [S, True, 1],
)
c("d", "coinjoinsalt get", [])
c("d,w,nope", "coinjoinsalt generate", [], [None], [False], [1], ["true"], [True, 1])
c(
    "d,w,nope",
    "setcoinjoinrounds",
    [],
    [None],
    ["4"],
    [1.5],
    [1],
    [2],
    [16],
    [17],
    [-1],
    [2147483648],
    [4, 1],
)
c(
    "d,w,nope",
    "setcoinjoinamount",
    [],
    [None],
    ["4"],
    [1.5],
    [1],
    [2],
    [21000000],
    [21000001],
    [2147483648],
    [1000, 1],
)
for name in ["reset", "stop", "status", "start"]:
    c("e,nope,", "coinjoin " + name, [], [1])
for w in ["d", "w"]:
    for name in ["status", "stop", "start", "start", "status", "stop", "stop", "reset", "start"]:
        c(w, "coinjoin " + name, [], [1])
    c(w, "coinjoinsalt generate", [], [True])
    c(w, "coinjoinsalt set", [S], [S, True], ["ab"])
    c(w, "coinjoin stop", [])
c("d,w,b,e,nope,", "getcoinjoininfo", [], [1])
c("d", "setcoinjoinrounds", [5])
c("d", "setcoinjoinamount", [7])
c("d", "coinjoin start", [])
c("d", "getcoinjoininfo", [])
c("d", "coinjoin stop", [])
