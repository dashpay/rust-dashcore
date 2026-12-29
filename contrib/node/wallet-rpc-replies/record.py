"""record.py DASHD WORKDIR OUT [CALLS]: asks a regtest dashd every call of the module CALLS (calls),
in one session, and writes `[wallet, method, params, reply]` lines, gzipped. dashd-rpc's
`replies_are_dashds` tests compare the node's replies with them. WORKDIR must not exist; its path is
replaced in the replies."""

import gzip, sys, json, subprocess, urllib.request, urllib.error, base64, time, os
from importlib import import_module

dashd, work, out = sys.argv[1:4]
C = import_module(*sys.argv[4:5] or ["calls"]).C
port = 28571
os.makedirs(work, mode=0o700)
auth = base64.b64encode(b"u:p").decode()
p = subprocess.Popen(
    [
        dashd,
        "-regtest",
        "-datadir=" + work,
        "-rpcuser=u",
        "-rpcpassword=p",
        f"-rpcport={port}",
        "-listen=0",
        "-server",
        "-keypool=3",
        "-fallbackfee=0.00001",
    ],
    stdout=subprocess.DEVNULL,
)


def call(w, m, ps):
    uri = "/" if w == "" else "/wallet/" + w
    r = urllib.request.Request(
        f"http://127.0.0.1:{port}{uri}",
        json.dumps({"id": 0, "method": m, "params": ps}).encode(),
        {"Authorization": "Basic " + auth},
    )
    try:
        raw = urllib.request.urlopen(r, timeout=60).read()
    except urllib.error.HTTPError as e:
        raw = e.read()
    d = json.loads(raw, parse_float=lambda s: s)
    if d["error"]:
        return {"code": d["error"]["code"], "message": d["error"]["message"]}
    i = raw.index(b'"result":') + 9
    j = raw.rindex(b',"error":')
    return {"result": raw[i:j].decode()}


try:
    for _ in range(100):
        try:
            if "result" in call("", "getblockcount", []):
                break
        except OSError:
            pass
        time.sleep(0.3)
    mk = [
        ("d", [False, False, "", False, True]),
        ("l", [False, False, "", False, False]),
        ("w", [True, False, "", False, False]),
        ("b", [False, True, "", False, False]),
        ("e", [False, False, "test pass", False, True]),
    ]
    for n, o in mk:
        print(n, call("", "createwallet", [n] + o + [False]), file=sys.stderr)
    res = []
    for w, m, ps in C:
        res.append([w, m, json.dumps(ps), call(w, m, ps)])
        if m == "unloadwallet" or m == "createwallet":
            for n in call("", "listwallets", [])["result"] and json.loads(
                call("", "listwallets", [])["result"]
            ):
                if n not in "dlwbe" or n == "":
                    call("", "unloadwallet", [n])
            for n, _ in mk:
                if n not in json.loads(call("", "listwallets", [])["result"]):
                    call("", "loadwallet", [n])
    lines = "".join(json.dumps(r) + "\n" for r in res).replace(
        work + "/regtest/wallets", "/fake/wallets"
    )
    open(out, "wb").write(gzip.compress(lines.encode(), 9, mtime=0))
    print(len(res), "calls", file=sys.stderr)
finally:
    try:
        call("", "stop", [])
    except Exception:
        pass
    try:
        p.wait(60)
    except Exception:
        p.kill()
