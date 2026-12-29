"""The calls: wallet, method, params. Wallets: d descriptor, l legacy, w legacy without private keys,
e encrypted and locked descriptor, b blank legacy; "" is no endpoint, "nope" a wallet not loaded."""

import hashlib


def b58(ver, h):
    A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    d = bytes([ver]) + h
    d += hashlib.sha256(hashlib.sha256(d).digest()).digest()[:4]
    n = int.from_bytes(d, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = A[r] + s
    return "1" * (len(d) - len(d.lstrip(b"\0"))) + s


PKH = b58(140, b"\x11" * 20)
SH = b58(19, b"\x22" * 20)
MAIN = b58(76, b"\x11" * 20)
WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
G = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
T = "ab" * 32
TX = "0200000000" + "01" + "00e1f50500000000" + "1976a914" + "11" * 20 + "88ac" + "00000000"
TXIN = (
    "0200000001"
    + "ab" * 32
    + "0000000000ffffffff"
    + "01"
    + "00e1f50500000000"
    + "1976a914"
    + "11" * 20
    + "88ac"
    + "00000000"
)
C = []


def c(ws, m, *ps):
    for w in ws.split(","):
        for p in ps:
            C.append((w, m, list(p)))


R = "d,l"
# selection
for w in ["", "nope"]:
    c(w, "getbalance", [])
    c(w, "getwalletinfo", [])
    c(w, "listunspent", [])
c("", "listwallets", [1])
c("", "loadwallet", [], ["nope"], ["d"], [1], ["nope", 1])
c("", "unloadwallet", [], ["nope"], ["nope", 1], [1])
c(
    "d",
    "unloadwallet",
    ["l"],
)
c(
    "",
    "createwallet",
    [],
    ["d"],
    [""],
    ["x1", True, None, "pw"],
    ["x2", 1],
    ["x3", False, False, "", False, False],
    ["x4", False, False, "", False, True, None, True],
    ["x5", True, False, "", False, True, False, True],
    ["x6", False, False, 5],
)
c("", "restorewallet", [], ["x7"], ["x7", "/nonexistent/file"], ["d", "/nonexistent/file"])
# lifecycle
c(
    R,
    "setwalletflag",
    [],
    ["nope"],
    ["descriptor_wallet"],
    ["disable_private_keys"],
    ["avoid_reuse", False],
    ["avoid_reuse"],
    ["avoid_reuse"],
    ["avoid_reuse", False],
    ["avoid_reuse", 1],
    ["blank"],
    ["key_origin_metadata"],
    ["last_hardened_xpub_cached"],
    ["external_signer"],
)
c(R + ",w", "upgradewallet", [], [60000], [120200], [-1], ["1"], [10000], [999999])
c(R + ",w,e,b", "sethdseed", [1], [True, "x"], [True, WIF, 1], [False, "cbad"])
c("d,e,w", "sethdseed", [], [True])
c(R + ",w", "upgradetohd", [1], ["nonsense words"], ["", "", 1], ["nonsense", "x"])
c("e", "upgradetohd", [], ["a b"], ["", "", "wrong"])
c(
    R + ",w",
    "simulaterawtransaction",
    [],
    [1],
    [[]],
    [["zz"]],
    [[TX]],
    [[TXIN]],
    [[TX], {"include_watchonly": 1}],
    [[TX], {"nope": True}],
    [[TX], {"include_watchonly": True}],
    [[TX, TX]],
    [[1]],
)
c(R + ",w,b", "abortrescan", [], [1])
c("d,l,w,b", "listdescriptors", [1], [True, 1])
c("l,w", "listdescriptors", [], [True])
c("w,e", "listdescriptors", [True])
# addresses
c(R, "listlabels", ["send"], ["receive"], ["nope"], [1], [""])
c(R + ",w,b", "getnewaddress", [1], ["*"], ["a", "b"], ["a", "b", "c"])
c("w,b", "getnewaddress", [])
c("w,b", "getrawchangeaddress", [])
c(R, "getrawchangeaddress", [1])
c(R, "setlabel", [], [PKH], ["nope", "x"], [PKH, "*"], [MAIN, "x"], [1, "x"], [PKH, 1])
c(R, "listaddressgroupings", [], [1])
c(R, "listaddressbalances", [], [0], [-1], ["x"], [0.5], ["0.5"], [21000001])
c(
    R + ",w",
    "addmultisigaddress",
    [],
    [1],
    [1, []],
    [2, [G]],
    [0, [G]],
    [1, ["zz"]],
    [1, [PKH]],
    [1, [G]],
    [1, [G], "*"],
    ["1", [G]],
    [1, [G] * 17],
    [1, [1]],
    [1, G],
)
c(R + ",w,b,e", "keypoolrefill", [-1], ["x"], [1.5])
c("w,b", "keypoolrefill", [])
c("e", "keypoolrefill", [])
c("e,w", "newkeypool", [], [1])
c(
    R,
    "getaddressinfo",
    [],
    ["nope"],
    [MAIN],
    [1],
    [PKH],
    [SH],
    [
        "",
    ],
)
c(R, "getaddressesbylabel", [], ["nope"], ["*"], [1])
# coins
c(R + ",w", "getreceivedbyaddress", [], ["nope"], [MAIN], [PKH], [PKH, "1"], [PKH, 1, 1])
c(R, "getreceivedbylabel", [], ["nope"], ["*"], ["nope", "x"])
c(
    R + ",w",
    "getbalance",
    [],
    ["*"],
    ["x"],
    ["", 1],
    ["*", -1],
    ["*", "1"],
    ["*", 1, 1],
    ["*", 1, False, 1],
    ["*", 1, False, False, 1],
    ["*", 2147483648],
    ["*", 1, False, True],
    [None, 0],
    [1],
)
c(R, "getunconfirmedbalance", [], [1])
c(R + ",w", "getbalances", [], [1])
c(
    R,
    "lockunspent",
    [],
    [True],
    [False],
    [1],
    [True, {}],
    [True, []],
    [False, []],
    [False, [{"txid": T}]],
    [False, [{"vout": 0}]],
    [False, [{"txid": "zz", "vout": 0}]],
    [False, [{"txid": T, "vout": -1}]],
    [False, [{"txid": T, "vout": 0}]],
    [False, [{"txid": T, "vout": 0, "x": 1}]],
    [False, [{"txid": T, "vout": "0"}]],
    [False, [1]],
    [True, [{"txid": T, "vout": 0}]],
    [False, None, 1],
    [True, None, True],
    [False, [{"txid": T[:-1], "vout": 0}]],
    [False, [{"txid": T, "vout": 99999999999}]],
)
c(R, "listlockunspent", [], [1])
c(
    R,
    "listunspent",
    [],
    ["x"],
    [1, "x"],
    [1, 2, 3],
    [1, 2, ["nope"]],
    [1, 2, [PKH, PKH]],
    [1, 2, [MAIN]],
    [1, 2, [1]],
    [1, 2, [], 1],
    [1, 2, [], True, 1],
    [1, 2, [], True, {"minimumAmount": "x"}],
    [1, 2, [], True, {"minimumAmount": -1}],
    [1, 2, [], True, {"nope": 1}],
    [1, 2, [], True, {"coinType": "x"}],
    [1, 2, [], True, {"coinType": 9}],
    [1, 2, [], True, {"coinType": -1}],
    [1, 2, [], True, {"coinType": 3}],
    [1, 2, [], True, {"maximumCount": "x"}],
    [1, 2, [], True, {"maximumCount": -1}],
    [-5, 99999999],
    [1, 2, [], True, {"maximumAmount": 1, "minimumSumAmount": 2}],
    [1, 2, [], False, {"include_immature_coinbase": 1}],
)
# transactions
c(
    R + ",w",
    "listtransactions",
    [],
    ["*"],
    ["x"],
    [""],
    ["*", -1],
    ["*", 0],
    ["*", 1, -1],
    ["*", "1"],
    ["*", 1, 1, 1],
    ["*", 1, 1, True],
    [1],
    ["*", 2147483648],
    ["*", 2147483647, 2147483647],
)
c(
    R,
    "listsinceblock",
    [],
    [""],
    ["nope"],
    [T],
    [T[:-1]],
    ["zz" * 32],
    [None, 0],
    [None, -1],
    [None, "1"],
    [None, 1, 1],
    [None, 1, True, 1],
    [None, 1, True, False, 1],
    [None, 1000],
)
c(
    R,
    "listreceivedbyaddress",
    [],
    [1],
    ["1"],
    [1, 1],
    [1, True, 1],
    [1, True, True, 1],
    [1, True, True, True, 1],
    [1, True, True, True, "nope"],
    [1, True, True, True, MAIN],
    [1, True, True, True, PKH],
)
c(R, "listreceivedbylabel", [], [1], ["1"], [1, 1], [1, True, 1], [1, True, True, 1])
c(R, "gettransaction", [], ["nope"], [T], [1], [T, 1], [T, True, 1], ["zz" * 32], [T + "0"])
c(R, "abandontransaction", [], ["nope"], [T], [1], ["zz" * 32])
c(R + ",w", "rescanblockchain", [-1], [5], ["x"], [0, -1], [0, 5], [0, "x"], [1.5], [1, 0])
c(R, "removeprunedfunds", [], ["nope"], [T], [1])
c(
    R + ",w",
    "importprunedfunds",
    [],
    ["zz", "zz"],
    [TX, "zz"],
    [TX, ""],
    ["", "00"],
    [1, "00"],
    [TX, 1],
    [TXIN, "00" * 10],
)
c(R, "wipewallettxes", [1], [])
# backup
c(
    R + ",w,b,e",
    "importprivkey",
    [],
    ["nope"],
    [1],
    [WIF, 1],
    [WIF, "", 1],
    [WIF, "*"],
    ["nope", "*"],
)
c(
    R + ",w,b",
    "importaddress",
    [],
    ["nope"],
    [MAIN],
    [1],
    [PKH, 1],
    [PKH, "", 1],
    [PKH, "", False, 1],
    [PKH, "", False, True],
    [PKH, "*", False],
    ["zz", "", False],
    ["", "", False],
)
c(
    R + ",w,b",
    "importpubkey",
    [],
    ["nope"],
    ["02"],
    [1],
    [G, 1],
    [G, "", 1],
    ["05" + G[2:]],
    ["02" + "ff" * 32, "", False],
    [G[:-1]],
)
c(R + ",w,e", "dumpprivkey", [], ["nope"], [PKH], [SH], [MAIN], [1])
c(R + ",w,e", "dumphdinfo", [1])
c("d,w,e,b", "dumphdinfo", [])
c(R + ",e", "dumpwallet", [], [1])
c("d,e", "dumpwallet", ["/nonexistent/x"])
c(R + ",w,e", "importwallet", [], [1], ["/nonexistent/x"])
c(
    R + ",e",
    "importelectrumwallet",
    [],
    [1],
    ["/nonexistent/x"],
    ["/nonexistent/x.csv"],
    ["/nonexistent/x.csv", 1],
)
c(R, "backupwallet", [], [1], ["/nonexistent/dir/x"])
c(
    R + ",w,b",
    "importmulti",
    [],
    [1],
    [{}],
    [[1]],
    [[{}]],
    [[{"scriptPubKey": {"address": PKH}}]],
    [[{"scriptPubKey": {"address": PKH}, "timestamp": "x"}]],
    [[{"scriptPubKey": {"address": PKH}, "timestamp": None}]],
    [[], 1],
    [[], {"rescan": 1}],
    [[]],
    *[
        [[dict({"timestamp": "now"}, **x)], {"rescan": False}]
        for x in [
            {},
            {"scriptPubKey": 1},
            {"scriptPubKey": {"address": "nope"}},
            {"scriptPubKey": {}},
            {"scriptPubKey": "zz"},
            {"scriptPubKey": "51"},
            {"scriptPubKey": {"address": MAIN}},
            {"scriptPubKey": {"address": PKH}, "keys": ["nope"]},
            {"scriptPubKey": {"address": PKH}, "keys": [WIF]},
            {"scriptPubKey": {"address": PKH}, "pubkeys": ["zz"]},
            {"scriptPubKey": {"address": PKH}, "pubkeys": [G]},
            {"scriptPubKey": {"address": PKH}, "redeemscript": "51"},
            {"scriptPubKey": {"address": SH}, "redeemscript": "zz"},
            {"scriptPubKey": {"address": SH}, "redeemscript": "51"},
            {"scriptPubKey": {"address": PKH}, "internal": True, "label": "x"},
            {"scriptPubKey": {"address": PKH}, "label": "*"},
            {"scriptPubKey": {"address": PKH}, "range": 5},
            {"scriptPubKey": {"address": PKH}, "watchonly": False},
            {"scriptPubKey": {"address": PKH}, "keypool": True},
            {"desc": "nope"},
            {"desc": "pkh(" + G + ")"},
            {"desc": "pkh(" + G + ")", "scriptPubKey": "51"},
            {"desc": "pkh(" + G + ")#aaaaaaaa"},
            {"nope": 1, "scriptPubKey": {"address": PKH}},
        ]
    ],
)
c(
    R + ",w,b",
    "importdescriptors",
    [],
    [1],
    [{}],
    [[1]],
    [[{}]],
    [[]],
    *[
        [[dict({"timestamp": "now"}, **x)]]
        for x in [
            {},
            {"desc": "nope"},
            {"desc": "pkh(" + G + ")"},
            {"desc": "pkh(" + G + ")#aaaaaaaa"},
            {"desc": 1},
            {"desc": "pkh(" + G + ")#aaaaaaaa", "active": True},
        ]
    ],
    [[{"desc": "nope"}]],
    [[{"desc": "nope", "timestamp": "x"}]],
    [[{"desc": "nope", "timestamp": None}]],
)
# encrypt
c(
    R + ",e",
    "walletpassphrase",
    [],
    ["x"],
    ["x", 1, 1],
    ["", 1],
    ["x", -1],
    ["x", "1"],
    [1, 1],
    ["wrong", 5],
)
c(R + ",e", "walletpassphrasechange", [], ["x"], ["", "y"], ["x", ""], ["wrong", "y"], [1, "x"])
c(R + ",e", "walletlock", [1], [])
c("d,l,w", "encryptwallet", [], [""], [1])
c("w", "encryptwallet", ["x"])
c("e", "encryptwallet", ["x"], [""])
c(
    R + ",w,e",
    "signmessage",
    [],
    ["nope", "m"],
    [MAIN, "m"],
    [SH, "m"],
    [PKH, "m"],
    [PKH, 1],
    [1, "m"],
    [PKH],
)
# spend
c(
    R + ",w,e",
    "sendtoaddress",
    [],
    ["nope", 1],
    [PKH],
    [PKH, 0],
    [PKH, -1],
    [PKH, "x"],
    [PKH, "0.000000001"],
    [PKH, 21000001],
    [MAIN, 1],
    [PKH, True],
    [PKH, 1, 1],
    [PKH, 1, "", "", 1],
    [PKH, 1, "", "", False, 1],
    [PKH, 1, "", "", False, False, 1],
    [PKH, 1, "", "", False, False, False, "x"],
    [PKH, 1, "", "", False, False, False, 0],
    [PKH, 1, "", "", False, False, False, 1009],
    [PKH, 1, "", "", False, False, False, 6, "nope"],
    [PKH, 1, "", "", False, False, False, 6, 1],
    [PKH, 1, "", "", False, False, False, 6, "economical", True],
    [PKH, 1, "", "", False, False, False, 6, "economical", None, 5],
    [PKH, 1, "", "", False, False, False, None, "economical", None, 5],
    [PKH, 1, "", "", False, False, False, None, "unset", None, -1],
    [PKH, 1, "", "", False, False, False, None, "unset", None, "x"],
    [PKH, 1, "", "", False, False, False, None, "unset", None, "0.0001"],
    [PKH, "1e-9"],
    [PKH, None],
)
c(
    R + ",w,e",
    "sendmany",
    [],
    [""],
    ["x", {PKH: 1}],
    ["", {}],
    ["", {"nope": 1}],
    ["", {PKH: 0}],
    ["", {PKH: -1}],
    ["", {PKH: "x"}],
    ["", {MAIN: 1}],
    ["", []],
    ["", {PKH: 1}, "x"],
    ["", {PKH: 1}, 1, 1],
    ["", {PKH: 1}, 1, False, 1],
    ["", {PKH: 1}, 1, False, "", {}],
    ["", {PKH: 1}, 1, False, "", [1]],
    ["", {PKH: 1}, 1, False, "", ["nope"]],
    ["", {PKH: 1}, 1, False, "", [SH]],
    ["", {PKH: 1}, 1, False, "", [PKH, PKH]],
    ["", {PKH: 1}, 1, False, "", [], 1],
    ["", {PKH: 1}, 1, False, "", [], False, False, "x"],
    ["", {PKH: 1}, 1, False, "", [], False, False, 0],
    ["", {PKH: 1}, 1, False, "", [], False, False, 6, "nope"],
    ["", {PKH: 1}, 1, False, "", [], False, False, 6, "unset", 5],
    ["", {PKH: 1}, -1, False],
)
c(
    R + ",w",
    "settxfee",
    [],
    ["x"],
    [-1],
    [0],
    [0.00000001],
    [0.00000999],
    [0.00001],
    [1],
    [0.1],
    [0.2],
    [True],
    ["0"],
    [None],
)
c(
    R + ",w",
    "fundrawtransaction",
    [],
    ["nope"],
    ["00"],
    [1],
    [TX, 1],
    [""] + [{}],
    *[
        [TX, o]
        for o in [
            {"nope": 1},
            {"changeAddress": "nope"},
            {"changeAddress": MAIN},
            {"changeAddress": 1},
            {"changePosition": -2},
            {"changePosition": 5},
            {"changePosition": "x"},
            {"feeRate": -1},
            {"feeRate": "x"},
            {"feeRate": True},
            {"feeRate": 1, "fee_rate": 1},
            {"fee_rate": -1},
            {"fee_rate": "x"},
            {"feeRate": 0.0001, "conf_target": 6},
            {"feeRate": 0.0001, "estimate_mode": "economical"},
            {"conf_target": 0},
            {"conf_target": 6, "estimate_mode": "nope"},
            {"estimate_mode": "nope"},
            {"subtractFeeFromOutputs": [1]},
            {"subtractFeeFromOutputs": [-1]},
            {"subtractFeeFromOutputs": [0, 0]},
            {"subtractFeeFromOutputs": 1},
            {"subtractFeeFromOutputs": ["x"]},
            {"includeWatching": 1},
            {"lockUnspents": 1},
            {"add_inputs": 1},
            {"include_unsafe": 1},
            {"change_position": 1},
            {"solving_data": 1},
            {"solving_data": {"pubkeys": ["zz"]}},
            {"solving_data": {"pubkeys": [1]}},
            {"solving_data": {"pubkeys": ["02"]}},
            {"solving_data": {"scripts": ["zz"]}},
            {"solving_data": {"descriptors": ["nope"]}},
            {"solving_data": {"nope": 1}},
            {"input_weights": 1},
            {"input_weights": [1]},
            {"input_weights": [{}]},
        ]
    ],
)
c(
    R + ",w,e",
    "signrawtransactionwithwallet",
    [],
    ["nope"],
    ["00"],
    [1],
    [""],
    [TX],
    [TXIN],
    [TX, 1],
    [TX, [1]],
    [TXIN, [{}]],
    [TXIN, [{"txid": T}]],
    [TXIN, [{"txid": T, "vout": 0}]],
    [TXIN, [{"txid": T, "vout": 0, "scriptPubKey": "zz"}]],
    [TXIN, [{"txid": T, "vout": -1, "scriptPubKey": "51"}]],
    [TXIN, [{"txid": T, "vout": 0, "scriptPubKey": "51", "amount": 1}]],
    [TXIN, [{"txid": T, "vout": 0, "scriptPubKey": "51", "amount": "x"}]],
    [TXIN, [{"txid": T, "vout": 0, "scriptPubKey": "76a914" + "11" * 20 + "88ac", "amount": 1}]],
    [TXIN, [{"txid": T, "vout": 0, "scriptPubKey": "a914" + "22" * 20 + "87", "amount": 1}]],
    [TX, [], "nope"],
    [TX, [], 1],
    [TX, [], "SINGLE"],
    [TXIN, None, "ALL|ANYONECANPAY"],
    [TX, [], ""],
)
c(R, "getwalletinfo", [1])
