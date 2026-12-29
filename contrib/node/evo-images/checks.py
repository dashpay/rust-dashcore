#!/usr/bin/env python3
"""Acceptance checks of the evo images (plan §4.3, §9 Q-2, §11). Each check returns (id, ok, detail).

REC checks read the recording (argv records, the cut snapshot, the written files); VER checks read what the
replay node of §4.2 reports (a `ver` dict, built by record_evo_images.py from RPCs on that node). Every input is
plain data, so `python3 -I checks.py --selftest` runs each check on an input that must make it fail (§4.4)
without dashd.

The `ver` dict: T, tip_hash, deployments (getdeploymentinfo at hash(T)), deployments_at ({"749": ..., "999": ...}
for those heights <= T), blocks (per height 1..T: height, hash, version, time, cbtx, txs), protx_registered,
protx_valid, valid_counts ({h: n} for h in [dip3_floor, T]), txouts ({"txid:vout": gettxout or None}),
wif_addresses ({wif: address}), bls_fromsecret ({index: {"scheme", "public"}}), sporks_default, sporks,
credit_pool, quorum_list, chainlock_verified, mnhf_signals ({height: driver MNHF records}), era (its
dip3_enforcement from the replay node's debug.log).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import argv as argvmod  # noqa: E402
import manifest as mf  # noqa: E402

SPORK_OFF = 4070908800
MNHF_TX = 7
ASSET_UNLOCK_TX = 9
PROREG_TX = 1
NULL_SIG = "0" * 192


def _r(cid, ok, detail):
    return (cid, bool(ok), detail)


# --- REC -----------------------------------------------------------------------------------------------------

def _starts(argv_rec):
    for node, starts in sorted(argv_rec.items()):
        for s in starts:
            yield node, int(node[4:]), s["start"], s["args"]


def check_c1(argv_rec, prefixes):
    bad = [(n, s, argvmod.refused(a, prefixes)) for n, _, s, a in _starts(argv_rec) if argvmod.refused(a, prefixes)]
    return _r("C1", not bad, f"refused args: {bad}" if bad else f"no {prefixes} in any start")


def check_c2(argv_rec, want):
    bad = []
    for n, _, s, a in _starts(argv_rec):
        vb = [x for x in a if argvmod.split_arg(x)[0] == "vbparams"]
        if vb != [f"-vbparams={want}"]:
            bad.append((n, s, vb))
    return _r("C2", not bad, f"starts without exactly -vbparams={want}: {bad}" if bad
              else f"every start has exactly -vbparams={want}")


def check_c3(argv_rec, image_args):
    """Every start's args classified, its CHAIN set == image_args, and no settings-file arg but `wallet` and `_warning_`
    (§11 OD-CP-307)."""
    settings = {(n, s["start"]): s.get("settings_file", []) for n, starts in argv_rec.items() for s in starts}
    bad, n_starts = [], 0
    for n, idx, s, a in _starts(argv_rec):
        n_starts += 1
        unk = argvmod.unclassified(a, idx) + argvmod.settings_unclassified(settings[(n, s)])
        chain = argvmod.chain_args(a, idx)
        if unk or chain != sorted(image_args) or argvmod.REGTEST not in a:
            bad.append((n, s, {"unclassified": unk, "chain": chain}))
    ok = not bad and n_starts > 0
    return _r("C3", ok, f"{bad}" if bad else f"{n_starts} starts: CHAIN set == image_args, every arg classified")


def check_c5(T, window, params):
    lo, hi = window
    ok = lo <= T <= hi and T + params["input_cap"] < params["superblock_start"]
    return _r("C5", ok, f"T={T} in [{lo}, {hi}], T + {params['input_cap']} < {params['superblock_start']}")


def check_c18(tip, block_time):
    """block_time: nTime of block T's recorded bytes."""
    ok = tip["time"] == block_time and tip["mocktime"] >= tip["time"]
    return _r("C18", ok, f"tip.time {tip['time']} vs block T's header {block_time}; mocktime {tip['mocktime']}")


def check_c19(listing, recording):
    """listing: {cut: {"files": [...], "recording": name}} of the written cut dirs."""
    missing = [c for c in mf.CUT_NAMES if sorted(listing.get(c, {}).get("files", [])) != ["keys.json", "manifest.json"]]
    other = sorted({v.get("recording") for v in listing.values()} - {recording})
    extra = sorted(set(listing) - set(mf.CUT_NAMES))
    ok = not missing and not other and not extra
    return _r("C19", ok, f"cuts without exactly manifest+keys: {missing}; other recordings: {other}; extra: {extra}")


def check_c21(recording_doc, core_cfg, tag_commit_now, dashd_sha256_now):
    """tag_commit_now: `git rev-parse <tag>^{commit}` in the Core checkout; dashd_sha256_now: a fresh sha256 of the
    dashd binary (§11 RO-5). Both must equal recording.json's and the cuts.toml pins."""
    core = recording_doc["core"]
    tk = recording_doc["recorder"].get("testkit_keys_sha256", "")
    ok = (core["dashd_sha256"] == core_cfg["dashd_sha256"] == dashd_sha256_now
          and core["tag_commit"] == core_cfg["tag_commit"] == tag_commit_now
          and len(tk) == 64 and all(c in "0123456789abcdef" for c in tk))
    return _r("C21", ok, f"dashd now {dashd_sha256_now[:12]} vs recorded {core['dashd_sha256'][:12]}; tag now "
                         f"{tag_commit_now[:12]} vs recorded {core['tag_commit'][:12]}; testkit-keys {tk[:12]}")


def check_c23(manifest_doc, cfg):
    """§11 (RO-2), matched on each arg's key, never its text: session_args has exactly one arg with key `regtest`,
    and it is `-regtest`; image_args has none; every `vbparams` arg in either list is the recorded one; neither list
    holds a negated (-no<key>) or section-qualified (-<section>.<key>) arg, a refused prefix or a harness arg;
    spork_address."""
    want_vb = f"-vbparams={mf.vbparams_value(cfg['args']['image_args'])}"
    errs = []
    sargs, iargs = manifest_doc["session_args"], manifest_doc["image_args"]
    regtest = [a for a in sargs if argvmod.base_key(a) == "regtest"]
    if regtest != ["-regtest"]:
        errs.append(f"session_args regtest args {regtest} != ['-regtest']")
    if bad := [a for a in iargs if argvmod.base_key(a) == "regtest"]:
        errs.append(f"image_args holds {bad}")
    for name, lst in (("session_args", sargs), ("image_args", iargs)):
        if bad := [a for a in lst if argvmod.is_negated(a) or argvmod.has_section(a)]:
            errs.append(f"{name} holds negated or section-qualified {bad}")
        if bad := argvmod.refused(lst, cfg["args"]["refused_prefixes"]):
            errs.append(f"{name} holds {bad}")
        if bad := [a for a in lst if argvmod.base_key(a) == "vbparams" and a != want_vb]:
            errs.append(f"{name} holds {bad}")
        if bad := [a for a in lst if argvmod.classify(a, 1) == "HARNESS"]:
            errs.append(f"{name} holds harness args {bad}")
    try:
        if manifest_doc["spork_address"] != mf.spork_address(sargs):
            errs.append("spork_address != session_args' -sporkaddr")
    except ValueError as exc:
        errs.append(str(exc))
    return _r("C23", not errs, "; ".join(errs) or "session_args/image_args clean, spork_address matches")


def check_c24(cut, manifest_doc, params):
    if cut not in ("S3", "S3is", "S4"):
        return _r("C24", True, f"{cut}: no tip margin required")
    era = manifest_doc["era"]
    heights = [era[k] for k in ("dip3_enforcement", "v20", "mn_rr", "v24_activation") if era[k] is not None]
    T = manifest_doc["tip"]["height"]
    floor = max(heights) + params["tip_margin"] if heights else None
    ok = era["v24_activation"] is not None and floor is not None and T >= floor
    return _r("C24", ok, f"T={T} >= max{heights} + {params['tip_margin']} = {floor}; v24 {era['v24_activation']}")


def r8_split(unlock_heights, T, period):
    inside = [h for h in unlock_heights if 0 <= T - h <= period]
    outside = [h for h in unlock_heights if T - h > period]
    return inside, outside


def r8_ok(cut, inside, outside):
    """R8 (§11): S5a needs an unlock; every other cut 3 inside the credit-pool period before T and 1 outside."""
    return bool(inside or outside) if cut == "S5a" else len(inside) >= 3 and len(outside) >= 1


def check_c25(cut, T, unlocks, period):
    inside, outside = r8_split([u["height"] for u in unlocks], T, period)
    return _r("C25", r8_ok(cut, inside, outside), f"{cut} T={T}: inside {inside}, outside {outside}")


# --- VER -----------------------------------------------------------------------------------------------------

def _bit(version, bit):
    return (version >> bit) & 1 == 1


def _txs(ver, tx_type):
    return [(b["height"], t) for b in ver["blocks"] for t in b["txs"] if t["type"] == tx_type]


def check_c4(ver, params):
    """§11 OD-CP-304: testdummy absent from getdeploymentinfo (NEVER_ACTIVE), no block with its bit, and no
    llmq_test_v17 quorum."""
    present = "testdummy" in ver["deployments"]
    bad = [b["height"] for b in ver["blocks"] if _bit(b["version"], params["testdummy_bit"])]
    v17 = ver["quorum_list"].get("llmq_test_v17") or []
    return _r("C4", not present and not bad and not v17,
              f"testdummy in getdeploymentinfo: {present}; blocks with bit {params['testdummy_bit']}: {bad[:10]}; "
              f"llmq_test_v17 quorums: {len(v17)}")


def check_c6(protx):
    n_evo = sum(1 for e in protx if e["type"] == "Evo")
    banned = sum(1 for e in protx if e["state"]["PoSeBanHeight"] > 0)
    reward = sum(1 for e in protx if e["operatorReward"] > 0)
    external = sum(1 for e in protx if e["collateralHash"] != e["proTxHash"])
    ok = len(protx) >= 12 and n_evo >= 4 and banned >= 1 and reward >= 1 and external >= 1
    return _r("C6", ok, f"{len(protx)} registered, {n_evo} evo, {banned} banned, {reward} with operator reward, "
                        f"{external} external collateral")


def check_c7(ver, keys):
    errs = []
    by_protx = {m["protx"]: m for m in keys["mns"]}
    for e in ver["protx_registered"]:
        if e["state"]["version"] != 2:
            errs.append(f"{e['proTxHash'][:12]} state version {e['state']['version']}")
        m = by_protx.get(e["proTxHash"])
        core = ver["bls_fromsecret"].get(str(m["index"])) if m else None
        if not m or not core or core["scheme"] != "basic" or core["public"] != m["operator_pk"] \
                or e["state"]["pubKeyOperator"] != m["operator_pk"]:
            errs.append(f"{e['proTxHash'][:12]}: operator key is not keys.json's basic-scheme key")
    v1 = [(h, t["txid"]) for h, t in _txs(ver, PROREG_TX) if t.get("proreg_version") != 2]
    if v1:
        errs.append(f"ProRegTx not version 2: {v1}")
    return _r("C7", not errs and ver["protx_registered"], "; ".join(errs) or
              f"{len(ver['protx_registered'])} MNs: version 2, basic-scheme operator keys (Core bls fromsecret)")


def check_c8(protx, keys, derived):
    """derived: {index: pk} from `testkit-keys bls-derive`."""
    errs = []
    by_protx = {m["protx"]: m for m in keys["mns"]}
    for e in protx:
        m = by_protx.get(e["proTxHash"])
        if m is None:
            errs.append(f"{e['proTxHash'][:12]} not in keys.json")
            continue
        want = derived.get(m["index"])
        if want is None or e["state"]["pubKeyOperator"] != want or m["operator_pk"] != want:
            errs.append(f"MN {m['index']}: operator pk != bls-derive index {m['index']}")
    ok = not errs and len(by_protx) == len(protx) and protx
    return _r("C8", ok, "; ".join(errs) or f"{len(protx)} operator keys re-derive")


def check_c9(valid_counts, floor, T):
    bad = [h for h in range(floor, T + 1) if valid_counts.get(str(h), 0) < 1]
    return _r("C9", not bad, f"heights in [{floor}, {T}] with no valid MN: {bad[:10]}" if bad
              else f"every height in [{floor}, {T}] has a valid MN")


def check_c10(ver, keys, pool_cfg, T):
    errs = []
    counts = {}
    for p in keys["pool"]:
        out = ver["txouts"].get(f"{p['txid']}:{p['vout']}")
        if out is None:
            errs.append(f"{p['txid'][:12]}:{p['vout']} spent or missing")
            continue
        spk = out["scriptPubKey"]
        if spk["type"] != "pubkeyhash" or spk.get("address") != p["address"]:
            errs.append(f"{p['txid'][:12]}:{p['vout']} is not P2PKH to {p['address']}")
        if ver["wif_addresses"].get(p["wif"]) != p["address"]:
            errs.append(f"{p['txid'][:12]}:{p['vout']}: WIF does not give its address")
        if p["role"] == "small" and out["confirmations"] < pool_cfg["maturity"]:
            continue
        key = (p["role"], round(float(out["value"])))
        counts[key] = counts.get(key, 0) + 1
    want = {("pool", pool_cfg["large"]["value"]): pool_cfg["large"]["count"],
            ("pool", pool_cfg["xlarge"]["value"]): pool_cfg["xlarge"]["count"],
            ("small", pool_cfg["small"]["value"]): pool_cfg["min_small_mature"]}
    short = {f"{r}:{v}": (counts.get((r, v), 0), n) for (r, v), n in want.items() if counts.get((r, v), 0) < n}
    if short:
        errs.append(f"too few unspent (have, need): {short}")
    return _r("C10", not errs, "; ".join(errs[:5]) or f"pool at T={T}: {counts}")


def check_c11(cut, ver, period):
    T = ver["T"]
    unlocks = [(h, t["unlock_index"]) for h, t in _txs(ver, ASSET_UNLOCK_TX)]
    inside, outside = r8_split([h for h, _ in unlocks], T, period)
    indexes = [i for _, i in unlocks]
    balance = float(ver["blocks"][-1]["cbtx"]["creditPoolBalance"])
    ok = balance > 0 and len(set(indexes)) == len(indexes) and r8_ok(cut, inside, outside)
    return _r("C11", ok, f"credit pool {balance}; unlocks (height, index) {unlocks}; inside {inside}, "
                         f"outside {outside}")


def check_c12(ver, v24, recorded_height):
    mnhf = [(h, t["mnhf_bit"]) for h, t in _txs(ver, MNHF_TX)]
    signal_height = v24["signal_height"]
    ok = recorded_height == signal_height and mnhf == [(signal_height, v24["bit"])]
    return _r("C12", ok, f"MNHF txs (height, bit): {mnhf}; v24_signal_height {recorded_height}")


def check_c13(cut_cfg, ver, v24):
    errs = []
    got = ver["deployments"]["v24"]["bip9"]["status"]
    if got != cut_cfg["v24"]:
        errs.append(f"v24 at T {got} != {cut_cfg['v24']}")
    for h, want in ((v24["started_from"] - 1, "started"), (v24["locked_in_from"] - 1, "locked_in")):
        if h <= ver["T"]:
            nxt = ver["deployments_at"][str(h)]["v24"]["bip9"]["status_next"]
            if nxt != want:
                errs.append(f"v24 status_next at {h} {nxt} != {want}")
    return _r("C13", not errs, "; ".join(errs) or f"v24 {got} at T; transitions at {v24['started_from']}, "
                                                    f"{v24['locked_in_from']}")


def check_c14(cut, cut_cfg, ver, v24, blockversion):
    if cut != "S5a":
        return _r("C14", True, f"{cut}: n/a")
    T, m = ver["T"], cut_cfg["m"]
    by_h = {b["height"]: b for b in ver["blocks"]}
    count = sum(1 for h in range(v24["started_from"], T + 1) if _bit(by_h[h]["version"], v24["bit"]))
    first_non, last_non = v24["nonsignal"]
    window_end = v24["locked_in_from"] - 1
    errs = []
    if not (1 <= m <= window_end - T) or count != v24["threshold"] - m:
        errs.append(f"bit-{v24['bit']} count over [{v24['started_from']}, {T}] {count} != {v24['threshold']} - {m}")
    if last_non + 1 > T:
        return _r("C14", False, f"T={T} is before block {last_non + 1}")
    if by_h[first_non]["version"] != blockversion:
        errs.append(f"block {first_non} version {by_h[first_non]['version']} != {blockversion}")
    if not _bit(by_h[last_non + 1]["version"], v24["bit"]):
        errs.append(f"block {last_non + 1} has no bit {v24['bit']}")
    return _r("C14", not errs, "; ".join(errs) or f"count {count} = {v24['threshold']} - {m}; block {first_non} "
                                                    f"version {blockversion}")


def check_c15(ver, params):
    status = ver["deployments"]["evo_shares"]["bip9"]["status"]
    bits = [b["height"] for b in ver["blocks"] if _bit(b["version"], params["evo_shares_bit"])]
    mnhf = [h for h, t in _txs(ver, MNHF_TX) if t["mnhf_bit"] == params["evo_shares_bit"]]
    return _r("C15", status == "defined" and not bits and not mnhf,
              f"evo_shares {status}; blocks with bit {params['evo_shares_bit']}: {bits[:10]}; MNHF for it: {mnhf}")


def check_c16(image_sporks, ver):
    want = dict(ver["sporks_default"], **image_sporks)
    diff = {k: (ver["sporks"].get(k), v) for k, v in want.items() if ver["sporks"].get(k) != v}
    diff.update({k: (v, None) for k, v in ver["sporks"].items() if k not in want})
    ok = not diff and ver["sporks"].get("SPORK_19_CHAINLOCKS_ENABLED") == 0
    return _r("C16", ok, f"sporks (have, want) that differ: {diff}" if diff else
              f"sporks after restart: {image_sporks} set, the rest at their defaults")


def _cl_sig(b):
    sig = b["cbtx"].get("bestCLSignature", "")
    return bool(sig) and sig != NULL_SIG


def check_c17(ver):
    at_T = _cl_sig(ver["blocks"][-1])
    n = sum(1 for b in ver["blocks"] if _cl_sig(b))
    return _r("C17", at_T and n >= 1, f"CbTx CL at T {at_T}; blocks with a CbTx CL {n}")


def check_c20(manifest_doc, ver):
    fs, ex = manifest_doc["final_state"], manifest_doc["expect"]
    cb = ver["blocks"][-1]["cbtx"]
    pairs = {
        "height": (ver["T"], manifest_doc["tip"]["height"]),
        "tip hash": (ver["tip_hash"], manifest_doc["tip"]["hash"]),
        "merkleRootMNList": (cb["merkleRootMNList"], ex["cbtx_merkle_root_mn_list"]),
        "merkleRootQuorums": (cb["merkleRootQuorums"], ex["cbtx_merkle_root_quorums"]),
        "protx registered": (mf.protx_digest(ver["protx_registered"]), fs["protx_registered_sha256"]),
        "protx valid": (mf.protx_digest(ver["protx_valid"]), fs["protx_valid_sha256"]),
        "quorum list": (ver["quorum_list"], fs["quorum_list"]),
        "credit pool": (ver["credit_pool"], fs["credit_pool"]),
        "deployments": (ver["deployments"], fs["deployments"]),
        "sporks": (ver["sporks"], fs["sporks"]),
        "mnhf signals": (ver["mnhf_signals"], fs["mnhf_signals"]),
    }
    diff = [k for k, (a, b) in pairs.items() if a != b]
    cl = fs.get("chainlock") or {}
    if not (cl.get("signature") and cl.get("height") == ver["T"] and cl.get("blockhash") == ver["tip_hash"]):
        diff.append("carried CLSIG for T missing")
    elif not ver["chainlock_verified"]:
        diff.append("carried CLSIG fails verifychainlock")
    return _r("C20", not diff, f"differ from the recording: {diff}" if diff else
              f"replay reproduces {sorted(pairs)} and verifies the carried CLSIG")


def check_c22(manifest_doc, ver, recorded_vbparams):
    era = manifest_doc["era"]
    _, start, timeout = recorded_vbparams.split(":")
    errs = []
    if era != ver["era"]:
        errs.append(f"manifest era {era} != replay {ver['era']}")
    if (era["testdummy_start"], era["testdummy_timeout"]) != (int(start), int(timeout)):
        errs.append("testdummy start/timeout != recorded -vbparams")
    nulls = [k for k in ("dip3_enforcement", "v20", "mn_rr") if era[k] is None]
    if nulls or (era["v24_activation"] is None) != (manifest_doc["cut"] in ("S5", "S5a")):
        errs.append(f"null heights: {nulls}, v24_activation {era['v24_activation']}")
    return _r("C22", not errs, "; ".join(errs) or f"era {era} reproduced")


# --- runners -------------------------------------------------------------------------------------------------

def rows(res, where):
    """Manifest `checks` entries of (id, ok, detail) results."""
    return [{"id": c, "where": where, "ok": ok, "detail": d} for c, ok, d in res]


def summary(where, checks):
    return f"{where}: " + " ".join(f"{c['id']}={'ok' if c['ok'] else 'FAIL'}" for c in checks if c["where"] == where)


def rec_checks(cut, cfg, manifest_doc, argv_rec, block_time, recording_doc, unlocks):
    p = cfg["params"]
    return [
        check_c1(argv_rec, cfg["args"]["refused_prefixes"]),
        check_c2(argv_rec, mf.vbparams_value(cfg["args"]["image_args"])),
        check_c3(argv_rec, recording_doc["image_args"]),
        check_c5(manifest_doc["tip"]["height"], cfg["cuts"][cut]["window"], p),
        check_c18(manifest_doc["tip"], block_time),
        check_c23(manifest_doc, cfg),
        check_c24(cut, manifest_doc, p),
        check_c25(cut, manifest_doc["tip"]["height"], unlocks, p["credit_pool_period"]),
    ]


def ver_checks(cut, cfg, manifest_doc, keys, ver, derived, recording_doc):
    p, v24 = cfg["params"], cfg["v24"]
    cut_cfg = cfg["cuts"][cut]
    return [
        check_c4(ver, p),
        check_c6(ver["protx_registered"]),
        check_c7(ver, keys),
        check_c8(ver["protx_registered"], keys, derived),
        check_c9(ver["valid_counts"], p["dip3_floor"], ver["T"]),
        check_c10(ver, keys, cfg["pool"], ver["T"]),
        check_c11(cut, ver, p["credit_pool_period"]),
        check_c12(ver, v24, recording_doc["v24_signal_height"]),
        check_c13(cut_cfg, ver, v24),
        check_c14(cut, cut_cfg, ver, v24, cfg["args"]["nonsignal_blockversion"]),
        check_c15(ver, p),
        check_c16(manifest_doc["image_sporks"], ver),
        check_c17(ver),
        check_c20(manifest_doc, ver),
        check_c22(manifest_doc, ver, mf.vbparams_value(recording_doc["image_args"])),
    ]


# --- --selftest: §4.4 fail-firsts, each with its passing twin --------------------------------------------------

def _fixture(cfg, cut):
    """A consistent synthetic recording + replay view for `cut` (no dashd)."""
    v24, sched, mcfg = cfg["v24"], cfg["schedule"], cfg["masternodes"]
    T = cfg["cuts"][cut]["T"]
    n_mns = sum(len(mcfg[k]) for k in ("internal", "external", "evo", "banned"))
    reward = mcfg["operator_reward"]
    unlock_at = {u["height"]: u["index"] for u in sched["unlocks"]}
    nonsig = range(v24["nonsignal"][0], v24["nonsignal"][1] + 1)
    blocks = []
    for h in range(1, T + 1):
        version = 0x20000000
        if v24["started_from"] <= h < v24["locked_in_from"] and h not in nonsig:
            version |= 1 << v24["bit"]
        txs = []
        if h == sched["register_height"]:
            txs += [{"txid": f"reg{i}", "type": PROREG_TX, "proreg_version": 2} for i in range(n_mns)]
        if h == v24["signal_height"]:
            txs.append({"txid": "mnhf", "type": MNHF_TX, "mnhf_bit": v24["bit"]})
        if h in unlock_at:
            txs.append({"txid": f"u{h}", "type": ASSET_UNLOCK_TX, "unlock_index": unlock_at[h]})
        blocks.append({"height": h, "hash": f"{h:064x}", "version": version, "time": 1000 + h, "txs": txs,
                       "cbtx": {"bestCLSignature": "ab" * 96, "merkleRootMNList": "aa", "merkleRootQuorums": "bb",
                                "creditPoolBalance": 30.0}})
    mns = []
    protx = []
    derived = {}
    for i in range(n_mns):
        pk = f"{i:02x}" * 48
        derived[i] = pk
        mns.append({"index": i, "protx": f"{i:064x}", "operator_pk": pk})
        protx.append({"type": "Evo" if i in mcfg["evo"] else "Regular", "proTxHash": f"{i:064x}",
                      "collateralHash": f"{i + 100:064x}" if i in mcfg["external"] else f"{i:064x}",
                      "operatorReward": reward["reward"] / 100 if i == reward["index"] else 0,
                      "state": {"version": 2, "PoSeBanHeight": sched["register_height"] if i in mcfg["banned"]
                                else -1, "pubKeyOperator": pk}})
    valid = [e for e in protx if e["state"]["PoSeBanHeight"] <= 0]
    pool, txouts, wifs = [], {}, {}
    for role, spec in mf.pool_specs(cfg["pool"]):
        for _ in range(spec["count"]):
            n = len(pool)
            p = {"txid": "f" * 64, "vout": n, "value": spec["value"], "wif": f"w{n}", "address": f"a{n}",
                 "role": role, "height": sched["pool_height"]}
            pool.append(p)
            txouts[f"{p['txid']}:{n}"] = {"value": spec["value"], "confirmations": T - sched["pool_height"] + 1,
                                          "scriptPubKey": {"type": "pubkeyhash", "address": p["address"]}}
            wifs[p["wif"]] = p["address"]
    defaults = {"SPORK_2_INSTANTSEND_ENABLED": SPORK_OFF, "SPORK_19_CHAINLOCKS_ENABLED": SPORK_OFF,
                "SPORK_21_QUORUM_ALL_CONNECTED": SPORK_OFF}
    image_sporks = dict(cfg["cuts"][cut]["sporks"])
    sporks = dict(defaults, **image_sporks)

    def deps(status, status_next="x"):
        return {"evo_shares": {"bip9": {"status": "defined"}},
                "v24": {"bip9": {"status": status, "status_next": status_next}}}
    dip3_active = sched["register_height"] - 1
    mnhf_signals = {str(v24["signal_height"]): [{"height": v24["signal_height"], "txid": "mnhf", "bit": v24["bit"],
                                                 "quorum_hash": "q"}]} if v24["signal_height"] <= T else {}
    era = {"dip3_enforcement": cfg["params"]["dip3_floor"], "v20": dip3_active, "mn_rr": dip3_active,
           "v24_activation": v24["active_from"] if cfg["cuts"][cut]["v24"] == "active" else None,
           "testdummy_start": -2, "testdummy_timeout": 9223372036854775807}
    ver = {"T": T, "tip_hash": blocks[-1]["hash"], "deployments": deps(cfg["cuts"][cut]["v24"]),
           "deployments_at": {str(v24["started_from"] - 1): deps("defined", "started"),
                              str(v24["locked_in_from"] - 1): deps("started", "locked_in")},
           "blocks": blocks, "protx_registered": protx, "protx_valid": valid,
           "valid_counts": {str(h): len(valid) for h in range(cfg["params"]["dip3_floor"], T + 1)},
           "txouts": txouts, "wif_addresses": wifs,
           "bls_fromsecret": {str(m["index"]): {"scheme": "basic", "public": m["operator_pk"]} for m in mns},
           "sporks_default": defaults, "sporks": sporks, "credit_pool": {"locked": 30},
           "quorum_list": {"llmq_test": ["q"]}, "mnhf_signals": mnhf_signals, "chainlock_verified": True, "era": era}
    image_args = list(cfg["args"]["image_args"])
    sargs = mf.session_args(image_args, cfg["args"]["session_only_args"])
    manifest_doc = {
        "cut": cut, "tip": {"height": T, "hash": blocks[-1]["hash"], "time": blocks[-1]["time"],
                            "mocktime": blocks[-1]["time"] + 1},
        "image_args": image_args, "session_args": sargs, "spork_address": mf.spork_address(sargs), "era": era,
        "image_sporks": image_sporks,
        "expect": {"cbtx_merkle_root_mn_list": "aa", "cbtx_merkle_root_quorums": "bb"},
        "final_state": {"protx_registered_sha256": mf.protx_digest(protx),
                        "protx_valid_sha256": mf.protx_digest(valid), "quorum_list": {"llmq_test": ["q"]},
                        "credit_pool": {"locked": 30}, "deployments": ver["deployments"], "sporks": sporks,
                        "mnhf_signals": mnhf_signals,
                        "chainlock": {"height": T, "blockhash": blocks[-1]["hash"], "signature": "cd" * 96}},
    }
    start = {"start": 1, "args": sorted(image_args + ["-regtest=1", "-datadir=/x", "-regtest.port=1"])}
    argv_rec = {"node0": [start], "node1": [dict(start, args=sorted(start["args"] + ["-masternodeblsprivkey=****"]))]}
    recording_doc = {"image_args": image_args, "v24_signal_height": v24["signal_height"],
                     "core": {"dashd_sha256": cfg["core"]["dashd_sha256"], "tag_commit": cfg["core"]["tag_commit"]},
                     "recorder": {"testkit_keys_sha256": "0" * 64}}
    keys = {"mns": mns, "pool": pool}
    return {"ver": ver, "manifest": manifest_doc, "argv": argv_rec, "recording": recording_doc, "keys": keys,
            "derived": derived}


def selftest(cfg=None):
    import copy
    cfg = cfg or mf.load_cuts()
    failures = []

    def expect(res, want_ok, label):
        cid, ok, detail = res
        if ok != want_ok:
            failures.append(f"{label}: {cid} ok={ok} ({detail})")

    fx = {c: _fixture(cfg, c) for c in ("S3", "S3is", "S5", "S5a", "S4")}
    p, v24, a = cfg["params"], cfg["v24"], cfg["args"]
    vb = mf.vbparams_value(a["image_args"])

    # clean twins: every check passes on the consistent fixtures
    for cut, f in fx.items():
        for res in rec_checks(cut, cfg, f["manifest"], f["argv"], f["ver"]["blocks"][-1]["time"], f["recording"],
                              cfg["schedule"]["unlocks"]) + [check_c21(f["recording"], cfg["core"],
                                                                      cfg["core"]["tag_commit"],
                                                                      cfg["core"]["dashd_sha256"])]:
            expect(res, True, f"{cut} clean")
        for res in ver_checks(cut, cfg, f["manifest"], f["keys"], f["ver"], f["derived"], f["recording"]):
            expect(res, True, f"{cut} clean")

    s3 = fx["S3"]
    T3 = s3["ver"]["T"]

    def with_arg(arg):
        rec = copy.deepcopy(s3["argv"])
        rec["node1"][0]["args"] = sorted(rec["node1"][0]["args"] + [arg])
        return rec
    expect(check_c1(with_arg("-prune=1"), a["refused_prefixes"]), False, "C1 -prune=1 added")
    expect(check_c1(with_arg("-fastprune=1"), a["refused_prefixes"]), True, "C1 -fastprune is allowed")
    rec = copy.deepcopy(s3["argv"])
    rec["node0"][0]["args"] = sorted(x if not x.startswith("-vbparams") else "-vbparams=testdummy:-2:0"
                                     for x in rec["node0"][0]["args"])
    expect(check_c2(rec, vb), False, "C2 -vbparams=testdummy:-2:0")
    expect(check_c3(with_arg("-foo=1"), s3["recording"]["image_args"]), False, "C3 unknown -foo=1")
    expect(check_c3(with_arg("-blockversion=536870912"), s3["recording"]["image_args"]), False,
           "C3 -blockversion on a masternode")
    lo, hi = cfg["cuts"]["S3"]["window"]
    expect(check_c5(lo - 1, (lo, hi), p), False, "C5 T one under the window")
    expect(check_c5(hi + 1, (lo, hi), p), False, "C5 T one over the window")
    expect(check_c5(lo, (lo, p["superblock_start"]), p), True, "C5 the window's low end")
    expect(check_c5(p["superblock_start"] - p["input_cap"], (lo, p["superblock_start"]), p), False,
           "C5 T + input_cap reaches the superblock")

    ver = copy.deepcopy(s3["ver"])
    evo = [e for e in ver["protx_registered"] if e["type"] == "Evo"]
    evo[0]["type"] = "Regular"
    expect(check_c6(ver["protx_registered"]), False, "C6 one evonode too few")
    ver = copy.deepcopy(s3["ver"])
    ver["protx_registered"] = [e for e in ver["protx_registered"] if e["state"]["PoSeBanHeight"] <= 0]
    expect(check_c6(ver["protx_registered"]), False, "C6 banned MN missing")
    keys = copy.deepcopy(s3["keys"])
    keys["pool"].remove(next(x for x in keys["pool"] if x["value"] == cfg["pool"]["xlarge"]["value"]))
    expect(check_c10(s3["ver"], keys, cfg["pool"], T3), False, "C10 one xlarge output missing")
    ver = copy.deepcopy(s3["ver"])
    ver["txouts"].pop(next(iter(ver["txouts"])))
    expect(check_c10(ver, s3["keys"], cfg["pool"], T3), False, "C10 one output spent")
    ver = copy.deepcopy(s3["ver"])
    last_unlock = max(u["height"] for u in cfg["schedule"]["unlocks"] if u["height"] <= T3)
    for b in ver["blocks"]:
        b["txs"] = [t for t in b["txs"] if not (t["type"] == ASSET_UNLOCK_TX and b["height"] == last_unlock)]
    expect(check_c11("S3", ver, p["credit_pool_period"]), False, "C11 one inside unlock missing")

    ver = copy.deepcopy(s3["ver"])
    keys = copy.deepcopy(s3["keys"])
    a0, a1 = keys["mns"][0]["operator_pk"], keys["mns"][1]["operator_pk"]
    keys["mns"][0]["operator_pk"], keys["mns"][1]["operator_pk"] = a1, a0
    expect(check_c8(ver["protx_registered"], keys, s3["derived"]), False, "C8 two operator pks swapped")
    expect(check_c7(ver, keys), False, "C7 two operator pks swapped")

    expect(check_c13(cfg["cuts"]["S5"], fx["S5a"]["ver"], v24), False, "C13 S5's expectation on S5a's replay")

    s5a = fx["S5a"]
    shifted = copy.deepcopy(s5a["ver"])
    shifted["T"] += 1
    shifted["blocks"].append(dict(shifted["blocks"][-1], height=shifted["T"],
                                  version=0x20000000 | (1 << v24["bit"])))
    expect(check_c14("S5a", cfg["cuts"]["S5a"], shifted, v24, a["nonsignal_blockversion"]), False,
           "C14 T shifted by one")
    early = copy.deepcopy(s5a["ver"])
    early["T"] = v24["nonsignal"][1]
    early["blocks"] = early["blocks"][:early["T"]]
    expect(check_c14("S5a", cfg["cuts"]["S5a"], early, v24, a["nonsignal_blockversion"]), False,
           "C14 T before the first signalling block after the gap")
    expect(check_c16(cfg["cuts"]["S3is"]["sporks"], s3["ver"]), False, "C16 S3is's expectation on S3's replay")

    m = copy.deepcopy(s3["manifest"])
    m["session_args"] = sorted(m["session_args"] + ["-regtest"])
    expect(check_c23(m, cfg), False, "C23 -regtest twice")
    m = copy.deepcopy(s3["manifest"])
    m["image_args"] = m["image_args"] + ["-llmqtestparams=3:2"]
    expect(check_c23(m, cfg), False, "C23 -llmqtestparams in image_args")
    m = copy.deepcopy(s3["manifest"])
    m["session_args"] = sorted(m["session_args"] + ["-nobind"])
    expect(check_c23(m, cfg), False, "C23 -nobind (the replay node's harness arg) in session_args")
    m = copy.deepcopy(s3["manifest"])
    m["image_args"] = m["image_args"] + ["-noprune"]
    expect(check_c23(m, cfg), False, "C23 -noprune in image_args")
    m = copy.deepcopy(s3["manifest"])
    m["session_args"] = sorted(m["session_args"] + [f"-blockversion={a['nonsignal_blockversion']}"])
    expect(check_c23(m, cfg), True, "C23 a cut's -blockversion is not a harness arg")
    m = copy.deepcopy(s3["manifest"])
    m["tip"]["height"] = v24["active_from"] + p["tip_margin"] - 1
    expect(check_c24("S3", m, p), False, "C24 S3 tip one under the margin")
    T4 = cfg["cuts"]["S4"]["T"]
    inside4, _ = r8_split([u["height"] for u in cfg["schedule"]["unlocks"]], T4, p["credit_pool_period"])
    expect(check_c25("S4", T4, [u for u in cfg["schedule"]["unlocks"] if u["height"] != min(inside4)],
                     p["credit_pool_period"]), False, "C25 S4 without its first inside unlock")
    m = copy.deepcopy(s3["manifest"])
    m["era"]["v24_activation"] = None
    expect(check_c22(m, s3["ver"], vb), False, "C22 era differs from the replay")
    ver = copy.deepcopy(s3["ver"])
    ver["chainlock_verified"] = False
    expect(check_c20(s3["manifest"], ver), False, "C20 carried CLSIG does not verify")
    m = copy.deepcopy(s3["manifest"])
    m["final_state"]["chainlock"] = None
    expect(check_c20(m, s3["ver"]), False, "C20 carried CLSIG missing")

    ver = copy.deepcopy(s3["ver"])
    ver["deployments"]["testdummy"] = {"bip9": {"status": "failed"}}
    expect(check_c4(ver, p), False, "C4 testdummy in getdeploymentinfo")
    ver = copy.deepcopy(s3["ver"])
    ver["blocks"][-1]["version"] |= 1 << p["testdummy_bit"]
    expect(check_c4(ver, p), False, "C4 a block with the testdummy bit")
    ver = copy.deepcopy(s3["ver"])
    ver["quorum_list"]["llmq_test_v17"] = ["q17"]
    expect(check_c4(ver, p), False, "C4 an llmq_test_v17 quorum")
    ver = copy.deepcopy(s3["ver"])
    ver["deployments"]["evo_shares"]["bip9"]["status"] = "started"
    expect(check_c15(ver, p), False, "C15 evo_shares started")
    expect(check_c18(s3["manifest"]["tip"], s3["ver"]["blocks"][-2]["time"]), False, "C18 block T's time differs")
    ver = copy.deepcopy(s3["ver"])
    for b in ver["blocks"]:
        for t in b["txs"]:
            if t["type"] == MNHF_TX:
                t["mnhf_bit"] = p["evo_shares_bit"]
    expect(check_c12(ver, v24, v24["signal_height"]), False, "C12 the MNHF signal is for another bit")
    m = copy.deepcopy(s3["manifest"])
    m["era"]["dip3_enforcement"] = s3["ver"]["era"]["v20"]
    expect(check_c22(m, s3["ver"], vb), False, "C22 dip3_enforcement differs from the replay node's log")

    for arg, label in (("-novbparams", "C23 -novbparams"),
                       ("-regtest.vbparams=testdummy:-2:0", "C23 -regtest.vbparams=testdummy:-2:0"),
                       ("-regtest=1", "C23 -regtest=1 as a second regtest arg"),
                       ("-noregtest", "C23 -noregtest")):
        for lst in ("session_args", "image_args"):
            m = copy.deepcopy(s3["manifest"])
            m[lst] = sorted(m[lst] + [arg])
            expect(check_c23(m, cfg), False, f"{label} in {lst}")
    rec = copy.deepcopy(s3["argv"])
    rec["node0"][0]["settings_file"] = ['-_warning_="Core\'s comment"', '-wallet=[""]']
    expect(check_c3(rec, s3["recording"]["image_args"]), True, "C3 settings-file wallet and _warning_ are harness")
    rec["node0"][0]["settings_file"] = ['-_warning_="Core\'s comment"', '-wallet=[""]', '-prune=1']
    expect(check_c3(rec, s3["recording"]["image_args"]), False, "C3 a settings-file arg other than wallet")
    ver = copy.deepcopy(s3["ver"])
    ver["mnhf_signals"] = {}
    expect(check_c20(s3["manifest"], ver), False, "C20 the replay's MNHF signals differ")
    rd = s3["recording"]
    expect(check_c21(rd, cfg["core"], "0" * 40, cfg["core"]["dashd_sha256"]), False, "C21 the tag is another commit")
    expect(check_c21(rd, cfg["core"], cfg["core"]["tag_commit"], "0" * 64), False, "C21 dashd differs now")

    protx = copy.deepcopy(s3["ver"]["protx_registered"])
    for e in protx:
        e["operatorReward"] = 0
    expect(check_c6(protx), False, "C6 no operator reward")
    protx = copy.deepcopy(s3["ver"]["protx_registered"])
    for e in protx:
        e["collateralHash"] = e["proTxHash"]
    expect(check_c6(protx), False, "C6 no external collateral")
    ver = copy.deepcopy(s3["ver"])
    _, outside3 = r8_split([u["height"] for u in cfg["schedule"]["unlocks"]], T3, p["credit_pool_period"])
    for b in ver["blocks"]:
        b["txs"] = [t for t in b["txs"] if not (t["type"] == ASSET_UNLOCK_TX and b["height"] in outside3)]
    expect(check_c11("S3", ver, p["credit_pool_period"]), False, "C11 no outside unlock")
    ver = copy.deepcopy(s3["ver"])
    unl = [t for b in ver["blocks"] for t in b["txs"] if t["type"] == ASSET_UNLOCK_TX]
    unl[-1]["unlock_index"] = unl[0]["unlock_index"]
    expect(check_c11("S3", ver, p["credit_pool_period"]), False, "C11 two unlocks with one index")
    ver = copy.deepcopy(s3["ver"])
    small = [o for k, o in ver["txouts"].items()
             if round(float(o["value"])) == cfg["pool"]["small"]["value"]]
    for o in small[:len(small) - cfg["pool"]["min_small_mature"] + 1]:
        o["confirmations"] = cfg["pool"]["maturity"] - 1
    expect(check_c10(ver, s3["keys"], cfg["pool"], T3), False, "C10 too few mature small outputs")

    for f in failures:
        print("SELFTEST FAIL:", f)
    print("checks selftest:", "FAIL" if failures else "ok")
    return 1 if failures else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        sys.exit(selftest())
    print(__doc__)
    sys.exit(2)
