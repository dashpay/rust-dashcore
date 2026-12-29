#!/usr/bin/env python3
"""soak.py: watches our testnet masternodes for 30 days and judges M7 exits 3 and 4 (REL-2.3, REL-2.4).

soak.py SOAK.toml sample            one look at every masternode and at the chain; a timer runs it every 10 minutes
soak.py SOAK.toml status            what needs a person now: 0 nothing, 1 there is an alarm or the samples stopped
soak.py SOAK.toml seen              the alarms so far were read
soak.py SOAK.toml start [REASON]    the 30 days begin now, or begin again, for the masternodes known now without `drill`
soak.py SOAK.toml judge             one line for each point: PASS, FAIL or OPEN. Exit 0 all pass, 1 one failed, 2 something is open
soak.py SOAK.toml versions          the protocol version every enabled masternode announces, and what it means for -pushversion
soak.py SOAK.toml reach ADDRESS...  does each address:port answer a version message from here?

PoSe scores, bans, payments and DKGs come from the chain as a Dash Core node of ours sees it; the masternodes are asked for the rest.
"""
import argparse, collections, concurrent.futures, datetime, json, os, re, socket, struct, subprocess, sys, time, tomllib
from hashlib import sha256
from pathlib import Path

DAYS, DKGS, MIXES, PLATFORM_DAYS = 30, 3, 50, 14
# Blocks from one DKG of a type to the next (dashd's llmq/params.h). The rotated ones form many quorums each time.
INTERVAL = collections.defaultdict(lambda: 24, llmq_400_60=288, llmq_400_85=576, llmq_60_75=288, llmq_devnet_dip0024=48)
# Samples further apart than this leave a time that nobody watched. A PoSe score can come and go in a shorter one, but the score at the
# block with the missed DKG is read afterwards.
GAP = 2 * 3600
LAG = 24  # blocks
MAGIC = {"main": bytes.fromhex("bf0c6bbd"), "test": bytes.fromhex("cee2caff")}


def answer(command, timeout=120):
    """The command's JSON or text; None if it fails."""
    try:
        done = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode:
        return None
    try:
        return json.loads(done.stdout)
    except ValueError:
        return done.stdout.strip()


def core(*words):
    return answer([*S["cli"], *words])


def utc(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%MZ")


def lines(name):
    try:
        with open(STATE / name) as f:
            return [json.loads(line) for line in f if line.endswith("\n")]
    except FileNotFoundError:
        return []


def append(name, *rows):
    with open(STATE / name, "a") as f:
        f.writelines(json.dumps(row) + "\n" for row in rows)


def load(name, otherwise):
    try:
        return json.loads((STATE / name).read_text())
    except FileNotFoundError:
        return otherwise


def save(name, value):
    tmp = STATE / (name + ".tmp")
    tmp.write_text(json.dumps(value, indent=1))
    tmp.replace(STATE / name)


def bit(text, i):
    return bool(bytes.fromhex(text)[i // 8] >> i % 8 & 1)


def is_rust(node, entry):
    """A sample's node that is up with rdashd as the masternode that `entry` registered."""
    return node.get("program") == "rdashd" and node.get("state") == "READY" and node.get("pro_tx_hash") == entry["pro_tx_hash"]


def results():
    """The DKG results, each once: a sample that was cut off may have written a block's twice."""
    return list({(d["type"], d["height"], d["index"]): d for d in lines("dkgs.jsonl")}.values())


# --- sample ---------------------------------------------------------------------------------------------------------------------

def score(pro_tx_hash, block):
    """The masternode's PoSe score after `block`; None if its registration is gone by then."""
    if isinstance(info := core("protx", "info", pro_tx_hash, block["hash"]), dict):
        return info["state"]["PoSePenalty"]
    registered = core("protx", "list", "registered", "false", block["height"])
    if not isinstance(registered, list) or pro_tx_hash in registered:
        raise RuntimeError(f"no PoSe score of {pro_tx_hash} at block {block['height']}")
    return None


def commitments(height, nodes):
    """The block's DKG results: for each of ours that was drawn, valid and signed; for all others together, how many."""
    block, rows = core("getblock", core("getblockhash", height), 2), []
    if not isinstance(block, dict):
        raise RuntimeError(f"no block {height}")
    for c in (tx["qcTx"]["commitment"] for tx in block["tx"] if "qcTx" in tx):
        info = core("quorum", "info", c["llmqType"], c["quorumHash"]) if int(c["quorumPublicKey"], 16) else None
        if not isinstance(info, dict):
            if int(c["quorumPublicKey"], 16):
                raise RuntimeError(f"no quorum info for type {c['llmqType']} in block {height}")
            continue
        row = {"mined": height, "time": block["time"], "type": info["type"], "height": info["height"], "index": c["quorumIndex"], "ours": {}, "others": [0, 0, 0]}
        for i, member in enumerate(info["members"]):
            valid, signed = member["valid"], bit(c["signers"], i)
            if member["proTxHash"] in nodes:
                name = nodes[member["proTxHash"]]
                row["ours"][name] = [valid, signed]
                if not valid:
                    row.setdefault("scores", {})[name] = score(member["proTxHash"], block)
            else:
                row["others"] = [row["others"][0] + 1, row["others"][1] + valid, row["others"][2] + (valid and signed)]
        rows.append(row)
    return rows


def sample():
    now, row = int(time.time()), {}
    with concurrent.futures.ThreadPoolExecutor() as pool:
        answers = list(pool.map(lambda h: answer([*h["fleet"], "sample"]), S["host"]))
    row = {"t": now, "hosts": {h["name"]: isinstance(a, dict) for h, a in zip(S["host"], answers)}, "nodes": {}}
    for got in answers:
        if isinstance(got, dict):
            row["nodes"] |= got["nodes"]
    known = load("nodes.json", {})
    known |= {name: {k: node[k] for k in ("pro_tx_hash", "drill", "evonode")} for name, node in row["nodes"].items() if node["pro_tx_hash"]}
    save("nodes.json", known)
    tip = core("getblockcount")
    row["tip"] = tip if isinstance(tip, int) else None
    row["platform"] = {name: serves_platform(path) for name, path in S.get("platform", {}).items()}
    row["chain"] = {}
    for name, node in known.items():
        state = (core("protx", "info", node["pro_tx_hash"]) or {}).get("state")
        if state:
            row["chain"][name] = {"penalty": state["PoSePenalty"], "ban": state["PoSeBanHeight"], "paid": state["lastPaidHeight"]}
    if row["tip"]:
        for node in row["nodes"].values():
            if "hash" in node and node["height"] <= tip:
                node["same_chain"] = core("getblockhash", node["height"]) == node["hash"]
        locked = core("getbestchainlock")
        if isinstance(locked, dict) and locked["known_block"]:
            try:
                scan(min(tip, locked["height"]), known)
            except RuntimeError as e:
                print(f"DKG results: {e}; the next sample tries again")
        row["scanned"] = load("scanned.json", {"height": tip})["height"]
    append("samples.jsonl", row)
    mixers()
    alarms(row, known)


def serves_platform(path):
    """The last line of evonode-watch.py's hourly record: under two hours old, and with nothing to look at."""
    try:
        last = json.loads(Path(path).read_text().splitlines()[-1])
        age = time.time() - datetime.datetime.fromisoformat(last["time"]).timestamp()
    except (OSError, ValueError, IndexError):
        return False
    return age < 7200 and not last["look"]


def mixers():
    """The transactions our mixing wallets had a part in, by the program of the wallet."""
    seen = load("mixers.json", {})
    for mixer in S.get("mixer", []):
        listed = answer([*mixer["cli"], "listtransactions", "*", "1000"])
        if isinstance(listed, list):
            seen[mixer["program"]] = sorted({*seen.get(mixer["program"], []), *(tx["txid"] for tx in listed if "txid" in tx)})
    save("mixers.json", seen)


def scan(last, known):
    """DKG results up to block `last`, which has a ChainLock and can't be replaced."""
    done = load("scanned.json", {"height": None})["height"]
    if done is None:
        save("scanned.json", {"height": last})
        return
    # The clock's names and registrations stay together, whatever the fleet files say later.
    fleet = load("clock.json", [{"fleet": {}}])[-1]["fleet"]
    nodes = {n["pro_tx_hash"]: name for name, n in known.items() if name not in fleet} | {n["pro_tx_hash"]: name for name, n in fleet.items()}
    for height in range(done + 1, last + 1):
        append("dkgs.jsonl", *commitments(height, nodes))
        save("scanned.json", {"height": height})


# --- alarms ---------------------------------------------------------------------------------------------------------------------

def troubles(row, before, known, dkgs):
    """What is wrong in this sample; `before` is the one before it, for what may last for a moment."""
    for host, up in row["hosts"].items():
        if not up and not before.get("hosts", {}).get(host, True):
            yield f"host {host} doesn't answer"
    if row["tip"] is None:
        yield "our Dash Core node doesn't answer: no PoSe scores and no DKGs are read"
    elif row["tip"] - row.get("scanned", row["tip"]) > LAG and (before.get("tip") or 0) - before.get("scanned", 0) > LAG:
        yield f"no DKG results are read above block {row['scanned']}: does our Dash Core node have ChainLocks? Or see the timer's log"
    for name in known:
        node, last = row["nodes"].get(name), before.get("nodes", {}).get(name, {})
        chain = row["chain"].get(name, {})
        if chain.get("ban", -1) != -1:
            yield f"{name} is PoSe-banned since height {chain['ban']}"
        elif chain.get("penalty"):
            yield f"{name} has a PoSe score"
        if node is None:
            if row["hosts"] and all(row["hosts"].values()) and name not in before.get("nodes", {}):
                yield f"{name} is in no fleet file any more"
            continue
        if node.get("state") != "READY" and last.get("state") != "READY":
            yield f"{name} isn't READY: {node.get('state')}, unit {node.get('unit', '?')}"
        if node.get("restarts", 0) > last.get("restarts", 0) and node.get("since") != last.get("since"):
            yield f"{name} ended and was started again by systemd ({node['restarts']} times): read its log"
        if not known[name]["drill"] and node["program"] not in ("rdashd", None):
            yield f"{name} runs {node['program']}"
        if node.get("warnings"):
            yield f"{name} warns: {node['warnings']}"
        if node.get("same_chain") is False and last.get("same_chain") is False:
            yield f"{name} is on another chain than our Dash Core node"
        if row["tip"] and "height" in node and node["height"] < row["tip"] - 3 and last.get("height", 0) < (before.get("tip") or 0) - 3:
            yield f"{name} is behind the chain"
        if node.get("disk_free_gb", 1e9) < S.get("disk_floor_gb", 20):
            yield f"{name}: little disk left"
        if node.get("rss_mb", 0) > S.get("rss_limit_mb", 4000):
            yield f"{name}: much memory in use"
    for name, serves in row.get("platform", {}).items():
        if not serves and before.get("platform", {}).get(name) is False:
            yield f"{name}: the Platform record is old or has something to look at"
    count = collections.Counter()
    for d in dkgs:
        for name, (valid, signed) in d["ours"].items():
            if not valid:
                yield f"{name} was no valid member of the {d['type']} at {d['height']}"
            elif not signed:
                yield f"{name} did not sign the {d['type']} at {d['height']}"
            count[name, "valid"] += valid
            count[name, "signed"] += valid and signed
    for name in known:
        if count[name, "valid"] >= 6 and 2 * count[name, "signed"] <= count[name, "valid"]:
            yield f"{name} signed only {count[name, 'signed']} of its last {count[name, 'valid']} commitments; at a quarter, v24.1 members vote it out"


def alarms(row, known):
    """Each trouble once, when it begins; and again after it was away."""
    samples = lines("samples.jsonl")[-2:]
    before = samples[0] if len(samples) == 2 else {}
    recent = [d for d in results() if d["mined"] > (row["tip"] or 0) - 4032]
    now, was = sorted(set(troubles(row, before, known, recent))), load("troubles.json", [])
    new = [{"t": row["t"], "alarm": text} for text in now if text not in was]
    if new:
        append("alarms.jsonl", *new)
    save("troubles.json", now)
    for a in new:
        print("ALARM", a["alarm"])


def status():
    samples, seen = lines("samples.jsonl"), load("seen.json", {"count": 0})["count"]
    bad = []
    if not samples or time.time() - samples[-1]["t"] > 1800:
        bad.append(f"no sample since {utc(samples[-1]['t']) if samples else 'the beginning'}: is the timer running?")
    bad += [f"{utc(a['t'])} {a['alarm']}" for a in lines("alarms.jsonl")[seen:]]
    standing = load("troubles.json", [])
    for line in bad:
        print("NEW", line)
    for line in standing:
        print("still so:", line)
    clock = load("clock.json", [])
    print(f"day {(time.time() - clock[-1]['t']) / 86400:.1f} of {DAYS}" if clock else "the 30 days haven't begun")
    return 1 if bad else 0


def start(why):
    clock = load("clock.json", [])
    if clock and not why:
        sys.exit("the 30 days have begun already; to begin again, say why")
    if status():
        sys.exit("read the alarms first, then `soak.py seen`")
    fleet, last = {n: k for n, k in load("nodes.json", {}).items() if not k["drill"]}, lines("samples.jsonl")[-1]
    evonodes = sum(k["evonode"] for k in fleet.values())
    if len(fleet) - evonodes < 4 or evonodes < S.get("evonodes", 1):
        sys.exit(f"4 regular masternodes and an evonode are needed, and {', '.join(fleet) or 'none'} are known")
    if off := [n for n in fleet if not is_rust(last["nodes"].get(n, {}), fleet[n]) or last["chain"].get(n, {}).get("penalty") != 0]:
        sys.exit(f"not READY with rdashd and PoSe score 0: {', '.join(off)}")
    if last["tip"] is None or not load("scanned.json", None) or last["tip"] - last["scanned"] > LAG:
        sys.exit("the last sample didn't read the DKG results up to our Dash Core node's tip: see the timer's log")
    save("clock.json", [*clock, {"t": int(time.time()), "block": last["scanned"], "why": why or "first start", "fleet": fleet,
                                  "mixes": [m for n in fleet for m in last["nodes"][n].get("log", {}).get("mixes", [])]}])
    print(f"the 30 days begin at {utc(time.time())} for {', '.join(sorted(fleet))}")


# --- judge ----------------------------------------------------------------------------------------------------------------------

def judge():
    clock, samples, known = load("clock.json", []), lines("samples.jsonl"), load("nodes.json", {})
    if not clock or not samples:
        print("the 30 days haven't begun: soak.py start")
        return 2
    start = clock[-1]["t"]
    fleet = clock[-1]["fleet"]
    every = [s for s in samples if s["t"] >= start]
    # A sample counts if it saw everything: each host, the chain, and the state of each masternode there.
    window = [s for s in every if all(s["hosts"].values()) and s["tip"] and all(n in s["chain"] for n in fleet)]
    dkgs = [d for d in results() if d["mined"] > clock[-1]["block"]]
    verdicts = []

    def point(what, verdict, why):
        verdicts.append(verdict)
        print(f"{verdict:4} {what}: {why}")

    print(f"M7 exit 3 (REL-2.3), from {utc(start)}, {(window[-1]['t'] - start) / 86400 if window else 0:.1f} days")
    if not window:
        print("no full sample since then")
        return 2
    days = (window[-1]["t"] - start) / 86400
    end = next((s["tip"] for s in window if s["t"] - start >= DAYS * 86400), None)
    read = max(s.get("scanned", 0) for s in every)
    over = end is not None and read >= end
    if end is not None and not over:
        print(f"the DKG results of blocks {read + 1} to {end} aren't read yet: no point passes before they are")

    times = [start, *(s["t"] for s in window)]
    gaps = [a for a, b in zip(times, times[1:]) if b - a > GAP]
    up = lambda s, evonode: sum(is_rust(s["nodes"].get(n, {}), k) for n, k in fleet.items() if k["evonode"] == evonode)
    few = [s["t"] for s in window if up(s, False) < 4 or up(s, True) < S.get("evonodes", 1)]
    down = sum(b - a for a, b in zip(few, few[1:]) if b - a <= GAP)
    print(f"judged on {', '.join(sorted(fleet))}, named when the clock began")
    point("4 regular masternodes and 1 evonode on rdashd for 30 days", "FAIL" if gaps or down > GAP else "PASS" if over else "OPEN",
          f"{days:.1f} days, {len(few)} of {len(window)} samples with fewer ({down / 60:.0f} minutes in all)" + (f", not everything was watched after {', '.join(map(utc, gaps))}" if gaps else ""))

    bad = {n: max(s["chain"].get(n, {}).get("penalty", 0) for s in every) for n in fleet}
    banned = [n for n in fleet if any(s["chain"].get(n, {}).get("ban", -1) != -1 for s in every)]
    after = [f"{name} {score} at {d['mined']}" for d in dkgs for name, score in d.get("scores", {}).items() if name in fleet and score]
    blind = [f"{name} at {d['mined']}" for d in dkgs for name, (valid, _) in d["ours"].items() if name in fleet and not valid and name not in d.get("scores", {})]
    point("no PoSe penalty and no ban", "FAIL" if any(bad.values()) or banned or after else "PASS" if over and not blind else "OPEN",
          f"highest score {bad}, banned {banned or 'none'}, after a missed DKG {', '.join(after) or 'none'}" + (f", no score read of {', '.join(blind)}" if blind else ""))

    ours, others = collections.defaultdict(lambda: [0, 0, 0]), collections.defaultdict(lambda: [0, 0, 0])
    each = collections.defaultdict(lambda: [0, 0, 0])
    for d in dkgs:
        others[d["type"]] = [a + b for a, b in zip(others[d["type"]], d["others"])]
        for name, (valid, signed) in d["ours"].items():
            if name in fleet:
                got = [1, valid, valid and signed]
                ours[d["type"]] = [a + b for a, b in zip(ours[d["type"]], got)]
                each[name, d["type"]] = [a + b for a, b in zip(each[name, d["type"]], got)]
    worse = [t for t, (n, valid, _) in ours.items() if n and valid * others[t][0] < others[t][1] * n]
    point("valid in DKGs at least as often as dashd's masternodes", "FAIL" if worse else "PASS" if over and ours else "OPEN",
          "; ".join(f"{t} {ours[t][1]} of {ours[t][0]}, the others {others[t][1]} of {others[t][0]}" for t in sorted(ours)) or "no DKG yet")
    never = [f"{name} in {t}" for (name, t), (_, valid, _) in sorted(each.items()) if not valid]
    idle = [n for n in fleet if not any(name == n for name, _ in each)]
    point("each completed a DKG of every type it was drawn for", "PASS" if over and not never and not idle else "FAIL" if over else "OPEN",
          f"missing {', '.join(never) or 'none'}" + (f"; not drawn at all: {', '.join(idle)}" if idle else ""))

    def grown(name, key):
        seen = [s["nodes"][name]["log"].get(key, 0) for s in window if s["nodes"].get(name, {}).get("log")]
        return seen[-1] - seen[0] if seen else 0

    def last(name):
        return next((s["nodes"][name]["log"]["mixes"] for s in reversed(window) if s["nodes"].get(name, {}).get("log")), [])
    used = {n: (grown(n, "clsig_used"), grown(n, "islock_used")) for n in fleet}
    enough = bool(used) and all(a and b for a, b in used.values())
    point("each one's ChainLock and InstantSend shares went into signatures it recovered", "PASS" if enough else "FAIL" if over else "OPEN",
          ", ".join(f"{n} {a} and {b}" for n, (a, b) in used.items()))

    before = set(clock[-1].get("mixes", []))
    served = {n: set(last(n)) - before for n in fleet}
    mixes = {n: len(txids) for n, txids in served.items()}
    clients = {program: len(set(txids) & set().union(*served.values())) for program, txids in load("mixers.json", {}).items()}
    both = clients.get("dashd", 0) > 0 and clients.get("rdashd", 0) > 0
    point("50 CoinJoin sessions, with dashd and rdashd wallets", "PASS" if sum(mixes.values()) >= MIXES and both else "FAIL" if over else "OPEN",
          f"{sum(mixes.values())} sessions {mixes}, of which our wallets saw {clients or 'none yet'}")

    paid = {n: len({s["chain"][n]["paid"] for s in window if n in s["chain"]} - {window[0]["chain"].get(n, {}).get("paid")}) for n in fleet}
    point("each one was paid (US-MN-08)", "PASS" if fleet and all(paid.values()) else "FAIL" if over else "OPEN", f"payments seen {paid}")

    for name in (n for n, k in fleet.items() if k["evonode"]):
        rows = [(s["t"], s.get("platform", {}).get(name)) for s in window]
        since = longest = None
        for t, ok in rows:
            since = (since or t) if ok else None if ok is False else since
            longest = max(longest or 0, t - since) if since else longest
        run = (longest or 0) / 86400
        point(f"{name} served Platform for {PLATFORM_DAYS} days in a row (US-PLAT-09)", "PASS" if run >= PLATFORM_DAYS else "FAIL" if over else "OPEN", f"longest {run:.1f} days")

    print("M7 exit 4 (REL-2.4), the hot swap")
    drill = [n for n, k in known.items() if k["drill"]]
    if not drill:
        point("both directions", "OPEN", "no masternode with `drill = true`")
    for name in drill:
        rows = [s["nodes"][name] for s in samples if s["nodes"].get(name, {}).get("swaps")]
        swaps = rows[-1]["swaps"] if rows else []
        turns = {int(m[2]): (m[1], line) for line in swaps if (m := re.search(r" with (r?dashd) since height (\d+): ", line))}
        passed = set()
        for to in "rdashd", "dashd":
            verdict, why = "OPEN", "not done yet"
            for since, (program, line) in sorted(turns.items()):
                if program != to:
                    continue
                until = min((h for h in turns if h > since), default=float("inf"))
                rows = [d for d in results() if name in d["ours"] and since < d["height"] < until]
                rounds = {t: len({d["height"] // INTERVAL[t] for d in rows if d["type"] == t}) for t in sorted({d["type"] for d in rows})}
                missed = [f"{d['type']} at {d['height']}" for d in rows if not all(d["ours"][name])]
                verdict = "FAIL" if missed or "NOT GOOD" in line else "PASS" if rounds and min(rounds.values()) >= DKGS and line.endswith(": good") else "OPEN"
                why = f"from height {since}: {', '.join(f'{n} rounds of {t}' for t, n in rounds.items()) or 'no DKG yet'}, not valid or not signed {missed or 'none'}"
            passed |= {to} if verdict == "PASS" else set()
            point(f"{name} to {to}, then {DKGS} rounds of each type of DKG it was drawn for", verdict, why)
        needed = [line for line in swaps if "NEEDS A PERSON" in line or ": back to " in line]
        score = max((s["chain"].get(name, {}).get("penalty", 0) for s in samples if s["chain"].get(name)), default=None)
        ban = any(s["chain"].get(name, {}).get("ban", -1) != -1 for s in samples)
        point(f"{name} had PoSe score 0 all the time", "FAIL" if score or ban else "PASS" if len(passed) == 2 else "OPEN",
              f"highest score {score}, {'banned' if ban else 'never banned'}" + (f"; went back or stopped: {needed}" if needed else ""))
    verdict = 1 if "FAIL" in verdicts else 2 if "OPEN" in verdicts else 0
    print(("PASS", "FAIL", "OPEN")[verdict] + f": {verdicts.count('PASS')} passed, {verdicts.count('FAIL')} failed, {verdicts.count('OPEN')} open")
    return verdict


# --- the network's versions --------------------------------------------------------------------------------------------------------

def handshake(address):
    """The protocol version and user agent of the node at address:port."""
    host, port = address.rsplit(":", 1)
    frame = lambda command, body: NETWORK + command.ljust(12, b"\0") + struct.pack("<I", len(body)) + sha256(sha256(body).digest()).digest()[:4] + body
    nobody = bytes(26)
    version = struct.pack("<iQq", 70242, 0, int(time.time())) + nobody + nobody + os.urandom(8) + b"\x07/probe/" + struct.pack("<i", 0) + b"\0"

    def exact(sock, n):
        data = b""
        while len(data) < n:
            part = sock.recv(n - len(data))
            if not part:
                raise ConnectionError("closed")
            data += part
        return data
    try:
        with socket.create_connection((host.strip("[]"), int(port)), timeout=6) as sock:
            sock.settimeout(6)
            sock.sendall(frame(b"version", version))
            for _ in range(5):
                head = exact(sock, 24)
                if head[:4] != NETWORK:
                    return "another network", ""
                body = exact(sock, min(struct.unpack("<I", head[16:20])[0], 1 << 20))
                if head[4:16].rstrip(b"\0") == b"version":
                    return struct.unpack("<i", body[:4])[0], body[81:81 + body[80]].decode("ascii", "replace").split("(")[0].rstrip("/") + "/"
        return "no version", ""
    except OSError as e:
        return "no answer", type(e).__name__


def versions():
    listed = core("masternode", "list", "json", "ENABLED")
    if not isinstance(listed, dict):
        sys.exit("our Dash Core node doesn't answer")
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        got = collections.Counter(pool.map(handshake, (m["addresses"]["core_p2p"][0] for m in listed.values())))
    for (version, agent), n in got.most_common():
        print(f"{n:4} {version} {agent}")
    heard = {k: n for k, n in got.items() if isinstance(k[0], int)}
    new, total = sum(n for (v, _), n in heard.items() if v >= 70243), sum(heard.values())
    print(f"{len(listed)} enabled, {total} answered, {new} announce 70243 or more: " +
          ("SET pushversion = 70243 in every fleet file, install, restart" if new else "leave pushversion out" if total else "NOTHING READ"))
    return 0 if total else 1


def reach(addresses):
    bad = 0
    for address in addresses:
        version, agent = handshake(address)
        bad += not isinstance(version, int)
        print(f"{address}: {version} {agent}")
    return 1 if bad else 0


def main():
    global S, STATE, NETWORK
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("settings")
    parser.add_argument("command", choices=["sample", "status", "seen", "start", "judge", "versions", "reach"])
    parser.add_argument("what", nargs="*")
    args = parser.parse_args()
    S = tomllib.loads(Path(args.settings).read_text())
    STATE, NETWORK = Path(S["state"]), bytes.fromhex(S.get("magic", MAGIC["test"].hex()))
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.command == "seen":
        save("seen.json", {"count": len(lines("alarms.jsonl"))})
    elif args.command == "start":
        start(" ".join(args.what))
    elif args.command == "versions":
        sys.exit(versions())
    elif args.command == "reach":
        sys.exit(reach(args.what))
    else:
        sys.exit({"sample": sample, "status": status, "judge": judge}[args.command]())


if __name__ == "__main__":
    main()
