#!/usr/bin/env -S python3 -I -B
"""Run after bootstrap.py --defer-judge in the same up.sh --workload payload."""

import argparse
from collections import Counter
from decimal import Decimal
import json
import math
import os
from pathlib import Path
import random
import signal
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootstrap
import chaos
import gen
import lifecycle as life
from bootstrap import Events, require

SPACING = 150
SUPERBLOCK = 4200
SUPERBLOCK_CYCLE = 24
# Dash Core v24.0.2 chainparams.cpp:572 (devnet nSuperblockMaturityWindow).
SUPERBLOCK_MATURITY = 8
APPROACH_LEAD = 36
MARGIN = 24
SIGNING = {q[0]: (q[5], q[9], q[8]) for q in gen.QUORUMS if q[0] in bootstrap.SIZES}
LINK = ("id", "addr", "inbound", "connection_type", "masternode", "verified_proregtx_hash", "relaytxes",
        "bip152_hb_to", "bip152_hb_from", "minping", "pingtime", "pingwait", "lastsend", "lastrecv", "last_block",
        "conntime", "synced_headers", "synced_blocks", "inflight", "bytessent", "bytesrecv", "bytessent_per_msg",
        "bytesrecv_per_msg")
NET_DEBUG = ("net", "netconn")
LAG_LIMIT = 30
SOAK_SYNC_LIMIT = 900
SESSION_ORDER = {"QUEUE": 1, "ACCEPTING_ENTRIES": 2, "SIGNING": 3, "ERROR": 4}
ASSET = "synthetic Core credit-pool and signature exercise only, not end-to-end Platform withdrawals"
KINDS = ("payments", "instantlocks", "protx_service", "protx_registrar", "protx_revoke",
         "protx_register", "v24", "evo_shares", "proposals", "votes", "superblocks", "coinjoin",
         "asset_lock", "asset_unlock")
RUST_GATES = {"rust_triggers": "gov: no rdashd", "rust_coordinators": "cj: no rdashd"}
RUST_CAPS = {"rust_triggers": "gov", "rust_coordinators": "cj"}
RUST_UNSEEN = {"rust_triggers": "no superblock paid from an rdashd trigger",
               "rust_coordinators": "no CoinJoin mix by an rdashd coordinator"}
CJ_MIX = "cj_mix: no completed mix between the wallets on node0 and the mixer"
# Core marks a queue tried for every wallet on a node, so a session's two wallets need two nodes
# (v24.0.2 coinjoin/walletman.cpp:323-326, coinjoin/client.cpp:1513-1524, 1721-1732).
MIXERS = {"mix0": "node0", "mix1": gen.MIXER}


def planned_blocks(hours, height, limit):
    require(math.isfinite(hours) and hours > 0, "hours must be positive and finite")
    blocks = math.floor(hours * 3600 / SPACING)
    require(blocks >= 1, "hours shorter than one block")
    require(height + blocks + MARGIN <= limit,
            f"planned height {height + blocks} plus margin {MARGIN} reaches minimum-difficulty-blocks {limit};"
            f" start with --minimum-difficulty-blocks {height + blocks + MARGIN} or more")
    return blocks


def approach_target(first_superblock=SUPERBLOCK, lead=APPROACH_LEAD):
    require(0 < lead < first_superblock, "invalid superblock approach lead")
    return first_superblock - lead


def approach_plan(start, target):
    cycle = (target - 12) // 48 * 48
    require(target - cycle < SIGNING[105][0],
            f"approach target {target} leaves the rotating quorum of cycle {cycle} outside its signing window")
    require(start < cycle, f"bootstrap tip {start} is past the approach DKG cycle {cycle}")
    require(target != cycle + 34, f"approach target {target} would mine the {cycle + 24} round's first commitment block unpaced")
    return {"cycle": cycle, "round": cycle + 24 if cycle + 35 <= target else None}


def signing_window(kind):
    interval, active, rotating = SIGNING[kind]
    return interval if rotating else interval * active


def check_quorums(tip, quorums):
    checked = {}
    for kind, size in bootstrap.SIZES.items():
        name = bootstrap.TYPES[kind]
        rows = quorums.get(kind) or []
        require(rows, f"no active {name} quorum before workload")
        cycle = max(r["height"] - r["quorumIndex"] for r in rows)
        current = [r for r in rows if r["height"] - r["quorumIndex"] == cycle]
        active = SIGNING[kind][1] if SIGNING[kind][2] else 1
        require(sorted(r["quorumIndex"] for r in current) == list(range(active)),
                f"incomplete newest {name} cycle at {cycle}")
        window = signing_window(kind)
        for r in current:
            require(len(r["members"]) == size and all(m["valid"] for m in r["members"]),
                    f"invalid {name} quorum at {r['height']} before workload")
            require(tip - r["height"] < window,
                    f"stale {name} quorum at {r['height']}: tip {tip} is outside its {window}-block signing window")
        checked[name] = [{"hash": r["quorumHash"], "height": r["height"], "index": r["quorumIndex"],
                          "valid_members": size, "age": tip - r["height"], "window": window} for r in current]
    return checked


def complete_commitments(qcs, expected):
    return expected <= {(q["llmqType"], q["quorumHash"]) for q in qcs
                        if q["validMembersCount"] == bootstrap.SIZES.get(q["llmqType"])}


def first_superblock(initial, count):
    first = max(SUPERBLOCK, (initial // SUPERBLOCK_CYCLE + 1) * SUPERBLOCK_CYCLE)
    return first if initial < first <= initial + count else None


class Terminated(Exception):
    pass


def terminate(signum, frame):
    raise Terminated(f"terminated by signal {signum}")


def rust_gates(plan):
    if not any(s["runs"] == "rust" for s in plan["slots"]):
        return dict(RUST_GATES)
    return {key: f"{cap}: " + (RUST_UNSEEN[key] if cap in plan["caps"] else "cap off")
            for key, cap in RUST_CAPS.items()}


# Calls that change nothing, by their first word or two; these are safe to repeat when an answer is lost.
READS = {"help", "listunspent", "masternode status", "mnsync status", "spork active", "logging", "gobject get", "gobject list",
         "protx info", "protx list", "quorum dkgstatus", "quorum getrecsig", "quorum info", "quorum list", "quorum selectquorum",
         "quorum verify"}


def lost(exc, words):
    """Whether a call that failed may be made again: a read when no answer came, any call when nobody was there to take it."""
    said = str(getattr(exc, "stderr", None) or "")
    # Core adds an error code when the connection broke after the call was sent.
    if "Could not connect to the server" in said and "(error code" not in said:
        return True
    read = words[0].startswith("get") and words[0] != "getnewaddress" or not READS.isdisjoint((words[0], " ".join(words[:2])))
    return read and (isinstance(exc, (subprocess.TimeoutExpired, EmptyAnswer)) or "Could not connect to the server" in said)


class EmptyAnswer(ValueError):
    pass


def failure(exc):
    if isinstance(exc, subprocess.CalledProcessError):
        return (exc.stderr or f"command exited {exc.returncode}").strip()
    if isinstance(exc, subprocess.TimeoutExpired):
        cmd = [str(a) for a in exc.cmd] if isinstance(exc.cmd, list) else [""]
        method = next((a for a in cmd[1:] if not a.startswith("-")), None)
        if Path(cmd[0]).name in ("dash-cli", "rdash-cli") and method:
            return f"RPC timeout: {Path(cmd[1]).name} {method} after {exc.timeout:g}s"
        return "RPC timeout"
    return str(exc) if isinstance(exc, (ValueError, Terminated)) else f"{type(exc).__name__}: {exc}"


def quorum_guard(valid, ids, target, committees=()):
    require(target in ids and ids[target] in valid, "target is not a valid member")
    remaining = [s for s, tx in ids.items() if tx in valid and s != target]
    for q in gen.QUORUMS:
        if q[0] in bootstrap.SIZES:
            require(sum(not q[-1] or s.startswith("evo") for s in remaining) >= q[3],
                    f"churn would leave fewer than {q[3]} members for {q[1]}")
    for name, members in committees:
        current = members & valid
        if ids[target] in current:
            minimum = next(q[3] for q in gen.QUORUMS if q[1] == name)
            require(len(current) - 1 >= minimum, f"churn would put {name} below its quorum minimum")


def deployment_gate(forks, name):
    return None if forks.get(name, {}).get("active") else f"{name} not active"


def capability_gates(forks, quorums, sporks, governance, mixing):
    unavailable = {}
    if not sporks.get("SPORK_2_INSTANTSEND_ENABLED"):
        unavailable["instantlocks"] = "InstantSend spork 2 inactive"
    elif not quorums.get("llmq_devnet_dip0024"):
        unavailable["instantlocks"] = "no active dip0024 quorum"
    if not governance:
        unavailable.update(proposals="Core governance unavailable", votes="Core governance unavailable")
    if not mixing:
        unavailable["coinjoin"] = "Core wallet CoinJoin disabled"
    if deployment_gate(forks, "v20"):
        unavailable.update(asset_lock="v20 not active", asset_unlock="v20 not active")
    elif deployment_gate(forks, "withdrawals"):
        unavailable["asset_unlock"] = "withdrawals not active"
    elif not quorums.get("llmq_devnet_platform"):
        unavailable["asset_unlock"] = "no active platform quorum"
    return unavailable


def field(raw):
    require(len(raw) < 253, "unexpected compact field length")
    return bytes([len(raw)]) + raw


def txout(amount, script):
    return struct.pack("<q", amount) + field(script)


def special(kind, vin, outputs, payload):
    return (struct.pack("<HH", 3, kind) + vin + bytes([len(outputs)]) + b"".join(outputs)
            + bytes(4) + field(payload))


def asset_lock(coin, script, credit):
    value = int(Decimal(str(coin["amount"])) * 10**8)
    change = value - credit - 10000
    require(change > 0, "insufficient asset lock input")
    vin = b"\x01" + bytes.fromhex(coin["txid"])[::-1] + struct.pack("<IBI", coin["vout"], 0, 0xffffffff)
    return special(8, vin, [txout(change, script), txout(credit, b"\x6a\x00")],
                   b"\x01\x01" + txout(credit, script))


def asset_unlock(index, height, quorum, script, sig):
    require(len(sig) == 96, "invalid recovered signature length")
    payload = struct.pack("<BQII", 1, index, 10000, height) + bytes.fromhex(quorum)[::-1] + sig
    return special(9, b"\x00", [txout(1000000 - 10000, script)], payload)


class Workload(bootstrap.Bootstrap):
    deferred_events = ()
    block = 0

    def __init__(self, directory, seed):
        super().__init__(directory)
        require(self.state.get("workload"), "up.sh --workload is required")
        prior = json.loads((directory / "bootstrap.json").read_text())
        require(prior["run_id"] == self.state["run_id"] and "evo_shares" in prior["steps"]
                and "error" not in prior, "bootstrap incomplete")
        plan = json.loads((directory / "plan.json").read_text())
        self.rows = {s["slot"]: s for s in plan["slots"]}
        self.keys = prior["steps"]["keys"]
        self.registrations = {s: row["txid"] for s, row in prior["steps"]["registrations"].items()}
        self.rust_ids = {tx: s for s, tx in self.registrations.items() if self.rows[s]["runs"] == "rust"}
        self.deferred_events = prior.get("deferred_events", [])
        self.address, = json.loads((directory / "nodes.json").read_text())["coinbase"]
        self.harness = self.state["project"] + "-harness"
        self.obs = directory / "observations/obs.jsonl"
        self.seed = seed
        self.rng = random.Random(seed)
        self.tally = dict.fromkeys(KINDS, 0)
        self.not_run = {**rust_gates(plan), "cj_mix": CJ_MIX}
        self.results = {"seed": seed, "asset_exercise": ASSET, "tallies": self.tally,
                        "NotRun": self.not_run, "chaos": [], "transactions": []}
        self.sessions = {}
        self.mixes = set()
        self.awaiting_locks = {}
        self.mixers = list(MIXERS)
        self.pending = []
        self.lock_ready = False
        self.proposal_voted = False
        self.limit = self.state["consensus"]["minimumdifficultyblocks"]
        self.bindings = {}
        self.voted = []
        self.vote_heights = []
        self.diagnose = False
        self.diagnose_coinjoin = False
        self.watch = None
        self.churned = None

    def save_round(self):
        """Records what the next blocks build on, for a run that is carried on after a fault."""
        keep = ("block", "reg", "reg_stage", "evo", "evo_stage", "churned", "payouts", "pending", "awaiting_locks",
                "lock_ready", "script", "proposal", "payee", "collateral", "proposal_voted")
        self.results["round"] = json.loads(json.dumps(
            {key: getattr(self, key) for key in keep if hasattr(self, key)},
            default=lambda v: v.hex() if isinstance(v, bytes) else sorted(v) if isinstance(v, set) else str(v)))
        self.report()

    def report(self):
        path = self.directory / "workload.json"
        gen.write_json(path.with_suffix(".tmp"), self.results)
        path.with_suffix(".tmp").replace(path)

    def rpc(self, *args, slot="node0", timeout=life.RPC_TIMEOUT, once=False):
        """A call whose answer is lost is made again for some minutes, if that is safe."""
        words = [str(a) for a in args if not str(a).startswith("-")]
        until = time.monotonic() + gen.RETRY_FOR
        while True:
            try:
                out = super().rpc(*args, slot=slot, timeout=timeout)
                if out or once or not lost(EmptyAnswer(), words):
                    return out
                error = EmptyAnswer(f"no answer: {slot} {words[0]}")
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                if once or not lost(exc, words):
                    raise
                error = exc
            if time.monotonic() > until:
                raise error
            self.results.setdefault("lost_answers", []).append({"slot": slot, "call": words[0], "error": failure(error), "wall": time.time()})
            time.sleep(2)

    def wallet(self, *args, name="seed"):
        return self.rpc("-rpcwallet=" + name, *args, slot=MIXERS.get(name, "node0"))

    def key(self, slot):
        lines = (self.directory / "nodes" / slot / "dash.conf").read_text().splitlines()
        return next(s.split("=", 1)[1] for s in lines if s.startswith("masternodeblsprivkey="))

    def lagging(self, tip):
        self.polled, self.started = {}, {}

        def best(slot):
            self.started[slot] = time.monotonic()
            try:
                found = self.rpc("getbestblockhash", slot=slot, once=True)
            except subprocess.SubprocessError as exc:
                return failure(exc)
            self.polled[slot] = time.monotonic()
            return found
        return {s: h for s, h in self.each(self.state["slots"], best).items() if h != tip}

    def sync(self, tip, timeout=120, mined=None, height=None):
        mined = time.monotonic() if mined is None else mined
        soak = self.state.get("soak")
        until = mined + (SOAK_SYNC_LIMIT if soak else timeout)
        reached, late = {}, set()
        while True:
            behind = self.lagging(tip)
            for slot in self.state["slots"]:
                if slot not in behind and slot not in reached:
                    reached[slot] = round((self.polled[slot] if slot in self.polled else time.monotonic()) - mined, 1)
            if height is not None and not self.watch:
                late |= {s for s in behind if s != "node0" and self.started.get(s, mined) - mined > LAG_LIMIT}
            if not behind:
                break
            if self.watch in behind:
                self.snapshot(tip, "lagging")
            now = time.monotonic()
            if now > until:
                break
            if soak and now > mined + timeout and "relay_wait" not in self.results:
                self.results["relay_wait"] = {"height": height, "tip": tip, "slots": sorted(behind)}
                self.report()
            time.sleep(2 if self.watch else 0.3)
        if not behind:
            self.results.pop("relay_wait", None)
        slow = {}
        if height is not None:
            self.record_lags(height, reached)
            slow = {s: reached.get(s) for s in late}
        if slow and not behind and soak:
            self.results.setdefault("relay_lags", []).append({"height": height, "slots": dict(sorted(slow.items()))})
        if not behind and (soak or not slow):
            others = sorted(v for s, v in reached.items() if s not in (self.churned, "node0"))
            return {"seconds": reached.get(self.churned), "others_median": others[len(others) // 2] if others else None,
                    "others_max": others[-1] if others else None}
        node0 = self.height_at("node0")
        stall = {"tip": tip, "height": node0, "block": height,
                 "slots": self.each(sorted({*behind, *slow}), lambda s: {
                     "height": self.height_at(s), "best": behind.get(s, tip), "lag": reached.get(s),
                     "peers": self.peers(s)})}
        self.results.setdefault("relay_stalls", []).append(stall)
        self.report()
        if behind:
            raise ValueError(f"timeout waiting for common tip {tip} at {node0}: "
                             f"behind { {s: stall['slots'][s]['height'] for s in sorted(behind)} }")
        raise ValueError(f"relay lag over {LAG_LIMIT}s at height {height}: {dict(sorted(slow.items()))}")

    def record_lags(self, height, reached):
        worst = self.results.setdefault("max_lag", {})
        for slot, seconds in reached.items():
            if slot not in worst or seconds > worst[slot]["seconds"]:
                worst[slot] = {"seconds": seconds, "height": height}

    def peers(self, slot, ip=None):
        try:
            rows = self.data("getpeerinfo", slot=slot)
        except (subprocess.SubprocessError, ValueError) as exc:
            return failure(exc)
        return [{k: p.get(k) for k in LINK} for p in rows if ip is None or p["addr"].rsplit(":", 1)[0] == ip]

    def start_watch(self, slot):
        self.watch = slot
        self.results.setdefault("churn_diagnostics", []).append(
            {"slot": slot, "height": self.height_at("node0"), "file": "churn.jsonl", "logging": self.net_debug()})

    def net_debug(self):
        return self.debug_logging(("node0", self.watch), NET_DEBUG)

    def debug_logging(self, slots, wanted):
        enabled = {}
        for slot in slots:
            try:
                categories = self.data("logging", json.dumps(list(wanted)), slot=slot)
                enabled[slot] = sorted(c for c in wanted if categories.get(c))
            except (subprocess.SubprocessError, ValueError) as exc:
                enabled[slot] = failure(exc)
        return enabled

    def snapshot(self, tip, phase):
        slots = self.state["slots"]
        try:
            status = self.data("masternode", "status", slot=self.watch)
        except (subprocess.SubprocessError, ValueError) as exc:
            status = failure(exc)
        row = {"t": round(time.time(), 3), "phase": phase, "tip": tip, "node0_height": self.height_at("node0"),
               "slot": self.watch, "slot_height": self.height_at(self.watch),
               "node0_link": self.peers("node0", slots[self.watch]), "slot_link": self.peers(self.watch, slots["node0"]),
               "status": status if isinstance(status, str) else {k: status.get(k) for k in ("proTxHash", "state", "status")}}
        if phase == "mined":
            row["logging"] = self.net_debug()
        with (self.directory / "churn.jsonl").open("a") as out:
            out.write(json.dumps(row, sort_keys=True) + "\n")

    def height_at(self, slot):
        try:
            return int(self.rpc("getblockcount", slot=slot))
        except subprocess.SubprocessError:
            return None

    def tx(self, txid, *kinds, slot=None):
        self.pending.append((txid, kinds, slot))
        if any(k.startswith("asset_") for k in kinds):
            self.events.mark(f"{ASSET}: {kinds[0]} {txid}")
        return txid

    def confirmed(self, block):
        waiting = []
        for txid, kinds, slot in self.pending:
            if txid not in block["tx"]:
                waiting.append((txid, kinds, slot))
                continue
            if txid in self.awaiting_locks:
                missing = self.awaiting_locks.pop(txid)
                self.results.setdefault("is_unseen_before_mining", {})[txid] = sorted(missing)
            if "protx_register" in kinds:
                old = self.bindings.get(slot, {"pro_tx": self.registrations[slot]})
                self.registrations[slot] = txid
                if self.rows[slot]["runs"] == "rust":
                    self.rust_ids[txid] = slot
                self.results.setdefault("re_registrations", []).append(
                    {"slot": slot, "old_pro_tx": old["pro_tx"], "old_from_seq": old.get("from_seq"),
                     "new_pro_tx": txid, "height": block["height"]})
            if "asset_lock" in kinds:
                self.lock_ready = True
            row = {"txid": txid, "kinds": kinds, "height": block["height"]}
            if any(k.startswith("asset_") for k in kinds):
                row["exercise"] = ASSET
                row["credit_pool"] = self.data("getcreditpoolinfo", block["height"])
            if "v24" in kinds:
                # Dash Core v24.0.2 evo/types.h:16-20 (ProTxVersion::ExtAddr = 3), evo/providertx.h:277-305.
                tx = self.data("getrawtransaction", txid, 1)
                require(tx["proUpServTx"]["version"] == 3, "expected ExtAddr ProUpServTx")
                row.update(payload="proUpServTx", version=3)
            if "evo_shares" in kinds:
                payouts = self.data("protx", "info", self.registrations[slot])["state"]["payouts"]
                require({(p["address"], p["reward"]) for p in payouts} ==
                        {(p["address"], p["reward"]) for p in self.payouts}, "EvoNode payouts differ")
                row["payouts"] = payouts
            self.results["transactions"].append(row)
            for kind in kinds:
                self.tally[kind] += 1
            if slot:
                bound = self.binding(slot, block["height"])
                if "protx_register" in kinds:
                    self.results["re_registrations"][-1]["new_from_seq"] = bound["from_seq"]
        self.pending = waiting

    def paid(self, dest, amount):
        tx = self.wallet("sendtoaddress", dest, amount)
        self.events.write("IsReq", txid=tx)
        self.tx(tx, "payments")
        if "instantlocks" not in self.not_run:
            self.awaiting_locks[tx] = set(self.rows)

    def poll_locks(self):
        for tx, missing in self.awaiting_locks.items():
            def locked(slot):
                try:
                    return self.data("getrawtransaction", tx, 1, slot=slot)["instantlock_internal"]
                except subprocess.CalledProcessError as exc:
                    if "No such mempool" not in exc.stderr:
                        raise
                    return False
            for slot, observed in self.each(sorted(missing), locked).items():
                if observed:
                    missing.remove(slot)
                    self.events.write("IsSeen", node=slot, txid=tx)
                    self.tally["instantlocks"] += 1
        self.awaiting_locks = {tx: missing for tx, missing in self.awaiting_locks.items() if missing}

    def mixing(self):
        if "coinjoin" in self.not_run:
            return
        seen = {}
        queues = 0
        for wallet in self.mixers:
            info = json.loads(self.wallet("getcoinjoininfo", name=wallet))
            require(info.get("running"), f"CoinJoin stopped in {wallet}")
            queues = max(queues, info.get("queue_size", 0))
            counts = Counter()
            for row in info["sessions"]:
                if "protxhash" in row:
                    session = (wallet, row["protxhash"], str(row["denomination"]))
                    seen[(*session, counts[session])] = row["state"]
                    counts[session] += 1
        evidence = self.results.setdefault("coinjoin_queues", {"max_queue_size": 0, "polls": 0, "polls_with_queues": 0})
        evidence.update(max_queue_size=max(evidence["max_queue_size"], queues), polls=evidence["polls"] + 1,
                        polls_with_queues=evidence["polls_with_queues"] + (queues > 0))
        for key in [k for k in self.sessions if k not in seen]:
            self.close_session(key)
        for key, state in seen.items():
            states = self.sessions.get(key)
            if states and state != states[-1] and (states[-1] == "ERROR" or
                                                   SESSION_ORDER.get(state, 0) < SESSION_ORDER.get(states[-1], 0)):
                self.close_session(key)
                states = None
            if not states:
                self.sessions[key] = [state]
            elif states[-1] != state:
                states.append(state)
        if any(MIXERS[wallet] == gen.MIXER for wallet in self.mixers):
            self.free_mixer({pro_tx for wallet, pro_tx, *_ in seen if MIXERS[wallet] == gen.MIXER})
        self.coordinators()

    def free_mixer(self, busy):
        """Close the mixer's idle masternode connections. A wallet skips the queues of masternodes it is connected
        to, and Core closes such connections only on a node with more other peers than the mixer has."""
        for peer in self.data("getpeerinfo", slot=gen.MIXER):
            pro_tx = peer.get("verified_proregtx_hash")
            # Without a verified hash its session is unknown: wait longer than one can last.
            if peer["masternode"] and not peer["inbound"] and pro_tx not in busy \
                    and time.time() - peer["conntime"] > (60 if pro_tx else 120):
                try:
                    self.rpc("disconnectnode", "", str(peer["id"]), slot=gen.MIXER)
                except subprocess.SubprocessError:
                    pass  # already gone

    def coordinators(self):
        """Credit the rdashd masternodes that signed a mixing transaction node0 received since their last
        queue. The wallets' own session states change too fast to poll."""
        for row in self.data("protx", "list", "registered", "true"):
            meta, pro_tx = row["metaInfo"], row["proTxHash"]
            if meta["mixingTxCount"] and (pro_tx, meta["lastDSQ"]) not in self.mixes:
                self.mixes.add((pro_tx, meta["lastDSQ"]))
                self.rust_seen("rust_coordinators", pro_tx, queue=meta["lastDSQ"])

    def rust_seen(self, key, pro_tx, **evidence):
        """Record a trigger or session that came from an rdashd masternode."""
        slot = self.rust_ids.get(pro_tx)
        if slot:
            self.not_run.pop(key, None)
            self.results.setdefault(key, []).append({"slot": slot, "pro_tx": pro_tx, **evidence})

    def close_session(self, key):
        states = self.sessions.pop(key)
        wallet, coordinator, _, _ = key
        self.events.write("CjSession", wallet=wallet, coordinator_pro_tx=coordinator, outcome=states[-1])
        self.tally["coinjoin"] += 1
        record = self.results.setdefault("coinjoin_sessions", {"final_state": {}, "paths": {}})
        for table, name in (("final_state", states[-1]), ("paths", ">".join(states))):
            record[table][name] = record[table].get(name, 0) + 1

    def mixed(self):
        balances, outputs = {}, []
        for wallet in self.mixers:
            home = MIXERS[wallet]
            mine = self.data("-rpcwallet=" + wallet, "getbalances", slot=home)["mine"]
            balances[wallet] = str(Decimal(str(mine["coinjoin"])))
            outputs += [{"wallet": wallet, "txid": u["txid"], "vout": u["vout"], "rounds": u["coinjoin_rounds"],
                         "confirmations": u["confirmations"]}
                        for u in self.data("-rpcwallet=" + wallet, "listunspent", 1, slot=home) if u.get("coinjoin_rounds", 0) >= 1]
        return balances, outputs

    def finish_mixing(self):
        if "coinjoin" in self.not_run:
            return
        self.mixing()
        record = self.results.setdefault("coinjoin_sessions", {"final_state": {}, "paths": {}})
        record["open_at_end"] = len(self.sessions)
        for key in list(self.sessions):
            self.close_session(key)
        balances, outputs = self.mixed()
        start = self.results["coinjoin_mixes"]["balance_start"]
        completed = bool(outputs) or any(Decimal(balances[w]) > Decimal(start[w]) for w in self.mixers)
        self.results["coinjoin_mixes"].update(balance_end=balances, mixed_outputs=outputs, completed=completed)
        if completed:
            self.not_run.pop("cj_mix", None)

    def setup(self):
        require(self.wallet("settxfee", "0.0001") == "true", "could not set workload wallet fee")
        binaries = json.loads((self.directory / "nodes.json").read_text())["run"]["binaries"]
        self.exe_hash = {"dashd": binaries["dashd"]["sha256"], "rust": (binaries["rdashd"] or {}).get("sha256")}
        self.replay(self.deferred_events)
        for slot in self.registrations:
            self.binding(slot, self.initial)
        if self.mixers:
            life.start_mixer(self.state)
            tip = self.rpc("getbestblockhash")
            life.eventually(lambda: self.rpc("getbestblockhash", slot=gen.MIXER) == tip
                            and self.data("mnsync", "status", slot=gen.MIXER)["IsSynced"], "mixer sync")
        if self.diagnose_coinjoin:
            slots = [*self.state["slots"], *([gen.MIXER] if self.mixers else [])]
            self.results["coinjoin_diagnostics"] = {"logging": self.debug_logging(slots, ("coinjoin",))}
        for name in self.mixers:
            self.rpc("-named", "createwallet", "wallet_name=" + name, "descriptors=false", "load_on_startup=true",
                     slot=MIXERS[name])
            self.paid(self.wallet("getnewaddress", name=name), 10)
        if "coinjoin" not in self.not_run:
            self.results["coinjoin_mixes"] = {"balance_start": self.mixed()[0]}
            for name in self.mixers:
                self.wallet("coinjoin", "start", name=name)

    def create_proposal(self):
        now = int(time.time())
        proposal = {"type": 1, "name": "devnet-" + str(now), "start_epoch": now,
                    "end_epoch": now + 86400, "payment_amount": 1,
                    "payment_address": self.wallet("getnewaddress"), "url": "https://dash.org"}
        self.proposal = [0, 1, now, json.dumps(proposal).encode().hex()]
        self.payee = (proposal["payment_address"], Decimal(proposal["payment_amount"]))
        self.collateral = self.wallet("gobject", "prepare", *self.proposal)

    def vote(self):
        proposal = self.wallet("gobject", "submit", *self.proposal, self.collateral)
        self.tally["proposals"] += 1
        votes = json.loads(self.wallet("gobject", "vote-many", proposal, "funding", "yes"))["detail"]
        count = sum(v["result"] == "success" for v in votes.values())
        weight = self.data("gobject", "get", proposal)["FundingResult"]["YesCount"]
        require(count > 0 and weight >= count, "proposal has no funding votes")
        self.results.setdefault("governance", []).append(
            {"proposal": proposal, "collateral": self.collateral, "votes": votes, "yes_weight": weight,
             "payment_address": self.payee[0], "payment_amount": str(self.payee[1]), "height": self.height()})
        self.voted.append(self.payee)
        self.vote_heights.append(self.results["governance"][-1]["height"])
        self.tally["votes"] += count
        self.events.mark(f"governance/{proposal}/{count}")

    def lock(self):
        coin = next(c for c in json.loads(self.wallet("listunspent")) if c["spendable"]
                    and c["amount"] > 1.001 and c["address"] == self.address)
        self.script = bytes.fromhex(json.loads(self.wallet("getaddressinfo", self.address))["scriptPubKey"])
        raw = asset_lock(coin, self.script, 10**8)
        signed = json.loads(self.wallet("signrawtransactionwithwallet", raw.hex()))
        require(signed["complete"], "unsigned asset lock")
        self.tx(self.rpc("sendrawtransaction", signed["hex"], 0), "asset_lock")

    def unlock(self, height):
        index = height
        request = bootstrap.hash256(field(b"plwdtx") + struct.pack("<Q", index))
        quorum = self.data("quorum", "selectquorum", 107, request)["quorumHash"]
        msg = bootstrap.hash256(asset_unlock(index, height, quorum, self.script, bytes(96)))
        ids = {v: k for k, v in self.registrations.items()}
        members = [ids[m["proTxHash"]] for m in self.data("quorum", "info", 107, quorum)["members"] if m["valid"]]
        self.each(members, lambda s: self.rpc("quorum", "platformsign", request, msg, quorum, slot=s))
        sig = life.eventually(lambda: self.data("quorum", "getrecsig", 107, request, msg, slot=members[0]),
                              "asset unlock platform signature")["sig"]
        require(self.data("quorum", "verify", 107, request, msg, sig, quorum), "invalid platform signature")
        raw = asset_unlock(index, height, quorum, self.script, bytes.fromhex(sig))
        self.tx(self.rpc("sendrawtransaction", raw.hex(), 0), "asset_unlock")

    def provider(self, stage):
        slot = self.reg
        ip = self.state["slots"][slot]
        tx = self.registrations[slot]
        if stage == 0:
            self.tx(self.wallet("protx", "update_service", tx, f"{ip}:{gen.P2P}", self.key(slot), "",
                                self.address), "protx_service", slot=slot)
        elif stage == 1:
            self.tx(self.wallet("protx", "update_registrar", tx, "", self.wallet("getnewaddress"),
                                self.address, self.address), "protx_registrar", slot=slot)
        elif stage == 2:
            committees = []
            active = self.data("quorum", "list")
            for kind, name in bootstrap.TYPES.items():
                if kind in bootstrap.SIZES:
                    for qhash in active.get(name, []):
                        members = self.data("quorum", "info", kind, qhash)["members"]
                        committees.append((name, {m["proTxHash"] for m in members if m["valid"]}))
            valid = set(self.data("protx", "list", "valid"))
            alternatives = [s for s in self.keys if s.startswith("reg") and s != slot]
            self.rng.shuffle(alternatives)
            for candidate in [slot, *alternatives]:
                try:
                    quorum_guard(valid, self.registrations, candidate, committees)
                except ValueError:
                    continue
                self.reg = candidate
                self.churned = candidate
                if self.diagnose:
                    self.start_watch(candidate)
                self.tx(self.wallet("protx", "revoke", self.registrations[candidate], self.key(candidate),
                                    0, self.address), "protx_revoke", slot=candidate)
                break
            else:
                return False
        elif stage == 3:
            old = self.data("protx", "info", tx)
            owner = self.wallet("getnewaddress")
            self.tx(self.wallet("protx", "register", old["collateralHash"],
                old["collateralIndex"], f"{ip}:{gen.P2P}", owner, self.keys[slot]["public"], owner,
                0, self.address, self.address), "protx_register", slot=slot)
        elif stage == 4 and "v24" not in self.not_run:
            # Dash Core v24.0.2 evo/types.h:16-20, rpc/evo.cpp:1035-1055 (protx update_service_evo ExtAddr).
            slot = self.evo
            ip, key = self.state["slots"][slot], self.keys[slot]
            self.tx(self.wallet("protx", "update_service_evo", self.registrations[slot],
                    json.dumps([f"{ip}:{gen.P2P}"]), self.key(slot), key["node_id"],
                    json.dumps([f"{ip}:{key['p2p']}"]), json.dumps([f"{ip}:{key['https']}"]),
                    "", self.address), "v24", slot=slot)
        elif stage == 5 and "evo_shares" not in self.not_run:
            # Dash Core v24.0.2 evo/providertx.h:337, 358-363, evo/specialtxman.cpp:1548-1551, rpc/evo.cpp:1162-1167.
            self.payouts = [{"address": self.wallet("getnewaddress"), "reward": r} for r in (6000, 4000)]
            self.tx(self.wallet("protx", "update_registrar", self.registrations[self.evo], "", "",
                                json.dumps(self.payouts), self.address), "evo_shares", slot=self.evo)
        return True

    def skip_paused_fault(self, fault, ident):
        if not self.state.get("soak"):
            return False
        root = self.directory.parent
        if (root / "PAGE-1.json").exists():
            reason = "page"
        elif (root / "chaos-paused-load").exists() or not life.has_headroom(life.SOAK_FREE_GIB):
            reason = "load"
        else:
            return False
        self.results.setdefault("chaos_skipped", []).append(
            {"id": ident, "action": fault.action, "slot": fault.slot, "reason": reason})
        self.report()
        return True

    def fault(self, fault):
        ident = f"{fault.action}-{fault.block}"
        if fault.action == "rolling":
            self.not_run["rolling"] = chaos.rolling_reason(self.state)
            self.events.mark(self.not_run["rolling"])
            return
        if self.skip_paused_fault(fault, ident):
            return
        executor = chaos.Executor(self.state, fault)
        try:
            setup = executor.prepare()
        except chaos.NoHeadroom as exc:
            self.results.setdefault("chaos_skipped", []).append(
                {"id": ident, "action": fault.action, "slot": fault.slot, "reason": str(exc)})
            return
        if self.skip_paused_fault(fault, ident):
            return
        if setup:
            setup["seq"] = self.events.mark(f"{ident}/setup addnode {setup['slot']} {setup['addnode']} {setup['mode']}")
        start = self.events.mark(ident + "/start")
        checks = executor.execute()
        end = self.events.mark(ident + "/end")
        require(start < end, f"chaos {ident}: start_seq {start} >= end_seq {end}")
        record = {"id": ident, "action": fault.action,
                  "targets": [fault.slot, fault.partner] if fault.action == "partition" else [fault.slot],
                  "start_seq": start, "end_seq": end}
        self.events.write("Chaos", **record)
        self.results["chaos"].append({**record, "setup": setup, "checks": checks, "slot": fault.slot,
                                      "partner": fault.partner, "offset": fault.offset})

    def superblock(self, block):
        height = block["height"]
        if height < SUPERBLOCK or height % SUPERBLOCK_CYCLE:
            return
        triggers = self.data("gobject", "list", "valid", "triggers")
        coinbase = self.data("getrawtransaction", block["tx"][0], 1)
        creators = {f"{r['collateralHash']}-{r['collateralIndex']}": r["proTxHash"]
                    for r in self.data("protx", "list", "registered", "true", height)}
        paid = {(out["scriptPubKey"].get("address"), Decimal(str(out["value"]))) for out in coinbase["vout"]}
        matched = 0
        height_paid = False
        # Core pays the trigger with the most funding votes; a tie names no single one.
        votes = sorted((r["AbsoluteYesCount"] for r in triggers.values()
                        if json.loads(r["DataString"])["event_block_height"] == height), reverse=True)
        winner = votes[0] if votes and votes[0] > 0 and votes[0] not in votes[1:] else None
        for key, row in triggers.items():
            data = json.loads(row["DataString"])
            if data["event_block_height"] != height:
                continue
            matched += 1
            expected = list(zip(data["payment_addresses"].split("|"),
                                map(Decimal, data["payment_amounts"].split("|")), strict=True))
            complete = bool(expected) and all(pair in paid for pair in expected)
            height_paid = height_paid or complete
            self.events.write("Superblock", height=height, trigger_hash=key,
                              creator_pro_tx=creators[row["SigningMasternode"]], paid=complete)
            self.results.setdefault("superblocks", []).append({
                "height": height, "trigger_hash": key, "creator_pro_tx": creators[row["SigningMasternode"]],
                "payees": [{"address": a, "amount": str(v)} for a, v in expected], "paid": complete,
                "proposal_payees": [{"address": a, "amount": str(v), "in_trigger": (a, v) in expected,
                                     "paid": (a, v) in paid} for a, v in self.voted]})
            self.tally["superblocks"] += 1
            if complete and row["AbsoluteYesCount"] == winner:
                self.rust_seen("rust_triggers", creators[row["SigningMasternode"]], height=height, trigger_hash=key)
        self.results.setdefault("superblock_heights", []).append({
            "height": height, "triggers": matched, "paid": height_paid, "voted_proposals": len(self.voted),
            "matured_votes": sum(h < height - SUPERBLOCK_MATURITY for h in self.vote_heights)})

    def act(self, i, tip, faults):
        """Sends block i's transactions and runs its fault. It is not repeated after a failure, which would send them twice."""
        self.block = i
        stage = (i - 1) % 24
        if (i - 1) % 48 == 0:
            self.reg_stage, self.evo_stage = 0, 4
            self.reg = self.rng.choice([s for s in self.keys if s.startswith("reg")])
            self.evo = self.rng.choice([s for s in self.keys if s.startswith("evo")])
        forks = self.data("getblockchaininfo")["softforks"]
        for name in ("v24", "evo_shares"):
            reason = deployment_gate(forks, name)
            if reason:
                self.not_run[name] = reason
            else:
                self.not_run.pop(name, None)
        busy = {slot for _, _, slot in self.pending}
        if self.reg_stage < 4 and self.reg not in busy:
            if self.provider(self.reg_stage):
                self.reg_stage += 1
        if self.evo_stage < 6 and self.evo not in busy:
            self.provider(self.evo_stage)
            self.evo_stage += 1
        if stage == 1 and "asset_lock" not in self.not_run:
            self.lock()
        if self.lock_ready and "asset_unlock" not in self.not_run:
            self.unlock(tip)
            self.lock_ready = False
        if stage == 0 and self.proposal_voted and i + 6 <= self.results["planned_blocks"]:
            self.create_proposal()
            self.proposal_voted = False
        if (not self.proposal_voted and "proposals" not in self.not_run
                and self.data("getrawtransaction", self.collateral, 1).get("confirmations", 0) >= 6):
            self.vote()
            self.proposal_voted = True
        if 1 < i <= self.results["planned_blocks"] - 5 and stage in (4, 12, 20):
            self.paid(self.wallet("getnewaddress", name=self.rng.choice(self.mixers)), 1)
        if i in faults:
            self.fault(faults[i])
            if self.state.get("soak"):
                self.report()

    def tick(self, i, start, faults):
        tip = self.height()
        require(tip == self.initial + i - 1 and tip + 1 < self.limit, "unexpected tip or difficulty guard")
        if self.block < i:
            self.act(i, tip, faults)
            self.save_round()
        deadline = max(start + i * SPACING, self.last_mine + SPACING)
        while time.monotonic() < deadline:
            self.poll_locks()
            self.mixing()
            time.sleep(min(10, max(0, deadline - time.monotonic())))
        self.poll_locks()
        require(self.height() == tip, "tip moved before scheduled block")
        self.last_mine = time.monotonic()
        h, = self.data("generatetoaddress", 1, self.address, timeout=bootstrap.MINE_TIMEOUT)
        if self.watch:
            self.snapshot(h, "mined")
        mined = time.monotonic()
        lag = self.sync(h, mined=mined, height=tip + 1)
        if self.churned:
            self.results.setdefault("churn_lag", []).append({"slot": self.churned, "height": tip + 1, **lag})
        if self.watch:
            self.snapshot(h, "synced")
        block = self.data("getblock", h)
        require(block["height"] == tip + 1 < self.limit, "mined height outside window")
        self.confirmed(block)
        self.superblock(block)
        self.results["tip"] = block["height"]
        self.save_round()

    def run_workload(self, hours, lead=APPROACH_LEAD):
        self.events = None
        try:
            self.drive(hours, lead)
            self.verdict()
        except Exception as exc:
            self.results["error"] = failure(exc)
            if self.block:
                self.save_round()
            raise
        finally:
            if self.events:
                self.events.close()
                self.events = None
            self.arp_record()
            self.report()

    def arp_record(self):
        record = self.results.setdefault("arp_table_fulls", {})
        record["scope"] = "host-wide, every namespace"
        try:
            self.arp_fill(record)
        except (OSError, ValueError, KeyError) as exc:
            record["error"] = failure(exc)

    def arp_fill(self, record):
        try:
            installs = [json.loads(line) for line in (self.directory / "neighbours.jsonl").read_text().splitlines()]
        except FileNotFoundError:
            installs = []
        record["installs"] = [{k: i.get(k) for k in ("reason", "containers", "entries", "table_fulls")} for i in installs]
        stats = life.arp_stats()
        record["end"] = stats["table_fulls"]
        record["table_entries_end"], record["gc_thresh3"] = stats["table_entries"], stats["gc_thresh3"]
        if installs:
            record["up"] = installs[0]["table_fulls"]
            record["delta_since_up"] = record["end"] - record["up"]
        if "workload_start" in record:
            record["delta_workload"] = record["end"] - record["workload_start"]

    def drive(self, hours, lead):
        self.results["arp_table_fulls"] = {"workload_start": life.arp_table_fulls()}
        start = self.height()
        target = approach_target(SUPERBLOCK, lead)
        plan = approach_plan(start, target)
        count = planned_blocks(hours, target, self.limit)
        self.results["approach"] = {"start_height": start, "target_height": target, "lead": lead, **plan}
        self.results.update(planned_blocks=count, minimum_difficulty_blocks=self.limit,
                            planned_end_height=target + count, margin=MARGIN)
        self.events = Events(self.obs.parent)
        help_text = self.rpc("help")
        features = capability_gates(self.data("getblockchaininfo")["softforks"],
            self.data("quorum", "list"), self.data("spork", "active"),
            self.rpc("help", "gobject prepare").startswith("gobject prepare"),
            "getcoinjoininfo" in help_text and json.loads(self.wallet("getcoinjoininfo")).get("enabled"))
        self.not_run.update(features)
        self.approach(plan, target)
        self.initial = self.height()
        self.results["initial_height"] = self.initial
        self.setup()
        self.settle_locks()
        superblock = first_superblock(self.initial, count)
        if superblock is None:
            self.not_run["superblocks"] = f"no superblock height in {self.initial + 1}..{self.initial + count}"
        faults = {f.block: f for f in chaos.schedule(self.seed, count)}
        started = self.last_mine = time.monotonic()
        for i in range(1, count + 1):
            self.tick(i, started, faults)
        require(not self.pending, f"unconfirmed workload transactions at final tip: {self.pending}")
        if superblock is not None and "proposals" not in self.not_run:
            self.check_superblocks(superblock)
        self.finish_mixing()
        self.events.close()
        self.events = None
        self.report()
        self.results["judge"] = self.judge(close_events=False)
        self.results["records"] = Counter(r["kind"] for r in self.observations())
        report = json.loads((self.directory / "judge.json").read_text())["report"]
        self.record_exemptions(report)
        self.report()

    def check_superblocks(self, superblock):
        heights = self.results.get("superblock_heights", [])
        eligible = [r for r in heights if r["matured_votes"] > 0]
        unpaid = [r["height"] for r in eligible if not r["paid"]]
        if unpaid:
            self.results["unpaid_superblock_heights"] = {"count": len(unpaid), "heights": unpaid}
        require(any(r["paid"] and any(p["in_trigger"] and p["paid"] for p in r["proposal_payees"])
                    for r in self.results.get("superblocks", [])),
                f"superblock {superblock} did not pay a voted proposal")
        if len(eligible) > 1:
            require(not unpaid, f"unpaid superblock heights after eligible proposal: {unpaid}")

    def record_exemptions(self, report):
        criteria = report["criteria"]
        self.results["exemptions"] = {c["criterion"]: c["exemptions"] for c in criteria}
        if report.get("gate") == "rehearsal" and self.results.get("judge", {}).get("run_kind") != "soak":
            self.results["exemptions_note"] = "exemptions are vacuous under --gate rehearsal"
        for action in self.results["chaos"]:
            suffix = f"chaos {action['id']}"
            action["exemptions"] = [e for c in criteria for e in c["exemptions"] if e.endswith(suffix)]

    def verdict(self):
        if self.results["planned_blocks"] < 48:
            self.results["verdict"] = "skipped (<48 blocks)"
            return
        missing = [key for key, tally in self.tally.items() if not tally and key not in self.not_run]
        require(not missing, f"no observations for runnable workload kinds: {missing}")
        require("coinjoin" in self.not_run or
                self.results["records"].get("CjSession", 0) == self.tally["coinjoin"]
                == sum(self.results["coinjoin_sessions"]["final_state"].values()),
                "CoinJoin session records and final-state tallies differ")
        require("coinjoin" in self.not_run or self.results["coinjoin_queues"]["max_queue_size"] > 0,
                "no CoinJoin queue from a coordinator: node0 getcoinjoininfo queue_size stayed 0")
        attempted = {c["action"] for c in self.results["chaos"]}
        missing = set(chaos.ACTIONS) - {"rolling"} - attempted
        require(self.results["records"].get("Chaos", 0) == len(self.results["chaos"]),
                "watcher missing a runnable chaos action")
        if missing and self.results.get("chaos_skipped") and self.state.get("soak"):
            skipped = {c["action"] for c in self.results["chaos_skipped"]}
            if missing <= skipped:
                self.results["verdict"] = "incomplete: skipped " + ", ".join(sorted(missing))
                return
        require(not missing, "watcher missing a runnable chaos action")
        self.results["verdict"] = "passed"

    def settle_locks(self, timeout=life.STEP_TIMEOUT):
        until = time.monotonic() + timeout
        while self.awaiting_locks and time.monotonic() < until:
            self.poll_locks()
            time.sleep(2)

    def fast_mine(self, height):
        while self.height() < height:
            count = min(96, height - self.height())
            hashes = self.data("generatetoaddress", count, self.address, timeout=bootstrap.MINE_TIMEOUT)
            require(len(hashes) == count, "approach mining count mismatch")
            self.sync(hashes[-1])

    def approach(self, plan, target):
        started = time.monotonic()
        self.fast_mine(plan["cycle"] - 1)
        self.scanned = self.height()
        self.last_hash = self.rpc("getbestblockhash")
        self.results["approach"]["fast_end_height"] = self.scanned
        if "proposals" not in self.not_run:
            self.create_proposal()
            self.results["approach"]["proposal_collateral"] = self.collateral
        self.dkg_cycle()
        if plan["round"]:
            qhash = self.dkg_round()
            life.eventually(lambda: complete_commitments(self.data("quorum", "dkgstatus")["minableCommitments"],
                                                         {(101, qhash), (107, qhash)}),
                            f"miner commitments for the {plan['round']} round")
        self.mine(target - self.height())
        require(self.height() == target, "approach ended away from its target")
        self.results["approach"].update(end_height=target, seconds=round(time.monotonic() - started, 2),
                                        finals={bootstrap.TYPES[k]: v for k, v in self.commitments.finals.items()},
                                        dkg=self.check_approach_quorums())
        self.report()

    def check_approach_quorums(self):
        listed = self.data("quorum", "list")
        quorums = {kind: [self.data("quorum", "info", kind, qhash) for qhash in listed.get(name, [])]
                   for kind, name in bootstrap.TYPES.items() if kind in bootstrap.SIZES}
        return check_quorums(self.height(), quorums)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--hours", type=float, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--approach-lead", type=int, default=APPROACH_LEAD)
    parser.add_argument("--diagnose-churn", action="store_true")
    parser.add_argument("--diagnose-coinjoin", action="store_true")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, terminate)
    directory = Path(os.environ["DEVNET_RUN_DIR"])
    try:
        driver = Workload(directory, args.seed)
        driver.diagnose = args.diagnose_churn
        driver.diagnose_coinjoin = args.diagnose_coinjoin
    except (ValueError, OSError, KeyError, subprocess.SubprocessError, Terminated) as exc:
        gen.write_json(directory / "workload.json", {"seed": args.seed, "error": failure(exc)})
        sys.exit(failure(exc))
    try:
        driver.run_workload(args.hours, args.approach_lead)
    except Terminated as exc:
        print(failure(exc), file=sys.stderr)
        sys.exit(143)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(failure(exc))
