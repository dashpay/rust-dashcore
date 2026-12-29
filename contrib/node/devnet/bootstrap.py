#!/usr/bin/env -S python3 -I -B
"""Bootstrap the devnet and judge its observation stream under the rehearsal gate."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen
import lifecycle as life

SLOTS = [*(f"reg{i}" for i in range(20)), *(f"evo{i}" for i in range(12))]
SPORKS = ("SPORK_17_QUORUM_DKG_ENABLED", "SPORK_19_CHAINLOCKS_ENABLED",
          "SPORK_21_QUORUM_ALL_CONNECTED", "SPORK_23_QUORUM_POSE", "SPORK_2_INSTANTSEND_ENABLED")
TYPES = {q[0]: q[1] for q in gen.QUORUMS}
SIZES = {101: 12, 105: 8, 107: 12}
PACED = (101, 107, 105)
COLLATERAL = 20 * 1000 + 12 * 4000
FEES = 1
MINE_TIMEOUT = 300


def require(condition, message):
    if not condition:
        raise ValueError(message)


def operator(seed, slot, fromsecret):
    for counter in range(256):
        suffix = counter.to_bytes(4, "big") if counter else b""
        key = hashlib.sha256(seed + slot.encode() + suffix).hexdigest()
        public = fromsecret(key)
        if public:
            return key, public, counter
    raise ValueError(f"no accepted operator key for {slot}")


def funding_height(start, consensus):
    # Conservatively allow the miner only one fifth of the fixed 5 DASH base.
    per_block = consensus["highsubsidyfactor"]
    blocks = (COLLATERAL + FEES + per_block - 1) // per_block
    target = start + blocks + 100
    require(target <= consensus["highsubsidyblocks"], "high-subsidy window too short for mature funding")
    return target


def ready_guard(rows, registrations):
    require(set(rows) == set(registrations) == set(SLOTS), "incomplete READY census")
    for slot, row in rows.items():
        require(row["state"] == "READY" and row["proTxHash"] == registrations[slot],
                f"{slot} is not READY for its registered ProTx")


def check_coverage(heights, tip):
    require(tip >= 1 and heights == list(range(1, tip + 1)),
            f"expected one Block at every height from 1 through {tip}")


def hash256(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


def mnhf_tx(bit, quorum, sig):
    payload = bytes([1, bit]) + bytes.fromhex(quorum)[::-1] + sig
    require(len(payload) == 130, "invalid EHF payload length")
    return struct.pack("<HHBBIB", 3, 7, 0, 0, 0, len(payload)) + payload


class Events:
    def __init__(self, directory):
        self.source = (directory / "obs.jsonl").open("rb")
        self.source.seek(0, os.SEEK_END)
        self.fd = os.open(directory / "watch.events", os.O_WRONLY | os.O_NONBLOCK)
        self.pipe_buf = os.fpathconf(self.fd, "PC_PIPE_BUF")

    def write(self, kind, **fields):
        line = (json.dumps({"kind": kind, **fields}, separators=(",", ":")) + "\n").encode()
        require(len(line) <= self.pipe_buf, "event exceeds FIFO atomic write size")

        def send():
            try:
                written = os.write(self.fd, line)
            except BlockingIOError:
                return False
            require(written == len(line), "short event write")
            return True
        life.eventually(send, f"watcher FIFO for {kind}")

    def mark(self, label):
        self.write("Mark", label=label)

        def observed():
            while True:
                pos = self.source.tell()
                line = self.source.readline()
                if not line.endswith(b"\n"):
                    self.source.seek(pos)
                    return None
                row = json.loads(line)
                if row["kind"] == "Mark" and row["label"] == label:
                    return row["seq"]
        return life.eventually(observed, f"watcher acknowledgement {label}")

    def close(self):
        os.close(self.fd)
        self.source.close()


class Commitments:
    def __init__(self):
        self.finals = {k: [] for k in SIZES}
        self.nulls = {k: 0 for k in TYPES}

    def check(self, height, qc, info, evos):
        kind, qhash = qc["llmqType"], qc["quorumHash"]
        require(kind in TYPES, f"unexpected quorum type {kind} at {height}")
        if (qc["signersCount"] == qc["validMembersCount"] == 0 and
                all(int(qc[k], 16) == 0 for k in ("quorumPublicKey", "quorumVvecHash", "quorumSig", "membersSig"))):
            self.nulls[kind] += 1
            return
        require(kind in SIZES, f"non-null {TYPES[kind]} at {height}")
        quorum = info(kind, qhash)
        members = quorum["members"]
        ids = {m["proTxHash"] for m in members}
        require(quorum["quorumHash"] == qhash and quorum["type"] == TYPES[kind] and
                len(ids) == len(members) == qc["validMembersCount"] == SIZES[kind] and
                all(m["valid"] is True for m in members), f"incomplete or invalid {TYPES[kind]} at {height}")
        require(kind != 107 or ids <= evos, "platform quorum contains a non-EvoNode")
        require(not any(e["hash"] == qhash for e in self.finals[kind]), "duplicate final commitment")
        self.finals[kind].append({"height": height, "base": quorum["height"], "hash": qhash,
                                  "index": quorum["quorumIndex"], "valid": len(ids)})

    def complete(self):
        for kind, rows in self.finals.items():
            require(len(rows) >= 2, f"fewer than two {TYPES[kind]} commitments")
        cycles = {}
        for row in self.finals[105]:
            cycles.setdefault(row["base"] - row["index"], set()).add(row["index"])
        require(sum(indices == {0, 1} for indices in cycles.values()) >= 2,
                "fewer than two complete rotating cycles")

    def report(self):
        return {"finals": {TYPES[k]: v for k, v in self.finals.items()},
                "five_types": {TYPES[k]: {"null": self.nulls[k], "non_null": 0}
                               for k in TYPES if k not in SIZES}}


RDASHD_EXTRACT_FLAGS = ("--skip-canonical-mnlist-check", "--check-log-coin-stats")


def last_line(output, fallback):
    if isinstance(output, bytes):
        output = output.decode(errors="replace")
    lines = output.strip().splitlines()
    return lines[-1] if lines else fallback


def compare_goldens(harness, slot, first):
    directory = "/observations/digests"
    try:
        result = subprocess.run(["docker", "exec", harness, "dash-conformance", "digest", "compare",
                                 f"{directory}/node0.golden", f"{directory}/{slot}.golden", "--no-dump"],
                                capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired as exc:
        return {"not-run": {"reason": str(exc)}}
    if result.returncode == 0:
        return "equal"
    if result.returncode == 1:
        match = re.search(r"^first mismatch at height (\d+) ", result.stdout, re.M)
        if not match:
            print(f"digest compare diverged without a mismatch height; using from_height {first}", file=sys.stderr)
        return {"mismatch": {"height": int(match[1]) if match else first}}
    if result.returncode == 3:
        lines = result.stdout.strip().splitlines()
        reason = next((line for line in lines if "range stops short" in line),
                      lines[0] if lines else "incomplete comparison")
        return {"incomplete": {"reason": reason}}
    return {"not-run": {"reason": last_line(result.stderr, f"compare exited {result.returncode}")}}


class Bootstrap:
    events = None

    def __init__(self, directory):
        self.directory = directory
        self.state = life.state_at(directory)
        require(self.state["harness"] and list(self.state["slots"]) == ["node0", *SLOTS],
                "expected the 33-slot devnet")
        self.records = {"run_id": self.state["run_id"], "steps": {}}
        self.started = time.monotonic()
        self.keys = {}
        self.registrations = {}
        self.signals = {}
        self.commitments = Commitments()
        self.scanned = -1
        self.bindings = {}

    def step(self, name, fn):
        print(f"bootstrap: {name}", flush=True)
        self.records["current"] = name
        self.save()
        try:
            self.records["steps"][name] = fn()
        except Exception as exc:
            # A dash-cli argument can be an operator secret.
            reason = exc.stderr if isinstance(exc, subprocess.CalledProcessError) else str(exc)
            if isinstance(exc, subprocess.TimeoutExpired):
                reason = "command timed out"
            self.records["error"] = (reason or "command failed").strip()
            self.save()
            raise ValueError(f"{name}: {self.records['error']}") from None
        self.save()

    def save(self):
        self.records["elapsed_seconds"] = round(time.monotonic() - self.started, 2)
        self.records["scanned_through"] = self.scanned
        self.records.update(self.commitments.report())
        self.records["signals"] = self.signals
        path = self.directory / "bootstrap.json"
        tmp = path.with_suffix(".tmp")
        gen.write_json(tmp, self.records)
        tmp.replace(path)

    def open_events(self):
        plan = json.loads((self.directory / "plan.json").read_text())
        self.rows = {s["slot"]: s for s in plan["slots"]}
        binaries = json.loads((self.directory / "nodes.json").read_text())["run"]["binaries"]
        self.exe_hash = {"dashd": binaries["dashd"]["sha256"], "rust": (binaries["rdashd"] or {}).get("sha256")}
        self.events = Events(self.obs.parent)

    def deferred(self, *event):
        self.records.setdefault("deferred_events", []).append(list(event))

    def binding(self, slot, height):
        if self.events is None:
            return self.deferred("binding", slot, height)
        tx = self.registrations[slot]
        seq = self.events.mark(f"binding/{slot}/{height}")
        runs = self.rows[slot]["runs"]
        self.events.write("Binding", slot=slot, pro_tx=tx, label=self.rows[slot]["label"], runs=runs,
                          exe_sha256=self.exe_hash[runs], from_height=height, from_seq=seq)
        self.bindings[slot] = {"pro_tx": tx, "from_height": height, "from_seq": seq}
        return self.bindings[slot]

    def pacing(self, height, types):
        if self.events is None:
            return self.deferred("pacing", height, sorted(types))
        self.events.write("DkgPacing", from_height=height, llmq_types=sorted(types))

    def pacing_stop(self, height, types):
        if self.events is None:
            return self.deferred("pacing_stop", height, sorted(types))
        self.events.write("DkgPacingStop", to_height=height, llmq_types=sorted(types))

    def replay(self, events):
        for name, *args in events:
            {"binding": self.binding, "pacing": self.pacing, "pacing_stop": self.pacing_stop}[name](*args)

    def rpc(self, *args, slot="node0", timeout=life.RPC_TIMEOUT):
        return life.rpc(self.state, slot, *map(str, args), timeout=timeout)

    def data(self, *args, slot="node0", timeout=life.RPC_TIMEOUT):
        return json.loads(self.rpc(*args, slot=slot, timeout=timeout))

    def each(self, slots, fn):
        with ThreadPoolExecutor(max_workers=8) as pool:
            return dict(zip(slots, pool.map(fn, slots), strict=True))

    def height(self):
        return int(self.rpc("getblockcount"))

    def sync(self, tip):
        slots = self.state["slots"]
        life.eventually(lambda: set(self.each(slots, lambda s: self.rpc("getbestblockhash", slot=s)).values())
                        == {tip}, "common tip " + tip)

    def inspect_block(self, block):
        block_hash = block["hash"]
        h = block["height"]
        require(h == self.scanned + 1 and (h == 0 or block["previousblockhash"] == self.last_hash),
                f"gap or fork at {h}")
        evos = {v for k, v in self.registrations.items() if k.startswith("evo")}
        for tx in block["tx"]:
            if tx["type"] == 6:
                self.commitments.check(h, tx["qcTx"]["commitment"],
                                       lambda k, q: self.data("quorum", "info", k, q), evos)
            if tx["type"] == 7:
                signal = tx["mnhfTx"]["signal"]
                self.signals[signal["versionBit"]] = {"height": h, "txid": tx["txid"],
                                                       "quorum": signal["quorumHash"]}
        self.scanned, self.last_hash = h, block_hash

    def mine(self, n):
        if n <= 0:
            return
        while n:
            count = min(n, 96)
            hashes = self.data("generatetoaddress", count, self.address, timeout=MINE_TIMEOUT)
            require(len(hashes) == count, f"mined {len(hashes)} of {count}")
            self.sync(hashes[-1])
            with ThreadPoolExecutor(max_workers=6) as pool:
                for block in pool.map(lambda h: self.data("getblock", h, 2), hashes):
                    self.inspect_block(block)
            n -= count

    def watch(self):
        self.address, = json.loads((self.directory / "nodes.json").read_text())["coinbase"]
        self.harness = self.state["project"] + "-harness"
        self.obs = self.directory / "observations/obs.jsonl"
        first = next((r for r in self.observations() if r["kind"] == "Watermark"), None)
        require(first and first["height"] == 1, "missing initial watcher watermark")
        for i in range(self.height() + 1):
            self.inspect_block(self.data("getblock", self.rpc("getblockhash", i), 2))
        return {"first_watermark": first["height"], "harness": self.harness}

    def observations(self):
        with self.obs.open("rb") as stream:
            for line in stream:
                if line.endswith(b"\n"):
                    yield json.loads(line)

    def buried(self):
        buried = {k: v for k, v in self.data("getblockchaininfo")["softforks"].items()
                  if v["type"] == "buried"}
        required = {"dip0001", "dip0003", "dip0008", "dip0020", "dip0024", "realloc", "v19",
                    "v20", "mn_rr", "withdrawals"}
        require(required <= buried.keys() and all(v["active"] and v["height"] <= 2 for v in buried.values())
                and all(buried[k]["height"] == 2 for k in required), "buried activation mismatch")
        return {k: v["height"] for k, v in buried.items()}

    def configure(self):
        seed = secrets.token_bytes(32)
        path = self.directory / "run-seed"
        path.write_text(seed.hex() + "\n")
        path.chmod(0o600)
        spork = self.rpc("getnewaddress")
        wif = self.rpc("dumpprivkey", spork)

        def fromsecret(key):
            try:
                return self.data("bls", "fromsecret", key)["public"]
            except subprocess.CalledProcessError as exc:
                if "must be a valid BLS secret key" in exc.stderr:
                    return None
                raise

        for slot in self.state["slots"]:
            extra = [f"sporkaddr={spork}"]
            if slot == "node0":
                extra.append(f"sporkkey={wif}")
            else:
                private, public, counter = operator(seed, slot, fromsecret)
                extra.append(f"masternodeblsprivkey={private}")
                entry = {"public": public, "counter": counter}
                if slot.startswith("evo"):
                    port = 22100 + 2 * int(slot[3:])
                    entry.update(node_id=hashlib.sha256(seed + b"platform/" + slot.encode()).hexdigest()[:40],
                                 p2p=port, https=port + 1)
                self.keys[slot] = entry
            conf = self.directory / "nodes" / slot / "dash.conf"
            conf.chmod(0o644)
            with conf.open("a") as f:
                f.write("\n".join(extra) + "\n")
            conf.chmod(0o444)
        life.docker("compose", "-p", self.state["project"], "-f", str(self.directory / "compose.yaml"),
                    "restart", "-t", "120", *self.state["slots"])
        life.check_peering(self.state, restarted=True)
        for i in range(self.scanned + 1, self.height() + 1):
            self.inspect_block(self.data("getblock", self.rpc("getblockhash", i), 2))
        return {"sporkaddr": spork, "restarted_slots": list(self.state["slots"]),
                "peering": "peering-restarted.json", "seed_sha256": hashlib.sha256(seed).hexdigest()}

    def fund(self):
        start = self.height()
        target = funding_height(start, self.state["consensus"])
        self.mine(target - start)
        utxos = [u for u in self.data("listunspent") if u["address"] == self.address and u["spendable"]]
        total = sum(Decimal(str(u["amount"])) for u in utxos)
        require(total >= COLLATERAL + FEES, f"only {total} DASH spendable at mining address")
        return {"height": target, "spendable": str(total), "collateral": COLLATERAL, "fee_reserve": FEES}

    def identities(self):
        evos = [k for k in self.keys.values() if "node_id" in k]
        require(len({k["public"] for k in self.keys.values()}) == 32 and
                len({k["node_id"] for k in evos}) == 12 and
                len({k[p] for k in evos for p in ("p2p", "https")}) == 24, "duplicate identity or port")
        return self.keys

    def register(self):
        for slot, entry in self.keys.items():
            evo = slot.startswith("evo")
            service = self.state["slots"][slot] + f":{gen.P2P}"
            owner = self.rpc("getnewaddress")
            args = [self.rpc("getnewaddress"), service, owner, entry["public"], owner, 0, self.address]
            if evo:
                args.extend([entry["node_id"], entry["p2p"], entry["https"]])
            self.registrations[slot] = self.rpc("protx", "register_fund_evo" if evo else "register_fund",
                                                *args, self.address)
            self.mine(1)
        self.mine(2)
        registrations = {}
        for slot, txid in self.registrations.items():
            row = self.data("protx", "info", txid)
            service = self.state["slots"][slot] + f":{gen.P2P}"
            require(row["state"]["addresses"]["core_p2p"] == [service] and
                    row["confirmations"] >= 2, f"registration mismatch for {slot}")
            registrations[slot] = {"txid": txid, "service": service,
                                   "height": row["state"]["registeredHeight"]}
        for slot, row in registrations.items():
            self.binding(slot, row["height"])
        return registrations

    def ready(self):
        # The rotating quorum selects quarters at work blocks three cycles back.
        base = ((self.height() + 8 + 47) // 48 + 3) * 48
        self.mine(base - 1 - self.height())
        def census():
            rows = self.each(SLOTS, lambda s: self.data("masternode", "status", slot=s))
            return rows if all(r["state"] == "READY" for r in rows.values()) else None
        rows = life.eventually(census, "all masternodes READY")
        ready_guard(rows, self.registrations)
        values = self.each(self.state["slots"], lambda s: self.data("spork", "show", slot=s))
        require(all(row[k] > time.time() for row in values.values() for k in SPORKS),
                "spork already active before READY")
        return {s: {"state": r["state"], "proTxHash": r["proTxHash"]} for s, r in rows.items()}

    def sporks(self):
        ready_guard(self.records["steps"].get("ready", {}), self.registrations)
        for name in SPORKS:
            require(self.rpc("sporkupdate", name, 0) == "success", f"sporkupdate failed for {name}")
        def propagated():
            rows = self.each(self.state["slots"], lambda s: self.data("spork", "show", slot=s))
            return rows if all(r[k] == 0 for r in rows.values() for k in SPORKS) else None
        return life.eventually(propagated, "sporks on every slot")

    def phase(self, kind, qhash, phase):
        size = SIZES[kind]
        name = TYPES[kind]
        field = {2: "receivedContributions", 5: "receivedPrematureCommitments"}.get(phase)
        by_txid = {v: s for s, v in self.registrations.items()}
        def settled():
            rows = self.each(SLOTS, lambda s: self.data("quorum", "dkgstatus", slot=s))
            count = 0
            probes = set()
            for slot, row in rows.items():
                for session in row["session"]:
                    status = session["status"]
                    if session["llmqType"] != name or status["quorumHash"] != qhash:
                        continue
                    if status["phase"] != phase or (field and status[field] < size):
                        return False
                    if phase == 1:
                        peers = next((c["quorumConnections"] for c in row["quorumConnections"]
                                      if c.get("quorumHash") == qhash and c["llmqType"] == name), [])
                        if sum(p["connected"] for p in peers) < size - 1:
                            return False
                        probes.update((by_txid[p["proTxHash"]], self.registrations[slot])
                                      for p in peers if not p["outbound"])
                    count += 1
            if count != size:
                return False
            def recent(probe):
                peer, txid = probe
                meta = self.data("protx", "info", txid, slot=peer)["metaInfo"]
                return meta["lastOutboundSuccessElapsed"] < 55 * 60
            return all(self.each(probes, recent).values())
        life.eventually(settled, f"{name} {qhash} phase {phase}")

    def dkg_cycle(self):
        # Core v24.0.2 test_framework.py mine_quorum / mine_cycle_quorum:
        # stagger both indices by one block, sync the network at each phase.
        self.mine(1)
        base = self.height()
        require(base % 48 == 0, "rotating DKG not at cycle boundary")
        starts = {}
        for offset in range(12):
            if offset:
                self.mine(1)
            if offset == 0:
                starts[0] = self.last_hash
            if offset == 1:
                starts[1] = self.last_hash
            phase = 1 + offset // 2
            if offset % 2 == 0:
                for kind in PACED:
                    self.phase(kind, starts[0], phase)
            else:
                self.phase(105, starts[1], phase)
            if offset in (10, 11):
                expected = {(101, starts[0]), (107, starts[0])} if offset == 10 else {
                    (105, starts[0]), (105, starts[1])}
                def minable():
                    qcs = self.data("quorum", "dkgstatus")["minableCommitments"]
                    return expected <= {(q["llmqType"], q["quorumHash"]) for q in qcs
                                        if q["validMembersCount"] == SIZES.get(q["llmqType"])}
                life.eventually(minable, f"miner commitments at {base}+{offset}")
        self.mine(1)
        return base

    def dkg_round(self):
        self.mine(12)
        qhash = self.last_hash
        require(self.height() % 24 == 0, "nonrotating DKG not at interval boundary")
        for phase in range(1, 7):
            if phase > 1:
                self.mine(2)
            for kind in (101, 107):
                self.phase(kind, qhash, phase)
        return qhash

    def dkgs(self):
        self.pacing(self.height() + 1, PACED)
        self.dkg_cycle()
        self.dkg_round()
        self.mine(13)
        base = self.dkg_cycle()
        end = gen.PARAM_FIELDS.index("mining_window_end")
        self.mine(base + max(q[end] for q in gen.QUORUMS if q[0] in PACED) - self.height())
        self.pacing_stop(self.height(), PACED)
        self.commitments.complete()
        return self.commitments.report()["finals"]

    def activate(self, name, bit):
        if bit == 14:
            request = hash256(b"\x04mnhf" + struct.pack("<Q", bit))
            quorum = self.data("quorum", "selectquorum", 101, request)["quorumHash"]
            msg = hash256(mnhf_tx(bit, quorum, bytes(96)))
            members = self.data("quorum", "info", 101, quorum)["members"]
            by_txid = {v: k for k, v in self.registrations.items()}
            slots = [by_txid[m["proTxHash"]] for m in members if m["valid"]]
            self.each(slots, lambda s: self.rpc("quorum", "sign", 101, request, msg, quorum, slot=s))
            sig = life.eventually(lambda: self.data("quorum", "getrecsig", 101, request, msg,
                                                    slot=slots[0]), "EHF recovered signature")
            txid = self.rpc("sendrawtransaction", mnhf_tx(bit, quorum, bytes.fromhex(sig["sig"])).hex(), 0)
            self.mine(1)
            require(self.signals.get(bit, {}).get("txid") == txid, "manual EHF signal not mined")
        else:
            if bit not in self.signals:
                def pending():
                    return any(self.data("getrawtransaction", tx, 1).get("mnhfTx", {}).get("signal", {})
                               .get("versionBit") == bit for tx in self.data("getrawmempool"))
                life.eventually(pending, "automatic v24 EHF in miner mempool")
                self.mine(1)
            require(bit in self.signals, "automatic EHF signal not mined")
        signal = self.signals[bit]["height"]
        # v24.0.2 chainparams.cpp:595 and versionbits.cpp:64-69: first
        # eligible period end must reach both the EHF signal and height 2018.
        expected = (max(signal, 2018) // 120 + 3) * 120
        require(expected >= self.height(), f"{name} activation window already past")
        self.mine(expected - self.height())
        info = self.data("getblockchaininfo")["softforks"][name]
        require(info["bip9"]["status"] == "active" and info["height"] == expected, f"{name}: {info}")
        return {"path": "Core automatic" if bit == 13 else "manual create_mnehf", "height": expected,
                "signal": self.signals[bit], "period": 120}

    def run_kind(self):
        run = json.loads((self.directory / "nodes.json").read_text())["run"]
        rust = "rust" in self.state["runs"].values()
        expected = "soak" if rust else "devnet-rehearsal"
        require(run["run_kind"] == expected and (run["binaries"]["rdashd"] is not None) == rust,
                f"expected a {expected} run")
        return expected

    def restart_digest_node(self, slot):
        name = f"{self.state['project']}-{slot}"
        life.docker("start", name)
        life.install_neighbours(self.state, f"digest/{slot}")
        started = gen.output("docker", "inspect", "-f", "{{.State.StartedAt}}", name)

        def at_tip():
            log = life.docker("logs", "--since", started, name, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            return any(self.last_hash in line and ("Loaded best chain:" in line or "UpdateTip:" in line)
                       for line in log.stdout.splitlines())

        life.eventually(at_tip, f"{slot} restart at {self.last_hash}")

    def extract_digest(self, slot, copy, out, first, tip):
        require((copy / "digest.jsonl").is_file(), "no state-hash file")
        state = self.state
        kind = state["runs"][slot]
        name = f"{state['project']}-{slot}-digest"
        chain = f"/data/devnet-{state['devnet_name']}"
        # The copy only needs the original chain parameters and indexes.
        keep = {"devnet", "[devnet]", "sporkaddr", "txindex", "blockfilterindex", "deprecatedrpc",
                *state["consensus"]}
        conf = copy / "extract.conf"
        lines = (self.directory / "nodes" / slot / "dash.conf").read_text().splitlines()
        conf.write_text("".join(line + "\n" for line in lines if line.partition("=")[0] in keep))
        tool = self.directory / "build/harness/dash-conformance"
        tags = [arg for k, v in gen.labels(state).items() for arg in ("--label", f"{k}={v}")]
        life.docker("create", "--name", name, "--pull=never", "--network=none", *tags,
                    "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{copy}:/data",
                    "-v", f"{conf}:/etc/dash.conf:ro", "-v", f"{out}:/goldens",
                    "-v", f"{tool}:/usr/local/bin/dash-conformance:ro", state["images"][kind],
                    "-listen=0", "-connect=0", "-rpcdoccheck=0", "-coinstatsindex=1", "-disablewallet",
                    "-dnsseed=0", "-fixedseeds=0", "-server=1", "-rpcbind=127.0.0.1", f"-rpcport={gen.RPC}")
        try:
            life.docker("start", name)
            cli = "rdash-cli" if kind == "rust" else "dash-cli"
            def ready():
                return life.docker("exec", name, cli, "-datadir=/data", "-conf=/etc/dash.conf",
                                   f"-rpcport={gen.RPC}", "getblockcount", capture_output=True, timeout=60)
            life.eventually(ready, "copy RPC startup")
            result = subprocess.run(["docker", "exec", name, "dash-conformance", "digest", "extract", "--dense",
                                     "--rpc-url", f"http://127.0.0.1:{gen.RPC}", "--cookie", f"{chain}/.cookie",
                                     "--blocks-dir", f"{chain}/blocks", "--digest", "/data/digest.jsonl",
                                     "--from", str(first), "--to", str(tip), "--out", f"/goldens/{slot}.golden",
                                     *(RDASHD_EXTRACT_FLAGS if kind == "rust" else ())],
                                    capture_output=True, text=True, timeout=900)
            require(result.returncode == 0, last_line(result.stderr, f"extract exited {result.returncode}"))
        finally:
            life.docker("rm", "-fv", name)

    def digest(self, slot, first, tip):
        out = self.obs.parent / "digests"
        out.mkdir(mode=0o700, exist_ok=True)
        name = f"{self.state['project']}-{slot}"
        with tempfile.TemporaryDirectory(dir=self.directory) as temp:
            copy = Path(temp)
            life.docker("stop", "-t", "120", name)
            copy_error = None
            try:
                status = gen.output("docker", "inspect", "-f", "{{.State.ExitCode}}", name)
                require(status == "0", f"{slot} stopped with exit {status}")
                # docker cp reads /data from either the named volume or the bind mount.
                life.docker("cp", f"{name}:/data/.", str(copy), capture_output=True)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                copy_error = exc
            finally:
                try:
                    self.restart_digest_node(slot)
                except (OSError, ValueError, subprocess.SubprocessError):
                    if copy_error is None:
                        raise
                    print(f"{slot} restart also failed", file=sys.stderr)
            if copy_error is not None:
                raise copy_error
            self.extract_digest(slot, copy, out, first, tip)
        return "equal" if slot == "node0" else compare_goldens(self.harness, slot, first)

    def digests(self):
        tip = self.scanned
        first = min(self.records["steps"]["watch"]["first_watermark"] + 1, tip)
        reference_error = None
        for slot in self.state["slots"]:  # parse_slots requires node0 first
            if reference_error is None:
                try:
                    result = self.digest(slot, first, tip)
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    detail = getattr(exc, "stderr", None)
                    reason = last_line(detail or "", str(exc) or type(exc).__name__)
                    result = {"not-run": {"reason": reason}}
                    if slot == "node0":
                        reference_error = reason
            else:
                result = {"not-run": {"reason": f"node0: {reference_error}"}}
            self.events.write("DigestCompare", node=slot, from_height=first, to_height=tip, result=result)

    def judge(self, close_events=True):
        obs_dir = self.obs.parent
        if self.events:
            self.events.close()
            self.events = None
        elif close_events:
            os.close(os.open(obs_dir / "watch.events", os.O_WRONLY | os.O_NONBLOCK))
        status = obs_dir / "watch.exit"
        code = life.eventually(lambda: status.exists() and status.read_text().strip(), "watcher EOF")
        require(code == "0", f"watcher exited {code}; see observations/watch.log")
        judge = subprocess.run(["docker", "exec", self.harness, "mixnet-judge", "/observations/obs.jsonl",
                                "--plan", "/plan.json", "--gate", "rehearsal"], text=True, capture_output=True)
        (self.directory / "judge.json").write_text(judge.stdout)
        require(judge.returncode == 0, f"judge exited {judge.returncode}: {judge.stderr}")
        report = json.loads(judge.stdout)["report"]
        require(report["passed"], "rehearsal failed")
        first = next(self.observations())
        self.run_kind()
        nodes = json.loads((self.directory / "nodes.json").read_text())
        nodes["run"]["binaries"].pop("release_dashd", None)
        require(first["kind"] == "Run" and first.get("run") == nodes["run_id"]
                and all(first.get(k) == v for k, v in nodes["run"].items()), "wrong Run record")
        heights = [r["height"] for r in self.observations() if r["kind"] == "Block"]
        check_coverage(heights, self.height())
        self.records["judge"] = {"exit": 0, "gate": "rehearsal", "passed": True,
                                 "range": [heights[0], heights[-1]], "run_kind": first["run_kind"],
                                 "criteria": {c["criterion"]: c["verdict"] for c in report["criteria"]}}
        return self.records["judge"]

    def run(self, defer_judge=False):
        for name, fn in (("watch", self.watch), ("buried", self.buried), ("restart", self.configure),
                         ("fund", self.fund), ("keys", self.identities), ("registrations", self.register),
                         ("ready", self.ready), ("sporks", self.sporks), ("dkgs", self.dkgs),
                         ("v24", lambda: self.activate("v24", 13)),
                         ("evo_shares", lambda: self.activate("evo_shares", 14))):
            self.step(name, fn)
            if name == "watch" and not defer_judge:
                self.open_events()
        if not defer_judge:
            if "dash-conformance" in self.state["harness"]:
                self.step("digests", self.digests)
            self.step("judge", self.judge)


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser()
        parser.add_argument("--defer-judge", action="store_true", help="keep watcher open for workload.py")
        Bootstrap(Path(os.environ["DEVNET_RUN_DIR"])).run(parser.parse_args().defer_judge)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
