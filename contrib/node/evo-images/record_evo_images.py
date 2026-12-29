#!/usr/bin/env python3
"""BL-875 evo-images recorder: one stock-regtest v24.0.0 history with a masternode set, cut into S5a, S5, S4, S3
and S3is (plan §3, final heights §11). Run through record.sh, which puts Core v24.0.0's test/functional on
PYTHONPATH.

--phase record   node0 (controller, wallet, only miner) and MN0-MN11 on nodes 1-12; MN12 is registered banned
                 and never started. Every block is mined by the chain driver. Writes <out>/rec-N/{recording.json,
                 blocks.dat.zst} and <out>/<cut>/{manifest.json, keys.json} with the REC checks.
--phase replay   per cut, a fresh no-wallet dashd -loadblock's the committed prefix, gets the image sporks,
                 restarts, and the VER checks plus the driver's Q checks run on it (§4.2). Adds them to the
                 manifests.

Either phase writes everything it has, then fails if a check failed. Heights, indexes and windows come from
cuts.toml. --until/--probe-cuts are for dev smoke runs only.
"""
import datetime
import json
import os
import platform
import shutil
import struct
import time

from test_framework.messages import (COIN, CAssetLockTx, CAssetUnlockTx, COutPoint, CTransaction, CTxIn, CTxOut,
                                     hash256, ser_string, tx_from_hex)
from test_framework.script import OP_RETURN, CScript
from test_framework.script_util import key_to_p2pkh_script
from test_framework.key import ECKey
from test_framework.test_framework import DashTestFramework, MasternodeInfo
from test_framework.util import assert_equal, force_finish_mnsync, p2p_port

import argv as argvmod
import checks
import keys as keymod
import manifest as mf
from driver import (LLMQ_TEST, LLMQ_TEST_PLATFORM, ChainDriver, PyQuorumKeys, TestkitQuorumKeys,
                    mnhf_records_from_block, quiet_rpc_log, write_private_json)

TX_ASSET_LOCK = 8
TX_ASSET_UNLOCK = 9
UNLOCK_FEE = 70000  # feature_asset_locks.py tiny_amount
LOCK_FEE = 70000


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def unlock_request_id(index):
    """feature_asset_locks.py create_assetunlock_request_id: SerializeHash(("plwdtx", index))."""
    return hash256(ser_string(b"plwdtx") + struct.pack("<Q", index))[::-1].hex()


class EvoImageRecorder(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--phase", choices=("record", "replay"), required=True)
        parser.add_argument("--out", required=True)
        parser.add_argument("--testkit-keys", required=True)
        parser.add_argument("--cuts-file", default=os.path.join(mf.HERE, "cuts.toml"))
        parser.add_argument("--dev", action="store_true")
        parser.add_argument("--recorder-commit", default="")
        parser.add_argument("--recorder-dirty", action="store_true")
        parser.add_argument("--testkit-keys-sha256", default="")
        parser.add_argument("--dash-cli-sha256", default="")
        parser.add_argument("--test-tree", default="")
        parser.add_argument("--tag-commit", default="", help="git rev-parse of the tag in the Core checkout")
        parser.add_argument("--until", type=int, default=None, help="dev smoke: stop the recording here")
        parser.add_argument("--probe-cuts", default="", help="dev smoke: CUT:H,... overrides cut heights")

    def set_test_params(self):
        self.cfg = mf.load_cuts(self.options.cuts_file)
        mcfg = self.cfg["masternodes"]
        self.n_running = sum(len(mcfg[k]) for k in ("internal", "external", "evo"))
        chain = list(self.cfg["args"]["image_args"])
        self.set_dash_test_params(self.n_running + 1, self.n_running,
                                  extra_args=[list(chain) for _ in range(self.n_running + 1)],
                                  evo_count=len(mcfg["evo"]))

    def append_dip3_config(self, datadir):
        # stock regtest: no dip3params / testactivationheight (plan §3.1, DEC-1666 (a))
        pass

    def setup_network(self):
        self.add_nodes(1, extra_args=[self.extra_args[0]])
        if self.options.phase == "record":
            self.start_node(0)
            self.init_wallet(node=0)

    def start_node(self, i, *args, **kwargs):
        super().start_node(i, *args, **kwargs)
        if self.options.phase == "record":
            # fail-closed per start (plan §3.1, §11 OD-CP-307): an unclassified arg stops the recording here
            starts = argvmod.parse_start_records(self._debug_log(i))
            bad = (argvmod.unclassified(starts[-1]["args"], i) + argvmod.settings_unclassified(
                starts[-1]["settings_file"])) if starts else ["(no start logged)"]
            if bad:
                raise AssertionError(f"node{i} start {len(starts)}: unclassified args {bad}")

    def _debug_log(self, i):
        with open(os.path.join(self.nodes[i].datadir, self.chain, "debug.log"), encoding="utf8",
                  errors="replace") as f:
            return f.read()

    def run_test(self):
        if self.options.usecli:
            raise ValueError("--usecli would put shares and sks on dash-cli command lines")
        self.out = self.options.out
        os.makedirs(self.out, mode=0o700, exist_ok=True)
        self.cuts = {name: c["T"] for name, c in self.cfg["cuts"].items()}
        if self.options.probe_cuts:
            if not self.options.dev:
                raise ValueError("--probe-cuts is for --dev smoke runs only")
            self.cuts = {n: int(h) for n, h in (c.split(":") for c in self.options.probe_cuts.split(","))}
        if self.options.until is not None and not self.options.dev:
            raise ValueError("--until is for --dev smoke runs only")
        if self.options.phase == "record":
            self.record()
        else:
            self.replay()

    # ------------------------------------------------------------------------------------------------------------
    # record
    # ------------------------------------------------------------------------------------------------------------
    def record(self):
        cfg, node0 = self.cfg, self.nodes[0]
        sched, mcfg = cfg["schedule"], cfg["masternodes"]
        self.started = utc_now()
        self.dashd_sha256 = mf.sha256_file(self.options.bitcoind)
        self.seed = keymod.seed_from_label(cfg["key_seed_label"])
        seed_file = os.path.join(self.options.tmpdir, "key-seed")
        keymod.write_seed_file(seed_file, self.seed)
        tool_timeout = 60 * self.options.timeout_factor
        n_mns = self.n_running + len(mcfg["banned"])
        self.opkeys = keymod.bls_derive(self.options.testkit_keys, seed_file, 0, n_mns, timeout=tool_timeout)
        self.spork_defaults = mf.plain(node0.spork("show"))
        qkeys = TestkitQuorumKeys(self.options.testkit_keys, core_node=node0, timeout=tool_timeout)
        self.driver = driver = ChainDriver(self, self.mninfo, qkeys)
        self.expected = {}   # height -> [txid] that block must hold
        self.pool, self.credit, self.unlocks, self.locks = [], [], [], []
        self.snaps, self.cut_quorums = {}, {}
        self.cl_on = None
        until = self.options.until or sched["end"]

        self.mine_to(sched["pool_height"] - 1)
        self.fund_pool_and_mns()
        self.mine_to(sched["register_height"] - 1)
        self.register_mns()
        self.mine_to(sched["register_height"])
        self.update_service()
        self.mine_to(sched["upserv_height"])
        self.start_masternodes()
        assert_equal(len(node0.masternodelist("status")), n_mns)
        self.mine_to(sched["driver_enable_height"] - 1)
        driver.hold_ehf(cfg["v24"]["bit"], cfg["v24"]["signal_height"])
        driver.enable(sched["driver_enable_height"])

        lock_at = {h: i for i, h in enumerate(sched["lock_heights"])}
        unlock_at = {u["height"]: u["index"] for u in sched["unlocks"]}
        first_non, last_non = cfg["v24"]["nonsignal"]
        while node0.getblockcount() < until:
            h = node0.getblockcount() + 1
            if h == first_non:
                self.restart_controller([f"-blockversion={cfg['args']['nonsignal_blockversion']}"])
            elif h == last_non + 1:
                self.restart_controller([])
            if h in lock_at:
                self.asset_lock(lock_at[h], h)
            if h in unlock_at:
                self.asset_unlock(unlock_at[h], h)
            self.mine_to(h)
            if self.cl_on is None and driver.signing_ready(LLMQ_TEST):
                driver.enable_chainlocks()
                self.cl_on = h
            for cut, T in self.cuts.items():
                if T == h:
                    self.snapshot(cut, T)
        self.write_recording()

    def mine_to(self, height):
        node0 = self.nodes[0]
        while node0.getblockcount() < height:
            bh = self.driver.mine_block()
            h = node0.getblockcount()
            want = self.expected.pop(h, [])
            if want:
                got = {t["txid"] for t in node0.getblock(bh, 2)["tx"]}
                missing = [t for t in want if t not in got]
                if missing:
                    raise AssertionError(f"block {h} lacks scheduled txs {missing}")

    def expect_in(self, height, txid):
        self.expected.setdefault(height, []).append(txid)

    def key(self, role, index):
        return keymod.ecdsa_entry(self.seed, role, index)

    def fund_pool_and_mns(self):
        """One tx at pool_height: the R6 pool to keys the wallet does not hold, the external collaterals, and
        each MN's funding address."""
        cfg, node0 = self.cfg, self.nodes[0]
        mcfg, pcfg = cfg["masternodes"], cfg["pool"]
        outputs, pool = {}, []
        for role, spec in mf.pool_specs(pcfg):
            for _ in range(spec["count"]):
                k = self.key(role, len(pool))
                pool.append(dict(k, role=role, value=spec["value"]))
                outputs[k["address"]] = spec["value"]
        self.mns = []
        evo, external = set(mcfg["evo"]), set(mcfg["external"])
        reward = mcfg["operator_reward"]
        for i, (sk, pk) in enumerate(self.opkeys):
            mn = MasternodeInfo(evo=i in evo, legacy=False)
            mn.idx = i
            mn.owner = self.key("owner", i)
            mn.payout = self.key("payout", i)
            mn.collateral = self.key("collateral", i)
            mn.ownerAddr = mn.votingAddr = mn.owner["address"]  # voting = owner before 500 (§10, OD-CP-301)
            mn.rewards_address = mn.payout["address"]
            mn.collateral_address = mn.collateral["address"]
            mn.fundsAddr = node0.getnewaddress()
            mn.keyOperator, mn.pubKeyOperator = sk, pk
            # the payload's basis points; the register RPCs take a percent
            mn.reward_bp = reward["reward"] if i == reward["index"] else 0
            mn.operator_reward = f"{mn.reward_bp / 100:.2f}"
            mn.external = i in external
            if mn.external:
                outputs[mn.collateral_address] = mn.get_collateral_value()
                outputs[mn.fundsAddr] = 1
            else:
                outputs[mn.fundsAddr] = mn.get_collateral_value() + 1
            self.mns.append(mn)
        txid = node0.sendmany("", outputs)
        tx = node0.getrawtransaction(txid, True)
        vout_of = {o["scriptPubKey"]["address"]: o["n"] for o in tx["vout"] if "address" in o["scriptPubKey"]}
        height = cfg["schedule"]["pool_height"]
        for p in pool:
            self.pool.append({"txid": txid, "vout": vout_of[p["address"]], "value": p["value"], "wif": p["wif"],
                              "address": p["address"], "role": p["role"], "height": height})
        for mn in self.mns:
            if mn.external:
                mn.collateral_txid, mn.collateral_vout = txid, vout_of[mn.collateral_address]
        self.expect_in(height, txid)

    def register_mns(self):
        """All MNs' ProRegTx in register_height (plan §11, OD-CP-303); every one basic-BLS, version 2."""
        node0 = self.nodes[0]
        height = self.cfg["schedule"]["register_height"]
        banned = set(self.cfg["masternodes"]["banned"])
        for mn in self.mns:
            if mn.external:
                desc = f"pkh({mn.collateral['wif']})"
                with quiet_rpc_log():
                    checksum = node0.getdescriptorinfo(desc)["checksum"]
                    res = node0.importdescriptors([{"desc": f"{desc}#{checksum}", "timestamp": "now"}])
                assert all(r["success"] for r in res), "collateral key import failed"
                node0.lockunspent(False, [{"txid": mn.collateral_txid, "vout": mn.collateral_vout}], True)
        running = 0
        for mn in self.mns:
            if mn.idx in banned:
                mn.port, netinfo = None, ""
            else:
                running += 1
                mn.port = p2p_port(running)
                netinfo = [f"127.0.0.1:{mn.port}"]
            kw = {}
            if mn.evo:
                mn.platform = {"node_id": keymod.platform_node_id(self.seed, mn.idx), "p2p_port": mn.port + 101,
                               "http_port": mn.port + 102}
                kw = dict(platform_node_id=mn.platform["node_id"], addrs_platform_p2p=mn.platform["p2p_port"],
                          addrs_platform_https=mn.platform["http_port"])
            else:
                mn.platform = None
            if mn.external:
                protx = mn.register(node0, submit=True, collateral_txid=mn.collateral_txid,
                                    collateral_vout=mn.collateral_vout, addrs_core_p2p=netinfo, **kw)
            else:
                protx = mn.register_fund(node0, submit=True, addrs_core_p2p=netinfo, **kw)
                mn.collateral_txid = protx
                mn.collateral_vout = mn.get_collateral_vout(node0, protx)
            mn.netinfo = netinfo or []
            mn.set_params(proTxHash=protx, nodePort=mn.port or 0)
            self.expect_in(height, protx)
        self.mninfo.extend(mn for mn in self.mns if mn.idx not in banned)
        self.banned = [mn for mn in self.mns if mn.idx in banned]

    def update_service(self):
        """MN1's ProUpServTx sets its operator payout, in upserv_height (plan §3.2, §11)."""
        idx = self.cfg["masternodes"]["operator_reward"]["index"]
        mn = self.mns[idx]
        mn.oppayout = self.key("oppayout", idx)
        with quiet_rpc_log():
            txid = mn.update_service(self.nodes[0], submit=True, address_operator=mn.oppayout["address"])
        self.expect_in(self.cfg["schedule"]["upserv_height"], txid)

    def restart_controller(self, extra):
        """R9 (S5a): node0 restarts with or without -blockversion; the masternodes reconnect to it. A restarted
        node forgets its best ChainLock and peers do not announce it again, so node0 gets the tip's CLSIG back
        through `submitchainlock`."""
        cl = self.wait_chainlock_at(self.nodes[0].getblockcount())
        self.restart_node(0, extra_args=list(self.cfg["args"]["image_args"]) + extra)
        force_finish_mnsync(self.nodes[0])
        for mn in self.mninfo:
            self.connect_nodes(mn.nodeIdx, 0)
        self.nodes[0].submitchainlock(cl["blockhash"], cl["signature"], cl["height"])
        self.log.info(f"node0 restarted at tip {self.nodes[0].getblockcount()} with {extra}")

    @staticmethod
    def p2pkh_script(entry):
        key = ECKey()
        key.set(keymod.secret_from_wif(entry["wif"]).to_bytes(32, "big"), True)
        return key_to_p2pkh_script(key.get_pubkey().get_bytes())

    def asset_lock(self, i, height):
        """A v1 asset lock of lock_amount to one `credit` key (feature_asset_locks.py create_assetlock)."""
        node0 = self.nodes[0]
        amount = self.cfg["schedule"]["lock_amount"]
        out = self.key("credit", i)
        coin = max(node0.listunspent(), key=lambda c: c["amount"])
        change = int(coin["amount"] * COIN) - amount - LOCK_FEE
        assert change > 0
        change_spk = bytes.fromhex(node0.getaddressinfo(node0.getnewaddress())["scriptPubKey"])
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
        tx.vout = [CTxOut(change, CScript(change_spk)), CTxOut(amount, CScript([OP_RETURN, b""]))]
        tx.nVersion = 3
        tx.nType = TX_ASSET_LOCK
        tx.vExtraPayload = CAssetLockTx(1, [CTxOut(amount, self.p2pkh_script(out))]).serialize()
        signed = node0.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"]
        txid = node0.sendrawtransaction(signed["hex"], 0)
        self.locks.append({"height": height, "txid": txid})
        self.credit.append({"txid": txid, "role": "lock", "height": height, "amount": amount, "outputs": [out]})
        self.expect_in(height, txid)

    def asset_unlock(self, index, height):
        """A v1 asset unlock signed by the platform quorum (feature_asset_locks.py create_assetunlock,
        use_platformsign=True). Fails here if no platform quorum can sign (R-9)."""
        node0 = self.nodes[0]
        if not self.driver.signing_ready(LLMQ_TEST_PLATFORM):
            raise AssertionError(f"asset unlock {index} at {height}: no platform quorum can sign")
        amount = self.cfg["schedule"]["unlock_amount"]
        out = self.key("credit", 100 + index)
        request_id = unlock_request_id(index)
        quorum_hash = node0.quorum("selectquorum", LLMQ_TEST_PLATFORM, request_id)["quorumHash"]
        payload = CAssetUnlockTx(version=1, index=index, fee=UNLOCK_FEE, requestedHeight=node0.getblockcount(),
                                 quorumHash=int(quorum_hash, 16), quorumSig=b"\00" * 96)
        tx = CTransaction()
        tx.vin = []
        tx.vout = [CTxOut(amount - UNLOCK_FEE, self.p2pkh_script(out))]
        tx.nVersion = 3
        tx.nType = TX_ASSET_UNLOCK
        tx.vExtraPayload = payload.serialize()
        tx.calc_sha256()
        recsig = self.get_recovered_sig(request_id, format(tx.sha256, "064x"), llmq_type=LLMQ_TEST_PLATFORM,
                                        use_platformsign=True)
        payload.quorumSig = bytearray.fromhex(recsig["sig"])
        tx.vExtraPayload = payload.serialize()
        txid = node0.sendrawtransaction(tx.serialize().hex(), 0)
        self.unlocks.append({"height": height, "index": index})
        self.credit.append({"txid": txid, "role": "unlock", "height": height, "index": index,
                            "amount": amount - UNLOCK_FEE, "outputs": [out]})
        self.expect_in(height, txid)

    def wait_chainlock_at(self, T):
        node0 = self.nodes[0]
        bh = node0.getblockhash(T)

        def locked():
            try:
                if node0.getbestchainlock()["blockhash"] == bh:
                    return True
            except Exception:
                pass
            self.bump_mocktime(1)
            return False
        self.wait_until(locked, timeout=120, sleep=0.5)
        return node0.getbestchainlock()

    def snapshot(self, cut, T):
        """Cut snapshot at tip T with mining paused (plan §3.3, §9 Q-2)."""
        node0 = self.nodes[0]
        bh = node0.getblockhash(T)
        block = mf.plain(node0.getblock(bh, 2))
        cl = self.wait_chainlock_at(T)
        quorums = self.driver.capture(cut, T)
        registered = mf.plain(node0.protx("list", "registered", True, T))
        valid = mf.plain(node0.protx("list", "valid", True, T))
        deployments = mf.plain(node0.getdeploymentinfo(bh)["deployments"])
        cb = block["tx"][0]["cbTx"]
        image_sporks = dict(self.cfg["cuts"][cut]["sporks"]) if cut in self.cfg["cuts"] else {}
        by_protx = {e["proTxHash"]: e for e in registered}
        mns = []
        for mn in self.mns:
            st = by_protx[mn.proTxHash]["state"]
            mns.append({
                "index": mn.idx, "protx": mn.proTxHash, "type": "evo" if mn.evo else "regular",
                "collateral": {"txid": mn.collateral_txid, "vout": mn.collateral_vout, "internal": not mn.external,
                               "wif": mn.collateral["wif"], "address": mn.collateral["address"]},
                "owner": mn.owner, "voting": mn.owner, "payout": mn.payout,
                "operator_payout": getattr(mn, "oppayout", None),
                "operator_sk": mn.keyOperator, "operator_pk": mn.pubKeyOperator, "operator_scheme": "basic",
                "operator_reward": mn.reward_bp, "netinfo": mn.netinfo, "platform": mn.platform,
                "registered_height": st["registeredHeight"], "pose_ban_height": st["PoSeBanHeight"],
            })
        keys = {"seed": self.seed.hex(), "mns": mns, "pool": self.pool,
                "credit": [c for c in self.credit if c["height"] <= T], "quorums": quorums}
        self.snaps[cut] = {
            "tip": {"height": T, "hash": bh, "time": block["time"], "mocktime": self.mocktime},
            "deployments": deployments,
            "keys": keys,
            "q_checks": checks.rows(self.driver.checks[cut], "REC"),
            "expect": {
                "deployments": mf.deployment_states(deployments),
                "mn_registered": len(registered), "mn_valid": len(valid),
                "credit_pool_balance": cb["creditPoolBalance"],
                "cbtx_merkle_root_mn_list": cb["merkleRootMNList"],
                "cbtx_merkle_root_quorums": cb["merkleRootQuorums"],
                "best_cl_height": T - 1 - cb["bestCLHeightDiff"],
            },
            "final_state": {
                "height": T, "best_hash": bh,
                "protx_registered_sha256": mf.protx_digest(registered),
                "protx_valid_sha256": mf.protx_digest(valid),
                "quorum_list": mf.plain(node0.quorum("list")),
                "chainlock": {"height": cl["height"], "blockhash": cl["blockhash"], "signature": cl["signature"]},
                "sporks": dict(self.spork_defaults, **image_sporks),
                "credit_pool": mf.plain(node0.getcreditpoolinfo(T)),
                "deployments": deployments,
                "mnhf_signals": {h: m for h, m in self.driver.mnhf.items() if h <= T},
            },
        }
        self.log.info(f"cut {cut} at {T}: {bh}")

    def argv_record(self):
        return {f"node{i}": [{"start": n + 1, **s}
                             for n, s in enumerate(argvmod.parse_start_records(self._debug_log(i)))]
                for i in range(len(self.nodes))}

    def write_recording(self):
        cfg, node0 = self.cfg, self.nodes[0]
        if not self.snaps:
            self.log.info("no cut reached; nothing written")
            return
        tmax = node0.getblockcount()
        rec_dir = os.path.join(self.out, cfg["recording"])
        os.makedirs(rec_dir, mode=0o700, exist_ok=True)
        magic = cfg["core"]["regtest_magic"]
        records = [bytes.fromhex(node0.getblock(node0.getblockhash(h), 0)) for h in range(1, tmax + 1)]
        raw = b"".join(mf.frame(magic, r) for r in records)
        raw_path = os.path.join(self.options.tmpdir, "blocks.dat")
        with open(raw_path, "wb") as f:
            f.write(raw)
        zst_path = os.path.join(rec_dir, "blocks.dat.zst")
        mf.zstd_compress(raw_path, zst_path)
        argv_rec = self.argv_record()
        ehf = self.driver.ehf_state() or {}
        files = sorted(f for f in os.listdir(mf.HERE) if os.path.isfile(os.path.join(mf.HERE, f)))
        recording = {
            "format": mf.RECORDING_FORMAT, "recording": cfg["recording"], "dev": self.options.dev,
            "started_utc": self.started, "ended_utc": utc_now(),
            "core": {"version": cfg["core"]["version"], "tag_commit": cfg["core"]["tag_commit"],
                     "dashd_sha256": self.dashd_sha256,
                     "dash_cli_sha256": self.options.dash_cli_sha256, "test_tree": self.options.test_tree},
            "recorder": {"commit": self.options.recorder_commit, "dirty": self.options.recorder_dirty,
                         "files": {f"contrib/node/evo-images/{f}": mf.sha256_file(os.path.join(mf.HERE, f))
                                   for f in files},
                         "testkit_keys_sha256": self.options.testkit_keys_sha256,
                         "python": platform.python_version()},
            "key_seed_label": cfg["key_seed_label"], "key_seed": self.seed.hex(),
            "argv": argv_rec,
            "image_args": sorted(cfg["args"]["image_args"]),
            "spork_defaults": self.spork_defaults,
            "recorder_sporks": self.driver.recorder_sporks(),
            "v24_signal_height": min(self.driver.mnhf) if self.driver.mnhf else None,
            "cuts": dict(sorted(self.cuts.items(), key=lambda kv: kv[1])),
            "s5a": {"m": cfg["cuts"]["S5a"]["m"], "nonsignal": cfg["v24"]["nonsignal"],
                    "bit13_count": self.bit_count(cfg["v24"]["started_from"], self.cuts.get("S5a"))},
            "unlocks": self.unlocks,
            "locks": self.locks,
            "chainlocks_on_at": self.cl_on,
            "ehf": {"txid": ehf.get("txid"), "held_at": ehf.get("held_at"), "others": ehf.get("others", []),
                    "quiet": ehf.get("quiet")},
            "blocks": {"file": "blocks.dat.zst", "count": tmax, "magic": magic, "raw_sha256": mf.sha256_bytes(raw),
                       "zst_sha256": mf.sha256_file(zst_path)},
        }
        os.remove(raw_path)
        rec_path = os.path.join(rec_dir, "recording.json")
        mf.write_json(rec_path, recording)
        rec_sha = mf.sha256_file(rec_path)
        dip3_enforcement = mf.dip3_enforcement_from_log(self._debug_log(0))
        manifests = {}
        for cut, snap in self.snaps.items():
            cut_dir = os.path.join(self.out, cut)
            os.makedirs(cut_dir, mode=0o700, exist_ok=True)
            keys_path = os.path.join(cut_dir, "keys.json")
            write_private_json(keys_path, snap["keys"])
            snap["prefix_sha256"] = mf.sha256_bytes(mf.prefix_bytes(records, magic, snap["tip"]["height"]))
            snap["dip3_enforcement"] = dip3_enforcement
            manifests[cut] = mf.build_manifest(cut, cfg, recording, rec_sha, mf.sha256_file(keys_path), snap)
            mf.write_json(os.path.join(cut_dir, "manifest.json"), manifests[cut])
        listing = {}
        for d in sorted(os.listdir(self.out)):
            if d != cfg["recording"]:
                with open(os.path.join(self.out, d, "manifest.json"), encoding="utf8") as f:
                    listing[d] = {"files": sorted(os.listdir(os.path.join(self.out, d))),
                                  "recording": json.load(f)["recording"]}
        global_checks = [checks.check_c21(recording, cfg["core"], self.options.tag_commit,
                                          mf.sha256_file(self.options.bitcoind)),
                         checks.check_c19(listing, cfg["recording"])]
        failed = []
        for cut, doc in manifests.items():
            snap = self.snaps[cut]
            block_time = mf.header_time(records[snap["tip"]["height"] - 1])
            res = global_checks + checks.rec_checks(cut, cfg, doc, argv_rec, block_time, recording,
                                                    recording["unlocks"])
            doc["checks"] = checks.rows(res, "REC") + snap["q_checks"]
            errs = mf.schema_errors(doc, "manifest") + mf.schema_errors(snap["keys"], "keys")
            if errs:
                doc["checks"].append({"id": "schema", "where": "REC", "ok": False, "detail": "; ".join(errs)})
            mf.write_json(os.path.join(self.out, cut, "manifest.json"), doc)
            self.log.info(f"{cut} " + checks.summary("REC", doc["checks"]))
            failed += [(cut, c["id"], c["detail"]) for c in doc["checks"] if not c["ok"]]
        if errs := mf.schema_errors(recording, "recording"):
            failed.append(("recording", "schema", errs))
        if failed:
            raise AssertionError(f"REC checks failed: {failed}")

    def bit_count(self, start, T):
        if T is None:
            return None
        node0 = self.nodes[0]
        bit = self.cfg["v24"]["bit"]
        return sum(1 for h in range(start, T + 1) if (node0.getblockheader(node0.getblockhash(h))["version"] >> bit) & 1)

    # ------------------------------------------------------------------------------------------------------------
    # replay (§4.2)
    # ------------------------------------------------------------------------------------------------------------
    def replay(self):
        cfg = self.cfg
        rec_dir = os.path.join(self.out, cfg["recording"])
        with open(os.path.join(rec_dir, "recording.json"), encoding="utf8") as f:
            recording = json.load(f)
        magic = recording["blocks"]["magic"]
        raw = mf.zstd_decompress(os.path.join(rec_dir, recording["blocks"]["file"]))
        assert_equal(mf.sha256_bytes(raw), recording["blocks"]["raw_sha256"])
        records = mf.split_records(raw, magic)
        seed_file = os.path.join(self.options.tmpdir, "key-seed")
        keymod.write_seed_file(seed_file, bytes.fromhex(recording["key_seed"]))
        n_mns = self.n_running + len(cfg["masternodes"]["banned"])
        derived = {i: pk for i, (_, pk) in enumerate(keymod.bls_derive(
            self.options.testkit_keys, seed_file, 0, n_mns, timeout=60 * self.options.timeout_factor))}
        failed = []
        for cut in recording["cuts"]:
            cut_dir = os.path.join(self.out, cut)
            with open(os.path.join(cut_dir, "manifest.json"), encoding="utf8") as f:
                doc = json.load(f)
            with open(os.path.join(cut_dir, "keys.json"), encoding="utf8") as f:
                keys = json.load(f)
            T = doc["tip"]["height"]
            prefix = mf.prefix_bytes(records, magic, T)
            assert_equal(mf.sha256_bytes(prefix), doc["blocks"]["prefix_sha256"])
            ver, q_checks = self.replay_cut(cut, doc, keys, prefix)
            res = checks.ver_checks(cut, cfg, doc, keys, ver, derived, recording)
            doc["checks"] = [c for c in doc["checks"] if c["where"] == "REC"]
            doc["checks"] += checks.rows(res, "VER") + q_checks
            mf.write_json(os.path.join(cut_dir, "manifest.json"), doc)
            self.log.info(f"{cut} " + checks.summary("VER", doc["checks"]))
            failed += [(cut, c["id"], c["detail"]) for c in doc["checks"] if not c["ok"]]
        if failed:
            raise AssertionError(f"checks failed: {failed}")

    def replay_cut(self, cut, doc, keys, prefix):
        node = self.nodes[0]
        if node.running:
            self.stop_node(0)
        shutil.rmtree(os.path.join(node.datadir, self.chain), ignore_errors=True)
        prefix_path = os.path.join(self.options.tmpdir, f"prefix-{cut}.dat")
        with open(prefix_path, "wb") as f:
            f.write(prefix)
        T = doc["tip"]["height"]
        self.mocktime = doc["tip"]["time"] + 600
        node.mocktime = self.mocktime
        # -nobind: the framework's dash.conf binds 127.0.0.1, which dashd refuses with -listen=0 (init.cpp:1288)
        base = list(doc["image_args"]) + ["-listen=0", "-nobind", "-disablewallet"]
        # A fresh datadir imports -loadblock before it activates genesis, and regtest's -checkblockindex then
        # aborts on block 1's header (validation.cpp:5638); one start without it activates genesis first.
        self.start_node(0, extra_args=list(base))
        self.stop_node(0)
        args = base + [f"-loadblock={prefix_path}"]
        self.start_node(0, extra_args=list(args))
        self.wait_until(lambda: node.getblockcount() == T, timeout=600)
        sporks_default = node.spork("show")
        for name, value in doc["image_sporks"].items():
            node.sporkupdate(name, value)
        self.stop_node(0)
        self.start_node(0, extra_args=list(args))
        self.wait_until(lambda: node.getblockcount() == T, timeout=600)
        os.remove(prefix_path)
        ver = self.gather_ver(node, doc, keys, T)
        ver["sporks_default"] = mf.plain(sporks_default)
        q_checks = self.replay_q_checks(cut, T, keys)
        self.stop_node(0)
        return ver, q_checks

    def gather_ver(self, node, doc, keys, T):
        cfg = self.cfg
        tip_hash = node.getbestblockhash()
        blocks, mnhf_signals = [], {}
        for h in range(1, T + 1):
            b = node.getblock(node.getblockhash(h), 2)
            if mnhf := mnhf_records_from_block(b):
                mnhf_signals[str(h)] = mnhf
            txs = []
            for t in b["tx"]:
                row = {"txid": t["txid"], "type": t.get("type", 0)}
                if "proRegTx" in t:
                    row["proreg_version"] = t["proRegTx"]["version"]
                if "mnhfTx" in t:
                    row["mnhf_bit"] = t["mnhfTx"]["signal"]["versionBit"]
                if "assetUnlockTx" in t:
                    row["unlock_index"] = t["assetUnlockTx"]["index"]
                txs.append(row)
            blocks.append({"height": h, "hash": b["hash"], "version": b["version"], "time": b["time"], "txs": txs,
                           "cbtx": b["tx"][0].get("cbTx", {})})
        deployments = node.getdeploymentinfo(tip_hash)["deployments"]
        at = {}
        for h in (cfg["v24"]["started_from"] - 1, cfg["v24"]["locked_in_from"] - 1):
            if h <= T:
                at[str(h)] = node.getdeploymentinfo(node.getblockhash(h))["deployments"]
        floor = cfg["params"]["dip3_floor"]
        valid_counts = {str(h): len(node.protx("list", "valid", False, h)) for h in range(floor, T + 1)}
        txouts = {f"{p['txid']}:{p['vout']}": node.gettxout(p["txid"], p["vout"]) for p in keys["pool"]}
        wif_addresses = {}
        bls = {}
        with quiet_rpc_log():
            for p in keys["pool"]:
                desc = f"pkh({p['wif']})"
                checksum = node.getdescriptorinfo(desc)["checksum"]
                wif_addresses[p["wif"]] = node.deriveaddresses(f"{desc}#{checksum}")[0]
            for m in keys["mns"]:
                r = node.bls("fromsecret", m["operator_sk"], False)
                bls[str(m["index"])] = {"scheme": r["scheme"], "public": r["public"]}
        try:
            dip3_enforcement = mf.dip3_enforcement_from_log(self._debug_log(0))
        except ValueError as exc:
            self.log.error(f"replay node: {exc}")
            dip3_enforcement = None
        cl = doc["final_state"].get("chainlock") or {}
        verified = bool(cl.get("signature")) and node.verifychainlock(cl["blockhash"], cl["signature"], cl["height"])
        return mf.plain({
            "T": node.getblockcount(), "tip_hash": tip_hash, "deployments": deployments, "deployments_at": at,
            "blocks": blocks,
            "protx_registered": node.protx("list", "registered", True, T),
            "protx_valid": node.protx("list", "valid", True, T),
            "valid_counts": valid_counts, "txouts": txouts, "wif_addresses": wif_addresses, "bls_fromsecret": bls,
            "sporks": node.spork("show"), "credit_pool": node.getcreditpoolinfo(T),
            "quorum_list": node.quorum("list"), "chainlock_verified": verified, "mnhf_signals": mnhf_signals,
            "era": mf.era_from_deployments(deployments, mf.vbparams_value(doc["image_args"]), dip3_enforcement),
        })

    def replay_q_checks(self, cut, T, keys):
        """The driver's Q checks on the replay node (NONREPLAY-DRIVER.md): Q1-Q3 from the replayed chain, Q5 the
        carried quorum sks against this node's `quorum info` pks, Q6 its signing-active quorums, Q7 its pool."""
        node = self.nodes[0]
        drv = ChainDriver(self, [], PyQuorumKeys(core_node=node))
        records = drv.all_records(T)
        qlist, qset = drv.quorum_set(T, records)
        active = drv.signing_active()
        entries = keys["quorums"]
        chain_pks = {(t, h): node.quorum("info", t, h)["quorumPublicKey"] for t, h in qset}
        minable = node.quorum("dkgstatus")["minableCommitments"]
        res = drv.run_q_checks(cut, T, records, qlist, qset, entries, active, minable, chain_pks=chain_pks)
        return checks.rows(res, "VER")


if __name__ == "__main__":
    EvoImageRecorder().main()
