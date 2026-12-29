#!/usr/bin/env python3
"""WL3 fixture capture: a wallet of each kind that really mixed. Two regtest `dashd` v24.0.7, one
with a descriptor wallet and one with a legacy one, mix with each other through the masternodes of
the CoinJoin transcripts' rig (contrib/node/cj1-transcripts). Not part of Core. Run:

    python3 wl3-capture-mixed.py --bindir <v24.0.7>/bin --image <regtest-mn> --outdir <out>

The rig needs the `regtest-mn` image of v0.0.4 (V24 is not active in it), and `CJ1_SCRATCH` for its
data directories. It writes the files that wl3-capture-wallets.py does, but for the dump.
"""
import argparse
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


cj1 = module("cj1", "contrib/node/cj1-transcripts/capture.py")
wl3 = module("wl3", "dash-coreimport/scripts/wl3-capture-wallets.py")
WALLETS = (("desc-mixed", True, wl3.ABANDON), ("bdb-mixed", False, wl3.LEGAL))
ROUNDS = 2


def client(node, bindir):
    """The rig's node, called as the wallet capture does: amounts as they are written."""
    call = object.__new__(wl3.Node)
    call.bindir, call.datadir = bindir, str(node.dir)
    call.args = ["-regtest", f"-datadir={node.dir}", f"-rpcport={node.rpc_port}",
                 "-rpcuser=p2a", "-rpcpassword=p2a"]
    rig = object.__new__(wl3.Rig)
    rig.node, rig.meta = call, {}
    return rig


def close_idle(node):
    """A client can't join a masternode it is still connected to from an earlier session."""
    mixing = {s.get("protxhash") for s in node.rpc("getcoinjoininfo")["sessions"]}
    for peer in node.rpc("getpeerinfo"):
        verified = peer.get("verified_proregtx_hash")
        if peer["masternode"] and verified and verified not in mixing:
            node.rpc("disconnectnode", "", peer["id"])


def mixed(rig, name):
    """The coins that went through every round."""
    return [coin for coin in rig.node.call("listunspent", wallet=name)
            if coin["coinjoin_rounds"] >= ROUNDS]


def mix(net, bindir, outdir):
    extra = net.metadata["dashd_extra_args"] + [
        "-coinjoinamount=2", f"-coinjoinrounds={ROUNDS}", "-coinjoinsessions=1",
        "-coinjoindenomsgoal=10", "-coinjoindenomshardcap=10", "-keypool=200"]
    rigs = []
    with tempfile.TemporaryDirectory(prefix="empty-", dir=cj1.SCRATCH) as empty:
        for name, descriptors, phrase in WALLETS:
            node = net.start(net.binary, Path(empty), name, extra)
            node.rpc("setmocktime", net.now)
            node.rpc("addnode", f"127.0.0.1:{net.controller.port}", "onetry")
            rig = client(node, bindir)
            rig.create(name, descriptors, blank=True)
            rig.node.call("upgradetohd", phrase, "", wallet=name)
            rig.meta[name] |= {"mnemonic": phrase, "mnemonic_passphrase": "", "wallet_passphrase": ""}
            # Loading makes the backup that mixing asks for, with every key of the pool in it.
            rig.node.call("unloadwallet", name)
            rig.node.call("loadwallet", name)
            rigs.append((name, node, rig))
    net.sync()
    for name, node, _ in rigs:
        for _ in range(2):
            net.controller.rpc("sendtoaddress", node.rpc("getnewaddress", "to mix"), 3)
    net.mine(2)
    for _ in range(12):
        net.bump(30)
        if all(node.rpc("mnsync", "status")["IsBlockchainSynced"] for _, node, _ in rigs):
            break
        time.sleep(1)
    for _, node, _ in rigs:
        while not node.rpc("mnsync", "status")["IsSynced"]:
            node.rpc("mnsync", "next")
        node.rpc("coinjoin", "start")
        info = node.rpc("getcoinjoininfo")
        assert info["running"] and info.get("keys_left", 1) > 0, info

    started, step = time.monotonic(), 0
    while any(len(mixed(rig, name)) < 2 for name, _, rig in rigs):
        if time.monotonic() - started > 1500:
            raise RuntimeError("nothing is mixed: " + str(
                [node.rpc("getcoinjoininfo") for _, node, _ in rigs]))
        step += 1
        for _, node, _ in rigs:
            close_idle(node)
        net.bump(5)
        if step % 6 == 0:
            net.mine(1)
        time.sleep(1)
    for _, node, _ in rigs:
        node.rpc("coinjoin", "stop")
    net.bump(60)
    net.mine(6)
    # A mixed coin that is spent, beside those that are not.
    for name, _, rig in rigs:
        coin = mixed(rig, name)[0]
        inputs = [{"txid": coin["txid"], "vout": coin["vout"]}]
        paid = format(coin["amount"] - Decimal("0.00001"), "f")
        raw = rig.node.call("createrawtransaction", inputs, {net.controller.rpc("getnewaddress"): paid})
        signed = rig.node.call("signrawtransactionwithwallet", raw, wallet=name)
        assert signed["complete"]
        rig.node.call("sendrawtransaction", signed["hex"])
    net.mine(1)

    version = net.controller.rpc("getnetworkinfo")["subversion"]
    for name, node, rig in rigs:
        rig.capture(name)
        rig.node.call("unloadwallet", name)
        node.rpc("stop")
        node.proc.wait(timeout=600)
        wallets = node.dir / "regtest/wallets"
        source = wallets / name / "wallet.dat"
        shutil.copyfile(source, outdir / f"{name}.dat")
        wl3.dump_records(rig.node, source, name, outdir)
        with open(outdir / f"{name}.json", "w") as f:
            json.dump({"core": version, **rig.meta[name]}, f, indent=1, ensure_ascii=False,
                      default=lambda d: format(d, "f"))
            f.write("\n")
        print(name, os.path.getsize(outdir / f"{name}.dat"), "bytes", step, "steps")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bindir", required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--outdir", type=Path, required=True)
    args = parser.parse_args()
    args.outdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cj1.SCRATCH.mkdir(mode=0o700, parents=True, exist_ok=True)
    net = cj1.Network(Path(args.bindir) / "dashd", args.image)
    try:
        mix(net, args.bindir, args.outdir)
    finally:
        net.close()


if __name__ == "__main__":
    sys.exit(main())
