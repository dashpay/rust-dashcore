#!/usr/bin/env python3
"""Capture Dash Core's `getblocktemplate` on schedule S3's recorded chain (node-program O2b-5a,
tests/data/template-s3-<pin>.json).

Starts a release dashd alone on a fresh datadir with the options a chain session on S3 runs with
(the cut's `session_args`, plus `-fastprune`, the spork key, `-dbcache=300` and `-par=1`), no
wallet, no peers, `-mocktime` at the cut's tip time + 3600 (the session's clock), and
then submits the cut's prefix, taken from `rec-1/blocks.dat.zst`, block by block with
`submitblock`, as a session does (`-loadblock` trips v24.0.3's `CheckBlockIndex` assertion on a
fresh datadir). Once the tip is the cut's, it sets the cut's image sporks with `sporkupdate` and reads `getblocktemplate` once. The
mempool is empty, as a session's.

Usage: gen-template-s3.py --dashd <release>/bin/dashd --pin v24.0 --work <scratch dir> \\
           --port 29961 --out tests/data/template-s3-v24.0.json
"""

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from compression import zstd
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parent.parent / "test-vectors" / "evo-v24"
CUT = "S3"
SPORK_KEY = "cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK"
CLOCK_OFFSET = 3600
KEPT = [
    "version",
    "previousblockhash",
    "height",
    "bits",
    "curtime",
    "coinbasevalue",
    "coinbase_payload",
    "masternode",
    "superblock",
]


def prefix(manifest):
    raw = zstd.decompress((VECTORS / manifest["recording"] / "blocks.dat.zst").read_bytes())
    magic = bytes.fromhex("fcc1b7dc")
    blocks, pos = [], 0
    for _ in range(manifest["blocks"]["prefix_count"]):
        assert raw[pos : pos + 4] == magic, pos
        size = int.from_bytes(raw[pos + 4 : pos + 8], "little")
        blocks.append(raw[pos + 8 : pos + 8 + size])
        pos += 8 + size
    assert hashlib.sha256(raw[:pos]).hexdigest() == manifest["blocks"]["prefix_sha256"]
    return blocks


def rpc(port, method, *params):
    body = json.dumps({"id": 0, "method": method, "params": list(params)}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/", body)
    req.add_header("Authorization", "Basic " + base64.b64encode(b"u:p").decode())
    try:
        reply = json.loads(urllib.request.urlopen(req, timeout=600).read())
    except urllib.error.HTTPError as e:
        reply = json.loads(e.read())
    if reply.get("error"):
        raise RuntimeError(f"{method}: {reply['error']}")
    return reply["result"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dashd", required=True, type=Path)
    ap.add_argument("--pin", required=True)
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--port", type=int, default=29961)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()

    manifest_bytes = (VECTORS / CUT / "manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    tip = manifest["tip"]
    clock = tip["time"] + CLOCK_OFFSET
    if a.work.exists():
        shutil.rmtree(a.work)
    datadir = a.work / "dd"
    datadir.mkdir(parents=True, mode=0o700)
    blocks = prefix(manifest)
    session_args = [x for x in manifest["session_args"] if x != "-regtest"]
    args = session_args + [
        "-fastprune",
        f"-sporkkey={SPORK_KEY}",
        "-dbcache=300",
        "-par=1",
    ]
    rpc_port = a.port + 1
    node = subprocess.Popen(
        [
            str(a.dashd),
            "-regtest",
            f"-datadir={datadir}",
            *args,
            f"-mocktime={clock}",
            "-disablewallet",
            "-listen=0",
            "-connect=0",
            "-dnsseed=0",
            "-server",
            f"-port={a.port}",
            f"-rpcport={rpc_port}",
            "-rpcuser=u",
            "-rpcpassword=p",
        ],
        stdout=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 600
        while True:
            try:
                rpc(rpc_port, "getblockcount")
                break
            except (OSError, RuntimeError):
                pass
            assert time.monotonic() < deadline, "dashd did not start"
            assert node.poll() is None, "dashd exited"
            time.sleep(1)
        for block in blocks:
            assert rpc(rpc_port, "submitblock", block.hex()) is None
        assert rpc(rpc_port, "getbestblockhash") == tip["hash"]
        sporks = {}
        for name, value in sorted(manifest["image_sporks"].items()):
            assert rpc(rpc_port, "sporkupdate", name, value) == "success"
            sporks[name] = value
        gbt = rpc(rpc_port, "getblocktemplate")
        version = rpc(rpc_port, "getnetworkinfo")["subversion"]
        rpc(rpc_port, "stop")
        node.wait(timeout=600)
    finally:
        if node.poll() is None:
            node.kill()
    fixture = {
        "comment": "getblocktemplate on the S3 cut, empty mempool: dash-oracle-sys/scripts/gen-template-s3.py",
        "core": version,
        "dashd_sha256": hashlib.sha256(a.dashd.read_bytes()).hexdigest(),
        "cut": CUT,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "args": args,
        "image_sporks": sporks,
        "mocktime": clock,
        "pin": a.pin,
        "template": {k: gbt[k] for k in KEPT},
        "transactions": [t["data"] for t in gbt["transactions"]],
    }
    a.out.write_text(json.dumps(fixture, indent=1, sort_keys=True) + "\n")
    shutil.rmtree(a.work)


if __name__ == "__main__":
    main()
