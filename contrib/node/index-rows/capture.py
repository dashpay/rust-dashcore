#!/usr/bin/env python3
"""Capture LevelDB rows and RPC answers from release dashd v24.0.7 for addressindex,
spentindex, and timestampindex; --check re-captures and verifies byte-for-byte reproduction."""

import argparse
import contextlib
import difflib
import hashlib
import importlib.util
import json
import pathlib
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[3]
FIXTURE_FILE = REPO / "dashd-indexes/tests/fixtures/dashd-v24-index-rows/rows.json"
DEFAULT_ROWDUMP = REPO / "contrib/node/index-rows/rowdump/target/release/rowdump"
EXPECTED_VERSION = "Dash Core version v24.0.7"
EXPECTED_SUBVERSION = "/Dash Core:24.0.7/"

FLAGS = (
    "-txindex=1",
    "-addressindex=1",
    "-spentindex=1",
    "-timestampindex=1",
    "-disablewallet=1",
    "-par=1",
    "-parbls=1",
    "-persistmempool=0",
    "-tinyblk=1",
)

KEEP_PREFIXES = ("61", "75", "70", "73")  # 'a', 'u', 'p', 's'
META_KEYS = ("42", "55")  # BaseIndex's 'B' best-block locator and 'U' uncommitted tip

spec = importlib.util.spec_from_file_location(
    "p2a_capture", REPO / "contrib/node/p2a-transcripts/capture.py"
)
p2a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p2a)

EC_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
EC_P = 2**256 - 2**32 - 977
EC_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def ec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % EC_P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, EC_P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, EC_P)
    x = (slope * slope - a[0] - b[0]) % EC_P
    return x, (slope * (a[0] - x) - a[1]) % EC_P


def ec_mul(k, point=EC_G):
    result = None
    while k:
        if k & 1:
            result = ec_add(result, point)
        point = ec_add(point, point)
        k >>= 1
    return result


def hash160(data):
    return bytes.fromhex(hashlib.new("ripemd160", bytes.fromhex(hashlib.sha256(data).hexdigest())).hexdigest())


def b58check(raw):
    raw += p2a.sha256d(raw)[:4]
    n = int.from_bytes(raw, "big")
    text = ""
    while n:
        n, r = divmod(n, 58)
        text = B58[r] + text
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + text


def derive_key(label, compressed=True):
    """Deterministically derives a regtest secp256k1 keypair and WIF from `label`."""
    secret_bytes = bytes.fromhex(hashlib.sha256(f"dashd-indexes-v24-index-rows:{label}".encode()).hexdigest())
    secret = int.from_bytes(secret_bytes, "big")
    if not 0 < secret < EC_ORDER:
        raise RuntimeError(f"derived secret out of range for {label}")
    x, y = ec_mul(secret)
    if compressed:
        pubkey = bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
        wif = b58check(b"\xef" + secret_bytes + b"\x01")
    else:
        pubkey = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        wif = b58check(b"\xef" + secret_bytes)
    h160 = hash160(pubkey)
    return {
        "label": label,
        "pubkey": pubkey,
        "hash160": h160,
        "p2pkh_address": b58check(b"\x8c" + h160),
        "p2pkh_script": b"\x76\xa9\x14" + h160 + b"\x88\xac",
        "p2pk_script": bytes([len(pubkey)]) + pubkey + b"\xac",
        "wif": wif,
    }


def make_scripts():
    """Fixed deterministic keys and scripts covering all Core address types."""
    miner = derive_key("miner", compressed=True)
    p2pkh = derive_key("p2pkh", compressed=True)
    p2sh_key = derive_key("p2sh", compressed=True)
    p2sh_redeem = p2sh_key["p2pk_script"]
    p2sh_hash = hash160(p2sh_redeem)
    p2sh_script = b"\xa9\x14" + p2sh_hash + b"\x87"
    p2sh_address = b58check(b"\x13" + p2sh_hash)
    p2pk_comp = derive_key("p2pk_compressed", compressed=True)
    p2pk_uncomp = derive_key("p2pk_uncompressed", compressed=False)
    return {
        "miner": {
            "kind": "p2pkh",
            "address": miner["p2pkh_address"],
            "script": miner["p2pkh_script"],
            "wif": miner["wif"],
        },
        "p2pkh": {
            "kind": "p2pkh",
            "address": p2pkh["p2pkh_address"],
            "script": p2pkh["p2pkh_script"],
            "wif": p2pkh["wif"],
        },
        "p2sh": {
            "kind": "p2sh",
            "address": p2sh_address,
            "script": p2sh_script,
            "redeem_script": p2sh_redeem,
            "wif": p2sh_key["wif"],
        },
        "p2pk_compressed": {
            "kind": "p2pk_compressed",
            "address": p2pk_comp["p2pkh_address"],
            "script": p2pk_comp["p2pk_script"],
            "wif": p2pk_comp["wif"],
        },
        "p2pk_uncompressed": {
            "kind": "p2pk_uncompressed",
            "address": p2pk_uncomp["p2pkh_address"],
            "script": p2pk_uncomp["p2pk_script"],
            "wif": p2pk_uncomp["wif"],
        },
        "op_true": {
            "kind": "nonstandard_op_true",
            "address": None,
            "script": b"\x51",
            "wif": None,
        },
    }


def read_compact(buf, pos):
    first = buf[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    if first == 0xFD:
        return struct.unpack_from("<H", buf, pos)[0], pos + 2
    if first == 0xFE:
        return struct.unpack_from("<I", buf, pos)[0], pos + 4
    return struct.unpack_from("<Q", buf, pos)[0], pos + 8


def replace_outputs(raw_hex, outputs):
    """Replaces the vout vector of a transaction returned by createrawtransaction with
    explicit `(duffs, script_bytes)` outputs, keeping version, inputs, and locktime intact."""
    buf = bytes.fromhex(raw_hex)
    pos = 4  # nVersion
    vin_count, pos = read_compact(buf, pos)
    for _ in range(vin_count):
        pos += 36  # prevout hash + n
        script_len, pos = read_compact(buf, pos)
        pos += script_len + 4  # scriptSig + nSequence
    vout_start = pos
    vout_count, pos = read_compact(buf, pos)
    for _ in range(vout_count):
        pos += 8  # nValue
        script_len, pos = read_compact(buf, pos)
        pos += script_len
    vout_end = pos
    encoded_outputs = p2a.compact(len(outputs)) + b"".join(
        struct.pack("<q", value) + p2a.compact(len(script)) + script for value, script in outputs
    )
    return (buf[:vout_start] + encoded_outputs + buf[vout_end:]).hex()


def wait_for(check, description):
    end = time.monotonic() + 180
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for {description}")


def free_ports():
    for port in random.sample(range(12000, 32766, 2), 10383):
        with contextlib.ExitStack() as stack:
            try:
                for number in (port, port + 1):
                    sock = stack.enter_context(socket.socket())
                    sock.bind(("127.0.0.1", number))
                return port
            except OSError:
                pass
    raise RuntimeError("no free pair of ports below 32768")


def check_dashd_version(binary, work_dir):
    probe_dir = work_dir / "version-probe"
    probe_dir.mkdir(mode=0o700, exist_ok=True)
    proc = subprocess.run(
        [str(binary), f"-datadir={probe_dir}", "-version"],
        capture_output=True,
        text=True,
        check=True,
    )
    first_line = proc.stdout.splitlines()[0].strip() if proc.stdout else ""
    if first_line != EXPECTED_VERSION:
        raise SystemExit(
            f"dashd version mismatch: got {first_line!r}, expected {EXPECTED_VERSION!r}"
        )
    return first_line


def normalized_args(n):
    out = []
    for arg in n.args[1:]:
        if arg.startswith(("-datadir=", "-rpc")):
            continue
        arg = arg.replace(f"-port={n.port}", "-port=<p2p-port>").replace(
            f"-bind=127.0.0.1:{n.port}", "-bind=127.0.0.1:<p2p-port>"
        )
        out.append(arg)
    return out


@contextlib.contextmanager
def start_node(name):
    p2a.PORT_BASE = free_ports()
    instance = p2a.Node.__new__(p2a.Node)
    try:
        instance.__init__(name, 0, p2a.SIM_START, extra=FLAGS)
        logpath = pathlib.Path(instance.rpc("getrpcinfo")["logpath"]).resolve()
        if instance.proc.poll() is not None or not logpath.is_relative_to(instance.dir.resolve()):
            raise RuntimeError(f"{name}: the node answering on port {instance.rpc_port} is not this capture's")
        subversion = instance.rpc("getnetworkinfo")["subversion"]
        if subversion != EXPECTED_SUBVERSION:
            raise RuntimeError(
                f"capture requires {EXPECTED_SUBVERSION}, got {subversion}"
            )
        yield instance
    except BaseException:
        if hasattr(instance, "proc"):
            instance.proc.kill()
            instance.proc.wait()
            instance.stderr.close()
        elif hasattr(instance, "stderr"):
            instance.stderr.close()
        raise
    stop_cleanly(instance)


def stop_cleanly(n):
    try:
        n.rpc("stop")
        code = n.proc.wait(timeout=600)
    except BaseException:
        n.proc.kill()
        n.proc.wait()
        raise
    finally:
        n.stderr.close()
    if code != 0:
        raise RuntimeError(f"dashd exited {code} after stop; its index DBs are not dumped")


def sync_indexes(n):
    height = n.rpc("getblockcount")
    wait_for(
        lambda: all(
            v["synced"] and v["best_block_height"] == height
            for v in n.rpc("getindexinfo").values()
        ),
        f"indexes synced to height {height}",
    )


def mine_to_descriptor(n, descriptor, mocktime):
    n.rpc("setmocktime", mocktime)
    h = n.rpc("generatetodescriptor", 1, descriptor)[0]
    sync_indexes(n)
    return h


def mine_block_with_txs(n, descriptor, txs, mocktime):
    n.rpc("setmocktime", mocktime)
    h = n.rpc("generateblock", descriptor, txs)["hash"]
    sync_indexes(n)
    return h


def duffs_from_rpc(value):
    from decimal import Decimal

    return int(Decimal(str(value)) * 100_000_000)


def dump_db(rowdump_bin, db_dir, copy_dir):
    shutil.copytree(db_dir, copy_dir)
    proc = subprocess.run(
        [str(rowdump_bin), str(copy_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"rowdump failed on {db_dir} (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    rows = json.loads(proc.stdout)
    unknown = [row["key"] for row in rows if row["key"][:2] not in KEEP_PREFIXES and row["key"] not in META_KEYS]
    if unknown:
        raise RuntimeError(f"{db_dir}: keys that are neither index rows nor BaseIndex metadata: {unknown}")
    return [row for row in rows if row["key"][:2] in KEEP_PREFIXES]


def capture(binary, rowdump_bin, scratch):
    with tempfile.TemporaryDirectory(prefix="run-", dir=scratch) as work_str:
        work = pathlib.Path(work_str)
        work.chmod(0o700)
        version_line = check_dashd_version(binary, work)
        p2a.DASHD = str(binary)
        p2a.ROOT = work / "nodes"
        p2a.ROOT.mkdir(mode=0o700)

        scripts = make_scripts()
        node_dir = None
        producer = None
        rpc_data = {}

        with start_node("index-rows") as n:
            node_dir = n.dir
            netinfo = n.rpc("getnetworkinfo")
            producer = {
                "args": normalized_args(n),
                "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "mocktime": p2a.SIM_START,
                "subversion": netinfo["subversion"],
                "version": version_line,
            }

            # 1. Mine block 1 to miner (P2PKH), then 100 blocks to raw(51) (OP_TRUE, type 0)
            # so block 1's coinbase is mature without filling addressindex with coinbase rows.
            cb1_block = mine_to_descriptor(
                n, f"addr({scripts['miner']['address']})", p2a.SIM_START + 1
            )
            for height in range(2, 102):
                mine_to_descriptor(n, "raw(51)", p2a.SIM_START + height)

            cb1_txid = n.rpc("getblock", cb1_block)["tx"][0]
            cb1_tx = n.rpc("getrawtransaction", cb1_txid, True)
            cb1_amount = duffs_from_rpc(cb1_tx["vout"][0]["value"])
            cb1_script = cb1_tx["vout"][0]["scriptPubKey"]["hex"]

            # 2. Funding transaction: spends block 1 coinbase and pays one output to each of:
            #    P2PKH, P2SH, compressed P2PK, uncompressed P2PK, and non-standard OP_TRUE,
            #    plus change back to miner.
            fund_outputs = [
                (1_000_000_000, scripts["p2pkh"]["script"]),  # 10 DASH
                (2_000_000_000, scripts["p2sh"]["script"]),  # 20 DASH
                (3_000_000_000, scripts["p2pk_compressed"]["script"]),  # 30 DASH
                (4_000_000_000, scripts["p2pk_uncompressed"]["script"]),  # 40 DASH
                (5_000_000_000, scripts["op_true"]["script"]),  # 50 DASH (type 0)
            ]
            fund_fee = 100_000
            fund_change = cb1_amount - sum(v for v, _ in fund_outputs) - fund_fee
            fund_outputs.append((fund_change, scripts["miner"]["script"]))

            fund_skeleton = n.rpc(
                "createrawtransaction",
                [{"txid": cb1_txid, "vout": 0}],
                [{scripts["miner"]["address"]: 1}],
            )
            fund_unsigned = replace_outputs(fund_skeleton, fund_outputs)
            fund_signed = n.rpc(
                "signrawtransactionwithkey",
                fund_unsigned,
                [scripts["miner"]["wif"]],
                [
                    {
                        "txid": cb1_txid,
                        "vout": 0,
                        "scriptPubKey": cb1_script,
                        "amount": cb1_tx["vout"][0]["value"],
                    }
                ],
            )
            if not fund_signed["complete"]:
                raise RuntimeError(f"funding tx signature incomplete: {fund_signed}")

            # 3. Mine the funding transaction at height 102.
            fund_block = mine_block_with_txs(
                n, "raw(51)", [fund_signed["hex"]], p2a.SIM_START + 102
            )
            fund_txid = n.rpc("getblock", fund_block)["tx"][1]

            # 4. Spending transaction: spends all five typed/type-0 outputs of fund_tx and
            #    creates unspent outputs for each of the four typed scripts plus miner change.
            spend_inputs = [{"txid": fund_txid, "vout": i} for i in range(5)]
            spend_in_total = sum(v for v, _ in fund_outputs[:5])
            spend_outputs = [
                (500_000_000, scripts["p2pkh"]["script"]),  # 5 DASH
                (1_500_000_000, scripts["p2sh"]["script"]),  # 15 DASH
                (2_500_000_000, scripts["p2pk_compressed"]["script"]),  # 25 DASH
                (3_500_000_000, scripts["p2pk_uncompressed"]["script"]),  # 35 DASH
            ]
            spend_fee = 100_000
            spend_change = spend_in_total - sum(v for v, _ in spend_outputs) - spend_fee
            spend_outputs.append((spend_change, scripts["miner"]["script"]))

            spend_skeleton = n.rpc(
                "createrawtransaction",
                spend_inputs,
                [{scripts["miner"]["address"]: 1}],
            )
            spend_unsigned = replace_outputs(spend_skeleton, spend_outputs)
            spend_prevtxs = [
                {
                    "txid": fund_txid,
                    "vout": 0,
                    "scriptPubKey": scripts["p2pkh"]["script"].hex(),
                    "amount": fund_outputs[0][0] / 100_000_000,
                },
                {
                    "txid": fund_txid,
                    "vout": 1,
                    "scriptPubKey": scripts["p2sh"]["script"].hex(),
                    "redeemScript": scripts["p2sh"]["redeem_script"].hex(),
                    "amount": fund_outputs[1][0] / 100_000_000,
                },
                {
                    "txid": fund_txid,
                    "vout": 2,
                    "scriptPubKey": scripts["p2pk_compressed"]["script"].hex(),
                    "amount": fund_outputs[2][0] / 100_000_000,
                },
                {
                    "txid": fund_txid,
                    "vout": 3,
                    "scriptPubKey": scripts["p2pk_uncompressed"]["script"].hex(),
                    "amount": fund_outputs[3][0] / 100_000_000,
                },
                {
                    "txid": fund_txid,
                    "vout": 4,
                    "scriptPubKey": scripts["op_true"]["script"].hex(),
                    "amount": fund_outputs[4][0] / 100_000_000,
                },
            ]
            spend_signed = n.rpc(
                "signrawtransactionwithkey",
                spend_unsigned,
                [
                    scripts["p2pkh"]["wif"],
                    scripts["p2sh"]["wif"],
                    scripts["p2pk_compressed"]["wif"],
                    scripts["p2pk_uncompressed"]["wif"],
                ],
                spend_prevtxs,
            )
            if not spend_signed["complete"]:
                raise RuntimeError(f"spending tx signature incomplete: {spend_signed}")

            # 5. Mine spend_tx at height 103, plus four more blocks so multiple timestamp rows
            #    exist (heights 106 and 107 share a timestamp to exercise same-time hash ordering).
            spend_block = mine_block_with_txs(
                n, "raw(51)", [spend_signed["hex"]], p2a.SIM_START + 103
            )
            spend_txid = n.rpc("getblock", spend_block)["tx"][1]
            mine_to_descriptor(n, "raw(51)", p2a.SIM_START + 104)
            mine_to_descriptor(n, "raw(51)", p2a.SIM_START + 105)
            mine_to_descriptor(n, "raw(51)", p2a.SIM_START + 106)
            mine_to_descriptor(n, "raw(51)", p2a.SIM_START + 106)

            sync_indexes(n)

            # Record RPC answers for every tracked address.
            addresses_rpc = {}
            for label in ("miner", "p2pkh", "p2sh", "p2pk_compressed", "p2pk_uncompressed"):
                addr = scripts[label]["address"]
                query = {"addresses": [addr]}
                addresses_rpc[label] = {
                    "address": addr,
                    "script_kind": scripts[label]["kind"],
                    "getaddressbalance": n.rpc("getaddressbalance", query),
                    "getaddressdeltas": n.rpc("getaddressdeltas", query),
                    "getaddresstxids": n.rpc("getaddresstxids", query),
                    "getaddressutxos": n.rpc("getaddressutxos", query),
                    "validateaddress": n.rpc("validateaddress", addr),
                }

            # Record getspentinfo for every spent outpoint, plus getrawtransaction for each
            # spent output's own transaction (and spend_tx).
            spent_outpoints = [(cb1_txid, 0)] + [(fund_txid, i) for i in range(5)]
            spentinfo_rpc = {}
            for txid, vout in spent_outpoints:
                spentinfo_rpc[f"{txid}:{vout}"] = {
                    "txid": txid,
                    "index": vout,
                    "result": n.rpc("getspentinfo", {"txid": txid, "index": vout}),
                }
            rawtxs_rpc = {
                txid: n.rpc("getrawtransaction", txid, True)
                for txid in (cb1_txid, fund_txid, spend_txid)
            }

            # Record getblockhashes over the chain's block times and getblockheader for each.
            low_time = p2a.SIM_START + 1
            high_time = p2a.SIM_START + 106
            blockhashes = n.rpc("getblockhashes", high_time, low_time)
            blockheaders = {h: n.rpc("getblockheader", h) for h in blockhashes}

            rpc_data = {
                "addresses": addresses_rpc,
                "blockheaders": blockheaders,
                "getblockhashes": {
                    "high": high_time,
                    "low": low_time,
                    "hashes": blockhashes,
                },
                "rawtransactions": rawtxs_rpc,
                "spentinfo": spentinfo_rpc,
            }

        # Node is cleanly stopped here. Dump stopped copies of the three index DBs.
        indexes_dir = node_dir / "regtest/indexes"
        dump_copies = work / "db-copies"
        dump_copies.mkdir(mode=0o700)
        rows = {
            name: dump_db(rowdump_bin, indexes_dir / name, dump_copies / name)
            for name in ("addressindex", "spentindex", "timestampindex")
        }

        return {
            "producer": producer,
            "rows": rows,
            "rpc": rpc_data,
        }


def render_json(doc):
    return json.dumps(doc, sort_keys=True, indent=2, allow_nan=False) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dashd",
        type=pathlib.Path,
        required=True,
        help="path to release dashd v24.0.7 binary",
    )
    parser.add_argument(
        "--scratch",
        type=pathlib.Path,
        required=True,
        help="scratch directory for datadirs and temporary copies (mode 0700)",
    )
    parser.add_argument(
        "--rowdump",
        type=pathlib.Path,
        default=DEFAULT_ROWDUMP,
        help="path to built rowdump binary",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="re-capture and compare byte-for-byte against committed fixture",
    )
    args = parser.parse_args()

    binary = args.dashd.resolve()
    if not binary.is_file():
        raise SystemExit(f"dashd binary not found: {binary}")
    rowdump_bin = args.rowdump.resolve()
    if not rowdump_bin.is_file():
        raise SystemExit(f"rowdump binary not found: {rowdump_bin}")

    scratch = args.scratch.resolve()
    scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
    scratch.chmod(0o700)

    doc = capture(binary, rowdump_bin, scratch)
    rendered = render_json(doc)

    if args.check:
        if not FIXTURE_FILE.is_file():
            print(f"missing committed fixture: {FIXTURE_FILE}", file=sys.stderr)
            raise SystemExit(1)
        expected = FIXTURE_FILE.read_text()
        if rendered != expected:
            diff = "".join(
                difflib.unified_diff(
                    expected.splitlines(True),
                    rendered.splitlines(True),
                    fromfile=str(FIXTURE_FILE),
                    tofile="recaptured",
                )
            )
            print(diff, end="")
            raise SystemExit(1)
        print(
            f"--check PASS: {FIXTURE_FILE} reproduced byte-for-byte ({len(rendered)} bytes)",
            flush=True,
        )
        return

    FIXTURE_FILE.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE_FILE.write_text(rendered)
    counts = {
        "a": sum(1 for r in doc["rows"]["addressindex"] if r["key"].startswith("61")),
        "u": sum(1 for r in doc["rows"]["addressindex"] if r["key"].startswith("75")),
        "p": sum(1 for r in doc["rows"]["spentindex"] if r["key"].startswith("70")),
        "s": sum(1 for r in doc["rows"]["timestampindex"] if r["key"].startswith("73")),
    }
    print(
        f"wrote {FIXTURE_FILE} ({len(rendered)} bytes; rows: a={counts['a']}, u={counts['u']}, "
        f"p={counts['p']}, s={counts['s']})",
        flush=True,
    )


if __name__ == "__main__":
    main()
