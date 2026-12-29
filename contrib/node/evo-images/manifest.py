"""recording.json and per-cut manifest.json (plan §5, §9 Q-1/Q-2, §11), and the block-stream helpers.

Output layout, the same as test-vectors/evo-v24/:
    rec-N/recording.json  rec-N/blocks.dat.zst  <cut>/manifest.json  <cut>/keys.json
blocks.dat holds blocks 1..Tmax in -loadblock framing: the network magic, the size (4 bytes LE), the block.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import tomllib

RECORDING_FORMAT = "bl875-evo-recording/1"
IMAGE_FORMAT = "bl875-evo-image/1"
CUT_NAMES = ("S5a", "S5", "S4", "S3", "S3is")
HERE = os.path.dirname(os.path.abspath(__file__))


def load_cuts(path=os.path.join(HERE, "cuts.toml")):
    with open(path, "rb") as f:
        return tomllib.load(f)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    with open(path, "rb") as f:
        return sha256_bytes(f.read())


def plain(obj):
    """An RPC result as JSON-native data: the framework's Decimals become floats, so a value read back from a
    written file and the same value from a live RPC compare equal."""
    return json.loads(json.dumps(obj, default=float))


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def write_json(path, obj):
    with open(path, "w", encoding="utf8") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")


# --- block stream ------------------------------------------------------------------------------------------

def frame(magic_hex, raw):
    return bytes.fromhex(magic_hex) + struct.pack("<I", len(raw)) + raw


def split_records(data, magic_hex):
    """[block bytes] of a framed stream; refuses a wrong magic or a truncated record."""
    magic = bytes.fromhex(magic_hex)
    out, pos = [], 0
    while pos < len(data):
        if data[pos:pos + 4] != magic or pos + 8 > len(data):
            raise ValueError(f"bad record header at offset {pos}")
        size = struct.unpack("<I", data[pos + 4:pos + 8])[0]
        if pos + 8 + size > len(data):
            raise ValueError(f"truncated record at offset {pos}")
        out.append(data[pos + 8:pos + 8 + size])
        pos += 8 + size
    return out


def header_time(block):
    """nTime of a serialized block (header: version, prev hash, merkle root, time)."""
    return struct.unpack_from("<I", block, 68)[0]


def prefix_bytes(records, magic_hex, count):
    if count > len(records):
        raise ValueError(f"prefix {count} > {len(records)} records")
    return b"".join(frame(magic_hex, r) for r in records[:count])


def zstd_compress(raw_path, zst_path):
    subprocess.run(["zstd", "-19", "-q", "-f", raw_path, "-o", zst_path], check=True)


def zstd_decompress(zst_path):
    return subprocess.run(["zstd", "-d", "-q", "-c", zst_path], check=True, capture_output=True).stdout


# --- normalized RPC state ----------------------------------------------------------------------------------

def protx_digest(entries):
    """sha256 of `protx list registered|valid true` without the per-node parts (the wallet view and the
    confirmation count, which depends on the node's tip), sorted by proTxHash."""
    norm = sorted(({k: v for k, v in e.items() if k not in ("wallet", "metaInfo", "confirmations")}
                   for e in entries), key=lambda e: e["proTxHash"])
    return sha256_bytes(canonical_json(norm).encode())


DIP3_ENFORCED = re.compile(r"DIP3 is enforced now\. nHeight=(\d+)")


def dip3_enforcement_from_log(text):
    """The height in a debug.log's one `DIP3 is enforced now. nHeight=<h>` line (evo/deterministicmns.cpp:778,
    §11 OD-CP-305); Core has no RPC for DIP0003EnforcementHeight."""
    found = DIP3_ENFORCED.findall(text)
    if len(found) != 1:
        raise ValueError(f"{len(found)} 'DIP3 is enforced now' lines in debug.log, want 1")
    return int(found[0])


def era_from_deployments(deps, testdummy_vbparams, dip3_enforcement):
    """§11's era object from `getdeploymentinfo <hash(T)>`'s deployments, the DIP3 enforcement height from the
    node's debug.log and the recorded -vbparams value ("testdummy:<start>:<timeout>"). A fork not active at T
    is null."""
    def height(name):
        d = deps[name]
        return d["height"] if d.get("active") and "height" in d else None
    name, start, timeout = testdummy_vbparams.split(":")
    if name != "testdummy":
        raise ValueError(f"-vbparams is for {name}, not testdummy")
    return {"dip3_enforcement": dip3_enforcement, "v20": height("v20"), "mn_rr": height("mn_rr"),
            "v24_activation": height("v24"), "testdummy_start": int(start), "testdummy_timeout": int(timeout)}


def deployment_states(deps):
    """`expect.deployments`: testdummy is "never_active" when getdeploymentinfo leaves it out, as Core does for a
    NEVER_ACTIVE start (rpc/blockchain.cpp:1464; §11 OD-CP-304)."""
    out = {k: deps[k]["bip9"]["status"] for k in ("v24", "evo_shares")}
    out["testdummy"] = deps["testdummy"]["bip9"]["status"] if "testdummy" in deps else "never_active"
    return out


def pool_specs(pool_cfg):
    """(role, {count, value}) of the R6 pool's output groups, in funding order."""
    return (("pool", pool_cfg["large"]), ("pool", pool_cfg["xlarge"]), ("small", pool_cfg["small"]))


def session_args(image_args, session_only):
    return sorted(["-regtest"] + list(image_args) + list(session_only))


def _one_arg(args, key):
    found = [a.split("=", 1)[1] for a in args if a.startswith(f"-{key}=")]
    if len(found) != 1:
        raise ValueError(f"{len(found)} -{key} args")
    return found[0]


def spork_address(args):
    return _one_arg(args, "sporkaddr")


def vbparams_value(args):
    return _one_arg(args, "vbparams")


# --- documents ---------------------------------------------------------------------------------------------

RECORDING_KEYS = {
    "format", "recording", "dev", "started_utc", "ended_utc", "core", "recorder", "key_seed_label", "key_seed",
    "argv", "image_args", "recorder_sporks", "v24_signal_height", "cuts", "s5a", "unlocks", "locks", "blocks",
    "chainlocks_on_at", "ehf", "spork_defaults",
}
MANIFEST_KEYS = {
    "format", "cut", "recording", "recording_sha256", "dev", "recorder_commit", "dashd_sha256", "image_args",
    "session_args", "spork_address", "era", "v24_signal_height", "cuts", "tip", "blocks", "keys", "image_sporks",
    "expect", "final_state", "checks",
}
KEYS_KEYS = {"seed", "mns", "pool", "credit", "quorums"}


def schema_errors(doc, kind):
    """Missing or unexpected top-level keys and a wrong format/type, for recording/manifest/keys."""
    want = {"recording": RECORDING_KEYS, "manifest": MANIFEST_KEYS, "keys": KEYS_KEYS}[kind]
    errs = []
    if not isinstance(doc, dict):
        return [f"{kind}: not an object"]
    if missing := sorted(want - doc.keys()):
        errs.append(f"{kind}: missing {missing}")
    if extra := sorted(doc.keys() - want):
        errs.append(f"{kind}: unexpected {extra}")
    fmt = {"recording": RECORDING_FORMAT, "manifest": IMAGE_FORMAT}.get(kind)
    if fmt and doc.get("format") != fmt:
        errs.append(f"{kind}: format {doc.get('format')!r} != {fmt!r}")
    if kind != "keys" and not isinstance(doc.get("dev"), bool):
        errs.append(f"{kind}: dev is not a bool")
    if kind == "manifest":
        era = doc.get("era") or {}
        for k in ("dip3_enforcement", "v20", "mn_rr", "v24_activation", "testdummy_start", "testdummy_timeout"):
            v = era.get(k)
            if not (v is None and k == "v24_activation") and not (isinstance(v, int) and not isinstance(v, bool)):
                errs.append(f"manifest: era.{k} = {v!r} is not an integer")
    return errs


def build_manifest(cut, cfg, recording_doc, recording_sha256, keys_sha256, snap):
    """manifest.json for `cut` from cuts.toml (`cfg`), the recording document and the cut snapshot `snap`."""
    image_args = recording_doc["image_args"]
    sargs = session_args(image_args, cfg["args"]["session_only_args"])
    return {
        "format": IMAGE_FORMAT,
        "cut": cut,
        "recording": recording_doc["recording"],
        "recording_sha256": recording_sha256,
        "dev": recording_doc["dev"],
        "recorder_commit": recording_doc["recorder"]["commit"],
        "dashd_sha256": recording_doc["core"]["dashd_sha256"],
        "image_args": image_args,
        "session_args": sargs,
        "spork_address": spork_address(sargs),
        "era": era_from_deployments(snap["deployments"], vbparams_value(image_args), snap["dip3_enforcement"]),
        "v24_signal_height": recording_doc["v24_signal_height"],
        "cuts": recording_doc["cuts"],
        "tip": snap["tip"],
        "blocks": {"prefix_count": snap["tip"]["height"], "prefix_sha256": snap["prefix_sha256"]},
        "keys": {"file": "keys.json", "sha256": keys_sha256, "seed": recording_doc["key_seed"]},
        "image_sporks": dict(cfg["cuts"][cut]["sporks"]),
        "expect": snap["expect"],
        "final_state": snap["final_state"],
        "checks": [],
    }
