"""Recorder keys (plan §3.1): ECDSA keys derived from the seed, and operator BLS keys from `testkit-keys`.

ECDSA: sk = int(SHA-256("bl875/ecdsa/v1" || seed || role || index as 4 big-endian bytes)) mod n, with a counter
appended and the hash retried while that is 0. WIFs are regtest (version 239), compressed. Addresses come from
the functional-test framework's ECKey (`address_of`), so this module imports nothing outside the standard
library until then.
"""
import hashlib
import json
import os
import subprocess

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ECDSA_DOMAIN = b"bl875/ecdsa/v1"
PLATFORM_DOMAIN = b"bl875/platform/v1"
ROLES = ("owner", "voting", "payout", "collateral", "oppayout", "pool", "small", "credit")
TESTNET_WIF_VERSION = 239
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def seed_from_label(label):
    return hashlib.sha256(label.encode()).digest()


def ecdsa_secret(seed, role, index):
    if role not in ROLES:
        raise ValueError(f"unknown key role {role!r}")
    msg = ECDSA_DOMAIN + seed + role.encode() + index.to_bytes(4, "big")
    counter = 0
    while True:
        sk = int.from_bytes(hashlib.sha256(msg + (counter.to_bytes(4, "big") if counter else b"")).digest(),
                            "big") % SECP256K1_N
        if sk:
            return sk
        counter += 1


def platform_node_id(seed, index):
    """First 20 bytes of SHA-256("bl875/platform/v1" || seed || index), as hex."""
    return hashlib.sha256(PLATFORM_DOMAIN + seed + index.to_bytes(4, "big")).digest()[:20].hex()


def _b58check(payload):
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def b58check_decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    data = n.to_bytes((n.bit_length() + 7) // 8, "big")
    data = b"\0" * (len(s) - len(s.lstrip("1"))) + data
    payload, check = data[:-4], data[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != check:
        raise ValueError("bad base58 checksum")
    return payload


def wif(sk):
    return _b58check(bytes([TESTNET_WIF_VERSION]) + sk.to_bytes(32, "big") + b"\x01")


def secret_from_wif(w):
    payload = b58check_decode(w)
    if len(payload) != 34 or payload[0] != TESTNET_WIF_VERSION or payload[-1] != 1:
        raise ValueError("not a compressed regtest WIF")
    return int.from_bytes(payload[1:33], "big")


def address_of(sk):
    """Regtest P2PKH address of a secret, through the framework's ECKey (test_framework on sys.path)."""
    from test_framework.address import key_to_p2pkh
    from test_framework.key import ECKey
    key = ECKey()
    key.set(sk.to_bytes(32, "big"), True)
    return key_to_p2pkh(key.get_pubkey().get_bytes())


def ecdsa_entry(seed, role, index):
    sk = ecdsa_secret(seed, role, index)
    return {"wif": wif(sk), "address": address_of(sk)}


def write_seed_file(path, seed):
    """The seed as 64 hex digits in a 0600 file, for `testkit-keys --seed-file`."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(seed.hex() + "\n")


def parse_bls_rows(stdout, first, count):
    """[(sk, pk)] from `testkit-keys bls-derive` output; refuses rows out of order or not basic."""
    try:
        rows = [json.loads(line) for line in stdout.splitlines()]
        if [(r["index"], r["scheme"]) for r in rows] != [(first + i, "basic") for i in range(count)]:
            raise ValueError
        return [(r["sk"], r["pk"]) for r in rows]
    except (ValueError, KeyError, TypeError):
        raise RuntimeError("testkit-keys bls-derive printed unexpected rows (output withheld)") from None


def bls_derive(binary, seed_file, first, count, timeout=60):
    """Operator keys first..first+count-1. The seed goes by file path, never argv; errors withhold output."""
    cmd = [binary, "bls-derive", "--seed-file", seed_file, "--index", str(first), "--count", str(count)]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"testkit-keys bls-derive timed out after {timeout:.0f}s") from None
    if res.returncode != 0:
        raise RuntimeError(f"testkit-keys bls-derive exit {res.returncode} (output withheld)")
    return parse_bls_rows(res.stdout, first, count)
