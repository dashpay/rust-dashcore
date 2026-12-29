"""Prints the record bytes pinned in src/crypto/seal.rs, computed without this crate.

uv run --no-project --with pynacl==1.6.2 --with argon2-cffi==25.1.0 encrypted_records.py
"""

import struct

from argon2.low_level import Type, hash_secret_raw
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as encrypt

wallet_id = b"\x11" * 32
master_key = bytes(range(32))

salt, nonce = b"\x22" * 16, b"\x33" * 24
header = b"KWMK\x01\x01" + struct.pack("<III", 64, 1, 1) + salt
wrapping_key = hash_secret_raw(
    b"correct horse\0battery", salt, time_cost=1, memory_cost=64, parallelism=1,
    hash_len=32, type=Type.ID, version=0x13,
)
data = b"key-wallet/mk/v1" + header + wallet_id
print((header + nonce + encrypt(master_key, data, nonce, wrapping_key)).hex())

nonce = b"\x55" * 24
header = b"KWSR\x01\x02\0\0" + b"\x44" * 32
data = b"key-wallet/sr/v1" + header + wallet_id
print((header + nonce + encrypt(b"a secret", data, nonce, master_key)).hex())
