# SPDX-FileCopyrightText: 2026 UCS Labs Limited
# SPDX-License-Identifier: MIT
"""The test vector of the vault's sealed data, format version 2, made without ASR.

Python's hmac for HKDF, and the `cryptography` package (OpenSSL) for AES-256-GCM-SIV:
    python3 data_v2.py > data_v2.txt
"""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV


def label(purpose: bytes, *parts: bytes) -> bytes:
    return b"".join(struct.pack(">H", len(p)) + p for p in (b"ucslabs-asr/v1", purpose, *parts))


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha384).digest()
    out, block, n = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([n]), hashlib.sha384).digest()
        out, n = out + block, n + 1
    return out[:length]


header = b"ASRD\x02" + struct.pack(">HH", 0x0103, 0x0002)
key, salt, purpose, data = b"\x11" * 32, b"\x22" * 32, b"example/data/v1", bytes(range(54))
okm = hkdf(key, salt, label(b"vault-data/v1", header, purpose), 44)
aad = label(b"vault-data/v1/aad", header, salt, purpose, b"row 7")
sealed = AESGCMSIV(okm[:32]).encrypt(okm[32:], data, aad)  # the data, then the tag
print("# made by data_v2.py")
line = (header + salt + sealed[-16:] + sealed[:-16]).hex()
print("\n".join(line[i:i + 96] for i in range(0, len(line), 96)))
