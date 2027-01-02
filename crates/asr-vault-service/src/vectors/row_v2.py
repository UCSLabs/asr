# SPDX-FileCopyrightText: 2026 UCS Labs Limited
# SPDX-License-Identifier: MIT
"""The test vector of a key row of the vault, format ASRB version 2, made without ASR.

Python's hmac for HKDF, and the `cryptography` package (OpenSSL) for AES-256-GCM-SIV:
    python3 row_v2.py > row_v2.txt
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


def wrap(root: bytes, purpose: bytes, bound: bytes, key: bytes, salt: bytes) -> bytes:
    """ASRK version 2 (asr_crypto::key_wrap)."""
    header = b"ASRK\x02" + struct.pack(">HH", 0x0103, 0x0002)
    okm = hkdf(root, salt, label(b"symmetric-key-wrap/v1", header, purpose), 44)
    aad = label(b"symmetric-key-wrap/v1/aad", header, salt, purpose, bound)
    sealed = AESGCMSIV(okm[:32]).encrypt(okm[32:], key, aad)  # the key, then the tag
    return header + salt + sealed[-16:] + sealed[:-16]


root_number, root = 7, b"\x07" * 32
kind_number, kind_name = 3, b"box"
head = b"ASRB\x02" + struct.pack(">HI", kind_number, root_number)
print("# made by row_v2.py: the row, then the same one bound under the label vault-row/v2")
for row_label in (b"vault-row/v1", b"vault-row/v2"):
    bound = label(row_label, head, kind_name, b"tenant/1")
    print((head + wrap(root, b"example/vault-row/v1", bound, bytes(range(32)), b"\x22" * 32)).hex())
