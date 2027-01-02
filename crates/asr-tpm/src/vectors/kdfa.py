# SPDX-FileCopyrightText: 2026 UCS Labs Limited
# SPDX-License-Identifier: MIT
"""Known answers for the TPM's KDFa with SHA-384, made with Python's hmac: python3 kdfa.py > kdfa.txt"""
import hashlib
import hmac
import struct


def kdfa(key, label, u, v, length):
    out = b""
    for i in range(1, length // 48 + 2):
        message = struct.pack(">I", i) + label + b"\0" + u + v + struct.pack(">I", length * 8)
        out += hmac.new(key, message, hashlib.sha384).digest()
    return out[:length]


print("# made by kdfa.py: key 07 * 96, label XOR, contexts 01 * 48 and 02 * 48. Length, then bytes")
for n in (1, 32, 48, 130):
    print(n, kdfa(b"\x07" * 96, b"XOR", b"\x01" * 48, b"\x02" * 48, n).hex())
