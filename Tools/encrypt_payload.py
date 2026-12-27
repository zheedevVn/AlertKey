#!/usr/bin/env python3
"""
Mã hóa file JSON (offsets/config) bằng AES-256-CBC + HMAC-SHA256
tương thích 100% với ak_aes256_decrypt_raw() trong AlertKey.
"""
import base64
import hashlib
import hmac
import os
import subprocess
import sys

def encrypt_payload(plain_bytes: bytes, key32: bytes) -> str:
    iv = os.urandom(16)
    proc = subprocess.run(
        [
            "openssl", "enc", "-aes-256-cbc", "-nosalt",
            "-K", key32.hex(),
            "-iv", iv.hex(),
        ],
        input=plain_bytes,
        capture_output=True,
        check=True,
    )
    ct = proc.stdout
    mac = hmac.new(key32, iv + ct, hashlib.sha256).digest()
    return base64.b64encode(iv + mac + ct).decode("ascii")

if __name__ == "__main__":
    sample = b'{"offsets":{"feature_a":"0x104A2B0","feature_b":"0x108C410"},"vip":true}'
    if len(sys.argv) > 1:
        with open(sys.argv[1], "rb") as f:
            sample = f.read()

    key32 = os.urandom(32)
    b64 = encrypt_payload(sample, key32)
    print("DECRYPT_KEY (cho verify.php):", key32.hex())
    print("encryptedPayloadBase64 (cho app/dylib):", b64)
