"""Modes of operation + PKCS#7 padding built on the from-scratch AES core."""
import os
from . import aes_core

BLOCK = 16


def pkcs7_pad(data: bytes) -> bytes:
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK:
        raise ValueError("invalid padded length")
    n = data[-1]
    if n < 1 or n > BLOCK or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid padding")
    return data[:-n]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_encrypt(key: bytes, plaintext: bytes, iv: bytes = None) -> bytes:
    """Returns IV || ciphertext."""
    iv = iv or os.urandom(BLOCK)
    rk = aes_core.expand_key(key)
    data, prev, out = pkcs7_pad(plaintext), iv, []
    for i in range(0, len(data), BLOCK):
        prev = aes_core.encrypt_block(_xor(data[i:i + BLOCK], prev), rk)
        out.append(prev)
    return iv + b"".join(out)


def cbc_decrypt(key: bytes, blob: bytes) -> bytes:
    if len(blob) < 2 * BLOCK or len(blob) % BLOCK:
        raise ValueError("invalid ciphertext length")
    iv, ct = blob[:BLOCK], blob[BLOCK:]
    rk = aes_core.expand_key(key)
    prev, out = iv, []
    for i in range(0, len(ct), BLOCK):
        c = ct[i:i + BLOCK]
        out.append(_xor(aes_core.decrypt_block(c, rk), prev))
        prev = c
    return pkcs7_unpad(b"".join(out))


def ctr_crypt(key: bytes, data: bytes, nonce: bytes) -> bytes:
    """CTR keystream XOR (same function encrypts and decrypts). nonce: 8 bytes."""
    if len(nonce) != 8:
        raise ValueError("nonce must be 8 bytes")
    rk = aes_core.expand_key(key)
    out = bytearray()
    for i in range(0, len(data), BLOCK):
        ks = aes_core.encrypt_block(nonce + (i // BLOCK).to_bytes(8, "big"), rk)
        out += _xor(data[i:i + BLOCK], ks)
    return bytes(out)
