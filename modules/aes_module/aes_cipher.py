"""
High-level block cipher API used by the rest of the suite.

AESCipher     -> production path: AES-GCM (authenticated encryption, pycryptodome).
AESCBCScratch -> from-scratch AES-CBC + HMAC-SHA256 (encrypt-then-MAC) for the report/demo.
"""
import hashlib
import hmac
import os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from . import modes

NONCE_LEN, TAG_LEN = 12, 16


class AESCipher:
    """AES-GCM. Output format: nonce(12) || tag(16) || ciphertext."""

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16, 24 or 32 bytes")
        self.key = key

    @classmethod
    def generate(cls, bits: int = 256) -> "AESCipher":
        return cls(get_random_bytes(bits // 8))

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=get_random_bytes(NONCE_LEN))  # fresh nonce per message
        cipher.update(aad)
        ct, tag = cipher.encrypt_and_digest(plaintext)
        return cipher.nonce + tag + ct

    def decrypt(self, blob: bytes, aad: bytes = b"") -> bytes:
        if len(blob) < NONCE_LEN + TAG_LEN:
            raise ValueError("ciphertext too short")
        nonce, tag, ct = blob[:NONCE_LEN], blob[NONCE_LEN:NONCE_LEN + TAG_LEN], blob[NONCE_LEN + TAG_LEN:]
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ct, tag)  # raises ValueError if tampered


class AESCBCScratch:
    """From-scratch AES-CBC + HMAC. Output: iv || ct || mac(32). Independent enc/mac keys derived from master key."""

    def __init__(self, key: bytes):
        self.enc_key = key
        self.mac_key = hashlib.sha256(b"mac|" + key).digest()

    def encrypt(self, plaintext: bytes) -> bytes:
        body = modes.cbc_encrypt(self.enc_key, plaintext)
        return body + hmac.new(self.mac_key, body, hashlib.sha256).digest()

    def decrypt(self, blob: bytes) -> bytes:
        body, mac = blob[:-32], blob[-32:]
        if not hmac.compare_digest(mac, hmac.new(self.mac_key, body, hashlib.sha256).digest()):
            raise ValueError("MAC verification failed")
        return modes.cbc_decrypt(self.enc_key, body)
