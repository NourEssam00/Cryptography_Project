"""
From-scratch HMAC-SHA256 (RFC 2104) and PBKDF2-HMAC-SHA256 (RFC 8018).

Built on top of the team's pure-Python SHA-256 (modules.hashing_module.sha256_core)
so the whole password-hashing pipeline can be shown step by step in the report.

This path is for education and cross-checking only: pure Python is far too slow
to run the iteration counts a real system needs (600,000+). The production path
in authentication.py uses hashlib.pbkdf2_hmac, and the tests check that both
paths give byte-identical results.
"""

from modules.hashing_module.sha256_core import sha256

BLOCK_SIZE = 64      # SHA-256 block size in bytes
DIGEST_SIZE = 32     # SHA-256 output size in bytes

_IPAD = bytes([0x36] * BLOCK_SIZE)
_OPAD = bytes([0x5C] * BLOCK_SIZE)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """HMAC(K, m) = H((K' xor opad) || H((K' xor ipad) || m))."""
    if not isinstance(key, bytes) or not isinstance(message, bytes):
        raise TypeError("key and message must be bytes")

    # Keys longer than one block are hashed first, then everything is zero-padded.
    if len(key) > BLOCK_SIZE:
        key = sha256(key)
    key = key.ljust(BLOCK_SIZE, b"\x00")

    inner = sha256(_xor(key, _IPAD) + message)
    return sha256(_xor(key, _OPAD) + inner)


def pbkdf2_hmac_sha256(password: bytes, salt: bytes, iterations: int, dklen: int = DIGEST_SIZE) -> bytes:
    """
    PBKDF2 (RFC 8018, section 5.2) with HMAC-SHA256 as the PRF.

    DK = T1 || T2 || ... (truncated to dklen)
    Ti = U1 xor U2 xor ... xor Uc
    U1 = PRF(P, S || INT(i)),  Uj = PRF(P, Uj-1)
    """
    if not isinstance(password, bytes) or not isinstance(salt, bytes):
        raise TypeError("password and salt must be bytes")
    if not isinstance(iterations, int) or iterations < 1:
        raise ValueError("iterations must be a positive integer")
    if not isinstance(dklen, int) or dklen < 1:
        raise ValueError("dklen must be a positive integer")

    blocks_needed = -(-dklen // DIGEST_SIZE)  # ceiling division
    derived = b""

    for block_index in range(1, blocks_needed + 1):
        u = hmac_sha256(password, salt + block_index.to_bytes(4, "big"))
        t = bytearray(u)
        for _ in range(iterations - 1):
            u = hmac_sha256(password, u)
            for i in range(DIGEST_SIZE):
                t[i] ^= u[i]
        derived += bytes(t)

    return derived[:dklen]
