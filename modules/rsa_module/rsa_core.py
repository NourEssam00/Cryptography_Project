"""
RSA (PKCS#1 v2.2 / RFC 8017) implemented from scratch for educational purposes.
Includes Miller-Rabin primality testing, Extended Euclidean modular inverse,
CRT-accelerated private key operations, and RSAES-OAEP (SHA-256 + MGF1).

NOT constant-time against side-channel attacks -> use RSACipher (pycryptodome)
for production data protection.
"""
from dataclasses import dataclass
import hashlib
import hmac
import secrets
from typing import Tuple

_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
    127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199,
)


@dataclass(frozen=True)
class RSAPublicKey:
    """From-scratch RSA public key (n, e)."""
    n: int
    e: int

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True)
class RSAPrivateKey:
    """From-scratch RSA private key with optional CRT parameters."""
    n: int
    e: int
    d: int
    p: int | None = None
    q: int | None = None
    dp: int | None = None
    dq: int | None = None
    qinv: int | None = None

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e)


def gcd(a: int, b: int) -> int:
    """Greatest common divisor via Euclidean algorithm."""
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def egcd(a: int, b: int) -> Tuple[int, int, int]:
    """Iterative Extended Euclidean Algorithm returning (g, x, y) with a*x + b*y = g."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    if old_r < 0:
        return -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    """Modular multiplicative inverse of a modulo m."""
    if m <= 0:
        raise ValueError("modulus must be positive")
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("modular inverse does not exist")
    return x % m


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin probabilistic primality test with small-prime trial division."""
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Write n - 1 = d * 2^r with d odd
    d = n - 1
    r = 0
    while (d & 1) == 0:
        d >>= 1
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Generate a cryptographically random probable prime of exact bit length."""
    if bits < 16:
        raise ValueError("prime bit length must be at least 16")
    # Setting the top two bits ensures p*q has exact length (p_bits + q_bits).
    top_mask = (1 << (bits - 1)) | (1 << (bits - 2))
    while True:
        candidate = secrets.randbits(bits) | top_mask | 1
        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 2048, e: int = 65537) -> Tuple[RSAPublicKey, RSAPrivateKey]:
    """Generate an RSA keypair of the requested bit size from scratch."""
    if bits < 512:
        raise ValueError("RSA key size must be at least 512 bits")
    if e < 3 or (e & 1) == 0:
        raise ValueError("public exponent e must be an odd integer >= 3")

    p_bits = bits // 2
    q_bits = bits - p_bits
    min_diff = 1 << max(0, p_bits - 100)

    while True:
        p = generate_prime(p_bits)
        q = generate_prime(q_bits)
        if p == q or abs(p - q) <= min_diff:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = modinv(e, phi)
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = modinv(q, p)
        return (
            RSAPublicKey(n=n, e=e),
            RSAPrivateKey(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv),
        )


def encrypt_int(m: int, pub: RSAPublicKey) -> int:
    """Raw textbook RSA public-key operation: m^e mod n."""
    if not (0 <= m < pub.n):
        raise ValueError("plaintext integer out of range [0, n)")
    return pow(m, pub.e, pub.n)


def decrypt_int(c: int, priv: RSAPrivateKey) -> int:
    """Raw textbook RSA private-key operation, using CRT when available."""
    if not (0 <= c < priv.n):
        raise ValueError("ciphertext integer out of range [0, n)")
    if None not in (priv.p, priv.q, priv.dp, priv.dq, priv.qinv):
        m1 = pow(c, priv.dp, priv.p)
        m2 = pow(c, priv.dq, priv.q)
        h = (priv.qinv * (m1 - m2)) % priv.p
        return m2 + h * priv.q
    return pow(c, priv.d, priv.n)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def mgf1(seed: bytes, mask_len: int, hash_fn=hashlib.sha256) -> bytes:
    """RFC 8017 Mask Generation Function 1 (MGF1)."""
    if mask_len < 0:
        raise ValueError("mask_len must be non-negative")
    hlen = hash_fn().digest_size
    if mask_len > (1 << 32) * hlen:
        raise ValueError("mask too long")
    out = bytearray()
    counter = 0
    while len(out) < mask_len:
        out.extend(hash_fn(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:mask_len])


def oaep_encode(message: bytes, k: int, label: bytes = b"", hash_fn=hashlib.sha256) -> bytes:
    """Encode message with OAEP padding into a k-byte block (RFC 8017 Section 7.1.1)."""
    hlen = hash_fn().digest_size
    max_msg = k - 2 * hlen - 2
    if max_msg < 0:
        raise ValueError("modulus too short for OAEP with selected hash")
    if len(message) > max_msg:
        raise ValueError(f"message too long for RSA-OAEP (max {max_msg} bytes, got {len(message)})")

    lhash = hash_fn(label).digest()
    ps = b"\x00" * (max_msg - len(message))
    db = lhash + ps + b"\x01" + message
    seed = secrets.token_bytes(hlen)
    db_mask = mgf1(seed, k - hlen - 1, hash_fn)
    masked_db = _xor_bytes(db, db_mask)
    seed_mask = mgf1(masked_db, hlen, hash_fn)
    masked_seed = _xor_bytes(seed, seed_mask)
    return b"\x00" + masked_seed + masked_db


def oaep_decode(em: bytes, k: int, label: bytes = b"", hash_fn=hashlib.sha256) -> bytes:
    """Decode and verify an OAEP-padded k-byte block (RFC 8017 Section 7.1.2)."""
    hlen = hash_fn().digest_size
    if len(em) != k or k < 2 * hlen + 2:
        raise ValueError("OAEP decoding error")

    y = em[0]
    masked_seed = em[1:1 + hlen]
    masked_db = em[1 + hlen:]

    seed_mask = mgf1(masked_db, hlen, hash_fn)
    seed = _xor_bytes(masked_seed, seed_mask)
    db_mask = mgf1(seed, k - hlen - 1, hash_fn)
    db = _xor_bytes(masked_db, db_mask)

    lhash = hash_fn(label).digest()
    lhash_ok = hmac.compare_digest(lhash, db[:hlen])

    # Scan padding string without early exit to limit timing side channels.
    sep_index = -1
    bad_padding = False
    for idx in range(hlen, len(db)):
        b = db[idx]
        if sep_index == -1:
            if b == 0x01:
                sep_index = idx
            elif b != 0x00:
                bad_padding = True

    if y != 0 or not lhash_ok or bad_padding or sep_index == -1:
        raise ValueError("OAEP decoding error")
    return db[sep_index + 1:]


def encrypt_oaep(message: bytes, pub: RSAPublicKey, label: bytes = b"") -> bytes:
    """Encrypt message with from-scratch RSAES-OAEP-SHA256."""
    k = pub.byte_length
    em = oaep_encode(message, k, label)
    c_int = encrypt_int(int.from_bytes(em, "big"), pub)
    return c_int.to_bytes(k, "big")


def decrypt_oaep(ciphertext: bytes, priv: RSAPrivateKey, label: bytes = b"") -> bytes:
    """Decrypt ciphertext with from-scratch RSAES-OAEP-SHA256."""
    k = priv.byte_length
    if len(ciphertext) != k:
        raise ValueError("RSA decryption error")
    m_int = decrypt_int(int.from_bytes(ciphertext, "big"), priv)
    em = m_int.to_bytes(k, "big")
    return oaep_decode(em, k, label)
