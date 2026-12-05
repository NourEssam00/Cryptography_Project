"""
AES (FIPS-197) implemented from scratch for educational purposes.
Supports 128/192/256-bit keys. State is a 16-byte list in column-major order
(index = row + 4*col), which matches the input byte order directly.

NOT constant-time -> use AESCipher (library, GCM) for real data protection.
"""
from typing import List


def _xtime(a: int) -> int:
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _gmul(a: int, b: int) -> int:
    """Multiply in GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sboxes():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)      # p *= 3
        q ^= (q << 1) & 0xFF; q ^= (q << 2) & 0xFF; q ^= (q << 4) & 0xFF  # q /= 3
        if q & 0x80:
            q ^= 0x09
        x = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4)
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, inv


SBOX, INV_SBOX = _build_sboxes()


def expand_key(key: bytes) -> List[List[int]]:
    """Return list of (Nr+1) round keys, each 16 bytes."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1][:]
        if i % nk == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def _add_round_key(s, rk):
    return [a ^ b for a, b in zip(s, rk)]


def _sub_bytes(s, box):
    return [box[b] for b in s]


def _shift_rows(s):
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[r + 4 * c] = s[r + 4 * ((c + r) % 4)]
    return out


def _inv_shift_rows(s):
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[r + 4 * ((c + r) % 4)] = s[r + 4 * c]
    return out


def _mix_columns(s, m=(2, 3, 1, 1)):
    out = [0] * 16
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            out[4 * c + r] = (_gmul(col[0], m[(0 - r) % 4]) ^ _gmul(col[1], m[(1 - r) % 4]) ^
                              _gmul(col[2], m[(2 - r) % 4]) ^ _gmul(col[3], m[(3 - r) % 4]))
    return out


def _inv_mix_columns(s):
    return _mix_columns(s, (14, 11, 13, 9))


def encrypt_block(block: bytes, round_keys) -> bytes:
    if len(block) != 16:
        raise ValueError("block must be 16 bytes")
    nr = len(round_keys) - 1
    s = _add_round_key(list(block), round_keys[0])
    for rnd in range(1, nr):
        s = _sub_bytes(s, SBOX)
        s = _shift_rows(s)
        s = _mix_columns(s)
        s = _add_round_key(s, round_keys[rnd])
    s = _sub_bytes(s, SBOX)
    s = _shift_rows(s)
    s = _add_round_key(s, round_keys[nr])
    return bytes(s)


def decrypt_block(block: bytes, round_keys) -> bytes:
    if len(block) != 16:
        raise ValueError("block must be 16 bytes")
    nr = len(round_keys) - 1
    s = _add_round_key(list(block), round_keys[nr])
    for rnd in range(nr - 1, 0, -1):
        s = _inv_shift_rows(s)
        s = _sub_bytes(s, INV_SBOX)
        s = _add_round_key(s, round_keys[rnd])
        s = _inv_mix_columns(s)
    s = _inv_shift_rows(s)
    s = _sub_bytes(s, INV_SBOX)
    s = _add_round_key(s, round_keys[0])
    return bytes(s)
