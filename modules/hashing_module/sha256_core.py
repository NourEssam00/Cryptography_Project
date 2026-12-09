"""Pure Python SHA-256 implementation for educational purposes."""

import struct


# Initial hash values
_INITIAL_HASH = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)


# SHA-256 round constants
_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

_MASK = 0xFFFFFFFF


def _rotr(value: int, bits: int) -> int:
    """Rotate a 32-bit word to the right."""
    return ((value >> bits) | (value << (32 - bits))) & _MASK


def _choose(x: int, y: int, z: int) -> int:
    return (x & y) ^ (~x & z)


def _majority(x: int, y: int, z: int) -> int:
    return (x & y) ^ (x & z) ^ (y & z)


def _big_sigma0(x: int) -> int:
    return _rotr(x, 2) ^ _rotr(x, 13) ^ _rotr(x, 22)


def _big_sigma1(x: int) -> int:
    return _rotr(x, 6) ^ _rotr(x, 11) ^ _rotr(x, 25)


def _small_sigma0(x: int) -> int:
    return _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)


def _small_sigma1(x: int) -> int:
    return _rotr(x, 17) ^ _rotr(x, 19) ^ (x >> 10)


def _pad_message(data: bytes) -> bytes:
    """Pad the message to a multiple of 512 bits."""
    bit_length = len(data) * 8

    # Append one bit followed by zero bits.
    padded = data + b"\x80"

    # Leave the final 64 bits for the original message length.
    padded += b"\x00" * ((56 - len(padded) % 64) % 64)

    # Append the original length as a 64-bit big-endian integer.
    padded += struct.pack(">Q", bit_length)

    return padded


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of the input."""

    if not isinstance(data, bytes):
        raise TypeError("SHA-256 input must be bytes")

    state = list(_INITIAL_HASH)
    padded = _pad_message(data)

    # Process each 512-bit block.
    for offset in range(0, len(padded), 64):
        block = padded[offset:offset + 64]

        # Convert the block into sixteen 32-bit words.
        words = list(struct.unpack(">16I", block))

        # Expand the message schedule to 64 words.
        for i in range(16, 64):
            word = (
                _small_sigma1(words[i - 2])
                + words[i - 7]
                + _small_sigma0(words[i - 15])
                + words[i - 16]
            ) & _MASK

            words.append(word)

        a, b, c, d, e, f, g, h = state

        # Perform the 64 compression rounds.
        for i in range(64):
            t1 = (
                h
                + _big_sigma1(e)
                + _choose(e, f, g)
                + _K[i]
                + words[i]
            ) & _MASK

            t2 = (
                _big_sigma0(a) + _majority(a, b, c)
            ) & _MASK

            h = g
            g = f
            f = e
            e = (d + t1) & _MASK
            d = c
            c = b
            b = a
            a = (t1 + t2) & _MASK

        # Add the compressed block to the current hash state.
        state = [
            (old + new) & _MASK
            for old, new in zip(
                state, (a, b, c, d, e, f, g, h)
            )
        ]

    # Combine the eight 32-bit words into a 256-bit digest.
    return struct.pack(">8I", *state)


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest as a hexadecimal string."""
    return sha256(data).hex()
