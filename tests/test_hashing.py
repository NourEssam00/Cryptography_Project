
"""Tests for the from-scratch SHA-256 implementation."""

import hashlib

import pytest

from modules.hashing_module.sha256_core import sha256, sha256_hex


# Known-answer test vectors
@pytest.mark.parametrize(
    "message, expected",
    [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb924"
            "27ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223"
            "b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijk"
            b"ijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039"
            "a33ce45964ff2167f6ecedd419db06c1",
        ),
    ],
)
def test_sha256_known_vectors(message, expected):
    assert sha256_hex(message) == expected


# Compare with the standard library at padding boundaries.
@pytest.mark.parametrize(
    "length",
    [0, 1, 55, 56, 57, 63, 64, 65, 127, 128, 129, 1024, 4096],
)
def test_sha256_padding_boundaries(length):
    message = bytes(i % 256 for i in range(length))

    assert sha256(message) == hashlib.sha256(message).digest()


# Test binary and UTF-8 data.
@pytest.mark.parametrize(
    "message",
    [
        b"\x00\xff\x80\x01",
        bytes(range(256)),
        "Hello, Rawan!".encode("utf-8"),
        "مرحبا بالعالم".encode("utf-8"),
    ],
)
def test_sha256_binary_and_unicode(message):
    assert sha256_hex(message) == hashlib.sha256(message).hexdigest()


def test_sha256_digest_size():
    message = b"Secure Communication Suite"

    assert len(sha256(message)) == 32
    assert len(sha256_hex(message)) == 64


def test_sha256_output_types():
    assert isinstance(sha256(b"abc"), bytes)
    assert isinstance(sha256_hex(b"abc"), str)


def test_sha256_deterministic():
    message = b"Same input produces the same hash"

    assert sha256(message) == sha256(message)


def test_sha256_modified_message():
    original = b"Transfer 100 EGP"
    modified = b"Transfer 900 EGP"

    assert sha256(original) != sha256(modified)


@pytest.mark.parametrize("invalid_input", ["abc", 123, None, [1, 2, 3]])
def test_sha256_invalid_input(invalid_input):
    with pytest.raises(TypeError):
        sha256(invalid_input)