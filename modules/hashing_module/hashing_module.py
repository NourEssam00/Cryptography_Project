"""High-level hashing and integrity verification API."""

import hashlib
import hmac
import string
from pathlib import Path

from .sha256_core import sha256_hex


def _to_bytes(data: str | bytes) -> bytes:
    """Convert text to UTF-8 bytes."""
    if isinstance(data, str):
        return data.encode("utf-8")

    if isinstance(data, bytes):
        return data

    raise TypeError("Input must be a string or bytes")


def _is_valid_digest(digest: str) -> bool:
    """Check whether a digest is a valid SHA-256 hex string."""
    return (
        isinstance(digest, str)
        and len(digest) == 64
        and all(char in string.hexdigits for char in digest)
    )


def hash_message(
    message: str | bytes,
    backend: str = "library",
) -> str:
    """Generate a SHA-256 hexadecimal digest."""

    data = _to_bytes(message)

    if backend == "library":
        return hashlib.sha256(data).hexdigest()

    if backend == "scratch":
        return sha256_hex(data)

    raise ValueError("Backend must be 'library' or 'scratch'")


def verify_message(
    message: str | bytes,
    expected_hash: str,
    backend: str = "library",
) -> bool:
    """Verify message integrity against a trusted hash."""

    if not _is_valid_digest(expected_hash):
        return False

    actual_hash = hash_message(message, backend)

    return hmac.compare_digest(
        actual_hash,
        expected_hash.lower(),
    )


def hash_file(
    file_path: str | Path,
    chunk_size: int = 65536,
) -> str:
    """Generate a SHA-256 hash without loading the whole file."""

    if not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("Chunk size must be a positive integer")

    hasher = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(chunk_size)

            if not chunk:
                break

            hasher.update(chunk)

    return hasher.hexdigest()


def verify_file(
    file_path: str | Path,
    expected_hash: str,
) -> bool:
    """Verify file integrity against a trusted hash."""

    if not _is_valid_digest(expected_hash):
        return False

    actual_hash = hash_file(file_path)

    return hmac.compare_digest(
        actual_hash,
        expected_hash.lower(),
    )


def generate_hmac(
    message: str | bytes,
    key: bytes,
) -> str:
    """Generate an HMAC-SHA256 authentication tag."""

    if not isinstance(key, bytes):
        raise TypeError("HMAC key must be bytes")

    if not key:
        raise ValueError("HMAC key must not be empty")

    data = _to_bytes(message)

    return hmac.new(
        key,
        data,
        hashlib.sha256,
    ).hexdigest()


def verify_hmac(
    message: str | bytes,
    key: bytes,
    expected_hmac: str,
) -> bool:
    """Verify an HMAC-SHA256 authentication tag."""

    if not _is_valid_digest(expected_hmac):
        return False

    actual_hmac = generate_hmac(message, key)

    return hmac.compare_digest(
        actual_hmac,
        expected_hmac.lower(),
    )
