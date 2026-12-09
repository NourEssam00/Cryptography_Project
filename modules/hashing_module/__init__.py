"""SHA-256 hashing and message integrity module."""

from .sha256_core import sha256, sha256_hex

from .hashing_module import (
    hash_message,
    verify_message,
    hash_file,
    verify_file,
    generate_hmac,
    verify_hmac,
)

from .worker import HashingWorker, VerificationWorker

__all__ = [
    "sha256",
    "sha256_hex",
    "hash_message",
    "verify_message",
    "hash_file",
    "verify_file",
    "generate_hmac",
    "verify_hmac",
    "HashingWorker",
    "VerificationWorker",
]
