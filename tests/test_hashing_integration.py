"""Integration tests for hashing, AES, and RSA modules."""

import os
from queue import Queue

import pytest

from modules.aes_module import AESCipher, AESCBCScratch
from modules.rsa_module import RSACipher

from modules.hashing_module import (
    hash_message,
    verify_message,
    generate_hmac,
    verify_hmac,
    hash_file,
    verify_file,
    HashingWorker,
    VerificationWorker,
)


@pytest.fixture(scope="module")
def rsa_keypair():
    return RSACipher.generate(2048)


# ============================================================
# AES and SHA-256 integration
# ============================================================


@pytest.mark.parametrize("backend", ["library", "scratch"])
def test_aes_sha256_integration(backend):
    message = b"Secure communication message"

    original_hash = hash_message(message, backend)

    cipher = AESCipher.generate(256)
    encrypted = cipher.encrypt(message)
    decrypted = cipher.decrypt(encrypted)

    assert decrypted == message

    assert verify_message(
        decrypted, original_hash, backend
    )


def test_aes_sha256_modified_message():
    message = b"Transfer 100 EGP"

    original_hash = hash_message(message)

    cipher = AESCipher.generate(256)

    encrypted = cipher.encrypt(b"Transfer 900 EGP")
    decrypted = cipher.decrypt(encrypted)

    assert not verify_message(decrypted, original_hash)


def test_scratch_aes_sha256_integration():
    message = b"From-scratch cryptographic integration"

    original_hash = hash_message(
        message, backend="scratch"
    )

    cipher = AESCBCScratch(os.urandom(16))
    encrypted = cipher.encrypt(message)
    decrypted = cipher.decrypt(encrypted)

    assert decrypted == message

    assert verify_message(
        decrypted, original_hash, backend="scratch"
    )


# ============================================================
# AES and HMAC integration
# ============================================================


def test_aes_hmac_integration():
    message = b"Authenticated confidential message"

    cipher = AESCipher.generate(256)

    # Independent key for HMAC.
    hmac_key = os.urandom(32)

    tag = generate_hmac(message, hmac_key)

    encrypted = cipher.encrypt(message)
    decrypted = cipher.decrypt(encrypted)

    assert verify_hmac(decrypted, hmac_key, tag)


def test_aes_hmac_wrong_key():
    message = b"Confidential message"

    cipher = AESCipher.generate(256)

    correct_key = os.urandom(32)
    wrong_key = os.urandom(32)

    tag = generate_hmac(message, correct_key)

    decrypted = cipher.decrypt(cipher.encrypt(message))

    assert not verify_hmac(decrypted, wrong_key, tag)


# ============================================================
# RSA and SHA-256 integration
# ============================================================


def test_rsa_signed_hash(rsa_keypair):
    message = b"Message with a signed SHA-256 digest"

    digest = hash_message(message)

    # Sign the digest bytes.
    digest_bytes = bytes.fromhex(digest)
    signature = rsa_keypair.sign(digest_bytes)

    public_key = rsa_keypair.public_only()

    received_digest = hash_message(message)

    assert public_key.verify(
        bytes.fromhex(received_digest),
        signature,
    )


def test_rsa_signed_hash_tampering(rsa_keypair):
    original = b"Transfer 100 EGP"
    modified = b"Transfer 900 EGP"

    original_hash = hash_message(original)

    signature = rsa_keypair.sign(
        bytes.fromhex(original_hash)
    )

    modified_hash = hash_message(modified)

    public_key = rsa_keypair.public_only()

    assert not public_key.verify(
        bytes.fromhex(modified_hash),
        signature,
    )


# ============================================================
# RSA, AES, and SHA-256 integration
# ============================================================


def test_hybrid_encryption_and_hashing(rsa_keypair):
    message = b"Hybrid encrypted message"

    digest = hash_message(message)

    public_key = rsa_keypair.public_only()

    encrypted = public_key.hybrid_encrypt(message)
    decrypted = rsa_keypair.hybrid_decrypt(encrypted)

    assert decrypted == message
    assert verify_message(decrypted, digest)


def test_hybrid_signed_message_integrity(rsa_keypair):
    message = b"Authenticated hybrid communication"

    digest = hash_message(message)
    signature = rsa_keypair.sign(message)

    public_key = rsa_keypair.public_only()

    encrypted = public_key.hybrid_encrypt(message)
    decrypted = rsa_keypair.hybrid_decrypt(encrypted)

    assert verify_message(decrypted, digest)
    assert public_key.verify(decrypted, signature)

    modified = b"Modified hybrid communication"

    assert not verify_message(modified, digest)
    assert not public_key.verify(modified, signature)


def test_hybrid_ciphertext_tampering(rsa_keypair):
    message = b"Message protected by hybrid encryption"

    public_key = rsa_keypair.public_only()
    encrypted = public_key.hybrid_encrypt(message)

    modified = bytearray(encrypted)
    modified[-1] ^= 1

    # AES-GCM must reject tampering before hashing.
    with pytest.raises(ValueError):
        rsa_keypair.hybrid_decrypt(bytes(modified))


# ============================================================
# Threaded hashing with AES
# ============================================================


def test_hashing_worker_aes_pipeline():
    input_queue = Queue()
    hash_queue = Queue()

    worker = HashingWorker(
        input_queue, hash_queue
    )

    cipher = AESCipher.generate(256)

    messages = [
        b"First message",
        b"Second message",
        b"Third message",
    ]

    worker.start()

    for message in messages:
        input_queue.put(message)

    input_queue.put(None)
    worker.join(timeout=5)

    assert not worker.is_alive()

    verification_queue = Queue()
    result_queue = Queue()

    verifier = VerificationWorker(
        verification_queue, result_queue
    )

    verifier.start()

    for message in messages:
        digest = hash_queue.get(timeout=2)

        encrypted = cipher.encrypt(message)
        decrypted = cipher.decrypt(encrypted)

        verification_queue.put(
            (decrypted, digest)
        )

    verification_queue.put(None)
    verifier.join(timeout=5)

    assert not verifier.is_alive()

    for _ in messages:
        assert result_queue.get(timeout=2) is True


# ============================================================
# Encrypted file integrity
# ============================================================


def test_encrypted_file_integrity(tmp_path):
    original_file = tmp_path / "original.bin"
    received_file = tmp_path / "received.bin"

    data = bytes(range(256)) * 100

    original_file.write_bytes(data)

    digest = hash_file(original_file)

    cipher = AESCipher.generate(256)

    encrypted = cipher.encrypt(
        original_file.read_bytes()
    )

    decrypted = cipher.decrypt(encrypted)
    received_file.write_bytes(decrypted)

    assert verify_file(received_file, digest)

    received_file.write_bytes(
        decrypted + b"modified"
    )

    assert not verify_file(received_file, digest)
