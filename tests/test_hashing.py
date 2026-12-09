
"""Tests for the from-scratch SHA-256 implementation."""

from queue import Queue
import hashlib
import hmac
import pytest

from modules.hashing_module.sha256_core import sha256, sha256_hex
from modules.hashing_module import (
    hash_message,
    verify_message,
    hash_file,
    verify_file,
    generate_hmac,
    verify_hmac,
    HashingWorker, 
    VerificationWorker
)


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


# ============================================================
# High-level hashing API tests
# ============================================================


@pytest.mark.parametrize("backend", ["library", "scratch"])
@pytest.mark.parametrize(
    "message",
    [
        "",
        "Hello World",
        "مرحبا بالعالم",
        b"\x00\xff\x80",
        b"a" * 1024,
    ],
)
def test_hash_message_backends(message, backend):
    data = message.encode("utf-8") if isinstance(message, str) else message

    assert hash_message(message, backend) == hashlib.sha256(data).hexdigest()


def test_hash_message_default_backend():
    assert hash_message("abc") == hash_message("abc", "library")


def test_hash_message_invalid_backend():
    with pytest.raises(ValueError):
        hash_message("abc", backend="invalid")


@pytest.mark.parametrize("message", [123, None, ["abc"]])
def test_hash_message_invalid_input(message):
    with pytest.raises(TypeError):
        hash_message(message)


@pytest.mark.parametrize("backend", ["library", "scratch"])
def test_verify_message_valid(backend):
    message = "Secure message"
    digest = hash_message(message)

    assert verify_message(message, digest, backend)


@pytest.mark.parametrize("backend", ["library", "scratch"])
def test_verify_message_tampered(backend):
    digest = hash_message("Original message")

    assert not verify_message("Modified message", digest, backend)


def test_verify_message_uppercase_digest():
    digest = hash_message("Hello").upper()

    assert verify_message("Hello", digest)


@pytest.mark.parametrize(
    "invalid_digest",
    ["", "abc", "g" * 64, "a" * 63, "a" * 65, None, 123],
)
def test_verify_message_invalid_digest(invalid_digest):
    assert not verify_message("Hello", invalid_digest)


# ============================================================
# HMAC-SHA256 tests
# ============================================================


@pytest.mark.parametrize(
    "key, message, expected",
    [
        (
            b"\x0b" * 20,
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b"
            "881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c7"
            "5a003f089d2739839dec58b964ec3843",
        ),
        (
            b"\xaa" * 131,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f"
            "8e0bc6213728c5140546040f0ee37f54",
        ),
    ],
)
def test_hmac_rfc4231_vectors(key, message, expected):
    assert generate_hmac(message, key) == expected


def test_hmac_matches_library():
    key = b"test-secret-key"
    message = b"Secure message"

    expected = hmac.new(key, message, hashlib.sha256).hexdigest()

    assert generate_hmac(message, key) == expected


def test_hmac_unicode_message():
    message = "مرحبا بالعالم"
    key = b"test-secret-key"

    assert generate_hmac(message, key) == generate_hmac(
        message.encode("utf-8"), key
    )


def test_hmac_empty_message():
    key = b"test-secret-key"

    assert generate_hmac(b"", key) == hmac.new(
        key, b"", hashlib.sha256
    ).hexdigest()


def test_verify_hmac_valid():
    message = "Original message"
    key = b"test-secret-key"
    tag = generate_hmac(message, key)

    assert verify_hmac(message, key, tag)


def test_verify_hmac_tampered_message():
    key = b"test-secret-key"
    tag = generate_hmac("Original message", key)

    assert not verify_hmac("Modified message", key, tag)


def test_verify_hmac_wrong_key():
    tag = generate_hmac("Hello", b"correct-key")

    assert not verify_hmac("Hello", b"wrong-key", tag)


def test_verify_hmac_tampered_tag():
    key = b"test-secret-key"
    tag = generate_hmac("Hello", key)

    replacement = "0" if tag[0] != "0" else "1"
    tampered_tag = replacement + tag[1:]

    assert not verify_hmac("Hello", key, tampered_tag)


def test_verify_hmac_uppercase():
    key = b"test-secret-key"
    tag = generate_hmac("Hello", key).upper()

    assert verify_hmac("Hello", key, tag)


def test_hmac_empty_key():
    with pytest.raises(ValueError):
        generate_hmac("Hello", b"")


@pytest.mark.parametrize("key", ["secret", 123, None])
def test_hmac_invalid_key_type(key):
    with pytest.raises(TypeError):
        generate_hmac("Hello", key)


@pytest.mark.parametrize(
    "invalid_tag",
    ["", "abc", "g" * 64, None, 123],
)
def test_verify_hmac_invalid_tag(invalid_tag):
    assert not verify_hmac("Hello", b"secret", invalid_tag)


# ============================================================
# File hashing and integrity tests
# ============================================================


def test_hash_file_matches_library(tmp_path):
    file_path = tmp_path / "sample.bin"
    data = bytes(range(256)) * 1024

    file_path.write_bytes(data)

    assert hash_file(file_path) == hashlib.sha256(data).hexdigest()


def test_hash_empty_file(tmp_path):
    file_path = tmp_path / "empty.txt"
    file_path.write_bytes(b"")

    assert hash_file(file_path) == hashlib.sha256(b"").hexdigest()


@pytest.mark.parametrize("chunk_size", [1, 64, 1024, 65536])
def test_hash_file_chunk_sizes(tmp_path, chunk_size):
    file_path = tmp_path / "sample.txt"
    data = b"Secure Communication Suite" * 100

    file_path.write_bytes(data)

    assert hash_file(file_path, chunk_size) == hashlib.sha256(
        data
    ).hexdigest()


def test_verify_file_valid(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_bytes(b"Original content")

    digest = hash_file(file_path)

    assert verify_file(file_path, digest)


def test_verify_file_modified(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_bytes(b"Original content")

    digest = hash_file(file_path)

    file_path.write_bytes(b"Modified content")

    assert not verify_file(file_path, digest)


def test_verify_file_uppercase_digest(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_bytes(b"Hello")

    digest = hash_file(file_path).upper()

    assert verify_file(file_path, digest)


def test_verify_file_invalid_digest(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_bytes(b"Hello")

    assert not verify_file(file_path, "invalid")


def test_hash_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        hash_file(tmp_path / "missing.txt")


@pytest.mark.parametrize("chunk_size", [0, -1, "64", None])
def test_hash_file_invalid_chunk_size(tmp_path, chunk_size):
    file_path = tmp_path / "sample.txt"
    file_path.write_bytes(b"Hello")

    with pytest.raises(ValueError):
        hash_file(file_path, chunk_size)


# ============================================================
# Threaded worker tests
# ============================================================


@pytest.mark.parametrize("backend", ["library", "scratch"])
def test_hashing_worker(backend):
    input_queue = Queue()
    output_queue = Queue()

    worker = HashingWorker(
        input_queue, output_queue, backend=backend
    )

    messages = ["Hello", b"World", "", "مرحبا"]

    worker.start()

    for message in messages:
        input_queue.put(message)

    input_queue.put(None)

    worker.join(timeout=5)

    assert not worker.is_alive()

    for message in messages:
        assert output_queue.get(timeout=2) == hash_message(
            message, backend
        )

    assert output_queue.empty()


@pytest.mark.parametrize("backend", ["library", "scratch"])
def test_verification_worker(backend):
    input_queue = Queue()
    output_queue = Queue()

    worker = VerificationWorker(
        input_queue, output_queue, backend=backend
    )

    digest = hash_message("Original message")

    worker.start()

    input_queue.put(("Original message", digest))
    input_queue.put(("Modified message", digest))
    input_queue.put(("Hello", "invalid-digest"))
    input_queue.put(None)

    worker.join(timeout=5)

    assert not worker.is_alive()

    assert output_queue.get(timeout=2) is True
    assert output_queue.get(timeout=2) is False
    assert output_queue.get(timeout=2) is False

    assert output_queue.empty()


def test_hmac_hashing_worker():
    input_queue = Queue()
    output_queue = Queue()

    key = b"test-secret-key"

    worker = HashingWorker(
        input_queue, output_queue, key=key
    )

    worker.start()

    input_queue.put("Secure message")
    input_queue.put(None)

    worker.join(timeout=5)

    assert not worker.is_alive()

    assert output_queue.get(timeout=2) == generate_hmac(
        "Secure message", key
    )


def test_hmac_verification_worker():
    input_queue = Queue()
    output_queue = Queue()

    key = b"test-secret-key"
    tag = generate_hmac("Hello", key)
    wrong_tag = generate_hmac("Hello", b"wrong-key")

    worker = VerificationWorker(
        input_queue, output_queue, key=key
    )

    worker.start()

    input_queue.put(("Hello", tag))
    input_queue.put(("Tampered", tag))
    input_queue.put(("Hello", wrong_tag))
    input_queue.put(None)

    worker.join(timeout=5)

    assert not worker.is_alive()

    assert output_queue.get(timeout=2) is True
    assert output_queue.get(timeout=2) is False
    assert output_queue.get(timeout=2) is False


def test_hashing_worker_error_recovery():
    input_queue = Queue()
    output_queue = Queue()

    worker = HashingWorker(input_queue, output_queue)

    worker.start()

    input_queue.put(123)
    input_queue.put("Valid message")
    input_queue.put(None)

    worker.join(timeout=5)

    assert not worker.is_alive()

    assert isinstance(
        output_queue.get(timeout=2), TypeError
    )

    assert output_queue.get(timeout=2) == hash_message(
        "Valid message"
    )


def test_verification_worker_error_recovery():
    input_queue = Queue()
    output_queue = Queue()

    worker = VerificationWorker(input_queue, output_queue)

    worker.start()

    input_queue.put("Invalid request")
    input_queue.put(("Hello", hash_message("Hello")))
    input_queue.put(None)

    worker.join(timeout=5)

    assert not worker.is_alive()

    assert isinstance(
        output_queue.get(timeout=2), ValueError
    )

    assert output_queue.get(timeout=2) is True


@pytest.mark.parametrize(
    "worker_class",
    [HashingWorker, VerificationWorker],
)
def test_worker_shutdown(worker_class):
    input_queue = Queue()
    output_queue = Queue()

    worker = worker_class(input_queue, output_queue)

    worker.start()
    input_queue.put(None)

    worker.join(timeout=5)

    assert not worker.is_alive()
    assert output_queue.empty()
    assert input_queue.unfinished_tasks == 0


@pytest.mark.parametrize(
    "worker_class",
    [HashingWorker, VerificationWorker],
)
def test_worker_invalid_backend(worker_class):
    with pytest.raises(ValueError):
        worker_class(Queue(), Queue(), backend="invalid")


@pytest.mark.parametrize(
    "worker_class",
    [HashingWorker, VerificationWorker],
)
def test_worker_empty_key(worker_class):
    with pytest.raises(ValueError):
        worker_class(Queue(), Queue(), key=b"")


@pytest.mark.parametrize(
    "worker_class",
    [HashingWorker, VerificationWorker],
)
def test_worker_invalid_key_type(worker_class):
    with pytest.raises(TypeError):
        worker_class(Queue(), Queue(), key="secret")


@pytest.mark.parametrize(
    "worker_class",
    [HashingWorker, VerificationWorker],
)
def test_worker_hmac_scratch_backend(worker_class):
    with pytest.raises(ValueError):
        worker_class(
            Queue(),
            Queue(),
            backend="scratch",
            key=b"secret",
        )
