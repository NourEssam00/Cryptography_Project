"""Demonstration of the SHA-256 hashing module."""

import secrets
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory

from modules.hashing_module import (
    hash_message,
    verify_message,
    generate_hmac,
    verify_hmac,
    hash_file,
    verify_file,
    HashingWorker,
)


def print_section(title):
    print("\n" + "=" * 65)
    print(title)
    print("=" * 65)


def demo_sha256():
    print_section("1. SHA-256 MESSAGE HASHING")

    message = "Secure Communication Suite"

    library_hash = hash_message(message, "library")
    scratch_hash = hash_message(message, "scratch")

    print(f"Message: {message}")
    print(f"Library SHA-256: {library_hash}")
    print(f"Scratch SHA-256: {scratch_hash}")
    print(f"Hashes match: {library_hash == scratch_hash}")
    print(f"Digest size: {len(library_hash) * 4} bits")


def demo_message_integrity():
    print_section("2. MESSAGE INTEGRITY VERIFICATION")

    original = "Transfer 100 EGP"
    modified = "Transfer 900 EGP"

    digest = hash_message(original)

    print(f"Original message: {original}")
    print(f"Original hash: {digest}")

    print(
        "Original message valid:",
        verify_message(original, digest),
    )

    print(f"Modified message: {modified}")

    print(
        "Modified message valid:",
        verify_message(modified, digest),
    )


def demo_hmac():
    print_section("3. HMAC-SHA256 AUTHENTICATION")

    key = secrets.token_bytes(32)
    wrong_key = secrets.token_bytes(32)

    message = "Authenticated secure message"

    tag = generate_hmac(message, key)

    print(f"Message: {message}")
    print(f"HMAC tag: {tag}")

    print(
        "Correct message and key:",
        verify_hmac(message, key, tag),
    )

    print(
        "Modified message:",
        verify_hmac("Modified message", key, tag),
    )

    print(
        "Incorrect key:",
        verify_hmac(message, wrong_key, tag),
    )


def demo_file_integrity():
    print_section("4. FILE INTEGRITY VERIFICATION")

    with TemporaryDirectory() as directory:
        file_path = Path(directory) / "message.txt"

        file_path.write_text(
            "Original confidential content",
            encoding="utf-8",
        )

        digest = hash_file(file_path)

        print(f"File: {file_path.name}")
        print(f"SHA-256: {digest}")

        print(
            "Original file valid:",
            verify_file(file_path, digest),
        )

        file_path.write_text(
            "Modified confidential content",
            encoding="utf-8",
        )

        print(
            "Modified file valid:",
            verify_file(file_path, digest),
        )


def demo_threaded_hashing():
    print_section("5. THREADED HASHING WORKER")

    input_queue = Queue()
    output_queue = Queue()

    worker = HashingWorker(input_queue, output_queue)

    messages = [
        "First message",
        "Second message",
        "Third message",
    ]

    worker.start()

    for message in messages:
        input_queue.put(message)

    input_queue.put(None)

    worker.join(timeout=5)

    if worker.is_alive():
        raise RuntimeError("Worker did not stop")

    for message in messages:
        result = output_queue.get(timeout=2)

        if isinstance(result, Exception):
            raise result

        print(f"\nMessage: {message}")
        print(f"SHA-256: {result}")

    print("\nWorker stopped successfully.")


def demo_avalanche():
    print_section("6. SHA-256 AVALANCHE EFFECT")

    original = b"Secure Communication Suite"

    modified = bytearray(original)
    modified[0] ^= 1
    modified = bytes(modified)

    original_hash = hash_message(original)
    modified_hash = hash_message(modified)

    changed_bits = (
        int(original_hash, 16)
        ^ int(modified_hash, 16)
    ).bit_count()

    print(f"Original: {original!r}")
    print(f"Modified: {modified!r}")

    print(f"Original SHA-256: {original_hash}")
    print(f"Modified SHA-256: {modified_hash}")

    print("Changed input bits: 1")
    print(f"Changed output bits: {changed_bits}/256")
    print(f"Avalanche effect: {changed_bits / 256 * 100:.2f}%")


def main():
    print("=" * 65)
    print("SECURE COMMUNICATION SUITE")
    print("SHA-256 HASHING MODULE DEMONSTRATION")
    print("=" * 65)

    demo_sha256()
    demo_message_integrity()
    demo_hmac()
    demo_file_integrity()
    demo_threaded_hashing()
    demo_avalanche()

    print_section("DEMONSTRATION COMPLETED")


if __name__ == "__main__":
    main()
