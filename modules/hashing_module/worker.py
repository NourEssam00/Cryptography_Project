"""Threaded hashing and verification workers."""

import threading

from .hashing_module import (
    hash_message,
    verify_message,
    generate_hmac,
    verify_hmac,
)


class HashingWorker(threading.Thread):
    """Consume messages and produce SHA-256 hashes or HMAC tags."""

    def __init__(
        self,
        message_queue,
        hash_queue,
        backend: str = "library",
        key: bytes | None = None,
    ):
        super().__init__(daemon=True)

        if backend not in ("library", "scratch"):
            raise ValueError("Invalid hashing backend")

        if key is not None:
            if not isinstance(key, bytes):
                raise TypeError("HMAC key must be bytes")

            if not key:
                raise ValueError("HMAC key must not be empty")

            if backend != "library":
                raise ValueError("HMAC uses the library backend")

        self.message_queue = message_queue
        self.hash_queue = hash_queue
        self.backend = backend
        self.key = key

    def run(self):
        while True:
            message = self.message_queue.get()

            try:
                # None is the shutdown signal.
                if message is None:
                    break

                if self.key is None:
                    result = hash_message(
                        message, self.backend
                    )
                else:
                    result = generate_hmac(
                        message, self.key
                    )

                self.hash_queue.put(result)

            except (TypeError, ValueError) as error:
                # Report invalid requests without stopping the worker.
                self.hash_queue.put(error)

            finally:
                self.message_queue.task_done()


class VerificationWorker(threading.Thread):
    """Verify messages against SHA-256 hashes or HMAC tags."""

    def __init__(
        self,
        verification_queue,
        result_queue,
        backend: str = "library",
        key: bytes | None = None,
    ):
        super().__init__(daemon=True)

        if backend not in ("library", "scratch"):
            raise ValueError("Invalid hashing backend")

        if key is not None:
            if not isinstance(key, bytes):
                raise TypeError("HMAC key must be bytes")

            if not key:
                raise ValueError("HMAC key must not be empty")

            if backend != "library":
                raise ValueError("HMAC uses the library backend")

        self.verification_queue = verification_queue
        self.result_queue = result_queue
        self.backend = backend
        self.key = key

    def run(self):
        while True:
            item = self.verification_queue.get()

            try:
                # None is the shutdown signal.
                if item is None:
                    break

                if not isinstance(item, tuple) or len(item) != 2:
                    raise ValueError(
                        "Expected (message, digest) tuple"
                    )

                message, expected_digest = item

                if self.key is None:
                    result = verify_message(
                        message,
                        expected_digest,
                        self.backend,
                    )
                else:
                    result = verify_hmac(
                        message,
                        self.key,
                        expected_digest,
                    )

                self.result_queue.put(result)

            except (TypeError, ValueError) as error:
                self.result_queue.put(error)

            finally:
                self.verification_queue.task_done()
