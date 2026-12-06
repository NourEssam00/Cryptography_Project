"""Threaded RSA hybrid encryption/decryption workers matching the suite's queue architecture."""
import threading
from .rsa_module import RSACipher


class RSAEncryptionWorker(threading.Thread):
    """Consumes plaintext messages from a queue and emits RSA+AES hybrid envelopes."""

    def __init__(self, plaintext_queue, ciphertext_queue, recipient_rsa: RSACipher, aad: bytes = b""):
        super().__init__(daemon=True)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.rsa = recipient_rsa
        self.aad = aad

    def run(self):
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                break
            self.ciphertext_queue.put(self.rsa.hybrid_encrypt(plaintext, aad=self.aad))


class RSADecryptionWorker(threading.Thread):
    """Consumes RSA+AES hybrid envelopes from a queue and emits decrypted plaintexts."""

    def __init__(self, ciphertext_queue, plaintext_queue, private_rsa: RSACipher, aad: bytes = b""):
        super().__init__(daemon=True)
        if not private_rsa.has_private:
            raise ValueError("RSADecryptionWorker requires a private RSA key")
        self.ciphertext_queue = ciphertext_queue
        self.plaintext_queue = plaintext_queue
        self.rsa = private_rsa
        self.aad = aad

    def run(self):
        while True:
            envelope = self.ciphertext_queue.get()
            if envelope is None:
                break
            try:
                self.plaintext_queue.put(self.rsa.hybrid_decrypt(envelope, aad=self.aad))
            except ValueError as e:
                self.plaintext_queue.put(e)
