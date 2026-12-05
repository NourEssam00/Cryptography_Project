"""Threaded workers (fixed version of the spec's skeleton): new cipher/nonce per message."""
import threading
from .aes_cipher import AESCipher


class EncryptionWorker(threading.Thread):
    def __init__(self, plaintext_queue, ciphertext_queue, key: bytes = None):
        super().__init__(daemon=True)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.aes = AESCipher(key) if key else AESCipher.generate(128)

    @property
    def key(self) -> bytes:
        return self.aes.key

    def run(self):
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:          # sentinel -> stop
                break
            self.ciphertext_queue.put(self.aes.encrypt(plaintext))


class DecryptionWorker(threading.Thread):
    def __init__(self, ciphertext_queue, plaintext_queue, key: bytes):
        super().__init__(daemon=True)
        self.ciphertext_queue, self.plaintext_queue, self.aes = ciphertext_queue, plaintext_queue, AESCipher(key)

    def run(self):
        while True:
            blob = self.ciphertext_queue.get()
            if blob is None:
                break
            try:
                self.plaintext_queue.put(self.aes.decrypt(blob))
            except ValueError as e:
                self.plaintext_queue.put(e)   # integrity failure reported to consumer
