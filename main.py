"""CLI entry point (menu wiring added in Phase 4)."""
from suite.block_cipher import AESCipher

if __name__ == "__main__":
    c = AESCipher.generate()
    blob = c.encrypt(b"hello suite")
    print(blob.hex()); print(c.decrypt(blob))
