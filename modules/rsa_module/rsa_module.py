"""
High-level Public Key Cryptosystem (RSA) API used by the rest of the suite.

RSACipher  -> production path (pycryptodome): RSA-OAEP (SHA-256) encryption &
              key wrapping, RSA-PSS (SHA-256) signatures, PEM serialization, and
              hybrid encryption (RSA-OAEP + AES-256-GCM from modules.aes_module).
RSAScratch -> from-scratch RSA-OAEP (rsa_core) for educational demo and testing.
"""
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from modules.aes_module import AESCipher
from . import rsa_core

_KEY_WRAP_LABEL = b"aes-key-wrap"
_VALID_AES_KEY_LENS = (16, 24, 32)


class RSACipher:
    """RSA-OAEP + RSA-PSS + Hybrid (RSA-OAEP + AES-256-GCM) cipher."""

    def __init__(self, key: RSA.RsaKey):
        self._key = key

    @property
    def key(self) -> RSA.RsaKey:
        return self._key

    @property
    def bit_length(self) -> int:
        return self._key.size_in_bits()

    @property
    def byte_length(self) -> int:
        return self._key.size_in_bytes()

    @property
    def has_private(self) -> bool:
        return self._key.has_private()

    @property
    def max_oaep_bytes(self) -> int:
        return self.byte_length - 2 * SHA256.digest_size - 2

    @classmethod
    def generate(cls, bits: int = 2048) -> "RSACipher":
        """Generate a new RSA keypair (minimum 1024 bits; 2048+ recommended)."""
        if bits < 1024:
            raise ValueError("RSA key size must be at least 1024 bits")
        return cls(RSA.generate(bits))

    @classmethod
    def from_pem(cls, pem_data: bytes | str, passphrase: str | bytes | None = None) -> "RSACipher":
        """Import a public or private RSA key from PEM format."""
        return cls(RSA.import_key(pem_data, passphrase=passphrase))

    def public_only(self) -> "RSACipher":
        """Return an RSACipher holding only the public key."""
        return RSACipher(self._key.public_key())

    def export_public_pem(self) -> bytes:
        """Export the public key in PEM format."""
        return self._key.public_key().export_key(format="PEM")

    def export_private_pem(self, passphrase: str | bytes | None = None) -> bytes:
        """Export the private key in PKCS#8 PEM format (optionally encrypted)."""
        if not self.has_private:
            raise ValueError("private key not available")
        if passphrase is not None:
            return self._key.export_key(
                format="PEM",
                passphrase=passphrase,
                pkcs=8,
                protection="scryptAndAES128-CBC",
            )
        return self._key.export_key(format="PEM", pkcs=8)

    def encrypt(self, plaintext: bytes, label: bytes = b"") -> bytes:
        """Encrypt short payloads directly using RSA-OAEP (SHA-256)."""
        if len(plaintext) > self.max_oaep_bytes:
            raise ValueError(
                f"plaintext too long for direct RSA-OAEP ({len(plaintext)} > {self.max_oaep_bytes} bytes); "
                "use hybrid_encrypt() for arbitrary-length messages"
            )
        cipher = PKCS1_OAEP.new(self._key, hashAlgo=SHA256, label=label)
        return cipher.encrypt(plaintext)

    def decrypt(self, ciphertext: bytes, label: bytes = b"") -> bytes:
        """Decrypt RSA-OAEP (SHA-256) ciphertext using the private key."""
        if not self.has_private:
            raise ValueError("private key required for decryption")
        cipher = PKCS1_OAEP.new(self._key, hashAlgo=SHA256, label=label)
        return cipher.decrypt(ciphertext)

    def wrap_key(self, symmetric_key: bytes) -> bytes:
        """Securely wrap a 128/192/256-bit AES key using the recipient's RSA public key."""
        if len(symmetric_key) not in _VALID_AES_KEY_LENS:
            raise ValueError("AES key must be 16, 24, or 32 bytes")
        return self.encrypt(symmetric_key, label=_KEY_WRAP_LABEL)

    def unwrap_key(self, wrapped_key: bytes) -> bytes:
        """Unwrap an AES key using the recipient's RSA private key."""
        key = self.decrypt(wrapped_key, label=_KEY_WRAP_LABEL)
        if len(key) not in _VALID_AES_KEY_LENS:
            raise ValueError("unwrapped key has invalid AES key length")
        return key

    def sign(self, data: bytes) -> bytes:
        """Sign data using RSA-PSS with SHA-256."""
        if not self.has_private:
            raise ValueError("private key required for signing")
        digest = SHA256.new(data)
        return pss.new(self._key).sign(digest)

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Verify an RSA-PSS (SHA-256) signature using the public key."""
        digest = SHA256.new(data)
        verifier = pss.new(self._key.public_key())
        try:
            verifier.verify(digest, signature)
            return True
        except (ValueError, TypeError):
            return False

    def hybrid_encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """
        Encrypt arbitrary-length plaintext with a fresh AES-256-GCM session key,
        wrapping the session key with RSA-OAEP.
        Output format: wrapped_key_len(2 bytes, big-endian) || wrapped_key || aes_gcm_blob
        """
        aes = AESCipher.generate(256)
        wrapped_key = self.wrap_key(aes.key)
        aes_blob = aes.encrypt(plaintext, aad=aad)
        return len(wrapped_key).to_bytes(2, "big") + wrapped_key + aes_blob

    def hybrid_decrypt(self, envelope: bytes, aad: bytes = b"") -> bytes:
        """Unwrap the AES-256 session key with RSA-OAEP and decrypt AES-256-GCM payload."""
        if len(envelope) < 2:
            raise ValueError("invalid hybrid envelope")
        wrapped_len = int.from_bytes(envelope[:2], "big")
        if wrapped_len == 0 or len(envelope) < 2 + wrapped_len:
            raise ValueError("invalid hybrid envelope")
        wrapped_key = envelope[2:2 + wrapped_len]
        aes_blob = envelope[2 + wrapped_len:]
        aes_key = self.unwrap_key(wrapped_key)
        return AESCipher(aes_key).decrypt(aes_blob, aad=aad)


class RSAScratch:
    """From-scratch RSA-OAEP (SHA-256) wrapper around rsa_core for educational/test comparison."""

    def __init__(self, public_key: rsa_core.RSAPublicKey, private_key: rsa_core.RSAPrivateKey | None = None):
        self.public_key = public_key
        self.private_key = private_key

    @classmethod
    def generate(cls, bits: int = 1024) -> "RSAScratch":
        pub, priv = rsa_core.generate_keypair(bits=bits)
        return cls(public_key=pub, private_key=priv)

    def public_only(self) -> "RSAScratch":
        return RSAScratch(public_key=self.public_key, private_key=None)

    def encrypt(self, plaintext: bytes, label: bytes = b"") -> bytes:
        return rsa_core.encrypt_oaep(plaintext, self.public_key, label=label)

    def decrypt(self, ciphertext: bytes, label: bytes = b"") -> bytes:
        if self.private_key is None:
            raise ValueError("private key required for decryption")
        return rsa_core.decrypt_oaep(ciphertext, self.private_key, label=label)

    def wrap_key(self, symmetric_key: bytes) -> bytes:
        if len(symmetric_key) not in _VALID_AES_KEY_LENS:
            raise ValueError("AES key must be 16, 24, or 32 bytes")
        return self.encrypt(symmetric_key, label=_KEY_WRAP_LABEL)

    def unwrap_key(self, wrapped_key: bytes) -> bytes:
        key = self.decrypt(wrapped_key, label=_KEY_WRAP_LABEL)
        if len(key) not in _VALID_AES_KEY_LENS:
            raise ValueError("unwrapped key has invalid AES key length")
        return key
