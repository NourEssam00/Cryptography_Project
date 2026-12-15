import os
import json
import base64
import hashlib
import secrets
from typing import Dict, List, Tuple

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA


# Security Constants
PBKDF2_ITERATIONS = 600_000   # OWASP / NIST SP 800-132 recommendation
SALT_SIZE = 32                # 256-bit salt
NONCE_SIZE = 12               # 96-bit standard nonce for AES-GCM
TAG_SIZE = 16                 # 128-bit authentication tag
AES_KEY_SIZE = 32             # 256-bit AES key
RSA_KEY_SIZE = 2048           # 2048-bit RSA key


# Custom Exceptions
class KeyManagerError(Exception):
    """Base exception for KeyManager errors."""


class KeystoreError(KeyManagerError):
    """Raised when keystore decryption or file integrity fails."""


class KeyNotFoundError(KeyManagerError):
    """Raised when a requested key alias does not exist."""


class KeyAliasExistsError(KeyManagerError):
    """Raised when attempting to create a key with an existing alias."""


class KeyDistributionError(KeyManagerError):
    """Raised when key packaging or unpacking fails."""


class KeyManager:
    """
    Manages cryptographic key lifecycle: generation, encrypted storage (AES-256-GCM),
    retrieval, rotation, deletion, and secure distribution (RSA-OAEP + AES-GCM).
    """

    def __init__(self, keystore_path: str, master_password: str):
        if not master_password:
            raise ValueError("Master password cannot be empty.")
        self._path = keystore_path
        self._password = master_password
        self._keys: Dict[str, str] = {}  # {alias: base64_encoded_key}

        if os.path.exists(self._path):
            self._load_keystore()

    # ------------------------------------------------------------------
    # Key Generation
    # ------------------------------------------------------------------

    def generate_aes_key(self, alias: str, key_size: int = AES_KEY_SIZE) -> bytes:
        """Generate and store a random AES key (16, 24, or 32 bytes)."""
        if key_size not in (16, 24, 32):
            raise ValueError("AES key size must be 16, 24, or 32 bytes.")
        self._ensure_alias_available(alias)
        key = os.urandom(key_size)
        self._store_encoded(alias, key)
        return key

    def generate_hmac_key(self, alias: str) -> bytes:
        """Generate and store a 256-bit HMAC secret key."""
        self._ensure_alias_available(alias)
        key = secrets.token_bytes(32)
        self._store_encoded(alias, key)
        return key

    def generate_session_secret(self, alias: str) -> bytes:
        """Generate and store a 256-bit session token secret."""
        self._ensure_alias_available(alias)
        key = secrets.token_bytes(32)
        self._store_encoded(alias, key)
        return key

    def generate_rsa_keypair(self, alias: str, key_size: int = RSA_KEY_SIZE) -> Tuple[bytes, bytes]:
        """Generate and store an RSA keypair under '<alias>' and '<alias>.pub'."""
        priv_alias = alias
        pub_alias = f"{alias}.pub"
        if priv_alias in self._keys or pub_alias in self._keys:
            raise KeyAliasExistsError(f"RSA keypair '{alias}' already exists.")

        rsa_key = RSA.generate(key_size)
        private_pem = rsa_key.export_key(format="PEM")
        public_pem = rsa_key.publickey().export_key(format="PEM")

        self._keys[priv_alias] = base64.b64encode(private_pem).decode("utf-8")
        self._keys[pub_alias] = base64.b64encode(public_pem).decode("utf-8")
        self._save_keystore()
        return private_pem, public_pem

    # ------------------------------------------------------------------
    # Key Storage, Retrieval, Rotation & Deletion
    # ------------------------------------------------------------------

    def store_key(self, alias: str, key_bytes: bytes) -> None:
        """Store an externally provided key under the given alias."""
        self._ensure_alias_available(alias)
        self._store_encoded(alias, key_bytes)

    def load_key(self, alias: str) -> bytes:
        """Retrieve raw key bytes by alias."""
        if alias not in self._keys:
            raise KeyNotFoundError(f"Key '{alias}' not found.")
        return base64.b64decode(self._keys[alias])

    def load_rsa_key(self, alias: str) -> RSA.RsaKey:
        """Retrieve a stored RSA public or private key as a PyCryptodome RsaKey object."""
        return RSA.import_key(self.load_key(alias))

    def rotate_aes_key(self, alias: str, key_size: int = AES_KEY_SIZE) -> bytes:
        """Replace an existing symmetric key with a newly generated one."""
        if alias not in self._keys:
            raise KeyNotFoundError(f"Key '{alias}' not found for rotation.")
        new_key = os.urandom(key_size)
        self._store_encoded(alias, new_key)
        return new_key

    def list_keys(self) -> List[str]:
        """Return a sorted list of all stored key aliases."""
        return sorted(self._keys.keys())

    def delete_key(self, alias: str) -> None:
        """Permanently delete a key from the keystore."""
        if alias not in self._keys:
            raise KeyNotFoundError(f"Key '{alias}' not found.")
        del self._keys[alias]
        self._save_keystore()

    # ------------------------------------------------------------------
    # Secure Key Distribution (Digital Envelope: RSA-OAEP + AES-256-GCM)
    # ------------------------------------------------------------------

    def distribute_key(self, alias: str, recipient_public_key_pem: bytes) -> str:
        """
        Package a stored key into a JSON digital envelope encrypted for the recipient.
        Uses a fresh ephemeral AES-256-GCM key wrapped with the recipient's RSA-OAEP public key.
        """
        try:
            key_bytes = self.load_key(alias)
            recipient_key = RSA.import_key(recipient_public_key_pem)

            # Ephemeral AES key for hybrid encryption
            ephemeral_key = os.urandom(AES_KEY_SIZE)
            aes_cipher = AES.new(ephemeral_key, AES.MODE_GCM, nonce=os.urandom(NONCE_SIZE))
            ciphertext, tag = aes_cipher.encrypt_and_digest(key_bytes)

            # Encrypt ephemeral key with recipient's RSA public key
            rsa_cipher = PKCS1_OAEP.new(recipient_key)
            encrypted_ephemeral_key = rsa_cipher.encrypt(ephemeral_key)

            envelope = {
                "encrypted_key": base64.b64encode(encrypted_ephemeral_key).decode("utf-8"),
                "nonce": base64.b64encode(aes_cipher.nonce).decode("utf-8"),
                "tag": base64.b64encode(tag).decode("utf-8"),
                "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
            }
            return json.dumps(envelope)
        except KeyNotFoundError:
            raise
        except Exception as exc:
            raise KeyDistributionError(f"Failed to distribute key '{alias}': {exc}") from exc

    @staticmethod
    def receive_key(envelope_json: str, recipient_private_key_pem: bytes) -> bytes:
        """Unpack and decrypt a key envelope produced by distribute_key()."""
        try:
            envelope = json.loads(envelope_json)
            private_key = RSA.import_key(recipient_private_key_pem)

            rsa_cipher = PKCS1_OAEP.new(private_key)
            ephemeral_key = rsa_cipher.decrypt(base64.b64decode(envelope["encrypted_key"]))

            nonce = base64.b64decode(envelope["nonce"])
            tag = base64.b64decode(envelope["tag"])
            ciphertext = base64.b64decode(envelope["ciphertext"])

            aes_cipher = AES.new(ephemeral_key, AES.MODE_GCM, nonce=nonce)
            return aes_cipher.decrypt_and_verify(ciphertext, tag)
        except Exception as exc:
            raise KeyDistributionError(f"Failed to receive/unpack key: {exc}") from exc

    # ------------------------------------------------------------------
    # Internal Helpers (PBKDF2 + AES-256-GCM Encrypted Keystore)
    # ------------------------------------------------------------------

    @staticmethod
    def _derive_master_key(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
            dklen=AES_KEY_SIZE,
        )

    def _ensure_alias_available(self, alias: str) -> None:
        if alias in self._keys:
            raise KeyAliasExistsError(f"Key alias '{alias}' already exists.")

    def _store_encoded(self, alias: str, key_bytes: bytes) -> None:
        self._keys[alias] = base64.b64encode(key_bytes).decode("utf-8")
        self._save_keystore()

    def _save_keystore(self) -> None:
        plaintext = json.dumps(self._keys).encode("utf-8")
        salt = os.urandom(SALT_SIZE)
        nonce = os.urandom(NONCE_SIZE)
        master_key = self._derive_master_key(self._password, salt)

        cipher = AES.new(master_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)

        # File layout: [salt (32B) | nonce (12B) | tag (16B) | ciphertext]
        with open(self._path, "wb") as f:
            f.write(salt + nonce + tag + ciphertext)

    def _load_keystore(self) -> None:
        with open(self._path, "rb") as f:
            raw = f.read()

        header_size = SALT_SIZE + NONCE_SIZE + TAG_SIZE
        if len(raw) < header_size:
            raise KeystoreError("Keystore file is corrupted or truncated.")

        salt = raw[:SALT_SIZE]
        nonce = raw[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
        tag = raw[SALT_SIZE + NONCE_SIZE : header_size]
        ciphertext = raw[header_size:]

        master_key = self._derive_master_key(self._password, salt)
        cipher = AES.new(master_key, AES.MODE_GCM, nonce=nonce)

        try:
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            self._keys = json.loads(plaintext.decode("utf-8"))
        except Exception as exc:
            raise KeystoreError("Invalid master password or tampered keystore file.") from exc