# Key Management Module Documentation

## 1. Overview
The Key Management Module (`modules/key_manager/key_manager.py`) is responsible for managing the complete cryptographic key lifecycle within the Secure Communication Suite. It provides centralized, secure key generation, encrypted storage at rest, key retrieval, key rotation, deletion, and secure key distribution across peers.

## 2. Design & Cryptographic Mechanisms

### 2.1 Master Key Derivation (PBKDF2-HMAC-SHA256)
The master password supplied by the user is never stored on disk or used directly as an encryption key. Instead, it is passed through **PBKDF2-HMAC-SHA256** with:
- A fresh **32-byte (256-bit) cryptographically random salt** generated on every save.
- **600,000 iterations** (aligned with NIST SP 800-132 and OWASP recommendations) to resist offline brute-force attacks.
- A derived **32-byte (256-bit)** master encryption key.

### 2.2 Encrypted Keystore at Rest (AES-256-GCM)
All managed keys are stored in a JSON dictionary (Base64-encoded) and encrypted on disk using **AES-256-GCM** (Authenticated Encryption with Associated Data).
- **On-disk binary layout:** `[ Salt (32 bytes) | Nonce (12 bytes) | Auth Tag (16 bytes) | Ciphertext ]`
- **Why AES-GCM?** Unlike unauthenticated modes (e.g., CBC), GCM produces a 128-bit authentication tag that immediately detects both wrong master passwords and any byte-level tampering of the keystore file.
- A fresh 12-byte nonce and 32-byte salt are generated on every write, ensuring semantic security (saving the same keys twice produces completely different ciphertexts).

### 2.3 Secure Key Distribution (Digital Envelope)
To share a symmetric key securely with another party over an untrusted network, `distribute_key()` implements a **hybrid digital envelope** pattern:
1. Generates a fresh ephemeral 256-bit AES-GCM key.
2. Encrypts the target key using the ephemeral AES-GCM key (providing confidentiality and integrity).
3. Wraps (encrypts) the ephemeral AES key using the recipient's **RSA-2048 public key with OAEP padding**.
4. Packages the `encrypted_key`, `nonce`, `tag`, and `ciphertext` into a JSON envelope.

The recipient calls `KeyManager.receive_key()` with their RSA private key to unwrap the ephemeral key and decrypt the original key.

## 3. Core Functions & API
| Method | Description |
| :--- | :--- |
| `generate_aes_key(alias, key_size=32)` | Generates and stores a random AES key (16, 24, or 32 bytes). |
| `generate_hmac_key(alias)` | Generates and stores a 256-bit secret key for HMAC authentication. |
| `generate_session_secret(alias)` | Generates and stores a 256-bit secret for session token signing. |
| `generate_rsa_keypair(alias, key_size=2048)` | Generates an RSA keypair and stores private (`<alias>`) and public (`<alias>.pub`) PEM keys. |
| `store_key(alias, key_bytes)` | Stores an externally provided key under the specified alias. |
| `load_key(alias)` / `load_rsa_key(alias)` | Retrieves raw key bytes or a PyCryptodome `RsaKey` object. |
| `rotate_aes_key(alias)` | Replaces an existing symmetric key with a newly generated key. |
| `delete_key(alias)` / `list_keys()` | Permanently removes a key or returns a sorted list of stored aliases. |
| `distribute_key(alias, recipient_pub_pem)` | Packages a stored key into an RSA-OAEP + AES-GCM JSON envelope. |
| `receive_key(envelope_json, recipient_priv_pem)` | Static method that unpacks and verifies a received key envelope. |

## 4. Integration with Other Modules
- **Block Cipher Module (`aes_module`):** Raw 32-byte keys returned by `load_key()` can be passed directly to `AESCipher(key)`.
- **Public Key Module (`rsa_module`):** PEM-encoded keys returned by `load_key()` can be loaded directly via `RSACipher.from_pem(pem_bytes)`.
- **Hashing & Authentication Modules:** Uses `generate_hmac_key()` and `generate_session_secret()` for MAC and token signing secrets.

## 5. Testing & Verification
The module is validated via `tests/test_key_manager.py` using `pytest` (8 automated test cases):
1. **Symmetric Key Generation & Retrieval:** Verifies AES, HMAC, and session key generation and lossless retrieval.
2. **RSA Keypair Generation:** Verifies 2048-bit PEM export and `RsaKey` loading.
3. **Persistence Across Reloads:** Confirms keys survive closing and reopening the encrypted keystore.
4. **Wrong Password Rejection:** Ensures opening the keystore with an incorrect password raises `KeystoreError`.
5. **Tamper Detection:** Flips a bit in the saved keystore file and confirms AES-GCM rejects it with `KeystoreError`.
6. **Alias Validation:** Verifies duplicate aliases raise `KeyAliasExistsError` and missing aliases raise `KeyNotFoundError`.
7. **Key Rotation & Deletion:** Confirms keys can be rotated to new values and permanently deleted.
8. **Secure Key Distribution:** Verifies Bob can unpack a key distributed to him, while an adversary (Eve) is rejected with `KeyDistributionError`.

