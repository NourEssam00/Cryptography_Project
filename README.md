# Secure Communication Suite

**CSE461: Cryptography and Security — Fall 2026**  
A modular cryptographic suite and multi-client Secure Chat application in Python integrating symmetric block ciphers, public-key cryptography, hashing, key management, authentication, and encrypted network communication.

---

## Team Modules & Current Status

| # | Module | Location | Status |
|---|---|---|---|
| 1 | **Block Cipher Module (AES)** | `modules/aes_module/` | Completed |
| 2 | **Public Key Cryptosystem Module (RSA)** | `modules/rsa_module/` | Completed |
| 3 | **Hashing Module (SHA-256 / HMAC)** | `modules/hashing_module/` | Completed |
| 4 | **Key Management Module** | `modules/key_manager/` | Completed |
| 5 | **Authentication Module** | `modules/authentication/` | Completed |
| 6 | **Secure Chat Application (Client/Server & GUI)** | `server.py`, `gui.py`, `key_exchange.py`, `auth_handler.py`, `crypto_adapter.py` | Completed *(root integration; `communication/` & `database/` are empty stubs)* |

---

## Project Structure

```text
Cryptography_Project/
├── server.py                         # Multi-client encrypted relay server & SecureChannel protocol
├── gui.py                            # Tkinter desktop GUI client for Secure Chat
├── key_exchange.py                   # RSA-OAEP session key exchange & KeyManager server keystore setup
├── auth_handler.py                   # Encrypted login/signup packet handling & CLI user registration
├── crypto_adapter.py                 # AES-GCM + SHA-256 (scratch) message packet adapter
├── main.py                           # CLI demo showcasing AES, RSA, Hybrid AES+RSA, and Workers
├── demo_hashing.py                   # CLI demo for SHA-256, HMAC-SHA256, file hashing, and workers
├── demo_authentication.py            # CLI demo for PBKDF2 passwords, sessions, certificates, and workers
├── requirements.txt                  # Python dependencies (pycryptodome, pytest)
├── benchmarks/
│   ├── __init__.py                   # Benchmarks package marker
│   ├── benchmark.py                  # AES avalanche analysis and encryption throughput benchmark
│   ├── benchmark_rsa.py              # RSA keygen, CRT speedup, OAEP/PSS, and Hybrid scaling benchmark
│   ├── benchmark_hashing.py          # SHA-256 throughput (library vs. scratch) and avalanche benchmark
│   └── benchmark_authentication.py   # PBKDF2 cost vs. iterations, scratch vs. hashlib, certificate login latency
├── docs/
│   ├── CSE461 Project Specification.pdf
│   ├── hashing_module.md             # Module 3 design & API documentation
│   ├── key_manager_module.md         # Module 4 design & keystore format documentation
│   └── authentication_module.md      # Module 5 design & security model documentation
├── modules/
│   ├── aes_module/
│   │   ├── __init__.py               # Exports AESCipher, AESCBCScratch, EncryptionWorker, DecryptionWorker
│   │   ├── aes_core.py               # From-scratch FIPS-197 AES-128/192/256 core (educational)
│   │   ├── modes.py                  # PKCS#7 padding, CBC, and CTR modes built on aes_core
│   │   ├── aes_cipher.py             # High-level AESCipher (AES-GCM) and AESCBCScratch (CBC + HMAC-SHA256)
│   │   └── worker.py                 # Threaded queue workers (EncryptionWorker, DecryptionWorker)
│   ├── rsa_module/
│   │   ├── __init__.py               # Exports RSACipher, RSAScratch, RSAEncryptionWorker, RSADecryptionWorker, rsa_core
│   │   ├── rsa_core.py               # From-scratch RFC 8017 RSA, Miller-Rabin, CRT, and OAEP-SHA256 (educational)
│   │   ├── rsa_module.py             # High-level RSACipher (OAEP, PSS, PEM, key wrap, hybrid) & RSAScratch
│   │   └── worker.py                 # Threaded queue workers (RSAEncryptionWorker, RSADecryptionWorker)
│   ├── hashing_module/
│   │   ├── __init__.py               # Exports sha256, sha256_hex, hash/verify helpers, HMAC helpers, workers
│   │   ├── sha256_core.py            # From-scratch FIPS 180-4 SHA-256 implementation (educational)
│   │   ├── hashing_module.py         # High-level SHA-256 / HMAC-SHA256 and streaming file integrity API
│   │   └── worker.py                 # Threaded queue workers (HashingWorker, VerificationWorker)
│   ├── key_manager/
│   │   ├── __init__.py               # Exports KeyManager and keystore/distribution exceptions
│   │   └── key_manager.py            # Encrypted keystore (PBKDF2 + AES-GCM), key lifecycle, and distribution
│   └── authentication/
│       ├── __init__.py               # Public exports
│       ├── pbkdf2_core.py            # From-scratch HMAC-SHA256 + PBKDF2 (RFC 2104 / RFC 8018)
│       ├── authentication.py         # Password hashing, policy, user store, session tokens, lockout
│       ├── certificates.py           # Mini CA, RSA-PSS certificates, challenge-response login
│       └── worker.py                 # Threaded AuthenticationWorker
├── communication/                    # Empty placeholder directory (client.py, server.py)
├── database/                         # Empty placeholder directory (database.py)
└── tests/
    ├── test_block_cipher.py          # 9 unit tests for Module 1 (AES)
    ├── test_rsa.py                   # 10 unit tests for Module 2 (RSA)
    ├── test_hashing.py               # 108 unit tests for Module 3 (Hashing & HMAC)
    ├── test_key_manager.py           # 8 unit tests for Module 4 (Key Manager)
    ├── test_authentication.py        # 67 unit tests for Module 5 (Authentication)
    ├── test_integration.py           # 5 integration tests for AES + RSA together
    ├── test_hashing_integration.py   # 13 integration tests for Hashing + AES + RSA
    └── test_authentication_integration.py  # 4 integration tests for Authentication + AES + RSA + Hashing
```

---

## Setup & Installation

### Prerequisites
- **Python 3.10+** (uses PEP 604 union type syntax `X | Y`; tested on Python 3.14.4)
- **Tkinter** (included with standard Windows/macOS Python installers; on Linux install `python3-tk` to run `gui.py`)
- `pip`

### Install Dependencies
From the project root directory:

```powershell
pip install -r requirements.txt
```

`requirements.txt` specifies:
- `pycryptodome>=3.20` — production cryptographic primitives (AES-GCM, RSA-OAEP, RSA-PSS, PKCS#8 PEM)
- `pytest>=8.0` — automated test runner

---

## Architecture & Implemented Modules

### 1. Block Cipher Module (`modules/aes_module/`)
Follows a two-tier design: an educational pure-Python core and a production authenticated encryption API.

- **From-Scratch Core (`aes_core.py`, `modes.py`)**: Implements **FIPS-197 AES** for 128-, 192-, and 256-bit keys (`expand_key`, `encrypt_block`, `decrypt_block`), plus `pkcs7_pad`/`pkcs7_unpad`, `cbc_encrypt`/`cbc_decrypt`, and `ctr_crypt`. *(Not constant-time; use `AESCipher` for real data protection.)*
- **High-Level API (`aes_cipher.py`)**:
  - `AESCipher`: Production **AES-GCM** using `pycryptodome` with a fresh 12-byte random nonce per message and optional `aad`. Output format: `nonce(12) || tag(16) || ciphertext`.
  - `AESCBCScratch`: From-scratch **AES-CBC + HMAC-SHA256** (Encrypt-then-MAC) with domain-separated MAC key derivation (`sha256(b"mac|" + key)`). Output format: `iv(16) || ciphertext || mac(32)`.
- **Threaded Workers (`worker.py`)**: `EncryptionWorker` and `DecryptionWorker` queue threads.

### 2. Public Key Cryptosystem Module (`modules/rsa_module/`)
Mirrors the AES module's two-tier architecture and integrates directly with `AESCipher` for hybrid encryption.

- **From-Scratch Core (`rsa_core.py`)**: Number-theoretic primitives (`gcd`, `egcd`, `modinv`, Miller-Rabin `is_probable_prime`, `generate_prime`, `generate_keypair` with CRT parameters) and **RFC 8017 RSAES-OAEP (SHA-256 + MGF1)** (`encrypt_oaep`, `decrypt_oaep`).
- **High-Level API (`rsa_module.py`)**:
  - `RSACipher` (`pycryptodome`): Key lifecycle (`generate`, `from_pem`, `export_public_pem`, `export_private_pem` with optional PKCS#8 encryption), RSA-OAEP (`encrypt`, `decrypt`), key wrapping (`wrap_key`, `unwrap_key` with `b"aes-key-wrap"` label), RSA-PSS signatures (`sign`, `verify`), and hybrid encryption (`hybrid_encrypt`, `hybrid_decrypt`).
  - `RSAScratch`: High-level wrapper around `rsa_core`.
- **Threaded Workers (`worker.py`)**: `RSAEncryptionWorker` and `RSADecryptionWorker` for queued hybrid encryption/decryption.

### 3. Hashing Module (`modules/hashing_module/`)
Full documentation: [`docs/hashing_module.md`](docs/hashing_module.md).

- **From-Scratch Core (`sha256_core.py`)**: Pure-Python **FIPS 180-4 SHA-256** (`sha256`, `sha256_hex`).
- **High-Level API (`hashing_module.py`)**: `hash_message` / `verify_message` (supporting `backend="library"` or `backend="scratch"`), streaming `hash_file` / `verify_file`, and `generate_hmac` / `verify_hmac` (HMAC-SHA256 with constant-time `hmac.compare_digest`).
- **Threaded Workers (`worker.py`)**: `HashingWorker` and `VerificationWorker`.

### 4. Key Management Module (`modules/key_manager/`)
Full documentation: [`docs/key_manager_module.md`](docs/key_manager_module.md).

- **`KeyManager` (`key_manager.py`)**:
  - **Encrypted Keystore**: Keys are persisted as `[salt(32) | nonce(12) | tag(16) | ciphertext]` using **PBKDF2-HMAC-SHA256** (600,000 iterations) and **AES-256-GCM**.
  - **Key Lifecycle**: `generate_aes_key` (16/24/32 bytes), `generate_hmac_key`, `generate_session_secret`, `generate_rsa_keypair`, `store_key`, `load_key`, `load_rsa_key`, `rotate_aes_key`, `list_keys`, and `delete_key`.
  - **Secure Key Distribution**: `distribute_key` / `receive_key` wrap stored keys in a JSON digital envelope (ephemeral AES-256-GCM + RSA-OAEP).

### 5. Authentication Module (`modules/authentication/`)
Full documentation: [`docs/authentication_module.md`](docs/authentication_module.md).

- **Password-Based**: Salted PBKDF2-HMAC-SHA256 (`600,000` iterations, `pbkdf2_sha256$iterations$salt$hash`), `PasswordPolicy`, `UserStore` (with optional atomic JSON persistence), `PasswordAuthenticator` (5-attempt / 5-minute lockout, constant-time checks, transparent rehash), and `SessionManager` (HMAC-SHA256 signed tokens with TTL and logout revocation).
- **Certificate-Based**: `CertificateAuthority` (RSA-PSS signed JSON certificates + revocation) and `CertificateAuthenticator` / `sign_challenge` (expiring one-time nonce challenge-response bound to `server_id`).
- **From Scratch (`pbkdf2_core.py`)**: Pure-Python HMAC-SHA256 and PBKDF2-HMAC-SHA256.
- **Worker (`worker.py`)**: `AuthenticationWorker`.

### 6. Secure Chat Application (`server.py`, `gui.py`, `key_exchange.py`, `auth_handler.py`, `crypto_adapter.py`)
Integrates Modules 1–5 into a working multi-client encrypted chat system (educational hop-by-hop encrypted relay):

1. **Server Startup & Key Setup (`key_exchange.py`)**: `load_server_rsa()` unlocks or creates `server_keystore.enc` via `KeyManager` with a 2048-bit RSA keypair and exports `server_public.pem`.
2. **Session Key Exchange (`key_exchange.py`)**: For each TCP connection, the server sends a 32-byte random challenge. The client generates a fresh 256-bit AES session key via `KeyManager`, RSA-OAEP encrypts it under `server_public.pem` with `label = b"secure-chat-v1:" + challenge`, and verifies an AES-GCM `"OK"` confirmation from the server.
3. **Encrypted Authentication (`auth_handler.py`, `server.py`)**: Client login/signup payloads are encrypted with `AESCipher` (`aad=b"login-request"` / `b"login-response"`) and verified against `UserStore("users.json")` via `PasswordAuthenticator`.
4. **Authenticated Chat Relay (`server.py`, `crypto_adapter.py`, `gui.py`)**: After login, `SecureChannel` frames JSON envelopes containing `direction` (`"server"`/`"client"`) and monotonic `seq` counters (replay protection), hashed with from-scratch SHA-256 and encrypted with AES-256-GCM via `crypto_adapter.py`. The server decrypts incoming frames and re-encrypts them under the recipient's own AES session key.

*(Note: Runtime state files `server_keystore.enc`, `server_public.pem`, and `users.json` are created locally when running the server/auth handler and are excluded from Git via `.gitignore`.)*

---

## How to Run the Project

Run all commands from the repository root (`Cryptography_Project/`).

### 1. Run the Secure Chat Application (Server + GUI)

**Step 1 — Start the relay server:**
```powershell
python server.py
```
On first run, enter a keystore password when prompted. The server will generate a 2048-bit RSA keypair in `server_keystore.enc`, export `server_public.pem`, and listen on `127.0.0.1:5000`.

**Step 2 — Launch one or more GUI clients (in separate terminals):**
```powershell
python gui.py
```
- Use **Sign Up** in the GUI to create user accounts (passwords must satisfy `PasswordPolicy`: 8–128 chars, at least one letter and one digit, not a common password or containing the username), then **Log In**.
- Open a second `python gui.py` window, sign in as another user, select an online user from the sidebar, and exchange encrypted messages.
- *(Optional)* You can also register users from the terminal:
  ```powershell
  python auth_handler.py
  ```

### 2. Run the Standalone Module Demos

**AES, RSA, Hybrid Encryption & Workers (`main.py`):**
```powershell
python main.py
python main.py --interactive
```

**Hashing & Integrity (`demo_hashing.py`):**
```powershell
python demo_hashing.py
```

**Password & Certificate Authentication (`demo_authentication.py`):**
```powershell
python demo_authentication.py
```

### 3. Run the Benchmarks (`benchmarks/`)

```powershell
python -m benchmarks.benchmark
python -m benchmarks.benchmark_rsa
python -m benchmarks.benchmark_hashing
python -m benchmarks.benchmark_authentication
```

---

## How to Run the Tests

### Run the Entire Test Suite
From the repository root:
```powershell
python -m pytest -v
```

### Run Tests by Module
```powershell
# Module 1: Block Cipher (AES) — 9 tests
python -m pytest tests/test_block_cipher.py -v

# Module 2: Public Key Cryptosystem (RSA) — 10 tests
python -m pytest tests/test_rsa.py -v

# Module 3: Hashing & HMAC — 108 tests
python -m pytest tests/test_hashing.py -v

# Module 4: Key Management — 8 tests
python -m pytest tests/test_key_manager.py -v

# Module 5: Authentication — 67 tests
python -m pytest tests/test_authentication.py -v

# Cross-Module Integration — 22 tests total
python -m pytest tests/test_integration.py tests/test_hashing_integration.py tests/test_authentication_integration.py -v
```

### What Each Test File Verifies

| Test File | Count | Coverage |
|---|---:|---|
| `tests/test_block_cipher.py` | 9 | FIPS-197 Appendix C vectors (AES-128/192/256), `aes_core` vs. `pycryptodome` ECB equivalence, CBC matching & roundtrip, CTR roundtrip, GCM roundtrip & tamper/AAD failure, CBC+HMAC tamper detection, `EncryptionWorker`/`DecryptionWorker` queue pipeline. |
| `tests/test_rsa.py` | 10 | `gcd`/`egcd`/`modinv`, Miller-Rabin against composites & Carmichael numbers, keypair math & CRT vs. non-CRT equivalence, `rsa_core` OAEP interoperability with `pycryptodome`, OAEP randomness & tamper/label checks, PEM + passphrase roundtrip, OAEP size limits, `wrap_key`/`unwrap_key` label isolation, RSA-PSS signatures, `RSAScratch` wrapper. |
| `tests/test_hashing.py` | 108 | NIST SHA-256 vectors & edge cases, `sha256_core` vs. `hashlib` equivalence, `hash_message`/`verify_message` (`library` & `scratch`), HMAC-SHA256 RFC/stdlib checks, chunked file hashing & verification, `HashingWorker`/`VerificationWorker` queue pipelines and error handling. |
| `tests/test_key_manager.py` | 8 | Symmetric AES/HMAC/session key generation, RSA keypair generation, encrypted keystore persistence across reloads, wrong-password & tampered-keystore rejection, duplicate/missing alias errors, key rotation & deletion, `distribute_key`/`receive_key` envelope roundtrip. |
| `tests/test_authentication.py` | 67 | RFC 4231 HMAC-SHA256 & PBKDF2 test vectors, `pbkdf2_core` vs. `hashlib`, `PasswordPolicy`, user registration & JSON persistence, lockout & uniform error handling, transparent rehash, `SessionManager` expiry/tamper/revocation, `CertificateAuthority` & `CertificateAuthenticator` challenge-response, `AuthenticationWorker`. |
| `tests/test_integration.py` | 5 | RSA PEM sharing + `wrap_key`/`AESCipher` messaging, 64 KB+ `hybrid_encrypt`/`hybrid_decrypt` with AAD & tamper checks, signed + hybrid-encrypted exchange, `RSAScratch` + `AESCBCScratch` interoperability, `RSAEncryptionWorker`/`RSADecryptionWorker` pipeline. |
| `tests/test_hashing_integration.py` | 13 | AES + SHA-256 (`library` & `scratch`) integrity checks, `AESCBCScratch` + hashing, AES + HMAC-SHA256, RSA-PSS signed hashes, hybrid encryption + message hashing/tampering, `HashingWorker` + `AESCipher` pipeline, encrypted file integrity. |
| `tests/test_authentication_integration.py` | 4 | Certificate login + wrapped AES session key, password login token bound to AES-GCM AAD, logged-out token rejection, certificate SHA-256 fingerprinting. |

### Expected Test Result
All **224 tests** pass with exit code `0`:
```text
======================= 224 passed, 1 warning in ~22s =======================
```
*(Note: `anyio` may emit a `PytestRemovedIn10Warning` deprecation notice. Automated pytest cases currently cover Modules 1–5 and their integrations; `server.py`, `gui.py`, `key_exchange.py`, `auth_handler.py`, and `crypto_adapter.py` do not yet have dedicated pytest test files.)*
