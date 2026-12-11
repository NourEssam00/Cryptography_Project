# Secure Communication Suite

**CSE461: Cryptography and Security — Fall 2026**  
A modular cryptographic suite in Python integrating symmetric block ciphers, public-key cryptography, hashing, key management, authentication, and secure internet service communication.

---

## Team Modules & Current Status

| # | Module | Location | Status |
|---|---|---|---|
| 1 | **Block Cipher Module (AES)** | `modules/aes_module/` | Completed |
| 2 | **Public Key Cryptosystem Module (RSA)** | `modules/rsa_module/` | Completed |
| 3 | **Hashing Module (SHA-256 / MD5)** | `modules/hashing_module/` | Placeholder |
| 4 | **Key Management Module** | `modules/key_manager/` | Placeholder |
| 5 | **Authentication Module** | `modules/authentication/` | Completed |
| 6 | **Internet Services Security Module** | `communication/`, `database/` | Placeholder |

---

## Project Structure

```text
SecureCommunicationSuite/
├── main.py                         # CLI demo showcasing AES, RSA, Hybrid AES+RSA, and Workers
├── requirements.txt                # Python dependencies (pycryptodome, pytest)
├── benchmarks/
│   ├── __init__.py                 # Benchmarks package marker
│   ├── benchmark.py                # AES avalanche analysis and encryption throughput benchmark
│   ├── benchmark_rsa.py            # RSA keygen, CRT speedup, OAEP/PSS, and Hybrid scaling benchmark
│   └── benchmark_authentication.py # PBKDF2 cost vs iterations, scratch vs hashlib, certificate login latency
├── docs/
│   └── CSE461 Project Specification.pdf
├── modules/
│   ├── aes_module/
│   │   ├── __init__.py             # Exports AESCipher, AESCBCScratch, EncryptionWorker, DecryptionWorker
│   │   ├── aes_core.py             # From-scratch FIPS-197 AES-128/192/256 core (educational)
│   │   ├── modes.py                # PKCS#7 padding, CBC, and CTR modes built on aes_core
│   │   ├── aes_cipher.py           # High-level AESCipher (AES-GCM) and AESCBCScratch (CBC + HMAC-SHA256)
│   │   └── worker.py               # Threaded queue workers (EncryptionWorker, DecryptionWorker)
│   ├── rsa_module/
│   │   ├── __init__.py             # Exports RSACipher, RSAScratch, RSAEncryptionWorker, RSADecryptionWorker, rsa_core
│   │   ├── rsa_core.py             # From-scratch RFC 8017 RSA, Miller-Rabin, CRT, and OAEP-SHA256 (educational)
│   │   ├── rsa_module.py           # High-level RSACipher (OAEP, PSS, PEM, key wrap, hybrid) & RSAScratch
│   │   └── worker.py               # Threaded queue workers (RSAEncryptionWorker, RSADecryptionWorker)
│   ├── hashing_module/             # Module 3 placeholder
│   ├── key_manager/                # Module 4 placeholder
│   └── authentication/
│       ├── __init__.py             # Public exports
│       ├── pbkdf2_core.py          # From-scratch HMAC-SHA256 + PBKDF2 (RFC 2104 / RFC 8018)
│       ├── authentication.py       # Password hashing, policy, user store, session tokens, lockout
│       ├── certificates.py         # Mini CA, RSA-PSS certificates, challenge-response login
│       └── worker.py               # Threaded AuthenticationWorker
├── communication/                  # Module 6 client/server placeholders
├── database/                       # Database storage placeholder
└── tests/
    ├── test_block_cipher.py        # 9 unit tests for Module 1 (AES)
    ├── test_rsa.py                 # 10 unit tests for Module 2 (RSA)
    ├── test_integration.py         # 5 integration tests for AES + RSA together
    ├── test_aes.py                 # Placeholder
    ├── test_hashing.py             # Placeholder
    ├── test_authentication.py      # 67 unit tests for Module 5 (Authentication)
    └── test_authentication_integration.py  # 4 tests: Authentication + AES + RSA + hashing
```

---

## Setup & Installation

### Prerequisites
- **Python 3.10+** (uses PEP 604 union type syntax `X | Y`; tested on Python 3.14.4)
- `pip`

### Install Dependencies
From the project root directory (`SecureCommunicationSuite/`):

```powershell
pip install -r requirements.txt
```

`requirements.txt` specifies:
- `pycryptodome>=3.20` — production cryptographic primitives (AES-GCM, RSA-OAEP, RSA-PSS, PKCS#8 PEM)
- `pytest>=8.0` — automated test runner

---

## Implemented Modules in Detail

### 1. Block Cipher Module (`modules/aes_module/`)

Follows a two-tier design: an educational pure-Python core and a production authenticated encryption API.

- **From-Scratch Core (`aes_core.py`, `modes.py`)**
  - Implements **FIPS-197 AES** for 128-, 192-, and 256-bit keys (`expand_key`, `encrypt_block`, `decrypt_block`), including GF($2^8$) arithmetic, S-box generation, `SubBytes`, `ShiftRows`, `MixColumns`, and `AddRoundKey`.
  - Implements `pkcs7_pad` / `pkcs7_unpad`, `cbc_encrypt` / `cbc_decrypt`, and `ctr_crypt`.
  - *Note:* Pure-Python table/branch operations are not constant-time; use `AESCipher` for real data protection.
- **High-Level API (`aes_cipher.py`)**
  - `AESCipher`: Production **AES-GCM** using `pycryptodome` with a fresh 12-byte random nonce per message and optional Associated Authenticated Data (`aad`). Output format: `nonce(12) || tag(16) || ciphertext`.
  - `AESCBCScratch`: From-scratch **AES-CBC + HMAC-SHA256** (Encrypt-then-MAC) with domain-separated MAC key derivation (`sha256(b"mac|" + key)`). Output format: `iv(16) || ciphertext || mac(32)`.
- **Threaded Workers (`worker.py`)**
  - `EncryptionWorker` and `DecryptionWorker`: Daemon `threading.Thread` workers reading from an input `queue.Queue` and writing to an output `queue.Queue` until a `None` sentinel is received. `DecryptionWorker` catches `ValueError` on integrity failures and pushes the exception to the output queue.

### 2. Public Key Cryptosystem Module (`modules/rsa_module/`)

Mirrors the AES module's two-tier architecture and integrates directly with `AESCipher` for hybrid encryption.

- **From-Scratch Core (`rsa_core.py`)**
  - Number-theoretic primitives using `secrets`: `gcd`, iterative `egcd`, `modinv`, Miller-Rabin `is_probable_prime` (40 rounds + small-prime trial division), `generate_prime`, and `generate_keypair` (minimum 512 bits, enforcing `|p - q|` separation and computing CRT parameters `dp`, `dq`, `qinv`).
  - Raw operations `encrypt_int` and CRT-accelerated `decrypt_int`.
  - **RFC 8017 RSAES-OAEP (SHA-256 + MGF1)** implemented from scratch (`mgf1`, `oaep_encode`, `oaep_decode`, `encrypt_oaep`, `decrypt_oaep`) using constant-time `hmac.compare_digest` for label hash verification.
  - *Note:* Python big-integer `pow` is not constant-time against side-channel attacks; use `RSACipher` for production.
- **High-Level API (`rsa_module.py`)**
  - `RSACipher` (backed by `pycryptodome`):
    - **Key lifecycle**: `generate(bits=2048)`, `from_pem()`, `export_public_pem()`, `export_private_pem(passphrase=...)` (PKCS#8, encrypted with `scryptAndAES128-CBC` when a passphrase is provided), and `public_only()`.
    - **Asymmetric encryption (RSA-OAEP + SHA-256)**: `encrypt()` and `decrypt()` for short payloads up to `max_oaep_bytes` (190 bytes for a 2048-bit key).
    - **AES key wrapping**: `wrap_key()` and `unwrap_key()` validate 16/24/32-byte AES keys and bind a dedicated OAEP label (`b"aes-key-wrap"`) to prevent cross-protocol confusion with standard `encrypt()` calls.
    - **Digital signatures (RSA-PSS + SHA-256)**: `sign()` and `verify()` for message authenticity and non-repudiation.
    - **Hybrid encryption**: `hybrid_encrypt(plaintext, aad=b"")` and `hybrid_decrypt(envelope, aad=b"")` combine `RSACipher` and `AESCipher`.
  - `RSAScratch`: High-level wrapper around `rsa_core` supporting `generate`, `public_only`, `encrypt`, `decrypt`, `wrap_key`, and `unwrap_key`.
- **Threaded Workers (`worker.py`)**
  - `RSAEncryptionWorker` and `RSADecryptionWorker`: Threaded queue workers that encrypt and decrypt arbitrary-length queued messages via `hybrid_encrypt` and `hybrid_decrypt`.

### Authentication Module — Module 5 (`modules/authentication/`)

Supports both mechanisms allowed by the spec. Full write-up: `docs/authentication_module.md`.

- **Password-based**: passwords are stored as salted PBKDF2-HMAC-SHA256 (600,000 iterations,
  format `pbkdf2_sha256$iterations$salt$hash`) and compared in constant time. `PasswordAuthenticator`
  adds a password policy, a 5-attempt / 5-minute lockout, identical errors and timing for unknown
  users, transparent rehash when iterations are raised, and optional JSON persistence.
  After login, `SessionManager` issues HMAC-SHA256 signed tokens (hashing module) with expiry and logout revocation.
- **Certificate-based**: `CertificateAuthority` issues RSA-PSS signed certificates (RSA module) and can revoke them.
  `CertificateAuthenticator` runs a challenge-response login: the client signs a one-time, expiring nonce
  bound to the server id, proving it holds the private key behind its certificate.
- **From scratch**: `pbkdf2_core.py` implements HMAC and PBKDF2 on the team's pure-Python SHA-256, checked
  against RFC 4231 / PBKDF2 test vectors and `hashlib`.
- **Worker**: `AuthenticationWorker` processes `(username, password)` requests from a queue.

```powershell
python demo_authentication.py
python -m benchmarks.benchmark_authentication
```

### 3. How AES + RSA Work Together (Hybrid Cryptosystem)

Direct RSA-OAEP cannot encrypt payloads larger than `key_bytes - 2 * 32 - 2` (190 bytes for RSA-2048) and is computationally expensive for bulk data. The suite solves this using **hybrid encryption**:

1. Sender generates a fresh 256-bit `AESCipher` session key.
2. Sender wraps the 32-byte AES key with the recipient's RSA public key (`wrap_key`, RSA-OAEP-SHA256).
3. Sender encrypts arbitrary-length plaintext (plus optional `aad`) with `AESCipher` (AES-256-GCM).
4. Sender optionally signs the plaintext with their own RSA private key (`sign`, RSA-PSS-SHA256).
5. The hybrid envelope is packed as:
   ```text
   wrapped_key_len (2 bytes, big-endian) || wrapped_key || aes_gcm_blob
   ```
   where `aes_gcm_blob` is `nonce(12) || tag(16) || ciphertext`.
6. Recipient unwraps the AES session key with their RSA private key (`unwrap_key`), decrypts and authenticates `aes_gcm_blob` with `AESCipher`, and verifies the sender's RSA-PSS signature if attached.

---

## How to Run the Project

### Run the Demo (`main.py`)

**Non-interactive showcase** (demonstrates AES, RSA, Hybrid AES+RSA, tamper detection, and threaded workers):
```powershell
python main.py
```

**Interactive mode** (prompts you to enter a custom message and optional AAD metadata):
```powershell
python main.py --interactive
```

#### Expected Demo Output (`python main.py`)
Hex previews and lengths of random values change per run, while sizes, plaintext outputs, verification booleans, and tamper rejection must match:
- **Section 1 (`Block Cipher Module (AES)`)**: Shows a 32-byte AES-256 key, an 85-byte GCM ciphertext, decrypted text `Symmetric confidentiality and integrity with AES-256-GCM.`, and `From-scratch AES-128-CBC + HMAC-SHA256`.
- **Section 2 (`Public Key Cryptosystem Module (RSA)`)**: Shows `2048 bits (max direct OAEP = 190 bytes)`, 256-byte RSA-OAEP ciphertext, decrypted `Short asymmetric payload (RSA-OAEP)`, and `RSA-PSS verify : True`.
- **Section 3 (`Integrated AES + RSA Secure Communication`)**:
  - `[Key Exchange]` wraps a 32-byte AES key into 256 bytes and decrypts `Session message using wrapped AES key`.
  - `[Hybrid]` encrypts a 476-byte payload into a 762-byte envelope, verifies `Signature valid : True`, and recovers the plaintext.
  - `[Tamper Check]` flips a bit in the envelope and prints `Rejected : MAC check failed`.
- **Section 4 (`Threaded Hybrid Worker Pipeline`)**: Encrypts and decrypts `[b'Packet 1: Hello Bob', b'Packet 2: Hybrid RSA+AES stream']` through queue workers.

### Run the Benchmarks (`benchmarks/`)

Run either script directly or as a module from the project root:

**AES Benchmark (Module 1):**
```powershell
python benchmarks\benchmark.py
# or: python -m benchmarks.benchmark
```
Runs avalanche-effect trials (plaintext-bit and key-bit flip Hamming distances) for AES-128/192/256 and measures throughput for from-scratch AES-CBC vs. `pycryptodome` AES-256-GCM.

**RSA & Hybrid Benchmark (Module 2 + Integration):**
```powershell
python benchmarks\benchmark_rsa.py
# or: python -m benchmarks.benchmark_rsa
```
Measures:
1. Key generation latency (`RSACipher.generate` vs. from-scratch `rsa_core.generate_keypair` across 1024/2048/3072 bits).
2. From-scratch CRT vs. non-CRT decryption speedup (~2.9–3.0x faster at 1024/2048 bits).
3. Asymmetric operation latency comparing public exponent $e = 65537$ (`OAEP-enc`, `PSS-verify`) against private exponent $d$ (`OAEP-dec`, `PSS-sign`).
4. Hybrid encryption (`RSA-2048 + AES-256-GCM`) vs. raw `AES-256-GCM` across `128 B`, `4 KB`, `64 KB`, and `1 MB` payloads (demonstrating RSA's fixed key-wrapping overhead amortizing to ~703 MB/s at 1 MB).

---

## How to Run the Tests

### Run All Tests
```powershell
python -m pytest -v
```

### Run Tests by Module
```powershell
# Module 1: Block Cipher (AES) — 9 tests
python -m pytest tests/test_block_cipher.py -v

# Module 2: Public Key Cryptosystem (RSA) — 10 tests
python -m pytest tests/test_rsa.py -v

# Integration: AES + RSA together — 5 tests
python -m pytest tests/test_integration.py -v
```

### What Each Test File Verifies

| Test File | Count | Coverage |
|---|---|---|
| `tests/test_block_cipher.py` | 9 | FIPS-197 Appendix C vectors (AES-128/192/256), `aes_core` vs. `pycryptodome` ECB equivalence, CBC matching & roundtrip, CTR roundtrip, GCM roundtrip & tamper/AAD failure, CBC+HMAC tamper detection, `EncryptionWorker`/`DecryptionWorker` queue pipeline. |
| `tests/test_rsa.py` | 10 | `gcd`/`egcd`/`modinv`, Miller-Rabin against composites & Carmichael numbers (`561`, `1105`, `1729`, `2465`, `2821`, `6601`), keypair math & CRT vs. non-CRT equivalence, `rsa_core` OAEP interoperability with `pycryptodome` `PKCS1_OAEP`, OAEP randomness & tamper/label checks, PEM + passphrase roundtrip, OAEP size limits, `wrap_key`/`unwrap_key` label isolation, RSA-PSS signatures, `RSAScratch` wrapper. |
| `tests/test_integration.py` | 5 | Bob public-PEM sharing + Alice `wrap_key`/`AESCipher` messaging, 64 KB+ `hybrid_encrypt`/`hybrid_decrypt` with AAD and key/payload tampering, signed + hybrid-encrypted exchange (`sign` + `hybrid_encrypt` / `hybrid_decrypt` + `verify`), `RSAScratch` + `AESCBCScratch` interoperability, `RSAEncryptionWorker`/`RSADecryptionWorker` threaded pipeline. |

### Expected Test Result
All **24 tests** should pass with exit code `0`:
```text
======================== 24 passed, 1 warning in ~2-7s ========================
```
*(Note: `anyio` may emit a `PytestRemovedIn10Warning` deprecation notice; all 24 test assertions pass.)*

---

## Quick Usage Examples

### Hybrid Encryption + Digital Signature (Alice -> Bob)
```python
from modules.rsa_module import RSACipher

alice = RSACipher.generate(2048)
bob = RSACipher.generate(2048)

# Share public keys as PEM
bob_pub = RSACipher.from_pem(bob.export_public_pem())
alice_pub = RSACipher.from_pem(alice.export_public_pem())

message = b"Large confidential payload..." * 50
aad = b"from=alice;to=bob"

# Alice signs and hybrid-encrypts
signature = alice.sign(message)
envelope = bob_pub.hybrid_encrypt(message, aad=aad)

# Bob decrypts and verifies
plaintext = bob.hybrid_decrypt(envelope, aad=aad)
assert alice_pub.verify(plaintext, signature)
```

### Explicit AES Session Key Exchange
```python
from modules.aes_module import AESCipher
from modules.rsa_module import RSACipher

bob = RSACipher.generate(2048)
bob_pub = bob.public_only()

# Sender creates AES-256 session key and wraps it with recipient's RSA public key
alice_aes = AESCipher.generate(256)
wrapped_key = bob_pub.wrap_key(alice_aes.key)
ciphertext = alice_aes.encrypt(b"Hello over insecure channel")

# Recipient unwraps the AES key and decrypts
bob_aes = AESCipher(bob.unwrap_key(wrapped_key))
assert bob_aes.decrypt(ciphertext) == b"Hello over insecure channel"
```
