# Hashing Module — SHA-256

## Overview

The hashing module provides message and file integrity verification
for the Secure Communication Suite. It implements SHA-256 using
both a pure Python implementation and the standard hashlib library.

The module also supports HMAC-SHA256 for shared-key message
authentication and threaded workers for queue-based processing.

## Objectives

- Generate SHA-256 message digests.
- Verify the integrity of received messages.
- Implement SHA-256 from scratch for educational purposes.
- Provide an efficient library-based implementation.
- Support file integrity verification and HMAC-SHA256.
- Integrate with the AES and RSA modules.
- Evaluate correctness, performance, and avalanche behavior.

## Why SHA-256?

SHA-256 produces a fixed 256-bit digest regardless of the input size.
It was selected instead of MD5 because MD5 has known collision
vulnerabilities.

SHA-256 is deterministic and designed to resist preimage,
second-preimage, and collision attacks.

A hash cannot be decrypted to recover the original message.

## Module Structure

| File | Responsibility |
| --- | --- |
| sha256_core.py | Pure Python SHA-256 algorithm |
| hashing_module.py | Hashing, HMAC, and integrity API |
| worker.py | Threaded hashing and verification |
| __init__.py | Public module exports |
| tests/test_hashing.py | Unit tests |
| tests/test_hashing_integration.py | AES and RSA integration tests |
| benchmarks/benchmark_hashing.py | Performance and avalanche analysis |
| demo_hashing.py | Module demonstration |

## SHA-256 Implementation

The from-scratch implementation follows the SHA-256 algorithm
specified in FIPS 180-4.

The algorithm consists of the following stages:

1. Convert the message into bytes.
2. Append the padding bit and required zero bits.
3. Append the original message length as a 64-bit integer.
4. Divide the padded message into 512-bit blocks.
5. Expand each block from 16 words into 64 words.
6. Perform 64 compression rounds per block.
7. Update the eight 32-bit hash state values.
8. Combine the state values into a 256-bit digest.

The core implementation returns either a 32-byte digest or a
64-character hexadecimal digest.

## Public API

| Function | Description |
| --- | --- |
| sha256(data) | Return the raw from-scratch digest |
| sha256_hex(data) | Return the from-scratch hexadecimal digest |
| hash_message(message, backend="library") | Generate a message hash |
| verify_message(message, expected_hash, backend="library") | Verify message integrity |
| hash_file(file_path, chunk_size=65536) | Hash a file in chunks |
| verify_file(file_path, expected_hash) | Verify file integrity |
| generate_hmac(message, key) | Generate an HMAC-SHA256 tag |
| verify_hmac(message, key, expected_hmac) | Verify an HMAC tag |

## Usage

### Message hashing

```python
from modules.hashing_module import hash_message, verify_message

message = "Secure Communication Suite"

digest = hash_message(message)

assert verify_message(message, digest)
assert not verify_message("Modified message", digest)
```

### From-scratch backend

```python
from modules.hashing_module import hash_message

library_hash = hash_message("abc", backend="library")
scratch_hash = hash_message("abc", backend="scratch")

assert library_hash == scratch_hash
```

### HMAC-SHA256

```python
import secrets

from modules.hashing_module import generate_hmac, verify_hmac

key = secrets.token_bytes(32)
message = "Authenticated message"

tag = generate_hmac(message, key)

assert verify_hmac(message, key, tag)
assert not verify_hmac("Modified message", key, tag)
```

HMAC uses a shared secret key to provide message authentication
and integrity. The key must be securely generated, distributed,
and stored.

### File integrity

```python
from modules.hashing_module import hash_file, verify_file

digest = hash_file("requirements.txt")

assert verify_file("requirements.txt", digest)
```

Files are processed in chunks to avoid loading the entire file
into memory.

### Threaded workers

```python
from queue import Queue
from modules.hashing_module import HashingWorker

messages = Queue()
hashes = Queue()

worker = HashingWorker(messages, hashes)
worker.start()

messages.put("Hello")
messages.put(None)

worker.join()

print(hashes.get())
```

The workers use input and output queues. A None sentinel stops
the worker. Invalid requests are returned as exception objects.

An optional secret key enables HMAC mode.

## Integration

The hashing module integrates with AES and RSA without modifying
their internal implementations.

- AES provides confidentiality and authenticated encryption.
- RSA supports secure key exchange and digital signatures.
- SHA-256 provides integrity against a trusted reference digest.
- HMAC provides shared-key authentication and integrity.

AES-GCM already provides authenticated integrity. SHA-256 can
serve as an additional application-level integrity check.

## Testing

The hashing module includes:

| Category | Passed |
| --- | ---: |
| SHA-256 core tests | 28 |
| High-level API tests | 62 |
| Threaded worker tests | 18 |
| AES and RSA integration tests | 13 |
| Total hashing contribution | 121 |
| Existing project tests | 24 |
| Complete project test suite | 145 |

All 145 tests passed on Windows using Python 3.12.10.

The tests cover known-answer vectors, padding boundaries, binary
and Unicode inputs, RFC 4231 HMAC vectors, invalid inputs, file
modification, worker shutdown, and AES/RSA interoperability.

Run the tests from the repository root:

```bash
python -m pytest tests/test_hashing.py -v
python -m pytest tests/test_hashing_integration.py -v
python -m pytest -q
```

## Performance Evaluation

The benchmark compares the average execution time of the
hashlib and pure Python implementations.

| Input (bytes) | Library (ms) | Scratch (ms) | Speedup |
| ---: | ---: | ---: | ---: |
| 64 | 0.001424 | 0.475603 | 333.99x |
| 1024 | 0.006130 | 4.261096 | 695.12x |
| 4096 | 0.011866 | 15.805524 | 1332.00x |
| 16384 | 0.050630 | 65.172440 | 1287.23x |
| 65536 | 0.146300 | 261.832210 | 1789.69x |
| 262144 | 0.569320 | 959.012460 | 1684.49x |

Both implementations produced identical digests for all
benchmark input sizes.

The library backend is significantly faster because it uses
optimized native code. It is therefore selected as the default
backend, while the scratch backend demonstrates the internal
SHA-256 operations.

Performance results depend on hardware, software, and system load.

## Avalanche Effect

A single input bit was changed in the message
"Secure Communication Suite".

The resulting SHA-256 digest differed by 140 out of 256 bits,
giving an avalanche effect of 54.69%.

A statistical experiment using 1000 trials and the library
backend produced the following results:

| Metric | Result |
| --- | ---: |
| Trials | 1000 |
| Changed input bits per trial | 1 |
| Minimum changed output bits | 102 |
| Maximum changed output bits | 155 |
| Average changed output bits | 128.10 |
| Standard deviation | 8.04 bits |
| Average avalanche effect | 50.04% |
| Ideal average | 50.00% |

The results are consistent with the expected diffusion behavior
of SHA-256. However, avalanche testing alone does not prove
cryptographic security.

Run the benchmark using:

```bash
python -m benchmarks.benchmark_hashing
```

## Security Considerations and Limitations

- SHA-256 provides integrity only when the reference digest
  is trusted.
- An attacker could replace both a message and its unprotected
  hash.
- HMAC or digital signatures can provide authenticated integrity.
- Raw SHA-256 is not suitable for password storage.
- The scratch implementation is educational and processes the
  complete input in memory.
- The library backend should be preferred for practical use.
- Threading supports queue-based processing but does not guarantee
  faster hashing.
- Integration with the remaining suite modules depends on their
  final interfaces.

## References

1. NIST FIPS PUB 180-4, Secure Hash Standard (SHS).
   https://doi.org/10.6028/NIST.FIPS.180-4

2. RFC 2104, HMAC: Keyed-Hashing for Message Authentication.
   https://www.rfc-editor.org/rfc/rfc2104

3. RFC 4231, Identifiers and Test Vectors for HMAC-SHA.
   https://www.rfc-editor.org/rfc/rfc4231

4. Python hashlib documentation.
   https://docs.python.org/3/library/hashlib.html

5. Python hmac documentation.
   https://docs.python.org/3/library/hmac.html
