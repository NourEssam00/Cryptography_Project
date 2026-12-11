# Authentication Module

## Overview

This module answers one question for the rest of the suite: is the person (or
program) on the other end really who they say they are?

The project specification allows password-based or certificate-based
authentication. We implemented both, because they solve different problems.
Passwords are what an ordinary user has. Certificates suit machines and users
who already hold an RSA key pair, and they never send a shared secret over the
network at all.

The module reuses the work of the other modules instead of bringing in new
primitives. Password hashing is built on the team's SHA-256, session tokens are
signed with the hashing module's HMAC-SHA256, and certificates are signed and
verified with the RSA module's RSA-PSS.

## Files

| File | Contents |
| --- | --- |
| `modules/authentication/pbkdf2_core.py` | HMAC-SHA256 and PBKDF2 written from scratch on top of `sha256_core` |
| `modules/authentication/authentication.py` | Password hashing, password policy, user store, session tokens, `PasswordAuthenticator` |
| `modules/authentication/certificates.py` | Certificates, the certificate authority, challenge-response login |
| `modules/authentication/worker.py` | `AuthenticationWorker` thread for queued logins |
| `tests/test_authentication.py` | 67 unit tests |
| `tests/test_authentication_integration.py` | 4 tests with AES, RSA and hashing |
| `demo_authentication.py` | Walk-through of every feature |
| `benchmarks/benchmark_authentication.py` | Timing numbers used in the report |

## Part 1: Password-based authentication

### Why a plain SHA-256 hash is not enough

Storing `SHA-256(password)` looks safe because a hash cannot be reversed, but
there are two problems. Identical passwords give identical hashes, so one
precomputed table cracks every user who chose "Cairo2024". And SHA-256 is fast
on purpose: our benchmark measured over 200,000 hashes per second on a single
CPU core, and a GPU does billions. A fast hash helps the attacker.

### What we store instead

Each user gets a random 16-byte salt, and we store
`PBKDF2-HMAC-SHA256(password, salt, 600,000 iterations)`. The salt makes every
hash unique, so precomputed tables are useless. The 600,000 iterations (the
current OWASP recommendation) make each guess cost about 100 ms.

The stored string carries everything needed to check it later:

```text
pbkdf2_sha256$600000$<salt in base64>$<hash in base64>
```

Because the iteration count is saved with each hash, we can raise it in the
future. When a user with an old, weaker hash logs in successfully, the module
re-hashes their password with the new setting (`needs_rehash`).

Verification recomputes the hash with the stored salt and compares the result
using `hmac.compare_digest`, which takes the same time whether the first byte
or the last byte differs. A normal `==` stops at the first difference, and
that timing difference can leak information.

### From-scratch PBKDF2

`pbkdf2_core.py` implements HMAC (RFC 2104) and PBKDF2 (RFC 8018) by hand,
using the team's pure-Python SHA-256. HMAC pads the key to 64 bytes, XORs it
with the constants `0x36` and `0x5c`, and hashes twice. PBKDF2 then chains
HMAC calls: `U1 = HMAC(P, S || i)`, `Uj = HMAC(P, Uj-1)`, and XORs all the
`U` values together.

The tests check this code against the official RFC 4231 HMAC vector, three
published PBKDF2-HMAC-SHA256 vectors (1, 2 and 4096 iterations), and against
Python's `hashlib` for several key and output lengths. As with the AES and RSA
modules, the from-scratch version exists for understanding. It is about 3,000
times slower than `hashlib`, so the production path uses `hashlib.pbkdf2_hmac`.

### Rules around login

Hashing is only part of it. `PasswordAuthenticator` adds the following:

- **Password policy.** At least 8 characters with a letter and a digit, not a
  common password, and not containing the username. There is also a
  128-character maximum, because PBKDF2 on a huge input could be used to burn
  server CPU.
- **Lockout.** After 5 wrong passwords in a row the account is locked for 5
  minutes. During that time even the correct password is refused. This turns
  an online guessing attack from thousands of tries per second into about one
  try per minute.
- **No username enumeration.** A wrong password and an unknown username give
  exactly the same error message. For unknown usernames the module still runs
  a full PBKDF2 computation against a dummy hash, so the response time does
  not give the answer away either.
- **Thread safety.** The user store is protected by a lock, but the slow
  PBKDF2 step runs outside it, so several login workers can check passwords
  in parallel.

Users can be kept in memory or saved to a JSON file. The file holds only
hashes, and it is written to a temporary file first and then renamed, so a
crash mid-write cannot corrupt it.

### Session tokens

After a successful login the user receives a token, so the password is sent
once rather than with every request:

```text
base64url({"sub": "ahmed", "iat": ..., "exp": ..., "jti": random id}) . HMAC-SHA256(server key, payload)
```

The HMAC is computed with the hashing module's `generate_hmac` using a secret
key that only the server knows. If someone changes `"sub"` to `"admin"` or
extends the expiry, the HMAC no longer matches and the token is rejected.
Tokens expire after one hour by default. Logging out adds the token's random
id to a revocation list, so a stolen token stops working immediately rather
than at expiry.

## Part 2: Certificate-based authentication

### The certificate

A certificate is a statement signed by a trusted authority: "this public key
belongs to alice, from date X to date Y". Ours holds a serial number, subject,
issuer, the subject's RSA public key in PEM form, validity dates, and a flag
saying whether it is a CA. We encode it as JSON with sorted keys rather than
X.509's ASN.1 encoding, which keeps it readable in the report. The idea is the
same as X.509: the CA signs every field except the signature itself (the
"to-be-signed" bytes).

### The certificate authority

`CertificateAuthority` generates an RSA-2048 key pair and a self-signed root
certificate. It issues certificates by signing them with RSA-PSS-SHA256
through the RSA module, and keeps a list of revoked serial numbers.

### How the server checks a certificate

`verify_certificate` rejects a certificate if any of these fail:

1. It was issued by the trusted CA, and the CA's signature over it verifies.
2. The current time is inside its validity period.
3. Its serial number is not on the revocation list.
4. It is not itself a CA certificate.

### Proving ownership: challenge-response

A certificate is public. Anyone can copy Alice's certificate, so presenting it
proves nothing by itself. The user also has to show they hold the matching
private key:

1. The client sends its certificate.
2. The server checks it and replies with a random 32-byte nonce.
3. The client signs `"CSE461-AUTH-v1" | server id | certificate serial | nonce`
   with its private key.
4. The server verifies that signature using the public key inside the
   certificate. If it checks out, the user is whoever the certificate names.

Every part of the signed message has a job. The nonce is random and can be used
once only (the server deletes it as soon as it is checked), and it expires
after 60 seconds, so a recorded login cannot be replayed. The server id stops a
malicious server from forwarding our challenge to a different server and
reusing the answer. The context string keeps these signatures from being
confused with RSA signatures made for other purposes in the suite. The
certificate is checked a second time when the response arrives, in case it was
revoked in the middle of the handshake.

The password never exists in this flow, and the private key never leaves the
client.

## Answers to the Phase 3 questions

**What authentication mechanisms are implemented?**
Password-based authentication with salted PBKDF2-HMAC-SHA256 hashing, account
lockout and HMAC-signed session tokens; and certificate-based authentication
with a certificate authority, RSA-PSS signed certificates, revocation, and an
RSA challenge-response handshake.

**How does the module verify user identities?**
For passwords, it recomputes PBKDF2 with the user's stored salt and compares
the result in constant time; later requests are identified by a token whose
HMAC proves the server issued it. For certificates, it checks the CA's
signature, validity dates and revocation status, and then requires a fresh
signature over a one-time nonce, proving the user holds the private key that
matches the certificate.

## Results

Measured with `python -m benchmarks.benchmark_authentication` (single core):

| Iterations | Time per hash | Guesses per second | Time to try all 8-char a-z0-9 passwords |
| ---: | ---: | ---: | ---: |
| 1 | 0.004 ms | ~223,000 | 0.4 years |
| 1,000 | 0.18 ms | ~5,500 | 16 years |
| 10,000 | 1.6 ms | ~640 | 140 years |
| 100,000 | 15.7 ms | ~64 | 1,400 years |
| 600,000 | 100 ms | ~10 | 9,000 years |

A legitimate user pays 100 ms once at login and does not notice. An attacker
who steals the database pays it on every guess. Real attackers use GPUs that
are several thousand times faster than one CPU core, so the "years" column is
an upper bound, but the ratio between rows is what matters: every extra factor
of iterations is the same factor of attacker cost.

A full certificate login (challenge, RSA-PSS signature, verification) takes
about 1.7 ms, and issuing a certificate about 1.1 ms.

## Limitations

- Certificates use a single root CA with no intermediate CAs, and the
  revocation list lives in memory rather than being published as a signed CRL.
- The revoked-token list is in memory, so it is cleared if the server
  restarts. Tokens still expire on their own.
- The lockout counter is per account. An attacker trying one common password
  across many accounts would need rate limiting by IP address, which belongs in
  the communication module.
- Tokens and login messages must travel over an encrypted channel (the
  Internet Services module), otherwise a token can be stolen in transit.

## Running

```powershell
python demo_authentication.py
python -m pytest tests/test_authentication.py tests/test_authentication_integration.py -v
python -m benchmarks.benchmark_authentication
```
