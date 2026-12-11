"""
Authentication benchmarks for the report:
  1. PBKDF2 cost vs iteration count, and what it means for an offline attacker
  2. From-scratch PBKDF2 vs hashlib
  3. Certificate login (challenge + RSA-PSS sign + verify) latency

Run from the project root:  python -m benchmarks.benchmark_authentication
"""

import statistics
import time

from modules.rsa_module import RSACipher
from modules.authentication import (
    hash_password,
    pbkdf2_hmac_sha256,
    CertificateAuthority,
    CertificateAuthenticator,
    sign_challenge,
)

import hashlib


def timed(fn, repetitions):
    fn()  # warm-up
    samples = []
    for _ in range(repetitions):
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    return statistics.mean(samples)


def benchmark_iterations():
    print("\n" + "=" * 78)
    print("PBKDF2-HMAC-SHA256 COST VS ITERATIONS (library backend)")
    print("=" * 78)
    print(f"{'Iterations':>12} | {'Time / hash (ms)':>17} | {'Guesses / s / core':>19} | {'8-char a-z0-9 space':>20}")
    print("-" * 78)

    keyspace = 36 ** 8
    for iterations in (1, 1_000, 10_000, 100_000, 600_000):
        t = timed(lambda: hash_password("Nile2026river", iterations), 3 if iterations >= 100_000 else 10)
        rate = 1 / t
        years = keyspace / rate / (3600 * 24 * 365)
        print(f"{iterations:>12,} | {t * 1000:>17.3f} | {rate:>19,.0f} | {years:>14,.1f} years")
    print("(last column: time to try every 8-character lowercase+digit password on one CPU core)")


def benchmark_scratch_vs_library():
    print("\n" + "=" * 78)
    print("FROM-SCRATCH PBKDF2 VS HASHLIB")
    print("=" * 78)
    for iterations in (100, 1_000):
        lib = timed(lambda: hashlib.pbkdf2_hmac("sha256", b"pw", b"saltsalt", iterations), 5)
        scr = timed(lambda: pbkdf2_hmac_sha256(b"pw", b"saltsalt", iterations), 3)
        print(f"{iterations:>6} iterations: scratch {scr * 1000:9.2f} ms | hashlib {lib * 1000:7.3f} ms | "
              f"scratch is {scr / lib:,.0f}x slower")


def benchmark_certificate_login():
    print("\n" + "=" * 78)
    print("CERTIFICATE LOGIN LATENCY (RSA-2048, PSS-SHA256)")
    print("=" * 78)
    ca = CertificateAuthority("Bench CA")
    key = RSACipher.generate(2048)
    cert = ca.issue("alice", key)
    server = CertificateAuthenticator("bench", ca)

    issue_t = timed(lambda: ca.issue("bob", key), 10)

    def full_login():
        nonce = server.create_challenge(cert)
        server.verify_response(cert, nonce, sign_challenge(key, cert, "bench", nonce))

    login_t = timed(full_login, 20)
    print(f"Issue certificate        : {issue_t * 1000:.2f} ms")
    print(f"Full challenge-response  : {login_t * 1000:.2f} ms")


if __name__ == "__main__":
    benchmark_iterations()
    benchmark_scratch_vs_library()
    benchmark_certificate_login()
