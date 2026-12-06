"""Benchmark + performance analysis for the Public Key Cryptosystem module (RSA & Hybrid)."""
import os
import statistics
import sys
import time
from pathlib import Path

if __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.aes_module import AESCipher
from modules.rsa_module import RSACipher, rsa_core


def _bench_ms(fn, reps: int, warmup: bool = False) -> tuple[float, float]:
    """Return (mean_ms, stdev_ms) for running fn() reps times."""
    if warmup:
        fn()
    times = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    sd = statistics.pstdev(times) if len(times) > 1 else 0.0
    return statistics.mean(times), sd


def bench_keygen() -> None:
    print("=== 1. RSA Key Generation Latency ===")
    for bits, lib_reps, scratch_reps in ((1024, 5, 3), (2048, 3, 2), (3072, 2, 0)):
        lib_mean, lib_sd = _bench_ms(lambda b=bits: RSACipher.generate(b), lib_reps)
        line = f"RSA-{bits} pycryptodome: mean={lib_mean:.1f} ms (sd={lib_sd:.1f} ms)"
        if scratch_reps:
            sc_mean, sc_sd = _bench_ms(lambda b=bits: rsa_core.generate_keypair(b), scratch_reps)
            line += f" | scratch: mean={sc_mean:.1f} ms (sd={sc_sd:.1f} ms)"
        print(line)


def bench_crt_speedup() -> None:
    print("\n=== 2. From-Scratch CRT vs. Non-CRT Decryption Speedup ===")
    for bits, reps in ((1024, 40), (2048, 20)):
        pub, priv = rsa_core.generate_keypair(bits)
        priv_no_crt = rsa_core.RSAPrivateKey(n=priv.n, e=priv.e, d=priv.d)
        c = rsa_core.encrypt_int(int.from_bytes(os.urandom(32), "big"), pub)

        crt_ms, _ = _bench_ms(lambda: rsa_core.decrypt_int(c, priv), reps)
        raw_ms, _ = _bench_ms(lambda: rsa_core.decrypt_int(c, priv_no_crt), reps)
        print(
            f"RSA-{bits} decrypt_int: CRT={crt_ms:.3f} ms/op | "
            f"non-CRT={raw_ms:.3f} ms/op | speedup={raw_ms / crt_ms:.2f}x"
        )


def bench_asymmetric_ops() -> None:
    print("\n=== 3. Asymmetric Operations (Public e=65537 vs. Private d) ===")
    key_material = os.urandom(32)
    msg = b"integrity-check-payload" * 16
    for bits, reps in ((2048, 60), (3072, 30)):
        rsa = RSACipher.generate(bits)
        pub = rsa.public_only()
        ct = pub.wrap_key(key_material)
        sig = rsa.sign(msg)

        enc_ms, _ = _bench_ms(lambda: pub.wrap_key(key_material), reps)
        dec_ms, _ = _bench_ms(lambda: rsa.unwrap_key(ct), reps)
        sign_ms, _ = _bench_ms(lambda: rsa.sign(msg), reps)
        ver_ms, _ = _bench_ms(lambda: pub.verify(msg, sig), reps)
        print(
            f"RSA-{bits}: OAEP-enc={enc_ms:.3f} ms ({1000/enc_ms:.0f} ops/s) | "
            f"OAEP-dec={dec_ms:.3f} ms ({1000/dec_ms:.0f} ops/s) | "
            f"PSS-sign={sign_ms:.3f} ms | PSS-verify={ver_ms:.3f} ms"
        )


def bench_hybrid_scaling() -> None:
    print("\n=== 4. Hybrid (RSA-2048 + AES-256-GCM) vs. AES-256-GCM Only ===")
    rsa = RSACipher.generate(2048)
    pub = rsa.public_only()
    aes = AESCipher.generate(256)

    for size, label, reps in (
        (128, "128 B", 30),
        (4 * 1024, "4 KB", 30),
        (64 * 1024, "64 KB", 20),
        (1024 * 1024, "1 MB", 10),
    ):
        data = os.urandom(size)
        hyb_enc_ms, _ = _bench_ms(lambda d=data: pub.hybrid_encrypt(d), reps, warmup=True)
        env = pub.hybrid_encrypt(data)
        hyb_dec_ms, _ = _bench_ms(lambda e=env: rsa.hybrid_decrypt(e), reps, warmup=True)
        aes_enc_ms, _ = _bench_ms(lambda d=data: aes.encrypt(d), reps, warmup=True)

        hyb_tp = (size / (hyb_enc_ms / 1000.0)) / (1024 * 1024)
        aes_tp = (size / (aes_enc_ms / 1000.0)) / (1024 * 1024)
        print(
            f"{label:>5}: Hybrid enc={hyb_enc_ms:.3f} ms ({hyb_tp:.2f} MB/s) "
            f"dec={hyb_dec_ms:.3f} ms | AES-GCM enc={aes_enc_ms:.3f} ms ({aes_tp:.2f} MB/s)"
        )


if __name__ == "__main__":
    bench_keygen()
    bench_crt_speedup()
    bench_asymmetric_ops()
    bench_hybrid_scaling()
