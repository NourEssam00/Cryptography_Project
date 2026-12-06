"""Benchmark + avalanche analysis for the block cipher module (used in report Section 5)."""
import os, random, time, statistics, sys
from pathlib import Path
if __package__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from modules.aes_module import aes_core, modes, AESCipher

def hamming(a, b):
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))

def avalanche(trials=2000, key_bits=128):
    pt_d, key_d = [], []
    for _ in range(trials):
        key, pt = os.urandom(key_bits // 8), os.urandom(16)
        rk = aes_core.expand_key(key)
        c0 = aes_core.encrypt_block(pt, rk)
        p2 = bytearray(pt); i = random.randrange(128); p2[i // 8] ^= 1 << (i % 8)
        pt_d.append(hamming(c0, aes_core.encrypt_block(bytes(p2), rk)))
        k2 = bytearray(key); j = random.randrange(key_bits); k2[j // 8] ^= 1 << (j % 8)
        key_d.append(hamming(c0, aes_core.encrypt_block(pt, aes_core.expand_key(bytes(k2)))))
    return pt_d, key_d

def throughput(fn, nbytes, reps=3):
    best = 0
    for _ in range(reps):
        t = time.perf_counter(); fn(); dt = time.perf_counter() - t
        best = max(best, nbytes / dt / 1024)
    return best  # KB/s

if __name__ == "__main__":
    for kb in (128, 192, 256):
        pd, kd = avalanche(1000, kb)
        print(f"avalanche AES-{kb}: plaintext-bit flip mean={statistics.mean(pd):.2f} sd={statistics.pstdev(pd):.2f} "
              f"min={min(pd)} max={max(pd)} | key-bit flip mean={statistics.mean(kd):.2f} sd={statistics.pstdev(kd):.2f}")
    data = os.urandom(32 * 1024)
    for n in (16, 24, 32):
        k = os.urandom(n)
        enc = throughput(lambda: modes.cbc_encrypt(k, data), len(data))
        blob = modes.cbc_encrypt(k, data)
        dec = throughput(lambda: modes.cbc_decrypt(k, blob), len(data))
        print(f"scratch AES-{n*8}-CBC: encrypt={enc:.0f} KB/s decrypt={dec:.0f} KB/s")
    big = os.urandom(8 * 1024 * 1024); c = AESCipher.generate(256)
    print(f"library AES-256-GCM encrypt={throughput(lambda: c.encrypt(big), len(big))/1024:.0f} MB/s")
