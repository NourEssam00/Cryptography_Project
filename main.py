"""CLI entry point and AES + RSA demonstration (full menu wiring in Phase 4)."""
import argparse
import queue

from modules.aes_module import AESCipher, AESCBCScratch
from modules.rsa_module import (
    RSACipher,
    RSAEncryptionWorker,
    RSADecryptionWorker,
)


def _preview(data: bytes, head: int = 16) -> str:
    """Format byte buffers concisely for terminal output."""
    if len(data) <= head:
        return f"{data.hex()} ({len(data)} bytes)"
    return f"{data[:head].hex()}... ({len(data)} bytes)"


def demo_aes() -> None:
    """Demonstrate Module 1: AES-256-GCM and from-scratch AES-CBC + HMAC."""
    print("\n=== 1. Block Cipher Module (AES) ===")
    aad = b"header:aes-demo"
    plaintext = b"Symmetric confidentiality and integrity with AES-256-GCM."

    aes = AESCipher.generate(256)
    blob = aes.encrypt(plaintext, aad=aad)
    recovered = aes.decrypt(blob, aad=aad)

    print(f"AES-256 key      : {_preview(aes.key)}")
    print(f"GCM ciphertext   : {_preview(blob)}")
    print(f"Decrypted        : {recovered.decode()}")

    scratch = AESCBCScratch(aes.key[:16])
    cbc_blob = scratch.encrypt(b"From-scratch AES-128-CBC + HMAC-SHA256")
    print(f"CBC+HMAC         : {scratch.decrypt(cbc_blob).decode()}")


def demo_rsa() -> tuple[RSACipher, RSACipher]:
    """Demonstrate Module 2: RSA-2048 OAEP encryption and PSS signatures."""
    print("\n=== 2. Public Key Cryptosystem Module (RSA) ===")
    alice = RSACipher.generate(2048)
    bob = RSACipher.generate(2048)

    # Simulate sharing Bob's public key over PEM
    bob_pub = RSACipher.from_pem(bob.export_public_pem())
    secret_note = b"Short asymmetric payload (RSA-OAEP)"
    ct = bob_pub.encrypt(secret_note)
    pt = bob.decrypt(ct)

    sig = alice.sign(secret_note)
    verified = alice.public_only().verify(pt, sig)

    print(f"Bob key size     : {bob.bit_length} bits (max direct OAEP = {bob.max_oaep_bytes} bytes)")
    print(f"RSA-OAEP cipher  : {_preview(ct)}")
    print(f"RSA-OAEP decrypt : {pt.decode()}")
    print(f"RSA-PSS verify   : {verified} (sig: {_preview(sig)})")
    return alice, bob


def demo_hybrid(alice: RSACipher, bob: RSACipher, message: bytes, aad: bytes) -> None:
    """Demonstrate AES + RSA integration: key wrapping, hybrid encryption, and tamper checks."""
    print("\n=== 3. Integrated AES + RSA Secure Communication ===")
    alice_pub = alice.public_only()
    bob_pub = bob.public_only()

    # Step A: Explicit AES session-key wrapping with RSA-OAEP
    session_aes = AESCipher.generate(256)
    wrapped_key = bob_pub.wrap_key(session_aes.key)
    aes_payload = session_aes.encrypt(b"Session message using wrapped AES key", aad=aad)
    unwrapped_key = bob.unwrap_key(wrapped_key)
    session_recovered = AESCipher(unwrapped_key).decrypt(aes_payload, aad=aad)
    print(f"[Key Exchange] Wrapped AES key : {_preview(wrapped_key)}")
    print(f"[Key Exchange] Decrypted       : {session_recovered.decode()}")

    # Step B: Signed + Hybrid-encrypted arbitrary-length message
    signature = alice.sign(message)
    envelope = bob_pub.hybrid_encrypt(message, aad=aad)
    decrypted = bob.hybrid_decrypt(envelope, aad=aad)
    sig_ok = alice_pub.verify(decrypted, signature)

    limit_note = (
        "exceeds direct RSA limit"
        if len(message) > bob.max_oaep_bytes
        else f"within {bob.max_oaep_bytes}-byte direct RSA limit"
    )
    print(f"[Hybrid] Plaintext size        : {len(message)} bytes ({limit_note})")
    print(f"[Hybrid] Envelope              : {_preview(envelope)}")
    print(f"[Hybrid] Signature valid       : {sig_ok}")
    print(f"[Hybrid] Decrypted preview     : {decrypted[:80]!r}")

    # Step C: Tamper detection (bit flip in encrypted envelope)
    tampered = bytearray(envelope)
    tampered[-1] ^= 0x01
    try:
        bob.hybrid_decrypt(bytes(tampered), aad=aad)
    except ValueError as exc:
        print(f"[Tamper Check] Rejected        : {exc}")


def demo_workers(bob: RSACipher) -> None:
    """Demonstrate threaded RSA+AES hybrid queue workers."""
    print("\n=== 4. Threaded Hybrid Worker Pipeline ===")
    pt_q, ct_q, out_q = queue.Queue(), queue.Queue(), queue.Queue()
    enc = RSAEncryptionWorker(pt_q, ct_q, bob.public_only(), aad=b"worker-stream")
    dec = RSADecryptionWorker(ct_q, out_q, bob, aad=b"worker-stream")
    enc.start()
    dec.start()

    packets = [b"Packet 1: Hello Bob", b"Packet 2: Hybrid RSA+AES stream"]
    for pkt in packets:
        pt_q.put(pkt)
    pt_q.put(None)
    enc.join()
    ct_q.put(None)
    dec.join()

    received = [out_q.get() for _ in packets]
    print(f"Processed {len(received)} packets via worker threads: {received}")


def run_demo(interactive: bool = False) -> None:
    """Run the full AES, RSA, and hybrid communication demonstration."""
    demo_aes()
    alice, bob = demo_rsa()

    if interactive:
        text = input("\nEnter a message to sign & hybrid-encrypt for Bob: ").encode("utf-8")
        aad = input("Enter associated metadata (AAD, optional): ").encode("utf-8")
    else:
        text = (b"Confidential project payload protected by AES-256-GCM with an "
                b"RSA-2048-OAEP wrapped session key and RSA-PSS signature. " * 4)
        aad = b"from=alice;to=bob;suite=v1"

    demo_hybrid(alice, bob, text, aad)
    demo_workers(bob)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Secure Communication Suite: AES & RSA Demo")
    parser.add_argument(
        "-i", "--interactive",
        action="store_true",
        help="Prompt for a custom message and AAD for the hybrid exchange demo",
    )
    args = parser.parse_args()
    run_demo(interactive=args.interactive)
