import os
import queue
import pytest

from modules.aes_module import AESCipher, AESCBCScratch
from modules.rsa_module import (
    RSACipher,
    RSAScratch,
    RSAEncryptionWorker,
    RSADecryptionWorker,
)


@pytest.fixture(scope="module")
def alice_rsa():
    return RSACipher.generate(2048)


@pytest.fixture(scope="module")
def bob_rsa():
    return RSACipher.generate(2048)


def test_rsa_aes_key_exchange_and_messaging(bob_rsa):
    # Bob shares his public PEM with Alice
    bob_pub = RSACipher.from_pem(bob_rsa.export_public_pem())

    # Alice generates an AES-256 session key, wraps it with Bob's RSA public key, and encrypts data
    alice_aes = AESCipher.generate(256)
    wrapped_session_key = bob_pub.wrap_key(alice_aes.key)
    ciphertext = alice_aes.encrypt(b"Top secret message over insecure channel", aad=b"session-1")

    # Bob unwraps the AES session key with his RSA private key and decrypts the message
    recovered_key = bob_rsa.unwrap_key(wrapped_session_key)
    bob_aes = AESCipher(recovered_key)
    assert bob_aes.decrypt(ciphertext, aad=b"session-1") == b"Top secret message over insecure channel"

    # Tampered AAD or ciphertext must fail AES-GCM authentication
    with pytest.raises(ValueError):
        bob_aes.decrypt(ciphertext, aad=b"session-2")


def test_hybrid_encrypt_large_payload_and_tamper(bob_rsa):
    bob_pub = bob_rsa.public_only()
    large_msg = os.urandom(64 * 1024 + 13)  # Exceeds RSA block limit by ~340x
    aad = b"sender=alice;recipient=bob"

    envelope = bob_pub.hybrid_encrypt(large_msg, aad=aad)
    assert bob_rsa.hybrid_decrypt(envelope, aad=aad) == large_msg

    # Wrong AAD fails
    with pytest.raises(ValueError):
        bob_rsa.hybrid_decrypt(envelope, aad=b"wrong-aad")

    # Tampered AES payload fails
    bad_payload = bytearray(envelope)
    bad_payload[-1] ^= 1
    with pytest.raises(ValueError):
        bob_rsa.hybrid_decrypt(bytes(bad_payload), aad=aad)

    # Tampered wrapped key fails
    bad_key = bytearray(envelope)
    bad_key[10] ^= 1
    with pytest.raises(ValueError):
        bob_rsa.hybrid_decrypt(bytes(bad_key), aad=aad)


def test_signed_and_hybrid_encrypted_exchange(alice_rsa, bob_rsa):
    bob_pub = bob_rsa.public_only()
    alice_pub = alice_rsa.public_only()
    message = b"Transfer 500 credits to account #42"

    # Alice signs the message, then hybrid-encrypts for Bob
    signature = alice_rsa.sign(message)
    envelope = bob_pub.hybrid_encrypt(message, aad=b"auth-v1")

    # Bob decrypts and verifies Alice's signature
    decrypted = bob_rsa.hybrid_decrypt(envelope, aad=b"auth-v1")
    assert decrypted == message
    assert alice_pub.verify(decrypted, signature)


def test_scratch_rsa_with_scratch_aes():
    bob = RSAScratch.generate(1024)
    bob_pub = bob.public_only()

    aes_key = os.urandom(16)
    wrapped = bob_pub.wrap_key(aes_key)
    blob = AESCBCScratch(aes_key).encrypt(b"from-scratch hybrid message")

    unwrapped = bob.unwrap_key(wrapped)
    assert AESCBCScratch(unwrapped).decrypt(blob) == b"from-scratch hybrid message"


def test_rsa_hybrid_worker_pipeline(bob_rsa):
    bob_pub = bob_rsa.public_only()
    pt_q, ct_q, out_q = queue.Queue(), queue.Queue(), queue.Queue()

    enc_worker = RSAEncryptionWorker(pt_q, ct_q, bob_pub, aad=b"queue-stream")
    dec_worker = RSADecryptionWorker(ct_q, out_q, bob_rsa, aad=b"queue-stream")
    enc_worker.start()
    dec_worker.start()

    messages = [b"first packet", b"second packet " * 100, b"third packet"]
    for m in messages:
        pt_q.put(m)
    pt_q.put(None)
    enc_worker.join()
    ct_q.put(None)
    dec_worker.join()

    assert [out_q.get() for _ in messages] == messages
