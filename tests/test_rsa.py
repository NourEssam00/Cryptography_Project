import os
import pytest
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from modules.rsa_module import RSACipher, RSAScratch, rsa_core


@pytest.fixture(scope="module")
def rsa_2048():
    return RSACipher.generate(2048)


@pytest.fixture(scope="module")
def scratch_1024():
    return rsa_core.generate_keypair(bits=1024)


def test_number_theory_helpers():
    assert rsa_core.gcd(48, 18) == 6
    g, x, y = rsa_core.egcd(240, 46)
    assert g == 2 and 240 * x + 46 * y == g
    inv = rsa_core.modinv(17, 3120)
    assert (17 * inv) % 3120 == 1
    with pytest.raises(ValueError):
        rsa_core.modinv(6, 12)


def test_primality_rejects_composites_and_carmichael():
    for composite in (0, 1, 4, 9, 15, 561, 1105, 1729, 2465, 2821, 6601):
        assert not rsa_core.is_probable_prime(composite)
    for prime in (2, 3, 5, 17, 65537, 104729):
        assert rsa_core.is_probable_prime(prime)


def test_scratch_keypair_and_crt_consistency(scratch_1024):
    pub, priv = scratch_1024
    assert pub.bit_length == 1024
    assert (priv.p * priv.q) == priv.n
    phi = (priv.p - 1) * (priv.q - 1)
    assert (pub.e * priv.d) % phi == 1

    msg_int = int.from_bytes(b"crt-check", "big")
    c_int = rsa_core.encrypt_int(msg_int, pub)
    assert rsa_core.decrypt_int(c_int, priv) == msg_int

    no_crt = rsa_core.RSAPrivateKey(n=priv.n, e=priv.e, d=priv.d)
    assert rsa_core.decrypt_int(c_int, no_crt) == msg_int


def test_scratch_oaep_matches_pycryptodome(scratch_1024):
    pub, priv = scratch_1024
    lib_key = RSA.construct((priv.n, priv.e, priv.d, priv.p, priv.q))
    lib_cipher = PKCS1_OAEP.new(lib_key, hashAlgo=SHA256, label=b"hdr")

    msg = b"rfc8017-oaep-interop"
    ct_scratch = rsa_core.encrypt_oaep(msg, pub, label=b"hdr")
    assert lib_cipher.decrypt(ct_scratch) == msg

    ct_lib = lib_cipher.encrypt(msg)
    assert rsa_core.decrypt_oaep(ct_lib, priv, label=b"hdr") == msg


def test_scratch_oaep_randomness_and_tamper(scratch_1024):
    pub, priv = scratch_1024
    msg = b"secret-key-material"
    c1 = rsa_core.encrypt_oaep(msg, pub)
    c2 = rsa_core.encrypt_oaep(msg, pub)
    assert c1 != c2  # OAEP uses fresh random seed
    assert rsa_core.decrypt_oaep(c1, priv) == msg

    bad = bytearray(c1)
    bad[-1] ^= 1
    with pytest.raises(ValueError):
        rsa_core.decrypt_oaep(bytes(bad), priv)
    with pytest.raises(ValueError):
        rsa_core.decrypt_oaep(c1, priv, label=b"wrong-label")


def test_rsa_cipher_pem_roundtrip_and_passphrase(rsa_2048):
    pub_pem = rsa_2048.export_public_pem()
    pub_only = RSACipher.from_pem(pub_pem)
    assert not pub_only.has_private

    enc_pem = rsa_2048.export_private_pem(passphrase="suite-pass-123")
    loaded = RSACipher.from_pem(enc_pem, passphrase="suite-pass-123")
    assert loaded.has_private
    assert loaded.export_public_pem() == pub_pem

    with pytest.raises(ValueError):
        RSACipher.from_pem(enc_pem, passphrase="wrong-password")


def test_rsa_cipher_oaep_encrypt_decrypt_and_limits(rsa_2048):
    pub = rsa_2048.public_only()
    msg = b"asymmetric test payload"
    ct1 = pub.encrypt(msg)
    ct2 = pub.encrypt(msg)
    assert ct1 != ct2
    assert rsa_2048.decrypt(ct1) == msg

    with pytest.raises(ValueError):
        pub.decrypt(ct1)

    bad = bytearray(ct1)
    bad[10] ^= 0xFF
    with pytest.raises(ValueError):
        rsa_2048.decrypt(bytes(bad))

    too_big = b"x" * (pub.max_oaep_bytes + 1)
    with pytest.raises(ValueError):
        pub.encrypt(too_big)


def test_rsa_key_wrapping_and_label_isolation(rsa_2048):
    pub = rsa_2048.public_only()
    for key_len in (16, 24, 32):
        aes_key = os.urandom(key_len)
        wrapped = pub.wrap_key(aes_key)
        assert rsa_2048.unwrap_key(wrapped) == aes_key

    with pytest.raises(ValueError):
        pub.wrap_key(b"not-valid-aes-key")

    # Normal OAEP encryption (empty label) cannot be accepted by unwrap_key (uses aes-key-wrap label)
    raw_ct = pub.encrypt(os.urandom(32))
    with pytest.raises(ValueError):
        rsa_2048.unwrap_key(raw_ct)


def test_rsa_pss_signatures(rsa_2048):
    pub = rsa_2048.public_only()
    msg = b"important authenticated message"
    sig = rsa_2048.sign(msg)
    assert pub.verify(msg, sig)
    assert not pub.verify(b"tampered message", sig)

    bad_sig = bytearray(sig)
    bad_sig[0] ^= 1
    assert not pub.verify(msg, bytes(bad_sig))

    other = RSACipher.generate(1024)
    assert not other.public_only().verify(msg, sig)

    with pytest.raises(ValueError):
        pub.sign(msg)


def test_rsa_scratch_wrapper():
    alice = RSAScratch.generate(1024)
    pub = alice.public_only()
    aes_key = os.urandom(16)
    wrapped = pub.wrap_key(aes_key)
    assert alice.unwrap_key(wrapped) == aes_key
    with pytest.raises(ValueError):
        pub.decrypt(wrapped)
