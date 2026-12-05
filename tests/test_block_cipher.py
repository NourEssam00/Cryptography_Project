import os, queue, pytest
from Crypto.Cipher import AES
from suite.block_cipher import aes_core, modes, AESCipher, AESCBCScratch, EncryptionWorker, DecryptionWorker

PT = bytes.fromhex("00112233445566778899aabbccddeeff")
KEYS = {  # FIPS-197 Appendix C
    16: ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
    24: ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
    32: ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
}

@pytest.mark.parametrize("n", KEYS)
def test_fips197_vectors(n):
    k, ct = KEYS[n]; rk = aes_core.expand_key(bytes.fromhex(k))
    assert aes_core.encrypt_block(PT, rk).hex() == ct
    assert aes_core.decrypt_block(bytes.fromhex(ct), rk) == PT

def test_matches_library():
    for n in (16, 24, 32):
        k, b = os.urandom(n), os.urandom(16)
        assert aes_core.encrypt_block(b, aes_core.expand_key(k)) == AES.new(k, AES.MODE_ECB).encrypt(b)

def test_cbc_matches_library_and_roundtrip():
    k = os.urandom(16); iv = os.urandom(16); m = os.urandom(50)
    blob = modes.cbc_encrypt(k, m, iv)
    from Crypto.Util.Padding import pad
    assert blob[16:] == AES.new(k, AES.MODE_CBC, iv).encrypt(pad(m, 16))
    assert modes.cbc_decrypt(k, blob) == m

def test_ctr_roundtrip():
    k, n, m = os.urandom(32), os.urandom(8), os.urandom(77)
    assert modes.ctr_crypt(k, modes.ctr_crypt(k, m, n), n) == m

def test_gcm_roundtrip_and_tamper():
    c = AESCipher.generate(); blob = c.encrypt(b"secret", aad=b"hdr")
    assert c.decrypt(blob, aad=b"hdr") == b"secret"
    assert c.encrypt(b"secret") != c.encrypt(b"secret")      # fresh nonce
    bad = bytearray(blob); bad[-1] ^= 1
    with pytest.raises(ValueError): c.decrypt(bytes(bad), aad=b"hdr")
    with pytest.raises(ValueError): c.decrypt(blob, aad=b"other")

def test_cbc_hmac_tamper():
    c = AESCBCScratch(os.urandom(16)); blob = c.encrypt(b"hello")
    assert c.decrypt(blob) == b"hello"
    bad = bytearray(blob); bad[20] ^= 1
    with pytest.raises(ValueError): c.decrypt(bytes(bad))

def test_workers():
    p, c, o = queue.Queue(), queue.Queue(), queue.Queue()
    e = EncryptionWorker(p, c); d = DecryptionWorker(c, o, e.key)
    e.start(); d.start()
    msgs = [b"one", b"two", b"three"]
    for m in msgs: p.put(m)
    p.put(None); e.join(); c.put(None); d.join()
    assert [o.get() for _ in msgs] == msgs
