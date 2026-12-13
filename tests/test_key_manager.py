import pytest
from modules.key_manager import (
    KeyManager,
    KeystoreError,
    KeyNotFoundError,
    KeyAliasExistsError,
    KeyDistributionError,
)


@pytest.fixture
def keystore_file(tmp_path):
    return str(tmp_path / "test_keystore.enc")


def test_generate_and_load_symmetric_keys(keystore_file):
    km = KeyManager(keystore_file, "StrongMasterPass123!")
    aes_key = km.generate_aes_key("aes-main")
    hmac_key = km.generate_hmac_key("hmac-main")
    session_key = km.generate_session_secret("session-main")

    assert len(aes_key) == 32
    assert km.load_key("aes-main") == aes_key
    assert km.load_key("hmac-main") == hmac_key
    assert km.load_key("session-main") == session_key
    assert km.list_keys() == ["aes-main", "hmac-main", "session-main"]


def test_generate_and_load_rsa_keypair(keystore_file):
    km = KeyManager(keystore_file, "StrongMasterPass123!")
    priv_pem, pub_pem = km.generate_rsa_keypair("rsa-main")

    assert b"BEGIN RSA PRIVATE KEY" in priv_pem
    assert b"BEGIN PUBLIC KEY" in pub_pem
    assert km.load_rsa_key("rsa-main").size_in_bits() == 2048
    assert km.load_rsa_key("rsa-main.pub").size_in_bits() == 2048


def test_persistence_across_reloads(keystore_file):
    km1 = KeyManager(keystore_file, "StrongMasterPass123!")
    original_key = km1.generate_aes_key("persisted-key")

    km2 = KeyManager(keystore_file, "StrongMasterPass123!")
    assert km2.load_key("persisted-key") == original_key


def test_wrong_password_rejected(keystore_file):
    km = KeyManager(keystore_file, "CorrectPass123!")
    km.generate_aes_key("secret-key")

    with pytest.raises(KeystoreError):
        KeyManager(keystore_file, "WrongPass999!")


def test_tampered_keystore_detected(keystore_file):
    km = KeyManager(keystore_file, "CorrectPass123!")
    km.generate_aes_key("secret-key")

    with open(keystore_file, "rb") as f:
        data = bytearray(f.read())
    data[-1] ^= 0xFF  # Flip bits in the last byte
    with open(keystore_file, "wb") as f:
        f.write(data)

    with pytest.raises(KeystoreError):
        KeyManager(keystore_file, "CorrectPass123!")


def test_duplicate_and_missing_aliases(keystore_file):
    km = KeyManager(keystore_file, "StrongMasterPass123!")
    km.generate_aes_key("dup-key")

    with pytest.raises(KeyAliasExistsError):
        km.generate_aes_key("dup-key")

    with pytest.raises(KeyNotFoundError):
        km.load_key("non-existent")


def test_key_rotation_and_deletion(keystore_file):
    km = KeyManager(keystore_file, "StrongMasterPass123!")
    old_key = km.generate_aes_key("rotate-me")
    new_key = km.rotate_aes_key("rotate-me")

    assert new_key != old_key
    assert km.load_key("rotate-me") == new_key

    km.delete_key("rotate-me")
    assert "rotate-me" not in km.list_keys()


def test_secure_key_distribution_roundtrip(keystore_file):
    km = KeyManager(keystore_file, "StrongMasterPass123!")
    aes_key = km.generate_aes_key("shared-aes")
    bob_priv, bob_pub = km.generate_rsa_keypair("bob")
    eve_priv, _ = km.generate_rsa_keypair("eve")

    envelope = km.distribute_key("shared-aes", bob_pub)
    recovered = KeyManager.receive_key(envelope, bob_priv)
    assert recovered == aes_key

    # Eve should not be able to unpack Bob's key
    with pytest.raises(KeyDistributionError):
        KeyManager.receive_key(envelope, eve_priv)