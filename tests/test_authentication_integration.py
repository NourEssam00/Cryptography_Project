"""Integration tests: Authentication Module working with AES, RSA and hashing modules."""

import pytest

from modules.aes_module import AESCipher
from modules.rsa_module import RSACipher
from modules.hashing_module import hash_message, verify_message
from modules.authentication import (
    PasswordAuthenticator,
    CertificateAuthority,
    CertificateAuthenticator,
    Certificate,
    InvalidTokenError,
    sign_challenge,
)


@pytest.fixture(scope="module")
def pki():
    ca = CertificateAuthority("CSE461 Root CA")
    alice_key = RSACipher.generate(2048)
    return ca, alice_key, ca.issue("alice", alice_key)


def test_certificate_login_then_wrapped_aes_session(pki):
    """After proving her identity, Alice receives an AES key only she can unwrap."""
    ca, alice_key, alice_cert = pki
    server = CertificateAuthenticator("chat-server", ca)

    # Certificate travels over the network as JSON.
    received_cert = Certificate.from_json(alice_cert.to_json())
    nonce = server.create_challenge(received_cert)
    user = server.verify_response(
        received_cert, nonce, sign_challenge(alice_key, alice_cert, "chat-server", nonce)
    )
    assert user == "alice"

    # Server wraps a fresh session key with the public key from the verified certificate.
    session = AESCipher.generate(256)
    wrapped = received_cert.public_key().wrap_key(session.key)
    blob = session.encrypt(b"welcome alice", aad=user.encode())

    alice_session = AESCipher(alice_key.unwrap_key(wrapped))
    assert alice_session.decrypt(blob, aad=b"alice") == b"welcome alice"


def test_password_login_token_bound_to_encrypted_messages():
    """The session token is used as AAD, so a message cannot be moved to another session."""
    auth = PasswordAuthenticator(iterations=1_000)
    auth.register("ahmed", "Nile2026river")
    token = auth.login("ahmed", "Nile2026river")

    aes = AESCipher.generate(256)
    blob = aes.encrypt(b"transfer 100 EGP", aad=token.encode())

    # Server side: authenticate first, then decrypt with the same token as AAD.
    assert auth.sessions.validate(token) == "ahmed"
    assert aes.decrypt(blob, aad=token.encode()) == b"transfer 100 EGP"

    other_token = auth.login("ahmed", "Nile2026river")
    with pytest.raises(ValueError):
        aes.decrypt(blob, aad=other_token.encode())


def test_logged_out_user_cannot_continue():
    auth = PasswordAuthenticator(iterations=1_000)
    auth.register("ahmed", "Nile2026river")
    token = auth.login("ahmed", "Nile2026river")
    auth.logout(token)
    with pytest.raises(InvalidTokenError):
        auth.sessions.validate(token)


def test_certificate_fingerprint_with_hashing_module(pki):
    """SHA-256 fingerprint lets users compare a certificate out of band."""
    _, _, cert = pki
    fingerprint = hash_message(cert.to_json())
    assert verify_message(Certificate.from_json(cert.to_json()).to_json(), fingerprint)
    assert hash_message(cert.to_json(), "scratch") == fingerprint
