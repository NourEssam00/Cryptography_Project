"""Unit tests for the Authentication Module (password + certificate based)."""

import hashlib
import hmac
import json
from queue import Queue

import pytest

from modules.rsa_module import RSACipher
from modules.authentication import (
    hmac_sha256,
    pbkdf2_hmac_sha256,
    hash_password,
    verify_password,
    needs_rehash,
    PasswordPolicy,
    UserStore,
    SessionManager,
    PasswordAuthenticator,
    AuthenticationError,
    InvalidCredentialsError,
    AccountLockedError,
    WeakPasswordError,
    UserExistsError,
    InvalidTokenError,
    Certificate,
    CertificateAuthority,
    CertificateAuthenticator,
    CertificateError,
    verify_certificate,
    sign_challenge,
    AuthenticationWorker,
)

FAST = 1_000          # low iteration count so the test suite stays quick
GOOD_PASSWORD = "Nile2026river"


class FakeClock:
    """Controllable time source for lockout / expiry tests."""

    def __init__(self, start=1_800_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def auth(clock):
    a = PasswordAuthenticator(
        iterations=FAST,
        sessions=SessionManager(ttl_seconds=600, clock=clock),
        clock=clock,
    )
    a.register("ahmed", GOOD_PASSWORD)
    return a


# --------------------------------------------------------------------------- #
# From-scratch HMAC / PBKDF2 against standards
# --------------------------------------------------------------------------- #
def test_hmac_sha256_rfc4231_case2():
    tag = hmac_sha256(b"Jefe", b"what do ya want for nothing?")
    assert tag.hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


@pytest.mark.parametrize("key_len", [0, 1, 32, 64, 65, 200])
def test_hmac_sha256_matches_stdlib_for_all_key_sizes(key_len):
    key, msg = bytes(range(256))[:key_len] * 1, b"message" * 20
    assert hmac_sha256(key, msg) == hmac.new(key, msg, hashlib.sha256).digest()


@pytest.mark.parametrize(
    "iterations, expected",
    [
        (1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
        (2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"),
        (4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
    ],
)
def test_pbkdf2_known_answer_vectors(iterations, expected):
    assert pbkdf2_hmac_sha256(b"password", b"salt", iterations).hex() == expected


@pytest.mark.parametrize("dklen", [1, 16, 32, 40, 64])
def test_pbkdf2_matches_hashlib_for_any_length(dklen):
    ours = pbkdf2_hmac_sha256(b"pw", b"saltsalt", 50, dklen)
    assert ours == hashlib.pbkdf2_hmac("sha256", b"pw", b"saltsalt", 50, dklen)


def test_pbkdf2_rejects_bad_input():
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"pw", b"salt", 0)
    with pytest.raises(TypeError):
        pbkdf2_hmac_sha256("pw", b"salt", 1)


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def test_hash_format_and_verification():
    stored = hash_password(GOOD_PASSWORD, FAST)
    algorithm, iterations, salt, digest = stored.split("$")
    assert algorithm == "pbkdf2_sha256" and iterations == str(FAST)
    assert verify_password(GOOD_PASSWORD, stored)
    assert not verify_password(GOOD_PASSWORD + "x", stored)


def test_same_password_gives_different_hashes_because_of_salt():
    assert hash_password(GOOD_PASSWORD, FAST) != hash_password(GOOD_PASSWORD, FAST)


def test_scratch_and_library_backends_agree():
    salt = b"0123456789abcdef"
    lib = hash_password("Pass1234", 200, salt=salt, backend="library")
    scr = hash_password("Pass1234", 200, salt=salt, backend="scratch")
    assert lib == scr
    assert verify_password("Pass1234", lib, backend="scratch")


@pytest.mark.parametrize("bad", ["", "garbage", "md5$1$a$b", "pbkdf2_sha256$x$y$z", None])
def test_verify_rejects_malformed_hashes(bad):
    assert verify_password(GOOD_PASSWORD, bad) is False


def test_unicode_passwords():
    stored = hash_password("كلمةسر2026", FAST)
    assert verify_password("كلمةسر2026", stored)


def test_needs_rehash():
    old = hash_password(GOOD_PASSWORD, 1_000)
    assert needs_rehash(old, 2_000)
    assert not needs_rehash(old, 1_000)


# --------------------------------------------------------------------------- #
# Password policy
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "password, reason",
    [
        ("Ab1", "at least"),
        ("onlyletters", "digit"),
        ("1234567890123", "letter"),
        ("password123", "common"),
        ("ahmed2026x", "username"),
        ("a1" * 100, "at most"),
    ],
)
def test_policy_rejects_weak_passwords(password, reason):
    with pytest.raises(WeakPasswordError, match=reason):
        PasswordPolicy().validate(password, "ahmed")


def test_policy_accepts_good_password():
    assert PasswordPolicy().problems(GOOD_PASSWORD, "ahmed") == []


# --------------------------------------------------------------------------- #
# Registration and login
# --------------------------------------------------------------------------- #
def test_register_stores_hash_not_password(auth):
    record = auth.store.get("ahmed")
    assert GOOD_PASSWORD not in record.password_hash
    assert verify_password(GOOD_PASSWORD, record.password_hash)


def test_duplicate_and_invalid_usernames(auth):
    with pytest.raises(UserExistsError):
        auth.register("ahmed", "Another2026pass")
    for bad in ["ab", "has space", "x" * 33, "semi;colon", 123]:
        with pytest.raises(AuthenticationError):
            auth.register(bad, GOOD_PASSWORD)


def test_successful_login_returns_valid_token(auth):
    token = auth.login("ahmed", GOOD_PASSWORD)
    assert auth.sessions.validate(token) == "ahmed"


def test_wrong_password_and_unknown_user_give_same_error(auth):
    with pytest.raises(InvalidCredentialsError) as wrong_pw:
        auth.login("ahmed", "Wrong2026pass")
    with pytest.raises(InvalidCredentialsError) as no_user:
        auth.login("nobody", "Wrong2026pass")
    assert str(wrong_pw.value) == str(no_user.value)


def test_lockout_after_repeated_failures_then_unlock(auth, clock):
    for _ in range(auth.max_failed_attempts):
        with pytest.raises(InvalidCredentialsError):
            auth.login("ahmed", "Wrong2026pass")

    # Even the correct password is refused while locked.
    with pytest.raises(AccountLockedError):
        auth.login("ahmed", GOOD_PASSWORD)

    clock.advance(auth.lockout_seconds + 1)
    assert auth.sessions.validate(auth.login("ahmed", GOOD_PASSWORD)) == "ahmed"


def test_successful_login_resets_failure_counter(auth):
    for _ in range(auth.max_failed_attempts - 1):
        with pytest.raises(InvalidCredentialsError):
            auth.login("ahmed", "Wrong2026pass")
    auth.login("ahmed", GOOD_PASSWORD)
    assert auth.store.get("ahmed").failed_attempts == 0


def test_change_password(auth):
    auth.change_password("ahmed", GOOD_PASSWORD, "Delta2026nile")
    with pytest.raises(InvalidCredentialsError):
        auth.login("ahmed", GOOD_PASSWORD)
    auth.login("ahmed", "Delta2026nile")


def test_change_password_needs_correct_old_password(auth):
    with pytest.raises(InvalidCredentialsError):
        auth.change_password("ahmed", "Wrong2026pass", "Delta2026nile")


def test_hash_upgraded_on_login_when_iterations_raised(auth):
    auth.iterations = FAST * 2
    auth.login("ahmed", GOOD_PASSWORD)
    assert auth.store.get("ahmed").password_hash.split("$")[1] == str(FAST * 2)


def test_user_store_persists_to_json(tmp_path):
    path = tmp_path / "users.json"
    a = PasswordAuthenticator(store=UserStore(path), iterations=FAST)
    a.register("ahmed", GOOD_PASSWORD)

    assert GOOD_PASSWORD not in path.read_text()
    reloaded = PasswordAuthenticator(store=UserStore(path), iterations=FAST)
    assert reloaded.verify_credentials("ahmed", GOOD_PASSWORD)


# --------------------------------------------------------------------------- #
# Session tokens
# --------------------------------------------------------------------------- #
def test_token_expires(auth, clock):
    token = auth.login("ahmed", GOOD_PASSWORD)
    clock.advance(auth.sessions.ttl)
    with pytest.raises(InvalidTokenError, match="expired"):
        auth.sessions.validate(token)


def test_logout_revokes_token(auth):
    token = auth.login("ahmed", GOOD_PASSWORD)
    auth.logout(token)
    with pytest.raises(InvalidTokenError, match="revoked"):
        auth.sessions.validate(token)


def test_tampered_token_rejected(auth):
    import base64
    token = auth.login("ahmed", GOOD_PASSWORD)
    body, tag = token.split(".")
    payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    payload["sub"] = "admin"
    forged_body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    with pytest.raises(InvalidTokenError, match="signature"):
        auth.sessions.validate(f"{forged_body}.{tag}")


def test_token_from_other_server_rejected(auth):
    other = SessionManager()
    with pytest.raises(InvalidTokenError):
        other.validate(auth.login("ahmed", GOOD_PASSWORD))


@pytest.mark.parametrize("junk", ["", "abc", "a.b.c", None, "x.0000"])
def test_malformed_tokens_rejected(auth, junk):
    with pytest.raises(InvalidTokenError):
        auth.sessions.validate(junk)


def test_session_key_validation():
    with pytest.raises(ValueError):
        SessionManager(secret_key=b"short")


# --------------------------------------------------------------------------- #
# Certificate-based authentication
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def ca():
    return CertificateAuthority("CSE461 Root CA")


@pytest.fixture(scope="module")
def alice_key():
    return RSACipher.generate(2048)


@pytest.fixture(scope="module")
def alice_cert(ca, alice_key):
    return ca.issue("alice", alice_key)


def _login(server, cert, key):
    nonce = server.create_challenge(cert)
    return server.verify_response(cert, nonce, sign_challenge(key, cert, server.server_id, nonce))


def test_certificate_login_succeeds(ca, alice_cert, alice_key):
    assert _login(CertificateAuthenticator("server", ca), alice_cert, alice_key) == "alice"


def test_certificate_survives_json_round_trip(ca, alice_cert, alice_key):
    received = Certificate.from_json(alice_cert.to_json())
    assert received == alice_cert
    assert _login(CertificateAuthenticator("server", ca), received, alice_key) == "alice"


def test_ca_root_is_self_signed(ca):
    root = ca.certificate
    assert root.is_ca and root.issuer == root.subject
    assert root.public_key().verify(root.tbs_bytes(), root.signature)


def test_edited_certificate_rejected(ca, alice_cert):
    from dataclasses import replace
    forged = replace(alice_cert, subject="admin")
    with pytest.raises(CertificateError, match="signature"):
        CertificateAuthenticator("server", ca).create_challenge(forged)


def test_certificate_from_other_ca_rejected(alice_key):
    rogue_ca = CertificateAuthority("CSE461 Root CA")   # same name, different key
    trusted_ca = CertificateAuthority("CSE461 Root CA")
    cert = rogue_ca.issue("alice", alice_key)
    with pytest.raises(CertificateError, match="signature"):
        CertificateAuthenticator("server", trusted_ca).create_challenge(cert)


def test_wrong_private_key_fails_proof_of_possession(ca, alice_cert):
    mallory = RSACipher.generate(2048)
    server = CertificateAuthenticator("server", ca)
    nonce = server.create_challenge(alice_cert)
    with pytest.raises(CertificateError, match="possession"):
        server.verify_response(alice_cert, nonce, sign_challenge(mallory, alice_cert, "server", nonce))


def test_replayed_response_rejected(ca, alice_cert, alice_key):
    server = CertificateAuthenticator("server", ca)
    nonce = server.create_challenge(alice_cert)
    sig = sign_challenge(alice_key, alice_cert, "server", nonce)
    server.verify_response(alice_cert, nonce, sig)
    with pytest.raises(CertificateError, match="already used"):
        server.verify_response(alice_cert, nonce, sig)


def test_signature_for_other_server_rejected(ca, alice_cert, alice_key):
    server = CertificateAuthenticator("bank-server", ca)
    nonce = server.create_challenge(alice_cert)
    sig = sign_challenge(alice_key, alice_cert, "chat-server", nonce)
    with pytest.raises(CertificateError):
        server.verify_response(alice_cert, nonce, sig)


def test_challenge_expires(ca, alice_cert, alice_key):
    clock = FakeClock(start=alice_cert.not_before + 10)
    server = CertificateAuthenticator("server", ca, challenge_ttl=30, clock=clock)
    nonce = server.create_challenge(alice_cert)
    clock.advance(31)
    with pytest.raises(CertificateError, match="expired"):
        server.verify_response(alice_cert, nonce, sign_challenge(alice_key, alice_cert, "server", nonce))


def test_expired_and_not_yet_valid_certificates(ca, alice_cert):
    with pytest.raises(CertificateError, match="expired"):
        verify_certificate(alice_cert, ca.certificate, now=alice_cert.not_after)
    with pytest.raises(CertificateError, match="not valid yet"):
        verify_certificate(alice_cert, ca.certificate, now=alice_cert.not_before - 1)


def test_revoked_certificate_rejected_even_mid_handshake(alice_key):
    ca = CertificateAuthority("Temp CA")
    cert = ca.issue("alice", alice_key)
    server = CertificateAuthenticator("server", ca)
    nonce = server.create_challenge(cert)
    ca.revoke(cert.serial)
    with pytest.raises(CertificateError, match="revoked"):
        server.verify_response(cert, nonce, sign_challenge(alice_key, cert, "server", nonce))


def test_ca_certificate_cannot_log_in(ca):
    with pytest.raises(CertificateError, match="CA"):
        CertificateAuthenticator("server", ca).create_challenge(ca.certificate)


def test_malformed_certificate_json():
    with pytest.raises(CertificateError):
        Certificate.from_json('{"subject": "x"}')


# --------------------------------------------------------------------------- #
# Worker
# --------------------------------------------------------------------------- #
def test_authentication_workers_process_queue(auth):
    requests, results = Queue(), Queue()
    workers = [AuthenticationWorker(requests, results, auth) for _ in range(2)]
    for w in workers:
        w.start()

    items = [("ahmed", GOOD_PASSWORD), ("ahmed", "Wrong2026pass"), ("ghost", "x"), "not-a-tuple"]
    for item in items:
        requests.put(item)
    requests.join()
    for _ in workers:
        requests.put(None)
    for w in workers:
        w.join(timeout=5)

    out = [results.get() for _ in items]
    tokens = [r for r in out if isinstance(r, str)]
    errors = [r for r in out if isinstance(r, Exception)]
    assert len(tokens) == 1 and auth.sessions.validate(tokens[0]) == "ahmed"
    assert len(errors) == 3
