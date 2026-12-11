"""Demonstration of the Authentication Module (password-based and certificate-based)."""

from queue import Queue

from modules.rsa_module import RSACipher
from modules.authentication import (
    hash_password,
    verify_password,
    PasswordAuthenticator,
    WeakPasswordError,
    InvalidCredentialsError,
    AccountLockedError,
    InvalidTokenError,
    CertificateAuthority,
    CertificateAuthenticator,
    CertificateError,
    Certificate,
    sign_challenge,
    AuthenticationWorker,
)


def print_section(title):
    print("\n" + "=" * 65)
    print(title)
    print("=" * 65)


def demo_password_hashing():
    print_section("1. SALTED PASSWORD HASHING (PBKDF2-HMAC-SHA256)")

    password = "Nile2026river"
    first = hash_password(password)
    second = hash_password(password)

    print(f"Password            : {password}")
    print(f"Stored hash #1      : {first}")
    print(f"Stored hash #2      : {second}")
    print(f"Same password, different hashes (random salt): {first != second}")
    print(f"Correct password    : {verify_password(password, first)}")
    print(f"Wrong password      : {verify_password('nile2026river', first)}")

    salt = b"demo-salt-16byte"
    scratch = hash_password(password, 500, salt=salt, backend="scratch")
    library = hash_password(password, 500, salt=salt, backend="library")
    print(f"From-scratch PBKDF2 == hashlib PBKDF2: {scratch == library}")


def demo_password_login():
    print_section("2. REGISTRATION, LOGIN, LOCKOUT AND SESSIONS")

    auth = PasswordAuthenticator(max_failed_attempts=3)

    try:
        auth.register("ahmed", "password123")
    except WeakPasswordError as exc:
        print(f"Weak password refused : {exc}")

    auth.register("ahmed", "Nile2026river")
    print("Registered user 'ahmed'")

    token = auth.login("ahmed", "Nile2026river")
    print(f"Login OK, token       : {token[:40]}...")
    print(f"Token belongs to      : {auth.sessions.validate(token)}")

    forged = token[:-1] + ("0" if token[-1] != "0" else "1")
    try:
        auth.sessions.validate(forged)
    except InvalidTokenError as exc:
        print(f"Forged token refused  : {exc}")

    auth.logout(token)
    try:
        auth.sessions.validate(token)
    except InvalidTokenError as exc:
        print(f"After logout          : {exc}")

    for attempt in range(1, 4):
        try:
            auth.login("ahmed", "guess" + str(attempt) + "abc")
        except InvalidCredentialsError as exc:
            print(f"Failed attempt {attempt}      : {exc}")
    try:
        auth.login("ahmed", "Nile2026river")
    except AccountLockedError as exc:
        print(f"Correct password now  : {exc}")


def demo_certificate_login():
    print_section("3. CERTIFICATE-BASED LOGIN (CHALLENGE-RESPONSE)")

    ca = CertificateAuthority("CSE461 Root CA")
    alice_key = RSACipher.generate(2048)
    alice_cert = ca.issue("alice", alice_key)
    print(f"CA issued certificate : subject={alice_cert.subject}, serial={alice_cert.serial}")

    server = CertificateAuthenticator("chat-server", ca)
    received = Certificate.from_json(alice_cert.to_json())   # sent over the network
    nonce = server.create_challenge(received)
    print(f"Server challenge      : {nonce.hex()[:32]}...")

    signature = sign_challenge(alice_key, alice_cert, "chat-server", nonce)
    print(f"Authenticated as      : {server.verify_response(received, nonce, signature)}")

    try:
        server.verify_response(received, nonce, signature)
    except CertificateError as exc:
        print(f"Replay refused        : {exc}")

    mallory_key = RSACipher.generate(2048)
    nonce = server.create_challenge(received)
    try:
        server.verify_response(received, nonce, sign_challenge(mallory_key, alice_cert, "chat-server", nonce))
    except CertificateError as exc:
        print(f"Stolen certificate    : {exc}")

    ca.revoke(alice_cert.serial)
    try:
        server.create_challenge(received)
    except CertificateError as exc:
        print(f"After revocation      : {exc}")


def demo_workers():
    print_section("4. THREADED LOGIN WORKERS")

    auth = PasswordAuthenticator()
    auth.register("ahmed", "Nile2026river")

    requests, results = Queue(), Queue()
    workers = [AuthenticationWorker(requests, results, auth) for _ in range(2)]
    for w in workers:
        w.start()

    attempts = [("ahmed", "Nile2026river"), ("ahmed", "wrong2026pw"), ("unknown", "Nile2026river")]
    for item in attempts:
        requests.put(item)
    requests.join()
    for _ in workers:
        requests.put(None)

    for _ in attempts:
        result = results.get()
        label = "token issued" if isinstance(result, str) else f"{type(result).__name__}: {result}"
        print(f"  -> {label}")


if __name__ == "__main__":
    demo_password_hashing()
    demo_password_login()
    demo_certificate_login()
    demo_workers()
