"""
Password-based authentication for the Secure Communication Suite.

What lives here:
    hash_password / verify_password -> salted PBKDF2-HMAC-SHA256 password hashes
    PasswordPolicy                  -> rules a new password has to pass
    UserStore                       -> user records in memory, optionally saved to JSON
    SessionManager                  -> HMAC-signed session tokens with expiry + revocation
    PasswordAuthenticator           -> register / login / change password, with lockout

Passwords are never stored. Each user gets a random 16-byte salt and the stored
value is PBKDF2-HMAC-SHA256(password, salt, iterations). Verification recomputes
the hash and compares it in constant time.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path

from modules.hashing_module import generate_hmac, verify_hmac

from . import pbkdf2_core

# OWASP (2023) recommendation for PBKDF2-HMAC-SHA256.
DEFAULT_ITERATIONS = 600_000
SALT_SIZE = 16
HASH_SIZE = 32
ALGORITHM = "pbkdf2_sha256"


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class AuthenticationError(ValueError):
    """Base class for every authentication failure."""


class InvalidCredentialsError(AuthenticationError):
    """Wrong username or password. The message never says which one."""


class AccountLockedError(AuthenticationError):
    """Too many failed attempts; the account is temporarily locked."""


class WeakPasswordError(AuthenticationError):
    """The password does not satisfy the password policy."""


class UserExistsError(AuthenticationError):
    """Registration with a username that is already taken."""


class InvalidTokenError(AuthenticationError):
    """Session token is malformed, forged, expired or revoked."""


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _derive(password: bytes, salt: bytes, iterations: int, backend: str) -> bytes:
    if backend == "library":
        return hashlib.pbkdf2_hmac("sha256", password, salt, iterations, HASH_SIZE)
    if backend == "scratch":
        return pbkdf2_core.pbkdf2_hmac_sha256(password, salt, iterations, HASH_SIZE)
    raise ValueError("Backend must be 'library' or 'scratch'")


def hash_password(
    password: str,
    iterations: int = DEFAULT_ITERATIONS,
    salt: bytes | None = None,
    backend: str = "library",
) -> str:
    """
    Return a self-describing hash string:
        pbkdf2_sha256$<iterations>$<salt base64>$<hash base64>
    The salt and iteration count travel with the hash, so they can be raised
    later without breaking old accounts.
    """
    if not isinstance(password, str):
        raise TypeError("Password must be a string")
    if not isinstance(iterations, int) or iterations < 1:
        raise ValueError("Iterations must be a positive integer")
    if salt is None:
        salt = secrets.token_bytes(SALT_SIZE)
    if not isinstance(salt, bytes) or len(salt) < 8:
        raise ValueError("Salt must be at least 8 bytes")

    digest = _derive(password.encode("utf-8"), salt, iterations, backend)
    return f"{ALGORITHM}${iterations}${_b64e(salt)}${_b64e(digest)}"


def _parse_hash(stored: str) -> tuple[int, bytes, bytes]:
    try:
        algorithm, iterations, salt, digest = stored.split("$")
        if algorithm != ALGORITHM:
            raise ValueError
        return int(iterations), _b64d(salt), _b64d(digest)
    except (AttributeError, ValueError, TypeError):
        raise ValueError("Unrecognised password hash format") from None


def verify_password(password: str, stored: str, backend: str = "library") -> bool:
    """Recompute the hash with the stored salt/iterations and compare in constant time."""
    if not isinstance(password, str):
        return False
    try:
        iterations, salt, expected = _parse_hash(stored)
    except ValueError:
        return False
    actual = _derive(password.encode("utf-8"), salt, iterations, backend)
    return hmac.compare_digest(actual, expected)


def needs_rehash(stored: str, iterations: int = DEFAULT_ITERATIONS) -> bool:
    """True when a stored hash uses fewer iterations than the current setting."""
    try:
        stored_iterations, _, _ = _parse_hash(stored)
    except ValueError:
        return True
    return stored_iterations < iterations


# --------------------------------------------------------------------------- #
# Password policy
# --------------------------------------------------------------------------- #
_COMMON_PASSWORDS = frozenset({
    "password", "password1", "password123", "12345678", "123456789", "1234567890",
    "qwerty123", "qwertyuiop", "iloveyou", "admin123", "letmein1", "welcome1",
    "abc12345", "11111111", "00000000", "passw0rd", "football1", "monkey123",
})


@dataclass(frozen=True)
class PasswordPolicy:
    min_length: int = 8
    # Upper bound stops someone from sending a 10 MB "password" to burn CPU in PBKDF2.
    max_length: int = 128
    require_letter: bool = True
    require_digit: bool = True

    def problems(self, password: str, username: str = "") -> list[str]:
        """Every rule the password breaks (empty list = acceptable)."""
        issues = []
        if len(password) < self.min_length:
            issues.append(f"must be at least {self.min_length} characters")
        if len(password) > self.max_length:
            issues.append(f"must be at most {self.max_length} characters")
        if self.require_letter and not any(c.isalpha() for c in password):
            issues.append("must contain a letter")
        if self.require_digit and not any(c.isdigit() for c in password):
            issues.append("must contain a digit")
        if password.lower() in _COMMON_PASSWORDS:
            issues.append("is too common")
        if username and username.lower() in password.lower():
            issues.append("must not contain the username")
        return issues

    def validate(self, password: str, username: str = "") -> None:
        issues = self.problems(password, username)
        if issues:
            raise WeakPasswordError("Password " + "; ".join(issues))


# --------------------------------------------------------------------------- #
# User storage
# --------------------------------------------------------------------------- #
@dataclass
class UserRecord:
    username: str
    password_hash: str
    created_at: float
    failed_attempts: int = 0
    locked_until: float = 0.0


class UserStore:
    """
    Dictionary of UserRecord objects. With a path, every change is written to a
    JSON file (atomically: write to .tmp, then replace), so accounts survive a
    restart. Only hashes are written, never passwords.
    """

    def __init__(self, path: str | Path | None = None):
        self._path = Path(path) if path else None
        self._users: dict[str, UserRecord] = {}
        if self._path and self._path.exists():
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            self._users = {name: UserRecord(**rec) for name, rec in raw.items()}

    def get(self, username: str) -> UserRecord | None:
        return self._users.get(username)

    def put(self, record: UserRecord) -> None:
        self._users[record.username] = record
        self._save()

    def __contains__(self, username: str) -> bool:
        return username in self._users

    def __len__(self) -> int:
        return len(self._users)

    def _save(self) -> None:
        if not self._path:
            return
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        data = {name: asdict(rec) for name, rec in self._users.items()}
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, self._path)


# --------------------------------------------------------------------------- #
# Session tokens
# --------------------------------------------------------------------------- #
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class SessionManager:
    """
    Issues tokens after a successful login so the password is sent once, not on
    every request.

    token = base64url(payload JSON) + "." + HMAC-SHA256(server_key, payload) in hex
    payload = {"sub": username, "iat": issued, "exp": expiry, "jti": random id}

    The HMAC (from the hashing module) means a client cannot edit the username or
    expiry without the server key. Revoked token ids are kept until they expire.
    """

    def __init__(self, secret_key: bytes | None = None, ttl_seconds: int = 3600, clock=time.time):
        if secret_key is None:
            secret_key = secrets.token_bytes(32)
        if not isinstance(secret_key, bytes) or len(secret_key) < 16:
            raise ValueError("Session secret key must be at least 16 bytes")
        if ttl_seconds <= 0:
            raise ValueError("Token lifetime must be positive")
        self._key = secret_key
        self.ttl = ttl_seconds
        self._clock = clock
        self._revoked: dict[str, float] = {}   # jti -> exp
        self._lock = threading.Lock()

    def issue(self, username: str) -> str:
        now = int(self._clock())
        payload = {"sub": username, "iat": now, "exp": now + self.ttl, "jti": secrets.token_hex(16)}
        body = _b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        return f"{body}.{generate_hmac(body, self._key)}"

    def _decode(self, token: str) -> dict:
        try:
            body, tag = token.split(".")
        except (AttributeError, ValueError):
            raise InvalidTokenError("Malformed session token") from None
        # Check the signature before trusting anything inside the payload.
        if not verify_hmac(body, self._key, tag):
            raise InvalidTokenError("Session token signature is invalid")
        try:
            payload = json.loads(_b64url_decode(body))
            payload["sub"], payload["exp"], payload["jti"]
        except (ValueError, KeyError, TypeError):
            raise InvalidTokenError("Malformed session token") from None
        return payload

    def validate(self, token: str) -> str:
        """Return the username the token belongs to, or raise InvalidTokenError."""
        payload = self._decode(token)
        if self._clock() >= payload["exp"]:
            raise InvalidTokenError("Session token has expired")
        with self._lock:
            if payload["jti"] in self._revoked:
                raise InvalidTokenError("Session token has been revoked")
        return payload["sub"]

    def revoke(self, token: str) -> None:
        """Log out: the token stops working even though it has not expired yet."""
        payload = self._decode(token)
        now = self._clock()
        with self._lock:
            # Drop entries that would have expired anyway so the list stays small.
            self._revoked = {j: e for j, e in self._revoked.items() if e > now}
            self._revoked[payload["jti"]] = payload["exp"]


# --------------------------------------------------------------------------- #
# Authenticator
# --------------------------------------------------------------------------- #
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


@dataclass
class PasswordAuthenticator:
    """
    The object the server talks to.

        auth = PasswordAuthenticator()
        auth.register("ahmed", "Strong#Pass2026")
        token = auth.login("ahmed", "Strong#Pass2026")
        auth.sessions.validate(token)  -> "ahmed"
    """

    store: UserStore = field(default_factory=UserStore)
    sessions: SessionManager = field(default_factory=SessionManager)
    policy: PasswordPolicy = field(default_factory=PasswordPolicy)
    iterations: int = DEFAULT_ITERATIONS
    max_failed_attempts: int = 5
    lockout_seconds: int = 300
    clock: object = time.time

    def __post_init__(self):
        self._lock = threading.RLock()
        self._dummy_hash = None

    # -- registration ------------------------------------------------------ #
    def register(self, username: str, password: str) -> None:
        if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
            raise AuthenticationError("Username must be 3-32 characters: letters, digits, '_', '.', '-'")
        self.policy.validate(password, username)
        password_hash = hash_password(password, self.iterations)
        with self._lock:
            if username in self.store:
                raise UserExistsError("Username is already registered")
            self.store.put(UserRecord(username, password_hash, created_at=self.clock()))

    # -- login --------------------------------------------------------------- #
    def verify_credentials(self, username: str, password: str) -> bool:
        """
        Check a username/password pair and update the lockout counters.
        Returns True on success, raises AccountLockedError when locked,
        returns False otherwise.
        """
        with self._lock:
            record = self.store.get(username) if isinstance(username, str) else None
            now = self.clock()
            if record is not None and record.locked_until > now:
                raise AccountLockedError(
                    f"Account locked; try again in {int(record.locked_until - now) + 1} s"
                )
            stored_hash = record.password_hash if record else None

        # The slow PBKDF2 step runs outside the lock so parallel logins
        # (e.g. several AuthenticationWorker threads) do not queue behind each other.
        if stored_hash is None:
            # Same amount of work for unknown users, so response time does not
            # reveal which usernames exist.
            verify_password(password, self._get_dummy_hash())
            return False
        ok = verify_password(password, stored_hash)

        with self._lock:
            record = self.store.get(username)
            if ok:
                record.failed_attempts = 0
                record.locked_until = 0.0
                # Upgrade old hashes when the iteration count is raised.
                if needs_rehash(record.password_hash, self.iterations):
                    record.password_hash = hash_password(password, self.iterations)
            else:
                record.failed_attempts += 1
                if record.failed_attempts >= self.max_failed_attempts:
                    record.locked_until = now + self.lockout_seconds
                    record.failed_attempts = 0
            self.store.put(record)
            return ok

    def login(self, username: str, password: str) -> str:
        """Return a session token, or raise InvalidCredentialsError / AccountLockedError."""
        if not self.verify_credentials(username, password):
            raise InvalidCredentialsError("Invalid username or password")
        return self.sessions.issue(username)

    def logout(self, token: str) -> None:
        self.sessions.revoke(token)

    def change_password(self, username: str, old_password: str, new_password: str) -> None:
        if not self.verify_credentials(username, old_password):
            raise InvalidCredentialsError("Invalid username or password")
        self.policy.validate(new_password, username)
        with self._lock:
            record = self.store.get(username)
            record.password_hash = hash_password(new_password, self.iterations)
            self.store.put(record)

    def _get_dummy_hash(self) -> str:
        if self._dummy_hash is None:
            self._dummy_hash = hash_password(secrets.token_hex(16), self.iterations)
        return self._dummy_hash
