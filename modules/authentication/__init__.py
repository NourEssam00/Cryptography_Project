"""Authentication module: password-based and certificate-based user authentication."""

from .pbkdf2_core import hmac_sha256, pbkdf2_hmac_sha256

from .authentication import (
    DEFAULT_ITERATIONS,
    AuthenticationError,
    InvalidCredentialsError,
    AccountLockedError,
    WeakPasswordError,
    UserExistsError,
    InvalidTokenError,
    hash_password,
    verify_password,
    needs_rehash,
    PasswordPolicy,
    UserRecord,
    UserStore,
    SessionManager,
    PasswordAuthenticator,
)

from .certificates import (
    CertificateError,
    Certificate,
    CertificateAuthority,
    CertificateAuthenticator,
    verify_certificate,
    sign_challenge,
)

from .worker import AuthenticationWorker

__all__ = [
    "hmac_sha256",
    "pbkdf2_hmac_sha256",
    "DEFAULT_ITERATIONS",
    "AuthenticationError",
    "InvalidCredentialsError",
    "AccountLockedError",
    "WeakPasswordError",
    "UserExistsError",
    "InvalidTokenError",
    "hash_password",
    "verify_password",
    "needs_rehash",
    "PasswordPolicy",
    "UserRecord",
    "UserStore",
    "SessionManager",
    "PasswordAuthenticator",
    "CertificateError",
    "Certificate",
    "CertificateAuthority",
    "CertificateAuthenticator",
    "verify_certificate",
    "sign_challenge",
    "AuthenticationWorker",
]
