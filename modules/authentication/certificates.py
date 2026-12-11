"""
Certificate-based authentication (simplified X.509-style PKI).

    Certificate              -> subject name + RSA public key + validity, signed by a CA
    CertificateAuthority     -> self-signed root that issues and revokes certificates
    CertificateAuthenticator -> server side of a challenge-response login
    sign_challenge()         -> client side: prove you hold the private key

Login flow
    1. Client sends its certificate.
    2. Server checks the certificate (CA signature, dates, revocation) and sends
       a random 32-byte nonce.
    3. Client signs  "CSE461-AUTH-v1" | server_id | serial | nonce  with its RSA
       private key (RSA-PSS-SHA256, from the RSA module).
    4. Server verifies the signature with the public key inside the certificate.

A nonce is used once and expires after a short time, so a recorded signature
cannot be replayed later. The server id in the signed data stops a signature
made for one server being reused against another.

Certificates are encoded as canonical JSON instead of ASN.1/DER to keep the
format readable in the report; the cryptography is the same idea as X.509.
"""

import base64
import json
import secrets
import threading
import time
from dataclasses import dataclass, field, replace

from modules.rsa_module import RSACipher

from .authentication import AuthenticationError

_CONTEXT = b"CSE461-AUTH-v1"
DAY = 86_400


class CertificateError(AuthenticationError):
    """Certificate is invalid, expired, revoked, or the proof of possession failed."""


@dataclass(frozen=True)
class Certificate:
    serial: str
    subject: str
    issuer: str
    public_key_pem: str
    not_before: int
    not_after: int
    is_ca: bool = False
    signature: bytes = b""

    def tbs_bytes(self) -> bytes:
        """'To-be-signed' part: every field except the signature, in a fixed order."""
        fields = {
            "serial": self.serial,
            "subject": self.subject,
            "issuer": self.issuer,
            "public_key_pem": self.public_key_pem,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "is_ca": self.is_ca,
        }
        return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def public_key(self) -> RSACipher:
        return RSACipher.from_pem(self.public_key_pem)

    def to_json(self) -> str:
        data = json.loads(self.tbs_bytes())
        data["signature"] = base64.b64encode(self.signature).decode("ascii")
        return json.dumps(data, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Certificate":
        try:
            data = json.loads(text)
            data["signature"] = base64.b64decode(data["signature"], validate=True)
            return cls(**data)
        except (ValueError, KeyError, TypeError) as exc:
            raise CertificateError(f"Malformed certificate: {exc}") from None


class CertificateAuthority:
    """Root CA holding an RSA key pair. It signs certificates with RSA-PSS."""

    def __init__(self, name: str, rsa: RSACipher | None = None, validity_days: int = 3650, clock=time.time):
        self.name = name
        self._rsa = rsa or RSACipher.generate(2048)
        if not self._rsa.has_private:
            raise ValueError("CA needs a private key")
        self._clock = clock
        self._revoked: set[str] = set()
        now = int(clock())
        self.certificate = self._sign(Certificate(
            serial=secrets.token_hex(8),
            subject=name,
            issuer=name,
            public_key_pem=self._rsa.export_public_pem().decode("ascii"),
            not_before=now,
            not_after=now + validity_days * DAY,
            is_ca=True,
        ))

    def _sign(self, cert: Certificate) -> Certificate:
        return replace(cert, signature=self._rsa.sign(cert.tbs_bytes()))

    def issue(self, subject: str, public_key: RSACipher, validity_days: int = 365) -> Certificate:
        """Sign a certificate binding `subject` to `public_key`."""
        if not subject or not isinstance(subject, str):
            raise ValueError("Subject must be a non-empty string")
        now = int(self._clock())
        return self._sign(Certificate(
            serial=secrets.token_hex(8),
            subject=subject,
            issuer=self.name,
            public_key_pem=public_key.export_public_pem().decode("ascii"),
            not_before=now,
            not_after=min(now + validity_days * DAY, self.certificate.not_after),
        ))

    def revoke(self, serial: str) -> None:
        self._revoked.add(serial)

    def is_revoked(self, serial: str) -> bool:
        return serial in self._revoked

    @property
    def revoked_serials(self) -> frozenset[str]:
        return frozenset(self._revoked)


def verify_certificate(cert: Certificate, ca_cert: Certificate, revoked=frozenset(), now: float | None = None) -> None:
    """Raise CertificateError unless `cert` was issued by `ca_cert` and is currently valid."""
    now = time.time() if now is None else now
    if cert.is_ca:
        raise CertificateError("CA certificates cannot be used to log in")
    if cert.issuer != ca_cert.subject:
        raise CertificateError("Certificate was not issued by the trusted CA")
    if not ca_cert.public_key().verify(cert.tbs_bytes(), cert.signature):
        raise CertificateError("Certificate signature is invalid")
    if now < cert.not_before:
        raise CertificateError("Certificate is not valid yet")
    if now >= cert.not_after:
        raise CertificateError("Certificate has expired")
    if cert.serial in revoked:
        raise CertificateError("Certificate has been revoked")


def _signed_data(server_id: str, serial: str, nonce: bytes) -> bytes:
    return b"|".join([_CONTEXT, server_id.encode("utf-8"), serial.encode("ascii"), nonce])


def sign_challenge(private_key: RSACipher, certificate: Certificate, server_id: str, nonce: bytes) -> bytes:
    """Client side: sign the server's nonce to prove ownership of the certificate's key."""
    return private_key.sign(_signed_data(server_id, certificate.serial, nonce))


@dataclass
class CertificateAuthenticator:
    """
    Server side of certificate login.

        server = CertificateAuthenticator("chat-server", ca)
        nonce  = server.create_challenge(client_cert)
        sig    = sign_challenge(client_rsa, client_cert, "chat-server", nonce)
        server.verify_response(client_cert, nonce, sig)  -> "alice"
    """

    server_id: str
    ca: CertificateAuthority
    challenge_ttl: int = 60
    clock: object = time.time
    _pending: dict = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self):
        self._lock = threading.Lock()

    def _check(self, cert: Certificate) -> None:
        verify_certificate(cert, self.ca.certificate, self.ca.revoked_serials, now=self.clock())

    def create_challenge(self, cert: Certificate) -> bytes:
        """Validate the certificate first, then hand out a fresh one-time nonce."""
        self._check(cert)
        nonce = secrets.token_bytes(32)
        now = self.clock()
        with self._lock:
            self._pending = {n: v for n, v in self._pending.items() if v[1] > now}
            self._pending[nonce] = (cert.serial, now + self.challenge_ttl)
        return nonce

    def verify_response(self, cert: Certificate, nonce: bytes, signature: bytes) -> str:
        """Return the authenticated subject name, or raise CertificateError."""
        with self._lock:
            entry = self._pending.pop(nonce, None)   # pop = each nonce works once
        if entry is None:
            raise CertificateError("Unknown or already used challenge")
        serial, expires = entry
        if self.clock() >= expires:
            raise CertificateError("Challenge has expired")
        if serial != cert.serial:
            raise CertificateError("Challenge was issued for a different certificate")
        # Re-check: the certificate could have been revoked since the challenge was made.
        self._check(cert)
        if not cert.public_key().verify(_signed_data(self.server_id, cert.serial, nonce), signature):
            raise CertificateError("Proof of possession failed: bad signature")
        return cert.subject
