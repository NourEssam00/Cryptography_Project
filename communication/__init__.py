"""Secure Chat communication package (server, GUI client, key exchange, auth, and crypto adapter)."""

from .auth_handler import (
    create_authenticator,
    register_user,
    send_auth_packet,
    receive_auth_packet,
    client_authenticate,
    server_authenticate,
)
from .crypto_adapter import encrypt_message, decrypt_message
from .key_exchange import (
    receive_exact,
    load_server_rsa,
    generate_session_key,
    server_key_exchange,
    client_key_exchange,
)
from .server import (
    HOST,
    PORT,
    MAX_CONNECTIONS,
    MAX_PACKET,
    MAX_MESSAGE_LENGTH,
    SecureChannel,
    Peer,
    ChatServer,
)

__all__ = [
    "create_authenticator",
    "register_user",
    "send_auth_packet",
    "receive_auth_packet",
    "client_authenticate",
    "server_authenticate",
    "encrypt_message",
    "decrypt_message",
    "receive_exact",
    "load_server_rsa",
    "generate_session_key",
    "server_key_exchange",
    "client_key_exchange",
    "HOST",
    "PORT",
    "MAX_CONNECTIONS",
    "MAX_PACKET",
    "MAX_MESSAGE_LENGTH",
    "SecureChannel",
    "Peer",
    "ChatServer",
]
