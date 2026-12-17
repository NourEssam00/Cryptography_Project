"""Secure Chat communication package (server, GUI client, key exchange, auth, and crypto adapter)."""

from importlib import import_module

_EXPORTS = {
    "create_authenticator": ".auth_handler",
    "register_user": ".auth_handler",
    "send_auth_packet": ".auth_handler",
    "receive_auth_packet": ".auth_handler",
    "client_authenticate": ".auth_handler",
    "server_authenticate": ".auth_handler",
    "encrypt_message": ".crypto_adapter",
    "decrypt_message": ".crypto_adapter",
    "receive_exact": ".key_exchange",
    "load_server_rsa": ".key_exchange",
    "generate_session_key": ".key_exchange",
    "server_key_exchange": ".key_exchange",
    "client_key_exchange": ".key_exchange",
    "HOST": ".server",
    "PORT": ".server",
    "MAX_CONNECTIONS": ".server",
    "MAX_PACKET": ".server",
    "MAX_MESSAGE_LENGTH": ".server",
    "SecureChannel": ".server",
    "Peer": ".server",
    "ChatServer": ".server",
}

_SUBMODULES = {"auth_handler", "crypto_adapter", "gui", "key_exchange", "server"}

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    if name in _SUBMODULES:
        return import_module(f".{name}", __name__)
    if name in _EXPORTS:
        module = import_module(_EXPORTS[name], __name__)
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
