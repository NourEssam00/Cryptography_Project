import secrets
from pathlib import Path
from getpass import getpass
from tempfile import TemporaryDirectory

from modules.rsa_module import RSACipher
from modules.key_manager import KeyManager
from modules.aes_module import AESCipher


BASE_DIR = Path(__file__).resolve().parent.parent

SERVER_STORE = BASE_DIR / "server_keystore.enc"
PUBLIC_KEY_FILE = BASE_DIR / "server_public.pem"


# Receive an exact number of bytes
def receive_exact(conn, size):

    data = bytearray()

    while len(data) < size:

        chunk = conn.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Connection closed")

        data.extend(chunk)

    return bytes(data)


# Load or generate server RSA keys
def load_server_rsa():

    password = getpass("Enter keystore password: ")

    manager = KeyManager(
        str(SERVER_STORE),
        password
    )

    if "server_rsa" not in manager.list_keys():

        print("Generating RSA key pair...")

        manager.generate_rsa_keypair(
            "server_rsa", 2048
        )

    # Load the private key
    private_pem = manager.load_key("server_rsa")

    rsa = RSACipher.from_pem(private_pem)

    # Export the public key
    PUBLIC_KEY_FILE.write_bytes(
        rsa.export_public_pem()
    )

    print("RSA keys ready.")

    return rsa


# Generate a fresh AES session key
def generate_session_key():

    # Temporary encrypted keystore
    with TemporaryDirectory() as directory:

        path = Path(directory) / "session.enc"

        manager = KeyManager(
            str(path),
            secrets.token_hex(32)
        )

        return manager.generate_aes_key(
            "session_key", 32
        )


# Server-side key exchange
def server_key_exchange(conn, rsa):

    # Generate a fresh challenge
    challenge = secrets.token_bytes(32)

    conn.sendall(challenge)

    label = b"secure-chat-v1:" + challenge

    # Receive the encrypted AES key
    encrypted_key = receive_exact(
        conn, rsa.byte_length
    )

    # Decrypt using RSA private key
    aes_key = rsa.decrypt(
        encrypted_key, label=label
    )

    if len(aes_key) != 32:
        raise ValueError("Invalid session key")

    # Confirm successful key exchange
    confirmation = AESCipher(aes_key).encrypt(
        b"OK", aad=label
    )

    conn.sendall(confirmation)

    print("AES session key received successfully.")

    return aes_key


# Client-side key exchange
def client_key_exchange(conn):

    # Load the trusted server public key
    public_pem = PUBLIC_KEY_FILE.read_bytes()

    rsa = RSACipher.from_pem(public_pem)

    # Receive server challenge
    challenge = receive_exact(conn, 32)

    label = b"secure-chat-v1:" + challenge

    # Generate AES key using KeyManager
    aes_key = generate_session_key()

    # Encrypt AES key using RSA public key
    encrypted_key = rsa.encrypt(
        aes_key, label=label
    )

    # Send encrypted AES key
    conn.sendall(encrypted_key)

    # Verify server confirmation
    confirmation = receive_exact(conn, 30)

    result = AESCipher(aes_key).decrypt(
        confirmation, aad=label
    )

    if result != b"OK":
        raise ValueError("Key exchange failed")

    print("AES session key exchanged successfully.")

    return aes_key