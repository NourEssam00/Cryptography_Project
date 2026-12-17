import json
import sys

from pathlib import Path
from getpass import getpass

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.aes_module import AESCipher

from modules.authentication import (
    PasswordAuthenticator,
    UserStore,
    AuthenticationError
)

from communication.key_exchange import receive_exact


BASE_DIR = Path(__file__).resolve().parent.parent
USERS_FILE = BASE_DIR / "users.json"

MAX_AUTH_PACKET = 4096


# Create the authentication system
def create_authenticator():

    store = UserStore(USERS_FILE)

    return PasswordAuthenticator(store=store)


# Register a new user locally on the server
def register_user():

    auth = create_authenticator()

    username = input("Choose username: ").strip()
    password = getpass("Choose password: ")
    confirm = getpass("Confirm password: ")

    if password != confirm:
        print("Passwords do not match!")
        return

    try:

        auth.register(username, password)

        print("Registration successful!")

    except AuthenticationError as error:

        print("Registration failed:", error)


# Send encrypted authentication data
def send_auth_packet(conn, data, key, aad):

    cipher = AESCipher(key)

    plaintext = json.dumps(data).encode("utf-8")

    encrypted = cipher.encrypt(
        plaintext, aad=aad
    )

    if len(encrypted) > MAX_AUTH_PACKET:
        raise ValueError("Authentication packet too large")

    # Send packet length followed by encrypted data
    conn.sendall(
        len(encrypted).to_bytes(4, "big")
        + encrypted
    )


# Receive encrypted authentication data
def receive_auth_packet(conn, key, aad):

    size = int.from_bytes(
        receive_exact(conn, 4), "big"
    )

    if not 28 <= size <= MAX_AUTH_PACKET:
        raise ValueError("Invalid packet size")

    encrypted = receive_exact(conn, size)

    cipher = AESCipher(key)

    plaintext = cipher.decrypt(
        encrypted, aad=aad
    )

    return json.loads(plaintext.decode("utf-8"))


# Client-side authentication
def client_authenticate(conn, key):

    print("\n--- Login ---")

    username = input("Username: ").strip()
    password = getpass("Password: ")

    credentials = {
        "username": username,
        "password": password
    }

    # Send encrypted credentials
    send_auth_packet(
        conn, credentials, key, b"login-request"
    )

    # Receive encrypted authentication result
    response = receive_auth_packet(
        conn, key, b"login-response"
    )

    if response.get("status") == "success":

        print("Authentication successful!")
        print("Access granted.")

        return True

    print("Authentication failed!")
    print("Access denied.")

    return False


# Server-side authentication
def server_authenticate(conn, key, auth):

    credentials = receive_auth_packet(
        conn, key, b"login-request"
    )

    try:

        username = credentials["username"]
        password = credentials["password"]

        # Validate received input
        if not isinstance(username, str):
            raise ValueError("Invalid username")

        if not isinstance(password, str):
            raise ValueError("Invalid password")

        if not 3 <= len(username) <= 32:
            raise ValueError("Invalid username length")

        if not 1 <= len(password) <= 128:
            raise ValueError("Invalid password length")

        # Authenticate user and create session
        token = auth.login(username, password)

        # Validate the session token
        authenticated_user = auth.sessions.validate(token)

    except (ValueError, KeyError, TypeError):

        send_auth_packet(
            conn,
            {"status": "failed"},
            key,
            b"login-response"
        )

        print("Authentication failed!")
        print("Access denied.")

        return None

    # Notify client of successful login
    send_auth_packet(
        conn,
        {"status": "success"},
        key,
        b"login-response"
    )

    print("Authenticated user:", authenticated_user)
    print("Access granted.")

    return token


# Local registration entry point
if __name__ == "__main__":

    register_user()