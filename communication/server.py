"""Multi-client relay for the CSE461 Secure Chat project.

Run: python -m communication.server (or python communication/server.py)
Requires the communication package (key_exchange, auth_handler, crypto_adapter)
and the modules package. The GUI clients use the same protocol below.
This is an educational, hop-by-hop encrypted relay (not end-to-end encryption).
"""

import json
import socket
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from communication.auth_handler import (
    create_authenticator,
    receive_auth_packet,
    send_auth_packet,
)
from communication.crypto_adapter import encrypt_message, decrypt_message
from communication.key_exchange import load_server_rsa, server_key_exchange, receive_exact

HOST = "127.0.0.1"
PORT = 5000
MAX_CONNECTIONS = 20
MAX_PACKET = 262144
MAX_MESSAGE_LENGTH = 4000


class SecureChannel:
    """Length-prefixed encrypted JSON, with independent sequence counters.

    One receiving thread per connection; sends are protected by a lock.
    Use role='server' on the relay and role='client' on the GUI.
    """

    def __init__(self, conn, key, role):
        if role not in ("server", "client"):
            raise ValueError("Invalid channel role")
        self.conn = conn
        self.key = key
        self.role = role
        self.remote_role = "client" if role == "server" else "server"
        self.send_seq = 0
        self.recv_seq = 0
        self.send_lock = threading.Lock()

    def send(self, data):
        # Serialize, hash and encrypt using the existing crypto adapter.
        with self.send_lock:
            envelope = {
                "direction": self.role,
                "seq": self.send_seq,
                "data": data,
            }
            text = json.dumps(envelope, ensure_ascii=False)
            packet = encrypt_message(text, self.key).encode("ascii")
            if not 1 <= len(packet) <= MAX_PACKET:
                raise ValueError("Packet too large")
            self.conn.sendall(len(packet).to_bytes(4, "big") + packet)
            self.send_seq += 1

    def receive(self):
        # TCP may split or combine packets, so read the exact frame length.
        size = int.from_bytes(receive_exact(self.conn, 4), "big")
        if not 1 <= size <= MAX_PACKET:
            raise ValueError("Invalid packet length")
        packet = receive_exact(self.conn, size).decode("ascii")
        envelope = json.loads(decrypt_message(packet, self.key))
        if not isinstance(envelope, dict):
            raise ValueError("Invalid envelope")
        if envelope.get("direction") != self.remote_role:
            raise ValueError("Invalid packet direction")
        seq = envelope.get("seq")
        if type(seq) is not int or seq != self.recv_seq:
            raise ValueError("Invalid sequence number or replayed packet")
        data = envelope.get("data")
        if not isinstance(data, dict):
            raise ValueError("Invalid message format")
        self.recv_seq += 1
        return data


@dataclass
class Peer:
    username: str
    channel: SecureChannel
    token: str
    ready: bool = False


class ChatServer:
    """Authenticate clients and relay messages to the named online user."""

    def __init__(self, rsa, auth):
        self.rsa = rsa
        self.auth = auth
        self.online = {}
        self.online_lock = threading.Lock()
        # Serialize changes to the shared JSON user store.
        self.auth_lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def online_users(self, exclude):
        with self.online_lock:
            return sorted(name for name, peer in self.online.items()
                          if peer.ready and name != exclude)

    def get_peer(self, username):
        with self.online_lock:
            peer = self.online.get(username)
            return peer if peer is not None and peer.ready else None

    def session_valid(self, peer):
        try:
            return self.auth.sessions.validate(peer.token) == peer.username
        except ValueError:
            return False

    @staticmethod
    def close_socket(conn):
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def authenticate(self, conn, key):
        # Login/signup credentials are encrypted separately, not printed or
        # passed to the chat adapter's debugging output.
        request = receive_auth_packet(conn, key, b"login-request")
        action = request.get("action", "login") if isinstance(request, dict) else None
        peer = None
        token = None
        try:
            if not isinstance(request, dict):
                raise ValueError("Invalid authentication request")
            username = request["username"]
            password = request["password"]
            if not isinstance(username, str) or not 3 <= len(username) <= 32:
                raise ValueError("Username must be 3-32 characters")
            if not isinstance(password, str) or not 1 <= len(password) <= 128:
                raise ValueError("Invalid password length")

            if action == "signup":
                with self.auth_lock:
                    self.auth.register(username, password)
                response = {"status": "success", "message": "Account created. Please log in."}
                print(f"[SIGN UP] {username}", flush=True)

            elif action == "login":
                with self.auth_lock:
                    token = self.auth.login(username, password)
                username = self.auth.sessions.validate(token)
                peer = Peer(username, SecureChannel(conn, key, "server"), token)
                # Reserve the username before acknowledging login.
                with self.online_lock:
                    if username in self.online:
                        peer = None
                        response = {"status": "failed", "message": "User already online."}
                    else:
                        self.online[username] = peer
                        response = {"status": "success", "username": username}
            else:
                raise ValueError("Unknown authentication action")

        except (ValueError, KeyError, TypeError) as error:
            response = {"status": "failed", "message": (
                str(error) if action == "signup" else "Invalid credentials or account locked."
            )}
            print("[AUTH] Request rejected", flush=True)

        try:
            send_auth_packet(conn, response, key, b"login-response")
        except Exception:
            if peer is not None:
                self.remove_peer(peer)
            elif token is not None:
                self.auth.logout(token)
            raise

        if peer is not None:
            with self.online_lock:
                peer.ready = True
            print(f"[LOGIN] {peer.username}", flush=True)
        elif token is not None:
            self.auth.logout(token)
        return peer

    def remove_peer(self, peer):
        # Only remove this exact connection, never a later login.
        with self.online_lock:
            if self.online.get(peer.username) is peer:
                del self.online[peer.username]
        self.auth.logout(peer.token)
        print(f"[LOGOUT] {peer.username}", flush=True)

    def process_request(self, peer, request):
        # Sender identity is always taken from the authenticated session.
        channel = peer.channel
        if not self.session_valid(peer):
            channel.send({"type": "error", "message": "Session expired. Log in again."})
            return False

        action = request.get("type")
        if action == "list_users":
            channel.send({"type": "users", "users": self.online_users(peer.username)})

        elif action == "chat":
            recipient = request.get("to")
            message = request.get("message")
            if (not isinstance(recipient, str) or not 3 <= len(recipient) <= 32
                    or recipient == peer.username or not isinstance(message, str)
                    or not message.strip() or len(message) > MAX_MESSAGE_LENGTH):
                channel.send({"type": "error", "message": "Invalid recipient or message."})
                return True

            target = self.get_peer(recipient)
            if target is None or not self.session_valid(target):
                channel.send({"type": "error", "message": "Recipient is offline."})
                return True

            # The server decrypts the incoming packet, then encrypts a new
            # packet using the recipient's own AES session key.
            try:
                target.channel.send({"type": "chat", "from": peer.username,
                                     "message": message})
            except (OSError, ValueError):
                self.close_socket(target.channel.conn)
                channel.send({"type": "error", "message": "Could not forward the message."})
                return True

            channel.send({"type": "sent", "to": recipient, "message": message})
            print(f"[RELAY] {peer.username} -> {recipient}", flush=True)

        elif action == "logout":
            channel.send({"type": "logout", "message": "Logged out."})
            return False
        else:
            channel.send({"type": "error", "message": "Unknown request."})
        return True

    def handle_client(self, conn, addr):
        peer = None
        try:
            with conn:
                conn.settimeout(60)
                # A fresh AES session key is exchanged for each connection.
                key = server_key_exchange(conn, self.rsa)
                peer = self.authenticate(conn, key)
                if peer is None:
                    # Signup and rejected logins end this connection only.
                    return
                conn.settimeout(3600)
                while True:
                    request = peer.channel.receive()
                    if not self.process_request(peer, request):
                        break
        except (OSError, ConnectionError, ValueError, KeyError, TypeError) as error:
            print(f"[CONNECTION CLOSED] {addr}: {type(error).__name__}", flush=True)
        finally:
            if peer is not None:
                self.remove_peer(peer)
            self.slots.release()

    def serve_forever(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((HOST, PORT))
            listener.listen(MAX_CONNECTIONS)
            print(f"Secure Chat Server listening on {HOST}:{PORT}", flush=True)
            print("Waiting for users to connect...", flush=True)
            while True:
                conn, addr = listener.accept()
                if not self.slots.acquire(blocking=False):
                    conn.close()
                    continue
                # Each connected user is handled in a separate thread.
                threading.Thread(target=self.handle_client, args=(conn, addr),
                                 daemon=True).start()


def main():
    try:
        rsa = load_server_rsa()
        auth = create_authenticator()
        ChatServer(rsa, auth).serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    except Exception as error:
        print("Server error:", error)


if __name__ == "__main__":
    main()
