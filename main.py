"""CLI entry point demonstrating all six modules of the Secure Communication Suite combined."""
import argparse
import queue
import secrets
import socket
import threading
from pathlib import Path
from tempfile import TemporaryDirectory

from communication import auth_handler, key_exchange, server
from modules.aes_module import AESCBCScratch, AESCipher
from modules.authentication import (
    CertificateAuthenticator,
    CertificateAuthority,
    InvalidTokenError,
    PasswordAuthenticator,
    UserStore,
    sign_challenge,
)
from modules.hashing_module import (
    generate_hmac,
    hash_message,
    verify_hmac,
    verify_message,
)
from modules.key_manager import KeyManager, KeystoreError
from modules.rsa_module import (
    RSACipher,
    RSADecryptionWorker,
    RSAEncryptionWorker,
)


def _preview(data: bytes, head: int = 16) -> str:
    """Format byte buffers concisely for terminal output."""
    if len(data) <= head:
        return f"{data.hex()} ({len(data)} bytes)"
    return f"{data[:head].hex()}... ({len(data)} bytes)"


def demo_aes() -> None:
    """Demonstrate Module 1: AES-256-GCM and from-scratch AES-CBC + HMAC."""
    print("\n=== 1. Block Cipher Module (AES) ===")
    aad = b"header:aes-demo"
    plaintext = b"Symmetric confidentiality and integrity with AES-256-GCM."

    aes = AESCipher.generate(256)
    blob = aes.encrypt(plaintext, aad=aad)
    recovered = aes.decrypt(blob, aad=aad)

    print(f"AES-256 key      : {_preview(aes.key)}")
    print(f"GCM ciphertext   : {_preview(blob)}")
    print(f"Decrypted        : {recovered.decode()}")

    scratch = AESCBCScratch(aes.key[:16])
    cbc_blob = scratch.encrypt(b"From-scratch AES-128-CBC + HMAC-SHA256")
    print(f"CBC+HMAC         : {scratch.decrypt(cbc_blob).decode()}")


def demo_rsa() -> tuple[RSACipher, RSACipher]:
    """Demonstrate Module 2: RSA-2048 OAEP encryption and PSS signatures."""
    print("\n=== 2. Public Key Cryptosystem Module (RSA) ===")
    alice = RSACipher.generate(2048)
    bob = RSACipher.generate(2048)

    bob_pub = RSACipher.from_pem(bob.export_public_pem())
    secret_note = b"Short asymmetric payload (RSA-OAEP)"
    ct = bob_pub.encrypt(secret_note)
    pt = bob.decrypt(ct)

    sig = alice.sign(secret_note)
    verified = alice.public_only().verify(pt, sig)

    print(f"Bob key size     : {bob.bit_length} bits (max direct OAEP = {bob.max_oaep_bytes} bytes)")
    print(f"RSA-OAEP cipher  : {_preview(ct)}")
    print(f"RSA-OAEP decrypt : {pt.decode()}")
    print(f"RSA-PSS verify   : {verified} (sig: {_preview(sig)})")
    return alice, bob


def demo_hashing(message: bytes) -> None:
    """Demonstrate Module 3: SHA-256 (library & scratch) and HMAC-SHA256."""
    print("\n=== 3. Hashing & Integrity Module (SHA-256 & HMAC) ===")
    lib_digest = hash_message(message, backend="library")
    scratch_digest = hash_message(message, backend="scratch")
    hmac_key = secrets.token_bytes(32)
    tag = generate_hmac(message, hmac_key)

    print(f"SHA-256 library  : {lib_digest}")
    print(f"SHA-256 scratch  : {scratch_digest}")
    print(f"Backends match   : {lib_digest == scratch_digest}")
    print(f"Digest verified  : {verify_message(message, scratch_digest, backend='scratch')}")
    print(f"HMAC verified    : {verify_hmac(message, hmac_key, tag)}")
    print(f"Tampered blocked : {not verify_hmac(message + b'!', hmac_key, tag)}")


def demo_key_manager(bob: RSACipher) -> None:
    """Demonstrate Module 4: Encrypted keystore lifecycle and digital envelope distribution."""
    print("\n=== 4. Key Management Module (KeyManager) ===")
    with TemporaryDirectory() as tmp_dir:
        keystore_path = Path(tmp_dir) / "demo_keystore.enc"
        password = "DemoMasterPassword#2026"

        km = KeyManager(str(keystore_path), password)
        aes_key = km.generate_aes_key("chat-aes", 32)
        km.generate_hmac_key("token-hmac")

        # Reload from disk and confirm wrong password rejection
        km_reloaded = KeyManager(str(keystore_path), password)
        assert km_reloaded.load_key("chat-aes") == aes_key
        try:
            KeyManager(str(keystore_path), "WrongPassword!")
        except KeystoreError as exc:
            print(f"Wrong password   : Rejected ({exc})")

        # Distribute a stored key via RSA-2048-OAEP + AES-256-GCM envelope
        envelope = km_reloaded.distribute_key("chat-aes", bob.export_public_pem())
        received_key = KeyManager.receive_key(envelope, bob.export_private_pem())
        rotated_key = km_reloaded.rotate_aes_key("chat-aes", 32)

        print(f"Stored aliases   : {km_reloaded.list_keys()}")
        print(f"Envelope unwrap  : {received_key == aes_key} ({_preview(received_key)})")
        print(f"Key rotated      : {rotated_key != aes_key}")


def demo_authentication(alice: RSACipher) -> None:
    """Demonstrate Module 5: PBKDF2 password login, session tokens, and RSA certificate login."""
    print("\n=== 5. Authentication Module (Passwords & Certificates) ===")
    with TemporaryDirectory() as tmp_dir:
        auth = PasswordAuthenticator(store=UserStore(Path(tmp_dir) / "users.json"))
        auth.register("alice", "Nile2026river")
        token = auth.login("alice", "Nile2026river")
        print(f"Password login   : authenticated={auth.sessions.validate(token)!r}, token={token[:28]}...")

        auth.logout(token)
        try:
            auth.sessions.validate(token)
        except InvalidTokenError as exc:
            print(f"Revoked token    : Rejected ({exc})")

    # Certificate-based challenge-response authentication
    ca = CertificateAuthority("CSE461 Root CA")
    alice_cert = ca.issue("alice", alice)
    verifier = CertificateAuthenticator("secure-chat-server", ca)
    nonce = verifier.create_challenge(alice_cert)
    signature = sign_challenge(alice, alice_cert, "secure-chat-server", nonce)
    subject = verifier.verify_response(alice_cert, nonce, signature)
    print(f"Cert challenge   : Authenticated as {subject!r} (serial={alice_cert.serial})")


def demo_hybrid_and_workers(alice: RSACipher, bob: RSACipher, message: bytes, aad: bytes) -> None:
    """Demonstrate Hybrid AES+RSA encryption, tamper detection, and threaded queue workers."""
    print("\n=== 6. Hybrid AES + RSA & Threaded Worker Pipeline ===")
    alice_pub = alice.public_only()
    bob_pub = bob.public_only()

    signature = alice.sign(message)
    envelope = bob_pub.hybrid_encrypt(message, aad=aad)
    decrypted = bob.hybrid_decrypt(envelope, aad=aad)
    sig_ok = alice_pub.verify(decrypted, signature)

    print(f"[Hybrid] Plaintext size        : {len(message)} bytes")
    print(f"[Hybrid] Envelope              : {_preview(envelope)}")
    print(f"[Hybrid] Signature valid       : {sig_ok}")
    print(f"[Hybrid] Decrypted preview     : {decrypted[:80]!r}")

    tampered = bytearray(envelope)
    tampered[-1] ^= 0x01
    try:
        bob.hybrid_decrypt(bytes(tampered), aad=aad)
    except ValueError as exc:
        print(f"[Tamper Check] Rejected        : {exc}")

    pt_q, ct_q, out_q = queue.Queue(), queue.Queue(), queue.Queue()
    enc = RSAEncryptionWorker(pt_q, ct_q, bob_pub, aad=b"worker-stream")
    dec = RSADecryptionWorker(ct_q, out_q, bob, aad=b"worker-stream")
    enc.start()
    dec.start()

    packets = [b"Packet 1: Hello Bob", b"Packet 2: Hybrid RSA+AES stream"]
    for pkt in packets:
        pt_q.put(pkt)
    pt_q.put(None)
    enc.join()
    ct_q.put(None)
    dec.join()

    received = [out_q.get() for _ in packets]
    print(f"[Workers] Processed {len(received)} packets  : {received}")


def demo_integrated_secure_chat(message: bytes) -> None:
    """Demonstrate Module 6: All modules combined in an end-to-end SecureChannel session."""
    print("\n=== 7. End-to-End Integrated Secure Chat Pipeline (All 6 Modules) ===")
    text_message = message.decode("utf-8", errors="replace")

    with TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        orig_pub_file = key_exchange.PUBLIC_KEY_FILE
        key_exchange.PUBLIC_KEY_FILE = tmp_path / "server_public.pem"

        try:
            # Module 4 (KeyManager) + Module 2 (RSA-2048) server setup
            km = KeyManager(str(tmp_path / "server_keystore.enc"), "ServerKeystore#2026")
            priv_pem, _ = km.generate_rsa_keypair("server_rsa", 2048)
            server_rsa = RSACipher.from_pem(priv_pem)
            key_exchange.PUBLIC_KEY_FILE.write_bytes(server_rsa.export_public_pem())

            # Module 5 (Authentication) server user store
            auth = PasswordAuthenticator(store=UserStore(tmp_path / "users.json"))
            chat_server = server.ChatServer(server_rsa, auth)

            srv_sock, cli_sock = socket.socketpair()
            server_result: dict[str, object] = {}

            def run_server_session() -> None:
                try:
                    # Handle signup connection, then authenticated login + message relay
                    for step in ("signup", "chat"):
                        conn = srv_sock if step == "chat" else signup_srv
                        sess_key = key_exchange.server_key_exchange(conn, server_rsa)
                        peer = chat_server.authenticate(conn, sess_key)
                        if peer is not None:
                            req = peer.channel.receive()
                            server_result["received"] = req
                            peer.channel.send({"type": "ack", "from": "server", "echo": req["message"]})
                            chat_server.remove_peer(peer)
                except Exception as exc:
                    server_result["error"] = exc

            signup_srv, signup_cli = socket.socketpair()
            srv_thread = threading.Thread(target=run_server_session, daemon=True)
            srv_thread.start()

            # Step A: Client signs up over RSA-OAEP session key + AES-GCM auth packet
            signup_key = key_exchange.client_key_exchange(signup_cli)
            auth_handler.send_auth_packet(
                signup_cli,
                {"action": "signup", "username": "alice", "password": "Nile2026river"},
                signup_key,
                b"login-request",
            )
            signup_resp = auth_handler.receive_auth_packet(signup_cli, signup_key, b"login-response")
            print(f"[Signup] Server response       : {signup_resp}")

            # Step B: Client logs in and sends an AES-GCM + SHA-256 + sequence-checked chat frame
            cli_key = key_exchange.client_key_exchange(cli_sock)
            auth_handler.send_auth_packet(
                cli_sock,
                {"action": "login", "username": "alice", "password": "Nile2026river"},
                cli_key,
                b"login-request",
            )
            login_resp = auth_handler.receive_auth_packet(cli_sock, cli_key, b"login-response")
            print(f"[Login] Server response        : {login_resp}")

            channel = server.SecureChannel(cli_sock, cli_key, "client")
            channel.send({"type": "chat", "to": "bob", "message": text_message})
            ack = channel.receive()

            srv_thread.join(timeout=5)
            signup_srv.close()
            signup_cli.close()
            srv_sock.close()
            cli_sock.close()

            if "error" in server_result:
                raise RuntimeError(server_result["error"])

            print(f"[SecureChannel] Server got     : {server_result['received']}")
            print(f"[SecureChannel] Client ack     : {ack}")
        finally:
            key_exchange.PUBLIC_KEY_FILE = orig_pub_file


def run_demo(interactive: bool = False) -> None:
    """Run the combined demonstration of all six modules."""
    demo_aes()
    alice, bob = demo_rsa()

    if interactive:
        text = input("\nEnter a message to protect across all modules: ").encode("utf-8")
        aad = input("Enter associated metadata (AAD, optional): ").encode("utf-8")
    else:
        text = (
            b"Confidential project payload protected by AES-256-GCM with an "
            b"RSA-2048-OAEP wrapped session key, SHA-256 digest, and authenticated session."
        )
        aad = b"from=alice;to=bob;suite=v1"

    demo_hashing(text)
    demo_key_manager(bob)
    demo_authentication(alice)
    demo_hybrid_and_workers(alice, bob, text, aad)
    demo_integrated_secure_chat(text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Secure Communication Suite: Combined Demo of All 6 Modules"
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Prompt for a custom message and AAD across the combined demo",
    )
    args = parser.parse_args()
    run_demo(interactive=args.interactive)
