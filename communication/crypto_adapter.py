import base64
import json

from modules.aes_module.aes_cipher import AESCipher

from modules.hashing_module import (
    hash_message,
    verify_message
)


# Encrypt a message and its hash
def encrypt_message(message, key):

    # Generate SHA-256 hash
    message_hash = hash_message(
        message, backend="scratch"
    )

    print("Generated hash:", message_hash)

    # Combine the message and its hash
    payload = {
        "message": message,
        "hash": message_hash
    }

    # Convert payload into bytes
    plaintext = json.dumps(payload).encode("utf-8")

    # Create AES cipher object
    cipher = AESCipher(key)

    # Encrypt message and hash
    encrypted = cipher.encrypt(plaintext)

    # Convert encrypted bytes to Base64
    packet = base64.b64encode(encrypted).decode("utf-8")

    return packet


# Decrypt a message and verify its integrity
def decrypt_message(packet, key):

    # Create AES cipher object
    cipher = AESCipher(key)

    # Decode Base64 packet
    encrypted = base64.b64decode(packet, validate=True)

    # Decrypt and verify AES-GCM tag
    plaintext = cipher.decrypt(encrypted)

    # Convert JSON into a dictionary
    payload = json.loads(plaintext.decode("utf-8"))

    # Extract message and hash
    message = payload["message"]
    received_hash = payload["hash"]

    # Verify message integrity
    is_valid = verify_message(
        message,
        received_hash,
        backend="scratch"
    )

    if not is_valid:
        raise ValueError("Hash verification failed!")

    print("Received hash:", received_hash)
    print("Integrity verification: PASSED")

    return message