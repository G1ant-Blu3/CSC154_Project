"""
SENDER:
  1. Type a message
  2. Generate a random AES-256 key and encrypt the message (AES-GCM)
  3. Encrypt the AES key with User B's PUBLIC key (RSA-OAEP)
  4. Hash the message and header (SHA-256)
  5. Sign the hash with User A's PRIVATE key (RSA-PSS)

RECEIVER:
  1. Decrypt the AES key with User B's PRIVATE key
  2. Decrypt the message with the AES key
  3. Hash the decrypted message and header (SHA-256)
  4. Verify the signature with User A's PUBLIC key

Requires:  pip install cryptography
Run:       python secure_message.py
"""

import os
import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag


# ---------- helpers ----------
def b64(data: bytes) -> str:
    """Show bytes as readable base64 text (shortened if long)."""
    s = base64.b64encode(data).decode()
    return s if len(s) <= 60 else s[:60] + "..."


def _signed_data(header, data):
    header_bytes = json.dumps(
        header, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return header_bytes, header_bytes + b"\n" + data


OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


# ---------- key setup ----------
def generate_keypair(name: str, password: bytes):
    """Create an RSA key pair, save it to PEM files, return (private, public)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open(f"{name}_private.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password),
        ))
    with open(f"{name}_public.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    print(f"  Created {name}_private.pem and {name}_public.pem")
    return private_key, public_key


# ---------- sender ----------
def encrypt_and_sign(message: str, receiver_public_key, sender_private_key, header):
    data = message.encode("utf-8")
    header_bytes, signed_data = _signed_data(header, data)

    # 1. AES key + encrypt message
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, data, header_bytes)

    # 2. Encrypt AES key with receiver's public key
    encrypted_aes_key = receiver_public_key.encrypt(aes_key, OAEP)

    # 3. Hash the message and signed header
    digest = hashlib.sha256(signed_data).digest()

    # 4. Sign the hash with sender's private key
    signature = sender_private_key.sign(
        digest, PSS, utils.Prehashed(hashes.SHA256())
    )

    return {
        "header": header,
        "encrypted_aes_key": encrypted_aes_key,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "signature": signature,
    }


# ---------- receiver ----------
def decrypt_and_verify(package, receiver_private_key, sender_public_key):

    header_bytes, _ = _signed_data(package["header"], b"")

    # 1. Recover AES key with receiver's private key
    try:
        aes_key = receiver_private_key.decrypt(package["encrypted_aes_key"], OAEP)
    except ValueError:
        print("[X] Could not decrypt the AES key (wrong key or corrupted).")
        return None

    # 2. Decrypt the message (GCM also checks it wasn't modified)
    try:
        data = AESGCM(aes_key).decrypt(package["nonce"], package["ciphertext"], header_bytes)
    except InvalidTag:
        return None
    message = data.decode("utf-8")

    # 3. Hash the decrypted message and header
    _, signed_data = _signed_data(package["header"], data)
    digest = hashlib.sha256(signed_data).digest()

    # 4. Verify signature with sender's public key
    try:
        sender_public_key.verify(
            package["signature"], digest, PSS, utils.Prehashed(hashes.SHA256())
        )
    except InvalidSignature:
        return None

    return message


# ---------- tamper tests ----------
def tamper_tests(package, b_private, a_public, c_private):
    print("\n========== TAMPER TESTS ==========")

    print("\n--- Test 1: attacker flips one bit of the ciphertext ---")
    bad = dict(package)
    ct = bytearray(bad["ciphertext"])
    ct[0] ^= 1
    bad["ciphertext"] = bytes(ct)
    decrypt_and_verify(bad, b_private, a_public)

    print("\n--- Test 2: attacker (User C) re-signs it with their own key ---")
    aes_key = b_private.decrypt(package["encrypted_aes_key"], OAEP)
    header_bytes, _ = _signed_data(package["header"], b"")
    data = AESGCM(aes_key).decrypt(package["nonce"], package["ciphertext"], header_bytes)
    _, signed_data = _signed_data(package["header"], data)
    fake = dict(package)
    fake["signature"] = c_private.sign(
        hashlib.sha256(signed_data).digest(), PSS, utils.Prehashed(hashes.SHA256())
    )
    decrypt_and_verify(fake, b_private, a_public)


# ---------- main ----------
def main():
    print("Generating keys...")
    a_private, a_public = generate_keypair("userA", b"passwordA")
    b_private, b_public = generate_keypair("userB", b"passwordB")
    c_private, _ = generate_keypair("userC_attacker", b"passwordC")

    message = input("\nEnter a message to send from User A to User B: ")
    header = {
        "type": "message",
        "from": "userA",
        "to": "userB",
        "message_number": 1,
        "timestamp": "local-demo",
    }

    package = encrypt_and_sign(message, b_public, a_private, header)
    result = decrypt_and_verify(package, b_private, a_public)

    if result is not None:
        print(f"\nSUCCESS. User B received: \"{result}\"")
        print(f"Matches original: {result == message}")

    if input("\nRun tamper tests? (y/n): ").strip().lower() == "y":
        tamper_tests(package, b_private, a_public, c_private)


if __name__ == "__main__":
    main()
