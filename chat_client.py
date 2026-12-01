# Author: Madison H. and Carl B.
# Updated 11/30/26
# TCP secure chat client for the JSON relay protocol.

import atexit
import base64
import getpass
import json
import os
import re
import socket
import sys
import threading
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from secure_message import decrypt_and_verify, encrypt_and_sign

HEADER_FIELDS = ("type", "from", "to", "message_number", "timestamp")


def create_session_keys(username):
    """Prompt once and create password-encrypted PEM keys for this run only.

    The caller owns the returned TemporaryDirectory and must clean it up.
    Existing keys under ~/.csc154_secure_chat are never loaded or overwritten.
    """
    password = getpass.getpass(f"Create a temporary password for {username}: ")
    if not password:
        raise ValueError("The private-key password cannot be empty.")

    key_files = tempfile.TemporaryDirectory(prefix=f"csc154_{username}_")
    try:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        key_dir = Path(key_files.name)
        private_path = key_dir / "private.pem"
        private_path.write_bytes(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
        ))
        if os.name != "nt":
            private_path.chmod(0o600)
        (key_dir / "public.pem").write_bytes(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
        return private_key, public_key, key_files
    except BaseException:
        key_files.cleanup()
        raise


def public_key_text(public_key):
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(pem).decode("ascii")


class SecureChatClient:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port))
        self.send_lock = threading.Lock()
        self.message_lock = threading.Lock()
        self.state_lock = threading.RLock()
        self.key_files = None
        self.online_users = set()
        self.running = True
        self.username = None
        self.registered = False
        self.private_key = None
        self.public_keys = {}
        self.key_requests = set()
        self.pending_outgoing = {}
        self.pending_incoming = {}
        self.highest_message_number = {}
        self.next_message_number = 1
        atexit.register(self.close)

    def send(self, obj):
        if not self.running:
            raise OSError("The server connection is closed.")
        frame = json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8") + b"\n"
        with self.send_lock:
            self.sock.sendall(frame)

    def register(self, username):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", username):
            print("Username must be 1-32 letters, digits, underscores or hyphens.")
            return
        if self.username is not None:
            print("Already registered.")
            return
        if not self.running:
            print("Disconnected; restart the client before joining.")
            return
        try:
            private_key, public_key, key_files = create_session_keys(username)
        except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
            print(f"Could not create session keys: {exc}")
            return

        with self.state_lock:
            # The server may have closed while the password prompt was open.
            if not self.running:
                key_files.cleanup()
                print("Server disconnected; temporary keys removed. Restart the client.")
                return
            self.username = username
            self.private_key = private_key
            self.key_files = key_files
            self.public_keys[username] = public_key
            self.registered = False
            try:
                self.send({
                    "type": "register",
                    "username": username,
                    "public_key": public_key_text(public_key),
                })
            except OSError:
                self.close()
                raise

    def request_key(self, username):
        if username in self.public_keys or username in self.key_requests:
            return
        self.key_requests.add(username)
        self.send({"type": "key_request", "username": username})

    def send_secure_message(self, recipient, message):
        with self.state_lock, self.message_lock:
            if not self.running or self.private_key is None:
                raise OSError("The server connection is closed.")
            header = {
                "type": "message",
                "from": self.username,
                "to": recipient,
                "message_number": self.next_message_number,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            self.next_message_number += 1
            package = encrypt_and_sign(
                message, self.public_keys[recipient], self.private_key, header
            )
            envelope = dict(header)
            for field in ("encrypted_aes_key", "nonce", "ciphertext", "signature"):
                envelope[field] = base64.b64encode(package[field]).decode("ascii")
            self.send(envelope)

    def handle_key_response(self, obj):
        username = obj.get("username")
        try:
            pem = base64.b64decode(obj["public_key"], validate=True)
            public_key = serialization.load_pem_public_key(pem)
            if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
                raise ValueError("Recipient key is not RSA with at least 2048 bits.")
        except (KeyError, TypeError, ValueError, UnsupportedAlgorithm) as exc:
            print(f"Could not load public key for {username}: {exc}")
            return

        self.public_keys[username] = public_key
        self.key_requests.discard(username)
        for message in self.pending_outgoing.pop(username, []):
            self.send_secure_message(username, message)
        for envelope in self.pending_incoming.pop(username, []):
            self.handle_incoming_message(envelope)

    def handle_incoming_message(self, obj):
        try:
            if any(field not in obj for field in HEADER_FIELDS):
                raise ValueError("Message is missing signed header fields.")
            header = {field: obj[field] for field in HEADER_FIELDS}
            sender = header["from"]
            number = header["message_number"]
            if (header["type"] != "message" or not isinstance(sender, str)
                    or type(number) is not int or number < 1):
                raise ValueError("Invalid signed message header.")
            if header["to"] != self.username:
                raise ValueError("Message is addressed to a different user.")

            highest = self.highest_message_number.get(sender, 0)
            if number <= highest:
                print(f"Rejected replay from {sender}: message number {number} is not newer.")
                return
            if sender not in self.public_keys:
                self.pending_incoming.setdefault(sender, []).append(obj)
                self.request_key(sender)
                return

            package = {"header": header}
            for field in ("encrypted_aes_key", "nonce", "ciphertext", "signature"):
                package[field] = base64.b64decode(obj[field], validate=True)
            plaintext = decrypt_and_verify(
                package, self.private_key, self.public_keys[sender]
            )
            if plaintext is None:
                print(f"Rejected message {number} from {sender}: signature or decryption failed.")
                return
        except (InvalidSignature, InvalidTag, KeyError, TypeError, ValueError,
                UnicodeDecodeError) as exc:
            print(f"Rejected invalid incoming message: {exc}")
            return

        self.highest_message_number[sender] = number
        print(f"\nSignature VALID - {sender} #{number}: {plaintext}")

    def handle_server_message(self, obj):
        kind = obj.get("type")
        if kind == "registered":
            self.registered = True
            print(f"Registered as {obj.get('username')}.")
        elif kind == "user_list":
            users = obj.get("users", [])
            departed = self.online_users - set(users)
            for user in departed:
                if user != self.username:
                    # A later JOIN creates a new identity and numbering sequence.
                    self.public_keys.pop(user, None)
                    self.highest_message_number.pop(user, None)
                    self.key_requests.discard(user)
                    self.pending_incoming.pop(user, None)
                    self.pending_outgoing.pop(user, None)
            self.online_users = set(users)
            print("Online users: " + ", ".join(users))
        elif kind == "key_response":
            self.handle_key_response(obj)
        elif kind == "message":
            self.handle_incoming_message(obj)
        elif kind == "error":
            print(f"Server error: {obj.get('error', 'unknown error')}")
            self.key_requests.clear()
            if not self.registered:
                with self.state_lock:
                    self.username = None
                    self.discard_session_keys()
        elif kind == "bye":
            self.running = False
            print("Disconnected from server.")
        else:
            print(f"Server: {obj}")

    def receive_messages(self):
        buffer = bytearray()
        try:
            while self.running:
                data = self.sock.recv(4096)
                if not data:
                    break
                buffer.extend(data)
                while b"\n" in buffer:
                    line, _, remainder = buffer.partition(b"\n")
                    buffer = bytearray(remainder)
                    if not line:
                        continue
                    try:
                        obj = json.loads(line.decode("utf-8"))
                        if not isinstance(obj, dict):
                            raise ValueError("Expected a JSON object.")
                        self.handle_server_message(obj)
                    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
                        print(f"Invalid server response: {exc}")
        except OSError as exc:
            if self.running:
                print(f"Connection error: {exc}")
        finally:
            self.close()
            print("Disconnected from server. Press ENTER to exit the prompt.")

    def discard_session_keys(self):
        """Delete only files owned by this client run; safe to call repeatedly."""
        with self.state_lock:
            self.private_key = None
            self.public_keys.clear()
            self.highest_message_number.clear()
            self.pending_incoming.clear()
            self.pending_outgoing.clear()
            self.key_requests.clear()
            if self.key_files is not None:
                # Leave the reference in place if cleanup fails, allowing retry.
                self.key_files.cleanup()
                self.key_files = None

    def close(self):
        """Called on QUIT, EOF, Ctrl+C, errors, and remote server shutdown."""
        with self.state_lock:
            self.running = False
            self.registered = False
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()
            try:
                self.discard_session_keys()
            except OSError as exc:
                print(f"Could not remove temporary key files: {exc}")
                return
            atexit.unregister(self.close)


    def run(self):
        receiver = threading.Thread(target=self.receive_messages, daemon=True)
        receiver.start()
        print("Enter JOIN followed by your username: ", end="", flush=True)
        try:
            while self.running:
                try:
                    line = input("> ").strip()
                except (EOFError, KeyboardInterrupt):
                    line = "QUIT"
                if not self.running:
                    break
                if not line:
                    continue
    
                command, _, arguments = line.partition(" ")
                command = command.upper()
                try:
                    if command == "JOIN":
                        self.register(arguments.strip())
                        print("Commands: LIST, MESG <recipient> <message>, QUIT")
                    elif command == "LIST":
                        if not self.registered:
                            print("JOIN a username before requesting the user list.")
                            continue
                        self.send({"type": "list"})
                    elif command == "MESG":
                        recipient, separator, message = arguments.strip().partition(" ")
                        if not separator or not message:
                            print("Usage: MESG <recipient> <message>")
                        elif not self.registered:
                            print("Wait for the server to confirm JOIN before sending messages.")
                        elif recipient in self.public_keys:
                            self.send_secure_message(recipient, message)
                        else:
                            self.pending_outgoing.setdefault(recipient, []).append(message)
                            self.request_key(recipient)
                    elif command == "QUIT":
                        self.send({"type": "quit"})
                        break
                    else:
                        print("Unknown command. Use JOIN, LIST, MESG, or QUIT.")
                except OSError as exc:
                    print(f"Could not communicate with the server: {exc}")
                    break
        finally:
            self.close()
            receiver.join(timeout=2)


def main():
    if len(sys.argv) != 3:
        print("usage: python chat_client.py <hostname> <port>")
        return 1
    try:
        port = int(sys.argv[2])
        if not 1 <= port <= 65535:
            raise ValueError("port must be between 1 and 65535")
    except ValueError as exc:
        print(f"Invalid port: {exc}")
        return 1

    try:
        client = SecureChatClient(sys.argv[1], port)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Could not start secure client: {exc}")
        return 1
    try:
        client.run()
    except KeyboardInterrupt:
        pass
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
