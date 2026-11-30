# Authors: Madison H. and Carl B.
# Updated 11/30/2026

# Run:  python chat_server.py 5000
# Malicious Mode: python chat_server.py 5000 --malicious

import argparse
import base64
import datetime
import json
from pathlib import Path
import re
import socket
import threading

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

MAX_FRAME_BYTES = 1024 * 1024
MESSAGE_FIELDS = {
    "type", "from", "to", "message_number", "timestamp",
    "encrypted_aes_key", "nonce", "ciphertext", "signature",
}
ATTACK_HELP = (
    "tamper [sender] | recipient USER [sender] | number [sender] | "
    "misroute USER [sender] | replay [sender] | clear | help"
)


def encode_message(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8") + b"\n"


def unique_fields(pairs):
    # Rejects duplicate JSON keys
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON field.")
        result[name] = value
    return result


def reject_constant(value):
    raise ValueError("Non-finite JSON number.")


class ClientSession:
    # Creates a connection and registers their credentials
    def __init__(self, conn):
        self.conn = conn
        self.username = None
        self.public_key = None
        self.send_lock = threading.Lock()

    def send(self, obj):
        self.send_frame(encode_message(obj))

    def send_frame(self, frame):
        # Prevent messages from other senders interleaving.
        with self.send_lock:
            try:
                self.conn.sendall(frame)
            except OSError:
                self.close() 
                raise

    def close(self):
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.conn.close()


class ChatServer:
    def __init__(self, malicious=False, log_dir="secure_logs"):
        self.malicious = malicious
        self.log_dir = Path(log_dir)
        self.clients = {}       
        self.sessions = set()   
        self.clients_lock = threading.Lock()
        self.user_list_lock = threading.Lock()
        self.log_lock = threading.Lock()
        self.attack_lock = threading.Lock()
        self.pending_attack = None
        self.history = {}       
        self.stopping = threading.Event()

    def broadcast_users(self):
        with self.user_list_lock:
            with self.clients_lock:
                users = sorted(self.clients)
                targets = list(self.clients.values())
            for target in targets:
                try:
                    target.send({"type": "user_list", "users": users})
                except OSError:
                    pass  

    def register(self, session, obj):
        if set(obj) != {"type", "username", "public_key"}:
            raise ValueError("Registration requires only username and public_key.")
        if session.username is not None:
            raise ValueError("Already registered on this connection.")
        username, public_key = obj["username"], obj["public_key"]
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", username):
            raise ValueError("Username must be 1-32 letters, digits, underscores or hyphens.")
        if not isinstance(public_key, str) or len(public_key) > 16384:
            raise ValueError("Expected a full base64-encoded public PEM key.")
        try:
            key = serialization.load_pem_public_key(base64.b64decode(public_key, validate=True))
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise ValueError("Invalid public key. Send only a base64-encoded public PEM.") from exc
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
            raise ValueError("An RSA public key of at least 2048 bits is required.")
        with self.clients_lock:
            if username in self.clients:
                raise ValueError("Username already taken.")
            session.username, session.public_key = username, public_key
            self.clients[username] = session
        session.send({"type": "registered", "username": username})
        self.broadcast_users()

    def deliver(self, frame, recipient, action="relay"):
        with self.clients_lock:
            target = self.clients.get(recipient)
        if target is None:
            raise ValueError("Recipient is not online.")
        record = {"action": action, "delivery_target": recipient, "envelope": json.loads(frame)}
        with self.log_lock:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
            with (self.log_dir / f"{recipient}_chat.log").open("a", encoding="utf-8") as log:
                log.write(f"{timestamp} INFO: {json.dumps(record, ensure_ascii=True)}\n")
        target.send_frame(frame)

    def relay(self, session, obj, frame):
        if set(obj) != MESSAGE_FIELDS:
            raise ValueError("Use exactly the documented encrypted message fields.")
        if obj["from"] != session.username:
            raise ValueError("Sender must match the registered connection.")
        recipient = obj["to"]
        if not isinstance(recipient, str):
            raise ValueError("Recipient must be a username.")
        with self.clients_lock:
            if recipient not in self.clients:
                raise ValueError("Recipient is not online.")
        original_frame, original_recipient = frame, recipient
        action, attack = "relay", None
        if self.malicious:
            with self.attack_lock:
                if self.pending_attack and self.pending_attack[2] in (None, session.username):
                    attack, self.pending_attack = self.pending_attack, None
        if attack:
            frame, recipient, action = self.apply_attack(obj, frame, recipient, attack)
        self.deliver(frame, recipient, action)
        if self.malicious and action == "relay":
            with self.attack_lock:
                self.history.pop(session.username, None)
                self.history[session.username] = (original_frame, original_recipient)

    def apply_attack(self, obj, frame, recipient, attack):
        """Only the explicitly enabled demo path changes encrypted envelopes."""
        action, target, _ = attack
        if action == "misroute":
            return frame, target, action  
        changed = dict(obj)
        if action == "tamper":
            try:
                ciphertext = bytearray(base64.b64decode(obj["ciphertext"], validate=True))
                ciphertext[0] ^= 1
            except (ValueError, TypeError, IndexError) as exc:
                raise ValueError("Tamper requires nonempty base64 ciphertext.") from exc
            changed["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
        elif action == "recipient":
            changed["to"] = target  
        elif action == "number":
            if type(obj["message_number"]) is not int:
                raise ValueError("Number demo requires an integer message_number.")
            changed["message_number"] += 1
        return encode_message(changed), recipient, action

    def process(self, session, obj, frame):
        kind = obj.get("type")
        if kind == "register":
            self.register(session, obj)
        elif kind == "quit":
            session.send({"type": "bye"})
            return False
        elif session.username is None:
            raise ValueError("Register a username and public key first.")
        elif kind == "list":
            with self.user_list_lock:
                with self.clients_lock:
                    users = sorted(self.clients)
                session.send({"type": "user_list", "users": users})
        elif kind == "key_request":
            username = obj.get("username")
            if not isinstance(username, str):
                raise ValueError("Key request requires a username.")
            with self.clients_lock:
                target = self.clients.get(username)
                public_key = target.public_key if target else None
            if public_key is None:
                raise ValueError("Unknown user.")
            session.send({"type": "key_response", "username": username, "public_key": public_key})
        elif kind == "message":
            self.relay(session, obj, frame)
        else:
            raise ValueError("Unknown message type.")
        return True

    def handle_client(self, session):
        buffer = bytearray()
        try:
            while not self.stopping.is_set():
                try:
                    data = session.conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    return
                buffer.extend(data)
                while b"\n" in buffer:
                    line, _, buffer = buffer.partition(b"\n")
                    if len(line) > MAX_FRAME_BYTES:
                        session.send({"type": "error", "error": "Message frame too large."})
                        return
                    if not line.strip():
                        continue
                    try:
                        obj = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields,
                                         parse_constant=reject_constant)
                        if not isinstance(obj, dict):
                            raise ValueError("Expected a JSON object.")
                        if not self.process(session, obj, bytes(line) + b"\n"):
                            return
                    except (UnicodeError, json.JSONDecodeError, RecursionError):
                        session.send({"type": "error", "error": "Invalid UTF-8 JSON object."})
                    except ValueError as exc:
                        session.send({"type": "error", "error": str(exc)})
                    except OSError:
                        session.send({"type": "error", "error": "Could not record or deliver message."})
                if len(buffer) > MAX_FRAME_BYTES:
                    session.send({"type": "error", "error": "Message frame too large."})
                    return
        except OSError:
            pass
        finally:
            with self.clients_lock:
                removed = self.clients.get(session.username) is session
                if removed:
                    del self.clients[session.username]
                self.sessions.discard(session)
                with self.attack_lock:
                    if removed:
                        self.history.pop(session.username, None)
            session.close()
            if removed and not self.stopping.is_set():
                self.broadcast_users()

    def admin_command(self, line):
        if not self.malicious:
            raise ValueError("Start with --malicious to enable attack demonstrations.")
        parts = line.split()
        if not parts:
            return ""
        command = parts[0].lower()
        if command == "help" and len(parts) == 1:
            return ATTACK_HELP
        if command == "clear" and len(parts) == 1:
            with self.attack_lock:
                self.pending_attack = None
            return "Pending attack cleared."
        if command == "replay" and len(parts) in (1, 2):
            with self.attack_lock:
                sender = parts[1] if len(parts) == 2 else next(reversed(self.history), None)
                previous = self.history.get(sender)
            if previous is None:
                raise ValueError("No previously relayed original message for that sender.")
            self.deliver(previous[0], previous[1], "replay")
            return "Replayed original message."
        if command in ("tamper", "number") and len(parts) in (1, 2):
            target, sender = None, parts[1] if len(parts) == 2 else None
        elif command in ("recipient", "misroute") and len(parts) in (2, 3):
            target, sender = parts[1], parts[2] if len(parts) == 3 else None
            with self.clients_lock:
                if target not in self.clients:
                    raise ValueError("Attack target must be online.")
        else:
            raise ValueError(ATTACK_HELP)
        with self.attack_lock:
            self.pending_attack = (command, target, sender)
        return f"Armed {command} for next message from {sender or 'any sender'}."

    def admin_console(self):
        print("Malicious demo commands (server terminal only): " + ATTACK_HELP, flush=True)
        while not self.stopping.is_set():
            try:
                line = input()
            except EOFError:
                return
            try:
                print(self.admin_command(line), flush=True)
            except (ValueError, OSError) as exc:
                print(f"Demo error: {exc}", flush=True)

    def serve(self, port):
        self.log_dir.mkdir(parents=True, exist_ok=True)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("0.0.0.0", port))
            listener.listen()
            print("Secure chat server started.", flush=True)
            print(f"Listening on port {port}; logs: {self.log_dir}", flush=True)
            if self.malicious:
                threading.Thread(target=self.admin_console, daemon=True).start()
            try:
                while True:
                    conn, _ = listener.accept()
                    conn.settimeout(1.0) 
                    session = ClientSession(conn)
                    with self.clients_lock:
                        self.sessions.add(session)
                    threading.Thread(target=self.handle_client, args=(session,), daemon=True).start()
            finally:
                self.stopping.set()
                with self.clients_lock:
                    sessions = list(self.sessions)
                for session in sessions:
                    session.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("port", type=int, help="TCP port, for example 5000")
    parser.add_argument("--malicious", action="store_true", help="enable local attack-demonstration commands")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    try:
        ChatServer(malicious=args.malicious).serve(args.port)
    except KeyboardInterrupt:
        print("\nServer stopped.", flush=True)
    except OSError as exc:
        parser.exit(1, f"Server error: {exc}\n")


if __name__ == "__main__":
    main()
