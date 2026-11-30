# Authors: Madison H. and Carl B.
# Updated 11/30/2026
# TCP chat server using JOIN, LIST, MESG, BCST, LOG, & QUIT commands
# w/ idle timeout

import socket 
import threading 
import sys
import os
import datetime # timestamps 

# initialize global server state
MAX_CLIENTS = 10
IDLE_TIMEOUT = 60
clients_lock = threading.Lock() # lock for thread safety 
registered_clients = {} # format will be user:socket

# helper functions for logs
def get_log_filename(username):
    # returns filename for a given user
    return f"{username}_chat.log"

def write_log(username, entry):
    # appends timestamped entry to user's log 
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_line = f"{timestamp} INFO: {entry}\n"
    filename = get_log_filename(username)
    with open(filename, "a") as f:
        f.write(log_line)

def read_log(username):
    # returns full content of log, otherwise default msg
    filename = get_log_filename(username)
    if os.path.exists(filename):
        with open(filename, "r") as f:
            return f.read()
    return "No log history found.\n"

def send_msg(conn, msg):
    # sends message to client socket w/ try-catch 
    try:
        conn.sendall((msg + "\n").encode("utf-8"))
    except Exception as e:
        print(f"[ERROR] Failed to send message: {e}")

def broadcast(sender, msg):
    # broadcasts msg to every client but the sender
    with clients_lock:
        targets = {u: s for u, s in registered_clients.items() if u != sender}
    for username, sock in targets.items():
        send_msg(sock, msg)

# thread handler per client 
def handle_client(conn, addr):
    # for every TCP connection, manage registration, commands, and cleanup
    print(f"Connected w/ {addr}")

    username = None # will be initialized with JOIN command

    idle_timer = [None]

    def reset_idle_timer():
        # cancels existing timer and starts a new one 
        if idle_timer[0] is not None:
            idle_timer[0].cancel()
        t = threading.Timer(IDLE_TIMEOUT, idle_disconnect)
        t.daemon = True
        t.start()
        idle_timer[0] = t

    def idle_disconnect():
        # called when IDLE_TIMEOUT elapses w/ no activity
        nonlocal username
        print(f"[SERVER] {username or addr}'s session is terminated due to inactivity for {IDLE_TIMEOUT} seconds.")
        send_msg(conn, "Disconnected due to inactivity.\n Goodbye.")
        cleanup(username)
        try:
            conn.close()
        except Exception:
            pass

    def cleanup(user):
        # remove user and notify other clients
        nonlocal username
        if user:
            with clients_lock:
                registered_clients.pop(user, None)
            broadcast(user, f"{user} left the chat.")
            username = None
        if idle_timer[0] is not None:
            idle_timer[0].cancel()

    # start timer after connection 
    reset_idle_timer()

    # command handling try-catch loop 
    try:
        buffer = "" # partial TCP segment storage

        while True:
            try:
                data = conn.recv(4096)
            except Exception as e:
                print(f"[ERROR] recv failed for {addr}: {e}")
                break

            if not data:
                # client closed connection
                break

            buffer += data.decode("utf-8", errors="replace")

            # process every line in buffer
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                line = line.strip()
                if not line:
                    continue
                reset_idle_timer()
                print(f"[{addr}] Received: {line}")

            try:
                parts = line.split(" ", 2) # split into at least 3 tokens
                command = parts[0].upper()

                # JOIN command
                if command == "JOIN":
                    if len(parts) < 2:
                        send_msg(conn, "Usage: JOIN <username>")
                        continue

                    user = parts[1]

                    # check if already registered on this connection 
                    if username is not None:
                        print(f"[SERVER] {user} is already registered.\n Duplicate JOIN discarded.")
                        send_msg(conn, f"Already registered as {username}")
                        continue

                    with clients_lock:
                        if len(registered_clients) >= MAX_CLIENTS:
                            print(f"[SERVER] Too many users: rejecting {user}")
                            send_msg(conn, "Too many users.")
                            conn.close()
                            return

                        if user in registered_clients:
                            send_msg(conn, "Username already taken. Choose another.")
                            continue

                        registered_clients[user] = conn
                        username = user
                
                    print(f"[SERVER] {username} joined the chatroom.")
                    broadcast(username, f"{username} has joined the chatroom.")
                    # shows the new client the current list of users in the server
                    with clients_lock:
                        user_list = ", ".join(registered_clients.keys())
                    send_msg(conn, f"Current users: {user_list}")

                # LIST command
                elif command == "LIST":
                    if username is None:
                        print(f"[SERVER] Unregistered user at {addr} sent MESG.")
                        send_msg(conn, "Unregistered user. Please use 'JOIN <username>'")
                        continue

                    with clients_lock:
                        user_list = ",".join(registered_clients.keys())
                    send_msg(conn, user_list)

                # MESG command
                elif command == "MESG":
                    if username is None:
                        print(f"[SERVER] Unregistered user at {addr} sent MESG.")
                        send_msg(conn, "Unregistered user. Please use 'JOIN <username>'")
                        continue 

                    if len(parts) < 3:
                        send_msg(conn, "Usage: MESG <username> <message>")
                        continue

                    # declare message and recipient
                    target = parts[1]
                    message = parts[2]

                    with clients_lock:
                        target_sock = registered_clients.get(target)

                    if target_sock is None:
                        print(f"[SERVER] Unknown recipient '{target}' for MESG.")
                        send_msg(conn, "Unknown recipent.")
                        continue

                    # deliver message to recipient
                    send_msg(target_sock, f"{username} is sending you a message.")
                    send_msg(target_sock, f"{username}: {message}")
                
                    # append to both users' logs 
                    write_log(username, f"Message sent by {username} to {target} - \"{message}\"")
                    write_log(target, f"Message received by {target} from {username} - \"{message}\"")

                # BCST command
                elif command == "BCST":
                    if username is None:
                        send_msg(conn, "Unregistered user. Please use 'JOIN <username>'")
                        continue 

                    if len(parts) < 2:
                        send_msg(conn, "Usage: BCST <message>")
                        continue

                    message = line[5:].strip() # everything after "BCST"

                    print(f"[SERVER] {username} is sending a broadcast")
                    send_msg(conn, f"{username} is sending a broadcast.\n {username}: {message}")
                    broadcast(username, f"{username} is broadcasting a message.\n{username}: {message}")

                    # log broadcast to sender only
                    write_log(username, f"Broadcast sent by {username} - \"{message}\"")

                # LOG command
                elif command == "LOG":
                    if username is None:
                        send_msg(conn, "Unregistered user. Please use 'JOIN <username>'")
                        continue

                    history = read_log(username)
                    send_msg(conn, history)

                # QUIT command
                elif command == "QUIT":
                    if username is not None:
                        print(f"[SERVER] {username} is leaving the chat server.")
                        send_msg(conn, f"{username} is leaving the chat server.")
                    
                    else:
                        print(f"[SERVER] Unregistered user as {addr} is leaving the chat server.")

                    cleanup(username)
                    conn.close()
                    return

                # unknown commands
                else:
                    if username is not None:
                        print(f"[SERVER] Unknown message '{command}' sent by {username}.")
                        send_msg(conn, "Unknown message.")

                    else:
                        send_msg(conn, "Unknown message. Please use 'JOIN <username>'")
            
            except Exception as e:
                print(f"[ERROR] Exception handling command from {addr}: {e}")
                send_msg(conn, "Unknown message.")

    except Exception as e:
        print(f"[ERROR] Exception in client handler for {addr}: {e}")

    finally:
        # clean up if loop exits for any reason 
        cleanup(username)
        try:
            conn.close()
        except Exception:
            pass


# ---------- Secure-chat additions ----------
# The original plaintext handler above is preserved for reference. The MAIN
# block below calls secure_handle_client instead; there is no plaintext mode.
import base64
import binascii
import json
import re
import time

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

MAX_FRAME_BYTES = 1024 * 1024
SECURE_LOG_DIR = "secure_logs"
MALICIOUS_MODE = False
public_keys = {}                 # username -> full base64-encoded public PEM
secure_sessions = {}             # socket -> SecureSession
secure_log_lock = threading.Lock()
user_list_lock = threading.Lock()
attack_lock = threading.Lock()
pending_attack = None
relay_history = {}               # last unmodified relay per connected sender
MESSAGE_FIELDS = {
    "type", "from", "to", "message_number", "timestamp",
    "encrypted_aes_key", "nonce", "ciphertext", "signature",
}
ATTACK_HELP = (
    "tamper [sender] | recipient USER [sender] | number [sender] | "
    "misroute USER [sender] | replay [sender] | clear | help"
)


def secure_encode(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True) + "\n"


def unique_json_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field.")
        result[key] = value
    return result


def reject_json_constant(value):
    raise ValueError("Non-finite JSON number.")


class SecureSession:
    def __init__(self, conn):
        self.conn = conn
        self.username = None
        self.send_lock = threading.Lock()

    def send(self, obj):
        self.send_frame(secure_encode(obj).encode("utf-8"))

    def send_frame(self, frame):
        # Several client threads can send to the same recipient concurrently.
        with self.send_lock:
            try:
                self.conn.sendall(frame)
            except OSError:
                # A partial send cannot safely be followed by another JSON line.
                self.close()
                raise

    def close(self):
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.conn.close()


def secure_broadcast_users():
    # Serialize snapshots so concurrent joins/leaves cannot send stale lists.
    with user_list_lock:
        with clients_lock:
            users = sorted(registered_clients)
            targets = [secure_sessions[s] for s in registered_clients.values()]
        for target in targets:
            try:
                target.send({"type": "user_list", "users": users})
            except OSError:
                pass


def secure_register(session, obj):
    if set(obj) != {"type", "username", "public_key"}:
        raise ValueError("Registration requires only username and public_key.")
    if session.username is not None:
        raise ValueError("Already registered on this connection.")
    user, public_key = obj["username"], obj["public_key"]
    if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", user):
        raise ValueError("Username must be 1-32 letters, digits, underscores or hyphens.")
    if not isinstance(public_key, str) or len(public_key) > 16384:
        raise ValueError("Expected a full base64-encoded public PEM key.")
    try:
        key = serialization.load_pem_public_key(base64.b64decode(public_key, validate=True))
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ValueError("Invalid public key. Send only a base64-encoded public PEM.") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("An RSA public key of at least 2048 bits is required.")
    with clients_lock:
        if user in registered_clients:
            raise ValueError("Username already taken.")
        if len(registered_clients) >= MAX_CLIENTS:
            raise ValueError("Too many users.")
        session.username = user
        registered_clients[user] = session.conn
        public_keys[user] = public_key
    session.send({"type": "registered", "username": user})
    secure_broadcast_users()


def secure_deliver(frame, recipient, action="relay"):
    with clients_lock:
        conn = registered_clients.get(recipient)
        target = secure_sessions.get(conn)
    if target is None:
        raise ValueError("Recipient is not online.")
    # Reuse the original timestamped log helper, but keep secure logs separate
    # from any old plaintext logs. Log before sending; a log entry is an attempt,
    # not a delivery acknowledgment. Never decode or decrypt encrypted fields.
    record = json.dumps({"action": action, "delivery_target": recipient,
                         "envelope": json.loads(frame)}, ensure_ascii=True)
    with secure_log_lock:
        os.makedirs(SECURE_LOG_DIR, exist_ok=True)
        write_log(os.path.join(SECURE_LOG_DIR, recipient), record)
    target.send_frame(frame)


def secure_relay(session, obj, frame):
    global pending_attack
    if set(obj) != MESSAGE_FIELDS:
        raise ValueError("Use exactly the documented encrypted message fields.")
    if obj["from"] != session.username:
        raise ValueError("Sender must match the registered connection.")
    recipient = obj["to"]
    if not isinstance(recipient, str):
        raise ValueError("Recipient must be a username.")
    with clients_lock:
        if recipient not in registered_clients:
            raise ValueError("Recipient is not online.")
    original_frame, original_recipient = frame, recipient
    action, attack = "relay", None
    if MALICIOUS_MODE:
        with attack_lock:
            if pending_attack and pending_attack[2] in (None, session.username):
                attack, pending_attack = pending_attack, None
    if attack:
        action, target, _ = attack
        changed = dict(obj)
        # Payload inspection/modification is limited to this opt-in demo block.
        if action == "tamper":
            try:
                ciphertext = bytearray(base64.b64decode(obj["ciphertext"], validate=True))
                ciphertext[0] ^= 1
            except (ValueError, TypeError, IndexError) as exc:
                raise ValueError("Tamper requires nonempty base64 ciphertext.") from exc
            changed["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
        elif action == "recipient":
            changed["to"] = target  # deliver to ORIGINAL recipient to test signed header
        elif action == "number":
            if type(obj["message_number"]) is not int:
                raise ValueError("Number demo requires an integer message_number.")
            changed["message_number"] += 1
        elif action == "misroute":
            recipient = target     # keep original signed envelope untouched
        if action != "misroute":
            frame = secure_encode(changed).encode("utf-8")
    secure_deliver(frame, recipient, action)
    if MALICIOUS_MODE and action == "relay":
        with attack_lock:
            relay_history.pop(session.username, None)
            relay_history[session.username] = (original_frame, original_recipient)


def secure_process(session, obj, frame):
    kind = obj.get("type")
    if kind == "register":
        secure_register(session, obj)
    elif kind == "quit":
        session.send({"type": "bye"})
        return False
    elif session.username is None:
        raise ValueError("Register a username and public key first.")
    elif kind == "list":
        with user_list_lock:
            with clients_lock:
                users = sorted(registered_clients)
            session.send({"type": "user_list", "users": users})
    elif kind == "key_request":
        user = obj.get("username")
        if not isinstance(user, str):
            raise ValueError("Key request requires a username.")
        with clients_lock:
            public_key = public_keys.get(user)
        if public_key is None:
            raise ValueError("Unknown user.")
        session.send({"type": "key_response", "username": user, "public_key": public_key})
    elif kind == "message":
        secure_relay(session, obj, frame)
    else:
        raise ValueError("Unknown message type.")
    return True


def secure_handle_client(conn, addr):
    session = SecureSession(conn)
    conn.settimeout(1.0)
    with clients_lock:
        secure_sessions[conn] = session
    buffer = bytearray()
    last_activity = time.monotonic()
    try:
        while True:
            if time.monotonic() - last_activity >= IDLE_TIMEOUT:
                session.send({"type": "error", "error": "Disconnected due to inactivity."})
                return
            try:
                data = conn.recv(4096)
            except socket.timeout:
                continue
            if not data:
                return
            buffer.extend(data)
            # Dispatch EVERY complete frame; retain incomplete TCP/UTF-8 bytes.
            while b"\n" in buffer:
                line, _, buffer = buffer.partition(b"\n")
                if len(line) > MAX_FRAME_BYTES:
                    session.send({"type": "error", "error": "Message frame too large."})
                    return
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line.decode("utf-8"), object_pairs_hook=unique_json_fields,
                                     parse_constant=reject_json_constant)
                    if not isinstance(obj, dict):
                        raise ValueError("Expected a JSON object.")
                    last_activity = time.monotonic()
                    if not secure_process(session, obj, bytes(line) + b"\n"):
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
        with clients_lock:
            removed = registered_clients.get(session.username) is conn
            if removed:
                del registered_clients[session.username]
                public_keys.pop(session.username, None)
            secure_sessions.pop(conn, None)
            with attack_lock:
                if removed:
                    relay_history.pop(session.username, None)
        session.close()
        if removed:
            secure_broadcast_users()


def secure_admin_command(line):
    global pending_attack
    if not MALICIOUS_MODE:
        raise ValueError("Start with --malicious to enable attack demonstrations.")
    parts = line.split()
    if not parts:
        return ""
    command = parts[0].lower()
    if command == "help" and len(parts) == 1:
        return ATTACK_HELP
    if command == "clear" and len(parts) == 1:
        with attack_lock:
            pending_attack = None
        return "Pending attack cleared."
    if command == "replay" and len(parts) in (1, 2):
        with attack_lock:
            sender = parts[1] if len(parts) == 2 else next(reversed(relay_history), None)
            previous = relay_history.get(sender)
        if previous is None:
            raise ValueError("No previously relayed original message for that sender.")
        secure_deliver(previous[0], previous[1], "replay")
        return "Replayed original message."
    if command in ("tamper", "number") and len(parts) in (1, 2):
        target, sender = None, parts[1] if len(parts) == 2 else None
    elif command in ("recipient", "misroute") and len(parts) in (2, 3):
        target, sender = parts[1], parts[2] if len(parts) == 3 else None
        with clients_lock:
            if target not in registered_clients:
                raise ValueError("Attack target must be online.")
    else:
        raise ValueError(ATTACK_HELP)
    with attack_lock:
        pending_attack = (command, target, sender)
    return f"Armed {command} for next message from {sender or 'any sender'}."


def secure_admin_console():
    print("Malicious demo commands (server terminal only): " + ATTACK_HELP, flush=True)
    while True:
        try:
            line = input()
        except EOFError:
            return
        try:
            print(secure_admin_command(line), flush=True)
        except (ValueError, OSError) as exc:
            print(f"Demo error: {exc}", flush=True)


# ---------- End secure-chat additions ----------


# MAIN function 
if __name__ == "__main__":
    if not (len(sys.argv) == 2 or (len(sys.argv) == 3 and sys.argv[2] == "--malicious")):
        print("usage: python chat_server.py <server port> [--malicious]")
        sys.exit(1)

    # ADDED: explicit demo flag and argument validation.
    MALICIOUS_MODE = "--malicious" in sys.argv[2:]
    try:
        port = int(sys.argv[1])
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        print("Server port must be an integer between 1 and 65535.")
        sys.exit(1)

    # create TCP/IP socket
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server_sock.bind(("", port))
    except Exception as e:
        print(f"ERROR: bind failed on port {port}: {e}")
        sys.exit(1)

    server_sock.listen(20)
    print("Secure chat server started.", flush=True)
    if MALICIOUS_MODE:
        threading.Thread(target=secure_admin_console, daemon=True).start()

    # accept loop to create thread for every client connection 
    while True:
        try:
            conn, addr = server_sock.accept()
        except Exception as e:
            print(f"ERROR: accept() failed.")
            continue

        t = threading.Thread(target=secure_handle_client, args=(conn, addr), daemon=True)
        t.start()
