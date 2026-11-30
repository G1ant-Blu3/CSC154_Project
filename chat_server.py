# Author: Madison H.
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


# MAIN function 
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python chat_server.py <server port>")
        sys.exit(1)

    port = int(sys.argv[1])

    # create TCP/IP socket
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server_sock.bind(("", port))
    except Exception as e:
        print(f"ERROR: bind failed on port {port}: {e}")
        sys.exit(1)

    server_sock.listen(20)
    print("Chat server started.")

    # accept loop to create thread for every client connection 
    while True:
        try:
            conn, addr = server_sock.accept()
        except Exception as e:
            print(f"ERROR: accept() failed.")
            continue

        t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
        t.start()
