# Author: Madison H.
# TCP client chat connection and supports JOIN, LIST, MESG, BCST, LOG, and QUIT commands

import socket
import threading
import sys

# function to initialize daemon thread that receives and prints server messages
def receive_msg(sock):
    # set global flag for server connection 
    global connected
    buffer = "" # track partial segments

    # loop to receive data
    while True:
        try:
            data = sock.recv(4096)
        except Exception:
            break

        if not data:
            break

        buffer += data.decode("utf-8", errors="replace")

        # print every complete line received from the server
        while "\n" in buffer:
            line, buffer = buffer.split("\n", 1)
            line = line.strip()
            if not line:
                continue

            print(f"{line}")

            # check each line as it comes in
            if "Goodbye" in line or "Disconnected due to inactivity" in line:
                connected = False
                print("Disconnected from server.")
                try:
                    sock.close()
                except Exception:
                    pass
                return  # exit receive thread immediately

    connected = False
    print("Disconnected from server.")
    print("Press ENTER to exit the server.") 

# main function 
if __name__ == "__main__":
    global connected

    # validate arguments
    if len(sys.argv) != 3:
        print("usage: python chat_client.py <hostname> <port>")
        sys.exit(1)

    host = sys.argv[1]
    port = int(sys.argv[2])

    # create TCP socket and connect to server
    client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client_sock.connect((host, port))
    except Exception as e:
        print(f"ERROR: could not connect to {host}:{port} - {e}")
        sys.exit(1)

    connected = True

    # start thread to receive messages
    recv_thread = threading.Thread(target=receive_msg, args=(client_sock,), daemon=True)
    recv_thread.start()

    # prompt user to join 
    print("Enter JOIN followed by your username: ", end="", flush=True)

    # while loop for sending user input
    while connected:
        try:
            user_input = input()
        except (EOFError, KeyboardInterrupt):
            # ctrl-D or ctrl-C quit
            user_input = "QUIT"

        if not connected:
            break

        line = user_input.strip()
        if not line:
            continue

        # send command to server
        try:
            client_sock.sendall((line + "\n").encode("utf-8"))
        except Exception as e:
            print(f"ERROR: failed to send - {e}")
            break

        # QUIT command — exit send loop after notifying server
        if line.upper().startswith("QUIT"): 
            break

    # cleanup 
    try:
        client_sock.close()
    except Exception:
        pass
